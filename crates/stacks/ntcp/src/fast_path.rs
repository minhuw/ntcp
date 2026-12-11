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
    /// Leading wire segment IPv4 length (`20 + tcp_hdr + first_seg_len`) for PMTUD & PTO.
    pub(crate) ip_len: u16,
    /// Trailing wire segment IPv4 length (`20 + tcp_hdr + last_seg_len`) for short-segment PTO.
    pub(crate) tail_ip_len: u16,
}

const _: () = {
    assert!(core::mem::size_of::<FastPathPipeFlightMeta>() == 24);
};

/// Lower bound (microseconds) for the O(1) FIFO oldest-slot timeout check.
/// Matches the default `tlp_timer_margin_us` (`2 ms`) so multi-segment full-MSS
/// flights can promote at `2 * SRTT + margin` without waiting for a single-packet
/// delayed-ACK floor, while per-connection `fast_path_effective_pto_us()` still
/// applies `srtt + peer_max_ack_delay_us` to single/short-segment flights.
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
    pub(crate) cc_synced_snd_una: u32,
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
            cc_synced_snd_una: 0,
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
        meta.cc_synced_snd_una = hot.snd_una;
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
    /// and `Connection::tlp_fallback_interval` (`>1` short packets:
    /// `max(2 * SRTT + tlp_timer_margin_us, SRTT + peer_max_ack_delay_us)`),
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
                let mut pto = srtt_us
                    .saturating_mul(2)
                    .saturating_add(cfg.tlp_timer_margin_us);
                let has_short = meta.is_some_and(|meta| {
                    let tcp_hdr: u16 = if (hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0 {
                        32
                    } else {
                        20
                    };
                    let full_ip_len = 20u16.saturating_add(tcp_hdr).saturating_add(hot.mss);
                    meta.pipe_flights
                        .iter()
                        .any(|f| f.ip_len < full_ip_len || f.tail_ip_len < full_ip_len)
                });
                if has_short {
                    pto = pto.max(srtt_us.saturating_add(peer_delay_us));
                }
                pto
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
        let prev_synced = meta.cc_synced_snd_una;
        let last_rtt_ticks = if hot.snd_una != prev_synced {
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
                crate::seq::Seq(prev_synced),
                crate::seq::Seq(hot.snd_una),
                srtt_var,
                rtt_sample_after,
                last_rtt_ticks,
                ack_instant,
            );
            meta.cc_synced_snd_una = hot.snd_una;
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
            meta.cc_synced_snd_una = ack;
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
        true
    }

    #[cold]
    #[inline(never)]
    fn fast_path_ensure_cold_input_slow(&mut self, index: usize) -> bool {
        if self.hot_fast_path.get(index).is_some_and(HotFastPathConn::fast_ok) {
            self.fast_path_sync_to_cold_slot_cold(index, FastPathExitReason::EndpointColdInput);
        }
        !self
            .fast_path_cold_meta
            .get(index)
            .is_some_and(|m| m.sync_pending)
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
        let rx_bytes_delta = meta.rx_bytes_delta(hot.rcv_nxt);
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
        let cc_already_synced = meta.pipe_mode && hot.snd_una == meta.cc_synced_snd_una;
        let exact_rtt_sample_after = cc_already_synced.then_some(meta.rtt_sample_after);
        let (unacked_rx_segs, unacked_rx_bytes, exact_last_ack_sent) =
            if meta.pipe_mode && (pipe_slot_multi_rx(&hot) || meta.unacked_rx_segs != 0) {
                (
                    meta.unacked_rx_segs,
                    meta.unacked_rx_bytes,
                    (meta.last_ack_sent != hot.rcv_nxt).then_some(meta.last_ack_sent),
                )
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
            rx_bytes_delta,
            tx_acked_delta,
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
        meta.cc_synced_snd_una = hot.snd_una;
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
        if hot.fast_ok() || sync_pending {
            let _ = self.fast_path_sync_to_cold_slot_inner(index, FastPathExitReason::ConnectionClosed);
        }
        if hot.has_flight()
            && let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut)
        {
            s.connection
                .fast_path_advance_snd_nxt_for_abort(crate::seq::Seq(final_snd_nxt));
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
        seq::Seq,
        test_support,
        wire::{self, ACK, FIN, Options, PSH},
    };

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const CLIENT_PORT: u16 = 40_000;
    const SERVER_PORT: u16 = 8_080;

    fn c2s_ip() -> IpMetadata {
        test_support::ip_meta(IpAddr::V4(CLIENT_IP), IpAddr::V4(SERVER_IP))
    }

    fn s2c_ip() -> IpMetadata {
        test_support::ip_meta(IpAddr::V4(SERVER_IP), IpAddr::V4(CLIENT_IP))
    }

    fn server_key() -> FastPathDemuxKey {
        FastPathDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(CLIENT_IP.octets()),
            wire_ports: (u32::from(SERVER_PORT) << 16) | u32::from(CLIENT_PORT),
        }
    }

    fn fp_cfg(timestamps: bool, offload: bool) -> EndpointConfig {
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
                delayed_ack_us: 40_000,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        cfg.connection.delayed_ack_us = 40_000;
        cfg
    }

    fn cubic_cfg(offload: bool, hystart: bool, cap: usize) -> EndpointConfig {
        let mut cfg = fp_cfg(true, offload);
        cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        cfg.connection.cubic_hystart = hystart;
        cfg.connection.initial_window = crate::InitialWindow::Iw10;
        cfg.connection.send_capacity = cap;
        cfg.connection.receive_capacity = cap;
        cfg.max_buffer_bytes = (cap * 8).max(cfg.max_buffer_bytes);
        cfg
    }

    fn drain_tx(ep: &mut Endpoint, now: Instant) -> Vec<(IpMetadata, Vec<u8>)> {
        drain_tx_sized(ep, now, 2048)
    }

    fn drain_tx_sized(ep: &mut Endpoint, now: Instant, buf_len: usize) -> Vec<(IpMetadata, Vec<u8>)> {
        test_support::drain_endpoint_sized(ep, now, buf_len)
            .into_iter()
            .map(|(tx, b)| (tx.ip, b))
            .collect()
    }

    fn fix_csum(ip: IpMetadata, mut seg: Vec<u8>) -> Vec<u8> {
        seg[16..18].fill(0);
        let full = wire::checksum(ip, &seg).unwrap();
        seg[16..18].copy_from_slice(&full.to_be_bytes());
        seg
    }

    fn build_cli_seg(seq: u32, ack: u32, flags: u8, wnd: u16, ts: Option<(u32, u32)>, payload: &[u8]) -> Vec<u8> {
        build_cli_opts_seg(seq, ack, flags, wnd, Options { timestamps: ts, ..Default::default() }, payload)
    }

    fn build_cli_opts_seg(seq: u32, ack: u32, flags: u8, wnd: u16, options: Options, payload: &[u8]) -> Vec<u8> {
        let hdr = test_support::seg_hdr(CLIENT_PORT, SERVER_PORT, seq, ack, flags, wnd);
        let mut opts = [0u8; 40];
        let opt_len = wire::write_options(&options, &mut opts);
        let mut out = vec![0u8; 20 + opt_len + payload.len()];
        let n = wire::encode(c2s_ip(), hdr, &opts[..opt_len], payload, &mut out).unwrap();
        out.truncate(n);
        out
    }

    fn finalize_partial_csum(hdr: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut seg = Vec::with_capacity(hdr.len() + payload.len());
        seg.extend_from_slice(hdr);
        seg.extend_from_slice(payload);
        let seed = u16::from_be_bytes([seg[16], seg[17]]);
        seg[16..18].fill(0);
        let mut sum = u32::from(u32::from(SERVER_IP) >> 16)
            + u32::from(u32::from(SERVER_IP) & 0xffff)
            + u32::from(u32::from(CLIENT_IP) >> 16)
            + u32::from(u32::from(CLIENT_IP) & 0xffff)
            + 6u32
            + seg.len() as u32;
        sum = (sum & 0xffff) + (sum >> 16);
        assert_eq!(seed, ((sum & 0xffff) + (sum >> 16)) as u16);
        let full = wire::checksum(s2c_ip(), &seg).unwrap();
        seg[16..18].copy_from_slice(&full.to_be_bytes());
        seg
    }

    fn make_mbuf(wire_bytes: &[u8], truesize: usize) -> crate::RxFrame {
        let mut v = Vec::with_capacity(truesize.max(wire_bytes.len()));
        v.extend_from_slice(wire_bytes);
        crate::RxFrame::from_vec(v)
    }

    fn gso_limits(mss: u16, segs: usize) -> crate::TransmitGroupLimits {
        crate::TransmitGroupLimits {
            max_bytes: usize::from(mss) * segs,
            max_segments: segs,
            allow_psh: true,
            allow_cwr: true,
            allow_options: true,
        }
    }

    struct Fx {
        cli: Endpoint,
        srv: Endpoint,
        cid: ConnectionId,
        sid: ConnectionId,
        slot: u32,
        key: FastPathDemuxKey,
        t: Instant,
        c_seq: u32,
        c_ack: u32,
        c_ts: u32,
        peer_wnd: u16,
        ts: bool,
    }

    impl Fx {
        fn new(cli_cfg: EndpointConfig, srv_cfg: EndpointConfig) -> Self {
            let ts = cli_cfg.connection.timestamps && srv_cfg.connection.timestamps;
            let offload = srv_cfg.connection.tcp_checksum_offload;
            let ca = SocketAddr::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT);
            let sa = SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT);
            let mut cli = Endpoint::for_local_address(cli_cfg, [1; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
            let mut srv = Endpoint::for_local_address(srv_cfg, [2; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
            let listener = srv.listen(sa, 8).unwrap();
            let cid = cli.connect(1_000, ca, sa).unwrap();
            for (ip, seg) in drain_tx(&mut cli, 1_000) {
                srv.input(1_050, ip, &seg).unwrap();
            }
            for (ip, seg) in drain_tx(&mut srv, 1_050) {
                let seg = if offload { fix_csum(ip, seg) } else { seg };
                cli.input(1_100, ip, &seg).unwrap();
            }
            for (ip, seg) in drain_tx(&mut cli, 1_100) {
                srv.input(1_150, ip, &seg).unwrap();
            }
            let sid = srv.accept(listener).unwrap();
            assert_eq!(srv.state(sid).unwrap(), State::Established);
            let slot = sid.index() as u32;
            let conn = &srv.slots[sid.index()].as_ref().unwrap().connection;
            let (_, snd_nxt, rcv_nxt, ts_r, _, _) = conn.batch_test_snapshot(1_150);
            Self {
                cli,
                srv,
                cid,
                sid,
                slot,
                key: server_key(),
                t: 1_150,
                c_seq: rcv_nxt,
                c_ack: snd_nxt,
                c_ts: ts_r.wrapping_add(1),
                peer_wnd: 4096,
                ts,
            }
        }

        fn armed(timestamps: bool, offload: bool) -> Self {
            let mut fx = Self::new(fp_cfg(timestamps, false), fp_cfg(timestamps, offload));
            fx.arm(1, 1480);
            fx
        }

        fn cubic(hystart: bool, cap: usize) -> Self {
            let mut cc = fp_cfg(true, false);
            cc.connection.receive_capacity = cap;
            cc.connection.send_capacity = cap;
            cc.max_buffer_bytes = (cap * 8).max(cc.max_buffer_bytes);
            let mut fx = Self::new(cc, cubic_cfg(true, hystart, cap));
            fx.arm(1, 1480);
            fx
        }

        fn arm(&mut self, neigh: u16, mtu_payload: u16) {
            self.srv.fast_path_set_egress(self.sid, neigh, mtu_payload);
            let h = self.hot();
            assert!(h.fast_ok());
            self.c_seq = h.rcv_nxt;
            self.c_ack = h.snd_nxt;
            self.peer_wnd = h.peer_wnd_wire;
            if self.ts {
                self.c_ts = h.ts_recent.wrapping_add(1);
            }
        }

        fn hot(&self) -> HotFastPathConn {
            *self.srv.fast_path_slot_hot(self.slot).unwrap()
        }

        fn conn(&self) -> &crate::connection::Connection {
            &self.srv.slots[self.sid.index()].as_ref().unwrap().connection
        }

        fn ts_opt(&mut self) -> Option<(u32, u32)> {
            if !self.ts {
                return None;
            }
            let v = self.c_ts;
            self.c_ts = v.wrapping_add(1);
            Some((v, 0))
        }

        fn rx_data(&mut self, payload: &[u8]) -> FastPathPipeRxOutcome {
            let ts = self.ts_opt();
            let pkt = build_cli_seg(self.c_seq, self.c_ack, ACK | PSH, self.peer_wnd, ts, payload);
            let out = self.srv.fast_path_rx_accept_pipelined(self.slot, self.t as u32, self.key, &pkt);
            if matches!(out, FastPathPipeRxOutcome::FastData { .. }) {
                self.c_seq = self.c_seq.wrapping_add(payload.len() as u32);
            }
            out
        }

        fn rx_ack(&mut self, ack: u32) -> FastPathPipeRxOutcome {
            let ts = self.ts_opt();
            let pkt = build_cli_seg(self.c_seq, ack, ACK, self.peer_wnd, ts, &[]);
            let out = self.srv.fast_path_rx_accept_pipelined(self.slot, self.t as u32, self.key, &pkt);
            if matches!(out, FastPathPipeRxOutcome::FastPureAck { .. }) {
                self.c_ack = ack;
            }
            out
        }

        fn tx(&mut self, len: u16) -> (u32, u32, u16) {
            let mut hdr = [0u8; 32];
            match self.srv.fast_path_tx_reply_pipelined(
                self.slot,
                self.t as u32,
                (self.t / 1000) as u32,
                len,
                0,
                0,
                &mut hdr,
            ) {
                FastPathPipeTxOutcome::Fast { seq_start, seq_end, in_flight_segs, .. } => {
                    (seq_start, seq_end, in_flight_segs)
                }
                other => panic!("expected Fast TX len={len}, got {other:?}"),
            }
        }

        fn tx_multi(&mut self, len: u32, mss: u16, psh: bool, gso: bool, unsent: u32) -> (u32, u32, u16) {
            let mut hdr = [0u8; 32];
            let prep = self.srv.fast_path_tx_multi_prepare_pipelined(
                self.slot, self.t, self.t as u32, (self.t / 1000) as u32,
                len, mss, psh, gso, unsent, 0, 0, &mut hdr,
            ).unwrap();
            match self.srv.fast_path_tx_multi_commit_pipelined(prep) {
                FastPathPipeTxOutcome::Fast { seq_start, seq_end, in_flight_segs, .. } => {
                    (seq_start, seq_end, in_flight_segs)
                }
                other => panic!("expected Fast multi TX len={len}, got {other:?}"),
            }
        }

        fn grow_cwnd_to(&mut self, target_cwnd: u32) {
            let mut hdr = [0u8; 32];
            for _ in 0..64 {
                let lim = self.srv.fast_path_tx_limits(self.slot, self.t).unwrap();
                if lim.cwnd >= target_cwnd {
                    return;
                }
                let mss = u32::from(lim.mss);
                let max_ip = u32::from(u16::MAX) - 20 - if self.ts { 32 } else { 20 };
                let max_gso = (max_ip / mss) * mss;
                let mut rem = lim.cwnd.min(lim.snd_wnd).min(lim.send_capacity);
                let mut ranges = Vec::new();
                while rem >= mss {
                    let len = if rem >= mss * 2 { rem.min(max_gso) } else { mss };
                    let prep = self.srv.fast_path_tx_multi_prepare_pipelined(
                        self.slot, self.t, self.t as u32, (self.t / 1000) as u32,
                        len, lim.mss, rem == len, len > mss, rem.saturating_sub(len).max(mss),
                        0, 0, &mut hdr,
                    ).unwrap();
                    let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } =
                        self.srv.fast_path_tx_multi_commit_pipelined(prep)
                    else { panic!("expected fast tx") };
                    ranges.push((seq_start, seq_end));
                    rem -= len;
                }
                self.t += 100;
                for (s, e) in ranges {
                    let mut pos = s;
                    while pos != e {
                        pos = pos.wrapping_add(e.wrapping_sub(pos).min(mss));
                        assert!(matches!(self.rx_ack(pos), FastPathPipeRxOutcome::FastPureAck { .. }));
                    }
                }
            }
            panic!("failed to ramp cwnd to {target_cwnd}");
        }

        fn send_sack_dupacks(&mut self, ack: u32, block: (u32, u32), count: u32, step_us: u64) {
            for _ in 0..count {
                let ts = self.ts_opt();
                let seg = build_cli_opts_seg(
                    self.c_seq, ack, ACK, self.peer_wnd,
                    Options { timestamps: ts, sack_blocks: [Some(block), None, None, None], ..Default::default() },
                    &[],
                );
                self.srv.input(self.t, c2s_ip(), &seg).unwrap();
                self.t += step_us;
            }
        }
    }

    fn establish_two_on_shared(s_cfg: EndpointConfig, c_cfg: EndpointConfig)
        -> (Endpoint, Endpoint, ConnectionId, ConnectionId, ConnectionId, ConnectionId, Instant)
    {
        let mut srv = Endpoint::for_local_address(s_cfg, [0x51; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
        let mut cli = Endpoint::for_local_address(c_cfg, [0x52; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
        let l = srv.listen(SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT), 4).unwrap();
        let mut now = 1_000u64;
        let mut open = |cport: u16| {
            let cid = cli.connect(
                now,
                SocketAddr::new(IpAddr::V4(CLIENT_IP), cport),
                SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT),
            ).unwrap();
            let mut sid = None;
            for _ in 0..8 {
                for (ip, pkt) in drain_tx(&mut cli, now) { srv.input(now, ip, &pkt).unwrap(); }
                if sid.is_none() { sid = srv.accept(l).ok(); }
                now += 100;
                for (ip, seg) in drain_tx(&mut srv, now) {
                    let seg = fix_csum(ip, seg);
                    cli.input(now, ip, &seg).unwrap();
                }
                now += 100;
                if sid.is_some_and(|s| srv.state(s).unwrap() == State::Established)
                    && cli.state(cid).unwrap() == State::Established
                {
                    break;
                }
            }
            (cid, sid.unwrap())
        };
        let (cid_a, sid_a) = open(CLIENT_PORT);
        let (cid_b, sid_b) = open(CLIENT_PORT + 1);
        (cli, srv, cid_a, sid_a, cid_b, sid_b, now)
    }

    #[test]
    fn fast_path_without_timestamps_emits_20b_header() {
        let mut fx = Fx::armed(false, true);
        assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_TIMESTAMPS, 0);
        assert_eq!(fx.hot().mss, 1460);
        fx.t = 5_000;
        assert!(matches!(
            fx.rx_data(b"ping"),
            FastPathPipeRxOutcome::FastData { payload_offset: 20, payload_len: 4, .. }
        ));
        let mut hdr = [0xAAu8; 32];
        assert!(matches!(
            fx.srv.fast_path_tx_reply_pipelined(fx.slot, 5_005, 5, 5, 0, 0, &mut hdr),
            FastPathPipeTxOutcome::Fast { tcp_header_len: 20, neigh_id: 1, ipv4_dst_be, .. }
                if ipv4_dst_be == u32::from_ne_bytes(CLIENT_IP.octets())
        ));
        let wire_seg = finalize_partial_csum(&hdr[..20], b"pong!");
        let parsed = wire::parse(s2c_ip(), &wire_seg).unwrap();
        assert_eq!((parsed.options.timestamps, parsed.header.flags, parsed.payload), (None, ACK | PSH, &b"pong!"[..]));
    }

    #[test]
    fn wl1_wl2_sync_rejects_stale_window_update_on_slow_path() {
        let mut fx = Fx::armed(true, true);
        let hot0 = fx.hot();
        fx.t = 2_000;
        assert!(matches!(fx.rx_data(b"advance-seq-16by"), FastPathPipeRxOutcome::FastData { .. }));
        let sync = fx.srv.fast_path_invalidate_slot(fx.slot).unwrap();
        assert_eq!((sync.wl1, sync.wl2), (hot0.rcv_nxt.wrapping_add(16), hot0.snd_nxt));
        let orig_wnd = fx.conn().fast_path_test_snd_wnd();
        let stale = build_cli_seg(hot0.rcv_nxt, sync.snd_una, ACK, 1, Some((hot0.ts_recent.wrapping_add(1), 0)), &[]);
        fx.srv.input(2_100, c2s_ip(), &stale).unwrap();
        assert_eq!(fx.conn().fast_path_test_snd_wnd(), orig_wnd);
        let fresh = build_cli_seg(sync.rcv_nxt, sync.snd_una, ACK, 1234, Some((hot0.ts_recent.wrapping_add(2), 0)), &[]);
        fx.srv.input(2_200, c2s_ip(), &fresh).unwrap();
        let shift = if (hot0.hot_flags & FAST_PATH_FLAG_SCALING) != 0 {
            (hot0.hot_flags & FAST_PATH_PEER_SCALE_MASK) >> FAST_PATH_PEER_SCALE_SHIFT
        } else { 0 };
        assert_eq!(fx.conn().fast_path_test_snd_wnd(), 1234u32 << shift);
    }

    #[test]
    fn four_gib_sequence_wrap_preserves_64bit_counters() {
        let mut fx = Fx::armed(false, true);
        let idx = fx.slot as usize;
        let near = 0xFFFF_FFF0u32;
        {
            let h = &mut fx.srv.hot_fast_path[idx];
            h.rcv_nxt = near;
            h.snd_una = near;
            h.snd_nxt = near;
            let m = &mut fx.srv.fast_path_cold_meta[idx];
            m.enter_rcv_nxt = near;
            m.enter_snd_una = near;
        }
        fx.c_seq = near;
        fx.c_ack = near;
        fx.t = 3_000;
        assert!(matches!(fx.rx_data(&[b'R'; 32]), FastPathPipeRxOutcome::FastData { payload_len: 32, .. }));
        assert_eq!((fx.hot().rcv_nxt, fx.srv.fast_path_cold_meta[idx].rx_wrap_hi), (0x10, 1u64 << 32));
        fx.t = 3_005;
        let (_, end1, _) = fx.tx(40);
        assert_eq!(end1, 0x18);
        fx.t = 3_025;
        assert!(matches!(fx.rx_ack(end1), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 40, .. }));
        assert_eq!((fx.srv.fast_path_cold_meta[idx].tx_wrap_hi, fx.srv.acknowledged(fx.sid).unwrap()), (1u64 << 32, 40));
        fx.t = 3_030;
        assert!(matches!(fx.rx_data(&[b'Q'; 16]), FastPathPipeRxOutcome::FastData { payload_len: 16, .. }));
        fx.t = 3_035;
        let (_, end2, _) = fx.tx(24);
        fx.t = 3_050;
        assert!(matches!(fx.rx_ack(end2), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 24, .. }));
        let sync = fx.srv.fast_path_invalidate_slot(fx.slot).unwrap();
        assert_eq!((sync.rcv_nxt, sync.snd_una, fx.srv.acknowledged(fx.sid).unwrap()), (0x20, 0x30, 64));
        assert_eq!((fx.conn().fast_path_test_receive_next(), fx.conn().fast_path_test_received_counts()), (Seq(0x20), (48, 48)));
    }

    #[test]
    fn invalidate_fast_all_and_dscp_ttl_change_clear_egress() {
        let mut fx = Fx::armed(true, true);
        fx.srv.fast_path_invalidate_all();
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16);
        fx.arm(11, 1480);
        fx.srv.set_dscp(fx.sid, 46).unwrap();
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16);
        fx.arm(12, 1480);
        fx.srv.set_hop_limit(fx.sid, 32).unwrap();
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16);
    }

    #[test]
    fn adaptive_ack_quick_budget_runs_in_place_on_pipelined_fast_path() {
        let mut s_cfg = fp_cfg(true, true);
        s_cfg.connection.adaptive_ack = true;
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.arm(2, 1480);
        assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR, 0);
        let mut buf = [0u8; 64];
        let mut saw_quick = false;
        for round in 0..24u32 {
            assert_eq!(fx.cli.write(fx.cid, b"req").unwrap(), 3);
            fx.t += 100;
            let pkts = drain_tx(&mut fx.cli, fx.t);
            let out = fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkts[0].1);
            let FastPathPipeRxOutcome::FastData { need_immediate_ack, .. } = out else {
                panic!("round {round}: {out:?}");
            };
            if round == 0 {
                assert!(fx.conn().fast_path_test_ack_quick() > 0 && need_immediate_ack);
                saw_quick = true;
            }
            fx.t += 100;
            let mut hdr = [0u8; 32];
            let prep = fx.srv.fast_path_tx_reply_prepare_pipelined(
                fx.slot, fx.t as u32, (fx.t / 1000) as u32, 3, 0, 0, &mut hdr,
            ).unwrap();
            let mut seg = hdr[..usize::from(prep.tcp_header_len)].to_vec();
            seg.extend_from_slice(b"rsp");
            let seg = fix_csum(s2c_ip(), seg);
            let _ = fx.srv.fast_path_tx_reply_commit_pipelined(prep);
            fx.cli.input(fx.t, s2c_ip(), &seg).unwrap();
            assert_eq!(fx.cli.read(fx.cid, &mut buf).unwrap(), 3);
            if (fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0 {
                assert_eq!(fx.conn().fast_path_test_ack_quick(), 0);
                break;
            }
        }
        assert!(saw_quick && fx.hot().fast_ok() && (fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0);
    }

    #[test]
    fn min_rtt_sliding_window_ages_out_across_long_fast_path_run() {
        let mut s_cfg = fp_cfg(true, true);
        s_cfg.connection.rto_min_us = 1_000_000;
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.arm(1, 1480);
        fx.t = 1_000_000;
        assert!(matches!(fx.rx_data(b"a"), FastPathPipeRxOutcome::FastData { .. }));
        let (_, end, _) = fx.tx(1);
        fx.t += 20;
        assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { .. }));
        assert_eq!(fx.hot().min_rtt_us, 20);
        for _ in 0..900u32 {
            fx.t += 500_000;
            assert!(matches!(fx.rx_data(b"m"), FastPathPipeRxOutcome::FastData { .. }));
            let (_, end, _) = fx.tx(1);
            fx.t += 500;
            assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { .. }));
        }
        fx.srv.on_timeout(fx.t, 16).unwrap();
        fx.srv.fast_path_invalidate_slot(fx.slot).unwrap();
        assert_eq!(fx.srv.transport_info(fx.sid).unwrap().min_rtt_us, Some(500));
    }

    #[test]
    fn memory_pressure_invalidates_blocks_rearm_and_parks_live_flight_in_sync_pending() {
        let mut s_cfg = fp_cfg(true, true);
        s_cfg.max_buffer_bytes = 64 * 1024;
        s_cfg.buffer_pressure_bytes = Some(16 * 1024);
        s_cfg.buffer_low_bytes = Some(8 * 1024);
        let (mut cli, mut srv, _cid_a, sid_a, cid_b, sid_b, mut now) =
            establish_two_on_shared(s_cfg, fp_cfg(true, false));
        let slot_a = sid_a.index() as u32;
        let key_a = server_key();
        let drain_b = |cli: &mut Endpoint, srv: &mut Endpoint, now: &mut Instant, forbid_a: bool| {
            let mut rbuf = vec![0u8; 32 * 1024];
            for _ in 0..10 {
                for (ip, seg) in drain_tx(srv, *now) {
                    if forbid_a {
                        assert_ne!(wire::parse_unchecked(ip, &seg).unwrap().header.destination_port, CLIENT_PORT);
                    }
                    cli.input(*now, ip, &fix_csum(ip, seg)).unwrap();
                }
                let _ = cli.read(cid_b, &mut rbuf);
                *now += 100;
                for (ip, pkt) in drain_tx(cli, *now) { srv.input(*now, ip, &pkt).unwrap(); }
                if !srv.memory_pressure() { break; }
            }
            assert!(!srv.memory_pressure());
        };

        // 1. Idle pressure eviction + blocked re-arm + recovery re-arm.
        srv.fast_path_set_egress(sid_a, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot_a).unwrap().fast_ok());
        assert_eq!(srv.write(sid_b, &vec![0x5a; 24 * 1024]).unwrap(), 24 * 1024);
        assert!(srv.memory_pressure() && !srv.fast_path_slot_hot(slot_a).unwrap().fast_ok());
        srv.fast_path_set_egress(sid_a, 1, 1480);
        assert!(!srv.fast_path_slot_hot(slot_a).unwrap().fast_ok());
        now += 100;
        drain_b(&mut cli, &mut srv, &mut now, false);
        srv.fast_path_set_egress(sid_a, 1, 1480);
        let hot0 = *srv.fast_path_slot_hot(slot_a).unwrap();
        assert!(hot0.fast_ok());

        // 2. Live-flight parking in sync_pending without rewinding cold snd_nxt.
        let (mut c_seq, mut c_ack, mut c_ts, mut hdr) = (hot0.rcv_nxt, hot0.snd_nxt, hot0.ts_recent.wrapping_add(1), [0u8; 32]);
        now += 100;
        let req1 = build_cli_seg(c_seq, c_ack, ACK | PSH, hot0.peer_wnd_wire, Some((c_ts, 0)), b"req1");
        assert!(matches!(srv.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &req1), FastPathPipeRxOutcome::FastData { .. }));
        c_seq = c_seq.wrapping_add(4); c_ts = c_ts.wrapping_add(1);
        let FastPathPipeTxOutcome::Fast { seq_end: r1_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot_a, now as u32, (now / 1000) as u32, 32, 0, 0, &mut hdr)
        else { panic!() };
        c_ack = r1_end;
        now += 50;
        let req2 = build_cli_seg(c_seq, c_ack, ACK | PSH, hot0.peer_wnd_wire, Some((c_ts, 0)), b"req2");
        assert!(matches!(srv.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &req2), FastPathPipeRxOutcome::FastData { acked_bytes: 32, .. }));
        c_seq = c_seq.wrapping_add(4); c_ts = c_ts.wrapping_add(1);
        let (reply2, t_tx2) = ([0x42u8; 64], now);
        let FastPathPipeTxOutcome::Fast { seq_start: r2_start, seq_end: r2_end, .. } =
            srv.fast_path_tx_reply_pipelined(slot_a, t_tx2 as u32, (t_tx2 / 1000) as u32, 64, 0, 0, &mut hdr)
        else { panic!() };
        for k in 0..2u32 {
            now += 10;
            let req = build_cli_seg(c_seq, c_ack, ACK | PSH, hot0.peer_wnd_wire, Some((c_ts.wrapping_add(k), 0)), b"pipe");
            assert!(matches!(srv.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &req), FastPathPipeRxOutcome::FastData { .. }));
            c_seq = c_seq.wrapping_add(4);
        }
        assert_eq!(srv.write(sid_b, &vec![0x5a; 24 * 1024]).unwrap(), 24 * 1024);
        assert!(srv.memory_pressure());
        let hp = *srv.fast_path_slot_hot(slot_a).unwrap();
        assert!(!hp.fast_ok() && hp.has_flight() && srv.fast_path_cold_meta[slot_a as usize].sync_pending);
        assert_eq!((srv.fast_path_sync_pending, srv.acknowledged(sid_a).unwrap()), (1, 32));
        assert!(!srv.fast_path_promote_timeout(slot_a, now + 50_000));
        let mut unread = vec![Some(crate::RxFrame::copy_from_slice(b"pipe"))];
        assert_eq!(srv.fast_path_inject_unread_rx_batch(slot_a, &mut unread, now), 0);
        assert!(unread[0].is_some());
        assert_eq!(srv.fast_path_invalidate_slot(slot_a), None);
        assert_eq!((srv.fast_path_egress_armed, srv.fast_path_sync_pending, srv.acknowledged(sid_a).unwrap()), (0, 1, 32));
        now += 50_000;
        srv.on_timeout(now, 16).unwrap();
        drain_b(&mut cli, &mut srv, &mut now, true);
        let slice = [FastPathFlightSlice { seq_start: r2_start, seq_end: r2_end, payload: &reply2, tx_instant: t_tx2, seg_mss: 0 }];
        assert!(srv.fast_path_inject_flights(slot_a, &slice));
        assert_eq!(srv.fast_path_sync_pending, 0);
        let (_, _, slen, _, _, una, nxt, rcv, _) = srv.slots[sid_a.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!((slen, una, nxt, rcv), (64, Seq(r2_start), Seq(r2_end), Seq(c_seq)));
        let tx_a = drain_tx(&mut srv, now);
        assert!(!tx_a.is_empty());
        for (ip, seg) in tx_a {
            let p = wire::parse_unchecked(ip, &seg).unwrap();
            if p.header.destination_port == CLIENT_PORT {
                assert_eq!((p.header.sequence, p.header.acknowledgment), (r2_end, c_seq));
            }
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
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, true));
        assert!(fx.srv.fast_path_candidate_quick(fx.sid));
        fx.arm(1, 1480);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid));
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        assert!(fx.srv.fast_path_candidate_quick(fx.sid));
        assert_eq!(fx.srv.write(fx.sid, b"mid-flight").unwrap(), 10);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid));
        fx.t += 5_000;
        assert_eq!(drain_tx(&mut fx.srv, fx.t).len(), 1);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid));
        let (_, snd_nxt, rcv_nxt, ts_r, _, _) = fx.conn().batch_test_snapshot(fx.t + 20);
        let ack = build_cli_seg(rcv_nxt, snd_nxt, ACK, 32_768, Some((ts_r.wrapping_add(1), 0)), &[]);
        fx.srv.input(fx.t + 20, c2s_ip(), &ack).unwrap();
        assert!(fx.srv.fast_path_candidate_quick(fx.sid));
        let req = build_cli_seg(rcv_nxt, snd_nxt, ACK | PSH, 32_768, Some((ts_r.wrapping_add(2), 0)), b"pending-rx");
        fx.srv.input(fx.t + 30, c2s_ip(), &req).unwrap();
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid));
        assert_eq!(fx.srv.read(fx.sid, &mut [0u8; 32]).unwrap(), 10);
        assert!(fx.srv.fast_path_candidate_quick(fx.sid));
    }

    #[test]
    fn hystart_multi_round_css_entry_and_both_exits() {
        let mut fx = Fx::cubic(true, 524_288);
        let mss = fx.hot().mss;
        assert_eq!(mss, 1448);
        fx.t += 20_000;
        // 0: baseline 2ms, 1: 8ms -> CSS, 2: 9ms CSS, 3: 3ms -> back to SS,
        // 4: 3ms SS, 5: 9ms -> re-enter CSS, 6..=9: 5 CSS rounds -> CA, 10: CA.
        let rtts = [2_000u64, 8_000, 9_000, 3_000, 3_000, 9_000, 9_000, 9_000, 9_000, 9_000, 9_000];
        let (mut css1, mut css_to_ss, mut css2, mut ca) = (None, None, None, None);
        for (round, &rtt_us) in rtts.iter().enumerate() {
            let cwnd = fx.conn().fast_path_test_pipe_state().0;
            let segs = (cwnd as usize / usize::from(mss)).clamp(8, 32);
            let tx_t = fx.t;
            let ends: Vec<u32> = (0..segs).map(|s| {
                let (_, end, infl) = fx.tx(mss);
                assert_eq!(infl as usize, s + 1);
                end
            }).collect();
            for (s, &end) in ends.iter().enumerate() {
                fx.t = tx_t + rtt_us + (s as u64) * 5;
                assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { .. }));
                let hs = fx.conn().fast_path_test_hystart_full();
                if css1.is_none() && hs.is_some_and(|h| h.5.is_some()) { css1 = Some(round); }
                if css1.is_some() && css_to_ss.is_none() && hs.is_some_and(|h| h.5.is_none()) { css_to_ss = Some(round); }
                if css_to_ss.is_some() && css2.is_none() && hs.is_some_and(|h| h.5.is_some()) { css2 = Some(round); }
            }
            assert!(fx.hot().fast_ok());
            if ca.is_none() && fx.conn().fast_path_test_hystart_full().is_none() { ca = Some(round); }
            fx.t = tx_t + rtt_us + (segs as u64) * 5 + 1_000;
        }
        assert_eq!((css1, css_to_ss, css2, ca), (Some(1), Some(3), Some(5), Some(9)));
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        assert!(fx.conn().fast_path_test_rtt_state().0.is_some());
    }

    #[test]
    fn rtt_rto_staggered_tx_timestamps_partial_coalesced_and_causal_gate() {
        // Part A: single-flight varied RTTs preserve exact 1 us min_rtt.
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        for (i, &rtt) in [13u64, 147, 5_200, 38, 890, 12].iter().enumerate() {
            fx.t += 50 + (i as u64) * 17;
            let (_, end, _) = fx.tx(64);
            fx.t += rtt;
            assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 64, in_flight_segs: 0, .. }));
            fx.t += 100;
        }
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        assert_eq!(fx.conn().fast_path_test_rtt_state().4, Some(12));

        // Part B: staggered flights, partial ACK (no RTT), coalesced ACK (F1 TX time, not F3),
        // causal-round gate suppression on F2, and post-gate F4 35 us sample.
        let mut fx = Fx::cubic(true, 262_144);
        let base_t = fx.t + 10_000;
        let mut ends = [0u32; 4];
        for (i, &off) in [0u64, 50, 120, 400].iter().enumerate() {
            fx.t = base_t + off;
            let (_, end, infl) = fx.tx(64);
            assert_eq!(infl as usize, i + 1);
            ends[i] = end;
        }
        let srtt0 = fx.conn().fast_path_test_rtt_state().0;
        fx.t = base_t + 450;
        assert!(matches!(fx.rx_ack(ends[0].wrapping_sub(32)), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 32, in_flight_segs: 4, .. }));
        assert_eq!(fx.conn().fast_path_test_rtt_state().0, srtt0);
        fx.t = base_t + 500;
        assert!(matches!(fx.rx_ack(ends[1]), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 96, in_flight_segs: 2, .. }));
        let srtt1 = fx.conn().fast_path_test_rtt_state().0.unwrap();
        assert!(srtt1 > 100 && srtt1 <= 450);
        fx.t = base_t + 600;
        assert!(matches!(fx.rx_ack(ends[2]), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 64, in_flight_segs: 1, .. }));
        assert_eq!(fx.conn().fast_path_test_rtt_state().0, Some(srtt1));
        fx.t = base_t + 700;
        let (_, f4_end, infl) = fx.tx(64);
        assert_eq!(infl, 2);
        fx.t = base_t + 735;
        assert!(matches!(fx.rx_ack(f4_end), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 128, in_flight_segs: 0, .. }));
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        assert_eq!(fx.conn().fast_path_test_rtt_state().4, Some(35));
    }

    #[test]
    fn pipelined_1024_in_flight_fallback_reasons_handoff_and_recovery_rearm() {
        let mut fx = Fx::cubic(true, 524_288);
        fx.t += 20_000;
        fx.grow_cwnd_to(1024 * 64);
        let mut hdr = [0u8; 32];
        let mut ends = Vec::with_capacity(1024);
        let (mut unread_ts, mut unread_segs) = (0u32, 0u16);
        for i in 0..1024usize {
            let out = fx.rx_data(&[0x22u8; 64]);
            let FastPathPipeRxOutcome::FastData { payload_len: 64, acked_bytes: 0, in_flight_segs, need_immediate_ack, .. } = out else {
                panic!("rx #{i}: {out:?}");
            };
            assert_eq!(in_flight_segs as usize, i);
            if i < 4 {
                unread_ts += 256;
                unread_segs += 1;
                if need_immediate_ack {
                    assert!(matches!(
                        fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, unread_ts, unread_segs, &mut hdr),
                        FastPathPipeTxOutcome::Fast { tcp_header_len: 32, .. }
                    ));
                }
            } else if i == 4 {
                unread_ts = 0;
                unread_segs = 0;
            }
            let FastPathPipeTxOutcome::Fast { seq_end, in_flight_segs, .. } = fx.srv.fast_path_tx_reply_pipelined(
                fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, unread_ts, unread_segs, &mut hdr,
            ) else { panic!("tx #{i}") };
            assert_eq!(in_flight_segs as usize, i + 1);
            ends.push(seq_end);
            fx.t += 2;
        }
        assert_eq!(
            fx.srv.fast_path_tx_reply_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut hdr),
            FastPathPipeTxOutcome::SlowPath(FastPathTxFallbackReason::FlightQueueFull)
        );
        fx.t += 100;
        assert!(matches!(fx.rx_ack(ends[991]), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 63_488, in_flight_segs: 32, .. }));

        // Verify all 6 structured RX fallback reasons on live 32-flight conn.
        let checks = [
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK, fx.peer_wnd, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::DuplicateAck),
            (build_cli_seg(fx.c_seq.wrapping_add(64), fx.c_ack, ACK | PSH, fx.peer_wnd, Some((fx.c_ts, 0)), &[0x22; 64]), FastPathRxFallbackReason::SeqOutOfOrder),
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK, fx.peer_wnd, Some((fx.c_ts.wrapping_sub(50), 0)), &[]), FastPathRxFallbackReason::PawsFailed),
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK | FIN, fx.peer_wnd, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::HeaderFlagsOrOptions),
            (build_cli_seg(fx.c_seq, ends[1023].wrapping_add(1), ACK, fx.peer_wnd, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::AckOutOfRange),
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK, 0, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::PeerWindowSmall),
        ];
        for (pkt, reason) in checks {
            assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkt), FastPathPipeRxOutcome::SlowPath(reason));
        }

        // Queue 4 unread fast-RX frames and hand off 32 flights + 4 unread RX frames.
        let mut unread: Vec<Option<crate::RxFrame>> = (0..4usize).map(|u| {
            let body = [0xa0u8 + u as u8; 64];
            assert!(matches!(fx.rx_data(&body), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            let mut f = make_mbuf(&body, 256);
            f.truncate(64);
            Some(f)
        }).collect();
        let payloads: Vec<[u8; 64]> = (992..1024usize).map(|k| [k as u8; 64]).collect();
        let tx_insts: Vec<Instant> = fx.srv.fast_path_cold_meta[fx.slot as usize].pipe_flights.iter().map(|m| m.tx_instant).collect();
        assert_eq!(tx_insts.len(), 32);
        let slices: Vec<FastPathFlightSlice<'_>> = (0..32).map(|k| FastPathFlightSlice {
            seq_start: ends[992 + k].wrapping_sub(64),
            seq_end: ends[992 + k],
            payload: &payloads[k],
            tx_instant: tx_insts[k],
            seg_mss: 0,
        }).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        assert!(!fx.hot().fast_ok() && !fx.hot().has_flight());
        assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, fx.t), 4);
        assert!(unread.iter().all(Option::is_none));
        assert_eq!((fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (32 * 64, 32));
        let mut got = [0u8; 256];
        assert_eq!(fx.srv.read(fx.sid, &mut got).unwrap(), 256);
        for u in 0..4usize {
            assert_eq!(&got[u * 64..(u + 1) * 64], &[0xa0u8 + u as u8; 64]);
        }

        // 3 dup-ACKs SACKing 993..1024 retransmit flight #992; recovery drain re-arms cleanly.
        fx.t += 500;
        fx.send_sack_dupacks(fx.c_ack, (ends[992], ends[1023]), 3, 50);
        let retx = drain_tx(&mut fx.srv, fx.t + 50);
        let p = retx.iter().filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok()).find(|p| !p.payload.is_empty()).unwrap();
        assert_eq!(p.payload, &[992u16 as u8; 64]);
        fx.t += 500;
        let fin_ack = build_cli_seg(fx.c_seq, ends[1023], ACK, fx.peer_wnd, Some((fx.c_ts.wrapping_add(10), 0)), &[]);
        fx.srv.input(fx.t, c2s_ip(), &fin_ack).unwrap();
        assert!(fx.hot().fast_ok() && !fx.srv.has_pending_output());
        assert!(drain_tx(&mut fx.srv, fx.t + 10).is_empty() && fx.hot().fast_ok());

        // retire_empty_output re-arms FAST_PATH_OK when cached egress is valid.
        assert!(fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).is_some());
        fx.srv.output.push(fx.slot as usize);
        assert!(drain_tx(&mut fx.srv, fx.t + 20).is_empty() && !fx.srv.has_pending_output() && fx.hot().fast_ok());
    }

    #[test]
    fn p0_atomic_fast_flight_handoff_failure_and_retry_1_flight() {
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        assert!(matches!(fx.rx_data(b"req1"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
        let (_, end1, _) = fx.tx(8);
        fx.t += 45;
        assert!(matches!(fx.rx_ack(end1), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 8, in_flight_segs: 0, .. }));
        fx.t += 120;
        let t_tx = fx.t;
        let reply = [0x5au8; 64];
        let (seq_start, seq_end, infl) = fx.tx(64);
        assert_eq!(infl, 1);
        let slice = [FastPathFlightSlice { seq_start, seq_end, payload: &reply, tx_instant: t_tx, seg_mss: 0 }];

        let base = fx.srv.buffer_bytes();
        let tight = crate::BufferMemory { low: base + 512, pressure: base + 1_024, high: base + 2_048 };
        let shared = crate::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        fx.srv.share_buffer_memory(&shared, 0).unwrap();
        let pre = fx.conn().fast_path_test_pipe_state();
        let pre_buf = fx.srv.buffer_bytes();
        assert!(!fx.srv.fast_path_inject_flights(fx.slot, &slice));
        assert!(!fx.srv.fast_path_retire_evicted_slot(fx.slot, &reply));
        let h = fx.hot();
        assert!(!h.fast_ok() && h.has_flight() && h.snd_una == seq_start && h.snd_nxt == seq_end);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid) && !fx.srv.fast_path_promote_timeout(fx.slot, t_tx + 500_000));
        assert_eq!(
            fx.srv.fast_path_tx_reply_pipelined(fx.slot, (t_tx + 10) as u32, ((t_tx + 10) / 1000) as u32, 64, 0, 0, &mut [0; 32]),
            FastPathPipeTxOutcome::SlowPath(FastPathTxFallbackReason::SlotNotFast)
        );
        let after = fx.conn().fast_path_test_pipe_state();
        assert_eq!((after.2, after.3, after.5, after.7, fx.srv.buffer_bytes()), (0, 0, pre.5, pre.7, pre_buf));

        fx.srv.leave_buffer_memory();
        assert!(!crate::allocation_tests::fail_after(0, || fx.srv.fast_path_inject_flights(fx.slot, &slice)));
        assert!(fx.hot().has_flight() && fx.conn().fast_path_test_pipe_state().2 == 0);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slice));
        assert!(!fx.hot().fast_ok() && !fx.hot().has_flight());
        let st = fx.conn().fast_path_test_pipe_state();
        assert_eq!((st.2, st.3, st.4, st.5, st.6, st.7), (64, 1, Some(45), Seq(seq_start), Seq(seq_end), Seq(fx.c_seq)));
        let rto = fx.conn().fast_path_test_rtt_state().2;
        assert_eq!(fx.conn().fast_path_test_flight_timers(), (Some(t_tx + rto), Some((Seq(seq_end), t_tx))));
        fx.srv.on_timeout(t_tx + rto, 16).unwrap();
        let retx = drain_tx(&mut fx.srv, t_tx + rto);
        let p = retx.iter().filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok()).find(|p| !p.payload.is_empty()).unwrap();
        assert_eq!((p.header.sequence, p.payload), (seq_start, &reply[..]));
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
        let mut fx = Fx::cubic(true, 524_288);
        let mss = usize::from(fx.hot().mss);
        fx.t += 20_000;
        fx.grow_cwnd_to(1024 * 64);

        let first_tx = fx.t;
        let (mut payloads, mut starts, mut ends, mut instants) = (Vec::with_capacity(1024), Vec::with_capacity(1024), Vec::with_capacity(1024), Vec::with_capacity(1024));
        for i in 0..1024usize {
            fx.t = first_tx + (i as u64) * 3;
            let (s, e, infl) = fx.tx(64);
            assert_eq!(infl as usize, i + 1);
            let mut body = [((i * 7 + 3) & 0xff) as u8; 64];
            body[0] = (i & 0xff) as u8;
            body[1] = (i >> 8) as u8;
            payloads.push(body);
            starts.push(s);
            ends.push(e);
            instants.push(fx.t);
        }
        let slices: Vec<FastPathFlightSlice<'_>> = (0..1024).map(|i| FastPathFlightSlice {
            seq_start: starts[i], seq_end: ends[i], payload: &payloads[i], tx_instant: instants[i], seg_mss: 0,
        }).collect();

        let base = fx.srv.buffer_bytes();
        let tight = crate::BufferMemory { low: base + 4_096, pressure: base + 8_192, high: base + 16_384 };
        let shared = crate::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        fx.srv.share_buffer_memory(&shared, 0).unwrap();
        assert!(!fx.srv.fast_path_inject_flights(fx.slot, &slices));
        assert!(!fx.hot().fast_ok() && fx.hot().has_flight() && fx.hot().flight_bytes() == 1024 * 64);
        assert_eq!((fx.srv.buffer_bytes(), fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (base, 0, 0));
        let mut pending_rx = [Some(crate::RxFrame::from_vec(vec![0x99u8; 32]))];
        assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut pending_rx, first_tx + 4_000), 0);
        assert!(pending_rx[0].is_some());

        fx.srv.leave_buffer_memory();
        let mut inject = || assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        #[cfg(debug_assertions)]
        let work = crate::rack::verify_work::measure(&mut inject);
        #[cfg(not(debug_assertions))]
        inject();
        let st = fx.conn().fast_path_test_pipe_state();
        assert_eq!((st.2, st.3, st.5, st.6), (1024 * 64, 1024, Seq(starts[0]), Seq(ends[1023])));
        let rto = fx.conn().fast_path_test_rtt_state().2;
        assert_eq!(fx.conn().fast_path_test_flight_timers(), (Some(first_tx + rto), Some((Seq(ends[0]), instants[0]))));

        #[cfg(debug_assertions)]
        if steady {
            use crate::rack::verify_work::measure;
            let mut flight: Vec<_> = slices.iter().map(|f| (Seq(f.seq_start), Seq(f.seq_end), f.tx_instant)).collect();
            let mut next = st.6;
            fx.t = instants[1023] + 10;
            fx.srv.enable_output_reservations_with_capacity(1).unwrap();
            let tx = measure(|| {
                for i in 0..16u8 {
                    let payload = vec![0xa0 + i; mss];
                    fx.srv.advance_clock(fx.t).unwrap();
                    assert_eq!(fx.srv.write(fx.sid, &payload).unwrap(), mss);
                    let outcome = fx.srv.offer_fresh_transmit(fx.t, fx.sid, &mut [0u8; 128], 0, true, |frame| {
                        let ip = frame.packet().ip;
                        frame.with_tx_packet(0, |parts| {
                            let mut bytes = parts.header.to_vec();
                            for part in parts.payload { bytes.extend_from_slice(part.bytes()); }
                            let p = wire::parse_unchecked(ip, &bytes).unwrap();
                            assert_eq!((p.header.sequence, p.payload), (next.0, payload.as_slice()));
                        }).unwrap();
                        Some(test_support::receipt_for(20, frame.packet().len, true))
                    }).unwrap();
                    assert!(matches!(outcome, crate::FreshPoll::Submitted { .. }));
                    let end = next.wrapping_add(mss as u32);
                    flight.push((next, end, fx.t));
                    next = end;
                    fx.t += 3;
                }
            });
            let mut first = 0;
            let ack = measure(|| {
                for offset in [64, 3 * 64, 7 * 64, 17 * 64, 31 * 64 + 19, 32 * 64, 64 * 64] {
                    let edge = st.5.wrapping_add(offset);
                    fx.t += 50;
                    let ts = fx.ts_opt();
                    let pkt = build_cli_seg(fx.c_seq, edge.0, ACK, fx.peer_wnd, ts, &[]);
                    fx.srv.input(fx.t, c2s_ip(), &pkt).unwrap();
                    first = (offset / 64) as usize;
                    let c = fx.conn();
                    let ps = c.fast_path_test_pipe_state();
                    assert_eq!((ps.5, ps.6, ps.2, ps.3), (edge, next, next.distance_from(edge) as usize, flight.len() - first));
                    assert_eq!(c.fast_path_test_flight_timers().1, Some((flight[first].1, flight[first].2)));
                }
            });
            let mut expected = payloads[first..].concat();
            for i in 0..16u8 { expected.extend(core::iter::repeat_n(0xa0 + i, mss)); }
            let audit = measure(|| fx.conn().audit_test_flight(&fx.srv.tx_pool, &flight[first..], &expected));
            assert_eq!(((work.calls, work.intervals), tx.submitted, (tx.calls, tx.intervals), ack.trim), ((1, slices.len()), 16, (0, 0), 7));
            assert!(ack.detect > 0 && (ack.calls, ack.intervals) == (1, 1009) && (audit.calls, audit.intervals) == (1, flight.len() - first));
            return;
        }

        fx.t = instants[1023] + 500;
        fx.send_sack_dupacks(starts[0], (starts[1], ends[1023]), 3, 50);
        let retx = drain_tx(&mut fx.srv, fx.t + 50);
        let p = retx.iter().filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok()).find(|p| !p.payload.is_empty()).unwrap();
        assert_eq!((p.header.sequence, p.payload), (starts[0], &payloads[0][..]));
        #[cfg(debug_assertions)]
        assert_eq!((work.last_width, work.calls, work.intervals), (slices.len(), 1, slices.len()));
    }

    #[test]
    fn pipelined_drs_grow_window_in_place_stays_fast() {
        let mut s_cfg = fp_cfg(true, false);
        s_cfg.connection.receive_capacity = 65_536;
        s_cfg.connection.receive_capacity_max = 32 << 20;
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.srv.fast_path_set_rx_frame_truesize(2560);
        fx.t += 10_000;
        let req = [0x42u8; 1448];
        // One cold warmup exchange so rcv_rtt_time and rcv_scaling start active.
        let pkt = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, 32_768, Some((fx.c_ts, 0)), &req);
        fx.srv.input_frame(fx.t, c2s_ip(), 0, Default::default(), make_mbuf(&pkt, 2560), Default::default()).unwrap();
        assert_eq!(fx.srv.read(fx.sid, &mut [0u8; 2048]).unwrap(), 1448);
        assert_eq!(fx.srv.write(fx.sid, b"ok").unwrap(), 2);
        assert_eq!(drain_tx(&mut fx.srv, fx.t).len(), 1);
        let (_, snd2, rcv2, ts2, _, _) = fx.conn().batch_test_snapshot(fx.t + 20);
        fx.srv.input(fx.t + 20, c2s_ip(), &build_cli_seg(rcv2, snd2, ACK, 32_768, Some((ts2.wrapping_add(1), 0)), &[])).unwrap();
        fx.t += 100;
        fx.arm(1, 1480);

        let init_ssthresh = fx.conn().fast_path_test_window_state().3;
        let (mut saw_grow, mut last_srv_ts, mut hdr) = (false, 0u32, [0u8; 32]);
        for _ in 0..120 {
            if (fx.hot().hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED) != 0 { saw_grow = true; }
            let seg = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((fx.c_ts, last_srv_ts)), &req);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &seg), FastPathPipeRxOutcome::FastData { payload_len: 1448, .. }));
            assert!(fx.hot().fast_ok());
            let FastPathPipeTxOutcome::Fast { seq_end, .. } =
                fx.srv.fast_path_tx_reply_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut hdr)
            else { panic!("fast tx failed") };
            last_srv_ts = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
            fx.c_seq = fx.c_seq.wrapping_add(1448);
            fx.c_ack = seq_end;
            fx.c_ts = fx.c_ts.wrapping_add(1);
            fx.t += 15;
        }
        assert!(saw_grow && fx.conn().fast_path_test_window_state().3 > init_ssthresh && fx.hot().fast_ok());
    }

    #[test]
    fn pipelined_adaptive_ack_gap_gt_rto_stays_fast_and_emits_immediate_ack() {
        let mut s_cfg = fp_cfg(true, false);
        s_cfg.connection.adaptive_ack = true;
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.t += 1_000;
        fx.arm(1, 1480);
        for _ in 0..2 {
            fx.t += 100;
            assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
            let (_, end, _) = fx.tx(4);
            fx.t += 80;
            assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { .. }));
        }
        // > RTO pause (350 ms > 200 ms) stays fast and sets ack_quick + clears ack_interactive.
        fx.t += 350_000;
        assert!(matches!(fx.rx_data(b"wake"), FastPathPipeRxOutcome::FastData { payload_len: 4, need_immediate_ack: true, .. }));
        assert!(fx.hot().fast_ok());
        let (_, _, _, q1, inter1) = fx.conn().fast_path_test_ack_state();
        assert!(q1 >= 2 && !inter1);
        assert!(matches!(fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut [0; 32]), FastPathPipeTxOutcome::Fast { .. }));
        let (_, _, _, q2, inter2) = fx.conn().fast_path_test_ack_state();
        assert_eq!((q2, inter2), (q1 - 1, false));
        fx.t += 100;
        assert!(matches!(fx.rx_data(b"next"), FastPathPipeRxOutcome::FastData { payload_len: 4, need_immediate_ack: true, .. }));
        // Active TX < RTO ago restores ack_interactive on reply departure.
        fx.srv.hot_fast_path[fx.slot as usize].last_tx_us = (fx.t - 10_000) as u32;
        let (_, rep_end, _) = fx.tx(4);
        fx.c_ack = rep_end;
        let (_, _, _, q3, inter3) = fx.conn().fast_path_test_ack_state();
        assert_eq!((q3, inter3), (q2 - 1, true));
        fx.t += 100;
        assert!(matches!(fx.rx_data(b"done"), FastPathPipeRxOutcome::FastData { payload_len: 4, need_immediate_ack: false, .. }));
    }

    #[test]
    fn pipelined_regraduate_with_clean_cold_flights_round_trip_and_refusals() {
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        let (_, w_end, _) = fx.tx(64);
        fx.t += 200;
        assert!(matches!(fx.rx_ack(w_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));

        let (mut payloads, mut starts, mut ends, mut insts) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for i in 0..16usize {
            fx.t += 25;
            let (s, e, _) = fx.tx(64);
            let mut b = [(0xa0u8).wrapping_add(i as u8); 64];
            b[0] = i as u8;
            payloads.push(b); starts.push(s); ends.push(e); insts.push(fx.t);
        }
        let slices: Vec<FastPathFlightSlice<'_>> = (0..16).map(|i| FastPathFlightSlice {
            seq_start: starts[i], seq_end: ends[i], payload: &payloads[i], tx_instant: insts[i], seg_mss: 0,
        }).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        fx.t += 40;
        fx.send_sack_dupacks(starts[0], (starts[1], ends[15]), 3, 40);
        let _ = drain_tx(&mut fx.srv, fx.t + 10);
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 32], vec![0u8; 4096]);
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 32, 4096));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 256, &mut ext, &mut pbuf), None);

        // Exit recovery, stay cold, emit 8 fresh cold flights, verify atomic refusals & graduation.
        fx.t += 100;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, ends[15], ACK, fx.peer_wnd, ts, &[])).unwrap();
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        let mut cold = Vec::new();
        for j in 0..8usize {
            fx.t += 30;
            let mut body = [0u8; 64];
            body[0] = (0x50 + j) as u8; body[63] = (0x90 + j) as u8;
            fx.srv.write(fx.sid, &body).unwrap();
            let sent = drain_tx(&mut fx.srv, fx.t);
            let p = sent.iter().filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok()).find(|p| p.payload.len() == 64).unwrap();
            cold.push((body, p.header.sequence, p.header.sequence.wrapping_add(64), fx.t));
        }
        let pre = fx.srv.buffer_bytes();
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 256, &mut ext[..7], &mut pbuf), None);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 256, &mut ext, &mut pbuf[..511]), None);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 63, &mut ext, &mut pbuf), None);
        assert_eq!((fx.srv.buffer_bytes(), fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (pre, 512, 8));

        assert!(fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 32, 4096));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 256, &mut ext, &mut pbuf), Some(8));
        assert!(!fx.srv.has_pending_output() && fx.conn().next_deadline().is_none() && fx.srv.next_deadline().is_none());
        assert_eq!((fx.hot().fast_ok(), pipe_slot_in_flight(&fx.hot()), fx.hot().snd_una, fx.hot().snd_nxt), (true, 8, cold[0].1, cold[7].2));
        for (j, (body, s, e, tx_t)) in cold.iter().enumerate() {
            let f = ext[j];
            assert_eq!((f.seq_start, f.seq_end, f.tx_instant, f.payload_len), (*s, *e, *tx_t, 64));
            assert_eq!(&pbuf[f.payload_offset as usize..f.payload_offset as usize + 64], body);
        }
        fx.t += 50;
        let (f9_s, f9_e, infl) = fx.tx(64);
        assert_eq!((f9_s, infl), (cold[7].2, 9));
        fx.t += 150;
        assert!(matches!(fx.rx_ack(f9_e), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 576, in_flight_segs: 0, .. }));
        assert!(fx.hot().fast_ok() && !fx.hot().has_flight());
    }

    #[test]
    fn pipelined_demotion_rto_tlp_anchored_to_last_ack_progress_and_pto_deadline() {
        let mut s_cfg = cubic_cfg(true, true, 262_144);
        s_cfg.connection.peer_max_ack_delay_us = 40_000;
        s_cfg.connection.tlp_timer_margin_us = 2_000;
        let mut c_cfg = fp_cfg(true, false);
        c_cfg.connection.receive_capacity = 262_144;
        let mut fx = Fx::new(c_cfg, s_cfg);
        fx.arm(1, 1480);
        fx.t += 10_000;
        let (_, w_end, _) = fx.tx(64);
        fx.t += 200;
        assert!(matches!(fx.rx_ack(w_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));

        let t0 = fx.t + 1_000;
        let (mut payloads, mut starts, mut ends, mut insts) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for i in 0..20usize {
            fx.t = t0 + (i as u64) * 10_000;
            let (s, e, _) = fx.tx(64);
            payloads.push([i as u8; 64]); starts.push(s); ends.push(e); insts.push(fx.t);
        }
        let t_ack = t0 + 195_000;
        fx.t = t_ack;
        assert!(matches!(fx.rx_ack(ends[9]), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 10, .. }));
        let srtt = u64::from(fx.hot().srtt_ticks);
        let pto = (srtt * 2 + 2_000).max(srtt + 40_000) as u32;
        assert_eq!(fx.srv.fast_path_effective_pto_us(fx.slot), pto);
        assert_eq!(fx.srv.fast_path_flight_pto_deadline(fx.slot), Some(t_ack + u64::from(pto)));

        let rem: Vec<FastPathFlightSlice<'_>> = (10..20).map(|i| FastPathFlightSlice {
            seq_start: starts[i], seq_end: ends[i], payload: &payloads[i], tx_instant: insts[i], seg_mss: 0,
        }).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &rem));
        let rto = fx.conn().fast_path_test_rtt_state().2;
        let expected_tlp = (t_ack + u64::from(pto)).min(t_ack + rto);
        assert_eq!(fx.conn().fast_path_test_loss_deadlines(), (Some(expected_tlp), Some(t_ack + rto)));

        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 16], vec![0u8; 2048]);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 256, &mut ext, &mut pbuf), Some(10));
        assert_eq!(fx.srv.fast_path_flight_pto_deadline(fx.slot), Some(expected_tlp));
    }

    #[test]
    fn p2_sync_pending_skips_stale_delack_and_abort_sends_current_seq_rst() {
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        fx.t += 5_000;
        let (init_rcv, init_snd) = (fx.c_seq, fx.c_ack);
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(init_rcv, init_snd, ACK | PSH, 1024, Some((10, 0)), b"cold")).unwrap();
        assert_eq!(fx.srv.read(fx.sid, &mut [0u8; 16]).unwrap(), 4);
        let stale_due = fx.conn().fast_path_test_ack_state().1.unwrap();
        fx.arm(1, 1480);
        fx.t += 100;
        let (seq_start, seq_end, _) = fx.tx(64);
        assert_eq!((seq_start, seq_end), (init_snd, init_snd.wrapping_add(64)));

        let base = fx.srv.buffer_bytes();
        let shared = crate::SharedBufferMemory::new(2, Some(crate::BufferMemory { low: base + 128, pressure: base + 256, high: base + 512 }), 1).unwrap();
        fx.srv.share_buffer_memory(&shared, 0).unwrap();
        let slice = [FastPathFlightSlice { seq_start, seq_end, payload: &[0x33u8; 64], tx_instant: fx.t, seg_mss: 0 }];
        assert!(!fx.srv.fast_path_inject_flights(fx.slot, &slice));
        assert!(fx.srv.fast_path_cold_meta[fx.slot as usize].sync_pending && !fx.hot().fast_ok());
        fx.srv.on_timeout(stale_due + 1_000, 16).unwrap();
        assert!(drain_tx(&mut fx.srv, stale_due + 1_000).is_empty());
        assert_eq!(fx.srv.fast_path_invalidate_slot(fx.slot), None);
        assert!(fx.srv.fast_path_cold_meta[fx.slot as usize].sync_pending && fx.hot().has_flight());

        fx.srv.abort(fx.sid).unwrap();
        assert!(!fx.srv.fast_path_cold_meta[fx.slot as usize].sync_pending && !fx.hot().has_flight());
        let rst_pkts = drain_tx(&mut fx.srv, stale_due + 2_000);
        let rst = rst_pkts.iter()
            .filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok())
            .find(|p| p.header.flags & wire::RST != 0).unwrap();
        assert_eq!(rst.header.sequence, seq_end);
    }

    #[test]
    fn live_flight_quick_gate_rejects_oversized_gso_split_and_zero_false_positives() {
        let mut fx = Fx::new(fp_cfg(true, false), cubic_cfg(true, true, 262_144));
        fx.t += 5_000;
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 16], vec![0u8; 4096]);
        // 1. Single 512 B flight rejected at 256, accepted at 1460.
        fx.srv.write(fx.sid, &[0x11u8; 512]).unwrap();
        let pkts1 = drain_tx(&mut fx.srv, fx.t);
        let p1_seq = wire::parse_unchecked(s2c_ip(), &pkts1[0].1).unwrap().header.sequence;
        assert!(!fx.srv.fast_path_candidate_with_flights_bounded_quick(fx.sid, 16, 256, 4096));
        assert!(fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 4096));
        // 2. Partial-ACK split rejected identically across quick gates & graduation.
        fx.t += 100;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, p1_seq.wrapping_add(32), ACK, 4096, ts, &[])).unwrap();
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 4096));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut pbuf), None);
        fx.t += 100;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, p1_seq.wrapping_add(512), ACK, 4096, ts, &[])).unwrap();
        // 3. Mixed 5-flight batch with middle 512 B segment.
        let mut last_end = p1_seq.wrapping_add(512);
        for &len in &[64usize, 64, 512, 64, 64] {
            fx.t += 20;
            fx.srv.write(fx.sid, &vec![0x22u8; len]).unwrap();
            let pkts = drain_tx(&mut fx.srv, fx.t);
            let seq = wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap().header.sequence;
            last_end = seq.wrapping_add(len as u32);
        }
        assert!(!fx.srv.fast_path_candidate_with_flights_bounded_quick(fx.sid, 16, 256, 4096));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(5));
        assert_eq!(ext[2].payload_len, 512);
        fx.t += 100;
        assert!(matches!(fx.rx_ack(last_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        // 4. GSO super-segment rejected under 1460 limit.
        fx.t += 100;
        let mss = fx.hot().mss;
        fx.srv.enable_output_reservations_with_gso(4, crate::GsoLimits { max_bytes: usize::from(mss) * 4, max_segments: 4 }).unwrap();
        fx.srv.write(fx.sid, &vec![0x33u8; usize::from(mss) * 2]).unwrap();
        let (_, att) = fx.srv.poll_reserved_transmit_for(fx.t, fx.sid, &mut vec![0u8; 2048], 16).unwrap();
        let grp = fx.srv.prepare_transmit_group(att.unwrap(), gso_limits(mss, 4)).unwrap().unwrap();
        assert!(fx.srv.transmit_group(grp).unwrap().segment_count >= 2 && fx.srv.accept_transmit_group(fx.t, grp).unwrap());
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 16_384));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut pbuf), None);
    }

    #[test]
    fn stale_pregrad_delack_does_not_demote_or_emit_stale_seq_while_pipelined_has_flight() {
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        fx.t += 5_000;
        let (init_rcv, init_snd) = (fx.c_seq, fx.c_ack);
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(init_rcv, init_snd, ACK | PSH, 1024, Some((10, 0)), b"cold")).unwrap();
        assert_eq!(fx.srv.read(fx.sid, &mut [0u8; 16]).unwrap(), 4);
        let stale_due = fx.conn().fast_path_test_ack_state().1.unwrap();
        fx.arm(1, 1480);
        fx.t += 100;
        let (_, seq_end, _) = fx.tx(64);
        for k in 0..2u32 {
            fx.t = stale_due - 20 + u64::from(k) * 5;
            assert!(matches!(fx.rx_data(b"pipe-req"), FastPathPipeRxOutcome::FastData { .. }));
        }
        assert!(fx.hot().fast_ok() && fx.hot().has_flight() && (fx.hot().hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0);
        fx.srv.on_timeout(stale_due + 1_000, 16).unwrap();
        assert!(drain_tx(&mut fx.srv, stale_due + 1_000).is_empty());
        assert_eq!((fx.hot().fast_ok(), fx.hot().has_flight(), fx.hot().snd_nxt, fx.hot().rcv_nxt), (true, true, seq_end, fx.c_seq));
    }

    #[test]
    fn pmtud_quiescent_graduation_tracks_evidence_and_replays_live_flights_for_ptb() {
        let mut s_cfg = fp_cfg(true, false);
        s_cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.t += 5_000;
        assert!(fx.srv.fast_path_candidate_quick(fx.sid) && fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 4096));
        fx.arm(1, 1480);
        assert!(fx.srv.fast_path_has_pmtud);
        let (_, r1_end, _) = fx.tx(1200);
        fx.t += 100;
        assert!(matches!(fx.rx_ack(r1_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        assert_eq!(fx.srv.path_mtu_info(fx.sid).unwrap().unwrap().search_low, 1252);

        fx.t += 100;
        fx.arm(1, 1480);
        let reply2 = vec![0x7au8; 1400];
        let (r2_s, r2_e, _) = fx.tx(1400);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[FastPathFlightSlice { seq_start: r2_s, seq_end: r2_e, payload: &reply2, tx_instant: fx.t, seg_mss: 0 }]));
        fx.t += 50;
        let rep = fx.srv.slots[fx.sid.index()].as_mut().unwrap().connection.cold.pmtud.as_mut().unwrap().legacy_report(fx.t, Seq(r2_s), 1452, 20, 1280);
        assert_eq!((rep.feedback, fx.srv.path_mtu_info(fx.sid).unwrap().unwrap().current_mtu), (crate::PmtuFeedback::Decreased { mtu: 1280 }, 1280));
        fx.t += 50;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, r2_e, ACK, 1024, ts, &[])).unwrap();
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid));

        // SearchAging::Infinity -> Seconds(300) arms periodic_deadline and demotes; set_first_hop_mtu drops egress.
        let mut s_cfg2 = fp_cfg(true, false);
        let mut pmtud_inf = crate::PmtudConfig::new(1500);
        pmtud_inf.policy.search_aging = crate::SearchAging::Infinity;
        s_cfg2.connection.pmtud = Some(pmtud_inf);
        let mut fx2 = Fx::new(fp_cfg(true, false), s_cfg2);
        fx2.arm(1, 1480);
        fx2.t += 50;
        let (_, full_e, _) = fx2.tx(1448);
        fx2.t += 30;
        assert!(matches!(fx2.rx_ack(full_e), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        fx2.srv.set_pmtud_policy(fx2.t + 20, fx2.sid, crate::PmtudPolicy { search_aging: crate::SearchAging::Seconds(300), ..Default::default() }).unwrap();
        assert!(!fx2.hot().fast_ok() && fx2.srv.path_mtu_info(fx2.sid).unwrap().unwrap().search_low == 1500);
        fx2.srv.set_pmtud_policy(fx2.t + 70, fx2.sid, crate::PmtudPolicy { search_aging: crate::SearchAging::Infinity, ..Default::default() }).unwrap();
        fx2.arm(1, 1480);
        fx2.srv.set_first_hop_mtu(fx2.t + 120, fx2.sid, 1400).unwrap();
        assert!(!fx2.hot().fast_ok() && fx2.hot().neigh_id == FAST_PATH_NONE_U16);
    }

    #[test]
    fn local_refusals_allows_graduation_and_prepare_drop_leaves_snd_nxt_untouched() {
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        fx.srv.set_local_transmit_refusals(true);
        assert!(fx.srv.fast_path_candidate_quick(fx.sid));
        fx.arm(1, 1480);
        fx.t += 5_000;
        assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
        let (before, before_end) = (fx.hot(), fx.srv.fast_path_tx_stream_end(fx.slot).unwrap());
        fx.t += 50;
        // Prepare + drop pure ACK and data reply leave hot state untouched.
        let mut hdr = [0u8; 32];
        let _ = fx.srv.fast_path_tx_pure_ack_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut hdr).unwrap();
        assert_eq!((fx.hot().hot_flags, fx.hot().rcv_wnd_deficit), (before.hot_flags, before.rcv_wnd_deficit));
        let mut drop_hdr = [0u8; 32];
        let prep_drop = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut drop_hdr).unwrap();
        assert_eq!((prep_drop.seq_start, prep_drop.seq_end), (before.snd_nxt, before.snd_nxt.wrapping_add(64)));
        let _ = prep_drop;
        assert_eq!((fx.hot().snd_nxt, fx.hot().hot_flags, fx.hot().has_flight(), fx.srv.fast_path_tx_stream_end(fx.slot)), (before.snd_nxt, before.hot_flags, false, Some(before_end)));
        // Prepare + commit advances state with identical header.
        let mut commit_hdr = [0u8; 32];
        let prep = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut commit_hdr).unwrap();
        assert_eq!(commit_hdr, drop_hdr);
        assert!(matches!(fx.srv.fast_path_tx_reply_commit_pipelined(prep), FastPathPipeTxOutcome::Fast { in_flight_segs: 1, .. }));
        assert_eq!((fx.hot().has_flight(), fx.srv.fast_path_tx_stream_end(fx.slot)), (true, Some(before_end + 64)));
        // Pure ACK commit clears ACK_PENDING without moving snd_nxt.
        fx.t += 50;
        assert!(matches!(fx.rx_data(b"pong"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
        let prep_ack = fx.srv.fast_path_tx_pure_ack_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut hdr).unwrap();
        assert!(matches!(fx.srv.fast_path_tx_pure_ack_commit_pipelined(prep_ack), FastPathPipeTxOutcome::Fast { in_flight_segs: 1, seq_start, seq_end, .. } if seq_start == seq_end));
        assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);
    }

    #[test]
    fn stream_end_and_send_progress_across_cold_fast_pipelined_sync_pending_and_wrap() {
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        let base_seq = fx.srv.send_progress(fx.sid).unwrap().unacknowledged_sequence;
        assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(0));
        fx.srv.write(fx.sid, &[0x11u8; 40]).unwrap();
        assert_eq!((fx.srv.fast_path_tx_stream_end(fx.slot), fx.srv.stream_state(fx.sid).unwrap().queued_end()), (Some(40), 40));
        fx.t += 5_000;
        let pkts = drain_tx(&mut fx.srv, fx.t);
        let p_seq = wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap().header.sequence;
        fx.t += 100;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, p_seq.wrapping_add(40), ACK, 1024, ts, &[])).unwrap();

        fx.arm(1, 1480);
        let mut flights = Vec::new();
        for &len in &[32u16, 48, 64] {
            fx.t += 20;
            let (s, e, _) = fx.tx(len);
            flights.push((s, e, fx.t, vec![0x55u8; usize::from(len)]));
        }
        assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(184));
        fx.t += 50;
        assert!(matches!(fx.rx_ack(flights[0].1), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 2, .. }));
        let expected = crate::SendProgress {
            acknowledged: 72, queued_end: 184, unacknowledged_sequence: flights[0].1, next_write_sequence: flights[2].1,
        };
        assert_eq!((fx.srv.send_progress(fx.sid).unwrap(), fx.srv.fast_path_tx_stream_end(fx.slot)), (expected, Some(184)));
        let _ = base_seq;

        fx.srv.fast_path_invalidate_all();
        assert!(fx.srv.fast_path_cold_meta[fx.slot as usize].sync_pending);
        assert_eq!((fx.srv.send_progress(fx.sid).unwrap(), fx.srv.fast_path_tx_stream_end(fx.slot)), (expected, Some(184)));
        fx.srv.fast_path_cold_meta[fx.slot as usize].tx_wrap_hi += 1u64 << 32;
        assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(184 + (1u64 << 32)));
        assert_eq!(fx.srv.send_progress(fx.sid).unwrap().acknowledged, 72 + (1u64 << 32));
        fx.srv.fast_path_cold_meta[fx.slot as usize].tx_wrap_hi -= 1u64 << 32;

        let slices: Vec<FastPathFlightSlice<'_>> = flights[1..].iter().map(|(s, e, tx_t, buf)| FastPathFlightSlice {
            seq_start: *s, seq_end: *e, payload: buf, tx_instant: *tx_t, seg_mss: 0,
        }).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        assert_eq!((fx.srv.send_progress(fx.sid).unwrap(), fx.srv.stream_state(fx.sid).unwrap().send_progress()), (expected, expected));
    }

    #[test]
    fn unmanaged_network_error_and_pmtu_feedback_sync_and_drop_fast_egress() {
        let mut fx = Fx::armed(true, false);
        let tuple = fx.srv.tuple(fx.sid).unwrap();
        let init_t = fx.t;
        fx.t += 5_000;
        let (_, r1_end, _) = fx.tx(128);
        fx.t += 100;
        assert!(matches!(fx.rx_ack(r1_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        assert_eq!(fx.srv.network_error(fx.t, tuple, r1_end, crate::NetworkError::SourceQuench), Ok(false));
        assert_eq!(fx.srv.network_error(init_t, tuple, r1_end, crate::NetworkError::SoftUnreachable), Err(crate::EndpointError::Connection(crate::Error::TimeWentBackwards)));
        assert!(fx.hot().fast_ok());
        assert_eq!(fx.srv.network_error(fx.t, tuple, r1_end, crate::NetworkError::SoftUnreachable), Ok(true));
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16);

        let mut pmtu_cfg = fp_cfg(true, false);
        pmtu_cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        let mut fx2 = Fx::new(fp_cfg(true, false), pmtu_cfg);
        let tuple2 = fx2.srv.tuple(fx2.sid).unwrap();
        let t0 = fx2.t;
        fx2.arm(1, 1480);
        fx2.t += 5_000;
        let (_, fast_end, _) = fx2.tx(1200);
        fx2.t += 100;
        assert!(matches!(fx2.rx_ack(fast_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        assert_eq!(fx2.srv.pmtu_feedback(t0 - 1, tuple2, fast_end, 1452, 20, 1280), Err(crate::EndpointError::Connection(crate::Error::TimeWentBackwards)));
        assert_eq!(fx2.srv.pmtu_feedback(fx2.t, tuple2, fast_end, 1452, 20, 1280), Ok(false));
        assert!(!fx2.hot().fast_ok() && fx2.srv.path_mtu_info(fx2.sid).unwrap().unwrap().search_low == 1252);

        fx2.t += 100;
        fx2.srv.write(fx2.sid, &[0x99u8; 1400]).unwrap();
        let sent_seq = wire::parse_unchecked(s2c_ip(), &drain_tx(&mut fx2.srv, fx2.t)[0].1).unwrap().header.sequence;
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 4], vec![0u8; 4096]);
        assert_eq!(fx2.srv.fast_path_graduate_with_cold_flights(fx2.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(1));
        assert_eq!(fx2.srv.pmtu_feedback(fx2.t, tuple2, sent_seq, 1452, 20, 1280), Ok(true));
        assert!(!fx2.hot().fast_ok() && fx2.srv.fast_path_cold_meta[fx2.slot as usize].sync_pending && fx2.srv.path_mtu_info(fx2.sid).unwrap().unwrap().current_mtu == 1280);
    }

    #[test]
    fn empty_flight_fast_path_inject_publishes_pending_delayed_and_immediate_ack() {
        let mut fx = Fx::armed(true, false);
        fx.t += 5_000;
        let rcv0 = fx.hot().rcv_nxt;
        assert!(matches!(fx.rx_data(b"hello-1!"), FastPathPipeRxOutcome::FastData { payload_len: 8, .. }));
        assert_eq!(fx.srv.next_deadline(), None);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]));
        let due = fx.srv.next_deadline().unwrap();
        fx.srv.on_timeout(due, 8).unwrap();
        let tx = drain_tx(&mut fx.srv, due);
        assert_eq!(wire::parse_unchecked(tx[0].0, &tx[0].1).unwrap().header.acknowledgment, rcv0.wrapping_add(8));

        fx.t = due + 1_000;
        fx.arm(1, 1480);
        let rcv1 = fx.hot().rcv_nxt;
        assert!(matches!(fx.rx_data(b"seg-2a!!"), FastPathPipeRxOutcome::FastData { payload_len: 8, .. }));
        fx.t += 10;
        assert!(matches!(fx.rx_data(b"seg-2b!!"), FastPathPipeRxOutcome::FastData { payload_len: 8, need_immediate_ack: true, .. }));
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]));
        let tx = drain_tx(&mut fx.srv, fx.t);
        assert_eq!(wire::parse_unchecked(tx[0].0, &tx[0].1).unwrap().header.acknowledgment, rcv1.wrapping_add(16));
    }

    #[test]
    fn coalesced_multi_reply_rtt_rack_handoff_and_partial_ack() {
        let mut fx = Fx::cubic(true, 262_144);
        let t1 = fx.t + 10_000;
        let (p2, p3) = (vec![0x30u8; 340], vec![0x50u8; 408]);
        fx.t = t1;
        let (_, f1_e, _) = fx.tx(272);
        fx.t = t1 + 15;
        let (f2_s, f2_e, _) = fx.tx(340);
        fx.t = t1 + 30;
        let (f3_s, f3_e, _) = fx.tx(408);
        fx.t = t1 + 45;
        assert!(matches!(fx.rx_ack(f1_e), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 272, in_flight_segs: 2, .. }));
        let slices = [
            FastPathFlightSlice { seq_start: f2_s, seq_end: f2_e, tx_instant: t1 + 15, payload: &p2, seg_mss: 0 },
            FastPathFlightSlice { seq_start: f3_s, seq_end: f3_e, tx_instant: t1 + 30, payload: &p3, seg_mss: 0 },
        ];
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        let rtt_before = fx.conn().fast_path_test_rtt_state();
        fx.t += 35;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, f2_s.wrapping_add(136), ACK, fx.peer_wnd, ts, &[])).unwrap();
        assert_eq!(fx.conn().fast_path_test_rtt_state(), rtt_before);
        assert_eq!((fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (612, 2));
        for &(dt, edge) in &[(40u64, f2_e), (50, f3_e)] {
            fx.t += dt;
            let ts = fx.ts_opt();
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, edge, ACK, fx.peer_wnd, ts, &[])).unwrap();
        }
        assert_eq!((fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (0, 0));
    }

    #[test]
    fn sub_microsecond_rtt_live_graduation_and_same_us_handoff() {
        for rto_min_us in [1u64, 200_000u64] {
            let mk = |offload| {
                let mut c = fp_cfg(true, offload);
                c.connection.timebase = crate::CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() };
                c.connection.rto_min_us = rto_min_us;
                c
            };
            let mut fx = Fx::new(mk(false), mk(true));
            let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 8], vec![0u8; 4096]);
            let mut base_us = (fx.t / 1_000) + 405_000_000;
            for &rtt_ns in &[900u64, 500, 200] {
                let (ack_ns, tx_ns) = ((base_us + 1) * 1_000, (base_us + 1) * 1_000 - rtt_ns);
                fx.srv.write(fx.sid, b"sub-us-reply").unwrap();
                let pkts = drain_tx(&mut fx.srv, tx_ns);
                let p_seq = wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap().header.sequence;
                assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(1));
                assert_eq!(ext[0].tx_instant, tx_ns);
                let ts = fx.ts_opt();
                let ack = build_cli_seg(fx.c_seq, p_seq.wrapping_add(12), ACK, 4096, ts, &[]);
                assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, (ack_ns / 1_000) as u32, fx.key, &ack), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
                let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
                base_us += 100;
            }
            assert_eq!(fx.conn().fast_path_test_rtt_state().4, Some(200));

            // Same-us ACK (tx = +200 ns, ack = +700 ns) falls back with RttRangeOrClock; handoff preserves tx_ns.
            let (tx_ns, ack_ns) = (base_us * 1_000 + 200, base_us * 1_000 + 700);
            let payload = b"sub-us-handoff";
            fx.srv.write(fx.sid, payload).unwrap();
            let pkts = drain_tx(&mut fx.srv, tx_ns);
            let p_seq = wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap().header.sequence;
            let (s, e) = (p_seq, p_seq.wrapping_add(payload.len() as u32));
            assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(1));
            let ts = fx.ts_opt();
            let ack = build_cli_seg(fx.c_seq, e, ACK, 4096, ts, &[]);
            assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, (ack_ns / 1_000) as u32, fx.key, &ack), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::RttRangeOrClock));
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[FastPathFlightSlice { seq_start: s, seq_end: e, tx_instant: tx_ns, payload, seg_mss: 0 }]));
            fx.srv.input(ack_ns, c2s_ip(), &ack).unwrap();
            assert_eq!(fx.conn().fast_path_test_pipe_state().2, 0);
        }
    }

    #[test]
    fn tas_eol_and_alt_12b_tsopt_stay_on_fast_path_and_malformed_falls_back() {
        let mut fx = Fx::armed(true, false);
        fx.t += 5_000;
        let mk_seg = |seq: u32, ack: u32, wnd: u16, opt12: [u8; 12], payload: &[u8]| {
            let mut pkt = vec![0u8; 32 + payload.len()];
            pkt[0..2].copy_from_slice(&CLIENT_PORT.to_be_bytes());
            pkt[2..4].copy_from_slice(&SERVER_PORT.to_be_bytes());
            pkt[4..8].copy_from_slice(&seq.to_be_bytes());
            pkt[8..12].copy_from_slice(&ack.to_be_bytes());
            pkt[12] = 0x80;
            pkt[13] = ACK | PSH;
            pkt[14..16].copy_from_slice(&wnd.to_be_bytes());
            pkt[20..32].copy_from_slice(&opt12);
            pkt[32..].copy_from_slice(payload);
            pkt
        };
        let mk_opt = |offset: usize, tail: [u8; 2], v: u32| {
            let mut o = [0u8; 12];
            if offset == 1 { o[0] = 1; }
            o[offset] = 8; o[offset + 1] = 10;
            o[offset + 2..offset + 6].copy_from_slice(&v.to_be_bytes());
            if offset == 0 { o[10] = tail[0]; o[11] = tail[1]; } else { o[11] = tail[0]; }
            o
        };
        for &(off, tail) in &[(0, [0, 0x55]), (0, [1, 0]), (0, [1, 1]), (1, [0, 0]), (1, [1, 0])] {
            let v = fx.c_ts;
            let pkt = mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, mk_opt(off, tail, v), b"tas-resp");
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkt), FastPathPipeRxOutcome::FastData { payload_len: 8, .. }));
            assert_eq!(fx.hot().ts_recent, v);
            fx.c_seq = fx.c_seq.wrapping_add(8);
            fx.c_ts = v.wrapping_add(1);
            let (_, end, _) = fx.tx(8);
            fx.c_ack = end;
            fx.t += 200;
            let v2 = fx.c_ts;
            let ack = mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, mk_opt(off, tail, v2), &[]);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &ack), FastPathPipeRxOutcome::FastPureAck { .. }));
            fx.c_ts = v2.wrapping_add(1);
            fx.t += 200;
        }
        let stale = mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, mk_opt(0, [0, 0], fx.c_ts.wrapping_sub(50)), b"old");
        assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &stale), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PawsFailed));
        let mut bad_sack = [0u8; 12];
        bad_sack[..4].copy_from_slice(&[1, 1, 5, 10]);
        assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, bad_sack, b"bad")), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions));
        assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, mk_opt(0, [4, 2], fx.c_ts), b"bad")), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions));
    }

    #[test]
    fn full_mss_multi_flight_tlp_fires_within_two_srtt_on_fast_and_handoff() {
        for margin_us in [0u64, 2_000u64] {
            let mut s_cfg = cubic_cfg(true, true, 262_144);
            s_cfg.connection.peer_max_ack_delay_us = 499_999;
            s_cfg.connection.tlp_timer_margin_us = margin_us;
            let mut c_cfg = fp_cfg(true, false);
            c_cfg.connection.receive_capacity = 262_144;
            let mut fx = Fx::new(c_cfg, s_cfg);
            fx.arm(1, 1480);
            assert_eq!(fx.srv.fast_path_default_min_pto_us(), if margin_us == 0 { 1 } else { margin_us as u32 });
            let mss = fx.hot().mss;
            fx.t += 5_000;
            let (_, w_end, _) = fx.tx(mss);
            fx.t += 1_000;
            assert!(matches!(fx.rx_ack(w_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));

            let t_tx = fx.t + 1_000;
            fx.t = t_tx;
            let payload = vec![0xABu8; usize::from(mss)];
            let segs: Vec<(u32, u32)> = (0..4).map(|_| { let (s, e, _) = fx.tx(mss); (s, e) }).collect();
            fx.t = t_tx + 1_000;
            assert!(matches!(fx.rx_ack(segs[1].1), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 2, .. }));
            let expected_pto = (u64::from(fx.hot().srtt_ticks) * 2 + margin_us) as u32;
            assert!(expected_pto < 10_000 && fx.srv.fast_path_effective_pto_us(fx.slot) == expected_pto);
            let pto_dl = fx.srv.fast_path_flight_pto_deadline(fx.slot).unwrap();
            assert_eq!(pto_dl, fx.t + u64::from(expected_pto));

            let rem: Vec<FastPathFlightSlice<'_>> = segs[2..4].iter().map(|&(s, e)| FastPathFlightSlice {
                seq_start: s, seq_end: e, payload: &payload, tx_instant: t_tx, seg_mss: 0,
            }).collect();
            fx.srv.fast_path_note_next_exit_reason(fx.slot, FastPathExitReason::PtoPromotion);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &rem));
            assert!(fx.srv.fast_path_promote_timeout(fx.slot, pto_dl));
            fx.srv.on_timeout(pto_dl, 16).unwrap();
            assert!(fx.srv.fast_path_promote_timeout(fx.slot, pto_dl));
            let (tlp_after, rto_after) = fx.conn().fast_path_test_loss_deadlines();
            assert!(tlp_after.is_none() && rto_after.is_some_and(|d| d > pto_dl));
            let pkts = drain_tx(&mut fx.srv, pto_dl);
            assert_eq!(pkts.len(), 1);
            let probe = wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap();
            assert_eq!((probe.header.sequence, probe.payload.len(), fx.srv.loss_counters().loss_probes, fx.srv.loss_counters().timeouts), (segs[3].0, usize::from(mss), 1, 0));
            assert_eq!(fx.srv.fast_path_exits()[FastPathExitReason::PtoPromotion.index()], 1);
        }
    }

    #[test]
    fn batch_inject_1024_flights_preserves_rack_invariants() {
        let mut fx = Fx::cubic(true, 1024 * 1024);
        assert_eq!(fx.srv.fast_path_active_count(), 1);
        fx.t += 2_000;
        let count = usize::from(FAST_PATH_MAX_PIPE_FLIGHT);
        let payload = [0x42u8; 12];
        let flights: Vec<(u32, u32, Instant)> = (0..count).map(|_| { fx.t += 1; let (s, e, _) = fx.tx(12); (s, e, fx.t) }).collect();
        let slices: Vec<FastPathFlightSlice<'_>> = flights.iter().map(|&(s, e, tx_t)| FastPathFlightSlice {
            seq_start: s, seq_end: e, payload: &payload, tx_instant: tx_t, seg_mss: 0,
        }).collect();
        fx.srv.fast_path_note_next_exit_reason(fx.slot, FastPathExitReason::TxFallback);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        let st = fx.srv.fast_path_conn_state(fx.sid).unwrap();
        let ti = fx.srv.transport_info(fx.sid).unwrap();
        assert_eq!((fx.srv.fast_path_active_count(), st.fast_ok, st.last_exit_reason, ti.unacked, ti.ledger_valid), (0, false, Some(FastPathExitReason::TxFallback), count as u32, true));
    }

    #[test]
    fn exit_and_graduate_reject_accounting_invariant() {
        let mut fx = Fx::armed(true, false);
        assert_eq!((fx.srv.fast_path_active_count(), fx.srv.fast_path_graduations()), (1, 1));
        fx.srv.fast_path_invalidate_all();
        assert_eq!(fx.srv.fast_path_exits()[FastPathExitReason::EgressInvalidated.index()], 1);
        assert_eq!(fx.srv.fast_path_conn_state(fx.sid).unwrap().last_exit_reason, Some(FastPathExitReason::EgressInvalidated));
        fx.arm(1, 1480);
        fx.srv.write(fx.sid, b"cold-write").unwrap();
        assert_eq!(fx.srv.fast_path_exits()[FastPathExitReason::EndpointColdControl.index()], 1);
        let rej = fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 16, 1460, 16 * 1460, true);
        assert_eq!(rej, FastPathGraduateRejectReason::SendOrFlightIneligible);
        fx.srv.fast_path_record_graduate_reject(fx.sid, rej);
        assert_eq!(fx.srv.fast_path_conn_state(fx.sid).unwrap().last_graduate_reject, Some(rej));
        let _ = drain_tx(&mut fx.srv, fx.t + 5_000);
        fx.srv.abort(fx.sid).unwrap();
        assert_eq!(fx.srv.fast_path_graduations(), fx.srv.fast_path_active_count() as u64 + fx.srv.fast_path_exits().iter().sum::<u64>());
    }

    #[test]
    fn gso_one_flight_per_super_segment_accounting_and_pto() {
        let mut fx = Fx::cubic(false, 4 * 1024 * 1024);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.t += 5_000;
        fx.grow_cwnd_to(3 * 1024 * 1024);
        let mss = fx.hot().mss;
        let (gso_segs, gso_len) = (44u16, 44 * u32::from(mss));
        let mut hdr = [0u8; 32];
        let p1 = fx.srv.fast_path_tx_multi_prepare_pipelined(fx.slot, fx.t, fx.t as u32, (fx.t / 1000) as u32, gso_len, mss, false, true, 0, 0, 0, &mut hdr).unwrap();
        assert_eq!((p1.seg_count, p1.in_flight_segs, &hdr[16..18]), (gso_segs, 1, &[0, 0][..]));
        let FastPathPipeTxOutcome::Fast { seq_end: mut last_end, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(p1) else { panic!() };
        assert!(pipe_slot_cc_active(&fx.hot()));
        assert_eq!(fx.srv.fast_path_effective_pto_us(fx.slot), (u64::from(fx.hot().srtt_ticks) * 2 + fx.srv.config.connection.tlp_timer_margin_us) as u32);

        for k in 2..=40u16 {
            let (_, e, infl) = fx.tx_multi(gso_len, mss, k == 40, true, 0);
            assert_eq!(infl, k);
            last_end = e;
        }
        assert_eq!(fx.srv.fast_path_cold_meta[fx.slot as usize].in_flight_wire_segs, 40 * u32::from(gso_segs));
        // IPv4 total-length boundary: 65_483 fits (tot_len = 65_535), 65_484 and > u16::MAX reject.
        assert_eq!(fx.srv.fast_path_tx_multi_prepare_pipelined(fx.slot, fx.t, fx.t as u32, (fx.t / 1000) as u32, 65_483, mss, false, true, 0, 0, 0, &mut hdr).unwrap().total_len, 65_483);
        for bad in [65_484u32, u32::from(u16::MAX) + 1] {
            assert_eq!(fx.srv.fast_path_tx_multi_prepare_pipelined(fx.slot, fx.t, fx.t as u32, (fx.t / 1000) as u32, bad, mss, false, true, 0, 0, 0, &mut hdr), Err(FastPathTxFallbackReason::PayloadLenInvalid));
        }
        fx.t += 120;
        assert_eq!(fx.rx_ack(last_end), FastPathPipeRxOutcome::FastPureAck {
            slot: fx.slot, acked_to: last_end, acked_bytes: 40 * gso_len, acked_segs: 40 * u32::from(gso_segs),
            retired_flights: 40, partial_trimmed_bytes: 0, in_flight_segs: 0,
        });
        assert!(!pipe_slot_cc_active(&fx.hot()));
    }

    #[test]
    fn gso_partial_ack_splitting_and_unaligned_fallback() {
        let mut fx = Fx::cubic(true, 524_288);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        let mss = fx.hot().mss;
        let t0 = fx.t + 20_000;
        fx.t = t0;
        let (f0_s, _, infl0) = fx.tx_multi(u32::from(mss) * 6, mss, false, true, 0);
        let t1 = t0 + 150;
        fx.t = t1;
        let (_, f1_e, infl1) = fx.tx_multi(u32::from(mss) * 3 + 500, mss, true, true, 0);
        assert_eq!((infl0, infl1, fx.srv.fast_path_cold_meta[fx.slot as usize].in_flight_wire_segs, fx.srv.fast_path_cold_meta[fx.slot as usize].snd_sml), (1, 2, 10, f1_e));

        // 1. Partial ACK covering 2 segs of F0 -> 4 segs remain on F0.
        fx.t = t0 + 500;
        let step1 = u32::from(mss) * 2;
        assert_eq!(fx.rx_ack(f0_s.wrapping_add(step1)), FastPathPipeRxOutcome::FastPureAck {
            slot: fx.slot, acked_to: f0_s.wrapping_add(step1), acked_bytes: step1, acked_segs: 2,
            retired_flights: 0, partial_trimmed_bytes: step1, in_flight_segs: 2,
        });
        let m0 = fx.srv.fast_path_cold_meta[fx.slot as usize].pipe_flights[0];
        assert_eq!((m0.tx_instant, m0.seg_mss, m0.seg_count, fx.srv.fast_path_cold_meta[fx.slot as usize].in_flight_wire_segs), (t0, mss, 4, 8));

        // 2. Partial ACK retiring remaining 4 of F0 + 3 full of F1 -> 500 B scalar tail demotes seg_mss to 0.
        fx.t = t1 + 600;
        let f_ack2 = f1_e.wrapping_sub(500);
        assert_eq!(fx.rx_ack(f_ack2), FastPathPipeRxOutcome::FastPureAck {
            slot: fx.slot, acked_to: f_ack2, acked_bytes: u32::from(mss) * 7, acked_segs: 7,
            retired_flights: 1, partial_trimmed_bytes: u32::from(mss) * 3, in_flight_segs: 1,
        });
        let tail = fx.srv.fast_path_cold_meta[fx.slot as usize].pipe_flights[0];
        assert_eq!((tail.seg_count, tail.seg_mss, tail.tx_instant), (1, 0, t1));

        // 3. Unaligned mid-segment partial ACK into F2 returns SlowPath(AckOutOfRange) with zero mutation.
        let t2 = fx.t + 100;
        fx.t = t2;
        let f2_len = u32::from(mss) * 3;
        let (f2_s, f2_e, _) = fx.tx_multi(f2_len, mss, true, true, 0);
        let unaligned = f2_s.wrapping_add(300);
        let una_before = fx.hot().snd_una;
        fx.t = t2 + 200;
        let ts = fx.ts_opt();
        let pkt = build_cli_seg(fx.c_seq, unaligned, ACK, fx.peer_wnd, ts, &[]);
        assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkt), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::AckOutOfRange));
        assert_eq!(fx.hot().snd_una, una_before);
        let slices = [
            FastPathFlightSlice { seq_start: f_ack2, seq_end: f1_e, payload: &[0xBBu8; 500], tx_instant: t1, seg_mss: 0 },
            FastPathFlightSlice { seq_start: f2_s, seq_end: f2_e, payload: &vec![0xCCu8; f2_len as usize], tx_instant: t2, seg_mss: mss },
        ];
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        fx.srv.input(fx.t, c2s_ip(), &pkt).unwrap();
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();
        assert_eq!(fx.conn().fast_path_test_pipe_state().5.0, unaligned);
    }

    #[test]
    fn jumbo_9000_mtu_scalar_and_gso_tx_ack_rack_handoff_and_regraduation() {
        let mut cc = fp_cfg(true, false);
        cc.connection.mss = 8960; cc.connection.receive_capacity = 2 << 20; cc.connection.send_capacity = 2 << 20; cc.max_buffer_bytes = 16 << 20;
        let mut sc = cubic_cfg(true, false, 2 << 20);
        sc.connection.mss = 8960;
        let mut fx = Fx::new(cc, sc);
        let mtu_p = 8980u16;
        fx.t += 5_000;
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 16], vec![0u8; 131_072]);

        // 1. 2000 B cold flight rejected at 1460, accepted at u16::MAX; 1460 B flight accepted at both.
        fx.srv.write(fx.sid, &[0x55u8; 2000]).unwrap();
        let pkts2k = drain_tx_sized(&mut fx.srv, fx.t, 16_384);
        let p2k_seq = wire::parse_unchecked(s2c_ip(), &pkts2k[0].1).unwrap().header.sequence;
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 65_536));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext, &mut pbuf), None);
        assert!(fx.srv.fast_path_candidate_with_flights_bounded_quick(fx.sid, 16, u16::MAX, 65_536));
        fx.t += 100;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, p2k_seq.wrapping_add(2000), ACK, 32_768, ts, &[])).unwrap();

        // Exact 1460 B cold flight on jumbo MSS graduates under 1460 limit too.
        fx.t += 100;
        fx.srv.write(fx.sid, &[0x42u8; 1460]).unwrap();
        let pkts1460 = drain_tx_sized(&mut fx.srv, fx.t, 16_384);
        let p1460_seq = wire::parse_unchecked(s2c_ip(), &pkts1460[0].1).unwrap().header.sequence;
        assert!(fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 16_384));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext, &mut pbuf), Some(1));
        assert_eq!((ext[0].payload_len, ext[0].seg_mss), (1460, 1460));
        fx.t += 100;
        assert!(matches!(fx.rx_ack(p1460_seq.wrapping_add(1460)), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);

        // 2. Graduate with u16::MAX, 8948 B scalar TX + checksum validation.
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.arm(1, mtu_p);
        let mss = fx.hot().mss;
        assert_eq!(mss, 8948);
        fx.t += 100;
        let mut hdr = [0u8; 32];
        let prep = fx.srv.fast_path_tx_multi_prepare_pipelined(fx.slot, fx.t, fx.t as u32, (fx.t / 1000) as u32, u32::from(mss), mss, true, false, 0, 0, 0, &mut hdr).unwrap();
        assert_eq!(wire::parse(s2c_ip(), &finalize_partial_csum(&hdr, &vec![0x7Au8; 8948])).unwrap().payload.len(), 8948);
        let FastPathPipeTxOutcome::Fast { seq_end: sc_end, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(prep) else { panic!() };
        fx.t += 100;
        assert!(matches!(fx.rx_ack(sc_end), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 8948, in_flight_segs: 0, .. }));

        // 3. 7 x 8948 GSO -> partial ACK 3 -> 1:1 Rack handoff -> re-graduation -> final ACK.
        fx.grow_cwnd_to(128 * 1024);
        fx.t += 100;
        let gso_tx_t = fx.t;
        let (g_s, g_e, _) = fx.tx_multi(7 * u32::from(mss), mss, true, true, 0);
        fx.t += 250;
        let part_e = g_s.wrapping_add(3 * u32::from(mss));
        assert!(matches!(fx.rx_ack(part_e), FastPathPipeRxOutcome::FastPureAck { acked_segs: 3, in_flight_segs: 1, .. }));
        let rem_len = 4 * usize::from(mss);
        let rem_payload: Vec<u8> = (0..rem_len).map(|i| (i & 0xff) as u8).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[FastPathFlightSlice { seq_start: part_e, seq_end: g_e, payload: &rem_payload, tx_instant: gso_tx_t, seg_mss: mss }]));
        assert_eq!(fx.conn().fast_path_test_rack_shape(), (1, 4, rem_len as u32, 4));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext, &mut pbuf), None);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, u16::MAX, &mut ext, &mut pbuf), Some(1));
        assert_eq!((ext[0].seq_start, ext[0].seq_end, ext[0].seg_mss, &pbuf[..rem_len]), (part_e, g_e, mss, &rem_payload[..]));
        fx.t += 200;
        assert!(matches!(fx.rx_ack(g_e), FastPathPipeRxOutcome::FastPureAck { acked_segs: 4, in_flight_segs: 0, .. }));
    }

    #[test]
    fn large_bdp_4mib_and_16mib_graduation_and_sustained_fast_path() {
        let win_16m = 16 * 1024 * 1024;
        let mut cc = fp_cfg(true, false);
        cc.connection.mss = 8960; cc.connection.receive_capacity = win_16m; cc.connection.send_capacity = win_16m; cc.max_buffer_bytes = 64 << 20;
        let mut sc = cubic_cfg(true, false, win_16m);
        sc.connection.mss = 8960; sc.max_buffer_bytes = 64 << 20;
        let mut fx = Fx::new(cc, sc);
        let mtu_p = 8980u16;
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.arm(1, mtu_p);
        let mss = fx.hot().mss;
        fx.t += 5_000;
        fx.grow_cwnd_to(5 * 1024 * 1024);

        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        assert!(!fx.srv.fast_path_candidate_bounded_quick(fx.sid, 1460));
        assert_eq!(fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 1024, 1460, 4 << 20, true), FastPathGraduateRejectReason::WindowExceedsFastCap);
        assert!(fx.srv.fast_path_candidate_bounded_quick(fx.sid, u16::MAX));
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 8], vec![0u8; 4096]);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext, &mut pbuf), None);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, u16::MAX, &mut ext, &mut pbuf), Some(0));

        fx.grow_cwnd_to(win_16m as u32);
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        assert!(!fx.srv.fast_path_candidate_bounded_quick(fx.sid, 1460) && fx.srv.fast_path_candidate_bounded_quick(fx.sid, u16::MAX));
        fx.arm(1, mtu_p);

        let gso_len = 7 * u32::from(mss);
        let mut ends: Vec<u32> = (0..180u16).map(|i| fx.tx_multi(gso_len, mss, i == 179, true, 0).1).collect();
        assert_eq!((fx.hot().flight_bytes(), fx.srv.fast_path_cold_meta[fx.slot as usize].in_flight_wire_segs), (180 * gso_len, 180 * 7));
        fx.t += 150;
        assert!(matches!(fx.rx_ack(ends[89]), FastPathPipeRxOutcome::FastPureAck { retired_flights: 90, in_flight_segs: 90, .. }));
        for _ in 0..20 { ends.push(fx.tx_multi(gso_len, mss, false, true, 0).1); }
        fx.t += 150;
        let last = *ends.last().unwrap();
        assert!(matches!(fx.rx_ack(last), FastPathPipeRxOutcome::FastPureAck { retired_flights: 110, in_flight_segs: 0, .. }));
        assert!(fx.hot().fast_ok());
    }

    #[test]
    fn debug_rack_audit_mixed_scalar_gso_and_partial_acked_gso_handoff() {
        let mut fx = Fx::cubic(false, 524_288);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        let mss = fx.hot().mss;
        fx.t += 5_000;
        fx.grow_cwnd_to(65_536);
        let t0 = fx.t;
        let (f0_s, f0_e, _) = fx.tx_multi(6 * u32::from(mss), mss, false, true, 0);
        fx.t = t0 + 50;
        let (f1_s, f1_e, _) = fx.tx_multi(512, mss, false, false, 0);
        fx.t = t0 + 100;
        let f2_len = 3 * u32::from(mss) + 400;
        let (f2_s, f2_e, _) = fx.tx_multi(f2_len, mss, false, true, 0);
        fx.t = t0 + 150;
        let (f3_s, f3_e, _) = fx.tx_multi(u32::from(mss), mss, true, false, 0);

        fx.t = t0 + 350;
        let f0_rem = f0_s.wrapping_add(2 * u32::from(mss));
        assert!(matches!(fx.rx_ack(f0_rem), FastPathPipeRxOutcome::FastPureAck { acked_segs: 2, in_flight_segs: 4, .. }));
        let (b0, b1, b2, b3) = (vec![0x10; 4 * usize::from(mss)], vec![0x20; 512], vec![0x30; f2_len as usize], vec![0x40; usize::from(mss)]);
        let slices = [
            FastPathFlightSlice { seq_start: f0_rem, seq_end: f0_e, payload: &b0, tx_instant: t0, seg_mss: mss },
            FastPathFlightSlice { seq_start: f1_s, seq_end: f1_e, payload: &b1, tx_instant: t0 + 50, seg_mss: 0 },
            FastPathFlightSlice { seq_start: f2_s, seq_end: f2_e, payload: &b2, tx_instant: t0 + 100, seg_mss: mss },
            FastPathFlightSlice { seq_start: f3_s, seq_end: f3_e, payload: &b3, tx_instant: t0 + 150, seg_mss: 0 },
        ];
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices));
        assert_eq!(fx.conn().fast_path_test_rack_shape(), (4, 10, (b0.len() + b1.len() + b2.len() + b3.len()) as u32, 10));
        assert_eq!(fx.conn().fast_path_test_snd_sml(), Seq(f2_e));
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();

        fx.t += 100;
        fx.send_sack_dupacks(f0_rem, (f2_s.wrapping_add(u32::from(mss)), f2_s.wrapping_add(2 * u32::from(mss))), 1, 0);
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();
        fx.t += 100;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, f3_e, ACK, fx.peer_wnd, ts, &[])).unwrap();
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();
        assert_eq!((fx.srv.transport_info(fx.sid).unwrap().unacked, fx.srv.transport_info(fx.sid).unwrap().ledger_valid), (0, true));
    }

    #[test]
    fn cubic_ca_fractional_window_gso_and_single_flight_cwnd_limited_growth() {
        let mut cc = fp_cfg(true, false);
        cc.connection.mss = 8960; cc.connection.receive_capacity = 2 << 20; cc.connection.send_capacity = 2 << 20; cc.max_buffer_bytes = 16 << 20;
        let mut sc = cubic_cfg(true, false, 2 << 20);
        sc.connection.mss = 8960;
        let mut fx = Fx::new(cc, sc);
        let mtu_p = 8980u16;
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.arm(1, mtu_p);
        let mss = fx.hot().mss;
        fx.t += 5_000;
        fx.grow_cwnd_to(10 * u32::from(mss));
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());

        // Part A: 3-dupACK SACK loss -> CUBIC CA -> sustained fractional GSO cwnd growth.
        fx.t += 1_000;
        fx.srv.on_timeout(fx.t, 16).unwrap();
        fx.srv.write(fx.sid, &vec![0x33u8; 9 * usize::from(mss)]).unwrap();
        let sent9 = drain_tx_sized(&mut fx.srv, fx.t, 16_384);
        let starts: Vec<u32> = sent9.iter().map(|(ip, b)| wire::parse_unchecked(*ip, b).unwrap().header.sequence).collect();
        for dup in 1..=3usize {
            fx.t += 200;
            fx.send_sack_dupacks(starts[0], (starts[1], starts[dup].wrapping_add(u32::from(mss))), 1, 0);
            let _ = drain_tx_sized(&mut fx.srv, fx.t, 16_384);
        }
        fx.t += 5_000;
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, starts[0].wrapping_add(9 * u32::from(mss)), ACK, fx.peer_wnd, ts, &[])).unwrap();
        assert!(fx.srv.transport_info(fx.sid).unwrap().ssthresh < 9 * u32::from(mss));

        fx.arm(1, mtu_p);
        let (mut first_frac, mut frac_rounds, mut hdr) = (None, 0u32, [0u8; 32]);
        for _ in 0..25u32 {
            let lim = fx.srv.fast_path_tx_limits(fx.slot, fx.t).unwrap();
            if lim.cwnd % u32::from(mss) != 0 { first_frac.get_or_insert(lim.cwnd); frac_rounds += 1; }
            let mut rem = lim.cwnd / u32::from(mss);
            let max_segs = ((u32::from(u16::MAX) - 52) / u32::from(mss)).max(1);
            let mut ranges = Vec::new();
            while rem > 0 {
                let take = rem.min(max_segs);
                let prep = fx.srv.fast_path_tx_multi_prepare_pipelined(
                    fx.slot, fx.t, fx.t as u32, (fx.t / 1000) as u32,
                    take * u32::from(mss), mss, rem == take, take >= 2, 65_536, 0, 0, &mut hdr,
                ).unwrap();
                if rem == take && lim.cwnd % u32::from(mss) != 0 { assert!(prep.cwnd_limited); }
                let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(prep) else { panic!() };
                ranges.push((seq_start, seq_end));
                rem -= take;
            }
            fx.t += 25_000;
            for (s, e) in ranges {
                let mut pos = s;
                while pos != e {
                    pos = pos.wrapping_add(e.wrapping_sub(pos).min(u32::from(mss)));
                    assert!(matches!(fx.rx_ack(pos), FastPathPipeRxOutcome::FastPureAck { .. }));
                }
            }
        }
        assert!(frac_rounds >= 5 && fx.srv.fast_path_tx_limits(fx.slot, fx.t).unwrap().cwnd > first_frac.unwrap() + u32::from(mss));

        // Part B: Single-flight fractional window (`mss < cwnd < 2*mss`) grows when cwnd_limited.
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        fx.t += 1_000;
        fx.srv.on_timeout(fx.t, 16).unwrap();
        fx.srv.write(fx.sid, &[0x44u8; 4000]).unwrap();
        let rto_s = wire::parse_unchecked(s2c_ip(), &drain_tx_sized(&mut fx.srv, fx.t, 16_384)[0].1).unwrap().header.sequence;
        fx.t += 200_000; fx.srv.on_timeout(fx.t, 16).unwrap(); let _ = drain_tx_sized(&mut fx.srv, fx.t, 16_384);
        fx.t += 2_000_000; fx.srv.on_timeout(fx.t, 16).unwrap(); assert_eq!(drain_tx_sized(&mut fx.srv, fx.t, 16_384).len(), 1);
        fx.t += 10_000; fx.c_ts = fx.c_ts.wrapping_add(2210);
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, rto_s.wrapping_add(4000), ACK, fx.peer_wnd, ts, &[])).unwrap();
        fx.t += 1_000; fx.srv.on_timeout(fx.t, 16).unwrap();
        fx.srv.write(fx.sid, &vec![0x55u8; usize::from(mss)]).unwrap();
        let seg1_s = wire::parse_unchecked(s2c_ip(), &drain_tx_sized(&mut fx.srv, fx.t, 16_384)[0].1).unwrap().header.sequence;
        for &(dt, off, wnd) in &[(10_000u64, 4000u32, fx.peer_wnd), (1_000, u32::from(mss), 1), (1_000, u32::from(mss), fx.peer_wnd)] {
            fx.t += dt;
            let ts = fx.ts_opt();
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, seg1_s.wrapping_add(off), ACK, wnd, ts, &[])).unwrap();
        }
        let start_cwnd = fx.srv.transport_info(fx.sid).unwrap().cwnd;
        assert!(start_cwnd > u32::from(mss) && start_cwnd < 2 * u32::from(mss));
        fx.arm(1, mtu_p);
        assert!(!fx.srv.fast_path_tx_multi_prepare_pipelined(fx.slot, fx.t, fx.t as u32, (fx.t / 1000) as u32, u32::from(mss), mss, true, false, 0, 0, 0, &mut hdr).unwrap().cwnd_limited);
        let bulk = fx.srv.fast_path_tx_multi_prepare_pipelined(fx.slot, fx.t, fx.t as u32, (fx.t / 1000) as u32, u32::from(mss), mss, false, false, 65_536, 0, 0, &mut hdr).unwrap();
        assert!(bulk.cwnd_limited && bulk.seg_count == 1 && bulk.in_flight_segs == 1);
        let FastPathPipeTxOutcome::Fast { seq_end, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(bulk) else { panic!() };
        assert!(pipe_slot_cc_active(&fx.hot()));
        fx.t += 10_000;
        assert!(matches!(fx.rx_ack(seq_end), FastPathPipeRxOutcome::FastPureAck { .. }));
        assert!(fx.srv.fast_path_tx_limits(fx.slot, fx.t).unwrap().cwnd > start_cwnd);
    }

    #[test]
    fn parked_slot_cold_input_drops_segments_without_feeding_stale_connection() {
        let mut fx = Fx::armed(true, false);
        let cold_rcv0 = fx.conn().fast_path_test_receive_next();
        fx.t += 100;
        assert!(matches!(fx.rx_data(b"0123456789abcdef"), FastPathPipeRxOutcome::FastData { .. }));
        let (r_s, r_e, _) = fx.tx(64);
        let t_tx = fx.t;
        fx.t += 50;
        let s0 = build_cli_seg(cold_rcv0.0, fx.c_ack, ACK, fx.peer_wnd, Some((fx.c_ts, 0)), b"stale-seg-000000");
        let s1 = build_cli_seg(cold_rcv0.0.wrapping_add(16), fx.c_ack, ACK, fx.peer_wnd, Some((fx.c_ts + 1, 0)), b"stale-seg-111111");
        let s2 = build_cli_seg(cold_rcv0.0.wrapping_add(32), fx.c_ack, ACK | PSH, fx.peer_wnd, Some((fx.c_ts + 2, 0)), b"stale-seg-222222");
        let mk_bs = |raw: &'static [u8]| raw;
        let _ = mk_bs;
        let mut batch = [
            crate::BatchSegment { ip: c2s_ip(), traffic_class: 0, tcp: &s0, metadata: Default::default(), backing: Some(crate::RxFrame::copy_from_slice(&s0)), rss_hash: 0 },
            crate::BatchSegment { ip: c2s_ip(), traffic_class: 0, tcp: &s1, metadata: Default::default(), backing: Some(crate::RxFrame::copy_from_slice(&s1)), rss_hash: 0 },
            crate::BatchSegment { ip: c2s_ip(), traffic_class: 0, tcp: &s2, metadata: Default::default(), backing: Some(crate::RxFrame::copy_from_slice(&s2)), rss_hash: 0 },
        ];
        let sum = fx.srv.input_batch(fx.t, &mut batch).unwrap();
        assert_eq!((sum.processed, sum.dropped, fx.srv.drop_counts()[crate::DropReason::FastPathSyncPending]), (0, 3, 3));
        assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.conn().fast_path_test_receive_next() == cold_rcv0);

        fx.t += 50;
        let single = build_cli_seg(cold_rcv0.0, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((fx.c_ts + 3, 0)), b"single-stale-pkt");
        let mut backing = Some(crate::RxFrame::copy_from_slice(&single));
        assert_eq!(fx.srv.input_ipv4_tcp_with_hash(fx.t, CLIENT_IP, SERVER_IP, 0, 0, &single, Some(&mut backing), Default::default()).unwrap(), crate::InputDisposition::Dropped);
        assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathSyncPending], 4);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[FastPathFlightSlice { seq_start: r_s, seq_end: r_e, payload: &[0x55u8; 64], tx_instant: t_tx, seg_mss: 0 }]));
        assert!(!fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.conn().fast_path_test_receive_next() == Seq(fx.c_seq) && fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind] == 0);
    }

    #[test]
    fn fast_path_sync_from_hot_fails_closed_on_backward_or_refused_reset_start() {
        let assert_aborted = |fx: &Fx, expected_rcv: Seq| {
            assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind], 1);
            assert!(!fx.hot().fast_ok() && !fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.srv.fast_path_slot_is_closed(fx.slot));
            assert_eq!((fx.srv.fast_path_active_count(), fx.srv.fast_path_live, fx.srv.state(fx.sid).unwrap()), (0, 0, State::Closed));
            assert_eq!((fx.conn().close_reason(), fx.conn().fast_path_test_receive_next()), (Some(crate::CloseReason::Aborted), expected_rcv));
        };
        // Case 1: Empty cold queue with hot.rcv_nxt < cold.receive.next().
        let mut fx = Fx::armed(true, false);
        fx.t += 100;
        assert!(matches!(fx.rx_data(&[0x11u8; 64]), FastPathPipeRxOutcome::FastData { .. }));
        assert!(fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).is_some());
        fx.arm(1, 1480);
        let rcv_before = fx.conn().fast_path_test_receive_next();
        fx.srv.hot_fast_path[fx.sid.index()].rcv_nxt = rcv_before.0.wrapping_sub(32);
        assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(fx.sid.index(), FastPathExitReason::ApiControl).is_none());
        assert_aborted(&fx, rcv_before);
        assert!(drain_tx(&mut fx.srv, fx.t + 10).iter().any(|(ip, s)| wire::parse_unchecked(*ip, s).is_ok_and(|p| p.header.flags & wire::RST != 0)));

        // Case 2: Non-empty cold receive queue refuses even forward jump.
        let mut fx2 = Fx::armed(true, false);
        let hot0 = fx2.hot();
        assert!(fx2.srv.fast_path_sync_to_cold_slot(fx2.slot as usize).is_some());
        fx2.t += 100;
        fx2.srv.input(fx2.t, c2s_ip(), &build_cli_seg(hot0.rcv_nxt, hot0.snd_nxt, ACK | PSH, hot0.peer_wnd_wire, Some((hot0.ts_recent.wrapping_add(1), 0)), &[0x22u8; 32])).unwrap();
        let rcv_before2 = fx2.conn().fast_path_test_receive_next();
        let mut corrupt = hot0;
        corrupt.rcv_nxt = rcv_before2.0.wrapping_add(16);
        corrupt.hot_flags |= FAST_PATH_OK;
        fx2.srv.hot_fast_path[fx2.sid.index()] = corrupt;
        fx2.srv.record_fast_path_graduation(fx2.sid.index());
        assert!(fx2.srv.fast_path_sync_to_cold_slot_with_reason(fx2.sid.index(), FastPathExitReason::ApiControl).is_none());
        assert_aborted(&fx2, rcv_before2);

        // Case 3: Fail-closed abort during live-flight inject_flights.
        let mut fx3 = Fx::armed(true, false);
        fx3.t += 100;
        assert!(matches!(fx3.rx_data(&[0x33u8; 32]), FastPathPipeRxOutcome::FastData { .. }));
        let (r_s, r_e, _) = fx3.tx(64);
        assert!(fx3.srv.fast_path_sync_to_cold_slot(fx3.sid.index()).is_none());
        let cold_rcv = fx3.conn().fast_path_test_receive_next();
        fx3.srv.hot_fast_path[fx3.sid.index()].rcv_nxt = cold_rcv.0.wrapping_sub(16);
        assert!(fx3.srv.fast_path_inject_flights(fx3.slot, &[FastPathFlightSlice { seq_start: r_s, seq_end: r_e, payload: &[0x77u8; 64], tx_instant: fx3.t, seg_mss: 0 }]));
        assert_aborted(&fx3, cold_rcv);
    }

    #[test]
    fn asymmetric_mss_rx_accepts_up_to_receive_mss_offer_and_rejects_oversize() {
        for timestamps in [true, false] {
            let (exp_send, rcv_offer) = (if timestamps { 1448u16 } else { 1460 }, 8960u16);
            let jumbo_ts = if timestamps { 8948usize } else { 8960 };
            let mut cc = fp_cfg(timestamps, false);
            cc.connection.receive_capacity = 262_144; cc.connection.send_capacity = 262_144;
            let mut sc = fp_cfg(timestamps, false);
            sc.connection.mss = rcv_offer; sc.connection.receive_capacity = 65_536; sc.connection.receive_capacity_max = 65_536; sc.connection.send_capacity = 262_144;
            let mut fx = Fx::new(cc, sc);
            fx.arm(1, 8980);
            assert_eq!((fx.hot().mss, fx.srv.fast_path_cold_meta[fx.slot as usize].rcv_mss), (exp_send, rcv_offer));
            fx.t += 100;
            assert!(matches!(fx.rx_data(&vec![0x5Au8; jumbo_ts]), FastPathPipeRxOutcome::FastData { payload_len, .. } if usize::from(payload_len) == jumbo_ts));
            fx.t += 100;
            assert!(matches!(fx.rx_data(&vec![0xA5u8; usize::from(rcv_offer)]), FastPathPipeRxOutcome::FastData { payload_len, .. } if payload_len == rcv_offer));
            fx.t += 100;
            assert_eq!(fx.rx_data(&vec![0xCCu8; usize::from(rcv_offer) + 1]), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PayloadTooLarge));
        }
    }
}
