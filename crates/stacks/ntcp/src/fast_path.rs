//! 1-cache-line (64 B) established IPv4/TCP fast path for `ntcp`.
use crate::{ConnectionId, Endpoint, Instant, wire};

pub const FAST_PATH_NONE_U16: u16 = u16::MAX;
pub const FAST_PATH_MAX_PIPE_FLIGHT: u16 = 1024;
pub(crate) const FAST_PATH_RETX_SLOT_BYTES: u16 = 1460;
pub const FAST_PATH_MIN_RTT_COLD: u16 = u16::MAX;
/// What an unread frame counts beside its truesize, in the adapter as in the stack's own queue.
pub const FAST_PATH_RX_ENTRY_TRUESIZE: usize = crate::rx_queue::RX_ENTRY_TRUESIZE;

#[inline(always)]
pub(crate) const fn fast_path_allows_gso_flights(eff_mss: u16, max_payload_per_flight: u16) -> bool {
    max_payload_per_flight > FAST_PATH_RETX_SLOT_BYTES && max_payload_per_flight > eff_mss
}

#[inline(always)]
pub(crate) const fn fast_path_max_window(eff_mss: u16, max_payload_per_flight: u16) -> u32 {
    let max_flight = if fast_path_allows_gso_flights(eff_mss, max_payload_per_flight) || eff_mss >= max_payload_per_flight {
        max_payload_per_flight
    } else {
        eff_mss
    };
    (FAST_PATH_MAX_PIPE_FLIGHT as u32).saturating_mul(max_flight as u32)
}

const PIPE_SLOT_CC_ACTIVE: u16 = 1 << 15;
pub(crate) const PIPE_SLOT_WND_REM: u16 = 1 << 14;
const PIPE_SLOT_MULTI_RX: u16 = 1 << 13;
const PIPE_SLOT_SINGLE_RX_LEN: u16 = 1 << 12;
const PIPE_SLOT_COUNT_MASK: u16 = 0x0fff;
const FAST_PATH_STRICT_TS_BUDGET_THRESH: u32 = 1 << 22;
const FAST_PATH_TS_BUDGET_HEADROOM: u32 = 2 << 20;

pub const FAST_PATH_OK: u32 = 1 << 0;
pub const FAST_PATH_FLAG_TIMESTAMPS: u32 = 1 << 1;
pub const FAST_PATH_FLAG_SCALING: u32 = 1 << 2;
pub const FAST_PATH_FLAG_HAS_FLIGHT: u32 = 1 << 3;
pub const FAST_PATH_FLAG_ACK_PENDING: u32 = 1 << 4;
pub const FAST_PATH_FLAG_ACK_DELAYED: u32 = 1 << 5;
pub const FAST_PATH_FLAG_HAS_COLD: u32 = 1 << 6;
pub const FAST_PATH_FLAG_TX_CSUM_OFFLOAD: u32 = 1 << 7;

pub const FAST_PATH_STATE_SHIFT: u32 = 8;
pub const FAST_PATH_STATE_MASK: u32 = 0xF << FAST_PATH_STATE_SHIFT;
pub const FAST_PATH_LOCAL_SCALE_SHIFT: u32 = 12;
pub const FAST_PATH_LOCAL_SCALE_MASK: u32 = 0xF << FAST_PATH_LOCAL_SCALE_SHIFT;
pub const FAST_PATH_PEER_SCALE_SHIFT: u32 = 16;
pub const FAST_PATH_PEER_SCALE_MASK: u32 = 0xF << FAST_PATH_PEER_SCALE_SHIFT;
pub const FAST_PATH_CFG_ID_SHIFT: u32 = 20;
pub const FAST_PATH_CFG_ID_MASK: u32 = 0xF << FAST_PATH_CFG_ID_SHIFT;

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
pub(crate) const FAST_PATH_FLAG_RCV_GROW_NEEDED: u32 = 1 << 31;

const PRED_HDR_MASK: u32 = 0xfff7_0000;
const ALIGNED_TSOPT_WORD: u32 = 0x0101_080a;
const ALIGNED_TSOPT_WIRE: u32 = ALIGNED_TSOPT_WORD.to_be();
const MAX_FAST_RTT_US: u32 = 60_000_000;
const MAX_FAST_NS_RTT_US: u32 = 2_000_000;

#[inline(always)]
fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

#[cold]
#[inline(never)]
fn parse_alt_12b_tsopt(opt: &[u8; 12]) -> Option<(u32, u32)> {
    if opt[0] == 0x08 && opt[1] == 0x0a && (opt[10] == 0 || (opt[10] == 1 && opt[11] <= 1)) {
        return Some((be_u32(opt, 2), be_u32(opt, 6)));
    }
    if opt[0] == 1 && opt[1] == 0x08 && opt[2] == 0x0a && opt[11] <= 1 {
        return Some((be_u32(opt, 3), be_u32(opt, 7)));
    }
    None
}

#[inline(always)]
fn smooth_u32<const SHIFT: u32>(old: u32, sample: u32) -> u32 {
    (i64::from(old) + ((i64::from(sample) - i64::from(old)) >> SHIFT)) as u32
}

#[inline(always)]
fn fast_tcp_hdr_len(hot_flags: u32) -> u8 {
    if (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0 { 32 } else { 20 }
}

/// Bit-exact unsigned division `x / 16_000` for all `x: u32` using a 64-bit
/// reciprocal multiply-shift (`ceil(2^45 / 16_000) = 2_199_023_256`).
#[inline(always)]
const fn div_16000(x: u32) -> u32 {
    ((x as u64).wrapping_mul(2_199_023_256) >> 45) as u32
}

#[inline(always)]
fn update_fast_rtt_inner<const IS_NS: bool, const CLEAR_ZERO_RTT_BLOCK: bool>(
    hot: &mut HotFastPathConn,
    flags: &mut u32,
    rtt_ticks: u32,
    rto_margin_ticks: u32,
) {
    debug_assert_eq!((*flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0, IS_NS);
    debug_assert!(rto_margin_ticks >= 1);
    debug_assert!(CLEAR_ZERO_RTT_BLOCK || (*flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) == 0);
    let (srtt, var) = if (*flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
        let old = hot.srtt_ticks;
        (smooth_u32::<3>(old, rtt_ticks), smooth_u32::<2>(hot.rttvar_ticks, old.abs_diff(rtt_ticks)))
    } else {
        core::hint::cold_path();
        (rtt_ticks, rtt_ticks >> 1)
    };
    hot.srtt_ticks = srtt;
    hot.rttvar_ticks = var;
    *flags |= FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED;
    if rtt_ticks == 0 {
        *flags |= FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
    } else if CLEAR_ZERO_RTT_BLOCK {
        *flags &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
    }
    let rto_ticks = srtt.saturating_add(var.saturating_mul(4).max(rto_margin_ticks));
    let rto_16us = if IS_NS { div_16000(rto_ticks) } else { rto_ticks >> 4 };
    hot.rto_16us = rto_16us.min(u32::from(u16::MAX)) as u16;
}

/// What the reads and the segments of a fast connection with unread data ask of its `Connection`,
/// whose lines are cold by then. A copy, renewed whenever the original changes:
/// [`Endpoint::fast_path_renew_receive_view`].
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct FastPathReceiveView {
    pub(crate) capacity: usize,
    /// The payload and the truesize of a segment, as measured.
    pub(crate) scaling: (u32, u32),
    pub(crate) ssthresh: u32,
    /// The least a window has to open for a new edge.
    pub(crate) window_threshold: u32,
    /// While more than this is still offered, no read calls for a window update.
    pub(crate) read_window_cutoff: u32,
    /// The stack holds unread data.
    pub(crate) unread: bool,
}

impl FastPathReceiveView {
    /// The window field for a segment, with `old` octets still offered and `unread_rmem` of the
    /// receive memory taken.
    fn select_window(&self, old: u32, shift: u8, unread_rmem: usize) -> u16 {
        let unit = 1u32 << shift;
        let free = self.capacity.saturating_sub(crate::connection::win_from_space(self.scaling, unread_rmem));
        let quota = (free.min(u32::MAX as usize) as u32).min(self.ssthresh);
        let retained = (old >> shift).min(u32::from(u16::MAX));
        let candidate = (quota >> shift).min(u32::from(u16::MAX));
        if candidate <= retained {
            return retained as u16;
        }
        let old_field = (old + (unit - 1)) >> shift;
        debug_assert!(old_field <= candidate);
        if (candidate << shift) - old >= self.window_threshold { candidate as u16 } else { old_field as u16 }
    }
}

/// 1-cache-line (64 B) established fast-path connection state.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct HotFastPathConn {
    pub wire_ports: u32,
    pub ipv4_dst: u32,
    pub peer_wnd_wire: u16,
    pub last_rx_delta_us: u16,
    pub hot_flags: u32,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub ts_recent: u32,
    pub ts_offset: u32,
    pub last_tx_us: u32,
    pub srtt_ticks: u32,
    pub rttvar_ticks: u32,
    pub rto_16us: u16,
    pub min_rtt_us: u16,
    pub mss: u16,
    pub rcv_wnd_wire: u16,
    pub pseudo_sum: u16,
    pub neigh_id: u16,
    pub tx_slot: u16,
    pub rcv_wnd_deficit: u16,
}

impl Default for HotFastPathConn {
    fn default() -> Self {
        Self {
            wire_ports: 0, ipv4_dst: 0, peer_wnd_wire: 0, last_rx_delta_us: u16::MAX,
            hot_flags: 0, snd_una: 0, snd_nxt: 0, rcv_nxt: 0, ts_recent: 0, ts_offset: 0,
            last_tx_us: 0, srtt_ticks: 0, rttvar_ticks: 0, rto_16us: 0,
            min_rtt_us: FAST_PATH_MIN_RTT_COLD, mss: 0, rcv_wnd_wire: 0, pseudo_sum: 0,
            neigh_id: FAST_PATH_NONE_U16, tx_slot: FAST_PATH_NONE_U16, rcv_wnd_deficit: 0,
        }
    }
}

impl HotFastPathConn {
    #[inline(always)] pub const fn fast_ok(&self) -> bool { (self.hot_flags & FAST_PATH_OK) != 0 }
    #[inline(always)] pub const fn has_flight(&self) -> bool { (self.hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0 }
    #[inline(always)] pub const fn flight_bytes(&self) -> u32 { self.snd_nxt.wrapping_sub(self.snd_una) }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<HotFastPathConn>() == 64 && align_of::<HotFastPathConn>() == 64);
    assert!(offset_of!(HotFastPathConn, wire_ports) == 0 && offset_of!(HotFastPathConn, ipv4_dst) == 4);
    assert!(offset_of!(HotFastPathConn, peer_wnd_wire) == 8 && offset_of!(HotFastPathConn, last_rx_delta_us) == 10 && offset_of!(HotFastPathConn, hot_flags) == 12);
    assert!(offset_of!(HotFastPathConn, snd_una) == 16 && offset_of!(HotFastPathConn, snd_nxt) == 20 && offset_of!(HotFastPathConn, rcv_nxt) == 24);
    assert!(offset_of!(HotFastPathConn, ts_recent) == 28 && offset_of!(HotFastPathConn, ts_offset) == 32 && offset_of!(HotFastPathConn, last_tx_us) == 36);
    assert!(offset_of!(HotFastPathConn, srtt_ticks) == 40 && offset_of!(HotFastPathConn, rttvar_ticks) == 44 && offset_of!(HotFastPathConn, rto_16us) == 48);
    assert!(offset_of!(HotFastPathConn, min_rtt_us) == 50 && offset_of!(HotFastPathConn, mss) == 52 && offset_of!(HotFastPathConn, rcv_wnd_wire) == 54);
    assert!(offset_of!(HotFastPathConn, pseudo_sum) == 56 && offset_of!(HotFastPathConn, neigh_id) == 58 && offset_of!(HotFastPathConn, tx_slot) == 60 && offset_of!(HotFastPathConn, rcv_wnd_deficit) == 62);
};

/// 8-byte IPv4/TCP demux key matching `HotFastPathConn::{ipv4_dst, wire_ports}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct FastPathDemuxKey {
    pub peer_ipv4_be: u32,
    pub wire_ports: u32,
}

impl FastPathDemuxKey {
    #[inline(always)]
    pub const fn as_u64(self) -> u64 { (self.peer_ipv4_be as u64) | ((self.wire_ports as u64) << 32) }
}

macro_rules! reason_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident ($count:expr) { $($var:ident = $idx:expr => $label:expr),+ $(,)? }) => {
        $(#[$meta])*
        #[repr(u8)]
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        $vis enum $name { $($var = $idx),+ }
        impl $name {
            pub const COUNT: usize = $count;
            pub const ALL: [Self; Self::COUNT] = [$(Self::$var),+];
            #[inline(always)] pub const fn index(self) -> usize { self as usize }
            pub const fn name(self) -> &'static str { match self { $(Self::$var => $label),+ } }
        }
    };
}

reason_enum! {
    /// Structured fallback reason for `Endpoint::fast_path_rx_accept_pipelined`.
    pub enum FastPathRxFallbackReason(16) {
        SlotNotFast = 0 => "slot_not_fast",
        TupleMismatch = 1 => "tuple_mismatch",
        HeaderFlagsOrOptions = 2 => "header_flags_or_options",
        SeqOutOfOrder = 3 => "seq_out_of_order",
        AckOutOfRange = 4 => "ack_out_of_range",
        DuplicateAck = 5 => "duplicate_ack",
        PawsFailed = 6 => "paws_failed",
        PeerWindowSmall = 7 => "peer_window_small",
        PayloadTooLarge = 8 => "payload_too_large",
        ReceiveWindowExhausted = 9 => "receive_window_exhausted",
        RxQueueDepthLimit = 10 => "rx_queue_depth_limit",
        DrsGrowNeeded = 11 => "drs_grow_needed",
        AdaptiveAckImmediate = 12 => "adaptive_ack_immediate",
        RttRangeOrClock = 13 => "rtt_range_or_clock",
        DelayedAckThreshold = 14 => "delayed_ack_threshold",
        NoMemory = 15 => "no_memory",
    }
}

reason_enum! {
    /// Structured fallback reason for fast-path TX prepare/emit calls.
    pub enum FastPathTxFallbackReason(10) {
        SlotNotFast = 0 => "slot_not_fast",
        PayloadLenInvalid = 1 => "payload_len_invalid",
        NoEgress = 2 => "no_egress",
        IdleRestart = 3 => "idle_restart",
        CwndOrWindowLimited = 4 => "cwnd_or_window_limited",
        FlightQueueFull = 5 => "flight_queue_full",
        UnreadRxPending = 6 => "unread_rx_pending",
        PacingBlocked = 7 => "pacing_blocked",
        RetxRingFull = 8 => "retx_ring_full",
        TimestampBudgetExceeded = 9 => "timestamp_budget_exceeded",
    }
}

reason_enum! {
    /// Structured reason why a connection exited `FAST_PATH_OK`.
    pub enum FastPathExitReason(14) {
        RxFallback = 0 => "rx_fallback",
        TxFallback = 1 => "tx_fallback",
        RetxRingEviction = 2 => "retx_ring_eviction",
        PtoPromotion = 3 => "pto_promotion",
        DelackPromotion = 4 => "delack_promotion",
        IcmpPtb = 5 => "icmp_ptb",
        ApiControl = 6 => "api_control",
        MemoryPressure = 7 => "memory_pressure",
        EgressInvalidated = 8 => "egress_invalidated",
        EndpointColdInput = 9 => "endpoint_cold_input",
        EndpointColdOutput = 10 => "endpoint_cold_output",
        EndpointColdTimer = 11 => "endpoint_cold_timer",
        EndpointColdControl = 12 => "endpoint_cold_control",
        ConnectionClosed = 13 => "connection_closed",
    }
}

reason_enum! {
    /// Structured reason why a fast-path graduation attempt was rejected.
    pub enum FastPathGraduateRejectReason(17) {
        InactiveSlot = 0 => "inactive_slot",
        WriteWaiting = 1 => "write_waiting",
        PendingFastState = 2 => "pending_fast_state",
        NotEstablishedOrClosing = 3 => "not_established_or_closing",
        NotPlainIpv4 = 4 => "not_plain_ipv4",
        MemoryPressureOrResource = 5 => "memory_pressure_or_resource",
        OutputReserved = 6 => "output_reserved",
        SendOrFlightIneligible = 7 => "send_or_flight_ineligible",
        ReceiveQueueOrSack = 8 => "receive_queue_or_sack",
        RecoveryOrEcn = 9 => "recovery_or_ecn",
        WindowExceedsFastCap = 10 => "window_exceeds_fast_cap",
        WindowOrCwndSmall = 11 => "window_or_cwnd_small",
        SocketOrFeatureIneligible = 12 => "socket_or_feature_ineligible",
        TimebaseOrRttRange = 13 => "timebase_or_rtt_range",
        RetxRingFull = 14 => "retx_ring_full",
        EgressPrepareFailed = 15 => "egress_prepare_failed",
        DemuxTableFull = 16 => "demux_table_full",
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

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FastPathEndpointDiag {
    pub(crate) graduations: u64,
    pub(crate) exits: [u64; FastPathExitReason::COUNT],
    pub(crate) graduate_rejects: [u64; FastPathGraduateRejectReason::COUNT],
}

/// One unacknowledged pipelined fast-path TX flight slice (scalar or GSO).
#[derive(Clone, Copy, Debug)]
pub struct FastPathFlightSlice<'a> {
    pub seq_start: u32,
    pub seq_end: u32,
    pub payload: &'a [u8],
    pub tx_instant: Instant,
    pub seg_mss: u16,
}

impl FastPathFlightSlice<'_> {
    pub(crate) const fn flight_len(&self) -> usize {
        self.seq_end.wrapping_sub(self.seq_start) as usize
    }

    #[inline(always)]
    pub const fn wire_seg_count(&self) -> usize {
        if self.gso_size() != 0 { self.flight_len().div_ceil(self.seg_mss as usize) } else { 1 }
    }

    #[inline(always)]
    pub(crate) const fn gso_size(&self) -> u16 {
        if (self.seg_mss as usize) < self.flight_len() { self.seg_mss } else { 0 }
    }
}

/// What to reserve before taking any ranges. Copies on opposite sides of a gap need
/// distinct send entries even when they both fit in the same chunk.
#[derive(Clone, Copy, Default)]
pub(crate) struct FastPathTx {
    pub(crate) bytes: usize,
    pub(crate) wire_segs: usize,
    pub(crate) copied: usize,
    pub(crate) extra_entries: usize,
}

impl FastPathTx {
    pub(crate) fn checked(flights: &[FastPathFlightSlice<'_>], ranges: usize) -> Option<Self> {
        let mut seq = flights.first().map_or(0, |f| f.seq_start);
        let (mut bytes, mut wire_segs, mut copied) = (0usize, 0usize, 0usize);
        let (mut runs, mut copying, mut gaps) = (0usize, false, 0usize);
        for f in flights {
            let (len, segs) = (f.flight_len(), f.wire_seg_count());
            if len == 0 || f.seq_start != seq || segs > usize::from(u16::MAX) { return None; }
            if f.payload.is_empty() {
                gaps += 1;
                copying = false;
            } else {
                if f.payload.len() != len { return None; }
                copied = copied.checked_add(len)?;
                runs += usize::from(!copying);
                copying = true;
            }
            bytes = bytes.checked_add(len)?;
            wire_segs = wire_segs.checked_add(segs)?;
            seq = f.seq_end;
        }
        if ranges < gaps || ranges > bytes - copied { return None; }
        Some(Self { bytes, wire_segs, copied, extra_entries: ranges.checked_add(runs.saturating_sub(1))? })
    }
}

/// What became of a handover to the general path: of flights (`Endpoint::fast_path_inject_flights`)
/// or of unread data (`Endpoint::fast_path_inject_unread_rx_batch`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum FastPathInjectOutcome {
    /// The general path has all of it, or the connection was over already: the caller drops its
    /// records.
    Done,
    /// No memory. The connection waits, parked: the caller keeps its records and offers them again.
    NoMemory,
    /// The flights, the unread data or the receive edge contradict the connection's sequence state,
    /// which no retry mends: the connection was aborted and counted
    /// (`DropReason::{FastPathFlightMismatch, FastPathRxRewind}`), and the caller drops its records.
    Contradiction,
}

/// One clean original in-flight reply extracted during live-flight graduation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathExtractedFlight {
    pub seq_start: u32,
    pub seq_end: u32,
    pub tx_instant: Instant,
    pub payload_offset: u32,
    pub payload_len: u16,
    pub seg_mss: u16,
}

/// Outcome of `Endpoint::fast_path_rx_accept_pipelined`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastPathPipeRxOutcome {
    FastData {
        slot: u32,
        payload_offset: u16,
        payload_len: u16,
        acked_to: u32,
        acked_bytes: u32,
        acked_segs: u32,
        retired_flights: u16,
        partial_trimmed_bytes: u32,
        in_flight_segs: u16,
        need_immediate_ack: bool,
    },
    FastPureAck {
        slot: u32,
        acked_to: u32,
        acked_bytes: u32,
        acked_segs: u32,
        retired_flights: u16,
        partial_trimmed_bytes: u32,
        in_flight_segs: u16,
    },
    SlowPath(FastPathRxFallbackReason),
}

/// Outcome of fast-path TX reply or pure ACK commit.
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

/// Outcome of fused single-borrow `Endpoint::fast_path_tx_reply_with`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastPathPipeTxWithOutcome<E> {
    Committed { seq_start: u32, seq_end: u32 },
    EmitAborted,
    Fallback(FastPathTxFallbackReason),
    EmitErr(E),
}

/// Read-only prepared fast-path TX reply token for two-phase submission.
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
    pub(crate) burst_ts_tick: u32,
    pub(crate) reply_len: u16,
    pub(crate) next_deficit_u32: u32,
}

/// Read-only prepared fast-path pure ACK token for two-phase submission.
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

/// Read-only TCP transmission bounds snapshot for multi-segment / GSO / paced TX.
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

/// Read-only prepared multi-segment or GSO TX token for two-phase submission.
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
    pub(crate) burst_ts_tick: u32,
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
    pub(crate) ts_recent_at: Instant,
    pub(crate) last_ts_tick: u64,
    pub(crate) ts_tick_bytes: u32,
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

#[derive(Clone, Copy, Debug)]
pub(crate) struct FastPathPipeFlightMeta {
    pub(crate) seq_start: u32,
    pub(crate) seq_end: u32,
    pub(crate) tx_instant: Instant,
    pub(crate) seg_mss: u16,
    pub(crate) seg_count: u16,
    pub(crate) ip_len: u16,
    pub(crate) tail_ip_len: u16,
}

const _: () = { assert!(core::mem::size_of::<FastPathPipeFlightMeta>() == 24); };

/// Snapshot synchronized from `HotFastPathConn` back into cold `Connection` state.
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

/// What a connection on the fast path, or parked, received there.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastPathReceived {
    pub(crate) enter_rcv_nxt: crate::seq::Seq,
    pub(crate) rcv_nxt: crate::seq::Seq,
    /// None if `rcv_nxt` lies before `enter_rcv_nxt`.
    pub(crate) octets: Option<u64>,
    pub(crate) window: u32,
    pub(crate) last_rx: Instant,
}

/// Why `Connection::fast_path_inject_unread_rx_batch` took no frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FastPathAppendError { NoMemory, Contradiction }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FastPathSyncResult { NotFast, Synced(FastPathSlowSync), Aborted }

/// Why `Connection::fast_path_stage_flights` took no flight.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FastPathStageError {
    NoMemory { old_charge: usize, new_charge: usize },
    Contradiction,
}

/// The timers of a parked connection, whose flights the stack doesn't have.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ParkedTimer {
    /// The last progress or, if it was later, the last send before it was parked.
    since: Instant,
    /// The last ACK that found more in flight than the window had room for.
    window_at: Instant,
    /// Since when the peer has owed an answer, if it does.
    unanswered_since: Option<Instant>,
    /// The last parked send or cancellation of an expired, unsent persist probe.
    pub(crate) head_at: Instant,
    /// A closed-window timeout was selected but the probe has not left yet.
    pub(crate) probe_pending: bool,
    /// Only an ordinary resend can spend the first retry or expose the next hole.
    pub(crate) retry_end: Option<crate::seq::Seq>,
    /// After a parked send or pure reopen only the head timeout is known to be safe.
    pub(crate) rto_only: bool,
    /// How often the RTO is doubled, and `rtt_sample_after` since the last resend: once that has moved on,
    /// something was timed again, and the RTO is that of the estimate.
    pub(crate) backoff: u8,
    untimed: Instant,
    /// How many timeouts there were since the last progress, and how often the time between two questions
    /// is doubled that only ask for an answer.
    timeouts: u8,
    asked: u8,
}

/// What a parked connection has to do now (`Endpoint::fast_path_parked_timer`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum FastPathParkedTimer {
    Waits,
    /// To send its first unacknowledged segment again or, with nothing in flight, to ask for the window.
    Due,
    /// Nothing: its peer was silent for too long, and it is closed now.
    Ended,
}

/// Where a connection goes with octets that were never sent (`Endpoint::fast_path_stay_with_unsent`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum FastPathUnsent {
    /// To the stack, which has room for them.
    Leaves,
    /// It is on the fast path and sends them.
    Stays,
    /// It is parked, until the window of its peer has room for a segment.
    Waits,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct FastPathSlotMeta {
    pub(crate) neigh_id: Option<u16>,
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
    pub(crate) ts_recent_at: Instant,
    pub(crate) last_ts_tick: u64,
    pub(crate) ts_tick_bytes: u32,
    pub(crate) ts_synced_snd_nxt: u32,
    pub(crate) cc_synced_tx_delta: u64,
    pub(crate) rtt_sample_after: Instant,
    pub(crate) rcv_wnd_deficit_u32: u32,
    pub(crate) last_ack_progress_instant: Instant,
    pub(crate) pipe_mode: bool,
    pub(crate) sync_pending: bool,
    /// Back from being parked, with octets in the adapter that the stack has no room for.
    pub(crate) unsent_without_room: bool,
    pub(crate) parked: ParkedTimer,
    /// ACK progress at the return to the fast path with unsent data.
    acked_at_resume: u64,
    pub(crate) max_sent_ip_len: u16,
    pub(crate) max_acked_ip_len: u16,
    pub(crate) last_single_flight_ip_len: u16,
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
    pub(crate) graduations: u32,
    pub(crate) exits: u32,
    pub(crate) graduate_rejects: u32,
    pub(crate) last_exit_reason: Option<FastPathExitReason>,
    pub(crate) last_graduate_reject: Option<FastPathGraduateRejectReason>,
    pub(crate) pending_exit_reason: Option<FastPathExitReason>,
    pub(crate) in_flight_wire_segs: u32,
    pub(crate) pipe_flights: alloc::collections::VecDeque<FastPathPipeFlightMeta>,
}

#[inline(always)]
fn pipe_slot_in_flight(hot: &HotFastPathConn) -> u16 {
    if !hot.has_flight() { 0 } else if hot.tx_slot == FAST_PATH_NONE_U16 { 1 } else { hot.tx_slot & PIPE_SLOT_COUNT_MASK }
}
#[inline(always)]
fn pipe_slot_flag(hot: &HotFastPathConn, bit: u16) -> bool {
    hot.tx_slot != FAST_PATH_NONE_U16 && (hot.tx_slot & bit) != 0
}
#[inline(always)] fn pipe_slot_cc_active(hot: &HotFastPathConn) -> bool { pipe_slot_flag(hot, PIPE_SLOT_CC_ACTIVE) }
#[inline(always)] fn pipe_slot_wnd_rem(hot: &HotFastPathConn) -> bool { pipe_slot_flag(hot, PIPE_SLOT_WND_REM) }
#[inline(always)] fn pipe_slot_multi_rx(hot: &HotFastPathConn) -> bool { pipe_slot_flag(hot, PIPE_SLOT_MULTI_RX) }
#[inline(always)]
fn pipe_slot_single_rx_len(hot: &HotFastPathConn) -> Option<u16> {
    if hot.tx_slot != FAST_PATH_NONE_U16 && (hot.tx_slot & PIPE_SLOT_SINGLE_RX_LEN) != 0 {
        debug_assert!(!hot.has_flight());
        Some(hot.tx_slot & PIPE_SLOT_COUNT_MASK)
    } else {
        None
    }
}

#[inline(always)]
fn us64_from_us32_anchor(anchor_us64: u64, us32: u32) -> u64 {
    let delta = us32.wrapping_sub(anchor_us64 as u32);
    if delta < 0x8000_0000 {
        anchor_us64.saturating_add(u64::from(delta))
    } else {
        anchor_us64.saturating_sub(u64::from(0u32.wrapping_sub(delta)))
    }
}

impl FastPathSlotMeta {
    #[inline]
    pub(crate) fn us64_from_us32(&self, us32: u32) -> u64 {
        us64_from_us32_anchor(self.enter_now_us64, us32)
    }

    #[inline]
    pub(crate) fn instant_from_us32(&self, us32: u32, tb: crate::CallerTimebase) -> Instant {
        tb.ticks_from_us(self.us64_from_us32(us32))
    }

    /// What was sent up to `now` is not timed. A backed-off RTO stays until something else is.
    fn time_only_after(&mut self, now: Instant) {
        self.parked.backoff = self.backoff_left();
        self.rtt_sample_after = self.rtt_sample_after.max(now.saturating_add(1));
        self.parked.untimed = self.rtt_sample_after;
    }

    /// Sending new data after a stay isn't ACK progress. Check for that only on exit
    /// from the fast path, so parked ACKs cannot restore a probe and hot ACKs need no extra work.
    fn rto_only(&self, una: u32) -> bool {
        self.parked.rto_only && (self.sync_pending || self.tx_acked_delta(una) == self.acked_at_resume)
    }

    fn reset_parked(&mut self, since: Instant, rto_only: bool) {
        self.parked = ParkedTimer {
            since, rto_only, backoff: self.backoff_left(), untimed: self.parked.untimed,
            ..Default::default()
        };
    }

    /// How often the RTO is still doubled since the connection was parked, now or earlier.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-5
    //= reason=The backoff outlasts a return to the fast path until a segment that was sent once is timed (Karn).
    //# Note that after retransmitting, once a new RTT measurement is
    //# obtained (which can only happen when new data has been sent and
    //# acknowledged), the computations outlined in Section 2 are performed,
    //# including the computation of RTO, which may result in "collapsing"
    //# RTO back down after it has been subject to exponential back off
    //# (rule 5.5).
    fn backoff_left(&self) -> u8 {
        if self.rtt_sample_after == self.parked.untimed { self.parked.backoff } else { 0 }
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

    #[inline]
    fn clear_pipe_flights(&mut self) {
        self.pipe_flights.clear();
        self.in_flight_wire_segs = 0;
        self.pipe_mode = false;
        self.last_ack_progress_instant = 0;
    }

    #[inline]
    fn resolve_last_rx_us(&self, hot: &HotFastPathConn) -> u32 {
        if (hot.hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0 {
            self.last_rx_us
        } else if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 && hot.last_rx_delta_us != u16::MAX {
            hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us))
        } else {
            hot.last_tx_us
        }
    }
}

#[inline(always)]
fn fold_pseudo_with_len(pseudo_sum: u16, tcp_len: u16) -> u16 {
    let sum = u32::from(pseudo_sum) + u32::from(tcp_len);
    let sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

/// Register-resident prepared fast-path TCP header (20 B base or 32 B with timestamps).
///
/// Allows zero-bounce direct serialization into in-place TX descriptors/mbufs
/// without zeroing or copying through a stack frame header buffer on the hot path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastPathTcpHdr {
    pub wire_ports: u32,
    pub seq: u32,
    pub ack: u32,
    pub word3: u32,
    pub csum_word: u32,
    pub ts_val: u32,
    pub ts_ecr: u32,
    pub header_len: u8,
}

impl FastPathTcpHdr {
    #[inline(always)]
    pub fn from_hot(
        hot: &HotFastPathConn,
        seq: u32,
        flags: u8,
        adv_wnd: u16,
        csum: u16,
        burst_ts_tick: u32,
    ) -> Self {
        let has_ts = (hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let word3 = ((if has_ts { 0x80u32 } else { 0x50u32 }) << 24)
            | (u32::from(flags) << 16)
            | u32::from(adv_wnd);
        Self {
            wire_ports: hot.wire_ports,
            seq,
            ack: hot.rcv_nxt,
            word3,
            csum_word: u32::from(csum) << 16,
            ts_val: burst_ts_tick.wrapping_add(hot.ts_offset),
            ts_ecr: hot.ts_recent,
            header_len: if has_ts { 32 } else { 20 },
        }
    }

    /// Serialize the 20 B base header (or 32 B header with aligned timestamps)
    /// directly into `dst`.
    ///
    /// Safe when `dst.len() == 20` for non-timestamp headers (including empty payloads).
    #[inline(always)]
    pub fn write_into(&self, dst: &mut [u8]) {
        debug_assert!(self.header_len == 20 || self.header_len == 32);
        debug_assert_eq!(dst.len(), usize::from(self.header_len));
        let base: &mut [u8; 20] = (&mut dst[..20]).try_into().expect("TCP header >= 20 B");
        base[0..4].copy_from_slice(&self.wire_ports.to_be_bytes());
        base[4..8].copy_from_slice(&self.seq.to_be_bytes());
        base[8..12].copy_from_slice(&self.ack.to_be_bytes());
        base[12..16].copy_from_slice(&self.word3.to_be_bytes());
        base[16..20].copy_from_slice(&self.csum_word.to_be_bytes());
        if self.header_len == 32 {
            let ts: &mut [u8; 12] = (&mut dst[20..32]).try_into().expect("TCP TS header == 32 B");
            ts[0..4].copy_from_slice(&ALIGNED_TSOPT_WORD.to_be_bytes());
            ts[4..8].copy_from_slice(&self.ts_val.to_be_bytes());
            ts[8..12].copy_from_slice(&self.ts_ecr.to_be_bytes());
        }
    }
}

#[inline(always)]
fn encode_fast_tcp_hdr(
    hot: &HotFastPathConn,
    seq: u32,
    flags: u8,
    adv_wnd: u16,
    csum: u16,
    burst_ts_tick: u32,
    out: &mut [u8; 32],
) -> u8 {
    let hdr = FastPathTcpHdr::from_hot(hot, seq, flags, adv_wnd, csum, burst_ts_tick);
    hdr.write_into(&mut out[..usize::from(hdr.header_len)]);
    hdr.header_len
}

#[inline(always)]
fn fast_snd_wnd(hot: &HotFastPathConn, meta: &FastPathSlotMeta) -> u32 {
    let peer_shift = (hot.hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
    (u32::from(hot.peer_wnd_wire) << peer_shift).saturating_add(u32::from(meta.snd_wnd_unscaled_rem))
}

#[inline(always)]
fn fast_idle_restart_due(hot: &HotFastPathConn, burst_now_us: u32) -> bool {
    (burst_now_us.wrapping_sub(hot.last_tx_us) >> 4) >= u32::from(hot.rto_16us)
}

impl Endpoint {
    #[inline(always)]
    pub fn fast_path_prefetch_demux(&self, key: FastPathDemuxKey, _rss_hash: u32, fdir_mark: u32) {
        if fdir_mark != 0 { self.fast_path_prefetch_hot(fdir_mark - 1); }
        else { self.fast_path_demux.prefetch_bucket(0, key); }
    }

    #[inline(always)]
    pub fn fast_path_prefetch_hot(&self, slot: u32) {
        if let Some(hot) = self.hot_fast_path.get(slot as usize) {
            crate::fast_path_demux::prefetch_read_t0((hot as *const HotFastPathConn).cast::<i8>());
        }
    }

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
        self.fast_path_demux.lookup(0, key)
    }

    #[inline(always)]
    pub fn fast_path_demux_lookup_sw(&self, key: FastPathDemuxKey) -> Option<u32> {
        self.fast_path_demux.lookup(0, key)
    }

    /// The octets a peer may still send into the window `hot` has offered.
    #[inline]
    fn fast_path_remaining_window(&self, idx: usize, hot: &HotFastPathConn) -> u32 {
        let local_shift = (hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        (u32::from(hot.rcv_wnd_wire) << local_shift).saturating_sub(self.fast_path_deficit(idx, hot))
    }

    #[inline(always)]
    fn fast_path_deficit(&self, idx: usize, hot: &HotFastPathConn) -> u32 {
        if hot.rcv_wnd_deficit == u16::MAX {
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32
        } else {
            u32::from(hot.rcv_wnd_deficit)
        }
    }

    #[inline(always)]
    fn fast_path_adv_window(&self, idx: usize, hot: &HotFastPathConn, unread_rx_truesize: u32, unread_rx_segs: u16) -> (u16, u32) {
        if unread_rx_segs == 0 && hot.rcv_wnd_deficit != u16::MAX {
            let local_shift = (hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
            let candidate = hot.rcv_wnd_wire;
            let deficit = u32::from(hot.rcv_wnd_deficit);
            let wnd_thresh = if (hot.hot_flags & FAST_PATH_FLAG_WND_THRESH_IS_MSS) != 0 {
                u32::from(hot.mss)
            } else {
                self.fast_path_cold_meta[idx].window_threshold
            };
            if deficit >= wnd_thresh {
                (candidate, 0)
            } else {
                let unit_mask = (1u32 << local_shift) - 1;
                (candidate - (deficit >> local_shift) as u16, deficit & !unit_mask)
            }
        } else {
            self.fast_path_compute_pipe_adv_window(idx, unread_rx_truesize, unread_rx_segs)
        }
    }

    /// Multi-in-flight pipelined RPC RX fast path (strictly 1-CL on 1-in-flight closed-loop hits).
    /// What it accepts counts as read at once; see [`Self::fast_path_rx_accept_queued`].
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.6
    //= reason=Fast-path header prediction enforces H1 (PAWS timestamp check) and H2 (in-sequence header check with TS.Recent update) before accepting, falling back to slow-path H3 on any mismatch or special condition.
    //# H1)  Check timestamp (same as step R1 above).
    //#
    //# H2)  Do header prediction: if the segment is next in sequence and if
    //# there are no special conditions requiring additional processing,
    //# accept the segment, record its timestamp, and skip H3.
    //#
    //# H3)  Process the segment normally, as specified in RFC 793.  This
    //# includes dropping segments that are outside the window and
    //# possibly sending acknowledgments, and queuing in-window,
    //# out-of-sequence segments.
    #[inline]
    pub fn fast_path_rx_accept_pipelined(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        key: FastPathDemuxKey,
        tcp_bytes: &[u8],
    ) -> FastPathPipeRxOutcome {
        self.fast_path_rx_accept_queued(slot, burst_now_us, key, tcp_bytes, || false)
    }

    /// [`Self::fast_path_rx_accept_pipelined`] for an adapter that queues what the application has not
    /// read. Only a segment that finds a measurement for the receive buffer due calls `defer`. With
    /// true, the adapter ends the measurement by [`Self::fast_path_measure_read`] after the next read,
    /// as Linux does: during a burst, even a reader that keeps up has not read. Until then the
    /// measurement stays due, and later segments may call `defer` again. With false, all that came
    /// counts as read, and the measurement ends here.
    #[inline]
    pub fn fast_path_rx_accept_queued(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        key: FastPathDemuxKey,
        tcp_bytes: &[u8],
        defer: impl FnOnce() -> bool,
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
        let Some((hdr20, after_base)) = tcp_bytes.split_first_chunk::<20>() else {
            return FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions);
        };
        let ts_opt: Option<&[u8; 12]> = if has_ts {
            let Some((opt12, _)) = after_base.split_first_chunk::<12>() else {
                return FastPathPipeRxOutcome::SlowPath(
                    FastPathRxFallbackReason::HeaderFlagsOrOptions,
                );
            };
            Some(opt12)
        } else {
            None
        };
        let hdr_len = if has_ts { 32usize } else { 20usize };
        let req_len = tcp_bytes.len() - hdr_len;
        debug_assert_eq!(key.wire_ports, be_u32(hdr20, 0).rotate_left(16));
        let (seq, ack, word3) = (
            be_u32(hdr20, 4),
            be_u32(hdr20, 8),
            be_u32(hdr20, 12),
        );
        let had_flight = (hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0;
        let (flight_bytes, acked_bytes) = (hot.snd_nxt.wrapping_sub(hot.snd_una), ack.wrapping_sub(hot.snd_una));
        let expected_hdr = if has_ts { 0x8010_0000u32 } else { 0x5010_0000u32 };
        let pkt_wnd_wire = (word3 & 0xffff) as u16;
        let pkt_snd_wnd = u32::from(pkt_wnd_wire) << ((hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF);
        let (cc_active, had_wnd_rem) = (pipe_slot_cc_active(hot), pipe_slot_wnd_rem(hot));
        let rx_delta = burst_now_us.wrapping_sub(hot.last_tx_us);
        let max_fast_rtt_us = if (hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0 { MAX_FAST_NS_RTT_US } else { MAX_FAST_RTT_US };
        let dup_ack = had_flight && acked_bytes == 0 && req_len == 0 && pkt_wnd_wire == hot.peer_wnd_wire && !had_wnd_rem;
        let single_rtt_overflow = had_flight && !cc_active && ack == hot.snd_nxt && rx_delta > max_fast_rtt_us;
        let payload_too_large = req_len > usize::from(hot.mss) && {
            core::hint::cold_path();
            req_len > usize::from(self.fast_path_cold_meta[idx].rcv_mss)
        };
        let mut bad = (hot.ipv4_dst ^ key.peer_ipv4_be)
            | (hot.wire_ports ^ key.wire_ports)
            | ((word3 ^ expected_hdr) & PRED_HDR_MASK)
            | (seq ^ hot.rcv_nxt)
            | u32::from(acked_bytes > flight_bytes)
            | u32::from(dup_ack)
            | u32::from(payload_too_large)
            | u32::from(pkt_snd_wnd < u32::from(hot.mss))
            | u32::from(single_rtt_overflow);

        let (mut ts_val, mut ts_hdr_wire) = (0u32, ALIGNED_TSOPT_WIRE);
        let mut alt_ts_ecr: Option<u32> = None;
        let bad_no_ts = bad;
        if let Some(opt12) = ts_opt {
            ts_hdr_wire = u32::from_ne_bytes(opt12[0..4].try_into().unwrap());
            ts_val = be_u32(opt12, 4);
            //= https://www.rfc-editor.org/rfc/rfc7323#section-5.6
            //= reason=Header prediction combines the H1 PAWS check into `bad` before any fast acceptance and classifies PawsFailed ahead of SeqOutOfOrder on fallback, ensuring H2 never bypasses H1.
            //# It is therefore recommended that H2 follow H1.
            bad |= (ts_hdr_wire ^ ALIGNED_TSOPT_WIRE) | (ts_val.wrapping_sub(hot.ts_recent) >> 31);
        }

        let candidate_bytes = u32::from(hot.rcv_wnd_wire) << ((hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF);
        let cur_deficit = if hot.rcv_wnd_deficit == u16::MAX {
            core::hint::cold_path();
            self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32
        } else {
            u32::from(hot.rcv_wnd_deficit)
        };
        let new_deficit = cur_deficit.saturating_add(req_len as u32);
        let rcv_wnd_exhausted = req_len != 0 && new_deficit >= candidate_bytes;
        let drs_grow_needed = req_len >= 128 && (hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED) != 0;
        bad |= u32::from(rcv_wnd_exhausted);

        if bad != 0 {
            core::hint::cold_path();
            if let Some(opt12) = ts_opt
                && ts_hdr_wire != ALIGNED_TSOPT_WIRE
                && let Some((alt_val, alt_ecr)) = parse_alt_12b_tsopt(opt12)
            {
                ts_val = alt_val;
                alt_ts_ecr = Some(alt_ecr);
                bad = bad_no_ts | (ts_val.wrapping_sub(hot.ts_recent) >> 31) | u32::from(rcv_wnd_exhausted);
            }
            if bad != 0 {
                return FastPathPipeRxOutcome::SlowPath(
                    self.fast_path_classify_rx_fallback(idx, burst_now_us, key, tcp_bytes),
                );
            }
        }

        let use_pipe_ack = acked_bytes != 0 && (cc_active || ack != hot.snd_nxt);
        if use_pipe_ack
            && let Err(reason) = Self::fast_path_pipe_check_ack_rtt_range(
                &self.fast_path_cold_meta[idx],
                self.config.connection.timebase,
                burst_now_us,
                ack,
                max_fast_rtt_us,
            )
        {
            return FastPathPipeRxOutcome::SlowPath(reason);
        }

        let (mut clear_ato_floor, mut set_ato_floor, mut adaptive_immediate_ack, mut adaptive_rx_in_meta) =
            (false, false, false, false);
        if req_len != 0 && (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0
            && ((hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0
                || (hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0
                || rx_delta > self.fast_path_ack_floor_quarter_us)
        {
            let rem_wnd = candidate_bytes.saturating_sub(new_deficit);
            let (imm, at_floor) = Self::fast_path_adaptive_receive_pipelined_slow(
                hot,
                &mut self.fast_path_cold_meta[idx],
                self.slots.get_mut(idx).and_then(Option::as_mut),
                &self.config.connection,
                self.fast_path_min_rto,
                burst_now_us,
                rem_wnd,
            );
            if imm { (adaptive_immediate_ack, clear_ato_floor, adaptive_rx_in_meta) = (true, true, true); }
            else if at_floor { set_ato_floor = true; }
            else { (clear_ato_floor, adaptive_rx_in_meta) = (true, true); }
        }

        let mut updated_flags = hot_flags;
        if set_ato_floor { updated_flags |= FAST_PATH_FLAG_ATO_AT_FLOOR; }
        else if clear_ato_floor { updated_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR; }
        if adaptive_rx_in_meta { updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META; }

        let (prev_in_flight, multi_rx_was_set, prev_single_rx_len) = (
            pipe_slot_in_flight(hot),
            pipe_slot_multi_rx(hot),
            pipe_slot_single_rx_len(hot),
        );
        let (prev_tx_us, prev_rx_delta_us) = (hot.last_tx_us, hot.last_rx_delta_us);
        let prev_ack_delayed = (hot_flags & FAST_PATH_FLAG_ACK_DELAYED) != 0;
        let prev_peer_wnd_wire = core::mem::replace(&mut hot.peer_wnd_wire, pkt_wnd_wire);
        if has_ts && !prev_ack_delayed { hot.ts_recent = ts_val; }

        let (mut tx_wrapped, mut cold_rtt_us, mut spill_prev_rtt, mut store_cold_rx_rtt) = (false, 0u32, None::<u16>, false);
        let mut new_in_flight = prev_in_flight;
        let (mut acked_segs, mut retired_flights, mut partial_trimmed_bytes) = (0u32, 0u16, 0u32);

        if use_pipe_ack {
            // Retired below, once the received data is accounted for.
        } else if acked_bytes != 0 {
            // Pure 1-CL single-flight retirement: zero cold meta touches.
            updated_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
            (new_in_flight, acked_segs, retired_flights) = (0, 1, 1);
            let old_snd_una = core::mem::replace(&mut hot.snd_una, hot.snd_nxt);
            tx_wrapped = hot.snd_nxt < old_snd_una;
            if (hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) == 0 {
                if (hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0 {
                    update_fast_rtt_inner::<true, false>(
                        hot,
                        &mut updated_flags,
                        rx_delta.wrapping_mul(1_000),
                        self.fast_path_rto_margin_ticks,
                    );
                } else {
                    update_fast_rtt_inner::<false, false>(
                        hot,
                        &mut updated_flags,
                        rx_delta,
                        self.fast_path_rto_margin_ticks,
                    );
                }
            }
            const _: () = assert!(FAST_PATH_MIN_RTT_COLD == u16::MAX);
            if rx_delta < u32::from(u16::MAX) {
                let rx_delta_u16 = rx_delta as u16;
                if rx_delta_u16 < hot.min_rtt_us { hot.min_rtt_us = rx_delta_u16; }
                hot.last_rx_delta_us = rx_delta_u16;
                updated_flags &= !(FAST_PATH_FLAG_LAST_RTT_IN_META | FAST_PATH_FLAG_RX_TIME_IN_META);
            } else {
                core::hint::cold_path();
                cold_rtt_us = rx_delta;
                hot.last_rx_delta_us = u16::MAX;
                updated_flags |= FAST_PATH_FLAG_LAST_RTT_IN_META | FAST_PATH_FLAG_RX_TIME_IN_META;
                store_cold_rx_rtt = true;
            }
        } else if req_len != 0 {
            if !had_flight && (hot_flags & (FAST_PATH_FLAG_RTT_SAMPLED | FAST_PATH_FLAG_LAST_RTT_IN_META)) == FAST_PATH_FLAG_RTT_SAMPLED {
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
        }

        let (mut rx_wrapped, mut rcv_autotune_check, mut need_immediate_ack) = (false, false, false);
        let (mut mark_multi_rx, mut record_multi_rx, mut deficit_spilled) = (multi_rx_was_set, false, false);
        let old_rcv_nxt = hot.rcv_nxt;
        if req_len != 0 {
            let new_rcv_nxt = old_rcv_nxt.wrapping_add(req_len as u32);
            hot.rcv_nxt = new_rcv_nxt;
            if new_deficit < u32::from(u16::MAX) {
                hot.rcv_wnd_deficit = new_deficit as u16;
            } else {
                core::hint::cold_path();
                hot.rcv_wnd_deficit = u16::MAX;
                deficit_spilled = true;
            }
            updated_flags |= FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED;
            rx_wrapped = new_rcv_nxt < old_rcv_nxt;
            if prev_ack_delayed {
                (need_immediate_ack, mark_multi_rx, record_multi_rx) = (true, true, true);
                updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
            } else if adaptive_immediate_ack || self.config.connection.delayed_ack_us == 0 {
                need_immediate_ack = true;
            }
            if adaptive_rx_in_meta { updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META; }
            if (hot_flags & FAST_PATH_FLAG_RCV_TUNED) != 0 {
                rcv_autotune_check = ((old_rcv_nxt ^ new_rcv_nxt) >> 15) != 0 || (has_ts && req_len >= 536);
            }
        }

        if prev_ack_delayed {
            updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        }
        let pack_single_rx = has_ts
            && !prev_ack_delayed
            && !use_pipe_ack
            && !cc_active
            && !mark_multi_rx
            && new_in_flight == 0
            && req_len != 0
            && req_len <= usize::from(PIPE_SLOT_COUNT_MASK);
        let spill_single_rx_meta = has_ts && !prev_ack_delayed && req_len != 0 && !pack_single_rx;
        let record_cold_ts_recent = has_ts
            && !prev_ack_delayed
            && (use_pipe_ack
                || store_cold_rx_rtt
                || adaptive_rx_in_meta
                || (acked_bytes == 0 && req_len == 0));

        hot.hot_flags = updated_flags;
        if !use_pipe_ack {
            if pack_single_rx {
                hot.tx_slot = PIPE_SLOT_SINGLE_RX_LEN | (req_len as u16);
            } else if cc_active || mark_multi_rx || new_in_flight != 0 {
                hot.tx_slot = (if cc_active { PIPE_SLOT_CC_ACTIVE } else { 0 })
                    | (if mark_multi_rx { PIPE_SLOT_MULTI_RX } else { 0 })
                    | new_in_flight;
            } else if prev_single_rx_len.is_some() && req_len == 0 {
                debug_assert!(!had_wnd_rem);
            } else if hot.tx_slot != FAST_PATH_NONE_U16 {
                hot.tx_slot = 0;
            }
        } else if had_wnd_rem {
            hot.tx_slot &= !PIPE_SLOT_WND_REM;
        }
        debug_assert!(
            !(has_ts && !prev_ack_delayed && !record_cold_ts_recent)
                || ((updated_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0
                    && hot.last_rx_delta_us != u16::MAX
                    && ((updated_flags & FAST_PATH_FLAG_HAS_FLIGHT) == 0
                        || (updated_flags & FAST_PATH_FLAG_ACK_PENDING) != 0)
                    && hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us)) == burst_now_us)
        );

        if had_wnd_rem { core::hint::cold_path(); self.fast_path_cold_meta[idx].snd_wnd_unscaled_rem = 0; }
        if deficit_spilled { core::hint::cold_path(); self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = new_deficit; }
        if acked_bytes != 0 && !use_pipe_ack && self.fast_path_has_pmtud {
            core::hint::cold_path();
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.max_acked_ip_len = meta.max_acked_ip_len.max(meta.last_single_flight_ip_len);
        }
        if acked_bytes != 0 && self.fast_path_has_pacing {
            core::hint::cold_path();
            self.fast_path_cold_meta[idx].initial_pacing_open = false;
        }
        if pkt_wnd_wire > prev_peer_wnd_wire || use_pipe_ack {
            if !use_pipe_ack { core::hint::cold_path(); }
            let meta = &mut self.fast_path_cold_meta[idx];
            if pkt_snd_wnd > meta.max_snd_wnd { meta.max_snd_wnd = pkt_snd_wnd; }
        }
        if prev_ack_delayed {
            core::hint::cold_path();
            self.fast_path_flush_delayed_ack_ts_recent(idx, hot_flags, prev_tx_us, prev_rx_delta_us, req_len == 0);
        }
        if spill_single_rx_meta | record_cold_ts_recent {
            core::hint::cold_path();
            if spill_single_rx_meta {
                let meta = &mut self.fast_path_cold_meta[idx];
                meta.last_ack_sent = old_rcv_nxt;
                meta.unacked_rx_segs = 1;
                meta.unacked_rx_bytes = req_len as u32;
            }
            if record_cold_ts_recent {
                self.fast_path_record_cold_ts_recent_at(idx, burst_now_us);
            }
        }
        if record_multi_rx {
            core::hint::cold_path();
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.pipe_mode = true;
            if let Some(prev_len) = prev_single_rx_len {
                meta.last_ack_sent = old_rcv_nxt.wrapping_sub(u32::from(prev_len));
                meta.unacked_rx_segs = 2;
                meta.unacked_rx_bytes = u32::from(prev_len).saturating_add(req_len as u32);
            } else {
                meta.unacked_rx_segs = meta.unacked_rx_segs.max(1).saturating_add(1);
                meta.unacked_rx_bytes = meta.unacked_rx_bytes.saturating_add(req_len as u32);
            }
            meta.last_rx_us = burst_now_us;
        }

        if use_pipe_ack {
            let (rem_f, wrapped, p_cold_rtt, p_segs, p_ret, p_trim) = self.fast_path_pipe_retire_ack(
                idx, cc_active, burst_now_us, ack, acked_bytes, req_len != 0, mark_multi_rx,
            );
            (new_in_flight, tx_wrapped, acked_segs, retired_flights, partial_trimmed_bytes) =
                (rem_f, wrapped, p_segs, p_ret, p_trim);
            if p_cold_rtt != 0 { cold_rtt_us = p_cold_rtt; }
        }

        if tx_wrapped | rx_wrapped | (cold_rtt_us != 0) | store_cold_rx_rtt | spill_prev_rtt.is_some() | drs_grow_needed | rcv_autotune_check {
            core::hint::cold_path();
            if tx_wrapped | rx_wrapped { self.fast_path_record_wrap_hi(idx, tx_wrapped, rx_wrapped); }
            if spill_prev_rtt.is_some() | store_cold_rx_rtt {
                self.fast_path_record_cold_rx_rtt_meta(idx, burst_now_us, !use_pipe_ack && acked_bytes != 0, rx_delta, spill_prev_rtt);
            }
            if cold_rtt_us != 0 { self.fast_path_record_cold_min_rtt(idx, cold_rtt_us, burst_now_us); }
            if drs_grow_needed { self.fast_path_grow_window_in_place(idx, req_len); }
            if rcv_autotune_check {
                let ts_ecr = ts_opt.map(|opt12| alt_ts_ecr.unwrap_or_else(|| be_u32(opt12, 8)));
                self.fast_path_rcv_autotune_tick(idx, burst_now_us, req_len, drs_grow_needed, ts_ecr, defer);
            }
        }

        if req_len != 0 {
            FastPathPipeRxOutcome::FastData {
                slot, payload_offset: hdr_len as u16, payload_len: req_len as u16, acked_to: ack,
                acked_bytes, acked_segs, retired_flights, partial_trimmed_bytes,
                in_flight_segs: new_in_flight, need_immediate_ack,
            }
        } else {
            FastPathPipeRxOutcome::FastPureAck {
                slot, acked_to: ack, acked_bytes, acked_segs, retired_flights,
                partial_trimmed_bytes, in_flight_segs: new_in_flight,
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
    //= reason=Fast-path TX enforces the per-tick timestamp_bytes_per_tick (< 2^31) byte budget across scalar, reply-with, and multi/GSO transmissions, falling back on exhaustion and syncing (timestamp_tick, timestamp_bytes) to cold state.
    //# It MUST tick at least once for each 2^31 bytes sent.
    #[inline(always)]
    fn fast_path_ts_budget_exceeded(&self, idx: usize, hot_flags: u32, burst_ts_tick: u32, bytes: u32) -> bool {
        if (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) == 0 {
            return false;
        }
        let meta = &self.fast_path_cold_meta[idx];
        let unsynced = self.hot_fast_path[idx].snd_nxt.wrapping_sub(meta.ts_synced_snd_nxt);
        let used = if burst_ts_tick == (meta.last_ts_tick as u32) {
            meta.ts_tick_bytes.saturating_add(unsynced)
        } else {
            unsynced
        };
        used.saturating_add(bytes) > self.config.connection.timestamp_bytes_per_tick
    }

    #[inline(always)]
    fn fast_path_update_strict_ts_budget(&mut self, hot_flags: u32, ts_tick_bytes: u32) {
        if (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0 {
            let budget = self.config.connection.timestamp_bytes_per_tick;
            if budget < FAST_PATH_STRICT_TS_BUDGET_THRESH
                || budget.saturating_sub(ts_tick_bytes) < FAST_PATH_TS_BUDGET_HEADROOM
            {
                self.fast_path_strict_ts_budget = true;
            }
        }
    }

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
        let Some(hot) = self.hot_fast_path.get(idx) else { return Err(FastPathTxFallbackReason::SlotNotFast); };
        if !hot.fast_ok() { return Err(FastPathTxFallbackReason::SlotNotFast); }
        if reply_len == 0 || reply_len > hot.mss { return Err(FastPathTxFallbackReason::PayloadLenInvalid); }
        if hot.neigh_id == FAST_PATH_NONE_U16 { return Err(FastPathTxFallbackReason::NoEgress); }
        if fast_idle_restart_due(hot, burst_now_us) { return Err(FastPathTxFallbackReason::IdleRestart); }
        if self.fast_path_strict_ts_budget
            && self.fast_path_ts_budget_exceeded(idx, hot.hot_flags, burst_ts_tick, u32::from(reply_len))
        {
            core::hint::cold_path();
            return Err(FastPathTxFallbackReason::TimestampBudgetExceeded);
        }

        let (in_flight, cc_active) = (pipe_slot_in_flight(hot), pipe_slot_cc_active(hot));
        if in_flight != 0 || cc_active {
            if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT { return Err(FastPathTxFallbackReason::FlightQueueFull); }
            let new_flight = hot.flight_bytes().wrapping_add(u32::from(reply_len));
            let meta = &self.fast_path_cold_meta[idx];
            if new_flight > fast_snd_wnd(hot, meta) || new_flight > meta.cwnd || new_flight > meta.send_capacity {
                return Err(FastPathTxFallbackReason::CwndOrWindowLimited);
            }
        }
        if self.fast_path_has_pacing {
            core::hint::cold_path();
            if self.fast_path_tx_pacing_blocked(idx, burst_now_us) {
                return Err(FastPathTxFallbackReason::PacingBlocked);
            }
        }

        let (adv_wnd, next_deficit_u32) = self.fast_path_adv_window(idx, hot, unread_rx_truesize, unread_rx_segs);
        let tcp_header_len = fast_tcp_hdr_len(hot.hot_flags);
        let csum = fold_pseudo_with_len(hot.pseudo_sum, u16::from(tcp_header_len) + reply_len);
        let seq_start = hot.snd_nxt;
        encode_fast_tcp_hdr(hot, seq_start, wire::ACK | wire::PSH, adv_wnd, csum, burst_ts_tick, tcp_hdr_out);
        Ok(FastPathPipeTxPrepared {
            tcp_header_len, neigh_id: hot.neigh_id, ipv4_dst_be: hot.ipv4_dst, seq_start,
            seq_end: seq_start.wrapping_add(u32::from(reply_len)), in_flight_segs: in_flight + 1,
            slot, burst_now_us, burst_ts_tick, reply_len, next_deficit_u32,
        })
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_tx_data_commit_inner(
        &mut self,
        slot: u32,
        tcp_header_len: u8,
        neigh_id: u16,
        ipv4_dst_be: u32,
        seq_start: u32,
        seq_end: u32,
        in_flight_segs: u16,
        burst_now_us: u32,
        burst_ts_tick: u32,
        next_deficit_u32: u32,
        first_seg_len: u16,
        multi: Option<&FastPathMultiTxPrepared>,
    ) -> FastPathPipeTxOutcome {
        let idx = slot as usize;
        let hot = &mut self.hot_fast_path[idx];
        debug_assert!(hot.fast_ok() && hot.snd_nxt == seq_start);
        let (hot_flags, cc_active, multi_rx_was_set) = (hot.hot_flags, pipe_slot_cc_active(hot), pipe_slot_multi_rx(hot));
        let (ack, prev_tx_us, prev_rx_delta, eff_mss) = (hot.rcv_nxt, hot.last_tx_us, hot.last_rx_delta_us, hot.mss);
        let mut next_flags = (hot_flags | FAST_PATH_FLAG_HAS_FLIGHT) & !(FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED);
        if (hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0 && burst_now_us != prev_tx_us {
            next_flags &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
        }
        let (mut save_adaptive_rx, mut adaptive_last_rx_us, mut update_adaptive_departure) = (false, burst_now_us, false);
        if (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 {
            if (hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0 {
                if (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 || self.fast_path_cold_meta[idx].adaptive_departure_needed {
                    update_adaptive_departure = true;
                }
            } else if (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
                if prev_rx_delta != u16::MAX && (hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0 {
                    let rx_us = prev_tx_us.wrapping_add(u32::from(prev_rx_delta));
                    if burst_now_us != rx_us && burst_now_us.wrapping_sub(rx_us) > self.fast_path_ack_floor_quarter_us {
                        next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
                        (adaptive_last_rx_us, save_adaptive_rx) = (rx_us, true);
                    }
                } else {
                    next_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
                }
            }
        }

        let entering_or_in_pipe = in_flight_segs >= 2
            || cc_active
            || multi.is_some_and(|m| m.seg_count >= 2 || m.cwnd_limited || m.pacing_interval.is_some());
        let deficit_spilled = next_deficit_u32 >= u32::from(u16::MAX);
        hot.rcv_wnd_deficit = if deficit_spilled { u16::MAX } else { next_deficit_u32 as u16 };
        (hot.snd_nxt, hot.last_tx_us, hot.hot_flags) = (seq_end, burst_now_us, next_flags);
        let wnd_rem_bit = if pipe_slot_wnd_rem(hot) { PIPE_SLOT_WND_REM } else { 0 };
        hot.tx_slot = wnd_rem_bit | if entering_or_in_pipe { PIPE_SLOT_CC_ACTIVE | in_flight_segs } else { 1 };

        let has_ts = (hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let has_pmtud = self.fast_path_has_pmtud;
        let reset_multi = multi_rx_was_set || entering_or_in_pipe;
        let ts_checkpoint = has_ts
            && (self.fast_path_strict_ts_budget
                || entering_or_in_pipe
                || ((seq_end ^ seq_start) >> 20) != 0);
        if ts_checkpoint || has_pmtud || deficit_spilled || reset_multi {
            if has_ts {
                self.fast_path_record_tx_ts_meta(
                    idx, hot_flags, prev_tx_us, prev_rx_delta, seq_end, burst_now_us, burst_ts_tick,
                    multi.map(|m| m.now),
                );
            }
            if has_pmtud || deficit_spilled || reset_multi {
                let meta = &mut self.fast_path_cold_meta[idx];
                if has_pmtud {
                    core::hint::cold_path();
                    let max_seg_ip_len = 20u16.saturating_add(u16::from(tcp_header_len)).saturating_add(first_seg_len);
                    meta.max_sent_ip_len = meta.max_sent_ip_len.max(max_seg_ip_len);
                    if !entering_or_in_pipe { meta.last_single_flight_ip_len = max_seg_ip_len; }
                }
                if deficit_spilled {
                    core::hint::cold_path();
                    meta.rcv_wnd_deficit_u32 = next_deficit_u32;
                } else if reset_multi {
                    meta.rcv_wnd_deficit_u32 = 0;
                }
                if reset_multi {
                    (meta.unacked_rx_segs, meta.unacked_rx_bytes, meta.last_ack_sent) = (0, 0, ack);
                }
            }
        }
        if entering_or_in_pipe {
            if let Some(m) = multi {
                self.fast_path_pipe_record_flight(
                    idx, cc_active, prev_tx_us, m.now, m.seq_start, m.seq_end, m.tcp_header_len,
                    m.total_len, m.seg_mss, m.seg_count, eff_mss, m.cwnd_limited,
                    m.pacing_interval.is_some() && !m.initial_burst,
                );
            } else {
                self.fast_path_pipe_record_single_flight(
                    idx, cc_active, prev_tx_us, burst_now_us, seq_start, seq_end, tcp_header_len,
                    first_seg_len, eff_mss,
                );
            }
        }
        if let Some(m) = multi {
            if let Some(interval) = m.pacing_interval {
                self.fast_path_commit_pacer_sent(idx, m.now, m.total_len as usize, interval, m.initial_burst);
            }
        } else if self.fast_path_has_pacing {
            core::hint::cold_path();
            self.fast_path_tx_commit_pacing(idx, burst_now_us, seq_start, usize::from(first_seg_len));
        }
        if update_adaptive_departure {
            core::hint::cold_path();
            self.fast_path_note_adaptive_departure_pipelined(
                idx, (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0, true, prev_tx_us, prev_rx_delta, burst_now_us,
            );
        } else if save_adaptive_rx {
            core::hint::cold_path();
            self.fast_path_save_adaptive_rx_time(idx, adaptive_last_rx_us, burst_now_us);
        }
        if ((burst_now_us ^ prev_tx_us) >> 23) != 0 {
            core::hint::cold_path();
            self.fast_path_roll_min_rtt_window(idx, hot_flags, prev_tx_us, prev_rx_delta, seq_end, burst_now_us, burst_ts_tick);
        }
        if !entering_or_in_pipe {
            self.fast_path_arm_pto(idx, self.fast_path_min_pto);
        } else if in_flight_segs <= 2 {
            // With two flights before it, a send changes nothing that the deadline depends on but the
            // time of the last send, and that puts it off.
            self.fast_path_arm_pto(idx, self.fast_path_pipe_pto(self.hot_fast_path[idx].srtt_ticks));
        }
        debug_assert!(self.fast_path_pto_timer_is_in_time(idx), "the PTO timer of slot {idx} is late");
        FastPathPipeTxOutcome::Fast { tcp_header_len, neigh_id, ipv4_dst_be, seq_start, seq_end, in_flight_segs }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub fn fast_path_tx_reply_with<E>(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        reply_len: u16,
        unread_rx_truesize: u32,
        unread_rx_segs: u16,
        emit: impl FnOnce(u16, u32, &FastPathTcpHdr) -> Result<bool, E>,
    ) -> FastPathPipeTxWithOutcome<E> {
        let idx = slot as usize;
        let (neigh_id, ipv4_dst_be, seq_start, seq_end, in_flight_segs, next_deficit_u32, tcp_hdr) = {
            let Some(hot) = self.hot_fast_path.get(idx) else {
                return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::SlotNotFast);
            };
            if !hot.fast_ok() {
                return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::SlotNotFast);
            }
            if reply_len == 0 || reply_len > hot.mss {
                return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::PayloadLenInvalid);
            }
            if hot.neigh_id == FAST_PATH_NONE_U16 {
                return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::NoEgress);
            }
            if fast_idle_restart_due(hot, burst_now_us) {
                return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::IdleRestart);
            }
            if self.fast_path_strict_ts_budget
                && self.fast_path_ts_budget_exceeded(idx, hot.hot_flags, burst_ts_tick, u32::from(reply_len))
            {
                core::hint::cold_path();
                return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::TimestampBudgetExceeded);
            }

            let (in_flight, cc_active) = (pipe_slot_in_flight(hot), pipe_slot_cc_active(hot));
            if in_flight != 0 || cc_active {
                if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
                    return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::FlightQueueFull);
                }
                let new_flight = hot.flight_bytes().wrapping_add(u32::from(reply_len));
                let meta = &self.fast_path_cold_meta[idx];
                if new_flight > fast_snd_wnd(hot, meta)
                    || new_flight > meta.cwnd
                    || new_flight > meta.send_capacity
                {
                    return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::CwndOrWindowLimited);
                }
            }
            if self.fast_path_has_pacing {
                core::hint::cold_path();
                if self.fast_path_tx_pacing_blocked(idx, burst_now_us) {
                    return FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::PacingBlocked);
                }
            }

            let (adv_wnd, next_deficit_u32) =
                self.fast_path_adv_window(idx, hot, unread_rx_truesize, unread_rx_segs);
            let tcp_header_len = fast_tcp_hdr_len(hot.hot_flags);
            let csum = fold_pseudo_with_len(hot.pseudo_sum, u16::from(tcp_header_len) + reply_len);
            let seq_start = hot.snd_nxt;
            let tcp_hdr = FastPathTcpHdr::from_hot(
                hot,
                seq_start,
                wire::ACK | wire::PSH,
                adv_wnd,
                csum,
                burst_ts_tick,
            );
            (
                hot.neigh_id,
                hot.ipv4_dst,
                seq_start,
                seq_start.wrapping_add(u32::from(reply_len)),
                in_flight + 1,
                next_deficit_u32,
                tcp_hdr,
            )
        };

        match emit(neigh_id, ipv4_dst_be, &tcp_hdr) {
            Ok(true) => {
                let _ = self.fast_path_tx_data_commit_inner(
                    slot,
                    tcp_hdr.header_len,
                    neigh_id,
                    ipv4_dst_be,
                    seq_start,
                    seq_end,
                    in_flight_segs,
                    burst_now_us,
                    burst_ts_tick,
                    next_deficit_u32,
                    reply_len,
                    None,
                );
                FastPathPipeTxWithOutcome::Committed { seq_start, seq_end }
            }
            Ok(false) => {
                core::hint::cold_path();
                FastPathPipeTxWithOutcome::EmitAborted
            }
            Err(err) => {
                core::hint::cold_path();
                FastPathPipeTxWithOutcome::EmitErr(err)
            }
        }
    }

    #[inline]
    pub fn fast_path_tx_reply_commit_pipelined(&mut self, prepared: FastPathPipeTxPrepared) -> FastPathPipeTxOutcome {
        self.fast_path_tx_data_commit_inner(
            prepared.slot, prepared.tcp_header_len, prepared.neigh_id, prepared.ipv4_dst_be,
            prepared.seq_start, prepared.seq_end, prepared.in_flight_segs, prepared.burst_now_us,
            prepared.burst_ts_tick, prepared.next_deficit_u32, prepared.reply_len, None,
        )
    }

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
        match self.fast_path_tx_reply_prepare_pipelined(slot, burst_now_us, burst_ts_tick, reply_len, unread_rx_truesize, unread_rx_segs, tcp_hdr_out) {
            Ok(p) => self.fast_path_tx_reply_commit_pipelined(p),
            Err(r) => FastPathPipeTxOutcome::SlowPath(r),
        }
    }

    #[inline(always)] pub fn fast_path_has_pacing(&self) -> bool { self.fast_path_has_pacing }

    #[inline]
    pub fn fast_path_send_space(&self, core: ConnectionId) -> Option<u32> {
        let s = self.slots.get(core.index())?.as_ref()?;
        (!s.released).then(|| s.connection.send_space().min(u32::MAX as usize) as u32)
    }

    #[cold]
    #[inline(never)]
    pub fn fast_path_maybe_expand_send(&mut self, slot: u32, unsent_bytes: usize) -> Option<u32> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if !hot.fast_ok() || !self.fast_path_send_expand_allowed() { return None; }
        let meta = self.fast_path_cold_meta.get(idx)?;
        let (mss, cwnd) = (u64::from(hot.mss).max(1), u64::from(meta.cwnd));
        let (snd_wnd, flight) = (u64::from(fast_snd_wnd(hot, meta)), u64::from(hot.flight_bytes()));
        let pushed = flight.saturating_add((unsent_bytes as u64).min(cwnd.min(snd_wnd).saturating_sub(flight)));
        if pushed.div_ceil(mss) >= cwnd / mss { return None; }
        let cwnd_u32 = meta.cwnd;
        let s = self.slots.get_mut(idx)?.as_mut()?;
        if s.released { return None; }
        let new_space = s.connection.fast_path_expand_send_limit(cwnd_u32)?;
        self.fast_path_cold_meta[idx].send_capacity = new_space;
        Some(new_space)
    }

    #[inline]
    fn fast_path_initial_pacing_room_inner(&self, idx: usize, seq_start: u32) -> u32 {
        let meta = &self.fast_path_cold_meta[idx];
        let Some(p) = meta.pacing else { return 0 };
        if !meta.initial_pacing_open || !p.initial_window_burst || p.max_bytes_per_second.is_none() { return 0; }
        meta.initial_window.min(meta.cwnd).saturating_sub(seq_start.wrapping_sub(meta.iss_plus_one))
    }

    #[cold]
    #[inline(never)]
    fn fast_path_tx_pacing_blocked(&self, idx: usize, burst_now_us: u32) -> bool {
        let meta = &self.fast_path_cold_meta[idx];
        meta.pacing.is_some()
            && self.fast_path_pacing_deadline_inner(idx, meta.instant_from_us32(burst_now_us, self.config.connection.timebase)).is_some()
    }

    #[cold]
    #[inline(never)]
    fn fast_path_tx_commit_pacing(&mut self, idx: usize, burst_now_us: u32, seq_start: u32, bytes: usize) {
        if self.fast_path_cold_meta[idx].pacing.is_none() { return; }
        let now = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, self.config.connection.timebase);
        let Some(interval) = self.fast_path_pacing_interval_inner(idx) else { return };
        let initial = self.fast_path_initial_pacing_room_inner(idx, seq_start) != 0;
        self.fast_path_commit_pacer_sent(idx, now, bytes, interval, initial);
    }

    #[inline]
    fn fast_path_commit_pacer_sent(&mut self, idx: usize, now: Instant, bytes: usize, interval: u128, initial_burst: bool) {
        let Some(p) = self.fast_path_cold_meta[idx].pacing else { return };
        let mss = self.hot_fast_path[idx].mss;
        let meta = &mut self.fast_path_cold_meta[idx];
        if initial_burst {
            meta.pacer.startup_sent(now, bytes, interval, p.max_burst_segments * u32::from(mss));
        } else {
            meta.pacer.sent(now, bytes, interval);
        }
        self.fast_path_cold_meta[idx].pacing_deadline = self.fast_path_pacing_deadline_inner(idx, now);
    }

    #[inline]
    fn fast_path_pacing_deadline_inner(&self, idx: usize, now: Instant) -> Option<Instant> {
        let (hot, meta) = (self.hot_fast_path.get(idx)?, self.fast_path_cold_meta.get(idx)?);
        let p = meta.pacing?;
        if self.fast_path_initial_pacing_room_inner(idx, hot.snd_nxt) != 0 { return None; }
        meta.pacer.deadline(now, p.max_burst_segments * u32::from(hot.mss), usize::from(hot.mss))
    }

    #[inline]
    fn fast_path_pacing_interval_inner(&self, idx: usize) -> Option<u128> {
        let (hot, meta) = (self.hot_fast_path.get(idx)?, self.fast_path_cold_meta.get(idx)?);
        let p = meta.pacing?;
        let tb = self.config.connection.timebase;
        let srtt_or_rto = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            u64::from(hot.srtt_ticks)
        } else {
            self.slots.get(idx).and_then(Option::as_ref).map_or_else(
                || tb.ticks_from_us(u64::from(hot.rto_16us) * 16),
                |s| s.connection.fast_path_rto_ticks(),
            )
        };
        Some(crate::pacing::Pacer::interval(srtt_or_rto, meta.cwnd, p.rate_gain_percent, p.max_bytes_per_second, tb.units_per_second))
    }

    #[inline]
    pub fn fast_path_pacing_deadline(&self, slot: u32, now: Instant) -> Option<Instant> {
        if !self.fast_path_has_pacing { return None; }
        let idx = slot as usize;
        if !self.hot_fast_path.get(idx)?.fast_ok() { return None; }
        self.fast_path_pacing_deadline_inner(idx, now)
    }

    #[inline]
    pub fn fast_path_tx_limits(&self, slot: u32, now: Instant) -> Option<FastPathTxLimits> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if !hot.fast_ok() || hot.neigh_id == FAST_PATH_NONE_U16 { return None; }
        let meta = &self.fast_path_cold_meta[idx];
        let (flight_bytes, snd_wnd) = (hot.flight_bytes(), fast_snd_wnd(hot, meta));
        let minshall_blocked = if !hot.has_flight() {
            false
        } else if !pipe_slot_cc_active(hot) {
            flight_bytes < u32::from(hot.mss)
        } else {
            let sml = crate::seq::Seq(meta.snd_sml);
            sml.after(crate::seq::Seq(hot.snd_una)) && !sml.after(crate::seq::Seq(hot.snd_nxt))
        };
        let tb = self.config.connection.timebase;
        let eff_mss = usize::from(hot.mss).max(1);
        let (pacing_enabled, pacing_deadline, paced_gso_cap) = if let Some(p) = meta.pacing {
            let interval = self.fast_path_pacing_interval_inner(idx).unwrap_or(1).max(1);
            let bytes_per_ms = (u128::from(tb.ticks_from_us(1_000).max(1)) << 32) / interval;
            let q = usize::try_from(bytes_per_ms / eff_mss as u128).unwrap_or(usize::MAX).max(1);
            let half = (meta.cwnd as usize / (2 * eff_mss)).max(1);
            (true, self.fast_path_pacing_deadline_inner(idx, now), (p.max_burst_segments as usize).min(half).min(q))
        } else {
            (false, None, usize::MAX)
        };
        let (output_group_flush, startup_flush, output_gso_max_segments) =
            (self.config.connection.output_group_flush, meta.cwnd < meta.ssthresh, self.output_gso_max_segments());
        let output_group_flush_segs = if output_group_flush && meta.pacing.is_none() {
            let srtt = if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
                u64::from(hot.srtt_ticks)
            } else {
                tb.ticks_from_us(u64::from(hot.rto_16us) * 16)
            };
            let bytes = u128::from(meta.cwnd.max(flight_bytes)) * if startup_flush { 200 } else { 120 } * 1000
                / (u128::from(tb.us_from_ticks(srtt).max(1)) * 100);
            let target = usize::try_from(bytes / eff_mss as u128).unwrap_or(usize::MAX).max(2);
            let half = (meta.cwnd as usize / eff_mss / 2).max(1);
            let lim = if output_gso_max_segments != 0 { usize::from(output_gso_max_segments) } else { usize::from(u16::MAX) };
            target.min(half).min(lim).min(usize::from(u16::MAX)) as u16
        } else {
            0
        };
        Some(FastPathTxLimits {
            mss: hot.mss, tcp_header_len: fast_tcp_hdr_len(hot.hot_flags), neigh_id: hot.neigh_id,
            ipv4_dst_be: hot.ipv4_dst, flight_bytes, in_flight_segs: pipe_slot_in_flight(hot),
            snd_wnd, cwnd: meta.cwnd, send_capacity: meta.send_capacity,
            max_snd_wnd: meta.max_snd_wnd.max(snd_wnd), minshall_blocked, pacing_enabled,
            pacing_deadline, paced_gso_cap,
            idle_restart_due: fast_idle_restart_due(hot, tb.us_from_ticks(now) as u32),
            output_group_flush, startup_flush, output_gso_max_segments, output_group_flush_segs,
        })
    }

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
        let Some(hot) = self.hot_fast_path.get(idx) else { return Err(FastPathTxFallbackReason::SlotNotFast); };
        if !hot.fast_ok() { return Err(FastPathTxFallbackReason::SlotNotFast); }
        let tcp_header_len = fast_tcp_hdr_len(hot.hot_flags);
        if total_len == 0
            || 20u32.saturating_add(u32::from(tcp_header_len)).saturating_add(total_len) > u32::from(u16::MAX)
            || seg_mss == 0
            || seg_mss > hot.mss
        {
            return Err(FastPathTxFallbackReason::PayloadLenInvalid);
        }
        let seg_count_u32 = total_len.div_ceil(u32::from(seg_mss));
        if seg_count_u32 == 0 || seg_count_u32 > u32::from(u16::MAX) || (!is_gso && seg_count_u32 != 1) || (is_gso && seg_count_u32 < 2) {
            return Err(FastPathTxFallbackReason::PayloadLenInvalid);
        }
        if hot.neigh_id == FAST_PATH_NONE_U16 { return Err(FastPathTxFallbackReason::NoEgress); }
        if fast_idle_restart_due(hot, burst_now_us) { return Err(FastPathTxFallbackReason::IdleRestart); }
        if self.fast_path_ts_budget_exceeded(idx, hot.hot_flags, burst_ts_tick, total_len) {
            core::hint::cold_path();
            return Err(FastPathTxFallbackReason::TimestampBudgetExceeded);
        }
        let in_flight = pipe_slot_in_flight(hot);
        if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT { return Err(FastPathTxFallbackReason::FlightQueueFull); }

        let new_flight = hot.flight_bytes().saturating_add(total_len);
        let meta = &self.fast_path_cold_meta[idx];
        let snd_wnd = fast_snd_wnd(hot, meta);
        if new_flight > snd_wnd || new_flight > meta.cwnd || new_flight > meta.send_capacity {
            return Err(FastPathTxFallbackReason::CwndOrWindowLimited);
        }
        let cwnd_limited = unsent_after != 0
            && new_flight.saturating_add(unsent_after.min(u32::from(hot.mss))) > meta.cwnd;
        let (initial_burst, pacing_interval) = if self.fast_path_has_pacing && meta.pacing.is_some() {
            if self.fast_path_pacing_deadline_inner(idx, now).is_some() {
                return Err(FastPathTxFallbackReason::PacingBlocked);
            }
            (self.fast_path_initial_pacing_room_inner(idx, hot.snd_nxt) != 0, self.fast_path_pacing_interval_inner(idx))
        } else {
            (false, None)
        };

        let (adv_wnd, next_deficit_u32) = self.fast_path_adv_window(idx, hot, unread_rx_truesize, unread_rx_segs);
        let seq_start = hot.snd_nxt;
        let flags = wire::ACK | if push_at_end { wire::PSH } else { 0 };
        let csum = if is_gso { 0 } else { fold_pseudo_with_len(hot.pseudo_sum, u16::from(tcp_header_len) + total_len as u16) };
        encode_fast_tcp_hdr(hot, seq_start, flags, adv_wnd, csum, burst_ts_tick, tcp_hdr_out);
        Ok(FastPathMultiTxPrepared {
            tcp_header_len, neigh_id: hot.neigh_id, ipv4_dst_be: hot.ipv4_dst, seq_start,
            seq_end: seq_start.wrapping_add(total_len), in_flight_segs: in_flight + 1,
            seg_count: seg_count_u32 as u16, seg_mss, total_len, slot, burst_now_us, burst_ts_tick, now,
            next_deficit_u32, cwnd_limited, initial_burst, pacing_interval,
        })
    }

    #[inline]
    pub fn fast_path_tx_multi_commit_pipelined(&mut self, prepared: FastPathMultiTxPrepared) -> FastPathPipeTxOutcome {
        let first_seg_len = prepared.total_len.min(u32::from(prepared.seg_mss)) as u16;
        self.fast_path_tx_data_commit_inner(
            prepared.slot, prepared.tcp_header_len, prepared.neigh_id, prepared.ipv4_dst_be,
            prepared.seq_start, prepared.seq_end, prepared.in_flight_segs, prepared.burst_now_us,
            prepared.burst_ts_tick, prepared.next_deficit_u32, first_seg_len, Some(&prepared),
        )
    }

    /// A parked connection still owns its ACK. An egress refresh updates only its cold record.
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
        let Some(hot) = self.hot_fast_path.get(idx) else { return Err(FastPathTxFallbackReason::SlotNotFast); };
        let neigh_id = if hot.fast_ok() {
            hot.neigh_id
        } else if self.fast_path_slot_sync_pending(slot) {
            self.fast_path_cold_meta[idx].neigh_id.unwrap_or(FAST_PATH_NONE_U16)
        } else {
            return Err(FastPathTxFallbackReason::SlotNotFast);
        };
        if neigh_id == FAST_PATH_NONE_U16 { return Err(FastPathTxFallbackReason::NoEgress); }
        let (adv_wnd, next_deficit_u32) = self.fast_path_adv_window(idx, hot, unread_rx_truesize, unread_rx_segs);
        let tcp_header_len = fast_tcp_hdr_len(hot.hot_flags);
        let csum = fold_pseudo_with_len(hot.pseudo_sum, u16::from(tcp_header_len));
        encode_fast_tcp_hdr(hot, hot.snd_nxt, wire::ACK, adv_wnd, csum, burst_ts_tick, tcp_hdr_out);
        Ok(FastPathPipeAckPrepared {
            tcp_header_len, neigh_id, ipv4_dst_be: hot.ipv4_dst, seq: hot.snd_nxt,
            in_flight_segs: pipe_slot_in_flight(hot), slot, burst_now_us, ack: hot.rcv_nxt, next_deficit_u32,
        })
    }

    #[inline]
    pub fn fast_path_tx_pure_ack_commit_pipelined(&mut self, prepared: FastPathPipeAckPrepared) -> FastPathPipeTxOutcome {
        let idx = prepared.slot as usize;
        debug_assert!(self.hot_fast_path[idx].fast_ok() || self.fast_path_slot_sync_pending(prepared.slot));
        let hot = &mut self.hot_fast_path[idx];
        debug_assert!(hot.rcv_nxt == prepared.ack);
        let (hot_flags, multi_rx_was_set, single_rx_was_set) = (
            hot.hot_flags,
            pipe_slot_multi_rx(hot),
            pipe_slot_single_rx_len(hot).is_some(),
        );
        let deficit_spilled = prepared.next_deficit_u32 >= u32::from(u16::MAX);
        hot.rcv_wnd_deficit = if deficit_spilled { u16::MAX } else { prepared.next_deficit_u32 as u16 };
        hot.hot_flags = hot_flags & !(FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_ACK_DELAYED);
        if single_rx_was_set {
            hot.tx_slot = 0;
        } else if hot.tx_slot != FAST_PATH_NONE_U16 {
            hot.tx_slot &= !PIPE_SLOT_MULTI_RX;
        }
        if (hot_flags
            & (FAST_PATH_FLAG_HAS_FLIGHT
                | FAST_PATH_FLAG_ACK_PENDING
                | FAST_PATH_FLAG_TIMESTAMPS
                | FAST_PATH_FLAG_RX_TIME_IN_META))
            == (FAST_PATH_FLAG_HAS_FLIGHT | FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_TIMESTAMPS)
            && hot.last_rx_delta_us != u16::MAX
        {
            core::hint::cold_path();
            let (tx_us, rx_delta) = (hot.last_tx_us, hot.last_rx_delta_us);
            hot.hot_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
            let rx_us = tx_us.wrapping_add(u32::from(rx_delta));
            let tb = self.config.connection.timebase;
            let meta = &mut self.fast_path_cold_meta[idx];
            meta.ts_recent_at = meta.ts_recent_at.max(meta.instant_from_us32(rx_us, tb));
            meta.last_rx_us = rx_us;
        }
        if deficit_spilled { self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = prepared.next_deficit_u32; }
        else if multi_rx_was_set { self.fast_path_cold_meta[idx].rcv_wnd_deficit_u32 = 0; }
        if multi_rx_was_set {
            let meta = &mut self.fast_path_cold_meta[idx];
            (meta.unacked_rx_segs, meta.unacked_rx_bytes, meta.last_ack_sent) = (0, 0, prepared.ack);
        }
        if (hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 && (hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
            self.fast_path_cold_meta[idx].adaptive_departure_needed = true;
            if (hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) == 0 {
                let (prev_tx_us, prev_rx_delta) = (self.hot_fast_path[idx].last_tx_us, self.hot_fast_path[idx].last_rx_delta_us);
                self.fast_path_note_adaptive_departure_pipelined(idx, true, false, prev_tx_us, prev_rx_delta, prepared.burst_now_us);
            }
        }
        FastPathPipeTxOutcome::Fast {
            tcp_header_len: prepared.tcp_header_len, neigh_id: prepared.neigh_id,
            ipv4_dst_be: prepared.ipv4_dst_be, seq_start: prepared.seq, seq_end: prepared.seq,
            in_flight_segs: prepared.in_flight_segs,
        }
    }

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
        match self.fast_path_tx_pure_ack_prepare_pipelined(slot, burst_now_us, burst_ts_tick, unread_rx_truesize, unread_rx_segs, tcp_hdr_out) {
            Ok(p) => self.fast_path_tx_pure_ack_commit_pipelined(p),
            Err(r) => FastPathPipeTxOutcome::SlowPath(r),
        }
    }

    #[inline] pub fn fast_path_set_rx_frame_truesize(&mut self, truesize: u32) { self.fast_path_rx_frame_truesize = truesize; }
    #[inline] pub fn fast_path_set_max_flight_payload(&mut self, max_bytes: u16) {
        self.fast_path_max_flight_payload = if max_bytes == 0 { FAST_PATH_RETX_SLOT_BYTES } else { max_bytes };
    }
    #[inline(always)] pub fn fast_path_max_flight_payload(&self) -> u16 { self.fast_path_max_flight_payload }

    #[inline]
    pub fn fast_path_candidate_quick(&self, id: ConnectionId) -> bool {
        self.fast_path_candidate_bounded_quick(id, self.fast_path_max_flight_payload)
    }

    #[inline]
    pub fn fast_path_candidate_bounded_quick(&self, id: ConnectionId, max_payload_per_flight: u16) -> bool {
        let idx = id.index();
        let Some(slot) = self.slots.get(idx).and_then(Option::as_ref) else { return false };
        if slot.generation != id.generation() || slot.released
            || self.hot_fast_path[idx].fast_ok() || self.hot_fast_path[idx].has_flight()
            || self.fast_path_cold_meta[idx].sync_pending
        {
            return false;
        }
        slot.connection.fast_path_eligible_quick(max_payload_per_flight)
    }

    #[inline]
    pub fn fast_path_candidate_with_flights_quick(&self, id: ConnectionId, max_flights: u16, max_payload_bytes: u32) -> bool {
        self.fast_path_candidate_with_flights_bounded_quick(id, max_flights, FAST_PATH_RETX_SLOT_BYTES, max_payload_bytes)
    }

    #[inline]
    pub fn fast_path_candidate_with_flights_bounded_quick(
        &self,
        id: ConnectionId,
        max_flights: u16,
        max_payload_per_flight: u16,
        max_payload_bytes: u32,
    ) -> bool {
        self.fast_path_check_graduation(id, max_flights, max_payload_per_flight, max_payload_bytes).is_ok()
    }

    /// Whether `id` may go onto the fast path, together with its live flights and its unread data,
    /// and if not, why. Changes nothing.
    #[inline]
    pub fn fast_path_check_graduation(
        &self,
        id: ConnectionId,
        max_flights: u16,
        max_payload_per_flight: u16,
        max_payload_bytes: u32,
    ) -> Result<(), FastPathGraduateRejectReason> {
        self.fast_path_check_slot(id)?.fast_path_check_with_flights(self.now, max_flights, max_payload_per_flight, max_payload_bytes)
    }

    /// What `fast_path_check_graduate_slot` asks of the slot of `id`, without a change.
    fn fast_path_check_slot(&self, id: ConnectionId) -> Result<&crate::connection::Connection, FastPathGraduateRejectReason> {
        use FastPathGraduateRejectReason as R;
        let idx = id.index();
        let Some(slot) = self.slots.get(idx).and_then(Option::as_ref) else { return Err(R::InactiveSlot) };
        if slot.generation != id.generation() || !slot.mapped || slot.released || slot.listener.is_some() { return Err(R::InactiveSlot); }
        if !slot.ipv4_options.is_empty() { return Err(R::NotPlainIpv4); }
        if slot.memory_retry.is_some() { return Err(R::MemoryPressureOrResource); }
        let hot = &self.hot_fast_path[idx];
        if hot.fast_ok() || hot.has_flight() || self.fast_path_cold_meta[idx].sync_pending { return Err(R::PendingFastState); }
        if self.slot_output_reserved(idx) { return Err(R::OutputReserved); }
        Ok(&slot.connection)
    }

    fn fast_path_check_graduate_slot(&mut self, idx: usize, expected_gen: Option<u64>, record_reject: bool) -> bool {
        if self.hot_fast_path.get(idx).is_none_or(HotFastPathConn::fast_ok) { return false; }
        if self.hot_fast_path[idx].has_flight() || self.fast_path_cold_meta[idx].sync_pending {
            if record_reject { self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::PendingFastState); }
            return false;
        }
        if self.slot_output_reserved(idx) {
            if record_reject { self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::OutputReserved); }
            return false;
        }
        let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
            if expected_gen.is_some() && record_reject {
                self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::InactiveSlot);
            }
            return false;
        };
        if expected_gen.is_some_and(|g| s.generation != g)
            || !s.mapped || s.released || s.listener.is_some() || !s.ipv4_options.is_empty() || s.memory_retry.is_some()
        {
            if record_reject {
                let r = if s.memory_retry.is_some() { FastPathGraduateRejectReason::MemoryPressureOrResource }
                    else if !s.ipv4_options.is_empty() { FastPathGraduateRejectReason::NotPlainIpv4 }
                    else { FastPathGraduateRejectReason::InactiveSlot };
                self.record_fast_path_graduate_reject(idx, r);
            }
            return false;
        }
        s.connection.memory_pressure = false;
        true
    }

    fn fast_path_register_demux(&mut self, idx: usize, hot: &HotFastPathConn) -> bool {
        let key = FastPathDemuxKey { peer_ipv4_be: hot.ipv4_dst, wire_ports: hot.wire_ports };
        if self.fast_path_cold_meta[idx].demux_key != Some(key) {
            if let Some(old) = self.fast_path_cold_meta[idx].demux_key.take() { self.fast_path_demux.remove(0, old); }
            if !self.fast_path_demux.insert(0, key, idx as u32) {
                self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::DemuxTableFull);
                return false;
            }
            self.fast_path_cold_meta[idx].demux_key = Some(key);
        }
        true
    }

    fn fast_path_init_cold_meta(
        &mut self,
        idx: usize,
        hot: &HotFastPathConn,
        cand: &FastPathCandidateMeta,
        now: Instant,
        init_ack_progress: Instant,
        pipe_mode: bool,
    ) {
        let meta = &mut self.fast_path_cold_meta[idx];
        (meta.enter_rcv_nxt, meta.enter_snd_una, meta.enter_last_tx_us) = (hot.rcv_nxt, hot.snd_una, hot.last_tx_us);
        meta.enter_now_us64 = self.config.connection.timebase.us_from_ticks(now);
        (meta.rx_wrap_hi, meta.tx_wrap_hi, meta.last_rtt_us, meta.last_rtt_ack_us) = (0, 0, 0, 0);
        (meta.window_threshold, meta.last_rx_us) = (cand.window_threshold, cand.init_last_rx_us);
        (meta.cwnd, meta.ssthresh, meta.send_capacity, meta.rcv_mss) = (cand.cwnd, cand.ssthresh, cand.send_capacity, cand.rcv_mss);
        (meta.unacked_rx_segs, meta.unacked_rx_bytes, meta.last_ack_sent) = (cand.unacked_rx_segs, cand.unacked_rx_bytes, cand.last_ack_sent);
        (meta.ts_recent_at, meta.last_ts_tick, meta.ts_tick_bytes, meta.ts_synced_snd_nxt) =
            (cand.ts_recent_at, cand.last_ts_tick, cand.ts_tick_bytes, hot.snd_nxt);
        (meta.cc_synced_tx_delta, meta.rtt_sample_after, meta.rcv_wnd_deficit_u32) = (0, cand.rtt_sample_after, cand.rcv_wnd_deficit_u32);
        (meta.last_ack_progress_instant, meta.pipe_mode, meta.sync_pending) = (init_ack_progress, pipe_mode, false);
        (meta.max_sent_ip_len, meta.max_acked_ip_len, meta.last_single_flight_ip_len) = (0, 0, 0);
        (meta.snd_sml, meta.max_snd_wnd, meta.pacing, meta.initial_pacing_open) = (cand.snd_sml, cand.max_snd_wnd, cand.pacing, cand.initial_pacing_open);
        (meta.iss_plus_one, meta.initial_window, meta.pacer, meta.pacing_deadline) = (cand.iss_plus_one, cand.initial_window, cand.pacer, cand.pacing_deadline);
        (meta.adaptive_departure_needed, meta.snd_wnd_unscaled_rem) = (cand.adaptive_departure_needed, cand.snd_wnd_unscaled_rem);
        meta.pipe_flights.clear();
        meta.in_flight_wire_segs = 0;
    }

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
        if !self.fast_path_check_graduate_slot(idx, Some(id.generation()), true) { return None; }

        let effective_now = self.now;
        let Some((mut hot, cand, count)) = self.slots[idx].as_ref().unwrap().connection
            .fast_path_prepare_graduate_with_cold_flights(
                &self.tx_pool, neigh_id, path_mtu_payload, effective_now,
                self.fast_path_ack_floor_quarter_us, max_payload_per_flight, out_flights, payload_buf,
            )
        else {
            let r = self.slots[idx].as_ref().unwrap().connection
                .fast_path_diagnose_graduate_reject(
                    effective_now, out_flights.len().min(usize::from(u16::MAX)) as u16,
                    max_payload_per_flight, payload_buf.len().min(u32::MAX as usize) as u32, true, true,
                )
                .unwrap_or(FastPathGraduateRejectReason::SendOrFlightIneligible);
            self.record_fast_path_graduate_reject(idx, r);
            return None;
        };

        if count != 0 {
            let need = count.saturating_sub(self.fast_path_cold_meta[idx].pipe_flights.len());
            if self.fast_path_cold_meta[idx].pipe_flights.try_reserve(need).is_err() {
                self.record_fast_path_graduate_reject(idx, FastPathGraduateRejectReason::MemoryPressureOrResource);
                return None;
            }
        }
        if !self.fast_path_register_demux(idx, &hot) { return None; }

        let tb = self.config.connection.timebase;
        let mut init_ack_progress = 0u64;
        let wnd_rem_bit = if cand.snd_wnd_unscaled_rem != 0 { PIPE_SLOT_WND_REM } else { 0 };
        if count != 0 {
            let (old_c, new_c, ack_prog) = self.slots[idx].as_mut().unwrap().connection
                .fast_path_commit_graduate_with_cold_flights(&mut self.tx_pool);
            init_ack_progress = ack_prog;
            self.recharge(old_c, new_c);
            self.settle_tx_pool_charge();
            hot.last_tx_us = tb.us_from_ticks(out_flights[count - 1].tx_instant) as u32;
            hot.hot_flags |= FAST_PATH_FLAG_HAS_FLIGHT;
            hot.tx_slot = PIPE_SLOT_CC_ACTIVE | wnd_rem_bit | (count as u16);
        } else if cand.needs_cc_active {
            hot.tx_slot = PIPE_SLOT_CC_ACTIVE | wnd_rem_bit;
        }
        let several_owed = cand.unacked_rx_segs > 1;
        if several_owed {
            hot.tx_slot = PIPE_SLOT_MULTI_RX | if hot.tx_slot == FAST_PATH_NONE_U16 { 0 } else { hot.tx_slot };
        }

        if self.slots[idx].as_ref().is_some_and(|s| s.connection.pmtud_active()) { self.fast_path_has_pmtud = true; }
        if cand.pacing.is_some() { self.fast_path_has_pacing = true; }
        self.fast_path_update_strict_ts_budget(hot.hot_flags, cand.ts_tick_bytes);
        self.fast_path_set_meta_egress(idx, neigh_id, path_mtu_payload);
        self.fast_path_init_cold_meta(idx, &hot, &cand, effective_now, init_ack_progress, count != 0 || cand.needs_cc_active || several_owed);

        let meta = &mut self.fast_path_cold_meta[idx];
        let base_ip = 20u16.saturating_add(u16::from(fast_tcp_hdr_len(hot.hot_flags)));
        for f in &out_flights[..count] {
            let (seg_mss, seg_count, first_len, tail_len) = if f.seg_mss != 0 && f.seg_mss < f.payload_len {
                let rem = f.payload_len % f.seg_mss;
                (f.seg_mss, f.payload_len.div_ceil(f.seg_mss), f.seg_mss, if rem == 0 { f.seg_mss } else { rem })
            } else {
                (0, 1, f.payload_len, f.payload_len)
            };
            let (ip_len, tail_ip_len) = (base_ip.saturating_add(first_len), base_ip.saturating_add(tail_len));
            meta.max_sent_ip_len = meta.max_sent_ip_len.max(ip_len);
            meta.in_flight_wire_segs = meta.in_flight_wire_segs.saturating_add(u32::from(seg_count));
            meta.pipe_flights.push_back(FastPathPipeFlightMeta {
                seq_start: f.seq_start, seq_end: f.seq_end, tx_instant: f.tx_instant, seg_mss, seg_count, ip_len, tail_ip_len,
            });
        }

        if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
            let _ = self.slots[idx].as_mut().unwrap().connection.fast_path_defer_pending_ack_to_fast(effective_now);
        }
        let next_deadline = self.slots[idx].as_ref().unwrap().deadline();
        self.deadlines.set(idx, next_deadline);
        self.clear_timer_turn_if_owner(idx);
        self.output.remove(idx);
        self.hot_fast_path[idx] = hot;
        self.fast_path_renew_receive_view(idx);
        if count != 0 {
            let due = self.fast_path_flight_pto_deadline(idx as u32);
            self.fast_path_pto_timers.get_mut().set(idx as u32, due);
        }
        self.record_fast_path_graduation(idx);
        Some(count)
    }

    #[inline(always)] pub fn fast_path_active_count(&self) -> usize { self.fast_path_active }
    #[inline(always)] pub fn fast_path_sync_pending_count(&self) -> usize { self.fast_path_sync_pending }
    #[inline(always)]
    pub fn fast_path_slot_sync_pending(&self, core_slot: u32) -> bool {
        self.fast_path_sync_pending != 0 && self.fast_path_cold_meta.get(core_slot as usize).is_some_and(|m| m.sync_pending)
    }
    #[inline]
    pub fn fast_path_slot_is_closed(&self, core_slot: u32) -> bool {
        self.slots.get(core_slot as usize).and_then(Option::as_ref).is_none_or(|s| s.released || s.connection.state() == crate::State::Closed)
    }
    #[inline] pub fn fast_path_graduations(&self) -> u64 { self.fast_path_diag.graduations }
    #[inline] pub fn fast_path_exits(&self) -> [u64; FastPathExitReason::COUNT] { self.fast_path_diag.exits }
    #[inline] pub fn fast_path_graduate_rejects(&self) -> [u64; FastPathGraduateRejectReason::COUNT] { self.fast_path_diag.graduate_rejects }
    #[inline]
    pub fn fast_path_note_next_exit_reason(&mut self, slot: u32, reason: FastPathExitReason) {
        let idx = slot as usize;
        if self.hot_fast_path.get(idx).is_some_and(HotFastPathConn::fast_ok)
            && let Some(meta) = self.fast_path_cold_meta.get_mut(idx)
            && meta.pending_exit_reason.is_none()
        {
            meta.pending_exit_reason = Some(reason);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn fast_path_record_graduate_reject(&mut self, id: ConnectionId, reason: FastPathGraduateRejectReason) {
        let idx = id.index();
        if self.slots.get(idx).and_then(Option::as_ref).is_some_and(|s| s.generation == id.generation()) {
            self.record_fast_path_graduate_reject(idx, reason);
        } else {
            self.fast_path_diag.graduate_rejects[reason.index()] += 1;
        }
    }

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
        match self.fast_path_check_slot(id) {
            Ok(connection) => connection
                .fast_path_diagnose_graduate_reject(self.now, max_flights, max_payload_per_flight, max_payload_bytes, allow_live_flights, true)
                .unwrap_or(FastPathGraduateRejectReason::SendOrFlightIneligible),
            Err(reason) => reason,
        }
    }

    /// The reason last recorded for `id`.
    #[inline]
    pub fn fast_path_last_graduate_reject(&self, id: ConnectionId) -> Option<FastPathGraduateRejectReason> {
        self.fast_path_cold_meta.get(id.index())?.last_graduate_reject
    }

    #[inline]
    pub fn fast_path_conn_state(&self, id: ConnectionId) -> Option<FastPathCoreConnState> {
        let idx = id.index();
        let s = self.slots.get(idx)?.as_ref()?;
        if s.generation != id.generation() || s.released { return None; }
        let (hot, meta) = (self.hot_fast_path.get(idx)?, self.fast_path_cold_meta.get(idx)?);
        Some(FastPathCoreConnState {
            fast_ok: hot.fast_ok(), sync_pending: meta.sync_pending, has_flight: hot.has_flight(),
            pipe_mode: meta.pipe_mode, egress_armed: meta.neigh_id.is_some(),
            in_flight_segs: pipe_slot_in_flight(hot), flight_bytes: if hot.has_flight() { hot.flight_bytes() } else { 0 },
            graduations: meta.graduations, exits: meta.exits, graduate_rejects: meta.graduate_rejects,
            last_exit_reason: meta.last_exit_reason, last_graduate_reject: meta.last_graduate_reject,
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
        let hot = &self.hot_fast_path[index];
        if let Some(s) = self.slots[index].as_mut() {
            s.connection.cold.fast_path_full_until = if pipe_slot_in_flight(hot) >= FAST_PATH_MAX_PIPE_FLIGHT {
                s.connection.acknowledged() + meta.tx_acked_delta(hot.snd_una) + 2 * u64::from(hot.flight_bytes())
            } else {
                0
            };
        }
        meta.exits = meta.exits.saturating_add(1);
        meta.last_exit_reason = Some(reason);
        self.fast_path_diag.exits[reason.index()] += 1;
    }

    #[cold]
    #[inline(never)]
    fn record_fast_path_graduate_reject(&mut self, index: usize, reason: FastPathGraduateRejectReason) {
        self.fast_path_diag.graduate_rejects[reason.index()] += 1;
        if let Some(meta) = self.fast_path_cold_meta.get_mut(index) {
            meta.graduate_rejects = meta.graduate_rejects.saturating_add(1);
            meta.last_graduate_reject = Some(reason);
        }
    }

    #[inline]
    pub fn fast_path_set_egress(&mut self, id: ConnectionId, neigh_id: u16, path_mtu_payload: u16) {
        let idx = id.index();
        if self.slots.get(idx).and_then(Option::as_ref).is_none_or(|s| s.generation != id.generation() || s.released) {
            return;
        }
        if neigh_id == FAST_PATH_NONE_U16 {
            let _ = self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::EgressInvalidated);
            self.fast_path_set_meta_egress(idx, FAST_PATH_NONE_U16, 0);
            self.hot_fast_path[idx].neigh_id = FAST_PATH_NONE_U16;
            return;
        }
        if self.hot_fast_path[idx].fast_ok()
            && self.fast_path_cold_meta[idx].neigh_id == Some(neigh_id)
            && self.fast_path_cold_meta[idx].path_mtu_payload == path_mtu_payload
        {
            return;
        }
        if self.hot_fast_path[idx].fast_ok() {
            let _ = self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::EgressInvalidated);
        }
        self.fast_path_set_meta_egress(idx, neigh_id, path_mtu_payload);
        self.fast_path_try_arm_slot_inner(idx, true, false);
    }

    #[inline]
    pub fn fast_path_invalidate_all(&mut self) {
        if self.fast_path_active != 0 || self.fast_path_egress_armed != 0 || !self.fast_path_demux.is_empty() {
            self.fast_path_invalidate_all_slow();
        }
    }

    #[inline]
    pub fn fast_path_invalidate_slot(&mut self, slot: u32) -> Option<FastPathSlowSync> {
        let idx = slot as usize;
        if idx < self.fast_path_cold_meta.len() {
            self.fast_path_set_meta_egress(idx, FAST_PATH_NONE_U16, 0);
            self.hot_fast_path[idx].neigh_id = FAST_PATH_NONE_U16;
        }
        self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::EgressInvalidated)
    }

    #[inline]
    pub fn fast_path_connection_id(&self, slot: u32) -> Option<ConnectionId> {
        let idx = slot as usize;
        (!self.slots.get(idx)?.as_ref()?.released).then(|| self.id(idx))
    }

    #[inline(always)]
    pub fn fast_path_slot_hot_if_ok(&self, slot: u32) -> Option<&HotFastPathConn> {
        self.hot_fast_path.get(slot as usize).filter(|h| h.fast_ok())
    }

    #[inline(always)]
    pub fn fast_path_slot_hot(&self, slot: u32) -> Option<&HotFastPathConn> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if hot.fast_ok() { return Some(hot); }
        self.slots.get(idx)?.as_ref()?;
        Some(hot)
    }

    #[inline]
    pub fn fast_path_tx_stream_end(&self, core_slot: u32) -> Option<u64> {
        let idx = core_slot as usize;
        let s = self.slots.get(idx)?.as_ref()?;
        if s.released { return None; }
        let (hot, meta) = (self.hot_fast_path.get(idx)?, self.fast_path_cold_meta.get(idx)?);
        if hot.fast_ok() || meta.sync_pending {
            Some(s.connection.acknowledged().saturating_add(meta.tx_acked_delta(hot.snd_una)).saturating_add(u64::from(hot.flight_bytes())))
        } else {
            Some(s.connection.queued_end())
        }
    }

    #[inline]
    fn fast_path_rto_ticks_with_cfg(cfg: &crate::ConnectionConfig, hot: &HotFastPathConn) -> u64 {
        let tb = cfg.timebase;
        if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
            u64::from(hot.srtt_ticks)
                .saturating_add(u64::from(hot.rttvar_ticks).saturating_mul(4).max(tb.ticks_from_us(cfg.rto_min_us.max(1_000))))
                .min(tb.ticks_from_us(60_000_000))
        } else if hot.rto_16us != 0 {
            tb.ticks_from_us(u64::from(hot.rto_16us) * 16)
        } else {
            tb.ticks_from_us(cfg.rto_min_us.max(1_000))
        }
    }

    #[inline]
    fn fast_path_rto_ticks_for(&self, hot: &HotFastPathConn) -> u64 {
        Self::fast_path_rto_ticks_with_cfg(&self.config.connection, hot)
    }

    #[inline]
    pub fn fast_path_effective_pto_us(&self, slot: u32) -> u32 {
        let cfg = &self.config.connection;
        let Some(hot) = self.hot_fast_path.get(slot as usize) else {
            return cfg.rto_min_us.max(1_000).min(u64::from(u32::MAX)) as u32;
        };
        let rto_us = cfg.timebase.us_from_ticks(self.fast_path_rto_ticks_for(hot));
        self.fast_path_pto_us(hot, self.fast_path_cold_meta.get(slot as usize)).min(rto_us).min(u64::from(u32::MAX)) as u32
    }

    /// The PTO of `hot`, which its RTO may still shorten.
    #[inline(always)]
    fn fast_path_pto_us(&self, hot: &HotFastPathConn, meta: Option<&FastPathSlotMeta>) -> u64 {
        if (hot.hot_flags & FAST_PATH_FLAG_HAS_SRTT) == 0 { return 1_000_000; }
        let cfg = &self.config.connection;
        let multi = pipe_slot_cc_active(hot) && meta.map_or(pipe_slot_in_flight(hot) > 1, |m| m.in_flight_wire_segs > 1);
        let delay = if multi { cfg.tlp_timer_margin_us } else { cfg.peer_max_ack_delay_us };
        cfg.timebase.us_from_ticks(u64::from(hot.srtt_ticks)).saturating_mul(2).saturating_add(delay).max(1)
    }

    #[inline]
    pub fn fast_path_flight_pto_deadline(&self, slot: u32) -> Option<Instant> {
        let idx = slot as usize;
        let hot = self.hot_fast_path.get(idx)?;
        if !hot.has_flight() { return None; }
        let meta = self.fast_path_cold_meta.get(idx)?;
        let tb = self.config.connection.timebase;
        let last_tx = meta.instant_from_us32(hot.last_tx_us, tb);
        let first_tx = meta.pipe_flights.front().map_or(last_tx, |f| f.tx_instant);
        let last_ack = meta.last_ack_progress_instant;
        let (rto_from, pto_from) = (first_tx.max(last_ack), last_tx.max(last_ack));
        let (pto_us, least_rto) = (self.fast_path_pto_us(hot, Some(meta)), self.fast_path_min_rto);
        let pto = tb.ticks_from_us(pto_us);
        let tlp_dl = pto_from.saturating_add(pto);
        // Whatever the RTO is, it neither shortens such a PTO nor comes before it.
        if pto <= least_rto && tlp_dl <= rto_from.saturating_add(least_rto) { return Some(tlp_dl); }
        let rto = self.fast_path_rto_ticks_for(hot);
        let tlp_dl = pto_from.saturating_add(tb.ticks_from_us(pto_us.min(tb.us_from_ticks(rto))));
        Some(tlp_dl.min(rto_from.saturating_add(rto)))
    }

    /// No RTO is shorter, in microseconds. Before the first RTT sample it is a second, however long
    /// `rto_min_us` is, and kept in units of 16 us.
    fn fast_path_min_rto_us(c: &crate::ConnectionConfig) -> u64 { c.rto_min_us.min(1_000_000) / 16 * 16 }

    pub(crate) fn compute_fast_path_min_rto(c: &crate::ConnectionConfig) -> u64 {
        c.timebase.ticks_from_us(Self::fast_path_min_rto_us(c))
    }

    /// The shortest PTO of a single segment, in ticks, less the microsecond that its deadline loses of
    /// `self.now`.
    pub(crate) fn compute_fast_path_min_pto(c: &crate::ConnectionConfig) -> u64 {
        let us = c.peer_max_ack_delay_us.min(Self::fast_path_min_rto_us(c)).clamp(1, 1_000_000);
        c.timebase.ticks_from_us(us - 1)
    }

    /// What the PTO adds to twice the SRTT, in ticks: with one segment in flight, and with more. At most
    /// a second, which is the PTO before the first RTT sample.
    pub(crate) fn compute_fast_path_pto_delay(c: &crate::ConnectionConfig) -> [u64; 2] {
        [c.peer_max_ack_delay_us, c.tlp_timer_margin_us].map(|us| c.timebase.ticks_from_us(us.min(1_000_000)))
    }

    /// What `fast_path_pipe_pto` adds to twice the SRTT, in ticks: the delay with more than one segment
    /// in flight, less the 3 us of `fast_path_least_pto`. None if it is shorter than that.
    pub(crate) fn compute_fast_path_pipe_delay(c: &crate::ConnectionConfig) -> Option<u32> {
        let [_, more] = Self::compute_fast_path_pto_delay(c);
        more.checked_sub(c.timebase.ticks_from_us(3)).map(|delay| delay as u32)
    }

    /// No pipe is due within this after a send or an ACK at `self.now`. A single segment and the RTO take
    /// no less than `fast_path_min_pto`, more segments no less than the sum or the RTO. It is what
    /// `fast_path_least_pto` returns for them, unless the RTO decides.
    #[inline(always)]
    fn fast_path_pipe_pto(&self, srtt_ticks: u32) -> u64 {
        (2 * u64::from(srtt_ticks) + u64::from(self.fast_path_pipe_delay)).min(self.fast_path_min_pto)
    }

    /// The PTO that starts at `self.now` with an ACK that leaves flights, or with a send that starts a
    /// flight or adds a second one; or up to 3 us less. The deadline counts in whole microseconds, so it
    /// loses less than one of `self.now`, and less than one of the RTO or, twice, of the SRTT.
    #[inline(always)]
    fn fast_path_least_pto(&self, idx: usize) -> u64 {
        let hot = &self.hot_fast_path[idx];
        let delay = self.fast_path_pto_delay[usize::from(self.fast_path_cold_meta[idx].in_flight_wire_segs > 1)];
        let mut pto = 2 * u64::from(hot.srtt_ticks) + delay;
        if pto > self.fast_path_min_rto { pto = pto.min(self.fast_path_rto_ticks_for(hot)); }
        pto.saturating_sub(self.config.connection.timebase.ticks_from_us(3))
    }

    /// Sees to it that the PTO timer of `idx` is in time after a send or an ACK at `self.now`. The flight is
    /// not due within `pto` from then on, unless by the RTO of an older segment, which a send does not change:
    /// for that the timer was in time already. A timer that fires earlier stays: by then the flight is mostly
    /// acknowledged, and `fast_path_first_pto` drops the timer or moves it to where it belongs by then.
    #[inline(always)]
    fn fast_path_arm_pto(&mut self, idx: usize, pto: u64) {
        // One that is not armed counts as late here, and so does one that is due already.
        if self.fast_path_pto_timers.get_mut().deadline(idx as u32).wrapping_sub(self.now) > pto { self.fast_path_arm_pto_slow(idx); }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_arm_pto_slow(&mut self, idx: usize) {
        let pto = if pipe_slot_cc_active(&self.hot_fast_path[idx]) { self.fast_path_least_pto(idx) } else { self.fast_path_min_pto };
        let (at, timers) = (self.now.saturating_add(pto), self.fast_path_pto_timers.get_mut());
        if timers.deadline(idx as u32) > at { timers.set(idx as u32, Some(at)); }
    }

    fn fast_path_pto_timer_is_in_time(&self, idx: usize) -> bool {
        self.fast_path_flight_pto_deadline(idx as u32)
            .is_none_or(|due| self.fast_path_pto_timers.borrow().deadline(idx as u32) <= due)
    }

    /// The first PTO by `until`, and whose it is. On the way there it drops the timers whose flight
    /// is gone, and moves those whose flight is due later.
    #[inline(never)]
    fn fast_path_first_pto(&self, until: Instant) -> Option<(Instant, u32)> {
        let mut timers = self.fast_path_pto_timers.borrow_mut();
        while let Some((at, slot)) = timers.first().filter(|&(at, _)| at <= until) {
            let due = self.fast_path_flight_pto_deadline(slot);
            if due == Some(at) { return Some((at, slot)); }
            timers.set(slot, due);
        }
        None
    }

    /// When the first flight on the fast path is due for a probe or a retransmission.
    #[inline]
    pub fn fast_path_next_pto_deadline(&self) -> Option<Instant> {
        self.fast_path_first_pto(Instant::MAX).map(|(at, _)| at)
    }

    /// A connection whose flight is due for a probe or a retransmission at `now`, the one that is due
    /// first. It stays due until the stack has the flight (`fast_path_inject_flights`) or
    /// `fast_path_drop_pto` was called.
    #[inline]
    pub fn fast_path_due_pto(&mut self, now: Instant) -> Option<u32> {
        self.fast_path_first_pto(now).map(|(_, slot)| slot)
    }

    /// Whether a PTO timer has come up by `now`. Unless one has, `fast_path_due_pto` finds none.
    #[inline(always)]
    pub fn fast_path_pto_timer_is_up(&mut self, now: Instant) -> bool {
        self.fast_path_pto_timers.get_mut().first_deadline() <= now
    }

    /// Stops the PTO timer of a connection whose flight waits for memory to get to the stack. The
    /// caller then runs the timeout as soon as the flight is there.
    pub fn fast_path_drop_pto(&mut self, slot: u32) {
        self.fast_path_pto_timers.get_mut().set(slot, None);
    }

    #[inline]
    pub(crate) fn compute_fast_path_default_delayed_ack_ticks(c: &crate::ConnectionConfig) -> u64 {
        let raw_ticks = if c.delayed_ack_us == 0 {
            0
        } else if c.adaptive_ack {
            u64::from(c.ack_timeout_floor() as u32)
        } else {
            u64::from(c.timebase.ticks_from_us(c.delayed_ack_us) as u32)
        };
        c.timebase
            .ticks_from_us(c.timebase.us_from_ticks(raw_ticks).min(u64::from(u32::MAX)))
    }

    #[cold]
    #[inline(never)]
    fn fast_path_delayed_ack_ticks_slow(&self, slot: u32) -> u64 {
        let Some(s) = self.slots.get(slot as usize).and_then(Option::as_ref) else {
            return self.fast_path_default_delayed_ack_ticks;
        };
        let tb = self.config.connection.timebase;
        tb.ticks_from_us(
            tb.us_from_ticks(s.connection.fast_path_delayed_ack_delay_ticks())
                .min(u64::from(u32::MAX)),
        )
    }

    #[inline]
    pub fn fast_path_delayed_ack_ticks_for_hot(&self, slot: u32, hot_flags: u32) -> u64 {
        if (hot_flags & (FAST_PATH_FLAG_ADAPTIVE_ACK | FAST_PATH_FLAG_ATO_AT_FLOOR))
            != FAST_PATH_FLAG_ADAPTIVE_ACK
        {
            let ticks = self.fast_path_default_delayed_ack_ticks;
            debug_assert_eq!(
                ticks,
                self.fast_path_delayed_ack_ticks_slow(slot),
                "fast_path_delayed_ack_ticks_for_hot fast path diverged from slow path"
            );
            return ticks;
        }
        self.fast_path_delayed_ack_ticks_slow(slot)
    }

    /// The octets of the segments that `slot` owes one ACK for, if they are more than one. Without
    /// timestamps nothing keeps the first one's length.
    fn fast_path_owed_for_several(&self, slot: u32) -> Option<u32> {
        let hot = self.hot_fast_path.get(slot as usize).filter(|h| h.fast_ok())?;
        let meta = &self.fast_path_cold_meta[slot as usize];
        let flags = FAST_PATH_FLAG_ACK_PENDING | FAST_PATH_FLAG_TIMESTAMPS;
        (hot.hot_flags & flags == flags && pipe_slot_multi_rx(hot) && meta.unacked_rx_segs >= 2)
            .then_some(meta.unacked_rx_bytes)
    }

    /// Whether the ACK that `slot` owes for several segments may wait for the application, which has
    /// data of them unread. An answer then carries it, or `fast_path_read_calls_for_ack` tells when
    /// it is due, or its delay runs out.
    pub fn fast_path_ack_waits_for_reader(&self, slot: u32) -> bool {
        let connection = |s: &crate::endpoint::Slot, unacked| s.connection.ack_waits_for_reader(unacked);
        self.fast_path_owed_for_several(slot)
            .zip(self.slots[slot as usize].as_ref())
            .is_some_and(|(unacked, s)| connection(s, unacked))
    }

    /// Whether the application, which has just read all there was, is to be followed by an ACK if it
    /// does not answer: more than one segment waits for it, as in Linux's `__tcp_cleanup_rbuf`.
    pub fn fast_path_read_calls_for_ack(&self, slot: u32) -> bool {
        self.fast_path_owed_for_several(slot).is_some()
    }

    /// Whether the ACK that a fast connection owes is the one that it already owed as it came there.
    pub(crate) fn fast_path_owes_since_entry(&self, idx: usize) -> bool {
        let (hot, meta) = (&self.hot_fast_path[idx], &self.fast_path_cold_meta[idx]);
        hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING != 0 && hot.rcv_nxt == meta.enter_rcv_nxt && meta.rx_wrap_hi == 0
    }

    /// When the ACK is due that a connection already owed as it came to the fast path. None if it
    /// owes none, or another one. The adapter has to ask as soon as the connection is there, and to
    /// keep the time: with the next segment or flight the stack drops it.
    pub fn fast_path_owed_ack_deadline(&self, slot: u32) -> Option<Instant> {
        let idx = slot as usize;
        let connection = &self.slots[idx].as_ref()?.connection;
        (self.hot_fast_path[idx].fast_ok() && self.fast_path_owes_since_entry(idx))
            .then(|| connection.fast_path_ack_deadline().unwrap_or(self.now))
    }

    #[inline]
    pub fn fast_path_delayed_ack_us(&self, slot: u32) -> u32 {
        let Some(s) = self.slots.get(slot as usize).and_then(Option::as_ref) else {
            return self.fast_path_default_delayed_ack_us();
        };
        self.config.connection.timebase.us_from_ticks(s.connection.fast_path_delayed_ack_delay_ticks()).min(u64::from(u32::MAX)) as u32
    }

    #[inline]
    pub fn fast_path_default_delayed_ack_us(&self) -> u32 {
        let c = &self.config.connection;
        let us = if c.delayed_ack_us == 0 { 0 } else if c.adaptive_ack { c.delayed_ack_us.min(40_000) } else { c.delayed_ack_us };
        us.min(u64::from(u32::MAX)) as u32
    }

    /// Whether a read of `slot` may have to do more than take the adapter's data: the stack holds
    /// unread data, the connection is off the fast path, or its peer has so little window left that
    /// [`Self::fast_path_window_update_due`] may say yes.
    #[inline]
    pub fn fast_path_long_read_needed(&self, slot: u32) -> bool {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get(idx).filter(|h| h.fast_ok()) else { return true };
        let view = self.fast_path_receive_view(idx);
        view.unread || self.fast_path_remaining_window(idx, hot) <= view.read_window_cutoff
    }

    #[inline]
    fn fast_path_receive_view(&self, idx: usize) -> &FastPathReceiveView {
        debug_assert!(self.fast_path_receive_view_is_current(idx));
        &self.fast_path_receive[idx]
    }

    fn fast_path_receive_view_is_current(&self, idx: usize) -> bool {
        self.slots[idx].as_ref().is_some_and(|s| s.connection.fast_path_receive_view() == self.fast_path_receive[idx])
    }

    /// To call after every change of what [`FastPathReceiveView`] copies, while the connection is on
    /// the fast path or parked, and before it goes there. What grows the window does it itself.
    fn fast_path_renew_receive_view(&mut self, idx: usize) {
        self.fast_path_receive[idx] = self.slots[idx].as_ref().unwrap().connection.fast_path_receive_view();
    }

    /// Whether reads have opened the window of a fast connection enough for an ACK that only says so,
    /// with `unread_rx_*` still unread. No timer does it later: the peer would wait to probe.
    #[cold]
    #[inline(never)]
    pub fn fast_path_window_update_due(&self, slot: u32, unread_rx_truesize: u32, unread_rx_segs: u16) -> bool {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get(idx).filter(|h| h.fast_ok()) else { return false };
        let local_shift = (hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let old = (u32::from(hot.rcv_wnd_wire) << local_shift).saturating_sub(self.fast_path_deficit(idx, hot));
        let (field, _) = self.fast_path_adv_window(idx, hot, unread_rx_truesize, unread_rx_segs);
        let credit = (u32::from(field) << local_shift).saturating_sub(old);
        self.slots.get(idx).and_then(Option::as_ref).is_some_and(|s| s.connection.fast_path_window_credit_due(old, credit))
    }

    /// The delayed ACK of `slot` came due. Returns whether the connection is fast and still owes it;
    /// the caller then sends it with `fast_path_tx_pure_ack_*`. As at the connection's own timer, an
    /// adaptive receiver goes back to quick ACKs: the application was not going to reply in time.
    #[cold]
    #[inline(never)]
    pub fn fast_path_expire_delayed_ack(&mut self, slot: u32) -> bool {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get(idx).copied() else { return false };
        if !hot.fast_ok() || (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) == 0 { return false; }
        if (hot.hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) != 0 {
            let remaining_wnd = self.fast_path_remaining_window(idx, &hot);
            if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                s.connection.fast_path_expire_delayed_ack(remaining_wnd);
            }
            self.hot_fast_path[idx].hot_flags &= !FAST_PATH_FLAG_ATO_AT_FLOOR;
        }
        true
    }

    #[inline]
    pub fn fast_path_promote_timeout(&mut self, slot: u32, now: Instant) -> bool {
        let idx = slot as usize;
        if self.slots.get(idx).and_then(Option::as_ref).is_none() || self.hot_fast_path[idx].has_flight() { return false; }
        let live = self.hot_fast_path[idx].fast_ok() || self.fast_path_cold_meta[idx].sync_pending;
        if live && self.fast_path_unread_apart(idx) { return false; }
        if live
            && matches!(self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::PtoPromotion), FastPathSyncResult::Aborted)
        {
            self.refresh(idx);
            return true;
        }
        let effective_now = now.max(self.now);
        let _ = self.clock(effective_now);
        if let Some(s) = self.slots[idx].as_mut() { s.connection.fast_path_arm_timeout_recovery(effective_now); }
        self.refresh(idx);
        true
    }

    #[inline]
    pub fn fast_path_retire_evicted_slot(&mut self, slot: u32, unacked_payload: &[u8]) -> bool {
        let idx = slot as usize;
        if self.slots.get(idx).and_then(Option::as_ref).is_none() { return false; }
        let hot = self.hot_fast_path[idx];
        if !hot.has_flight() {
            if (hot.fast_ok() || self.fast_path_cold_meta[idx].sync_pending) && !self.fast_path_unread_apart(idx) {
                self.fast_path_finish_sync(idx, FastPathExitReason::RetxRingEviction);
            }
            return false;
        }
        if unacked_payload.is_empty() || unacked_payload.len() != hot.flight_bytes() as usize { return false; }
        let tx_instant = self.fast_path_cold_meta[idx].instant_from_us32(hot.last_tx_us, self.config.connection.timebase);
        self.fast_path_inject_flights(slot, &[FastPathFlightSlice {
            seq_start: hot.snd_una, seq_end: hot.snd_nxt, payload: unacked_payload, tx_instant, seg_mss: 0,
        }]) == FastPathInjectOutcome::Done
    }

    fn fast_path_leave_tx(&self, idx: usize, copied: usize, extra_entries: usize) -> FastPathTx {
        let hot = &self.hot_fast_path[idx];
        FastPathTx {
            bytes: hot.flight_bytes() as usize,
            wire_segs: (self.fast_path_cold_meta[idx].in_flight_wire_segs as usize).max(usize::from(hot.has_flight())),
            copied,
            extra_entries,
        }
    }

    /// The adapter has only ring slots for this connection.
    #[inline]
    pub fn fast_path_parked_without_room(&self, slot: u32) -> bool {
        self.fast_path_parked_without_room_for(slot, 0)
    }

    /// A parked retry needn't gather flights if even a lower bound won't fit.
    /// Count one range per flight if all are in chunks, otherwise at least one
    /// for a nonempty chunk FIFO. Only the ring bytes need copying.
    #[doc(hidden)]
    #[inline]
    pub fn fast_path_parked_without_room_for(&self, slot: u32, chunk_bytes: usize) -> bool {
        if !self.fast_path_slot_sync_pending(slot) || self.fast_path_slot_is_closed(slot) { return false; }
        let idx = slot as usize;
        let hot = &self.hot_fast_path[idx];
        if !hot.has_flight() || hot.flight_bytes() == 0 { return false; }
        let Some(copied) = (hot.flight_bytes() as usize).checked_sub(chunk_bytes) else { return false };
        let ranges = if copied == 0 { usize::from(pipe_slot_in_flight(hot)) } else { usize::from(chunk_bytes != 0) };
        let tx = self.fast_path_leave_tx(idx, copied, ranges);
        self.slots[idx].as_ref().unwrap().connection.fast_path_flights_min_cost(&self.tx_pool, tx) > self.buffer_room()
    }

    /// Parks `slot` as `fast_path_inject_flights` does if it finds no memory: there is none to gather the flights for it.
    #[cold]
    #[inline(never)]
    pub fn fast_path_park_without_memory(&mut self, slot: u32) {
        self.fast_path_park_slot_sync_pending(slot as usize, FastPathExitReason::MemoryPressure);
    }

    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_flights(&mut self, slot: u32, flights: &[FastPathFlightSlice<'_>]) -> FastPathInjectOutcome {
        self.fast_path_inject_tx(slot, flights, 0, (0, 0), &mut core::iter::empty())
    }

    /// A flight with no payload in the slice has its data in this endpoint's transmit store.
    /// `spans` yields those flights in sequence order, in `ranges` nonempty ranges in all.
    /// `unsent` gives the bytes and range count that will follow, for the group claim only.
    /// NoMemory leaves the iterator untouched. After any other outcome
    /// the caller releases whatever the stack did not take.
    #[doc(hidden)]
    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_tx(
        &mut self,
        slot: u32,
        flights: &[FastPathFlightSlice<'_>],
        ranges: usize,
        unsent: (usize, usize),
        spans: &mut dyn Iterator<Item = (ntcp_buffer::ChunkRef, u32, u32)>,
    ) -> FastPathInjectOutcome {
        let idx = slot as usize;
        if self.fast_path_slot_is_closed(slot) { return FastPathInjectOutcome::Done; }
        let hot = self.hot_fast_path[idx];
        let sync_needed = hot.fast_ok() || self.fast_path_cold_meta[idx].sync_pending;
        if hot.has_flight() == flights.is_empty() { return self.fast_path_abort_flight_mismatch(idx); }
        if flights.is_empty() {
            if ranges != 0 { return self.fast_path_abort_flight_mismatch(idx); }
            if unsent.0 != 0 { self.fast_path_claim_leave(idx, FastPathTx::default(), unsent); }
            if sync_needed && matches!(self.fast_path_finish_sync(idx, FastPathExitReason::ApiControl), FastPathSyncResult::Aborted) {
                return FastPathInjectOutcome::Contradiction;
            }
            return FastPathInjectOutcome::Done;
        }
        let Some(tx) = FastPathTx::checked(flights, ranges) else {
            return self.fast_path_abort_flight_mismatch(idx);
        };
        if flights.first().is_some_and(|f| f.seq_start != hot.snd_una)
            || flights.last().is_some_and(|f| f.seq_end != hot.snd_nxt)
            || tx.bytes != hot.flight_bytes() as usize
        {
            return self.fast_path_abort_flight_mismatch(idx);
        }

        if !self.fast_path_claim_leave(idx, tx, unsent) {
            self.settle_tx_pool_charge();
            if sync_needed { self.fast_path_park_slot_sync_pending(idx, FastPathExitReason::MemoryPressure); }
            return FastPathInjectOutcome::NoMemory;
        }
        let room = self.room(false);
        let taken = self.take_rest(false);
        let staged = self.slots[idx].as_mut().unwrap().connection
            .fast_path_stage_flights(&mut self.tx_pool, room, flights, !sync_needed, tx);
        let (old_charge, new_charge) = match staged {
            Ok((old, new)) | Err(FastPathStageError::NoMemory { old_charge: old, new_charge: new }) => (old, new),
            Err(FastPathStageError::Contradiction) => (0, 0),
        };
        self.settle(taken, old_charge, new_charge);
        match staged {
            Ok(_) => {}
            Err(FastPathStageError::NoMemory { .. }) => {
                self.settle_tx_pool_charge();
                if sync_needed { self.fast_path_park_slot_sync_pending(idx, FastPathExitReason::MemoryPressure); }
                return FastPathInjectOutcome::NoMemory;
            }
            Err(FastPathStageError::Contradiction) => return self.fast_path_abort_flight_mismatch(idx),
        }

        if !self.slots[idx].as_mut().unwrap().connection.fast_path_take_flights(&mut self.tx_pool, flights, ranges, spans) {
            return self.fast_path_abort_flight_mismatch(idx);
        }
        let meta = &mut self.fast_path_cold_meta[idx];
        let cc_already_recorded = !meta.pipe_flights.is_empty();
        let last_ack_progress = meta.last_ack_progress_instant;
        meta.parked.backoff = meta.backoff_left();
        meta.parked.rto_only = meta.rto_only(hot.snd_una);
        let parked = core::mem::take(&mut meta.parked);
        if sync_needed && matches!(self.fast_path_sync_to_cold_slot_inner(idx, FastPathExitReason::ApiControl), FastPathSyncResult::Aborted) {
            self.settle_tx_pool_charge();
            self.refresh(idx);
            return FastPathInjectOutcome::Contradiction;
        }
        let connection = &mut self.slots[idx].as_mut().unwrap().connection;
        connection.fast_path_commit_staged_fast_flights(flights, cc_already_recorded, last_ack_progress, parked);
        self.hot_fast_path[idx].hot_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
        self.hot_fast_path[idx].tx_slot = FAST_PATH_NONE_U16;
        self.fast_path_cold_meta[idx].clear_pipe_flights();
        self.fast_path_set_sync_pending(idx, false);
        self.settle_tx_pool_charge();
        self.refresh(idx);
        if tx.copied != 0 { self.fast_path_share_room_left(); }
        FastPathInjectOutcome::Done
    }

    /// Takes the acknowledgment and the window of a segment for a parked connection, whose hand-over found
    /// no memory. What is acknowledged needs none any more, and that may be all that ever makes it fit. The
    /// rest of the segment is lost, as before: only the stack can take it. A reset ends the connection.
    /// Gives SND.UNA and how many flights are left, if the adapter now has something to retire or may be
    /// able to go on.
    #[cold]
    #[inline(never)]
    pub fn fast_path_parked_ack(&mut self, slot: u32, ip: crate::IpMetadata, tcp: &[u8]) -> Option<(u32, u16)> {
        use crate::seq::Seq;
        let idx = slot as usize;
        let hot = *self.hot_fast_path.get(idx)?;
        if !self.fast_path_slot_sync_pending(slot) { return None; }
        let segment = wire::parse(ip, tcp).ok()?;
        let h = segment.header;
        let tuple = self.slots[idx].as_ref()?.connection.scoped_tuple().tuple;
        if (tuple.remote.ip(), tuple.remote.port(), tuple.local.ip(), tuple.local.port())
            != (ip.source, h.source_port, ip.destination, h.destination_port)
        {
            return None;
        }
        //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
        //= reason=A parked connection takes only a RST at RCV.NXT, as the stack does; one elsewhere in the window gets no challenge ACK while there is no memory.
        //# 2) If the RST bit is set and the sequence number exactly matches the
        //# next expected sequence number (RCV.NXT), then TCP MUST reset the
        //# connection.
        if h.flags & wire::RST != 0 {
            if h.flags & wire::SYN != 0 || h.sequence != hot.rcv_nxt { return None; }
            self.fast_path_end_parked(idx, crate::CloseReason::Reset);
            return Some((hot.snd_una, 0));
        }
        if h.flags & (wire::ACK | wire::SYN) != wire::ACK { return None; }

        // The checks of the stack, in its order: PAWS, the sequence number, the acknowledgment.
        let tsval = segment.options.timestamps.map(|(value, _)| value);
        let has_ts = (hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        if has_ts && tsval.is_none_or(|value| !Seq(value).at_or_after(Seq(hot.ts_recent))) { return None; }
        let (seq, ack, next) = (Seq(h.sequence), Seq(h.acknowledgment), Seq(hot.rcv_nxt));
        let len = segment.payload.len() as u32 + u32::from(h.flags & wire::FIN != 0);
        // As in the stack, what was offered before a memory shortage took the window back still counts.
        let octets = self.fast_path_cold_meta[idx].rx_bytes_delta(hot.rcv_nxt);
        let promised = self.slots[idx].as_ref()?.connection.promised_window(octets);
        let window = self.fast_path_remaining_window(idx, &hot).max(promised);
        let acceptable = if window == 0 {
            seq == next
        } else if len == 0 {
            seq.distance_from(next) <= window
        } else {
            seq.distance_from(next) < window || seq.wrapping_add(len - 1).distance_from(next) < window
        };
        let una = Seq(hot.snd_una);
        if !acceptable || ack.distance_from(una) > hot.flight_bytes() { return None; }

        if has_ts && next.at_or_after(seq) && (hot.hot_flags & FAST_PATH_FLAG_ACK_DELAYED) == 0
            && let Some(value) = tsval
        {
            self.hot_fast_path[idx].ts_recent = value;
            let now_us = self.config.connection.timebase.us_from_ticks(self.now) as u32;
            self.fast_path_record_cold_ts_recent_at(idx, now_us);
        }
        // One that leaves SND.UNA where it is brings its window unless it is older than what was
        // received (SND.WL1 is RCV.NXT here, SND.WL2 is SND.UNA). It answers the probe of a closed one all the same.
        if ack == una && next.after(seq) {
            let meta = &mut self.fast_path_cold_meta[idx];
            if fast_snd_wnd(&hot, meta) == 0 { meta.parked.unanswered_since = None; }
            return None;
        }
        let ack = self.fast_path_whole_segments(idx, ack);
        let snd_wnd = u32::from(h.window) << ((hot.hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF);
        let (had_wnd_rem, old_wnd) = (pipe_slot_wnd_rem(&hot), fast_snd_wnd(&hot, &self.fast_path_cold_meta[idx]));
        let hot = &mut self.hot_fast_path[idx];
        hot.peer_wnd_wire = h.window;
        if had_wnd_rem { hot.tx_slot &= !PIPE_SLOT_WND_REM; }
        let (has_flight, flight) = (hot.has_flight(), hot.flight_bytes());
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.snd_wnd_unscaled_rem = 0;
        meta.max_snd_wnd = meta.max_snd_wnd.max(snd_wnd);
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
        //= reason=While the window keeps a parked connection from sending, each acceptable ACK puts off its end.
        //# As long as the receiving TCP peer continues to send acknowledgments in response
        //# to the probe segments, the sending TCP peer MUST allow the connection to stay
        //# open (MUST-37).
        meta.parked.unanswered_since = None;
        if flight > old_wnd { meta.parked.window_at = self.now; }
        if old_wnd == 0 && snd_wnd != 0 {
            // The old probe may have expired while closed. A pure reopen starts no new one.
            if ack == una {
                meta.parked.rto_only = true;
                // A selected but unsent persist probe has consumed the old timeout.
                // Cancelling it starts a fresh one, as on the general path.
                if meta.parked.probe_pending { meta.parked.head_at = self.now; }
            }
            meta.parked.probe_pending = false;
            meta.parked.asked = 0;
        }

        if !has_flight { return Some((una.0, 0)); }
        if ack == una { return None; }
        Some((ack.0, self.fast_path_retire_parked(idx, ack)))
    }

    /// Keeps a connection on the fast path, or lets a parked one go on there, whose `unsent` octets the
    /// adapter still holds while the stack has no room for them: on the fast path they need none. Parking
    /// changed nothing but who may touch the connection. Only if nothing is in flight, so that leaving is
    /// about those octets alone, or if it was kept before and nothing but the retry wants it to leave. The
    /// hand-over stays due all along. One that can't send now is parked until a later try: without a window
    /// it asks for one.
    #[cold]
    #[inline(never)]
    pub fn fast_path_stay_with_unsent(&mut self, slot: u32, unsent: usize) -> FastPathUnsent {
        self.fast_path_stay_with_ranges(slot, unsent, |_| (0, 0))
    }

    /// Only the first unsent range has to fit to start draining the queue.
    /// Ask about flight storage only if an earlier refusal kept the sender here.
    #[doc(hidden)]
    #[cold]
    #[inline(never)]
    pub fn fast_path_stay_with_ranges(
        &mut self, slot: u32, unsent: usize, flight_storage: impl FnOnce(&HotFastPathConn) -> (usize, usize),
    ) -> FastPathUnsent {
        use FastPathUnsent::{Leaves, Stays, Waits};
        let idx = slot as usize;
        let parked = self.fast_path_slot_sync_pending(slot);
        let Some(hot) = self.hot_fast_path.get(idx).filter(|hot| parked || hot.fast_ok()).copied() else { return Leaves };
        if self.fast_path_slot_is_closed(slot) { return Leaves; }
        let meta = &self.fast_path_cold_meta[idx];
        if hot.has_flight() && (!hot.fast_ok() || !meta.unsent_without_room || meta.pending_exit_reason.is_some()) {
            return Leaves;
        }
        let (copied, entries) = if hot.has_flight() { flight_storage(&hot) } else { (0, 0) };
        let mut tx = self.fast_path_leave_tx(idx, copied, entries.saturating_add(1));
        tx.bytes = tx.bytes.saturating_add(unsent);
        if self.fast_path_claim_leave(idx, tx, (0, 0)) { return Leaves; }
        if hot.has_flight() { return Stays; }
        let meta = &self.fast_path_cold_meta[idx];
        let now_us = self.config.connection.timebase.us_from_ticks(self.now) as u32;
        let idle = fast_idle_restart_due(&hot, now_us);
        let refused = !parked && !idle && meta.pending_exit_reason == Some(FastPathExitReason::TxFallback);
        let Some(neigh_id) = meta.neigh_id.filter(|_| !refused && fast_snd_wnd(&hot, meta) >= u32::from(hot.mss)) else {
            self.fast_path_park_slot_sync_pending(idx, FastPathExitReason::MemoryPressure);
            return Waits;
        };
        if hot.neigh_id == FAST_PATH_NONE_U16 {
            // The way out was lost and found again, and may take less now.
            let mss = self.slots[idx].as_ref().unwrap().connection.fast_path_eff_mss(Some(meta.path_mtu_payload));
            let hot = &mut self.hot_fast_path[idx];
            (hot.neigh_id, hot.mss) = (neigh_id, hot.mss.min(mss));
        }
        if idle {
            self.fast_path_unpack_parked(idx);
            self.fast_path_cold_meta[idx].cwnd = self.slots[idx].as_mut().unwrap().connection.fast_path_restart_after_idle();
            self.hot_fast_path[idx].last_tx_us = now_us;
        }
        let meta = &mut self.fast_path_cold_meta[idx];
        (meta.unsent_without_room, meta.pending_exit_reason) = (true, None);
        if parked {
            meta.acked_at_resume = meta.tx_acked_delta(hot.snd_una);
            meta.reset_parked(0, meta.parked.rto_only);
            self.fast_path_set_sync_pending(idx, false);
            self.hot_fast_path[idx].hot_flags |= FAST_PATH_OK;
            self.fast_path_renew_receive_view(idx);
            self.record_fast_path_graduation(idx);
        }
        Stays
    }

    /// Ends a parked connection. That takes no memory; the adapter drops what it holds of it.
    fn fast_path_end_parked(&mut self, idx: usize, reason: crate::CloseReason) {
        self.fast_path_sync_for_abort(idx);
        self.slots[idx].as_mut().unwrap().connection.fast_path_end(reason);
        self.refresh(idx);
    }

    /// Puts what the hot state of a connection packs relative to its last send where a send or an ACK that
    /// belongs to none of its flights doesn't change it.
    fn fast_path_unpack_parked(&mut self, idx: usize) {
        let hot = self.hot_fast_path[idx];
        if !pipe_slot_cc_active(&hot) {
            let single_rx = pipe_slot_single_rx_len(&hot);
            self.fast_path_enter_pipe_cc_seed_flight1(idx, hot.snd_nxt, hot.last_tx_us);
            if let Some(len) = single_rx {
                let meta = &mut self.fast_path_cold_meta[idx];
                (meta.last_ack_sent, meta.unacked_rx_segs, meta.unacked_rx_bytes) =
                    (hot.rcv_nxt.wrapping_sub(u32::from(len)), 1, u32::from(len));
            }
            self.hot_fast_path[idx].tx_slot = PIPE_SLOT_CC_ACTIVE
                | if pipe_slot_wnd_rem(&hot) { PIPE_SLOT_WND_REM } else { 0 }
                | if pipe_slot_multi_rx(&hot) { PIPE_SLOT_MULTI_RX } else { 0 }
                | u16::from(hot.has_flight());
        }
        // With something in flight and no ACK pending, what is packed is older than the last send.
        if !hot.has_flight() || (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
            self.fast_path_flush_delayed_ack_ts_recent(idx, hot.hot_flags, hot.last_tx_us, hot.last_rx_delta_us, true);
            self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        }
    }

    /// The timer of a connection that stays parked: its flights are with the adapter, so nobody else sends
    /// them again or finds out that its peer is gone. `unsent`: so are octets that were never sent. To be
    /// asked at every try to hand it over.
    #[cold]
    #[inline(never)]
    pub fn fast_path_parked_timer(&mut self, slot: u32, unsent: bool) -> FastPathParkedTimer {
        use FastPathParkedTimer::{Due, Ended, Waits};
        let idx = slot as usize;
        if !self.fast_path_slot_sync_pending(slot) { return Waits; }
        let (hot, meta) = (&self.hot_fast_path[idx], &self.fast_path_cold_meta[idx]);
        let (tb, parked) = (self.config.connection.timebase, meta.parked);
        if !hot.has_flight() && !unsent { return Waits; }
        // What the window has room for must be acknowledged. Otherwise any answer will do, however far apart
        // the questions are, so what counts is the first one without.
        let wnd = fast_snd_wnd(hot, meta);
        let quiet_since = if hot.has_flight() && hot.flight_bytes() <= wnd {
            Some(parked.since.max(parked.window_at))
        } else {
            parked.unanswered_since
        };
        let connection = &self.slots[idx].as_ref().unwrap().connection;
        if connection.fast_path_parked_end(quiet_since, parked.since).is_some_and(|end| self.now >= end) {
            self.fast_path_end_parked(idx, crate::CloseReason::TimedOut);
            return Ended;
        }
        let sent = if hot.has_flight() {
            let first = meta.pipe_flights.front().map_or_else(|| meta.instant_from_us32(hot.last_tx_us, tb), |f| f.tx_instant);
            first.max(meta.last_ack_progress_instant)
        } else {
            parked.since
        };
        // Until the first new sample, the stack retains any backoff that the SRTT and variance omit.
        let rto = if (hot.hot_flags & FAST_PATH_FLAG_RTT_SAMPLED) == 0 {
            connection.fast_path_rto_ticks()
        } else {
            self.fast_path_rto_ticks_for(hot)
        };
        let rto = rto.saturating_mul(1 << (meta.backoff_left() + parked.asked).min(31)).min(rto.max(tb.ticks_from_us(60_000_000)));
        if self.now < sent.max(parked.head_at).saturating_add(rto) { return Waits; }
        // Due and not only sent: one that can never leave from here gets no answer, either.
        let parked = &mut self.fast_path_cold_meta[idx].parked;
        parked.unanswered_since.get_or_insert(self.now);
        parked.probe_pending = wnd == 0;
        Due
    }

    /// Whether the last ACK of a parked connection shows the next hole: it covers what was last sent again,
    /// and comes late enough to answer that, not what was sent before. The hole is filled at once, one a
    /// round trip, as in RFC 6582 after a partial acknowledgment.
    #[cold]
    #[inline(never)]
    pub fn fast_path_parked_hole(&self, slot: u32) -> bool {
        let idx = slot as usize;
        if !self.fast_path_slot_sync_pending(slot) { return false; }
        let (hot, meta) = (&self.hot_fast_path[idx], &self.fast_path_cold_meta[idx]);
        let round_trip = self.slots[idx].as_ref().unwrap().connection.fast_path_rack_min_rtt();
        hot.has_flight() && fast_snd_wnd(hot, meta) != 0
            && meta.parked.retry_end.is_some_and(|end| crate::seq::Seq(hot.snd_una).at_or_after(end))
            && self.now >= meta.parked.head_at.saturating_add(round_trip)
    }

    /// The TCP header for the first `len` unacknowledged octets of a parked connection, with the sum of the
    /// pseudo header where the checksum goes. With nothing in flight it is for an empty segment that the
    /// peer has to answer. It repeats the window that was last offered. False if the path takes less by now:
    /// only the stack can cut a segment that has been sent.
    #[cold]
    #[inline(never)]
    pub fn fast_path_parked_header(&self, slot: u32, len: u16, out: &mut [u8; 32]) -> bool {
        let idx = slot as usize;
        let hot = &self.hot_fast_path[idx];
        if !self.fast_path_slot_sync_pending(slot)
            || u16::from(fast_tcp_hdr_len(hot.hot_flags)) + len > self.fast_path_cold_meta[idx].path_mtu_payload
        {
            return false;
        }
        let cfg = &self.config.connection;
        let window = self.fast_path_remaining_window(idx, hot) >> ((hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF);
        let (seq, flags) = if len == 0 { (hot.snd_una.wrapping_sub(1), wire::ACK) } else { (hot.snd_una, wire::ACK | wire::PSH) };
        let csum = fold_pseudo_with_len(hot.pseudo_sum, u16::from(fast_tcp_hdr_len(hot.hot_flags)) + len);
        let tick = cfg.timestamp_granularity.tick_in(self.now, cfg.timebase) as u32;
        let _ = encode_fast_tcp_hdr(hot, seq, flags, window.min(u32::from(u16::MAX)) as u16, csum, tick, out);
        true
    }

    /// The segment of `fast_path_parked_header` has left, with `len` octets. `timeout`: because the timer
    /// was due, not because of an ACK.
    #[cold]
    #[inline(never)]
    pub fn fast_path_parked_sent(&mut self, slot: u32, len: u16, timeout: bool) {
        let idx = slot as usize;
        if !self.fast_path_slot_sync_pending(slot) { return; }
        self.fast_path_unpack_parked(idx);
        let hot = &mut self.hot_fast_path[idx];
        let meta = &mut self.fast_path_cold_meta[idx];
        let connection = &mut self.slots[idx].as_mut().unwrap().connection;
        let probe = timeout && (len == 0 || fast_snd_wnd(hot, meta) == 0);
        meta.parked.head_at = self.now;
        meta.parked.probe_pending = false;
        meta.parked.rto_only = true;
        if probe {
            // Preserve a retry still covering the head. A probe itself cannot reveal a hole.
            meta.parked.retry_end = meta.parked.retry_end.filter(|end| end.after(crate::seq::Seq(hot.snd_una)));
            meta.parked.asked = (meta.parked.asked + 1).min(31);
        } else {
            meta.parked.retry_end = Some(crate::seq::Seq(hot.snd_una.wrapping_add(u32::from(len))));
        }
        if len != 0 {
            // An ACK may be for either copy, so nothing that is in flight now is timed any more.
            meta.time_only_after(self.now);
            hot.last_tx_us = self.config.connection.timebase.us_from_ticks(self.now) as u32;
            connection.fast_path_count_retransmission();
        }
        if !probe && timeout {
            meta.parked.backoff = (meta.backoff_left() + 1).min(31);
            meta.parked.timeouts = meta.parked.timeouts.saturating_add(1);
            (meta.cwnd, meta.ssthresh) =
                connection.fast_path_parked_timeout(meta.parked.timeouts, hot.flight_bytes(), crate::seq::Seq(hot.snd_nxt));
        }
        self.refresh(idx);
    }

    /// Whether `slot` is on the fast path although its hand-over is due, to send what the stack has no room
    /// for (`fast_path_stay_with_unsent`).
    #[inline]
    pub fn fast_path_stays_with_unsent(&self, slot: u32) -> bool {
        self.fast_path_slot_hot_if_ok(slot).is_some() && self.fast_path_cold_meta[slot as usize].unsent_without_room
    }

    /// `ack`, or the start of the segment that it ends in, if that is one of an aggregate: those are
    /// counted in whole segments. It then stands for an older ACK, which is as true.
    fn fast_path_whole_segments(&self, idx: usize, ack: crate::seq::Seq) -> crate::seq::Seq {
        use crate::seq::Seq;
        self.fast_path_cold_meta[idx]
            .pipe_flights
            .iter()
            .find(|f| Seq(f.seq_end).after(ack))
            .filter(|f| f.seg_count > 1 && ack.after(Seq(f.seq_start)))
            .map_or(ack, |f| {
                let into = ack.distance_from(Seq(f.seq_start));
                Seq(f.seq_start).wrapping_add(into - into % u32::from(f.seg_mss))
            })
    }

    /// Retires what `ack` covers of a parked connection. Gives how many flights are left.
    fn fast_path_retire_parked(&mut self, idx: usize, ack: crate::seq::Seq) -> u16 {
        let tb = self.config.connection.timebase;
        let hot = self.hot_fast_path[idx];
        let now_us = tb.us_from_ticks(self.now) as u32;
        let max_rtt = if (hot.hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0 { MAX_FAST_NS_RTT_US } else { MAX_FAST_RTT_US };
        self.fast_path_unpack_parked(idx);
        let meta = &mut self.fast_path_cold_meta[idx];
        (meta.parked.since, meta.parked.timeouts, meta.parked.asked) = (self.now, 0, 0);
        meta.parked.probe_pending = false;
        // The parked timer and hand-over know the exact ACK time, even for sub-microsecond progress.
        meta.last_ack_progress_instant = self.now;
        // The estimate has no room for a longer time than the fast path measures. Such an ACK gives none.
        if Self::fast_path_pipe_check_ack_rtt_range(meta, tb, now_us, ack.0, max_rtt).is_err() {
            meta.time_only_after(self.now);
        }
        let (left, wrapped, ..) = self.fast_path_pipe_retire_ack(
            idx, true, now_us, ack.0, ack.0.wrapping_sub(hot.snd_una), false, pipe_slot_multi_rx(&hot),
        );
        if wrapped { self.fast_path_record_wrap_hi(idx, true, false); }
        if self.fast_path_has_pacing { self.fast_path_cold_meta[idx].initial_pacing_open = false; }
        left
    }

    /// The shared transmit arena and open chunk.
    #[inline(always)]
    pub fn tx_store(&self) -> &crate::TxStore { &self.tx_pool }

    /// Append to paid space, duplicate references or release chunks. Grow the store through
    /// [`Self::fast_path_open_tx_tail`] or [`Self::fast_path_copy_tx_chunk`].
    ///
    /// ```compile_fail,E0596
    /// fn allocate(ep: &mut ntcp::Endpoint) { let _ = ep.tx_store_mut().allocate(); }
    /// ```
    ///
    /// ```compile_fail,E0596
    /// fn open(ep: &mut ntcp::Endpoint, c: ntcp_buffer::TxChunk) { ep.tx_store_mut().open_tail(c); }
    /// ```
    ///
    /// ```compile_fail,E0599
    /// fn insert(ep: &mut ntcp::Endpoint, c: ntcp_buffer::TxChunk) { let _ = ep.tx_store_mut().try_insert(c); }
    /// ```
    ///
    /// ```compile_fail,E0594
    /// fn replace(ep: &mut ntcp::Endpoint, source: Box<dyn ntcp::TxChunkSource>) {
    ///     *ep.tx_store_mut() = ntcp::TxStore::new(source);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0596
    /// fn exchange(a: &mut ntcp::Endpoint, b: &mut ntcp::Endpoint) {
    ///     core::mem::swap(&mut *a.tx_store_mut(), &mut *b.tx_store_mut());
    /// }
    /// ```
    ///
    /// ```compile_fail,E0596
    /// fn exchange_arenas(a: &mut ntcp::Endpoint, b: &mut ntcp::Endpoint) {
    ///     core::mem::swap(a.tx_store_mut().arena_mut(), b.tx_store_mut().arena_mut());
    /// }
    /// ```
    #[inline(always)]
    pub fn tx_store_mut(&mut self) -> crate::TxStoreMut<'_> { crate::TxStoreMut(&mut self.tx_pool) }

    /// Connections share the chunk that is filled last. If a hand-over leaves room in it, those that
    /// wait for memory have to hear of that: nobody gave it back, which is what they wait for.
    pub(crate) fn fast_path_share_room_left(&mut self) {
        if self.tx_pool.tail_remaining() != 0 { self.wake_memory_waiters(); }
    }

    /// Appends `bytes`, which the adapter accepted and has not sent yet, to what `id` has queued, as
    /// `write_stream_checked` does. Gives how many of them fit.
    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_unsent<E: From<crate::EndpointError>>(
        &mut self,
        id: ConnectionId,
        bytes: &[u8],
        check: impl FnOnce(crate::StreamState<'_>) -> Result<(), E>,
    ) -> Result<usize, E> {
        let written = self.write_stream_checked(id, bytes, None, check);
        self.fast_path_share_room_left();
        written.map(|((), count)| count)
    }

    /// Ends a connection whose flights contradict each other or its sequence state. A retry would
    /// find the same, so waiting for one would hold the connection for ever.
    #[cold]
    #[inline(never)]
    fn fast_path_abort_flight_mismatch(&mut self, idx: usize) -> FastPathInjectOutcome {
        let connection = &self.slots[idx].as_ref().unwrap().connection;
        let (tuple, closed, now) = (connection.scoped_tuple(), connection.state() == crate::State::Closed, self.now);
        self.fast_path_sync_for_abort(idx);
        if closed {
            self.refresh(idx);
            return FastPathInjectOutcome::Done;
        }
        self.drops_mut().record(crate::DropReason::FastPathFlightMismatch, now, 0, || crate::DropSubject::Transport {
            protocol: 6, source: tuple.tuple.remote, destination: tuple.tuple.local,
        });
        self.slots[idx].as_mut().unwrap().connection.abort();
        self.refresh(idx);
        FastPathInjectOutcome::Contradiction
    }

    /// What the adapter holds unread of a connection counts against the budget, as in the stack's own
    /// queue: `new` octets by now, `old` of them already. It is never refused, because it is
    /// acknowledged: what it grew by comes out of the burst's [`Self::fast_path_promise`].
    pub fn fast_path_charge_unread(&mut self, old: usize, new: usize) {
        self.end_promise(new.saturating_sub(old), old, new);
    }

    /// Appends `frames`, which the adapter holds unread and has charged `charged` octets for, to the
    /// unread data of `slot`. Their charge goes along. It comes before
    /// the flights and the sync, which need the queue to reach the fast `rcv_nxt`; the connection
    /// itself stays where it is, or is parked if there is no memory, and then the charge stays, too.
    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_unread_rx_batch(
        &mut self,
        slot: u32,
        frames: &mut [Option<crate::RxFrame>],
        charged: usize,
        now: Instant,
    ) -> FastPathInjectOutcome {
        let idx = slot as usize;
        if frames.is_empty() || self.fast_path_slot_is_closed(slot) {
            self.recharge(charged, 0);
            return FastPathInjectOutcome::Done;
        }
        let _ = self.clock(now.max(self.now));
        let hot = self.hot_fast_path[idx];
        let live = (hot.fast_ok() || self.fast_path_cold_meta[idx].sync_pending).then(|| {
            let meta = &self.fast_path_cold_meta[idx];
            FastPathReceived {
                enter_rcv_nxt: crate::seq::Seq(meta.enter_rcv_nxt),
                rcv_nxt: crate::seq::Seq(hot.rcv_nxt),
                octets: meta.rx_bytes_delta_checked(hot.rcv_nxt),
                window: self.fast_path_remaining_window(idx, &hot),
                last_rx: meta.instant_from_us32(meta.resolve_last_rx_us(&hot), self.config.connection.timebase),
            }
        });
        if self.slots[idx].as_ref().unwrap().connection.read_closed() {
            // As on the general path (RFC 9293, SHLD-3).
            self.fast_path_abort_unread(idx, crate::DropReason::TcpAbortOnData);
            self.recharge(charged, 0);
            return FastPathInjectOutcome::Done;
        }
        let frame_bytes = frames.iter().flatten().map(crate::RxFrame::truesize).fold(0, usize::saturating_add);
        let lists = self.slots[idx].as_ref().unwrap().connection.receive_inorder_insert_overhead(frames.len());
        self.want(frame_bytes.saturating_add(lists).saturating_sub(charged));
        let room = self.room(false).saturating_add(charged);
        let taken = self.take_rest(false);
        let connection = &mut self.slots[idx].as_mut().unwrap().connection;
        let injected = connection.fast_path_inject_unread_rx_batch(frames, live, room);
        match injected {
            Ok(charge) => {
                let (old, new) = charge.unwrap_or_default();
                self.settle(taken, old + charged, new);
                self.slots[idx].as_mut().unwrap().connection.reserve_used |= self.over_ordinary();
            }
            Err(_) => self.settle(taken, 0, 0),
        }
        match injected {
            Ok(_) => {
                if live.is_some() {
                    self.fast_path_renew_receive_view(idx);
                    let meta = &mut self.fast_path_cold_meta[idx];
                    (meta.enter_rcv_nxt, meta.rx_wrap_hi) = (hot.rcv_nxt, 0);
                    self.events.push(idx);
                }
                if live.is_none() { self.refresh(idx); }
                FastPathInjectOutcome::Done
            }
            Err(FastPathAppendError::NoMemory) => {
                if live.is_some() { self.fast_path_park_slot_sync_pending(idx, FastPathExitReason::MemoryPressure); }
                FastPathInjectOutcome::NoMemory
            }
            Err(FastPathAppendError::Contradiction) => {
                self.fast_path_abort_unread(idx, crate::DropReason::FastPathRxRewind);
                self.recharge(charged, 0);
                FastPathInjectOutcome::Contradiction
            }
        }
    }

    /// Ends a connection whose unread data cannot be delivered, now or later.
    #[cold]
    #[inline(never)]
    fn fast_path_abort_unread(&mut self, idx: usize, reason: crate::DropReason) {
        self.fast_path_sync_for_abort(idx);
        let connection = &mut self.slots[idx].as_mut().unwrap().connection;
        // The sync may have found the contradiction itself, and counted it.
        if connection.state() != crate::State::Closed {
            let (tuple, now) = (connection.scoped_tuple(), self.now);
            connection.abort();
            self.drops_mut().record(reason, now, 0, || crate::DropSubject::Transport {
                protocol: 6, source: tuple.tuple.remote, destination: tuple.tuple.local,
            });
        }
        // Octets of the stream are lost, so the application must not read on past them.
        self.slots[idx].as_mut().unwrap().connection.discard_receive();
        self.refresh(idx);
    }

    /// Octets the stack itself holds unread of a connection on the fast path, or parked. They come
    /// before everything the adapter holds.
    #[inline]
    pub fn fast_path_unread(&self, slot: u32) -> usize {
        let idx = slot as usize;
        if !self.hot_fast_path.get(idx).is_some_and(HotFastPathConn::fast_ok) && !self.fast_path_slot_sync_pending(slot) { return 0; }
        let unread = || self.slots[idx].as_ref().map_or(0, |s| s.connection.fast_path_unread());
        if !self.fast_path_receive[idx].unread {
            debug_assert_eq!(unread(), 0);
            return 0;
        }
        unread()
    }

    /// Whether `slot` is on the fast path and may stay there with [`Self::fast_path_unread`]: over its
    /// memory limit the queue needs the general path, which collapses and prunes it.
    pub fn fast_path_keeps_unread(&self, slot: u32) -> bool {
        let idx = slot as usize;
        self.hot_fast_path.get(idx).is_some_and(HotFastPathConn::fast_ok)
            && self.slots[idx].as_ref().is_some_and(|s| s.connection.receive_queue_within_limit())
    }

    /// The truesize and the number of the frames that hold [`Self::fast_path_unread`], for the window.
    pub fn fast_path_unread_frames(&self, slot: u32) -> (u32, u16) {
        if self.fast_path_unread(slot) == 0 { return (0, 0); }
        self.slots[slot as usize].as_ref().unwrap().connection.fast_path_unread_frames()
    }

    /// Reads from [`Self::fast_path_unread`]; the connection stays where it is.
    #[cold]
    #[inline(never)]
    pub fn fast_path_read_unread(&mut self, slot: u32, out: &mut [u8]) -> usize {
        if self.fast_path_unread(slot) == 0 { return 0; }
        let (count, charge) = self.slots[slot as usize].as_mut().unwrap().connection.fast_path_read_unread(out);
        self.fast_path_renew_receive_view(slot as usize);
        if let Some((old, new)) = charge { self.recharge(old, new); }
        self.settle_reserve(slot as usize);
        count
    }

    /// [`Self::fast_path_read_unread`] without a copy: the number of frames and of octets.
    #[cold]
    #[inline(never)]
    pub fn fast_path_read_unread_frames(&mut self, slot: u32, out: &mut [Option<crate::RxFrame>]) -> (usize, usize) {
        if self.fast_path_unread(slot) == 0 { return (0, 0); }
        let (frames, count, charge) = self.slots[slot as usize].as_mut().unwrap().connection.fast_path_read_unread_frames(out);
        self.fast_path_renew_receive_view(slot as usize);
        if let Some((old, new)) = charge { self.recharge(old, new); }
        self.settle_reserve(slot as usize);
        (frames, count)
    }

    /// Reads on the fast path, or of a parked connection, may have opened the window without anyone
    /// saying so yet. To call once the general path has all of the connection's unread data.
    #[cold]
    #[inline(never)]
    pub fn fast_path_update_window_after_exit(&mut self, slot: u32) {
        let idx = slot as usize;
        if self.fast_path_slot_is_closed(slot) || self.hot_fast_path[idx].fast_ok() || self.fast_path_slot_sync_pending(slot) { return; }
        let (now, reserved) = (self.now, self.slot_output_reserved(idx));
        let connection = &mut self.slots[idx].as_mut().unwrap().connection;
        if !reserved && connection.update_time(now).is_err() { return; }
        if connection.read_window_update() { self.refresh(idx); }
    }

    /// See `Connection::fast_path_unread_apart`.
    fn fast_path_unread_apart(&self, idx: usize) -> bool {
        self.slots.get(idx).and_then(Option::as_ref)
            .is_some_and(|s| s.connection.fast_path_unread_apart(crate::seq::Seq(self.hot_fast_path[idx].rcv_nxt)))
    }

    // Cold helpers for pipelined fast path (never hit on 1-in-flight RPC)

    #[cold]
    #[inline(never)]
    fn fast_path_classify_rx_fallback(
        &self,
        idx: usize,
        burst_now_us: u32,
        key: FastPathDemuxKey,
        tcp_bytes: &[u8],
    ) -> FastPathRxFallbackReason {
        let hot = &self.hot_fast_path[idx];
        let meta = &self.fast_path_cold_meta[idx];
        let has_ts = (hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let hdr_len = if has_ts { 32usize } else { 20usize };
        let req_len = tcp_bytes.len() - hdr_len;
        let (pkt_ports, seq, ack, word3) = (
            be_u32(tcp_bytes, 0).rotate_left(16),
            be_u32(tcp_bytes, 4),
            be_u32(tcp_bytes, 8),
            be_u32(tcp_bytes, 12),
        );
        if ((hot.ipv4_dst ^ key.peer_ipv4_be) | (hot.wire_ports ^ key.wire_ports) | (hot.wire_ports ^ pkt_ports)) != 0 {
            return FastPathRxFallbackReason::TupleMismatch;
        }
        let expected_hdr = if has_ts { 0x8010_0000u32 } else { 0x5010_0000u32 };
        if ((word3 ^ expected_hdr) & PRED_HDR_MASK) != 0 {
            return FastPathRxFallbackReason::HeaderFlagsOrOptions;
        }
        if has_ts {
            let ts_hdr = be_u32(tcp_bytes, 20);
            let ts_val = if ts_hdr == ALIGNED_TSOPT_WORD {
                be_u32(tcp_bytes, 24)
            } else if let Some(opt12) = tcp_bytes.get(20..32).and_then(|s| <[u8; 12]>::try_from(s).ok())
                && let Some((v, _)) = parse_alt_12b_tsopt(&opt12)
            {
                v
            } else {
                return FastPathRxFallbackReason::HeaderFlagsOrOptions;
            };
            if (ts_val.wrapping_sub(hot.ts_recent) >> 31) != 0 {
                return FastPathRxFallbackReason::PawsFailed;
            }
        }
        if seq != hot.rcv_nxt { return FastPathRxFallbackReason::SeqOutOfOrder; }
        let (flight_bytes, acked_bytes) = (hot.snd_nxt.wrapping_sub(hot.snd_una), ack.wrapping_sub(hot.snd_una));
        if acked_bytes > flight_bytes { return FastPathRxFallbackReason::AckOutOfRange; }
        let pkt_wnd_wire = (word3 & 0xffff) as u16;
        let had_flight = (hot.hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) != 0;
        if had_flight && acked_bytes == 0 && req_len == 0 && pkt_wnd_wire == hot.peer_wnd_wire && !pipe_slot_wnd_rem(hot) {
            return FastPathRxFallbackReason::DuplicateAck;
        }
        let pkt_snd_wnd = u32::from(pkt_wnd_wire) << ((hot.hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF);
        if pkt_snd_wnd < u32::from(hot.mss) { return FastPathRxFallbackReason::PeerWindowSmall; }
        if req_len > usize::from(hot.mss) && req_len > usize::from(meta.rcv_mss) {
            return FastPathRxFallbackReason::PayloadTooLarge;
        }
        let candidate_bytes = u32::from(hot.rcv_wnd_wire) << ((hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF);
        if req_len != 0 && self.fast_path_deficit(idx, hot).saturating_add(req_len as u32) >= candidate_bytes {
            return FastPathRxFallbackReason::ReceiveWindowExhausted;
        }
        let max_rtt = if (hot.hot_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0 { MAX_FAST_NS_RTT_US } else { MAX_FAST_RTT_US };
        if had_flight && !pipe_slot_cc_active(hot) && ack == hot.snd_nxt && burst_now_us.wrapping_sub(hot.last_tx_us) > max_rtt {
            return FastPathRxFallbackReason::RttRangeOrClock;
        }
        FastPathRxFallbackReason::HeaderFlagsOrOptions
    }

    #[cold]
    #[inline(never)]
    fn fast_path_compute_pipe_adv_window(&self, idx: usize, unread_rx_truesize: u32, unread_rx_segs: u16) -> (u16, u32) {
        let hot = &self.hot_fast_path[idx];
        let meta = &self.fast_path_cold_meta[idx];
        let local_shift = ((hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF) as u8;
        let full_candidate = hot.rcv_wnd_wire;
        let full_bytes = u32::from(full_candidate) << local_shift;
        let deficit = self.fast_path_deficit(idx, hot);
        if unread_rx_segs == 0 {
            let thresh = if (hot.hot_flags & FAST_PATH_FLAG_WND_THRESH_IS_MSS) != 0 { u32::from(hot.mss) } else { meta.window_threshold };
            if deficit >= thresh {
                (full_candidate, 0)
            } else {
                let unit_mask = (1u32 << local_shift) - 1;
                (full_candidate.saturating_sub((deficit >> local_shift) as u16), deficit & !unit_mask)
            }
        } else {
            let old = full_bytes.saturating_sub(deficit);
            let unread_rmem = (unread_rx_truesize as usize)
                .saturating_add(usize::from(unread_rx_segs).saturating_mul(crate::rx_queue::RX_ENTRY_TRUESIZE));
            let adv_wnd = self.fast_path_receive_view(idx).select_window(old, local_shift, unread_rmem);
            let new_old = old.max(u32::from(adv_wnd) << local_shift);
            (adv_wnd, full_bytes.saturating_sub(new_old))
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_pipe_check_ack_rtt_range(
        meta: &FastPathSlotMeta,
        tb: crate::CallerTimebase,
        burst_now_us: u32,
        ack: u32,
        max_fast_rtt_us: u32,
    ) -> Result<(), FastPathRxFallbackReason> {
        let now_instant = meta.instant_from_us32(burst_now_us, tb);
        let ack_seq = crate::seq::Seq(ack);
        let mut newest = None;
        for f in &meta.pipe_flights {
            if ack_seq.at_or_after(crate::seq::Seq(f.seq_end)) {
                newest = Some(f.tx_instant);
            } else {
                if ack_seq.after(crate::seq::Seq(f.seq_start)) && f.seg_count > 1 {
                    let seg_mss = u32::from(f.seg_mss);
                    if seg_mss == 0 || !ack_seq.distance_from(crate::seq::Seq(f.seq_start)).is_multiple_of(seg_mss) {
                        return Err(FastPathRxFallbackReason::AckOutOfRange);
                    }
                    newest = Some(f.tx_instant);
                }
                break;
            }
        }
        if let Some(tx_inst) = newest
            && (now_instant < tx_inst || tb.us_from_ticks(now_instant - tx_inst) > u64::from(max_fast_rtt_us))
        {
            return Err(FastPathRxFallbackReason::RttRangeOrClock);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn fast_path_enter_pipe_cc_seed_flight1(&mut self, idx: usize, flight1_end: u32, flight1_tx_us: u32) {
        let tb = self.config.connection.timebase;
        let hot = self.hot_fast_path[idx];
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.pipe_mode = true;
        let flight1_tx_inst = meta.instant_from_us32(flight1_tx_us, tb);
        let rtt_sampled = (hot.hot_flags & FAST_PATH_FLAG_RTT_SAMPLED) != 0;
        let srtt_var = rtt_sampled.then_some((u64::from(hot.srtt_ticks), u64::from(hot.rttvar_ticks)));
        let ack_inst = if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 {
            meta.instant_from_us32(meta.last_rtt_ack_us, tb)
        } else {
            flight1_tx_inst
        };
        let rtt_sample_after = rtt_sampled.then(|| {
            let zero_gate = (hot.hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0;
            meta.rtt_sample_after = meta.rtt_sample_after.max(ack_inst.saturating_add(u64::from(zero_gate)));
            meta.rtt_sample_after
        });
        let cur_tx_delta = meta.tx_acked_delta(hot.snd_una);
        let unsynced_tx = cur_tx_delta.saturating_sub(meta.cc_synced_tx_delta);
        let last_rtt_ticks = (unsynced_tx != 0).then(|| {
            let us = if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 || hot.last_rx_delta_us == u16::MAX {
                meta.last_rtt_us
            } else {
                u32::from(hot.last_rx_delta_us)
            };
            tb.ticks_from_us(u64::from(us))
        });
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            if hot.min_rtt_us != FAST_PATH_MIN_RTT_COLD {
                s.connection.fast_path_sample_rack_min_rtt(tb.ticks_from_us(u64::from(hot.min_rtt_us)), ack_inst);
                self.hot_fast_path[idx].min_rtt_us = FAST_PATH_MIN_RTT_COLD;
            }
            meta.cwnd = s.connection.fast_path_flush_single_flight_cc(
                crate::seq::Seq(hot.snd_una), unsynced_tx, hot.mss, srtt_var, rtt_sample_after, last_rtt_ticks, ack_inst,
            );
            meta.cc_synced_tx_delta = cur_tx_delta;
            meta.snd_sml = hot.snd_una;
            let f1_bytes = flight1_end.wrapping_sub(hot.snd_una);
            if f1_bytes != 0 {
                if f1_bytes < u32::from(hot.mss) { meta.snd_sml = flight1_end; }
                let ip_len = if meta.last_single_flight_ip_len != 0 {
                    meta.last_single_flight_ip_len
                } else {
                    20u16.saturating_add(u16::from(fast_tcp_hdr_len(hot.hot_flags)))
                        .saturating_add(f1_bytes.min(u32::from(u16::MAX)) as u16)
                };
                debug_assert!(meta.pipe_flights.is_empty() && meta.in_flight_wire_segs == 0 && f1_bytes <= u32::from(hot.mss));
                meta.pipe_flights.push_back(FastPathPipeFlightMeta {
                    seq_start: hot.snd_una, seq_end: flight1_end, tx_instant: flight1_tx_inst,
                    seg_mss: 0, seg_count: 1, ip_len, tail_ip_len: ip_len,
                });
                meta.in_flight_wire_segs = 1;
                meta.cwnd = s.connection.fast_path_on_pipelined_tx(
                    flight1_tx_inst, f1_bytes, crate::seq::Seq(hot.snd_una), crate::seq::Seq(flight1_end), false, false,
                );
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_pipe_record_single_flight(
        &mut self,
        idx: usize,
        cc_active: bool,
        prev_tx_us: u32,
        burst_now_us: u32,
        seq_start: u32,
        seq_end: u32,
        tcp_header_len: u8,
        first_seg_len: u16,
        eff_mss: u16,
    ) {
        let now_inst = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, self.config.connection.timebase);
        self.fast_path_pipe_record_flight(
            idx, cc_active, prev_tx_us, now_inst, seq_start, seq_end, tcp_header_len,
            u32::from(first_seg_len), 0, 1, eff_mss, false, false,
        );
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_pipe_record_flight(
        &mut self,
        idx: usize,
        was_cc_active: bool,
        prev_tx_us: u32,
        tx_instant: Instant,
        seq_start: u32,
        seq_end: u32,
        tcp_header_len: u8,
        total_len: u32,
        seg_mss: u16,
        seg_count: u16,
        eff_mss: u16,
        cwnd_limited: bool,
        paced: bool,
    ) {
        if !was_cc_active { self.fast_path_enter_pipe_cc_seed_flight1(idx, seq_start, prev_tx_us); }
        let snd_una = self.hot_fast_path[idx].snd_una;
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.pipe_mode = true;
        let is_gso = seg_count >= 2;
        let (first_len, last_len) = if is_gso {
            let sm = u32::from(seg_mss);
            let rem = total_len % sm;
            (total_len.min(sm) as u16, if rem == 0 { sm } else { rem })
        } else {
            (total_len as u16, total_len)
        };
        let base_ip = 20u16.saturating_add(u16::from(tcp_header_len));
        meta.pipe_flights.push_back(FastPathPipeFlightMeta {
            seq_start, seq_end, tx_instant, seg_mss: if is_gso { seg_mss } else { 0 },
            seg_count, ip_len: base_ip.saturating_add(first_len), tail_ip_len: base_ip.saturating_add(last_len as u16),
        });
        meta.in_flight_wire_segs = meta.in_flight_wire_segs.saturating_add(u32::from(seg_count));
        if last_len < u32::from(eff_mss) { meta.snd_sml = seq_end; }
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            meta.cwnd = s.connection.fast_path_on_pipelined_tx(
                tx_instant, seq_end.wrapping_sub(snd_una), crate::seq::Seq(seq_start), crate::seq::Seq(seq_end), cwnd_limited, paced,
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
        has_rx_data: bool,
        multi_rx: bool,
    ) -> (u16, bool, u32, u32, u16, u32) {
        if !was_cc_active {
            let (f1_end, f1_tx) = (self.hot_fast_path[idx].snd_nxt, self.hot_fast_path[idx].last_tx_us);
            self.fast_path_enter_pipe_cc_seed_flight1(idx, f1_end, f1_tx);
        }
        let tb = self.config.connection.timebase;
        let (old_snd_una, snd_nxt) = (self.hot_fast_path[idx].snd_una, self.hot_fast_path[idx].snd_nxt);
        let meta = &mut self.fast_path_cold_meta[idx];
        meta.pipe_mode = true;
        let now_inst = meta.instant_from_us32(burst_now_us, tb);
        meta.last_ack_progress_instant = meta.last_ack_progress_instant.max(now_inst);
        let ack_seq = crate::seq::Seq(ack);

        let (mut newest_tx, mut acked_segs, mut retired_flights, mut partial_trimmed) = (None, 0u32, 0u16, 0u32);
        let track_pmtud = self.fast_path_has_pmtud;
        while meta.pipe_flights.front().is_some_and(|f| ack_seq.at_or_after(crate::seq::Seq(f.seq_end))) {
            let popped = meta.pipe_flights.pop_front().unwrap();
            meta.in_flight_wire_segs = meta.in_flight_wire_segs.saturating_sub(u32::from(popped.seg_count));
            acked_segs = acked_segs.saturating_add(u32::from(popped.seg_count));
            retired_flights = retired_flights.saturating_add(1);
            if track_pmtud { meta.max_acked_ip_len = meta.max_acked_ip_len.max(popped.ip_len); }
            newest_tx = Some(popped.tx_instant);
        }
        if let Some(front) = meta.pipe_flights.front_mut()
            && ack_seq.after(crate::seq::Seq(front.seq_start))
        {
            partial_trimmed = ack_seq.distance_from(crate::seq::Seq(front.seq_start));
            front.seq_start = ack;
            if front.seg_count > 1 {
                let seg_mss = u32::from(front.seg_mss);
                debug_assert!(seg_mss != 0 && partial_trimmed.is_multiple_of(seg_mss));
                let trim_segs = (partial_trimmed / seg_mss) as u16;
                debug_assert!(trim_segs >= 1 && trim_segs < front.seg_count);
                let acked_ip_len = front.ip_len;
                front.seg_count -= trim_segs;
                if front.seg_count == 1 { (front.seg_mss, front.ip_len) = (0, front.tail_ip_len); }
                let tx_inst = front.tx_instant;
                meta.in_flight_wire_segs = meta.in_flight_wire_segs.saturating_sub(u32::from(trim_segs));
                acked_segs = acked_segs.saturating_add(u32::from(trim_segs));
                if track_pmtud { meta.max_acked_ip_len = meta.max_acked_ip_len.max(acked_ip_len); }
                newest_tx = Some(tx_inst);
            }
        }
        debug_assert_eq!(meta.in_flight_wire_segs, meta.pipe_flights.iter().map(|f| u32::from(f.seg_count)).sum::<u32>());
        let rem_flights = meta.pipe_flights.len().min(usize::from(PIPE_SLOT_COUNT_MASK)) as u16;

        let hot = &mut self.hot_fast_path[idx];
        let mut updated_flags = hot.hot_flags;
        hot.snd_una = ack;
        let tx_wrapped = ack < old_snd_una;
        if rem_flights == 0 || ack_seq.at_or_after(crate::seq::Seq(meta.snd_sml)) {
            meta.snd_sml = ack;
        }
        if rem_flights == 0 { updated_flags &= !FAST_PATH_FLAG_HAS_FLIGHT; } else { updated_flags |= FAST_PATH_FLAG_HAS_FLIGHT; }
        let prior_min_rtt_us = core::mem::replace(&mut hot.min_rtt_us, FAST_PATH_MIN_RTT_COLD);
        let (mut raw_rtt_ticks, mut rtt_updated) = (None, false);
        if let Some(retired_tx_inst) = newest_tx {
            let rtt_ticks_u64 = now_inst.saturating_sub(retired_tx_inst);
            raw_rtt_ticks = Some(rtt_ticks_u64);
            if retired_tx_inst >= meta.rtt_sample_after {
                let rtt_ticks = rtt_ticks_u64.min(u64::from(u32::MAX)) as u32;
                if (updated_flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0 {
                    update_fast_rtt_inner::<true, true>(hot, &mut updated_flags, rtt_ticks, self.fast_path_rto_margin_ticks);
                } else {
                    update_fast_rtt_inner::<false, true>(hot, &mut updated_flags, rtt_ticks, self.fast_path_rto_margin_ticks);
                }
                meta.rtt_sample_after = now_inst.saturating_add(u64::from(rtt_ticks_u64 == 0));
                meta.parked.backoff = 0;
                rtt_updated = true;
            }
            (meta.last_rtt_us, meta.last_rtt_ack_us) = (tb.us_from_ticks(rtt_ticks_u64) as u32, burst_now_us);
            updated_flags |= FAST_PATH_FLAG_LAST_RTT_IN_META;
        }
        if has_rx_data {
            meta.last_rx_us = burst_now_us;
            updated_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        }
        hot.last_rx_delta_us = u16::MAX;
        hot.hot_flags = updated_flags;
        hot.tx_slot = PIPE_SLOT_CC_ACTIVE | (if multi_rx { PIPE_SLOT_MULTI_RX } else { 0 }) | rem_flights;

        let srtt_var = ((updated_flags & FAST_PATH_FLAG_HAS_SRTT) != 0).then_some((u64::from(hot.srtt_ticks), u64::from(hot.rttvar_ticks)));
        let rtt_sample_after = meta.rtt_sample_after;
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            if prior_min_rtt_us != FAST_PATH_MIN_RTT_COLD {
                s.connection.fast_path_sample_rack_min_rtt(tb.ticks_from_us(u64::from(prior_min_rtt_us)), now_inst);
            }
            (meta.cwnd, meta.ssthresh) = s.connection.fast_path_on_pipelined_ack(
                now_inst, crate::seq::Seq(old_snd_una), ack_seq, acked_bytes, crate::seq::Seq(snd_nxt),
                raw_rtt_ticks, srtt_var, rtt_sample_after, rtt_updated,
            );
            let post_wrap_hi = meta.tx_wrap_hi + if tx_wrapped { 1u64 << 32 } else { 0 };
            meta.cc_synced_tx_delta = (post_wrap_hi + u64::from(ack)).saturating_sub(u64::from(meta.enter_snd_una));
            if rem_flights == 0 && !multi_rx && meta.pacing.is_none()
                && (updated_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) == 0
                && !s.connection.fast_path_needs_cc_active_when_idle()
                && meta.cwnd >= s.connection.fast_path_min_single_flight_cwnd(hot.mss)
                // A single-cache-line ACK would leave rtt_sample_after unchanged and the backoff in force.
                && (rtt_updated || meta.backoff_left() == 0)
            {
                hot.tx_slot = 0;
                let rx_delta = burst_now_us.wrapping_sub(hot.last_tx_us);
                if rx_delta < u32::from(u16::MAX)
                    && (has_rx_data || (updated_flags & FAST_PATH_FLAG_ACK_PENDING) == 0)
                    && ((updated_flags & FAST_PATH_FLAG_ADAPTIVE_ACK) == 0 || (updated_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0)
                {
                    hot.last_rx_delta_us = rx_delta as u16;
                    hot.hot_flags = updated_flags & !FAST_PATH_FLAG_RX_TIME_IN_META;
                }
            }
        }
        if rem_flights != 0 {
            // The deadline is earlier now if the RTT estimate fell by more than the ACK put it off, or
            // if a single segment is left and its ACK is delayed by less than the TLP margin.
            let srtt = hot.srtt_ticks;
            self.fast_path_arm_pto(idx, self.fast_path_pipe_pto(srtt));
            debug_assert!(self.fast_path_pto_timer_is_in_time(idx), "the PTO timer of slot {idx} is late");
        }
        (rem_flights, tx_wrapped, 0, acked_segs, retired_flights, partial_trimmed)
    }

    // Internal lifecycle & cold-sync helpers (called by `endpoint.rs`)

    #[cold]
    #[inline(never)]
    fn fast_path_record_wrap_hi(&mut self, idx: usize, tx_wrapped: bool, rx_wrapped: bool) {
        let meta = &mut self.fast_path_cold_meta[idx];
        if tx_wrapped { meta.tx_wrap_hi += 1u64 << 32; }
        if rx_wrapped { meta.rx_wrap_hi += 1u64 << 32; }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_record_cold_ts_recent_at(&mut self, idx: usize, burst_now_us: u32) {
        let tb = self.config.connection.timebase;
        let meta = &mut self.fast_path_cold_meta[idx];
        let anchor_us64 = tb.us_from_ticks(self.now).max(meta.enter_now_us64);
        let rx_inst = tb.ticks_from_us(us64_from_us32_anchor(anchor_us64, burst_now_us));
        meta.ts_recent_at = meta.ts_recent_at.max(rx_inst);
    }

    #[cold]
    #[inline(never)]
    fn fast_path_flush_delayed_ack_ts_recent(
        &mut self,
        idx: usize,
        prev_hot_flags: u32,
        prev_tx_us: u32,
        prev_rx_delta_us: u16,
        req_len_zero: bool,
    ) {
        if (prev_hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0 && prev_rx_delta_us != u16::MAX {
            let prev_rx_us = prev_tx_us.wrapping_add(u32::from(prev_rx_delta_us));
            let tb = self.config.connection.timebase;
            let meta = &mut self.fast_path_cold_meta[idx];
            if (prev_hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0 {
                meta.ts_recent_at = meta.ts_recent_at.max(meta.instant_from_us32(prev_rx_us, tb));
            }
            if req_len_zero {
                meta.last_rx_us = prev_rx_us;
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_record_tx_ts_meta(
        &mut self,
        idx: usize,
        prev_hot_flags: u32,
        prev_tx_us: u32,
        prev_rx_delta: u16,
        seq_end: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        multi_now: Option<Instant>,
    ) {
        let tb = self.config.connection.timebase;
        let cur_flags = self.hot_fast_path[idx].hot_flags;
        let meta = &mut self.fast_path_cold_meta[idx];
        if (cur_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0 && prev_rx_delta != u16::MAX {
            let rx_us = if (prev_hot_flags & FAST_PATH_FLAG_HAS_FLIGHT) == 0
                || (prev_hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0
            {
                prev_tx_us.wrapping_add(u32::from(prev_rx_delta))
            } else {
                prev_tx_us
            };
            meta.ts_recent_at = meta.ts_recent_at.max(meta.instant_from_us32(rx_us, tb));
            meta.last_rx_us = rx_us;
            self.hot_fast_path[idx].hot_flags = cur_flags | FAST_PATH_FLAG_RX_TIME_IN_META;
        }
        let bytes = seq_end.wrapping_sub(meta.ts_synced_snd_nxt);
        meta.ts_synced_snd_nxt = seq_end;
        if bytes != 0 {
            if burst_ts_tick == (meta.last_ts_tick as u32) {
                meta.ts_tick_bytes = meta.ts_tick_bytes.saturating_add(bytes);
            } else {
                let delta = burst_ts_tick.wrapping_sub(meta.last_ts_tick as u32);
                if delta < 0x8000_0000 {
                    meta.last_ts_tick = meta.last_ts_tick.saturating_add(u64::from(delta));
                } else if let Some(now) = multi_now {
                    meta.last_ts_tick = self.config.connection.timestamp_granularity.tick_in(now, tb);
                } else {
                    let anchor_us64 = tb.us_from_ticks(self.now).max(meta.enter_now_us64);
                    let tx_inst = tb.ticks_from_us(us64_from_us32_anchor(anchor_us64, burst_now_us));
                    meta.last_ts_tick = self.config.connection.timestamp_granularity.tick_in(tx_inst, tb);
                }
                meta.ts_tick_bytes = bytes;
            }
            if self.config.connection.timestamp_bytes_per_tick.saturating_sub(meta.ts_tick_bytes)
                < FAST_PATH_TS_BUDGET_HEADROOM
            {
                self.fast_path_strict_ts_budget = true;
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fast_path_roll_min_rtt_window(
        &mut self,
        idx: usize,
        prev_hot_flags: u32,
        prev_tx_us: u32,
        prev_rx_delta: u16,
        seq_end: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
    ) {
        let tb = self.config.connection.timebase;
        if (prev_hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0
            && ((self.hot_fast_path[idx].hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0
                || seq_end != self.fast_path_cold_meta[idx].ts_synced_snd_nxt)
        {
            self.fast_path_record_tx_ts_meta(
                idx, prev_hot_flags, prev_tx_us, prev_rx_delta, seq_end, burst_now_us, burst_ts_tick, None,
            );
        }
        let now_us64 = self.fast_path_cold_meta[idx].us64_from_us32(burst_now_us);
        self.fast_path_cold_meta[idx].enter_now_us64 = now_us64;
        let min_rtt_us = core::mem::replace(&mut self.hot_fast_path[idx].min_rtt_us, FAST_PATH_MIN_RTT_COLD);
        if min_rtt_us != FAST_PATH_MIN_RTT_COLD && let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            s.connection.fast_path_sample_min_rtt(tb.ticks_from_us(u64::from(min_rtt_us)), tb.ticks_from_us(now_us64));
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_record_cold_min_rtt(&mut self, idx: usize, rtt_us: u32, burst_now_us: u32) {
        let tb = self.config.connection.timebase;
        let now_inst = self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, tb);
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            s.connection.fast_path_sample_min_rtt(tb.ticks_from_us(u64::from(rtt_us)), now_inst);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_record_cold_rx_rtt_meta(&mut self, idx: usize, burst_now_us: u32, had_flight: bool, rx_delta: u32, spill_prev_rtt: Option<u16>) {
        let meta = &mut self.fast_path_cold_meta[idx];
        if let Some(prev) = spill_prev_rtt {
            meta.last_rtt_us = u32::from(prev);
            meta.last_rtt_ack_us = self.hot_fast_path[idx].last_tx_us.wrapping_add(u32::from(prev));
        }
        if had_flight { (meta.last_rtt_us, meta.last_rtt_ack_us) = (rx_delta, burst_now_us); }
        meta.last_rx_us = burst_now_us;
    }

    #[cold]
    #[inline(never)]
    fn fast_path_save_adaptive_rx_time(&mut self, idx: usize, rx_us: u32, tx_us: u32) {
        let tb = self.config.connection.timebase;
        let (rx_inst, tx_inst) = (
            self.fast_path_cold_meta[idx].instant_from_us32(rx_us, tb),
            self.fast_path_cold_meta[idx].instant_from_us32(tx_us, tb),
        );
        if (self.hot_fast_path[idx].hot_flags & (FAST_PATH_FLAG_TIMESTAMPS | FAST_PATH_FLAG_RX_TIME_IN_META))
            == FAST_PATH_FLAG_TIMESTAMPS
        {
            self.fast_path_cold_meta[idx].ts_recent_at =
                self.fast_path_cold_meta[idx].ts_recent_at.max(rx_inst);
        }
        self.fast_path_cold_meta[idx].last_rx_us = rx_us;
        self.fast_path_cold_meta[idx].adaptive_departure_needed = false;
        self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            s.connection.fast_path_note_adaptive_reply(rx_inst, tx_inst);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_adaptive_receive_pipelined_slow(
        hot: &HotFastPathConn,
        meta: &mut FastPathSlotMeta,
        slot: Option<&mut crate::endpoint::Slot>,
        cfg: &crate::ConnectionConfig,
        min_rto: u64,
        burst_now_us: u32,
        remaining_wnd: u32,
    ) -> (bool, bool) {
        let tb = cfg.timebase;
        let prev_rx_us = meta.resolve_last_rx_us(hot);
        let (prev_rx_inst, now_inst) = (
            meta.instant_from_us32(prev_rx_us, tb),
            meta.instant_from_us32(burst_now_us, tb),
        );
        // Only a pause longer than the RTO counts, and no RTO is shorter than `min_rto`.
        let short = now_inst.saturating_sub(prev_rx_inst) <= min_rto;
        let rto_ticks = if short { u64::MAX } else { Self::fast_path_rto_ticks_with_cfg(cfg, hot) };
        let Some(s) = slot else { return (true, false); };
        let res = s.connection.fast_path_adaptive_receive_pipelined_at(prev_rx_inst, now_inst, rto_ticks, remaining_wnd);
        meta.last_rx_us = burst_now_us;
        res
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
        let tb = self.config.connection.timebase;
        let rx_us = if (self.hot_fast_path[idx].hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) != 0 {
            self.fast_path_cold_meta[idx].last_rx_us
        } else if prev_rx_delta != u16::MAX {
            prev_tx_us.wrapping_add(u32::from(prev_rx_delta))
        } else {
            prev_tx_us
        };
        let (rx_inst, tx_inst) = (
            self.fast_path_cold_meta[idx].instant_from_us32(rx_us, tb),
            self.fast_path_cold_meta[idx].instant_from_us32(burst_now_us, tb),
        );
        if (self.hot_fast_path[idx].hot_flags & (FAST_PATH_FLAG_TIMESTAMPS | FAST_PATH_FLAG_RX_TIME_IN_META))
            == FAST_PATH_FLAG_TIMESTAMPS
            && prev_rx_delta != u16::MAX
        {
            self.fast_path_cold_meta[idx].ts_recent_at =
                self.fast_path_cold_meta[idx].ts_recent_at.max(rx_inst);
        }
        self.fast_path_cold_meta[idx].last_rx_us = rx_us;
        if fresh_data { self.fast_path_cold_meta[idx].adaptive_departure_needed = false; }
        self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_RX_TIME_IN_META;
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut)
            && s.connection.fast_path_adaptive_departure_pipelined_at(rx_inst, tx_inst, data_ack, fresh_data)
        {
            self.hot_fast_path[idx].hot_flags |= FAST_PATH_FLAG_ATO_AT_FLOOR;
        }
    }

    #[inline]
    fn fast_path_set_wnd_flags(hot: &mut HotFastPathConn, meta: &mut FastPathSlotMeta, threshold: u32, grow_needed: bool) {
        meta.window_threshold = threshold;
        if threshold == u32::from(hot.mss) { hot.hot_flags |= FAST_PATH_FLAG_WND_THRESH_IS_MSS; }
        else { hot.hot_flags &= !FAST_PATH_FLAG_WND_THRESH_IS_MSS; }
        if grow_needed { hot.hot_flags |= FAST_PATH_FLAG_RCV_GROW_NEEDED; }
        else { hot.hot_flags &= !FAST_PATH_FLAG_RCV_GROW_NEEDED; }
    }

    #[inline]
    fn fast_path_frame_truesize(&self, req_len: usize) -> usize {
        (self.fast_path_rx_frame_truesize as usize).max(req_len)
    }

    #[cold]
    #[inline(never)]
    fn fast_path_grow_window_in_place(&mut self, idx: usize, req_len: usize) {
        let truesize = self.fast_path_frame_truesize(req_len);
        let pressure = self.memory_pressure();
        let views = &mut self.fast_path_receive;
        let Some((new_cand, new_thresh, still_needed)) = self.slots.get_mut(idx).and_then(Option::as_mut).map(|s| {
            s.connection.memory_pressure = pressure;
            s.connection.fast_path_grow_window_in_place(req_len, truesize, |view| views[idx] = view)
        }) else { return };
        let (hot, meta) = (&mut self.hot_fast_path[idx], &mut self.fast_path_cold_meta[idx]);
        let local_shift = (hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        if new_cand > hot.rcv_wnd_wire {
            let cur_def = if hot.rcv_wnd_deficit == u16::MAX { meta.rcv_wnd_deficit_u32 } else { u32::from(hot.rcv_wnd_deficit) };
            let added = (u32::from(new_cand) << local_shift).saturating_sub(u32::from(hot.rcv_wnd_wire) << local_shift);
            let next_def = cur_def.saturating_add(added);
            hot.rcv_wnd_wire = new_cand;
            if next_def < u32::from(u16::MAX) { (hot.rcv_wnd_deficit, meta.rcv_wnd_deficit_u32) = (next_def as u16, 0); }
            else { (hot.rcv_wnd_deficit, meta.rcv_wnd_deficit_u32) = (u16::MAX, next_def); }
        }
        Self::fast_path_set_wnd_flags(hot, meta, new_thresh, still_needed);
        debug_assert!(self.fast_path_receive_view_is_current(idx));
    }

    #[cold]
    #[inline(never)]
    fn fast_path_rcv_autotune_tick(
        &mut self,
        idx: usize,
        burst_now_us: u32,
        req_len: usize,
        grow_checked: bool,
        tsecr: Option<u32>,
        defer: impl FnOnce() -> bool,
    ) {
        if !grow_checked && req_len >= 128
            && let Some(s) = &self.slots[idx]
            && s.connection.fast_path_frame_needs_growth(req_len, self.fast_path_frame_truesize(req_len))
        {
            self.fast_path_grow_window_in_place(idx, req_len);
        }
        let hot = self.hot_fast_path[idx];
        // Pure ACKs do not move `enter_now_us64`. After 2^31 us without a data send it would put this segment
        // in the past, so the endpoint's time is the anchor if it is later.
        let tb = self.config.connection.timebase;
        let anchor_us64 = tb.us_from_ticks(self.now).max(self.fast_path_cold_meta[idx].enter_now_us64);
        let now_inst = tb.ticks_from_us(us64_from_us32_anchor(anchor_us64, burst_now_us));
        let rx_delta = self.fast_path_cold_meta[idx].rx_bytes_delta(hot.rcv_nxt);
        let local_shift = (hot.hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let rem_wnd = (u32::from(hot.rcv_wnd_wire) << local_shift).saturating_sub(self.fast_path_deficit(idx, &hot));
        let Some(s) = &mut self.slots[idx] else { return };
        if let Some((grow_needed, threshold)) = s.connection.fast_path_check_rcv_autotune(
            now_inst, crate::seq::Seq(hot.rcv_nxt), rx_delta, rem_wnd, req_len, tsecr, defer,
        ) {
            self.fast_path_receive[idx] = s.connection.fast_path_receive_view();
            Self::fast_path_set_wnd_flags(&mut self.hot_fast_path[idx], &mut self.fast_path_cold_meta[idx], threshold, grow_needed);
        }
        debug_assert!(self.fast_path_receive_view_is_current(idx));
    }

    /// Ends the measurement that [`Self::fast_path_rx_accept_queued`] was told to defer. To call at
    /// `now` when a whole read of the application is over, with the octets it left in the adapter;
    /// [`Self::fast_path_unread`] is not among them. Does nothing if no measurement is due any more,
    /// or off the fast path, where the reads of the stack end it.
    #[cold]
    #[inline(never)]
    pub fn fast_path_measure_read(&mut self, slot: u32, adapter_unread: usize, now: Instant) {
        let idx = slot as usize;
        let Some(hot) = self.hot_fast_path.get(idx).filter(|hot| hot.fast_ok()) else { return };
        let rx_delta = self.fast_path_cold_meta[idx].rx_bytes_delta(hot.rcv_nxt);
        let Some((grow_needed, threshold)) = self.slots[idx].as_mut()
            .and_then(|s| s.connection.fast_path_measure_read(now, rx_delta, adapter_unread))
        else { return };
        self.fast_path_renew_receive_view(idx);
        Self::fast_path_set_wnd_flags(&mut self.hot_fast_path[idx], &mut self.fast_path_cold_meta[idx], threshold, grow_needed);
    }

    /// Takes the slot off the fast path. False if it is parked: what the general path has of the
    /// connection is stale until the adapter has handed back the rest.
    #[inline(always)]
    #[must_use]
    pub(crate) fn fast_path_ensure_cold_slot_with_reason(&mut self, index: usize, reason: FastPathExitReason) -> bool {
        self.fast_path_live == 0 || self.fast_path_ensure_cold_slot_slow(index, reason)
    }

    #[cold]
    #[inline(never)]
    fn fast_path_ensure_cold_slot_slow(&mut self, index: usize, reason: FastPathExitReason) -> bool {
        if self.hot_fast_path.get(index).is_some_and(HotFastPathConn::fast_ok) {
            let _ = self.fast_path_sync_to_cold_slot_with_reason(index, reason);
        }
        !self.fast_path_slot_sync_pending(index as u32)
    }

    #[inline(always)]
    pub(crate) fn fast_path_ensure_cold_input(&mut self, index: usize) -> bool {
        if self.fast_path_live != 0 { return self.fast_path_ensure_cold_input_slow(index); }
        debug_assert!(
            !self.hot_fast_path.get(index).is_some_and(HotFastPathConn::fast_ok)
                && !self.fast_path_cold_meta.get(index).is_some_and(|m| m.sync_pending),
            "fast_path_live == 0 while slot {index} remained fast-armed or sync_pending"
        );
        true
    }

    #[cold]
    #[inline(never)]
    fn fast_path_ensure_cold_input_slow(&mut self, index: usize) -> bool {
        if self.hot_fast_path.get(index).is_some_and(HotFastPathConn::fast_ok) {
            let _ = self.fast_path_sync_to_cold_slot_with_reason(index, FastPathExitReason::EndpointColdInput);
        }
        let cold_owned = !self.fast_path_cold_meta.get(index).is_some_and(|m| m.sync_pending);
        if cold_owned {
            assert!(
                !self.hot_fast_path.get(index).is_some_and(HotFastPathConn::fast_ok),
                "cold input passed fast_path_ensure_cold_input while slot {index} remained fast-armed after sync"
            );
        }
        cold_owned
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_try_arm_slot_if_armed(&mut self, index: usize, from_read: bool) {
        if self.fast_path_cold_meta[index].neigh_id.is_some()
            && !self.hot_fast_path[index].fast_ok()
            // Only the adapter may bring back unread data. If an ACK is owed, the stack may bring
            // the connection back only at the end of a read so the adapter can take over its deadline.
            && self.slots.get(index).and_then(Option::as_ref).is_some_and(|s| {
                let c = &s.connection;
                c.fast_path_zero_flight_idle() && c.fast_path_unread() == 0 && (from_read || !c.owes_ack())
            })
        {
            self.fast_path_try_arm_slot_inner(index, from_read, true);
        }
    }

    #[inline(always)]
    fn fast_path_set_meta_egress(&mut self, idx: usize, neigh_id: u16, path_mtu_payload: u16) {
        let meta = &mut self.fast_path_cold_meta[idx];
        let (was_armed, next) = (meta.neigh_id.is_some(), (neigh_id != FAST_PATH_NONE_U16).then_some(neigh_id));
        (meta.neigh_id, meta.path_mtu_payload) = (next, path_mtu_payload);
        if !was_armed && next.is_some() { self.fast_path_egress_armed += 1; }
        else if was_armed && next.is_none() { self.fast_path_egress_armed = self.fast_path_egress_armed.saturating_sub(1); }
    }

    #[inline]
    pub(crate) fn fast_path_drop_slot_egress(&mut self, index: usize) {
        self.fast_path_drop_slot_egress_with_reason(index, FastPathExitReason::EgressInvalidated);
    }

    #[inline]
    pub(crate) fn fast_path_drop_slot_egress_with_reason(&mut self, index: usize, reason: FastPathExitReason) {
        if (self.fast_path_egress_armed != 0 || self.fast_path_active != 0) && index < self.fast_path_cold_meta.len() {
            if self.hot_fast_path[index].fast_ok() { self.fast_path_sync_to_cold_slot_cold(index, reason); }
            self.fast_path_set_meta_egress(index, FAST_PATH_NONE_U16, 0);
            self.hot_fast_path[index].neigh_id = FAST_PATH_NONE_U16;
        }
    }

    #[inline(always)]
    fn fast_path_set_sync_pending(&mut self, index: usize, value: bool) {
        let flag = &mut self.fast_path_cold_meta[index].sync_pending;
        if *flag != value {
            *flag = value;
            if value { self.fast_path_sync_pending += 1; }
            else { self.fast_path_sync_pending = self.fast_path_sync_pending.saturating_sub(1); }
            self.fast_path_live = (self.fast_path_active + self.fast_path_sync_pending) as u32;
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_park_slot_sync_pending(&mut self, index: usize, reason: FastPathExitReason) {
        if self.hot_fast_path[index].fast_ok() {
            self.hot_fast_path[index].hot_flags &= !FAST_PATH_OK;
            self.record_fast_path_exit(index, reason);
            let (hot, meta) = (&self.hot_fast_path[index], &mut self.fast_path_cold_meta[index]);
            let last_tx = meta.instant_from_us32(hot.last_tx_us, self.config.connection.timebase);
            let since = if hot.has_flight() { last_tx.max(meta.last_ack_progress_instant) } else { self.now };
            meta.reset_parked(since, meta.rto_only(hot.snd_una));
        }
        self.fast_path_set_sync_pending(index, true);
        self.fast_path_cold_meta[index].unsent_without_room = false;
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

    #[inline]
    fn fast_path_publish_cold_slot(&mut self, index: usize) {
        let reserved = self.slot_output_reserved(index);
        if let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut) {
            self.deadlines.set(index, if reserved { None } else { s.deadline() });
            if !reserved { s.queue_output(&mut self.output, index); }
            self.clear_timer_turn_if_owner(index);
        }
    }

    #[inline]
    fn fast_path_finish_sync(&mut self, index: usize, reason: FastPathExitReason) -> FastPathSyncResult {
        let res = self.fast_path_sync_to_cold_slot_inner(index, reason);
        match res {
            FastPathSyncResult::Synced(_) => self.fast_path_publish_cold_slot(index),
            FastPathSyncResult::Aborted => self.refresh(index),
            FastPathSyncResult::NotFast => {}
        }
        res
    }

    #[cfg(test)]
    pub(crate) fn fast_path_sync_to_cold_slot(&mut self, index: usize) -> Option<FastPathSlowSync> {
        self.fast_path_sync_to_cold_slot_with_reason(index, FastPathExitReason::ApiControl)
    }

    pub(crate) fn fast_path_sync_to_cold_slot_with_reason(&mut self, index: usize, reason: FastPathExitReason) -> Option<FastPathSlowSync> {
        let hot = *self.hot_fast_path.get(index)?;
        if !hot.fast_ok() { return None; }
        if hot.has_flight() || self.fast_path_unread_apart(index) {
            self.fast_path_park_slot_sync_pending(index, reason);
            return None;
        }
        match self.fast_path_finish_sync(index, reason) {
            FastPathSyncResult::Synced(s) => Some(s),
            _ => None,
        }
    }

    fn fast_path_sync_to_cold_slot_inner(&mut self, index: usize, reason: FastPathExitReason) -> FastPathSyncResult {
        let Some(hot) = self.hot_fast_path.get(index).copied() else { return FastPathSyncResult::NotFast };
        let was_fast_ok = hot.fast_ok();
        if !was_fast_ok && !self.fast_path_cold_meta[index].sync_pending { return FastPathSyncResult::NotFast; }
        let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut) else { return FastPathSyncResult::NotFast };
        let meta = &mut self.fast_path_cold_meta[index];
        let tb = self.config.connection.timebase;
        let enter_rcv_nxt = meta.enter_rcv_nxt;
        let (rx_bytes_delta, tx_acked_delta) = (meta.rx_bytes_delta_checked(hot.rcv_nxt), meta.tx_acked_delta(hot.snd_una));
        let last_tx_inst = meta.instant_from_us32(hot.last_tx_us, tb);
        let last_rx_inst = meta.instant_from_us32(meta.resolve_last_rx_us(&hot), tb);
        let last_flight_rtt_us = (tx_acked_delta != 0).then(|| {
            if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 || hot.last_rx_delta_us == u16::MAX {
                meta.last_rtt_us
            } else {
                u32::from(hot.last_rx_delta_us)
            }
        });
        let last_rtt_ack_inst = if tx_acked_delta == 0 {
            self.now
        } else if (hot.hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META) != 0 {
            meta.instant_from_us32(meta.last_rtt_ack_us, tb)
        } else if hot.has_flight() {
            last_tx_inst
        } else {
            meta.instant_from_us32(hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us)), tb)
        };
        let rcv_wnd_deficit = if hot.rcv_wnd_deficit == u16::MAX { meta.rcv_wnd_deficit_u32 } else { u32::from(hot.rcv_wnd_deficit) };
        let unsynced_tx_delta = tx_acked_delta.saturating_sub(meta.cc_synced_tx_delta);
        let cc_already_synced = meta.pipe_mode && unsynced_tx_delta == 0;
        let has_ts = (hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0;
        let (unacked_rx_segs, unacked_rx_bytes, exact_last_ack_sent) =
            if (hot.hot_flags & FAST_PATH_FLAG_ACK_DELAYED) != 0 {
                if let Some(single_len) = pipe_slot_single_rx_len(&hot) {
                    let len = u32::from(single_len);
                    (1, len, Some(hot.rcv_nxt.wrapping_sub(len)))
                } else if has_ts {
                    let last_ack_dist = hot.rcv_nxt.wrapping_sub(meta.last_ack_sent);
                    let exact_last_ack = (last_ack_dist != 0 && last_ack_dist < (1u32 << 30)).then_some(meta.last_ack_sent);
                    (meta.unacked_rx_segs.max(1), meta.unacked_rx_bytes, exact_last_ack)
                } else if meta.pipe_mode && (pipe_slot_multi_rx(&hot) || meta.unacked_rx_segs != 0) {
                    (meta.unacked_rx_segs.max(1), meta.unacked_rx_bytes, None)
                } else {
                    (1, 0, None)
                }
            } else {
                (0, 0, None)
            };
        let ts_sync = has_ts.then(|| {
            let mut ts_recent_at = meta.ts_recent_at;
            if (hot.hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META) == 0 && hot.last_rx_delta_us != u16::MAX {
                let cl1_inst = if !hot.has_flight() || (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0 {
                    meta.instant_from_us32(hot.last_tx_us.wrapping_add(u32::from(hot.last_rx_delta_us)), tb)
                } else {
                    last_tx_inst
                };
                ts_recent_at = ts_recent_at.max(cl1_inst);
            }
            let unsynced_ts_bytes = hot.snd_nxt.wrapping_sub(meta.ts_synced_snd_nxt);
            let (mut last_ts_tick, mut ts_tick_bytes) = (meta.last_ts_tick, meta.ts_tick_bytes);
            if unsynced_ts_bytes != 0 {
                let tx_tick = self.config.connection.timestamp_granularity.tick_in(last_tx_inst, tb);
                if tx_tick == last_ts_tick {
                    ts_tick_bytes = ts_tick_bytes.saturating_add(unsynced_ts_bytes);
                } else if tx_tick > last_ts_tick {
                    last_ts_tick = tx_tick;
                    ts_tick_bytes = unsynced_ts_bytes;
                } else {
                    ts_tick_bytes = ts_tick_bytes.saturating_add(unsynced_ts_bytes);
                }
            }
            (ts_recent_at, last_ts_tick, ts_tick_bytes)
        });
        let pacing_state = meta.pacing.map(|_| (meta.pacer, meta.pacing_deadline, meta.initial_pacing_open));
        let last_flight_rtt_ticks = (!cc_already_synced).then(|| last_flight_rtt_us.map(|us| tb.ticks_from_us(u64::from(us)))).flatten();

        let synced_ok = s.connection.fast_path_sync_from_hot_with_ts(
            &hot, enter_rcv_nxt, rx_bytes_delta, tx_acked_delta, unsynced_tx_delta, last_tx_inst, hot.last_tx_us != meta.enter_last_tx_us,
            last_rx_inst, (hot.hot_flags & FAST_PATH_FLAG_RTT_SAMPLED) != 0, last_flight_rtt_ticks,
            last_rtt_ack_inst, self.now, rcv_wnd_deficit, cc_already_synced, cc_already_synced.then_some(meta.rtt_sample_after),
            unacked_rx_segs, unacked_rx_bytes, exact_last_ack_sent, meta.max_sent_ip_len,
            meta.max_acked_ip_len, meta.max_snd_wnd, meta.snd_wnd_unscaled_rem, pacing_state,
            ts_sync,
        );
        if !synced_ok {
            let (tuple, now) = (s.connection.scoped_tuple(), self.now);
            self.drops_mut().record(crate::DropReason::FastPathRxRewind, now, 0, || crate::DropSubject::Transport {
                protocol: 6, source: tuple.tuple.remote, destination: tuple.tuple.local,
            });
            let h = &mut self.hot_fast_path[index];
            h.hot_flags &= !(FAST_PATH_OK | FAST_PATH_FLAG_HAS_FLIGHT);
            (h.min_rtt_us, h.tx_slot, h.neigh_id) = (FAST_PATH_MIN_RTT_COLD, FAST_PATH_NONE_U16, FAST_PATH_NONE_U16);
            self.fast_path_set_meta_egress(index, FAST_PATH_NONE_U16, 0);
            self.fast_path_cold_meta[index].clear_pipe_flights();
            self.fast_path_set_sync_pending(index, false);
            if was_fast_ok { self.record_fast_path_exit(index, reason); }
            else { self.fast_path_cold_meta[index].pending_exit_reason = None; }
            return FastPathSyncResult::Aborted;
        }

        (meta.enter_rcv_nxt, meta.enter_snd_una, meta.enter_last_tx_us) = (hot.rcv_nxt, hot.snd_una, hot.last_tx_us);
        (meta.rx_wrap_hi, meta.tx_wrap_hi, meta.cc_synced_tx_delta, meta.rcv_wnd_deficit_u32, meta.unacked_rx_segs, meta.unacked_rx_bytes) = (0, 0, 0, 0, 0, 0);
        (meta.max_sent_ip_len, meta.max_acked_ip_len, meta.last_single_flight_ip_len, meta.snd_wnd_unscaled_rem) = (0, 0, 0, 0);
        if let Some((ts_recent_at, last_ts_tick, ts_tick_bytes)) = ts_sync {
            (meta.ts_recent_at, meta.last_ts_tick, meta.ts_tick_bytes, meta.ts_synced_snd_nxt) =
                (ts_recent_at, last_ts_tick, ts_tick_bytes, hot.snd_nxt);
        }
        if !hot.has_flight() {
            // No staged flight will carry the backoff to the stack after the RTT sync.
            s.connection.fast_path_take_backoff(meta.backoff_left());
            meta.parked = ParkedTimer::default();
            meta.clear_pipe_flights();
        }
        meta.unsent_without_room = false;
        self.fast_path_set_sync_pending(index, false);
        self.hot_fast_path[index].hot_flags &= !FAST_PATH_OK;
        self.hot_fast_path[index].min_rtt_us = FAST_PATH_MIN_RTT_COLD;
        if was_fast_ok { self.record_fast_path_exit(index, reason); }
        else { self.fast_path_cold_meta[index].pending_exit_reason = None; }

        FastPathSyncResult::Synced(FastPathSlowSync {
            snd_una: hot.snd_una, snd_nxt: hot.snd_nxt, rcv_nxt: hot.rcv_nxt, wl1: hot.rcv_nxt, wl2: hot.snd_una,
            ts_recent: hot.ts_recent, last_tx_us: hot.last_tx_us, srtt_ticks: hot.srtt_ticks,
            rttvar_ticks: hot.rttvar_ticks, rto_16us: hot.rto_16us, min_rtt_us: hot.min_rtt_us,
            has_flight: hot.has_flight(), ack_pending: (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0, tx_slot: hot.tx_slot,
        })
    }

    #[inline]
    fn fast_path_try_arm_slot_inner(&mut self, index: usize, defer_pending_ack: bool, record_reject: bool) -> bool {
        let Some(meta) = self.fast_path_cold_meta.get(index) else { return false };
        let (Some(neigh_id), path_mtu_payload) = (meta.neigh_id, meta.path_mtu_payload) else { return false };
        if !self.fast_path_check_graduate_slot(index, None, record_reject) { return false; }

        let s = self.slots[index].as_mut().unwrap();
        let has_pmtud = s.connection.pmtud_active();
        let Some((hot, cand)) = s.connection.fast_path_candidate(
            neigh_id, path_mtu_payload, self.now,
            self.fast_path_ack_floor_quarter_us, defer_pending_ack, self.fast_path_max_flight_payload,
        ) else {
            if record_reject {
                let r = self.slots[index].as_ref().unwrap().connection
                    .fast_path_diagnose_graduate_reject(self.now, 0, self.fast_path_max_flight_payload, 0, false, defer_pending_ack)
                    .unwrap_or(FastPathGraduateRejectReason::SendOrFlightIneligible);
                self.record_fast_path_graduate_reject(index, r);
            }
            return false;
        };
        if has_pmtud { self.fast_path_has_pmtud = true; }
        if cand.pacing.is_some() { self.fast_path_has_pacing = true; }
        self.fast_path_update_strict_ts_budget(hot.hot_flags, cand.ts_tick_bytes);
        if !self.fast_path_register_demux(index, &hot) { return false; }

        self.fast_path_init_cold_meta(index, &hot, &cand, self.now, 0, false);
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
        self.fast_path_renew_receive_view(index);
        self.record_fast_path_graduation(index);
        true
    }

    #[inline]
    pub(crate) fn fast_path_sync_for_abort(&mut self, index: usize) {
        if self.fast_path_active != 0 || self.fast_path_egress_armed != 0 || self.fast_path_sync_pending != 0
            || self.hot_fast_path.get(index).is_some_and(HotFastPathConn::has_flight)
        {
            self.fast_path_sync_for_abort_slow(index);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_path_sync_for_abort_slow(&mut self, index: usize) {
        let Some(hot) = self.hot_fast_path.get(index).copied() else { return };
        let sync_pending = self.fast_path_cold_meta[index].sync_pending;
        if !hot.fast_ok() && !sync_pending && !hot.has_flight() { return; }
        let tx_sent_delta = self.fast_path_cold_meta[index]
            .tx_acked_delta(hot.snd_una)
            .saturating_add(u64::from(hot.flight_bytes()));
        if hot.fast_ok() || sync_pending {
            if self.fast_path_unread_apart(index) {
                self.slots[index].as_mut().unwrap().connection.fast_path_discard_unread();
            }
            let _ = self.fast_path_sync_to_cold_slot_inner(index, FastPathExitReason::ConnectionClosed);
        }
        if hot.has_flight() && let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut) {
            s.connection.fast_path_advance_snd_nxt_for_abort(crate::seq::Seq(hot.snd_nxt), tx_sent_delta);
        }
        let h = &mut self.hot_fast_path[index];
        h.hot_flags &= !FAST_PATH_FLAG_HAS_FLIGHT;
        (h.tx_slot, h.neigh_id) = (FAST_PATH_NONE_U16, FAST_PATH_NONE_U16);
        self.fast_path_set_meta_egress(index, FAST_PATH_NONE_U16, 0);
        self.fast_path_cold_meta[index].clear_pipe_flights();
        self.fast_path_set_sync_pending(index, false);
    }

    #[inline]
    pub(crate) fn fast_path_clear_slot(&mut self, index: usize) {
        if (self.fast_path_active == 0 && self.fast_path_egress_armed == 0
            && self.fast_path_sync_pending == 0 && self.fast_path_demux.is_empty())
            || index >= self.hot_fast_path.len()
        {
            return;
        }
        if self.hot_fast_path[index].fast_ok() { self.record_fast_path_exit(index, FastPathExitReason::ConnectionClosed); }
        if self.fast_path_cold_meta[index].neigh_id.is_some() {
            self.fast_path_egress_armed = self.fast_path_egress_armed.saturating_sub(1);
        }
        if self.fast_path_cold_meta[index].sync_pending {
            self.fast_path_sync_pending = self.fast_path_sync_pending.saturating_sub(1);
            self.fast_path_live = (self.fast_path_active + self.fast_path_sync_pending) as u32;
        }
        self.hot_fast_path[index] = HotFastPathConn::default();
        if let Some(old) = self.fast_path_cold_meta[index].demux_key.take() { self.fast_path_demux.remove(0, old); }
        self.fast_path_cold_meta[index] = FastPathSlotMeta::default();
    }

    #[cold]
    #[inline(never)]
    fn fast_path_invalidate_all_slow(&mut self) {
        for idx in 0..self.hot_fast_path.len() {
            if self.hot_fast_path[idx].fast_ok() {
                let _ = self.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::EgressInvalidated);
            }
            (self.fast_path_cold_meta[idx].neigh_id, self.fast_path_cold_meta[idx].path_mtu_payload) = (None, 0);
            self.hot_fast_path[idx].neigh_id = FAST_PATH_NONE_U16;
        }
        self.fast_path_egress_armed = 0;
    }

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

    #[inline]
    pub(crate) fn fast_path_live_send_progress(&self, index: usize, cold: crate::SendProgress) -> crate::SendProgress {
        if (self.fast_path_active != 0 || self.fast_path_sync_pending != 0)
            && let Some(hot) = self.hot_fast_path.get(index)
            && (hot.fast_ok() || self.fast_path_cold_meta[index].sync_pending)
        {
            let acknowledged = cold.acknowledged.saturating_add(self.fast_path_cold_meta[index].tx_acked_delta(hot.snd_una));
            crate::SendProgress {
                acknowledged, queued_end: acknowledged.saturating_add(u64::from(hot.flight_bytes())),
                unacknowledged_sequence: hot.snd_una, next_write_sequence: hot.snd_nxt,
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
        seq::Seq, test_support,
        wire::{self, ACK, FIN, Options, PSH},
    };
    use FastPathInjectOutcome::{Contradiction, Done, NoMemory};

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const CLIENT_PORT: u16 = 40_000;
    const SERVER_PORT: u16 = 8_080;

    fn c2s_ip() -> IpMetadata { test_support::ip_meta(IpAddr::V4(CLIENT_IP), IpAddr::V4(SERVER_IP)) }
    fn s2c_ip() -> IpMetadata { test_support::ip_meta(IpAddr::V4(SERVER_IP), IpAddr::V4(CLIENT_IP)) }
    fn server_key() -> FastPathDemuxKey {
        FastPathDemuxKey { peer_ipv4_be: u32::from_ne_bytes(CLIENT_IP.octets()), wire_ports: (u32::from(SERVER_PORT) << 16) | u32::from(CLIENT_PORT) }
    }

    fn fp_cfg(timestamps: bool, offload: bool) -> EndpointConfig {
        EndpointConfig {
            max_connections: 16,
            max_listeners: 4,
            connection: ConnectionConfig {
                mss: 1460, send_capacity: 65_536, receive_capacity: 65_536, timestamps,
                sack: true, rack: true, tlp: true, ecn: true, ecn_initiate: false,
                rto_min_us: 200_000, tcp_checksum_offload: offload, nagle: false, delayed_ack_us: 40_000,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        }
    }

    fn cubic_cfg(offload: bool, hystart: bool, cap: usize) -> EndpointConfig {
        let mut cfg = fp_cfg(true, offload);
        cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        cfg.connection.cubic_hystart = hystart;
        cfg.connection.initial_window = crate::InitialWindow::Iw10;
        (cfg.connection.send_capacity, cfg.connection.receive_capacity) = (cap, cap);
        cfg.max_buffer_bytes = (cap * 8).max(cfg.max_buffer_bytes);
        cfg
    }

    fn drain_tx(ep: &mut Endpoint, now: Instant) -> Vec<(IpMetadata, Vec<u8>)> { drain_tx_sized(ep, now, 2048) }
    fn drain_tx_sized(ep: &mut Endpoint, now: Instant, buf_len: usize) -> Vec<(IpMetadata, Vec<u8>)> {
        test_support::drain_endpoint_sized(ep, now, buf_len).into_iter().map(|(tx, b)| (tx.ip, b)).collect()
    }

    fn fix_csum(ip: IpMetadata, mut seg: Vec<u8>) -> Vec<u8> {
        seg[16..18].fill(0);
        let csum = wire::checksum(ip, &seg).unwrap().to_be_bytes();
        seg[16..18].copy_from_slice(&csum);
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
        let mut sum = u32::from(u32::from(SERVER_IP) >> 16) + u32::from(u32::from(SERVER_IP) & 0xffff)
            + u32::from(u32::from(CLIENT_IP) >> 16) + u32::from(u32::from(CLIENT_IP) & 0xffff) + 6 + seg.len() as u32;
        sum = (sum & 0xffff) + (sum >> 16);
        assert_eq!(seed, ((sum & 0xffff) + (sum >> 16)) as u16);
        let csum = wire::checksum(s2c_ip(), &seg).unwrap().to_be_bytes();
        seg[16..18].copy_from_slice(&csum);
        seg
    }

    fn make_mbuf(wire_bytes: &[u8], truesize: usize) -> crate::RxFrame {
        let mut v = Vec::with_capacity(truesize.max(wire_bytes.len()));
        v.extend_from_slice(wire_bytes);
        crate::RxFrame::from_vec(v)
    }

    fn flight<'a>(seq_start: u32, seq_end: u32, tx_instant: Instant, payload: &'a [u8], seg_mss: u16) -> FastPathFlightSlice<'a> {
        FastPathFlightSlice { seq_start, seq_end, tx_instant, payload, seg_mss }
    }

    fn first_data_pkt(pkts: &[(IpMetadata, Vec<u8>)]) -> wire::Segment<'_> {
        pkts.iter().filter_map(|(ip, b)| wire::parse_unchecked(*ip, b).ok()).find(|p| !p.payload.is_empty()).unwrap()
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
            let (ts, offload) = (cli_cfg.connection.timestamps && srv_cfg.connection.timestamps, srv_cfg.connection.tcp_checksum_offload);
            let (ca, sa) = (SocketAddr::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT), SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT));
            let mut cli = Endpoint::for_local_address(cli_cfg, [1; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
            let mut srv = Endpoint::for_local_address(srv_cfg, [2; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
            let listener = srv.listen(sa, 8).unwrap();
            let cid = cli.connect(1_000, ca, sa).unwrap();
            for (ip, seg) in drain_tx(&mut cli, 1_000) { srv.input(1_050, ip, &seg).unwrap(); }
            for (ip, seg) in drain_tx(&mut srv, 1_050) { cli.input(1_100, ip, &if offload { fix_csum(ip, seg) } else { seg }).unwrap(); }
            for (ip, seg) in drain_tx(&mut cli, 1_100) { srv.input(1_150, ip, &seg).unwrap(); }
            let sid = srv.accept(listener).unwrap();
            assert_eq!(srv.state(sid).unwrap(), State::Established);
            let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()].as_ref().unwrap().connection.batch_test_snapshot(1_150);
            Self {
                cli, srv, cid, sid, slot: sid.index() as u32, key: server_key(), t: 1_150,
                c_seq: rcv_nxt, c_ack: snd_nxt, c_ts: ts_r.wrapping_add(1), peer_wnd: 4096, ts,
            }
        }

        fn armed(timestamps: bool, offload: bool) -> Self {
            let mut fx = Self::new(fp_cfg(timestamps, false), fp_cfg(timestamps, offload));
            fx.arm(1, 1480);
            fx
        }

        fn cubic(hystart: bool, cap: usize) -> Self {
            let mut cc = fp_cfg(true, false);
            (cc.connection.receive_capacity, cc.connection.send_capacity) = (cap, cap);
            cc.max_buffer_bytes = (cap * 8).max(cc.max_buffer_bytes);
            let mut fx = Self::new(cc, cubic_cfg(true, hystart, cap));
            fx.arm(1, 1480);
            fx
        }

        fn jumbo(cap: usize, max_buf: usize) -> Self {
            let mut cc = fp_cfg(true, false);
            (cc.connection.mss, cc.connection.receive_capacity, cc.connection.send_capacity, cc.max_buffer_bytes) = (8960, cap, cap, max_buf);
            let mut sc = cubic_cfg(true, false, cap);
            (sc.connection.mss, sc.max_buffer_bytes) = (8960, max_buf);
            Self::new(cc, sc)
        }

        fn arm(&mut self, neigh: u16, mtu_payload: u16) {
            self.srv.fast_path_set_egress(self.sid, neigh, mtu_payload);
            let h = self.hot();
            assert!(h.fast_ok());
            (self.c_seq, self.c_ack, self.peer_wnd) = (h.rcv_nxt, h.snd_nxt, h.peer_wnd_wire);
            if self.ts { self.c_ts = h.ts_recent.wrapping_add(1); }
        }

        /// Leaves `unread` in the stack's receive queue and returns to the fast path over it.
        fn arm_over_unread(&mut self, unread: &[u8]) {
            let idx = self.sid.index();
            assert!(self.srv.fast_path_sync_to_cold_slot(idx).is_some());
            let ts = self.ts_opt();
            self.srv.input(self.t, c2s_ip(), &build_cli_seg(self.c_seq, self.c_ack, ACK | PSH, self.peer_wnd, ts, unread)).unwrap();
            let _ = drain_tx(&mut self.srv, self.t);
            assert!(!self.hot().fast_ok(), "the stack itself must not return with unread data");
            assert_eq!(self.srv.fast_path_graduate_with_cold_flights(self.sid, 1, 1480, 1460, &mut [], &mut []), Some(0));
            self.c_seq = self.c_seq.wrapping_add(unread.len() as u32);
            assert_eq!((self.hot().rcv_nxt, self.srv.fast_path_unread(self.slot)), (self.c_seq, unread.len()));
        }

        fn hot(&self) -> HotFastPathConn { *self.srv.fast_path_slot_hot(self.slot).unwrap() }
        fn conn(&self) -> &crate::connection::Connection { &self.srv.slots[self.sid.index()].as_ref().unwrap().connection }
        fn meta(&self) -> &FastPathSlotMeta { &self.srv.fast_path_cold_meta[self.slot as usize] }

        fn ts_opt(&mut self) -> Option<(u32, u32)> {
            if !self.ts { return None; }
            let v = self.c_ts;
            self.c_ts = v.wrapping_add(1);
            Some((v, 0))
        }

        fn rx_data(&mut self, payload: &[u8]) -> FastPathPipeRxOutcome {
            let ts = self.ts_opt();
            let pkt = build_cli_seg(self.c_seq, self.c_ack, ACK | PSH, self.peer_wnd, ts, payload);
            let out = self.srv.fast_path_rx_accept_pipelined(self.slot, self.t as u32, self.key, &pkt);
            if matches!(out, FastPathPipeRxOutcome::FastData { .. }) { self.c_seq = self.c_seq.wrapping_add(payload.len() as u32); }
            out
        }

        fn rx_ack(&mut self, ack: u32) -> FastPathPipeRxOutcome {
            let ts = self.ts_opt();
            let pkt = build_cli_seg(self.c_seq, ack, ACK, self.peer_wnd, ts, &[]);
            let out = self.srv.fast_path_rx_accept_pipelined(self.slot, self.t as u32, self.key, &pkt);
            if matches!(out, FastPathPipeRxOutcome::FastPureAck { .. }) { self.c_ack = ack; }
            out
        }

        fn cold_ack_wnd(&mut self, ack: u32, wnd: u16) {
            let ts = self.ts_opt();
            self.srv.input(self.t, c2s_ip(), &build_cli_seg(self.c_seq, ack, ACK, wnd, ts, &[])).unwrap();
        }
        fn cold_ack(&mut self, ack: u32) { self.cold_ack_wnd(ack, self.peer_wnd); }

        fn cold_send_seq(&mut self, payload: &[u8], buf_len: usize) -> u32 {
            self.srv.write(self.sid, payload).unwrap();
            let pkts = drain_tx_sized(&mut self.srv, self.t, buf_len);
            first_data_pkt(&pkts).header.sequence
        }

        fn tx(&mut self, len: u16) -> (u32, u32, u16) {
            let mut hdr = [0u8; 32];
            match self.srv.fast_path_tx_reply_pipelined(self.slot, self.t as u32, (self.t / 1000) as u32, len, 0, 0, &mut hdr) {
                FastPathPipeTxOutcome::Fast { seq_start, seq_end, in_flight_segs, .. } => (seq_start, seq_end, in_flight_segs),
                other => panic!("expected Fast TX len={len}, got {other:?}"),
            }
        }

        fn tx_ack_round(&mut self, len: u16, rtt: u64) {
            let (_, end, _) = self.tx(len);
            self.t += rtt;
            assert!(matches!(self.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        }

        fn prep_multi(&self, len: u32, mss: u16, psh: bool, gso: bool, unsent: u32, hdr: &mut [u8; 32]) -> Result<FastPathMultiTxPrepared, FastPathTxFallbackReason> {
            self.srv.fast_path_tx_multi_prepare_pipelined(self.slot, self.t, self.t as u32, (self.t / 1000) as u32, len, mss, psh, gso, unsent, 0, 0, hdr)
        }

        fn tx_multi(&mut self, len: u32, mss: u16, psh: bool, gso: bool, unsent: u32) -> (u32, u32, u16) {
            let mut hdr = [0u8; 32];
            let prep = self.prep_multi(len, mss, psh, gso, unsent, &mut hdr).unwrap();
            match self.srv.fast_path_tx_multi_commit_pipelined(prep) {
                FastPathPipeTxOutcome::Fast { seq_start, seq_end, in_flight_segs, .. } => (seq_start, seq_end, in_flight_segs),
                other => panic!("expected Fast multi TX len={len}, got {other:?}"),
            }
        }

        fn share_tight(&mut self, low: usize, press: usize, high: usize) -> usize {
            let base = self.srv.buffer_bytes();
            let limit = base + self.srv.reserve_bytes() + high;
            let shared = crate::SharedBufferMemory::new(2, crate::BufferMemory { low: base + low, pressure: base + press, high: limit }, 1).unwrap();
            self.srv.share_buffer_memory(&shared, 0).unwrap();
            base
        }

        fn grow_cwnd_to(&mut self, target_cwnd: u32) {
            for _ in 0..64 {
                let lim = self.srv.fast_path_tx_limits(self.slot, self.t).unwrap();
                if lim.cwnd >= target_cwnd { return; }
                let mss = u32::from(lim.mss);
                let max_gso = ((u32::from(u16::MAX) - 20 - if self.ts { 32 } else { 20 }) / mss) * mss;
                let (mut rem, mut ranges) = (lim.cwnd.min(lim.snd_wnd).min(lim.send_capacity), Vec::new());
                while rem >= mss {
                    let len = if rem >= mss * 2 { rem.min(max_gso) } else { mss };
                    let (s, e, _) = self.tx_multi(len, lim.mss, rem == len, len > mss, rem.saturating_sub(len).max(mss));
                    ranges.push((s, e));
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
                let seg = build_cli_opts_seg(self.c_seq, ack, ACK, self.peer_wnd, Options { timestamps: ts, sack_blocks: [Some(block), None, None, None], ..Default::default() }, &[]);
                self.srv.input(self.t, c2s_ip(), &seg).unwrap();
                self.t += step_us;
            }
        }

        fn setup_pregrad_delack(&mut self) -> (u32, Instant) {
            self.t += 5_000;
            let (init_rcv, init_snd) = (self.c_seq, self.c_ack);
            self.srv.input(self.t, c2s_ip(), &build_cli_seg(init_rcv, init_snd, ACK | PSH, 1024, Some((10, 0)), b"cold")).unwrap();
            assert_eq!(self.srv.read(self.sid, &mut [0u8; 16]).unwrap(), 4);
            let stale_due = self.conn().fast_path_test_ack_state().1.unwrap();
            self.arm(1, 1480);
            (init_snd, stale_due)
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
            let cid = cli.connect(now, SocketAddr::new(IpAddr::V4(CLIENT_IP), cport), SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT)).unwrap();
            let mut sid = None;
            for _ in 0..8 {
                for (ip, pkt) in drain_tx(&mut cli, now) { srv.input(now, ip, &pkt).unwrap(); }
                if sid.is_none() { sid = srv.accept(l).ok(); }
                now += 100;
                for (ip, seg) in drain_tx(&mut srv, now) { cli.input(now, ip, &fix_csum(ip, seg)).unwrap(); }
                now += 100;
                if sid.is_some_and(|s| srv.state(s).unwrap() == State::Established) && cli.state(cid).unwrap() == State::Established { break; }
            }
            (cid, sid.unwrap())
        };
        let ((cid_a, sid_a), (cid_b, sid_b)) = (open(CLIENT_PORT), open(CLIENT_PORT + 1));
        (cli, srv, cid_a, sid_a, cid_b, sid_b, now)
    }

    #[test]
    fn fast_path_basics_20b_wl1_wrap_invalidation_and_accounting() {
        // 1. No-TS emits 20 B header with exact pseudo-header seed.
        let mut fx = Fx::armed(false, true);
        assert_eq!((fx.hot().hot_flags & FAST_PATH_FLAG_TIMESTAMPS, fx.hot().mss), (0, 1460));
        fx.t = 5_000;
        assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { payload_offset: 20, payload_len: 4, .. }));
        let mut hdr = [0xAAu8; 32];
        assert!(matches!(
            fx.srv.fast_path_tx_reply_pipelined(fx.slot, 5_005, 5, 5, 0, 0, &mut hdr),
            FastPathPipeTxOutcome::Fast { tcp_header_len: 20, neigh_id: 1, ipv4_dst_be, .. } if ipv4_dst_be == u32::from_ne_bytes(CLIENT_IP.octets())
        ));
        let raw = finalize_partial_csum(&hdr[..20], b"pong!");
        let parsed = wire::parse(s2c_ip(), &raw).unwrap();
        assert_eq!((parsed.options.timestamps, parsed.header.flags, parsed.payload), (None, ACK | PSH, &b"pong!"[..]));

        // 2. WL1/WL2 sync rejects stale window update on slow path.
        let mut fx = Fx::armed(true, true);
        let h0 = fx.hot();
        fx.t = 2_000;
        assert!(matches!(fx.rx_data(b"advance-seq-16by"), FastPathPipeRxOutcome::FastData { .. }));
        let sync = fx.srv.fast_path_invalidate_slot(fx.slot).unwrap();
        assert_eq!((sync.wl1, sync.wl2), (h0.rcv_nxt.wrapping_add(16), h0.snd_nxt));
        let orig_wnd = fx.conn().fast_path_test_snd_wnd();
        fx.srv.input(2_100, c2s_ip(), &build_cli_seg(h0.rcv_nxt, sync.snd_una, ACK, 1, Some((h0.ts_recent.wrapping_add(1), 0)), &[])).unwrap();
        assert_eq!(fx.conn().fast_path_test_snd_wnd(), orig_wnd);
        fx.srv.input(2_200, c2s_ip(), &build_cli_seg(sync.rcv_nxt, sync.snd_una, ACK, 1234, Some((h0.ts_recent.wrapping_add(2), 0)), &[])).unwrap();
        let shift = if (h0.hot_flags & FAST_PATH_FLAG_SCALING) != 0 { (h0.hot_flags & FAST_PATH_PEER_SCALE_MASK) >> FAST_PATH_PEER_SCALE_SHIFT } else { 0 };
        assert_eq!(fx.conn().fast_path_test_snd_wnd(), 1234u32 << shift);

        // 3. 4 GiB sequence wrap preserves 64-bit counters.
        let mut fx = Fx::armed(false, true);
        let (idx, near) = (fx.slot as usize, 0xFFFF_FFF0u32);
        {
            fx.srv.slots[idx].as_mut().unwrap().connection.fast_path_test_reset_receive_start(Seq(near));
            let (h, m) = (&mut fx.srv.hot_fast_path[idx], &mut fx.srv.fast_path_cold_meta[idx]);
            (h.rcv_nxt, h.snd_una, h.snd_nxt, m.enter_rcv_nxt, m.enter_snd_una) = (near, near, near, near, near);
        }
        (fx.c_seq, fx.c_ack, fx.t) = (near, near, 3_000);
        assert!(matches!(fx.rx_data(&[b'R'; 32]), FastPathPipeRxOutcome::FastData { payload_len: 32, .. }));
        assert_eq!((fx.hot().rcv_nxt, fx.meta().rx_wrap_hi), (0x10, 1u64 << 32));
        fx.t = 3_005;
        let (_, end1, _) = fx.tx(40);
        assert_eq!(end1, 0x18);
        fx.t = 3_025;
        assert!(matches!(fx.rx_ack(end1), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 40, .. }));
        assert_eq!((fx.meta().tx_wrap_hi, fx.srv.acknowledged(fx.sid).unwrap()), (1u64 << 32, 40));
        fx.t = 3_030;
        assert!(matches!(fx.rx_data(&[b'Q'; 16]), FastPathPipeRxOutcome::FastData { payload_len: 16, .. }));
        fx.t = 3_035;
        let (_, end2, _) = fx.tx(24);
        fx.t = 3_050;
        assert!(matches!(fx.rx_ack(end2), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 24, .. }));
        let sync = fx.srv.fast_path_invalidate_slot(fx.slot).unwrap();
        assert_eq!((sync.rcv_nxt, sync.snd_una, fx.srv.acknowledged(fx.sid).unwrap(), fx.conn().fast_path_test_receive_next(), fx.conn().fast_path_test_received_counts()), (0x20, 0x30, 64, Seq(0x20), (48, 48)));

        // 4. Reason enum contracts, invalidation, DSCP/TTL egress clear, candidate_quick, and exit/reject accounting.
        for (i, r) in FastPathRxFallbackReason::ALL.iter().enumerate() { assert_eq!(r.index(), i); assert!(!r.name().is_empty()); }
        for (i, r) in FastPathTxFallbackReason::ALL.iter().enumerate() { assert_eq!(r.index(), i); assert!(!r.name().is_empty()); }
        for (i, r) in FastPathExitReason::ALL.iter().enumerate() { assert_eq!(r.index(), i); assert!(!r.name().is_empty()); }
        for (i, r) in FastPathGraduateRejectReason::ALL.iter().enumerate() { assert_eq!(r.index(), i); assert!(!r.name().is_empty()); }

        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, true));
        assert!(fx.srv.fast_path_candidate_quick(fx.sid));
        fx.arm(1, 1480);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid) && fx.srv.fast_path_active_count() == 1 && fx.srv.fast_path_graduations() == 1);
        fx.srv.fast_path_invalidate_all();
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16 && fx.srv.fast_path_exits()[FastPathExitReason::EgressInvalidated.index()] == 1);
        assert_eq!(fx.srv.fast_path_conn_state(fx.sid).unwrap().last_exit_reason, Some(FastPathExitReason::EgressInvalidated));
        fx.arm(11, 1480);
        fx.srv.set_dscp(fx.sid, 46).unwrap();
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16);
        fx.arm(12, 1480);
        fx.srv.set_hop_limit(fx.sid, 32).unwrap();
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16 && fx.srv.fast_path_candidate_quick(fx.sid));
        fx.arm(1, 1480);
        assert_eq!(fx.srv.write(fx.sid, b"mid-flight").unwrap(), 10);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid) && fx.srv.fast_path_exits()[FastPathExitReason::EndpointColdControl.index()] == 1);
        let rej = fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 16, 1460, 16 * 1460, true);
        assert_eq!(rej, FastPathGraduateRejectReason::SendOrFlightIneligible);
        fx.srv.fast_path_record_graduate_reject(fx.sid, rej);
        assert_eq!(fx.srv.fast_path_conn_state(fx.sid).unwrap().last_graduate_reject, Some(rej));
        fx.t += 5_000;
        assert_eq!(drain_tx(&mut fx.srv, fx.t).len(), 1);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid));
        let (_, snd_nxt, rcv_nxt, ts_r, _, _) = fx.conn().batch_test_snapshot(fx.t + 20);
        fx.srv.input(fx.t + 20, c2s_ip(), &build_cli_seg(rcv_nxt, snd_nxt, ACK, 32_768, Some((ts_r.wrapping_add(1), 0)), &[])).unwrap();
        assert!(fx.hot().fast_ok() && fx.srv.fast_path_invalidate_slot(fx.slot).is_some() && fx.srv.fast_path_candidate_quick(fx.sid));
        fx.srv.input(fx.t + 30, c2s_ip(), &build_cli_seg(rcv_nxt, snd_nxt, ACK | PSH, 32_768, Some((ts_r.wrapping_add(2), 0)), b"pending-rx")).unwrap();
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid) && fx.srv.read(fx.sid, &mut [0u8; 32]).unwrap() == 10 && fx.srv.fast_path_candidate_quick(fx.sid));
        fx.srv.abort(fx.sid).unwrap();
        assert_eq!(fx.srv.fast_path_graduations(), fx.srv.fast_path_active_count() as u64 + fx.srv.fast_path_exits().iter().sum::<u64>());
    }

    #[test]
    fn adaptive_ack_quick_budget_gap_gt_rto_and_min_rtt_window_aging() {
        let mut s_cfg = fp_cfg(true, true);
        s_cfg.connection.adaptive_ack = true;
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.arm(2, 1480);
        assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR, 0);
        let (mut buf, mut saw_quick) = ([0u8; 64], false);
        for round in 0..24u32 {
            assert_eq!(fx.cli.write(fx.cid, b"req").unwrap(), 3);
            fx.t += 100;
            let pkts = drain_tx(&mut fx.cli, fx.t);
            let FastPathPipeRxOutcome::FastData { need_immediate_ack, .. } = fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkts[0].1) else { panic!("round {round}") };
            if round == 0 { assert!(fx.conn().fast_path_test_ack_quick() > 0 && need_immediate_ack); saw_quick = true; }
            fx.t += 100;
            let mut hdr = [0u8; 32];
            let prep = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 3, 0, 0, &mut hdr).unwrap();
            let mut seg = hdr[..usize::from(prep.tcp_header_len)].to_vec();
            seg.extend_from_slice(b"rsp");
            let _ = fx.srv.fast_path_tx_reply_commit_pipelined(prep);
            fx.cli.input(fx.t, s2c_ip(), &fix_csum(s2c_ip(), seg)).unwrap();
            assert_eq!(fx.cli.read(fx.cid, &mut buf).unwrap(), 3);
            if (fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0 { assert_eq!(fx.conn().fast_path_test_ack_quick(), 0); break; }
        }
        assert!(saw_quick && fx.hot().fast_ok() && (fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0);

        // After 350 ms (> SRTT + 200 ms) the connection stays fast, sets ack_quick and clears ack_interactive.
        let mut s_cfg = fp_cfg(true, false);
        s_cfg.connection.adaptive_ack = true;
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.t += 1_000;
        fx.arm(1, 1480);
        for _ in 0..2 { fx.t += 100; assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. })); fx.tx_ack_round(4, 80); }
        fx.t += 350_000;
        assert!(matches!(fx.rx_data(b"wake"), FastPathPipeRxOutcome::FastData { payload_len: 4, need_immediate_ack: true, .. }) && fx.hot().fast_ok());
        let (_, _, _, q1, inter1) = fx.conn().fast_path_test_ack_state();
        assert!(q1 >= 2 && !inter1);
        assert!(matches!(fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut [0; 32]), FastPathPipeTxOutcome::Fast { .. }));
        assert_eq!((fx.conn().fast_path_test_ack_state().3, fx.conn().fast_path_test_ack_state().4), (q1 - 1, false));
        fx.t += 100;
        assert!(matches!(fx.rx_data(b"next"), FastPathPipeRxOutcome::FastData { payload_len: 4, need_immediate_ack: true, .. }));
        fx.srv.hot_fast_path[fx.slot as usize].last_tx_us = (fx.t - 10_000) as u32;
        fx.c_ack = fx.tx(4).1;
        assert_eq!((fx.conn().fast_path_test_ack_state().3, fx.conn().fast_path_test_ack_state().4), (q1 - 2, true));
        fx.t += 100;
        assert!(matches!(fx.rx_data(b"done"), FastPathPipeRxOutcome::FastData { payload_len: 4, need_immediate_ack: false, .. }));

        // Min-RTT sliding window ages out across long fast-path run.
        let mut s_cfg = fp_cfg(true, true);
        s_cfg.connection.rto_min_us = 1_000_000;
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.arm(1, 1480);
        fx.t = 1_000_000;
        assert!(matches!(fx.rx_data(b"a"), FastPathPipeRxOutcome::FastData { .. }));
        fx.tx_ack_round(1, 20);
        assert_eq!(fx.hot().min_rtt_us, 20);
        for _ in 0..900u32 {
            fx.t += 500_000;
            assert!(matches!(fx.rx_data(b"m"), FastPathPipeRxOutcome::FastData { .. }));
            fx.tx_ack_round(1, 500);
        }
        fx.srv.on_timeout(fx.t, 16).unwrap();
        fx.srv.fast_path_invalidate_slot(fx.slot).unwrap();
        assert_eq!(fx.srv.transport_info(fx.sid).unwrap().min_rtt_us, Some(500));
    }

    #[test]
    fn a_due_delayed_ack_sent_in_place_leaves_the_state_the_timer_leaves() {
        for (ts, at_floor) in [(false, false), (false, true), (true, false), (true, true)] {
            let run = |in_place: bool| {
                let mut cfg = fp_cfg(ts, false);
                (cfg.connection.adaptive_ack, cfg.connection.delayed_ack_us) = (true, 200_000);
                let mut fx = Fx::new(fp_cfg(ts, false), cfg);
                fx.t += 1_000;
                fx.arm(1, 1480);
                let gap = if at_floor { 100 } else { 25_000 };
                while fx.conn().fast_path_test_ack_quick() != 0 || !fx.conn().fast_path_test_ack_state().4 {
                    fx.t += gap;
                    assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { .. }));
                    fx.tx_ack_round(4, 80);
                }
                fx.t += gap;
                assert!(matches!(fx.rx_data(b"wait"), FastPathPipeRxOutcome::FastData { need_immediate_ack: false, .. }));
                assert_eq!((fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0, at_floor);
                fx.t += fx.conn().fast_path_delayed_ack_delay_ticks();
                if in_place {
                    assert!(fx.srv.fast_path_expire_delayed_ack(fx.slot));
                    assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR, 0);
                    assert!(matches!(
                        fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut [0; 32]),
                        FastPathPipeTxOutcome::Fast { .. }
                    ));
                    assert!(!fx.srv.fast_path_expire_delayed_ack(fx.slot), "the ACK is owed once");
                    fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).unwrap();
                } else {
                    fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).unwrap();
                    assert!(fx.srv.fast_path_promote_timeout(fx.slot, fx.t));
                    assert_eq!(drain_tx(&mut fx.srv, fx.t).len(), 1);
                }
                assert!(!fx.srv.fast_path_expire_delayed_ack(fx.slot), "a slow connection has its own timer");
                let c = fx.conn();
                (c.fast_path_test_ack_state(), c.fast_path_test_window_state(), c.fast_path_test_ts_state().3)
            };
            let (timer, in_place) = (run(false), run(true));
            assert!(!timer.0.0 && timer.0.1.is_none() && timer.0.3 != 0 && !timer.0.4, "{timer:?}");
            assert_eq!(in_place, timer, "timestamps {ts}, at the floor {at_floor}");
        }
    }

    #[test]
    fn memory_pressure_allows_rearm_and_leaves_a_live_flight_fast_until_sync() {
        let mut s_cfg = fp_cfg(true, true);
        (s_cfg.max_buffer_bytes, s_cfg.buffer_pressure_bytes, s_cfg.buffer_low_bytes) = (64 * 1024, Some(16 * 1024), Some(8 * 1024));
        let (mut cli, mut srv, _cid_a, sid_a, cid_b, sid_b, mut now) = establish_two_on_shared(s_cfg, fp_cfg(true, false));
        let (slot_a, key_a) = (sid_a.index() as u32, server_key());
        let drain_b = |cli: &mut Endpoint, srv: &mut Endpoint, now: &mut Instant, forbid_a: bool| {
            let mut rbuf = vec![0u8; 32 * 1024];
            for _ in 0..10 {
                for (ip, seg) in drain_tx(srv, *now) {
                    if forbid_a { assert_ne!(wire::parse_unchecked(ip, &seg).unwrap().header.destination_port, CLIENT_PORT); }
                    cli.input(*now, ip, &fix_csum(ip, seg)).unwrap();
                }
                let _ = cli.read(cid_b, &mut rbuf);
                *now += 100;
                for (ip, pkt) in drain_tx(cli, *now) { srv.input(*now, ip, &pkt).unwrap(); }
                if !srv.memory_pressure() { break; }
            }
            assert!(!srv.memory_pressure());
        };
        srv.fast_path_set_egress(sid_a, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot_a).unwrap().fast_ok());
        assert_eq!(srv.write(sid_b, &vec![0x5a; 24 * 1024]).unwrap(), 24 * 1024);
        assert!(srv.memory_pressure() && srv.fast_path_slot_hot(slot_a).unwrap().fast_ok());
        assert!(srv.fast_path_invalidate_slot(slot_a).is_some());
        srv.fast_path_set_egress(sid_a, 1, 1480);
        assert!(srv.fast_path_slot_hot(slot_a).unwrap().fast_ok());
        now += 100;
        drain_b(&mut cli, &mut srv, &mut now, false);
        srv.fast_path_set_egress(sid_a, 1, 1480);
        let h0 = *srv.fast_path_slot_hot(slot_a).unwrap();
        assert!(h0.fast_ok());

        let (mut c_seq, mut c_ack, mut c_ts, mut hdr) = (h0.rcv_nxt, h0.snd_nxt, h0.ts_recent.wrapping_add(1), [0u8; 32]);
        now += 100;
        assert!(matches!(srv.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &build_cli_seg(c_seq, c_ack, ACK | PSH, h0.peer_wnd_wire, Some((c_ts, 0)), b"req1")), FastPathPipeRxOutcome::FastData { .. }));
        (c_seq, c_ts) = (c_seq.wrapping_add(4), c_ts.wrapping_add(1));
        let FastPathPipeTxOutcome::Fast { seq_end: r1_end, .. } = srv.fast_path_tx_reply_pipelined(slot_a, now as u32, (now / 1000) as u32, 32, 0, 0, &mut hdr) else { panic!() };
        (c_ack, now) = (r1_end, now + 50);
        assert!(matches!(srv.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &build_cli_seg(c_seq, c_ack, ACK | PSH, h0.peer_wnd_wire, Some((c_ts, 0)), b"req2")), FastPathPipeRxOutcome::FastData { acked_bytes: 32, .. }));
        (c_seq, c_ts) = (c_seq.wrapping_add(4), c_ts.wrapping_add(1));
        let (reply2, t_tx2) = ([0x42u8; 64], now);
        let FastPathPipeTxOutcome::Fast { seq_start: r2_s, seq_end: r2_e, .. } = srv.fast_path_tx_reply_pipelined(slot_a, t_tx2 as u32, (t_tx2 / 1000) as u32, 64, 0, 0, &mut hdr) else { panic!() };
        for k in 0..2u32 {
            now += 10;
            assert!(matches!(srv.fast_path_rx_accept_pipelined(slot_a, now as u32, key_a, &build_cli_seg(c_seq, c_ack, ACK | PSH, h0.peer_wnd_wire, Some((c_ts.wrapping_add(k), 0)), b"pipe")), FastPathPipeRxOutcome::FastData { .. }));
            c_seq = c_seq.wrapping_add(4);
        }
        assert_eq!(srv.write(sid_b, &vec![0x5a; 24 * 1024]).unwrap(), 24 * 1024);
        let hp = *srv.fast_path_slot_hot(slot_a).unwrap();
        assert!(srv.memory_pressure() && hp.fast_ok() && hp.has_flight() && !srv.fast_path_slot_sync_pending(slot_a));
        assert!(srv.fast_path_sync_to_cold_slot(sid_a.index()).is_none());
        assert_eq!((srv.fast_path_sync_pending, srv.acknowledged(sid_a).unwrap()), (1, 32));
        assert!(!srv.fast_path_promote_timeout(slot_a, now + 50_000));
        let mut unread: Vec<_> = (0..2).map(|_| Some(crate::RxFrame::copy_from_slice(b"pipe"))).collect();
        assert!(srv.fast_path_inject_unread_rx_batch(slot_a, &mut unread, 0, now) == FastPathInjectOutcome::Done && unread[0].is_none());
        assert_eq!(srv.fast_path_unread(slot_a), 8);
        assert_eq!((srv.fast_path_invalidate_slot(slot_a), srv.fast_path_egress_armed, srv.fast_path_sync_pending, srv.acknowledged(sid_a).unwrap()), (None, 0, 1, 32));
        now += 50_000;
        srv.on_timeout(now, 16).unwrap();
        drain_b(&mut cli, &mut srv, &mut now, true);
        assert!(srv.fast_path_inject_flights(slot_a, &[flight(r2_s, r2_e, t_tx2, &reply2, 0)]) == Done && srv.fast_path_sync_pending == 0);
        let ps = srv.slots[sid_a.index()].as_ref().unwrap().connection.fast_path_test_pipe_state();
        assert_eq!((ps.2, ps.5, ps.6, ps.7), (64, Seq(r2_s), Seq(r2_e), Seq(c_seq)));
        let tx_a = drain_tx(&mut srv, now);
        assert!(!tx_a.is_empty());
        for (ip, seg) in tx_a {
            let p = wire::parse_unchecked(ip, &seg).unwrap();
            if p.header.destination_port == CLIENT_PORT { assert_eq!((p.header.sequence, p.header.acknowledgment), (r2_e, c_seq)); }
        }
    }

    #[test]
    fn hystart_css_and_rtt_staggered_partial_coalesced_causal_gate() {
        let mut fx = Fx::cubic(true, 524_288);
        let mss = fx.hot().mss;
        assert_eq!(mss, 1448);
        fx.t += 20_000;
        let (mut css1, mut css_to_ss, mut css2, mut ca) = (None, None, None, None);
        for (round, &rtt_us) in [2_000u64, 8_000, 9_000, 3_000, 3_000, 9_000, 9_000, 9_000, 9_000, 9_000, 9_000].iter().enumerate() {
            let segs = (fx.conn().fast_path_test_pipe_state().0 as usize / usize::from(mss)).clamp(8, 32);
            let tx_t = fx.t;
            let ends: Vec<u32> = (0..segs).map(|s| { let (_, e, i) = fx.tx(mss); assert_eq!(i as usize, s + 1); e }).collect();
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
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some() && fx.conn().fast_path_test_rtt_state().0.is_some());

        // Single-flight 1 us min_rtt precision + staggered partial/coalesced/causal-gate RTT.
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        for (i, &rtt) in [13u64, 147, 5_200, 38, 890, 12].iter().enumerate() {
            fx.t += 50 + (i as u64) * 17;
            fx.tx_ack_round(64, rtt);
            fx.t += 100;
        }
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        assert_eq!(fx.conn().fast_path_test_rtt_state().4, Some(12));

        let mut fx = Fx::cubic(true, 262_144);
        let base_t = fx.t + 10_000;
        let ends: Vec<u32> = [0u64, 50, 120, 400].iter().enumerate().map(|(i, &off)| {
            fx.t = base_t + off;
            let (_, e, infl) = fx.tx(64);
            assert_eq!(infl as usize, i + 1);
            e
        }).collect();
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
        let (_, f4_e, infl) = fx.tx(64);
        assert_eq!(infl, 2);
        fx.t = base_t + 735;
        assert!(matches!(fx.rx_ack(f4_e), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 128, in_flight_segs: 0, .. }));
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        assert_eq!(fx.conn().fast_path_test_rtt_state().4, Some(35));
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.6
    //= type=test
    //= reason=Exercises fast-path H1/H2 acceptance and H3 slow-path fallback across PAWS failure, out-of-order sequence, flags, ACK range, and peer window checks.
    //# H1)  Check timestamp (same as step R1 above).
    //#
    //# H2)  Do header prediction: if the segment is next in sequence and if
    //# there are no special conditions requiring additional processing,
    //# accept the segment, record its timestamp, and skip H3.
    //#
    //# H3)  Process the segment normally, as specified in RFC 793.  This
    //# includes dropping segments that are outside the window and
    //# possibly sending acknowledgments, and queuing in-window,
    //# out-of-sequence segments.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.6
    //= type=test
    //= reason=Asserts in-sequence segments with stale SEG.TSval return SlowPath(PawsFailed) instead of being accepted by H2 header prediction.
    //# It is therefore recommended that H2 follow H1.
    #[test]
    fn pipelined_1024_in_flight_fallback_reasons_handoff_and_recovery_rearm() {
        let mut fx = Fx::cubic(true, 524_288);
        fx.t += 20_000;
        fx.grow_cwnd_to(1024 * 64);
        let (mut hdr, mut ends, mut unread_ts, mut unread_segs) = ([0u8; 32], Vec::with_capacity(1024), 0u32, 0u16);
        for i in 0..1024usize {
            let FastPathPipeRxOutcome::FastData { payload_len: 64, acked_bytes: 0, in_flight_segs, need_immediate_ack, .. } = fx.rx_data(&[0x22u8; 64]) else { panic!("rx #{i}") };
            assert_eq!(in_flight_segs as usize, i);
            if i < 4 {
                (unread_ts, unread_segs) = (unread_ts + 256, unread_segs + 1);
                if need_immediate_ack {
                    assert!(matches!(fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, unread_ts, unread_segs, &mut hdr), FastPathPipeTxOutcome::Fast { tcp_header_len: 32, .. }));
                }
            } else if i == 4 { (unread_ts, unread_segs) = (0, 0); }
            let FastPathPipeTxOutcome::Fast { seq_end, in_flight_segs, .. } = fx.srv.fast_path_tx_reply_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, unread_ts, unread_segs, &mut hdr) else { panic!("tx #{i}") };
            assert_eq!(in_flight_segs as usize, i + 1);
            ends.push(seq_end);
            fx.t += 2;
        }
        assert_eq!(fx.srv.fast_path_tx_reply_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut hdr), FastPathPipeTxOutcome::SlowPath(FastPathTxFallbackReason::FlightQueueFull));
        fx.t += 100;
        assert!(matches!(fx.rx_ack(ends[991]), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 63_488, in_flight_segs: 32, .. }));

        for (pkt, reason) in [
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK, fx.peer_wnd, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::DuplicateAck),
            (build_cli_seg(fx.c_seq.wrapping_add(64), fx.c_ack, ACK | PSH, fx.peer_wnd, Some((fx.c_ts, 0)), &[0x22; 64]), FastPathRxFallbackReason::SeqOutOfOrder),
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK, fx.peer_wnd, Some((fx.c_ts.wrapping_sub(50), 0)), &[]), FastPathRxFallbackReason::PawsFailed),
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK | FIN, fx.peer_wnd, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::HeaderFlagsOrOptions),
            (build_cli_seg(fx.c_seq, ends[1023].wrapping_add(1), ACK, fx.peer_wnd, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::AckOutOfRange),
            (build_cli_seg(fx.c_seq, fx.c_ack, ACK, 0, Some((fx.c_ts, 0)), &[]), FastPathRxFallbackReason::PeerWindowSmall),
        ] {
            assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkt), FastPathPipeRxOutcome::SlowPath(reason));
        }

        let mut unread: Vec<Option<crate::RxFrame>> = (0..4usize).map(|u| {
            let body = [0xa0u8 + u as u8; 64];
            assert!(matches!(fx.rx_data(&body), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            let mut f = make_mbuf(&body, 256);
            f.truncate(64);
            Some(f)
        }).collect();
        let payloads: Vec<[u8; 64]> = (992..1024usize).map(|k| [k as u8; 64]).collect();
        let tx_insts: Vec<Instant> = fx.meta().pipe_flights.iter().map(|m| m.tx_instant).collect();
        let slices: Vec<_> = (0..32).map(|k| flight(ends[992 + k].wrapping_sub(64), ends[992 + k], tx_insts[k], &payloads[k], 0)).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == Done && !fx.hot().fast_ok() && !fx.hot().has_flight());
        assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, 0, fx.t), Done);
        assert!(unread.iter().all(Option::is_none));
        assert_eq!((fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (32 * 64, 32));
        let mut got = [0u8; 256];
        assert_eq!(fx.srv.read(fx.sid, &mut got).unwrap(), 256);
        for u in 0..4usize { assert_eq!(&got[u * 64..(u + 1) * 64], &[0xa0u8 + u as u8; 64]); }

        fx.t += 500;
        fx.send_sack_dupacks(fx.c_ack, (ends[992], ends[1023]), 3, 50);
        assert_eq!(first_data_pkt(&drain_tx(&mut fx.srv, fx.t + 50)).payload, &[992u16 as u8; 64]);
        fx.t += 500;
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, ends[1023], ACK, fx.peer_wnd, Some((fx.c_ts.wrapping_add(10), 0)), &[])).unwrap();
        assert!(fx.hot().fast_ok() && !fx.srv.has_pending_output() && drain_tx(&mut fx.srv, fx.t + 10).is_empty() && fx.hot().fast_ok());
        assert!(fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).is_some());
        fx.srv.output.push(fx.slot as usize);
        assert!(drain_tx(&mut fx.srv, fx.t + 20).is_empty() && !fx.srv.has_pending_output() && fx.hot().fast_ok());
    }

    #[test]
    fn ring_handover_stays_within_the_small_heap_chunk_budget() {
        use crate::{connection::SendWriteKind, test_support::{addr4, exchange_endpoints, make_endpoint}};
        let mut cli = make_endpoint(fp_cfg(true, false), 1, 0);
        let mut srv = make_endpoint(fp_cfg(true, false), 2, 0);
        srv.enable_tx_chunk_source(alloc::boxed::Box::new(ntcp_buffer::HeapChunkSource::new(1024))).unwrap();
        let fixed = srv.buffer_bytes();
        let listener = srv.listen(addr4(2, SERVER_PORT), 1).unwrap();
        cli.connect(0, addr4(1, CLIENT_PORT), addr4(2, SERVER_PORT)).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 0);
        let id = srv.accept(listener).unwrap();
        let slot = id.index() as u32;
        srv.fast_path_set_egress(id, 1, 1480);

        // Together the two ring payloads need three heap units. Rounding each separately takes four.
        let data = test_support::Rng::new(1).bytes(2 * 1100);
        let flights = [&data[..1100], &data[1100..]].map(|payload| {
            let sent = srv.fast_path_tx_reply_pipelined(slot, 0, 0, payload.len() as u16, 0, 0, &mut [0; 32]);
            let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } = sent else { panic!("{sent:?}") };
            flight(seq_start, seq_end, 0, payload, 0)
        });
        let conn = &srv.slots[id.index()].as_ref().unwrap().connection;
        let room = conn.send_growth_cost_in(&srv.tx_pool, data.len(), SendWriteKind::Copy).unwrap();
        let pressure = srv.buffer_room() - room;
        srv.set_embedding_charge(pressure + 1);
        assert_eq!(srv.buffer_room(), room - 1);
        let before = srv.buffer_bytes();
        assert_eq!(srv.fast_path_inject_flights(slot, &flights), NoMemory);
        assert!(srv.fast_path_slot_sync_pending(slot));
        assert_eq!((srv.buffer_bytes(), srv.tx_pool_live(), srv.transport_info(id).unwrap().send_used), (before, 0, 0));

        srv.set_embedding_charge(pressure);
        assert_eq!(srv.buffer_room(), room);
        let before = srv.buffer_bytes();
        assert_eq!(srv.fast_path_inject_flights(slot, &flights), Done);
        let charged = srv.buffer_bytes() - before;
        assert!(charged <= room, "charged {charged} with {room} bytes available");
        srv.assert_charge_balanced(0, false);
        srv.set_embedding_charge(0);
        let conn = &srv.slots[id.index()].as_ref().unwrap().connection;
        let info = srv.transport_info(id).unwrap();
        assert_eq!((info.send_used, info.unacked), (data.len(), 2));
        let mut parts = crate::tx_pool::TxPartsBuf::new();
        assert_eq!(conn.send_tx_parts(srv.tx_store().arena(), 0, data.len(), &mut parts), data.len());
        assert!(parts.as_slice().iter().flat_map(|p| p.bytes()).eq(data.iter()));

        srv.abort(id).unwrap();
        srv.release(id).unwrap();
        drain_tx(&mut srv, 0);
        assert_eq!((srv.tx_pool_live(), srv.tx_pool_bytes(), srv.buffer_bytes()), (0, 0, fixed));
    }

    #[test]
    fn a_parked_retry_counts_reference_flights_with_a_delayed_ack() {
        // Eight flights need a larger send list than one, even with one range per flight.
        for count in [0, 1, 8] {
            let mut fx = Fx::cubic(false, 65_536);
            let mss = fx.hot().mss;
            let data = vec![0x5a; usize::from(mss)];
            fx.t += 100;
            assert!(matches!(fx.rx_data(&data), FastPathPipeRxOutcome::FastData { need_immediate_ack: false, .. }));
            assert!(!fx.hot().has_flight());
            assert_eq!(fx.hot().tx_slot, PIPE_SLOT_SINGLE_RX_LEN | mss);
            assert_eq!(pipe_slot_in_flight(&fx.hot()), 0);
            if count == 0 {
                fx.srv.set_embedding_charge(fx.srv.buffer_room());
                fx.srv.fast_path_park_without_memory(fx.slot);
                assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && !fx.srv.fast_path_slot_is_closed(fx.slot));
                assert_eq!(fx.srv.buffer_room(), 0);
                assert_eq!(pipe_slot_single_rx_len(&fx.hot()), Some(mss));
                assert!(!fx.srv.fast_path_parked_without_room_for(fx.slot, 0));
                continue;
            }

            let (mut flights, mut spans) = (Vec::new(), Vec::new());
            for _ in 0..count {
                let chunk = fx.srv.fast_path_copy_tx_chunk(&data).unwrap();
                let (start, end, _) = fx.tx_multi(u32::from(mss), mss, true, false, 0);
                flights.push(flight(start, end, fx.t, &[], 0));
                spans.push((chunk, 0, u32::from(mss)));
            }
            let mut spans = spans.into_iter();
            let sent = fx.hot().snd_nxt;
            fx.t += 100;
            assert!(matches!(fx.rx_data(&data), FastPathPipeRxOutcome::FastData { acked_bytes: 0, need_immediate_ack: false, .. }));
            assert_eq!(fx.meta().unacked_rx_bytes, u32::from(mss));
            let tx = FastPathTx::checked(&flights, count).unwrap();
            let cost = fx.conn().fast_path_flights_cost(fx.srv.tx_store(), tx);
            let room = fx.srv.buffer_room();
            fx.srv.set_embedding_charge(room);
            assert_eq!(fx.srv.buffer_room(), 0);
            assert_eq!(fx.srv.fast_path_inject_tx(fx.slot, &flights, count, (0, 0), &mut spans), NoMemory);
            assert_eq!(spans.len(), count);
            let hot = fx.hot();
            assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && !hot.fast_ok() && hot.has_flight());
            assert_ne!(hot.hot_flags & FAST_PATH_FLAG_ACK_DELAYED, 0);
            assert_eq!(pipe_slot_cc_active(&hot), count > 1);
            assert_eq!(pipe_slot_single_rx_len(&hot), None);
            assert_eq!(usize::from(hot.tx_slot & PIPE_SLOT_COUNT_MASK), count);
            assert_eq!(usize::from(pipe_slot_in_flight(&hot)), count);

            fx.srv.set_embedding_charge(room - cost + 1);
            assert_eq!(fx.srv.buffer_room(), cost - 1);
            assert!(fx.srv.fast_path_parked_without_room_for(fx.slot, tx.bytes));
            assert_eq!(fx.srv.fast_path_inject_tx(fx.slot, &flights, count, (0, 0), &mut spans), NoMemory);
            assert_eq!(spans.len(), count);
            fx.srv.set_embedding_charge(room - cost);
            assert_eq!(fx.srv.buffer_room(), cost);
            assert!(!fx.srv.fast_path_parked_without_room_for(fx.slot, tx.bytes));
            assert_eq!(fx.srv.fast_path_inject_tx(fx.slot, &flights, count, (0, 0), &mut spans), Done);
            assert!(!fx.srv.fast_path_slot_sync_pending(fx.slot) && !fx.hot().has_flight());
            assert_eq!((spans.len(), fx.srv.tx_pool_live()), (0, count));
            assert!(fx.conn().fast_path_ack_deadline().is_some());
            fx.srv.set_embedding_charge(0);
            fx.t += 100;
            fx.cold_ack(sent);
            assert_eq!((fx.srv.acknowledged(fx.sid).unwrap(), fx.srv.tx_pool_live()), (tx.bytes as u64, 0));
            fx.srv.assert_charge_balanced(0, false);
        }
    }

    #[test]
    fn p0_atomic_fast_flight_handoff_failure_and_retry_1_flight() {
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        assert!(matches!(fx.rx_data(b"req1"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
        fx.tx_ack_round(8, 45);
        fx.t += 120;
        let (t_tx, reply) = (fx.t, [0x5au8; 64]);
        let (s, e, infl) = fx.tx(64);
        assert_eq!(infl, 1);
        let sl = [flight(s, e, t_tx, &reply, 0)];

        let pre = fx.conn().fast_path_test_pipe_state();
        let pre_buf = fx.share_tight(512, 1_024, 2_048);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &sl) == NoMemory && !fx.srv.fast_path_retire_evicted_slot(fx.slot, &reply));
        let h = fx.hot();
        assert!(!h.fast_ok() && h.has_flight() && (h.snd_una, h.snd_nxt) == (s, e));
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid) && !fx.srv.fast_path_promote_timeout(fx.slot, t_tx + 500_000));
        assert_eq!(fx.srv.fast_path_tx_reply_pipelined(fx.slot, (t_tx + 10) as u32, ((t_tx + 10) / 1000) as u32, 64, 0, 0, &mut [0; 32]), FastPathPipeTxOutcome::SlowPath(FastPathTxFallbackReason::SlotNotFast));
        let after = fx.conn().fast_path_test_pipe_state();
        assert_eq!((after.2, after.3, after.5, after.7, fx.srv.buffer_bytes()), (0, 0, pre.5, pre.7, pre_buf));

        fx.srv.leave_buffer_memory();
        assert!(crate::allocation_tests::fail_after(0, || fx.srv.fast_path_inject_flights(fx.slot, &sl) == NoMemory));
        assert!(fx.hot().has_flight() && fx.conn().fast_path_test_pipe_state().2 == 0);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &sl) == Done && !fx.hot().fast_ok() && !fx.hot().has_flight());
        let st = fx.conn().fast_path_test_pipe_state();
        assert_eq!((st.2, st.3, st.4, st.5, st.6, st.7), (64, 1, Some(45), Seq(s), Seq(e), Seq(fx.c_seq)));
        let rto = fx.conn().fast_path_test_rtt_state().2;
        assert_eq!(fx.conn().fast_path_test_flight_timers(), (Some(t_tx + rto), Some((Seq(e), t_tx))));
        fx.srv.on_timeout(t_tx + rto, 16).unwrap();
        let retx = drain_tx(&mut fx.srv, t_tx + rto);
        let p = first_data_pkt(&retx);
        assert_eq!((p.header.sequence, p.payload), (s, &reply[..]));
    }

    /// A connection whose hand-over finds no memory, 300 us after it sent 64 octets and an aggregate of four
    /// segments. With SND.UNA and SND.NXT.
    fn parked_with_two_flights() -> (Fx, u32, u32) {
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        fx.grow_cwnd_to(40_000);
        let mss = fx.hot().mss;
        let (una, end, _) = fx.tx(64);
        let (_, nxt, _) = fx.tx_multi(4 * u32::from(mss), mss, true, true, 0);
        fx.srv.config.max_buffer_bytes = fx.srv.buffer_bytes();
        let body = vec![0x5a; 4 * usize::from(mss)];
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(una, end, fx.t, &body[..64], 0), flight(end, nxt, fx.t, &body, mss)]) == NoMemory);
        fx.t += 300;
        fx.srv.advance_clock(fx.t).unwrap();
        assert!(fx.srv.fast_path_slot_sync_pending(fx.slot));
        (fx, una, nxt)
    }

    /// Only an ACK that the stack would take retires what a parked connection has in flight.
    #[test]
    fn a_parked_connection_takes_only_sound_acks() {
        let (fx, una, nxt) = parked_with_two_flights();
        let (next, wnd, ts, mss) = (fx.c_seq, fx.peer_wnd, fx.hot().ts_recent, u32::from(fx.hot().mss));
        let first = una + 64;
        let now = |ts| Options { timestamps: Some((ts, 0)), ..Default::default() };
        let window = fx.srv.fast_path_remaining_window(fx.slot as usize, &fx.hot());
        type Case<'a> = (&'a str, Vec<u8>, Option<(u32, u16)>, u16);
        let seg = |seq, ack, flags, wnd, ts, body: &[u8]| build_cli_opts_seg(seq, ack, flags, wnd, now(ts), body);
        let mut spoilt = seg(next, nxt, ACK, wnd, ts, &[]);
        spoilt[16] ^= 1;
        let mut other_port = seg(next, nxt, ACK, wnd, ts, &[]);
        other_port[1] ^= 1;
        let cases: Vec<Case<'_>> = vec![
            ("the first flight", seg(next, first, ACK, wnd, ts, &[]), Some((first, 1)), wnd),
            ("all", seg(next, nxt, ACK, wnd, ts, &[]), Some((nxt, 0)), wnd),
            ("with a new window", seg(next, first, ACK, wnd - 9, ts, &[]), Some((first, 1)), wnd - 9),
            // An aggregate is counted in whole segments.
            ("into an aggregate", seg(next, first + mss + 10, ACK, wnd, ts, &[]), Some((first + mss, 1)), wnd),
            // The data and the FIN come again.
            ("with data", seg(next, nxt, ACK, wnd, ts, b"data"), Some((nxt, 0)), wnd),
            ("with a FIN", seg(next, nxt, ACK | wire::FIN, wnd, ts, &[]), Some((nxt, 0)), wnd),
            ("at the end of the window", seg(next + window, nxt, ACK, wnd, ts, &[]), Some((nxt, 0)), wnd),
            ("beyond the window", seg(next + window + 1, nxt, ACK, wnd, ts, &[]), None, wnd),
            ("a FIN at the end of the window", seg(next + window, nxt, ACK | wire::FIN, wnd, ts, &[]), None, wnd),
            ("data from before the window", seg(next - 2, nxt, ACK, wnd, ts, b"data"), Some((nxt, 0)), wnd),
            ("before the window", seg(next - 1, nxt, ACK, wnd, ts, &[]), None, wnd),
            ("only a window", seg(next, una, ACK, wnd - 9, ts, &[]), None, wnd - 9),
            ("an old window", seg(next - 2, una, ACK, wnd - 9, ts, b"data"), None, wnd),
            ("of what was never sent", seg(next, nxt + 1, ACK, wnd, ts, &[]), None, wnd),
            ("an old one", seg(next, una - 1, ACK, wnd - 9, ts, &[]), None, wnd),
            ("PAWS", seg(next, nxt, ACK, wnd, ts - 1, &[]), None, wnd),
            ("no timestamp", build_cli_seg(next, nxt, ACK, wnd, None, &[]), None, wnd),
            ("no ACK", seg(next, nxt, PSH, wnd, ts, b"data"), None, wnd),
            ("a SYN", seg(next, nxt, ACK | wire::SYN, wnd, ts, &[]), None, wnd),
            ("a RST elsewhere", seg(next + 1, nxt, ACK | wire::RST, wnd, ts, &[]), None, wnd),
            ("a wrong checksum", spoilt, None, wnd),
            ("another connection", fix_csum(c2s_ip(), other_port), None, wnd),
        ];
        for (what, bytes, taken, window) in cases {
            let (mut fx, ..) = parked_with_two_flights();
            let before = fx.hot();
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &bytes), taken, "{what}");
            let hot = fx.hot();
            assert_eq!((hot.snd_una, hot.snd_nxt, hot.rcv_nxt), (taken.map_or(una, |t| t.0), nxt, before.rcv_nxt), "{what}");
            assert_eq!((hot.peer_wnd_wire, hot.has_flight(), fx.srv.state(fx.sid)), (window, taken.is_none_or(|t| t.1 != 0), Ok(State::Established)), "{what}");
            if taken.is_none() { assert_eq!((hot.srtt_ticks, hot.ts_recent), (before.srtt_ticks, before.ts_recent), "{what}"); }

            // The stack agrees with what is left.
            fx.srv.config.max_buffer_bytes = 1 << 30;
            let body = vec![0x5a; 4 * mss as usize];
            let (mut left, from) = (Vec::new(), hot.snd_una);
            if from == una { left.push(flight(una, first, fx.t - 300, &body[..64], 0)); }
            let start = if from == una { first } else { from };
            if start != nxt { left.push(flight(start, nxt, fx.t - 300, &body[..nxt.wrapping_sub(start) as usize], mss as u16)); }
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &left) == Done, "{what}");
            let info = fx.srv.transport_info(fx.sid).unwrap();
            assert_eq!((info.unacked as usize, info.ledger_valid), (left.iter().map(|f| f.wire_seg_count()).sum(), true), "{what}");
        }

        // While the own window is closed, only what comes at its start.
        for (seq, taken) in [(next, Some((nxt, 0))), (next + 1, None)] {
            let (mut fx, ..) = parked_with_two_flights();
            let hot = &mut fx.srv.hot_fast_path[fx.slot as usize];
            (hot.rcv_wnd_wire, hot.rcv_wnd_deficit) = (0, 0);
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &seg(seq, nxt, ACK, wnd, ts, &[])), taken);
        }

        let (mut fx, ..) = parked_with_two_flights();
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &seg(next, nxt, ACK | wire::RST, wnd, ts, &[])), Some((una, 0)));
        assert_eq!((fx.srv.state(fx.sid), fx.conn().close_reason()), (Ok(State::Closed), Some(crate::CloseReason::Reset)));
        assert!(!fx.srv.fast_path_slot_sync_pending(fx.slot) && !fx.hot().has_flight());
    }

    /// A shortage took the window back, and it opened again for less. A peer that had filled the old one sends
    /// its ACKs from there. While the hand-over finds no memory they count as far as they do in the stack.
    #[test]
    fn a_parked_connection_honors_the_window_from_before_a_shortage() {
        let edge = |fx: &Fx| fx.c_seq.wrapping_add(fx.srv.fast_path_remaining_window(fx.slot as usize, &fx.hot()));
        // A segment for the stack, and what its ACK says.
        let answer = |fx: &mut Fx, seq: u32, body: &[u8]| {
            let ts = fx.ts_opt();
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(seq, fx.c_ack, ACK | PSH, fx.peer_wnd, ts, body)).unwrap();
            fx.t += 50_000;
            fx.srv.on_timeout(fx.t, 16).unwrap();
            let sent = drain_tx(&mut fx.srv, fx.t);
            let h = wire::parse_unchecked(sent.last().unwrap().0, &sent.last().unwrap().1).unwrap().header;
            (h.acknowledgment, u32::from(h.window) << ((fx.hot().hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF))
        };
        // The window is taken back and opens again. Then the fast path receives `octets` and 4 GiB `wraps`
        // times, and sends 64. The hand-over is refused, or goes through. With today's right edge and the
        // highest one offered before.
        let shrunk = |octets: usize, wraps: u64, parked: bool| {
            let mut cfg = cubic_cfg(true, true, 65_536);
            cfg.connection.receive_capacity_max = 1 << 20;
            let mut fx = Fx::new(fp_cfg(true, false), cfg);
            fx.arm(1, 1480);
            fx.t += 10_000;
            fx.grow_cwnd_to(40_000);
            let (start, before) = (fx.c_seq, edge(&fx));
            assert!(fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).is_some());
            // Others leave room for one segment, not for two.
            fx.srv.set_embedding_charge(fx.srv.buffer_room() - 1_500);
            let (next, window) = answer(&mut fx, start, &[1; 1_000]);
            assert_eq!(next, start.wrapping_add(1_000));
            assert_eq!(answer(&mut fx, next, &[2; 1_000]), (next, 0));
            fx.srv.set_embedding_charge(0);
            assert_eq!(fx.srv.read(fx.sid, &mut [0; 2_000]), Ok(1_000));
            let _ = drain_tx(&mut fx.srv, fx.t);
            assert_eq!((fx.hot().fast_ok(), fx.hot().rcv_nxt), (true, next));
            // The field of the window is rounded down, so the offer before may have gone a little further.
            let last = next.wrapping_add(window);
            let highest = if Seq(last).after(Seq(before)) { last } else { before };

            fx.c_seq = next;
            if octets != 0 { assert!(matches!(fx.rx_data(&vec![3; octets]), FastPathPipeRxOutcome::FastData { .. })); }
            fx.srv.fast_path_cold_meta[fx.slot as usize].rx_wrap_hi += wraps << 32;
            let (una, nxt, _) = fx.tx(64);
            let today = edge(&fx);
            assert!(highest.wrapping_sub(today) > 1 && highest.wrapping_sub(today) < 1 << 30, "it didn't shrink");
            if parked { fx.srv.config.max_buffer_bytes = fx.srv.buffer_bytes(); }
            let outcome = fx.srv.fast_path_inject_flights(fx.slot, &[flight(una, nxt, fx.t, &[0x5a; 64], 0)]);
            assert_eq!(outcome, if parked { NoMemory } else { Done });
            (fx, nxt, today, highest)
        };
        for (octets, wraps) in [(0, 0), (700, 0), (700, 1)] {
            // After 4 GiB nothing is left of the old offer.
            let old = wraps == 0;
            for (past_today, by, taken) in [(true, 0, true), (true, 1, old), (false, 0, old), (false, 1, false)] {
                for parked in [true, false] {
                    let (mut fx, nxt, today, highest) = shrunk(octets, wraps, parked);
                    let seq = if past_today { today } else { highest }.wrapping_add(by);
                    let ts = fx.ts_opt();
                    let ack = build_cli_seg(seq, nxt, ACK, fx.peer_wnd, ts, &[]);
                    let acked = if parked {
                        fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack) == Some((nxt, 0))
                    } else {
                        fx.srv.input(fx.t, c2s_ip(), &ack).unwrap();
                        fx.srv.transport_info(fx.sid).unwrap().unacked == 0
                    };
                    let which = if past_today { "today's" } else { "the highest" };
                    assert_eq!(acked, taken, "{by} beyond {which} edge, {octets} octets and {wraps} wraps later, parked: {parked}");
                }
            }
        }
    }

    /// What an ACK for a parked connection renews: the timestamp to echo, and the whole of the window.
    #[test]
    fn a_parked_connection_echoes_the_last_timestamp_and_takes_the_whole_window() {
        let (mut fx, una, _) = parked_with_two_flights();
        let (idx, ts) = (fx.slot as usize, fx.hot().ts_recent + 5);
        fx.srv.fast_path_cold_meta[idx].snd_wnd_unscaled_rem = 3;
        fx.srv.hot_fast_path[idx].tx_slot |= PIPE_SLOT_WND_REM;
        let ack = build_cli_seg(fx.c_seq, una + 64, ACK, 700, Some((ts, 0)), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((una + 64, 1)));
        let hot = fx.hot();
        assert_eq!((hot.ts_recent, hot.tx_slot & PIPE_SLOT_WND_REM, fx.meta().snd_wnd_unscaled_rem), (ts, 0, 0));
        assert_eq!(fast_snd_wnd(&hot, fx.meta()), 700 << ((hot.hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF));
    }

    /// Octets that were never sent go to the stack if it has room. If not, the connection stays with them
    /// while it can send, and waits parked while it can't.
    #[test]
    fn a_connection_stays_with_what_the_stack_has_no_room_for() {
        use FastPathUnsent::{Leaves, Stays, Waits};
        const UNSENT: usize = 100_000;
        let acked = |wnd: Option<u16>| {
            let (mut fx, _, nxt) = parked_with_two_flights();
            assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Leaves, "in flight");
            let ack = build_cli_seg(fx.c_seq, nxt, ACK, wnd.unwrap_or(fx.peer_wnd), Some((fx.hot().ts_recent, 0)), &[]);
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((nxt, 0)));
            fx
        };
        let on = |fx: &Fx| (fx.hot().fast_ok(), fx.srv.fast_path_slot_sync_pending(fx.slot), fx.srv.fast_path_stays_with_unsent(fx.slot));
        let back = || {
            let mut fx = acked(None);
            assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Stays);
            assert_eq!(on(&fx), (true, false, true));
            fx
        };

        let mut fx = acked(None);
        fx.srv.config.max_buffer_bytes = 1 << 30;
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Leaves, "room");

        let mut fx = acked(Some(0));
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Waits, "no window");
        assert_eq!(on(&fx), (false, true, false));

        // Memory pressure leaves it there, even after it has sent something.
        let mut fx = back();
        fx.srv.config.max_buffer_bytes = 1 << 30;
        fx.srv.set_embedding_charge(1 << 30);
        assert_eq!((fx.srv.memory_pressure(), on(&fx)), (true, (true, false, true)));
        fx.tx(64);
        fx.srv.set_embedding_charge((1 << 30) + 1);
        assert_eq!((on(&fx), fx.meta().unsent_without_room), ((true, false, true), true));

        let mut fx = back();
        fx.tx(64);
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Stays, "only the retry asks");
        fx.srv.fast_path_note_next_exit_reason(fx.slot, FastPathExitReason::RxFallback);
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Leaves, "a segment for the stack");

        let mut fx = back();
        fx.srv.fast_path_note_next_exit_reason(fx.slot, FastPathExitReason::TxFallback);
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Waits, "can't send here");
        assert_eq!(on(&fx), (false, true, false));

        // After a long pause it starts with the restart window.
        let mut fx = acked(None);
        let cwnd = fx.meta().cwnd;
        fx.t += 10_000_000;
        fx.srv.advance_clock(fx.t).unwrap();
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Stays, "a pause");
        assert!(fx.meta().cwnd < cwnd);

        // A new way out may take less.
        let mut fx = acked(None);
        let (idx, hot) = (fx.slot as usize, fx.hot());
        fx.srv.hot_fast_path[idx].neigh_id = FAST_PATH_NONE_U16;
        fx.srv.fast_path_cold_meta[idx].path_mtu_payload -= 100;
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, UNSENT), Stays, "a new way out");
        assert_eq!((fx.hot().neigh_id, fx.hot().mss), (hot.neigh_id, hot.mss - 100));
    }

    /// After a pause the restart moves the time of the last send. The time of the last ACK is packed relative to that,
    /// and must not move along: a hand-over would put the clock of the connection ahead, and refuse the next write.
    #[test]
    fn a_restart_with_unsent_octets_leaves_the_clock_alone() {
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { .. }));
        fx.tx_ack_round(64, 300);
        fx.t += 10_000_000;
        fx.srv.advance_clock(fx.t).unwrap();
        let limit = core::mem::replace(&mut fx.srv.config.max_buffer_bytes, 0);
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, 64), FastPathUnsent::Stays);
        let (una, end, _) = fx.tx(64);
        fx.srv.config.max_buffer_bytes = limit;
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(una, end, fx.t, &[0x5a; 64], 0)]) == Done);
        assert_eq!(fx.srv.write(fx.sid, b"next"), Ok(4));
    }

    /// A peer that answers with a closed window is there, so the connection stays. Once the window opens,
    /// what was sent into it is due one RTO later. A peer that is silent for the user timeout is gone.
    #[test]
    fn a_parked_connection_lives_while_its_peer_answers() {
        use FastPathParkedTimer::{Due, Ended, Waits};
        let (mut fx, una, _) = parked_with_two_flights();
        let (limit, ts, wnd) = (fx.conn().fast_path_parked_end(Some(0), 0).unwrap(), fx.hot().ts_recent, fx.peer_wnd);
        let ack = |fx: &mut Fx, wnd| {
            let ack = build_cli_seg(fx.c_seq, una, ACK, wnd, Some((ts, 0)), &[]);
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), None);
        };
        let after = |fx: &mut Fx, ticks| {
            fx.t += ticks;
            fx.srv.advance_clock(fx.t).unwrap();
            fx.srv.fast_path_parked_timer(fx.slot, false)
        };
        ack(&mut fx, 0);
        for _ in 0..3 {
            assert_eq!(after(&mut fx, limit - 1), Due);
            fx.srv.fast_path_parked_sent(fx.slot, 64, true);
            ack(&mut fx, 0);
        }
        assert_eq!(fx.srv.loss_counters().timeouts, 0, "into a closed window it only asks");
        assert_eq!(after(&mut fx, limit - 1), Due);
        ack(&mut fx, wnd);
        let rto = fx.srv.fast_path_rto_ticks_for(&fx.hot());
        assert_eq!((after(&mut fx, rto - 1), after(&mut fx, 1)), (Waits, Due));
        // An ACK that brings nothing new doesn't put it off.
        ack(&mut fx, wnd);
        assert_eq!((after(&mut fx, limit - rto - 1), after(&mut fx, 1)), (Due, Ended));
        assert_eq!((fx.srv.state(fx.sid), fx.conn().close_reason()), (Ok(State::Closed), Some(crate::CloseReason::TimedOut)));

        // So does progress just before it was parked, if that is later than the last send.
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        let ((_, first, _), _) = (fx.tx(64), fx.tx(64));
        fx.t += 5_000;
        assert!(matches!(fx.rx_ack(first), FastPathPipeRxOutcome::FastPureAck { .. }));
        fx.srv.advance_clock(fx.t).unwrap();
        fx.srv.fast_path_park_slot_sync_pending(fx.slot as usize, FastPathExitReason::MemoryPressure);
        assert_eq!((after(&mut fx, limit - 1), after(&mut fx, 1)), (Due, Ended));

        // Progress puts off both, the end and the RTO.
        let (mut fx, una, _) = parked_with_two_flights();
        assert_eq!(after(&mut fx, limit - 1_000_000), Due);
        let ack = build_cli_seg(fx.c_seq, una + 64, ACK, wnd, Some((ts, 0)), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((una + 64, 1)));
        let rto = fx.srv.fast_path_rto_ticks_for(&fx.hot());
        assert_eq!((after(&mut fx, rto - 1), after(&mut fx, 1), after(&mut fx, limit - rto - 1), after(&mut fx, 1)), (Waits, Due, Due, Ended));

        // An acceptable segment starting below SND.WL1 (here RCV.NXT) still answers probes without moving SND.WND.
        let (mut fx, una, _) = parked_with_two_flights();
        let ack0 = build_cli_seg(fx.c_seq, una, ACK, 0, Some((ts, 0)), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack0), None);
        for _ in 0..3 {
            assert_eq!(after(&mut fx, limit - 1), Due);
            fx.srv.fast_path_parked_sent(fx.slot, 64, true);
            let old = build_cli_seg(fx.c_seq.wrapping_sub(2), una, ACK, wnd, Some((ts, 0)), b"data");
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &old), None);
            assert_eq!(fx.hot().peer_wnd_wire, 0);
        }
        assert_eq!((after(&mut fx, limit - 1), after(&mut fx, limit - 1), after(&mut fx, 1)), (Due, Due, Ended));

        // It doesn't if the window shrank below what is in flight but isn't closed.
        let (mut fx, una, _) = parked_with_two_flights();
        let small = build_cli_seg(fx.c_seq, una, ACK, 1, Some((ts, 0)), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &small), None);
        assert!((1..fx.hot().flight_bytes()).contains(&fast_snd_wnd(&fx.hot(), &fx.srv.fast_path_cold_meta[fx.slot as usize])));
        assert_eq!(after(&mut fx, limit - 1), Due);
        let old = build_cli_seg(fx.c_seq.wrapping_sub(2), una, ACK, wnd, Some((ts, 0)), b"data");
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &old), None);
        assert_eq!((after(&mut fx, limit - 1), after(&mut fx, 1)), (Due, Ended));
    }

    /// The count of what was acknowledged goes on where the sequence numbers start again.
    #[test]
    fn a_parked_connection_counts_over_a_wrap() {
        let mut fx = Fx::armed(false, true);
        let (idx, near) = (fx.slot as usize, 0xFFFF_FFF0u32);
        let (hot, meta) = (&mut fx.srv.hot_fast_path[idx], &mut fx.srv.fast_path_cold_meta[idx]);
        (hot.snd_una, hot.snd_nxt, meta.enter_snd_una) = (near, near, near);
        let (una, end, _) = fx.tx(40);
        fx.srv.fast_path_park_slot_sync_pending(idx, FastPathExitReason::MemoryPressure);
        let ack = build_cli_seg(fx.c_seq, end, ACK, fx.peer_wnd, None, &[]);
        assert_eq!((una, end, fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack)), (near, 0x18, Some((end, 0))));
        assert_eq!((fx.meta().tx_wrap_hi, fx.srv.acknowledged(fx.sid).unwrap()), (1u64 << 32, 40));
    }

    /// The same peer against a parked connection and against one that the stack has: both end at the same
    /// time and for the same reason, or not at all. What counts is what the window leaves room for, whether
    /// questions are answered, and for a timeout of the application only progress.
    #[test]
    fn a_parked_connection_ends_when_the_general_path_would() {
        const LIMIT: u64 = 5_000_000;
        let end = |parked: bool, wnd: Option<u16>, answers: u64, application: Option<u64>| {
            let (mut fx, una, nxt) = parked_with_two_flights();
            let connection = &mut fx.srv.slots[fx.slot as usize].as_mut().unwrap().connection;
            connection.set_user_timeout(LIMIT).unwrap();
            connection.set_application_timeout(application).unwrap();
            let (sent, body, mss) = (fx.t - 300, vec![0x5a; nxt.wrapping_sub(una) as usize - 64], fx.hot().mss);
            let ack = build_cli_seg(fx.c_seq, una, ACK, wnd.unwrap_or(fx.peer_wnd), Some((fx.hot().ts_recent, 0)), &[]);
            if !parked {
                fx.srv.config.max_buffer_bytes = 1 << 30;
                assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(una, una + 64, sent, &body[..64], 0), flight(una + 64, nxt, sent, &body, mss)]) == Done);
            }
            let answer = |fx: &mut Fx| {
                if parked { let _ = fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack); } else { fx.srv.input(fx.t, c2s_ip(), &ack).unwrap(); }
            };
            if wnd.is_some() { answer(&mut fx); }
            let (start, mut asked_at) = (fx.t, 0);
            while fx.t - start < 60_000_000 {
                fx.t += 1_000;
                let asked = if parked {
                    fx.srv.advance_clock(fx.t).unwrap();
                    let due = fx.srv.fast_path_parked_timer(fx.slot, true) == FastPathParkedTimer::Due;
                    if due { fx.srv.fast_path_parked_sent(fx.slot, 64, true); }
                    due
                } else {
                    fx.srv.on_timeout(fx.t, 16).unwrap();
                    !drain_tx(&mut fx.srv, fx.t).is_empty()
                };
                if let Some(reason) = fx.conn().close_reason() { return Some((fx.t - sent, asked_at, reason)); }
                if asked && fx.t - start < answers { answer(&mut fx); }
                if asked && asked_at < answers { asked_at = fx.t - sent; }
            }
            None
        };
        let gone = Some(crate::CloseReason::TimedOut);
        // The window has room for all, is closed, or has room for less than is in flight.
        for (what, wnd, answers, application, lives) in [
            ("silent", None, 0, None, false),
            ("answers that bring nothing", Some(4096), u64::MAX, None, false),
            ("closed and answered", Some(0), u64::MAX, None, true),
            ("closed and silent", Some(0), 0, None, false),
            ("closed, then silent", Some(0), 20_000_000, None, false),
            ("shrunk and answered", Some(1), u64::MAX, None, true),
            ("shrunk, then silent", Some(1), 20_000_000, None, false),
            ("the application waits for less", None, 0, Some(2_000_000), false),
            ("the application doesn't wait for a window", Some(0), u64::MAX, Some(7_000_000), false),
        ] {
            let (here, there) = (end(true, wnd, answers, application), end(false, wnd, answers, application));
            assert_eq!((here.map(|e| e.2), there.map(|e| e.2)), if lives { (None, None) } else { (gone, gone) }, "{what}");
            if let (Some(here), Some(there)) = (here, there) {
                // The questions are a little apart, so the first without an answer is, too.
                let apart = |a: u64, b: u64| a.abs_diff(b);
                assert!(apart(here.0, there.0) <= 1_000 + apart(here.1, there.1), "{what}: {here:?} {there:?}");
            }
        }
    }

    /// With nothing in flight the peer only has to answer, also if its window has room for less than a
    /// segment, and however far apart the questions are. One that has nothing to send asks for nothing.
    #[test]
    fn a_parked_connection_with_nothing_in_flight_lives_while_its_peer_answers() {
        use FastPathParkedTimer::{Due, Ended, Waits};
        for wnd in [0, 1] {
            let (mut fx, _, nxt) = parked_with_two_flights();
            let (limit, ts) = (fx.conn().fast_path_parked_end(Some(0), 0).unwrap(), fx.hot().ts_recent);
            let ack = build_cli_seg(fx.c_seq, nxt, ACK, wnd, Some((ts, 0)), &[]);
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((nxt, 0)));
            assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, 100_000), FastPathUnsent::Waits);
            let after = |fx: &mut Fx, ticks, unsent| {
                fx.t += ticks;
                fx.srv.advance_clock(fx.t).unwrap();
                fx.srv.fast_path_parked_timer(fx.slot, unsent)
            };
            assert_eq!(after(&mut fx, 2 * limit, false), Waits, "nothing to send");
            for _ in 0..4 {
                assert_eq!(after(&mut fx, 2 * limit, true), Due, "{wnd}");
                fx.srv.fast_path_parked_sent(fx.slot, 0, true);
                assert_eq!(after(&mut fx, 100, true), Waits);
                assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((nxt, 0)));
            }
            assert_eq!(fx.srv.loss_counters().timeouts, 0, "it only asks");
            // The first question without an answer counts, whether or not it could leave.
            assert_eq!((after(&mut fx, 2 * limit, true), after(&mut fx, limit - 1, true), after(&mut fx, 1, true)), (Due, Due, Ended), "{wnd}");
            assert_eq!(fx.conn().close_reason(), Some(crate::CloseReason::TimedOut));
        }
    }

    /// Each question that brings no window doubles the time to the next one, as with the probes of the stack,
    /// also if it is answered.
    #[test]
    fn a_parked_connection_asks_less_and_less_often() {
        use FastPathParkedTimer::{Due, Waits};
        let (mut fx, _, nxt) = parked_with_two_flights();
        let ack = build_cli_seg(fx.c_seq, nxt, ACK, 0, Some((fx.hot().ts_recent, 0)), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((nxt, 0)));
        assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, 100_000), FastPathUnsent::Waits);
        let rto = fx.srv.fast_path_rto_ticks_for(&fx.hot());
        for doubled in 0..5 {
            for (ticks, due) in [((rto << doubled) - 1, Waits), (1, Due)] {
                fx.t += ticks;
                fx.srv.advance_clock(fx.t).unwrap();
                assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, true), due, "after {doubled} questions");
            }
            fx.srv.fast_path_parked_sent(fx.slot, 0, true);
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((nxt, 0)));
        }
    }

    /// A partial ACK shows the next hole only if it can be the answer to the resend. However often the RTO
    /// is doubled, it stays below a minute, and a segment that the path no longer takes isn't sent.
    #[test]
    fn a_parked_connection_fills_one_hole_a_round_trip() {
        let resent = |wnd: Option<u16>| {
            let (mut fx, una, _) = parked_with_two_flights();
            fx.srv.fast_path_parked_sent(fx.slot, 64, true);
            let round_trip = fx.conn().fast_path_rack_min_rtt();
            assert_ne!(round_trip, 0);
            fx.t += round_trip - 1;
            fx.srv.advance_clock(fx.t).unwrap();
            let ack = build_cli_seg(fx.c_seq, una + 64, ACK, wnd.unwrap_or(fx.peer_wnd), Some((fx.hot().ts_recent, 0)), &[]);
            (fx, ack)
        };
        let (mut fx, ack) = resent(None);
        let _ = fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack);
        assert!(!fx.srv.fast_path_parked_hole(fx.slot), "it answers what was sent before");

        let (mut fx, ack) = resent(None);
        fx.t += 1;
        fx.srv.advance_clock(fx.t).unwrap();
        assert!(!fx.srv.fast_path_parked_hole(fx.slot), "no answer yet");
        let _ = fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack);
        assert!(fx.srv.fast_path_parked_hole(fx.slot));

        let (mut fx, ack) = resent(Some(0));
        fx.t += 1;
        fx.srv.advance_clock(fx.t).unwrap();
        let _ = fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack);
        assert!(!fx.srv.fast_path_parked_hole(fx.slot), "no window");

        let (mut fx, _) = resent(None);
        for _ in 0..40 { fx.srv.fast_path_parked_sent(fx.slot, 64, true); }
        for (ticks, due) in [(59_999_999, FastPathParkedTimer::Waits), (1, FastPathParkedTimer::Due)] {
            fx.t += ticks;
            fx.srv.advance_clock(fx.t).unwrap();
            assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), due);
        }
        let hdr = u16::from(fast_tcp_hdr_len(fx.hot().hot_flags));
        for (payload, fits) in [(hdr + 64, true), (hdr + 63, false)] {
            fx.srv.fast_path_cold_meta[fx.slot as usize].path_mtu_payload = payload;
            assert_eq!(fx.srv.fast_path_parked_header(fx.slot, 64, &mut [0u8; 32]), fits);
        }
    }

    impl Fx {
        // In these cases a window update moves nothing and an advancing ACK leaves one flight.
        fn parked_ack(&mut self, at: Instant, ack: u32, wnd: u16) {
            self.t = at;
            self.srv.advance_clock(at).unwrap();
            let progress = ack != self.hot().snd_una;
            let packet = build_cli_seg(self.c_seq, ack, ACK, wnd, self.ts_opt(), &[]);
            assert_eq!(self.srv.fast_path_parked_ack(self.slot, c2s_ip(), &packet), progress.then_some((ack, 1)));
            assert_eq!((self.hot().snd_una, self.hot().peer_wnd_wire), (ack, wnd));
        }

        fn parked_timeout(&mut self, at: Instant, len: u16) {
            self.t = at;
            self.srv.advance_clock(at).unwrap();
            assert_eq!(self.srv.fast_path_parked_timer(self.slot, false), FastPathParkedTimer::Due);
            self.srv.fast_path_parked_sent(self.slot, len, true);
        }

        fn hand_over_parked_tail(&mut self, sent: Instant) {
            let hot = self.hot();
            let body = vec![0x5a; usize::from(hot.mss)];
            let tail = flight(hot.snd_una, hot.snd_nxt, sent, &body, hot.mss);
            self.srv.config.max_buffer_bytes = 1 << 30;
            assert!(self.srv.fast_path_inject_flights(self.slot, &[tail]) == Done);
        }

        fn check_tail_timeout(&mut self, due: Instant, tail: u32, len: usize, counts: (u64, u64, u64)) {
            let probe = counts.0 != 0;
            assert_eq!(self.conn().fast_path_test_loss_deadlines(), (probe.then_some(due), Some(due)));
            self.srv.on_timeout(due - 1, 16).unwrap();
            assert!(drain_tx(&mut self.srv, due - 1).is_empty());
            self.srv.on_timeout(due, 16).unwrap();
            let pkts = drain_tx(&mut self.srv, due);
            let (retry, loss) = (first_data_pkt(&pkts), self.srv.loss_counters());
            assert_eq!((pkts.len(), retry.header.sequence), (1, tail));
            assert_eq!(retry.payload, vec![0x5a; len]);
            assert_eq!((loss.loss_probes, loss.timeouts, loss.retransmitted_segments), counts);
            self.t = due + 1;
            self.cold_ack(tail.wrapping_add(u32::from(self.hot().mss)));
            assert_eq!(self.srv.transport_info(self.sid).unwrap().unacked, 0);
        }
    }

    fn parked_first_resend(persist: bool) -> (Fx, Instant, u64) {
        let (mut fx, una, _) = parked_with_two_flights();
        let (sent, rto) = (fx.t - 300, fx.srv.fast_path_rto_ticks_for(&fx.hot()));
        if persist { fx.parked_ack(fx.t, una, 0); }
        fx.parked_timeout(sent + rto, 64);
        assert_eq!(fx.srv.loss_counters().timeouts, u64::from(!persist));
        (fx, sent, rto)
    }

    // One ambiguous ACK drains the parked flight and leaves room for exactly one segment.
    fn drained_parked_timeout(ts: bool) -> (Fx, u64) {
        let mut cfg = fp_cfg(ts, false);
        cfg.connection.tlp = false; // Let the next cold loss fire the RTO itself.
        let mut fx = Fx::new(fp_cfg(ts, false), cfg);
        fx.arm(1, 1480);
        let hot = fx.hot();
        assert_eq!(hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS != 0, ts);
        let rto = fx.srv.fast_path_rto_ticks_for(&hot);
        let (start, end, _) = fx.tx(64);
        fx.srv.set_embedding_charge(fx.srv.config.max_buffer_bytes);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(start, end, fx.t, &[0x5a; 64], 0)]) == NoMemory);
        fx.parked_timeout(fx.t + rto, 64);
        assert_eq!(fx.srv.loss_counters().timeouts, 1);
        fx.t += 100;
        fx.srv.advance_clock(fx.t).unwrap();
        fx.peer_wnd = hot.mss >> ((hot.hot_flags >> FAST_PATH_PEER_SCALE_SHIFT) & 0xF);
        let ack = build_cli_seg(fx.c_seq, end, ACK, fx.peer_wnd, fx.ts_opt(), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((end, 0)));
        assert_eq!(fast_snd_wnd(&fx.hot(), fx.meta()), u32::from(hot.mss));
        assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_RTT_SAMPLED, 0);
        assert_eq!((fx.hot().srtt_ticks, fx.hot().rttvar_ticks), (hot.srtt_ticks, hot.rttvar_ticks));
        assert_eq!(fx.meta().backoff_left(), 1);
        (fx, rto)
    }

    fn hand_over_new_flight(fx: &mut Fx) -> (u64, Option<Instant>) {
        let (start, end, _) = fx.tx(64);
        let data = flight(start, end, fx.t, &[0x5a; 64], 0);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[data]) == Done);
        (fx.conn().fast_path_rto_ticks(), fx.conn().fast_path_test_loss_deadlines().1)
    }

    #[test]
    fn a_single_flight_sample_retires_parked_backoff() {
        for (ts, sample) in [(false, false), (true, false), (false, true), (true, true)] {
            let (mut fx, rto) = drained_parked_timeout(ts);
            assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, 100_000), FastPathUnsent::Stays);
            // Without the backoff Reno could return to single-cache-line ACKs here.
            let before = fx.hot();
            if sample {
                assert!(fx.t >= fx.meta().rtt_sample_after);
                assert_eq!(before.hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
                fx.tx_ack_round(64, 40_000);
                fx.srv.advance_clock(fx.t).unwrap();
                assert_ne!(fx.hot().srtt_ticks, before.srtt_ticks);
                assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_RTT_SAMPLED, 0);
            }
            let expected = if sample { fx.srv.fast_path_rto_ticks_for(&fx.hot()) } else { 2 * rto };
            fx.srv.set_embedding_charge(0);
            assert_eq!(hand_over_new_flight(&mut fx), (expected, Some(fx.t + expected)), "ts={ts} sample={sample}");
        }
    }

    #[test]
    fn an_idle_exit_transfers_parked_backoff_once() {
        for ts in [false, true] {
            let (mut fx, rto) = drained_parked_timeout(ts);
            fx.srv.set_embedding_charge(0);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]) == Done);
            assert!(fx.conn().fast_path_zero_flight_idle() && !fx.hot().fast_ok());
            let (srtt, var, idle_rto, ..) = fx.conn().fast_path_test_rtt_state();
            let residual = (fx.meta().parked.backoff, fx.meta().parked.untimed);

            // Follow the actual timer. The second loss doubles the RTO again. Its ACK
            // gives no sample, and the next handover must leave that RTO alone.
            let (sent, len) = (fx.t, usize::from(fx.hot().mss));
            let start = fx.cold_send_seq(&vec![0x5a; len], 2048);
            let due = fx.conn().fast_path_test_loss_deadlines().1.unwrap();
            fx.check_tail_timeout(due, start, len, (0, 2, 2));
            let (after, variance, backed, ..) = fx.conn().fast_path_test_rtt_state();
            assert_eq!((after, variance, backed), (srtt, var, 2 * idle_rto));
            assert!(fx.hot().fast_ok() && !fx.hot().has_flight());
            let handoff = hand_over_new_flight(&mut fx);
            assert_eq!((idle_rto, due, residual), (2 * rto, sent + 2 * rto, (0, 0)), "ts={ts}");
            assert_eq!(handoff, (backed, Some(fx.t + backed)), "ts={ts}");
        }
    }

    fn check_parked_rto(mut fx: Fx, rto: u64) {
        let sent = fx.t;
        let (start, end, _) = fx.tx(64);
        fx.srv.set_embedding_charge(fx.srv.config.max_buffer_bytes);
        assert_eq!(fx.srv.buffer_room(), 0);
        fx.srv.fast_path_park_without_memory(fx.slot);
        assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.hot().has_flight());
        fx.srv.advance_clock(sent + rto - 1).unwrap();
        assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), FastPathParkedTimer::Waits, "rto={rto}");
        fx.parked_timeout(sent + rto, 64);

        // Only the new retry doubles the interval again on handover.
        fx.srv.set_embedding_charge(0);
        let data = flight(start, end, sent, &[0x5a; 64], 0);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[data]) == Done);
        assert_eq!(fx.conn().fast_path_rto_ticks(), 2 * rto);
        assert_eq!(fx.conn().fast_path_test_loss_deadlines(), (None, Some(fx.t + 2 * rto)));
    }

    #[test]
    fn repark_after_idle_keeps_the_transferred_backoff() {
        for (ts, cold_loss) in [(false, false), (true, false), (false, true), (true, true)] {
            let (mut fx, base) = drained_parked_timeout(ts);
            fx.srv.set_embedding_charge(0);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]) == Done);
            assert!(fx.conn().fast_path_zero_flight_idle() && !fx.hot().fast_ok());
            let rto = if cold_loss {
                let len = usize::from(fx.hot().mss);
                let start = fx.cold_send_seq(&vec![0x5a; len], 2048);
                fx.check_tail_timeout(fx.t + 2 * base, start, len, (0, 2, 2));
                4 * base
            } else {
                fx.arm(1, 1480);
                2 * base
            };
            assert!(fx.hot().fast_ok() && !fx.hot().has_flight());
            assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_RTT_SAMPLED, 0);
            assert_eq!(fx.conn().fast_path_rto_ticks(), rto);
            check_parked_rto(fx, rto);
        }
    }

    #[test]
    fn a_parked_flight_keeps_backoff_from_cold_timeouts() {
        for (ts, losses) in [(false, 1), (true, 1), (false, 2), (true, 2)] {
            let mut cfg = fp_cfg(ts, false);
            cfg.connection.tlp = false;
            let mut fx = Fx::new(fp_cfg(ts, false), cfg);
            let base = fx.conn().fast_path_rto_ticks();
            let start = fx.cold_send_seq(&[0x5a; 64], 2048);
            for n in 1..=losses {
                fx.t = fx.conn().fast_path_test_loss_deadlines().1.unwrap();
                fx.srv.on_timeout(fx.t, 16).unwrap();
                assert_eq!(first_data_pkt(&drain_tx(&mut fx.srv, fx.t)).header.sequence, start);
                assert_eq!(fx.srv.loss_counters().timeouts, n);
            }
            fx.t += 100;
            fx.cold_ack(start.wrapping_add(64));
            assert_eq!(fx.conn().fast_path_rto_ticks(), base << losses);
            fx.arm(1, 1480);
            check_parked_rto(fx, base << losses);
        }
    }

    #[test]
    fn a_fresh_single_flight_sample_replaces_the_cold_rto_on_repark() {
        for ts in [false, true] {
            let (mut fx, base) = drained_parked_timeout(ts);
            fx.srv.set_embedding_charge(0);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]) == Done);
            fx.arm(1, 1480);
            fx.tx_ack_round(64, 40_000);
            fx.srv.advance_clock(fx.t).unwrap();
            assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_RTT_SAMPLED, 0);
            assert_eq!(fx.conn().fast_path_rto_ticks(), 2 * base);
            let sampled = fx.srv.fast_path_rto_ticks_for(&fx.hot());
            assert_ne!(sampled, 2 * base);
            check_parked_rto(fx, sampled);
        }
    }

    #[test]
    fn an_ambiguous_ack_after_idle_exit_needs_a_negotiated_timestamp_to_clear_backoff() {
        for ts in [true, false] {
            let mut fx = Fx::armed(ts, false);
            let base = fx.srv.fast_path_rto_ticks_for(&fx.hot());
            let (start, end, _) = fx.tx(64);
            fx.srv.set_embedding_charge(fx.srv.config.max_buffer_bytes);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(start, end, fx.t, &[0x5a; 64], 0)]) == NoMemory);
            fx.parked_timeout(fx.t + base, 64);
            let ack = build_cli_seg(fx.c_seq, end, ACK, fx.peer_wnd, fx.ts_opt(), &[]);
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((end, 0)));
            fx.srv.set_embedding_charge(0);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]) == Done);
            assert!(fx.conn().fast_path_zero_flight_idle() && !fx.hot().fast_ok());

            // Send on the retry tick. Local timing is barred, but the millisecond TS clock
            // gives the send and the first eligible instant the same nonzero value.
            let (srtt, var, backed, floor, _, pending) = fx.conn().fast_path_test_rtt_state();
            assert_eq!((backed, floor), (2 * base, fx.t + 1));
            let echo = fx.conn().timestamp_value(fx.t);
            assert_ne!(echo, 0);
            assert_eq!(echo, fx.conn().timestamp_value(floor));
            assert_eq!(fx.srv.write(fx.sid, &[0x5a; 64]).unwrap(), 64);
            let packets = drain_tx(&mut fx.srv, fx.t);
            let data = first_data_pkt(&packets);
            assert_eq!((data.header.sequence, data.payload.len()), (end, 64));
            assert_eq!(data.options.timestamps.map(|t| t.0), ts.then_some(echo));

            fx.t += 10_000;
            let ack = build_cli_seg(fx.c_seq, end.wrapping_add(64), ACK, fx.peer_wnd, Some((fx.c_ts, echo)), &[]);
            fx.srv.input(fx.t, c2s_ip(), &ack).unwrap();
            assert_eq!(fx.srv.transport_info(fx.sid).unwrap().unacked, 0);
            let (after, variance, rto, next, _, still_pending) = fx.conn().fast_path_test_rtt_state();
            if ts {
                assert_ne!(after, srtt);
                assert!(rto < backed);
                assert_eq!(next, fx.t);
            } else {
                assert_eq!((after, variance, rto, next), (srtt, var, backed, floor));
            }
            assert_eq!((pending, still_pending), (ts, false));
        }
    }

    #[test]
    fn an_unsampled_parked_flight_keeps_the_exact_graduation_rto() {
        for ticks_per_us in [1, 1_000] {
            for rto_min_us in [1_000_016, 1_000_007] {
                let mut cfg = fp_cfg(false, false);
                cfg.syn_cookies = crate::SynCookies::Always;
                cfg.connection.timebase.units_per_second = 1_000_000 * ticks_per_us;
                cfg.connection.rto_min_us = rto_min_us;
                let mut fx = Fx::new(cfg.clone(), cfg);
                fx.arm(1, 1480);
                assert_eq!(fx.hot().hot_flags & (FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED), 0);
                // The initial RTO is one second. rto_min_us only applies after sampling.
                assert_eq!(fx.conn().fast_path_rto_ticks(), 1_000_000 * ticks_per_us);

                let sent_us = 2_000u32;
                fx.t = u64::from(sent_us) * ticks_per_us;
                fx.srv.advance_clock(fx.t).unwrap();
                let tx = fx.srv.fast_path_tx_reply_pipelined(fx.slot, sent_us, sent_us / 1_000, 64, 0, 0, &mut [0; 32]);
                let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } = tx else { panic!("{tx:?}") };
                fx.srv.set_embedding_charge(fx.srv.config.max_buffer_bytes);
                let flights = [flight(seq_start, seq_end, fx.t, &[0x5a; 64], 0)];
                assert_eq!(fx.srv.fast_path_inject_flights(fx.slot, &flights), NoMemory);

                let retry = fx.t + 1_000_000 * ticks_per_us;
                fx.srv.advance_clock(retry - 1).unwrap();
                assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), FastPathParkedTimer::Waits);
                fx.parked_timeout(retry, 64);
                assert_eq!(fx.srv.loss_counters().timeouts, 1);

                // Inspect the next expiry without sending another retry. Hand over the original flight.
                let due = retry + 2_000_000 * ticks_per_us;
                fx.srv.advance_clock(due - 1).unwrap();
                assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), FastPathParkedTimer::Waits);
                fx.srv.advance_clock(due).unwrap();
                assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), FastPathParkedTimer::Due);
                fx.srv.set_embedding_charge(0);
                assert_eq!(fx.srv.fast_path_inject_flights(fx.slot, &flights), Done);
                assert_eq!(fx.srv.loss_counters().timeouts, 1);
                assert_eq!(fx.conn().fast_path_rto_ticks(), 2_000_000 * ticks_per_us);
            }
        }
    }

    #[test]
    fn an_unsampled_fast_flight_times_out_one_second_after_its_first_send() {
        for us in [1, 1_000] {
            // The tail's PTO ends before rto_min_us after the head, then after it.
            for gap_us in [16, 60_000] {
                let mut cfg = fp_cfg(false, false);
                cfg.syn_cookies = crate::SynCookies::Always;
                cfg.connection.timebase.units_per_second = 1_000_000 * us;
                cfg.connection.rto_min_us = 1_048_560;
                let mut fx = Fx::new(cfg.clone(), cfg);
                fx.arm(1, 1480);
                assert_eq!(fx.hot().hot_flags & (FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED), 0);

                let first_tx = 2_000 * us;
                let flights = [first_tx, first_tx + gap_us * us].map(|at| {
                    fx.srv.advance_clock(at).unwrap();
                    let now_us = (at / us) as u32;
                    let tx = fx.srv.fast_path_tx_reply_pipelined(fx.slot, now_us, now_us / 1_000, 64, 0, 0, &mut [0; 32]);
                    let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } = tx else { panic!("{tx:?}") };
                    flight(seq_start, seq_end, at, &[0x5a; 64], 0)
                });

                // The initial RTO is one second, and a later send does not restart it.
                let due = first_tx + 1_000_000 * us;
                fx.srv.advance_clock(due - 1).unwrap();
                assert_eq!(fx.srv.fast_path_due_pto(due - 1), None, "us={us} gap_us={gap_us}");
                fx.srv.advance_clock(due).unwrap();
                assert_eq!(fx.srv.fast_path_due_pto(due), Some(fx.slot), "us={us} gap_us={gap_us}");
                assert_eq!(fx.srv.fast_path_inject_flights(fx.slot, &flights), Done);
                assert!(fx.srv.fast_path_promote_timeout(fx.slot, due));
                fx.srv.on_timeout(due, 16).unwrap();
                assert_eq!(first_data_pkt(&drain_tx(&mut fx.srv, due)).header.sequence, flights[0].seq_start);
                assert_eq!(fx.srv.loss_counters().timeouts, 1);
            }
        }
    }

    #[test]
    fn an_unsampled_grown_window_restarts_after_one_idle_second() {
        for us in [1, 1_000] {
            let mut cfg = fp_cfg(false, false);
            cfg.syn_cookies = crate::SynCookies::Always;
            cfg.connection.timebase.units_per_second = 1_000_000 * us;
            cfg.connection.rto_min_us = 1_048_560;
            let mut fx = Fx::new(cfg.clone(), cfg);
            let mss = 1_460u16;
            let body = vec![0x5a; 6 * usize::from(mss)];

            // A host suspend voids the RTT sample of the first flight, so its ACKs only grow the window.
            let last_tx = 2_000 * us;
            fx.t = last_tx;
            fx.srv.advance_clock(fx.t).unwrap();
            let start = fx.cold_send_seq(&body[..3 * usize::from(mss)], 2048);
            fx.t += 1_000 * us;
            fx.srv.resume(fx.t, 500 * us).unwrap();
            for n in 1..=3 { fx.cold_ack_wnd(start.wrapping_add(n * u32::from(mss)), u16::MAX); }
            let info = fx.conn().transport_info();
            assert_eq!((info.cwnd, info.unacked), (6 * u32::from(mss), 0));
            fx.arm(1, 1480);
            assert_eq!(fx.hot().hot_flags & (FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED), 0);

            let due = last_tx + 1_000_000 * us;
            for (at, fallback) in [(due - 1, None), (due, Some(FastPathTxFallbackReason::IdleRestart))] {
                fx.srv.advance_clock(at).unwrap();
                let now_us = (at / us) as u32;
                let tx = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, now_us, now_us / 1_000, mss, 0, 0, &mut [0; 32]);
                assert_eq!(tx.err(), fallback, "us={us} at={at}");
            }

            // The stack then sends the initial window of three segments, not the six that the ACKs had allowed.
            assert!(fx.srv.fast_path_sync_to_cold_slot(fx.sid.index()).is_some());
            assert_eq!(fx.srv.write(fx.sid, &body).unwrap(), body.len());
            let packets = drain_tx(&mut fx.srv, due);
            let sent: usize = packets.iter().map(|(ip, b)| wire::parse_unchecked(*ip, b).unwrap().payload.len()).sum();
            assert_eq!(sent, 3 * usize::from(mss));
        }
    }

    fn ack_parked_head(m: &mut Many, closed: bool) {
        let slot = m.slot(0);
        let peer = &mut m.peers[0];
        let end = peer.flights.pop_front().unwrap().1;
        peer.ts = peer.ts.wrapping_add(1);
        let ack = build_cli_seg(peer.seq, end, ACK, if closed { 0 } else { peer.wnd }, Some((peer.ts, 0)), &[]);
        assert_eq!(m.srv.fast_path_parked_ack(slot, c2s_ip(), &ack), Some((end, peer.flights.len() as u16)));
    }

    // Drain a retry, resume for new writes, then time the first new flight while parked again.
    fn fresh_parked_sample(us: u64, tail: bool, closed: bool) -> (Many, u64) {
        let mut m = Many::with(1, |c| (c.timebase.units_per_second, c.rto_min_us) = (1_000_000 * us, 1_000_000));
        let slot = m.slot(0);
        let idx = slot as usize;
        m.at(m.now);
        let base = m.srv.slots[idx].as_ref().unwrap().connection.fast_path_rto_ticks();
        assert!(m.send(0));
        m.srv.set_embedding_charge(m.srv.config.max_buffer_bytes);
        m.srv.fast_path_park_without_memory(slot);
        m.at(m.now + base);
        assert_eq!(m.srv.fast_path_parked_timer(slot, false), FastPathParkedTimer::Due);
        m.srv.fast_path_parked_sent(slot, 64, true);
        m.at(m.now + 100 * us);
        ack_parked_head(&mut m, false);
        assert_eq!((m.srv.loss_counters().timeouts, m.srv.fast_path_cold_meta[idx].backoff_left()), (1, 1));
        assert_eq!(m.srv.fast_path_stay_with_unsent(slot, 100_000), FastPathUnsent::Stays);
        assert!(m.send(0));
        if tail { assert!(m.send(0)); }
        m.srv.fast_path_park_without_memory(slot);
        // Leave time for the tail to exceed the nanosecond RTT limit before its new deadline.
        m.at(m.now + 950_000 * us);
        ack_parked_head(&mut m, closed);
        let hot = &m.srv.hot_fast_path[idx];
        assert_ne!(hot.hot_flags & FAST_PATH_FLAG_RTT_SAMPLED, 0);
        assert_eq!(m.srv.fast_path_cold_meta[idx].backoff_left(), 0);
        let rto = m.srv.fast_path_rto_ticks_for(hot);
        assert_ne!(rto, base);
        (m, rto)
    }

    #[test]
    fn a_parked_sample_restarts_the_head_and_empty_persist_at_one_rto() {
        use FastPathParkedTimer::{Due, Waits};
        for us in [1, 1_000] {
            for (tail, closed) in [(true, false), (true, true), (false, true)] {
                let (mut m, rto) = fresh_parked_sample(us, tail, closed);
                let slot = m.slot(0);
                if !tail { assert_eq!(m.srv.fast_path_stay_with_unsent(slot, 100_000), FastPathUnsent::Waits); }
                m.at(m.now + rto - 1);
                assert_eq!(m.srv.fast_path_parked_timer(slot, !tail), Waits);
                m.at(m.now + 1);
                assert_eq!(m.srv.fast_path_parked_timer(slot, !tail), Due, "us={us} tail={tail} closed={closed}");
            }
        }
    }

    fn check_parked_idle_rto(mut m: Many, timeouts: u64, expected: u64) {
        ack_parked_head(&mut m, false);
        assert!(m.peers[0].flights.is_empty());
        m.srv.set_embedding_charge(0);
        m.hand_over(0);
        let conn = &m.srv.slots[m.slot(0) as usize].as_ref().unwrap().connection;
        assert!(conn.fast_path_zero_flight_idle() && !m.is_fast(0));
        assert_eq!((m.srv.loss_counters().timeouts, conn.fast_path_rto_ticks()), (timeouts, expected));
    }

    fn check_parked_send_after_sample(probe: bool) {
        let (mut m, rto) = fresh_parked_sample(1, true, probe);
        let slot = m.slot(0);
        // Service late so even a timer still doubled by the old loss reaches the send.
        m.at(m.now + 2 * rto);
        assert_eq!(m.srv.fast_path_parked_timer(slot, false), FastPathParkedTimer::Due);
        m.srv.fast_path_parked_sent(slot, 64, true);
        assert_eq!(m.srv.loss_counters().retransmitted_segments, 2);
        m.at(m.now + 100);
        check_parked_idle_rto(m, if probe { 1 } else { 2 }, if probe { rto } else { 2 * rto });
    }

    #[test]
    fn the_first_parked_timeout_after_a_sample_doubles_once() { check_parked_send_after_sample(false); }

    #[test]
    fn a_parked_probe_cannot_restore_backoff_after_a_sample() { check_parked_send_after_sample(true); }

    #[test]
    fn an_out_of_range_parked_ack_cannot_restore_backoff_after_a_sample() {
        let (mut m, rto) = fresh_parked_sample(1_000, true, false);
        let late = m.peers[0].flights[0].2 + (u64::from(MAX_FAST_NS_RTT_US) + 1) * m.us;
        assert!(late < m.now + rto);
        m.at(late);
        check_parked_idle_rto(m, 1, rto);
    }

    #[test]
    fn a_parked_early_ack_keeps_only_the_backed_off_head_rto() {
        let (mut fx, sent, rto) = parked_first_resend(false);
        let tail = fx.hot().snd_nxt - u32::from(fx.hot().mss);
        // Too early to answer the retry. Karn leaves the RTO doubled, with no hole to fill.
        fx.parked_ack(fx.t + fx.conn().fast_path_rack_min_rtt() - 1, tail, fx.peer_wnd);
        assert!(!fx.srv.fast_path_parked_hole(fx.slot));
        fx.hand_over_parked_tail(sent);
        assert_eq!(fx.conn().fast_path_test_rtt_state().2, 2 * rto);
        fx.check_tail_timeout(fx.t + 2 * rto, tail, usize::from(fx.hot().mss), (0, 2, 2));
    }

    #[test]
    fn a_parked_reopen_with_progress_keeps_the_probe_only_on_a_clean_handoff() {
        for (persist, pure) in [(false, false), (true, false), (false, true)] {
            let (mut fx, una, nxt) = parked_with_two_flights();
            let (sent, mss) = (fx.t - 300, fx.hot().mss);
            fx.parked_ack(fx.t, una, 0);
            if persist { fx.parked_timeout(sent + fx.srv.fast_path_rto_ticks_for(&fx.hot()), 64); }
            if pure {
                fx.parked_ack(fx.t + 1, una, fx.peer_wnd);
                fx.parked_ack(fx.t + 1, una, 0);
            }
            // This ACK opens the window and leaves one segment. It cannot undo an earlier
            // pure reopen or a parked send, even though it covers the probe completely.
            let tail = nxt - u32::from(mss);
            fx.parked_ack(fx.t + 100, tail, fx.peer_wnd);
            let rto = fx.srv.fast_path_rto_ticks_for(&fx.hot());
            assert!(fx.srv.config.connection.peer_max_ack_delay_us > rto);
            fx.hand_over_parked_tail(sent);
            let clean = !persist && !pure;
            fx.check_tail_timeout(fx.t + rto, tail, usize::from(mss), (u64::from(clean), u64::from(!clean), 1 + u64::from(persist)));
        }
    }

    #[test]
    fn a_parked_hole_repair_does_not_arm_another_tail_probe() {
        let (mut fx, sent, rto) = parked_first_resend(false);
        let mss = fx.hot().mss;
        let tail = fx.hot().snd_nxt - u32::from(mss);
        fx.parked_ack(fx.t + fx.conn().fast_path_rack_min_rtt(), tail, fx.peer_wnd);
        assert!(fx.srv.fast_path_parked_hole(fx.slot));
        fx.srv.fast_path_parked_sent(fx.slot, mss, false);
        fx.hand_over_parked_tail(sent);
        fx.check_tail_timeout(fx.t + 2 * rto, tail, usize::from(mss), (0, 2, 3));
    }

    #[test]
    fn a_parked_persist_probe_alone_cannot_reveal_a_hole() {
        for (ordinary, persist) in [(false, true), (true, false), (true, true)] {
            let (mut fx, _, rto) = parked_first_resend(!ordinary);
            let una = fx.hot().snd_una;
            if ordinary && persist {
                fx.parked_ack(fx.t, una, 0);
                fx.parked_timeout(fx.t + 2 * rto, 64);
            }
            fx.parked_ack(fx.t + 1, una, 1);
            fx.parked_ack(fx.t + fx.conn().fast_path_rack_min_rtt(), una + 64, 1);
            assert_eq!(fx.srv.fast_path_parked_hole(fx.slot), ordinary, "ordinary {ordinary}, persist {persist}");
        }
    }

    #[test]
    fn a_parked_persist_probe_preserves_an_outstanding_ordinary_retry_at_handoff() {
        for retried in [false, true] {
            let (mut fx, _, nxt) = parked_with_two_flights();
            let (sent, mss) = (fx.t - 300, fx.hot().mss);
            let tail = nxt - u32::from(mss);
            fx.parked_ack(fx.t, tail, fx.peer_wnd);
            let mut rto = fx.srv.fast_path_rto_ticks_for(&fx.hot());
            if retried {
                fx.parked_timeout(fx.t + rto, mss);
                rto *= 2;
            }
            fx.parked_ack(fx.t, tail, 0);
            fx.parked_timeout(fx.t + rto, mss);
            let due = fx.t + rto;
            fx.parked_ack(fx.t + 1, tail, 1);
            fx.hand_over_parked_tail(sent);
            // One scale unit leaves more than a unit outside the window. Only a first retry can cross it.
            let room = fx.conn().fast_path_test_snd_wnd() as usize;
            assert!(room > 1 && 2 * room <= usize::from(mss));
            let expected = if retried { room } else { usize::from(mss) };
            let retries = u64::from(retried);
            fx.check_tail_timeout(due, tail, expected, (0, retries + 1, retries + 2));
        }
    }

    #[test]
    fn a_late_parked_reopen_makes_the_head_due_before_the_next_persist_probe() {
        use FastPathParkedTimer::{Due, Waits};
        for reopen in [false, true] {
            let (mut fx, _, rto) = parked_first_resend(true);
            let (open, next_probe) = (fx.t + rto + rto / 2, fx.t + 2 * rto);
            // The first probe doubled the persist interval. Its ordinary head RTO has
            // already elapsed, but no second probe has been selected or sent.
            fx.srv.advance_clock(open).unwrap();
            assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), Waits);
            if reopen {
                fx.parked_ack(open, fx.hot().snd_una, fx.peer_wnd);
            } else {
                fx.srv.advance_clock(next_probe - 1).unwrap();
                assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), Waits);
                fx.srv.advance_clock(next_probe).unwrap();
            }
            assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), Due);
            fx.srv.fast_path_parked_sent(fx.slot, 64, true);
            let loss = fx.srv.loss_counters();
            assert_eq!((loss.loss_probes, loss.timeouts, loss.retransmitted_segments), (0, u64::from(reopen), 2));
        }
    }

    #[test]
    fn an_advancing_parked_ack_restarts_persist_at_one_rto() {
        let (mut fx, _, rto) = parked_first_resend(true);
        fx.parked_ack(fx.t + fx.conn().fast_path_rack_min_rtt(), fx.hot().snd_una + 64, 0);
        for (delay, expected) in [(rto - 1, FastPathParkedTimer::Waits), (rto, FastPathParkedTimer::Due)] {
            fx.srv.advance_clock(fx.t + delay).unwrap();
            assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), expected);
        }
    }

    /// After a resend an ACK may be for either copy, so it times nothing, and the RTO that was doubled goes
    /// along to the stack.
    #[test]
    fn a_parked_resend_is_not_timed_and_its_backoff_stays() {
        let (mut fx, una, nxt) = parked_with_two_flights();
        let (srtt, rto, mss) = (fx.hot().srtt_ticks, fx.srv.fast_path_rto_ticks_for(&fx.hot()), fx.hot().mss);
        let sent = fx.t - 300;
        for (at, due) in [(sent + rto - 1, FastPathParkedTimer::Waits), (sent + rto, FastPathParkedTimer::Due)] {
            fx.srv.advance_clock(at).unwrap();
            assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), due);
        }
        let again = sent + rto;
        let mut hdr = [0u8; 32];
        assert!(fx.srv.fast_path_parked_header(fx.slot, 64, &mut hdr) && be_u32(&hdr, 4) == una);
        // It offers what is left of the window, not what was offered last.
        let shift = (fx.hot().hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        fx.srv.hot_fast_path[fx.slot as usize].rcv_wnd_deficit = 3 << shift;
        assert!(fx.srv.fast_path_parked_header(fx.slot, 64, &mut hdr));
        assert_eq!(u16::from_be_bytes([hdr[14], hdr[15]]), fx.hot().rcv_wnd_wire - 3);
        fx.srv.hot_fast_path[fx.slot as usize].rcv_wnd_deficit = 0;
        fx.srv.fast_path_parked_sent(fx.slot, 64, true);
        let loss = fx.srv.loss_counters();
        assert_eq!((fx.meta().cwnd, loss.timeouts, loss.retransmitted_segments, fx.hot().last_tx_us), (u32::from(mss), 1, 1, again as u32));
        for (at, due) in [(again + 2 * rto - 1, FastPathParkedTimer::Waits), (again + 2 * rto, FastPathParkedTimer::Due)] {
            fx.srv.advance_clock(at).unwrap();
            assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), due);
        }
        let ts = fx.hot().ts_recent;
        let ack = build_cli_seg(fx.c_seq, una + 64, ACK, fx.peer_wnd, Some((ts, 0)), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((una + 64, 1)));
        assert_eq!(fx.hot().srtt_ticks, srtt);
        assert!(fx.srv.fast_path_parked_hole(fx.slot), "the ACK shows the next hole");
        fx.srv.config.max_buffer_bytes = 1 << 30;
        let body = vec![0x5a; 4 * usize::from(mss)];
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(una + 64, nxt, sent, &body, mss)]) == Done);
        assert_eq!(fx.conn().fast_path_test_rtt_state().2, 2 * rto);

        // Nor does an ACK time anything that takes longer than the fast path can tell.
        let (mut fx, _, nxt) = parked_with_two_flights();
        fx.t += u64::from(MAX_FAST_RTT_US) + 1;
        fx.srv.advance_clock(fx.t).unwrap();
        let ack = build_cli_seg(fx.c_seq, nxt, ACK, fx.peer_wnd, Some((ts, 0)), &[]);
        assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &ack), Some((nxt, 0)));
        assert_eq!(fx.hot().srtt_ticks, srtt);

        // It also outlasts a return to the fast path, until something is timed that was sent once. What it
        // asked in between doesn't count.
        for (timed, direct) in [(false, false), (false, true), (true, false), (true, true)] {
            let (mut fx, _, nxt) = parked_with_two_flights();
            fx.srv.advance_clock(again).unwrap();
            fx.t = again;
            for _ in 0..2 { fx.srv.fast_path_parked_sent(fx.slot, 64, true); }
            let ack = |fx: &mut Fx, ack| {
                fx.t += 40_000;
                fx.srv.advance_clock(fx.t).unwrap();
                build_cli_seg(fx.c_seq, ack, ACK, fx.peer_wnd, Some((ts, 0)), &[])
            };
            let all = ack(&mut fx, nxt);
            assert_eq!(fx.srv.fast_path_parked_ack(fx.slot, c2s_ip(), &all), Some((nxt, 0)));
            for _ in 0..3 { fx.srv.fast_path_parked_sent(fx.slot, 0, true); }
            assert_eq!(fx.srv.fast_path_stay_with_unsent(fx.slot, 100_000), FastPathUnsent::Stays);
            assert_eq!(fx.hot().srtt_ticks, srtt);
            if timed {
                let (_, end, _) = fx.tx(64);
                let _ = ack(&mut fx, end);
                assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { .. }));
                assert_ne!(fx.hot().srtt_ticks, srtt);
            }
            let (from, to, _) = fx.tx(64);
            let (sent, times) = (fx.t, if timed { 1 } else { 4 });
            assert!(!fx.srv.fast_path_parked_header(fx.slot, 64, &mut hdr), "not parked");
            let before = (fx.meta().cwnd, fx.srv.loss_counters());
            fx.srv.fast_path_parked_sent(fx.slot, 64, true);
            assert_eq!((fx.meta().cwnd, fx.srv.loss_counters()), before, "not parked");
            if direct {
                fx.srv.config.max_buffer_bytes = 1 << 30;
                let rto = fx.srv.fast_path_rto_ticks_for(&fx.hot());
                assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(from, to, sent, &body[..64], 0)]) == Done);
                assert_eq!(fx.conn().fast_path_test_rtt_state().2, times * rto, "{timed}");
                continue;
            }
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(from, to, sent, &body[..64], 0)]) == NoMemory);
            let rto = fx.srv.fast_path_rto_ticks_for(&fx.hot());
            for (at, due) in [(sent + times * rto - 1, FastPathParkedTimer::Waits), (sent + times * rto, FastPathParkedTimer::Due)] {
                fx.srv.advance_clock(at).unwrap();
                assert_eq!(fx.srv.fast_path_parked_timer(fx.slot, false), due, "{timed}");
            }
            fx.srv.config.max_buffer_bytes = 1 << 30;
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(from, to, sent, &body[..64], 0)]) == Done);
            assert_eq!(fx.conn().fast_path_test_rtt_state().2, times * rto, "{timed}");
        }

        // Handed over without an ACK, no timer of the stack runs from before the resend.
        let (mut fx, una, nxt) = parked_with_two_flights();
        fx.srv.advance_clock(again).unwrap();
        fx.srv.fast_path_parked_sent(fx.slot, 64, true);
        fx.srv.config.max_buffer_bytes = 1 << 30;
        let flights = [flight(una, una + 64, sent, &body[..64], 0), flight(una + 64, nxt, sent, &body, mss)];
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &flights) == Done);
        assert!(fx.conn().next_deadline() > Some(again));
    }

    #[test]
    fn a_parked_connection_counts_each_further_timeout_as_one_in_loss_recovery() {
        let (mut fx, _, _) = parked_with_two_flights();
        for n in 1..=3 {
            fx.srv.fast_path_parked_sent(fx.slot, 64, true);
            assert_eq!(fx.srv.loss_counters(), crate::LossCounters {
                retransmitted_segments: n, timeout_retransmitted_segments: n, timeouts: n, loss_failures: n - 1, ..Default::default()
            });
        }
    }

    #[test]
    fn p0_atomic_fast_flight_handoff_failure_and_retry_1024_flights() { exercise_large_handoff(false); }

    #[test]
    #[cfg(debug_assertions)]
    fn ordinary_scalar_tx_and_advancing_acks_after_1024_flight_handoff() { exercise_large_handoff(true); }

    fn exercise_large_handoff(steady: bool) {
        #[cfg(not(debug_assertions))]
        assert!(!steady);
        let mut fx = Fx::cubic(true, 524_288);
        #[cfg(debug_assertions)]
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
            (body[0], body[1]) = ((i & 0xff) as u8, (i >> 8) as u8);
            payloads.push(body); starts.push(s); ends.push(e); instants.push(fx.t);
        }
        let slices: Vec<_> = (0..1024).map(|i| flight(starts[i], ends[i], instants[i], &payloads[i], 0)).collect();
        let base = fx.share_tight(4_096, 8_192, 16_384);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == NoMemory);
        assert!(!fx.hot().fast_ok() && fx.hot().has_flight() && fx.hot().flight_bytes() == 1024 * 64);
        assert_eq!((fx.srv.buffer_bytes(), fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (base, 0, 0));
        fx.srv.leave_buffer_memory();
        fx.srv.fast_path_note_next_exit_reason(fx.slot, FastPathExitReason::TxFallback);
        let mut inject = || assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == Done);
        #[cfg(debug_assertions)]
        let work = crate::rack::verify_work::measure(&mut inject);
        #[cfg(not(debug_assertions))]
        inject();
        let (st, ti) = (fx.conn().fast_path_test_pipe_state(), fx.srv.transport_info(fx.sid).unwrap());
        assert_eq!((st.2, st.3, st.5, st.6, ti.unacked, ti.ledger_valid), (1024 * 64, 1024, Seq(starts[0]), Seq(ends[1023]), 1024, true));
        let rto = fx.conn().fast_path_test_rtt_state().2;
        assert_eq!(fx.conn().fast_path_test_flight_timers(), (Some(first_tx + rto), Some((Seq(ends[0]), instants[0]))));

        #[cfg(debug_assertions)]
        if steady {
            use crate::rack::verify_work::measure;
            let mut fl: Vec<_> = slices.iter().map(|f| (Seq(f.seq_start), Seq(f.seq_end), f.tx_instant)).collect();
            let mut next = st.6;
            fx.t = instants[1023] + 10;
            fx.srv.enable_output_reservations_with_capacity(1).unwrap();
            let tx = measure(|| {
                for i in 0..16u8 {
                    let payload = vec![0xa0 + i; mss];
                    fx.srv.advance_clock(fx.t).unwrap();
                    assert_eq!(fx.srv.write(fx.sid, &payload).unwrap(), mss);
                    let out = fx.srv.offer_fresh_transmit(fx.t, fx.sid, &mut [0u8; 128], 0, true, |frame| {
                        let ip = frame.packet().ip;
                        frame.with_tx_packet(0, |parts| {
                            let mut bytes = parts.header.to_vec();
                            for part in parts.payload { bytes.extend_from_slice(part.bytes()); }
                            let p = wire::parse_unchecked(ip, &bytes).unwrap();
                            assert_eq!((p.header.sequence, p.payload), (next.0, payload.as_slice()));
                        }).unwrap();
                        Some(test_support::receipt_for(20, frame.packet().len, true))
                    }).unwrap();
                    assert!(matches!(out, crate::FreshPoll::Submitted { .. }));
                    let end = next.wrapping_add(mss as u32);
                    fl.push((next, end, fx.t));
                    (next, fx.t) = (end, fx.t + 3);
                }
            });
            let mut first = 0;
            let ack = measure(|| {
                for offset in [64, 3 * 64, 7 * 64, 17 * 64, 31 * 64 + 19, 32 * 64, 64 * 64] {
                    let edge = st.5.wrapping_add(offset);
                    fx.t += 50;
                    fx.cold_ack(edge.0);
                    first = (offset / 64) as usize;
                    let ps = fx.conn().fast_path_test_pipe_state();
                    assert_eq!((ps.5, ps.6, ps.2, ps.3), (edge, next, next.distance_from(edge) as usize, fl.len() - first));
                    assert_eq!(fx.conn().fast_path_test_flight_timers().1, Some((fl[first].1, fl[first].2)));
                }
            });
            let mut expected = payloads[first..].concat();
            for i in 0..16u8 { expected.extend(core::iter::repeat_n(0xa0 + i, mss)); }
            let audit = measure(|| fx.conn().audit_test_flight(&fx.srv.tx_pool, &fl[first..], &expected));
            assert_eq!(((work.calls, work.intervals), tx.submitted, (tx.calls, tx.intervals), ack.trim), ((1, slices.len()), 16, (0, 0), 7));
            assert!(ack.detect > 0 && (ack.calls, ack.intervals) == (1, 1009) && (audit.calls, audit.intervals) == (1, fl.len() - first));
            return;
        }

        fx.t = instants[1023] + 500;
        fx.send_sack_dupacks(starts[0], (starts[1], ends[1023]), 3, 50);
        let retx = drain_tx(&mut fx.srv, fx.t + 50);
        let p = first_data_pkt(&retx);
        assert_eq!((p.header.sequence, p.payload), (starts[0], &payloads[0][..]));
        #[cfg(debug_assertions)]
        assert_eq!((work.last_width, work.calls, work.intervals), (slices.len(), 1, slices.len()));
    }

    #[test]
    fn pipelined_drs_grow_window_in_place_and_asymmetric_mss_rx() {
        const MAX: usize = 128 << 10;
        let mut s_cfg = fp_cfg(true, false);
        (s_cfg.connection.receive_capacity, s_cfg.connection.receive_capacity_max) = (65_536, MAX);
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.srv.fast_path_set_rx_frame_truesize(2560);
        fx.t += 10_000;
        let req = [0x42u8; 1448];
        let pkt = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, 32_768, Some((fx.c_ts, 0)), &req);
        fx.srv.input_frame(fx.t, c2s_ip(), 0, Default::default(), make_mbuf(&pkt, 2560), Default::default()).unwrap();
        assert_eq!((fx.srv.read(fx.sid, &mut [0u8; 2048]).unwrap(), fx.srv.write(fx.sid, b"ok").unwrap(), drain_tx(&mut fx.srv, fx.t).len()), (1448, 2, 1));
        let (_, snd2, rcv2, ts2, _, _) = fx.conn().batch_test_snapshot(fx.t + 20);
        fx.srv.input(fx.t + 20, c2s_ip(), &build_cli_seg(rcv2, snd2, ACK, 32_768, Some((ts2.wrapping_add(1), 0)), &[])).unwrap();
        fx.t += 100;
        fx.arm(1, 1480);

        let (_, _, init_capacity, init_ssthresh) = fx.conn().fast_path_test_window_state();
        assert!(init_capacity < MAX);
        let (mut saw_grow, mut last_srv_ts, mut hdr) = (false, 0u32, [0u8; 32]);
        for _ in 0..120 {
            if (fx.hot().hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED) != 0 { saw_grow = true; }
            let seg = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((fx.c_ts, last_srv_ts)), &req);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &seg), FastPathPipeRxOutcome::FastData { payload_len: 1448, .. }) && fx.hot().fast_ok());
            let FastPathPipeTxOutcome::Fast { seq_end, .. } = fx.srv.fast_path_tx_reply_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut hdr) else { panic!() };
            last_srv_ts = be_u32(&hdr, 24);
            (fx.c_seq, fx.c_ack, fx.c_ts, fx.t) = (fx.c_seq.wrapping_add(1448), seq_end, fx.c_ts.wrapping_add(1), fx.t + 15);
        }
        assert!(saw_grow && fx.conn().fast_path_test_window_state().3 > init_ssthresh && fx.hot().fast_ok());

        // The first frame set the scaling ratio, so reserving one such frame costs req.len() window bytes.
        let (_, _, capacity, ssthresh) = fx.conn().fast_path_test_window_state();
        assert_eq!((capacity, ssthresh as usize), (MAX, MAX - req.len()));
        assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_RCV_GROW_NEEDED, 0);

        for timestamps in [true, false] {
            let (exp_send, rcv_offer, jumbo_ts) = (if timestamps { 1448u16 } else { 1460 }, 8960u16, if timestamps { 8948usize } else { 8960 });
            let (mut cc, mut sc) = (fp_cfg(timestamps, false), fp_cfg(timestamps, false));
            (cc.connection.receive_capacity, cc.connection.send_capacity) = (262_144, 262_144);
            (sc.connection.mss, sc.connection.receive_capacity, sc.connection.receive_capacity_max, sc.connection.send_capacity) = (rcv_offer, 65_536, 65_536, 262_144);
            let mut fx = Fx::new(cc, sc);
            fx.arm(1, 8980);
            assert_eq!((fx.hot().mss, fx.meta().rcv_mss), (exp_send, rcv_offer));
            fx.t += 100;
            assert!(matches!(fx.rx_data(&vec![0x5Au8; jumbo_ts]), FastPathPipeRxOutcome::FastData { payload_len, .. } if usize::from(payload_len) == jumbo_ts));
            fx.t += 100;
            assert!(matches!(fx.rx_data(&vec![0xA5u8; usize::from(rcv_offer)]), FastPathPipeRxOutcome::FastData { payload_len, .. } if payload_len == rcv_offer));
            fx.t += 100;
            assert_eq!(fx.rx_data(&vec![0xCCu8; usize::from(rcv_offer) + 1]), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PayloadTooLarge));
        }
    }

    #[test]
    fn pipelined_regraduate_cold_flights_refusals_and_quick_gate() {
        let mut fx = Fx::cubic(true, 262_144);
        fx.t += 10_000;
        fx.tx_ack_round(64, 200);
        let (mut payloads, mut starts, mut ends, mut insts) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for i in 0..16usize {
            fx.t += 25;
            let (s, e, _) = fx.tx(64);
            let mut b = [(0xa0u8).wrapping_add(i as u8); 64];
            b[0] = i as u8;
            payloads.push(b); starts.push(s); ends.push(e); insts.push(fx.t);
        }
        let sl: Vec<_> = (0..16).map(|i| flight(starts[i], ends[i], insts[i], &payloads[i], 0)).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &sl) == Done);
        fx.t += 40;
        fx.send_sack_dupacks(starts[0], (starts[1], ends[15]), 3, 40);
        let _ = drain_tx(&mut fx.srv, fx.t + 10);
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 32], vec![0u8; 4096]);
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 32, 4096));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 256, &mut ext, &mut pbuf), None);

        fx.t += 100;
        fx.cold_ack(ends[15]);
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        let mut cold = Vec::new();
        for j in 0..8usize {
            fx.t += 30;
            let mut body = [0u8; 64];
            (body[0], body[63]) = ((0x50 + j) as u8, (0x90 + j) as u8);
            let seq = fx.cold_send_seq(&body, 2048);
            cold.push((body, seq, seq.wrapping_add(64), fx.t));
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
            assert_eq!((f.seq_start, f.seq_end, f.tx_instant, f.payload_len, &pbuf[f.payload_offset as usize..f.payload_offset as usize + 64]), (*s, *e, *tx_t, 64, body.as_slice()));
        }
        fx.t += 50;
        let (f9_s, f9_e, infl) = fx.tx(64);
        assert_eq!((f9_s, infl), (cold[7].2, 9));
        fx.t += 150;
        assert!(matches!(fx.rx_ack(f9_e), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 576, in_flight_segs: 0, .. }) && fx.hot().fast_ok() && !fx.hot().has_flight());

        // Oversized, partial-ACK split, mixed 5-flight, and GSO rejection under 1460 limit.
        let mut fx = Fx::new(fp_cfg(true, false), cubic_cfg(true, true, 262_144));
        fx.t += 5_000;
        let p1_seq = fx.cold_send_seq(&[0x11u8; 512], 2048);
        assert!(!fx.srv.fast_path_candidate_with_flights_bounded_quick(fx.sid, 16, 256, 4096) && fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 4096));
        fx.t += 100; fx.cold_ack(p1_seq.wrapping_add(32));
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 4096) && fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext[..16], &mut pbuf).is_none());
        fx.t += 100; fx.cold_ack(p1_seq.wrapping_add(512));
        let mut last_end = p1_seq.wrapping_add(512);
        for &len in &[64usize, 64, 512, 64, 64] { fx.t += 20; last_end = fx.cold_send_seq(&vec![0x22u8; len], 2048).wrapping_add(len as u32); }
        assert!(!fx.srv.fast_path_candidate_with_flights_bounded_quick(fx.sid, 16, 256, 4096));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext[..16], &mut pbuf), Some(5));
        assert_eq!(ext[2].payload_len, 512);
        fx.t += 100;
        assert!(matches!(fx.rx_ack(last_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        fx.t += 100;
        let mss = fx.hot().mss;
        fx.srv.enable_output_reservations_with_gso(4, crate::GsoLimits { max_bytes: usize::from(mss) * 4, max_segments: 4 }).unwrap();
        fx.srv.write(fx.sid, &vec![0x33u8; usize::from(mss) * 2]).unwrap();
        let (_, att) = fx.srv.poll_reserved_transmit_for(fx.t, fx.sid, &mut vec![0u8; 2048], 16).unwrap();
        let glim = crate::TransmitGroupLimits { max_bytes: usize::from(mss) * 4, max_segments: 4, allow_psh: true, allow_cwr: true, allow_options: true };
        let grp = fx.srv.prepare_transmit_group(att.unwrap(), glim).unwrap().unwrap();
        assert!(fx.srv.transmit_group(grp).unwrap().segment_count >= 2 && fx.srv.accept_transmit_group(fx.t, grp).unwrap());
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 16_384) && fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext[..16], &mut pbuf).is_none());
    }

    #[test]
    fn pto_rto_tlp_anchoring_and_full_mss_two_srtt_tlp() {
        let mut s_cfg = cubic_cfg(true, true, 262_144);
        (s_cfg.connection.peer_max_ack_delay_us, s_cfg.connection.tlp_timer_margin_us) = (40_000, 2_000);
        let mut c_cfg = fp_cfg(true, false);
        c_cfg.connection.receive_capacity = 262_144;
        let mut fx = Fx::new(c_cfg, s_cfg);
        fx.arm(1, 1480);
        fx.t += 10_000;
        fx.tx_ack_round(64, 200);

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
        let pto = (srtt * 2 + 2_000) as u32;
        assert_eq!((fx.srv.fast_path_effective_pto_us(fx.slot), fx.srv.fast_path_flight_pto_deadline(fx.slot)), (pto, Some(t_ack + u64::from(pto))));
        let rem: Vec<_> = (10..20).map(|i| flight(starts[i], ends[i], insts[i], &payloads[i], 0)).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &rem) == Done);
        let rto = fx.conn().fast_path_test_rtt_state().2;
        let exp_tlp = (t_ack + u64::from(pto)).min(t_ack + rto);
        assert_eq!(fx.conn().fast_path_test_loss_deadlines(), (Some(exp_tlp), Some(t_ack + rto)));
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 16], vec![0u8; 2048]);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 256, &mut ext, &mut pbuf), Some(10));
        assert_eq!(fx.srv.fast_path_flight_pto_deadline(fx.slot), Some(exp_tlp));

        for margin_us in [0u64, 2_000] {
            let mut sc = cubic_cfg(true, true, 262_144);
            (sc.connection.peer_max_ack_delay_us, sc.connection.tlp_timer_margin_us) = (499_999, margin_us);
            let mut cc = fp_cfg(true, false);
            cc.connection.receive_capacity = 262_144;
            let mut fx = Fx::new(cc, sc);
            fx.arm(1, 1480);
            let mss = fx.hot().mss;
            fx.t += 5_000;
            fx.tx_ack_round(mss, 1_000);
            let t_tx = fx.t + 1_000;
            fx.t = t_tx;
            let payload = vec![0xABu8; usize::from(mss)];
            let segs: Vec<_> = (0..4).map(|_| { let (s, e, _) = fx.tx(mss); (s, e) }).collect();
            fx.t = t_tx + 1_000;
            assert!(matches!(fx.rx_ack(segs[1].1), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 2, .. }));
            let exp_pto = (u64::from(fx.hot().srtt_ticks) * 2 + margin_us) as u32;
            let pto_dl = fx.srv.fast_path_flight_pto_deadline(fx.slot).unwrap();
            assert!(exp_pto < 10_000 && fx.srv.fast_path_effective_pto_us(fx.slot) == exp_pto && pto_dl == fx.t + u64::from(exp_pto));
            let rem: Vec<_> = segs[2..4].iter().map(|&(s, e)| flight(s, e, t_tx, &payload, 0)).collect();
            fx.srv.fast_path_note_next_exit_reason(fx.slot, FastPathExitReason::PtoPromotion);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &rem) == Done && fx.srv.fast_path_promote_timeout(fx.slot, pto_dl));
            fx.srv.on_timeout(pto_dl, 16).unwrap();
            assert!(fx.srv.fast_path_promote_timeout(fx.slot, pto_dl));
            let (tlp_after, rto_after) = fx.conn().fast_path_test_loss_deadlines();
            assert!(tlp_after.is_none() && rto_after.is_some_and(|d| d > pto_dl));
            let pkts = drain_tx(&mut fx.srv, pto_dl);
            let probe = wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap();
            assert_eq!((pkts.len(), probe.header.sequence, probe.payload.len(), fx.srv.loss_counters().loss_probes, fx.srv.loss_counters().timeouts, fx.srv.fast_path_exits()[FastPathExitReason::PtoPromotion.index()]), (1, segs[3].0, usize::from(mss), 1, 0, 1));
        }
    }

    #[test]
    fn stale_delack_sync_pending_abort_rst_and_empty_inject_ack_publish() {
        // 1. sync_pending suppresses stale delack and abort emits current seq RST.
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        let (init_snd, stale_due) = fx.setup_pregrad_delack();
        fx.t += 100;
        let (s, e, _) = fx.tx(64);
        assert_eq!((s, e), (init_snd, init_snd.wrapping_add(64)));
        fx.share_tight(128, 256, 512);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(s, e, fx.t, &[0x33u8; 64], 0)]) == NoMemory);
        assert!(fx.meta().sync_pending && !fx.hot().fast_ok());
        fx.srv.on_timeout(stale_due + 1_000, 16).unwrap();
        assert!(drain_tx(&mut fx.srv, stale_due + 1_000).is_empty() && fx.srv.fast_path_invalidate_slot(fx.slot).is_none());
        assert!(fx.meta().sync_pending && fx.hot().has_flight());
        fx.srv.abort(fx.sid).unwrap();
        assert!(!fx.meta().sync_pending && !fx.hot().has_flight());
        let rst = drain_tx(&mut fx.srv, stale_due + 2_000).into_iter().find_map(|(ip, b)| wire::parse_unchecked(ip, &b).ok().filter(|p| p.header.flags & wire::RST != 0).map(|p| p.header.sequence)).unwrap();
        assert_eq!(rst, e);

        // 2. Armed pipelined slot with flight suppresses stale pregrad delack without demoting.
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        let (_, stale_due) = fx.setup_pregrad_delack();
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

        // 3. Empty-flight inject publishes pending delayed and immediate ACK.
        let mut fx = Fx::armed(true, false);
        fx.t += 5_000;
        let rcv0 = fx.hot().rcv_nxt;
        assert!(matches!(fx.rx_data(b"hello-1!"), FastPathPipeRxOutcome::FastData { payload_len: 8, .. }) && fx.srv.next_deadline().is_none());
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]) == Done);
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
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]) == Done);
        let tx = drain_tx(&mut fx.srv, fx.t);
        assert_eq!(wire::parse_unchecked(tx[0].0, &tx[0].1).unwrap().header.acknowledgment, rcv1.wrapping_add(16));
    }

    #[test]
    fn pmtud_evidence_ptb_policy_and_unmanaged_network_error() {
        let mut s_cfg = fp_cfg(true, false);
        s_cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        let mut fx = Fx::new(fp_cfg(true, false), s_cfg);
        fx.t += 5_000;
        assert!(fx.srv.fast_path_candidate_quick(fx.sid) && fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 4096));
        fx.arm(1, 1480);
        assert!(fx.srv.fast_path_has_pmtud);
        fx.tx_ack_round(1200, 100);
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        assert_eq!(fx.srv.path_mtu_info(fx.sid).unwrap().unwrap().search_low, 1252);

        fx.t += 100;
        fx.arm(1, 1480);
        let reply2 = vec![0x7au8; 1400];
        let (r2_s, r2_e, _) = fx.tx(1400);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(r2_s, r2_e, fx.t, &reply2, 0)]) == Done);
        fx.t += 50;
        let rep = fx.srv.slots[fx.sid.index()].as_mut().unwrap().connection.cold.pmtud.as_mut().unwrap().legacy_report(fx.t, Seq(r2_s), 1452, 20, 1280);
        assert_eq!((rep.feedback, fx.srv.path_mtu_info(fx.sid).unwrap().unwrap().current_mtu), (crate::PmtuFeedback::Decreased { mtu: 1280 }, 1280));
        fx.t += 50; fx.cold_ack_wnd(r2_e, 1024);
        assert!(!fx.srv.fast_path_candidate_quick(fx.sid));

        let mut s_cfg2 = fp_cfg(true, false);
        let mut pmtud_inf = crate::PmtudConfig::new(1500);
        pmtud_inf.policy.search_aging = crate::SearchAging::Infinity;
        s_cfg2.connection.pmtud = Some(pmtud_inf);
        let mut fx2 = Fx::new(fp_cfg(true, false), s_cfg2);
        fx2.arm(1, 1480);
        fx2.t += 50; fx2.tx_ack_round(1448, 30);
        fx2.srv.set_pmtud_policy(fx2.t + 20, fx2.sid, crate::PmtudPolicy { search_aging: crate::SearchAging::Seconds(300), ..Default::default() }).unwrap();
        assert!(!fx2.hot().fast_ok() && fx2.srv.path_mtu_info(fx2.sid).unwrap().unwrap().search_low == 1500);
        fx2.srv.set_pmtud_policy(fx2.t + 70, fx2.sid, crate::PmtudPolicy { search_aging: crate::SearchAging::Infinity, ..Default::default() }).unwrap();
        fx2.arm(1, 1480);
        fx2.srv.set_first_hop_mtu(fx2.t + 120, fx2.sid, 1400).unwrap();
        assert!(!fx2.hot().fast_ok() && fx2.hot().neigh_id == FAST_PATH_NONE_U16);

        // Unmanaged network_error + pmtu_feedback sync & egress drop.
        let mut fx = Fx::armed(true, false);
        let (tuple, init_t) = (fx.srv.tuple(fx.sid).unwrap(), fx.t);
        fx.t += 5_000;
        let (_, r1_e, _) = fx.tx(128);
        fx.t += 100;
        assert!(matches!(fx.rx_ack(r1_e), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        assert_eq!(fx.srv.network_error(fx.t, tuple, r1_e, crate::NetworkError::SourceQuench), Ok(false));
        assert_eq!(fx.srv.network_error(init_t, tuple, r1_e, crate::NetworkError::SoftUnreachable), Err(crate::EndpointError::Connection(crate::Error::TimeWentBackwards)));
        assert!(fx.hot().fast_ok() && fx.srv.network_error(fx.t, tuple, r1_e, crate::NetworkError::SoftUnreachable) == Ok(true));
        assert!(!fx.hot().fast_ok() && fx.hot().neigh_id == FAST_PATH_NONE_U16);

        let mut pmtu_cfg = fp_cfg(true, false);
        pmtu_cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        let mut fx3 = Fx::new(fp_cfg(true, false), pmtu_cfg);
        let (tuple3, t0) = (fx3.srv.tuple(fx3.sid).unwrap(), fx3.t);
        fx3.arm(1, 1480);
        fx3.t += 5_000;
        let (_, fast_e, _) = fx3.tx(1200);
        fx3.t += 100;
        assert!(matches!(fx3.rx_ack(fast_e), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        assert_eq!(fx3.srv.pmtu_feedback(t0 - 1, tuple3, fast_e, 1452, 20, 1280), Err(crate::EndpointError::Connection(crate::Error::TimeWentBackwards)));
        assert_eq!(fx3.srv.pmtu_feedback(fx3.t, tuple3, fast_e, 1452, 20, 1280), Ok(false));
        assert!(!fx3.hot().fast_ok() && fx3.srv.path_mtu_info(fx3.sid).unwrap().unwrap().search_low == 1252);
        fx3.t += 100;
        let sent_seq = fx3.cold_send_seq(&[0x99u8; 1400], 2048);
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 4], vec![0u8; 4096]);
        assert_eq!(fx3.srv.fast_path_graduate_with_cold_flights(fx3.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(1));
        assert_eq!(fx3.srv.pmtu_feedback(fx3.t, tuple3, sent_seq, 1452, 20, 1280), Ok(true));
        assert!(!fx3.hot().fast_ok() && fx3.meta().sync_pending && fx3.srv.path_mtu_info(fx3.sid).unwrap().unwrap().current_mtu == 1280);
    }

    #[test]
    fn local_refusals_stream_progress_coalesced_handoff_sub_us_and_alt_tsopt() {
        // 1. Two-phase prepare/drop leaves state untouched; commit advances identically.
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        fx.srv.set_local_transmit_refusals(true);
        assert!(fx.srv.fast_path_candidate_quick(fx.sid));
        fx.arm(1, 1480);
        fx.t += 5_000;
        assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
        let (before, before_end, mut hdr, mut drop_hdr, mut commit_hdr) = (fx.hot(), fx.srv.fast_path_tx_stream_end(fx.slot).unwrap(), [0u8; 32], [0u8; 32], [0u8; 32]);
        fx.t += 50;
        let _ = fx.srv.fast_path_tx_pure_ack_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut hdr).unwrap();
        assert_eq!((fx.hot().hot_flags, fx.hot().rcv_wnd_deficit), (before.hot_flags, before.rcv_wnd_deficit));
        let prep_drop = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut drop_hdr).unwrap();
        assert_eq!((prep_drop.seq_start, prep_drop.seq_end), (before.snd_nxt, before.snd_nxt.wrapping_add(64)));
        let _ = prep_drop;
        assert_eq!((fx.hot().snd_nxt, fx.hot().hot_flags, fx.hot().has_flight(), fx.srv.fast_path_tx_stream_end(fx.slot)), (before.snd_nxt, before.hot_flags, false, Some(before_end)));
        let prep = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, 0, 0, &mut commit_hdr).unwrap();
        assert_eq!(commit_hdr, drop_hdr);
        assert!(matches!(fx.srv.fast_path_tx_reply_commit_pipelined(prep), FastPathPipeTxOutcome::Fast { in_flight_segs: 1, .. }));
        assert_eq!((fx.hot().has_flight(), fx.srv.fast_path_tx_stream_end(fx.slot)), (true, Some(before_end + 64)));
        fx.t += 50;
        assert!(matches!(fx.rx_data(b"pong"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
        let prep_ack = fx.srv.fast_path_tx_pure_ack_prepare_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut hdr).unwrap();
        assert!(matches!(fx.srv.fast_path_tx_pure_ack_commit_pipelined(prep_ack), FastPathPipeTxOutcome::Fast { in_flight_segs: 1, seq_start, seq_end, .. } if seq_start == seq_end));
        assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ACK_PENDING, 0);

        // 2. stream_end & send_progress across cold, fast, sync_pending, wrap, and handoff.
        let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
        assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(0));
        fx.srv.write(fx.sid, &[0x11u8; 40]).unwrap();
        assert_eq!((fx.srv.fast_path_tx_stream_end(fx.slot), fx.srv.stream_state(fx.sid).unwrap().queued_end()), (Some(40), 40));
        fx.t += 5_000;
        let p_seq = first_data_pkt(&drain_tx(&mut fx.srv, fx.t)).header.sequence;
        fx.t += 100; fx.cold_ack_wnd(p_seq.wrapping_add(40), 1024);
        fx.arm(1, 1480);
        let flights: Vec<_> = [32u16, 48, 64].iter().map(|&len| { fx.t += 20; let (s, e, _) = fx.tx(len); (s, e, fx.t, vec![0x55u8; usize::from(len)]) }).collect();
        assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(184));
        fx.t += 50;
        assert!(matches!(fx.rx_ack(flights[0].1), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 2, .. }));
        let exp = crate::SendProgress { acknowledged: 72, queued_end: 184, unacknowledged_sequence: flights[0].1, next_write_sequence: flights[2].1 };
        assert_eq!((fx.srv.send_progress(fx.sid).unwrap(), fx.srv.fast_path_tx_stream_end(fx.slot)), (exp, Some(184)));
        fx.srv.fast_path_invalidate_all();
        assert!(fx.meta().sync_pending && fx.srv.send_progress(fx.sid).unwrap() == exp && fx.srv.fast_path_tx_stream_end(fx.slot) == Some(184));
        fx.srv.fast_path_cold_meta[fx.slot as usize].tx_wrap_hi += 1u64 << 32;
        assert_eq!((fx.srv.fast_path_tx_stream_end(fx.slot), fx.srv.send_progress(fx.sid).unwrap().acknowledged), (Some(184 + (1u64 << 32)), 72 + (1u64 << 32)));
        fx.srv.fast_path_cold_meta[fx.slot as usize].tx_wrap_hi -= 1u64 << 32;
        let sl: Vec<_> = flights[1..].iter().map(|(s, e, t, b)| flight(*s, *e, *t, b, 0)).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &sl) == Done && fx.srv.send_progress(fx.sid).unwrap() == exp && fx.srv.stream_state(fx.sid).unwrap().send_progress() == exp);

        // 3. Coalesced multi-reply RTT handoff + mid-segment partial ACK.
        let mut fx = Fx::cubic(true, 262_144);
        let (t1, p2, p3) = (fx.t + 10_000, vec![0x30u8; 340], vec![0x50u8; 408]);
        fx.t = t1; let (_, f1_e, _) = fx.tx(272);
        fx.t = t1 + 15; let (f2_s, f2_e, _) = fx.tx(340);
        fx.t = t1 + 30; let (f3_s, f3_e, _) = fx.tx(408);
        fx.t = t1 + 45;
        assert!(matches!(fx.rx_ack(f1_e), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 272, in_flight_segs: 2, .. }));
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(f2_s, f2_e, t1 + 15, &p2, 0), flight(f3_s, f3_e, t1 + 30, &p3, 0)]) == Done);
        let rtt_before = fx.conn().fast_path_test_rtt_state();
        fx.t += 35; fx.cold_ack(f2_s.wrapping_add(136));
        assert_eq!((fx.conn().fast_path_test_rtt_state(), fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (rtt_before, 612, 2));
        for &(dt, edge) in &[(40u64, f2_e), (50, f3_e)] { fx.t += dt; fx.cold_ack(edge); }
        assert_eq!((fx.conn().fast_path_test_pipe_state().2, fx.conn().fast_path_test_pipe_state().3), (0, 0));

        // 4. Sub-microsecond ns timebase RTT graduation + same-us handoff.
        for rto_min_us in [1u64, 200_000] {
            let mk = |offload| {
                let mut c = fp_cfg(true, offload);
                c.connection.timebase = crate::CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() };
                c.connection.rto_min_us = rto_min_us;
                c
            };
            let mut fx = Fx::new(mk(false), mk(true));
            let (mut ext, mut pbuf, mut base_us) = ([FastPathExtractedFlight::default(); 8], vec![0u8; 4096], (fx.t / 1_000) + 405_000_000);
            for &rtt_ns in &[900u64, 500, 200] {
                let (ack_ns, tx_ns) = ((base_us + 1) * 1_000, (base_us + 1) * 1_000 - rtt_ns);
                fx.t = tx_ns;
                let p_seq = fx.cold_send_seq(b"sub-us-reply", 2048);
                assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(1));
                assert_eq!(ext[0].tx_instant, tx_ns);
                let ts = fx.ts_opt();
                let ack = build_cli_seg(fx.c_seq, p_seq.wrapping_add(12), ACK, 4096, ts, &[]);
                assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, (ack_ns / 1_000) as u32, fx.key, &ack), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
                let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
                base_us += 100;
            }
            assert_eq!(fx.conn().fast_path_test_rtt_state().4, Some(200));
            let (tx_ns, ack_ns, payload) = (base_us * 1_000 + 200, base_us * 1_000 + 700, b"sub-us-handoff");
            fx.t = tx_ns;
            let s = fx.cold_send_seq(payload, 2048);
            let e = s.wrapping_add(payload.len() as u32);
            assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(1));
            let ts = fx.ts_opt();
            let ack = build_cli_seg(fx.c_seq, e, ACK, 4096, ts, &[]);
            assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, (ack_ns / 1_000) as u32, fx.key, &ack), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::RttRangeOrClock));
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(s, e, tx_ns, payload, 0)]) == Done);
            fx.srv.input(ack_ns, c2s_ip(), &ack).unwrap();
            assert_eq!(fx.conn().fast_path_test_pipe_state().2, 0);
        }

        // 5. Alt 12B TSopt layouts (TAS EOL/NOP padding) stay fast; stale/SACK/malformed fall back.
        let mut fx = Fx::armed(true, false);
        fx.t += 5_000;
        let mk_seg = |seq: u32, ack: u32, wnd: u16, opt12: [u8; 12], payload: &[u8]| {
            let mut pkt = vec![0u8; 32 + payload.len()];
            pkt[0..2].copy_from_slice(&CLIENT_PORT.to_be_bytes());
            pkt[2..4].copy_from_slice(&SERVER_PORT.to_be_bytes());
            pkt[4..8].copy_from_slice(&seq.to_be_bytes());
            pkt[8..12].copy_from_slice(&ack.to_be_bytes());
            (pkt[12], pkt[13]) = (0x80, ACK | PSH);
            pkt[14..16].copy_from_slice(&wnd.to_be_bytes());
            pkt[20..32].copy_from_slice(&opt12);
            pkt[32..].copy_from_slice(payload);
            pkt
        };
        let mk_opt = |off: usize, tail: [u8; 2], v: u32| {
            let mut o = [0u8; 12];
            if off == 1 { o[0] = 1; }
            (o[off], o[off + 1]) = (8, 10);
            o[off + 2..off + 6].copy_from_slice(&v.to_be_bytes());
            if off == 0 { (o[10], o[11]) = (tail[0], tail[1]); } else { o[11] = tail[0]; }
            o
        };
        for &(off, tail) in &[(0, [0, 0x55]), (0, [1, 0]), (0, [1, 1]), (1, [0, 0]), (1, [1, 0])] {
            let v = fx.c_ts;
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, mk_opt(off, tail, v), b"tas-resp")), FastPathPipeRxOutcome::FastData { payload_len: 8, .. }));
            assert_eq!(fx.hot().ts_recent, v);
            (fx.c_seq, fx.c_ts) = (fx.c_seq.wrapping_add(8), v.wrapping_add(1));
            fx.c_ack = fx.tx(8).1;
            fx.t += 200;
            let v2 = fx.c_ts;
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, mk_opt(off, tail, v2), &[])), FastPathPipeRxOutcome::FastPureAck { .. }));
            (fx.c_ts, fx.t) = (v2.wrapping_add(1), fx.t + 200);
        }
        assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, mk_opt(0, [0, 0], fx.c_ts.wrapping_sub(50)), b"old")), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PawsFailed));
        let mut bad_sack = [0u8; 12];
        bad_sack[..4].copy_from_slice(&[1, 1, 5, 10]);
        for opt in [bad_sack, mk_opt(0, [4, 2], fx.c_ts)] {
            assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &mk_seg(fx.c_seq, fx.c_ack, fx.peer_wnd, opt, b"bad")), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions));
        }
    }

    #[test]
    fn gso_accounting_partial_ack_splitting_and_mixed_rack_audit() {
        // 1. 40x 44-MSS GSO flights, IPv4 boundary checks, PTO, full drain back to 1-CL.
        let mut fx = Fx::cubic(false, 4 * 1024 * 1024);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.t += 5_000;
        fx.grow_cwnd_to(3 * 1024 * 1024);
        let (mss, gso_segs) = (fx.hot().mss, 44u16);
        let gso_len = u32::from(gso_segs) * u32::from(mss);
        let mut hdr = [0u8; 32];
        let p1 = fx.prep_multi(gso_len, mss, false, true, 0, &mut hdr).unwrap();
        assert_eq!((p1.seg_count, p1.in_flight_segs, &hdr[16..18]), (gso_segs, 1, &[0, 0][..]));
        let FastPathPipeTxOutcome::Fast { seq_end: mut last_end, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(p1) else { panic!() };
        assert!(pipe_slot_cc_active(&fx.hot()));
        assert_eq!(fx.srv.fast_path_effective_pto_us(fx.slot), (u64::from(fx.hot().srtt_ticks) * 2 + fx.srv.config.connection.tlp_timer_margin_us) as u32);
        for k in 2..=40u16 { let (_, e, i) = fx.tx_multi(gso_len, mss, k == 40, true, 0); assert_eq!(i, k); last_end = e; }
        assert_eq!(fx.meta().in_flight_wire_segs, 40 * u32::from(gso_segs));
        assert_eq!(fx.prep_multi(65_483, mss, false, true, 0, &mut hdr).unwrap().total_len, 65_483);
        for bad in [65_484u32, u32::from(u16::MAX) + 1] {
            assert_eq!(fx.prep_multi(bad, mss, false, true, 0, &mut hdr), Err(FastPathTxFallbackReason::PayloadLenInvalid));
        }
        fx.t += 120;
        assert_eq!(fx.rx_ack(last_end), FastPathPipeRxOutcome::FastPureAck {
            slot: fx.slot, acked_to: last_end, acked_bytes: 40 * gso_len, acked_segs: 40 * u32::from(gso_segs),
            retired_flights: 40, partial_trimmed_bytes: 0, in_flight_segs: 0,
        });
        assert!(!pipe_slot_cc_active(&fx.hot()));

        // 2. Partial GSO ACK splitting, tail demotion to scalar, and unaligned fallback.
        let mut fx = Fx::cubic(true, 524_288);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        let (mss, t0) = (fx.hot().mss, fx.t + 20_000);
        fx.t = t0; let (f0_s, _, i0) = fx.tx_multi(u32::from(mss) * 6, mss, false, true, 0);
        let t1 = t0 + 150;
        fx.t = t1; let (_, f1_e, i1) = fx.tx_multi(u32::from(mss) * 3 + 500, mss, true, true, 0);
        assert_eq!((i0, i1, fx.meta().in_flight_wire_segs, fx.meta().snd_sml), (1, 2, 10, f1_e));
        fx.t = t0 + 500;
        let step1 = u32::from(mss) * 2;
        assert_eq!(fx.rx_ack(f0_s.wrapping_add(step1)), FastPathPipeRxOutcome::FastPureAck {
            slot: fx.slot, acked_to: f0_s.wrapping_add(step1), acked_bytes: step1, acked_segs: 2,
            retired_flights: 0, partial_trimmed_bytes: step1, in_flight_segs: 2,
        });
        let m0 = fx.meta().pipe_flights[0];
        assert_eq!((m0.tx_instant, m0.seg_mss, m0.seg_count, fx.meta().in_flight_wire_segs), (t0, mss, 4, 8));
        fx.t = t1 + 600;
        let f_ack2 = f1_e.wrapping_sub(500);
        assert_eq!(fx.rx_ack(f_ack2), FastPathPipeRxOutcome::FastPureAck {
            slot: fx.slot, acked_to: f_ack2, acked_bytes: u32::from(mss) * 7, acked_segs: 7,
            retired_flights: 1, partial_trimmed_bytes: u32::from(mss) * 3, in_flight_segs: 1,
        });
        assert_eq!((fx.meta().pipe_flights[0].seg_count, fx.meta().pipe_flights[0].seg_mss, fx.meta().pipe_flights[0].tx_instant), (1, 0, t1));
        let t2 = fx.t + 100;
        fx.t = t2;
        let f2_len = u32::from(mss) * 3;
        let (f2_s, f2_e, _) = fx.tx_multi(f2_len, mss, true, true, 0);
        let (unaligned, una_before) = (f2_s.wrapping_add(300), fx.hot().snd_una);
        fx.t = t2 + 200;
        let ts = fx.ts_opt();
        let pkt = build_cli_seg(fx.c_seq, unaligned, ACK, fx.peer_wnd, ts, &[]);
        assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkt), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::AckOutOfRange));
        assert_eq!(fx.hot().snd_una, una_before);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(f_ack2, f1_e, t1, &[0xBBu8; 500], 0), flight(f2_s, f2_e, t2, &vec![0xCCu8; f2_len as usize], mss)]) == Done);
        fx.srv.input(fx.t, c2s_ip(), &pkt).unwrap();
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();
        assert_eq!(fx.conn().fast_path_test_pipe_state().5.0, unaligned);

        // 3. Mixed scalar + GSO + partial-acked GSO handoff Rack audit.
        let mut fx = Fx::cubic(false, 524_288);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        let mss = fx.hot().mss;
        fx.t += 5_000;
        fx.grow_cwnd_to(65_536);
        let t0 = fx.t;
        let (f0_s, f0_e, _) = fx.tx_multi(6 * u32::from(mss), mss, false, true, 0);
        fx.t = t0 + 50; let (f1_s, f1_e, _) = fx.tx_multi(512, mss, false, false, 0);
        fx.t = t0 + 100; let f2_len = 3 * u32::from(mss) + 400; let (f2_s, f2_e, _) = fx.tx_multi(f2_len, mss, false, true, 0);
        fx.t = t0 + 150; let (f3_s, f3_e, _) = fx.tx_multi(u32::from(mss), mss, true, false, 0);
        fx.t = t0 + 350;
        let f0_rem = f0_s.wrapping_add(2 * u32::from(mss));
        assert!(matches!(fx.rx_ack(f0_rem), FastPathPipeRxOutcome::FastPureAck { acked_segs: 2, in_flight_segs: 4, .. }));
        let (b0, b1, b2, b3) = (vec![0x10; 4 * usize::from(mss)], vec![0x20; 512], vec![0x30; f2_len as usize], vec![0x40; usize::from(mss)]);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[
            flight(f0_rem, f0_e, t0, &b0, mss), flight(f1_s, f1_e, t0 + 50, &b1, 0),
            flight(f2_s, f2_e, t0 + 100, &b2, mss), flight(f3_s, f3_e, t0 + 150, &b3, 0),
        ]) == Done);
        assert_eq!((fx.conn().fast_path_test_rack_shape(), fx.conn().fast_path_test_snd_sml()), ((4, 10, (b0.len() + b1.len() + b2.len() + b3.len()) as u32, 10), Seq(f2_e)));
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();
        fx.t += 100;
        fx.send_sack_dupacks(f0_rem, (f2_s.wrapping_add(u32::from(mss)), f2_s.wrapping_add(2 * u32::from(mss))), 1, 0);
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();
        fx.t += 100; fx.cold_ack(f3_e);
        #[cfg(debug_assertions)]
        fx.conn().fast_path_test_audit_rack();
        assert_eq!((fx.srv.transport_info(fx.sid).unwrap().unacked, fx.srv.transport_info(fx.sid).unwrap().ledger_valid), (0, true));
    }

    /// Without TSO 1,024 flights are 1,482,752 octets. A larger window alone keeps nobody off the fast
    /// path: one repeated segment takes the connection off, and it is back once that is answered. Only
    /// if it left with all 1,024 in the air does it stay off, until as much again is acknowledged or
    /// its window fits.
    #[test]
    fn a_window_above_the_cap_keeps_only_a_connection_off_that_ran_out_of_flights() {
        fn repeat_a_segment(fx: &mut Fx) {
            let data = [0x5a; 1448];
            fx.t += 50;
            assert!(matches!(fx.rx_data(&data), FastPathPipeRxOutcome::FastData { .. }));
            let ts = fx.ts_opt();
            let old = build_cli_seg(fx.c_seq.wrapping_sub(1448), fx.c_ack, ACK | PSH, fx.peer_wnd, ts, &data);
            let exits = fx.srv.fast_path_exits()[FastPathExitReason::EndpointColdInput.index()];
            fx.srv.input(fx.t, c2s_ip(), &old).unwrap();
            assert_eq!(fx.srv.fast_path_exits()[FastPathExitReason::EndpointColdInput.index()], exits + 1);
            let _ = drain_tx(&mut fx.srv, fx.t);
        }

        for (flights, returns, shrinks) in [(1_023usize, true, false), (1_024, false, false), (1_024, false, true)] {
            let mut fx = Fx::cubic(false, 4 << 20);
            // Only so that the window opens quickly.
            fx.srv.fast_path_set_max_flight_payload(u16::MAX);
            fx.t += 5_000;
            fx.grow_cwnd_to(2 << 20);
            fx.srv.fast_path_set_max_flight_payload(0);
            assert_eq!(fast_path_max_window(fx.hot().mss, fx.srv.fast_path_max_flight_payload()), 1_482_752);
            repeat_a_segment(&mut fx);
            assert!(fx.hot().fast_ok());
            // What this stay has had acknowledged before it fills up doesn't count.
            fx.tx_ack_round(1448, 100);

            let payload = [0x77; 1448];
            let sent: Vec<_> = (0..flights).map(|_| fx.tx(1448)).collect();
            let slices: Vec<_> = sent.iter().map(|&(start, end, _)| flight(start, end, fx.t, &payload, 0)).collect();
            // A stay may also end first and hand its flights over later.
            if !shrinks { assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(fx.slot as usize, FastPathExitReason::ApiControl).is_none()); }
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == Done);
            let (end, exits) = (sent[flights - 1].1, fx.srv.fast_path_exits().iter().sum::<u64>());
            fx.t += 100;
            fx.cold_ack(end);
            fx.c_ack = end;
            assert!(fx.srv.transport_info(fx.sid).unwrap().cwnd > 1_482_752);
            assert_eq!(fx.hot().fast_ok(), returns, "{flights} flights");
            if returns { continue; }
            assert!(!fx.srv.fast_path_candidate_quick(fx.sid) && !fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 16 * 1460));
            assert_eq!(fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 16, 1460, 16 * 1460, true), FastPathGraduateRejectReason::WindowExceedsFastCap);
            // It hides no other reason.
            fx.srv.set_cork(fx.sid, true).unwrap();
            assert_eq!(fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 16, 1460, 16 * 1460, true), FastPathGraduateRejectReason::SocketOrFeatureIneligible);
            fx.srv.set_cork(fx.sid, false).unwrap();

            let wide = fx.peer_wnd;
            if shrinks {
                fx.peer_wnd = (1_482_752u32 >> ((fx.hot().hot_flags & FAST_PATH_PEER_SCALE_MASK) >> FAST_PATH_PEER_SCALE_SHIFT)) as u16;
                fx.t += 100;
                fx.cold_ack(end);
            } else {
                for octets in [1_482_751usize, 1] {
                    assert!(!fx.hot().fast_ok());
                    fx.t += 100;
                    fx.srv.on_timeout(fx.t, 16).unwrap();
                    assert_eq!(fx.srv.write(fx.sid, &vec![0x33; octets]).unwrap(), octets);
                    while !drain_tx(&mut fx.srv, fx.t).is_empty() {}
                    fx.c_ack = fx.c_ack.wrapping_add(octets as u32);
                    fx.t += 100;
                    fx.cold_ack(fx.c_ack);
                    assert_eq!(fx.conn().fast_path_test_rack_shape().0, 0);
                }
            }
            assert!(fx.hot().fast_ok());
            // The next stay ends with room left, so the window may be as large as it likes.
            fx.peer_wnd = wide;
            fx.t += 100;
            assert!(matches!(fx.rx_data(&[1]), FastPathPipeRxOutcome::FastData { .. }));
            repeat_a_segment(&mut fx);
            assert!(fx.srv.transport_info(fx.sid).unwrap().cwnd > 1_482_752 && fx.hot().fast_ok());
            assert_eq!(fx.srv.fast_path_exits().iter().sum::<u64>(), exits + 1);
        }
    }

    /// 1,024 flights less those in the air, as they are handed over.
    fn fill_up(fx: &mut Fx, in_air: usize) -> Vec<(u32, u32, Vec<u8>)> {
        (in_air..1_024).map(|_| { let (start, end, _) = fx.tx(1448); (start, end, vec![0x77; 1448]) }).collect()
    }

    /// What a full stay has to be paid for with counts stream octets: with the sequence numbers wrapped
    /// before it filled up, or within the flights it leaves. It is settled as the stay ends, however
    /// often the hand-over finds no memory.
    #[test]
    fn a_full_stay_is_paid_for_to_the_octet_across_a_wrap_and_a_late_hand_over() {
        for before_wrap in [0u32, 1, 700 * 1448] {
            let mut fx = Fx::cubic(false, 4 << 20);
            fx.srv.fast_path_set_max_flight_payload(u16::MAX);
            fx.t += 5_000;
            fx.grow_cwnd_to(2 << 20);
            loop {
                let len = 0u32.wrapping_sub(fx.hot().snd_nxt).wrapping_sub(before_wrap).min(45 * 1448);
                if len == 0 { break; }
                let (_, end, _) = fx.tx_multi(len, 1448, true, len > 1448, 0);
                fx.t += 1_000;
                assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { .. }));
            }
            fx.srv.fast_path_set_max_flight_payload(0);
            let until = fx.srv.acknowledged(fx.sid).unwrap() + 2 * 1_024 * 1448;
            let sent = fill_up(&mut fx, 0);
            assert_eq!(fx.hot().snd_nxt < fx.hot().snd_una, before_wrap != 0);
            assert!(fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).is_none());
            let slices: Vec<_> = sent.iter().map(|(start, end, data)| flight(*start, *end, fx.t, data, 0)).collect();
            for memory in [false, false, true] {
                assert_eq!((fx.conn().cold.fast_path_full_until, fx.meta().exits), (until, 1), "{before_wrap} octets before the wrap");
                if memory { assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == Done); }
                else { assert!(crate::allocation_tests::fail_after(0, || fx.srv.fast_path_inject_flights(fx.slot, &slices) == NoMemory)); }
            }
            assert_eq!((fx.conn().cold.fast_path_full_until, fx.meta().exits), (until, 1));
        }
    }

    /// Flights that a return took along count like those of the stay itself.
    #[test]
    fn a_full_stay_that_began_with_flights_in_the_air_is_paid_for_to_the_octet() {
        let mut fx = Fx::cubic(false, 4 << 20);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.t += 5_000;
        fx.grow_cwnd_to(2 << 20);
        fx.srv.fast_path_set_max_flight_payload(0);
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        let acknowledged = fx.srv.acknowledged(fx.sid).unwrap();
        fx.t += 100;
        fx.srv.on_timeout(fx.t, 16).unwrap();
        assert_eq!(fx.srv.write(fx.sid, &[0x11; 8 * 1448]).unwrap(), 8 * 1448);
        while !drain_tx(&mut fx.srv, fx.t).is_empty() {}
        let (mut ext, mut buf) = ([FastPathExtractedFlight::default(); 8], vec![0u8; 8 * 1460]);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut ext, &mut buf), Some(8));
        fx.t += 50;
        assert!(matches!(fx.rx_ack(ext[1].seq_end), FastPathPipeRxOutcome::FastPureAck { .. }));
        let mut sent: Vec<_> = ext[2..].iter().map(|f| (f.seq_start, f.seq_end, vec![0x11; 1448])).collect();
        sent.extend(fill_up(&mut fx, 6));
        let slices: Vec<_> = sent.iter().map(|(start, end, data)| flight(*start, *end, fx.t, data, 0)).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == Done);
        assert_eq!(fx.conn().cold.fast_path_full_until, acknowledged + 2 * 1448 + 2 * 1_024 * 1448);
    }

    #[test]
    fn jumbo_9000_mtu_large_bdp_and_cubic_ca_fractional_gso() {
        // 1. Jumbo 9000 MTU scalar/GSO TX, Rack handoff, and re-graduation.
        let (mut fx, mtu_p) = (Fx::jumbo(2 << 20, 16 << 20), 8980u16);
        fx.t += 5_000;
        let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 16], vec![0u8; 131_072]);
        let p2k_seq = fx.cold_send_seq(&[0x55u8; 2000], 16_384);
        assert!(!fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 65_536)
            && fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext, &mut pbuf).is_none()
            && fx.srv.fast_path_candidate_with_flights_bounded_quick(fx.sid, 16, u16::MAX, 65_536));
        fx.t += 100; fx.cold_ack_wnd(p2k_seq.wrapping_add(2000), 32_768);
        fx.t += 100;
        let p1460_seq = fx.cold_send_seq(&[0x42u8; 1460], 16_384);
        assert!(fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 16_384));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext, &mut pbuf), Some(1));
        assert_eq!((ext[0].payload_len, ext[0].seg_mss), (1460, 1460));
        fx.t += 100;
        assert!(matches!(fx.rx_ack(p1460_seq.wrapping_add(1460)), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);

        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.arm(1, mtu_p);
        let mss = fx.hot().mss;
        assert_eq!(mss, 8948);
        fx.t += 100;
        let mut hdr = [0u8; 32];
        let prep = fx.prep_multi(u32::from(mss), mss, true, false, 0, &mut hdr).unwrap();
        assert_eq!(wire::parse(s2c_ip(), &finalize_partial_csum(&hdr, &vec![0x7Au8; 8948])).unwrap().payload.len(), 8948);
        let FastPathPipeTxOutcome::Fast { seq_end: sc_e, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(prep) else { panic!() };
        fx.t += 100;
        assert!(matches!(fx.rx_ack(sc_e), FastPathPipeRxOutcome::FastPureAck { acked_bytes: 8948, in_flight_segs: 0, .. }));

        fx.grow_cwnd_to(128 * 1024);
        fx.t += 100;
        let gso_tx_t = fx.t;
        let (g_s, g_e, _) = fx.tx_multi(7 * u32::from(mss), mss, true, true, 0);
        fx.t += 250;
        let part_e = g_s.wrapping_add(3 * u32::from(mss));
        assert!(matches!(fx.rx_ack(part_e), FastPathPipeRxOutcome::FastPureAck { acked_segs: 3, in_flight_segs: 1, .. }));
        let rem_len = 4 * usize::from(mss);
        let rem_payload: Vec<u8> = (0..rem_len).map(|i| (i & 0xff) as u8).collect();
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(part_e, g_e, gso_tx_t, &rem_payload, mss)]) == Done);
        assert_eq!(fx.conn().fast_path_test_rack_shape(), (1, 4, rem_len as u32, 4));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext, &mut pbuf), None);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, u16::MAX, &mut ext, &mut pbuf), Some(1));
        assert_eq!((ext[0].seq_start, ext[0].seq_end, ext[0].seg_mss, &pbuf[..rem_len]), (part_e, g_e, mss, &rem_payload[..]));
        fx.t += 200;
        assert!(matches!(fx.rx_ack(g_e), FastPathPipeRxOutcome::FastPureAck { acked_segs: 4, in_flight_segs: 0, .. }));

        // 2. Large-BDP 5 MiB & 16 MiB graduation and sustained 180-flight GSO.
        let win_16m = 16 << 20;
        let mut fx = Fx::jumbo(win_16m, 64 << 20);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.arm(1, mtu_p);
        fx.t += 5_000;
        fx.grow_cwnd_to(5 << 20);
        // After a stay that ended for want of flights the window has to fit them. With TSO they hold more.
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some() && fx.srv.fast_path_candidate_bounded_quick(fx.sid, 1460));
        fx.srv.slots[fx.sid.index()].as_mut().unwrap().connection.cold.fast_path_full_until = u64::MAX;
        assert!(!fx.srv.fast_path_candidate_bounded_quick(fx.sid, 1460));
        assert_eq!(fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 1024, 1460, 4 << 20, true), FastPathGraduateRejectReason::WindowExceedsFastCap);
        assert!(fx.srv.fast_path_candidate_bounded_quick(fx.sid, u16::MAX));
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, 1460, &mut ext[..8], &mut pbuf[..4096]), None);
        assert_eq!(fx.srv.fast_path_graduate_with_cold_flights(fx.sid, 1, mtu_p, u16::MAX, &mut ext[..8], &mut pbuf[..4096]), Some(0));
        fx.grow_cwnd_to(win_16m as u32);
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        fx.srv.slots[fx.sid.index()].as_mut().unwrap().connection.cold.fast_path_full_until = u64::MAX;
        assert!(!fx.srv.fast_path_candidate_bounded_quick(fx.sid, 1460) && fx.srv.fast_path_candidate_bounded_quick(fx.sid, u16::MAX));
        fx.arm(1, mtu_p);
        let gso_len = 7 * u32::from(mss);
        let mut ends: Vec<u32> = (0..180u16).map(|i| fx.tx_multi(gso_len, mss, i == 179, true, 0).1).collect();
        assert_eq!((fx.hot().flight_bytes(), fx.meta().in_flight_wire_segs), (180 * gso_len, 180 * 7));
        fx.t += 150;
        assert!(matches!(fx.rx_ack(ends[89]), FastPathPipeRxOutcome::FastPureAck { retired_flights: 90, in_flight_segs: 90, .. }));
        for _ in 0..20 { ends.push(fx.tx_multi(gso_len, mss, false, true, 0).1); }
        fx.t += 150;
        let last = *ends.last().unwrap();
        assert!(matches!(fx.rx_ack(last), FastPathPipeRxOutcome::FastPureAck { retired_flights: 110, in_flight_segs: 0, .. }) && fx.hot().fast_ok());

        // 3. CUBIC CA fractional-window GSO + single-flight fractional cwnd_limited growth.
        let mut fx = Fx::jumbo(2 << 20, 16 << 20);
        fx.srv.fast_path_set_max_flight_payload(u16::MAX);
        fx.arm(1, mtu_p);
        fx.t += 5_000;
        fx.grow_cwnd_to(10 * u32::from(mss));
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        fx.t += 1_000; fx.srv.on_timeout(fx.t, 16).unwrap();
        fx.srv.write(fx.sid, &vec![0x33u8; 9 * usize::from(mss)]).unwrap();
        let starts: Vec<u32> = drain_tx_sized(&mut fx.srv, fx.t, 16_384).iter().map(|(ip, b)| wire::parse_unchecked(*ip, b).unwrap().header.sequence).collect();
        for dup in 1..=3usize {
            fx.t += 200;
            fx.send_sack_dupacks(starts[0], (starts[1], starts[dup].wrapping_add(u32::from(mss))), 1, 0);
            let _ = drain_tx_sized(&mut fx.srv, fx.t, 16_384);
        }
        fx.t += 5_000; fx.cold_ack(starts[0].wrapping_add(9 * u32::from(mss)));
        assert!(fx.srv.transport_info(fx.sid).unwrap().ssthresh < 9 * u32::from(mss));
        fx.arm(1, mtu_p);
        let (mut first_frac, mut frac_rounds) = (None, 0u32);
        for _ in 0..25u32 {
            let lim = fx.srv.fast_path_tx_limits(fx.slot, fx.t).unwrap();
            if lim.cwnd % u32::from(mss) != 0 { first_frac.get_or_insert(lim.cwnd); frac_rounds += 1; }
            let (mut rem, max_segs, mut ranges) = (lim.cwnd / u32::from(mss), ((u32::from(u16::MAX) - 52) / u32::from(mss)).max(1), Vec::new());
            while rem > 0 {
                let take = rem.min(max_segs);
                let prep = fx.prep_multi(take * u32::from(mss), mss, rem == take, take >= 2, 65_536, &mut hdr).unwrap();
                if rem == take && lim.cwnd % u32::from(mss) != 0 { assert!(prep.cwnd_limited); }
                let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(prep) else { panic!() };
                ranges.push((seq_start, seq_end));
                rem -= take;
            }
            fx.t += 25_000;
            for (s, e) in ranges {
                let mut pos = s;
                while pos != e { pos = pos.wrapping_add(e.wrapping_sub(pos).min(u32::from(mss))); assert!(matches!(fx.rx_ack(pos), FastPathPipeRxOutcome::FastPureAck { .. })); }
            }
        }
        assert!(frac_rounds >= 5 && fx.srv.fast_path_tx_limits(fx.slot, fx.t).unwrap().cwnd > first_frac.unwrap() + u32::from(mss));

        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_some());
        fx.t += 1_000; fx.srv.on_timeout(fx.t, 16).unwrap();
        let rto_s = fx.cold_send_seq(&[0x44u8; 4000], 16_384);
        fx.t += 200_000; fx.srv.on_timeout(fx.t, 16).unwrap(); let _ = drain_tx_sized(&mut fx.srv, fx.t, 16_384);
        fx.t += 2_000_000; fx.srv.on_timeout(fx.t, 16).unwrap(); assert_eq!(drain_tx_sized(&mut fx.srv, fx.t, 16_384).len(), 1);
        fx.t += 10_000; fx.c_ts = fx.c_ts.wrapping_add(2210); fx.cold_ack(rto_s.wrapping_add(4000));
        fx.t += 1_000; fx.srv.on_timeout(fx.t, 16).unwrap();
        let seg1_s = fx.cold_send_seq(&vec![0x55u8; usize::from(mss)], 16_384);
        fx.t += 10_000; fx.cold_ack(seg1_s.wrapping_add(u32::from(mss)));
        fx.srv.slots[fx.sid.index()].as_mut().unwrap().connection.fast_path_test_set_cwnd(u32::from(mss) + 4000);
        let start_cwnd = fx.srv.transport_info(fx.sid).unwrap().cwnd;
        assert!(start_cwnd > u32::from(mss) && start_cwnd < 2 * u32::from(mss));
        fx.arm(1, mtu_p);
        assert!(!fx.prep_multi(u32::from(mss), mss, true, false, 0, &mut hdr).unwrap().cwnd_limited);
        let bulk = fx.prep_multi(u32::from(mss), mss, false, false, 65_536, &mut hdr).unwrap();
        assert!(bulk.cwnd_limited && bulk.seg_count == 1 && bulk.in_flight_segs == 1);
        let FastPathPipeTxOutcome::Fast { seq_end, .. } = fx.srv.fast_path_tx_multi_commit_pipelined(bulk) else { panic!() };
        assert!(pipe_slot_cc_active(&fx.hot()));
        fx.t += 10_000;
        assert!(matches!(fx.rx_ack(seq_end), FastPathPipeRxOutcome::FastPureAck { .. }) && fx.srv.fast_path_tx_limits(fx.slot, fx.t).unwrap().cwnd > start_cwnd);
    }

    /// Both paths give cwnd the same growth, ACK by ACK, against a peer whose ACKs announce less
    /// than cwnd because its application has read only half. cwnd reaches the window and stays. It
    /// grows as well if it starts just above the window and neither has room for one more segment.
    #[test]
    fn both_paths_grow_cwnd_alike_when_acks_announce_less_than_cwnd() {
        use crate::CongestionAlgorithm::{Cubic, Reno};
        let algorithms = [(Cubic, false), (Cubic, true), (Reno, false)];
        for (algorithm, near, per_ack) in algorithms.into_iter().flat_map(|a| [(a, false, 1000), (a, false, 2), (a, true, 1000), (a, true, 2)]) {
            let cap = 1 << 20;
            let start = |fast: bool| {
                let mut cc = fp_cfg(true, false);
                (cc.connection.receive_capacity, cc.connection.send_capacity, cc.max_buffer_bytes) = (cap, cap, 8 * cap);
                let mut sc = cubic_cfg(true, algorithm.1, cap);
                (sc.connection.congestion_algorithm, sc.connection.ratelimited_increase) = (algorithm.0, true);
                let mut fx = Fx::new(cc, sc);
                let info = fx.srv.transport_info(fx.sid).unwrap();
                let (mss, shift) = (info.mss, info.send_window_scale);
                let full = ((40 * mss + mss / 2) >> shift) << shift;
                fx.peer_wnd = (full >> shift) as u16;
                let ack = fx.c_ack; fx.cold_ack(ack);
                if near { fx.srv.slots[fx.sid.index()].as_mut().unwrap().connection.fast_path_test_set_cwnd(full + mss / 4); }
                if fast { fx.arm(1, 1480); }
                (fx, mss, shift, full)
            };
            let ((mut fast, mss, shift, full), (mut cold, ..)) = (start(true), start(false));
            let mut trace = [&fast, &cold].map(|fx| vec![fx.srv.transport_info(fx.sid).unwrap().cwnd]);
            for _ in 0..80 {
                let mut ends = Vec::new();
                while let Some(lim) = fast.srv.fast_path_tx_limits(fast.slot, fast.t) {
                    if lim.flight_bytes + mss > lim.cwnd.min(lim.snd_wnd) { break; }
                    ends.push(fast.tx_multi(mss, mss as u16, false, false, 65_536).1);
                }
                let _ = cold.srv.write(cold.sid, &[0x5A; 100_000]);
                let sent: Vec<u32> = drain_tx_sized(&mut cold.srv, cold.t, 2048).iter().map(|(ip, b)| {
                    let p = wire::parse_unchecked(*ip, b).unwrap();
                    p.header.sequence.wrapping_add(p.payload.len() as u32)
                }).collect();
                assert_eq!((ends.len(), sent.len() as u32), (sent.len(), trace[0].last().unwrap().min(&full) / mss));
                for fx in [&mut fast, &mut cold] { fx.t += 200; }
                // An ACK for every second segment or for the whole flight, then the window of the read.
                let last = ends.len() - 1;
                let acks = (per_ack..last + 1).step_by(per_ack).map(|n| n - 1).chain([last]);
                for (i, unread) in acks.map(|i| (i, i as u32 + 1)).chain([(last, 0)]) {
                    for fx in [&mut fast, &mut cold] { fx.peer_wnd = ((full - unread * mss / 2) >> shift) as u16; }
                    assert!(matches!(fast.rx_ack(ends[i]), FastPathPipeRxOutcome::FastPureAck { .. }));
                    cold.cold_ack(sent[i]);
                    trace[0].push(fast.srv.fast_path_tx_limits(fast.slot, fast.t).unwrap().cwnd);
                    trace[1].push(cold.srv.transport_info(cold.sid).unwrap().cwnd);
                }
            }
            assert!(fast.hot().fast_ok() && !cold.srv.fast_path_slot_hot(cold.slot).is_some_and(HotFastPathConn::fast_ok));
            assert_eq!(trace[0], trace[1]);
            let end = *trace[0].last().unwrap();
            assert!((full..=2 * full).contains(&end) && end > trace[0][0], "{algorithm:?} (HyStart), {per_ack} segments per ACK: cwnd {} -> {end}, window {full}", trace[0][0]);
        }
    }

    /// cwnd grows the same, ACK by ACK, in a flow that changes path with segments in flight: it
    /// leaves the fast path in one round trip and returns to it in the next.
    #[test]
    fn cwnd_grows_alike_when_a_flow_changes_path_in_flight() {
        for hystart in [false, true] {
            let start = || {
                let mut fx = Fx::cubic(hystart, 1 << 20);
                let (mss, shift) = (u32::from(fx.hot().mss), fx.srv.transport_info(fx.sid).unwrap().send_window_scale);
                let full = ((40 * mss + mss / 2) >> shift) << shift;
                fx.peer_wnd = (full >> shift) as u16;
                let ack = fx.c_ack;
                assert!(matches!(fx.rx_ack(ack), FastPathPipeRxOutcome::FastPureAck { .. }));
                (fx, mss, shift, full)
            };
            let ((mut stays, mss, shift, full), (mut moves, ..)) = (start(), start());
            let cwnd = |fx: &Fx| fx.srv.transport_info(fx.sid).unwrap().cwnd;
            let payload = vec![0x5A; mss as usize];
            let (mut ext, mut pbuf) = ([FastPathExtractedFlight::default(); 64], vec![0u8; 64 * 1460]);
            for round in 0..40 {
                let count = cwnd(&stays).min(full) / mss;
                let leaves = round % 2 == 0;
                if !leaves { let _ = moves.srv.fast_path_invalidate_slot(moves.slot); }
                assert_eq!(moves.hot().fast_ok(), leaves);
                let base = stays.c_ack;
                assert_eq!(moves.c_ack, base);
                for _ in 0..count { stays.tx_multi(mss, mss as u16, false, false, 0); }
                if leaves {
                    for _ in 0..count { moves.tx_multi(mss, mss as u16, false, false, 0); }
                } else {
                    moves.srv.write(moves.sid, &payload.repeat(count as usize)).unwrap();
                    assert_eq!(drain_tx_sized(&mut moves.srv, moves.t, 2048).len() as u32, count);
                    assert_eq!(moves.srv.fast_path_graduate_with_cold_flights(moves.sid, 1, 1480, 1460, &mut ext, &mut pbuf), Some(count as usize));
                }
                let sent_at = stays.t;
                for fx in [&mut stays, &mut moves] { fx.t += 200; }
                for acked in 1..=count {
                    if leaves && acked == count / 2 {
                        let rest: Vec<_> = (acked - 1..count).map(|i| flight(base.wrapping_add(i * mss), base.wrapping_add((i + 1) * mss), sent_at, &payload, 0)).collect();
                        assert!(moves.srv.fast_path_inject_flights(moves.slot, &rest) == Done && !moves.hot().fast_ok());
                    }
                    let ack = base.wrapping_add(acked * mss);
                    for fx in [&mut stays, &mut moves] {
                        fx.peer_wnd = ((full - acked * mss / 2) >> shift) as u16;
                        if fx.hot().fast_ok() {
                            assert!(matches!(fx.rx_ack(ack), FastPathPipeRxOutcome::FastPureAck { .. }));
                        } else {
                            fx.cold_ack(ack);
                            fx.c_ack = ack;
                        }
                    }
                    assert_eq!(cwnd(&stays), cwnd(&moves), "hystart {hystart}, round {round}, ACK {acked} of {count}");
                }
                // The next flight ends at the whole window again.
                for fx in [&mut stays, &mut moves] {
                    let ack = fx.c_ack;
                    fx.peer_wnd = (full >> shift) as u16;
                    if fx.hot().fast_ok() { assert!(matches!(fx.rx_ack(ack), FastPathPipeRxOutcome::FastPureAck { .. })); } else { fx.cold_ack(ack); }
                }
                if !moves.hot().fast_ok() { moves.arm(1, 1480); }
            }
            assert!((full..=2 * full).contains(&cwnd(&stays)), "cwnd {}, window {full}", cwnd(&stays));
        }
    }

    #[test]
    fn parked_cold_input_drops_and_sync_from_hot_fails_closed() {
        // 1. Parked sync_pending drops cold batch & single input without mutating stale conn.
        let mut fx = Fx::armed(true, false);
        let cold_rcv0 = fx.conn().fast_path_test_receive_next();
        fx.t += 100;
        assert!(matches!(fx.rx_data(b"0123456789abcdef"), FastPathPipeRxOutcome::FastData { .. }));
        let (r_s, r_e, _) = fx.tx(64);
        let t_tx = fx.t;
        fx.t += 50;
        let segs: Vec<Vec<u8>> = [(0u32, ACK, b"stale-seg-000000"), (16, ACK, b"stale-seg-111111"), (32, ACK | PSH, b"stale-seg-222222")]
            .iter().enumerate().map(|(i, &(off, fl, body))| build_cli_seg(cold_rcv0.0.wrapping_add(off), fx.c_ack, fl, fx.peer_wnd, Some((fx.c_ts + i as u32, 0)), body)).collect();
        let mut batch: Vec<_> = segs.iter().map(|s| crate::BatchSegment {
            ip: c2s_ip(), traffic_class: 0, tcp: s, metadata: Default::default(), backing: Some(crate::RxFrame::copy_from_slice(s)), rss_hash: 0,
        }).collect();
        let sum = fx.srv.input_batch(fx.t, &mut batch).unwrap();
        assert_eq!((sum.processed, sum.dropped, fx.srv.drop_counts()[crate::DropReason::FastPathSyncPending]), (0, 3, 3));
        assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.conn().fast_path_test_receive_next() == cold_rcv0);
        fx.t += 50;
        let single = build_cli_seg(cold_rcv0.0, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((fx.c_ts + 3, 0)), b"single-stale-pkt");
        let mut backing = Some(crate::RxFrame::copy_from_slice(&single));
        assert_eq!(fx.srv.input_ipv4_tcp_with_hash(fx.t, CLIENT_IP, SERVER_IP, 0, 0, &single, Some(&mut backing), Default::default()).unwrap(), crate::InputDisposition::Dropped);
        assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathSyncPending], 4);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(r_s, r_e, t_tx, &[0x55u8; 64], 0)]) == Done);
        assert!(!fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.conn().fast_path_test_receive_next() == Seq(fx.c_seq) && fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind] == 0);

        // 2. Fail-closed abort on backward/refused reset_start (empty queue, non-empty queue, live inject).
        let assert_aborted = |fx: &Fx, expected_rcv: Seq| {
            assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind], 1);
            assert!(!fx.hot().fast_ok() && !fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.srv.fast_path_slot_is_closed(fx.slot));
            assert_eq!((fx.srv.fast_path_active_count(), fx.srv.fast_path_live, fx.srv.state(fx.sid).unwrap(), fx.conn().close_reason(), fx.conn().fast_path_test_receive_next()), (0, 0, State::Closed, Some(crate::CloseReason::Aborted), expected_rcv));
        };
        let mut fx = Fx::armed(true, false);
        fx.t += 100;
        assert!(matches!(fx.rx_data(&[0x11u8; 64]), FastPathPipeRxOutcome::FastData { .. }) && fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).is_some());
        fx.arm(1, 1480);
        let rcv_b = fx.conn().fast_path_test_receive_next();
        fx.srv.hot_fast_path[fx.sid.index()].rcv_nxt = rcv_b.0.wrapping_sub(32);
        assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(fx.sid.index(), FastPathExitReason::ApiControl).is_none());
        assert_aborted(&fx, rcv_b);
        assert!(drain_tx(&mut fx.srv, fx.t + 10).iter().any(|(ip, s)| wire::parse_unchecked(*ip, s).is_ok_and(|p| p.header.flags & wire::RST != 0)));

        let mut fx2 = Fx::armed(true, false);
        let h0 = fx2.hot();
        assert!(fx2.srv.fast_path_sync_to_cold_slot(fx2.slot as usize).is_some());
        fx2.t += 100;
        fx2.srv.input(fx2.t, c2s_ip(), &build_cli_seg(h0.rcv_nxt, h0.snd_nxt, ACK | PSH, h0.peer_wnd_wire, Some((h0.ts_recent.wrapping_add(1), 0)), &[0x22u8; 32])).unwrap();
        let rcv_b2 = fx2.conn().fast_path_test_receive_next();
        let mut corrupt = h0;
        (corrupt.rcv_nxt, corrupt.hot_flags) = (rcv_b2.0.wrapping_add(16), corrupt.hot_flags | FAST_PATH_OK);
        fx2.srv.hot_fast_path[fx2.sid.index()] = corrupt;
        fx2.srv.record_fast_path_graduation(fx2.sid.index());
        // It waits for the 16 octets behind the queue; a handover without them ends it.
        assert!(fx2.srv.fast_path_sync_to_cold_slot_with_reason(fx2.sid.index(), FastPathExitReason::ApiControl).is_none());
        assert!(fx2.srv.fast_path_slot_sync_pending(fx2.slot) && !fx2.srv.fast_path_slot_is_closed(fx2.slot));
        assert_eq!(fx2.srv.fast_path_inject_flights(fx2.slot, &[]), Contradiction);
        assert_aborted(&fx2, rcv_b2);

        let mut fx3 = Fx::armed(true, false);
        fx3.t += 100;
        assert!(matches!(fx3.rx_data(&[0x33u8; 32]), FastPathPipeRxOutcome::FastData { .. }));
        let (r_s, r_e, _) = fx3.tx(64);
        assert!(fx3.srv.fast_path_sync_to_cold_slot(fx3.sid.index()).is_none());
        let cold_rcv = fx3.conn().fast_path_test_receive_next();
        fx3.srv.hot_fast_path[fx3.sid.index()].rcv_nxt = cold_rcv.0.wrapping_sub(16);
        assert!(fx3.srv.fast_path_inject_flights(fx3.slot, &[flight(r_s, r_e, fx3.t, &[0x77u8; 64], 0)]) == Contradiction);
        assert_aborted(&fx3, cold_rcv);
        assert_eq!(fx3.conn().fast_path_test_last_rewind_abort_route(), Some(FastPathRewindAbortRoute::DeltaUnderflow));
    }

    /// Flights that contradict each other or the sequence state fit no better the next time, so
    /// the handover ends the connection, with a reset at its live sequence number.
    #[test]
    fn contradicting_flights_abort_the_connection() {
        type Offer = for<'a> fn([FastPathFlightSlice<'a>; 2]) -> Vec<FastPathFlightSlice<'a>>;
        let offers: [(&str, Offer); 8] = [
            ("none", |_| vec![]),
            ("first missing", |[_, b]| vec![b]),
            ("last missing", |[a, _]| vec![a]),
            ("swapped", |[a, b]| vec![b, a]),
            ("twice", |[a, b]| vec![a, b, b]),
            ("payload short", |[a, b]| vec![FastPathFlightSlice { payload: &a.payload[1..], ..a }, b]),
            ("payload empty", |[a, b]| vec![FastPathFlightSlice { payload: &[], seq_end: a.seq_start, ..a }, a, b]),
            ("one byte late", |[a, b]| {
                vec![FastPathFlightSlice { seq_start: a.seq_start.wrapping_add(1), seq_end: a.seq_end.wrapping_add(1), ..a }, b]
            }),
        ];
        let assert_aborted = |mut fx: Fx, end: u32, label: &str| {
            assert!(fx.srv.fast_path_slot_is_closed(fx.slot), "{label}: still open");
            assert_eq!(fx.conn().close_reason(), Some(crate::CloseReason::Aborted), "{label}");
            assert!(!fx.hot().fast_ok() && !fx.hot().has_flight() && fx.srv.fast_path_live == 0, "{label}");
            let drops = fx.srv.drop_counts();
            assert_eq!((drops[crate::DropReason::FastPathFlightMismatch], drops[crate::DropReason::FastPathRxRewind]), (1, 0), "{label}");
            let rst = drain_tx(&mut fx.srv, fx.t + 10).into_iter().find_map(|(ip, b)| {
                wire::parse_unchecked(ip, &b).ok().filter(|p| p.header.flags & wire::RST != 0).map(|p| p.header.sequence)
            });
            assert_eq!(rst, Some(end), "{label}");
        };
        let (p1, p2) = ([0x5au8; 64], [0x5bu8; 32]);
        for parked in [false, true] {
            for (label, offer) in offers {
                let mut fx = Fx::armed(true, false);
                fx.t += 100;
                let ((s1, e1, _), (s2, e2, _)) = (fx.tx(64), fx.tx(32));
                if parked { assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_none() && fx.meta().sync_pending); }
                let flights = offer([flight(s1, e1, fx.t, &p1, 0), flight(s2, e2, fx.t, &p2, 0)]);
                assert_eq!(fx.srv.fast_path_inject_flights(fx.slot, &flights), Contradiction, "{label}");
                assert_aborted(fx, e2, label);
            }
        }

        // The stack knows of no flight.
        let mut fx = Fx::armed(true, false);
        fx.t += 100;
        let (s, e, _) = fx.tx(64);
        fx.t += 50;
        assert!(matches!(fx.rx_ack(e), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        assert_eq!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(s, e, fx.t, &p1, 0)]), Contradiction);
        assert_aborted(fx, e, "acknowledged");

        // Bytes were queued behind the flights' back, as if the slot had not been parked.
        let mut fx = Fx::armed(true, false);
        fx.t += 100;
        let (s, e, _) = fx.tx(64);
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_none());
        fx.srv.fast_path_set_sync_pending(fx.slot as usize, false);
        assert_eq!(fx.srv.write(fx.sid, b"early").unwrap(), 5);
        fx.srv.fast_path_set_sync_pending(fx.slot as usize, true);
        assert_eq!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(s, e, fx.t, &p1, 0)]), Contradiction);
        assert_aborted(fx, e, "bytes queued");
    }

    #[test]
    fn a_failed_handover_settles_the_pool_after_purging_staged_flights() {
        let mut fx = Fx::armed(true, false);
        let (start, mid, _) = fx.tx(1);
        let (_, end, _) = fx.tx(1);
        let flights = [flight(start, mid, fx.t, b"a", 0), flight(mid, end, fx.t, &[], 0)];
        // The surplus drops one reference. Only the purge releases the other.
        let chunk = fx.srv.fast_path_copy_tx_chunk(b"bc").unwrap();
        let first = fx.srv.tx_store_mut().dup(&chunk);
        let mut spans = [(first, 0, 1), (chunk, 1, 1)].into_iter();
        assert_eq!(fx.srv.fast_path_inject_tx(fx.slot, &flights, 1, (0, 0), &mut spans), Contradiction);
        assert_eq!((spans.len(), fx.conn().close_reason()), (0, Some(crate::CloseReason::Aborted)));
        assert_eq!(fx.srv.tx_pool_live(), usize::from(fx.srv.tx_store().tail_remaining() != 0));
        assert_eq!(fx.srv.fast_path_tx_charged(), fx.srv.tx_store().storage_bytes());
        fx.srv.assert_charge_balanced(0, false);
    }

    #[test]
    fn a_surplus_range_aborts_the_handover_and_leaves_the_rest_to_the_caller() {
        let mut fx = Fx::armed(true, false);
        let (start, end, _) = fx.tx(1);
        let flights = [flight(start, end, fx.t, &[], 0)];
        let chunk = fx.srv.fast_path_copy_tx_chunk(b"abc").unwrap();
        let mut store = fx.srv.tx_store_mut();
        let first = store.dup(&chunk);
        let extra = store.dup(&chunk);
        assert_eq!(store.arena().references(&chunk), 3);
        let mut spans = [(first, 0, 1), (extra, 1, 1), (chunk, 2, 1)].into_iter();

        // The first range fills the flight. The stack discovers the surplus on its next pull.
        assert_eq!(fx.srv.fast_path_inject_tx(fx.slot, &flights, 1, (0, 0), &mut spans), Contradiction);
        assert_eq!(fx.conn().close_reason(), Some(crate::CloseReason::Aborted));
        let (last, offset, len) = spans.next().unwrap();
        assert_eq!((offset, len, spans.len()), (2, 1, 0));
        assert_eq!(fx.srv.tx_store().arena().references(&last), 1);
        assert_eq!(fx.srv.tx_store_mut().release_drop(last), 3);
        fx.srv.fast_path_tx_released();

        fx.srv.release(fx.sid).unwrap();
        drain_tx(&mut fx.srv, fx.t);
        assert_eq!((fx.srv.tx_pool_live(), fx.srv.tx_pool_bytes(), fx.srv.buffer_bytes()), (0, 0, 0));
    }

    /// While a connection is parked, the newest of its state is with the adapter. A call that would
    /// work on what the general path has of it is refused and changes nothing, so the handover
    /// still succeeds. What depends on none of that state works as ever.
    #[test]
    fn calls_on_a_parked_connection_leave_its_handover_possible() {
        type Call = fn(&mut Endpoint, ConnectionId) -> Result<(), crate::EndpointError>;
        let refused: [(&str, Call); 30] = [
            ("write", |e, id| e.write(id, b"early").map(drop)),
            ("write_shared", |e, id| e.write_shared(id, crate::Payload::from_vec(vec![1; 9]), false, false, None).map(drop)),
            ("write_urgent", |e, id| e.write_urgent(id, b"!").map(drop)),
            ("prepare_write_admission", |e, id| e.prepare_write_admission(id, 9, None, Default::default()).map(drop)),
            ("finish_send", |e, id| e.finish_send(id, 0, false, true, true)),
            ("flush", |e, id| e.flush(id).map(drop)),
            ("record_send_backpressure", |e, id| e.record_send_backpressure(id)),
            ("read", |e, id| e.read(id, &mut [0; 8]).map(drop)),
            ("read_terminal", |e, id| e.read_terminal(id, &mut [0; 8]).map(drop)),
            ("read_with_state", |e, id| e.read_with_state(id, &mut [0; 8], None).map(drop)),
            ("read_frames_with_state", |e, id| e.read_frames_with_state(id, &mut [None], None).map(drop)),
            ("stream_io", |e, id| e.stream_io(id).map(drop)),
            ("shutdown", |e, id| e.shutdown(id)),
            ("close", |e, id| e.close(id)),
            ("set_nagle", |e, id| e.set_nagle(id, false)),
            ("set_cork", |e, id| e.set_cork(id, true)),
            ("set_send_buffer", |e, id| e.set_send_buffer(id, 9_000)),
            ("set_receive_buffer", |e, id| e.set_receive_buffer(id, 9_000)),
            ("set_rx_timestamp_capacity", |e, id| e.set_rx_timestamp_capacity(id, 4)),
            ("set_tx_timestamp_capacity", |e, id| e.set_tx_timestamp_capacity(id, 4)),
            ("set_user_mss", |e, id| e.set_user_mss(id, Some(900))),
            ("lower_mss", |e, id| e.lower_mss(id, 900)),
            ("set_route_mtu", |e, id| e.set_route_mtu(e.now, id, Some(1_400))),
            ("set_search_aging", |e, id| e.set_search_aging(e.now, id, crate::SearchAging::Infinity)),
            ("set_user_timeout", |e, id| e.set_user_timeout(id, 9_000_000)),
            ("set_application_timeout", |e, id| e.set_application_timeout(id, Some(9_000_000))),
            ("set_keepalive", |e, id| e.set_keepalive(id, Some(Default::default()))),
            ("set_handshake_retransmission_limit", |e, id| e.set_handshake_retransmission_limit(id, None)),
            ("set_fast_open_write_pending", |e, id| e.set_fast_open_write_pending(id, false)),
            ("release", |e, id| e.release(id)),
        ];
        let served: [(&str, Call); 14] = [
            ("state", |e, id| e.state(id).map(drop)),
            ("stream_state", |e, id| e.stream_state(id).map(drop)),
            ("send_progress", |e, id| e.send_progress(id).map(drop)),
            ("transport_info", |e, id| e.transport_info(id).map(drop)),
            ("peek", |e, id| e.peek(id, &mut [0; 8]).map(drop).or(Ok(()))),
            ("set_mark", |e, id| e.set_mark(id, 7)),
            ("set_dscp", |e, id| e.set_dscp(id, 7)),
            ("set_hop_limit", |e, id| e.set_hop_limit(id, 7)),
            ("set_reuse_address", |e, id| e.set_reuse_address(id, true)),
            ("set_lingering", |e, id| e.set_lingering(id, true)),
            ("next_tx_timestamp", |e, id| e.next_tx_timestamp(id).map(drop)),
            ("discard_tx_timestamp_request", |e, id| e.discard_tx_timestamp_request(id, 7)),
            ("cancel_tx_timestamps", |e, id| e.cancel_tx_timestamps(id)),
            ("poll_transmit", |e, _| {
                e.output.push(0);
                assert!(drain_tx(e, e.now).is_empty() && !e.has_pending_output());
                Ok(())
            }),
        ];
        let reply = [0x5au8; 64];
        let mut cfg = fp_cfg(true, false);
        cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        // The call itself parks a connection that still is on the fast path.
        for parked in [true, false] {
            for (calls, ok) in [(&refused[..], false), (&served[..], true)] {
                for (label, call) in calls {
                    let mut fx = Fx::new(fp_cfg(true, false), cfg.clone());
                    fx.arm(1, 1480);
                    fx.t += 100;
                    assert!(matches!(fx.rx_data(b"request"), FastPathPipeRxOutcome::FastData { .. }));
                    let (s, e, _) = fx.tx(64);
                    assert_eq!(fx.slot, 0);
                    if parked { assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_none() && fx.meta().sync_pending); }
                    let before = fx.conn().fast_path_test_pipe_state();
                    let bytes = fx.srv.buffer_bytes();
                    let result = call(&mut fx.srv, fx.sid);
                    let refusal = if *label == "release" { crate::Error::InvalidState.into() } else { crate::EndpointError::FastPathPending };
                    assert_eq!(result, if ok { Ok(()) } else { Err(refusal) }, "{label}");
                    assert!(fx.conn().fast_path_test_pipe_state() == before && fx.srv.buffer_bytes() == bytes, "{label}");
                    assert_eq!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(s, e, fx.t, &reply, 0)]), Done, "{label}");
                    fx.t += 50;
                    fx.cold_ack(e);
                    let progress = fx.srv.send_progress(fx.sid).unwrap();
                    assert_eq!((fx.srv.state(fx.sid), progress.acknowledged), (Ok(State::Established), progress.queued_end), "{label}");
                }
            }
        }

        // An abort needs no handover.
        let mut fx = Fx::armed(true, false);
        fx.t += 100;
        fx.tx(64);
        assert!(fx.srv.fast_path_invalidate_slot(fx.slot).is_none());
        fx.srv.advance_clock(fx.t).unwrap();
        fx.srv.abort(fx.sid).unwrap();
        fx.srv.release(fx.sid).unwrap();
        drain_tx(&mut fx.srv, fx.t);
        assert!(!fx.srv.connection_exists(fx.sid) && fx.srv.fast_path_live == 0);
    }

    #[test]
    fn an_exit_with_unread_data_in_the_queue_resets_nothing() {
        // The queue reaches the fast `rcv_nxt`: the connection leaves at once.
        let mut fx = Fx::armed(true, false);
        fx.t += 100;
        fx.arm_over_unread(b"read later");
        let left = fx.srv.fast_path_sync_to_cold_slot_with_reason(fx.sid.index(), FastPathExitReason::MemoryPressure);
        assert!(!fx.srv.fast_path_slot_is_closed(fx.slot), "an exit reset a connection that has unread data");
        assert!(left.is_some() && fx.conn().fast_path_test_receive_next() == Seq(fx.c_seq));
        let mut got = [0u8; 64];
        assert_eq!(fx.srv.read(fx.sid, &mut got).unwrap(), 10);
        assert_eq!((&got[..10], fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind]), (&b"read later"[..], 0));

        // The adapter holds what came after: the connection waits for it, parked, with a flight or
        // without one.
        for flight_len in [0u16, 64] {
            let mut fx = Fx::armed(true, false);
            fx.t += 100;
            fx.arm_over_unread(b"read later");
            fx.t += 100;
            assert!(matches!(fx.rx_data(b"and this"), FastPathPipeRxOutcome::FastData { .. }));
            if flight_len != 0 { fx.tx(flight_len); }
            assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(fx.sid.index(), FastPathExitReason::MemoryPressure).is_none());
            assert!(!fx.srv.fast_path_slot_is_closed(fx.slot), "an exit reset a connection whose data is in both places");
            assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind] == 0);

            // Its timers are the adapter's until then.
            fx.srv.on_timeout(fx.t + 60_000_000, 16).unwrap();
            assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && drain_tx(&mut fx.srv, fx.t + 60_000_000).is_empty());
        }
    }

    fn frames(parts: &[&[u8]]) -> Vec<Option<crate::RxFrame>> { parts.iter().map(|p| Some(crate::RxFrame::copy_from_slice(p))).collect() }

    /// A segment larger than all before it changes how much window the memory backs, even where the
    /// window has no room to grow. The view has to show that, too.
    #[test]
    fn the_receive_view_follows_what_a_segment_measures() {
        let mut cfg = fp_cfg(true, false);
        (cfg.connection.receive_capacity, cfg.connection.receive_capacity_max) = (16_384, 65_536);
        let mut fx = Fx::new(fp_cfg(true, false), cfg);
        fx.arm(1, 1480);
        let state = |fx: &Fx| (fx.conn().fast_path_test_measured().1, fx.conn().receive_ssthresh());
        let (mut grown, mut only_measured) = (0, 0);
        for len in (540..1_440).step_by(60) {
            for _ in 0..12 {
                fx.t += 100;
                let before = state(&fx);
                assert!(matches!(fx.rx_data(&vec![7; len]), FastPathPipeRxOutcome::FastData { .. }), "{len}");
                let after = state(&fx);
                grown += usize::from(after.1 != before.1);
                only_measured += usize::from(after.0 != before.0 && after.1 == before.1);
                assert!(fx.srv.fast_path_receive_view_is_current(fx.slot as usize), "{len}: {before:?} {after:?}");
                fx.tx(64);
                fx.t += 100;
                let ack = fx.hot().snd_nxt;
                assert!(matches!(fx.rx_ack(ack), FastPathPipeRxOutcome::FastPureAck { .. }), "{len}");
            }
        }
        assert!(grown != 0 && only_measured != 0, "grown {grown} times, measured without that {only_measured} times");
    }

    /// A heap frame may hold many payloads or be a smaller copy, and of the first frame a part may
    /// have been read, so neither is measured.
    #[test]
    fn unread_data_is_measured_by_segments_as_they_came() {
        static LEAKED: ntcp_buffer::RxFrameVtable = ntcp_buffer::RxFrameVtable { release: |_, _| {} };
        let device = |len: usize| {
            let bytes = vec![7u8; len].leak();
            // SAFETY: the bytes are leaked, and nobody else knows of them.
            unsafe { crate::RxFrame::from_raw_parts(core::ptr::NonNull::from(&mut *bytes).cast(), len as u32, 2_048, &LEAKED, core::ptr::null_mut(), 0) }
        };
        let heap = |len: usize| crate::RxFrame::from_vec(vec![7u8; len]);
        let entry = crate::rx_queue::RX_ENTRY_TRUESIZE as u32;
        type Case = (&'static str, Vec<crate::RxFrame>, Option<(u16, (u32, u32))>);
        let cases: [Case; 4] = [
            ("heap frames", vec![heap(40), heap(1_200), heap(1_200)], None),
            ("a first frame", vec![device(900)], None),
            ("a device's frame", vec![heap(1_200), device(1_000), heap(1_200)], Some((1_000, (1_000, 2_048 + entry)))),
            ("the largest one", vec![device(1_200), device(900), device(1_100), device(700)], Some((1_100, (1_100, 2_048 + entry)))),
        ];
        for (case, unread, expected) in cases {
            let mut fx = Fx::armed(true, false);
            for frame in &unread {
                fx.t += 100;
                assert!(matches!(fx.rx_data(frame), FastPathPipeRxOutcome::FastData { .. }), "{case}");
            }
            let before = fx.conn().fast_path_test_measured();
            assert_eq!(before.0, 536, "{case}");
            let mut unread: Vec<_> = unread.into_iter().map(Some).collect();
            assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, 0, fx.t), Done, "{case}");
            assert_eq!(fx.conn().fast_path_test_measured(), expected.unwrap_or(before), "{case}");
        }
    }

    /// What is unread on the fast path goes to the stack with room that only the group has.
    #[test]
    fn unread_frames_of_a_member_go_to_the_stack_with_the_room_of_the_group() {
        let mut fx = Fx::armed(true, false);
        for _ in 0..3 {
            fx.t += 100;
            assert!(matches!(fx.rx_data(&[7; 1_000]), FastPathPipeRxOutcome::FastData { .. }));
        }
        let held = fx.srv.buffer_bytes() + fx.srv.reserve_bytes();
        let high = held + 100_000;
        let group = crate::SharedBufferMemory::new(2, crate::BufferMemory { low: high - 2, pressure: high - 1, high }, 0).unwrap();
        fx.srv.share_buffer_memory(&group, 0).unwrap();
        assert_eq!(fx.srv.buffer_share(), held);
        let mut unread: Vec<_> = (0..3).map(|_| Some(crate::RxFrame::from_vec(vec![7; 1_000]))).collect();
        assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, 0, fx.t), Done);
        assert!(group.buffer_bytes() >= held + 3_000);
        assert_eq!(fx.srv.read(fx.sid, &mut [0; 4_000]).unwrap(), 3_000);
    }

    /// What an unread segment keeps of a device's memory in the two tests below.
    const UNREAD_FRAME: u32 = 2_048;

    /// Sends a reply while `unread` segments wait, and the peer acknowledges it. Gives the window the
    /// reply offers, and its right edge.
    fn reply_over_unread(fx: &mut Fx, unread: u16) -> (u32, u32) {
        let mut hdr = [0u8; 32];
        fx.t += 100;
        let sent = fx.srv.fast_path_tx_reply_pipelined(
            fx.slot, fx.t as u32, (fx.t / 1000) as u32, 64, u32::from(unread) * UNREAD_FRAME, unread, &mut hdr,
        );
        let FastPathPipeTxOutcome::Fast { seq_end, .. } = sent else { panic!("{sent:?}") };
        let shift = (fx.hot().hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF;
        let window = u32::from(u16::from_be_bytes([hdr[14], hdr[15]])) << shift;
        fx.t += 100;
        assert!(matches!(fx.rx_ack(seq_end), FastPathPipeRxOutcome::FastPureAck { .. }));
        (window, be_u32(&hdr, 8).wrapping_add(window))
    }

    /// The stack receives a segment that takes `UNREAD_FRAME` octets, and the application reads it.
    fn receive_on_the_general_path(fx: &mut Fx, payload: &[u8]) {
        fx.t += 100;
        let packet = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, None, payload);
        let frame = make_mbuf(&packet, UNREAD_FRAME as usize);
        fx.srv.input_frame(fx.t, c2s_ip(), 0, Default::default(), frame, Default::default()).unwrap();
        assert_eq!(fx.srv.read(fx.sid, &mut [0; 2_048]).unwrap(), payload.len());
        let _ = drain_tx(&mut fx.srv, fx.t);
    }

    /// The receive tuning raises the capacity for an application that reads fast, but small segments
    /// do not raise `rcv_ssthresh`. The window over unread data stays within that, though the memory
    /// has room for more: without unread data no more is offered either, so the right edge would move
    /// back with the first reply after all is read.
    #[test]
    fn a_fast_window_over_unread_data_stays_within_rcv_ssthresh() {
        const SSTHRESH: usize = 20_000;
        let mut cfg = fp_cfg(false, false);
        (cfg.connection.receive_capacity, cfg.connection.receive_capacity_max) = (SSTHRESH, 4 << 20);
        let mut fx = Fx::new(fp_cfg(false, false), cfg);
        // Uses up what the handshake offered beyond the last whole unit of the window field.
        receive_on_the_general_path(&mut fx, &[7; 100]);
        fx.arm(1, 1480);
        // A unit is 128 octets.
        assert_eq!((fx.hot().hot_flags >> FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF, 7);
        let offered = SSTHRESH as u32 / 128 * 128;
        let (mut edge, mut back, mut above) = (None::<u32>, 0, 0);
        // `segments` arrive, and `unread` are left when the reply leaves. Gives its window.
        let mut turn = |fx: &mut Fx, segments: usize, unread: u16| {
            for _ in 0..segments {
                fx.t += 100;
                assert!(matches!(fx.rx_data(&[7; 100]), FastPathPipeRxOutcome::FastData { .. }));
            }
            let (window, right) = reply_over_unread(fx, unread);
            back += usize::from(edge.is_some_and(|old| right.wrapping_sub(old) >= 1 << 31));
            above += usize::from(window > offered);
            edge = Some(right);
            window
        };
        let capacity = |fx: &Fx| fx.conn().fast_path_test_window_state().2;
        for _ in 0..200 {
            if capacity(&fx) != SSTHRESH { break; }
            turn(&mut fx, 10, 0);
        }
        // Even with the most that waits below, by its memory, twice as much would be free.
        let most = 21 * (UNREAD_FRAME as usize + crate::rx_queue::RX_ENTRY_TRUESIZE);
        assert!(capacity(&fx) >= most + 2 * SSTHRESH, "{}", capacity(&fx));

        // 20 segments are enough for a new edge, which then is as far as it may be.
        let windows = [(20, 20), (1, 21), (20, 5), (1, 0), (20, 20), (20, 0), (1, 1), (1, 0)]
            .map(|(segments, unread)| (segments, turn(&mut fx, segments, unread)));
        assert!(fx.hot().fast_ok() && fx.conn().receive_ssthresh() as usize == SSTHRESH);
        assert_eq!((above, back), (0, 0), "replies above rcv_ssthresh, and with the right edge moved back: {windows:?}");
        assert!(windows.iter().all(|&(segments, window)| segments == 1 || window == offered), "{windows:?}");
    }

    /// Unread segments like the one measured take from the window what they carry, not the memory they
    /// keep, which is more than twice that. So each read gives the peer its octets back.
    #[test]
    fn a_fast_window_counts_unread_data_by_the_measured_ratio() {
        const WINDOW: u32 = 65_536;
        let segment = [7u8; 1_000];
        let mut fx = Fx::new(fp_cfg(false, false), fp_cfg(false, false));
        receive_on_the_general_path(&mut fx, &segment);
        let memory = UNREAD_FRAME + crate::rx_queue::RX_ENTRY_TRUESIZE as u32;
        assert_eq!(fx.conn().fast_path_test_measured(), (1_000, (1_000, memory)));
        fx.arm(1, 1480);
        // Where reads open the window, it is by more than one segment: less would be held back.
        for (segments, unread) in [(2, 0), (40, 40), (0, 10), (5, 15), (30, 45), (0, 20), (0, 0)] {
            for _ in 0..segments {
                fx.t += 100;
                assert!(matches!(fx.rx_data(&segment), FastPathPipeRxOutcome::FastData { .. }));
            }
            assert_eq!(reply_over_unread(&mut fx, unread).0, WINDOW - u32::from(unread) * 1_000, "{unread} unread");
        }
    }

    #[test]
    fn unread_data_from_both_places_leaves_in_order() {
        for parked in [false, true] {
            for flight_len in [0u16, 64] {
                let mut fx = Fx::armed(true, false);
                fx.t += 100;
                fx.arm_over_unread(b"first ");
                let total0 = fx.conn().fast_path_test_received_counts().1;
                fx.t += 100;
                for part in [b"second ", b"third, "] { assert!(matches!(fx.rx_data(part), FastPathPipeRxOutcome::FastData { .. })); }
                let sent = (flight_len != 0).then(|| fx.tx(flight_len));
                let hot = fx.hot();
                let offered = hot.rcv_nxt.wrapping_add(fx.srv.fast_path_remaining_window(fx.slot as usize, &hot));
                if parked { assert!(fx.srv.fast_path_sync_to_cold_slot(fx.sid.index()).is_none()); }

                // The append alone moves nobody, and what is unread can be read at once.
                let charged = fx.srv.buffer_bytes();
                assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut frames(&[b"second ", b"third, "]), 0, fx.t), Done);
                assert_eq!((fx.hot().fast_ok(), fx.srv.fast_path_slot_sync_pending(fx.slot)), (!parked, parked));
                assert!(fx.srv.buffer_bytes() > charged && fx.srv.fast_path_unread(fx.slot) == 20);
                let mut got = [0u8; 64];
                assert_eq!((fx.srv.fast_path_read_unread(fx.slot, &mut got[..8]), &got[..8]), (8, &b"first se"[..]));

                let payload = [0x5au8; 64];
                let flights: Vec<_> = sent.iter().map(|&(s, e, _)| flight(s, e, fx.t, &payload, 0)).collect();
                assert!(fx.srv.fast_path_inject_flights(fx.slot, &flights) == Done && !fx.hot().fast_ok() && !fx.srv.fast_path_slot_sync_pending(fx.slot));
                assert_eq!((fx.srv.read(fx.sid, &mut got).unwrap(), &got[..12]), (12, &b"cond third, "[..]));
                let (read, total) = fx.conn().fast_path_test_received_counts();
                assert_eq!((read, total), (total, total0 + 14));
                assert_eq!(fx.conn().fast_path_test_receive_next(), Seq(hot.rcv_nxt));
                assert!(!Seq(offered).after(fx.conn().fast_path_test_window_state().1), "the right edge of the window moved back");
                assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind], 0);

                // The connection goes on in both directions.
                fx.t += 1_000;
                let ack = sent.map_or(fx.c_ack, |(_, e, _)| e);
                let ts = fx.ts_opt();
                fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, ack, ACK | PSH, fx.peer_wnd, ts, b"more")).unwrap();
                assert_eq!((fx.srv.read(fx.sid, &mut got).unwrap(), &got[..4]), (4, &b"more"[..]));
            }
        }
    }

    /// A burst finds a measurement for the receive buffer due while octets wait unread in both places: in the stack,
    /// where the adapter appended them, and in the adapter, where all that came after them has to stay. It ends with the
    /// next read, here of a part of what the stack holds. What is left in either place is taken off once, and the next
    /// one begins where the application stood.
    #[test]
    fn a_read_ends_a_deferred_measurement_with_octets_unread_in_both_places() {
        const RTT: Instant = 10_000;
        let mut cfg = fp_cfg(true, false);
        let capacity = cfg.connection.receive_capacity;
        cfg.connection.receive_capacity_max = 16 * capacity;
        let mut fx = Fx::new(fp_cfg(true, false), cfg);
        fx.arm(1, 1480);
        // The most that a measurement has counted, and the capacity. Only one that counts more changes either.
        let state = |fx: &Fx| (fx.conn().receive_space(), fx.conn().fast_path_test_window_state().2);
        let seg = usize::from(fx.hot().mss);
        let first = state(&fx).0 / seg;
        assert_eq!(state(&fx), (first * seg, capacity));

        // The echo of a reply gives the round trip.
        fx.t = RTT;
        let echo = ((fx.t / 1_000) as u32).wrapping_add(fx.hot().ts_offset);
        fx.c_ack = fx.tx(64).1;
        // A segment comes, for the adapter to keep. Whether it left a measurement that is due to the next read.
        let arrive = |fx: &mut Fx, at: Instant| {
            fx.t = at;
            let ts = fx.ts_opt().map(|(value, _)| (value, echo));
            let packet = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, ts, &vec![7; seg]);
            let mut deferred = false;
            let defer = || { deferred = true; true };
            let outcome = fx.srv.fast_path_rx_accept_queued(fx.slot, at as u32, fx.key, &packet, defer);
            assert!(matches!(outcome, FastPathPipeRxOutcome::FastData { .. }), "{outcome:?}");
            fx.c_seq = fx.c_seq.wrapping_add(seg as u32);
            deferred
        };

        // The read of this one ends the measurement that began with the connection.
        let mut now = 2 * RTT;
        assert!(arrive(&mut fx, now));
        fx.srv.fast_path_measure_read(fx.slot, 0, now);
        assert_eq!((fx.conn().receive_rtt_us(), state(&fx)), (RTT as u32, (first * seg, capacity)));

        // The application reads `first + 3` more as they come. The next two go to the stack, and two come after them,
        // when the round trip is over. Until something is read, the measurement stays due, and nothing changes.
        for _ in 0..first + 3 + 2 {
            now += 100;
            assert!(!arrive(&mut fx, now));
        }
        let mut unread: Vec<_> = (0..2).map(|_| Some(crate::RxFrame::from_vec(vec![7; seg]))).collect();
        assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, 0, now), Done);
        for _ in 0..2 { assert!(arrive(&mut fx, 3 * RTT)); }
        assert!(fx.hot().fast_ok());
        assert_eq!((fx.srv.fast_path_unread(fx.slot), state(&fx)), (2 * seg, (first * seg, capacity)));

        // It reads one of the stack's, number `first + 4`, and leaves 1 there and 2 in the adapter.
        now = 3 * RTT + 100;
        assert_eq!(fx.srv.fast_path_read_unread(fx.slot, &mut vec![0; seg]), seg);
        assert_eq!((fx.srv.fast_path_unread(fx.slot), state(&fx)), (seg, (first * seg, capacity)));
        fx.srv.fast_path_measure_read(fx.slot, 2 * seg, now);
        assert_eq!(state(&fx), ((first + 1) * seg, capacity));

        // It reads those 3 and all that comes, `2 * first + 1` by the next measurement. That is due a round trip after
        // the read, not after the burst.
        assert_eq!(fx.srv.fast_path_read_unread(fx.slot, &mut vec![0; 2 * seg]), seg);
        for i in 4..2 * first { assert!(!arrive(&mut fx, now + i as Instant * 100)); }
        assert!(!arrive(&mut fx, now + RTT - 1));
        assert!(arrive(&mut fx, now + RTT));
        assert_eq!(state(&fx), ((first + 1) * seg, capacity));
        fx.srv.fast_path_measure_read(fx.slot, 0, now + RTT);
        let (counted, grown) = state(&fx);
        assert!(counted == (2 * first + 1) * seg && grown > capacity, "{counted}, {grown}");
        assert!(fx.hot().fast_ok() && fx.srv.fast_path_receive_view_is_current(fx.slot as usize));
    }

    /// A peer that sends without timestamps, over a path whose round trip takes `RTT_US`. It learns how far it may send
    /// only from what the receiver sends.
    struct WindowPeer {
        fx: Fx,
        /// Ticks in a microsecond.
        us: u64,
        /// Between two segments of a burst.
        gap_us: u64,
        start: Instant,
        /// The right edge of the window that it was offered last.
        edge: u32,
    }

    impl WindowPeer {
        const RTT_US: u64 = 10_000;
        const SEGMENT: u32 = 1_460;
        /// Without timestamps, the fast path looks at its measurement only where a segment reaches or crosses a multiple of
        /// 32 KiB. Any 23 segments do that at least once, and the one that uses up the window goes to the stack.
        const FIRST_WINDOW: u32 = 24;
        /// Whether on the fast path, the ticks in a microsecond, and the gap. A burst takes one tick or some microseconds.
        const CASES: [(bool, u64, u64); 8] = [
            (false, 1, 0), (false, 1, 1), (false, 1_000, 0), (false, 1_000, 1),
            (true, 1, 0), (true, 1, 1), (true, 1_000, 0), (true, 1_000, 1),
        ];

        fn new(case: (bool, u64, u64)) -> Self { Self::with_window(Self::FIRST_WINDOW * Self::SEGMENT, case) }

        fn with_window(window: u32, (fast, us, gap_us): (bool, u64, u64)) -> Self {
            let mut cfg = fp_cfg(false, false);
            (cfg.connection.timebase.units_per_second, cfg.connection.delayed_ack_us) = (1_000_000 * us, 0);
            let peer = cfg.clone();
            (cfg.connection.receive_capacity, cfg.connection.receive_capacity_max) = (window as usize, 1 << 20);
            let mut fx = Fx::new(peer, cfg);
            if fast { fx.arm(1, 1480); }
            fx.t = Self::RTT_US * us;
            // As the endpoint at the other end took it from the SYN-ACK.
            let offered = fx.cli.slots[fx.cid.index()].as_ref().unwrap().connection.fast_path_test_snd_wnd();
            Self { us, gap_us, start: fx.t, edge: fx.c_seq.wrapping_add(offered), fx }
        }

        fn estimate(&self) -> u64 { u64::from(self.fx.conn().receive_rtt_us()) }

        /// The estimate, if there is one. No path is faster than itself, and nothing was sent before the first segment.
        fn measured(&self) -> Option<u64> {
            let (estimate, elapsed) = (self.estimate(), (self.fx.t - self.start) / self.us);
            if estimate == 0 { return None; }
            assert!((Self::RTT_US..=elapsed).contains(&estimate), "{estimate} us, {elapsed} us after the first segment");
            Some(estimate)
        }

        /// A burst that ends `left` octets before the edge. Gives how many segments the fast path took.
        fn send_all_but(&mut self, left: u32) -> u32 {
            let (fx, end, mut fast) = (&mut self.fx, self.edge.wrapping_sub(left), 0);
            assert!((1..1 << 31).contains(&end.wrapping_sub(fx.c_seq)), "the window did not open");
            while fx.c_seq != end {
                let len = end.wrapping_sub(fx.c_seq).min(Self::SEGMENT);
                let segment = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, None, &vec![7; len as usize]);
                match fx.srv.fast_path_rx_accept_pipelined(fx.slot, (fx.t / self.us) as u32, fx.key, &segment) {
                    FastPathPipeRxOutcome::FastData { .. } => fast += 1,
                    _ => { fx.srv.input(fx.t, c2s_ip(), &segment).unwrap(); }
                }
                fx.c_seq = fx.c_seq.wrapping_add(len);
                fx.t += self.gap_us * self.us;
            }
            fast
        }

        /// The application reads all and the ACK leaves. What it allows arrives a round trip later.
        fn round_trip(&mut self) {
            let (fx, mut header) = (&mut self.fx, [0; 32]);
            // What the fast path took counts as read.
            if fx.srv.fast_path_slot_hot_if_ok(fx.slot).is_none() { assert_ne!(fx.srv.read(fx.sid, &mut [0; 1 << 16]).unwrap(), 0); }
            let now_us = (fx.t / self.us) as u32;
            let ack = match fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, now_us, now_us / 1_000, 0, 0, &mut header) {
                FastPathPipeTxOutcome::Fast { .. } => header.to_vec(),
                _ => drain_tx(&mut fx.srv, fx.t).pop().unwrap().1,
            };
            assert_eq!(be_u32(&ack, 8), fx.c_seq, "not all was received");
            let scale = fx.srv.transport_info(fx.sid).unwrap().receive_window_scale;
            self.edge = fx.c_seq.wrapping_add(u32::from(u16::from_be_bytes([ack[14], ack[15]])) << scale);
            fx.t += Self::RTT_US * self.us;
        }

        /// Bursts a round trip apart, none of which uses up the window, until the receiver has measured one. Which octet
        /// ends the measurement is left open.
        fn measure(&mut self) -> u64 {
            for _ in 0..8 {
                self.send_all_but(2 * Self::SEGMENT);
                if let Some(estimate) = self.measured() { return estimate; }
                self.round_trip();
            }
            panic!("no round trip was measured");
        }
    }

    /// The peer may send all of the first window at once, so the arrival of its last octet says nothing about the round
    /// trip. The arrival of what a later ACK allowed does.
    #[test]
    fn a_first_window_in_one_burst_is_no_round_trip() {
        let mut wrong = Vec::new();
        for case in WindowPeer::CASES {
            let mut peer = WindowPeer::new(case);
            assert_eq!(peer.send_all_but(0), if case.0 { WindowPeer::FIRST_WINDOW - 1 } else { 0 });
            if peer.estimate() != 0 { wrong.push((case, peer.estimate())); continue; }
            peer.round_trip();
            peer.measure();
        }
        assert!(wrong.is_empty(), "(fast, ticks/us, gap in us), and the estimate in us: {wrong:?}");
    }

    /// The burst that ends a measurement also begins the next one. It then goes on up to the edge that was offered
    /// before it, which leaves the estimate as it is.
    #[test]
    fn the_rest_of_an_offered_window_does_not_replace_the_receive_rtt() {
        let mut wrong = Vec::new();
        for case in WindowPeer::CASES {
            let mut peer = WindowPeer::new(case);
            let estimate = peer.measure();
            assert_eq!(peer.send_all_but(0), u32::from(case.0));
            if peer.estimate() != estimate { wrong.push((case, estimate, peer.estimate())); }
        }
        assert!(wrong.is_empty(), "(fast, ticks/us, gap in us), and the estimate in us before and after: {wrong:?}");
    }

    /// Each window ends at a multiple of 8 KiB, so a multiple of 32 KiB is only ever reached by the last segment of one,
    /// which goes to the stack. The fast path passes the end of a measurement without a look at it, and the stack has to
    /// end that measurement instead of dropping it. Otherwise each of them is lost, and there is never an estimate.
    #[test]
    fn the_stack_ends_a_receive_rtt_measurement_that_the_fast_path_has_passed() {
        const WINDOW: u32 = 8 << 10;
        let mut unmeasured = Vec::new();
        for us in [1, 1_000] {
            let mut peer = WindowPeer::with_window(WINDOW, (true, us, 0));
            // A first burst up to such a multiple brings the edge to the next one. With less than a segment to go, the
            // window would not open again, so half a window is sent before that.
            if peer.edge % WINDOW > WINDOW - WindowPeer::SEGMENT {
                peer.send_all_but(WINDOW / 2);
                peer.round_trip();
            }
            peer.send_all_but(peer.edge % WINDOW);
            peer.round_trip();
            let mut measured = None;
            for _ in 0..3 {
                assert_eq!((peer.edge % WINDOW, peer.edge.wrapping_sub(peer.fx.c_seq)), (0, WINDOW), "not a whole window up to a multiple");
                // All but the last one, which is shorter.
                assert_eq!(peer.send_all_but(0), WINDOW / WindowPeer::SEGMENT);
                measured = peer.measured();
                peer.round_trip();
                assert!(peer.fx.hot().fast_ok(), "the connection did not return to the fast path");
                if measured.is_some() { break; }
            }
            if measured.is_none() { unmeasured.push(us); }
        }
        assert!(unmeasured.is_empty(), "no round trip was measured with these ticks in a microsecond: {unmeasured:?}");
    }

    /// A connection on the fast path has a segment unread in its reserve. Reading it gives the reserve back at once:
    /// if nothing more happens to the connection, nobody else does.
    #[test]
    fn reading_the_last_unread_data_gives_the_reserve_back() {
        for as_frames in [false, true] {
            let mut fx = Fx::armed(true, false);
            fx.t += 100;
            let before = fx.srv.buffer_bytes();
            fx.srv.config.max_buffer_bytes = before + fx.srv.reserve_bytes();
            assert!(matches!(fx.rx_data(b"second"), FastPathPipeRxOutcome::FastData { .. }));
            // As the adapter has it charged.
            let mut unread = frames(&[b"second"]);
            let charge = unread[0].as_ref().unwrap().truesize() + crate::rx_queue::RX_ENTRY_TRUESIZE;
            let taken = fx.srv.take_first(charge).unwrap();
            fx.srv.settle(taken, 0, charge);
            assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, charge, fx.t), Done);
            assert!(fx.hot().fast_ok() && fx.conn().reserve_used && fx.srv.over_ordinary());
            let read = if as_frames { fx.srv.fast_path_read_unread_frames(fx.slot, &mut [None, None]).1 } else { fx.srv.fast_path_read_unread(fx.slot, &mut [0; 64]) };
            assert_eq!((read, fx.hot().fast_ok(), fx.conn().reserve_used, fx.srv.buffer_bytes()), (6, true, false, before), "as frames: {as_frames}");
        }
    }

    /// The fast path gets the time of a segment as 32 bits of microseconds, and only data that is sent renews what they
    /// are counted from. Here a peer uploads for longer than half of their range, and only pure ACKs go back. No burst
    /// uses up the window that was offered before it, so whatever ends a measurement comes a round trip after its start.
    #[test]
    fn an_upload_longer_than_half_of_the_32_bit_clock_keeps_the_receive_rtt() {
        const RTT_US: u64 = 10_000;
        const SEGMENT: u32 = 1_460;
        let mut wrong = Vec::new();
        for us in [1, 1_000] {
            let mut cfg = fp_cfg(false, false);
            (cfg.connection.timebase.units_per_second, cfg.connection.delayed_ack_us) = (1_000_000 * us, 0);
            let peer = cfg.clone();
            cfg.connection.receive_capacity_max = 2 * cfg.connection.receive_capacity;
            let mut fx = Fx::new(peer, cfg);
            fx.arm(1, 1480);
            let scale = fx.srv.transport_info(fx.sid).unwrap().receive_window_scale;
            let mut edge = fx.c_seq.wrapping_add(fx.cli.slots[fx.cid.index()].as_ref().unwrap().connection.fast_path_test_snd_wnd());
            let (mut now_us, mut measured) = (RTT_US, 0);
            // The last third is past half of the range, and brings many times the largest window.
            while now_us < 3 << 30 {
                fx.srv.on_timeout(now_us * us, 64).unwrap();
                // Without timestamps, the fast path looks at its measurement at each multiple of 32 KiB. These reach one.
                for _ in 0..23 {
                    let segment = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, None, &[7; SEGMENT as usize]);
                    let outcome = fx.srv.fast_path_rx_accept_pipelined(fx.slot, now_us as u32, fx.key, &segment);
                    assert!(matches!(outcome, FastPathPipeRxOutcome::FastData { .. }), "{outcome:?}");
                    fx.c_seq = fx.c_seq.wrapping_add(SEGMENT);
                }
                assert!((1..1 << 31).contains(&edge.wrapping_sub(fx.c_seq)), "the burst used up the window");
                let estimate = u64::from(fx.conn().receive_rtt_us());
                if measured == 0 { measured = estimate; }
                if estimate != measured { wrong.push((us, now_us, measured, estimate)); break; }
                let mut ack = [0; 32];
                let outcome = fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, now_us as u32, (now_us / 1_000) as u32, 0, 0, &mut ack);
                assert!(matches!(outcome, FastPathPipeTxOutcome::Fast { .. }) && be_u32(&ack, 8) == fx.c_seq, "{outcome:?}");
                edge = fx.c_seq.wrapping_add(u32::from(u16::from_be_bytes([ack[14], ack[15]])) << scale);
                // A longer round trip does not raise the estimate.
                now_us += if measured == 0 { RTT_US } else { 30_000_000 };
            }
            assert!(measured >= RTT_US, "{measured} us, with {us} ticks in a microsecond");
        }
        assert!(wrong.is_empty(), "(ticks/us, time in us), and the estimate in us before and after: {wrong:?}");
    }

    #[test]
    fn a_refused_append_changes_nothing_and_a_contradiction_ends_the_connection() {
        // No memory: the same append succeeds later.
        for over_unread in [false, true] {
            let mut fx = Fx::armed(true, false);
            fx.t += 100;
            if over_unread { fx.arm_over_unread(b"first "); }
            fx.t += 100;
            assert!(matches!(fx.rx_data(b"second"), FastPathPipeRxOutcome::FastData { .. }));
            // More frames than the queue has room for without an allocation.
            let mut unread = frames(&[b"s", b"e", b"c", b"o", b"n", b"d"]);
            let state = |fx: &Fx| (
                fx.conn().fast_path_test_receive_next(), fx.conn().fast_path_test_received_counts(),
                fx.conn().fast_path_test_window_state().1, fx.srv.buffer_bytes(), fx.meta().enter_rcv_nxt,
            );
            let before = state(&fx);
            let refused = crate::allocation_tests::fail_after(0, || fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, 0, fx.t));
            assert_eq!(refused, NoMemory, "over unread data: {over_unread}");
            assert!(fx.srv.fast_path_slot_sync_pending(fx.slot) && unread.iter().all(Option::is_some));
            assert_eq!(state(&fx), before);
            assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut unread, 0, fx.t), Done);
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[]) == Done && !fx.srv.fast_path_slot_sync_pending(fx.slot));
            let mut got = [0u8; 16];
            let n = fx.srv.read(fx.sid, &mut got).unwrap();
            assert_eq!(&got[..n], if over_unread { &b"first second"[..] } else { &b"second"[..] });
        }

        // Too much, too little, or not there at all.
        for (over_unread, parts) in [(true, &[&b"second!"[..]][..]), (true, &[b"secon"]), (true, &[b"second", b""]), (false, &[&[0x5a; 4_096]])] {
            let mut fx = Fx::armed(true, false);
            fx.t += 100;
            if over_unread { fx.arm_over_unread(b"first "); }
            fx.t += 100;
            assert!(matches!(fx.rx_data(b"second"), FastPathPipeRxOutcome::FastData { .. }));
            let (_, end, _) = fx.tx(64);
            assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut frames(parts), 0, fx.t), Contradiction);
            assert!(fx.srv.fast_path_slot_is_closed(fx.slot) && !fx.hot().fast_ok() && !fx.hot().has_flight() && fx.srv.fast_path_live == 0);
            assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind], 1);
            let rst = drain_tx(&mut fx.srv, fx.t + 10).into_iter().find_map(|(ip, b)| {
                wire::parse_unchecked(ip, &b).ok().filter(|p| p.header.flags & wire::RST != 0).map(|p| p.header.sequence)
            });
            assert_eq!(rst, Some(end));
            // It is over, so whatever comes now is dropped.
            assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut frames(parts), 0, fx.t), Done);
        }
    }

    #[test]
    fn newer_data_is_not_read_past_what_a_contradiction_lost() {
        let mut fx = Fx::armed(true, false);
        fx.t += 100;
        assert!(matches!(fx.rx_data(b"older"), FastPathPipeRxOutcome::FastData { .. }));
        assert!(fx.srv.fast_path_sync_to_cold_slot(fx.sid.index()).is_some());
        // Newer data gets to the stack before what the adapter holds.
        let ts = fx.ts_opt();
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, ts, b"newer")).unwrap();
        assert_eq!(fx.srv.stream_state(fx.sid).unwrap().readable_bytes(), 5);
        assert_eq!(fx.srv.fast_path_inject_unread_rx_batch(fx.slot, &mut frames(&[b"older"]), 0, fx.t), FastPathInjectOutcome::Contradiction);
        assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind], 1);
        assert_eq!(fx.srv.stream_state(fx.sid).unwrap().readable_bytes(), 0, "the application reads past a gap");
    }

    #[test]
    fn an_abort_with_unread_data_in_both_places_is_no_contradiction() {
        for parked in [false, true] {
            let mut fx = Fx::armed(true, false);
            fx.t += 100;
            fx.arm_over_unread(b"first ");
            fx.t += 100;
            assert!(matches!(fx.rx_data(b"second"), FastPathPipeRxOutcome::FastData { .. }));
            if parked { assert!(fx.srv.fast_path_sync_to_cold_slot(fx.sid.index()).is_none()); }
            fx.srv.advance_clock(fx.t).unwrap();
            fx.srv.abort(fx.sid).unwrap();
            assert!(drain_tx(&mut fx.srv, fx.t + 10).iter().any(|(ip, s)| wire::parse_unchecked(*ip, s).is_ok_and(|p| p.header.flags & wire::RST != 0)));
            assert_eq!((fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind], fx.srv.fast_path_live), (0, 0));
        }
    }

    fn assert_route3_reset_start_refused(
        label: &str,
        server: &mut Endpoint,
        idx: usize,
        now: Instant,
        base_hot: HotFastPathConn,
        expected_predicates: (usize, usize, bool, bool, bool),
    ) {
        let slot = idx as u32;
        assert!(!server.hot_fast_path[idx].fast_ok(), "{label}");
        let rewind_before = server.drop_counts()[crate::DropReason::FastPathRxRewind];
        let (rcv_before, counts_before, cold_snd_nxt) = {
            let conn = &server.slots[idx].as_ref().unwrap().connection;
            assert_eq!(conn.fast_path_test_reset_start_predicates(), expected_predicates, "{label}");
            (conn.fast_path_test_receive_next(), conn.fast_path_test_received_counts(), conn.fast_path_test_seq_state().2)
        };
        let (rx_abs, tx_abs) = (u64::from(rcv_before.0) + 16, u64::from(cold_snd_nxt.0) + 128);
        let mut corrupt = base_hot;
        (corrupt.rcv_nxt, corrupt.snd_una, corrupt.snd_nxt, corrupt.last_tx_us) = (rx_abs as u32, tx_abs as u32, tx_abs as u32, now as u32);
        corrupt.hot_flags = (corrupt.hot_flags & !FAST_PATH_FLAG_HAS_FLIGHT) | FAST_PATH_OK;
        server.hot_fast_path[idx] = corrupt;
        {
            let m = &mut server.fast_path_cold_meta[idx];
            (m.enter_rcv_nxt, m.rx_wrap_hi) = (rcv_before.0, rx_abs & !u64::from(u32::MAX));
            (m.enter_snd_una, m.tx_wrap_hi, m.enter_now_us64) = (cold_snd_nxt.0, tx_abs & !u64::from(u32::MAX), now);
            assert_eq!(m.rx_bytes_delta_checked(corrupt.rcv_nxt), Some(16), "{label}");
        }
        let expected_rst_seq = corrupt.snd_nxt;
        server.record_fast_path_graduation(idx);
        assert!(server.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::ApiControl).is_none(), "{label}");
        assert_eq!(server.drop_counts()[crate::DropReason::FastPathRxRewind] - rewind_before, 1, "{label}");
        assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok() && server.fast_path_slot_is_closed(slot) && server.fast_path_live == 0, "{label}");
        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(
            (conn.state(), conn.fast_path_test_last_rewind_abort_route(), conn.close_reason(), conn.fast_path_test_receive_next(), conn.fast_path_test_received_counts()),
            (State::Closed, Some(FastPathRewindAbortRoute::ResetStartRefused), Some(crate::CloseReason::Aborted), rcv_before, counts_before),
            "{label}"
        );
        assert!(drain_tx(server, now + 10).iter().any(|(ip, seg)| {
            wire::parse_unchecked(*ip, seg).is_ok_and(|p| (p.header.flags & wire::RST) != 0 && p.header.sequence == expected_rst_seq)
        }), "{label}: expected RST at {expected_rst_seq:#x}");
    }

    #[test]
    fn fast_path_sync_route3_reset_start_refused_and_graduation_gating() {
        // Route 3b/3c (OOO bytes, OOO FIN, in-order FIN). Unread in-order data, once 3a, is in
        // `an_exit_with_unread_data_in_the_queue_resets_nothing`.
        for (label, seq_off, flags, payload, exp_state, exp_pred) in [
            ("3b_ooo", 100u32, ACK | PSH, &[0x3Bu8; 32][..], State::Established, (0, 32, false, false, true)),
            ("3c_ooo_fin", 100, ACK | FIN, &[][..], State::Established, (0, 0, true, false, false)),
            ("3c_in_fin", 0, ACK | FIN, &[][..], State::CloseWait, (0, 0, true, false, false)),
        ] {
            let mut fx = Fx::armed(true, false);
            let h0 = fx.hot();
            let idx = fx.sid.index();
            assert!(fx.srv.fast_path_sync_to_cold_slot(idx).is_some());
            fx.srv.fast_path_drop_slot_egress(idx);
            fx.t += 100;
            let seg = build_cli_seg(h0.rcv_nxt.wrapping_add(seq_off), h0.snd_nxt, flags, h0.peer_wnd_wire, Some((h0.ts_recent.wrapping_add(1), 0)), payload);
            fx.srv.input(fx.t, c2s_ip(), &seg).unwrap();
            assert_eq!(fx.srv.state(fx.sid).unwrap(), exp_state, "{label}");
            let _ = drain_tx(&mut fx.srv, fx.t);
            assert_route3_reset_start_refused(label, &mut fx.srv, idx, fx.t, h0, exp_pred);
        }

        // Route 3d: passive SYN|FIN stages deferred_syn with len == 0.
        let mut srv = Endpoint::for_local_address(fp_cfg(true, false), [2; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
        let _l = srv.listen(SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT), 8).unwrap();
        let syn_fin = build_cli_seg(0x1000_0000, 0, wire::SYN | FIN, 65_535, Some((100, 0)), &[]);
        srv.input(1_050, c2s_ip(), &syn_fin).unwrap();
        assert_eq!(drain_tx(&mut srv, 1_050).len(), 1);
        let idx = srv.slots.iter().position(Option::is_some).unwrap();
        assert_eq!(srv.slots[idx].as_ref().unwrap().connection.state(), State::SynReceived);
        assert_route3_reset_start_refused("3d_deferred_syn", &mut srv, idx, 1_050, HotFastPathConn::default(), (0, 0, false, true, false));

        // OOO FIN-only blocks graduation across all entry points and completes cleanly once gap fills.
        let mut fx = Fx::armed(true, false);
        let h0 = fx.hot();
        let (rcv0, snd0, wnd, mut ts) = (h0.rcv_nxt, h0.snd_nxt, h0.peer_wnd_wire, h0.ts_recent.wrapping_add(1));
        fx.t += 100;
        let ooo_fin = build_cli_seg(rcv0.wrapping_add(64), snd0, ACK | FIN, wnd, Some((ts, 0)), &[]);
        assert_eq!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &ooo_fin), FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::HeaderFlagsOrOptions));
        fx.srv.input(fx.t, c2s_ip(), &ooo_fin).unwrap();
        assert!(!drain_tx(&mut fx.srv, fx.t).is_empty());
        assert_eq!((fx.conn().fast_path_test_receive_fin_state(), fx.conn().fast_path_test_reset_start_predicates()), ((true, false), (0, 0, true, false, false)));
        assert!(!fx.hot().fast_ok() && !fx.srv.fast_path_candidate_quick(fx.sid) && !fx.srv.fast_path_candidate_with_flights_quick(fx.sid, 16, 16 * 1460));
        assert_eq!(fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 0, 1460, 0, false), FastPathGraduateRejectReason::ReceiveQueueOrSack);
        fx.srv.fast_path_set_egress(fx.sid, 1, 1480);
        assert!(!fx.hot().fast_ok() && fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind] == 0);
        fx.t += 100; ts = ts.wrapping_add(1);
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(rcv0, snd0, ACK | PSH, wnd, Some((ts, 0)), &[0xA1u8; 32])).unwrap();
        let mut rbuf = [0u8; 64];
        assert_eq!(fx.srv.read(fx.sid, &mut rbuf).unwrap(), 32);
        fx.srv.write(fx.sid, b"cold-reply").unwrap();
        let _ = drain_tx(&mut fx.srv, fx.t);
        fx.t += 100; ts = ts.wrapping_add(1);
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(rcv0.wrapping_add(32), snd0.wrapping_add(10), ACK | PSH, wnd, Some((ts, 0)), &[0xB2u8; 32])).unwrap();
        assert_eq!((fx.srv.state(fx.sid).unwrap(), fx.srv.read(fx.sid, &mut rbuf).unwrap(), fx.srv.read(fx.sid, &mut rbuf).unwrap()), (State::CloseWait, 32, 0));
        assert_eq!((fx.conn().fast_path_test_receive_fin_state(), fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind]), ((true, true), 0));

        // Unread cold data blocks re-graduation and re-arms cleanly after read().
        let mut fx = Fx::armed(true, false);
        let h0 = fx.hot();
        fx.t += 100;
        fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(h0.rcv_nxt, h0.snd_nxt, ACK | PSH, h0.peer_wnd_wire, Some((h0.ts_recent.wrapping_add(1), 0)), &[0x5Au8; 48])).unwrap();
        let _ = drain_tx(&mut fx.srv, fx.t);
        assert!(!fx.hot().fast_ok() && !fx.srv.fast_path_candidate_quick(fx.sid));
        assert_eq!(fx.srv.fast_path_diagnose_graduate_reject(fx.sid, 0, 1460, 0, false), FastPathGraduateRejectReason::ReceiveQueueOrSack);
        assert_eq!(fx.srv.read(fx.sid, &mut rbuf).unwrap(), 48);
        assert!(fx.hot().fast_ok() && fx.hot().rcv_nxt == h0.rcv_nxt.wrapping_add(48) && fx.srv.fast_path_graduations() == 2);
    }

    #[test]
    fn fast_path_sync_wrap_safe_2gib_4gib_and_short_tail_pto_parity() {
        let advance_fast = |ep: &mut Endpoint, idx: usize, rx_delta: u64, tx_delta: u64| {
            let (rx_abs, tx_abs) = (
                u64::from(ep.fast_path_cold_meta[idx].enter_rcv_nxt) + rx_delta,
                u64::from(ep.fast_path_cold_meta[idx].enter_snd_una) + tx_delta,
            );
            (ep.hot_fast_path[idx].rcv_nxt, ep.hot_fast_path[idx].snd_una, ep.hot_fast_path[idx].snd_nxt) = (rx_abs as u32, tx_abs as u32, tx_abs as u32);
            (ep.fast_path_cold_meta[idx].rx_wrap_hi, ep.fast_path_cold_meta[idx].tx_wrap_hi, ep.fast_path_cold_meta[idx].ts_synced_snd_nxt) = (rx_abs & !u64::from(u32::MAX), tx_abs & !u64::from(u32::MAX), tx_abs as u32);
        };

        // 1. Continuous 2.5 GiB / 4.5 GiB RX+TX wraps preserve anchors and cold SACK/RACK recovery.
        for (label, rx_d, tx_d) in [
            ("2.5G", 0xA000_0000u64, 0xA000_0000u64),
            ("4.5G_3.5G", 0x1_2000_0000, 0xE000_0000),
            ("4.5G", 0x1_2000_0000, 0x1_2000_0000),
        ] {
            let mut fx = Fx::new(fp_cfg(true, false), fp_cfg(true, false));
            let idx = fx.sid.index();
            assert_eq!(fx.srv.write(fx.sid, &[0x41u8; 1024]).unwrap(), 1024);
            fx.t += 100;
            let pre = drain_tx(&mut fx.srv, fx.t);
            let ph = wire::parse_unchecked(pre[0].0, &pre[0].1).unwrap();
            fx.t += 50;
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(ph.header.acknowledgment, ph.header.sequence.wrapping_add(1024), ACK, ph.header.window, Some((ph.options.timestamps.unwrap().1.wrapping_add(1), ph.options.timestamps.unwrap().0)), &[])).unwrap();
            fx.arm(1, 1480);
            let h0 = fx.hot();
            let (counts0, ack0) = (fx.conn().fast_path_test_received_counts(), fx.conn().fast_path_test_seq_state().7);
            advance_fast(&mut fx.srv, idx, rx_d, tx_d);
            let (exp_rcv, exp_snd) = (h0.rcv_nxt.wrapping_add(rx_d as u32), h0.snd_una.wrapping_add(tx_d as u32));
            fx.t += 500;
            let _ = fx.srv.clock(fx.t);
            assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::RxFallback).is_some(), "{label}");
            assert_eq!(fx.srv.drop_counts()[crate::DropReason::FastPathRxRewind], 0, "{label}");
            let s = fx.conn().fast_path_test_seq_state();
            assert_eq!((fx.conn().fast_path_test_receive_next(), fx.conn().fast_path_test_received_counts(), s.0, s.1, s.2, s.3, s.4, s.5, s.7), (Seq(exp_rcv), (counts0.0 + rx_d, counts0.1 + rx_d), Seq(exp_snd), Seq(exp_snd), Seq(exp_snd), Seq(exp_snd), Seq(exp_rcv), Seq(exp_snd), ack0 + tx_d), "{label}");
            assert!(s.6.after(Seq(exp_rcv)), "{label}: advertised_edge");

            fx.t += 100;
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(exp_rcv, exp_snd, ACK | PSH, h0.peer_wnd_wire, Some((h0.ts_recent.wrapping_add(10), 0)), b"post-wrap-rx")).unwrap();
            let mut rbuf = [0u8; 32];
            assert_eq!((fx.srv.read(fx.sid, &mut rbuf).unwrap(), &rbuf[..12]), (12, &b"post-wrap-rx"[..]));
            let cur_rcv = exp_rcv.wrapping_add(12);
            let mss = usize::from(h0.mss);
            assert_eq!(fx.srv.write(fx.sid, &vec![0x55u8; mss * 6]).unwrap(), mss * 6);
            let collect = |pkts: &[(IpMetadata, Vec<u8>)]| -> Vec<(u32, u32, u32)> {
                pkts.iter().filter_map(|(ip, seg)| {
                    let p = wire::parse_unchecked(*ip, seg).ok()?;
                    (!p.payload.is_empty()).then_some((p.header.sequence, p.header.sequence.wrapping_add(p.payload.len() as u32), p.options.timestamps.unwrap().0))
                }).collect()
            };
            fx.t += 100;
            let mut segs = collect(&drain_tx(&mut fx.srv, fx.t));
            fx.t += 100;
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(cur_rcv, segs[0].1, ACK, h0.peer_wnd_wire, Some((h0.ts_recent.wrapping_add(20), segs[0].2)), &[])).unwrap();
            assert!(!fx.conn().fast_path_test_rack_reordering_seen(), "{label}");
            fx.t += 20;
            segs.extend(collect(&drain_tx(&mut fx.srv, fx.t)));
            let lost_seq = segs[1].0;
            for (k, &(_, s_end, ts_echo)) in segs[2..5].iter().enumerate() {
                fx.t += 50;
                let opts = Options { timestamps: Some((h0.ts_recent.wrapping_add(30 + k as u32), ts_echo)), sack_blocks: [Some((segs[2].0, s_end)), None, None, None], ..Options::default() };
                fx.srv.input(fx.t, c2s_ip(), &build_cli_opts_seg(cur_rcv, lost_seq, ACK, h0.peer_wnd_wire, opts, &[])).unwrap();
            }
            fx.t += 50;
            assert!(drain_tx(&mut fx.srv, fx.t).iter().any(|(ip, seg)| wire::parse_unchecked(*ip, seg).is_ok_and(|p| !p.payload.is_empty() && p.header.sequence == lost_seq)), "{label}");
        }

        // 2. Non-SACK NewReno retires `initial_recover` across 2.5 GiB TX wrap.
        let mut nc = fp_cfg(true, false);
        (nc.connection.sack, nc.connection.rack, nc.connection.tlp, nc.connection.initial_window) = (false, false, false, crate::InitialWindow::Iw10);
        let mut fx = Fx::new(nc.clone(), nc);
        fx.arm(1, 1480);
        let h0 = fx.hot();
        advance_fast(&mut fx.srv, fx.sid.index(), 0xA000_0000, 0xA000_0000);
        let (exp_rcv, exp_snd) = (h0.rcv_nxt.wrapping_add(0xA000_0000), h0.snd_una.wrapping_add(0xA000_0000));
        fx.t += 500;
        let _ = fx.srv.clock(fx.t);
        assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(fx.sid.index(), FastPathExitReason::RxFallback).is_some());
        fx.srv.write(fx.sid, &vec![0x66u8; usize::from(h0.mss) * 4]).unwrap();
        fx.t += 100;
        let segs = drain_tx(&mut fx.srv, fx.t);
        let ts0 = wire::parse_unchecked(segs[0].0, &segs[0].1).unwrap().options.timestamps.unwrap().0;
        for d in 0..3u32 {
            fx.t += 50;
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(exp_rcv, exp_snd, ACK, h0.peer_wnd_wire, Some((h0.ts_recent.wrapping_add(40 + d), ts0)), &[])).unwrap();
        }
        fx.t += 50;
        assert!(drain_tx(&mut fx.srv, fx.t).iter().any(|(ip, seg)| wire::parse_unchecked(*ip, seg).is_ok_and(|p| !p.payload.is_empty() && p.header.sequence == exp_snd)));

        // 3. Real rewind caught across behind (-16), +2.5 GiB, and +4.5 GiB wraps; exact 4.0 GiB wrap succeeds.
        for (label, rx_signed, tx_d, route) in [
            ("behind", -16i64, 0u64, FastPathRewindAbortRoute::DeltaUnderflow),
            ("2.5G", 0xA000_0000, 0xA000_0000, FastPathRewindAbortRoute::ReceiveNextMismatch),
            ("4.5G", 0x1_2000_0000, 0x1_2000_0000, FastPathRewindAbortRoute::ReceiveNextMismatch),
        ] {
            let mut fx = Fx::armed(true, false);
            let (idx, h0) = (fx.sid.index(), fx.hot());
            assert!(fx.srv.fast_path_sync_to_cold_slot(idx).is_some());
            fx.t += 100;
            fx.srv.input(fx.t, c2s_ip(), &build_cli_seg(h0.rcv_nxt, h0.snd_nxt, ACK | PSH, h0.peer_wnd_wire, Some((h0.ts_recent.wrapping_add(1), 0)), &[0x99u8; 100])).unwrap();
            assert_eq!(fx.srv.read(fx.sid, &mut [0u8; 128]).unwrap(), 100);
            let mut corrupt = h0;
            corrupt.hot_flags |= FAST_PATH_OK;
            fx.srv.hot_fast_path[idx] = corrupt;
            (fx.srv.fast_path_cold_meta[idx].enter_rcv_nxt, fx.srv.fast_path_cold_meta[idx].enter_snd_una) = (h0.rcv_nxt, h0.snd_una);
            if rx_signed < 0 {
                fx.srv.hot_fast_path[idx].rcv_nxt = h0.rcv_nxt.wrapping_sub((-rx_signed) as u32);
                (fx.srv.fast_path_cold_meta[idx].rx_wrap_hi, fx.srv.fast_path_cold_meta[idx].tx_wrap_hi) = (0, 0);
            } else {
                advance_fast(&mut fx.srv, idx, rx_signed as u64, tx_d);
            }
            let exp_rst = fx.srv.hot_fast_path[idx].snd_nxt;
            fx.srv.record_fast_path_graduation(idx);
            assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::RxFallback).is_none(), "{label}");
            assert_eq!(fx.conn().fast_path_test_last_rewind_abort_route(), Some(route), "{label}");
            assert!(drain_tx(&mut fx.srv, fx.t + 10).iter().any(|(ip, s)| wire::parse_unchecked(*ip, s).is_ok_and(|p| (p.header.flags & wire::RST) != 0 && p.header.sequence == exp_rst)), "{label}");
        }
        let mut fx = Fx::armed(true, false);
        let idx = fx.sid.index();
        (fx.srv.fast_path_cold_meta[idx].pipe_mode, fx.srv.fast_path_cold_meta[idx].cc_synced_tx_delta) = (true, 0);
        advance_fast(&mut fx.srv, idx, 1u64 << 32, 1u64 << 32);
        fx.t += 500;
        let _ = fx.srv.clock(fx.t);
        assert!(fx.srv.fast_path_sync_to_cold_slot_with_reason(idx, FastPathExitReason::RxFallback).is_some());
        assert_eq!((fx.conn().fast_path_test_received_counts(), fx.conn().fast_path_test_seq_state().7), ((1u64 << 32, 1u64 << 32), 1u64 << 32));

        // 4. Short-tail multi-flight vs single-flight PTO parity between fast path and cold Connection.
        let mut sc = cubic_cfg(true, true, 262_144);
        (sc.connection.rto_min_us, sc.connection.peer_max_ack_delay_us, sc.connection.tlp_timer_margin_us) = (200_000, 499_999, 2_000);
        let mut cc = fp_cfg(true, false);
        (cc.connection.sack, cc.connection.receive_capacity) = (true, 262_144);
        let mut fx = Fx::new(cc, sc);
        fx.arm(1, 1480);
        let mss = fx.hot().mss;
        fx.t += 5_000;
        fx.tx_ack_round(mss, 100);
        fx.t += 1_000;
        let (_, s1_e, _) = fx.tx(472);
        assert_eq!(fx.srv.fast_path_effective_pto_us(fx.slot), 200_100);
        fx.t += 100;
        assert!(matches!(fx.rx_ack(s1_e), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        fx.t += 1_000;
        let t_tx = fx.t;
        let (f0_s, f0_e, _) = fx.tx(mss);
        let (f1_s, f1_e, _) = fx.tx(472);
        let exp_pto = (u64::from(fx.hot().srtt_ticks) * 2 + 2_000) as u32;
        assert!(exp_pto < 5_000 && fx.srv.fast_path_effective_pto_us(fx.slot) == exp_pto && fx.srv.fast_path_flight_pto_deadline(fx.slot) == Some(t_tx + u64::from(exp_pto)));
        let (p0, p1) = (vec![0x41u8; usize::from(mss)], vec![0x42u8; 472]);
        assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(f0_s, f0_e, t_tx, &p0, 0), flight(f1_s, f1_e, t_tx, &p1, 0)]) == Done);
        assert_eq!(fx.conn().fast_path_test_loss_deadlines(), (Some(t_tx + u64::from(exp_pto)), Some(t_tx + 200_100)));
    }

    #[test]
    fn div_16000_exact_across_all_u32_quotient_boundaries() {
        // Because `div_16000` is monotone non-decreasing, verifying the minimum
        // and maximum input of every quotient bucket `k in 0..=(u32::MAX / 16_000)`
        // proves bit-exact equality with `x / 16_000` across all 2^32 `u32` inputs.
        let max_q = u32::MAX / 16_000;
        for q in 0..=max_q {
            let lo = q * 16_000;
            let hi = lo.saturating_add(15_999);
            assert_eq!(div_16000(lo), q, "bucket start mismatch at {lo}");
            assert_eq!(div_16000(hi), hi / 16_000, "bucket end mismatch at {hi}");
        }
        for edge in [0u32, 1, 15_999, 16_000, 16_001, u32::MAX - 1, u32::MAX] {
            assert_eq!(div_16000(edge), edge / 16_000, "edge mismatch at {edge}");
        }
    }

    #[test]
    fn fast_path_delayed_ack_ticks_for_hot_matches_reference_across_regimes_and_ns_sub_us_tail() {
        let us_tb = crate::CallerTimebase { units_per_second: 1_000_000, ..Default::default() };
        let ns_tb = crate::CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() };

        let check_parity = |fx: &Fx, label: &str| {
            let hot = fx.hot();
            let tb = fx.srv.config.connection.timebase;
            let got = fx.srv.fast_path_delayed_ack_ticks_for_hot(fx.slot, hot.hot_flags);
            let ref_via_us = tb.ticks_from_us(u64::from(fx.srv.fast_path_delayed_ack_us(fx.slot)));
            let ref_direct = tb.ticks_from_us(
                tb.us_from_ticks(fx.conn().fast_path_delayed_ack_delay_ticks())
                    .min(u64::from(u32::MAX)),
            );
            assert_eq!(got, ref_via_us, "{label}: fast_path_delayed_ack_us parity");
            assert_eq!(got, ref_direct, "{label}: direct reference parity");
            got
        };

        // 1. `delayed_ack_us == 0` and fixed non-adaptive delays on both us and ns timebases.
        for tb in [us_tb, ns_tb] {
            for delay_us in [0u64, 40_000, 60_000, 200_000] {
                let mut c_cfg = fp_cfg(true, false);
                let mut s_cfg = fp_cfg(true, false);
                c_cfg.connection.timebase = tb;
                s_cfg.connection.timebase = tb;
                s_cfg.connection.adaptive_ack = false;
                s_cfg.connection.delayed_ack_us = delay_us;
                let mut fx = Fx::new(c_cfg, s_cfg);
                fx.arm(1, 1480);
                assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK, 0);
                let got = check_parity(&fx, "fixed");
                assert_eq!(got, tb.ticks_from_us(delay_us));
            }
        }

        // 2. Adaptive ACK at `ATO_AT_FLOOR` on both us and ns timebases, plus ns sub-us tail
        //    above floor (`40ms -> 30,001us -> 1,000us -> 45,000,500ns` truncating to `45,000,000ns`).
        for tb in [us_tb, ns_tb] {
            let mut c_cfg = fp_cfg(true, false);
            let mut s_cfg = fp_cfg(true, false);
            c_cfg.connection.timebase = tb;
            s_cfg.connection.timebase = tb;
            s_cfg.connection.adaptive_ack = true;
            s_cfg.connection.delayed_ack_us = 200_000;
            let mut fx = Fx::new(c_cfg, s_cfg);
            fx.arm(1, 1480);

            let mut now_us: u32 = 10_000;
            let rx_at = |fx: &mut Fx, t_us: u32, payload: &[u8]| {
                let ts = fx.ts_opt();
                let pkt = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, ts, payload);
                let out = fx.srv.fast_path_rx_accept_pipelined(fx.slot, t_us, fx.key, &pkt);
                assert!(matches!(out, FastPathPipeRxOutcome::FastData { .. }), "rx_at {t_us}: {out:?}");
                fx.c_seq = fx.c_seq.wrapping_add(payload.len() as u32);
            };
            let tx_ack_at = |fx: &mut Fx, t_us: u32| {
                let mut hdr = [0u8; 32];
                let FastPathPipeTxOutcome::Fast { seq_end, .. } =
                    fx.srv.fast_path_tx_reply_pipelined(fx.slot, t_us, t_us / 1000, 3, 0, 0, &mut hdr)
                else {
                    panic!("expected Fast TX at {t_us}");
                };
                let ts = fx.ts_opt();
                let pkt = build_cli_seg(fx.c_seq, seq_end, ACK, fx.peer_wnd, ts, &[]);
                let out = fx.srv.fast_path_rx_accept_pipelined(fx.slot, t_us, fx.key, &pkt);
                assert!(matches!(out, FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }), "ack_at {t_us}: {out:?}");
                fx.c_ack = seq_end;
            };

            // Warm up quick-ACK budget until `FAST_PATH_FLAG_ATO_AT_FLOOR` latches at 40 ms.
            for _ in 0..24 {
                now_us += 1_000;
                rx_at(&mut fx, now_us, b"req");
                tx_ack_at(&mut fx, now_us);
                if (fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR) != 0 {
                    break;
                }
            }
            assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_ADAPTIVE_ACK, 0);
            assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR, 0);
            assert_eq!(check_parity(&fx, "adaptive-at-floor"), tb.ticks_from_us(40_000));

            if tb.units_per_second == 1_000_000_000 {
                // Step 1: 30,001 us gap lifts ATO from 40,000,000 ns to 50,001,000 ns (above floor).
                now_us += 30_001;
                rx_at(&mut fx, now_us, b"g30");
                assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR, 0);
                assert_eq!(fx.conn().fast_path_delayed_ack_delay_ticks(), 50_001_000);
                assert_eq!(check_parity(&fx, "ns-adaptive-50001us"), 50_001_000);
                tx_ack_at(&mut fx, now_us);

                // Step 2: 1,000 us gap decays ATO to `50,001,000/2 + 40,000,000/2 = 45,000,500 ns`,
                // which MUST truncate via `us_from_ticks` -> `ticks_from_us` to `45,000,000 ns`.
                now_us += 1_000;
                rx_at(&mut fx, now_us, b"g01");
                assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ATO_AT_FLOOR, 0);
                assert_eq!(fx.conn().fast_path_delayed_ack_delay_ticks(), 45_000_500);
                assert_eq!(check_parity(&fx, "ns-adaptive-sub-us-tail"), 45_000_000);
            }
        }
    }

    #[test]
    fn update_fast_rtt_inner_exact_parity_across_us_and_ns_timebases() {
        fn ref_update_fast_rtt(
            hot: &mut HotFastPathConn,
            flags: &mut u32,
            rtt_ticks: u32,
            rto_margin_ticks: u32,
        ) {
            let (srtt, var) = if (*flags & FAST_PATH_FLAG_HAS_SRTT) != 0 {
                let old = hot.srtt_ticks;
                (
                    smooth_u32::<3>(old, rtt_ticks),
                    smooth_u32::<2>(hot.rttvar_ticks, old.abs_diff(rtt_ticks)),
                )
            } else {
                (rtt_ticks, rtt_ticks >> 1)
            };
            hot.srtt_ticks = srtt;
            hot.rttvar_ticks = var;
            *flags |= FAST_PATH_FLAG_HAS_SRTT | FAST_PATH_FLAG_RTT_SAMPLED;
            if rtt_ticks == 0 {
                *flags |= FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
            } else {
                *flags &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
            }
            let is_ns = (*flags & FAST_PATH_FLAG_NS_TIMEBASE) != 0;
            let unit = if is_ns { 16_000 } else { 16 };
            let rto = u64::from(srtt) + (4 * u64::from(var)).max(u64::from(rto_margin_ticks));
            hot.rto_16us = (rto / unit).min(u64::from(u16::MAX)) as u16;
        }

        let samples = [
            0u32, 1, 15, 16, 17, 120, 999, 1_000, 15_999, 16_000, 65_534, 65_535, 65_536,
            200_000, 1_000_000, 2_000_000, 60_000_000, 2_000_000_000, u32::MAX,
        ];
        for is_ns in [false, true] {
            let base_flags = FAST_PATH_OK | if is_ns { FAST_PATH_FLAG_NS_TIMEBASE } else { 0 };
            let ticks_per_us = if is_ns { 1_000 } else { 1 };
            for minimum in [1u64, 200_000, 200_001, 1_000_000, 1_048_560] {
                let rto_margin_ticks = (minimum.max(1_000) * ticks_per_us) as u32;
                let mut cfg = fp_cfg(false, false);
                cfg.connection.timebase.units_per_second = 1_000_000 * ticks_per_us;
                cfg.connection.rto_min_us = minimum;
                let srv = Endpoint::for_local_address(cfg, [2; 32], 0, IpAddr::V4(SERVER_IP)).unwrap();
                assert_eq!(srv.fast_path_rto_margin_ticks, rto_margin_ticks);
                // 1. First sample (`!HAS_SRTT`) + steady-state sequence with `CLEAR_ZERO_RTT_BLOCK = true`.
                let mut ref_hot = HotFastPathConn::default();
                let mut got_hot = HotFastPathConn::default();
                let mut ref_flags = base_flags;
                let mut got_flags = base_flags;
                for &sample in &samples {
                    ref_update_fast_rtt(&mut ref_hot, &mut ref_flags, sample, rto_margin_ticks);
                    if is_ns {
                        update_fast_rtt_inner::<true, true>(&mut got_hot, &mut got_flags, sample, rto_margin_ticks);
                    } else {
                        update_fast_rtt_inner::<false, true>(&mut got_hot, &mut got_flags, sample, rto_margin_ticks);
                    }
                    assert_eq!(
                        (got_hot.srtt_ticks, got_hot.rttvar_ticks, got_hot.rto_16us, got_flags),
                        (ref_hot.srtt_ticks, ref_hot.rttvar_ticks, ref_hot.rto_16us, ref_flags),
                        "clear=true mismatch is_ns={is_ns} margin={rto_margin_ticks} sample={sample}",
                    );
                }

                // 2. Explicit `ZERO_RTT_BLOCKED` set on 0, then cleared on >0 when `CLEAR_ZERO_RTT_BLOCK = true`.
                let mut h_clear = HotFastPathConn::default();
                let mut f_clear = base_flags;
                if is_ns {
                    update_fast_rtt_inner::<true, true>(&mut h_clear, &mut f_clear, 0, rto_margin_ticks);
                    assert_ne!(f_clear & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
                    update_fast_rtt_inner::<true, true>(&mut h_clear, &mut f_clear, 500_000, rto_margin_ticks);
                    assert_eq!(f_clear & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
                } else {
                    update_fast_rtt_inner::<false, true>(&mut h_clear, &mut f_clear, 0, rto_margin_ticks);
                    assert_ne!(f_clear & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
                    update_fast_rtt_inner::<false, true>(&mut h_clear, &mut f_clear, 500, rto_margin_ticks);
                    assert_eq!(f_clear & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
                }

                // 3. `CLEAR_ZERO_RTT_BLOCK = false` (caller guarantees `ZERO_RTT_BLOCKED == 0`).
                let mut ref_hot2 = HotFastPathConn::default();
                let mut got_hot2 = HotFastPathConn::default();
                let mut ref_flags2 = base_flags;
                let mut got_flags2 = base_flags;
                for &sample in &samples {
                    if (ref_flags2 & FAST_PATH_FLAG_ZERO_RTT_BLOCKED) != 0 {
                        // Reset the gate the way a fresh non-blocked caller state is entered.
                        ref_flags2 &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
                        got_flags2 &= !FAST_PATH_FLAG_ZERO_RTT_BLOCKED;
                    }
                    ref_update_fast_rtt(&mut ref_hot2, &mut ref_flags2, sample, rto_margin_ticks);
                    if is_ns {
                        update_fast_rtt_inner::<true, false>(&mut got_hot2, &mut got_flags2, sample, rto_margin_ticks);
                    } else {
                        update_fast_rtt_inner::<false, false>(&mut got_hot2, &mut got_flags2, sample, rto_margin_ticks);
                    }
                    assert_eq!(
                        (got_hot2.srtt_ticks, got_hot2.rttvar_ticks, got_hot2.rto_16us, got_flags2),
                        (ref_hot2.srtt_ticks, ref_hot2.rttvar_ticks, ref_hot2.rto_16us, ref_flags2),
                        "clear=false mismatch is_ns={is_ns} margin={rto_margin_ticks} sample={sample}",
                    );
                }
            }
        }

        // 4. End-to-end `fast_path_rx_accept_pipelined` parity on both `us` and `ns` timebases:
        //    zero-RTT block set on single-flight, skipped while blocked, cleared via pipelined retirement,
        //    and merged `rx_delta < u16::MAX` (`min_rtt_us` / `FAST_PATH_MIN_RTT_COLD`) boundary.
        let us_tb = crate::CallerTimebase { units_per_second: 1_000_000, ..Default::default() };
        let ns_tb = crate::CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() };
        for tb in [us_tb, ns_tb] {
            let is_ns = tb.units_per_second == 1_000_000_000;
            let scale = if is_ns { 1_000u32 } else { 1u32 };
            let mut c_cfg = fp_cfg(true, false);
            let mut s_cfg = fp_cfg(true, false);
            c_cfg.connection.timebase = tb;
            s_cfg.connection.timebase = tb;
            let mut fx = Fx::new(c_cfg, s_cfg);
            fx.arm(1, 1480);

            let mut now_us: u32 = 100_000;
            let mut hdr = [0u8; 32];
            let tx_at = |fx: &mut Fx, t_us: u32, len: u16, hdr: &mut [u8; 32]| -> u32 {
                let FastPathPipeTxOutcome::Fast { seq_end, .. } =
                    fx.srv.fast_path_tx_reply_pipelined(fx.slot, t_us, t_us / 1000, len, 0, 0, hdr)
                else {
                    panic!("expected Fast TX at {t_us}");
                };
                seq_end
            };
            let ack_at = |fx: &mut Fx, t_us: u32, ack: u32| {
                let ts = fx.ts_opt();
                let pkt = build_cli_seg(fx.c_seq, ack, ACK, fx.peer_wnd, ts, &[]);
                let out = fx.srv.fast_path_rx_accept_pipelined(fx.slot, t_us, fx.key, &pkt);
                assert!(matches!(out, FastPathPipeRxOutcome::FastPureAck { .. }), "ack_at {t_us}: {out:?}");
                fx.c_ack = ack;
            };

            // Merged `rx_delta < u16::MAX` boundary: 65_534 us stays in hot `min_rtt_us` & `last_rx_delta_us`.
            let s1 = tx_at(&mut fx, now_us, 16, &mut hdr);
            now_us += 65_534;
            ack_at(&mut fx, now_us, s1);
            assert_eq!(fx.hot().min_rtt_us, 65_534);
            assert_eq!(fx.hot().last_rx_delta_us, 65_534);
            assert_eq!(fx.hot().hot_flags & (FAST_PATH_FLAG_LAST_RTT_IN_META | FAST_PATH_FLAG_RX_TIME_IN_META), 0);

            // `rx_delta == 65_535` (`FAST_PATH_MIN_RTT_COLD`) spills to cold meta without overwriting hot `min_rtt_us`.
            let s2 = tx_at(&mut fx, now_us, 16, &mut hdr);
            now_us += 65_535;
            ack_at(&mut fx, now_us, s2);
            assert_eq!(fx.hot().min_rtt_us, 65_534);
            assert_eq!(fx.hot().last_rx_delta_us, u16::MAX);
            assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_LAST_RTT_IN_META, 0);
            assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META, 0);
            assert_eq!(fx.meta().last_rtt_us, 65_535);

            // Zero-RTT sample (`rx_delta == 0`) sets `ZERO_RTT_BLOCKED` and updates `min_rtt_us` to 0.
            let s3 = tx_at(&mut fx, now_us, 16, &mut hdr);
            ack_at(&mut fx, now_us, s3);
            assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
            assert_eq!(fx.hot().min_rtt_us, 0);
            let srtt_after_zero = fx.hot().srtt_ticks;

            // Next single-flight ACK skips `update_fast_rtt_inner` while `ZERO_RTT_BLOCKED` is set.
            let s4 = tx_at(&mut fx, now_us, 16, &mut hdr);
            now_us += 500;
            ack_at(&mut fx, now_us, s4);
            assert_ne!(fx.hot().hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
            assert_eq!(fx.hot().srtt_ticks, srtt_after_zero);

            // Pipelined 2-flight retirement (`fast_path_pipe_retire_ack` -> `CLEAR_ZERO_RTT_BLOCK = true`)
            // clears `ZERO_RTT_BLOCKED` and smooths SRTT using the exact timebase scale.
            now_us += 100;
            let p1 = tx_at(&mut fx, now_us, 16, &mut hdr);
            let p2 = tx_at(&mut fx, now_us, 16, &mut hdr);
            let expected_srtt = smooth_u32::<3>(srtt_after_zero, 250 * scale);
            now_us += 250;
            ack_at(&mut fx, now_us, p1);
            assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
            assert_eq!(fx.hot().srtt_ticks, expected_srtt);
            ack_at(&mut fx, now_us, p2);
            assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_ZERO_RTT_BLOCKED, 0);
        }
    }

    #[test]
    fn fast_path_tcp_hdr_write_into_matches_encode_fast_tcp_hdr_20b_and_32b() {
        for has_ts in [false, true] {
            let mut hot = HotFastPathConn::default();
            hot.wire_ports = 0x1F90_C351;
            hot.rcv_nxt = 0xDEAD_BEEF;
            hot.ts_offset = 0xFFFF_FF10;
            hot.ts_recent = 0x1234_5678;
            hot.pseudo_sum = 0x4A2B;
            hot.hot_flags = FAST_PATH_OK | if has_ts { FAST_PATH_FLAG_TIMESTAMPS } else { 0 };

            let exp_len: usize = if has_ts { 32 } else { 20 };
            for payload_len in [0u16, 1, 64, 1448] {
                let csum = fold_pseudo_with_len(hot.pseudo_sum, exp_len as u16 + payload_len);
                for (seq, flags, adv_wnd, ts_tick) in [
                    (0x0102_0304u32, wire::ACK | wire::PSH, 0x7FFF_u16, 0x0000_0200u32),
                    (0xFFFF_FFF0u32, wire::ACK, 0x0001_u16, 0x0000_00F5u32),
                ] {
                    let hdr = FastPathTcpHdr::from_hot(&hot, seq, flags, adv_wnd, csum, ts_tick);
                    assert_eq!(usize::from(hdr.header_len), exp_len);

                    let mut ref_buf = [0xA5u8; 32];
                    let ref_len = encode_fast_tcp_hdr(&hot, seq, flags, adv_wnd, csum, ts_tick, &mut ref_buf);
                    assert_eq!(usize::from(ref_len), exp_len);

                    // Write into exact-sized slice (proves 20 B write never touches past byte 20).
                    let mut exact_buf = vec![0x5Au8; exp_len];
                    hdr.write_into(&mut exact_buf);
                    assert_eq!(exact_buf.as_slice(), &ref_buf[..exp_len]);
                    if !has_ts {
                        assert!(ref_buf[20..].iter().all(|&b| b == 0xA5));
                    }
                    // Verify big-endian fields explicitly.
                    assert_eq!(&exact_buf[0..4], &hot.wire_ports.to_be_bytes());
                    assert_eq!(&exact_buf[4..8], &seq.to_be_bytes());
                    assert_eq!(&exact_buf[8..12], &hot.rcv_nxt.to_be_bytes());
                    assert_eq!(exact_buf[12], if has_ts { 0x80 } else { 0x50 });
                    assert_eq!(exact_buf[13], flags);
                    assert_eq!(&exact_buf[14..16], &adv_wnd.to_be_bytes());
                    assert_eq!(&exact_buf[16..18], &csum.to_be_bytes());
                    assert_eq!(&exact_buf[18..20], &[0, 0]);
                    if has_ts {
                        assert_eq!(&exact_buf[20..24], &[1, 1, 8, 10]);
                        assert_eq!(&exact_buf[24..28], &ts_tick.wrapping_add(hot.ts_offset).to_be_bytes());
                        assert_eq!(&exact_buf[28..32], &hot.ts_recent.to_be_bytes());
                    }
                }
            }
        }
    }

    #[test]
    fn fast_path_tx_reply_with_rollback_safety_and_parity() {
        fn hot_bytes(h: HotFastPathConn) -> [u8; core::mem::size_of::<HotFastPathConn>()] {
            // Compare all HotFastPathConn fields bit-for-bit via byte snapshot.
            let mut out = [0u8; core::mem::size_of::<HotFastPathConn>()];
            // SAFETY: HotFastPathConn is #[repr(C, align(64))] of integer fields with no padding.
            #[allow(unsafe_code)]
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&h as *const HotFastPathConn).cast::<u8>(),
                    out.as_mut_ptr(),
                    out.len(),
                );
            }
            out
        }

        for timestamps in [true, false] {
            let mut fx = Fx::new(fp_cfg(timestamps, false), fp_cfg(timestamps, false));
            fx.arm(1, 1480);
            assert!(fx.srv.fast_path_slot_hot_if_ok(fx.slot).is_some());
            fx.t += 5_000;
            assert!(matches!(fx.rx_data(b"ping"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
            fx.t += 50;

            let hot_before = hot_bytes(fx.hot());
            let stream_end_before = fx.srv.fast_path_tx_stream_end(fx.slot).unwrap();
            let now_us = fx.t as u32;
            let ts_tick = (fx.t / 1000) as u32;
            let reply_len = 64u16;

            // Capture reference prepared header via `fast_path_tx_reply_prepare_pipelined`.
            let mut ref_hdr = [0u8; 32];
            let ref_prep = fx.srv
                .fast_path_tx_reply_prepare_pipelined(fx.slot, now_us, ts_tick, reply_len, 0, 0, &mut ref_hdr)
                .unwrap();

            // 1. Emit returning Ok(false) -> EmitAborted, HotFastPathConn bit-for-bit untouched.
            let mut got_hdr = [0u8; 32];
            let res_abort: FastPathPipeTxWithOutcome<u32> = fx.srv.fast_path_tx_reply_with(
                fx.slot, now_us, ts_tick, reply_len, 0, 0,
                |neigh_id, ipv4_dst_be, tcp_hdr| {
                    assert_eq!(neigh_id, ref_prep.neigh_id);
                    assert_eq!(ipv4_dst_be, ref_prep.ipv4_dst_be);
                    assert_eq!(tcp_hdr.header_len, ref_prep.tcp_header_len);
                    tcp_hdr.write_into(&mut got_hdr[..usize::from(tcp_hdr.header_len)]);
                    Ok(false)
                },
            );
            assert_eq!(res_abort, FastPathPipeTxWithOutcome::EmitAborted);
            assert_eq!(&got_hdr[..usize::from(ref_prep.tcp_header_len)], &ref_hdr[..usize::from(ref_prep.tcp_header_len)]);
            assert_eq!(hot_bytes(fx.hot()), hot_before, "HotFastPathConn mutated on EmitAborted (ts={timestamps})");
            assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(stream_end_before));

            // 2. Emit returning Err(e) -> EmitErr(e), HotFastPathConn bit-for-bit untouched.
            let res_err: FastPathPipeTxWithOutcome<u32> = fx.srv.fast_path_tx_reply_with(
                fx.slot, now_us, ts_tick, reply_len, 0, 0,
                |_, _, _| Err(0xBAD_u32),
            );
            assert_eq!(res_err, FastPathPipeTxWithOutcome::EmitErr(0xBAD_u32));
            assert_eq!(hot_bytes(fx.hot()), hot_before, "HotFastPathConn mutated on EmitErr (ts={timestamps})");
            assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(stream_end_before));

            // 3. Fallback checks must NOT invoke emit and must leave HotFastPathConn untouched.
            let mut invoked = false;
            let res_len: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(
                fx.slot, now_us, ts_tick, 0, 0, 0,
                |_, _, _| { invoked = true; Ok(true) },
            );
            assert_eq!(res_len, FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::PayloadLenInvalid));
            assert!(!invoked && hot_bytes(fx.hot()) == hot_before);

            let res_idle: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(
                fx.slot, now_us.wrapping_add(10_000_000), ts_tick, reply_len, 0, 0,
                |_, _, _| { invoked = true; Ok(true) },
            );
            assert_eq!(res_idle, FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::IdleRestart));
            assert!(!invoked && hot_bytes(fx.hot()) == hot_before);

            // 4. Emit returning Ok(true) -> Committed, advances snd_nxt/flight identically.
            let res_ok: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(
                fx.slot, now_us, ts_tick, reply_len, 0, 0,
                |_, _, _| Ok(true),
            );
            assert_eq!(res_ok, FastPathPipeTxWithOutcome::Committed { seq_start: ref_prep.seq_start, seq_end: ref_prep.seq_end });
            assert!(fx.hot().has_flight());
            assert_eq!(fx.hot().snd_nxt, ref_prep.seq_end);
            assert_eq!(fx.hot().tx_slot, 1);
            assert_eq!(fx.srv.fast_path_tx_stream_end(fx.slot), Some(stream_end_before + u64::from(reply_len)));

            // 5. Second pipelined flight commit + SlotNotFast check after invalidation.
            let res_pipe: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(
                fx.slot, now_us + 10, ts_tick, 32, 0, 0,
                |_, _, _| Ok(true),
            );
            assert_eq!(res_pipe, FastPathPipeTxWithOutcome::Committed {
                seq_start: ref_prep.seq_end,
                seq_end: ref_prep.seq_end.wrapping_add(32),
            });
            assert_eq!(fx.hot().tx_slot & PIPE_SLOT_COUNT_MASK, 2);

            let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
            assert!(fx.srv.fast_path_slot_hot_if_ok(fx.slot).is_none());
            let res_not_fast: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(
                fx.slot, now_us + 20, ts_tick, 16, 0, 0,
                |_, _, _| { invoked = true; Ok(true) },
            );
            assert_eq!(res_not_fast, FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::SlotNotFast));
            assert!(!invoked);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc6928#section-2
    //= type=test
    //= reason=Fast-path graduated IW10 connections track initial-window bursts across pipelined/GSO, single-flight jumbo, and live-flight graduations so >4 KB IW loss triggers RFC 3390 restart fallback while clean fast-path single-flight ACK retires the initial epoch and prevents false steady-state fallback.
    //# Furthermore, to limit any negative effect that a larger initial window may have on links with limited bandwidth or buffer space, implementations SHOULD fall back to RFC 3390 for the restart window (RW) if any packet loss is detected during either the initial window or a restart window, and more than 4 KB of data is sent.

    //= https://www.rfc-editor.org/rfc/rfc6928#section-12
    //= type=test
    //= reason=Fast-path graduated IW10 initial-burst loss latches iw_setup_loss and records the peer in Endpoint::setup_loss_cache (falling back new connections to RFC 3390 IW), while clean fast-path graduation followed by steady-state loss does not poison setup_loss_cache.
    //# The sender SHOULD cache such information about connection setups using an initial window larger than allowed by RFC 3390, and new connections SHOULD fall back to the initial window allowed by RFC 3390 if there is evidence of performance issues.
    #[test]
    fn iw10_fast_path_epoch_burst_clean_ack_and_live_graduation() {
        let iw10_cfg = |mss: u16| {
            let mut c = fp_cfg(false, false);
            c.connection.mss = mss;
            c.connection.initial_window = crate::InitialWindow::Iw10;
            c.connection.nagle = false;
            c.connection.tlp = false;
            c.max_setup_cache_entries = 4;
            c
        };

        // (a) Post-3WHS zero-flight graduation -> pipelined >4 KB IW burst -> demote + RTO
        //     must latch iw_fallback, iw_setup_loss, and populate Endpoint::setup_loss_cache.
        for use_gso in [false, true] {
            let mut fx = Fx::new(iw10_cfg(1_000), iw10_cfg(1_000));
            fx.arm(1, 1480);
            assert!(fx.hot().fast_ok());
            fx.t += 1_000;
            let base = fx.hot().snd_nxt;
            let payloads: Vec<Vec<u8>> = if use_gso {
                let (s, e, _) = fx.tx_multi(5_000, 1_000, true, true, 0);
                assert_eq!((s, e), (base, base.wrapping_add(5_000)));
                vec![vec![0x41; 5_000]]
            } else {
                for i in 0..5u32 {
                    let (s, e, _) = fx.tx(1_000);
                    assert_eq!((s, e), (base.wrapping_add(i * 1_000), base.wrapping_add((i + 1) * 1_000)));
                }
                (0..5).map(|_| vec![0x42; 1_000]).collect()
            };
            let slices: Vec<FastPathFlightSlice<'_>> = if use_gso {
                vec![flight(base, base.wrapping_add(5_000), fx.t, &payloads[0], 1_000)]
            } else {
                payloads
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        let s = base.wrapping_add(i as u32 * 1_000);
                        flight(s, s.wrapping_add(1_000), fx.t, p, 0)
                    })
                    .collect()
            };
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == Done);
            let dl = fx.conn().next_deadline().unwrap();
            fx.srv.on_timeout(dl, 16).unwrap();
            assert!(fx.conn().iw_setup_loss(), "fast-path IW burst loss must latch iw_setup_loss (gso={use_gso})");
            assert!(fx.conn().iw_test_state().1, "fast-path >4 KB IW burst loss must latch iw_fallback (gso={use_gso})");
            assert!(!fx.conn().refresh_work(), "one-shot setup-loss cache publish must release refresh_work");
            assert_eq!(fx.srv.setup_loss_cache_len(), 1);
            let fallback_id = fx
                .srv
                .connect(
                    dl,
                    SocketAddr::new(IpAddr::V4(SERVER_IP), 45_001),
                    SocketAddr::new(IpAddr::V4(CLIENT_IP), 8080),
                )
                .unwrap();
            assert_eq!(fx.srv.transport_info(fallback_id).unwrap().cwnd, 4_000);
        }

        // (b) Post-3WHS zero-flight graduation -> clean single-flight TX + full ACK on fast path
        //     -> demote -> later steady-state >4 KB loss MUST NOT falsely latch iw_fallback/setup_loss_cache.
        {
            let mut fx = Fx::new(iw10_cfg(1_000), iw10_cfg(1_000));
            fx.arm(1, 1480);
            fx.t += 1_000;
            fx.tx_ack_round(1_000, 200);
            assert!(fx.srv.fast_path_sync_to_cold_slot(fx.slot as usize).is_some());
            assert!(!fx.hot().fast_ok());
            fx.t += 100;
            fx.srv.on_timeout(fx.t, 16).unwrap();
            fx.srv.write(fx.sid, &[0x55; 5_000]).unwrap();
            let _ = drain_tx(&mut fx.srv, fx.t);
            let dl = fx.conn().next_deadline().unwrap();
            fx.srv.on_timeout(dl, 16).unwrap();
            assert!(!fx.conn().iw_setup_loss(), "clean fast-path IW must retire epoch before steady-state loss");
            assert!(!fx.conn().iw_test_state().1);
            assert_eq!(fx.srv.setup_loss_cache_len(), 0);
        }

        // (c) Mid-burst live-flight graduation with 3 KB (<=4 KB) cold prefix -> +2 KB fast-path TX
        //     (total 5 KB > 4 KB) -> demote + RTO must latch iw_fallback and iw_setup_loss.
        {
            let mut fx = Fx::new(iw10_cfg(1_000), iw10_cfg(1_000));
            fx.t += 1_000;
            let base = fx.cold_send_seq(&[0x61; 3_000], 2048);
            assert_eq!(fx.conn().iw_test_state().0, Some((3_000, true)));
            let mut extracted = [FastPathExtractedFlight::default(); 8];
            let mut pbuf = vec![0u8; 16_384];
            let n = fx
                .srv
                .fast_path_graduate_with_cold_flights(fx.sid, 1, 1480, 1460, &mut extracted, &mut pbuf)
                .expect("live-flight graduation with 3 KB cold IW flights must succeed");
            assert_eq!(n, 3);
            assert!(fx.hot().fast_ok());
            let (s4, e4, _) = fx.tx(1_000);
            let (s5, e5, _) = fx.tx(1_000);
            assert_eq!((s4, e4, s5, e5), (base.wrapping_add(3_000), base.wrapping_add(4_000), base.wrapping_add(4_000), base.wrapping_add(5_000)));
            assert_eq!(fx.conn().iw_test_state().0, Some((5_000, true)));
            let p1 = [0x61u8; 1_000];
            let slices = [
                flight(base, base.wrapping_add(1_000), fx.t, &p1, 0),
                flight(base.wrapping_add(1_000), base.wrapping_add(2_000), fx.t, &p1, 0),
                flight(base.wrapping_add(2_000), base.wrapping_add(3_000), fx.t, &p1, 0),
                flight(s4, e4, fx.t, &p1, 0),
                flight(s5, e5, fx.t, &p1, 0),
            ];
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &slices) == Done);
            let dl = fx.conn().next_deadline().unwrap();
            fx.srv.on_timeout(dl, 16).unwrap();
            assert!(fx.conn().iw_setup_loss() && fx.conn().iw_test_state().1);
        }

        // (d) Post-3WHS zero-flight graduation (jumbo MSS 8960) -> single-flight 5 KB (>4 KB) TX without ACK
        //     -> demote via fast_path_inject_flights + RTO must latch iw_fallback and iw_setup_loss.
        {
            let mut fx = Fx::new(iw10_cfg(8960), iw10_cfg(8960));
            fx.srv.fast_path_set_max_flight_payload(8960);
            fx.arm(1, 8980);
            fx.t += 1_000;
            let (s, e, segs) = fx.tx(5_000);
            assert_eq!(segs, 1);
            let payload = vec![0x77u8; 5_000];
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(s, e, fx.t, &payload, 0)]) == Done);
            assert_eq!(fx.conn().iw_test_state().0, Some((5_000, true)));
            let dl = fx.conn().next_deadline().unwrap();
            fx.srv.on_timeout(dl, 16).unwrap();
            assert!(fx.conn().iw_setup_loss() && fx.conn().iw_test_state().1);
        }

        // (e) Fast-path pipelined 5 KB IW burst -> partial ACK 1 KB closes open without retiring,
        //     follow-up 2 KB does not extend bytes, completing ACK 5 KB retires iw_epoch to None.
        {
            let mut fx = Fx::new(iw10_cfg(1_000), iw10_cfg(1_000));
            fx.arm(1, 1480);
            fx.t += 1_000;
            let base = fx.hot().snd_nxt;
            for _ in 0..5 {
                let _ = fx.tx(1_000);
            }
            assert_eq!(fx.conn().iw_test_state().0, Some((5_000, true)));
            fx.t += 200;
            assert!(matches!(fx.rx_ack(base.wrapping_add(1_000)), FastPathPipeRxOutcome::FastPureAck { .. }));
            assert_eq!(fx.conn().iw_test_state().0, Some((5_000, false)));
            let _ = fx.tx(1_000);
            let _ = fx.tx(1_000);
            assert_eq!(fx.conn().iw_test_state().0, Some((5_000, false)));
            fx.t += 200;
            assert!(matches!(fx.rx_ack(base.wrapping_add(5_000)), FastPathPipeRxOutcome::FastPureAck { .. }));
            assert_eq!(fx.conn().iw_test_state().0, None);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-3.2
    //= type=test
    //= reason=Verifies fast-path single delayed-ACK and multi-RX demotion preserve exact Last.ACK.sent so TSval echoing follows Section 4.3 rules without false overwrites or false rejections.
    //# The exact rules on which TSval MUST be echoed are given in
    //# Section 4.3.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
    //= type=test
    //= reason=Fast-path single delayed-ACK RX demotion preserves true Last.ACK.sent = S so a straddling retransmission [S+k, ...) cannot overwrite TS.Recent from the earliest unacknowledged segment.
    //# Thus,
    //# when delayed ACKs are in use, the receiver SHOULD reply with the
    //# TSval field from the earliest unacknowledged segment.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
    //= type=test
    //= reason=Verifies Last.ACK.sent remains exact across single delayed-ACK demotion, 1-flight RPC TX -> multi-RX demotion, and single-RX pure ACK -> multi-RX demotion.
    //# TS.Recent holds a timestamp to be echoed in TSecr whenever a
    //# segment is sent, and Last.ACK.sent holds the ACK field from the
    //# last segment sent.  Last.ACK.sent will equal RCV.NXT except when
    //# <ACK>s have been delayed.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
    //= type=test
    //= reason=Asserts Rule (2) rejects straddling retransmissions past true Last.ACK.sent and accepts valid SEG.SEQ == true Last.ACK.sent updates after fast-path demotion.
    //# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
    //#
    //# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
    //= type=test
    //= reason=Asserts PAWS Rule R3 holds across fast-path single delayed-ACK and multi-RX demotions.
    //# R3)  If an arriving segment satisfies SEG.TSval >= TS.Recent and
    //# SEG.SEQ <= Last.ACK.sent (see Section 4.3), then record its
    //# timestamp in TS.Recent.
    #[test]
    fn fast_path_delayed_ack_and_multi_rx_demotion_preserve_exact_last_ack_sent() {
        // (a) Single delayed-ACK RX [S, S+64) with TSval=T1, then straddling retransmit [S+16, S+80)
        //     with TSval=T2 > T1 demotes and MUST keep Last.ACK.sent == S and TS.Recent == T1.
        {
            let mut fx = Fx::cubic(false, 65_536);
            fx.t += 10_000;
            let s0 = fx.c_seq;
            let t1 = fx.c_ts.wrapping_add(10);
            let t2 = t1.wrapping_add(5);
            let t3 = t2.wrapping_add(5);
            let p1 = build_cli_seg(s0, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((t1, 0)), &[0x11; 64]);
            assert!(matches!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &p1),
                FastPathPipeRxOutcome::FastData { payload_len: 64, .. }
            ));
            assert_eq!(fx.hot().ts_recent, t1);
            fx.t += 1_000;
            let straddle = build_cli_seg(s0.wrapping_add(16), fx.c_ack, ACK | PSH, fx.peer_wnd, Some((t2, 0)), &[0x22; 64]);
            assert_eq!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &straddle),
                FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::SeqOutOfOrder)
            );
            fx.srv.input(fx.t, c2s_ip(), &straddle).unwrap();
            let (ts_rec, _, _, last_ack, _, _) = fx.conn().fast_path_test_ts_state();
            assert_eq!((last_ack, ts_rec), (crate::seq::Seq(s0), t1));
            let pkts = drain_tx(&mut fx.srv, fx.t);
            let ack_seg = wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap();
            assert_eq!(ack_seg.options.timestamps.unwrap().1, t1);

            // Valid straddling retransmission at SEG.SEQ == s0 extending past RCV.NXT (passes R2) with TSval = t3 DOES update TS.Recent.
            let mut fx2 = Fx::cubic(false, 65_536);
            fx2.t += 10_000;
            let s0 = fx2.c_seq;
            let p1 = build_cli_seg(s0, fx2.c_ack, ACK | PSH, fx2.peer_wnd, Some((t1, 0)), &[0x11; 64]);
            assert!(matches!(
                fx2.srv.fast_path_rx_accept_pipelined(fx2.slot, fx2.t as u32, fx2.key, &p1),
                FastPathPipeRxOutcome::FastData { payload_len: 64, .. }
            ));
            fx2.t += 1_000;
            let retx_s0 = build_cli_seg(s0, fx2.c_ack, ACK | PSH, fx2.peer_wnd, Some((t3, 0)), &[0x11; 80]);
            assert_eq!(
                fx2.srv.fast_path_rx_accept_pipelined(fx2.slot, fx2.t as u32, fx2.key, &retx_s0),
                FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::SeqOutOfOrder)
            );
            fx2.srv.input(fx2.t, c2s_ip(), &retx_s0).unwrap();
            assert_eq!(fx2.conn().fast_path_test_ts_state().0, t3);
        }

        // (b) Both 1-flight RPC TX (`reset_multi == false`) and single-RX pure ACK
        //     (`multi_rx_was_set == false`) followed by a 2-segment RX burst and demotion MUST
        //     preserve exact `Last.ACK.sent` so `SEG.SEQ == true_last_ack_sent` updates TS.Recent.
        for use_pure_ack in [false, true] {
            let mut fx = Fx::cubic(false, 65_536);
            fx.t += 10_000;
            assert!(matches!(fx.rx_data(&[0x33; 64]), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            let mut hdr = [0u8; 32];
            if use_pure_ack {
                assert!(matches!(
                    fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut hdr),
                    FastPathPipeTxOutcome::Fast { .. }
                ));
            } else {
                let (_, end, infl) = fx.tx(64);
                assert_eq!(infl, 1);
                fx.t += 500;
                assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            }
            let true_last_ack = fx.c_seq;
            fx.t += 1_000;
            let t1 = fx.c_ts.wrapping_add(20);
            let t2 = t1.wrapping_add(1);
            let t3 = t2.wrapping_add(5);
            let b1 = build_cli_seg(true_last_ack, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((t1, 0)), &[0x44; 64]);
            let b2 = build_cli_seg(true_last_ack.wrapping_add(64), fx.c_ack, ACK | PSH, fx.peer_wnd, Some((t2, 0)), &[0x55; 64]);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &b1), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &b2), FastPathPipeRxOutcome::FastData { payload_len: 64, need_immediate_ack: true, .. }));
            fx.t += 500;
            // Demote via a straddling retransmission starting at SEG.SEQ == true_last_ack extending past RCV.NXT (128 B) with TSval = t3.
            let retx = build_cli_seg(true_last_ack, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((t3, 0)), &[0x44; 144]);
            assert_eq!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &retx),
                FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::SeqOutOfOrder)
            );
            fx.srv.input(fx.t, c2s_ip(), &retx).unwrap();
            let (ts_rec, _, _, last_ack, _, _) = fx.conn().fast_path_test_ts_state();
            assert_eq!((ts_rec, last_ack), (t3, crate::seq::Seq(true_last_ack)), "use_pure_ack={use_pure_ack}");
        }
    }

    // One batch brings two segments on the fast path, before any ACK goes out, and then the first of
    // them once more with a new ACK. It counts as on the general path. Without timestamps the fast path
    // does not keep which ACK it sent last, so the connection takes RCV.NXT - 1 for it when it leaves.
    // That is too high, and until the next ACK goes out the first segment is only old.
    #[test]
    fn a_repeated_segment_counts_after_the_fast_path_if_the_last_ack_sent_is_known() {
        for ts in [false, true] {
            let mut fx = Fx::armed(ts, false);
            fx.t += 10_000;
            let (sent, (una, end, _)) = (fx.t, fx.tx(64));
            fx.t += 100;
            let first = fx.c_seq;
            for _ in 0..2 {
                assert!(matches!(fx.rx_data(&[0x11; 64]), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            }
            let stamp = fx.ts_opt();
            let again = build_cli_seg(first, end, ACK | PSH, fx.peer_wnd, stamp, &[0x11; 64]);
            assert_eq!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &again),
                FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::SeqOutOfOrder)
            );
            assert!(fx.srv.fast_path_inject_flights(fx.slot, &[flight(una, end, sent, &[0x22; 64], 0)]) == Done);
            fx.srv.input(fx.t, c2s_ip(), &again).unwrap();
            let snd_una = |fx: &Fx| fx.conn().fast_path_test_seq_state().1;
            assert_eq!(snd_una(&fx), Seq(if ts { end } else { una }));
            assert_eq!(drain_tx(&mut fx.srv, fx.t).len(), 1);

            // The second one ends at RCV.NXT, which the ACK just sent names, so it counts either way.
            let stamp = fx.ts_opt();
            let again = build_cli_seg(first.wrapping_add(64), end, ACK | PSH, fx.peer_wnd, stamp, &[0x11; 64]);
            fx.srv.input(fx.t, c2s_ip(), &again).unwrap();
            assert_eq!(snd_una(&fx), Seq(end));
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.4
    //= type=test
    //= reason=Exercises per-tick timestamp byte budget enforcement across fast_path_tx_reply_prepare_pipelined, fast_path_tx_reply_with, and fast_path_tx_multi_prepare_pipelined plus cold-sync accounting and next-tick reset.
    //# It MUST tick at least once for each 2^31 bytes sent.
    #[test]
    fn fast_path_tx_timestamp_byte_budget_enforced_and_synced_on_fallback() {
        let budget = 3 * 1448u32;
        let mut sc = cubic_cfg(true, false, 65_536);
        sc.connection.timestamp_bytes_per_tick = budget;
        let mut cc = fp_cfg(true, false);
        (cc.connection.receive_capacity, cc.connection.send_capacity) = (65_536, 65_536);
        let mut fx = Fx::new(cc, sc);
        fx.arm(1, 1480);
        fx.t = 100_000;
        let tick0 = (fx.t / 1000) as u32;
        let mut hdr = [0u8; 32];

        // 1. fast_path_tx_reply_prepare_pipelined / commit: aborted prepare leaves budget untouched;
        //    committing exact `budget` exhausts the tick and triggers TimestampBudgetExceeded.
        let p1 = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, tick0, 1448, 0, 0, &mut hdr).unwrap();
        assert!(matches!(fx.srv.fast_path_tx_reply_commit_pipelined(p1), FastPathPipeTxOutcome::Fast { .. }));
        let p2 = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, tick0, 1448, 0, 0, &mut hdr).unwrap();
        assert!(matches!(fx.srv.fast_path_tx_reply_commit_pipelined(p2), FastPathPipeTxOutcome::Fast { .. }));
        let _aborted = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, tick0, 1448, 0, 0, &mut hdr).unwrap();
        let p3 = fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, tick0, 1448, 0, 0, &mut hdr).unwrap();
        let FastPathPipeTxOutcome::Fast { seq_end: end0, .. } = fx.srv.fast_path_tx_reply_commit_pipelined(p3) else { panic!() };
        assert_eq!(
            fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, tick0, 1, 0, 0, &mut hdr),
            Err(FastPathTxFallbackReason::TimestampBudgetExceeded)
        );
        fx.t += 1_000;
        assert!(matches!(fx.rx_ack(end0), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));

        // 2. fast_path_tx_reply_with: EmitAborted / EmitErr do not charge budget; hitting budget falls back.
        let tick1 = (fx.t / 1000) as u32;
        let abort_res: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(fx.slot, fx.t as u32, tick1, 1448, 0, 0, |_, _, _| Ok(false));
        assert_eq!(abort_res, FastPathPipeTxWithOutcome::EmitAborted);
        let mut end1 = end0;
        for _ in 0..3 {
            let ok: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(fx.slot, fx.t as u32, tick1, 1448, 0, 0, |_, _, _| Ok(true));
            let FastPathPipeTxWithOutcome::Committed { seq_end, .. } = ok else { panic!("{ok:?}") };
            end1 = seq_end;
        }
        let ex: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(fx.slot, fx.t as u32, tick1, 1, 0, 0, |_, _, _| Ok(true));
        assert_eq!(ex, FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::TimestampBudgetExceeded));
        fx.t += 1_000;
        assert!(matches!(fx.rx_ack(end1), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));

        // 3. fast_path_tx_multi_prepare_pipelined (GSO & scalar) + cold-sync accounting.
        let tick2 = (fx.t / 1000) as u32;
        assert_eq!(
            fx.prep_multi(4 * 1448, 1448, false, true, 0, &mut hdr),
            Err(FastPathTxFallbackReason::TimestampBudgetExceeded)
        );
        let (_, _, _) = fx.tx_multi(2 * 1448, 1448, false, true, 1448);
        let (_, end2, _) = fx.tx_multi(1448, 1448, true, false, 0);
        assert_eq!(
            fx.prep_multi(1, 1448, true, false, 0, &mut hdr),
            Err(FastPathTxFallbackReason::TimestampBudgetExceeded)
        );
        assert!(matches!(fx.rx_ack(end2), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        fx.srv.advance_clock(fx.t).unwrap();
        let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
        let (_, _, _, _, cold_tick, cold_bytes) = fx.conn().fast_path_test_ts_state();
        assert_eq!((cold_tick, cold_bytes), (u64::from(tick2), budget));
        fx.srv.write(fx.sid, b"cold-after-exhaust").unwrap();
        assert!(matches!(
            fx.srv.poll_transmit(fx.t, &mut [0u8; 2048], 8),
            Err(crate::EndpointError::Connection(crate::Error::TimestampBudgetExceeded))
        ));
        let next_tick_t = (u64::from(tick2) + 1) * 1000;
        let pkts = drain_tx(&mut fx.srv, next_tick_t);
        assert_eq!(first_data_pkt(&pkts).payload, b"cold-after-exhaust");
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
    //= type=test
    //= reason=Verifies graduated fast-path connections preserve exact 64-bit ts_recent_at and invalidate TS.Recent after >2147s and >24 days idle instead of clobbering ts_recent_at with fallback arrival time.
    //# We therefore require that an implementation of PAWS include a
    //# mechanism to "invalidate" the TS.Recent value when a connection is
    //# idle for more than 24 days.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
    //= type=test
    //= reason=Asserts post-idle wrapped-TSval segments arriving on a graduated fast-path connection fall back, are accepted when TS.Recent is invalid, and refresh TS.Recent via Rule R3.
    //# If
    //# TS.Recent is found to be invalid, then the segment is accepted,
    //# regardless of the failure of the timestamp check, and rule R3 updates
    //# TS.Recent with the TSval from the new segment.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.5
    //= type=test
    //= reason=Verifies fast-path ts_recent_at updates on pure window-update ACKs and does not falsely advance on delayed-ACK segments that leave TS.Recent unchanged.
    //# To detect how long the connection has been idle, the TCP MAY update a
    //# clock or timestamp value associated with the connection whenever
    //# TS.Recent is updated, for example.
    #[test]
    fn fast_path_idle_paws_invalidation_2147s_25d_window_update_and_delayed_ack() {
        use crate::connection::PAWS_RECENT_EXPIRY_US;

        // 1. Pure window-update ACK (req_len == 0, acked_bytes == 0) updates hot.ts_recent AND ts_recent_at.
        {
            let mut fx = Fx::cubic(false, 65_536);
            fx.t = 500_000;
            fx.srv.advance_clock(fx.t).unwrap();
            let v1 = fx.c_ts.wrapping_add(10);
            let wnd_upd = build_cli_seg(fx.c_seq, fx.c_ack, ACK, fx.peer_wnd + 1, Some((v1, 0)), &[]);
            assert!(matches!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &wnd_upd),
                FastPathPipeRxOutcome::FastPureAck { acked_bytes: 0, .. }
            ));
            let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
            let (ts_rec, _, ts_at, _, _, _) = fx.conn().fast_path_test_ts_state();
            assert_eq!((ts_rec, ts_at), (v1, 500_000));
        }

        // 2. Delayed-ACK second segment does NOT update hot.ts_recent or bump ts_recent_at.
        {
            let mut fx = Fx::cubic(false, 65_536);
            fx.t = 600_000;
            fx.srv.advance_clock(fx.t).unwrap();
            let v1 = fx.c_ts.wrapping_add(10);
            let v2 = v1.wrapping_add(5);
            let p1 = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((v1, 0)), &[0xaa; 64]);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &p1), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            fx.c_seq = fx.c_seq.wrapping_add(64);
            fx.t = 620_000;
            fx.srv.advance_clock(fx.t).unwrap();
            let p2 = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((v2, 0)), &[0xbb; 64]);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &p2), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
            let (ts_rec, _, ts_at, _, _, _) = fx.conn().fast_path_test_ts_state();
            assert_eq!((ts_rec, ts_at), (v1, 600_000));
        }

        // 3. Graduated fast-path idle at PAWS_RECENT_EXPIRY_US - 1 (must drop),
        //    PAWS_RECENT_EXPIRY_US (2147s, must accept), and 25 days (>24d, must accept).
        for (idle_us, expect_accept) in [
            (PAWS_RECENT_EXPIRY_US - 1, false),
            (PAWS_RECENT_EXPIRY_US, true),
            (25 * 86_400 * 1_000_000u64, true),
        ] {
            let mut fx = Fx::cubic(false, 65_536);
            fx.t = 200_000;
            fx.srv.advance_clock(fx.t).unwrap();
            assert!(matches!(fx.rx_data(b"hello"), FastPathPipeRxOutcome::FastData { payload_len: 5, .. }));
            let (_, end, _) = fx.tx(5);
            fx.t = 210_000;
            fx.srv.advance_clock(fx.t).unwrap();
            assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            let v0 = fx.hot().ts_recent;
            let t0 = fx.t;
            assert!(fx.hot().fast_ok());

            // Advance endpoint clock via periodic on_timeout in steps < 2^31 ms, staying FAST_PATH_OK.
            let step = 86_400 * 1_000_000u64; // 1 day
            let target = t0 + idle_us;
            let mut cur = t0;
            while cur < target {
                cur = cur.saturating_add(step).min(target);
                fx.srv.on_timeout(cur, 64).unwrap();
            }
            fx.t = target;
            assert!(fx.hot().fast_ok(), "idle_us={idle_us} must remain FAST_PATH_OK across on_timeout");

            let wrapped_ts = v0.wrapping_sub(10);
            let pkt = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((wrapped_ts, 0)), b"after-idle");
            assert_eq!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &pkt),
                FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PawsFailed)
            );
            fx.srv.input(fx.t, c2s_ip(), &pkt).unwrap();
            let (ts_rec, _, ts_at, _, _, _) = fx.conn().fast_path_test_ts_state();
            if expect_accept {
                let mut got = [0u8; 16];
                assert_eq!(fx.srv.read(fx.sid, &mut got).unwrap(), 10);
                assert_eq!(&got[..10], b"after-idle");
                assert_eq!((ts_rec, ts_at), (wrapped_ts, target));
                fx.t += 100_000;
                fx.srv.on_timeout(fx.t, 64).unwrap();
                let pkts = drain_tx(&mut fx.srv, fx.t);
                assert_eq!(wire::parse_unchecked(s2c_ip(), &pkts[0].1).unwrap().options.timestamps.unwrap().1, wrapped_ts);
            } else {
                assert_eq!(fx.srv.read(fx.sid, &mut [0u8; 16]), Err(crate::EndpointError::Connection(crate::Error::WouldBlock)));
                assert_eq!((ts_rec, ts_at), (v0, t0));
            }
        }

        // 4. Valid non-wrapped fast-path RX after >2147s idle updates 64-bit ts_recent_at accurately
        //    (without 32-bit us wraparound to 0), so a subsequent stale packet 1s later is rejected.
        {
            let mut fx = Fx::cubic(false, 65_536);
            fx.t = 200_000;
            fx.srv.advance_clock(fx.t).unwrap();
            assert!(matches!(fx.rx_data(b"init"), FastPathPipeRxOutcome::FastData { payload_len: 4, .. }));
            let (_, end, _) = fx.tx(4);
            fx.t = 210_000;
            assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            let v0 = fx.hot().ts_recent;

            let after_2500s = 210_000 + 2_500 * 1_000_000u64;
            fx.srv.on_timeout(after_2500s, 64).unwrap();
            fx.t = after_2500s;
            assert!(fx.hot().fast_ok());

            let v1 = v0.wrapping_add(5);
            let ok_pkt = build_cli_seg(fx.c_seq, fx.c_ack, ACK, fx.peer_wnd, Some((v1, 0)), &[]);
            assert!(matches!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &ok_pkt),
                FastPathPipeRxOutcome::FastPureAck { .. }
            ));

            fx.t = after_2500s + 1_000_000;
            let stale_pkt = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((v1.wrapping_sub(1), 0)), b"stale");
            assert_eq!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &stale_pkt),
                FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PawsFailed)
            );
            fx.srv.input(fx.t, c2s_ip(), &stale_pkt).unwrap();
            assert_eq!(fx.srv.read(fx.sid, &mut [0u8; 16]), Err(crate::EndpointError::Connection(crate::Error::WouldBlock)));
            let (ts_rec, _, ts_at, _, _, _) = fx.conn().fast_path_test_ts_state();
            assert_eq!((ts_rec, ts_at), (v1, after_2500s));
        }
    }

    #[test]
    fn fast_path_1cl_ts_recent_tx_budget_and_single_rx_slot_invariants() {
        use crate::connection::PAWS_RECENT_EXPIRY_US;

        // 1. Strictly 1-CL closed-loop RX + TX + ACK with default TS budget:
        //    zero cold-meta mutations on 1-CL RX/TX/ACK, CL1 tx_slot single-RX encoding/clearing,
        //    and zero touch on !has_ts.
        {
            let mut fx = Fx::cubic(false, 65_536);
            assert!(!fx.srv.fast_path_strict_ts_budget);
            // Warmup round so last_tx_us is recent and snd_nxt is well away from a 1 MiB boundary.
            fx.t = 200_000;
            fx.srv.advance_clock(fx.t).unwrap();
            assert!(matches!(fx.rx_data(&[0x11; 64]), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            let (_, end0, _) = fx.tx(64);
            fx.t += 500;
            assert!(matches!(fx.rx_ack(end0), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            // Advance past any imminent 1 MiB boundary so our 1-CL probe TX stays inside one 1 MiB aligned window.
            if ((fx.hot().snd_nxt ^ fx.hot().snd_nxt.wrapping_add(1024)) >> 20) != 0 {
                let (_, end_align, _) = fx.tx(1024);
                fx.t += 500;
                assert!(matches!(fx.rx_ack(end_align), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            }

            let snap_meta = |fx: &Fx| {
                let m = fx.meta();
                (
                    m.ts_recent_at,
                    m.last_ack_sent,
                    m.unacked_rx_segs,
                    m.unacked_rx_bytes,
                    m.last_ts_tick,
                    m.ts_tick_bytes,
                    m.ts_synced_snd_nxt,
                )
            };
            let before = snap_meta(&fx);

            // 1-CL RX data (rx_delta = 1_000 < u16::MAX, req_len = 64 <= 4095):
            fx.t += 500;
            assert!(matches!(fx.rx_data(&[0x22; 64]), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            assert_eq!(fx.hot().tx_slot, PIPE_SLOT_SINGLE_RX_LEN | 64);
            assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META, 0);
            assert_eq!(fx.hot().last_rx_delta_us, 1_000);
            assert_eq!(snap_meta(&fx), before, "1-CL RX data must not dirty fast_path_cold_meta");

            // Pure window-update ACK while single delayed-ACK RX is pending preserves CL1 tx_slot encoding.
            fx.t += 200;
            let wnd_upd = build_cli_seg(fx.c_seq, fx.c_ack, ACK, fx.peer_wnd + 1, fx.ts_opt(), &[]);
            assert!(matches!(
                fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &wnd_upd),
                FastPathPipeRxOutcome::FastPureAck { acked_bytes: 0, .. }
            ));
            fx.peer_wnd += 1;
            assert_eq!(fx.hot().tx_slot, PIPE_SLOT_SINGLE_RX_LEN | 64);

            // 1-CL TX reply clears PIPE_SLOT_SINGLE_RX_LEN without touching TS budget cold meta.
            let before_tx = (fx.meta().last_ts_tick, fx.meta().ts_tick_bytes, fx.meta().ts_synced_snd_nxt);
            fx.t += 100;
            let (_, end1, infl1) = fx.tx(64);
            assert_eq!((infl1, fx.hot().tx_slot), (1, 1));
            assert_eq!(
                (fx.meta().last_ts_tick, fx.meta().ts_tick_bytes, fx.meta().ts_synced_snd_nxt),
                before_tx,
                "1-CL TX under default budget must not touch TS cold meta between 1 MiB checkpoints"
            );

            // 1-CL RX pure ACK retires flight and keeps ts_recent_at in CL1 without touching cold meta.
            let before_ack = snap_meta(&fx);
            fx.t += 500;
            assert!(matches!(fx.rx_ack(end1), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            assert_eq!(fx.hot().tx_slot, 0);
            assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META, 0);
            assert_eq!(fx.hot().last_rx_delta_us, 500);
            assert_eq!(snap_meta(&fx), before_ack, "1-CL RX pure ACK must not dirty fast_path_cold_meta");

            // Pure ACK commit clears PIPE_SLOT_SINGLE_RX_LEN back to 0.
            fx.t += 500;
            assert!(matches!(fx.rx_data(&[0x33; 48]), FastPathPipeRxOutcome::FastData { payload_len: 48, .. }));
            assert_eq!(fx.hot().tx_slot, PIPE_SLOT_SINGLE_RX_LEN | 48);
            let mut hdr = [0u8; 32];
            assert!(matches!(
                fx.srv.fast_path_tx_pure_ack_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, 0, 0, &mut hdr),
                FastPathPipeTxOutcome::Fast { .. }
            ));
            assert_eq!(fx.hot().tx_slot, 0);

            // Default-budget unsynced TX tail folds cleanly into cold Connection on demotion.
            let expected_unsynced = fx.hot().snd_nxt.wrapping_sub(fx.meta().ts_synced_snd_nxt);
            assert!(expected_unsynced >= 128);
            let expected_tick = fx.srv.config.connection.timestamp_granularity.tick_in(
                fx.meta().instant_from_us32(fx.hot().last_tx_us, fx.srv.config.connection.timebase),
                fx.srv.config.connection.timebase,
            );
            let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
            let (_, _, _, _, cold_tick, cold_bytes) = fx.conn().fast_path_test_ts_state();
            assert_eq!((cold_tick, cold_bytes), (expected_tick, expected_unsynced));

            // !has_ts: zero cold-meta last_ack_sent touch and no PIPE_SLOT_SINGLE_RX_LEN encoding.
            let mut fx_no_ts = Fx::armed(false, true);
            fx_no_ts.t = 2_000;
            let last_ack_before = fx_no_ts.meta().last_ack_sent;
            assert!(matches!(fx_no_ts.rx_data(&[0x44; 64]), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            assert_eq!(fx_no_ts.meta().last_ack_sent, last_ack_before);
            assert_eq!(pipe_slot_single_rx_len(&fx_no_ts.hot()), None);
        }

        // 2. 1 MiB sequence checkpoint + automatic fast_path_strict_ts_budget latch at 2 MiB headroom
        //    enforces exact 4 MiB per-tick budget without sending a single byte over budget.
        {
            let budget = 1u32 << 22; // 4 MiB -> starts with fast_path_strict_ts_budget == false
            let mut sc = cubic_cfg(true, false, 65_536);
            sc.connection.timestamp_bytes_per_tick = budget;
            let mut cc = fp_cfg(true, false);
            (cc.connection.receive_capacity, cc.connection.send_capacity) = (65_536, 65_536);
            let mut fx = Fx::new(cc, sc);
            fx.arm(1, 1480);
            assert!(!fx.srv.fast_path_strict_ts_budget);
            fx.t = 100_000;
            let tick = (fx.t / 1000) as u32;
            let mut hdr = [0u8; 32];
            let (init_synced, init_ts_bytes) = (fx.meta().ts_synced_snd_nxt, fx.meta().ts_tick_bytes);
            let mut sent_in_tick = 0u32;
            let mut saw_uncheckpointed = false;
            let mut saw_first_checkpoint = false;

            while sent_in_tick < budget {
                let chunk = (budget - sent_in_tick).min(1024) as u16;
                let seq_before = fx.hot().snd_nxt;
                let p = fx.srv.fast_path_tx_reply_prepare_pipelined(
                    fx.slot, fx.t as u32, tick, chunk, 0, 0, &mut hdr,
                ).unwrap();
                let FastPathPipeTxOutcome::Fast { seq_end, .. } = fx.srv.fast_path_tx_reply_commit_pipelined(p) else {
                    panic!("expected fast TX commit");
                };
                sent_in_tick += u32::from(chunk);
                if !saw_first_checkpoint {
                    if ((seq_end ^ seq_before) >> 20) == 0 {
                        assert_eq!(fx.meta().ts_synced_snd_nxt, init_synced);
                        assert_eq!(fx.meta().ts_tick_bytes, init_ts_bytes);
                        saw_uncheckpointed = true;
                    } else {
                        assert_eq!(fx.meta().ts_synced_snd_nxt, seq_end);
                        assert_eq!(fx.meta().ts_tick_bytes, sent_in_tick);
                        saw_first_checkpoint = true;
                    }
                }
                assert!(matches!(fx.rx_ack(seq_end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            }
            assert!(saw_uncheckpointed && saw_first_checkpoint);
            assert!(fx.srv.fast_path_strict_ts_budget, "strict TS budget must latch once headroom < 2 MiB");
            assert_eq!(
                fx.srv.fast_path_tx_reply_prepare_pipelined(fx.slot, fx.t as u32, tick, 1, 0, 0, &mut hdr),
                Err(FastPathTxFallbackReason::TimestampBudgetExceeded)
            );
            let ex: FastPathPipeTxWithOutcome<()> = fx.srv.fast_path_tx_reply_with(
                fx.slot, fx.t as u32, tick, 1, 0, 0, |_, _, _| Ok(true),
            );
            assert_eq!(ex, FastPathPipeTxWithOutcome::Fallback(FastPathTxFallbackReason::TimestampBudgetExceeded));
        }

        // 3. 1-CL delayed-ACK non-clobber (both 2nd data segment and pure ACK while delayed ACK pending)
        //    and exact 1-CL ts_recent_at across enter_now_us64 8.4s roll.
        {
            // (a) 1-CL segment 1 -> 2nd data segment must flush segment 1's CL1 timestamp and not clobber it with segment 2's.
            let mut fx = Fx::cubic(false, 65_536);
            fx.t = 200_000;
            fx.srv.advance_clock(fx.t).unwrap();
            let (_, end0, _) = fx.tx(64);
            fx.t = 200_050;
            assert!(matches!(fx.rx_ack(end0), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));

            let s0 = fx.c_seq;
            let t1 = 200_100;
            fx.t = t1;
            let v1 = fx.c_ts.wrapping_add(10);
            let v2 = v1.wrapping_add(5);
            let p1 = build_cli_seg(s0, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((v1, 0)), &[0xaa; 64]);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &p1), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            assert_eq!(fx.hot().tx_slot, PIPE_SLOT_SINGLE_RX_LEN | 64);
            assert_eq!(fx.hot().hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META, 0);
            assert!(fx.meta().ts_recent_at < t1, "1-CL p1 must keep ts_recent_at in CL1");

            fx.c_seq = s0.wrapping_add(64);
            fx.t = 220_000;
            let p2 = build_cli_seg(fx.c_seq, fx.c_ack, ACK | PSH, fx.peer_wnd, Some((v2, 0)), &[0xbb; 64]);
            assert!(matches!(fx.srv.fast_path_rx_accept_pipelined(fx.slot, fx.t as u32, fx.key, &p2), FastPathPipeRxOutcome::FastData { payload_len: 64, need_immediate_ack: true, .. }));
            let _ = fx.srv.fast_path_invalidate_slot(fx.slot);
            let (ts_rec, _, ts_at, last_ack, _, _) = fx.conn().fast_path_test_ts_state();
            assert_eq!((ts_rec, ts_at, last_ack), (v1, t1, crate::seq::Seq(s0)));

            // (b) 1-CL segment 1 while flight in progress -> pure ACK retiring flight must not clobber p1's ts_recent_at.
            let mut fx2 = Fx::cubic(false, 65_536);
            fx2.t = 200_000;
            fx2.srv.advance_clock(fx2.t).unwrap();
            let (_, end_f, _) = fx2.tx(64);
            let s0 = fx2.c_seq;
            let t1 = 200_100;
            fx2.t = t1;
            let v1 = fx2.c_ts.wrapping_add(10);
            let v2 = v1.wrapping_add(5);
            let p1 = build_cli_seg(s0, fx2.c_ack, ACK | PSH, fx2.peer_wnd, Some((v1, 0)), &[0xcc; 64]);
            assert!(matches!(fx2.srv.fast_path_rx_accept_pipelined(fx2.slot, fx2.t as u32, fx2.key, &p1), FastPathPipeRxOutcome::FastData { payload_len: 64, .. }));
            fx2.c_seq = s0.wrapping_add(64);
            fx2.t = 200_500;
            let pure_ack = build_cli_seg(fx2.c_seq, end_f, ACK, fx2.peer_wnd, Some((v2, 0)), &[]);
            assert!(matches!(fx2.srv.fast_path_rx_accept_pipelined(fx2.slot, fx2.t as u32, fx2.key, &pure_ack), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            let _ = fx2.srv.fast_path_invalidate_slot(fx2.slot);
            let (ts_rec, _, ts_at, last_ack, _, _) = fx2.conn().fast_path_test_ts_state();
            assert_eq!((ts_rec, ts_at, last_ack), (v1, t1, crate::seq::Seq(s0)));

            // (c) 1-CL ts_recent_at stays exact across enter_now_us64 8.4s roll and PAWS expiry boundary.
            for (idle_us, expect_accept) in [(PAWS_RECENT_EXPIRY_US - 1, false), (PAWS_RECENT_EXPIRY_US, true)] {
                let mut fx3 = Fx::cubic(false, 65_536);
                let enter0 = fx3.meta().enter_now_us64;
                // Step by 100 ms (below the 200 ms RTO margin) across the 8.388608s bit-23 roll boundary.
                for step in 1..=90u64 {
                    fx3.t = 1_150 + step * 100_000;
                    let (_, end, _) = fx3.tx(32);
                    fx3.t += 500;
                    assert!(matches!(fx3.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
                }
                assert!(fx3.meta().enter_now_us64 > enter0, "enter_now_us64 must have rolled across 8.4s");
                assert_eq!(fx3.hot().hot_flags & FAST_PATH_FLAG_RX_TIME_IN_META, 0);
                let t_last = fx3.t;
                let v0 = fx3.hot().ts_recent;
                let target = t_last + idle_us;
                fx3.srv.on_timeout(target, 64).unwrap();
                fx3.t = target;
                let wrapped = build_cli_seg(fx3.c_seq, fx3.c_ack, ACK | PSH, fx3.peer_wnd, Some((v0.wrapping_sub(3), 0)), b"roll");
                assert_eq!(
                    fx3.srv.fast_path_rx_accept_pipelined(fx3.slot, fx3.t as u32, fx3.key, &wrapped),
                    FastPathPipeRxOutcome::SlowPath(FastPathRxFallbackReason::PawsFailed)
                );
                fx3.srv.input(fx3.t, c2s_ip(), &wrapped).unwrap();
                let (ts_rec, _, ts_at, _, _, _) = fx3.conn().fast_path_test_ts_state();
                if expect_accept {
                    assert_eq!((ts_rec, ts_at), (v0.wrapping_sub(3), target));
                } else {
                    assert_eq!((ts_rec, ts_at), (v0, t_last));
                }
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-5.2
    //= type=test
    //= reason=Endpoint::apply_path_budget drops live fast-path egress before apply_managed_budget (preventing old-path max_acked poisoning on path replacement, including under sync_pending), and DiscoveryState::blocks_fast_path blocks graduation while shared_estimate < current_mtu so post-hold upward probing runs.
    //# The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU values reported by ICMP PTB messages. Ideally, this shared state should be associated with a specific path traversed by packets exchanged between the source and destination nodes. However, in most cases a node will not have enough information to completely and accurately identify such a path. Rather, a node must associate a PMTU value with some local representation of a path. It is left to the implementation to select the local representation of a path.

    #[test]
    fn fast_path_apply_path_budget_drops_before_rebind_and_blocks_lowered_shared_estimate() {
        use ntcp_path::{ContextId, Dscp, InterfaceKey, IpPrefix, Limits, NextHop, PathRequest, PathService, Route, ScopedAddress};

        let make_managed_fx = |ctx_id: u64| {
            struct OnePath { factory: Option<crate::PreparedFactory> }
            impl crate::PathProvider for OnePath {
                type Error = ();
                fn prepare(&mut self, _: crate::PathFactoryRequest) -> Result<crate::PreparedFactory, ()> {
                    self.factory.take().ok_or(())
                }
                fn commit(&mut self, _: crate::PreparedPath, _: ConnectionId) {}
                fn cancel(&mut self, _: crate::PreparedPath) {}
            }

            let ctx = ContextId::new(ctx_id);
            let (ca, sa) = (SocketAddr::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT), SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT));
            let mut s = PathService::new(ctx, Limits { links: 1, sources: 1, source_owners: 1, routes: 2, paths: 3, clients: 3 }, [9; 16]).unwrap();
            let link = s.register_link(InterfaceKey(1), 1500).unwrap();
            let src = s.register_source(ScopedAddress::new(sa.ip(), None).unwrap(), link).unwrap();
            let route = Route { destination: IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(), source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 0 };
            s.add_route(route).unwrap();
            let req = PathRequest { source: src, destination: ScopedAddress::new(ca.ip(), None).unwrap(), dscp: Dscp::new(0).unwrap() };
            let (cl, snap) = s.acquire(req).unwrap();

            let cli_cfg = fp_cfg(true, false);
            let mut srv_cfg = fp_cfg(true, false);
            let mut pmtud_cfg = crate::PmtudConfig::new(1500);
            pmtud_cfg.initial_search_low = Some(1500);
            pmtud_cfg.policy.search_aging = crate::SearchAging::Infinity;
            srv_cfg.connection.pmtud = Some(pmtud_cfg);
            let mut cli = Endpoint::for_local_address(cli_cfg, [1; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
            let mut srv = Endpoint::for_local_address(srv_cfg, [2; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
            srv.enable_managed_paths(ctx).unwrap();
            let listener = srv.listen(sa, 8).unwrap();
            let cid = cli.connect(1_000, ca, sa).unwrap();
            let mut prov = OnePath {
                factory: Some(crate::PreparedFactory {
                    path: crate::PreparedPath { client: cl, snapshot: snap },
                    receive: crate::ReceiveIpCapability::new(ctx, false, 1500).unwrap(),
                }),
            };
            for (ip, seg) in drain_tx(&mut cli, 1_000) {
                let mut backing = None;
                srv.input_backed_with_path_provider(1_050, link, ip, 0, None, &seg, &mut backing, crate::RxPacketMetadata::default(), 0, &mut prov).unwrap();
            }
            for (ip, seg) in drain_tx(&mut srv, 1_050) { cli.input(1_100, ip, &seg).unwrap(); }
            for (ip, seg) in drain_tx(&mut cli, 1_100) {
                let mut backing = None;
                srv.input_backed_with_path_provider(1_150, link, ip, 0, None, &seg, &mut backing, crate::RxPacketMetadata::default(), 0, &mut prov).unwrap();
            }
            let sid = srv.accept(listener).unwrap();
            let (_, snd_nxt, rcv_nxt, ts_r, _, _) = srv.slots[sid.index()].as_ref().unwrap().connection.batch_test_snapshot(1_150);
            let mut fx = Fx {
                cli, srv, cid, sid, slot: sid.index() as u32, key: server_key(), t: 1_150,
                c_seq: rcv_nxt, c_ack: snd_nxt, c_ts: ts_r.wrapping_add(1), peer_wnd: 4096, ts: true,
            };
            fx.arm(1, 1480);
            (fx, s, cl, snap, route, req)
        };

        // Case 1: Idle live fast path sends & ACKs 1500B, then apply_path_budget replaces path ->
        //         fast_path_drop_slot_egress MUST run BEFORE apply_managed_budget so new path's max_acked == 0!
        let (mut fx, mut s, cl, old_snap, route, req) = make_managed_fx(901);
        fx.t = 2_000;
        let (_, end, _) = fx.tx(1448); // 1448 + 32 (TCP+TS) + 20 (IP) = 1500B
        fx.t = 2_050;
        assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        assert!(fx.hot().fast_ok() && fx.meta().max_acked_ip_len == 1500);
        s.replace_route(old_snap.key().route(), Route { metric: 1, ..route }).unwrap();
        let (new_cl, new_snap) = s.rebind(cl, req).unwrap();
        assert_ne!(new_snap.path(), old_snap.path());
        fx.srv.apply_path_budget(fx.sid, crate::PreparedPath { client: new_cl, snapshot: new_snap }).unwrap();
        assert!(!fx.hot().fast_ok(), "apply_path_budget must drop fast path");
        assert_eq!(fx.conn().pmtud.as_ref().unwrap().test_max_acked(), 0, "old-path max_acked must NOT poison replaced path");

        // Case 2: Active flight (sync_pending) on live fast path during path replacement ->
        //         deferred sync MUST NOT re-poison new path's max_acked!
        let (mut fx2, mut s2, cl2, old_snap2, route2, req2) = make_managed_fx(902);
        fx2.t = 2_000;
        let (_, end1, _) = fx2.tx(1448);
        fx2.t = 2_050;
        assert!(matches!(fx2.rx_ack(end1), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        fx2.t = 2_100;
        let (s_f, e_f, _) = fx2.tx(64);
        assert!(fx2.hot().fast_ok() && fx2.hot().has_flight() && fx2.meta().max_acked_ip_len == 1500);
        s2.replace_route(old_snap2.key().route(), Route { metric: 1, ..route2 }).unwrap();
        let (new_cl2, new_snap2) = s2.rebind(cl2, req2).unwrap();
        fx2.srv.apply_path_budget(fx2.sid, crate::PreparedPath { client: new_cl2, snapshot: new_snap2 }).unwrap();
        assert!(fx2.srv.fast_path_slot_sync_pending(fx2.slot) && fx2.meta().max_acked_ip_len == 0);
        assert!(fx2.srv.fast_path_inject_flights(fx2.slot, &[flight(s_f, e_f, 2_100, &[0x44; 64], 0)]) == Done);
        assert_eq!(fx2.conn().pmtud.as_ref().unwrap().test_max_acked(), 0, "deferred sync after path replacement must NOT re-poison max_acked");

        // Case 3: Same-path PMTU decrease on live fast path drops fast path first, lowers MSS,
        //         and D9 blocks fast-path graduation while shared_estimate < current_mtu!
        let (mut fx3, mut s3, cl3, snap3, _, _) = make_managed_fx(903);
        fx3.t = 2_000;
        let (_, end3, _) = fx3.tx(1448);
        fx3.t = 2_050;
        assert!(matches!(fx3.rx_ack(end3), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
        s3.trusted_decrease_with_hold(snap3.path(), 1200, 600_002_050).unwrap();
        fx3.srv.apply_path_budget(fx3.sid, crate::PreparedPath { client: cl3, snapshot: s3.snapshot(cl3).unwrap() }).unwrap();
        assert!(!fx3.hot().fast_ok());
        assert_eq!(fx3.conn().path_payload_limit(), 1180);
        assert!(fx3.conn().pmtud_blocks_fast_path(), "lowered shared_estimate < current_mtu must block fast path graduation (D9)");
        fx3.srv.fast_path_set_egress(fx3.sid, 1, 1180);
        assert!(!fx3.hot().fast_ok(), "fast_path_set_egress must refuse graduation while shared_estimate < current_mtu");
    }

    /// A server with many connections on the fast path. The test plays their clients, and the part
    /// of the adapter.
    struct Many {
        cli: Endpoint,
        srv: Endpoint,
        listener: crate::ListenerId,
        next_port: u16,
        peers: Vec<Peer>,
        now: Instant,
        /// Ticks of the clock in a microsecond.
        us: u64,
    }

    struct Peer {
        id: ConnectionId,
        port: u16,
        seq: u32,
        wnd: u16,
        ts: u32,
        /// What the server sent and the client has not acknowledged: from, to and when.
        flights: alloc::collections::VecDeque<(u32, u32, Instant)>,
    }

    impl Many {
        fn new(connections: usize) -> Self { Self::with(connections, |_| {}) }

        fn with(connections: usize, set: impl Fn(&mut ConnectionConfig)) -> Self {
            let config = |max_connections| {
                let mut config = EndpointConfig { max_connections, ..fp_cfg(true, false) };
                set(&mut config.connection);
                config
            };
            let us = config(1).connection.timebase.units_per_second / 1_000_000;
            let cli = Endpoint::for_local_address(config(connections + 4), [1; 32], 1_000 * us, IpAddr::V4(CLIENT_IP)).unwrap();
            let mut srv = Endpoint::for_local_address(config(connections), [2; 32], 1_000 * us, IpAddr::V4(SERVER_IP)).unwrap();
            let listener = srv.listen(SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT), connections).unwrap();
            let mut many = Self { cli, srv, listener, next_port: CLIENT_PORT, peers: Vec::new(), now: 1_000 * us, us };
            many.connect(connections);
            assert_eq!(many.peers.len(), connections);
            many
        }

        fn at(&mut self, now: Instant) {
            self.now = now;
            self.srv.advance_clock(now).unwrap();
        }

        fn connect(&mut self, connections: usize) {
            for _ in 0..connections {
                let client = SocketAddr::new(IpAddr::V4(CLIENT_IP), self.next_port);
                self.cli.connect(self.now, client, SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT)).unwrap();
                self.next_port += 1;
            }
            for _ in 0..2 {
                self.now += 50 * self.us;
                for (ip, seg) in drain_tx(&mut self.cli, self.now) { self.srv.input(self.now, ip, &seg).unwrap(); }
                self.now += 50 * self.us;
                for (ip, seg) in drain_tx(&mut self.srv, self.now) { self.cli.input(self.now, ip, &seg).unwrap(); }
            }
            while let Ok(id) = self.srv.accept(self.listener) {
                self.srv.fast_path_set_egress(id, 1, 1480);
                let hot = *self.srv.fast_path_slot_hot(id.index() as u32).unwrap();
                assert!(hot.fast_ok());
                self.peers.push(Peer {
                    id, port: self.srv.tuple(id).unwrap().remote.port(), seq: hot.rcv_nxt, wnd: hot.peer_wnd_wire,
                    ts: hot.ts_recent, flights: Default::default(),
                });
            }
        }

        fn slot(&self, i: usize) -> u32 { self.peers[i].id.index() as u32 }
        fn pto(&self, i: usize) -> Option<Instant> { self.srv.fast_path_flight_pto_deadline(self.slot(i)) }
        fn next_pto(&self) -> Option<Instant> { self.srv.fast_path_next_pto_deadline() }
        fn is_fast(&self, i: usize) -> bool { self.srv.fast_path_slot_hot(self.slot(i)).unwrap().fast_ok() }

        /// A reply on connection `i`, unless it is off the fast path or its window is full.
        fn send(&mut self, i: usize) -> bool {
            let (slot, now, us) = (self.slot(i), self.now, self.now / self.us);
            let sent = self.srv.fast_path_tx_reply_pipelined(slot, us as u32, (us / 1_000) as u32, 64, 0, 0, &mut [0; 32]);
            let FastPathPipeTxOutcome::Fast { seq_start, seq_end, .. } = sent else { return false };
            self.peers[i].flights.push_back((seq_start, seq_end, now));
            true
        }

        /// A reply on the general path, with nothing in flight. The first one after a timeout or a
        /// long pause has to go this way, and only its ACK lets the connection return.
        fn send_off_the_fast_path(&mut self, i: usize) {
            self.srv.fast_path_invalidate_slot(self.slot(i));
            self.srv.write(self.peers[i].id, &[0; 64]).unwrap();
            let sent = drain_tx(&mut self.srv, self.now);
            let from = first_data_pkt(&sent).header.sequence;
            self.peers[i].flights.push_back((from, from.wrapping_add(64), self.now));
        }

        /// Connection `i` returns to the fast path with its flights, if the stack lets it.
        fn take_back(&mut self, i: usize) -> bool {
            let (mut flights, mut payload) = ([FastPathExtractedFlight::default(); 64], [0; 4_096]);
            let Some(n) = self.srv.fast_path_graduate_with_cold_flights(self.peers[i].id, 1, 1480, 1460, &mut flights, &mut payload) else { return false };
            assert!(flights[..n].iter().map(|f| (f.seq_start, f.seq_end, f.tx_instant)).eq(self.peers[i].flights.iter().copied()));
            true
        }

        /// The client acknowledges the first `n` flights of connection `i`. Off the fast path that
        /// goes the general way, and with nothing left in flight the connection may return.
        fn acknowledge(&mut self, i: usize, n: usize) {
            let (slot, fast, peer) = (self.slot(i), self.is_fast(i), &mut self.peers[i]);
            peer.ts = peer.ts.wrapping_add(1);
            let mut seg = build_cli_seg(peer.seq, peer.flights[n - 1].1, ACK, peer.wnd, Some((peer.ts, 0)), &[]);
            seg[..2].copy_from_slice(&peer.port.to_be_bytes());
            let seg = fix_csum(c2s_ip(), seg);
            let key = FastPathDemuxKey { wire_ports: (u32::from(SERVER_PORT) << 16) | u32::from(peer.port), ..server_key() };
            if !fast || !matches!(self.srv.fast_path_rx_accept_pipelined(slot, (self.now / self.us) as u32, key, &seg), FastPathPipeRxOutcome::FastPureAck { .. }) {
                if fast { self.hand_over(i); }
                self.srv.input(self.now, c2s_ip(), &seg).unwrap();
            }
            self.peers[i].flights.drain(..n);
            if self.peers[i].flights.is_empty() { self.srv.fast_path_set_egress(self.peers[i].id, 1, 1480); }
        }

        /// The flights of connection `i` go to the general path.
        fn hand_over(&mut self, i: usize) {
            let flights: Vec<_> = self.peers[i].flights.iter().map(|&(from, to, at)| flight(from, to, at, &[0; 64], 0)).collect();
            assert!(self.srv.fast_path_inject_flights(self.slot(i), &flights) == Done);
        }

        /// The timeout of the connection in `slot`.
        fn time_out(&mut self, slot: u32) {
            self.hand_over(self.peers.iter().position(|p| p.id.index() as u32 == slot).unwrap());
            assert!(self.srv.fast_path_promote_timeout(slot, self.now));
        }
    }

    // Each BFS node is a distinct history, replayed on a fresh pair of in-process endpoints.
    // Send one or two segments together. The tail is lost, so only the head can be acknowledged.
    // The empty-probe branch instead delivers the entire initial flight before a new pair of sends.
    // Bound each history to six events and two parked sends on expiry. Stop at the first cold departure.
    mod handoff_bfs {
        extern crate std;
        use super::*;
        use alloc::collections::VecDeque;
        use Event::*;

        const DEPTH: usize = 6;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Event {
            HotAck, OomPark, ZeroWndAck, AdvAck, EarlyAdvAck, AdvReopen, PartialReopen, FullReopen,
            ReopenAtHead, CancelUnsent, ParkedTimeout, DrainToSmall, EmptyProbe, Resume, Handoff, ColdTimeout, MissedPto,
            ColdTimeoutPending, TryPersist, ParkedBlocked,
        }

        #[derive(Default, Debug)]
        struct Coverage {
            hot_acks: usize, parked: usize, advances: usize, karn: usize, holes: usize,
            persist: usize, retries: usize, empty: usize, resumed: usize, partial: usize, full: usize,
            reclosed: usize, immediate_due: usize, cancelled: usize, advancing_reopen: usize, clean: usize, clean_closed: usize,
            clean_advancing_reopen: usize, suppressed_reopen: usize, after_send: usize, sticky_ack: usize,
            restored: usize, live_reopen: usize, expired_reopen: usize, parked_reopen: usize,
            probes: usize, tied: usize, missed: usize, head_rto: usize, cold_persist: usize,
            cancelled_live: usize, cancelled_expired: usize, blocked_reopen: usize,
        }

        #[derive(Default)]
        struct Counts {
            depth: usize, states: usize, transitions: usize, violations: usize, cold_fast: usize, cold_parked: usize,
            unexpected_mismatches: usize, coverage: Coverage,
        }

        impl Counts {
            // One differential comparison per nonempty node, including the two roots. Compare a
            // terminal departure only if both drivers still have matching transmission histories.
            fn compare<T: core::fmt::Debug + PartialEq>(&mut self, via_park: bool, actual: T, expected: T) {
                if via_park { self.cold_parked += 1; } else { self.cold_fast += 1; }
                self.unexpected_mismatches += usize::from(actual != expected);
                assert_eq!(actual, expected, "cold comparison, via_park={via_park}");
            }
        }

        fn conn(m: &Many) -> &crate::connection::Connection {
            &m.srv.slots[m.peers[0].id.index()].as_ref().unwrap().connection
        }

        fn timers(m: &Many) -> (Option<Instant>, Instant) {
            let (pto, rto) = conn(m).fast_path_test_loss_deadlines();
            let rto = rto.unwrap();
            assert!(pto.is_none_or(|at| at <= rto));
            (pto, rto)
        }

        // All outstanding segments were sent at the same instant. Only an advancing ACK
        // changes the start of a live probe. A single packet uses the delayed ACK allowance.
        fn live_pto(m: &Many, start: Instant, packets: usize) -> Instant {
            let config = &m.srv.config.connection;
            let delay = if packets == 1 { config.peer_max_ack_delay_us } else { config.tlp_timer_margin_us };
            let (srtt, _, rto, ..) = conn(m).fast_path_test_rtt_state();
            start + (2 * srtt.unwrap() + delay * m.us).min(rto)
        }

        fn check_timer(m: &Many, pto: Option<Instant>, head: Instant) {
            assert_eq!(timers(m), (pto, head));
            let due = if conn(m).fast_path_test_snd_wnd() == 0 { head } else { pto.unwrap_or(head) };
            assert_eq!(m.srv.next_deadline(), Some(due));
            assert!(!conn(m).fast_path_test_tlp_pending());
        }

        // The general path uses the same handshake, bytes, sequence numbers and departure times.
        fn send_pair(fast: &mut Many, cold: &mut Many, segments: usize) -> u32 {
            assert_eq!(fast.now, cold.now);
            let mut wire = Vec::new();
            for _ in 0..segments {
                assert!(fast.send(0));
                assert_eq!(cold.srv.write(cold.peers[0].id, &[0; 64]).unwrap(), 64);
                let packets = drain_tx(&mut cold.srv, cold.now);
                assert_eq!(packets.len(), 1);
                let packet = first_data_pkt(&packets);
                assert_eq!(packet.payload, &[0; 64]);
                let start = packet.header.sequence;
                wire.push((start, start.wrapping_add(64), cold.now));
            }
            assert!(fast.peers[0].flights.iter().copied().eq(wire.iter().copied()));
            let dropped = wire.pop().unwrap();
            wire.last().map_or(dropped.0, |p| p.1)
        }

        fn resend(m: &mut Many, timeout: bool) {
            let (slot, mut hdr) = (m.slot(0), [0; 32]);
            assert!(m.srv.fast_path_parked_header(slot, 64, &mut hdr));
            assert_eq!(be_u32(&hdr, 4), m.peers[0].flights[0].0);
            let before = m.srv.loss_counters().retransmitted_segments;
            m.srv.fast_path_parked_sent(slot, 64, timeout);
            assert_eq!(m.srv.loss_counters().retransmitted_segments, before + 1);
        }

        // Sample the pending bit on both sides of output and check the actual departure.
        fn service(m: &mut Many, at: Instant, expect_probe: bool) -> (u32, usize) {
            let before = m.srv.loss_counters();
            let rto = conn(m).fast_path_test_rtt_state().2;
            let closed = conn(m).fast_path_test_snd_wnd() == 0;
            let first = m.srv.next_deadline().unwrap();
            if m.now < first {
                m.at(first - 1);
                m.srv.on_timeout(m.now, 16).unwrap();
                assert_eq!(m.srv.next_deadline(), Some(first));
                assert!(!conn(m).fast_path_test_tlp_pending());
                assert!(drain_tx(&mut m.srv, m.now).is_empty());
            }
            m.at(at);
            m.srv.on_timeout(at, 16).unwrap();
            assert_eq!(conn(m).fast_path_test_tlp_pending(), expect_probe);
            let packets = drain_tx(&mut m.srv, at);
            assert_eq!(packets.len(), 1);
            let p = first_data_pkt(&packets);
            let loss = m.srv.loss_counters();
            assert_eq!(loss.loss_probes - before.loss_probes, u64::from(expect_probe));
            assert_eq!(loss.timeouts - before.timeouts, u64::from(!expect_probe && !closed));
            assert_eq!(loss.retransmitted_segments, before.retransmitted_segments + 1);
            let after = conn(m).fast_path_test_rtt_state().2;
            let interval = if closed {
                // First cold persist departure. No subsequent probe or interval cap in this bound.
                assert_eq!(p.payload.len(), 1);
                assert_eq!(after, rto);
                assert!(2 * rto < 60_000_000 * m.us);
                2 * rto
            } else {
                if expect_probe { assert_eq!(after, rto); } else { assert_eq!(after, rto << 1); }
                after
            };
            check_timer(m, None, at + interval);
            (p.header.sequence, p.payload.len())
        }

        // Split selection from departure. The parked clock can select a probe up to 999 ns
        // early. Run the reference at its exact expiry and compare equal times since selection.
        fn pending_persist(fast: &mut Many, cold: &mut Many, max_buffer: usize, events: &[Event], counts: &mut Counts) -> Vec<Event> {
            use FastPathParkedTimer::{Due, Waits};
            let blocked = events[0] == ParkedBlocked;
            let slot = fast.slot(0);
            let (pto, due) = timers(cold);
            let gap = if blocked { fast.us - 1 } else { 0 };
            let selected = due - gap;
            let mut una = fast.peers[0].flights[0].0;
            let mut next = Vec::new();
            for &event in events {
                next = match event {
                    ColdTimeoutPending | ParkedBlocked => {
                        cold.at(due);
                        cold.srv.on_timeout(due, 16).unwrap();
                        if blocked {
                            assert_eq!(pto, Some(due));
                            fast.at(selected - 1);
                            assert_eq!(fast.srv.fast_path_parked_timer(slot, false), Waits);
                            fast.at(selected);
                            assert_eq!(fast.srv.fast_path_parked_timer(slot, false), Due);
                            // The adapter built the segment but could not submit it. No parked_sent.
                            let mut hdr = [0; 32];
                            assert!(fast.srv.fast_path_parked_header(slot, 64, &mut hdr));
                            assert_eq!(be_u32(&hdr, 4), una);
                            let timer = fast.srv.fast_path_cold_meta[slot as usize].parked;
                            assert!(timer.probe_pending && !timer.rto_only);
                            assert_eq!((timer.head_at, timer.asked), (0, 0));
                            vec![Handoff]
                        } else {
                            assert_eq!(fast.srv.next_deadline(), Some(due));
                            fast.at(due);
                            fast.srv.on_timeout(due, 16).unwrap();
                            vec![AdvAck]
                        }
                    }
                    Handoff => {
                        fast.at(selected + (fast.us / 2).max(1));
                        cold.at(fast.now + gap);
                        fast.srv.config.max_buffer_bytes = max_buffer;
                        fast.hand_over(0);
                        // RX immediately follows the closed handoff, without timeout promotion.
                        vec![FullReopen]
                    }
                    AdvAck | FullReopen | ReopenAtHead => {
                        let (at, wnd) = match event {
                            AdvAck => {
                                una = fast.peers[0].flights.pop_front().unwrap().1;
                                (due, 0)
                            }
                            FullReopen if blocked => {
                                let at = fast.now + (fast.us / 10).max(1);
                                assert_eq!(at < due, gap != 0);
                                (at, fast.peers[0].wnd)
                            }
                            FullReopen => (due + 5_000 * fast.us, fast.peers[0].wnd),
                            ReopenAtHead => (timers(cold).1, fast.peers[0].wnd),
                            _ => unreachable!(),
                        };
                        let peer = &mut fast.peers[0];
                        peer.ts = peer.ts.wrapping_add(1);
                        let packet = build_cli_seg(peer.seq, una, ACK, wnd, Some((peer.ts, 0)), &[]);
                        fast.at(at);
                        cold.at(at + gap);
                        fast.srv.input(at, c2s_ip(), &packet).unwrap();
                        cold.srv.input(at + gap, c2s_ip(), &packet).unwrap();
                        if event == AdvAck { vec![TryPersist] } else { Vec::new() }
                    }
                    TryPersist => {
                        assert!(drain_tx(&mut fast.srv, fast.now).is_empty());
                        assert!(drain_tx(&mut cold.srv, cold.now).is_empty());
                        vec![FullReopen, ReopenAtHead]
                    }
                    _ => unreachable!(),
                };
            }
            let last = *events.last().unwrap();
            let still_parked = last == ParkedBlocked;
            let pending = matches!(last, ColdTimeoutPending | ParkedBlocked | Handoff);
            let reopen = matches!(last, FullReopen | ReopenAtHead);
            for m in [&*cold, &*fast] {
                let loss = m.srv.loss_counters();
                assert_eq!((loss.retransmitted_segments, loss.loss_probes, loss.timeouts), (0, 0, 0));
                assert_eq!(m.srv.send_progress(m.peers[0].id).unwrap().unacknowledged_sequence, una);
                if m.srv.fast_path_slot_sync_pending(m.slot(0)) { assert!(still_parked); continue; }
                assert_eq!(conn(m).fast_path_test_snd_wnd() != 0, reopen);
                assert_eq!(conn(m).output_idle(), !pending);
                if pending {
                    assert!(m.srv.has_queued_output());
                    assert!(!conn(m).fast_path_test_tlp_pending());
                    assert_eq!(conn(m).fast_path_test_loss_deadlines(), (None, None));
                } else {
                    let start = if blocked { m.now } else { due };
                    let probe = (!blocked).then(|| live_pto(m, start, 1)).filter(|&t| m.now < t);
                    assert_eq!(probe.is_some(), !blocked && last != ReopenAtHead);
                    check_timer(m, probe, start + conn(m).fast_path_test_rtt_state().2);
                }
            }
            let progress = fast.srv.send_progress(fast.peers[0].id).unwrap();
            let reference = cold.srv.send_progress(cold.peers[0].id).unwrap();
            if still_parked {
                let meta = &fast.srv.fast_path_cold_meta[slot as usize];
                let wnd = fast_snd_wnd(fast.srv.fast_path_slot_hot(slot).unwrap(), meta);
                counts.compare(true, (progress, wnd, meta.parked.probe_pending),
                    (reference, conn(cold).fast_path_test_snd_wnd(), !conn(cold).output_idle()));
            } else {
                let (probe, head) = conn(cold).fast_path_test_loss_deadlines();
                counts.compare(blocked, (progress, conn(fast).fast_path_test_snd_wnd(), conn(fast).fast_path_test_loss_deadlines()),
                    (reference, conn(cold).fast_path_test_snd_wnd(), (probe.map(|t| t - gap), head.map(|t| t - gap))));
            }
            if reopen {
                if blocked { counts.coverage.blocked_reopen += 1; }
                else if last == ReopenAtHead { counts.coverage.cancelled_expired += 1; }
                else { counts.coverage.cancelled_live += 1; }
            }
            next
        }

        fn replay(us: u64, segments: usize, trace: &[Event], counts: &mut Counts) -> Vec<Event> {
            use FastPathParkedTimer::{Due, Waits};
            let new = || Many::with(1, |c| c.timebase.units_per_second = us * 1_000_000);
            let (mut fast, mut cold) = (new(), new());
            assert_eq!((fast.us, cold.us), (us, us));
            let mut now = 100_000 * us + if segments == 1 { us - 1 } else { 0 };
            fast.at(now);
            cold.at(now);
            assert!(cold.srv.fast_path_invalidate_slot(cold.slot(0)).is_some());
            let mut deliverable = send_pair(&mut fast, &mut cold, segments);
            let slot = fast.slot(0);
            let mut una = fast.peers[0].flights[0].0;
            let mut wnd = fast.peers[0].wnd;
            let mut anchor = now;
            let mut cold_anchor = now;
            // Before handoff the single hot flight stores its TX time in whole microseconds.
            let mut parked_anchor = now / us * us;
            let mut rto = conn(&cold).fast_path_test_rtt_state().2;
            let via_park = trace.contains(&OomPark);
            let mut parked = false;
            let mut rto_only = false;
            let (mut cold_expired, mut fast_expired) = (false, false);
            let mut head_at = 0;
            let (mut expiries, mut asked, mut extra) = (0, 0, 0);
            let max_buffer = fast.srv.config.max_buffer_bytes;
            let rtt = conn(&fast).fast_path_rack_min_rtt();
            assert!(rtt > 1);
            for (i, &event) in trace.iter().enumerate() {
                // Replaying the prefix must not inflate the coverage of an edge.
                let mut ignored = Coverage::default();
                let seen = if i + 1 == trace.len() { &mut counts.coverage } else { &mut ignored };
                if matches!(event, ColdTimeoutPending | ParkedBlocked) {
                    return pending_persist(&mut fast, &mut cold, max_buffer, &trace[i..], counts);
                }
                let step = if event == EarlyAdvAck || segments == 1 { 1 } else { rtt };
                if event == CancelUnsent {
                    // Both drivers selected the closed-window timer, but neither submitted a packet.
                    now = anchor + rto;
                    fast.at(now);
                    cold.at(now);
                    assert_eq!(fast.srv.fast_path_parked_timer(slot, false), Due);
                    cold.srv.on_timeout(now, 16).unwrap();
                    assert_eq!(conn(&cold).fast_path_test_loss_deadlines(), (None, None));
                    assert!(fast.srv.fast_path_cold_meta[slot as usize].parked.probe_pending);
                    seen.cancelled += 1;
                }
                let next = match event {
                    ParkedTimeout | EmptyProbe => (parked_anchor + (rto << asked)).max(now),
                    ReopenAtHead => (if parked { parked_anchor } else { anchor }) + rto,
                    ColdTimeout => fast.srv.next_deadline().unwrap().max(now),
                    MissedPto => anchor + rto,
                    _ => now + step,
                };
                assert!(next >= now);
                if matches!(event, ColdTimeout | MissedPto) {
                    let (pto, head) = timers(&fast);
                    let probe = wnd != 0 && pto.is_some() && event != MissedPto;
                    let sent = service(&mut fast, next, probe);
                    let expected = if probe { fast.peers[0].flights.back().unwrap().0 } else { una };
                    assert_eq!(sent.0, expected);
                    if probe {
                        assert_eq!(sent.1, 64);
                        seen.probes += 1;
                        seen.tied += usize::from(pto == Some(head));
                    } else if wnd == 0 {
                        seen.cold_persist += 1;
                    } else {
                        seen.head_rto += 1;
                    }
                    seen.missed += usize::from(event == MissedPto);
                    if extra == 0 && !rto_only {
                        let reference = service(&mut cold, next, probe);
                        counts.compare(via_park, (sent, timers(&fast)), (reference, timers(&cold)));
                    }
                    return Vec::new();
                }
                if matches!(event, ParkedTimeout | EmptyProbe) && now < next {
                    fast.at(next - 1);
                    assert_eq!(fast.srv.fast_path_parked_timer(slot, event == EmptyProbe), Waits);
                }
                now = next;
                fast.at(now);
                cold.at(now);
                match event {
                    OomPark => {
                        fast.srv.config.max_buffer_bytes = fast.srv.buffer_bytes();
                        let flights: Vec<_> = fast.peers[0].flights.iter()
                            .map(|&(s, e, t)| flight(s, e, t, &[0; 64], 0)).collect();
                        assert!(fast.srv.fast_path_inject_flights(slot, &flights) == NoMemory);
                        assert!(fast.srv.fast_path_slot_sync_pending(slot));
                        parked = true;
                        seen.parked += 1;
                    }
                    ParkedTimeout | EmptyProbe => {
                        assert_eq!(fast.srv.fast_path_parked_timer(slot, event == EmptyProbe), Due);
                        if event == EmptyProbe {
                            assert!(fast.peers[0].flights.is_empty());
                            let mut hdr = [0; 32];
                            assert!(fast.srv.fast_path_parked_header(slot, 0, &mut hdr));
                            assert_eq!(be_u32(&hdr, 4), una.wrapping_sub(1));
                            fast.srv.fast_path_parked_sent(slot, 0, true);
                            seen.empty += 1;
                        } else {
                            resend(&mut fast, true);
                            extra += 1;
                        }
                        head_at = now;
                        rto_only = true;
                        anchor = now;
                        parked_anchor = now;
                        expiries += 1;
                        if wnd == 0 || event == EmptyProbe {
                            asked += 1;
                            seen.persist += usize::from(event == ParkedTimeout);
                        } else {
                            rto *= 2;
                            seen.retries += 1;
                        }
                    }
                    Handoff => {
                        fast.srv.config.max_buffer_bytes = max_buffer;
                        fast.hand_over(0);
                        parked = false;
                        let before = timers(&fast);
                        assert!(fast.srv.fast_path_promote_timeout(slot, now));
                        assert_eq!(timers(&fast), before, "promotion");
                        assert_eq!(conn(&fast).fast_path_test_rtt_state().2, rto, "Karn");
                        if rto_only {
                            if expiries == 0 { seen.suppressed_reopen += 1; } else { seen.after_send += 1; }
                            seen.sticky_ack += usize::from(extra != 0 && cold_anchor > head_at);
                        } else {
                            seen.clean += 1;
                            seen.clean_closed += usize::from(wnd == 0);
                            seen.clean_advancing_reopen += usize::from(trace[..i].contains(&AdvReopen));
                            seen.restored += usize::from(expiries != 0);
                        }
                    }
                    HotAck => {
                        fast.acknowledge(0, 1);
                        assert!(fast.is_fast(0));
                        una = deliverable;
                        let peer = &fast.peers[0];
                        let packet = build_cli_seg(peer.seq, una, ACK, wnd, Some((peer.ts, 0)), &[]);
                        cold.srv.input(now, c2s_ip(), &packet).unwrap();
                        cold_anchor = now;
                        // The fast ACK API takes a whole microsecond timestamp.
                        anchor = now / us * us;
                        parked_anchor = anchor;
                        rto_only = false;
                        rto = conn(&cold).fast_path_test_rtt_state().2;
                        seen.hot_acks += 1;
                    }
                    ZeroWndAck | AdvAck | EarlyAdvAck | AdvReopen | PartialReopen | FullReopen | ReopenAtHead
                    | DrainToSmall | Resume | CancelUnsent => {
                        let advancing = matches!(event, AdvAck | EarlyAdvAck | AdvReopen | DrainToSmall);
                        let reopening = matches!(event, PartialReopen | FullReopen | ReopenAtHead);
                        let before = (!parked).then(|| timers(&fast));
                        let cold_before = reopening.then(|| timers(&cold));
                        if advancing {
                            if event == DrainToSmall {
                                una = fast.peers[0].flights.back().unwrap().1;
                                fast.peers[0].flights.clear();
                            } else {
                                una = fast.peers[0].flights.pop_front().unwrap().1;
                                assert_eq!(una, deliverable);
                            }
                            anchor = now;
                            parked_anchor = now;
                            cold_anchor = now;
                            asked = 0;
                            (cold_expired, fast_expired) = (false, false);
                            if !parked { rto_only = false; }
                            seen.advances += 1;
                        }
                        wnd = match event {
                            ZeroWndAck => { seen.reclosed += usize::from(trace[..i].contains(&ZeroWndAck)); 0 }
                            PartialReopen => { seen.partial += 1; 1 }
                            FullReopen | ReopenAtHead | CancelUnsent => { seen.full += 1; fast.peers[0].wnd }
                            AdvReopen => { seen.advancing_reopen += 1; fast.peers[0].wnd }
                            DrainToSmall => 1,
                            Resume => fast.peers[0].wnd,
                            _ => wnd,
                        };
                        // A pure window change discards the dormant probe at expiry. A delayed
                        // timer pass on its own does not alter the cold reference's stored deadline.
                        if event == CancelUnsent {
                            (cold_expired, fast_expired) = (true, true);
                        } else if reopening || event == ZeroWndAck {
                            let left = fast.peers[0].flights.len();
                            cold_expired |= now >= live_pto(&cold, cold_anchor, left);
                            // Karn can give these independent flights different ACK-based RTO caps.
                            if !parked { fast_expired |= now >= live_pto(&fast, anchor, left); }
                        }
                        let peer = &mut fast.peers[0];
                        peer.ts = peer.ts.wrapping_add(1);
                        let packet = build_cli_seg(peer.seq, una, ACK, wnd, Some((peer.ts, 0)), &[]);
                        cold.srv.input(now, c2s_ip(), &packet).unwrap();
                        if event == PartialReopen { assert!((1..64).contains(&conn(&cold).fast_path_test_snd_wnd())); }
                        if event == CancelUnsent {
                            head_at = now;
                            anchor = now;
                            cold_anchor = now;
                            parked_anchor = now;
                            rto_only = true;
                            assert_eq!(timers(&cold), (None, now + rto));
                        } else if reopening {
                            let cold_before = cold_before.unwrap();
                            assert_eq!(timers(&cold), (cold_before.0.filter(|&t| now < t), cold_before.1));
                            asked = 0;
                            rto_only |= parked;
                            if parked {
                                seen.parked_reopen += 1;
                            } else if let Some(pto) = cold_before.0 {
                                if now < pto { seen.live_reopen += 1; } else { seen.expired_reopen += 1; }
                            }
                        }
                        if parked {
                            let result = fast.srv.fast_path_parked_ack(slot, c2s_ip(), &packet);
                            let left = fast.peers[0].flights.len() as u16;
                            assert_eq!(result, (advancing || left == 0).then_some((una, left)));
                            if event == DrainToSmall {
                                assert_eq!(fast.srv.fast_path_stay_with_unsent(slot, 100_000), FastPathUnsent::Waits);
                            } else if event == Resume {
                                assert_eq!(fast.srv.fast_path_stay_with_unsent(slot, 100_000), FastPathUnsent::Stays);
                                parked = false;
                                deliverable = send_pair(&mut fast, &mut cold, 2);
                                anchor = now;
                                cold_anchor = now;
                                parked_anchor = now / us * us;
                                asked = 0;
                                head_at = 0;
                                seen.resumed += 1;
                            } else if advancing {
                                let hole = fast.srv.loss_counters().timeouts != 0 && wnd != 0 && now >= head_at + rtt;
                                assert_eq!(fast.srv.fast_path_parked_hole(slot), hole);
                                if hole {
                                    resend(&mut fast, false);
                                    head_at = now;
                                    extra += 1;
                                    seen.holes += 1;
                                }
                            }
                            if event == ReopenAtHead {
                                assert_eq!(fast.srv.fast_path_parked_timer(slot, false), Due);
                                seen.immediate_due += 1;
                            }
                        } else {
                            fast.srv.input(now, c2s_ip(), &packet).unwrap();
                            if reopening {
                                let (pto, head) = before.unwrap();
                                assert_eq!(timers(&fast), (pto.filter(|&t| now < t), head));
                            }
                        }
                        if advancing {
                            if extra == 0 { rto = conn(&cold).fast_path_test_rtt_state().2; }
                            if fast.srv.loss_counters().timeouts != 0 { seen.karn += 1; }
                        }
                    }
                    ColdTimeout | MissedPto | ColdTimeoutPending | ParkedBlocked | TryPersist => unreachable!(),
                }
                if parked {
                    let timer = fast.srv.fast_path_cold_meta[slot as usize].parked;
                    assert_eq!((timer.asked, timer.head_at), (asked, head_at));
                    assert_eq!(timer.rto_only, rto_only);
                    assert!(!timer.probe_pending);
                }
            }
            // Check each distinct state once. The cold reference defers service until handoff.
            // Its clock differs only by parked sends, their backoff, and the Option A PTO rule.
            assert_eq!(fast.srv.loss_counters().retransmitted_segments, extra);
            assert_eq!(cold.srv.loss_counters().retransmitted_segments, 0);
            let progress = fast.srv.send_progress(fast.peers[0].id).unwrap();
            let reference = cold.srv.send_progress(cold.peers[0].id).unwrap();
            assert_eq!(progress.unacknowledged_sequence, una);
            let left = fast.peers[0].flights.len();
            assert_eq!(progress.queued_end - progress.acknowledged, 64 * left as u64);
            if left == 0 {
                assert_eq!(progress, reference);
                assert_eq!(conn(&cold).fast_path_test_loss_deadlines(), (None, None));
                return if trace.last() == Some(&DrainToSmall) { vec![EmptyProbe] } else { vec![Resume] };
            }
            let cold_rto = conn(&cold).fast_path_test_rtt_state().2;
            let cold_pto = live_pto(&cold, cold_anchor, left);
            check_timer(&cold, (!cold_expired).then_some(cold_pto), cold_anchor + cold_rto);
            let cold_wnd = conn(&cold).fast_path_test_snd_wnd();
            if parked || fast.is_fast(0) {
                let hot = fast.srv.fast_path_slot_hot(slot).unwrap();
                let meta = &fast.srv.fast_path_cold_meta[slot as usize];
                let fast_wnd = fast_snd_wnd(hot, meta);
                assert_eq!(fast.srv.fast_path_rto_ticks_for(hot) << meta.backoff_left(), rto);
                if !parked {
                    counts.compare(via_park, (progress, fast_wnd, fast.pto(0)),
                        (reference, cold_wnd, Some(cold_pto / us * us)));
                    assert_eq!(fast.next_pto(), fast.pto(0));
                } else {
                    let expected = if now >= parked_anchor + (rto << asked) { Due } else { Waits };
                    let actual = fast.srv.fast_path_parked_timer(slot, false);
                    counts.compare(via_park, (progress, fast_wnd, actual), (reference, cold_wnd, expected));
                }
            } else {
                assert_eq!(conn(&fast).fast_path_test_rtt_state().2, rto);
                let pto = (!rto_only && !fast_expired).then(|| live_pto(&fast, anchor, left));
                let expected = if extra == 0 {
                    let (cold_probe, cold_head) = timers(&cold);
                    let lost_ticks = cold_anchor - anchor;
                    assert!(lost_ticks < us);
                    let adjusted = cold_probe.filter(|_| !rto_only).map(|t| t - lost_ticks);
                    (adjusted, cold_head - lost_ticks)
                } else {
                    // Parked sends changed the head and Karn's backoff only on the fast sender.
                    (pto, anchor + rto)
                };
                counts.compare(via_park, (progress, conn(&fast).fast_path_test_snd_wnd(), timers(&fast)),
                    (reference, cold_wnd, expected));
                check_timer(&fast, pto, anchor + rto);
            }
            if fast.is_fast(0) && !parked {
                let mut next = vec![Handoff, OomPark];
                if una != deliverable { next.push(HotAck); }
                return next;
            }
            let mut next = if parked { vec![Handoff] } else { vec![ColdTimeout] };
            if parked && expiries < 2 { next.push(ParkedTimeout); }
            if !parked && wnd != 0 && timers(&fast).0.is_some_and(|at| at < timers(&fast).1) { next.push(MissedPto); }
            if wnd == 0 {
                next.extend([PartialReopen, FullReopen]);
                if now < parked_anchor + rto { next.push(ReopenAtHead); }
                if parked && !rto_only && now < anchor + rto { next.push(CancelUnsent); }
            } else {
                next.push(ZeroWndAck);
            }
            if una != deliverable {
                next.push(AdvAck);
                if wnd == 0 { next.push(AdvReopen); }
                if parked && expiries > 0 { next.push(EarlyAdvAck); }
            }
            if segments == 2 && trace == [OomPark] { next.push(DrainToSmall); }
            if segments == 2 && trace == [Handoff, ZeroWndAck] { next.push(ColdTimeoutPending); }
            if segments == 1 && trace == [OomPark, ZeroWndAck] { next.push(ParkedBlocked); }
            next
        }

        #[test]
        fn timer_transitions() {
            let mut results = [Counts::default(), Counts::default()];
            let mut queue = VecDeque::from([(1, Vec::new()), (2, Vec::new())]);
            while let Some((segments, trace)) = queue.pop_front() {
                let mut children = None;
                for (us, counts) in [1, 1_000].into_iter().zip(&mut results) {
                    counts.states += 1;
                    counts.transitions += usize::from(!trace.is_empty());
                    counts.depth = counts.depth.max(trace.len());
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| replay(us, segments, &trace, counts))) {
                        Ok(next) => {
                            if let Some(prev) = &children { assert_eq!(prev, &next, "clock progression {segments} {trace:?}"); }
                            children = Some(next);
                        }
                        Err(_) => {
                            counts.violations += 1;
                            std::eprintln!("{us} ticks/us segments={segments} violation={} trace={trace:?}", counts.violations);
                        }
                    }
                }
                if trace.len() < DEPTH && let Some(children) = children {
                    for event in children {
                        let mut child = trace.clone();
                        child.push(event);
                        queue.push_back((segments, child));
                    }
                }
            }
            let violations = results[0].violations + results[1].violations;
            for (us, counts) in [1, 1_000].into_iter().zip(results) {
                let seen = counts.coverage;
                assert_eq!(counts.depth, DEPTH);
                assert_eq!(counts.states, counts.transitions + 2);
                assert!([counts.cold_fast, counts.cold_parked, seen.hot_acks, seen.parked, seen.advances, seen.karn,
                    seen.holes, seen.persist, seen.retries, seen.empty, seen.resumed, seen.partial, seen.full,
                    seen.reclosed, seen.immediate_due, seen.cancelled, seen.advancing_reopen, seen.clean,
                    seen.clean_closed, seen.clean_advancing_reopen, seen.suppressed_reopen, seen.after_send,
                    seen.sticky_ack, seen.restored, seen.live_reopen, seen.expired_reopen, seen.parked_reopen,
                    seen.probes, seen.tied, seen.missed, seen.head_rto, seen.cold_persist,
                    seen.cancelled_live, seen.cancelled_expired, seen.blocked_reopen].into_iter().all(|n| n > 0), "{seen:?}");
                std::println!("{us} ticks/us depth={} states={} transitions={} violations={} cold_fast={} cold_parked={} unexpected_mismatches={} {seen:?}",
                    counts.depth, counts.states, counts.transitions, counts.violations, counts.cold_fast, counts.cold_parked, counts.unexpected_mismatches);
            }
            assert_eq!(violations, 0, "first reported failure is a shortest trace");
        }
    }

    #[test]
    fn ptos_due_together_come_up_once_each_and_in_order() {
        const CONNECTIONS: usize = 200;
        let mut m = Many::new(CONNECTIONS);
        // Three at a time, in another order than that of the slots.
        for k in 0..CONNECTIONS {
            if k % 3 == 0 { m.at(m.now + 10); }
            assert!(m.send(k * 7 % CONNECTIONS));
        }
        let mut wanted: Vec<_> = (0..CONNECTIONS).map(|i| (m.pto(i).unwrap(), m.slot(i))).collect();
        wanted.sort_unstable();
        let (first, last) = (wanted[0].0, wanted[CONNECTIONS - 1].0);
        m.at(first - 1);
        assert_eq!((m.srv.fast_path_due_pto(first - 1), m.next_pto()), (None, Some(first)));

        m.at(last);
        for (at, slot) in wanted {
            assert_eq!((m.srv.fast_path_due_pto(last), m.next_pto()), (Some(slot), Some(at)));
            m.time_out(slot);
        }
        assert_eq!((m.srv.fast_path_due_pto(last), m.next_pto()), (None, None));
        while m.srv.on_timeout(last, 64).unwrap() {}
        let mut probed: Vec<_> = drain_tx(&mut m.srv, last).iter().map(|(_, seg)| u16::from_be_bytes([seg[2], seg[3]])).collect();
        probed.sort_unstable();
        let mut clients: Vec<_> = m.peers.iter().map(|p| p.port).collect();
        clients.sort_unstable();
        assert_eq!(probed, clients);
    }

    #[test]
    fn a_pto_that_moves_earlier_takes_its_timer_along() {
        /// The last of these steps is to bring the deadline of the flight forward.
        fn check(case: &str, m: &mut Many, last: impl FnOnce(&mut Many)) {
            let before = m.pto(0);
            last(m);
            let due = m.pto(0).unwrap();
            assert!(before.is_none_or(|before| due < before), "{case}: {before:?}, then {due}");
            m.at(due - 1);
            assert_eq!(m.srv.fast_path_due_pto(due - 1), None, "{case}");
            m.at(due);
            assert_eq!(m.srv.fast_path_due_pto(due), Some(m.slot(0)), "{case}");
        }
        let slow = || {
            let mut m = Many::new(1);
            for _ in 0..10 {
                assert!(m.send(0));
                m.at(m.now + 50_000);
                m.acknowledge(0, 1);
            }
            m
        };

        let mut m = Many::new(1);
        m.at(m.now + 1_000);
        assert!(m.send(0));
        m.at(m.now + 1_000);
        check("with a second segment nobody waits for a delayed ACK", &mut m, |m| assert!(m.send(0)));

        let mut m = slow();
        assert!((0..3).all(|_| m.send(0)));
        m.at(m.now + 100);
        check("an ACK for a part lowers the RTT", &mut m, |m| m.acknowledge(0, 1));

        let mut m = slow();
        assert!((0..2).all(|_| m.send(0)));
        let before = m.pto(0).unwrap();
        m.at(m.now + 100);
        m.acknowledge(0, 2);
        check("an ACK for all lowers the RTT, and the next flight follows", &mut m, |m| {
            assert!((0..2).all(|_| m.send(0)) && m.pto(0).unwrap() < before);
        });
    }

    #[test]
    fn a_pto_timer_goes_and_comes_with_the_flight() {
        let mut m = Many::new(1);
        let (slot, id) = (m.slot(0), m.peers[0].id);
        m.at(m.now + 1_000);
        assert!(m.send(0));
        let pto = m.pto(0);
        assert!(pto.is_some() && m.next_pto() == pto);

        // To the general path, whose own timer then stands for the same time, and back.
        m.hand_over(0);
        assert_eq!((m.next_pto(), m.srv.next_deadline()), (None, pto));
        let (mut flights, mut payload) = ([FastPathExtractedFlight::default(); 4], [0; 256]);
        assert_eq!(m.srv.fast_path_graduate_with_cold_flights(id, 1, 1480, 1460, &mut flights, &mut payload), Some(1));
        assert_eq!((m.next_pto(), m.srv.next_deadline()), (pto, None));

        // Parked by the stack; then the handover waits for memory, and at last it gets through.
        assert!(m.srv.fast_path_invalidate_slot(slot).is_none() && m.srv.fast_path_slot_sync_pending(slot));
        assert_eq!(m.next_pto(), pto);
        m.srv.fast_path_drop_pto(slot);
        assert_eq!(m.next_pto(), None);
        m.hand_over(0);
        assert_eq!((m.next_pto(), m.srv.next_deadline()), (None, pto));

        m.at(m.now + 100);
        m.acknowledge(0, 1);
        assert!(m.send(0) && m.next_pto() == m.pto(0));
        m.at(m.now + 100);
        m.acknowledge(0, 1);
        assert_eq!(m.next_pto(), None);

        // The next connection in the slot has nothing to do with the timer of the one before.
        assert!(m.send(0));
        let old = m.pto(0).unwrap();
        m.srv.abort(id).unwrap();
        assert_eq!(drain_tx(&mut m.srv, m.now).len(), 1);
        m.srv.release(id).unwrap();
        m.peers.clear();
        m.connect(1);
        assert!(m.slot(0) == slot && m.peers[0].id != id);
        m.at(old - 1_000);
        assert!(m.send(0));
        let own = m.pto(0).unwrap();
        assert!(own > old);
        m.at(old);
        assert_eq!((m.srv.fast_path_due_pto(old), m.next_pto()), (None, Some(own)));
        m.at(own);
        assert_eq!(m.srv.fast_path_due_pto(own), Some(slot));
        m.srv.abort(m.peers[0].id).unwrap();
        assert_eq!((m.srv.fast_path_due_pto(own), m.next_pto()), (None, None));
    }

    /// A pause between two requests is compared with the RTO only if it is longer than this.
    #[test]
    fn no_rto_is_shorter_than_the_least() {
        for us in [1, 1_000] {
            for rto_min in [1, 15, 17, 5_000, 200_007, 1_000_000] {
                let mut m = Many::with(1, |c| (c.timebase.units_per_second, c.rto_min_us) = (us * 1_000_000, rto_min));
                let slot = m.slot(0) as usize;
                let (least, hot) = (m.srv.fast_path_min_rto, &mut m.srv.hot_fast_path[slot]);
                (hot.srtt_ticks, hot.rttvar_ticks, hot.hot_flags) = (0, 0, hot.hot_flags | FAST_PATH_FLAG_HAS_SRTT);
                let mut rtos = alloc::vec![m.srv.fast_path_rto_ticks_for(&m.srv.hot_fast_path[slot])];
                m.srv.hot_fast_path[slot].hot_flags &= !FAST_PATH_FLAG_HAS_SRTT;
                for rto_16us in [m.srv.hot_fast_path[slot].rto_16us, (rto_min / 16).max(1) as u16, 0] {
                    m.srv.hot_fast_path[slot].rto_16us = rto_16us;
                    rtos.push(m.srv.fast_path_rto_ticks_for(&m.srv.hot_fast_path[slot]));
                }
                assert!(rtos.iter().all(|&rto| rto >= least), "{us}, {rto_min}: {rtos:?} against {least}");
            }
        }
    }

    #[test]
    fn a_steady_100_ms_path_allows_an_ack_100_ms_late() {
        for fast in [false, true] {
            let mut cfg = fp_cfg(false, false);
            cfg.connection.peer_max_ack_delay_us = 499_999;
            let mut fx = Fx::new(cfg.clone(), cfg);
            if fast { fx.arm(1, 1480); }
            // Integer smoothing approaches a higher sample from up to seven ticks below it.
            for rtt in [100_007; 96].into_iter().chain([100_000; 16]) {
                if fast {
                    fx.tx_ack_round(1000, rtt);
                } else {
                    let seq = fx.cold_send_seq(&[1; 1000], 1500);
                    fx.t += rtt;
                    fx.cold_ack(seq.wrapping_add(1000));
                }
            }
            if fast {
                let hot = fx.hot();
                assert_eq!((hot.srtt_ticks, hot.rttvar_ticks, u32::from(hot.rto_16us) * 16), (100_000, 0, 300_000));
                let (_, end, _) = fx.tx(1000);
                assert_eq!(fx.srv.fast_path_flight_pto_deadline(fx.slot), Some(fx.t + 300_000));
                fx.t += 200_000;
                assert_eq!(fx.srv.fast_path_due_pto(fx.t), None);
                assert!(matches!(fx.rx_ack(end), FastPathPipeRxOutcome::FastPureAck { in_flight_segs: 0, .. }));
            } else {
                let info = fx.conn().transport_info();
                assert_eq!((info.rtt_us, info.rttvar_us, info.rto_us), (Some(100_000), 0, 300_000));
                let seq = fx.cold_send_seq(&[1; 1000], 1500);
                fx.t += 200_000;
                fx.srv.on_timeout(fx.t, 16).unwrap();
                assert!(drain_tx(&mut fx.srv, fx.t).is_empty());
                fx.cold_ack(seq.wrapping_add(1000));
                assert_eq!(fx.conn().transport_info().unacked, 0);
            }
        }
    }

    #[test]
    fn a_pause_just_above_the_rto_restarts_the_window() {
        let mut cfg = fp_cfg(false, false);
        cfg.connection.rto_min_us = 200_001;
        cfg.connection.initial_window = crate::InitialWindow::Iw10;
        let mut fx = Fx::new(cfg.clone(), cfg);
        fx.arm(1, 1480);
        let (mss, sent) = (fx.hot().mss, fx.t);
        for _ in 0..10 { fx.tx(mss); }
        let ack = fx.hot().snd_nxt;
        fx.t += 100;
        assert!(matches!(fx.rx_ack(ack), FastPathPipeRxOutcome::FastPureAck { .. }));
        assert!(fx.meta().cwnd > 10 * u32::from(mss), "cwnd {}", fx.meta().cwnd);
        // Two 100 us samples give SRTT 100 and RTTVAR floor(3 * 50 / 4) = 37 us.
        // RTO = 100 + max(200001, 4 * 37) = 200101 us. Try one us later with IW10.
        let hot = fx.hot();
        let rto = fx.srv.fast_path_rto_ticks_for(&hot);
        fx.t = sent + rto + 1;
        fx.srv.advance_clock(fx.t).unwrap();
        let mut allowed = 0;
        for _ in 0..11 {
            let tx = fx.srv.fast_path_tx_reply_pipelined(fx.slot, fx.t as u32, (fx.t / 1000) as u32, mss, 0, 0, &mut [0; 32]);
            if !matches!(tx, FastPathPipeTxOutcome::Fast { .. }) { break; }
            allowed += 1;
        }
        assert!(allowed <= 10, "{allowed} full segments after gap {} us, RTO {rto} us, cached {} us", fx.t - sent, u32::from(hot.rto_16us) * 16);
    }

    /// Also where the PTO is just as long as the least RTO, and where the RTO of an older flight comes just before it.
    #[test]
    fn a_flight_is_due_at_its_pto_unless_an_rto_comes_first() {
        for us in [1, 1_000] {
            let mut m = Many::with(1, |c| {
                c.timebase.units_per_second = us * 1_000_000;
                (c.peer_max_ack_delay_us, c.tlp_timer_margin_us, c.rto_min_us) = (499_999, 2_000, 5_008);
            });
            assert!(m.send(0));
            let (slot, last) = (m.slot(0), m.now + 1_000_000 * us);
            // Linux also adds the minimum margin to SRTT. At 1,000 us SRTT the head RTO is 6,008 us,
            // so with a 1,009 us lead the probe at +4,000 us comes before the RTO at +4,999 us.
            // Segments in flight, SRTT, its variance, how long before the last flight the first was sent, and when the flight is due.
            for (segments, srtt, var, before, due) in [
                (2, 1_000, 0, 0, 4_000), (2, 1_000, 0, 1_008, 4_000), (2, 1_000, 0, 1_009, 4_000), (2, 1_000, 0, 5_008, 1_000),
                (2, 1_000, 0, 2_008, 4_000), (2, 1_000, 0, 2_009, 3_999), (2, 1_000, 0, 6_008, 0),
                (2, 1_504, 0, 0, 5_008), (2, 1_504, 0, 1, 5_008), (2, 1_505, 0, 0, 5_010), (2, 2_000, 1_000, 0, 6_000), (2, 2_000, 900, 0, 6_000),
                // 4 * 1253 = 5012 > 5008. The RTO falls at 2000 + 5012 - 1013 = 5999 us,
                // just before the PTO at 2 * 2000 + 2000 = 6000 us.
                (2, 2_000, 1_253, 1_013, 5_999),
                (2, 2_000, 1_000, 1, 6_000), (1, 1_000, 0, 0, 6_008), (1, 100_000, 100_000, 0, 500_000), (1, 100_000, 200_000, 0, 699_999),
            ] {
                // The last send is known to the microsecond, a flight's time to the tick.
                let firsts = if before == 0 { [last, last + us - 1] } else { [last - before * us; 2] };
                for first in firsts {
                    let (hot, meta) = (&mut m.srv.hot_fast_path[slot as usize], &mut m.srv.fast_path_cold_meta[slot as usize]);
                    (hot.last_tx_us, hot.tx_slot, hot.hot_flags) = ((last / us) as u32, PIPE_SLOT_CC_ACTIVE | segments, hot.hot_flags | FAST_PATH_FLAG_HAS_SRTT);
                    (hot.srtt_ticks, hot.rttvar_ticks) = ((srtt * us) as u32, (var * us) as u32);
                    (meta.in_flight_wire_segs, meta.last_ack_progress_instant) = (u32::from(segments), 0);
                    meta.pipe_flights.clear();
                    meta.pipe_flights.push_back(FastPathPipeFlightMeta { seq_start: 0, seq_end: 64, tx_instant: first, seg_mss: 64, seg_count: 1, ip_len: 116, tail_ip_len: 116 });
                    assert_eq!(m.pto(0), Some(last + due * us), "{us}: {segments} segments, {srtt} +- {var}, sent from {first} to {last}");
                }
            }
        }
    }

    /// Before the first RTT sample the PTO is a second, unless the RTO is shorter.
    #[test]
    fn without_an_rtt_sample_a_flight_is_due_after_a_second_at_most() {
        for (rto_min, due) in [(200_000, 200_000), (1_000_000, 1_000_000), (1_048_560, 1_000_000)] {
            // Leave room for the handshake's 50 us sample until we install the unsampled state.
            let mut m = Many::with(1, |c| (c.peer_max_ack_delay_us, c.tlp_timer_margin_us, c.rto_min_us) = (25_000, 2_000, rto_min.min(1_048_496)));
            assert!(m.send(0));
            let hot = &mut m.srv.hot_fast_path[m.peers[0].id.index()];
            (hot.srtt_ticks, hot.rttvar_ticks, hot.rto_16us) = (0, 0, (rto_min / 16) as u16);
            hot.hot_flags &= !FAST_PATH_FLAG_HAS_SRTT;
            assert_eq!(m.pto(0), Some(m.now + due), "{rto_min}");
        }
    }

    /// The timer is armed by a lower bound of the PTO. It must be one for every clock, delay and RTT,
    /// and a close one, or the timer is armed again and again.
    #[test]
    fn the_least_pto_is_just_below_the_pto() {
        for (us, longest) in [(1, 60_000_000), (1_000, 2_000_000_000u32)] {
            for delays in [(0, 0), (0, 2_000), (2_000, 0), (200_006, 200_006), (499_999, 2_000), (5_000_000, 5_000_000)] {
                for rto_min in [1, 5_000, 200_007, 1_000_000] {
                    let mut m = Many::with(1, |c| {
                        c.timebase.units_per_second = us * 1_000_000;
                        (c.peer_max_ack_delay_us, c.tlp_timer_margin_us, c.rto_min_us) = (delays.0, delays.1, rto_min);
                    });
                    assert!(m.send(0));
                    let (slot, unit) = (m.slot(0), us as u32);
                    let rtts = [0, 1, unit - 1, unit, 2 * unit - 1, 999 * unit + unit / 2, 10_001 * unit - 1, longest / 2 + 1, longest];
                    for (srtt, var, segments, rest) in rtts.into_iter().flat_map(|srtt| rtts.map(|var| (srtt, var)))
                        .flat_map(|(srtt, var)| [1, 2].map(|n| (srtt, var, n))).flat_map(|(srtt, var, n)| [0, us / 2, us - 1].map(|rest| (srtt, var, n, rest)))
                    {
                        let now = 2_000_000 * us + rest;
                        m.srv.now = now;
                        let (hot, meta) = (&mut m.srv.hot_fast_path[slot as usize], &mut m.srv.fast_path_cold_meta[slot as usize]);
                        (hot.last_tx_us, hot.tx_slot) = ((now / us) as u32, PIPE_SLOT_CC_ACTIVE | segments);
                        (meta.in_flight_wire_segs, meta.last_ack_progress_instant) = (u32::from(segments), now / us * us);
                        for sampled in [true, false] {
                            let hot = &mut m.srv.hot_fast_path[slot as usize];
                            (hot.srtt_ticks, hot.rttvar_ticks) = if sampled { (srtt, var) } else { (0, 0) };
                            hot.hot_flags = hot.hot_flags & !FAST_PATH_FLAG_HAS_SRTT | if sampled { FAST_PATH_FLAG_HAS_SRTT } else { 0 };
                            let case = (us, delays, rto_min, srtt, var, segments, rest, sampled);
                            let (due, least) = (m.pto(0).unwrap(), now + m.srv.fast_path_least_pto(slot as usize));
                            assert!(least <= due, "{case:?}: {least} is after {due}");
                            assert!(!sampled || delays.0 > 1_000_000 || due - least <= 3 * us, "{case:?}: {least} is long before {due}");
                            assert!(segments > 1 || now + m.srv.fast_path_min_pto <= due, "{case:?}: a single segment is due at {due}");
                        }
                    }
                }
            }
        }
    }

    /// A send or an ACK leaves a timer alone that fires within `fast_path_pipe_pto`, so no flight may be due
    /// before. And that is the PTO itself while a single segment's is no shorter, or sends ask in vain.
    /// Without an RTT sample the SRTT is 0, and the PTO a second, unless the RTO is shorter.
    #[test]
    fn a_timer_that_a_send_leaves_alone_is_in_time() {
        for us in [1, 1_000u64] {
            for (single, more) in [(499_999, 2_000), (500, 2_000), (3, 3), (2, 2_000), (499_999, 0)] {
                for rto_min in [1, 5_000, 200_000] {
                    let mut m = Many::with(1, |c| {
                        c.timebase.units_per_second = us * 1_000_000;
                        (c.peer_max_ack_delay_us, c.tlp_timer_margin_us, c.rto_min_us) = (single, more, rto_min);
                    });
                    assert!(m.send(0));
                    let (slot, longest) = (m.slot(0) as usize, single.min(rto_min / 16 * 16) * us);
                    let unsampled_16us = (rto_min / 16).max(1) as u16;
                    let srtts = [0, 1, us - 1, 2 * us - 1, 999 * us + us / 2, 1_496 * us, 99_000 * us - 1, 99_000 * us + 1, 150_000 * us, 1_000_000 * us];
                    let states = srtts.into_iter().map(|srtt| (srtt, true)).chain([(0, false)]);
                    for (srtt, sampled, segments, rest) in states.flat_map(|(srtt, sampled)| [(1, 0), (1, us - 1), (2, 0), (2, us - 1)].map(|(n, rest)| (srtt, sampled, n, rest))) {
                        // The last send and the last ACK are known to the microsecond.
                        let now = 2_000_000 * us + rest;
                        m.srv.now = now;
                        let (hot, meta) = (&mut m.srv.hot_fast_path[slot], &mut m.srv.fast_path_cold_meta[slot]);
                        (hot.last_tx_us, hot.tx_slot) = ((now / us) as u32, PIPE_SLOT_CC_ACTIVE | segments);
                        (hot.srtt_ticks, hot.rttvar_ticks, hot.rto_16us) = (srtt as u32, 0, unsampled_16us);
                        hot.hot_flags = hot.hot_flags & !FAST_PATH_FLAG_HAS_SRTT | if sampled { FAST_PATH_FLAG_HAS_SRTT } else { 0 };
                        (meta.in_flight_wire_segs, meta.last_ack_progress_instant) = (u32::from(segments), now / us * us);
                        let (due, asked) = (m.pto(0).unwrap(), m.srv.fast_path_pipe_pto(srtt as u32));
                        let case = (us, single, more, rto_min, srtt, sampled, segments, rest);
                        if !sampled { assert_eq!(due, now / us * us + u64::from(unsampled_16us) * 16 * us, "{case:?}"); }
                        assert!(now + asked <= due, "{case:?}: asks for {asked}, due after {}", due - now);
                        if segments == 2 && more >= 3 && 2 * srtt + more * us <= longest {
                            assert_eq!(asked, m.srv.fast_path_least_pto(slot), "{case:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn no_pto_is_early_or_lost_in_random_traffic() {
        const CONNECTIONS: usize = 8;
        // Ticks in a microsecond, the TLP margin, the peer's longest ACK delay and the least RTO.
        const CONFIGS: [(u64, u64, u64, u64); 6] = [
            (1, 2_000, 499_999, 200_000),
            (1_000, 2_000, 499_999, 200_000),
            (1_000, 0, 499_999, 200_000),
            (1_000, 2_000, 499_999, 5_000),
            (1, 2_000, 0, 200_000),
            (1_000, 2_000, 500, 5_000),
        ];
        for (case, (us, margin, delay, rto_min)) in CONFIGS.into_iter().enumerate() {
            let (mut sent, mut returns, mut timeouts, mut long_pipes) = (0, 0, 0, 0);
            for seed in 1..=15u64 {
                let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                let mut roll = |n: usize| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state % n as u64) as usize
                };
                let mut m = Many::with(CONNECTIONS, |c| {
                    c.timebase.units_per_second = us * 1_000_000;
                    (c.tlp_timer_margin_us, c.peer_max_ack_delay_us, c.rto_min_us) = (margin, delay, rto_min);
                });
                let steps = [[0, 1, 20, 300, 4_000, 30_000], [0, 1, 20, 100, 300, 1_000], [0, 1, 2, 5, 20, 100]][seed as usize % 3];
                for _ in 0..2_000 {
                    m.at(m.now + steps[roll(6)] * us + roll(us as usize) as u64);
                    let i = roll(CONNECTIONS);
                    let (fast, flights) = (m.is_fast(i), m.peers[i].flights.len());
                    let srtt = u64::from(m.srv.fast_path_slot_hot(m.slot(i)).unwrap().srtt_ticks) / us;
                    match (roll(8), fast, flights) {
                        (0..=3, true, _) if m.send(i) => sent += 1,
                        (0..=3, _, 0) => m.send_off_the_fast_path(i),
                        (4..=6, _, 1..) => m.acknowledge(i, 1 + roll(flights)),
                        (7, true, 1..) => m.hand_over(i),
                        (7, false, 1..) => returns += usize::from(m.take_back(i)),
                        _ => {}
                    }
                    long_pipes += usize::from(fast && m.is_fast(i) && srtt > 3_000 && flights > 1 && m.peers[i].flights.len() > 1);
                    while let Some(slot) = m.srv.fast_path_due_pto(m.now) {
                        assert!(m.srv.fast_path_flight_pto_deadline(slot).unwrap() <= m.now, "case {case}, seed {seed}: early");
                        m.time_out(slot);
                        timeouts += 1;
                    }
                    while m.srv.on_timeout(m.now, 64).unwrap() {}
                    drain_tx(&mut m.srv, m.now);
                    for i in 0..CONNECTIONS {
                        let timer = m.srv.fast_path_pto_timers.borrow().deadline(m.slot(i));
                        assert!(m.pto(i).is_none_or(|due| timer <= due), "case {case}, seed {seed}: late");
                    }
                    let first = (0..CONNECTIONS).filter_map(|i| m.pto(i)).min();
                    assert!(first.is_none_or(|at| at > m.now), "case {case}, seed {seed}: lost");
                    // Only now and then, because to ask puts timers right that the next steps are to meet.
                    if roll(8) == 0 { assert_eq!(m.next_pto(), first, "case {case}, seed {seed}"); }
                }
            }
            assert!(
                sent > 5_000 && returns > 100 && timeouts > 100 && long_pipes > 1_000,
                "case {case}: {sent} sent, {returns} returns with flights, {timeouts} timeouts, {long_pipes} sends and ACKs in a long pipe"
            );
        }
    }
}
