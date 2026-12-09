//! Tier A single-small-packet RPC burst bypass for `ntcp-native`.
//!
//! Owns:
//! - [`FastPathRetxRing`]: 2,048 × 256 B sequential retransmit payload ring with a
//!   256 B L1D-resident live bitmap, O(1) amortized FIFO oldest-bit timeout
//!   promotion, and lazy wrap eviction into cold `SendBuffer` storage.
//! - Transient `FastRxSlot` table and promoted unread-tail fallback (`PendingFastRx`)
//!   that bypass `RxFrame`, `RxQueue`, `SlotQueue`, and `RxFrameCount` atomics
//!   on single-packet in-order RPC requests while preserving 100% exact
//!   POSIX/epoll stream semantics on partial reads, pipelining, and unconsumed
//!   burst slots.
//! - [`Network::drive_fast_path`], [`Network::try_read_fast_rx`],
//!   [`Network::try_write_fast_path`], [`Network::flush_fast_path_tx`], and
//!   [`Network::finish_fast_path_rx_burst`].

use crate::driver::count_tcp_frame;
use crate::{
    BlockReason, ConnId, DriveReport, Error, HELD, Instant, Link, Network, PUSH_FRAMES, PacketIo,
    PushReport, READABLE, Readiness, RecordKey, Result, TimedPush, TxStreamRange, WriteReceipt,
    advance_clock,
};
use ntcp::{
    CallerTimebase, FAST_PATH_FLAG_ACK_PENDING, FAST_PATH_MAX_PIPE_FLIGHT, FAST_PATH_NONE_U16,
    FastPathDemuxKey, FastPathExitReason, FastPathExtractedFlight, FastPathGraduateRejectReason,
    FastPathPipeRxOutcome, FastPathRxFallbackReason, FastPathTxFallbackReason,
};
use ntcp_host::{
    FAST_PATH_ETH_IPV4_LEN, emit_tx_eth_ipv4_34b, validate_rx_eth_ipv4_tcp,
    validate_rx_eth_ipv4_tcp_sw_l4,
};
use ntcp_io::{
    FastPathTxFlags, PacketLayer, RX_BURST_MAX, RxBurstSlot, RxChecksum, RxFrame,
    TcpSegmentationError, TcpSegmentationRequest, TransmitError, TxOutcome,
};
use ntcp_fast_path::{
    ConnTxFifo, HandoffOutcome, HandoffTracker, LazyFastPathDelayedAckRing, LazyFastPathRetxRing,
    PendingFastRx, PendingIcmpPtb, FAST_PATH_DELACK_MAX_SLOTS, FastPathClockCache,
    complete_tcp_checksum_from_pseudo, copy_small_slice, ipv4_header_checksum_20b, prefetch_t0,
    promoted_tcp_is_pure_ack, raw_eth_ipv4_tcp_demux_key, raw_ipv4_icmp_quoted_tcp_demux_key,
    raw_ipv4_tcp_demux_key, sync_core_slot_to_cold, ticks_from_us,
};
pub use ntcp_fast_path::{FAST_PATH_RETX_MAX_SLOTS as FAST_PATH_RETX_SLOTS, FAST_PATH_RETX_SLOT_BYTES};
use std::{collections::VecDeque, io, net::{IpAddr, SocketAddr}, ptr};

/// Number of concurrent per-connection fast-TX coalescing slots in one burst
/// turn (`192 = 3 × 64` bitmask words, fitting `< u8::MAX` in `FastNativeMeta`).
/// Covers all active connections in round-robin event loops (e.g., Masstree's
/// `std::deque<conn*> ready` at 128 connections) with zero eviction thrashing;
/// any connection beyond 192 in the same turn emits directly (pin-and-bypass)
/// so the 192 pinned connections always coalesce to full MSS.
pub const FAST_PATH_PENDING_TX_SLOTS: usize = 192;
const FAST_PATH_PENDING_TX_WORDS: usize = FAST_PATH_PENDING_TX_SLOTS / 64;
/// Per-slot coalescing buffer capacity (`2 × MSS`), allowing buffered
/// `try_write` + `push` autocork streams to cross an MSS boundary without
/// wire TX inside `try_write` or demoting the connection to cold TCP.
const FAST_PATH_PENDING_TX_BUF_BYTES: usize = 2 * FAST_PATH_RETX_SLOT_BYTES;

/// Maximum cold flights extracted per `try_graduate_with_cold_flights` call
/// (bounds persistent scratch buffer size to `256 * 1,460 B = 373 KiB`).
const FAST_PATH_GRADUATE_MAX_FLIGHTS: usize = 256;

/// Default staged RPC TX reply count that triggers an automatic batch doorbell.
/// At `B = 1`, [`Network::finish_fast_path_rx_burst`] / [`Network::flush_fast_path_tx`]
/// flushes immediately with zero added latency.
pub const FAST_PATH_TX_AUTO_FLUSH_THRESHOLD: usize = 8;

/// Maximum lingering in-flight RPC connections promoted per burst timeout check.
const MAX_TIMEOUT_PROMOTIONS_PER_BURST: usize = 32;

/// Copybreak threshold for held fast-RX payloads promoted out of a borrowed RX
/// burst (matches Linux's 256 B `RX_COPYBREAK`): copying small payloads into
/// an L2-resident LIFO pool lets `PacketIo::release_rx_burst` bulk-free all
/// 2 KiB NIC mbufs immediately instead of pinning an atomic `RxFrame` per
/// small held request.
const SMALL_RX_SLOTS: usize = 256;
const SMALL_RX_BYTES: usize = 256;
const SMALL_RX_NONE: u16 = u16::MAX;

/// Mirrors `ntcp::fast_path::{PIPE_SLOT_CC_ACTIVE, PIPE_SLOT_COUNT_MASK}` for
/// read-only pre-validation of `HotFastPathConn::tx_slot` before TX coalescing.
const PIPE_SLOT_CC_ACTIVE: u16 = 1 << 15;
pub(crate) const PIPE_SLOT_COUNT_MASK: u16 = 0x0fff;

const _: () = {
    assert!(FAST_PATH_PENDING_TX_SLOTS == FAST_PATH_PENDING_TX_WORDS * 64);
    assert!(FAST_PATH_PENDING_TX_SLOTS < u8::MAX as usize);
};

/// Internal outcome of emitting one fast-path RPC TX packet so standard
/// `write_turn()` and `push()` can distinguish submitted vs clean pre-commit
/// fallback (without mutating `HotFastPathConn`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FastTxEmit {
    Submitted,
    /// Payload was retained on the fast path in `conn_unsent_tx` (e.g. `cwnd`
    /// tight with non-zero peer window) with `.0` wire frames emitted now.
    QueuedUnsent(usize),
    /// Payload and any prior fast flights were already migrated into cold
    /// `SendBuffer` with `.0` fast wire frames emitted beforehand.
    HandedOffToCold(usize),
    FallbackToCold,
}

/// One fast-path RPC request ready for immediate application read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastPathReadyEvent {
    pub conn_id: ConnId,
    pub record: Option<RecordKey>,
    pub payload_len: u16,
}

impl FastPathReadyEvent {
    /// Placeholder value for initializing stack arrays (`[FastPathReadyEvent::EMPTY; 16]`).
    pub const EMPTY: Self = Self {
        conn_id: ConnId {
            instance: 0,
            slot: 0,
            generation: 0,
        },
        record: None,
        payload_len: 0,
    };
}

impl Default for FastPathReadyEvent {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Summary returned by [`Network::drive_fast_path`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathDriveSummary {
    /// Total packets polled from the backend in this burst.
    pub rx_packets: usize,
    /// Fast-path RPC data requests written into `out_ready`.
    pub fast_ready: usize,
    /// Fast-path pure ACKs retired directly without waking the application.
    pub fast_acks: usize,
    /// Packets promoted and processed through the general slow TCP/IP path.
    pub slow_packets: usize,
    /// Lingering in-flight RPC slots promoted to cold loss timers.
    pub timeouts_promoted: usize,
    /// Whether slow-path work, timers, or queued events need `drive` / `drain_events`.
    pub slow_work_pending: bool,
}

/// Cumulative cold-path diagnostic counters for the RPC fast path.
/// Updated ONLY on rare eviction, timeout-promotion, flow-mark, and fallback
/// branches (zero cost on steady-state fast-path hits).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathStats {
    /// Live unacked replies lazily evicted from `FastPathRetxRing` on ring wrap.
    pub retx_ring_evictions: u64,
    /// In-flight replies promoted from `FastPathRetxRing` to cold loss timers at `min_pto_us`.
    pub pto_promotions: u64,
    /// Unreplied fast-RX requests promoted from `FastPathDelayedAckRing` to cold delayed-ACK timers.
    pub delack_promotions: u64,
    /// Fast-path pure ACKs emitted immediately on RFC 5681 §4.2 (`need_immediate_ack`).
    pub fast_immediate_acks: u64,
    /// Hardware `rte_flow` MARK rules installed on fast-path graduation.
    pub flow_marks_installed: u64,
    /// Failed/refused `install_fast_path_flow_mark` attempts (fell back to software demux).
    pub flow_mark_failures: u64,
    /// Per-reason `Endpoint::fast_path_rx_accept_pipelined` fallback counts, indexed by
    /// [`FastPathRxFallbackReason::index`].
    pub rx_fallbacks: [u64; FastPathRxFallbackReason::COUNT],
    /// Per-reason `Endpoint::fast_path_tx_reply_pipelined` / `fast_path_tx_pure_ack_pipelined`
    /// fallback counts, indexed by [`FastPathTxFallbackReason::index`].
    pub tx_fallbacks: [u64; FastPathTxFallbackReason::COUNT],
    /// Native-layer RX packets routed to slow path before `fast_path_rx_accept_pipelined`
    /// (ARP/IPv6/non-TCP, failed L3/L4 validation, or demux miss such as
    /// handshakes / cold connections).
    pub rx_native_non_fast: u64,
    /// Native-layer RX fallbacks on a matched core slot (inactive native mapping).
    pub rx_slot_fallback: u64,
    /// Native-layer TX fallbacks: reply payload exceeded `FAST_PATH_RETX_SLOT_BYTES` (1,460 B).
    pub tx_payload_too_large: u64,
    /// Native-layer TX fallbacks: `Host::fast_path_egress_table()` not ready/invalid.
    pub tx_egress_not_ready: u64,
    /// Native-layer TX fallbacks: slow TX queue busy (`tx_pending != 0 || tx_held != 0`)
    /// or non-monotonic clock.
    pub tx_slow_queue_busy: u64,
    /// Native-layer TX fallbacks: backend `transmit_fast_path_copy_staged` returned
    /// `WouldBlock` / `Rejected` / `Unsupported` / `InvalidInput`.
    pub tx_ring_would_block: u64,
    /// Native-layer TX fallbacks: `FastPathRetxRing` wrapped onto the same connection's
    /// still-live slot (also tallied under `tx_fallbacks[RetxRingFull]`).
    pub tx_retx_ring_full: u64,
    /// Current active slot capacity of `FastPathRetxRing` (`0` if unallocated).
    pub retx_ring_slots: u32,
    /// High-water peak slot capacity reached by `FastPathRetxRing` on this `Network`.
    pub retx_ring_peak_slots: u32,
    /// Current live unacked flights held in `FastPathRetxRing`.
    pub retx_ring_live: u32,
    /// Fast-path logical writes / replies accepted (before TX coalescing).
    pub tx_fast_writes: u64,
    /// Wire packets actually emitted by the fast TX path.
    pub tx_fast_wire_packets: u64,
    /// Current live count of connections armed on `FAST_PATH_OK`.
    pub active_flows: u32,
    /// Current live count of connections parked in OOM-blocked `sync_pending`.
    pub sync_pending_flows: u32,
    /// Cumulative number of `FAST_PATH_OK` graduations across this `Network`.
    pub graduations: u64,
    /// Cumulative per-reason exits from `FAST_PATH_OK` (`graduations == active_flows + sum(exits)`),
    /// indexed by [`FastPathExitReason::index`].
    pub exits: [u64; FastPathExitReason::COUNT],
    /// Cumulative per-reason graduation / re-graduation rejections, indexed by
    /// [`FastPathGraduateRejectReason::index`].
    pub graduate_rejects: [u64; FastPathGraduateRejectReason::COUNT],
}

impl FastPathStats {
    #[inline]
    pub const fn rx_fallback_count(&self, reason: FastPathRxFallbackReason) -> u64 {
        self.rx_fallbacks[reason.index()]
    }

    #[inline]
    pub const fn tx_fallback_count(&self, reason: FastPathTxFallbackReason) -> u64 {
        self.tx_fallbacks[reason.index()]
    }

    #[inline]
    pub const fn exit_count(&self, reason: FastPathExitReason) -> u64 {
        self.exits[reason.index()]
    }

    #[inline]
    pub const fn graduate_reject_count(&self, reason: FastPathGraduateRejectReason) -> u64 {
        self.graduate_rejects[reason.index()]
    }

    #[inline]
    pub fn total_rx_core_fallbacks(&self) -> u64 {
        self.rx_fallbacks.iter().sum()
    }

    #[inline]
    pub fn total_tx_core_fallbacks(&self) -> u64 {
        self.tx_fallbacks.iter().sum()
    }

    #[inline]
    pub fn total_exits(&self) -> u64 {
        self.exits.iter().sum()
    }

    #[inline]
    pub fn total_graduate_rejects(&self) -> u64 {
        self.graduate_rejects.iter().sum()
    }
}

/// Per-connection fast-path diagnostic snapshot exported by
/// [`Network::connection_fast_path_state`] and [`Network::fast_path_connection_states`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathConnState {
    pub conn_id: Option<ConnId>,
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    pub fast_ok: bool,
    pub sync_pending: bool,
    pub handoff_pending: bool,
    pub has_flight: bool,
    pub pipe_mode: bool,
    pub egress_armed: bool,
    pub in_flight_segs: u16,
    pub flight_bytes: u32,
    pub pending_tx_bytes: usize,
    pub pending_rx_bytes: usize,
    pub graduations: u32,
    pub exits: u32,
    pub graduate_rejects: u32,
    pub last_exit_reason: Option<FastPathExitReason>,
    pub last_graduate_reject: Option<FastPathGraduateRejectReason>,
}

/// Transient borrowed fast-RX payload slice for one connection slot during an
/// active burst returned by `PacketIo::receive_rx_burst`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastRxSlot {
    pub(crate) payload_ptr: *const u8,
    pub(crate) generation: u64,
    pub(crate) slot_token: u32,
    pub(crate) payload_len: u16,
    pub(crate) frame_payload_off: u16,
}

impl Default for FastRxSlot {
    fn default() -> Self {
        Self {
            payload_ptr: ptr::null(),
            generation: 0,
            slot_token: 0,
            payload_len: 0,
            frame_payload_off: 0,
        }
    }
}

impl FastRxSlot {
    #[inline(always)]
    pub(crate) fn is_active(&self) -> bool {
        !self.payload_ptr.is_null()
    }

    #[inline(always)]
    pub(crate) fn clear(&mut self) {
        self.payload_ptr = ptr::null();
        self.payload_len = 0;
    }
}

/// Hot 32-byte mapping from endpoint `core_slot` to native connection metadata
/// (A1). Eliminates cold 224 B `Endpoint::Slot`, `core_slots`, and `Connection`
/// cache misses in `drive_fast_path`.
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FastCoreMeta {
    pub(crate) generation: u64,
    pub(crate) record_index: usize,
    pub(crate) record_gen: u64,
    pub(crate) conn_slot: u32,
    pub(crate) has_record: bool,
    pub(crate) active: bool,
}

impl FastCoreMeta {
    #[inline(always)]
    pub(crate) fn record(&self) -> Option<RecordKey> {
        self.has_record.then_some(RecordKey {
            index: self.record_index,
            generation: self.record_gen,
        })
    }
}

/// Hot 32-byte mapping from native `conn_slot` to endpoint `core_slot`,
/// deferred `read_cursor` / `tx_mark` updates, and active-burst index (A1 + A3).
/// Eliminates all cold `self.connections[id.slot]` reads/writes from
/// `try_read_fast_rx` and `try_write_fast_path`.
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastNativeMeta {
    pub(crate) generation: u64,
    pub(crate) read_cursor_delta: u64,
    pub(crate) tx_mark: u64,
    pub(crate) core_slot: u32,
    pub(crate) active: bool,
    pub(crate) fast_tx_dirty: bool,
    pub(crate) burst_idx: u8,
    /// Active slot in `FastPathState::pending_tx_{meta,bufs}` (`0..64`), or `u8::MAX`.
    pub(crate) pending_tx_idx: u8,
}

impl Default for FastNativeMeta {
    fn default() -> Self {
        Self {
            generation: 0,
            read_cursor_delta: 0,
            tx_mark: 0,
            core_slot: 0,
            active: false,
            fast_tx_dirty: false,
            burst_idx: u8::MAX,
            pending_tx_idx: u8::MAX,
        }
    }
}

/// 32-byte metadata entry for one active per-connection fast-TX coalescing slot.
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PendingTxMeta {
    pub(crate) generation: u64,
    pub(crate) last_now: Instant,
    pub(crate) conn_slot: u32,
    pub(crate) core_slot: u32,
    pub(crate) len: u16,
    pub(crate) max_len: u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<FastCoreMeta>() == 32);
    assert!(core::mem::size_of::<FastNativeMeta>() == 32);
    assert!(core::mem::size_of::<PendingTxMeta>() == 32);
};

/// Lazily allocated per-connection unsent TX FIFO for multi-segment (`> 1 MSS`),
/// cwnd/window-limited, paced, or Nagle/SWS-held writes on `FAST_PATH_OK`
/// connections so bulk/streaming flows stay on the fast path without oscillation.
pub(crate) struct FastPathUnsentQueue {
    pub(crate) conn_slot: u32,
    pub(crate) generation: u64,
    pub(crate) bytes: VecDeque<u8>,
    pub(crate) last_now: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnsentTxStatus {
    Empty,
    Runnable,
    Blocked,
    PacedUntil(Instant),
    FallbackToCold,
}

#[derive(Clone, Copy, Debug, Default)]
struct DrainFastTxResult {
    transmitted_segs: usize,
    submissions: usize,
    tx_blocked: bool,
    fallback_to_cold: bool,
    more_runnable: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ActiveFastRx {
    pub(crate) conn_slot: u32,
    pub(crate) core_slot: u32,
}

/// Per-connection metadata for one copybreak-held small fast-RX buffer
/// (strictly older than `pending_fast_rx[conn_slot]` and `fast_rx_slots[conn_slot]`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SmallRxEntry {
    pub(crate) pool_slot: u16,
    pub(crate) off: u16,
    pub(crate) end: u16,
    pub(crate) segs: u16,
    pub(crate) truesize: u32,
}

impl Default for SmallRxEntry {
    #[inline(always)]
    fn default() -> Self {
        Self {
            pool_slot: SMALL_RX_NONE,
            off: 0,
            end: 0,
            segs: 0,
            truesize: 0,
        }
    }
}

impl SmallRxEntry {
    #[inline(always)]
    pub(crate) fn is_active(&self) -> bool {
        self.pool_slot != SMALL_RX_NONE
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        usize::from(self.end - self.off)
    }
}

/// Fixed 64 KiB L2-resident LIFO pool (`256 × 256 B`) for small promoted
/// fast-RX payloads (`<= 256 B`), allocated inside `Box<FastPathState>`
/// (`0 B` when the RPC fast path is disabled).
pub(crate) struct SmallRxPool {
    bufs: Box<[[u8; SMALL_RX_BYTES]]>,
    free_stack: [u16; SMALL_RX_SLOTS],
    free_top: u16,
}

impl SmallRxPool {
    fn try_new() -> Result<Self> {
        let mut bufs = Vec::new();
        bufs.try_reserve_exact(SMALL_RX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        bufs.resize(SMALL_RX_SLOTS, [0u8; SMALL_RX_BYTES]);
        let mut free_stack = [0u16; SMALL_RX_SLOTS];
        for (i, slot) in free_stack.iter_mut().enumerate() {
            *slot = (SMALL_RX_SLOTS - 1 - i) as u16;
        }
        Ok(Self {
            bufs: bufs.into_boxed_slice(),
            free_stack,
            free_top: SMALL_RX_SLOTS as u16,
        })
    }

    #[inline(always)]
    pub(crate) fn pop(&mut self) -> Option<u16> {
        if self.free_top == 0 {
            return None;
        }
        self.free_top -= 1;
        Some(self.free_stack[usize::from(self.free_top)])
    }

    #[inline(always)]
    pub(crate) fn push(&mut self, slot: u16) {
        debug_assert!(usize::from(slot) < SMALL_RX_SLOTS);
        debug_assert!(usize::from(self.free_top) < SMALL_RX_SLOTS);
        self.free_stack[usize::from(self.free_top)] = slot;
        self.free_top += 1;
    }

    #[inline(always)]
    pub(crate) fn slice(&self, slot: u16, off: u16, end: u16) -> &[u8] {
        &self.bufs[usize::from(slot)][usize::from(off)..usize::from(end)]
    }

    #[inline(always)]
    pub(crate) fn buf_mut(&mut self, slot: u16) -> &mut [u8; SMALL_RX_BYTES] {
        &mut self.bufs[usize::from(slot)]
    }

    #[cfg(test)]
    pub(crate) fn free_count(&self) -> usize {
        usize::from(self.free_top)
    }
}

/// Per-network state for the Tier A atomic RPC burst bypass.
pub(crate) struct FastPathState {
    pub(crate) retx_ring: LazyFastPathRetxRing,
    /// High-water peak slot capacity reached by `retx_ring` (updated lazily).
    pub(crate) retx_ring_peak_slots: u32,
    /// Per-`core_slot` intrusive FIFO of live `FastPathRetxRing` slots (`1..=FAST_PATH_MAX_PIPE_FLIGHT`).
    pub(crate) conn_tx_fifo: Vec<ConnTxFifo>,
    /// O(1) delayed-ACK tracker for fast-RX requests awaiting a reply.
    pub(crate) delack_ring: LazyFastPathDelayedAckRing,
    /// Current live `FastPathDelayedAckRing` slot per endpoint `core_slot`, or `FAST_PATH_NONE_U16`.
    pub(crate) conn_delack_slot: Vec<u16>,
    /// Flat 32 B `core_slot -> native` hot side table (A1).
    pub(crate) core_to_native: Vec<FastCoreMeta>,
    /// Flat 32 B `native_slot -> core` hot side table (A1).
    pub(crate) native_to_core: Vec<FastNativeMeta>,
    /// Active hardware `rte_flow` MARK handle per endpoint `core_slot` (0 = none, A6).
    pub(crate) conn_flow_mark: Vec<u64>,
    /// Count of nonzero entries currently in `conn_flow_mark`.
    pub(crate) flow_marks_live: usize,
    /// Per-`core_slot` egress epoch for which `host.fast_path_prepare_egress`
    /// already published `neigh_id` to `endpoint` (0 = unprepared / invalidated).
    pub(crate) conn_egress_epoch: Vec<u32>,
    /// Per-`core_slot` graduation and Nagle flags (`FAST_PATH_CONN_HAS_UNSENT`,
    /// `FAST_PATH_CONN_FLOW_MARK_TRIED`, `FAST_PATH_CONN_NODELAY`, `FAST_PATH_CONN_NODELAY_PUSH`,
    /// `FAST_PATH_CONN_WRITE_WAITING`).
    pub(crate) conn_fast_path_flags: Vec<u8>,
    /// Number of connections currently marked `FAST_PATH_CONN_WRITE_WAITING` (0 on
    /// RPC/RX workloads so hot ACK paths skip `self.connections[conn_slot]` loads).
    pub(crate) write_waiting_live: u32,
    /// Maximum connection slot capacity (for lazy `conn_unsent_tx` table sizing).
    pub(crate) max_connections: usize,
    /// Lazily allocated per-`core_slot` unsent multi-segment/bulk TX FIFO (`Vec::new()`
    /// until the first connection queues unsent multi-seg/window/pacing-held bytes).
    pub(crate) conn_unsent_tx: Vec<Option<Box<FastPathUnsentQueue>>>,
    /// Compact deduplicated list of `core_slot`s with non-empty `conn_unsent_tx`.
    pub(crate) unsent_tx_conns: Vec<u32>,
    /// Total queued bytes across all `conn_unsent_tx` queues (for O(1) `BufferMemory` rule).
    pub(crate) unsent_tx_total_bytes: usize,
    /// Reusable lazily-allocated contiguous scratch buffer for GSO/TSO aggregates
    /// (zero bytes allocated on scalar / RPC workloads).
    pub(crate) gso_tx_scratch: Vec<u8>,
    /// Connections whose cold handoff (`fast_path_inject_flights` or
    /// `fast_path_inject_unread_rx_batch`) failed due to memory pressure and must be
    /// retried non-destructively before cold ingress/writes proceed.
    pub(crate) handoff: HandoffTracker,
    /// Monotonic nonzero epoch of `Host::fast_path_egress_table()`; bumped on invalidation.
    pub(crate) egress_epoch: u32,
    /// Latched `true` once any connection graduates onto `FAST_PATH_OK` or
    /// explicit `drive_fast_path`/`try_write_fast_path` engages.
    pub(crate) burst_active: bool,
    /// Whether the active burst already queued `Event::Readable` in `self.ready`
    /// (`true` in transparent `Network::drive`, `false` in explicit `drive_fast_path`).
    pub(crate) burst_signaled_readable: bool,
    /// Guard set `true` ONLY while iterating over live `slots[..received]` inside
    /// `drive_fast_path` / `drive_rx_burst_fast_path` so mid-burst spills into
    /// `pending_fast_rx` never call `io.release_rx_burst` before the loop ends.
    pub(crate) in_rx_burst_loop: bool,
    /// Transient borrowed fast-RX slice per native `conn_slot` during an active burst.
    pub(crate) fast_rx_slots: Vec<FastRxSlot>,
    /// Deduplicated unique fast-RX connections populated in the current RX burst.
    pub(crate) active_fast_rx: [ActiveFastRx; RX_BURST_MAX],
    /// Entries recorded in `active_fast_rx` for the current RX burst.
    pub(crate) active_fast_rx_count: usize,
    /// Unconsumed entries remaining in `fast_rx_slots` for the current RX burst.
    pub(crate) active_fast_rx_live: usize,
    /// Number of slots currently held in the backend's active RX burst.
    pub(crate) active_rx_burst_len: usize,
    /// Exact caller-tick timestamp of the currently active RX burst (for deferred A3 delack).
    pub(crate) burst_now_instant: Instant,
    /// Bitmask of `active_fast_rx` indices already replied to (or promoted/closed)
    /// during the current burst so `finish_fast_path_rx_burst` skips ACK handling (A3).
    pub(crate) burst_replied_mask: u64,
    /// Bitmask of `active_fast_rx` indices that require an immediate fast pure
    /// ACK (RFC 5681 §4.2) at `finish_fast_path_rx_burst` if unreplied.
    pub(crate) burst_immediate_ack_mask: u64,
    /// Copybreak-held small fast-RX entries (`<= 256 B`) per native `conn_slot`
    /// (always strictly older than `pending_fast_rx[conn_slot]` and `fast_rx_slots[conn_slot]`).
    pub(crate) small_rx: Vec<SmallRxEntry>,
    /// Fixed 64 KiB L2-resident LIFO backing pool for `small_rx`.
    pub(crate) small_rx_pool: SmallRxPool,
    /// Owned unread fast-RX overflow queues per native `conn_slot` (strictly
    /// older than `fast_rx_slots[conn_slot]` and drained ahead of cold `RxQueue`).
    pub(crate) pending_fast_rx: Vec<PendingFastRx>,
    /// Exact count of native `conn_slot`s with unread bytes in `small_rx` and/or
    /// `pending_fast_rx`.
    pub(crate) pending_fast_rx_count: usize,
    /// Replies staged via `transmit_fast_path_copy_staged` since the last flush.
    pub(crate) tx_staged_since_flush: usize,
    /// Auto-flush threshold in staged replies (`1..=32`, default 8).
    pub(crate) tx_flush_threshold: usize,
    /// Whether `Host::fast_path_egress_table()` validated clean at burst entry (A4).
    pub(crate) egress_valid: bool,
    /// Whether the backend accepts `FastPathTxFlags::ipv4_checksum_offload = true`.
    /// Starts `true` when TX TCP checksum offload is on; latches `false` on `Unsupported`.
    pub(crate) tx_ipv4_offload: bool,
    /// Multi-connection per-turn fast-TX coalescing pool (`192 × 1,460 B` boxed
    /// so idle-direct workloads like `closed-c128` never touch a single byte).
    /// Accumulates pipelined/autocorked writes (`hot.has_flight()`) across
    /// round-robin connection switches until full MSS, `drive`, `finish_fast_path_rx_burst`,
    /// or a per-conn slow boundary (pin-and-bypass when all 192 slots are occupied).
    pub(crate) pending_tx_mask: [u64; FAST_PATH_PENDING_TX_WORDS],
    pub(crate) pending_tx_live: u8,
    pub(crate) pending_tx_meta: Box<[PendingTxMeta]>,
    pub(crate) pending_tx_bufs: Box<[[u8; FAST_PATH_PENDING_TX_BUF_BYTES]]>,
    /// Cached per-`core_slot` send buffer capacity for lockless coalescing
    /// window pre-validation without touching cold `Connection` state.
    pub(crate) conn_send_cap: Vec<u32>,
    /// Rare cold OOM spill for committed coalesced TX bytes whose defensive
    /// cold write hit `WouldBlock` / `NoMemory`, drained atomically in
    /// `sync_conn_fast_state_to_cold_at` right after `conn_tx_fifo` injection.
    pub(crate) pending_tx_spill: Vec<(ConnId, u32, Box<[u8]>)>,
    /// Fast-path immediate pure ACKs deferred when `WorkBudget.transmit` was
    /// exhausted by `pending_tx` flushing; drained on the next `drive()`
    /// without evicting healthy connections to cold TCP.
    pub(crate) pending_imm_acks: VecDeque<u32>,
    /// Persistent lazily-allocated scratch buffers reused across
    /// `try_graduate_with_cold_flights` calls (zero per-call `malloc`/`memset`/`free`).
    pub(crate) extract_flights_scratch: Vec<FastPathExtractedFlight>,
    pub(crate) extract_payload_scratch: Vec<u8>,
    /// Minimum PTO threshold (microseconds) for the O(1) FIFO oldest-bit check.
    pub(crate) min_pto_us: u32,
    /// Cached backend fixed RX frame truesize (`0` = use payload length).
    pub(crate) rx_frame_truesize: u32,
    /// Earliest instant at which a deferred `FastPathRetxRing` PTO scan must re-run
    /// (prevents per-burst scanning while a healthy pipelined flow holds >40ms flights).
    pub(crate) pto_deferred_until: Instant,
    /// Cumulative cold-path eviction/promotion/flow-mark/fallback counters.
    pub(crate) stats: FastPathStats,
    /// Cached `[base, next)` windows for `burst_now_us` and `burst_ts_tick`.
    clock_cache: FastPathClockCache,
}

impl FastPathState {
    pub(crate) fn try_new(
        max_connections: usize,
        conn_cfg: &ntcp::ConnectionConfig,
        default_min_pto_us: u32,
        rx_frame_truesize: u32,
    ) -> Result<Self> {
        let tx_ipv4_offload = conn_cfg.tcp_checksum_offload;
        let retx_ring = LazyFastPathRetxRing::default_native();
        let delack_ring =
            LazyFastPathDelayedAckRing::new(FAST_PATH_DELACK_MAX_SLOTS).map_err(|_| Error::Capacity)?;
        let handoff = HandoffTracker::try_new(max_connections).map_err(|_| Error::Capacity)?;
        let mut conn_tx_fifo = Vec::new();
        conn_tx_fifo
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_tx_fifo.resize(max_connections, ConnTxFifo::default());

        let mut conn_delack_slot = Vec::new();
        conn_delack_slot
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_delack_slot.resize(max_connections, FAST_PATH_NONE_U16);

        let mut core_to_native = Vec::new();
        core_to_native
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        core_to_native.resize(max_connections, FastCoreMeta::default());

        let mut native_to_core = Vec::new();
        native_to_core
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        native_to_core.resize(max_connections, FastNativeMeta::default());

        let mut conn_flow_mark = Vec::new();
        conn_flow_mark
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_flow_mark.resize(max_connections, 0u64);

        let mut conn_egress_epoch = Vec::new();
        conn_egress_epoch
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_egress_epoch.resize(max_connections, 0u32);

        let mut conn_fast_path_flags = Vec::new();
        conn_fast_path_flags
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_fast_path_flags.resize(max_connections, 0u8);

        let mut fast_rx_slots = Vec::new();
        fast_rx_slots
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        fast_rx_slots.resize(max_connections, FastRxSlot::default());

        let mut small_rx = Vec::new();
        small_rx
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        small_rx.resize(max_connections, SmallRxEntry::default());
        let small_rx_pool = SmallRxPool::try_new()?;

        let mut pending_fast_rx = Vec::new();
        pending_fast_rx
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        pending_fast_rx.resize_with(max_connections, PendingFastRx::default);

        let default_send_cap = conn_cfg.send_capacity.min(u32::MAX as usize) as u32;
        let mut conn_send_cap = Vec::new();
        conn_send_cap
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_send_cap.resize(max_connections, default_send_cap);

        let mut pending_tx_meta = Vec::new();
        pending_tx_meta
            .try_reserve_exact(FAST_PATH_PENDING_TX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        pending_tx_meta.resize(FAST_PATH_PENDING_TX_SLOTS, PendingTxMeta::default());

        let mut pending_tx_bufs = Vec::new();
        pending_tx_bufs
            .try_reserve_exact(FAST_PATH_PENDING_TX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        pending_tx_bufs.resize(FAST_PATH_PENDING_TX_SLOTS, [0u8; FAST_PATH_PENDING_TX_BUF_BYTES]);

        Ok(Self {
            retx_ring,
            retx_ring_peak_slots: 0,
            conn_tx_fifo,
            delack_ring,
            conn_delack_slot,
            core_to_native,
            native_to_core,
            conn_flow_mark,
            flow_marks_live: 0,
            conn_egress_epoch,
            conn_fast_path_flags,
            write_waiting_live: 0,
            max_connections,
            conn_unsent_tx: Vec::new(),
            unsent_tx_conns: Vec::new(),
            unsent_tx_total_bytes: 0,
            gso_tx_scratch: Vec::new(),
            handoff,
            egress_epoch: 1,
            burst_active: false,
            burst_signaled_readable: false,
            in_rx_burst_loop: false,
            fast_rx_slots,
            active_fast_rx: [ActiveFastRx::default(); RX_BURST_MAX],
            active_fast_rx_count: 0,
            active_fast_rx_live: 0,
            active_rx_burst_len: 0,
            burst_now_instant: 0,
            burst_replied_mask: 0,
            burst_immediate_ack_mask: 0,
            small_rx,
            small_rx_pool,
            pending_fast_rx,
            pending_fast_rx_count: 0,
            tx_staged_since_flush: 0,
            tx_flush_threshold: FAST_PATH_TX_AUTO_FLUSH_THRESHOLD,
            egress_valid: false,
            tx_ipv4_offload,
            pending_tx_mask: [0u64; FAST_PATH_PENDING_TX_WORDS],
            pending_tx_live: 0,
            pending_tx_meta: pending_tx_meta.into_boxed_slice(),
            pending_tx_bufs: pending_tx_bufs.into_boxed_slice(),
            conn_send_cap,
            pending_tx_spill: Vec::new(),
            pending_imm_acks: VecDeque::new(),
            extract_flights_scratch: Vec::new(),
            extract_payload_scratch: Vec::new(),
            min_pto_us: default_min_pto_us,
            rx_frame_truesize,
            pto_deferred_until: 0,
            stats: FastPathStats::default(),
            clock_cache: FastPathClockCache::new(),
        })
    }

    #[inline(always)]
    pub(crate) fn bump_egress_epoch(&mut self) {
        self.egress_epoch = self.egress_epoch.wrapping_add(1);
        if self.egress_epoch == 0 {
            self.egress_epoch = 1;
        }
    }

    #[inline(always)]
    pub(crate) fn is_handoff_pending(&self, core_slot: u32) -> bool {
        self.handoff.is_pending(core_slot)
    }

    #[inline(always)]
    pub(crate) fn has_pending_tx_spill(&self, core_slot: u32) -> bool {
        !self.pending_tx_spill.is_empty()
            && self
                .pending_tx_spill
                .iter()
                .any(|(_, cs, _)| *cs == core_slot)
    }

    #[inline(always)]
    pub(crate) fn first_live_pending_tx_slot(&self) -> Option<usize> {
        if self.pending_tx_live == 0 {
            return None;
        }
        if self.pending_tx_mask[0] != 0 {
            return Some(self.pending_tx_mask[0].trailing_zeros() as usize);
        }
        if self.pending_tx_mask[1] != 0 {
            return Some(64 + self.pending_tx_mask[1].trailing_zeros() as usize);
        }
        if self.pending_tx_mask[2] != 0 {
            return Some(128 + self.pending_tx_mask[2].trailing_zeros() as usize);
        }
        None
    }

    #[inline(always)]
    pub(crate) fn alloc_free_pending_tx_slot(&self) -> Option<usize> {
        if usize::from(self.pending_tx_live) >= FAST_PATH_PENDING_TX_SLOTS {
            return None;
        }
        if self.pending_tx_mask[0] != u64::MAX {
            return Some((!self.pending_tx_mask[0]).trailing_zeros() as usize);
        }
        if self.pending_tx_mask[1] != u64::MAX {
            return Some(64 + (!self.pending_tx_mask[1]).trailing_zeros() as usize);
        }
        if self.pending_tx_mask[2] != u64::MAX {
            return Some(128 + (!self.pending_tx_mask[2]).trailing_zeros() as usize);
        }
        None
    }

    #[inline(always)]
    pub(crate) fn pending_tx_slot_for_core(&self, core_slot: u32) -> Option<usize> {
        if self.pending_tx_live == 0 {
            return None;
        }
        if let Some(cmeta) = self.core_to_native.get(core_slot as usize)
            && cmeta.active
        {
            let idx = self.native_to_core[cmeta.conn_slot as usize].pending_tx_idx;
            if idx != u8::MAX {
                return Some(usize::from(idx));
            }
            return None;
        }
        // Defensive fallback if `core_to_native[core_slot].active` was cleared first.
        for (word_idx, &word) in self.pending_tx_mask.iter().enumerate() {
            let mut mask = word;
            while mask != 0 {
                let slot_idx = (word_idx << 6) + mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.pending_tx_meta[slot_idx].core_slot == core_slot {
                    return Some(slot_idx);
                }
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) fn conn_has_pending_tx(&self, core_slot: u32) -> bool {
        self.pending_tx_slot_for_core(core_slot).is_some()
    }

    #[inline]
    pub(crate) fn clear_pending_tx_slot(&mut self, slot_idx: usize) {
        let word = slot_idx >> 6;
        let bit = 1u64 << (slot_idx & 63);
        let was_set = (self.pending_tx_mask[word] & bit) != 0;
        self.pending_tx_mask[word] &= !bit;
        if was_set {
            self.pending_tx_live = self.pending_tx_live.saturating_sub(1);
        }
        let meta = &mut self.pending_tx_meta[slot_idx];
        let conn_slot = meta.conn_slot as usize;
        meta.len = 0;
        if let Some(nmeta) = self.native_to_core.get_mut(conn_slot)
            && nmeta.pending_tx_idx == slot_idx as u8
        {
            nmeta.pending_tx_idx = u8::MAX;
        }
    }

    #[inline(always)]
    pub(crate) fn set_fast_write_waiting(&mut self, core_slot: u32) {
        let idx = core_slot as usize;
        if let Some(f) = self.conn_fast_path_flags.get_mut(idx)
            && (*f & FAST_PATH_CONN_WRITE_WAITING) == 0
        {
            *f |= FAST_PATH_CONN_WRITE_WAITING;
            self.write_waiting_live += 1;
        }
    }

    #[inline(always)]
    pub(crate) fn clear_fast_write_waiting(&mut self, core_slot: u32) {
        let idx = core_slot as usize;
        if let Some(f) = self.conn_fast_path_flags.get_mut(idx)
            && (*f & FAST_PATH_CONN_WRITE_WAITING) != 0
        {
            *f &= !FAST_PATH_CONN_WRITE_WAITING;
            self.write_waiting_live -= 1;
        }
    }

    #[cfg(debug_assertions)]
    pub(crate) fn count_write_grad_tracked(&self) -> u32 {
        self.conn_fast_path_flags
            .iter()
            .filter(|&&f| (f & FAST_PATH_CONN_WRITE_GRAD_TRACKED) != 0)
            .count() as u32
    }

    /// Total buffered fast-TX coalescing + unsent + spill bytes for one connection.
    #[inline]
    pub(crate) fn conn_pending_tx_bytes(
        &self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
    ) -> usize {
        let mut total = if self.pending_tx_live != 0
            && let Some(nmeta) = self.native_to_core.get(conn_slot)
            && nmeta.pending_tx_idx != u8::MAX
        {
            let pmeta = self.pending_tx_meta[usize::from(nmeta.pending_tx_idx)];
            if pmeta.conn_slot == conn_slot as u32 && pmeta.generation == generation {
                usize::from(pmeta.len)
            } else {
                0
            }
        } else {
            0
        };
        total = total.saturating_add(self.conn_unsent_tx_len(core_slot));
        if !self.pending_tx_spill.is_empty() {
            for (_, cs, bytes) in &self.pending_tx_spill {
                if *cs == core_slot {
                    total += bytes.len();
                }
            }
        }
        total
    }

    #[inline(always)]
    pub(crate) fn conn_has_unsent_tx(&self, core_slot: u32) -> bool {
        !self.unsent_tx_conns.is_empty()
            && self
                .conn_fast_path_flags
                .get(core_slot as usize)
                .is_some_and(|&f| (f & FAST_PATH_CONN_HAS_UNSENT) != 0)
    }

    #[inline(always)]
    pub(crate) fn conn_unsent_tx_len(&self, core_slot: u32) -> usize {
        if !self.conn_has_unsent_tx(core_slot) {
            return 0;
        }
        self.conn_unsent_tx
            .get(core_slot as usize)
            .and_then(|o| o.as_deref())
            .map_or(0, |q| q.bytes.len())
    }

    #[inline]
    pub(crate) fn push_unsent_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> bool {
        if data.is_empty() {
            return true;
        }
        let idx = core_slot as usize;
        if self.conn_unsent_tx.len() < self.max_connections {
            let need = self.max_connections - self.conn_unsent_tx.len();
            if self.conn_unsent_tx.try_reserve_exact(need).is_err() {
                return false;
            }
            self.conn_unsent_tx.resize_with(self.max_connections, || None);
        }
        let need_register = (self.conn_fast_path_flags[idx] & FAST_PATH_CONN_HAS_UNSENT) == 0;
        if need_register && self.unsent_tx_conns.try_reserve(1).is_err() {
            return false;
        }
        let entry = &mut self.conn_unsent_tx[idx];
        if entry.is_none() {
            let mut bytes = VecDeque::new();
            if bytes.try_reserve(data.len()).is_err() {
                return false;
            }
            *entry = Some(Box::new(FastPathUnsentQueue {
                conn_slot: id.slot as u32,
                generation: id.generation,
                bytes,
                last_now: now,
            }));
        }
        let q = entry.as_deref_mut().unwrap();
        if q.bytes.try_reserve(data.len()).is_err() {
            return false;
        }
        q.conn_slot = id.slot as u32;
        q.generation = id.generation;
        q.last_now = q.last_now.max(now);
        q.bytes.extend(data);
        self.unsent_tx_total_bytes = self.unsent_tx_total_bytes.saturating_add(data.len());
        if need_register {
            self.conn_fast_path_flags[idx] |= FAST_PATH_CONN_HAS_UNSENT;
            self.unsent_tx_conns.push(core_slot);
        }
        true
    }

    #[inline]
    pub(crate) fn mark_unsent_empty_if_needed(&mut self, core_slot: u32) {
        let idx = core_slot as usize;
        let is_empty = self
            .conn_unsent_tx
            .get(idx)
            .and_then(|o| o.as_deref())
            .is_none_or(|q| q.bytes.is_empty());
        if is_empty && (self.conn_fast_path_flags[idx] & FAST_PATH_CONN_HAS_UNSENT) != 0 {
            self.conn_fast_path_flags[idx] &= !FAST_PATH_CONN_HAS_UNSENT;
            if let Some(pos) = self.unsent_tx_conns.iter().position(|&cs| cs == core_slot) {
                self.unsent_tx_conns.swap_remove(pos);
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn take_unsent_tx(&mut self, core_slot: u32) -> Option<Box<FastPathUnsentQueue>> {
        if !self.conn_has_unsent_tx(core_slot) {
            return None;
        }
        let idx = core_slot as usize;
        self.conn_fast_path_flags[idx] &= !FAST_PATH_CONN_HAS_UNSENT;
        if let Some(pos) = self.unsent_tx_conns.iter().position(|&cs| cs == core_slot) {
            self.unsent_tx_conns.swap_remove(pos);
        }
        let taken = self.conn_unsent_tx.get_mut(idx).and_then(Option::take);
        if let Some(q) = taken.as_deref() {
            self.unsent_tx_total_bytes = self.unsent_tx_total_bytes.saturating_sub(q.bytes.len());
        }
        taken
    }

    #[inline]
    pub(crate) fn discard_unsent_tx_for_core(&mut self, core_slot: u32) {
        if !self.conn_has_unsent_tx(core_slot) {
            return;
        }
        let idx = core_slot as usize;
        self.conn_fast_path_flags[idx] &= !FAST_PATH_CONN_HAS_UNSENT;
        if let Some(pos) = self.unsent_tx_conns.iter().position(|&cs| cs == core_slot) {
            self.unsent_tx_conns.swap_remove(pos);
        }
        if let Some(Some(q)) = self.conn_unsent_tx.get_mut(idx) {
            self.unsent_tx_total_bytes = self.unsent_tx_total_bytes.saturating_sub(q.bytes.len());
            q.bytes.clear();
        }
    }

    #[inline]
    pub(crate) fn discard_pending_tx_for_core(&mut self, core_slot: u32) {
        if let Some(slot_idx) = self.pending_tx_slot_for_core(core_slot) {
            self.clear_pending_tx_slot(slot_idx);
        }
        self.discard_unsent_tx_for_core(core_slot);
        if !self.pending_tx_spill.is_empty() {
            self.pending_tx_spill.retain(|(_, cs, _)| *cs != core_slot);
        }
    }

    #[inline]
    pub(crate) fn clear_all_pending_tx(&mut self) {
        while let Some(slot_idx) = self.first_live_pending_tx_slot() {
            self.clear_pending_tx_slot(slot_idx);
        }
        self.pending_tx_mask = [0u64; FAST_PATH_PENDING_TX_WORDS];
        self.pending_tx_live = 0;
    }

    #[inline(always)]
    pub(crate) fn mark_handoff_pending(
        &mut self,
        core_slot: u32,
        promote_timeout: bool,
        is_delack: bool,
    ) {
        self.handoff
            .mark_pending(core_slot, promote_timeout, is_delack);
    }

    #[inline(always)]
    pub(crate) fn clear_handoff_pending(&mut self, core_slot: u32) -> (bool, bool) {
        self.handoff.clear(core_slot)
    }

    #[inline(always)]
    pub(crate) fn clear_delack_slot(&mut self, core_slot: u32) {
        if self.delack_ring.live_count() == 0 {
            return;
        }
        if let Some(entry) = self.conn_delack_slot.get_mut(core_slot as usize) {
            let dslot = *entry;
            if dslot != FAST_PATH_NONE_U16 {
                *entry = FAST_PATH_NONE_U16;
                if let Some(ring) = self.delack_ring.as_mut() {
                    ring.retire(dslot);
                }
            }
        }
    }

    #[inline(always)]
    pub(crate) fn mark_burst_conn_done(&mut self, conn_slot: usize) {
        if let Some(meta) = self.native_to_core.get_mut(conn_slot) {
            let bidx = meta.burst_idx;
            if bidx != u8::MAX {
                let bit = 1u64 << bidx;
                self.burst_replied_mask |= bit;
                self.burst_immediate_ack_mask &= !bit;
                meta.burst_idx = u8::MAX;
            }
        }
    }

    #[inline(always)]
    pub(crate) fn conn_has_pending_rx(&self, conn_slot: usize) -> bool {
        self.small_rx[conn_slot].is_active() || !self.pending_fast_rx[conn_slot].is_empty()
    }

    #[inline(always)]
    pub(crate) fn conn_pending_rx_bytes(&self, conn_slot: usize) -> usize {
        self.small_rx[conn_slot].len() + self.pending_fast_rx[conn_slot].bytes
    }

    #[inline(always)]
    pub(crate) fn conn_pending_rx_segs(&self, conn_slot: usize) -> usize {
        usize::from(self.small_rx[conn_slot].segs) + self.pending_fast_rx[conn_slot].frames.len()
    }

    #[inline(always)]
    pub(crate) fn conn_pending_rx_truesize(&self, conn_slot: usize) -> u32 {
        self.small_rx[conn_slot]
            .truesize
            .saturating_add(self.pending_fast_rx[conn_slot].truesize)
    }

    /// Clear both copybreak `small_rx[conn_slot]` and `pending_fast_rx[conn_slot]`,
    /// releasing any pool slot back to `small_rx_pool` and maintaining
    /// `pending_fast_rx_count`.
    #[inline]
    pub(crate) fn clear_conn_pending_rx(&mut self, conn_slot: usize) -> bool {
        let was_active = self.conn_has_pending_rx(conn_slot);
        let entry = &mut self.small_rx[conn_slot];
        if entry.is_active() {
            let pslot = entry.pool_slot;
            *entry = SmallRxEntry::default();
            self.small_rx_pool.push(pslot);
        }
        let _ = self.pending_fast_rx[conn_slot].clear();
        if was_active {
            self.pending_fast_rx_count -= 1;
        }
        was_active
    }

    /// Materialize `small_rx[conn_slot]` into a heap `RxFrame` at the FRONT of
    /// `pending_fast_rx[conn_slot]` (preserving strict FIFO order and leaving
    /// `pending_fast_rx_count` invariant). Returns `false` only on system OOM.
    #[cold]
    #[inline(never)]
    pub(crate) fn materialize_small_rx_front(&mut self, conn_slot: usize) -> bool {
        let entry = self.small_rx[conn_slot];
        if !entry.is_active() {
            return true;
        }
        let len = entry.len();
        if len == 0 {
            self.small_rx[conn_slot] = SmallRxEntry::default();
            self.small_rx_pool.push(entry.pool_slot);
            if self.pending_fast_rx[conn_slot].is_empty() {
                self.pending_fast_rx_count -= 1;
            }
            return true;
        }
        if self.pending_fast_rx[conn_slot].frames.try_reserve(1).is_err() {
            return false;
        }
        let mut vec = Vec::new();
        if vec.try_reserve_exact(len).is_err() {
            return false;
        }
        vec.extend_from_slice(self.small_rx_pool.slice(entry.pool_slot, entry.off, entry.end));
        let frame = RxFrame::from_vec(vec);
        let q = &mut self.pending_fast_rx[conn_slot];
        q.bytes += frame.len();
        q.truesize = q
            .truesize
            .saturating_add(frame.truesize().min(u32::MAX as usize) as u32);
        q.frames.push_front(frame);
        self.small_rx[conn_slot] = SmallRxEntry::default();
        self.small_rx_pool.push(entry.pool_slot);
        true
    }

    #[inline(always)]
    pub(crate) fn cached_now_us(&mut self, now: Instant, timebase: CallerTimebase) -> u32 {
        self.clock_cache.now_us(now, timebase)
    }

    #[inline(always)]
    pub(crate) fn cached_ts_tick(
        &mut self,
        now: Instant,
        timebase: CallerTimebase,
        granularity: ntcp::TimestampGranularity,
    ) -> u32 {
        self.clock_cache.ts_tick(now, timebase, granularity)
    }
}

/// Bit flags in `FastPathState::conn_fast_path_flags`.
const FAST_PATH_CONN_HAS_UNSENT: u8 = 1 << 0;
const FAST_PATH_CONN_FLOW_MARK_TRIED: u8 = 1 << 1;
const FAST_PATH_CONN_NODELAY: u8 = 1 << 2;
const FAST_PATH_CONN_NODELAY_PUSH: u8 = 1 << 3;
const FAST_PATH_CONN_WRITE_WAITING: u8 = 1 << 4;
/// Connection outgrew the 1,024-flight fast window (`EffectiveWindowTooLarge`).
/// Suppresses mid-stream bulk write re-graduation oscillation until `set_send_buffer`,
/// an idle interactive read, or connection close.
const FAST_PATH_CONN_HIGH_BDP: u8 = 1 << 5;
/// Connection is currently counted in `Network::fast_path_write_grad_candidates`.
const FAST_PATH_CONN_WRITE_GRAD_TRACKED: u8 = 1 << 6;
/// Already ran `fast_path_diagnose_graduate_reject` during the current cold episode
/// so streaming cold writes don't repeat `.text.unlikely` rejection diagnostics.
const FAST_PATH_CONN_REJECT_LOGGED: u8 = 1 << 7;

/// Clear A1 side tables, fast-RX slots, pending queues, TX FIFO bits, and A6
/// hardware flow mark when a released connection is reclaimed while `endpoint`
/// is borrowed (`driver.rs`).
#[inline]
pub(crate) fn clear_fast_path_reclaimed_slot<P: PacketIo>(
    fast_path: &mut Option<Box<FastPathState>>,
    write_grad_candidates: &mut u32,
    io: &mut P,
    conn_slot: usize,
    core: ntcp::ConnectionId,
) {
    let Some(fast_path) = fast_path.as_deref_mut() else {
        return;
    };
    let core_slot = core.index() as u32;
    let cidx = core_slot as usize;
    fast_path.mark_burst_conn_done(conn_slot);
    if fast_path.fast_rx_slots[conn_slot].is_active() {
        fast_path.fast_rx_slots[conn_slot].clear();
        fast_path.active_fast_rx_live -= 1;
        if !fast_path.in_rx_burst_loop && fast_path.active_fast_rx_live == 0 && fast_path.active_rx_burst_len != 0 {
            let burst_len = fast_path.active_rx_burst_len;
            fast_path.active_rx_burst_len = 0;
            io.release_rx_burst(burst_len);
        }
    }
    let _ = fast_path.clear_conn_pending_rx(conn_slot);
    fast_path.clear_delack_slot(core_slot);
    fast_path.discard_pending_tx_for_core(core_slot);
    if let Some(fifo) = fast_path.conn_tx_fifo.get_mut(cidx)
        && !fifo.is_empty()
        && let Some(ring) = fast_path.retx_ring.as_mut()
    {
        ring.commit_detach_conn_fifo(fifo);
    }
    let generation = fast_path.native_to_core[conn_slot].generation;
    fast_path.native_to_core[conn_slot].active = false;
    let cmeta = &mut fast_path.core_to_native[cidx];
    if cmeta.conn_slot == conn_slot as u32 && cmeta.generation == generation {
        cmeta.active = false;
    }
    if let Some(entry) = fast_path.conn_egress_epoch.get_mut(cidx) {
        *entry = 0;
    }
    let _ = fast_path.clear_handoff_pending(core_slot);
    fast_path.clear_fast_write_waiting(core_slot);
    if let Some(entry) = fast_path.conn_fast_path_flags.get_mut(cidx) {
        if (*entry & FAST_PATH_CONN_WRITE_GRAD_TRACKED) != 0 {
            *write_grad_candidates -= 1;
        }
        *entry = 0;
    }
    if fast_path.flow_marks_live != 0
        && let Some(entry) = fast_path.conn_flow_mark.get_mut(cidx)
    {
        let handle = std::mem::take(entry);
        if handle != 0 {
            fast_path.flow_marks_live -= 1;
            io.remove_fast_path_flow_mark(handle);
        }
    }
}

/// Split-borrow read-only fast-path send-writability override for
/// `Connection::has_event` (`Event::Writable` / `check_ready`) so callers only
/// touch fast-path state when `c.write_waiting.is_some()`.
#[cold]
#[inline(never)]
pub(crate) fn fast_path_writable_override_parts(
    fast_path: &FastPathState,
    endpoint: &ntcp::Endpoint,
    slot: usize,
    generation: u64,
    core: ntcp::ConnectionId,
) -> Option<bool> {
    let core_slot = core.index() as u32;
    let hot = endpoint.fast_path_slot_hot(core_slot)?;
    if !hot.fast_ok() {
        return None;
    }
    let space = fast_path.conn_send_cap[core_slot as usize] as usize;
    let usage = (hot.flight_bytes() as usize)
        .saturating_add(fast_path.conn_pending_tx_bytes(slot, generation, core_slot));
    Some(if usage == 0 {
        space != 0
    } else {
        usage < space && space - usage >= usage / 2
    })
}

impl<P: PacketIo> Network<P> {
    /// Whether the fast path is supported on this network (backed by a
    /// burst-capable IPv4 Ethernet backend without RX timestamping).
    #[inline(always)]
    pub fn fast_path_supported(&self) -> bool {
        self.fast_path.is_some()
    }

    /// Whether the fast path is actively engaged on this network.
    #[inline(always)]
    pub fn fast_path_active(&self) -> bool {
        self.fast_path_active_flag
    }

    /// Current live count of connections armed on `FAST_PATH_OK`.
    #[inline(always)]
    pub fn fast_path_active_flows(&self) -> usize {
        self.endpoint.fast_path_active_count()
    }

    /// Cumulative cold-path eviction, promotion, flow-mark, ring-capacity,
    /// exit, graduation-rejection, and coalescing counters for the fast path.
    #[inline]
    pub fn fast_path_stats(&self) -> FastPathStats {
        let mut stats = self.fast_path.as_ref().map_or_else(FastPathStats::default, |fp| {
            let mut s = fp.stats;
            let active_cap = fp.retx_ring.as_ref().map_or(0, |r| r.active_cap() as u32);
            s.retx_ring_slots = active_cap;
            s.retx_ring_peak_slots = fp.retx_ring_peak_slots.max(active_cap);
            s.retx_ring_live = u32::from(fp.retx_ring.live_count());
            s
        });
        stats.active_flows = self.endpoint.fast_path_active_count().min(u32::MAX as usize) as u32;
        stats.sync_pending_flows = self
            .endpoint
            .fast_path_sync_pending_count()
            .min(u32::MAX as usize) as u32;
        stats.graduations = self.endpoint.fast_path_graduations();
        stats.exits = self.endpoint.fast_path_exits();
        stats.graduate_rejects = self.endpoint.fast_path_graduate_rejects();
        stats
    }

    /// Export per-connection fast-path diagnostic state for one open connection.
    pub fn connection_fast_path_state(&self, id: ConnId) -> Result<FastPathConnState> {
        if id.instance != self.instance {
            return Err(Error::InvalidHandle);
        }
        let Some(entry) = self.connections.get(id.slot) else {
            return Err(Error::InvalidHandle);
        };
        if entry.generation != id.generation {
            return Err(Error::InvalidHandle);
        }
        let Some(c) = entry.value.as_ref() else {
            return Err(Error::InvalidHandle);
        };
        if c.released {
            return Err(Error::InvalidHandle);
        }
        let core_slot = c.core.index() as u32;
        let core_state = self
            .endpoint
            .fast_path_conn_state(c.core)
            .unwrap_or_default();
        let (handoff_pending, pending_tx_bytes, pending_rx_bytes) =
            if let Some(fp) = self.fast_path.as_ref() {
                (
                    fp.is_handoff_pending(core_slot),
                    fp.conn_pending_tx_bytes(id.slot, id.generation, core_slot),
                    self.fast_path_unread_rx_bytes(id.slot),
                )
            } else {
                (false, 0, 0)
            };
        Ok(FastPathConnState {
            conn_id: Some(id),
            local: Some(c.local),
            peer: Some(c.peer),
            fast_ok: core_state.fast_ok,
            sync_pending: core_state.sync_pending,
            handoff_pending,
            has_flight: core_state.has_flight,
            pipe_mode: core_state.pipe_mode,
            egress_armed: core_state.egress_armed,
            in_flight_segs: core_state.in_flight_segs,
            flight_bytes: core_state.flight_bytes,
            pending_tx_bytes,
            pending_rx_bytes,
            graduations: core_state.graduations,
            exits: core_state.exits,
            graduate_rejects: core_state.graduate_rejects,
            last_exit_reason: core_state.last_exit_reason,
            last_graduate_reject: core_state.last_graduate_reject,
        })
    }

    /// Export per-connection fast-path diagnostic snapshots for all currently open connections.
    pub fn fast_path_connection_states(&self) -> Vec<FastPathConnState> {
        let mut out = Vec::new();
        for (slot, entry) in self.connections.iter().enumerate() {
            let Some(c) = entry.value.as_ref() else {
                continue;
            };
            if c.released {
                continue;
            }
            let id = ConnId {
                instance: self.instance,
                slot,
                generation: entry.generation,
            };
            if let Ok(state) = self.connection_fast_path_state(id) {
                out.push(state);
            }
        }
        out
    }

    #[inline(always)]
    fn set_fast_path_active(&mut self, active: bool) {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.burst_active = active;
        }
        self.fast_path_active_flag = active;
        if active {
            self.fast_path_drive_active = true;
        }
    }

    /// Set the staged TX reply count that triggers an automatic flush
    /// (`1..=64`, default [`FAST_PATH_TX_AUTO_FLUSH_THRESHOLD`]).
    pub fn set_fast_path_tx_flush_threshold(&mut self, threshold: usize) {
        if let Some(fast_path) = &mut self.fast_path {
            fast_path.tx_flush_threshold = threshold.clamp(1, RX_BURST_MAX);
        }
    }

    /// Internal: whether `Network::build` should allocate `FastPathState`.
    pub(crate) fn should_enable_fast_path(config: &crate::NetworkConfig, io: &P) -> bool {
        io.fast_path_burst_supported()
            && config.rx_timestamp_ranges == 0
            && config.local_address.is_ipv4()
            && matches!(config.link, Link::Ethernet { .. })
            && io.layer() == PacketLayer::Ethernet
    }

    /// Internal: whether burst fast mode has been entered on this network.
    #[inline(always)]
    pub(crate) fn fast_path_burst_active(&self) -> bool {
        self.fast_path_active_flag
    }

    /// Internal: whether any connection slot has active or promoted fast-RX bytes.
    #[inline(always)]
    pub(crate) fn has_any_fast_path_rx(&self) -> bool {
        self.fast_path_active_flag
            && self
                .fast_path
                .as_ref()
                .is_some_and(|r| r.active_fast_rx_live != 0 || r.pending_fast_rx_count != 0)
    }

    /// Internal: whether native `conn_slot` currently has unread fast-RX bytes
    /// (either active in the burst or queued in `pending_fast_rx`).
    #[inline]
    pub(crate) fn has_fast_path_rx_slot(&self, conn_slot: usize) -> bool {
        if !self.fast_path_active_flag {
            return false;
        }
        let Some(fast_path) = self.fast_path.as_ref() else {
            return false;
        };
        if fast_path.active_fast_rx_live == 0 && fast_path.pending_fast_rx_count == 0 {
            return false;
        }
        fast_path.conn_has_pending_rx(conn_slot)
            || (fast_path.fast_rx_slots[conn_slot].is_active()
                && fast_path.fast_rx_slots[conn_slot].generation == self.connections[conn_slot].generation)
    }

    /// Internal: whether standard `Network::drive` should dispatch RX bursts
    /// through the unified fast-RX + SW-GRO loop (live `FAST_PATH_OK` flows or
    /// pending OOM-blocked `sync_pending` handoffs).
    #[inline(always)]
    pub(crate) fn has_active_fast_path_flows(&self) -> bool {
        self.fast_path_active_flag
            && (self.endpoint.fast_path_active_count() != 0
                || self.endpoint.fast_path_sync_pending_count() != 0)
    }

    /// Internal: whether `write_turn` / `push` need fast-path dispatch or cold-to-fast
    /// write-graduation hooks. Drops to `false` once all high-BDP bulk TX flows have
    /// demoted to cold TCP so bulk TX executes pure `push_turn::<false, _>`.
    #[inline(always)]
    pub(crate) fn has_fast_path_write_work(&self) -> bool {
        self.fast_path.is_some()
            && (self.has_active_fast_path_flows() || self.fast_path_write_grad_candidates != 0)
    }

    /// Internal: whether `drive()` currently dispatches through `drive_fast_enabled`.
    #[inline(always)]
    pub(crate) fn has_fast_path_drive_work(&self) -> bool {
        self.fast_path_drive_active
    }

    /// Cold quiesce check run at the end of `drive_fast_enabled` when zero fast
    /// flows remain active: clears `self.fast_path_drive_active` once all residual
    /// fast-path queues/rings/handoffs have drained so subsequent cold `drive()`
    /// calls dispatch straight to `drive_ethernet_ordinary` in one byte check.
    #[cold]
    #[inline(never)]
    pub(crate) fn maybe_quiesce_fast_path_drive(&mut self) {
        if self.endpoint.fast_path_active_count() != 0
            || self.endpoint.fast_path_sync_pending_count() != 0
        {
            return;
        }
        let residual = self.fast_path.as_deref().is_some_and(|fp| {
            fp.active_rx_burst_len != 0
                || fp.active_fast_rx_live != 0
                || fp.pending_fast_rx_count != 0
                || fp.pending_tx_live != 0
                || fp.tx_staged_since_flush != 0
                || fp.retx_ring.live_count() != 0
                || fp.delack_ring.live_count() != 0
                || !fp.unsent_tx_conns.is_empty()
                || !fp.pending_imm_acks.is_empty()
                || !fp.handoff.is_empty()
        });
        if !residual {
            self.fast_path_drive_active = false;
        }
    }

    #[inline]
    pub(crate) fn clear_conn_reject_logged(&mut self, core_slot: usize) {
        if let Some(fp) = self.fast_path.as_deref_mut()
            && let Some(flags) = fp.conn_fast_path_flags.get_mut(core_slot)
        {
            *flags &= !FAST_PATH_CONN_REJECT_LOGGED;
        }
    }

    #[inline]
    pub(crate) fn set_conn_write_grad_candidate(&mut self, core_slot: usize, eligible: bool) {
        let Some(fp) = self.fast_path.as_deref_mut() else {
            return;
        };
        if let Some(flags) = fp.conn_fast_path_flags.get_mut(core_slot) {
            let was = (*flags & FAST_PATH_CONN_WRITE_GRAD_TRACKED) != 0;
            if eligible && !was {
                *flags |= FAST_PATH_CONN_WRITE_GRAD_TRACKED;
                self.fast_path_write_grad_candidates += 1;
            } else if !eligible && was {
                *flags &= !FAST_PATH_CONN_WRITE_GRAD_TRACKED;
                self.fast_path_write_grad_candidates -= 1;
            }
        }
    }

    #[inline]
    pub(crate) fn mark_conn_high_bdp(&mut self, core_slot: usize) {
        if let Some(fp) = self.fast_path.as_deref_mut()
            && let Some(flags) = fp.conn_fast_path_flags.get_mut(core_slot)
        {
            *flags |= FAST_PATH_CONN_HIGH_BDP;
        }
        self.set_conn_write_grad_candidate(core_slot, false);
    }

    #[inline]
    pub(crate) fn clear_conn_high_bdp(&mut self, core_slot: usize, track_candidate: bool) {
        if let Some(fp) = self.fast_path.as_deref_mut()
            && let Some(flags) = fp.conn_fast_path_flags.get_mut(core_slot)
        {
            *flags &= !FAST_PATH_CONN_HIGH_BDP;
        }
        if track_candidate {
            self.set_conn_write_grad_candidate(core_slot, true);
        }
    }

    /// Internal: release the backend's active RX burst mbufs immediately once
    /// the last borrowed `FastRxSlot` is consumed, promoted, or closed, while
    /// keeping `active_fast_rx[..count]` / `burst_replied_mask` alive for
    /// piggybacked reply ACK tracking until burst finish.
    #[inline(always)]
    pub(crate) fn maybe_release_empty_fast_path_rx_burst(&mut self) {
        let release_len = match self.fast_path.as_deref_mut() {
            Some(fast_path)
                if !fast_path.in_rx_burst_loop
                    && fast_path.active_fast_rx_live == 0
                    && fast_path.active_rx_burst_len != 0 =>
            {
                let n = fast_path.active_rx_burst_len;
                fast_path.active_rx_burst_len = 0;
                n
            }
            _ => 0,
        };
        if release_len != 0 {
            self.io.release_rx_burst(release_len);
        }
    }

    /// Internal: whether native `conn_slot` has unread fast-RX bytes whose
    /// `Event::Readable` contract must be tracked by `self.ready` (`check_ready`).
    #[inline]
    pub(crate) fn has_pending_fast_rx_slot(&self, conn_slot: usize) -> bool {
        let Some(r) = self.fast_path.as_ref() else {
            return false;
        };
        if r.active_fast_rx_live == 0 && r.pending_fast_rx_count == 0 {
            return false;
        }
        if r.burst_signaled_readable {
            return r.conn_has_pending_rx(conn_slot)
                || (r.fast_rx_slots[conn_slot].is_active()
                    && r.fast_rx_slots[conn_slot].generation
                        == self.connections[conn_slot].generation);
        }
        r.pending_fast_rx_count != 0
            && r.conn_has_pending_rx(conn_slot)
            && !(r.active_fast_rx_count != 0
                && r.native_to_core[conn_slot].burst_idx != u8::MAX)
    }

    /// Internal: total unread fast-RX byte count for `conn_slot` (active burst
    /// slot + overflow queue) for `Network::transport_info`.
    #[inline]
    pub(crate) fn fast_path_unread_rx_bytes(&self, conn_slot: usize) -> usize {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return 0;
        };
        let mut total = if fast_path.pending_fast_rx_count != 0 {
            fast_path.conn_pending_rx_bytes(conn_slot)
        } else {
            0
        };
        if fast_path.active_fast_rx_live != 0 {
            let slot = fast_path.fast_rx_slots[conn_slot];
            if slot.is_active() && slot.generation == self.connections[conn_slot].generation {
                total += usize::from(slot.payload_len);
            }
        }
        total
    }

    /// Internal: exact `(unread_rx_truesize, unread_rx_segs)` for `conn_slot`
    /// passed to `Endpoint::fast_path_tx_reply_pipelined` / `fast_path_tx_pure_ack_pipelined`.
    /// Returns `(0, 0)` inline without calling `.text.unlikely` whenever this
    /// connection's own `fast_rx_slots[conn_slot]` has already been read (common
    /// on multi-connection bursts like `closed-c128`, where other connections in
    /// the same burst still keep `active_fast_rx_live != 0`).
    #[inline(always)]
    fn fast_path_unread_rx_accounting(&self, conn_slot: usize, generation: u64) -> (u32, u16) {
        let fast_path = self.fast_path.as_ref().unwrap();
        if fast_path.pending_fast_rx_count == 0
            && (fast_path.active_fast_rx_live == 0 || !fast_path.fast_rx_slots[conn_slot].is_active())
        {
            return (0, 0);
        }
        self.fast_path_unread_rx_accounting_slow(conn_slot, generation)
    }

    #[cold]
    #[inline(never)]
    fn fast_path_unread_rx_accounting_slow(&self, conn_slot: usize, generation: u64) -> (u32, u16) {
        let fast_path = self.fast_path.as_ref().unwrap();
        let mut truesize = 0u32;
        let mut segs = 0u16;
        if fast_path.pending_fast_rx_count != 0 && fast_path.conn_has_pending_rx(conn_slot) {
            truesize = fast_path.conn_pending_rx_truesize(conn_slot);
            segs = fast_path.conn_pending_rx_segs(conn_slot).min(usize::from(u16::MAX)) as u16;
        }
        if fast_path.active_fast_rx_live != 0 {
            let slot = fast_path.fast_rx_slots[conn_slot];
            if slot.is_active() && slot.generation == generation {
                let slot_truesize = if fast_path.rx_frame_truesize != 0 {
                    fast_path.rx_frame_truesize
                } else {
                    u32::from(slot.payload_len)
                };
                truesize = truesize.saturating_add(slot_truesize);
                segs = segs.saturating_add(1);
            }
        }
        (truesize, segs)
    }

    /// Internal: whether an RX burst from `receive_rx_burst` still has borrowed
    /// mbufs or unsettled delayed/immediate ACK tracking.
    #[inline(always)]
    pub(crate) fn has_active_fast_path_rx_burst(&self) -> bool {
        self.fast_path_active_flag
            && self
                .fast_path
                .as_ref()
                .is_some_and(|r| r.active_rx_burst_len != 0 || r.active_fast_rx_count != 0)
    }

    /// Internal: whether any zero-copy borrowed fast-RX slots are currently
    /// unread and waiting for the application (`#275` P0 Perf #1).
    #[inline(always)]
    pub(crate) fn has_active_fast_rx_live(&self) -> bool {
        self.fast_path_active_flag && self.fast_path.as_ref().is_some_and(|r| r.active_fast_rx_live != 0)
    }

    /// Internal: whether any fast TX replies are staged, buffered for coalescing,
    /// queued and immediately sendable in `conn_unsent_tx`, or waiting on a
    /// deferred async immediate ACK (`#328` §1.2).
    #[inline(always)]
    pub(crate) fn has_staged_fast_path_tx(&self) -> bool {
        self.fast_path_active_flag
            && self.fast_path.as_ref().is_some_and(|r| {
                r.tx_staged_since_flush != 0
                    || r.pending_tx_live != 0
                    || !r.pending_imm_acks.is_empty()
                    || (r.burst_immediate_ack_mask & !r.burst_replied_mask) != 0
                    || (!r.unsent_tx_conns.is_empty() && self.has_runnable_fast_path_unsent_tx(r))
            })
    }

    #[inline(never)]
    fn has_runnable_fast_path_unsent_tx(&self, fast_path: &FastPathState) -> bool {
        for &core_slot in &fast_path.unsent_tx_conns {
            match self.fast_path_unsent_conn_status(fast_path, core_slot, self.now) {
                UnsentTxStatus::Runnable | UnsentTxStatus::FallbackToCold => return true,
                UnsentTxStatus::Empty
                | UnsentTxStatus::Blocked
                | UnsentTxStatus::PacedUntil(_) => {}
            }
        }
        false
    }

    /// Read-only fast-path send-writability override for `Connection::has_event`
    /// (`Event::Writable` / `check_ready`) so a `FAST_PATH_OK` connection with
    /// `write_waiting.is_some()` evaluates writability against fast flight +
    /// pending/unsent bytes without leaving the fast path.
    #[inline(always)]
    pub(crate) fn fast_path_writable_override(
        &self,
        slot: usize,
        core: ntcp::ConnectionId,
    ) -> Option<bool> {
        if !self.fast_path_active_flag {
            return None;
        }
        self.fast_path_writable_override_active(slot, core)
    }

    #[cold]
    #[inline(never)]
    fn fast_path_writable_override_active(
        &self,
        slot: usize,
        core: ntcp::ConnectionId,
    ) -> Option<bool> {
        let fast_path = self.fast_path.as_deref()?;
        let generation = self.connections.get(slot)?.generation;
        fast_path_writable_override_parts(fast_path, &self.endpoint, slot, generation, core)
    }

    /// Internal: total buffered fast-TX coalescing + unsent + spill bytes for `id`
    /// (`Network::transport_info`, `Network::send_progress`, `Network::readiness`).
    #[inline]
    pub(crate) fn fast_path_pending_tx_bytes(&self, id: ConnId, core_slot: u32) -> usize {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return 0;
        };
        fast_path.conn_pending_tx_bytes(id.slot, id.generation, core_slot)
    }

    /// Internal: update cached `conn_send_cap` for `core` after `set_send_buffer`.
    #[inline]
    pub(crate) fn update_fast_path_send_cap(&mut self, core: ntcp::ConnectionId, bytes: usize) {
        if self.fast_path.is_none() {
            return;
        }
        let effective = self
            .endpoint
            .fast_path_send_space(core)
            .unwrap_or_else(|| bytes.min(u32::MAX as usize) as u32);
        if let Some(fast_path) = self.fast_path.as_deref_mut()
            && let Some(cap) = fast_path.conn_send_cap.get_mut(core.index())
        {
            *cap = effective;
        }
    }

    #[inline]
    fn refresh_fast_path_send_cap(&mut self, core: ntcp::ConnectionId) {
        if self.fast_path.is_none() {
            return;
        }
        let send_cap = self
            .endpoint
            .fast_path_send_space(core)
            .or_else(|| {
                self.endpoint
                    .buffer_capacities(core)
                    .ok()
                    .map(|(s, _)| s.min(u32::MAX as usize) as u32)
            });
        if let Some(send_cap) = send_cap
            && let Some(cap) = self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .conn_send_cap
                .get_mut(core.index())
        {
            *cap = send_cap;
        }
    }

    /// Internal: register a newly installed connection in the flat 32 B A1 side
    /// tables (`install`). Removes any stale hardware flow mark on `core_slot`.
    #[inline]
    pub(crate) fn register_fast_path_conn_meta(
        &mut self,
        conn_slot: usize,
        core: ntcp::ConnectionId,
        generation: u64,
    ) {
        if self.fast_path.is_none() {
            return;
        }
        let core_slot = core.index() as u32;
        self.remove_fast_path_flow_mark_for_slot(core_slot);
        let send_cap = self
            .endpoint
            .fast_path_send_space(core)
            .or_else(|| {
                self.endpoint
                    .buffer_capacities(core)
                    .ok()
                    .map(|(s, _)| s.min(u32::MAX as usize) as u32)
            })
            .unwrap_or(self.config.tcp.connection.send_capacity.min(u32::MAX as usize) as u32);
        self.set_conn_write_grad_candidate(core_slot as usize, false);
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.discard_unsent_tx_for_core(core_slot);
        fast_path.native_to_core[conn_slot] = FastNativeMeta {
            generation,
            read_cursor_delta: 0,
            tx_mark: 0,
            core_slot,
            active: true,
            fast_tx_dirty: false,
            burst_idx: u8::MAX,
            pending_tx_idx: u8::MAX,
        };
        fast_path.core_to_native[core_slot as usize] = FastCoreMeta {
            generation,
            record_index: 0,
            record_gen: 0,
            conn_slot: conn_slot as u32,
            has_record: false,
            active: true,
        };
        fast_path.conn_egress_epoch[core_slot as usize] = 0;
        let init_flags = if !self.config.tcp.connection.nagle {
            FAST_PATH_CONN_NODELAY
        } else {
            0
        };
        fast_path.conn_fast_path_flags[core_slot as usize] = init_flags;
        if let Some(cap) = fast_path.conn_send_cap.get_mut(core_slot as usize) {
            *cap = send_cap;
        }
        self.set_conn_write_grad_candidate(core_slot as usize, true);
    }

    /// Internal: update cached Nagle / `nodelay_push` flags after `set_nodelay`.
    #[inline]
    pub(crate) fn set_fast_path_conn_nodelay(&mut self, core: ntcp::ConnectionId, enabled: bool) {
        if let Some(fast_path) = self.fast_path.as_deref_mut()
            && let Some(flags) = fast_path.conn_fast_path_flags.get_mut(core.index())
        {
            if enabled {
                *flags |= FAST_PATH_CONN_NODELAY | FAST_PATH_CONN_NODELAY_PUSH;
            } else {
                *flags &= !(FAST_PATH_CONN_NODELAY | FAST_PATH_CONN_NODELAY_PUSH);
            }
        }
    }

    /// Internal: mirror `bind_record` into `core_to_native` (A1).
    #[inline]
    pub(crate) fn bind_fast_path_conn_record(
        &mut self,
        conn_slot: usize,
        generation: u64,
        key: RecordKey,
    ) {
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return;
        };
        let meta = fast_path.native_to_core[conn_slot];
        if meta.active && meta.generation == generation {
            let core_meta = &mut fast_path.core_to_native[meta.core_slot as usize];
            if core_meta.active
                && core_meta.conn_slot == conn_slot as u32
                && core_meta.generation == generation
            {
                core_meta.record_index = key.index;
                core_meta.record_gen = key.generation;
                core_meta.has_record = true;
            }
        }
    }

    /// Internal: flush deferred fast-RX `read_cursor_delta` into cold `Connection`
    /// before slow `read_into` inspects `c.read_cursor` (A1).
    #[inline(always)]
    pub(crate) fn flush_fast_read_cursor(&mut self, conn_slot: usize) {
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return;
        };
        let delta = std::mem::take(&mut fast_path.native_to_core[conn_slot].read_cursor_delta);
        if delta != 0
            && let Some(c) = self.connections[conn_slot].value.as_mut()
        {
            c.read_cursor += delta;
        }
    }

    /// Outlined cold-path wrapper for `flush_fast_read_cursor` so `Network::read_into`
    /// stays minimal in I-cache when fast-OFF.
    #[cold]
    #[inline(never)]
    pub(crate) fn flush_fast_read_cursor_cold(&mut self, conn_slot: usize) {
        self.flush_fast_read_cursor(conn_slot);
    }

    /// Internal: flush deferred fast-RX `read_cursor_delta` and fast-TX `tx_mark`
    /// into cold `Connection` on cold-path transition (A1).
    #[inline]
    fn flush_fast_conn_meta(&mut self, conn_slot: usize) {
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return;
        };
        let meta = &mut fast_path.native_to_core[conn_slot];
        let delta = std::mem::take(&mut meta.read_cursor_delta);
        let dirty_tx = meta.fast_tx_dirty;
        let tx_mark = meta.tx_mark;
        meta.fast_tx_dirty = false;
        if (delta != 0 || dirty_tx)
            && let Some(c) = self.connections[conn_slot].value.as_mut()
        {
            c.read_cursor += delta;
            if dirty_tx {
                c.tx_mark = tx_mark;
                c.nodelay_push = false;
            }
        }
    }

    #[inline]
    pub(crate) fn remove_fast_path_flow_mark_for_slot(&mut self, core_slot: u32) {
        let handle = match self.fast_path.as_deref_mut() {
            Some(fast_path) if fast_path.flow_marks_live != 0 => {
                match fast_path.conn_flow_mark.get_mut(core_slot as usize) {
                    Some(entry) => {
                        let h = std::mem::take(entry);
                        if h != 0 {
                            fast_path.flow_marks_live -= 1;
                        }
                        h
                    }
                    None => 0,
                }
            }
            _ => 0,
        };
        if handle != 0 {
            self.io.remove_fast_path_flow_mark(handle);
        }
    }

    #[cold]
    #[inline(never)]
    fn maybe_install_fast_path_flow_mark(&mut self, core: ntcp::ConnectionId, core_slot: u32) {
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return;
        };
        let idx = core_slot as usize;
        if idx >= fast_path.conn_flow_mark.len()
            || fast_path.conn_flow_mark[idx] != 0
            || (fast_path.conn_fast_path_flags[idx] & FAST_PATH_CONN_FLOW_MARK_TRIED) != 0
            || !fast_path.core_to_native[idx].active
        {
            return;
        }
        fast_path.conn_fast_path_flags[idx] |= FAST_PATH_CONN_FLOW_MARK_TRIED;
        let Ok(tuple) = self.endpoint.tuple(core) else {
            return;
        };
        let (std::net::SocketAddr::V4(local), std::net::SocketAddr::V4(remote)) =
            (tuple.local, tuple.remote)
        else {
            return;
        };
        let mark = core_slot + 1;
        if let Some(handle) = self.io.install_fast_path_flow_mark(
            *local.ip(),
            *remote.ip(),
            local.port(),
            remote.port(),
            mark,
        ) && handle != 0
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.conn_flow_mark[idx] = handle;
            fast_path.flow_marks_live += 1;
            fast_path.stats.flow_marks_installed += 1;
        } else {
            self.fast_path.as_deref_mut().unwrap().stats.flow_mark_failures += 1;
        }
    }

    #[inline]
    fn invalidate_fast_path_slot(&mut self, core_slot: u32) {
        if let Some(fast_path) = self.fast_path.as_deref_mut()
            && let Some(entry) = fast_path.conn_egress_epoch.get_mut(core_slot as usize)
        {
            *entry = 0;
        }
        self.endpoint.fast_path_invalidate_slot(core_slot);
    }

    /// Whether any connection currently has a memory-blocked cold handoff
    /// pending retry (1-branch predicted-not-taken fast check).
    #[inline(always)]
    pub(crate) fn fast_path_has_handoff_pending(&self) -> bool {
        self.fast_path_active_flag && self.fast_path.as_ref().is_some_and(|r| !r.handoff.is_empty())
    }

    /// Whether `core_slot` currently has a memory-blocked cold handoff pending.
    #[inline(always)]
    pub(crate) fn is_fast_path_handoff_pending(&self, core_slot: u32) -> bool {
        self.fast_path
            .as_ref()
            .is_some_and(|r| r.is_handoff_pending(core_slot))
    }

    /// Whether `core_slot` still holds unsynced fast-path TCP state (`pending_tx`,
    /// `conn_tx_fifo`, active/queued fast-RX, or `HotFastPathConn::{fast_ok,has_flight}`),
    /// as distinct from `pending_tx_spill` (cold-spilled TX bytes waiting only on
    /// cold `SendBuffer` room, which MUST NOT cause incoming ACKs to be dropped).
    #[inline]
    pub(crate) fn fast_path_state_unsynced(&self, core_slot: u32) -> bool {
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok() || h.has_flight())
        {
            return true;
        }
        let Some(fast_path) = self.fast_path.as_ref() else {
            return false;
        };
        let idx = core_slot as usize;
        if fast_path.conn_has_pending_tx(core_slot) || fast_path.conn_has_unsent_tx(core_slot) {
            return true;
        }
        if fast_path.conn_tx_fifo.get(idx).is_some_and(|f| !f.is_empty()) {
            return true;
        }
        if let Some(cmeta) = fast_path.core_to_native.get(idx)
            && cmeta.active
            && self.has_fast_path_rx_slot(cmeta.conn_slot as usize)
        {
            return true;
        }
        false
    }

    /// Cold guard for slow plain-TCP ingress (`deliver_plain_tcp_with_hash`):
    /// if the incoming packet targets a connection that is still `FAST_PATH_OK`
    /// or has unsynced fast TX/RX state or a pending cold handoff, sync it to
    /// cold `Endpoint` first and return `true` (drop packet cleanly) ONLY while
    /// fast TX/RX/hot state is still unsynced. When only `pending_tx_spill`
    /// remains, return `false` so incoming ACKs reach cold `Endpoint`, free
    /// `SendBuffer`, and unblock spill draining via `retry_pending_fast_path_handoffs`.
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_drop_cold_tcp(
        &mut self,
        tcp: ntcp_ip::PlainTcp<'_>,
        rss_hash: u32,
    ) -> bool {
        let tp = tcp.payload();
        if tp.len() < 4 {
            return false;
        }
        let (src_ip, _) = tcp.addresses();
        let key = FastPathDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(src_ip.octets()),
            wire_ports: u32::from_be_bytes([tp[0], tp[1], tp[2], tp[3]]).rotate_left(16),
        };
        let Some(core_slot) = self.endpoint.fast_path_demux_lookup(0, rss_hash, key) else {
            return false;
        };
        if !self.fast_path_state_unsynced(core_slot) && !self.is_fast_path_handoff_pending(core_slot) {
            return false;
        }
        let _ = self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            self.now,
            FastPathExitReason::RxFallback,
        );
        self.fast_path_state_unsynced(core_slot)
    }

    /// Cold guard for general Ethernet fallback ingress (`deliver_promoted_frame`).
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_drop_cold_raw(&mut self, frame: &[u8]) -> bool {
        let Some(key) = raw_eth_ipv4_tcp_demux_key(frame) else {
            return false;
        };
        let Some(core_slot) = self.endpoint.fast_path_demux_lookup(0, 0, key) else {
            return false;
        };
        if !self.fast_path_state_unsynced(core_slot) && !self.is_fast_path_handoff_pending(core_slot) {
            return false;
        }
        let _ = self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            self.now,
            FastPathExitReason::RxFallback,
        );
        self.fast_path_state_unsynced(core_slot)
    }

    /// Cold guard for IP-layer ingress (`input` / `SharedFlows::take_handoff`).
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_drop_cold_ip(&mut self, ip_bytes: &[u8]) -> bool {
        let Some(key) = raw_ipv4_tcp_demux_key(ip_bytes) else {
            return false;
        };
        let Some(core_slot) = self.endpoint.fast_path_demux_lookup(0, 0, key) else {
            return false;
        };
        if !self.fast_path_state_unsynced(core_slot) && !self.is_fast_path_handoff_pending(core_slot) {
            return false;
        }
        let _ = self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            self.now,
            FastPathExitReason::RxFallback,
        );
        self.fast_path_state_unsynced(core_slot)
    }

    /// Cold guard for ICMPv4 ingress (`dispatch_processed`, `#270` #2, `#297` §2.1,
    /// `#306` P1): parses the quoted outbound IPv4+TCP 4-tuple and validates RFC 5927
    /// §4.1 sequence window (`SND.UNA <= q_seq <= SND.NXT`, skipping RFC 6633 Type 4
    /// Source Quench) before syncing any fast-armed / `sync_pending` target connection
    /// to cold (replaying live flights into `pmtud.sent` and updating cold
    /// `snd_una..snd_nxt`) ahead of `Host::input_icmp_datagram`.
    ///
    /// Out-of-window spoofed ICMPv4 errors for a live fast connection are consumed
    /// (`true`) without demoting `FAST_PATH_OK`, touching stale cold state, or
    /// overwriting a legitimately retained OOM-blocked PTB.
    ///
    /// If memory pressure blocks cold handoff on a valid in-window ICMPv4 Packet Too
    /// Big (`type == 3 && code == 4`), retains the smallest positive `next_hop_mtu`
    /// datagram in `HandoffTracker` (bounded by `MAX_PENDING_PTB_BYTES`, fallible
    /// allocation) and replays it immediately once handoff succeeds.
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_retain_cold_icmpv4(
        &mut self,
        processed: ntcp_host::Processed<'_>,
    ) -> bool {
        let icmp_payload = processed.packet().payload;
        // RFC 6633: Source Quench (type 4) is deprecated and discarded by `Host`
        // without touching TCP state; never demote a fast connection for it.
        if icmp_payload.len() < 8 + 20 + 8 || icmp_payload[0] == 4 {
            return false;
        }
        let Some(key) = raw_ipv4_icmp_quoted_tcp_demux_key(icmp_payload) else {
            return false;
        };
        let Some(core_slot) = self.endpoint.fast_path_demux_lookup(0, 0, key) else {
            return false;
        };
        if !self.fast_path_state_unsynced(core_slot) && !self.is_fast_path_handoff_pending(core_slot) {
            return false;
        }
        // RFC 5927 §4.1 / `Connection::quote_in_window`: require quoted TCP seq
        // within `[hot.snd_una, hot.snd_nxt]` before demoting or retaining PTB.
        let quoted = &icmp_payload[8..];
        let q_ihl = usize::from(quoted[0] & 0x0f) * 4;
        if quoted.len() < q_ihl + 8 {
            return false;
        }
        let q_seq = u32::from_be_bytes([
            quoted[q_ihl + 4],
            quoted[q_ihl + 5],
            quoted[q_ihl + 6],
            quoted[q_ihl + 7],
        ]);
        let in_window = self.endpoint.fast_path_slot_hot(core_slot).is_none_or(|hot| {
            (!hot.fast_ok() && !hot.has_flight())
                || q_seq.wrapping_sub(hot.snd_una) <= hot.snd_nxt.wrapping_sub(hot.snd_una)
        });
        if !in_window {
            // Silently ignore out-of-window spoofed/stale ICMPv4 error without
            // demoting the live fast flow, exposing stale cold `snd_una..snd_nxt`,
            // or overwriting a legitimately retained in-window PTB.
            return true;
        }
        let _ = self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            self.now,
            FastPathExitReason::IcmpPtb,
        );
        if self.fast_path_state_unsynced(core_slot) {
            if icmp_payload[0] == 3 && icmp_payload[1] == 4 {
                let next_hop_mtu = u16::from_be_bytes([icmp_payload[6], icmp_payload[7]]);
                if let Some(fast_path) = self.fast_path.as_deref_mut() {
                    let _ = fast_path.handoff.record_pending_ptb_with_envelope(
                        core_slot,
                        next_hop_mtu,
                        Some(processed.envelope()),
                        processed.bytes(),
                    );
                }
            }
            return true;
        }
        false
    }

    /// Replay a retained ICMPv4 Packet Too Big datagram after its target slot's
    /// OOM-blocked cold handoff completes.
    #[cold]
    #[inline(never)]
    fn replay_pending_icmp_ptb(&mut self, ptb: PendingIcmpPtb, now: Instant) {
        let effective_now = self.now.max(now);
        if let Some(replayed) = ptb
            .envelope
            .and_then(|env| env.datagram(&ptb.datagram))
        {
            match self
                .host
                .input_icmp_datagram(&mut self.endpoint, effective_now, replayed)
            {
                Ok(ntcp_host::IcmpDispatch::Deferred(icmp)) => {
                    let _ = self.retain_deferred_icmp(icmp, ntcp::RxPacketMetadata::default());
                }
                Ok(ntcp_host::IcmpDispatch::Completed(_)) => {}
                Err(error) => self.input_failed(&Error::Host(error), &ptb.datagram),
            }
        }
    }

    /// Retry all connections whose cold handoff was previously blocked by memory
    /// pressure. Returns the number of connections whose handoff completed.
    #[cold]
    #[inline(never)]
    pub(crate) fn retry_pending_fast_path_handoffs(&mut self, now: Instant) -> Result<usize> {
        if !self.fast_path_has_handoff_pending() {
            return Ok(0);
        }
        let effective_now = self.now.max(now);
        let pending: Vec<u32> = self.fast_path.as_ref().unwrap().handoff.pending_slots().to_vec();
        let mut completed = 0usize;
        for core_slot in pending {
            if self.sync_conn_fast_state_to_cold_at(core_slot, effective_now)? {
                completed += 1;
            }
        }
        Ok(completed)
    }

    /// Try to atomically hand off `core_slot` to cold and promote cold timers
    /// (`fast_path_promote_timeout`) at `now`. If handoff is blocked (`Ok(false)`),
    /// retains all unacked flights + exact `tx_instant`s and latches PTO so the
    /// next successful retry promotes timers automatically.
    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_and_promote_timeout(
        &mut self,
        core_slot: u32,
        now: Instant,
        is_delack: bool,
    ) -> Result<bool> {
        let reason = if is_delack {
            FastPathExitReason::DelackPromotion
        } else {
            FastPathExitReason::PtoPromotion
        };
        self.endpoint.fast_path_note_next_exit_reason(core_slot, reason);
        let (synced, promoted_in_sync) =
            self.sync_conn_fast_state_to_cold_inner(core_slot, now)?;
        if synced {
            if !promoted_in_sync {
                self.endpoint.fast_path_promote_timeout(core_slot, now);
                if let Some(fast_path) = self.fast_path.as_deref_mut() {
                    if is_delack {
                        fast_path.stats.delack_promotions += 1;
                    } else {
                        fast_path.stats.pto_promotions += 1;
                    }
                }
            }
            return Ok(true);
        }
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.mark_handoff_pending(core_slot, true, is_delack);
        }
        Ok(false)
    }

    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_to_cold_with_reason(
        &mut self,
        core_slot: u32,
        now: Instant,
        reason: FastPathExitReason,
    ) -> Result<bool> {
        self.endpoint.fast_path_note_next_exit_reason(core_slot, reason);
        Ok(self.sync_conn_fast_state_to_cold_inner(core_slot, now)?.0)
    }

    /// Atomically synchronize one connection's fast-path state (active burst
    /// fast-RX slot, queued `pending_fast_rx` frames, live `conn_tx_fifo`
    /// flights, `delack_ring`, and deferred `read_cursor`/`tx_mark`) into cold
    /// `Endpoint` + `Connection` state, clearing `FAST_PATH_OK` while preserving
    /// `meta.neigh_id` for immediate automatic re-graduation once idle.
    ///
    /// Returns `Ok(true)` only when all live fast TX flights and unread fast-RX
    /// frames have been accepted by cold `Endpoint`. Returns `Ok(false)` when
    /// cold handoff is blocked (e.g., `BufferMemory` / `SendBuffer` growth
    /// refused): all unacked TX flights and original `tx_instant`s stay 100%
    /// intact in `ConnTxFifo` / `FastPathRetxRing` and the connection is marked
    /// `handoff_pending` for non-destructive retry.
    #[cfg(test)]
    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_to_cold(&mut self, core_slot: u32) -> Result<bool> {
        self.sync_conn_fast_state_to_cold_at(core_slot, self.now)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn sync_conn_fast_state_to_cold_at(
        &mut self,
        core_slot: u32,
        now: Instant,
    ) -> Result<bool> {
        Ok(self.sync_conn_fast_state_to_cold_inner(core_slot, now)?.0)
    }

    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_to_cold_inner(
        &mut self,
        core_slot: u32,
        now: Instant,
    ) -> Result<(bool, bool)> {
        let idx = core_slot as usize;
        // 0. Extract any buffered/unpushed fast-TX bytes belonging to `core_slot`
        //    non-reentrantly onto the stack WITHOUT emitting on the wire so Steps
        //    1-5 move prior flights cleanly and Step 6 appends these bytes strictly
        //    in FIFO order into cold `SendBuffer` (or `pending_tx_spill` under OOM).
        let mut pending_local = core::mem::MaybeUninit::<[u8; FAST_PATH_PENDING_TX_BUF_BYTES]>::uninit();
        let mut pending_len = 0usize;
        let mut pending_id = FastPathReadyEvent::EMPTY.conn_id;
        if let Some(slot_idx) = self
            .fast_path
            .as_ref()
            .and_then(|r| r.pending_tx_slot_for_core(core_slot))
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let pmeta = fast_path.pending_tx_meta[slot_idx];
            pending_len = usize::from(pmeta.len);
            pending_id = ConnId {
                instance: self.instance,
                slot: pmeta.conn_slot as usize,
                generation: pmeta.generation,
            };
            #[allow(unsafe_code)]
            // SAFETY: `pending_len <= FAST_PATH_PENDING_TX_BUF_BYTES`; source and destination are disjoint.
            unsafe {
                ptr::copy_nonoverlapping(
                    fast_path.pending_tx_bufs[slot_idx].as_ptr(),
                    pending_local.as_mut_ptr().cast::<u8>(),
                    pending_len,
                );
            }
            fast_path.clear_pending_tx_slot(slot_idx);
        }
        let mut unsent_q = self
            .fast_path
            .as_deref_mut()
            .and_then(|r| r.take_unsent_tx(core_slot));
        #[allow(unsafe_code)]
        // SAFETY: `pending_local[..pending_len]` was initialized when `pending_len != 0`.
        let pending_slice = unsafe {
            core::slice::from_raw_parts(pending_local.as_ptr().cast::<u8>(), pending_len)
        };
        let Some(core_meta) = self
            .fast_path
            .as_ref()
            .and_then(|r| r.core_to_native.get(idx).copied())
        else {
            return Ok((true, false));
        };
        let conn_slot_opt = core_meta.active.then_some(core_meta.conn_slot as usize);

        // 1. Move any active borrowed burst fast-RX slot onto the back of
        //    `pending_fast_rx[conn_slot]` so all unread fast-RX frames form one
        //    contiguous owned FIFO batch, mark burst slot done, and flush deferred meta.
        if let Some(conn_slot) = conn_slot_opt {
            let slot_active = self.fast_path.as_ref().unwrap().active_fast_rx_live != 0
                && self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot].is_active()
                && self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot].generation
                    == core_meta.generation;
            if slot_active {
                self.move_active_fast_rx_to_pending(conn_slot)?;
            }
            self.fast_path.as_deref_mut().unwrap().mark_burst_conn_done(conn_slot);
            self.flush_fast_conn_meta(conn_slot);
        }

        // Discard unread fast-RX frames of a closed/aborted/stale connection
        // before invoking the shared atomic handoff state machine. For live
        // connections, materialize any copybreak `small_rx` bytes onto the
        // front of `pending_fast_rx` so `sync_core_slot_to_cold` injects all
        // unread bytes atomically in strict FIFO order.
        let (rx_conn_slot, had_live_pending_rx) = if let Some(conn_slot) = conn_slot_opt {
            let has_pending = self.fast_path.as_ref().unwrap().pending_fast_rx_count != 0
                && self.fast_path.as_ref().unwrap().conn_has_pending_rx(conn_slot);
            if has_pending {
                let live = self.connections[conn_slot].generation == core_meta.generation
                    && self.connections[conn_slot]
                        .value
                        .as_ref()
                        .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);
                if live {
                    if !self
                        .fast_path
                        .as_deref_mut()
                        .unwrap()
                        .materialize_small_rx_front(conn_slot)
                    {
                        self.fast_path
                            .as_deref_mut()
                            .unwrap()
                            .mark_handoff_pending(core_slot, false, false);
                        if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                            conn.pending_events |= READABLE;
                            self.ready.push(conn_slot);
                        }
                        self.clear_empty_reader_slot(conn_slot);
                        if pending_len != 0 {
                            self.spill_pending_fast_path_tx(pending_id, core_slot, pending_slice);
                        }
                        if let Some(mut q) = unsent_q.take()
                            && !q.bytes.is_empty()
                        {
                            let qid = ConnId {
                                instance: self.instance,
                                slot: q.conn_slot as usize,
                                generation: q.generation,
                            };
                            let slice = q.bytes.make_contiguous();
                            self.spill_pending_fast_path_tx(qid, core_slot, slice);
                        }
                        return Ok((false, false));
                    }
                    let has_frames = !self.fast_path.as_ref().unwrap().pending_fast_rx[conn_slot].is_empty();
                    (has_frames.then_some(conn_slot), has_frames)
                } else {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let _ = fast_path.clear_conn_pending_rx(conn_slot);
                    (None, false)
                }
            } else {
                (None, false)
            }
        } else {
            (None, false)
        };

        // 2-5. Shared audited atomic handoff (`ntcp-fast_path-fast::sync_core_slot_to_cold`):
        //      injects live TX flights, unread fast-RX frames, clears delack, syncs
        //      `HotFastPathConn` to cold, and fires any latched PTO/delack promotion.
        let outcome = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let retx_ring = fast_path.retx_ring.as_mut();
            let fifo = fast_path.conn_tx_fifo.get_mut(idx);
            let pending_rx = rx_conn_slot.map(|cs| &mut fast_path.pending_fast_rx[cs]);
            let delack_ring = fast_path.delack_ring.as_mut();
            let conn_delack_slot = fast_path.conn_delack_slot.get_mut(idx);
            sync_core_slot_to_cold(
                &mut self.endpoint,
                retx_ring,
                fifo,
                pending_rx,
                delack_ring,
                conn_delack_slot,
                &mut fast_path.handoff,
                core_slot,
                now,
            )
        };

        let promoted_in_sync = match outcome {
            HandoffOutcome::Blocked => {
                if had_live_pending_rx && let Some(conn_slot) = rx_conn_slot {
                    if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                        conn.pending_events |= READABLE;
                        self.ready.push(conn_slot);
                    }
                    self.clear_empty_reader_slot(conn_slot);
                }
                if pending_len != 0 {
                    self.spill_pending_fast_path_tx(pending_id, core_slot, pending_slice);
                }
                if let Some(mut q) = unsent_q.take()
                    && !q.bytes.is_empty()
                {
                    let qid = ConnId {
                        instance: self.instance,
                        slot: q.conn_slot as usize,
                        generation: q.generation,
                    };
                    let slice = q.bytes.make_contiguous();
                    self.spill_pending_fast_path_tx(qid, core_slot, slice);
                }
                return Ok((false, false));
            }
            HandoffOutcome::Synced {
                rx_injected,
                pto_promoted,
                delack_promoted,
                ..
            } => {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                if had_live_pending_rx
                    && let Some(conn_slot) = rx_conn_slot
                    && !fast_path.conn_has_pending_rx(conn_slot)
                {
                    fast_path.pending_fast_rx_count -= 1;
                }
                if pto_promoted {
                    fast_path.stats.pto_promotions += 1;
                }
                if delack_promoted {
                    fast_path.stats.delack_promotions += 1;
                }
                if rx_injected && let Some(conn_slot) = rx_conn_slot {
                    self.collect_core_events();
                    if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                        conn.pending_events |= READABLE;
                        self.ready.push(conn_slot);
                    }
                    self.clear_empty_reader_slot(conn_slot);
                }
                pto_promoted || delack_promoted
            }
        };

        // 6. Drain any older cold-spilled coalesced TX bytes strictly AFTER fast
        //    TX/RX and `HotFastPathConn` state are synced into cold `Endpoint`, then
        //    append any bytes extracted in Step 0 in exact FIFO order.
        if self
            .fast_path
            .as_ref()
            .is_some_and(|r| !r.pending_tx_spill.is_empty())
            && !self.drain_pending_tx_spill(core_slot)
        {
            if pending_len != 0 {
                self.spill_pending_fast_path_tx(pending_id, core_slot, pending_slice);
            }
            if let Some(mut q) = unsent_q.take()
                && !q.bytes.is_empty()
            {
                let qid = ConnId {
                    instance: self.instance,
                    slot: q.conn_slot as usize,
                    generation: q.generation,
                };
                let slice = q.bytes.make_contiguous();
                self.spill_pending_fast_path_tx(qid, core_slot, slice);
            }
            if pending_len == 0 {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .mark_handoff_pending(core_slot, false, false);
            }
            return Ok((false, promoted_in_sync));
        }
        if pending_len != 0
            && !self.write_pending_tx_to_cold_or_spill(pending_id, core_slot, pending_slice)
        {
            if let Some(mut q) = unsent_q.take()
                && !q.bytes.is_empty()
            {
                let qid = ConnId {
                    instance: self.instance,
                    slot: q.conn_slot as usize,
                    generation: q.generation,
                };
                let slice = q.bytes.make_contiguous();
                self.spill_pending_fast_path_tx(qid, core_slot, slice);
            }
            return Ok((false, promoted_in_sync));
        }
        if let Some(mut q) = unsent_q.take()
            && !q.bytes.is_empty()
        {
            let qid = ConnId {
                instance: self.instance,
                slot: q.conn_slot as usize,
                generation: q.generation,
            };
            let slice = q.bytes.make_contiguous();
            if !self.write_pending_tx_to_cold_or_spill(qid, core_slot, slice) {
                return Ok((false, promoted_in_sync));
            }
        }
        if let Some(conn_slot) = conn_slot_opt
            && self.connections[conn_slot]
                .value
                .as_ref()
                .is_some_and(|c| c.write_waiting.is_some())
        {
            self.ready.push(conn_slot);
        }
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.clear_fast_write_waiting(core_slot);
        }

        // `#297` §2.1: take any retained ICMPv4 PTB BEFORE `clear_handoff_pending`
        // (which clears `HandoffTracker`'s per-slot PTB entry) and immediately
        // replay it now that live flights are synced into cold `pmtud.sent`/`snd_nxt`.
        let retained_ptb = self
            .fast_path
            .as_deref_mut()
            .and_then(|fast_path| fast_path.handoff.take_pending_ptb(core_slot));
        let _ = self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .clear_handoff_pending(core_slot);

        if let Some(ptb) = retained_ptb {
            self.replay_pending_icmp_ptb(ptb, now);
        }

        Ok((true, promoted_in_sync))
    }

    /// Internal: retire any live `FastPathRetxRing` flights and unread fast-RX
    /// frames for `core` into cold `Endpoint` before a slow-path connection
    /// mutation (`try_write`, `close`, `abort`, `shutdown_write`, `set_nodelay`,
    /// `set_send_buffer`, `set_receive_buffer`, `push_turn`).
    ///
    /// Returns `true` when cold `Endpoint` owns all state cleanly, or `false`
    /// when cold handoff is still blocked by memory pressure (caller MUST NOT
    /// append cold bytes or mutate cold state ahead of un-injected fast flights!).
    #[inline]
    pub(crate) fn sync_fast_path_conn_to_cold(&mut self, core: ntcp::ConnectionId) -> bool {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return true;
        };
        if !fast_path.burst_active {
            return true;
        }
        let core_slot = core.index();
        let core_meta = fast_path.core_to_native[core_slot];
        let needs_native_sync = if core_meta.active {
            let conn_slot = core_meta.conn_slot as usize;
            let nmeta = fast_path.native_to_core[conn_slot];
            nmeta.read_cursor_delta != 0
                || nmeta.fast_tx_dirty
                || nmeta.burst_idx != u8::MAX
                || (fast_path.active_fast_rx_live != 0 && fast_path.fast_rx_slots[conn_slot].is_active())
                || (fast_path.pending_fast_rx_count != 0 && fast_path.conn_has_pending_rx(conn_slot))
        } else {
            false
        };
        let needs_tx_or_hot = !fast_path.conn_tx_fifo[core_slot].is_empty()
            || fast_path.conn_has_pending_tx(core_slot as u32)
            || fast_path.conn_has_unsent_tx(core_slot as u32)
            || fast_path.has_pending_tx_spill(core_slot as u32)
            || fast_path.conn_delack_slot[core_slot] != FAST_PATH_NONE_U16
            || fast_path.is_handoff_pending(core_slot as u32)
            || self
                .endpoint
                .fast_path_slot_hot(core_slot as u32)
                .is_some_and(|hot| hot.fast_ok());
        if needs_native_sync || needs_tx_or_hot {
            core::hint::cold_path();
            return self
                .sync_conn_fast_state_to_cold_with_reason(
                    core_slot as u32,
                    self.now,
                    FastPathExitReason::ApiControl,
                )
                .unwrap_or(false);
        }
        true
    }

    /// Internal: drop any active/queued fast-RX state for `conn_slot` (called
    /// on `close` or `abort`), inject any live unacked TX flights so graceful
    /// `close()` preserves in-flight replies, optionally tear down any A6 flow
    /// mark, and invalidate `core`.
    ///
    /// On `abort` (`is_abort == true`), discards unacked fast TX flights cleanly
    /// (RST supersedes stream data). On graceful `close` (`is_abort == false`),
    /// if TX cold handoff is blocked by memory, retains the unacked flights and
    /// `handoff_pending` so `maintain_pass` defers `endpoint.close(core)` until
    /// handoff succeeds.
    #[inline]
    pub(crate) fn clear_fast_path_conn_state(
        &mut self,
        conn_slot: usize,
        core: ntcp::ConnectionId,
        is_abort: bool,
    ) {
        if self.fast_path.is_none() {
            return;
        }
        let core_slot = core.index() as u32;
        self.flush_fast_conn_meta(conn_slot);
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.mark_burst_conn_done(conn_slot);
            if fast_path.fast_rx_slots[conn_slot].is_active() {
                fast_path.fast_rx_slots[conn_slot].clear();
                fast_path.active_fast_rx_live -= 1;
            }
            let _ = fast_path.clear_conn_pending_rx(conn_slot);
        }
        // `#263` §3.3: release active RX burst mbufs immediately if the last
        // borrowed slot just cleared.
        self.maybe_release_empty_fast_path_rx_burst();

        if !is_abort {
            // `#263` §3.2: graceful close MUST NOT emit wire TX from `close()`.
            // Sync any unpushed/autocorked `pending_tx` and live `conn_tx_fifo`
            // flights into cold `SendBuffer` non-destructively BEFORE clearing
            // side-table mappings so the next `drive()` emits data + FIN cleanly.
            let synced = self.sync_fast_path_conn_to_cold(core);
            self.set_conn_write_grad_candidate(core_slot as usize, false);
            if let Some(fast_path) = self.fast_path.as_deref_mut() {
                let generation = fast_path.native_to_core[conn_slot].generation;
                fast_path.native_to_core[conn_slot].active = false;
                let cmeta = &mut fast_path.core_to_native[core_slot as usize];
                if cmeta.conn_slot == conn_slot as u32 && cmeta.generation == generation {
                    cmeta.active = false;
                }
                if let Some(entry) = fast_path.conn_egress_epoch.get_mut(core_slot as usize) {
                    *entry = 0;
                }
                fast_path.clear_fast_write_waiting(core_slot);
                if let Some(entry) = fast_path.conn_fast_path_flags.get_mut(core_slot as usize) {
                    if synced {
                        *entry = 0;
                    }
                }
            }
            if synced {
                self.invalidate_fast_path_slot(core_slot);
            }
            return;
        }

        self.set_conn_write_grad_candidate(core_slot as usize, false);
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            let generation = fast_path.native_to_core[conn_slot].generation;
            fast_path.native_to_core[conn_slot].active = false;
            let cmeta = &mut fast_path.core_to_native[core_slot as usize];
            if cmeta.conn_slot == conn_slot as u32 && cmeta.generation == generation {
                cmeta.active = false;
            }
            if let Some(entry) = fast_path.conn_egress_epoch.get_mut(core_slot as usize) {
                *entry = 0;
            }
            fast_path.clear_delack_slot(core_slot);
            fast_path.discard_pending_tx_for_core(core_slot);
            let _ = fast_path.clear_handoff_pending(core_slot);
            if let Some(fifo) = fast_path.conn_tx_fifo.get_mut(core_slot as usize)
                && !fifo.is_empty()
                && let Some(ring) = fast_path.retx_ring.as_mut()
            {
                ring.commit_detach_conn_fifo(fifo);
            }
            fast_path.clear_fast_write_waiting(core_slot);
            if let Some(entry) = fast_path.conn_fast_path_flags.get_mut(core_slot as usize) {
                *entry = 0;
            }
        }
        self.remove_fast_path_flow_mark_for_slot(core_slot);
        self.invalidate_fast_path_slot(core_slot);
    }

    /// Outlined fast-to-cold sync guard for cold `try_write` / `push_turn` so
    /// fast-OFF `Engine::write_turn` never inlines `open_core` or `sync_fast_path_conn_to_cold`.
    #[cold]
    #[inline(never)]
    pub(crate) fn sync_fast_path_conn_for_write(&mut self, id: ConnId) -> Result<()> {
        if let Ok(core) = self.open_core(id)
            && !self.sync_fast_path_conn_to_cold(core)
        {
            return Err(Error::WouldBlock(crate::BlockReason::SendBuffer));
        }
        Ok(())
    }

    /// Outlined fast-to-cold sync guard for `Network::push`: honors `Network::push`'s
    /// error contract (`Stopped` / `InvalidHandle` / `TimeWentBackwards` only without
    /// stopping the network) by returning `Ok(Some(PushReport { tx_blocked: true,
    /// more_work: true, .. }))` when transient memory/SendBuffer backpressure blocks
    /// handoff instead of returning `Err(Error::NoMemory)` on a running network (`#312` P0).
    #[cold]
    #[inline(never)]
    pub(crate) fn sync_fast_path_conn_for_push(
        &mut self,
        id: ConnId,
        now: Instant,
    ) -> Result<Option<PushReport>> {
        self.running()?;
        let core = self.open_core(id)?;
        if now < self.now {
            return Err(Error::TimeWentBackwards);
        }
        if !self.sync_fast_path_conn_to_cold(core) {
            return Ok(Some(PushReport {
                transmitted: 0,
                tx_blocked: true,
                more: false,
                more_work: true,
            }));
        }
        Ok(None)
    }

    /// Outlined post-cold-`read_into` / `try_read_frames` fast-path graduation hook.
    #[cold]
    #[inline(never)]
    pub(crate) fn note_read_fast_path_graduation(
        &mut self,
        core: ntcp::ConnectionId,
        unread: bool,
    ) {
        if !unread {
            let idx = core.index();
            self.clear_conn_reject_logged(idx);
            if self
                .fast_path
                .as_ref()
                .and_then(|fp| fp.conn_fast_path_flags.get(idx))
                .is_some_and(|&f| (f & FAST_PATH_CONN_HIGH_BDP) != 0)
                && self.endpoint.fast_path_candidate_quick(core)
            {
                self.clear_conn_high_bdp(idx, true);
            }
            self.maybe_graduate_fast_path(core);
        }
    }

    /// Internal: prepare/graduate any established TCP-eligible connection onto
    /// `FAST_PATH_OK` and install an optional A6 hardware `rte_flow` MARK rule.
    ///
    /// Strictly runs O(1) per-connection TCP checks (`fast_path_candidate_quick`
    /// / `fast_path_candidate_with_flights_quick`) BEFORE route, neighbor, or
    /// egress-prefix preparation (`Host::fast_path_egress_table` /
    /// `fast_path_prepare_egress`).
    #[cold]
    #[inline(never)]
    pub(crate) fn maybe_graduate_fast_path(&mut self, core: ntcp::ConnectionId) {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return;
        };
        let core_slot = core.index() as u32;
        let idx = core_slot as usize;
        let Some(cmeta) = fast_path.core_to_native.get(idx).copied() else {
            return;
        };
        if !cmeta.active {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::InactiveSlot);
            return;
        }
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|hot| hot.fast_ok())
        {
            if !self.fast_path_drive_active {
                self.set_fast_path_active(true);
            }
            if self.fast_path.as_ref().unwrap().conn_flow_mark[idx] == 0
                && (self.fast_path.as_ref().unwrap().conn_fast_path_flags[idx] & FAST_PATH_CONN_FLOW_MARK_TRIED) == 0
            {
                self.maybe_install_fast_path_flow_mark(core, core_slot);
            }
            return;
        }
        if (fast_path.conn_fast_path_flags[idx] & FAST_PATH_CONN_HIGH_BDP) != 0 {
            return;
        }
        // `#270` #5: never graduate while a writer awaits `Event::Writable`
        // (`c.write_waiting.is_some()`), since extracting cold flights empties
        // cold `SendBuffer` and would trigger premature `Event::Writable` /
        // `check_ready()` failure.
        if self
            .connections
            .get(cmeta.conn_slot as usize)
            .and_then(|s| s.value.as_ref())
            .is_some_and(|c| c.write_waiting.is_some())
        {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::WriteWaiting);
            return;
        }
        if !fast_path.conn_tx_fifo[idx].is_empty()
            || fast_path.conn_has_unsent_tx(core_slot)
            || fast_path.is_handoff_pending(core_slot)
        {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::PendingFastState);
            return;
        }
        // O(1) TCP eligibility pre-check FIRST: skip `Host::fast_path_egress_table()`,
        // `refresh_route`, `Member::connected`, and `fast_path_prepare_egress`
        // completely while the connection is recovering or otherwise ineligible
        // (~612 cyc/req saved on cold pipelined paths).
        if self.endpoint.fast_path_candidate_quick(core) {
            if self.host.fast_path_egress_table().is_none() {
                self.fast_path.as_deref_mut().unwrap().bump_egress_epoch();
            }
            self.fast_path.as_deref_mut().unwrap().egress_valid = false;
            if self
                .host
                .fast_path_prepare_egress(&mut self.endpoint, core, self.now)
                .is_some()
            {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                fast_path.conn_egress_epoch[idx] = fast_path.egress_epoch;
                self.refresh_fast_path_send_cap(core);
                if self
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|hot| hot.fast_ok())
                {
                    self.clear_conn_reject_logged(idx);
                    self.set_fast_path_active(true);
                    self.maybe_install_fast_path_flow_mark(core, core_slot);
                } else {
                    let already_logged = (self.fast_path.as_ref().unwrap().conn_fast_path_flags[idx]
                        & FAST_PATH_CONN_REJECT_LOGGED)
                        != 0;
                    if !already_logged {
                        let reason = self.endpoint.fast_path_diagnose_graduate_reject(
                            core,
                            0,
                            FAST_PATH_RETX_SLOT_BYTES as u16,
                            0,
                            false,
                        );
                        self.endpoint.fast_path_record_graduate_reject(core, reason);
                        self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[idx] |=
                            FAST_PATH_CONN_REJECT_LOGGED;
                        if reason == FastPathGraduateRejectReason::WindowExceedsFastCap {
                            self.mark_conn_high_bdp(idx);
                        }
                    }
                }
            } else {
                self.endpoint.fast_path_record_graduate_reject(
                    core,
                    FastPathGraduateRejectReason::EgressPrepareFailed,
                );
            }
            return;
        }
        // Pipelined cold->fast re-graduation with `1..=k` clean unacked original
        // flights (never requires a pipelined connection to drain to idle!).
        let max_ring_avail = FAST_PATH_RETX_SLOTS
            .saturating_sub(usize::from(fast_path.retx_ring.live_count()))
            .min(FAST_PATH_GRADUATE_MAX_FLIGHTS) as u16;
        if max_ring_avail == 0 {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::RetxRingFull);
            return;
        }
        let max_payload_bytes = u32::from(max_ring_avail) * (FAST_PATH_RETX_SLOT_BYTES as u32);
        if self.endpoint.fast_path_candidate_with_flights_quick(
            core,
            max_ring_avail,
            max_payload_bytes,
        ) {
            self.clear_conn_reject_logged(idx);
            self.try_graduate_with_cold_flights(core);
        } else {
            let already_logged = (self.fast_path.as_ref().unwrap().conn_fast_path_flags[idx]
                & FAST_PATH_CONN_REJECT_LOGGED)
                != 0;
            if !already_logged {
                let reason = self.endpoint.fast_path_diagnose_graduate_reject(
                    core,
                    max_ring_avail,
                    FAST_PATH_RETX_SLOT_BYTES as u16,
                    max_payload_bytes,
                    true,
                );
                self.endpoint.fast_path_record_graduate_reject(core, reason);
                self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[idx] |=
                    FAST_PATH_CONN_REJECT_LOGGED;
                if reason == FastPathGraduateRejectReason::WindowExceedsFastCap {
                    self.mark_conn_high_bdp(idx);
                }
            }
        }
    }

    /// Cold-path pipelined graduation: prepares egress, ensures infallible
    /// contiguous space in `FastPathRetxRing`, atomically extracts clean original
    /// cold flights via `Endpoint::fast_path_graduate_with_cold_flights` using
    /// persistent scratch buffers (zero per-call `malloc`/`memset`/`free`),
    /// populates `conn_tx_fifo[core_slot]` + `FastPathRetxRing`, and installs any flow mark.
    #[cold]
    #[inline(never)]
    fn try_graduate_with_cold_flights(&mut self, core: ntcp::ConnectionId) {
        let core_slot = core.index() as u32;
        let idx = core_slot as usize;
        // Check contiguous ring room BEFORE touching `Host::fast_path_prepare_egress`
        // or scratch buffers so a full ring skips graduation cleanly in O(1).
        let free_run = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let Ok(ring) = fast_path.retx_ring.get_or_init() else {
                self.endpoint.fast_path_record_graduate_reject(
                    core,
                    FastPathGraduateRejectReason::MemoryPressureOrResource,
                );
                return;
            };
            let mut run = ring.free_tail_run();
            while run < FAST_PATH_GRADUATE_MAX_FLIGHTS && ring.active_cap() < FAST_PATH_RETX_SLOTS {
                if !ring.expand_active_window(&mut fast_path.conn_tx_fifo) {
                    break;
                }
                fast_path.retx_ring_peak_slots = fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
                run = ring.free_tail_run();
            }
            fast_path.retx_ring_peak_slots = fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
            run.min(FAST_PATH_GRADUATE_MAX_FLIGHTS)
        };
        if free_run == 0 {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::RetxRingFull);
            return;
        }
        if self.host.fast_path_egress_table().is_none() {
            self.fast_path.as_deref_mut().unwrap().bump_egress_epoch();
        }
        self.fast_path.as_deref_mut().unwrap().egress_valid = false;
        let Some(neigh_id) = self
            .host
            .fast_path_prepare_egress(&mut self.endpoint, core, self.now)
        else {
            self.endpoint.fast_path_record_graduate_reject(
                core,
                FastPathGraduateRejectReason::EgressPrepareFailed,
            );
            return;
        };
        self.fast_path.as_deref_mut().unwrap().conn_egress_epoch[idx] =
            self.fast_path.as_ref().unwrap().egress_epoch;
        self.refresh_fast_path_send_cap(core);
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|hot| hot.fast_ok())
        {
            self.set_fast_path_active(true);
            self.maybe_install_fast_path_flow_mark(core, core_slot);
            return;
        }
        let Some(path_mtu_payload) = self
            .host
            .fast_path_egress_table()
            .and_then(|t| t.get(neigh_id))
            .map(|p| p.mtu_payload)
        else {
            self.endpoint.fast_path_record_graduate_reject(
                core,
                FastPathGraduateRejectReason::EgressPrepareFailed,
            );
            return;
        };

        let payload_cap = free_run * FAST_PATH_RETX_SLOT_BYTES;
        let (mut out_flights, mut payload_buf) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            (
                std::mem::take(&mut fast_path.extract_flights_scratch),
                std::mem::take(&mut fast_path.extract_payload_scratch),
            )
        };
        if out_flights.len() < free_run {
            let extra = free_run - out_flights.len();
            if out_flights.try_reserve_exact(extra).is_err() {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                fast_path.extract_flights_scratch = out_flights;
                fast_path.extract_payload_scratch = payload_buf;
                self.endpoint.fast_path_record_graduate_reject(
                    core,
                    FastPathGraduateRejectReason::MemoryPressureOrResource,
                );
                return;
            }
            out_flights.resize(free_run, FastPathExtractedFlight::default());
        }
        if payload_buf.len() < payload_cap {
            let extra = payload_cap - payload_buf.len();
            if payload_buf.try_reserve_exact(extra).is_err() {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                fast_path.extract_flights_scratch = out_flights;
                fast_path.extract_payload_scratch = payload_buf;
                self.endpoint.fast_path_record_graduate_reject(
                    core,
                    FastPathGraduateRejectReason::MemoryPressureOrResource,
                );
                return;
            }
            payload_buf.resize(payload_cap, 0u8);
        }

        let count_opt = self.endpoint.fast_path_graduate_with_cold_flights(
            core,
            neigh_id,
            path_mtu_payload,
            FAST_PATH_RETX_SLOT_BYTES as u16,
            &mut out_flights[..free_run],
            &mut payload_buf[..payload_cap],
        );

        if let Some(count) = count_opt
            && count != 0
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let ring = fast_path.retx_ring.as_mut().expect("initialized above");
            let had_other_live = ring.live_count() != 0;
            let fifo = &mut fast_path.conn_tx_fifo[idx];
            debug_assert!(fifo.is_empty());
            for f in &out_flights[..count] {
                let off = f.payload_offset as usize;
                let len = usize::from(f.payload_len);
                debug_assert!(ring.next_slot_occupied().is_none());
                let _ = ring.alloc_slot_for_conn(
                    fifo,
                    core_slot,
                    f.tx_instant,
                    f.seq_start,
                    f.seq_end,
                    &payload_buf[off..off + len],
                );
            }
            if had_other_live {
                ring.note_out_of_order_tx();
            }
            fast_path.pto_deferred_until = 0;
        }
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.extract_flights_scratch = out_flights;
            fast_path.extract_payload_scratch = payload_buf;
        }
        if count_opt.is_some() {
            self.set_fast_path_active(true);
            self.maybe_install_fast_path_flow_mark(core, core_slot);
        }
    }

    /// Internal: settle any previous RPC RX burst or coalesced/staged fast-TX
    /// at the beginning of `Network::drive(now, budget)` (after `advance_time`
    /// and `tx_epoch += 1`).
    ///
    /// When `fast_path.enabled == true`, keeps all healthy `FAST_PATH_OK` connections
    /// hot on the fast path (transparently served by `drive_rx_burst_fast_path`).
    /// Only when `fast_path.enabled == false` with lingering state (`burst_active`)
    /// does `receive_budget != 0` retire remaining fast connections to cold.
    ///
    /// Returns the number of wire frames transmitted during this settle pass
    /// (already counted in `self.counters.transmitted`; caller adds to
    /// `DriveReport.transmitted` without double-counting `self.counters`).
    #[inline(always)]
    pub(crate) fn prepare_drive_fast_path(
        &mut self,
        receive_budget: usize,
        transmit_budget: usize,
    ) -> Result<usize> {
        let needs_settle = self.fast_path.as_ref().is_some_and(|r| {
            r.active_rx_burst_len != 0
                || r.active_fast_rx_count != 0
                || r.pending_tx_live != 0
                || !r.pending_imm_acks.is_empty()
                || r.tx_staged_since_flush != 0
                || r.egress_valid
        });
        if !needs_settle {
            return Ok(0);
        }
        self.prepare_drive_fast_path_active(receive_budget, transmit_budget)
    }

    #[inline(never)]
    fn prepare_drive_fast_path_active(
        &mut self,
        _receive_budget: usize,
        transmit_budget: usize,
    ) -> Result<usize> {
        let tx_before = self.counters.transmitted;
        if self.has_active_fast_path_rx_burst() {
            self.finish_fast_path_rx_burst_budgeted(transmit_budget)?;
        } else if transmit_budget != 0 {
            let emitted = self.flush_pending_fast_path_tx_budgeted(transmit_budget)?;
            let rem = transmit_budget.saturating_sub(emitted);
            if rem != 0
                && self
                    .fast_path
                    .as_ref()
                    .is_some_and(|r| !r.pending_imm_acks.is_empty())
            {
                let _ = self.drain_pending_imm_acks_budgeted(rem)?;
            }
            let _ = self.flush_fast_path_staged_only()?;
        }
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.egress_valid = false;
        Ok((self.counters.transmitted - tx_before) as usize)
    }

    /// Internal: earliest fast-path timer deadline (delayed ACK, active-burst
    /// unreplied delayed ACK, TX PTO, or general pacing) for `Network::timer_deadline()`.
    /// Returns `None` immediately when `!burst_active`.
    #[inline]
    pub(crate) fn fast_path_timer_deadline(&self) -> Option<Instant> {
        if !self.fast_path_active_flag {
            return None;
        }
        let fast_path = self.fast_path.as_ref()?;
        if !fast_path.pending_imm_acks.is_empty() {
            return Some(self.now);
        }
        let mut best = fast_path.delack_ring.earliest_deadline();
        if let Some(burst_delack) = self.fast_path_active_burst_delack_deadline(fast_path) {
            best = Some(best.map_or(burst_delack, |b| b.min(burst_delack)));
        }
        if let Some(retx) = self.fast_path_retx_timer_deadline(fast_path) {
            best = Some(best.map_or(retx, |b| b.min(retx)));
        }
        if !fast_path.unsent_tx_conns.is_empty() && self.endpoint.fast_path_has_pacing() {
            for &core_slot in &fast_path.unsent_tx_conns {
                if let UnsentTxStatus::PacedUntil(dl) =
                    self.fast_path_unsent_conn_status(fast_path, core_slot, self.now)
                {
                    best = Some(best.map_or(dl, |b| b.min(dl)));
                }
            }
        }
        best
    }

    #[inline]
    fn fast_path_active_burst_delack_deadline(&self, fast_path: &FastPathState) -> Option<Instant> {
        let count = fast_path.active_fast_rx_count;
        if count == 0 {
            return None;
        }
        if (fast_path.burst_immediate_ack_mask & !fast_path.burst_replied_mask) != 0 {
            return Some(self.now);
        }
        let full_mask = if count >= 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        let mut unreplied = full_mask & !fast_path.burst_replied_mask;
        if unreplied == 0 {
            return None;
        }
        let timebase = self.config.tcp.connection.timebase;
        let rx_instant = fast_path.burst_now_instant;
        let mut best: Option<Instant> = None;
        while unreplied != 0 {
            let idx = unreplied.trailing_zeros() as usize;
            unreplied &= unreplied - 1;
            let core_slot = fast_path.active_fast_rx[idx].core_slot;
            if !fast_path.core_to_native[core_slot as usize].active {
                continue;
            }
            if !self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
            {
                continue;
            }
            let delay_us = self.endpoint.fast_path_delayed_ack_us(core_slot);
            let due_at = rx_instant.saturating_add(ticks_from_us(timebase, u64::from(delay_us)));
            best = Some(best.map_or(due_at, |b| b.min(due_at)));
        }
        best
    }

    #[inline]
    fn fast_path_retx_timer_deadline(&self, fast_path: &FastPathState) -> Option<Instant> {
        let ring = fast_path.retx_ring.as_ref()?;
        if ring.live_count() == 0 {
            return None;
        }
        let pto_ticks = ticks_from_us(self.config.tcp.connection.timebase, u64::from(fast_path.min_pto_us));
        ring.earliest_exact_deadline(|cs, tx_at| {
            if fast_path.is_handoff_pending(cs) {
                return None;
            }
            Some(
                self.endpoint
                    .fast_path_flight_pto_deadline(cs)
                    .unwrap_or_else(|| tx_at.saturating_add(pto_ticks)),
            )
        })
    }

    /// Cold helper: check floor-expired `FastPathRetxRing` entries against each
    /// connection's exact RFC 8985 §7.2 / RFC 6298 §5.3 `fast_path_flight_pto_deadline`,
    /// promoting only truly due connections and caching `pto_deferred_until` so
    /// live progressing pipelined flows never spuriously promote or re-scan per burst.
    #[cold]
    #[inline(never)]
    fn promote_due_fast_path_retx_timeouts(
        &mut self,
        now: Instant,
        pto_ticks: u64,
        max_promotions: usize,
    ) -> Result<(usize, bool)> {
        let mut due_conns = [0u32; MAX_TIMEOUT_PROMOTIONS_PER_BURST];
        let mut due_len = 0usize;
        let cap = max_promotions.min(MAX_TIMEOUT_PROMOTIONS_PER_BURST);
        let mut min_deferred: Option<Instant> = None;
        let earliest_future = {
            let fast_path = self.fast_path.as_ref().unwrap();
            let Some(ring) = fast_path.retx_ring.as_ref() else {
                return Ok((0, false));
            };
            let handoff = &fast_path.handoff;
            let endpoint = &self.endpoint;
            ring.scan_floor_expired(
                now,
                pto_ticks,
                |cs| handoff.is_pending(cs),
                |cs| {
                    if let Some(deadline) = endpoint.fast_path_flight_pto_deadline(cs)
                        && now < deadline
                    {
                        min_deferred = Some(match min_deferred {
                            Some(prev) => prev.min(deadline),
                            None => deadline,
                        });
                        return true;
                    }
                    if !due_conns[..due_len].contains(&cs) {
                        due_conns[due_len] = cs;
                        due_len += 1;
                    }
                    due_len < cap
                },
            )
        };

        let mut promoted = 0usize;
        let mut blocked = false;
        for &core_slot in &due_conns[..due_len] {
            if self.sync_conn_fast_state_and_promote_timeout(core_slot, now, false)? {
                promoted += 1;
            } else {
                blocked = true;
            }
        }

        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if due_len >= cap {
            fast_path.pto_deferred_until = 0;
        } else {
            let max_defer = now.saturating_add(pto_ticks.max(1));
            let next_check = match (min_deferred, earliest_future) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => max_defer,
            };
            fast_path.pto_deferred_until = next_check.min(max_defer);
        }
        Ok((promoted, blocked))
    }

    /// Inline 1-byte guard for `Network::drive_inner`: retries memory-blocked
    /// handoffs and promotes any due fast-path delayed ACKs only when active.
    #[inline(always)]
    pub(crate) fn drive_promote_due_fast_path_delacks(&mut self, now: Instant) {
        if self.fast_path_active_flag {
            self.drive_promote_due_fast_path_delacks_active(now);
        }
    }

    #[inline(never)]
    fn drive_promote_due_fast_path_delacks_active(&mut self, now: Instant) {
        let needs_work = self
            .fast_path
            .as_ref()
            .is_some_and(|r| !r.handoff.is_empty() || r.delack_ring.has_due(now));
        if needs_work {
            core::hint::cold_path();
            self.promote_due_fast_path_delacks_cold(now);
        }
    }

    #[cold]
    #[inline(never)]
    fn promote_due_fast_path_delacks_cold(&mut self, now: Instant) {
        if self.fast_path_has_handoff_pending() {
            let _ = self.retry_pending_fast_path_handoffs(now);
        }
        if self.fast_path.as_ref().is_some_and(|r| r.delack_ring.has_due(now)) {
            let mut promoted = 0usize;
            while promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                let popped = {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let Some(ring) = fast_path.delack_ring.as_mut() else {
                        break;
                    };
                    let Some((core_slot, dslot)) = ring.pop_due(now) else {
                        break;
                    };
                    if let Some(entry) = fast_path.conn_delack_slot.get_mut(core_slot as usize)
                        && *entry == dslot
                    {
                        *entry = FAST_PATH_NONE_U16;
                    }
                    core_slot
                };
                if self
                    .endpoint
                    .fast_path_slot_hot(popped)
                    .is_some_and(|h| h.fast_ok())
                    && self
                        .sync_conn_fast_state_and_promote_timeout(popped, now, true)
                        .unwrap_or(false)
                {
                    promoted += 1;
                }
            }
        }
    }

    /// Inline 1-byte guard for `Network::drive_inner`: runs AFTER `drive_receive`
    /// so incoming ACKs retire `FastPathRetxRing` flights before checking PTO.
    #[inline(always)]
    pub(crate) fn drive_promote_due_fast_path_pto(&mut self, now: Instant) -> bool {
        if !self.fast_path_active_flag {
            return false;
        }
        self.drive_promote_due_fast_path_pto_active(now)
    }

    #[inline(never)]
    fn drive_promote_due_fast_path_pto_active(&mut self, now: Instant) -> bool {
        let has_flights = self
            .fast_path
            .as_ref()
            .is_some_and(|r| r.retx_ring.live_count() != 0);
        if !has_flights {
            return false;
        }
        let timebase = self.config.tcp.connection.timebase;
        let pto_ticks = ticks_from_us(timebase, u64::from(self.fast_path.as_ref().unwrap().min_pto_us));
        let needs_check = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            now >= fast_path.pto_deferred_until
                && fast_path
                    .retx_ring
                    .as_mut()
                    .is_some_and(|ring| ring.oldest_reached_floor(now, pto_ticks))
        };
        if needs_check {
            core::hint::cold_path();
            if let Ok((promoted, _)) = self.promote_due_fast_path_retx_timeouts(
                now,
                pto_ticks,
                MAX_TIMEOUT_PROMOTIONS_PER_BURST,
            ) {
                return promoted != 0;
            }
        }
        false
    }

    /// Internal: release any active RX burst and remove installed hardware
    /// `rte_flow` MARK rules on `Network::drop`.
    pub(crate) fn drop_fast_path(&mut self) {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            if fast_path.flow_marks_live != 0 {
                for entry in &mut fast_path.conn_flow_mark {
                    let handle = std::mem::take(entry);
                    if handle != 0 {
                        self.io.remove_fast_path_flow_mark(handle);
                    }
                }
                fast_path.flow_marks_live = 0;
            }
            let burst_len = fast_path.active_rx_burst_len;
            fast_path.clear_all_pending_tx();
            fast_path.unsent_tx_conns.clear();
            fast_path.conn_unsent_tx.clear();
            fast_path.unsent_tx_total_bytes = 0;
            fast_path.pending_tx_spill.clear();
            fast_path.active_fast_rx_count = 0;
            fast_path.active_fast_rx_live = 0;
            fast_path.active_rx_burst_len = 0;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            fast_path.burst_signaled_readable = false;
            fast_path.in_rx_burst_loop = false;
            if burst_len != 0 {
                self.io.release_rx_burst(burst_len);
            }
        }
    }

    /// Internal: drain any active/queued fast-RX bytes for `id` into `out`,
    /// returning the number of bytes copied (0 if none). Called by `read_into`
    /// so `try_read` / `try_read_len` stay 100% consistent with fast RX.
    #[inline(always)]
    pub(crate) fn read_fast_path_rx_prefix(&mut self, id: ConnId, out: &mut [u8]) -> usize {
        if !self.has_any_fast_path_rx() || out.is_empty() {
            return 0;
        }
        self.try_read_fast_rx(id, out).unwrap_or(0)
    }

    /// Internal: pop one owned payload-trimmed [`RxFrame`] from `pending_fast_rx`
    /// or promote the active `fast_rx_slots[id.slot]` without copying its payload
    /// into a user buffer (used by [`Network::try_read_frames`]).
    #[inline(always)]
    pub(crate) fn take_fast_path_rx_frame(&mut self, id: ConnId) -> Result<Option<RxFrame>> {
        if !self.has_any_fast_path_rx() {
            return Ok(None);
        }
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return Ok(None);
        };
        let Some(meta) = fast_path.native_to_core.get_mut(id.slot) else {
            return Ok(None);
        };
        if !meta.active || meta.generation != id.generation {
            return Ok(None);
        }
        if fast_path.pending_fast_rx_count != 0 {
            let small = fast_path.small_rx[id.slot];
            if small.is_active() {
                let frame = RxFrame::copy_from_slice(
                    fast_path.small_rx_pool.slice(small.pool_slot, small.off, small.end),
                );
                fast_path.small_rx[id.slot] = SmallRxEntry::default();
                fast_path.small_rx_pool.push(small.pool_slot);
                if fast_path.pending_fast_rx[id.slot].is_empty() {
                    fast_path.pending_fast_rx_count -= 1;
                }
                meta.read_cursor_delta += frame.len() as u64;
                self.clear_empty_reader_slot(id.slot);
                return Ok(Some(frame));
            }
            if let Some(frame) = fast_path.pending_fast_rx[id.slot].pop_front() {
                if fast_path.pending_fast_rx[id.slot].is_empty() {
                    fast_path.pending_fast_rx_count -= 1;
                }
                meta.read_cursor_delta += frame.len() as u64;
                self.clear_empty_reader_slot(id.slot);
                return Ok(Some(frame));
            }
        }
        let slot = fast_path.fast_rx_slots[id.slot];
        if !slot.is_active() || slot.generation != id.generation {
            return Ok(None);
        }
        fast_path.fast_rx_slots[id.slot].clear();
        fast_path.active_fast_rx_live -= 1;
        let payload_len = usize::from(slot.payload_len);
        let payload_off = usize::from(slot.frame_payload_off);
        let frame = match self.io.promote_rx_slot(slot.slot_token) {
            Ok(Some(mut promoted)) => {
                if payload_off + payload_len <= promoted.len() {
                    promoted.advance(payload_off);
                    promoted.truncate(payload_len);
                    promoted
                } else {
                    #[allow(unsafe_code)]
                    // SAFETY: `slot.payload_ptr` is valid inside the active burst.
                    let bytes =
                        unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
                    RxFrame::copy_from_slice(bytes)
                }
            }
            Ok(None) => {
                #[allow(unsafe_code)]
                // SAFETY: `slot.payload_ptr` is valid inside the active burst
                // and `promote_rx_slot` did not free ownership.
                let bytes = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
                RxFrame::copy_from_slice(bytes)
            }
            Err(error) => {
                self.maybe_release_empty_fast_path_rx_burst();
                return Err(self.stop_with_error(error));
            }
        };
        // `#263` §3.3: release active RX burst mbufs immediately once the last
        // borrowed slot is promoted/copied out of the burst.
        self.maybe_release_empty_fast_path_rx_burst();
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.native_to_core[id.slot].read_cursor_delta += frame.len() as u64;
        }
        self.clear_empty_reader_slot(id.slot);
        Ok(Some(frame))
    }

    /// Internal: check whether slow work, timers, or queued events are pending.
    #[inline]
    fn fast_path_slow_work_pending(&self, now: Instant) -> bool {
        self.work_pending()
            || self.events_pending()
            || self.fast_path_has_handoff_pending()
            || self.host.output_changes_pending()
            || self.inlet.as_ref().is_some_and(crate::flows::Inlet::pending)
            || self.endpoint.next_deadline().is_some_and(|d| d <= now)
            || self
                .host
                .next_reassembly_deadline()
                .is_some_and(|d| d <= now)
            || ((self.shared_neighbors || !self.control.is_empty())
                && self.host.next_neighbor_deadline().is_some_and(|d| d <= now))
    }

    /// Atomic Tier A RPC fast-path receive burst.
    ///
    /// 1. Runs an O(1) amortized FIFO oldest-bit timeout check over
    ///    `FastPathRetxRing`, promoting lingering unacked replies to cold recovery
    ///    via `fast_path_retire_evicted_slot` + `fast_path_promote_timeout`.
    /// 2. Drains up to `max_burst.min(out_ready.len()).min(RX_BURST_MAX)`
    ///    direct packet descriptors via [`PacketIo::receive_rx_burst`].
    /// 3. For each descriptor: runs `validate_rx_eth_ipv4_tcp` →
    ///    `endpoint.fast_path_demux_lookup` → `endpoint.fast_path_rx_accept`.
    ///    - `FastData`: retires prior `tx_slot` in `FastPathRetxRing`, stashes the
    ///      borrowed payload pointer in `fast_rx_slots[conn_slot]`, and writes
    ///      an [`FastPathReadyEvent`] directly into `out_ready` (zero `RxFrame`,
    ///      zero `RxQueue`, zero `SlotQueue`, zero `RxFrameCount` atomic).
    ///    - `FastPureAck`: retires prior `tx_slot`; slot released in bulk at
    ///      [`Self::finish_fast_path_rx_burst`].
    ///    - Any slow/non-fast packet: promotes via [`PacketIo::promote_rx_slot`]
    ///      into the general slow ingress pipeline seamlessly.
    ///
    /// Callers MUST invoke [`Self::finish_fast_path_rx_burst`] after reading ready
    /// requests (or before the next blocking wait) to flush staged TX replies,
    /// promote any unconsumed fast-RX slots, and bulk-free the burst's mbufs.
    pub fn drive_fast_path(
        &mut self,
        now: Instant,
        max_burst: usize,
        out_ready: &mut [FastPathReadyEvent],
    ) -> Result<FastPathDriveSummary> {
        self.running()?;
        if self.has_active_fast_path_rx_burst() {
            self.finish_fast_path_rx_burst()?;
        }
        self.flush_pending_fast_path_tx_if_any()?;
        if self.fast_path.is_none() {
            return Ok(FastPathDriveSummary {
                slow_work_pending: self.fast_path_slow_work_pending(now),
                ..Default::default()
            });
        }
        self.set_fast_path_active(true);
        self.tx_epoch += 1;
        match advance_clock(
            &mut self.endpoint,
            &mut self.empty_reader,
            &mut self.now,
            now,
        ) {
            Ok(()) => {}
            Err(error @ Error::Tcp(ntcp::EndpointError::Connection(ntcp::Error::AmbiguousTimeJump))) => {
                return Err(self.stop_with_cause(error));
            }
            Err(error) => return Err(error),
        }

        let mut summary = FastPathDriveSummary::default();
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let now_us = {
            let egress_ok = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if !egress_ok && fast_path.egress_valid {
                fast_path.bump_egress_epoch();
            }
            fast_path.egress_valid = egress_ok;
            let us = fast_path.cached_now_us(now, timebase);
            let _ = fast_path.cached_ts_tick(now, timebase, granularity);
            us
        };

        // 0. Retry any connections whose previous cold handoff was blocked by
        //    memory pressure (1 predicted-not-taken branch on the common path).
        if self.fast_path_has_handoff_pending() {
            core::hint::cold_path();
            let completed = self.retry_pending_fast_path_handoffs(now)?;
            if completed != 0 || self.fast_path_has_handoff_pending() {
                summary.slow_work_pending = true;
            }
        }

        // 0b. Replay any retained cold packets whose owning connection's output
        //     reservation has cleared, without perturbing unrelated `FAST_PATH_OK`
        //     connections or requiring slow `drive(receive > 0)`.
        if !self.retained.is_empty() {
            core::hint::cold_path();
            let (_, delivered) = self.replay_retained_inputs(now, self.retained.len());
            if delivered != 0 {
                summary.slow_packets += delivered;
                summary.slow_work_pending = true;
            }
        }

        // 1. O(1) earliest-deadline delayed-ACK check over prior unreplied
        //    fast-RX requests (each connection carries its own exact ATO from
        //    `Endpoint::fast_path_delayed_ack_us(slot)`; checking before RX ensures a
        //    `delayed_ack_us == 0` request arriving in THIS burst still gets a
        //    chance to piggyback its ACK on the application reply).
        if self.fast_path.as_ref().unwrap().delack_ring.has_due(now) {
            core::hint::cold_path();
            while summary.timeouts_promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                let core_slot = {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let Some(ring) = fast_path.delack_ring.as_mut() else {
                        break;
                    };
                    let Some((cs, dslot)) = ring.pop_due(now) else {
                        break;
                    };
                    if let Some(entry) = fast_path.conn_delack_slot.get_mut(cs as usize)
                        && *entry == dslot
                    {
                        *entry = FAST_PATH_NONE_U16;
                    }
                    cs
                };
                if self
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
                {
                    if self.sync_conn_fast_state_and_promote_timeout(core_slot, now, true)? {
                        summary.timeouts_promoted += 1;
                    } else {
                        summary.slow_work_pending = true;
                    }
                }
            }
        }

        // 2. Drain a bounded RX burst BEFORE checking TX PTO timeouts so ACKs
        //    already present in the NIC ring retire their `FastPathRetxRing` slots first.
        let burst_cap = max_burst.min(out_ready.len()).min(RX_BURST_MAX);
        let mut slots = [RxBurstSlot::default(); RX_BURST_MAX];
        let received = if burst_cap != 0 {
            match self.io.receive_rx_burst(&mut slots[..burst_cap]) {
                Ok(n) => n,
                Err(error) => return Err(self.stop_with_error(error)),
            }
        } else {
            0
        };
        if received != 0 {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.active_rx_burst_len = received;
            fast_path.active_fast_rx_count = 0;
            fast_path.active_fast_rx_live = 0;
            fast_path.burst_now_instant = now;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            fast_path.burst_signaled_readable = false;
            fast_path.in_rx_burst_loop = true;
        }

        let Link::Ethernet { local_mac, .. } = self.config.link else {
            unreachable!("RPC fast path requires Ethernet link")
        };
        let IpAddr::V4(local_ipv4) = self.config.local_address else {
            unreachable!("RPC fast path requires IPv4 address")
        };
        let local_ipv4_be = u32::from_ne_bytes(local_ipv4.octets());

        // 3. Process each packet in the burst with 2-ahead RX data prefetch and
        //    1-ahead `HotFastPathConn` / `FastPathDemuxTable` prefetch (A2).
        let loop_res: Result<()> = (|| {
        let mut i = 0usize;
        while i < received {
            if i + 2 < received {
                let ahead = slots[i + 2].data;
                if !ahead.is_null() {
                    prefetch_t0(ahead);
                }
            }
            if i + 1 < received {
                let next = slots[i + 1];
                if next.fdir_mark != 0 {
                    let next_slot = next.fdir_mark - 1;
                    self.endpoint.fast_path_prefetch_hot(next_slot);
                    if let Some(meta) = self
                        .fast_path
                        .as_ref()
                        .unwrap()
                        .core_to_native
                        .get(next_slot as usize)
                    {
                        prefetch_t0(meta);
                    }
                } else if !next.data.is_null() && next.len >= (FAST_PATH_ETH_IPV4_LEN + 20) as u16 {
                    #[allow(unsafe_code)]
                    // SAFETY: `receive_rx_burst` guarantees `next.data` has
                    // `next.len >= 54` initialized bytes valid for this burst.
                    let next_hdr =
                        unsafe { core::slice::from_raw_parts(next.data, FAST_PATH_ETH_IPV4_LEN + 4) };
                    let next_key = FastPathDemuxKey {
                        peer_ipv4_be: u32::from_ne_bytes([
                            next_hdr[26],
                            next_hdr[27],
                            next_hdr[28],
                            next_hdr[29],
                        ]),
                        wire_ports: u32::from_be_bytes([
                            next_hdr[34],
                            next_hdr[35],
                            next_hdr[36],
                            next_hdr[37],
                        ])
                        .rotate_left(16),
                    };
                    self.endpoint
                        .fast_path_prefetch_demux(next_key, next.rss_hash, 0);
                }
            }

            let slot = slots[i];
            summary.rx_packets += 1;
            self.counters.received += 1;
            let mut rx_classified = false;

            if !slot.data.is_null() && slot.len >= (FAST_PATH_ETH_IPV4_LEN + 20) as u16 {
                #[allow(unsafe_code)]
                // SAFETY: `receive_rx_burst` guarantees `slot.data` points to
                // `slot.len` initialized frame bytes valid until `release_rx_burst`
                // or `promote_rx_slot`, neither of which has run for `slot.slot_token`.
                let frame = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };

                let l2l3_opt = if slot.l4_good {
                    validate_rx_eth_ipv4_tcp(frame, local_mac, local_ipv4_be, slot.l3_good, true)
                } else {
                    validate_rx_eth_ipv4_tcp_sw_l4(
                        frame,
                        local_mac,
                        local_ipv4_be,
                        slot.l3_good,
                        false,
                    )
                };
                if let Some(l2l3) = l2l3_opt
                    && l2l3.tcp_bytes.len() >= 20
                {
                    let wire_ports = u32::from_be_bytes([
                        l2l3.tcp_bytes[0],
                        l2l3.tcp_bytes[1],
                        l2l3.tcp_bytes[2],
                        l2l3.tcp_bytes[3],
                    ])
                    .rotate_left(16);
                    let key = FastPathDemuxKey {
                        peer_ipv4_be: l2l3.peer_ipv4_be,
                        wire_ports,
                    };
                    if let Some(core_slot) =
                        self.endpoint
                            .fast_path_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
                    {
                        rx_classified = true;
                        // A1: flat 32 B lookup — zero touch of 224 B `Endpoint::Slot`,
                        // `core_slots`, or cold `self.connections[conn_slot]`.
                        let core_meta = self.fast_path.as_ref().unwrap().core_to_native[core_slot as usize];
                        if !core_meta.active {
                            core::hint::cold_path();
                            self.fast_path.as_deref_mut().unwrap().stats.rx_slot_fallback += 1;
                        } else {
                            let conn_slot = core_meta.conn_slot as usize;
                            let queue_full = {
                                let fast_path = self.fast_path.as_ref().unwrap();
                                fast_path.pending_fast_rx_count != 0
                                    && fast_path.conn_pending_rx_segs(conn_slot)
                                        >= usize::from(FAST_PATH_MAX_PIPE_FLIGHT)
                            };
                            if queue_full {
                                core::hint::cold_path();
                                self.fast_path.as_deref_mut().unwrap().stats.rx_fallbacks
                                    [FastPathRxFallbackReason::RxQueueDepthLimit.index()] += 1;
                                if !self.sync_conn_fast_state_to_cold_with_reason(
                                    core_slot,
                                    now,
                                    FastPathExitReason::RxFallback,
                                )? && self.fast_path_state_unsynced(core_slot)
                                {
                                    summary.slow_work_pending = true;
                                    i += 1;
                                    continue;
                                }
                            } else {
                                match self.endpoint.fast_path_rx_accept_pipelined(
                                    core_slot,
                                    now_us,
                                    key,
                                    l2l3.tcp_bytes,
                                ) {
                                    FastPathPipeRxOutcome::FastData {
                                        slot: accepted_slot,
                                        payload_offset,
                                        payload_len,
                                        acked_to,
                                        acked_bytes,
                                        in_flight_segs,
                                        need_immediate_ack,
                                    } => {
                                        let frame_payload_off =
                                            FAST_PATH_ETH_IPV4_LEN + usize::from(payload_offset);
                                        debug_assert!(
                                            frame_payload_off + usize::from(payload_len)
                                                <= usize::from(slot.len)
                                        );
                                        let generation = core_meta.generation;
                                        let record = core_meta.record();
                                        if acked_bytes != 0 {
                                            let wake_writer = {
                                                let fast_path = self.fast_path.as_deref_mut().unwrap();
                                                let fifo = &mut fast_path.conn_tx_fifo
                                                    [accepted_slot as usize];
                                                if let Some(ring) = fast_path.retx_ring.as_mut() {
                                                    ring.retire_conn_acked(
                                                        fifo,
                                                        acked_to,
                                                        in_flight_segs,
                                                    );
                                                }
                                                fast_path.write_waiting_live != 0
                                            };
                                            if wake_writer {
                                                core::hint::cold_path();
                                                self.on_fast_path_ack_write_waiting(
                                                    conn_slot,
                                                    accepted_slot,
                                                );
                                            }
                                        }
                                        // Pipelined multi-segment RX within one burst:
                                        // spill the older active slot to `pending_fast_rx`
                                        // while keeping `FAST_PATH_OK` armed!
                                        if self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot]
                                            .is_active()
                                        {
                                            core::hint::cold_path();
                                            self.move_active_fast_rx_to_pending(conn_slot)?;
                                        }
                                        let emit_new_idx = {
                                            let fast_path = self.fast_path.as_deref_mut().unwrap();
                                            // A3: defer `delack_ring` arming until
                                            // `finish_fast_path_rx_burst` for unreplied slots.
                                            if fast_path.delack_ring.live_count() != 0 {
                                                fast_path.clear_delack_slot(accepted_slot);
                                            }
                                            fast_path.fast_rx_slots[conn_slot] = FastRxSlot {
                                                payload_ptr: slot
                                                    .data
                                                    .wrapping_add(frame_payload_off),
                                                generation,
                                                slot_token: slot.slot_token,
                                                payload_len,
                                                frame_payload_off: frame_payload_off as u16,
                                            };
                                            fast_path.active_fast_rx_live += 1;
                                            let existing_bidx =
                                                fast_path.native_to_core[conn_slot].burst_idx;
                                            if existing_bidx == u8::MAX {
                                                let bidx = fast_path.active_fast_rx_count;
                                                fast_path.active_fast_rx[bidx] = ActiveFastRx {
                                                    conn_slot: conn_slot as u32,
                                                    core_slot: accepted_slot,
                                                };
                                                fast_path.native_to_core[conn_slot].burst_idx =
                                                    bidx as u8;
                                                fast_path.active_fast_rx_count = bidx + 1;
                                                if need_immediate_ack {
                                                    fast_path.burst_immediate_ack_mask |= 1u64 << bidx;
                                                }
                                                Ok(bidx)
                                            } else {
                                                let bidx = usize::from(existing_bidx);
                                                if need_immediate_ack {
                                                    fast_path.burst_immediate_ack_mask |= 1u64 << bidx;
                                                }
                                                Err(bidx)
                                            }
                                        };
                                        self.clear_empty_reader_slot(conn_slot);
                                        match emit_new_idx {
                                            Ok(bidx) => {
                                                debug_assert_eq!(bidx, summary.fast_ready);
                                                out_ready[bidx] = FastPathReadyEvent {
                                                    conn_id: ConnId {
                                                        instance: self.instance,
                                                        slot: conn_slot,
                                                        generation,
                                                    },
                                                    record,
                                                    payload_len,
                                                };
                                                summary.fast_ready += 1;
                                            }
                                            Err(bidx) => {
                                                // Deduplicate `out_ready` per connection within
                                                // one burst so epoll never sees duplicate EPOLLIN.
                                                out_ready[bidx].payload_len = out_ready[bidx]
                                                    .payload_len
                                                    .saturating_add(payload_len);
                                            }
                                        }
                                        i += 1;
                                        continue;
                                    }
                                    FastPathPipeRxOutcome::FastPureAck {
                                        slot: accepted_slot,
                                        acked_to,
                                        acked_bytes,
                                        in_flight_segs,
                                    } => {
                                        if acked_bytes != 0 {
                                            let wake_writer = {
                                                let fast_path = self.fast_path.as_deref_mut().unwrap();
                                                let fifo = &mut fast_path.conn_tx_fifo
                                                    [accepted_slot as usize];
                                                if let Some(ring) = fast_path.retx_ring.as_mut() {
                                                    ring.retire_conn_acked(
                                                        fifo,
                                                        acked_to,
                                                        in_flight_segs,
                                                    );
                                                }
                                                fast_path.write_waiting_live != 0
                                            };
                                            if wake_writer {
                                                core::hint::cold_path();
                                                self.on_fast_path_ack_write_waiting(
                                                    conn_slot,
                                                    accepted_slot,
                                                );
                                            }
                                        }
                                        summary.fast_acks += 1;
                                        i += 1;
                                        continue;
                                    }
                                    FastPathPipeRxOutcome::SlowPath(reason) => {
                                        core::hint::cold_path();
                                        self.fast_path.as_deref_mut().unwrap().stats.rx_fallbacks
                                            [reason.index()] += 1;
                                        if !self.sync_conn_fast_state_to_cold_with_reason(
                                            core_slot,
                                            now,
                                            FastPathExitReason::RxFallback,
                                        )? && self.fast_path_state_unsynced(core_slot)
                                        {
                                            // Cold handoff blocked (e.g., memory pressure):
                                            // never feed an unsynced cold `Connection`.
                                            summary.slow_work_pending = true;
                                            i += 1;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Slow/non-fast packet: outline the entire slow/GRO fallback so
            // `BatchSegments` stack frames and register pressure never inflate
            // `drive_fast_path`'s hot loop.
            core::hint::cold_path();
            if !rx_classified {
                self.fast_path.as_deref_mut().unwrap().stats.rx_native_non_fast += 1;
            }
            i += self.drive_fast_path_slow_from_burst(&slots[..received], i, now, &mut summary)?;
        }
        Ok(())
        })();
        if received != 0 {
            self.fast_path.as_deref_mut().unwrap().in_rx_burst_loop = false;
        }
        if let Err(err) = loop_res {
            let release_len = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let n = fast_path.active_rx_burst_len;
                fast_path.active_fast_rx_count = 0;
                fast_path.active_fast_rx_live = 0;
                fast_path.active_rx_burst_len = 0;
                fast_path.burst_replied_mask = 0;
                fast_path.burst_immediate_ack_mask = 0;
                fast_path.burst_signaled_readable = false;
                n
            };
            if release_len != 0 {
                self.io.release_rx_burst(release_len);
            }
            return Err(err);
        }

        // 3b. Drain any queued multi-segment / cwnd-released fast-TX bytes now
        //     that ACKs in this RX burst have opened windows and freed retx slots.
        if !self.fast_path.as_ref().unwrap().unsent_tx_conns.is_empty() {
            let mut unsent_report = DriveReport::default();
            let _ = self.drain_fast_path_unsent_tx(now, RX_BURST_MAX, &mut unsent_report)?;
            if unsent_report.more_work || unsent_report.tx_blocked {
                summary.slow_work_pending = true;
            }
        }

        // 4. O(1) FIFO oldest-bit TX PTO timeout check over `FastPathRetxRing` after
        //    draining the RX burst so already-arrived ACKs retire first.
        //    Gated against exact RFC 8985 §7.2 / RFC 6298 §5.3 `fast_path_flight_pto_deadline`
        //    on the cold path so live progressing pipelined flows never spuriously promote.
        if self.fast_path.as_ref().unwrap().retx_ring.live_count() != 0 {
            let pto_ticks = ticks_from_us(timebase, u64::from(self.fast_path.as_ref().unwrap().min_pto_us));
            let needs_check = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                now >= fast_path.pto_deferred_until
                    && fast_path
                        .retx_ring
                        .as_mut()
                        .is_some_and(|ring| ring.oldest_reached_floor(now, pto_ticks))
            };
            if needs_check {
                core::hint::cold_path();
                let (promoted, pending_blocked) = self.promote_due_fast_path_retx_timeouts(
                    now,
                    pto_ticks,
                    MAX_TIMEOUT_PROMOTIONS_PER_BURST,
                )?;
                summary.timeouts_promoted += promoted;
                if pending_blocked {
                    summary.slow_work_pending = true;
                }
            }
        }
        if summary.timeouts_promoted > 0 {
            summary.slow_work_pending = true;
        }

        // If the burst produced no active fast-RX slots (e.g., pure ACKs and/or
        // promoted slow packets only), bulk-release the burst immediately.
        if received != 0 && self.fast_path.as_ref().is_some_and(|r| r.active_fast_rx_live == 0) {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let burst_len = fast_path.active_rx_burst_len;
            fast_path.active_fast_rx_count = 0;
            fast_path.active_rx_burst_len = 0;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            fast_path.burst_signaled_readable = false;
            fast_path.in_rx_burst_loop = false;
            if burst_len != 0 {
                self.io.release_rx_burst(burst_len);
            }
        }

        if summary.slow_packets != 0 {
            self.collect_core_events_for_drive::<true>();
            if self.fast_path_has_handoff_pending() {
                core::hint::cold_path();
                let _ = self.retry_pending_fast_path_handoffs(now)?;
            }
            self.maintain_connections()?;
        }
        summary.slow_work_pending |= self.fast_path_slow_work_pending(now);
        Ok(summary)
    }

    /// Out-of-line slow/bulk RX fallback for `drive_fast_path`: tries consecutive
    /// same-flow batching (`deliver_burst_slow_run`) when the next slot shares
    /// the 4-tuple, otherwise promotes the single slow slot.
    #[cold]
    #[inline(never)]
    fn drive_fast_path_slow_from_burst(
        &mut self,
        slots: &[RxBurstSlot],
        index: usize,
        now: Instant,
        summary: &mut FastPathDriveSummary,
    ) -> Result<usize> {
        if index + 1 < slots.len()
            && crate::driver::burst_pair_may_batch(slots[index], slots[index + 1])
        {
            // Capture pure-ACK graduation metadata from `slots[index]` BEFORE
            // `deliver_burst_slow_run` promotes or frees any burst slot mbuf
            // (every slot in a same-flow run shares the 4-tuple; never read
            // `slots[..].data` after `deliver_burst_slow_run` returns!).
            let first_slot = slots[index];
            let pure_ack_grad = if !first_slot.data.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `slots[index]` is live and unpromoted prior to
                // `deliver_burst_slow_run`.
                let raw0 = unsafe {
                    core::slice::from_raw_parts(first_slot.data, usize::from(first_slot.len))
                };
                if promoted_tcp_is_pure_ack(raw0) {
                    raw_eth_ipv4_tcp_demux_key(raw0)
                        .map(|key| (key, first_slot.fdir_mark, first_slot.rss_hash))
                } else {
                    None
                }
            } else {
                None
            };
            let consumed = self.deliver_burst_slow_run(slots, index, now, true)?;
            if consumed != 0 {
                if let Some(fast_path) = self.fast_path.as_deref_mut() {
                    fast_path.egress_valid = false;
                }
                if let Some((key, fdir_mark, rss_hash)) = pure_ack_grad {
                    let target_core_slot =
                        self.endpoint.fast_path_demux_lookup(fdir_mark, rss_hash, key);
                    self.maybe_graduate_pure_ack_flow(target_core_slot, Some(key));
                }
                summary.rx_packets += consumed - 1;
                self.counters.received += (consumed - 1) as u64;
                summary.slow_packets += consumed;
                summary.slow_work_pending = true;
                return Ok(consumed);
            }
        }
        self.drive_fast_path_slow_slot(slots[index], now)?;
        summary.slow_packets += 1;
        summary.slow_work_pending = true;
        Ok(1)
    }

    /// Promote a single non-fast packet from the active RX burst and deliver it
    /// through the general slow TCP/IP/ARP ingress pipeline.
    #[cold]
    #[inline(never)]
    fn drive_fast_path_slow_slot(&mut self, slot: RxBurstSlot, now: Instant) -> Result<()> {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.egress_valid = false;
        }
        let (mut promoted, mut packet) =
            match self.io.promote_rx_slot_with_metadata(slot.slot_token) {
                Ok(Some(pair)) => pair,
                Ok(None) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                    ) =>
                {
                    self.drop_received(ntcp::DropReason::DevHdr, &[]);
                    return Ok(());
                }
                Err(e) => return Err(self.stop_with_error(e)),
            };
        self.enforce_frame_budget(&mut promoted);

        // If this slow packet targets a hot connection or one with live TX
        // flights or queued fast-RX frames (e.g., OOO/FIN/RST/options/bad-csum),
        // flush its fast state into cold Endpoint before slow TCP runs.
        let raw_key = raw_eth_ipv4_tcp_demux_key(&promoted);
        let target_core_slot = raw_key.and_then(|key| {
            self.endpoint
                .fast_path_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
        });
        if let Some(core_slot) = target_core_slot {
            let needs_sync = self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
                || self.fast_path.as_ref().is_some_and(|r| {
                    let idx = core_slot as usize;
                    r.is_handoff_pending(core_slot)
                        || r.conn_has_pending_tx(core_slot)
                        || r.conn_has_unsent_tx(core_slot)
                        || r.conn_tx_fifo.get(idx).is_some_and(|f| !f.is_empty())
                        || r.core_to_native
                            .get(idx)
                            .is_some_and(|m| m.active && self.has_fast_path_rx_slot(m.conn_slot as usize))
                });
            if needs_sync
                && !self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    now,
                    FastPathExitReason::RxFallback,
                )?
                && self.fast_path_state_unsynced(core_slot)
            {
                // Cold handoff blocked: drop the incoming frame rather than
                // delivering it to an unsynced cold `Connection`.
                return Ok(());
            }
        }

        if packet.l4_checksum == RxChecksum::Unknown && slot.l4_good {
            packet.l4_checksum = RxChecksum::Good;
        }
        // Only a non-LRO pure ACK can return a connection to an idle clean
        // state (`snd_una == snd_nxt`, empty `RxQueue`); data-bearing bulk RX
        // and LRO packets must never trigger `maybe_graduate_fast_path`.
        let is_pure_ack = packet.tcp_segment_size.is_none() && promoted_tcp_is_pure_ack(&promoted);
        let mut arrival = Some(promoted);
        self.deliver_promoted_frame(now, &packet, &mut arrival)?;

        if is_pure_ack {
            self.maybe_graduate_pure_ack_flow(target_core_slot, raw_key);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn maybe_graduate_pure_ack_flow(
        &mut self,
        target_core_slot: Option<u32>,
        raw_key: Option<FastPathDemuxKey>,
    ) {
        let grad_core = target_core_slot
            .and_then(|core_slot| {
                let cmeta = self
                    .fast_path
                    .as_ref()
                    .and_then(|r| r.core_to_native.get(core_slot as usize).copied())?;
                if !cmeta.active {
                    return None;
                }
                let slot_entry = self.connections.get(cmeta.conn_slot as usize)?;
                if slot_entry.generation != cmeta.generation {
                    return None;
                }
                let conn = slot_entry.value.as_ref()?;
                (!conn.close_requested && !conn.abort_requested && !conn.released)
                    .then_some(conn.core)
            })
            .or_else(|| {
                // First-time graduation on pure ACK (e.g. `delayed_ack_us == 0`,
                // `adaptive_ack` quick phase, or initial batched ACK run before
                // the connection was ever inserted into `fast_path_demux`).
                let key = raw_key?;
                let IpAddr::V4(local_ip) = self.config.local_address else {
                    return None;
                };
                let local_port = (key.wire_ports >> 16) as u16;
                let remote_port = (key.wire_ports & 0xffff) as u16;
                let peer_ip = std::net::Ipv4Addr::from(key.peer_ipv4_be.to_ne_bytes());
                let tuple = ntcp::Tuple {
                    local: std::net::SocketAddr::new(IpAddr::V4(local_ip), local_port),
                    remote: std::net::SocketAddr::new(IpAddr::V4(peer_ip), remote_port),
                };
                let core = self.endpoint.connection_id(tuple)?;
                let cmeta = self
                    .fast_path
                    .as_ref()
                    .and_then(|r| r.core_to_native.get(core.index()).copied())?;
                if !cmeta.active {
                    return None;
                }
                let slot_entry = self.connections.get(cmeta.conn_slot as usize)?;
                if slot_entry.generation != cmeta.generation {
                    return None;
                }
                let conn = slot_entry.value.as_ref()?;
                (!conn.close_requested && !conn.abort_requested && !conn.released)
                    .then_some(conn.core)
            });
        if let Some(core) = grad_core {
            self.clear_conn_reject_logged(core.index());
            self.maybe_graduate_fast_path(core);
        }
    }

    /// Read fast-path RPC request bytes straight from `fast_rx_slots[id.slot]`
    /// (~5 cyc on closed-loop single-segment RPC) and/or `pending_fast_rx[id.slot]`.
    ///
    /// Full-fill contract (POSIX `read()` parity): fills `out` greedily across
    /// any queued overflow frames + the active burst slot so `Some(len)` with
    /// `len < out.len()` guarantees **zero** remaining unread fast-RX bytes for
    /// `id`. Partial reads keep `FAST_PATH_OK` armed and preserve remaining bytes
    /// (and pinned frame truesize) in `pending_fast_rx[id.slot]`.
    #[inline(always)]
    pub fn try_read_fast_rx(&mut self, id: ConnId, out: &mut [u8]) -> Option<usize> {
        if self.stopped || id.instance != self.instance || out.is_empty() {
            return None;
        }
        let fast_path = self.fast_path.as_deref_mut()?;
        if fast_path.active_fast_rx_live == 0 && fast_path.pending_fast_rx_count == 0 {
            return None;
        }
        let meta = fast_path.native_to_core.get_mut(id.slot)?;
        if !meta.active || meta.generation != id.generation {
            return None;
        }

        // Pipelined/overflow queue path: drain copybreak `small_rx` first, then
        // `pending_fast_rx`, then greedily continue into `fast_rx_slots[id.slot]`
        // so `copied == out.len()` whenever any unread bytes remain.
        if fast_path.pending_fast_rx_count != 0 {
            let small = fast_path.small_rx[id.slot];
            if small.is_active() {
                let avail = small.len();
                if out.len() >= avail
                    && fast_path.pending_fast_rx[id.slot].is_empty()
                    && (fast_path.active_fast_rx_live == 0 || !fast_path.fast_rx_slots[id.slot].is_active())
                {
                    let src = fast_path.small_rx_pool.slice(small.pool_slot, small.off, small.end);
                    copy_small_slice(&mut out[..avail], src);
                    fast_path.small_rx[id.slot] = SmallRxEntry::default();
                    fast_path.small_rx_pool.push(small.pool_slot);
                    fast_path.pending_fast_rx_count -= 1;
                    meta.read_cursor_delta += avail as u64;
                    let in_burst = fast_path.active_fast_rx_count != 0
                        && !fast_path.burst_signaled_readable
                        && meta.burst_idx != u8::MAX;
                    if !in_burst
                        && let Some(conn) = self.connections[id.slot].value.as_mut()
                    {
                        conn.pending_events &= !READABLE;
                    }
                    self.clear_empty_reader_slot(id.slot);
                    return Some(avail);
                }
                return self.try_read_fast_rx_queued(id, out);
            }
            if !fast_path.pending_fast_rx[id.slot].is_empty() {
                core::hint::cold_path();
                return self.try_read_fast_rx_queued(id, out);
            }
        }

        // Hot closed-loop path: copy straight out of the active burst's borrowed
        // mbuf without touching cold `self.connections[id.slot]` (A1).
        let slot = &mut fast_path.fast_rx_slots[id.slot];
        if !slot.is_active() || slot.generation != id.generation {
            return None;
        }
        let payload_len = usize::from(slot.payload_len);
        #[allow(unsafe_code)]
        // SAFETY: `slot` is active inside the current RX burst (prior to
        // `release_rx_burst`) and points to `payload_len` initialized payload bytes.
        let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };

        if out.len() >= payload_len {
            out[..payload_len].copy_from_slice(src);
            meta.read_cursor_delta += payload_len as u64;
            slot.clear();
            fast_path.active_fast_rx_live -= 1;
            // `#263` §3.3: release active RX burst mbufs immediately once the
            // last borrowed slot is copied out.
            self.maybe_release_empty_fast_path_rx_burst();
            self.clear_empty_reader_slot(id.slot);
            return Some(payload_len);
        }

        // Partial read of active burst slot: outline to keep hot path tiny.
        core::hint::cold_path();
        Some(self.try_read_fast_rx_partial_slot(id, out))
    }

    #[cold]
    #[inline(never)]
    fn try_read_fast_rx_partial_slot(&mut self, id: ConnId, out: &mut [u8]) -> usize {
        let take = out.len();
        let (slot, copied_tail) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let s = fast_path.fast_rx_slots[id.slot];
            let payload_len = usize::from(s.payload_len);
            #[allow(unsafe_code)]
            // SAFETY: `s` is active inside the current RX burst and `take < payload_len`.
            let src = unsafe { core::slice::from_raw_parts(s.payload_ptr, payload_len) };
            out.copy_from_slice(&src[..take]);
            let rem_len = payload_len - take;
            let copied_tail = if rem_len <= SMALL_RX_BYTES
                && fast_path.pending_fast_rx[id.slot].is_empty()
                && !fast_path.small_rx[id.slot].is_active()
                && let Some(pslot) = fast_path.small_rx_pool.pop()
            {
                let seg_truesize = if fast_path.rx_frame_truesize != 0 {
                    fast_path.rx_frame_truesize
                } else {
                    u32::from(s.payload_len)
                };
                copy_small_slice(fast_path.small_rx_pool.buf_mut(pslot), &src[take..payload_len]);
                fast_path.small_rx[id.slot] = SmallRxEntry {
                    pool_slot: pslot,
                    off: 0,
                    end: rem_len as u16,
                    segs: 1,
                    truesize: seg_truesize,
                };
                fast_path.pending_fast_rx_count += 1;
                true
            } else {
                false
            };
            fast_path.fast_rx_slots[id.slot].clear();
            fast_path.active_fast_rx_live -= 1;
            fast_path.native_to_core[id.slot].read_cursor_delta += take as u64;
            (s, copied_tail)
        };
        let in_burst = {
            let fast_path = self.fast_path.as_ref().unwrap();
            fast_path.active_fast_rx_count != 0
                && !fast_path.burst_signaled_readable
                && fast_path.native_to_core[id.slot].burst_idx != u8::MAX
        };
        if copied_tail {
            self.maybe_release_empty_fast_path_rx_burst();
            if !in_burst
                && let Some(conn) = self.connections[id.slot].value.as_mut()
            {
                conn.pending_events |= READABLE;
                self.ready.push(id.slot);
            }
            self.clear_empty_reader_slot(id.slot);
            return take;
        }
        let tail = self.promote_partial_fast_rx_frame(slot, take);
        // `#263` §3.3: release active RX burst mbufs AFTER `promote_partial_fast_rx_frame`
        // finishes reading/promoting `slot`.
        self.maybe_release_empty_fast_path_rx_burst();
        if let Some(frame) = tail
            && !frame.is_empty()
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let was_active = fast_path.conn_has_pending_rx(id.slot);
            fast_path.pending_fast_rx[id.slot].push_back(frame);
            if !was_active {
                fast_path.pending_fast_rx_count += 1;
            }
            if !in_burst
                && let Some(conn) = self.connections[id.slot].value.as_mut()
            {
                conn.pending_events |= READABLE;
                self.ready.push(id.slot);
            }
        }
        self.clear_empty_reader_slot(id.slot);
        take
    }

    /// Greedy full-fill read across copybreak `small_rx[id.slot]`,
    /// `pending_fast_rx[id.slot]`, and `fast_rx_slots[id.slot]` in strict TCP
    /// stream order.
    #[inline(never)]
    fn try_read_fast_rx_queued(&mut self, id: ConnId, out: &mut [u8]) -> Option<usize> {
        let mut copied = 0usize;
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let had_pending = fast_path.conn_has_pending_rx(id.slot);
            let small = &mut fast_path.small_rx[id.slot];
            if small.is_active() {
                let avail = small.len();
                let take = avail.min(out.len());
                let pslot = small.pool_slot;
                let off = small.off;
                copy_small_slice(
                    &mut out[..take],
                    fast_path.small_rx_pool.slice(pslot, off, off + take as u16),
                );
                copied += take;
                if take == avail {
                    *small = SmallRxEntry::default();
                    fast_path.small_rx_pool.push(pslot);
                } else {
                    small.off = off + take as u16;
                }
            }
            if copied < out.len() {
                let q = &mut fast_path.pending_fast_rx[id.slot];
                while copied < out.len() {
                    let Some(front) = q.frames.front_mut() else {
                        break;
                    };
                    let rem = out.len() - copied;
                    let flen = front.len();
                    if flen <= rem {
                        out[copied..copied + flen].copy_from_slice(&front[..flen]);
                        copied += flen;
                        let _ = q.pop_front();
                    } else {
                        out[copied..copied + rem].copy_from_slice(&front[..rem]);
                        front.advance(rem);
                        q.bytes -= rem;
                        copied += rem;
                        break;
                    }
                }
            }
            if had_pending && !fast_path.conn_has_pending_rx(id.slot) {
                fast_path.pending_fast_rx_count -= 1;
            }
        }

        // If `out` still has room and the active burst slot belongs to `id`,
        // continue filling seamlessly so `copied == out.len()` whenever any
        // unread fast-RX bytes remain.
        if copied < out.len() {
            let slot_opt = {
                let fast_path = self.fast_path.as_ref().unwrap();
                let s = fast_path.fast_rx_slots[id.slot];
                (s.is_active() && s.generation == id.generation).then_some(s)
            };
            if let Some(slot) = slot_opt {
                let rem = out.len() - copied;
                let payload_len = usize::from(slot.payload_len);
                #[allow(unsafe_code)]
                // SAFETY: `slot` is active inside the current RX burst.
                let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
                if payload_len <= rem {
                    out[copied..copied + payload_len].copy_from_slice(src);
                    copied += payload_len;
                    {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        fast_path.fast_rx_slots[id.slot].clear();
                        fast_path.active_fast_rx_live -= 1;
                    }
                    self.maybe_release_empty_fast_path_rx_burst();
                } else {
                    out[copied..copied + rem].copy_from_slice(&src[..rem]);
                    copied += rem;
                    let tail_len = payload_len - rem;
                    let copied_tail = {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        let ok = if tail_len <= SMALL_RX_BYTES
                            && fast_path.pending_fast_rx[id.slot].is_empty()
                            && !fast_path.small_rx[id.slot].is_active()
                            && let Some(pslot) = fast_path.small_rx_pool.pop()
                        {
                            let seg_truesize = if fast_path.rx_frame_truesize != 0 {
                                fast_path.rx_frame_truesize
                            } else {
                                u32::from(slot.payload_len)
                            };
                            copy_small_slice(
                                fast_path.small_rx_pool.buf_mut(pslot),
                                &src[rem..payload_len],
                            );
                            fast_path.small_rx[id.slot] = SmallRxEntry {
                                pool_slot: pslot,
                                off: 0,
                                end: tail_len as u16,
                                segs: 1,
                                truesize: seg_truesize,
                            };
                            fast_path.pending_fast_rx_count += 1;
                            true
                        } else {
                            false
                        };
                        fast_path.fast_rx_slots[id.slot].clear();
                        fast_path.active_fast_rx_live -= 1;
                        ok
                    };
                    if copied_tail {
                        self.maybe_release_empty_fast_path_rx_burst();
                    } else {
                        let tail = self.promote_partial_fast_rx_frame(slot, rem);
                        self.maybe_release_empty_fast_path_rx_burst();
                        if let Some(tail) = tail
                            && !tail.is_empty()
                        {
                            let fast_path = self.fast_path.as_deref_mut().unwrap();
                            let was_active = fast_path.conn_has_pending_rx(id.slot);
                            fast_path.pending_fast_rx[id.slot].push_back(tail);
                            if !was_active {
                                fast_path.pending_fast_rx_count += 1;
                            }
                        }
                    }
                }
            }
        }

        if copied == 0 {
            return None;
        }
        let (still_unread, in_burst) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.native_to_core[id.slot].read_cursor_delta += copied as u64;
            let unread = fast_path.conn_has_pending_rx(id.slot)
                || (fast_path.fast_rx_slots[id.slot].is_active()
                    && fast_path.fast_rx_slots[id.slot].generation == id.generation);
            let burst = fast_path.active_fast_rx_count != 0
                && !fast_path.burst_signaled_readable
                && fast_path.native_to_core[id.slot].burst_idx != u8::MAX;
            (unread, burst)
        };
        if !in_burst
            && let Some(conn) = self.connections[id.slot].value.as_mut()
        {
            if still_unread {
                conn.pending_events |= READABLE;
                self.ready.push(id.slot);
            } else {
                conn.pending_events &= !READABLE;
            }
        }
        self.clear_empty_reader_slot(id.slot);
        Some(copied)
    }

    /// Promote the unread tail `[consumed..]` of a partially-read active burst
    /// `FastRxSlot` into an owned `RxFrame`, zero-copy preserving DPDK mbuf
    /// truesize on fixed-pool backends and exact payload truesize on copy backends.
    #[cold]
    #[inline(never)]
    fn promote_partial_fast_rx_frame(&mut self, slot: FastRxSlot, consumed: usize) -> Option<RxFrame> {
        let payload_len = usize::from(slot.payload_len);
        let payload_off = usize::from(slot.frame_payload_off);
        debug_assert!(consumed < payload_len);
        if self.io.rx_frame_truesize().is_some() {
            match self.io.promote_rx_slot(slot.slot_token) {
                Ok(Some(mut frame)) => {
                    if payload_off + payload_len <= frame.len() {
                        frame.advance(payload_off + consumed);
                        frame.truncate(payload_len - consumed);
                        return Some(frame);
                    }
                    // Ownership already transferred out of the burst slot:
                    // never fall through to dereference `slot.payload_ptr`.
                    return None;
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = self.stop_with_error(error);
                    return None;
                }
            }
        }
        #[allow(unsafe_code)]
        // SAFETY: `slot.payload_ptr` is valid inside the active burst and was
        // not freed above.
        let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
        let mut tail = RxFrame::copy_from_slice(src);
        tail.advance(consumed);
        Some(tail)
    }

    /// Fast-path write with per-connection multi-slot same-turn coalescing
    /// (`192 × min(hot.mss, FAST_PATH_RETX_SLOT_BYTES)`) and multi-segment / GSO
    /// streaming support.
    ///
    /// - **Idle-direct (`!hot.has_flight()`, `<= 1 MSS`)**: emits immediately
    ///   without touching the coalescing pool (zero added latency and zero extra
    ///   copy on closed-loop and single-flight open-loop RPC).
    /// - **Pipelined (`hot.has_flight()`, `<= 1 MSS`)**: packs writes per
    ///   connection across round-robin event-loop connection switches (and
    ///   monotonic tick advances) up to full MSS (`min(hot.mss, FAST_PATH_RETX_SLOT_BYTES)`)
    ///   into a boxed 192-slot pool, flushing into one wire packet and one
    ///   `FastPathRetxRing` slot on MSS fill, `flush_fast_path_tx`,
    ///   `finish_fast_path_rx_burst`, pool-full eviction, or any per-conn
    ///   slow-path boundary.
    /// - **Multi-segment (`> 1 MSS`, paced, or queued unsent)**: buffers up to
    ///   available send-buffer space and drains ordered segments / hardware GSO
    ///   aggregates while enforcing exact `cwnd`, peer window, pacing, Nagle, and
    ///   SWS bounds.
    ///
    /// Returns:
    /// - `None` when the write or connection is ineligible for the fast path
    ///   (with exact per-reason diagnostic counter recorded in [`FastPathStats`]).
    /// - `Some(Ok(n))` when `n` bytes (`1 <= n <= data.len()`) were accepted on
    ///   the fast path; may accept only a prefix and return `Ok(n)` when
    ///   send-buffer capacity is tight.
    /// - `Some(Err(err))` on a fatal backend error (which stops the network).
    pub fn try_write_fast_path(
        &mut self,
        id: ConnId,
        data: &[u8],
        now: Instant,
    ) -> Option<Result<usize>> {
        if self.stopped || data.is_empty() || id.instance != self.instance {
            return None;
        }
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return None;
        };
        // A1: flat 32 B lookup — zero touch of cold `self.connections[id.slot]`.
        let (core_slot, pending_idx) = {
            let Some(meta) = fast_path.native_to_core.get(id.slot) else {
                fast_path.stats.tx_fallbacks[FastPathTxFallbackReason::SlotNotFast.index()] += 1;
                return None;
            };
            if !meta.active || meta.generation != id.generation {
                fast_path.stats.tx_fallbacks[FastPathTxFallbackReason::SlotNotFast.index()] += 1;
                return None;
            }
            (meta.core_slot, meta.pending_tx_idx)
        };

        // Fast pipelined append when this connection already owns an active
        // coalescing slot in the per-turn pool (never taken on idle-direct RPC).
        if pending_idx != u8::MAX {
            let slot_idx = usize::from(pending_idx);
            if now < self.now {
                core::hint::cold_path();
                if let Err(err) = self.flush_pending_fast_path_tx_slot(slot_idx) {
                    return Some(Err(err));
                }
                self.fast_path.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
                return None;
            }
            let pmeta = &mut fast_path.pending_tx_meta[slot_idx];
            let pend_len = usize::from(pmeta.len);
            let max_len = usize::from(pmeta.max_len);
            let new_len = pend_len + data.len();
            if new_len <= max_len {
                copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len], data);
                pmeta.len = new_len as u16;
                pmeta.last_now = pmeta.last_now.max(now);
                fast_path.stats.tx_fast_writes += 1;
                if new_len == max_len
                    && let Err(err) = self.flush_pending_fast_path_tx_slot(slot_idx)
                {
                    return Some(Err(err));
                }
                return Some(Ok(data.len()));
            }
            if let Err(err) = self.flush_pending_fast_path_tx_slot(slot_idx) {
                return Some(Err(err));
            }
        }

        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if data.len() > FAST_PATH_RETX_SLOT_BYTES
            || fast_path.conn_has_unsent_tx(core_slot)
            || self.endpoint.fast_path_has_pacing()
        {
            return self.try_write_fast_path_multi(id, core_slot, data, now);
        }
        if now < self.now {
            core::hint::cold_path();
            fast_path.stats.tx_slow_queue_busy += 1;
            return None;
        }
        if !self.fast_path_drive_active {
            self.set_fast_path_active(true);
        }
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        // A4: burst-hoisted egress check (validated once per burst in `drive_fast_path`;
        // cold fallback refreshes here if caller writes before `drive_fast_path`).
        if !fast_path.egress_valid {
            core::hint::cold_path();
            let valid = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.egress_valid = valid;
            if !valid {
                fast_path.stats.tx_egress_not_ready += 1;
                return None;
            }
        }

        // Early 1-CL hot-record pre-validation BEFORE `advance_clock` /
        // `cached_now_us`: avoids ~56+ cyc/req wasted clock work on cold
        // fallbacks and computes the exact coalescing ceiling `max_room` once
        // for the connection's coalescing slot.
        let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot) else {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::SlotNotFast.index()] += 1;
            return None;
        };
        if !hot.fast_ok() || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot) {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::SlotNotFast.index()] += 1;
            return None;
        }

        // Idle-direct path (0 bytes in flight) OR pin-and-bypass when all 192
        // coalescing slots are already occupied by other active connections
        // (avoids FIFO/Belady thrashing when >192 connections round-robin in
        // one burst while keeping all 192 pinned connections coalescing to MSS).
        let nodelay = (self.fast_path.as_ref().unwrap().conn_fast_path_flags[core_slot as usize]
            & FAST_PATH_CONN_NODELAY)
            != 0;
        let has_flight = hot.has_flight();
        let hot_mss = usize::from(hot.mss);
        if !has_flight
            || usize::from(self.fast_path.as_ref().unwrap().pending_tx_live) >= FAST_PATH_PENDING_TX_SLOTS
        {
            // `#270` #7: Nagle guard (RFC 896) on pin-and-bypass sub-MSS write while in flight.
            if has_flight && !nodelay && data.len() < hot_mss {
                core::hint::cold_path();
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
                return None;
            }
            if now != self.now
                && advance_clock(
                    &mut self.endpoint,
                    &mut self.empty_reader,
                    &mut self.now,
                    now,
                )
                .is_err()
            {
                core::hint::cold_path();
                self.fast_path.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
                return None;
            }
            return self.emit_fast_path_tx(id, core_slot, data, now);
        }

        let max_coalesce = usize::from(hot.mss).min(FAST_PATH_RETX_SLOT_BYTES);
        if data.len() > max_coalesce {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::PayloadLenInvalid.index()] += 1;
            return None;
        }
        if hot.neigh_id == FAST_PATH_NONE_U16 {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::NoEgress.index()] += 1;
            return None;
        }
        let in_flight = if hot.tx_slot == FAST_PATH_NONE_U16 {
            1
        } else {
            hot.tx_slot & PIPE_SLOT_COUNT_MASK
        };
        let cc_active = hot.tx_slot != FAST_PATH_NONE_U16 && (hot.tx_slot & PIPE_SLOT_CC_ACTIVE) != 0;
        let max_room = if in_flight != 0 || cc_active {
            if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
                core::hint::cold_path();
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
                return None;
            }
            let peer_shift = (hot.hot_flags >> ntcp::FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
            let snd_wnd = u32::from(hot.peer_wnd_wire) << peer_shift;
            let send_cap = self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize];
            let eff_wnd = snd_wnd.min(send_cap);
            let avail = eff_wnd.saturating_sub(hot.flight_bytes()) as usize;
            if data.len() > avail {
                core::hint::cold_path();
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
                return None;
            }
            max_coalesce.min(avail)
        } else {
            max_coalesce
        };
        let hot_last_tx_us = hot.last_tx_us;
        let hot_rto_16us = hot.rto_16us;

        if now != self.now
            && advance_clock(
                &mut self.endpoint,
                &mut self.empty_reader,
                &mut self.now,
                now,
            )
            .is_err()
        {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
            return None;
        }

        let timebase = self.config.tcp.connection.timebase;
        let now_us = self.fast_path.as_deref_mut().unwrap().cached_now_us(now, timebase);
        let idle_16us = now_us.wrapping_sub(hot_last_tx_us) >> 4;
        if idle_16us >= u32::from(hot_rto_16us) {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::IdleRestart.index()] += 1;
            return None;
        }

        // Pre-check `FastPathRetxRing` wrap collision BEFORE committing bytes into
        // the coalescing pool or mutating `HotFastPathConn`.
        if let Some(evicted_core_slot) = self
            .fast_path
            .as_ref()
            .unwrap()
            .retx_ring
            .as_ref()
            .and_then(|r| r.next_slot_occupied())
        {
            core::hint::cold_path();
            if !self.handle_retx_ring_wrap_eviction(evicted_core_slot, core_slot) {
                return None;
            }
        }

        if data.len() == max_room {
            // `#270` #7: Nagle guard (RFC 896) when tight peer window (`avail < mss`)
            // makes `data.len() == max_room < hot_mss` while data is in flight.
            if !nodelay && data.len() < hot_mss {
                core::hint::cold_path();
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
                return None;
            }
            // Exact full coalesced packet or tight window boundary: emit
            // directly without an extra copy through the coalescing pool.
            return self.emit_fast_path_tx(id, core_slot, data, now);
        }

        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let Some(slot_idx) = fast_path.alloc_free_pending_tx_slot() else {
            if !nodelay && data.len() < hot_mss {
                return None;
            }
            return self.emit_fast_path_tx(id, core_slot, data, now);
        };
        debug_assert!(slot_idx < FAST_PATH_PENDING_TX_SLOTS);
        copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx], data);
        fast_path.pending_tx_meta[slot_idx] = PendingTxMeta {
            generation: id.generation,
            last_now: now,
            conn_slot: id.slot as u32,
            core_slot,
            len: data.len() as u16,
            max_len: max_room as u16,
        };
        fast_path.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
        fast_path.pending_tx_live += 1;
        fast_path.native_to_core[id.slot].pending_tx_idx = slot_idx as u8;
        fast_path.stats.tx_fast_writes += 1;
        Some(Ok(data.len()))
    }

    /// Emit one pre-validated fast-path RPC TX packet (`1..=FAST_PATH_RETX_SLOT_BYTES`)
    /// through 2-step `fast_path_tx_reply_prepare_pipelined` -> `transmit_fast_path_copy_staged`
    /// -> `fast_path_tx_reply_commit_pipelined` + `FastPathRetxRing`.
    fn emit_fast_path_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> Option<Result<usize>> {
        match self.emit_fast_path_tx_outcome(id, core_slot, data, now) {
            Ok(FastTxEmit::Submitted | FastTxEmit::QueuedUnsent(_)) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                Some(Ok(data.len()))
            }
            Ok(FastTxEmit::HandedOffToCold(_)) => Some(Ok(data.len())),
            Ok(FastTxEmit::FallbackToCold) => None,
            Err(err) => Some(Err(err)),
        }
    }

    /// Core 2-step fast-TX emitter (`#270` #1): prepares the TCP header read-only
    /// via `fast_path_tx_reply_prepare_pipelined`, validates the egress prefix, and calls
    /// `transmit_fast_path_copy_staged` BEFORE mutating `HotFastPathConn` or `FastPathRetxRing`.
    /// Commits via `fast_path_tx_reply_commit_pipelined` + `alloc_slot_for_conn` ONLY on
    /// `Ok(TxOutcome::Submitted)`; on `WouldBlock`/`Rejected`/missing prefix drops
    /// the uncommitted token and returns `Ok(FastTxEmit::FallbackToCold)` cleanly.
    fn emit_fast_path_tx_outcome(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> Result<FastTxEmit> {
        if !self.fast_path.as_ref().unwrap().egress_valid {
            core::hint::cold_path();
            let valid = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.egress_valid = valid;
            if !valid {
                fast_path.stats.tx_egress_not_ready += 1;
                return Ok(FastTxEmit::FallbackToCold);
            }
        }
        // Ensure `FastPathRetxRing` is allocated BEFORE mutating `HotFastPathConn`.
        if self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .retx_ring
            .get_or_init()
            .is_err()
        {
            core::hint::cold_path();
            return Ok(FastTxEmit::FallbackToCold);
        }
        // Pre-check `FastPathRetxRing` wrap collision BEFORE mutating `HotFastPathConn`:
        // evicts any other connection's full FIFO cleanly, or falls back safely
        // if the ring wrapped onto this same connection's still-live flight.
        if let Some(evicted_core_slot) = self
            .fast_path
            .as_ref()
            .unwrap()
            .retx_ring
            .as_ref()
            .and_then(|r| r.next_slot_occupied())
        {
            core::hint::cold_path();
            if !self.handle_retx_ring_wrap_eviction(evicted_core_slot, core_slot) {
                return Ok(FastTxEmit::FallbackToCold);
            }
        }

        let (unread_rx_truesize, unread_rx_segs) =
            self.fast_path_unread_rx_accounting(id.slot, id.generation);

        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let (now_us, ts_tick) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            (
                fast_path.cached_now_us(now, timebase),
                fast_path.cached_ts_tick(now, timebase, granularity),
            )
        };

        // A4: single 66 B frame header buffer — write TCP header directly into
        // `[34..66]` and Eth+IPv4 directly into `[0..34]`, read-only until submit succeeds.
        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let prepared = {
            let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
                .try_into()
                .expect("exact 32 B TCP header region");
            match self.endpoint.fast_path_tx_reply_prepare_pipelined(
                core_slot,
                now_us,
                ts_tick,
                data.len() as u16,
                unread_rx_truesize,
                unread_rx_segs,
                tcp_hdr,
            ) {
                Ok(p) => p,
                Err(FastPathTxFallbackReason::CwndOrWindowLimited) => {
                    core::hint::cold_path();
                    return self.queue_cwnd_limited_fast_tx(id, core_slot, data, now);
                }
                Err(reason) => {
                    core::hint::cold_path();
                    self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
                    return Ok(FastTxEmit::FallbackToCold);
                }
            }
        };

        let tcp_len = usize::from(prepared.tcp_header_len);
        // A4: burst-hoisted unchecked egress prefix lookup BEFORE any commit.
        let Some(prefix) = self.host.fast_path_egress_table_unchecked().get(prepared.neigh_id) else {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            return Ok(FastTxEmit::FallbackToCold);
        };

        let ip_total_len = (20 + tcp_len + data.len()) as u16;
        {
            let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut frame_hdr[..FAST_PATH_ETH_IPV4_LEN])
                .try_into()
                .expect("exact 34 B L2+L3 header");
            emit_tx_eth_ipv4_34b(prefix, prepared.ipv4_dst_be, ip_total_len, l2l3);
        }
        let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;

        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        if !tcp_csum_offload {
            complete_tcp_checksum_from_pseudo(&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len], data);
        }

        let ipv4_csum_offload = self.fast_path.as_ref().unwrap().tx_ipv4_offload;
        if !ipv4_csum_offload {
            let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
            let csum = ipv4_header_checksum_20b(ip_hdr);
            frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
        }

        let mut result = self.io.transmit_fast_path_copy_staged(
            &frame_hdr[..hdr_len],
            data,
            FastPathTxFlags {
                ipv4_checksum_offload: ipv4_csum_offload,
                tcp_checksum_offload: tcp_csum_offload,
            },
        );
        if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload = false;
            let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
            let csum = ipv4_header_checksum_20b(ip_hdr);
            frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
            result = self.io.transmit_fast_path_copy_staged(
                &frame_hdr[..hdr_len],
                data,
                FastPathTxFlags {
                    ipv4_checksum_offload: false,
                    tcp_checksum_offload: tcp_csum_offload,
                },
            );
        }

        match result {
            Ok(TxOutcome::Submitted) => {
                // Backend accepted the frame: commit `HotFastPathConn` + `FastPathRetxRing`.
                let _ = self.endpoint.fast_path_tx_reply_commit_pipelined(prepared);
                count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                self.counters.transmitted += 1;
                let tx_mark = match self.tx_completion {
                    ntcp_io::TxCompletion::Counter => self.tx_submitted,
                    _ => self.tx_epoch,
                };
                let should_flush = {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    // A3: mark burst slot replied; skip `delack_ring` unless nonempty.
                    fast_path.mark_burst_conn_done(id.slot);
                    if fast_path.delack_ring.live_count() != 0 {
                        fast_path.clear_delack_slot(core_slot);
                    }
                    let fifo = &mut fast_path.conn_tx_fifo[core_slot as usize];
                    let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                    let _slot = ring.alloc_slot_for_conn(
                        fifo,
                        core_slot,
                        now,
                        prepared.seq_start,
                        prepared.seq_end,
                        data,
                    );
                    let meta = &mut fast_path.native_to_core[id.slot];
                    meta.tx_mark = tx_mark;
                    meta.fast_tx_dirty = true;
                    fast_path.stats.tx_fast_wire_packets += 1;
                    fast_path.tx_staged_since_flush += 1;
                    fast_path.tx_staged_since_flush >= fast_path.tx_flush_threshold
                };
                if should_flush {
                    let _ = self.flush_fast_path_staged_only()?;
                }
                Ok(FastTxEmit::Submitted)
            }
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected)
            | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                // Drop uncommitted `prepared` token: `HotFastPathConn` was never
                // mutated, `snd_nxt` never advanced, and no spurious RTO was
                // armed. Cold path handles `tx_pending` / `reject_local_output`.
                core::hint::cold_path();
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                Ok(FastTxEmit::FallbackToCold)
            }
            Err(TransmitError::Other(io_err)) => {
                core::hint::cold_path();
                Err(self.stop_with_error(io_err))
            }
        }
    }

    /// Cold handler for `CwndOrWindowLimited` in single-segment fast-path TX:
    /// when peer window is non-zero and `SO_SNDBUF` / memory allows, queues
    /// `data` into `conn_unsent_tx` and drains up to 1 partial `cwnd`-fitting
    /// segment on the fast path instead of evicting the connection to cold TCP.
    #[cold]
    #[inline(never)]
    fn queue_cwnd_limited_fast_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> Result<FastTxEmit> {
        let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot).copied() else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        };
        let open = self
            .connections
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);
        // Zero-window persist requires cold TCP's persist timer.
        if !open || !hot.fast_ok() || hot.peer_wnd_wire == 0 {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        }
        let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
        let used_after = (hot.flight_bytes() as usize)
            .saturating_add(unsent_len)
            .saturating_add(data.len());
        let mut send_cap =
            self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
        if used_after > send_cap
            && let Some(new_cap) = self
                .endpoint
                .fast_path_maybe_expand_send(core_slot, unsent_len.saturating_add(data.len()))
        {
            self.fast_path.as_deref_mut().unwrap().conn_send_cap[core_slot as usize] = new_cap;
            send_cap = new_cap as usize;
        }
        let mem_need = self
            .fast_path
            .as_ref()
            .unwrap()
            .unsent_tx_total_bytes
            .saturating_add(data.len())
            .saturating_add(hot.flight_bytes() as usize);
        if used_after > send_cap || !self.endpoint.fast_path_tx_memory_ok(mem_need) {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        }
        if !self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .push_unsent_tx(id, core_slot, data, now)
        {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        }
        // Emit at most 1 partial segment immediately if `cwnd` has partial room,
        // respecting 1-frame caller transmit budgets.
        let drain = self.drain_fast_path_tx_conn(id, core_slot, now, 1)?;
        if drain.fallback_to_cold {
            let _ = self.flush_fast_path_staged_only()?;
            let _ = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(FastTxEmit::HandedOffToCold(drain.submissions));
        }
        Ok(FastTxEmit::QueuedUnsent(drain.submissions))
    }

    /// Inline 1-branch guard: flush all active buffered coalesced fast-TX slots.
    #[inline(always)]
    pub(crate) fn flush_pending_fast_path_tx_if_any(&mut self) -> Result<()> {
        if self.fast_path.as_ref().is_some_and(|r| r.pending_tx_live != 0) {
            let _ = self.flush_pending_fast_path_tx_budgeted(usize::MAX)?;
        }
        Ok(())
    }

    /// Drain up to `max_tx` wire transmissions from the per-turn coalescing pool.
    /// Re-reads `pending_tx_mask` on every iteration so any wrap-eviction cold
    /// handoff that clears another connection's slot is never double-flushed.
    #[inline(never)]
    fn flush_pending_fast_path_tx_budgeted(&mut self, max_tx: usize) -> Result<usize> {
        let mut emitted = 0usize;
        while emitted < max_tx
            && let Some(slot_idx) = self
                .fast_path
                .as_deref()
                .and_then(FastPathState::first_live_pending_tx_slot)
        {
            match self.flush_pending_fast_path_tx_slot_outcome(slot_idx)? {
                FastTxEmit::Submitted => emitted += 1,
                FastTxEmit::QueuedUnsent(n) | FastTxEmit::HandedOffToCold(n) => emitted += n,
                FastTxEmit::FallbackToCold => {}
            }
        }
        Ok(emitted)
    }

    /// Flush one coalescing slot (`slot_idx`) through [`Self::emit_fast_path_tx`],
    /// falling back cleanly to cold TCP if the fast emitter refuses (100%
    /// zero-data-loss invariant).
    ///
    /// Kept in hot `.text` (NOT `#[cold]`) for pipelined workloads, and marked
    /// `#[inline(never)]` so its `FAST_PATH_RETX_SLOT_BYTES` (1,460 B) staging buffer
    /// never inflates `try_write_fast_path`'s stack frame on idle-direct calls.
    #[inline(never)]
    fn flush_pending_fast_path_tx_slot(&mut self, slot_idx: usize) -> Result<()> {
        let Some(conn_slot) = self.fast_path.as_ref().and_then(|r| {
            ((r.pending_tx_mask[slot_idx >> 6] & (1u64 << (slot_idx & 63))) != 0)
                .then_some(r.pending_tx_meta[slot_idx].conn_slot as usize)
        }) else {
            return Ok(());
        };
        let mut cur_slot = slot_idx;
        for _ in 0..2 {
            let _ = self.flush_pending_fast_path_tx_slot_outcome(cur_slot)?;
            let next = self
                .fast_path
                .as_ref()
                .and_then(|r| r.native_to_core.get(conn_slot))
                .map_or(u8::MAX, |m| m.pending_tx_idx);
            if next == u8::MAX {
                break;
            }
            cur_slot = usize::from(next);
        }
        Ok(())
    }

    #[inline(never)]
    fn flush_pending_fast_path_tx_slot_outcome(&mut self, slot_idx: usize) -> Result<FastTxEmit> {
        let mut local = core::mem::MaybeUninit::<[u8; FAST_PATH_PENDING_TX_BUF_BYTES]>::uninit();
        let (id, core_slot, len, pending_now) = {
            let Some(fast_path) = self.fast_path.as_deref_mut() else {
                return Ok(FastTxEmit::FallbackToCold);
            };
            if (fast_path.pending_tx_mask[slot_idx >> 6] & (1u64 << (slot_idx & 63))) == 0 {
                return Ok(FastTxEmit::FallbackToCold);
            }
            let pmeta = fast_path.pending_tx_meta[slot_idx];
            let len = usize::from(pmeta.len);
            if len == 0 {
                fast_path.clear_pending_tx_slot(slot_idx);
                return Ok(FastTxEmit::FallbackToCold);
            }
            let id = ConnId {
                instance: self.instance,
                slot: pmeta.conn_slot as usize,
                generation: pmeta.generation,
            };
            let core_slot = pmeta.core_slot;
            let pending_now = pmeta.last_now;
            #[allow(unsafe_code)]
            // SAFETY: `len <= FAST_PATH_PENDING_TX_BUF_BYTES`; `pending_tx_bufs[slot_idx][..len]`
            // is initialized and disjoint from stack-local `local`.
            unsafe {
                ptr::copy_nonoverlapping(
                    fast_path.pending_tx_bufs[slot_idx].as_ptr(),
                    local.as_mut_ptr().cast::<u8>(),
                    len,
                );
            }
            // Clear pending state BEFORE emitting so re-entrant cold sync or
            // backend auto-flush can never double-emit or reverse byte order.
            fast_path.clear_pending_tx_slot(slot_idx);
            (id, core_slot, len, pending_now)
        };
        if self.stopped {
            return Ok(FastTxEmit::FallbackToCold);
        }
        #[allow(unsafe_code)]
        // SAFETY: `local[..len]` was just initialized above.
        let payload = unsafe { core::slice::from_raw_parts(local.as_ptr().cast::<u8>(), len) };
        let tx_now = self.now.max(pending_now);
        if tx_now != self.now
            && let Err(error) = advance_clock(
                &mut self.endpoint,
                &mut self.empty_reader,
                &mut self.now,
                tx_now,
            )
        {
            if matches!(
                error,
                Error::Tcp(ntcp::EndpointError::Connection(
                    ntcp::Error::AmbiguousTimeJump
                ))
            ) {
                return Err(self.stop_with_cause(error));
            }
            self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, self.now)?;
            return Ok(FastTxEmit::FallbackToCold);
        }
        let chunk_cap = self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .map_or(FAST_PATH_RETX_SLOT_BYTES, |h| {
                usize::from(h.mss).min(FAST_PATH_RETX_SLOT_BYTES)
            })
            .max(1);
        let chunk = len.min(chunk_cap);
        // `#263` §3.1 P0 defensive Nagle guard (RFC 896): never emit a sub-MSS
        // segment while unacked data is in flight when Nagle is enabled; hand
        // off cleanly to cold `SendBuffer` so cold Nagle holds until ACK/MSS.
        let nagle_blocks = {
            let fast_path = self.fast_path.as_ref().unwrap();
            (fast_path.conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY) == 0
                && self
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.has_flight() && chunk < usize::from(h.mss))
        };
        if nagle_blocks {
            core::hint::cold_path();
            self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, tx_now)?;
            return Ok(FastTxEmit::FallbackToCold);
        }
        match self.emit_fast_path_tx_outcome(id, core_slot, &payload[..chunk], tx_now)? {
            FastTxEmit::Submitted => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    if let Some(tail_slot) = fast_path.alloc_free_pending_tx_slot() {
                        copy_small_slice(&mut fast_path.pending_tx_bufs[tail_slot], tail);
                        fast_path.pending_tx_meta[tail_slot] = PendingTxMeta {
                            generation: id.generation,
                            last_now: tx_now,
                            conn_slot: id.slot as u32,
                            core_slot,
                            len: tail.len() as u16,
                            max_len: chunk_cap as u16,
                        };
                        fast_path.pending_tx_mask[tail_slot >> 6] |= 1u64 << (tail_slot & 63);
                        fast_path.pending_tx_live += 1;
                        fast_path.native_to_core[id.slot].pending_tx_idx = tail_slot as u8;
                    } else {
                        self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, tail, tx_now)?;
                    }
                }
                Ok(FastTxEmit::Submitted)
            }
            FastTxEmit::QueuedUnsent(n) => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    match self.queue_cwnd_limited_fast_tx(id, core_slot, tail, tx_now)? {
                        FastTxEmit::QueuedUnsent(n2) => return Ok(FastTxEmit::QueuedUnsent(n + n2)),
                        FastTxEmit::HandedOffToCold(n2) => {
                            return Ok(FastTxEmit::HandedOffToCold(n + n2));
                        }
                        FastTxEmit::Submitted => return Ok(FastTxEmit::QueuedUnsent(n + 1)),
                        FastTxEmit::FallbackToCold => {
                            self.flush_pending_fast_path_tx_cold_fallback(
                                id, core_slot, tail, tx_now,
                            )?;
                            return Ok(FastTxEmit::HandedOffToCold(n));
                        }
                    }
                }
                Ok(FastTxEmit::QueuedUnsent(n))
            }
            FastTxEmit::HandedOffToCold(n) => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    let _ = self.write_pending_tx_to_cold_or_spill(id, core_slot, tail);
                }
                Ok(FastTxEmit::HandedOffToCold(n))
            }
            FastTxEmit::FallbackToCold => {
                core::hint::cold_path();
                self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, tx_now)?;
                Ok(FastTxEmit::FallbackToCold)
            }
        }
    }

    /// Append committed coalesced bytes into cold `SendBuffer`, or spill any
    /// refused tail into `pending_tx_spill` + `handoff_pending` (returning
    /// `false` if any bytes were spilled).
    #[cold]
    #[inline(never)]
    fn write_pending_tx_to_cold_or_spill(
        &mut self,
        id: ConnId,
        core_slot: u32,
        payload: &[u8],
    ) -> bool {
        let Some(core) = self
            .connections
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .filter(|c| !c.abort_requested && !c.released)
            .map(|c| c.core)
        else {
            return true;
        };
        match self
            .endpoint
            .write_stream_checked(core, payload, None, crate::check_write_state)
        {
            Ok(((), accepted)) if accepted == payload.len() => true,
            Ok(((), accepted)) => {
                if let Some(c) = self.connections[id.slot].value.as_mut() {
                    c.write_waiting = Some(crate::TxTimestampRequest::default());
                }
                self.spill_pending_fast_path_tx(id, core_slot, &payload[accepted..]);
                false
            }
            Err(Error::Tcp(ntcp::EndpointError::Connection(
                ntcp::Error::WouldBlock | ntcp::Error::NoMemory,
            ))) => {
                if let Some(c) = self.connections[id.slot].value.as_mut() {
                    c.write_waiting = Some(crate::TxTimestampRequest::default());
                }
                self.spill_pending_fast_path_tx(id, core_slot, payload);
                false
            }
            Err(_) => true,
        }
    }

    /// Defensive cold fallback when committed coalesced bytes cannot be emitted
    /// on the fast path (e.g., `cwnd` tight, `IdleRestart`, `RetxRingFull`, or
    /// vanished egress): hands prior fast flights to cold TCP and appends
    /// `payload` in exact FIFO order into cold `SendBuffer` (or `pending_tx_spill`
    /// + `handoff_pending` under `SharedBufferMemory` exhaustion).
    #[cold]
    #[inline(never)]
    fn flush_pending_fast_path_tx_cold_fallback(
        &mut self,
        id: ConnId,
        core_slot: u32,
        payload: &[u8],
        now: Instant,
    ) -> Result<()> {
        if !self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            now,
            FastPathExitReason::TxFallback,
        )? {
            self.spill_pending_fast_path_tx(id, core_slot, payload);
            return Ok(());
        }
        let _ = self.write_pending_tx_to_cold_or_spill(id, core_slot, payload);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn spill_pending_fast_path_tx(&mut self, id: ConnId, core_slot: u32, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.pending_tx_spill.push((id, core_slot, bytes.into()));
        fast_path.mark_handoff_pending(core_slot, false, false);
    }

    #[cold]
    #[inline(never)]
    fn drain_pending_tx_spill(&mut self, core_slot: u32) -> bool {
        loop {
            let pos_opt = self
                .fast_path
                .as_ref()
                .and_then(|r| r.pending_tx_spill.iter().position(|(_, cs, _)| *cs == core_slot));
            let Some(pos) = pos_opt else {
                return true;
            };
            let (id, _, bytes) = self.fast_path.as_deref_mut().unwrap().pending_tx_spill.remove(pos);
            let Some(core) = self
                .connections
                .get(id.slot)
                .filter(|s| s.generation == id.generation)
                .and_then(|s| s.value.as_ref())
                .filter(|c| !c.abort_requested && !c.released)
                .map(|c| c.core)
            else {
                continue;
            };
            match self
                .endpoint
                .write_stream_checked(core, &bytes, None, crate::check_write_state)
            {
                Ok(((), accepted)) if accepted == bytes.len() => {}
                Ok(((), accepted)) => {
                    let rem: Box<[u8]> = bytes[accepted..].into();
                    self.fast_path
                        .as_deref_mut()
                        .unwrap()
                        .pending_tx_spill
                        .insert(pos, (id, core_slot, rem));
                    if let Some(c) = self.connections[id.slot].value.as_mut() {
                        c.write_waiting = Some(crate::TxTimestampRequest::default());
                    }
                    return false;
                }
                Err(Error::Tcp(ntcp::EndpointError::Connection(
                    ntcp::Error::WouldBlock | ntcp::Error::NoMemory,
                ))) => {
                    self.fast_path
                        .as_deref_mut()
                        .unwrap()
                        .pending_tx_spill
                        .insert(pos, (id, core_slot, bytes));
                    if let Some(c) = self.connections[id.slot].value.as_mut() {
                        c.write_waiting = Some(crate::TxTimestampRequest::default());
                    }
                    return false;
                }
                Err(_) => {}
            }
        }
    }

    /// Expand `FastPathRetxRing`'s active window or evict an occupied target slot
    /// before `fast_path_tx_reply_pipelined` runs.
    /// Returns `true` when the caller (`current_core_slot`) can proceed on the
    /// fast path, or `false` if eviction failed (preserving the occupied slot
    /// 100% intact!) or the ring wrapped onto `current_core_slot` itself at max
    /// capacity (`FAST_PATH_RETX_SLOTS`).
    #[cold]
    #[inline(never)]
    fn handle_retx_ring_wrap_eviction(
        &mut self,
        evicted_core_slot: u32,
        current_core_slot: u32,
    ) -> bool {
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if let Some(ring) = fast_path.retx_ring.as_mut()
                && ring.active_cap() < FAST_PATH_RETX_SLOTS
                && ring.expand_active_window(&mut fast_path.conn_tx_fifo)
            {
                fast_path.retx_ring_peak_slots = fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
                debug_assert!(ring.next_slot_occupied().is_none());
                return true;
            }
        }
        if !self
            .sync_conn_fast_state_to_cold_with_reason(
                evicted_core_slot,
                self.now,
                FastPathExitReason::RetxRingEviction,
            )
            .unwrap_or(false)
        {
            // Cold handoff refused (e.g., memory budget full): DO NOT retire
            // or overwrite the occupied slot — reject the new fast TX cleanly.
            let stats = &mut self.fast_path.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[FastPathTxFallbackReason::RetxRingFull.index()] += 1;
            return false;
        }
        self.fast_path.as_deref_mut().unwrap().stats.retx_ring_evictions += 1;
        if evicted_core_slot == current_core_slot
            || self
                .fast_path
                .as_ref()
                .unwrap()
                .retx_ring
                .as_ref()
                .and_then(|r| r.next_slot_occupied())
                .is_some()
        {
            let stats = &mut self.fast_path.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[FastPathTxFallbackReason::RetxRingFull.index()] += 1;
            return false;
        }
        true
    }

    /// Defer flushing staged fast-path TX frames on async backends while more
    /// connections from the current RX burst remain unread, or while this
    /// connection is replying to the current RX burst and other connections in
    /// the burst remain unreplied (covering both interleaved read-write callers
    /// such as `ntcp-mux` and read-all-then-write-all callers such as `xylem`).
    /// Unrelated sends with `active_fast_rx_live == 0` flush immediately, as
    /// does the last replied connection in the burst (`B = 1` adds zero
    /// latency), every `tx_flush_threshold` frames, or the next `drive`.
    #[inline(always)]
    fn should_defer_fast_path_tx_flush(&self, was_in_rx_burst: bool) -> bool {
        if self.tx_completion == ntcp_io::TxCompletion::Synchronous {
            return false;
        }
        let Some(r) = self.fast_path.as_ref() else {
            return false;
        };
        if r.tx_staged_since_flush == 0 {
            return false;
        }
        if r.active_fast_rx_live != 0 {
            return true;
        }
        if !was_in_rx_burst {
            return false;
        }
        let count = r.active_fast_rx_count;
        if count == 0 {
            return false;
        }
        let full_mask = if count >= 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        (full_mask & !r.burst_replied_mask) != 0
    }

    /// Internal: push already-staged backend RPC TX frames without re-checking
    /// `pending_tx_mask`.
    #[inline(never)]
    pub(crate) fn flush_fast_path_staged_only(&mut self) -> Result<usize> {
        let has_staged = self.tx_staged != 0
            || self
                .fast_path
                .as_ref()
                .is_some_and(|r| r.tx_staged_since_flush != 0);
        if !has_staged {
            return Ok(0);
        }
        let remaining = match self.io.flush_fast_path_staged() {
            Ok(rem) => rem,
            Err(error) => return Err(self.stop_with_error(error)),
        };
        self.tx_staged = remaining;
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.tx_staged_since_flush = remaining;
        }
        Ok(remaining)
    }

    /// Flush any buffered coalesced fast-TX packet and push all staged RPC
    /// transmit replies to the backend in one batch.
    #[inline]
    pub fn flush_fast_path_tx(&mut self) -> Result<usize> {
        self.running()?;
        self.flush_pending_fast_path_tx_if_any()?;
        self.flush_fast_path_staged_only()
    }

    /// Whether cold TCP output, queued connection events, or memory-blocked RPC
    /// handoffs are pending (e.g., produced by [`Self::finish_fast_path_rx_burst`]
    /// promoting unconsumed fast-RX slots or falling back a coalesced TX reply
    /// to cold `SendBuffer`). Callers integrating [`Self::drive_fast_path`] should
    /// check this after [`Self::finish_fast_path_rx_burst`] before returning early on
    /// unrelated ready descriptors so cold egress and promoted `READABLE` events
    /// are never starved.
    #[inline]
    pub fn has_pending_fast_path_slow_work(&self) -> bool {
        self.events_pending() || self.work_pending() || self.fast_path_has_handoff_pending()
    }

    /// Complete the current RPC burst:
    /// 0. Flush all active per-connection coalesced TX buffers BEFORE inspecting
    ///    `burst_replied_mask` so every replied connection marks itself replied
    ///    and never emits a spurious pure ACK or arms delack.
    /// 1. Promote any unconsumed `fast_rx_slot` into owned `pending_fast_rx`
    ///    storage (keeping `FAST_PATH_OK` armed and arming `READABLE`) so
    ///    POSIX/epoll semantics stay 100% exact.
    /// 2. Emit immediate fast pure ACKs (RFC 5681 §4.2) for unreplied burst
    ///    connections with `need_immediate_ack` set, and enroll remaining
    ///    unreplied connections into `FastPathDelayedAckRing` (A3).
    /// 3. Flush all staged RPC TX replies and immediate pure ACKs in one batch
    ///    (zero added latency at `B = 1`).
    /// 4. Release all unpromoted RX burst mbufs in one bulk call via
    ///    [`PacketIo::release_rx_burst`].
    pub fn finish_fast_path_rx_burst(&mut self) -> Result<()> {
        self.finish_fast_path_rx_burst_budgeted(usize::MAX)
    }

    fn finish_fast_path_rx_burst_budgeted(&mut self, max_tx: usize) -> Result<()> {
        let Some((burst_len, fast_count)) = self
            .fast_path
            .as_ref()
            .map(|r| (r.active_rx_burst_len, r.active_fast_rx_count))
        else {
            return Ok(());
        };
        let mut rem_tx = max_tx;
        if rem_tx != 0 && self.fast_path.as_ref().is_some_and(|r| r.pending_tx_live != 0) {
            let emitted = self.flush_pending_fast_path_tx_budgeted(rem_tx)?;
            rem_tx = rem_tx.saturating_sub(emitted);
        }
        if rem_tx != 0
            && self
                .fast_path
                .as_ref()
                .is_some_and(|r| !r.pending_imm_acks.is_empty())
        {
            let emitted = self.drain_pending_imm_acks_budgeted(rem_tx)?;
            rem_tx = rem_tx.saturating_sub(emitted);
        }
        if burst_len == 0 && fast_count == 0 {
            if max_tx != 0 {
                let _ = self.flush_fast_path_staged_only()?;
            }
            return Ok(());
        }
        if self.fast_path.as_ref().unwrap().active_fast_rx_live != 0
            || self.fast_path.as_ref().unwrap().pending_fast_rx_count != 0
        {
            core::hint::cold_path();
            self.promote_unconsumed_fast_rx_slots()?;
        }
        let count = self.fast_path.as_ref().unwrap().active_fast_rx_count;
        if count != 0 {
            let full_mask = if count >= 64 {
                u64::MAX
            } else {
                (1u64 << count) - 1
            };
            let (mut unreplied, burst_imm_mask) = {
                let fp_ref = self.fast_path.as_ref().unwrap();
                (
                    full_mask & !fp_ref.burst_replied_mask,
                    fp_ref.burst_immediate_ack_mask,
                )
            };
            // Connections whose reply is still buffered in `pending_tx` (because
            // `flush_pending_fast_path_tx_budgeted` hit `max_tx`) will flush on the
            // next drive and piggyback the ACK; skip emitting redundant pure ACKs
            // or arming delacks for them.
            if unreplied != 0 && self.fast_path.as_ref().unwrap().pending_tx_live != 0 {
                let fp = self.fast_path.as_deref_mut().unwrap();
                let mut scan = unreplied;
                while scan != 0 {
                    let idx = scan.trailing_zeros() as usize;
                    scan &= scan - 1;
                    let conn_slot = fp.active_fast_rx[idx].conn_slot as usize;
                    if fp.native_to_core[conn_slot].pending_tx_idx != u8::MAX {
                        if fp.native_to_core[conn_slot].burst_idx == idx as u8 {
                            fp.native_to_core[conn_slot].burst_idx = u8::MAX;
                        }
                        unreplied &= !(1u64 << idx);
                    }
                }
            }
            if unreplied != 0 {
                core::hint::cold_path();
                let imm_mask = unreplied & burst_imm_mask;
                let delack_mask = unreplied & !imm_mask;
                if imm_mask != 0 {
                    let _ = self.emit_immediate_burst_acks_budgeted(imm_mask, rem_tx)?;
                }
                if delack_mask != 0 {
                    self.arm_unreplied_burst_delacks(delack_mask);
                }
            }
        }
        if max_tx != 0 {
            let _ = self.flush_fast_path_staged_only()?;
        }
        let rem_burst_len = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let rem = fast_path.active_rx_burst_len;
            fast_path.active_fast_rx_count = 0;
            fast_path.active_fast_rx_live = 0;
            fast_path.active_rx_burst_len = 0;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            fast_path.burst_signaled_readable = false;
            rem
        };
        if rem_burst_len != 0 {
            self.io.release_rx_burst(rem_burst_len);
        }
        Ok(())
    }

    /// Emit up to `max_tx` immediate fast-path pure ACKs (RFC 5681 §4.2) for
    /// unreplied burst connections flagged by `need_immediate_ack: true`, using
    /// 2-step `prepare`/`commit` (`#270` #1). When `max_tx` is exhausted, defers
    /// remaining slots into `pending_imm_acks` so the connection stays on the
    /// fast path and drains on the next drive (or piggybacks on a reply).
    #[cold]
    #[inline(never)]
    fn emit_immediate_burst_acks_budgeted(
        &mut self,
        mut imm_mask: u64,
        max_tx: usize,
    ) -> Result<usize> {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let (now_us, ts_tick) = {
            let egress_ok = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.egress_valid = egress_ok;
            let now = self.now;
            (
                fast_path.cached_now_us(now, timebase),
                fast_path.cached_ts_tick(now, timebase, granularity),
            )
        };
        let mut emitted = 0usize;
        while imm_mask != 0 {
            let idx = imm_mask.trailing_zeros() as usize;
            imm_mask &= imm_mask - 1;
            let (conn_slot, core_slot, generation, active) = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let active = fast_path.active_fast_rx[idx];
                let conn_slot = active.conn_slot as usize;
                let core_slot = active.core_slot;
                if fast_path.native_to_core[conn_slot].burst_idx == idx as u8 {
                    fast_path.native_to_core[conn_slot].burst_idx = u8::MAX;
                }
                let cmeta = fast_path.core_to_native[core_slot as usize];
                (conn_slot, core_slot, cmeta.generation, cmeta.active)
            };
            if !active {
                continue;
            }
            let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot) else {
                continue;
            };
            if !hot.fast_ok() || (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) == 0 {
                continue;
            }
            if emitted >= max_tx {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                if !fast_path.pending_imm_acks.contains(&core_slot) {
                    fast_path.pending_imm_acks.push_back(core_slot);
                }
                continue;
            }
            if self.emit_one_fast_pure_ack(
                conn_slot,
                core_slot,
                generation,
                now_us,
                ts_tick,
                tcp_csum_offload,
            )? {
                emitted += 1;
            }
        }
        Ok(emitted)
    }

    /// Drain up to `max_tx` deferred fast-path immediate pure ACKs from
    /// `pending_imm_acks`. Entries already piggybacked by a reply or no longer
    /// `FAST_PATH_OK` are dropped without consuming budget.
    #[cold]
    #[inline(never)]
    fn drain_pending_imm_acks_budgeted(&mut self, max_tx: usize) -> Result<usize> {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let (now_us, ts_tick) = {
            let egress_ok = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.egress_valid = egress_ok;
            let now = self.now;
            (
                fast_path.cached_now_us(now, timebase),
                fast_path.cached_ts_tick(now, timebase, granularity),
            )
        };
        let mut emitted = 0usize;
        while emitted < max_tx {
            let Some(core_slot) = self
                .fast_path
                .as_deref_mut()
                .and_then(|fp| fp.pending_imm_acks.pop_front())
            else {
                break;
            };
            let Some(cmeta) = self
                .fast_path
                .as_ref()
                .and_then(|fp| fp.core_to_native.get(core_slot as usize).copied())
            else {
                continue;
            };
            if !cmeta.active {
                continue;
            }
            let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot) else {
                continue;
            };
            if !hot.fast_ok() || (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) == 0 {
                continue;
            }
            if self.emit_one_fast_pure_ack(
                cmeta.conn_slot as usize,
                core_slot,
                cmeta.generation,
                now_us,
                ts_tick,
                tcp_csum_offload,
            )? {
                emitted += 1;
            }
        }
        Ok(emitted)
    }

    #[cold]
    #[inline(never)]
    fn emit_one_fast_pure_ack(
        &mut self,
        conn_slot: usize,
        core_slot: u32,
        generation: u64,
        now_us: u32,
        ts_tick: u32,
        tcp_csum_offload: bool,
    ) -> Result<bool> {
        if !self.fast_path.as_ref().unwrap().egress_valid {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            let _ = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                self.now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(false);
        }
        let (unread_rx_truesize, unread_rx_segs) =
            self.fast_path_unread_rx_accounting(conn_slot, generation);

        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let prepared = {
            let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
                .try_into()
                .expect("exact 32 B TCP header region");
            match self.endpoint.fast_path_tx_pure_ack_prepare_pipelined(
                core_slot,
                now_us,
                ts_tick,
                unread_rx_truesize,
                unread_rx_segs,
                tcp_hdr,
            ) {
                Ok(p) => p,
                Err(reason) => {
                    self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
                    let _ = self.sync_conn_fast_state_to_cold_with_reason(
                        core_slot,
                        self.now,
                        FastPathExitReason::TxFallback,
                    )?;
                    return Ok(false);
                }
            }
        };

        let tcp_len = usize::from(prepared.tcp_header_len);
        let Some(prefix) = self.host.fast_path_egress_table_unchecked().get(prepared.neigh_id) else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            let _ = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                self.now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(false);
        };
        let ip_total_len = (20 + tcp_len) as u16;
        {
            let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut frame_hdr[..FAST_PATH_ETH_IPV4_LEN])
                .try_into()
                .expect("exact 34 B L2+L3 header");
            emit_tx_eth_ipv4_34b(prefix, prepared.ipv4_dst_be, ip_total_len, l2l3);
        }
        let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
        if !tcp_csum_offload {
            complete_tcp_checksum_from_pseudo(&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len], &[]);
        }
        let ipv4_csum_offload = self.fast_path.as_ref().unwrap().tx_ipv4_offload;
        if !ipv4_csum_offload {
            let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
            let csum = ipv4_header_checksum_20b(ip_hdr);
            frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
        }

        let mut result = self.io.transmit_fast_path_copy_staged(
            &frame_hdr[..hdr_len],
            &[],
            FastPathTxFlags {
                ipv4_checksum_offload: ipv4_csum_offload,
                tcp_checksum_offload: tcp_csum_offload,
            },
        );
        if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
            self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload = false;
            let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
            let csum = ipv4_header_checksum_20b(ip_hdr);
            frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
            result = self.io.transmit_fast_path_copy_staged(
                &frame_hdr[..hdr_len],
                &[],
                FastPathTxFlags {
                    ipv4_checksum_offload: false,
                    tcp_checksum_offload: tcp_csum_offload,
                },
            );
        }

        match result {
            Ok(TxOutcome::Submitted) => {
                // Backend accepted pure ACK: commit (clears `FAST_PATH_FLAG_ACK_PENDING`).
                let _ = self.endpoint.fast_path_tx_pure_ack_commit_pipelined(prepared);
                count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                self.counters.transmitted += 1;
                let should_flush = {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    fast_path.clear_delack_slot(core_slot);
                    fast_path.stats.fast_immediate_acks += 1;
                    fast_path.tx_staged_since_flush += 1;
                    fast_path.tx_staged_since_flush >= fast_path.tx_flush_threshold
                };
                if should_flush {
                    let _ = self.flush_fast_path_staged_only()?;
                }
                Ok(true)
            }
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected)
            | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                // Drop uncommitted `prepared`: `FAST_PATH_FLAG_ACK_PENDING` stays set,
                // so `sync_conn_fast_state_to_cold_at` preserves `immediate_ack()`
                // in cold `Endpoint` without downgrading it to a delayed ACK!
                self.counters.backend_backpressure += 1;
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                let _ = self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    self.now,
                    FastPathExitReason::TxFallback,
                )?;
                Ok(false)
            }
            Err(TransmitError::Other(io_err)) => {
                let _ = self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    self.now,
                    FastPathExitReason::TxFallback,
                );
                Err(self.stop_with_error(io_err))
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn arm_unreplied_burst_delacks(&mut self, mut unreplied: u64) {
        let mut evicted_slots = [0u32; RX_BURST_MAX];
        let mut evicted_len = 0usize;
        let timebase = self.config.tcp.connection.timebase;
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let rx_instant = fast_path.burst_now_instant;
            while unreplied != 0 {
                let idx = unreplied.trailing_zeros() as usize;
                unreplied &= unreplied - 1;
                let active = fast_path.active_fast_rx[idx];
                let conn_slot = active.conn_slot as usize;
                let core_slot = active.core_slot;
                if fast_path.native_to_core[conn_slot].burst_idx == idx as u8 {
                    fast_path.native_to_core[conn_slot].burst_idx = u8::MAX;
                }
                if fast_path.core_to_native[core_slot as usize].active
                    && self
                        .endpoint
                        .fast_path_slot_hot(core_slot)
                        .is_some_and(|h| h.fast_ok())
                {
                    if fast_path.delack_ring.live_count() != 0 {
                        fast_path.clear_delack_slot(core_slot);
                    }
                    let Ok(ring) = fast_path.delack_ring.get_or_init() else {
                        if evicted_len < evicted_slots.len() {
                            evicted_slots[evicted_len] = core_slot;
                            evicted_len += 1;
                        }
                        continue;
                    };
                    let delay_us = self.endpoint.fast_path_delayed_ack_us(core_slot);
                    let due_at =
                        rx_instant.saturating_add(ticks_from_us(timebase, u64::from(delay_us)));
                    let conn_delack_slot = &mut fast_path.conn_delack_slot;
                    let dslot = ring.arm(core_slot, due_at, |evicted_slot| {
                        if let Some(e) = conn_delack_slot.get_mut(evicted_slot as usize) {
                            *e = FAST_PATH_NONE_U16;
                        }
                        if evicted_len < evicted_slots.len() {
                            evicted_slots[evicted_len] = evicted_slot;
                            evicted_len += 1;
                        }
                    });
                    conn_delack_slot[core_slot as usize] = dslot;
                }
            }
        }
        for &evicted_slot in &evicted_slots[..evicted_len] {
            let _ = self.sync_conn_fast_state_and_promote_timeout(evicted_slot, self.now, true);
        }
    }

    /// Promote an active borrowed `FastRxSlot` for `conn_slot` out of the
    /// active RX burst while preserving strict TCP stream order and keeping
    /// `FAST_PATH_OK` armed:
    /// - Payloads `<= 256 B` copybreak into the L2-resident LIFO `SmallRxPool`
    ///   (or append in-place when `pending_fast_rx[conn_slot]` is empty and the
    ///   coalesced length fits in `256 B`), leaving the backend mbuf untouched
    ///   for bulk `release_rx_burst` with zero `promote_rx_slot` / `RxFrame` /
    ///   atomic refcount churn (`#341`).
    /// - Larger payloads (or pool/capacity overflow) fall back to zero-copy
    ///   `promote_rx_slot` into `pending_fast_rx[conn_slot]`.
    #[inline(never)]
    fn move_active_fast_rx_to_pending(&mut self, conn_slot: usize) -> Result<()> {
        let slot = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let s = fast_path.fast_rx_slots[conn_slot];
            if !s.is_active() {
                return Ok(());
            }
            fast_path.fast_rx_slots[conn_slot].clear();
            fast_path.active_fast_rx_live -= 1;
            s
        };

        let live = self.connections[conn_slot].generation == slot.generation
            && self.connections[conn_slot]
                .value
                .as_ref()
                .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);
        if !live || slot.payload_len == 0 {
            self.maybe_release_empty_fast_path_rx_burst();
            return Ok(());
        }

        let payload_len = usize::from(slot.payload_len);
        if payload_len <= SMALL_RX_BYTES {
            let copied = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                if fast_path.pending_fast_rx[conn_slot].is_empty() {
                    let seg_truesize = if fast_path.rx_frame_truesize != 0 {
                        fast_path.rx_frame_truesize
                    } else {
                        u32::from(slot.payload_len)
                    };
                    #[allow(unsafe_code)]
                    // SAFETY: `slot.payload_ptr` is valid inside the active
                    // burst prior to `maybe_release_empty_fast_path_rx_burst`.
                    let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
                    let entry = fast_path.small_rx[conn_slot];
                    if !entry.is_active() {
                        if let Some(pslot) = fast_path.small_rx_pool.pop() {
                            copy_small_slice(fast_path.small_rx_pool.buf_mut(pslot), src);
                            fast_path.small_rx[conn_slot] = SmallRxEntry {
                                pool_slot: pslot,
                                off: 0,
                                end: payload_len as u16,
                                segs: 1,
                                truesize: seg_truesize,
                            };
                            fast_path.pending_fast_rx_count += 1;
                            true
                        } else {
                            false
                        }
                    } else {
                        let end = usize::from(entry.end);
                        if end + payload_len <= SMALL_RX_BYTES {
                            copy_small_slice(
                                &mut fast_path.small_rx_pool.buf_mut(entry.pool_slot)[end..],
                                src,
                            );
                            let dst = &mut fast_path.small_rx[conn_slot];
                            dst.end = (end + payload_len) as u16;
                            dst.segs = dst.segs.saturating_add(1);
                            dst.truesize = dst.truesize.saturating_add(seg_truesize);
                            true
                        } else {
                            false
                        }
                    }
                } else {
                    false
                }
            };
            if copied {
                self.maybe_release_empty_fast_path_rx_burst();
                return Ok(());
            }
        }

        self.promote_active_fast_rx_frame_slow(conn_slot, slot)
    }

    #[cold]
    #[inline(never)]
    fn promote_active_fast_rx_frame_slow(
        &mut self,
        conn_slot: usize,
        slot: FastRxSlot,
    ) -> Result<()> {
        let frame_opt = match self.io.promote_rx_slot(slot.slot_token) {
            Ok(Some(mut frame)) => {
                let off = usize::from(slot.frame_payload_off);
                let len = usize::from(slot.payload_len);
                if off + len <= frame.len() {
                    frame.advance(off);
                    frame.truncate(len);
                    Some(frame)
                } else {
                    #[allow(unsafe_code)]
                    // SAFETY: `slot.payload_ptr` is valid inside the active burst.
                    let bytes = unsafe { core::slice::from_raw_parts(slot.payload_ptr, len) };
                    Some(RxFrame::copy_from_slice(bytes))
                }
            }
            Ok(None) => {
                #[allow(unsafe_code)]
                // SAFETY: `slot.payload_ptr` is valid inside the active burst
                // and `promote_rx_slot` did not release ownership.
                let bytes = unsafe {
                    core::slice::from_raw_parts(slot.payload_ptr, usize::from(slot.payload_len))
                };
                Some(RxFrame::copy_from_slice(bytes))
            }
            Err(error) => {
                self.maybe_release_empty_fast_path_rx_burst();
                return Err(self.stop_with_error(error));
            }
        };
        // `#263` §3.3: release active RX burst mbufs AFTER `promote_rx_slot` and
        // any `slot.payload_ptr` copy finish.
        self.maybe_release_empty_fast_path_rx_burst();

        if let Some(frame) = frame_opt
            && !frame.is_empty()
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let was_active = fast_path.conn_has_pending_rx(conn_slot);
            fast_path.pending_fast_rx[conn_slot].push_back(frame);
            if !was_active {
                fast_path.pending_fast_rx_count += 1;
            }
        }
        Ok(())
    }

    /// Promote all unconsumed active `FastRxSlot`s at burst finish into owned
    /// `small_rx` / `pending_fast_rx` queues, keeping `FAST_PATH_OK` armed and
    /// arming `READABLE` so subsequent `try_read_fast_rx`, `try_read`,
    /// `drain_events`, and pipelined writes preserve 100% exact semantics.
    #[inline(never)]
    fn promote_unconsumed_fast_rx_slots(&mut self) -> Result<()> {
        let (count, already_signaled) = {
            let fast_path = self.fast_path.as_ref().unwrap();
            (fast_path.active_fast_rx_count, fast_path.burst_signaled_readable)
        };
        for i in 0..count {
            let conn_slot = self.fast_path.as_ref().unwrap().active_fast_rx[i].conn_slot as usize;
            if self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot].is_active() {
                self.move_active_fast_rx_to_pending(conn_slot)?;
            }
            if self.fast_path.as_ref().unwrap().conn_has_pending_rx(conn_slot) {
                if let Some(conn) = self.connections[conn_slot].value.as_mut()
                    && (!already_signaled || conn.read_waiting)
                {
                    conn.pending_events |= READABLE;
                    self.ready.push(conn_slot);
                }
                self.clear_empty_reader_slot(conn_slot);
            }
        }
        Ok(())
    }

    // =========================================================================
    // Transparent always-on RPC fast path for standard Network APIs
    // (`drive`, `try_read*`, `try_write`, `push`, `write_turn`, `readiness`)
    // =========================================================================

    /// Unified RX burst loop for standard [`Network::drive`] when at least one
    /// small-RPC flow is active (`has_active_fast_path_flows()`).
    ///
    /// - Fast-path packets (`FastData` / `FastPureAck`) bypass `RxFrame`,
    ///   `RxQueue`, `SlotQueue`, and cold `Connection` completely, leaving
    ///   borrowed `FastRxSlot`s ready for zero-copy `try_read` / `try_read_len`
    ///   and signaling `Event::Readable` directly onto `self.ready`.
    /// - Slow / Bulk / non-fast / IPv6 / ARP / SYN / FIN / LRO / foreign-flow
    ///   packets fall through seamlessly to `deliver_burst_slow_run` (SW GRO +
    ///   pure-ACK batching) or `drive_fast_path_slow_slot`.
    /// - Immediate pure ACKs (`need_immediate_ack`) are emitted and flushed
    ///   before returning so wire timing matches cold `drive_receive` ->
    ///   `drive_egress` 1:1.
    ///
    /// Returns `(received_packets, fast_tx_frames_emitted)`. `report.received`
    /// and `receive_work` are incremented here (NOT `self.counters.received`,
    /// which `Network::drive` updates once at the end); `fast_tx_frames_emitted`
    /// were already counted in `self.counters.transmitted` so `Network::drive`
    /// adds them to `report.transmitted` without double-counting counters.
    #[inline(never)]
    pub(crate) fn drive_rx_burst_fast_path(
        &mut self,
        now: Instant,
        cap: usize,
        tx_budget: usize,
        receive_work: &mut usize,
        report: &mut DriveReport,
    ) -> Result<(usize, usize)> {
        let mut fast_tx = 0usize;
        if self.has_active_fast_path_rx_burst() {
            let tx_before = self.counters.transmitted;
            self.finish_fast_path_rx_burst_budgeted(tx_budget)?;
            fast_tx += (self.counters.transmitted - tx_before) as usize;
        }
        let rem_tx_budget = tx_budget.saturating_sub(fast_tx);
        let burst_cap = cap.min(RX_BURST_MAX);
        if burst_cap == 0 {
            return Ok((0, fast_tx));
        }
        let mut slots = [RxBurstSlot::default(); RX_BURST_MAX];
        let received = match self.io.receive_rx_burst(&mut slots[..burst_cap]) {
            Ok(0) => return Ok((0, fast_tx)),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok((0, fast_tx)),
            Err(e) => return Err(Error::Backend(e)),
        };

        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let now_us = {
            let egress_ok = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if !egress_ok && fast_path.egress_valid {
                fast_path.bump_egress_epoch();
            }
            fast_path.egress_valid = egress_ok;
            fast_path.active_rx_burst_len = received;
            fast_path.active_fast_rx_count = 0;
            fast_path.active_fast_rx_live = 0;
            fast_path.burst_now_instant = now;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            fast_path.burst_signaled_readable = true;
            fast_path.in_rx_burst_loop = true;
            let us = fast_path.cached_now_us(now, timebase);
            let _ = fast_path.cached_ts_tick(now, timebase, granularity);
            us
        };

        let Link::Ethernet { local_mac, .. } = self.config.link else {
            unreachable!("RPC fast path requires Ethernet link")
        };
        let IpAddr::V4(local_ipv4) = self.config.local_address else {
            unreachable!("RPC fast path requires IPv4 address")
        };
        let local_ipv4_be = u32::from_ne_bytes(local_ipv4.octets());

        let result: Result<()> = (|| {
            let mut i = 0usize;
            while i < received {
                if i + 2 < received {
                    let ahead = slots[i + 2].data;
                    if !ahead.is_null() {
                        prefetch_t0(ahead);
                    }
                }
                if i + 1 < received {
                    let next = slots[i + 1];
                    if next.fdir_mark != 0 {
                        let next_slot = next.fdir_mark - 1;
                        self.endpoint.fast_path_prefetch_hot(next_slot);
                        if let Some(meta) = self
                            .fast_path
                            .as_ref()
                            .unwrap()
                            .core_to_native
                            .get(next_slot as usize)
                        {
                            prefetch_t0(meta);
                        }
                    } else if !next.data.is_null() && next.len >= (FAST_PATH_ETH_IPV4_LEN + 20) as u16 {
                        #[allow(unsafe_code)]
                        // SAFETY: `receive_rx_burst` guarantees `next.data` has
                        // `next.len >= 54` initialized bytes valid for this burst.
                        let next_hdr =
                            unsafe { core::slice::from_raw_parts(next.data, FAST_PATH_ETH_IPV4_LEN + 4) };
                        let next_key = FastPathDemuxKey {
                            peer_ipv4_be: u32::from_ne_bytes([
                                next_hdr[26],
                                next_hdr[27],
                                next_hdr[28],
                                next_hdr[29],
                            ]),
                            wire_ports: u32::from_be_bytes([
                                next_hdr[34],
                                next_hdr[35],
                                next_hdr[36],
                                next_hdr[37],
                            ])
                            .rotate_left(16),
                        };
                        self.endpoint
                            .fast_path_prefetch_demux(next_key, next.rss_hash, 0);
                    }
                }

                let slot = slots[i];
                let mut rx_classified = false;

                if !slot.data.is_null() && slot.len >= (FAST_PATH_ETH_IPV4_LEN + 20) as u16 {
                    #[allow(unsafe_code)]
                    // SAFETY: `receive_rx_burst` guarantees `slot.data` points to
                    // `slot.len` initialized frame bytes valid until `release_rx_burst`
                    // or `promote_rx_slot`, neither of which has run for `slot.slot_token`.
                    let frame =
                        unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };

                    let l2l3_opt = if slot.l4_good {
                        validate_rx_eth_ipv4_tcp(
                            frame,
                            local_mac,
                            local_ipv4_be,
                            slot.l3_good,
                            true,
                        )
                    } else {
                        validate_rx_eth_ipv4_tcp_sw_l4(
                            frame,
                            local_mac,
                            local_ipv4_be,
                            slot.l3_good,
                            false,
                        )
                    };
                    if let Some(l2l3) = l2l3_opt
                        && l2l3.tcp_bytes.len() >= 20
                    {
                        let wire_ports = u32::from_be_bytes([
                            l2l3.tcp_bytes[0],
                            l2l3.tcp_bytes[1],
                            l2l3.tcp_bytes[2],
                            l2l3.tcp_bytes[3],
                        ])
                        .rotate_left(16);
                        let key = FastPathDemuxKey {
                            peer_ipv4_be: l2l3.peer_ipv4_be,
                            wire_ports,
                        };
                        if let Some(core_slot) =
                            self.endpoint
                                .fast_path_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
                        {
                            rx_classified = true;
                            let core_meta =
                                self.fast_path.as_ref().unwrap().core_to_native[core_slot as usize];
                            if !core_meta.active {
                                core::hint::cold_path();
                                self.fast_path.as_deref_mut().unwrap().stats.rx_slot_fallback += 1;
                            } else {
                                let conn_slot = core_meta.conn_slot as usize;
                                let queue_full = {
                                    let fast_path = self.fast_path.as_ref().unwrap();
                                    fast_path.pending_fast_rx_count != 0
                                        && fast_path.conn_pending_rx_segs(conn_slot)
                                            >= usize::from(FAST_PATH_MAX_PIPE_FLIGHT)
                                };
                                if queue_full {
                                    core::hint::cold_path();
                                    self.fast_path.as_deref_mut().unwrap().stats.rx_fallbacks
                                        [FastPathRxFallbackReason::RxQueueDepthLimit.index()] += 1;
                                    if !self.sync_conn_fast_state_to_cold_with_reason(
                                        core_slot,
                                        now,
                                        FastPathExitReason::RxFallback,
                                    )? && self.fast_path_state_unsynced(core_slot)
                                    {
                                        *receive_work += 1;
                                        report.received += 1;
                                        i += 1;
                                        continue;
                                    }
                                } else {
                                    match self.endpoint.fast_path_rx_accept_pipelined(
                                        core_slot,
                                        now_us,
                                        key,
                                        l2l3.tcp_bytes,
                                    ) {
                                        FastPathPipeRxOutcome::FastData {
                                            slot: accepted_slot,
                                            payload_offset,
                                            payload_len,
                                            acked_to,
                                            acked_bytes,
                                            in_flight_segs,
                                            need_immediate_ack,
                                        } => {
                                            let frame_payload_off =
                                                FAST_PATH_ETH_IPV4_LEN + usize::from(payload_offset);
                                            debug_assert!(
                                                frame_payload_off + usize::from(payload_len)
                                                    <= usize::from(slot.len)
                                            );
                                            let generation = core_meta.generation;
                                            if acked_bytes != 0 {
                                                let wake_writer = {
                                                    let fast_path =
                                                        self.fast_path.as_deref_mut().unwrap();
                                                    let fifo = &mut fast_path.conn_tx_fifo
                                                        [accepted_slot as usize];
                                                    if let Some(ring) = fast_path.retx_ring.as_mut()
                                                    {
                                                        ring.retire_conn_acked(
                                                            fifo,
                                                            acked_to,
                                                            in_flight_segs,
                                                        );
                                                    }
                                                    fast_path.write_waiting_live != 0
                                                };
                                                if wake_writer {
                                                    core::hint::cold_path();
                                                    self.on_fast_path_ack_write_waiting(
                                                        conn_slot,
                                                        accepted_slot,
                                                    );
                                                }
                                            }
                                            if self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot]
                                                .is_active()
                                            {
                                                core::hint::cold_path();
                                                self.move_active_fast_rx_to_pending(conn_slot)?;
                                            }
                                            {
                                                let fast_path = self.fast_path.as_deref_mut().unwrap();
                                                if fast_path.delack_ring.live_count() != 0 {
                                                    fast_path.clear_delack_slot(accepted_slot);
                                                }
                                                fast_path.fast_rx_slots[conn_slot] = FastRxSlot {
                                                    payload_ptr: slot
                                                        .data
                                                        .wrapping_add(frame_payload_off),
                                                    generation,
                                                    slot_token: slot.slot_token,
                                                    payload_len,
                                                    frame_payload_off: frame_payload_off as u16,
                                                };
                                                fast_path.active_fast_rx_live += 1;
                                                let existing_bidx =
                                                    fast_path.native_to_core[conn_slot].burst_idx;
                                                let bidx = if existing_bidx == u8::MAX {
                                                    let b = fast_path.active_fast_rx_count;
                                                    fast_path.active_fast_rx[b] = ActiveFastRx {
                                                        conn_slot: conn_slot as u32,
                                                        core_slot: accepted_slot,
                                                    };
                                                    fast_path.native_to_core[conn_slot].burst_idx =
                                                        b as u8;
                                                    fast_path.active_fast_rx_count = b + 1;
                                                    b
                                                } else {
                                                    usize::from(existing_bidx)
                                                };
                                                if need_immediate_ack {
                                                    fast_path.burst_immediate_ack_mask |= 1u64 << bidx;
                                                }
                                            }
                                            if let Some(conn) =
                                                self.connections[conn_slot].value.as_mut()
                                            {
                                                conn.pending_events |= READABLE;
                                                self.ready.push(conn_slot);
                                            }
                                            self.clear_empty_reader_slot(conn_slot);
                                            *receive_work += 1;
                                            report.received += 1;
                                            i += 1;
                                            continue;
                                        }
                                        FastPathPipeRxOutcome::FastPureAck {
                                            slot: accepted_slot,
                                            acked_to,
                                            acked_bytes,
                                            in_flight_segs,
                                        } => {
                                            if acked_bytes != 0 {
                                                let wake_writer = {
                                                    let fast_path =
                                                        self.fast_path.as_deref_mut().unwrap();
                                                    let fifo = &mut fast_path.conn_tx_fifo
                                                        [accepted_slot as usize];
                                                    if let Some(ring) = fast_path.retx_ring.as_mut()
                                                    {
                                                        ring.retire_conn_acked(
                                                            fifo,
                                                            acked_to,
                                                            in_flight_segs,
                                                        );
                                                    }
                                                    fast_path.write_waiting_live != 0
                                                };
                                                if wake_writer {
                                                    core::hint::cold_path();
                                                    self.on_fast_path_ack_write_waiting(
                                                        conn_slot,
                                                        accepted_slot,
                                                    );
                                                }
                                            }
                                            *receive_work += 1;
                                            report.received += 1;
                                            i += 1;
                                            continue;
                                        }
                                        FastPathPipeRxOutcome::SlowPath(reason) => {
                                            core::hint::cold_path();
                                            self.fast_path.as_deref_mut().unwrap().stats.rx_fallbacks
                                                [reason.index()] += 1;
                                            if !self
                                                .sync_conn_fast_state_to_cold_with_reason(
                                                    core_slot,
                                                    now,
                                                    FastPathExitReason::RxFallback,
                                                )?
                                                && self.fast_path_state_unsynced(core_slot)
                                            {
                                                *receive_work += 1;
                                                report.received += 1;
                                                i += 1;
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                core::hint::cold_path();
                if !rx_classified {
                    self.fast_path.as_deref_mut().unwrap().stats.rx_native_non_fast += 1;
                }
                let consumed =
                    self.drive_fast_path_slow_from_burst_for_drive(&slots[..received], i, now)?;
                *receive_work += consumed;
                report.received += consumed;
                i += consumed;
            }

            // All slots[..received] have been processed: clear `in_rx_burst_loop`
            // BEFORE emitting immediate ACKs or returning so early mbuf release
            // may run once the loop is complete.
            self.fast_path.as_deref_mut().unwrap().in_rx_burst_loop = false;

            // Emit immediate pure ACKs (RFC 5681 §4.2 / delayed_ack_us == 0)
            // inline on Synchronous backends, and defer on async backends
            // (`NextPoll` / `Counter`) so replies written in the same poll turn
            // piggyback the ACK for free (`#327` §1(a) / `#328` §1.2). Any
            // unreplied connection reports `more_work = true` and
            // `next_deadline() == Some(now)` and emits in `prepare_drive_fast_path`
            // on the next `drive()`.
            if self.tx_completion == ntcp_io::TxCompletion::Synchronous {
                let imm_mask = {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let m = fast_path.burst_immediate_ack_mask;
                    if m != 0 {
                        fast_path.burst_immediate_ack_mask = 0;
                        fast_path.burst_replied_mask |= m;
                    }
                    m
                };
                if imm_mask != 0 {
                    core::hint::cold_path();
                    let tx_before = self.counters.transmitted;
                    let emitted = self.emit_immediate_burst_acks_budgeted(imm_mask, rem_tx_budget)?;
                    if emitted != 0 {
                        let _ = self.flush_fast_path_staged_only()?;
                    }
                    fast_tx += (self.counters.transmitted - tx_before) as usize;
                }
            } else if self
                .fast_path
                .as_ref()
                .is_some_and(|r| (r.burst_immediate_ack_mask & !r.burst_replied_mask) != 0)
            {
                report.more_work = true;
            }
            Ok(())
        })();

        if let Err(err) = result {
            let release_len = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let n = fast_path.active_rx_burst_len;
                fast_path.active_fast_rx_count = 0;
                fast_path.active_fast_rx_live = 0;
                fast_path.active_rx_burst_len = 0;
                fast_path.burst_replied_mask = 0;
                fast_path.burst_immediate_ack_mask = 0;
                fast_path.burst_signaled_readable = false;
                fast_path.in_rx_burst_loop = false;
                n
            };
            if release_len != 0 {
                self.io.release_rx_burst(release_len);
            }
            return Err(err);
        }

        // Release burst mbufs immediately if the burst held no live borrowed
        // `FastRxSlot`s (pure ACKs / slow packets only).
        if self.fast_path.as_ref().is_some_and(|r| r.active_fast_rx_live == 0) {
            let release_len = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let n = fast_path.active_rx_burst_len;
                fast_path.active_rx_burst_len = 0;
                if fast_path.active_fast_rx_count == 0 {
                    fast_path.burst_replied_mask = 0;
                    fast_path.burst_immediate_ack_mask = 0;
                    fast_path.burst_signaled_readable = false;
                }
                n
            };
            if release_len != 0 {
                self.io.release_rx_burst(release_len);
            }
        }
        Ok((received, fast_tx))
    }

    /// Out-of-line slow/bulk RX fallback for [`Self::drive_rx_burst_fast_path`]:
    /// preserves SW GRO / pure-ACK batching (`deliver_burst_slow_run`) and
    /// returns the number of burst slots consumed without touching
    /// `self.counters.received`.
    #[cold]
    #[inline(never)]
    fn drive_fast_path_slow_from_burst_for_drive(
        &mut self,
        slots: &[RxBurstSlot],
        index: usize,
        now: Instant,
    ) -> Result<usize> {
        if index + 1 < slots.len()
            && crate::driver::burst_pair_may_batch(slots[index], slots[index + 1])
        {
            let first_slot = slots[index];
            let pure_ack_grad = if !first_slot.data.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `slots[index]` is live and unpromoted prior to
                // `deliver_burst_slow_run`.
                let raw0 = unsafe {
                    core::slice::from_raw_parts(first_slot.data, usize::from(first_slot.len))
                };
                if promoted_tcp_is_pure_ack(raw0) {
                    raw_eth_ipv4_tcp_demux_key(raw0)
                        .map(|key| (key, first_slot.fdir_mark, first_slot.rss_hash))
                } else {
                    None
                }
            } else {
                None
            };
            let consumed = self.deliver_burst_slow_run(slots, index, now, true)?;
            if consumed != 0 {
                if let Some(fast_path) = self.fast_path.as_deref_mut() {
                    fast_path.egress_valid = false;
                }
                if let Some((key, fdir_mark, rss_hash)) = pure_ack_grad {
                    let target_core_slot =
                        self.endpoint.fast_path_demux_lookup(fdir_mark, rss_hash, key);
                    self.maybe_graduate_pure_ack_flow(target_core_slot, Some(key));
                }
                return Ok(consumed);
            }
        }
        self.drive_fast_path_slow_slot(slots[index], now)?;
        Ok(1)
    }

    /// Transparent fast-path buffering for [`Network::try_write`] (unmodified
    /// `try_write` + `push` callers such as `xylem` and bulk/streaming senders).
    ///
    /// - Small unpaced writes (`<= eff_mss`) with no queued unsent bytes use the
    ///   192-slot `pending_tx` coalescing pool (zero heap touch on RPC).
    /// - Multi-segment (`> 1 MSS`), paced, Nagle-held, or already-queued writes
    ///   buffer in `conn_unsent_tx` WITHOUT transmitting on the wire and stay on
    ///   the fast path (returning `WouldBlock(SendBuffer)` when `SO_SNDBUF` is full)
    ///   so bulk streams never oscillate between fast and slow paths.
    #[inline(never)]
    pub(crate) fn try_write_fast_path_buffered(
        &mut self,
        id: ConnId,
        data: &[u8],
    ) -> Option<Result<WriteReceipt>> {
        if self.stopped || data.is_empty() || id.instance != self.instance {
            return None;
        }
        let (core_slot, pending_idx, has_unsent) = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active || meta.generation != id.generation {
                return None;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
            )
        };
        let hot = match self.endpoint.fast_path_slot_hot(core_slot) {
            Some(h) if h.fast_ok() => *h,
            _ => {
                // First write on a newly established or recovered connection:
                // check per-connection TCP eligibility before route/neighbor/prefix.
                if let Ok(core) = self.open_core(id) {
                    self.maybe_graduate_fast_path(core);
                }
                let h = self.endpoint.fast_path_slot_hot(core_slot)?;
                if !h.fast_ok() {
                    return None;
                }
                *h
            }
        };
        let fast_path = self.fast_path.as_ref()?;
        if fast_path.is_handoff_pending(core_slot) {
            return None;
        }
        if !has_unsent
            && data.len() <= FAST_PATH_RETX_SLOT_BYTES
            && !self.endpoint.fast_path_has_pacing()
        {
            let max_coalesce = usize::from(hot.mss).min(FAST_PATH_RETX_SLOT_BYTES);
            let max_pending_buf = max_coalesce
                .saturating_mul(2)
                .min(FAST_PATH_PENDING_TX_BUF_BYTES);
            let pend_len = if pending_idx != u8::MAX {
                usize::from(fast_path.pending_tx_meta[usize::from(pending_idx)].len)
            } else {
                0
            };
            let new_len = pend_len + data.len();
            let nodelay =
                (fast_path.conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY) != 0;
            let send_cap = fast_path.conn_send_cap[core_slot as usize] as usize;
            if data.len() <= max_coalesce
                && new_len <= max_pending_buf
                && (nodelay || !hot.has_flight() || new_len >= usize::from(hot.mss))
                && (hot.flight_bytes() as usize).saturating_add(new_len) <= send_cap
                && let Some(stream_end) = self.endpoint.fast_path_tx_stream_end(core_slot)
            {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                if pending_idx != u8::MAX {
                    let slot_idx = usize::from(pending_idx);
                    let start = stream_end.wrapping_add(pend_len as u64);
                    copy_small_slice(
                        &mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len],
                        data,
                    );
                    let pmeta = &mut fast_path.pending_tx_meta[slot_idx];
                    pmeta.len = new_len as u16;
                    pmeta.max_len = pmeta.max_len.max(max_coalesce as u16);
                    pmeta.last_now = pmeta.last_now.max(self.now);
                    fast_path.stats.tx_fast_writes += 1;
                    return Some(Ok(WriteReceipt {
                        accepted: data.len(),
                        range: TxStreamRange {
                            start,
                            end: start + data.len() as u64,
                        },
                    }));
                }
                if let Some(slot_idx) = fast_path.alloc_free_pending_tx_slot() {
                    let start = stream_end;
                    copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx], data);
                    fast_path.pending_tx_meta[slot_idx] = PendingTxMeta {
                        generation: id.generation,
                        last_now: self.now,
                        conn_slot: id.slot as u32,
                        core_slot,
                        len: data.len() as u16,
                        max_len: max_coalesce as u16,
                    };
                    fast_path.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
                    fast_path.pending_tx_live += 1;
                    fast_path.native_to_core[id.slot].pending_tx_idx = slot_idx as u8;
                    fast_path.stats.tx_fast_writes += 1;
                    return Some(Ok(WriteReceipt {
                        accepted: data.len(),
                        range: TxStreamRange {
                            start,
                            end: start + data.len() as u64,
                        },
                    }));
                }
            }
        }
        self.try_write_fast_path_unsent(id, core_slot, data)
    }

    /// Transparent fast-path buffering for [`Network::try_write_vectored`].
    #[inline(never)]
    pub(crate) fn try_write_vectored_fast_path(
        &mut self,
        id: ConnId,
        bufs: &[io::IoSlice<'_>],
    ) -> Option<Result<WriteReceipt>> {
        if self.stopped || id.instance != self.instance {
            return None;
        }
        let total_offered: usize = bufs.iter().map(|b| b.len()).sum();
        if total_offered == 0 {
            return None;
        }
        let core_slot = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active || meta.generation != id.generation {
                return None;
            }
            meta.core_slot
        };
        let hot = match self.endpoint.fast_path_slot_hot(core_slot) {
            Some(h) if h.fast_ok() => *h,
            _ => {
                if let Ok(core) = self.open_core(id) {
                    self.maybe_graduate_fast_path(core);
                }
                let h = self.endpoint.fast_path_slot_hot(core_slot)?;
                if !h.fast_ok() {
                    return None;
                }
                *h
            }
        };
        if hot.has_flight() {
            let in_flight = if hot.tx_slot == FAST_PATH_NONE_U16 {
                1
            } else {
                hot.tx_slot & PIPE_SLOT_COUNT_MASK
            };
            if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
                if hot.flight_bytes()
                    >= u32::from(FAST_PATH_MAX_PIPE_FLIGHT) * u32::from(hot.mss) / 2
                {
                    self.mark_conn_high_bdp(core_slot as usize);
                }
                return None;
            }
        }
        if self
            .fast_path
            .as_ref()
            .is_none_or(|r| r.is_handoff_pending(core_slot))
        {
            return None;
        }
        // Reject closed/aborted/released handles identically to cold `writer()`.
        if self
            .connections
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .is_none_or(|c| c.close_requested || c.abort_requested || c.released)
        {
            return None;
        }
        if !self.migrate_pending_tx_to_unsent(id, core_slot) {
            return None;
        }
        let hot = *self.endpoint.fast_path_slot_hot(core_slot)?;
        let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
        let used = (hot.flight_bytes() as usize).saturating_add(unsent_len);
        let mut send_cap = self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
        if used >= send_cap
            && let Some(new_cap) = self.endpoint.fast_path_maybe_expand_send(core_slot, unsent_len)
        {
            self.fast_path.as_deref_mut().unwrap().conn_send_cap[core_slot as usize] = new_cap;
            send_cap = new_cap as usize;
        }
        let room = send_cap.saturating_sub(used);
        if room == 0 {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                c.write_waiting = Some(crate::TxTimestampRequest::default());
            }
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .set_fast_write_waiting(core_slot);
            return Some(Err(Error::WouldBlock(BlockReason::SendBuffer)));
        }
        let to_accept = total_offered.min(room);
        let mem_need = self
            .fast_path
            .as_ref()
            .unwrap()
            .unsent_tx_total_bytes
            .saturating_add(to_accept)
            .saturating_add(hot.flight_bytes() as usize);
        if !self.endpoint.fast_path_tx_memory_ok(mem_need) {
            return None;
        }
        let stream_end = self.endpoint.fast_path_tx_stream_end(core_slot)?;
        let start = stream_end.wrapping_add(unsent_len as u64);
        let mut accepted = 0usize;
        for slice in bufs {
            if slice.is_empty() {
                continue;
            }
            let take = slice.len().min(to_accept - accepted);
            if take == 0 {
                break;
            }
            if !self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .push_unsent_tx(id, core_slot, &slice[..take], self.now)
            {
                if accepted == 0 {
                    return None;
                }
                break;
            }
            accepted += take;
            if accepted == to_accept {
                break;
            }
        }
        if !self.fast_path_drive_active {
            self.set_fast_path_active(true);
        }
        self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
        if accepted < total_offered {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                c.write_waiting = Some(crate::TxTimestampRequest::default());
            }
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .set_fast_write_waiting(core_slot);
            let core = self.connections[id.slot].value.as_ref().unwrap().core;
            if self.fast_path_writable_override(id.slot, core) == Some(true) {
                self.ready.push(id.slot);
            }
        }
        Some(Ok(WriteReceipt {
            accepted,
            range: TxStreamRange {
                start,
                end: start + accepted as u64,
            },
        }))
    }

    /// Queue arbitrary-length write bytes onto `conn_unsent_tx[core_slot]` on a
    /// `FAST_PATH_OK` connection without leaving the fast path.
    #[inline(never)]
    fn try_write_fast_path_unsent(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
    ) -> Option<Result<WriteReceipt>> {
        if self
            .connections
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .is_none_or(|c| c.close_requested || c.abort_requested || c.released)
        {
            return None;
        }
        if !self.migrate_pending_tx_to_unsent(id, core_slot) {
            return None;
        }
        let hot = *self.endpoint.fast_path_slot_hot(core_slot)?;
        if !hot.fast_ok() {
            return None;
        }
        let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
        let used = (hot.flight_bytes() as usize).saturating_add(unsent_len);
        let mut send_cap = self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
        if used >= send_cap
            && let Some(new_cap) = self.endpoint.fast_path_maybe_expand_send(core_slot, unsent_len)
        {
            self.fast_path.as_deref_mut().unwrap().conn_send_cap[core_slot as usize] = new_cap;
            send_cap = new_cap as usize;
        }
        let room = send_cap.saturating_sub(used);
        if room == 0 {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                c.write_waiting = Some(crate::TxTimestampRequest::default());
            }
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .set_fast_write_waiting(core_slot);
            return Some(Err(Error::WouldBlock(BlockReason::SendBuffer)));
        }
        let accept = data.len().min(room);
        let mem_need = self
            .fast_path
            .as_ref()
            .unwrap()
            .unsent_tx_total_bytes
            .saturating_add(accept)
            .saturating_add(hot.flight_bytes() as usize);
        if !self.endpoint.fast_path_tx_memory_ok(mem_need) {
            return None;
        }
        let stream_end = self.endpoint.fast_path_tx_stream_end(core_slot)?;
        let start = stream_end.wrapping_add(unsent_len as u64);
        if !self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .push_unsent_tx(id, core_slot, &data[..accept], self.now)
        {
            return None;
        }
        if !self.fast_path_drive_active {
            self.set_fast_path_active(true);
        }
        self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
        if accept < data.len() {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                c.write_waiting = Some(crate::TxTimestampRequest::default());
            }
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .set_fast_write_waiting(core_slot);
            let core = self.connections[id.slot].value.as_ref().unwrap().core;
            if self.fast_path_writable_override(id.slot, core) == Some(true) {
                self.ready.push(id.slot);
            }
        }
        Some(Ok(WriteReceipt {
            accepted: accept,
            range: TxStreamRange {
                start,
                end: start + accept as u64,
            },
        }))
    }

    /// Move any existing `pending_tx` bytes for `core_slot` into `conn_unsent_tx`
    /// so `pending_tx` and `conn_unsent_tx` stay strictly mutually exclusive in FIFO order.
    #[inline]
    fn migrate_pending_tx_to_unsent(&mut self, id: ConnId, core_slot: u32) -> bool {
        let pending_idx = self.fast_path.as_ref().unwrap().native_to_core[id.slot].pending_tx_idx;
        if pending_idx == u8::MAX {
            return true;
        }
        let slot_idx = usize::from(pending_idx);
        let mut local = core::mem::MaybeUninit::<[u8; FAST_PATH_PENDING_TX_BUF_BYTES]>::uninit();
        let (len, last_now) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let pmeta = fast_path.pending_tx_meta[slot_idx];
            let len = usize::from(pmeta.len);
            if len == 0 {
                fast_path.clear_pending_tx_slot(slot_idx);
                return true;
            }
            #[allow(unsafe_code)]
            // SAFETY: `len <= FAST_PATH_PENDING_TX_BUF_BYTES` and buffers are disjoint.
            unsafe {
                ptr::copy_nonoverlapping(
                    fast_path.pending_tx_bufs[slot_idx].as_ptr(),
                    local.as_mut_ptr().cast::<u8>(),
                    len,
                );
            }
            (len, pmeta.last_now)
        };
        #[allow(unsafe_code)]
        // SAFETY: `local[..len]` was initialized above.
        let slice = unsafe { core::slice::from_raw_parts(local.as_ptr().cast::<u8>(), len) };
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if !fast_path.push_unsent_tx(id, core_slot, slice, last_now) {
            return false;
        }
        fast_path.clear_pending_tx_slot(slot_idx);
        true
    }

    /// Transparent fast-path [`Network::push`] for `FAST_PATH_OK` connections.
    ///
    /// - Enforces RFC 896 Nagle (`#263` §3.1).
    /// - Enforces locked autocorking policy (`#267` §1): holds pipelined
    ///   sub-MSS writes while a prior frame is still in the device on
    ///   `NextPoll`/`Counter` backends (`transmitted: 0, more_work: true`,
    ///   `counters.autocorked += 1` once per hold), and flushes immediately on
    ///   idle-direct, `Synchronous`, `!autocorking`, `nodelay_push`, or full MSS.
    #[inline(never)]
    pub(crate) fn push_fast_path(&mut self, id: ConnId, now: Instant) -> Option<Result<PushReport>> {
        if self.stopped
            || id.instance != self.instance
            || self.tx_pending != 0
            || self.host.output_changes_pending()
        {
            return None;
        }
        let fast_path = self.fast_path.as_ref()?;
        let meta = fast_path.native_to_core.get(id.slot)?;
        if !meta.active || meta.generation != id.generation {
            return None;
        }
        let core_slot = meta.core_slot;
        let pending_idx = meta.pending_tx_idx;
        let has_unsent = fast_path.conn_has_unsent_tx(core_slot);
        let hot = self.endpoint.fast_path_slot_hot(core_slot)?;
        if !hot.fast_ok() || fast_path.is_handoff_pending(core_slot) {
            return None;
        }
        if now < self.now {
            return Some(Err(Error::TimeWentBackwards));
        }

        if has_unsent {
            return self.push_fast_path_unsent(id, core_slot, now);
        }

        if pending_idx == u8::MAX {
            if now != self.now {
                match advance_clock(
                    &mut self.endpoint,
                    &mut self.empty_reader,
                    &mut self.now,
                    now,
                ) {
                    Ok(()) => {}
                    Err(
                        error @ Error::Tcp(ntcp::EndpointError::Connection(
                            ntcp::Error::AmbiguousTimeJump,
                        )),
                    ) => {
                        return Some(Err(self.stop_with_cause(error)));
                    }
                    Err(error) => return Some(Err(error)),
                }
            }
            self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize] &=
                !FAST_PATH_CONN_NODELAY_PUSH;
            if self.has_staged_fast_path_tx() {
                if let Err(err) = self.flush_fast_path_staged_only() {
                    return Some(Err(err));
                }
            }
            return Some(Ok(PushReport {
                transmitted: 0,
                tx_blocked: false,
                more: false,
                more_work: self.tx_staged != 0 || self.has_staged_fast_path_tx(),
            }));
        }

        let slot_idx = usize::from(pending_idx);
        let pend_len = usize::from(fast_path.pending_tx_meta[slot_idx].len);
        let flags = fast_path.conn_fast_path_flags[core_slot as usize];
        let nodelay = (flags & FAST_PATH_CONN_NODELAY) != 0;
        let has_flight = hot.has_flight();
        let hot_mss = usize::from(hot.mss);
        let max_coalesce = hot_mss.min(FAST_PATH_RETX_SLOT_BYTES);
        // `#263` §3.1 P0 Nagle guard: fall back to cold Nagle.
        if !nodelay && has_flight && pend_len < hot_mss {
            return None;
        }

        if now != self.now {
            match advance_clock(
                &mut self.endpoint,
                &mut self.empty_reader,
                &mut self.now,
                now,
            ) {
                Ok(()) => {}
                Err(
                    error @ Error::Tcp(ntcp::EndpointError::Connection(
                        ntcp::Error::AmbiguousTimeJump,
                    )),
                ) => {
                    return Some(Err(self.stop_with_cause(error)));
                }
                Err(error) => return Some(Err(error)),
            }
        }

        let had_nodelay_push = {
            let f = &mut self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize];
            let had = (*f & FAST_PATH_CONN_NODELAY_PUSH) != 0;
            *f &= !FAST_PATH_CONN_NODELAY_PUSH;
            had
        };
        let in_device = match self.tx_completion {
            ntcp_io::TxCompletion::Synchronous => false,
            ntcp_io::TxCompletion::Counter => {
                let mark = self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                mark > self.io.tx_submissions_completed()
            }
            ntcp_io::TxCompletion::NextPoll => {
                let mark = self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                mark == self.tx_epoch
            }
        };
        let should_autocork = self.config.tcp.autocorking
            && !had_nodelay_push
            && in_device
            && has_flight
            && pend_len < max_coalesce;
        if should_autocork {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.pending_tx_meta[slot_idx].last_now =
                fast_path.pending_tx_meta[slot_idx].last_now.max(now);
            let nmeta = &mut fast_path.native_to_core[id.slot];
            if (nmeta.tx_mark & HELD) == 0 {
                nmeta.tx_mark |= HELD;
                nmeta.fast_tx_dirty = true;
                self.counters.autocorked += 1;
            }
            return Some(Ok(PushReport {
                transmitted: 0,
                tx_blocked: false,
                more: false,
                more_work: true,
            }));
        }

        let was_in_rx_burst = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.pending_tx_meta[slot_idx].last_now = now;
            fast_path.native_to_core[id.slot].burst_idx != u8::MAX
        };
        match self.flush_pending_fast_path_tx_slot_outcome(slot_idx) {
            Ok(FastTxEmit::Submitted) => {
                let mut emitted = 1usize;
                let tail_idx = self.fast_path.as_ref().unwrap().native_to_core[id.slot].pending_tx_idx;
                if tail_idx != u8::MAX {
                    let tslot = usize::from(tail_idx);
                    let rem_len =
                        usize::from(self.fast_path.as_ref().unwrap().pending_tx_meta[tslot].len);
                    let in_device_now = match self.tx_completion {
                        ntcp_io::TxCompletion::Synchronous => false,
                        ntcp_io::TxCompletion::Counter => {
                            let mark =
                                self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                            mark > self.io.tx_submissions_completed()
                        }
                        ntcp_io::TxCompletion::NextPoll => {
                            let mark =
                                self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                            mark == self.tx_epoch
                        }
                    };
                    let autocork_tail = self.config.tcp.autocorking
                        && !had_nodelay_push
                        && in_device_now
                        && rem_len < max_coalesce;
                    if autocork_tail {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        let nmeta = &mut fast_path.native_to_core[id.slot];
                        if (nmeta.tx_mark & HELD) == 0 {
                            nmeta.tx_mark |= HELD;
                            nmeta.fast_tx_dirty = true;
                            self.counters.autocorked += 1;
                        }
                    } else {
                        match self.flush_pending_fast_path_tx_slot_outcome(tslot) {
                            Ok(FastTxEmit::Submitted) => {
                                emitted += 1;
                            }
                            Ok(FastTxEmit::QueuedUnsent(n)) => {
                                emitted += n;
                            }
                            Ok(FastTxEmit::HandedOffToCold(n)) => {
                                emitted += n;
                                if let Err(err) = self.flush_fast_path_staged_only() {
                                    return Some(Err(err));
                                }
                                if had_nodelay_push
                                    && let Some(c) = self.connections[id.slot].value.as_mut()
                                {
                                    c.nodelay_push = true;
                                }
                                return Some(self.push(id, now).map(|mut rep| {
                                    rep.transmitted = rep.transmitted.saturating_add(emitted);
                                    rep
                                }));
                            }
                            Ok(FastTxEmit::FallbackToCold) => {
                                if let Err(err) = self.flush_fast_path_staged_only() {
                                    return Some(Err(err));
                                }
                                if had_nodelay_push
                                    && let Some(c) = self.connections[id.slot].value.as_mut()
                                {
                                    c.nodelay_push = true;
                                }
                                return Some(self.push(id, now).map(|mut rep| {
                                    rep.transmitted = rep.transmitted.saturating_add(emitted);
                                    rep
                                }));
                            }
                            Err(err) => return Some(Err(err)),
                        }
                    }
                }
                if self.should_defer_fast_path_tx_flush(was_in_rx_burst) {
                    return Some(Ok(PushReport {
                        transmitted: emitted,
                        tx_blocked: false,
                        more: false,
                        more_work: true,
                    }));
                }
                match self.flush_fast_path_staged_only() {
                    Ok(rem) => Some(Ok(PushReport {
                        transmitted: emitted,
                        tx_blocked: false,
                        more: false,
                        more_work: rem != 0 || self.tx_staged != 0 || self.has_staged_fast_path_tx(),
                    })),
                    Err(err) => Some(Err(err)),
                }
            }
            Ok(FastTxEmit::QueuedUnsent(emitted)) => {
                if self.should_defer_fast_path_tx_flush(was_in_rx_burst) {
                    return Some(Ok(PushReport {
                        transmitted: emitted,
                        tx_blocked: false,
                        more: false,
                        more_work: true,
                    }));
                }
                match self.flush_fast_path_staged_only() {
                    Ok(rem) => Some(Ok(PushReport {
                        transmitted: emitted,
                        tx_blocked: false,
                        more: false,
                        more_work: rem != 0 || self.tx_staged != 0 || self.has_staged_fast_path_tx(),
                    })),
                    Err(err) => Some(Err(err)),
                }
            }
            Ok(FastTxEmit::HandedOffToCold(emitted)) => {
                if had_nodelay_push
                    && let Some(c) = self.connections[id.slot].value.as_mut()
                {
                    c.nodelay_push = true;
                }
                Some(self.push(id, now).map(|mut rep| {
                    rep.transmitted = rep.transmitted.saturating_add(emitted);
                    rep
                }))
            }
            Ok(FastTxEmit::FallbackToCold) => {
                if had_nodelay_push
                    && let Some(c) = self.connections[id.slot].value.as_mut()
                {
                    c.nodelay_push = true;
                }
                None
            }
            Err(err) => Some(Err(err)),
        }
    }

    /// Transparent fast-path [`Network::write_turn`] for unmodified callers
    /// (e.g. `stackbench main` mux).
    ///
    /// Validates every pre-write gate BEFORE calling `now()` so returning `None`
    /// never consumes the `FnOnce() -> Instant` closure. Once `now()` is sampled,
    /// always finishes on the fast path or hands off cleanly to cold `push` using
    /// the already-sampled timestamp.
    #[inline(never)]
    pub(crate) fn write_turn_fast_path<F: FnOnce() -> Instant>(
        &mut self,
        id: ConnId,
        data: &[u8],
        push_short: bool,
        now: &mut Option<F>,
    ) -> Option<Result<(usize, Option<TimedPush>)>> {
        if self.stopped
            || data.is_empty()
            || id.instance != self.instance
            || self.tx_pending != 0
            || self.host.output_changes_pending()
        {
            return None;
        }
        let (core_slot, pending_idx, has_unsent) = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active || meta.generation != id.generation {
                return None;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
            )
        };
        if data.len() > FAST_PATH_RETX_SLOT_BYTES
            || has_unsent
            || self.endpoint.fast_path_has_pacing()
        {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(id, core_slot, data, push_short, now);
        }
        let hot = match self.endpoint.fast_path_slot_hot(core_slot) {
            Some(h) if h.fast_ok() => *h,
            _ => {
                if let Ok(core) = self.open_core(id) {
                    self.maybe_graduate_fast_path(core);
                }
                let h = self.endpoint.fast_path_slot_hot(core_slot)?;
                if !h.fast_ok() {
                    return None;
                }
                *h
            }
        };
        if !hot.fast_ok()
            || hot.neigh_id == FAST_PATH_NONE_U16
            || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot)
        {
            return None;
        }
        if !self.fast_path.as_ref().unwrap().egress_valid {
            core::hint::cold_path();
            let valid = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.egress_valid = valid;
            if !valid {
                return None;
            }
        }
        let max_coalesce = usize::from(hot.mss).min(FAST_PATH_RETX_SLOT_BYTES);
        if data.len() > max_coalesce {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(id, core_slot, data, push_short, now);
        }
        let pend_len = if pending_idx != u8::MAX {
            usize::from(self.fast_path.as_ref().unwrap().pending_tx_meta[usize::from(pending_idx)].len)
        } else {
            0
        };
        if pend_len > max_coalesce {
            return None;
        }
        let new_len = pend_len + data.len();
        // `#286` P0 Perf: when autocorked `pending_tx` wraps past `max_coalesce`
        // (`pend_len + data.len() > max_coalesce` with `data.len() <= max_coalesce`),
        // flush `pending_tx` on the fast path and keep `data` on the fast path
        // (re-autocorking or emitting) instead of demoting the connection to cold!
        let wrap_pending = pending_idx != u8::MAX && new_len > max_coalesce;
        let flags = self.fast_path.as_ref().unwrap().conn_fast_path_flags[core_slot as usize];
        let nodelay = (flags & FAST_PATH_CONN_NODELAY) != 0;
        let in_flight_pre = if hot.has_flight() {
            if hot.tx_slot == FAST_PATH_NONE_U16 {
                1
            } else {
                hot.tx_slot & PIPE_SLOT_COUNT_MASK
            }
        } else {
            0
        };
        if in_flight_pre >= FAST_PATH_MAX_PIPE_FLIGHT {
            return None;
        }
        // Route Nagle-held, send_cap-tight, or snd_wnd-tight writes through
        // `write_turn_fast_path_general` so streaming/bulk writes stay on the fast path.
        // Skip the `conn_send_cap` load and window arithmetic on the single-segment
        // idle RPC case (`!hot.has_flight() && !wrap_pending`, where `new_len <= eff_mss <= send_cap`).
        if hot.has_flight() || wrap_pending {
            let send_cap =
                self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
            let flight_bytes = hot.flight_bytes() as usize;
            let peer_shift = (hot.hot_flags >> ntcp::FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
            let snd_wnd = (u32::from(hot.peer_wnd_wire) << peer_shift) as usize;
            if (!nodelay
                && hot.has_flight()
                && ((!wrap_pending && new_len < usize::from(hot.mss))
                    || (wrap_pending && pend_len < usize::from(hot.mss))))
                || flight_bytes.saturating_add(new_len) > send_cap
                || (hot.has_flight() && flight_bytes.saturating_add(new_len) > snd_wnd)
            {
                core::hint::cold_path();
                return self.write_turn_fast_path_general(id, core_slot, data, push_short, now);
            }
        }
        if self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .retx_ring
            .get_or_init()
            .is_err()
        {
            return None;
        }
        if let Some(evicted_core_slot) = self
            .fast_path
            .as_ref()
            .unwrap()
            .retx_ring
            .as_ref()
            .and_then(|r| r.next_slot_occupied())
            && !self.handle_retx_ring_wrap_eviction(evicted_core_slot, core_slot)
        {
            return None;
        }

        let had_nodelay_push = (flags & FAST_PATH_CONN_NODELAY_PUSH) != 0;
        let in_device = match self.tx_completion {
            ntcp_io::TxCompletion::Synchronous => false,
            ntcp_io::TxCompletion::Counter => {
                let mark = self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                mark > self.io.tx_submissions_completed()
            }
            ntcp_io::TxCompletion::NextPoll => {
                let mark = self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                mark == self.tx_epoch
            }
        };
        let should_autocork = !wrap_pending
            && self.config.tcp.autocorking
            && !had_nodelay_push
            && in_device
            && hot.has_flight()
            && new_len < max_coalesce;
        if should_autocork
            && pending_idx == u8::MAX
            && usize::from(self.fast_path.as_ref().unwrap().pending_tx_live) >= FAST_PATH_PENDING_TX_SLOTS
        {
            return None;
        }

        // All pre-write gates passed: sample `now()` once and never return `None`.
        let t = (now.take().expect("clock closure available"))();
        if t < self.now {
            core::hint::cold_path();
            self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
            return Some(Ok((data.len(), Some((t, Err(Error::TimeWentBackwards))))));
        }
        if t != self.now {
            match advance_clock(
                &mut self.endpoint,
                &mut self.empty_reader,
                &mut self.now,
                t,
            ) {
                Ok(()) => {}
                Err(
                    error @ Error::Tcp(ntcp::EndpointError::Connection(
                        ntcp::Error::AmbiguousTimeJump,
                    )),
                ) => {
                    core::hint::cold_path();
                    self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
                    let err = self.stop_with_cause(error);
                    return Some(Ok((data.len(), Some((t, Err(err))))));
                }
                Err(error) => {
                    core::hint::cold_path();
                    self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
                    return Some(Ok((data.len(), Some((t, Err(error))))));
                }
            }
        }

        if should_autocork {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if pending_idx != u8::MAX {
                let slot_idx = usize::from(pending_idx);
                copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len], data);
                let pmeta = &mut fast_path.pending_tx_meta[slot_idx];
                pmeta.len = new_len as u16;
                pmeta.max_len = pmeta.max_len.max(max_coalesce as u16);
                pmeta.last_now = pmeta.last_now.max(t);
            } else {
                let slot_idx = fast_path
                    .alloc_free_pending_tx_slot()
                    .expect("checked pending_tx_live < RPC_PENDING_TX_SLOTS above");
                copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx], data);
                fast_path.pending_tx_meta[slot_idx] = PendingTxMeta {
                    generation: id.generation,
                    last_now: t,
                    conn_slot: id.slot as u32,
                    core_slot,
                    len: data.len() as u16,
                    max_len: max_coalesce as u16,
                };
                fast_path.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
                fast_path.pending_tx_live += 1;
                fast_path.native_to_core[id.slot].pending_tx_idx = slot_idx as u8;
            }
            let nmeta = &mut fast_path.native_to_core[id.slot];
            if (nmeta.tx_mark & HELD) == 0 {
                nmeta.tx_mark |= HELD;
                nmeta.fast_tx_dirty = true;
                self.counters.autocorked += 1;
            }
            fast_path.stats.tx_fast_writes += 1;
            return Some(Ok((
                data.len(),
                Some((
                    t,
                    Ok(PushReport {
                        transmitted: 0,
                        tx_blocked: false,
                        more: false,
                        more_work: true,
                    }),
                )),
            )));
        }

        if had_nodelay_push {
            self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize] &=
                !FAST_PATH_CONN_NODELAY_PUSH;
        }

        let was_in_rx_burst =
            self.fast_path.as_ref().unwrap().native_to_core[id.slot].burst_idx != u8::MAX;
        if wrap_pending {
            let slot_idx = usize::from(pending_idx);
            self.fast_path.as_deref_mut().unwrap().pending_tx_meta[slot_idx].last_now = t;
            match self.flush_pending_fast_path_tx_slot_outcome(slot_idx) {
                Ok(FastTxEmit::Submitted) => {
                    let mut emitted = 1usize;
                    let in_device_now = match self.tx_completion {
                        ntcp_io::TxCompletion::Synchronous => false,
                        ntcp_io::TxCompletion::Counter => {
                            let mark =
                                self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                            mark > self.io.tx_submissions_completed()
                        }
                        ntcp_io::TxCompletion::NextPoll => {
                            let mark =
                                self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                            mark == self.tx_epoch
                        }
                    };
                    let autocork_tail = self.config.tcp.autocorking
                        && !had_nodelay_push
                        && in_device_now
                        && data.len() < max_coalesce;
                    if autocork_tail {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        let tail_slot = fast_path
                            .alloc_free_pending_tx_slot()
                            .expect("pending_tx slot_idx was just freed");
                        copy_small_slice(&mut fast_path.pending_tx_bufs[tail_slot], data);
                        fast_path.pending_tx_meta[tail_slot] = PendingTxMeta {
                            generation: id.generation,
                            last_now: t,
                            conn_slot: id.slot as u32,
                            core_slot,
                            len: data.len() as u16,
                            max_len: max_coalesce as u16,
                        };
                        fast_path.pending_tx_mask[tail_slot >> 6] |= 1u64 << (tail_slot & 63);
                        fast_path.pending_tx_live += 1;
                        let nmeta = &mut fast_path.native_to_core[id.slot];
                        nmeta.pending_tx_idx = tail_slot as u8;
                        if (nmeta.tx_mark & HELD) == 0 {
                            nmeta.tx_mark |= HELD;
                            nmeta.fast_tx_dirty = true;
                            self.counters.autocorked += 1;
                        }
                        fast_path.stats.tx_fast_writes += 1;
                    } else {
                        let tail_nagle_blocks = !nodelay && data.len() < usize::from(hot.mss);
                        let tail_res = if tail_nagle_blocks {
                            Ok(FastTxEmit::FallbackToCold)
                        } else {
                            self.emit_fast_path_tx_outcome(id, core_slot, data, t)
                        };
                        match tail_res {
                            Ok(FastTxEmit::Submitted) => {
                                emitted += 1;
                                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                            }
                            Ok(FastTxEmit::QueuedUnsent(n)) => {
                                emitted += n;
                                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                            }
                            Ok(FastTxEmit::HandedOffToCold(n)) => {
                                emitted += n;
                                core::hint::cold_path();
                                if let Err(err) = self.flush_fast_path_staged_only() {
                                    return Some(Ok((data.len(), Some((t, Err(err))))));
                                }
                                if had_nodelay_push
                                    && let Some(c) = self.connections[id.slot].value.as_mut()
                                {
                                    c.nodelay_push = true;
                                }
                                let push_res = self.push(id, t).map(|mut rep| {
                                    rep.transmitted = rep.transmitted.saturating_add(emitted);
                                    rep
                                });
                                return Some(Ok((data.len(), Some((t, push_res)))));
                            }
                            Ok(FastTxEmit::FallbackToCold) => {
                                core::hint::cold_path();
                                if let Err(err) = self.flush_fast_path_staged_only() {
                                    return Some(Ok((data.len(), Some((t, Err(err))))));
                                }
                                if let Err(err) =
                                    self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, t)
                                {
                                    return Some(Ok((data.len(), Some((t, Err(err))))));
                                }
                                if had_nodelay_push
                                    && let Some(c) = self.connections[id.slot].value.as_mut()
                                {
                                    c.nodelay_push = true;
                                }
                                let push_res = self.push(id, t).map(|mut rep| {
                                    rep.transmitted = rep.transmitted.saturating_add(emitted);
                                    rep
                                });
                                return Some(Ok((data.len(), Some((t, push_res)))));
                            }
                            Err(err) => return Some(Ok((data.len(), Some((t, Err(err)))))),
                        }
                    }
                    if self.should_defer_fast_path_tx_flush(was_in_rx_burst) {
                        return Some(Ok((
                            data.len(),
                            Some((
                                t,
                                Ok(PushReport {
                                    transmitted: emitted,
                                    tx_blocked: false,
                                    more: false,
                                    more_work: true,
                                }),
                            )),
                        )));
                    }
                    return match self.flush_fast_path_staged_only() {
                        Ok(rem) => Some(Ok((
                            data.len(),
                            Some((
                                t,
                                Ok(PushReport {
                                    transmitted: emitted,
                                    tx_blocked: false,
                                    more: false,
                                    more_work: rem != 0
                                        || self.tx_staged != 0
                                        || self.has_staged_fast_path_tx(),
                                }),
                            )),
                        ))),
                        Err(err) => Some(Ok((data.len(), Some((t, Err(err)))))),
                    };
                }
                Ok(FastTxEmit::QueuedUnsent(mut emitted)) => {
                    match self.queue_cwnd_limited_fast_tx(id, core_slot, data, t) {
                        Ok(FastTxEmit::QueuedUnsent(n2)) => {
                            emitted += n2;
                            self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                            if self.should_defer_fast_path_tx_flush(was_in_rx_burst) {
                                return Some(Ok((
                                    data.len(),
                                    Some((
                                        t,
                                        Ok(PushReport {
                                            transmitted: emitted,
                                            tx_blocked: false,
                                            more: false,
                                            more_work: true,
                                        }),
                                    )),
                                )));
                            }
                            return match self.flush_fast_path_staged_only() {
                                Ok(rem) => Some(Ok((
                                    data.len(),
                                    Some((
                                        t,
                                        Ok(PushReport {
                                            transmitted: emitted,
                                            tx_blocked: false,
                                            more: false,
                                            more_work: rem != 0
                                                || self.tx_staged != 0
                                                || self.has_staged_fast_path_tx(),
                                        }),
                                    )),
                                ))),
                                Err(err) => Some(Ok((data.len(), Some((t, Err(err)))))),
                            };
                        }
                        Ok(FastTxEmit::HandedOffToCold(n2)) => {
                            emitted += n2;
                            if had_nodelay_push
                                && let Some(c) = self.connections[id.slot].value.as_mut()
                            {
                                c.nodelay_push = true;
                            }
                            let push_res = self.push(id, t).map(|mut rep| {
                                rep.transmitted = rep.transmitted.saturating_add(emitted);
                                rep
                            });
                            return Some(Ok((data.len(), Some((t, push_res)))));
                        }
                        Ok(FastTxEmit::Submitted) => {
                            emitted += 1;
                            self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                            return match self.flush_fast_path_staged_only() {
                                Ok(rem) => Some(Ok((
                                    data.len(),
                                    Some((
                                        t,
                                        Ok(PushReport {
                                            transmitted: emitted,
                                            tx_blocked: false,
                                            more: false,
                                            more_work: rem != 0
                                                || self.tx_staged != 0
                                                || self.has_staged_fast_path_tx(),
                                        }),
                                    )),
                                ))),
                                Err(err) => Some(Ok((data.len(), Some((t, Err(err)))))),
                            };
                        }
                        Ok(FastTxEmit::FallbackToCold) => {
                            if let Err(err) =
                                self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, t)
                            {
                                return Some(Ok((data.len(), Some((t, Err(err))))));
                            }
                            if had_nodelay_push
                                && let Some(c) = self.connections[id.slot].value.as_mut()
                            {
                                c.nodelay_push = true;
                            }
                            let push_res = self.push(id, t).map(|mut rep| {
                                rep.transmitted = rep.transmitted.saturating_add(emitted);
                                rep
                            });
                            return Some(Ok((data.len(), Some((t, push_res)))));
                        }
                        Err(err) => return Some(Ok((data.len(), Some((t, Err(err)))))),
                    }
                }
                Ok(FastTxEmit::HandedOffToCold(emitted)) => {
                    core::hint::cold_path();
                    if let Err(err) =
                        self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, t)
                    {
                        return Some(Ok((data.len(), Some((t, Err(err))))));
                    }
                    if had_nodelay_push
                        && let Some(c) = self.connections[id.slot].value.as_mut()
                    {
                        c.nodelay_push = true;
                    }
                    let push_res = self.push(id, t).map(|mut rep| {
                        rep.transmitted = rep.transmitted.saturating_add(emitted);
                        rep
                    });
                    return Some(Ok((data.len(), Some((t, push_res)))));
                }
                Ok(FastTxEmit::FallbackToCold) => {
                    core::hint::cold_path();
                    if let Err(err) =
                        self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, t)
                    {
                        return Some(Ok((data.len(), Some((t, Err(err))))));
                    }
                    if had_nodelay_push
                        && let Some(c) = self.connections[id.slot].value.as_mut()
                    {
                        c.nodelay_push = true;
                    }
                    let push_res = self.push(id, t);
                    return Some(Ok((data.len(), Some((t, push_res)))));
                }
                Err(err) => {
                    self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
                    return Some(Ok((data.len(), Some((t, Err(err))))));
                }
            }
        }

        let emit_res = if pending_idx == u8::MAX {
            self.emit_fast_path_tx_outcome(id, core_slot, data, t)
        } else {
            let slot_idx = usize::from(pending_idx);
            {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len], data);
                let pmeta = &mut fast_path.pending_tx_meta[slot_idx];
                pmeta.len = new_len as u16;
                pmeta.last_now = t;
            }
            self.flush_pending_fast_path_tx_slot_outcome(slot_idx)
        };

        match emit_res {
            Ok(FastTxEmit::Submitted) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                if self.should_defer_fast_path_tx_flush(was_in_rx_burst) {
                    return Some(Ok((
                        data.len(),
                        Some((
                            t,
                            Ok(PushReport {
                                transmitted: 1,
                                tx_blocked: false,
                                more: false,
                                more_work: true,
                            }),
                        )),
                    )));
                }
                match self.flush_fast_path_staged_only() {
                    Ok(rem) => Some(Ok((
                        data.len(),
                        Some((
                            t,
                            Ok(PushReport {
                                transmitted: 1,
                                tx_blocked: false,
                                more: false,
                                more_work: rem != 0
                                    || self.tx_staged != 0
                                    || self.has_staged_fast_path_tx(),
                            }),
                        )),
                    ))),
                    Err(err) => Some(Ok((data.len(), Some((t, Err(err)))))),
                }
            }
            Ok(FastTxEmit::QueuedUnsent(emitted)) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                if self.should_defer_fast_path_tx_flush(was_in_rx_burst) {
                    return Some(Ok((
                        data.len(),
                        Some((
                            t,
                            Ok(PushReport {
                                transmitted: emitted,
                                tx_blocked: false,
                                more: false,
                                more_work: true,
                            }),
                        )),
                    )));
                }
                match self.flush_fast_path_staged_only() {
                    Ok(rem) => Some(Ok((
                        data.len(),
                        Some((
                            t,
                            Ok(PushReport {
                                transmitted: emitted,
                                tx_blocked: false,
                                more: false,
                                more_work: rem != 0
                                    || self.tx_staged != 0
                                    || self.has_staged_fast_path_tx(),
                            }),
                        )),
                    ))),
                    Err(err) => Some(Ok((data.len(), Some((t, Err(err)))))),
                }
            }
            Ok(FastTxEmit::HandedOffToCold(emitted)) => {
                core::hint::cold_path();
                if had_nodelay_push
                    && let Some(c) = self.connections[id.slot].value.as_mut()
                {
                    c.nodelay_push = true;
                }
                let push_res = self.push(id, t).map(|mut rep| {
                    rep.transmitted = rep.transmitted.saturating_add(emitted);
                    rep
                });
                Some(Ok((data.len(), Some((t, push_res)))))
            }
            Ok(FastTxEmit::FallbackToCold) => {
                core::hint::cold_path();
                if pending_idx == u8::MAX {
                    if let Err(err) = self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, t) {
                        return Some(Ok((data.len(), Some((t, Err(err))))));
                    }
                }
                if had_nodelay_push
                    && let Some(c) = self.connections[id.slot].value.as_mut()
                {
                    c.nodelay_push = true;
                }
                let push_res = self.push(id, t);
                Some(Ok((data.len(), Some((t, push_res)))))
            }
            Err(err) => Some(Ok((data.len(), Some((t, Err(err)))))),
        }
    }

    #[cold]
    #[inline(never)]
    fn buffer_fast_or_cold_after_clock_err(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        max_coalesce: usize,
    ) {
        let pending_idx = self.fast_path.as_ref().unwrap().native_to_core[id.slot].pending_tx_idx;
        if pending_idx != u8::MAX {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let slot_idx = usize::from(pending_idx);
            let pend_len = usize::from(fast_path.pending_tx_meta[slot_idx].len);
            let new_len = pend_len + data.len();
            if new_len <= FAST_PATH_PENDING_TX_BUF_BYTES {
                copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len], data);
                fast_path.pending_tx_meta[slot_idx].len = new_len as u16;
                return;
            }
        } else if let Some(slot_idx) = self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .alloc_free_pending_tx_slot()
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            copy_small_slice(&mut fast_path.pending_tx_bufs[slot_idx], data);
            fast_path.pending_tx_meta[slot_idx] = PendingTxMeta {
                generation: id.generation,
                last_now: self.now,
                conn_slot: id.slot as u32,
                core_slot,
                len: data.len() as u16,
                max_len: max_coalesce as u16,
            };
            fast_path.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
            fast_path.pending_tx_live += 1;
            fast_path.native_to_core[id.slot].pending_tx_idx = slot_idx as u8;
            return;
        }
        let _ = self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, self.now);
    }

    /// Transparent fast-path [`Network::readiness`] for `FAST_PATH_OK`
    /// connections: zero wire TX (`#263` §3.2) and zero cold `stream_state`
    /// touch on the common writable case. Falls back to cold `readiness`
    /// (syncing fast state without wire TX) on the rare tight-send-buffer
    /// `!writable` case so `write_waiting` / `Event::Writable` / `check_ready`
    /// remain 100% exact.
    #[inline(never)]
    pub(crate) fn readiness_fast_path(&mut self, id: ConnId) -> Option<Readiness> {
        let fast_path = self.fast_path.as_ref()?;
        if !fast_path.burst_active {
            return None;
        }
        let meta = fast_path.native_to_core.get(id.slot)?;
        if !meta.active || meta.generation != id.generation {
            return None;
        }
        let core_slot = meta.core_slot;
        let hot = self.endpoint.fast_path_slot_hot(core_slot)?;
        if !hot.fast_ok() {
            return None;
        }
        let space = fast_path.conn_send_cap[core_slot as usize] as usize;
        let usage = (hot.flight_bytes() as usize)
            .saturating_add(self.fast_path_pending_tx_bytes(id, core_slot));
        let writable = if usage == 0 {
            space != 0
        } else {
            usage < space && space - usage >= usage / 2
        };
        if !writable {
            let readable = self.has_fast_path_rx_slot(id.slot);
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                if !readable {
                    c.read_waiting = true;
                }
                if c.write_waiting.is_none() {
                    c.write_waiting = Some(crate::TxTimestampRequest::default());
                }
            }
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .set_fast_write_waiting(core_slot);
            return Some(Readiness {
                readable,
                writable: false,
                read_closed: false,
                closed: false,
            });
        }
        let readable = self.has_fast_path_rx_slot(id.slot);
        if !readable
            && let Some(c) = self.connections[id.slot].value.as_mut()
        {
            c.read_waiting = true;
        }
        Some(Readiness {
            readable,
            writable: true,
            read_closed: false,
            closed: false,
        })
    }

    // =========================================================================
    // General multi-segment, GSO/TSO, pacing, Minshall Nagle, and SWS TX engine
    // =========================================================================

    #[cold]
    #[inline(never)]
    fn on_fast_path_ack_write_waiting(&mut self, conn_slot: usize, core_slot: u32) {
        if !self.connections[conn_slot]
            .value
            .as_ref()
            .is_some_and(|c| c.write_waiting.is_some())
        {
            if let Some(fast_path) = self.fast_path.as_deref_mut() {
                fast_path.clear_fast_write_waiting(core_slot);
            }
            return;
        }
        let unsent_len = self
            .fast_path
            .as_ref()
            .map_or(0, |r| r.conn_unsent_tx_len(core_slot));
        if let Some(new_cap) = self.endpoint.fast_path_maybe_expand_send(core_slot, unsent_len)
            && let Some(fast_path) = self.fast_path.as_deref_mut()
        {
            fast_path.conn_send_cap[core_slot as usize] = new_cap;
        }
        let core = self.connections[conn_slot].value.as_ref().unwrap().core;
        if self.fast_path_writable_override(conn_slot, core) != Some(false) {
            self.ready.push(conn_slot);
        }
    }

    #[inline]
    fn fast_path_size_goal(&self, eff_mss: usize, max_snd_wnd: u32) -> usize {
        let Some(caps) = self.segmentation else {
            return eff_mss;
        };
        let headers = FAST_PATH_ETH_IPV4_LEN + 60;
        let gso_bytes = self.aggregate_max_len.saturating_sub(headers);
        let window = max_snd_wnd as usize;
        let cutoff = if window > 536 { window / 2 } else { window };
        let goal = if cutoff != 0 {
            gso_bytes.min(cutoff)
        } else {
            gso_bytes
        };
        ((goal / eff_mss).min(caps.max_segments) * eff_mss).max(eff_mss)
    }

    /// Classify whether `core_slot`'s `conn_unsent_tx` can transmit right now,
    /// must wait for ACKs, must wait for a pacing deadline, or needs cold handoff.
    #[inline]
    fn fast_path_unsent_conn_status(
        &self,
        fast_path: &FastPathState,
        core_slot: u32,
        now: Instant,
    ) -> UnsentTxStatus {
        let unsent_len = fast_path.conn_unsent_tx_len(core_slot);
        if unsent_len == 0 {
            return UnsentTxStatus::Empty;
        }
        let Some(limits) = self.endpoint.fast_path_tx_limits(core_slot, now) else {
            return UnsentTxStatus::FallbackToCold;
        };
        if limits.idle_restart_due || limits.snd_wnd == 0 {
            return UnsentTxStatus::FallbackToCold;
        }
        let eff_mss = usize::from(limits.mss).min(FAST_PATH_RETX_SLOT_BYTES).max(1);
        let max_wnd = limits.cwnd.min(limits.snd_wnd).min(limits.send_capacity) as usize;
        let avail_wnd = max_wnd.saturating_sub(limits.flight_bytes as usize);
        let sendable = unsent_len.min(avail_wnd);
        if sendable == 0 {
            return UnsentTxStatus::Blocked;
        }
        if sendable < eff_mss {
            let nodelay =
                (fast_path.conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY) != 0;
            let nagle = !nodelay && limits.minshall_blocked;
            let sws = sendable < unsent_len
                && sendable < limits.send_capacity as usize
                && sendable < (limits.max_snd_wnd / 2) as usize;
            if nagle {
                return UnsentTxStatus::Blocked;
            }
            if sws {
                return if limits.flight_bytes == 0 {
                    UnsentTxStatus::FallbackToCold
                } else {
                    UnsentTxStatus::Blocked
                };
            }
        }
        if let Some(dl) = limits.pacing_deadline {
            return UnsentTxStatus::PacedUntil(dl);
        }
        if limits.in_flight_segs >= FAST_PATH_MAX_PIPE_FLIGHT {
            return UnsentTxStatus::FallbackToCold;
        }
        UnsentTxStatus::Runnable
    }

    /// Ensure at least `needed` free slots exist in `FastPathRetxRing` (expanding
    /// up to `FAST_PATH_RETX_SLOTS` and evicting other connections' oldest flights
    /// cleanly). Returns the guaranteed free count (`<= needed`).
    #[inline]
    fn ensure_fast_path_retx_room(&mut self, core_slot: u32, needed: usize) -> usize {
        if needed == 0 {
            return 0;
        }
        let avail = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let Ok(ring) = fast_path.retx_ring.get_or_init() else {
                return 0;
            };
            let mut free = ring.free_tail_run();
            while free < needed && ring.active_cap() < FAST_PATH_RETX_SLOTS {
                if !ring.expand_active_window(&mut fast_path.conn_tx_fifo) {
                    break;
                }
                fast_path.retx_ring_peak_slots =
                    fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
                free = ring.free_tail_run();
            }
            fast_path.retx_ring_peak_slots =
                fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
            free
        };
        if avail >= needed {
            return needed;
        }
        self.ensure_fast_path_retx_room_evict(core_slot, needed)
    }

    #[cold]
    #[inline(never)]
    fn ensure_fast_path_retx_room_evict(&mut self, core_slot: u32, needed: usize) -> usize {
        loop {
            let (free, oldest_owner) = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let Some(ring) = fast_path.retx_ring.as_mut() else {
                    return 0;
                };
                let free = ring.free_tail_run();
                if free >= needed {
                    return needed;
                }
                (free, ring.oldest_for_eviction().map(|(_, cs)| cs))
            };
            let Some(evicted_cs) = oldest_owner else {
                return free;
            };
            if evicted_cs == core_slot {
                return free;
            }
            if !self
                .sync_conn_fast_state_to_cold_with_reason(
                    evicted_cs,
                    self.now,
                    FastPathExitReason::RetxRingEviction,
                )
                .unwrap_or(false)
            {
                return free;
            }
            self.fast_path.as_deref_mut().unwrap().stats.retx_ring_evictions += 1;
            if !self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
            {
                return 0;
            }
        }
    }

    /// Multi-segment / GSO / paced path for explicit [`Self::try_write_fast_path`].
    #[inline(never)]
    fn try_write_fast_path_multi(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> Option<Result<usize>> {
        if now < self.now {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
            return None;
        }
        if !self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok())
            || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot)
        {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::SlotNotFast.index()] += 1;
            return None;
        }
        if !self.fast_path.as_ref().unwrap().egress_valid {
            core::hint::cold_path();
            let valid = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.egress_valid = valid;
            if !valid {
                fast_path.stats.tx_egress_not_ready += 1;
                return None;
            }
        }
        // Check `IdleRestart` BEFORE accepting/mutating `conn_unsent_tx` so
        // an idle connection refuses cleanly without leaving uncommitted bytes.
        if let Some(lim) = self.endpoint.fast_path_tx_limits(core_slot, now) {
            if lim.idle_restart_due {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::IdleRestart.index()] += 1;
                return None;
            }
            if lim.in_flight_segs >= FAST_PATH_MAX_PIPE_FLIGHT {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
                if lim.flight_bytes >= u32::from(FAST_PATH_MAX_PIPE_FLIGHT) * u32::from(lim.mss) / 2 {
                    self.mark_conn_high_bdp(core_slot as usize);
                }
                return None;
            }
        } else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::SlotNotFast.index()] += 1;
            return None;
        }
        if now != self.now
            && advance_clock(
                &mut self.endpoint,
                &mut self.empty_reader,
                &mut self.now,
                now,
            )
            .is_err()
        {
            self.fast_path.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
            return None;
        }
        let receipt = match self.try_write_fast_path_unsent(id, core_slot, data)? {
            Ok(r) => r,
            Err(_) => return None,
        };
        let drain = match self.drain_fast_path_tx_conn(id, core_slot, now, PUSH_FRAMES) {
            Ok(d) => d,
            Err(err) => return Some(Err(err)),
        };
        if drain.fallback_to_cold {
            let _ = self.flush_fast_path_staged_only();
            let _ = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::TxFallback,
            );
        }
        Some(Ok(receipt.accepted))
    }

    /// General multi-segment / unsent / paced path for [`Network::write_turn`].
    #[inline(never)]
    fn write_turn_fast_path_general<F: FnOnce() -> Instant>(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        push_short: bool,
        now: &mut Option<F>,
    ) -> Option<Result<(usize, Option<TimedPush>)>> {
        let hot = match self.endpoint.fast_path_slot_hot(core_slot) {
            Some(h) if h.fast_ok() => *h,
            _ => {
                if let Ok(core) = self.open_core(id) {
                    self.maybe_graduate_fast_path(core);
                }
                let h = self.endpoint.fast_path_slot_hot(core_slot)?;
                if !h.fast_ok() {
                    return None;
                }
                *h
            }
        };
        if hot.has_flight() {
            let in_flight = if hot.tx_slot == FAST_PATH_NONE_U16 {
                1
            } else {
                hot.tx_slot & PIPE_SLOT_COUNT_MASK
            };
            if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
                if hot.flight_bytes()
                    >= u32::from(FAST_PATH_MAX_PIPE_FLIGHT) * u32::from(hot.mss) / 2
                {
                    self.mark_conn_high_bdp(core_slot as usize);
                }
                return None;
            }
        }
        if self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot) {
            return None;
        }
        let receipt = match self.try_write_fast_path_unsent(id, core_slot, data)? {
            Ok(r) => r,
            Err(err) => return Some(Err(err)),
        };
        let accepted = receipt.accepted;
        let should_push = accepted != 0 && (accepted == data.len() || push_short);
        if !should_push {
            return Some(Ok((accepted, None)));
        }
        let t = (now.take().expect("clock closure available"))();
        let push_res = self.push(id, t);
        Some(Ok((accepted, Some((t, push_res)))))
    }

    /// Push path for a `FAST_PATH_OK` connection with queued `conn_unsent_tx`.
    #[inline(never)]
    fn push_fast_path_unsent(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
    ) -> Option<Result<PushReport>> {
        if now != self.now {
            match advance_clock(
                &mut self.endpoint,
                &mut self.empty_reader,
                &mut self.now,
                now,
            ) {
                Ok(()) => {}
                Err(
                    error @ Error::Tcp(ntcp::EndpointError::Connection(
                        ntcp::Error::AmbiguousTimeJump,
                    )),
                ) => {
                    return Some(Err(self.stop_with_cause(error)));
                }
                Err(error) => return Some(Err(error)),
            }
        }
        let had_nodelay_push = {
            let f = &mut self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags
                [core_slot as usize];
            let had = (*f & FAST_PATH_CONN_NODELAY_PUSH) != 0;
            *f &= !FAST_PATH_CONN_NODELAY_PUSH;
            had
        };
        let in_device = match self.tx_completion {
            ntcp_io::TxCompletion::Synchronous => false,
            ntcp_io::TxCompletion::Counter => {
                let mark =
                    self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                mark > self.io.tx_submissions_completed()
            }
            ntcp_io::TxCompletion::NextPoll => {
                let mark =
                    self.fast_path.as_ref().unwrap().native_to_core[id.slot].tx_mark & !HELD;
                mark == self.tx_epoch
            }
        };
        if self.config.tcp.autocorking && !had_nodelay_push && in_device {
            let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
            if let Some(limits) = self.endpoint.fast_path_tx_limits(core_slot, now)
                && limits.flight_bytes != 0
                && !limits.idle_restart_due
            {
                let eff_mss = usize::from(limits.mss).min(FAST_PATH_RETX_SLOT_BYTES).max(1);
                let size_goal = self.fast_path_size_goal(eff_mss, limits.max_snd_wnd);
                if unsent_len < size_goal {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    if let Some(Some(q)) = fast_path.conn_unsent_tx.get_mut(core_slot as usize) {
                        q.last_now = q.last_now.max(now);
                    }
                    let nmeta = &mut fast_path.native_to_core[id.slot];
                    if (nmeta.tx_mark & HELD) == 0 {
                        nmeta.tx_mark |= HELD;
                        nmeta.fast_tx_dirty = true;
                        self.counters.autocorked += 1;
                    }
                    return Some(Ok(PushReport {
                        transmitted: 0,
                        tx_blocked: false,
                        more: false,
                        more_work: true,
                    }));
                }
            }
        }

        let was_in_rx_burst =
            self.fast_path.as_ref().unwrap().native_to_core[id.slot].burst_idx != u8::MAX;
        let res = match self.drain_fast_path_tx_conn(id, core_slot, now, PUSH_FRAMES) {
            Ok(r) => r,
            Err(err) => return Some(Err(err)),
        };
        if res.fallback_to_cold {
            if let Err(err) = self.flush_fast_path_staged_only() {
                return Some(Err(err));
            }
            match self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::TxFallback,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    return Some(Ok(PushReport {
                        transmitted: res.transmitted_segs,
                        tx_blocked: true,
                        more: false,
                        more_work: true,
                    }));
                }
                Err(err) => return Some(Err(err)),
            }
            if had_nodelay_push
                && let Some(c) = self.connections[id.slot].value.as_mut()
            {
                c.nodelay_push = true;
            }
            if res.transmitted_segs == 0 {
                return None;
            }
            return Some(self.push(id, now).map(|mut rep| {
                rep.transmitted = rep.transmitted.saturating_add(res.transmitted_segs);
                rep
            }));
        }
        let more = res.more_runnable && res.submissions == PUSH_FRAMES && !res.tx_blocked;
        if self.should_defer_fast_path_tx_flush(was_in_rx_burst) {
            return Some(Ok(PushReport {
                transmitted: res.transmitted_segs,
                tx_blocked: res.tx_blocked,
                more,
                more_work: true,
            }));
        }
        match self.flush_fast_path_staged_only() {
            Ok(rem) => Some(Ok(PushReport {
                transmitted: res.transmitted_segs,
                tx_blocked: res.tx_blocked,
                more,
                more_work: more
                    || res.tx_blocked
                    || rem != 0
                    || self.tx_staged != 0
                    || self.has_staged_fast_path_tx(),
            })),
            Err(err) => Some(Err(err)),
        }
    }

    /// Drain all runnable `unsent_tx_conns` across the network during `Network::drive`
    /// (called AFTER `drive_receive` so incoming ACKs open windows and free retx slots
    /// before building GSO aggregates, and BEFORE `drive_egress`).
    #[inline(never)]
    pub(crate) fn drain_fast_path_unsent_tx(
        &mut self,
        now: Instant,
        max_tx: usize,
        report: &mut DriveReport,
    ) -> Result<usize> {
        if !self.fast_path_active_flag
            || self
                .fast_path
                .as_ref()
                .is_none_or(|r| r.unsent_tx_conns.is_empty())
        {
            return Ok(0);
        }
        let mut total_segs = 0usize;
        let mut rem_budget = max_tx;
        let mut idx = 0usize;
        while rem_budget != 0 {
            let core_slot = {
                let fast_path = self.fast_path.as_ref().unwrap();
                if idx >= fast_path.unsent_tx_conns.len() {
                    break;
                }
                fast_path.unsent_tx_conns[idx]
            };
            let status = {
                let fast_path = self.fast_path.as_ref().unwrap();
                self.fast_path_unsent_conn_status(fast_path, core_slot, now)
            };
            match status {
                UnsentTxStatus::Empty => {
                    self.fast_path
                        .as_deref_mut()
                        .unwrap()
                        .mark_unsent_empty_if_needed(core_slot);
                    continue;
                }
                UnsentTxStatus::Blocked | UnsentTxStatus::PacedUntil(_) => {
                    idx += 1;
                    continue;
                }
                UnsentTxStatus::FallbackToCold => {
                    let _ = self.flush_fast_path_staged_only()?;
                    let _ = self.sync_conn_fast_state_to_cold_with_reason(
                        core_slot,
                        now,
                        FastPathExitReason::TxFallback,
                    )?;
                    if self
                        .fast_path
                        .as_ref()
                        .unwrap()
                        .unsent_tx_conns
                        .get(idx)
                        == Some(&core_slot)
                    {
                        idx += 1;
                    }
                    continue;
                }
                UnsentTxStatus::Runnable => {}
            }
            let cmeta = self.fast_path.as_ref().unwrap().core_to_native[core_slot as usize];
            if !cmeta.active {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .discard_unsent_tx_for_core(core_slot);
                continue;
            }
            let id = ConnId {
                instance: self.instance,
                slot: cmeta.conn_slot as usize,
                generation: cmeta.generation,
            };
            let res = self.drain_fast_path_tx_conn(id, core_slot, now, rem_budget)?;
            total_segs += res.transmitted_segs;
            rem_budget = rem_budget.saturating_sub(res.transmitted_segs);
            if res.tx_blocked {
                report.tx_blocked = true;
                report.more_work = true;
                break;
            }
            if res.fallback_to_cold {
                let _ = self.flush_fast_path_staged_only()?;
                let _ = self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    now,
                    FastPathExitReason::TxFallback,
                )?;
            }
            if self
                .fast_path
                .as_ref()
                .unwrap()
                .unsent_tx_conns
                .get(idx)
                == Some(&core_slot)
            {
                idx += 1;
            }
        }
        Ok(total_segs)
    }

    /// Core ordered multi-segment + hardware GSO/TSO TX emitter for one
    /// `FAST_PATH_OK` connection's `conn_unsent_tx` FIFO.
    ///
    /// - Enforces exact `cwnd`, `snd_wnd`, `send_space`, general pacing,
    ///   Minshall Nagle, and sender SWS.
    /// - Emits zero-copy hardware GSO/TSO aggregates via `io.transmit_packet`
    ///   when `self.segmentation` is available (matching `allow_psh`,
    ///   `max_segments`, `max_aggregate_len`, `max_wire_bytes`, `local_ip_mtu`,
    ///   and `paced_gso_cap`), recording every constituent segment's exact
    ///   payload, sequence range, and send instant in `FastPathRetxRing` and
    ///   `FastPathSlotMeta::pipe_flights`.
    /// - Falls back to ordered scalar segments on the fast path if the backend
    ///   refuses a GSO aggregate (`Unsupported`/`InvalidInput`).
    #[inline(never)]
    fn drain_fast_path_tx_conn(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        max_submissions: usize,
    ) -> Result<DrainFastTxResult> {
        let mut out = DrainFastTxResult::default();
        if max_submissions == 0 {
            let status = {
                let fast_path = self.fast_path.as_ref().unwrap();
                self.fast_path_unsent_conn_status(fast_path, core_slot, now)
            };
            out.more_runnable = matches!(
                status,
                UnsentTxStatus::Runnable | UnsentTxStatus::FallbackToCold
            );
            return Ok(out);
        }
        if !self.fast_path.as_ref().unwrap().egress_valid {
            core::hint::cold_path();
            let valid = self.host.fast_path_egress_table().is_some();
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.egress_valid = valid;
            if !valid {
                fast_path.stats.tx_egress_not_ready += 1;
                out.fallback_to_cold = true;
                return Ok(out);
            }
        }

        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let (now_us, ts_tick) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            (
                fast_path.cached_now_us(now, timebase),
                fast_path.cached_ts_tick(now, timebase, granularity),
            )
        };
        let mut gso_refused_this_call = false;

        while out.submissions < max_submissions {
            let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
            if unsent_len == 0 {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .mark_unsent_empty_if_needed(core_slot);
                break;
            }
            let Some(limits) = self.endpoint.fast_path_tx_limits(core_slot, now) else {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::SlotNotFast.index()] += 1;
                out.fallback_to_cold = true;
                break;
            };
            if limits.idle_restart_due {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::IdleRestart.index()] += 1;
                out.fallback_to_cold = true;
                break;
            }
            if limits.snd_wnd == 0 {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
                out.fallback_to_cold = true;
                break;
            }
            let eff_mss = usize::from(limits.mss).min(FAST_PATH_RETX_SLOT_BYTES).max(1);
            let win_limit = limits.cwnd.min(limits.snd_wnd) as usize;
            let max_wnd = win_limit.min(limits.send_capacity as usize);
            let avail_wnd = max_wnd.saturating_sub(limits.flight_bytes as usize);
            let sendable = unsent_len.min(avail_wnd);
            if sendable == 0 {
                break;
            }
            let nodelay = (self.fast_path.as_ref().unwrap().conn_fast_path_flags
                [core_slot as usize]
                & FAST_PATH_CONN_NODELAY)
                != 0;
            if sendable < eff_mss {
                let nagle = !nodelay && limits.minshall_blocked;
                let sws = sendable < unsent_len
                    && sendable < limits.send_capacity as usize
                    && sendable < (limits.max_snd_wnd / 2) as usize;
                if nagle {
                    break;
                }
                if sws {
                    if limits.flight_bytes == 0 {
                        out.fallback_to_cold = true;
                    }
                    break;
                }
            }
            if limits.pacing_deadline.is_some() {
                break;
            }
            let pipe_room = usize::from(FAST_PATH_MAX_PIPE_FLIGHT.saturating_sub(limits.in_flight_segs));
            if pipe_room == 0 {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
                if limits.flight_bytes >= u32::from(FAST_PATH_MAX_PIPE_FLIGHT) * (eff_mss as u32) / 2 {
                    self.mark_conn_high_bdp(core_slot as usize);
                }
                out.fallback_to_cold = true;
                break;
            }

            // Try hardware GSO/TSO aggregate when >= 2 segments fit.
            let allow_burst_push = !limits.output_group_flush
                || self.segmentation.is_none()
                || limits.startup_flush;
            let mut gso_plan: Option<(usize, usize, bool)> = None;
            if !gso_refused_this_call
                && sendable > eff_mss
                && pipe_room >= 2
                && let Some(caps) = self.segmentation
            {
                let tcp_len = usize::from(limits.tcp_header_len);
                let ip_pkt_mss = 20 + tcp_len + eff_mss;
                if ip_pkt_mss <= caps.local_ip_mtu as usize {
                    let frame_wire = (14 + ip_pkt_mss).max(60);
                    let max_gso_bytes = self
                        .aggregate_max_len
                        .saturating_sub(FAST_PATH_ETH_IPV4_LEN + tcp_len)
                        .min(usize::from(u16::MAX) - 20 - tcp_len);
                    let flush_seg_cap = if limits.output_group_flush
                        && limits.output_group_flush_segs != 0
                    {
                        usize::from(limits.output_group_flush_segs)
                    } else {
                        usize::MAX
                    };
                    let max_gso_segs = caps
                        .max_segments
                        .min(caps.max_wire_bytes / frame_wire)
                        .min(pipe_room)
                        .min(limits.paced_gso_cap)
                        .min(flush_seg_cap);
                    let bounded = sendable.min(max_gso_bytes);
                    let full = (bounded / eff_mss).min(max_gso_segs);
                    if full >= 1 {
                        let rem_tail = bounded - full * eff_mss;
                        let tail = if full < max_gso_segs
                            && rem_tail > 0
                            && full * eff_mss + rem_tail == unsent_len
                            && !(!nodelay && limits.minshall_blocked)
                        {
                            rem_tail
                        } else {
                            0
                        };
                        let mut segs = full + usize::from(tail > 0);
                        let mut total = full * eff_mss + tail;
                        let mut push_end = total == unsent_len
                            || (allow_burst_push
                                && (limits.flight_bytes as usize).saturating_add(total)
                                    == win_limit)
                            || (limits.output_group_flush && segs >= 2);
                        if push_end && !caps.allow_psh {
                            if segs <= 2 {
                                segs = 0;
                            } else {
                                // Match `connection.rs:13740`: drop final pushed segment
                                // so PSH stays on a scalar tail segment.
                                segs -= 1;
                                total = segs * eff_mss;
                                push_end = false;
                            }
                        }
                        if segs >= 2 {
                            let ring_avail = self.ensure_fast_path_retx_room(core_slot, segs);
                            if !self
                                .endpoint
                                .fast_path_slot_hot(core_slot)
                                .is_some_and(|h| h.fast_ok())
                            {
                                out.fallback_to_cold = true;
                                break;
                            }
                            if ring_avail >= segs {
                                gso_plan = Some((segs, total, push_end));
                            } else if ring_avail >= 2 {
                                let mut trim_segs = ring_avail;
                                let mut trim_total = trim_segs * eff_mss;
                                let mut trim_push = trim_total == unsent_len
                                    || (limits.flight_bytes as usize).saturating_add(trim_total)
                                        == win_limit;
                                if trim_push && !caps.allow_psh {
                                    if trim_segs <= 2 {
                                        trim_segs = 0;
                                    } else {
                                        trim_segs -= 1;
                                        trim_total = trim_segs * eff_mss;
                                        trim_push = false;
                                    }
                                }
                                if trim_segs >= 2 {
                                    gso_plan = Some((trim_segs, trim_total, trim_push));
                                }
                            }
                        }
                    }
                }
            }

            if let Some((gso_segs, gso_total, push_end)) = gso_plan {
                // Flush any previously staged scalar frames FIRST to guarantee strict
                // wire FIFO ordering ahead of `transmit_packet(segmentation: Some(..))`.
                if self.fast_path.as_ref().unwrap().tx_staged_since_flush != 0 {
                    let _ = self.flush_fast_path_staged_only()?;
                }
                let (unread_rx_truesize, unread_rx_segs) =
                    self.fast_path_unread_rx_accounting(id.slot, id.generation);
                let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
                let prepared = {
                    let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
                        .try_into()
                        .expect("exact 32 B TCP header region");
                    match self.endpoint.fast_path_tx_multi_prepare_pipelined(
                        core_slot,
                        now,
                        now_us,
                        ts_tick,
                        gso_total as u32,
                        eff_mss as u16,
                        push_end,
                        true,
                        unread_rx_truesize,
                        unread_rx_segs,
                        tcp_hdr,
                    ) {
                        Ok(p) => p,
                        Err(reason) => {
                            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                                [reason.index()] += 1;
                            out.fallback_to_cold = true;
                            break;
                        }
                    }
                };
                let tcp_len = usize::from(prepared.tcp_header_len);
                let Some(prefix) = self
                    .host
                    .fast_path_egress_table_unchecked()
                    .get(prepared.neigh_id)
                else {
                    self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
                    out.fallback_to_cold = true;
                    break;
                };
                let ip_total_len = (20 + tcp_len + gso_total) as u16;
                {
                    let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut frame_hdr
                        [..FAST_PATH_ETH_IPV4_LEN])
                        .try_into()
                        .expect("exact 34 B L2+L3 header");
                    emit_tx_eth_ipv4_34b(prefix, prepared.ipv4_dst_be, ip_total_len, l2l3);
                }
                let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
                let total_frame_len = hdr_len + gso_total;
                let mut gso_buf = {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let mut scratch = std::mem::take(&mut fast_path.gso_tx_scratch);
                    scratch.clear();
                    if scratch.capacity() < total_frame_len
                        && scratch.try_reserve(total_frame_len).is_err()
                    {
                        fast_path.gso_tx_scratch = scratch;
                        gso_refused_this_call = true;
                        continue;
                    }
                    scratch.extend_from_slice(&frame_hdr[..hdr_len]);
                    let q = fast_path.conn_unsent_tx[core_slot as usize]
                        .as_deref()
                        .expect("unsent queue active");
                    let (s0, s1) = q.bytes.as_slices();
                    if gso_total <= s0.len() {
                        scratch.extend_from_slice(&s0[..gso_total]);
                    } else {
                        scratch.extend_from_slice(s0);
                        scratch.extend_from_slice(&s1[..gso_total - s0.len()]);
                    }
                    scratch
                };
                let tx_res = self.io.transmit_segmented(
                    &gso_buf[..total_frame_len],
                    TcpSegmentationRequest {
                        segment_payload_len: eff_mss,
                    },
                );
                gso_buf.clear();
                self.fast_path.as_deref_mut().unwrap().gso_tx_scratch = gso_buf;
                match tx_res {
                    Ok(TxOutcome::Submitted) => {
                        let seq_start = prepared.seq_start;
                        let _ = self.endpoint.fast_path_tx_multi_commit_pipelined(prepared);
                        count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, gso_segs as u64);
                        self.counters.segmented += 1;
                        self.counters.transmitted += gso_segs as u64;
                        let tx_mark = match self.tx_completion {
                            ntcp_io::TxCompletion::Counter => self.tx_submitted,
                            _ => self.tx_epoch,
                        };
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        fast_path.mark_burst_conn_done(id.slot);
                        if fast_path.delack_ring.live_count() != 0 {
                            fast_path.clear_delack_slot(core_slot);
                        }
                        {
                            let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                            let fifo = &mut fast_path.conn_tx_fifo[core_slot as usize];
                            let q = fast_path.conn_unsent_tx[core_slot as usize]
                                .as_deref_mut()
                                .expect("unsent queue active");
                            let mut scratch = [0u8; FAST_PATH_RETX_SLOT_BYTES];
                            let (s0, s1) = q.bytes.as_slices();
                            let mut off = 0usize;
                            for _ in 0..gso_segs {
                                let seg_len = (gso_total - off).min(eff_mss);
                                let seg_seq = seq_start.wrapping_add(off as u32);
                                let seg_end = seg_seq.wrapping_add(seg_len as u32);
                                let payload_slice: &[u8] = if off + seg_len <= s0.len() {
                                    &s0[off..off + seg_len]
                                } else if off >= s0.len() {
                                    let o1 = off - s0.len();
                                    &s1[o1..o1 + seg_len]
                                } else {
                                    let n0 = s0.len() - off;
                                    scratch[..n0].copy_from_slice(&s0[off..]);
                                    scratch[n0..seg_len].copy_from_slice(&s1[..seg_len - n0]);
                                    &scratch[..seg_len]
                                };
                                let _ = ring.alloc_slot_for_conn(
                                    fifo,
                                    core_slot,
                                    now,
                                    seg_seq,
                                    seg_end,
                                    payload_slice,
                                );
                                off += seg_len;
                            }
                            q.bytes.drain(..gso_total);
                        }
                        fast_path.unsent_tx_total_bytes =
                            fast_path.unsent_tx_total_bytes.saturating_sub(gso_total);
                        fast_path.mark_unsent_empty_if_needed(core_slot);
                        let meta = &mut fast_path.native_to_core[id.slot];
                        meta.tx_mark = tx_mark;
                        meta.fast_tx_dirty = true;
                        fast_path.stats.tx_fast_wire_packets += gso_segs as u64;
                        fast_path.tx_staged_since_flush += 1;
                        let should_flush =
                            fast_path.tx_staged_since_flush >= fast_path.tx_flush_threshold;
                        if should_flush {
                            let _ = self.flush_fast_path_staged_only()?;
                        }
                        out.transmitted_segs += gso_segs;
                        out.submissions += 1;
                        continue;
                    }
                    Ok(TxOutcome::WouldBlock) => {
                        self.counters.backend_backpressure += 1;
                        self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                        out.tx_blocked = true;
                        out.more_runnable = true;
                        break;
                    }
                    Ok(TxOutcome::Rejected) => {
                        self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                        out.fallback_to_cold = true;
                        break;
                    }
                    Err(TcpSegmentationError::Unsupported | TcpSegmentationError::InvalidInput) => {
                        // Refused GSO aggregate: count and immediately emit ordered
                        // scalar segments on the fast path!
                        self.counters.segmentation_refused += 1;
                        gso_refused_this_call = true;
                    }
                    Err(TcpSegmentationError::Other(io_err)) => {
                        return Err(self.stop_with_error(io_err));
                    }
                }
            }

            // Scalar single segment (up to `eff_mss`), preserving exact `PSH` on
            // queue-emptying and window-filling (`burst_push`) segments.
            let seg_len = sendable.min(eff_mss);
            let push_end = seg_len == unsent_len
                || (allow_burst_push
                    && (limits.flight_bytes as usize).saturating_add(seg_len) == win_limit);
            if self.ensure_fast_path_retx_room(core_slot, 1) == 0 {
                let stats = &mut self.fast_path.as_deref_mut().unwrap().stats;
                stats.tx_retx_ring_full += 1;
                stats.tx_fallbacks[FastPathTxFallbackReason::RetxRingFull.index()] += 1;
                out.fallback_to_cold = true;
                break;
            }
            if !self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
            {
                out.fallback_to_cold = true;
                break;
            }

            let (unread_rx_truesize, unread_rx_segs) =
                self.fast_path_unread_rx_accounting(id.slot, id.generation);
            let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
            let prepared = {
                let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
                    .try_into()
                    .expect("exact 32 B TCP header region");
                match self.endpoint.fast_path_tx_multi_prepare_pipelined(
                    core_slot,
                    now,
                    now_us,
                    ts_tick,
                    seg_len as u32,
                    eff_mss as u16,
                    push_end,
                    false,
                    unread_rx_truesize,
                    unread_rx_segs,
                    tcp_hdr,
                ) {
                    Ok(p) => p,
                    Err(reason) => {
                        self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                            [reason.index()] += 1;
                        out.fallback_to_cold = true;
                        break;
                    }
                }
            };
            let tcp_len = usize::from(prepared.tcp_header_len);
            let Some(prefix) = self
                .host
                .fast_path_egress_table_unchecked()
                .get(prepared.neigh_id)
            else {
                self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
                out.fallback_to_cold = true;
                break;
            };
            let ip_total_len = (20 + tcp_len + seg_len) as u16;
            {
                let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut frame_hdr
                    [..FAST_PATH_ETH_IPV4_LEN])
                    .try_into()
                    .expect("exact 34 B L2+L3 header");
                emit_tx_eth_ipv4_34b(prefix, prepared.ipv4_dst_be, ip_total_len, l2l3);
            }
            let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;

            let mut seg_scratch = [0u8; FAST_PATH_RETX_SLOT_BYTES];
            let used_scratch = {
                let fast_path = self.fast_path.as_ref().unwrap();
                let q = fast_path.conn_unsent_tx[core_slot as usize]
                    .as_deref()
                    .expect("unsent queue active");
                let (s0, s1) = q.bytes.as_slices();
                if seg_len <= s0.len() {
                    false
                } else {
                    let n0 = s0.len();
                    seg_scratch[..n0].copy_from_slice(s0);
                    seg_scratch[n0..seg_len].copy_from_slice(&s1[..seg_len - n0]);
                    true
                }
            };
            let ipv4_csum_offload = self.fast_path.as_ref().unwrap().tx_ipv4_offload;
            let mut tx_res = {
                let fast_path = self.fast_path.as_ref().unwrap();
                let payload_slice: &[u8] = if used_scratch {
                    &seg_scratch[..seg_len]
                } else {
                    let (s0, _) = fast_path.conn_unsent_tx[core_slot as usize]
                        .as_deref()
                        .unwrap()
                        .bytes
                        .as_slices();
                    &s0[..seg_len]
                };
                if !tcp_csum_offload {
                    complete_tcp_checksum_from_pseudo(
                        &mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len],
                        payload_slice,
                    );
                }
                if !ipv4_csum_offload {
                    let ip_hdr: &[u8; 20] =
                        (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
                    let csum = ipv4_header_checksum_20b(ip_hdr);
                    frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
                }
                self.io.transmit_fast_path_copy_staged(
                    &frame_hdr[..hdr_len],
                    payload_slice,
                    FastPathTxFlags {
                        ipv4_checksum_offload: ipv4_csum_offload,
                        tcp_checksum_offload: tcp_csum_offload,
                    },
                )
            };
            if matches!(tx_res, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
                core::hint::cold_path();
                self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload = false;
                let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
                let csum = ipv4_header_checksum_20b(ip_hdr);
                frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
                let fast_path = self.fast_path.as_ref().unwrap();
                let payload_slice: &[u8] = if used_scratch {
                    &seg_scratch[..seg_len]
                } else {
                    let (s0, _) = fast_path.conn_unsent_tx[core_slot as usize]
                        .as_deref()
                        .unwrap()
                        .bytes
                        .as_slices();
                    &s0[..seg_len]
                };
                tx_res = self.io.transmit_fast_path_copy_staged(
                    &frame_hdr[..hdr_len],
                    payload_slice,
                    FastPathTxFlags {
                        ipv4_checksum_offload: false,
                        tcp_checksum_offload: tcp_csum_offload,
                    },
                );
            }

            match tx_res {
                Ok(TxOutcome::Submitted) => {
                    let seq_start = prepared.seq_start;
                    let seq_end = prepared.seq_end;
                    let _ = self.endpoint.fast_path_tx_multi_commit_pipelined(prepared);
                    count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                    self.counters.transmitted += 1;
                    let tx_mark = match self.tx_completion {
                        ntcp_io::TxCompletion::Counter => self.tx_submitted,
                        _ => self.tx_epoch,
                    };
                    let should_flush = {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        fast_path.mark_burst_conn_done(id.slot);
                        if fast_path.delack_ring.live_count() != 0 {
                            fast_path.clear_delack_slot(core_slot);
                        }
                        {
                            let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                            let fifo = &mut fast_path.conn_tx_fifo[core_slot as usize];
                            let q = fast_path.conn_unsent_tx[core_slot as usize]
                                .as_deref_mut()
                                .expect("unsent queue active");
                            let payload_slice: &[u8] = if used_scratch {
                                &seg_scratch[..seg_len]
                            } else {
                                let (s0, _) = q.bytes.as_slices();
                                &s0[..seg_len]
                            };
                            let _ = ring.alloc_slot_for_conn(
                                fifo,
                                core_slot,
                                now,
                                seq_start,
                                seq_end,
                                payload_slice,
                            );
                            q.bytes.drain(..seg_len);
                        }
                        fast_path.unsent_tx_total_bytes =
                            fast_path.unsent_tx_total_bytes.saturating_sub(seg_len);
                        fast_path.mark_unsent_empty_if_needed(core_slot);
                        let meta = &mut fast_path.native_to_core[id.slot];
                        meta.tx_mark = tx_mark;
                        meta.fast_tx_dirty = true;
                        fast_path.stats.tx_fast_wire_packets += 1;
                        fast_path.tx_staged_since_flush += 1;
                        fast_path.tx_staged_since_flush >= fast_path.tx_flush_threshold
                    };
                    if should_flush {
                        let _ = self.flush_fast_path_staged_only()?;
                    }
                    out.transmitted_segs += 1;
                    out.submissions += 1;
                }
                Ok(TxOutcome::WouldBlock) => {
                    self.counters.backend_backpressure += 1;
                    self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                    out.tx_blocked = true;
                    out.more_runnable = true;
                    break;
                }
                Ok(TxOutcome::Rejected)
                | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                    self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                    out.fallback_to_cold = true;
                    break;
                }
                Err(TransmitError::Other(io_err)) => {
                    return Err(self.stop_with_error(io_err));
                }
            }
        }

        if !out.tx_blocked && !out.fallback_to_cold {
            let status = {
                let fast_path = self.fast_path.as_ref().unwrap();
                self.fast_path_unsent_conn_status(fast_path, core_slot, now)
            };
            out.more_runnable = matches!(
                status,
                UnsentTxStatus::Runnable | UnsentTxStatus::FallbackToCold
            );
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlockReason, EthernetNextHop, Event, NetworkConfig, ReadOutcome, WorkBudget, WriteOptions,
    };
    use ntcp_fast_path::{FAST_PATH_RETX_INIT_SLOTS, FastPathRetxRing, burst_now_us, burst_ts_tick};
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
        net::SocketAddr,
        rc::Rc,
    };

    const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
    const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
    const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

    // =========================================================================
    // 1. RpcRetxRing unit tests: FIFO wrap/eviction & O(1) oldest-bit timeout
    // =========================================================================

    #[test]
    fn retx_ring_alloc_retire_and_wrap_eviction() {
        let mut ring = FastPathRetxRing::try_new().unwrap();
        assert_eq!(ring.live_count(), 0);
        assert_eq!(ring.next_slot(), 0);

        // Fill all `FAST_PATH_RETX_SLOTS` slots across separate FIFOs (expanding the
        // initial L2-resident 1,024-slot window on demand to full capacity).
        let mut fifos = vec![ConnTxFifo::default(); FAST_PATH_RETX_SLOTS + 4];
        while ring.active_cap() < FAST_PATH_RETX_SLOTS {
            assert!(ring.expand_active_window(&mut fifos));
        }
        for i in 0..FAST_PATH_RETX_SLOTS {
            let payload = [(i & 0xff) as u8, ((i >> 8) & 0xff) as u8, 0xAA, 0x55];
            assert_eq!(ring.next_slot_occupied(), None);
            let slot = ring.alloc_slot_for_conn(
                &mut fifos[i],
                i as u32,
                (i as u64) * 10,
                1000,
                1004,
                &payload,
            );
            assert_eq!(slot, i as u16);
        }
        assert_eq!(ring.live_count(), FAST_PATH_RETX_SLOTS as u16);

        // Retire slot 0 and slot 2 before wrap; leave slot 1 live!
        ring.retire_conn_acked(&mut fifos[0], 1004, 0);
        ring.retire_conn_acked(&mut fifos[2], 1004, 0);
        assert_eq!(ring.live_count(), (FAST_PATH_RETX_SLOTS - 2) as u16);
        assert!(!ring.is_live(0));
        assert!(ring.is_live(1));
        assert!(!ring.is_live(2));

        // Reallocate free slot(s) until the ring collides with oldest live slot 1
        // (1 alloc on FIFO wrap ring, 2 allocs on LIFO freelist ring — works on both!).
        let mut next_extra = 0usize;
        while ring.next_slot_occupied().is_none() {
            let sl = ring.alloc_slot_for_conn(
                &mut fifos[FAST_PATH_RETX_SLOTS + next_extra],
                9000 + next_extra as u32,
                50_000 + (next_extra as u64) * 5,
                2000,
                2008,
                b"wrapped0",
            );
            assert!(sl == 0 || sl == 2);
            next_extra += 1;
            assert!(next_extra <= 2);
        }
        // Oldest live slot is STILL slot 1 (`tx_instant == 10`), NOT newly written slots (`>= 50_000`)!
        assert_eq!(ring.oldest_live_tx_instant(), Some(10));

        // Full/wrapped slot collision: `next_slot_occupied` reports owner 1 so caller
        // detaches owner 1's entire FIFO cleanly BEFORE overwriting!
        assert_eq!(ring.next_slot_occupied(), Some(1));
        let evicted_slot = ring.peek_single_slot(&fifos[1]).unwrap();
        assert_eq!(evicted_slot, 1);
        {
            let evicted_slice = ring.flight_slice(evicted_slot);
            assert_eq!(evicted_slice.payload, &[1, 0, 0xAA, 0x55]);
            assert_eq!(evicted_slice.seq_start, 1000);
            assert_eq!(evicted_slice.seq_end, 1004);
        }
        ring.commit_detach_single_slot(&mut fifos[1], evicted_slot);
        assert_eq!(ring.next_slot_occupied(), None);

        let s1 = ring.alloc_slot_for_conn(
            &mut fifos[FAST_PATH_RETX_SLOTS + 2],
            9002,
            50_010,
            3000,
            3008,
            b"wrapped1",
        );
        assert_eq!(s1, 1);
        let detached = ring.peek_single_slot(&fifos[FAST_PATH_RETX_SLOTS + 2]).unwrap();
        assert_eq!(detached, 1);
        assert_eq!(ring.flight_slice(detached).payload, b"wrapped1");
        ring.commit_detach_single_slot(&mut fifos[FAST_PATH_RETX_SLOTS + 2], detached);
        assert!(!ring.is_live(1));
    }

    #[test]
    fn retx_ring_oldest_bit_timeout_and_wrap_around() {
        let mut ring = FastPathRetxRing::try_new().unwrap();

        // Advance near end of active ring window so live slots wrap past `cap - 1 -> 0`.
        let cap = ring.active_cap();
        let start = cap - 3;
        let mut scratch_fifo = ConnTxFifo::default();
        for i in 0..start {
            let s = ring.alloc_slot_for_conn(&mut scratch_fifo, i as u32, 100, 1, 2, b"x");
            ring.retire_conn_acked(&mut scratch_fifo, 2, 0);
            assert!(!ring.is_live(s));
        }
        assert_eq!(ring.live_count(), 0);
        assert_eq!(ring.oldest_live_tx_instant(), None);

        // Allocate 5 distinct live slots across u32 wrap-around timestamps.
        let base = (u32::MAX as u64) + 1;
        let mut fifos = [ConnTxFifo::default(); 5];
        let s_a = ring.alloc_slot_for_conn(&mut fifos[0], 10, base - 500, 0, 5, b"slotA");
        let s_b = ring.alloc_slot_for_conn(&mut fifos[1], 11, base - 200, 0, 5, b"slotB");
        let s_c = ring.alloc_slot_for_conn(&mut fifos[2], 12, base + 100, 0, 5, b"slotC");
        let s_d = ring.alloc_slot_for_conn(&mut fifos[3], 13, base + 500, 0, 5, b"slotD");
        let s_e = ring.alloc_slot_for_conn(&mut fifos[4], 14, base + 900, 0, 5, b"slotE");
        let all = [s_a, s_b, s_c, s_d, s_e];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }

        // Retire out-of-order: retire s_a and s_c, leaving s_b, s_d, s_e live.
        ring.retire_conn_acked(&mut fifos[0], 5, 0);
        ring.retire_conn_acked(&mut fifos[2], 5, 0);
        assert_eq!(ring.live_count(), 3);
        assert_eq!(ring.oldest_live_tx_instant(), Some(base - 200));

        // At base + 1_500, elapsed for s_b (base - 200) is 1_700 < 2_000.
        assert_eq!(ring.peek_timed_out(base + 1_500, 2_000), None);
        assert_eq!(ring.live_count(), 3);

        // At base + 1_800, elapsed for s_b is 2_000 >= 2_000 -> promotes s_b ONLY!
        let (c_b, idx_b) = ring.peek_timed_out(base + 1_800, 2_000).unwrap();
        assert_eq!((c_b, idx_b), (11, s_b));
        let det_b = ring.peek_single_slot(&fifos[1]).unwrap();
        assert_eq!(ring.flight_slice(det_b).payload, b"slotB");
        ring.commit_detach_single_slot(&mut fifos[1], det_b);
        assert_eq!(ring.live_count(), 2);
        assert_eq!(ring.oldest_live_tx_instant(), Some(base + 500));

        // s_d (base + 500) elapsed is 1_300 < 2_000 -> stops immediately in O(1)!
        assert_eq!(ring.peek_timed_out(base + 1_800, 2_000), None);

        // Advance to base + 2_500 -> s_d (base + 500, elapsed 2_000) promotes across wrap!
        let (c_d, idx_d) = ring.peek_timed_out(base + 2_500, 2_000).unwrap();
        assert_eq!((c_d, idx_d), (13, s_d));
        let det_d = ring.peek_single_slot(&fifos[3]).unwrap();
        assert_eq!(ring.flight_slice(det_d).payload, b"slotD");
        ring.commit_detach_single_slot(&mut fifos[3], det_d);
        assert_eq!(ring.peek_timed_out(base + 2_500, 2_000), None);

        // Advance to base + 2_900 -> s_e (base + 900, elapsed 2_000) promotes; ring empty.
        let (c_e, idx_e) = ring.peek_timed_out(base + 2_900, 2_000).unwrap();
        assert_eq!((c_e, idx_e), (14, s_e));
        let det_e = ring.peek_single_slot(&fifos[4]).unwrap();
        assert_eq!(ring.flight_slice(det_e).payload, b"slotE");
        ring.commit_detach_single_slot(&mut fifos[4], det_e);
        assert_eq!(ring.live_count(), 0);
        assert_eq!(ring.oldest_live_tx_instant(), None);
        assert_eq!(ring.peek_timed_out(base + 10_000, 2_000), None);
    }

    // =========================================================================
    // 2. Mock burst PacketIo + Network RPC burst lifecycle tests
    // =========================================================================

    type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;

    struct BurstStats {
        rx_burst_calls: Cell<usize>,
        rx_release_calls: Cell<usize>,
        rx_released_slots: Cell<usize>,
        rx_promote_calls: Cell<usize>,
        duplicate_promote_calls: Cell<usize>,
        fail_promote_slot: Cell<Option<u32>>,
        tx_staged_calls: Cell<usize>,
        tx_flush_calls: Cell<usize>,
        tso_calls: Cell<usize>,
        tso_segments: Cell<usize>,
        flow_mark_installs: Cell<usize>,
        flow_mark_removals: Cell<usize>,
        marked_rx_hits: Cell<usize>,
        tx_block_remaining: Cell<usize>,
        fast_path_tx_block_remaining: Cell<usize>,
        fast_path_tx_reject_remaining: Cell<usize>,
    }

    impl BurstStats {
        fn new() -> Rc<Self> {
            Rc::new(Self {
                rx_burst_calls: Cell::new(0),
                rx_release_calls: Cell::new(0),
                rx_released_slots: Cell::new(0),
                rx_promote_calls: Cell::new(0),
                duplicate_promote_calls: Cell::new(0),
                fail_promote_slot: Cell::new(None),
                tx_staged_calls: Cell::new(0),
                tx_flush_calls: Cell::new(0),
                tso_calls: Cell::new(0),
                tso_segments: Cell::new(0),
                flow_mark_installs: Cell::new(0),
                flow_mark_removals: Cell::new(0),
                marked_rx_hits: Cell::new(0),
                tx_block_remaining: Cell::new(0),
                fast_path_tx_block_remaining: Cell::new(0),
                fast_path_tx_reject_remaining: Cell::new(0),
            })
        }
    }

    fn dpdk_tso_caps() -> ntcp_io::TcpSegmentationCapabilities {
        ntcp_io::TcpSegmentationCapabilities {
            max_aggregate_len: 65_535,
            max_segments: 64,
            max_wire_bytes: 65_535 + 63 * 114,
            local_ip_mtu: 1500,
            allow_psh: false,
            allow_cwr: false,
        }
    }

    /// Split an Ethernet + IPv4 + TCP TSO aggregate into MTU-sized wire frames
    /// with valid IPv4 & TCP checksums (matching `mlx5`/Linux `tcp_gso_segment`).
    fn cut_eth_ipv4_tso(frame: &[u8], mss: usize) -> Vec<Vec<u8>> {
        let ip = 14usize;
        assert_eq!(frame[12..14], [0x08, 0x00]);
        assert_eq!(frame[ip] >> 4, 4);
        let tcp = ip + 20;
        let payload = tcp + usize::from(frame[tcp + 12] >> 4) * 4;
        let data = &frame[payload..];
        let count = data.len().div_ceil(mss);
        let base_seq = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap());
        let addrs = ntcp::IpMetadata {
            source: IpAddr::from(<[u8; 4]>::try_from(&frame[ip + 12..ip + 16]).unwrap()),
            destination: IpAddr::from(<[u8; 4]>::try_from(&frame[ip + 16..ip + 20]).unwrap()),
        };
        (0..count)
            .map(|n| {
                let chunk = &data[n * mss..((n + 1) * mss).min(data.len())];
                let mut seg = frame[..payload].to_vec();
                seg.extend_from_slice(chunk);
                let ip_len = (seg.len() - ip) as u16;
                seg[ip + 2..ip + 4].copy_from_slice(&ip_len.to_be_bytes());
                seg[ip + 10..ip + 12].fill(0);
                let ip_hdr: &[u8; 20] = seg[ip..tcp].try_into().unwrap();
                let ip_csum = ipv4_header_checksum_20b(ip_hdr);
                seg[ip + 10..ip + 12].copy_from_slice(&ip_csum.to_be_bytes());
                seg[tcp + 4..tcp + 8]
                    .copy_from_slice(&base_seq.wrapping_add((n * mss) as u32).to_be_bytes());
                if n + 1 != count {
                    seg[tcp + 13] &= !0x09; // PSH | FIN only on final segment
                }
                if n != 0 {
                    seg[tcp + 13] &= !0x80; // CWR only on first segment
                }
                seg[tcp + 16..tcp + 18].fill(0);
                let tcp_csum = ntcp::wire::checksum(addrs, &seg[tcp..]).unwrap();
                seg[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
                if seg.len() < 60 {
                    seg.resize(60, 0);
                }
                seg
            })
            .collect()
    }

    #[derive(Clone, Copy)]
    struct MockFlowRule {
        handle: u64,
        local_ip: std::net::Ipv4Addr,
        remote_ip: std::net::Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        mark: u32,
    }

    struct MockBurstIo {
        incoming: Queue,
        outgoing: Queue,
        active_burst: Vec<Option<Box<[u8]>>>,
        tx_stage: Vec<Vec<u8>>,
        stats: Rc<BurstStats>,
        tx_ipv4_csum: bool,
        tx_tcp_csum: bool,
        rx_l3_good: bool,
        rx_l4_good: bool,
        tx_completion: ntcp_io::TxCompletion,
        tso: Option<ntcp_io::TcpSegmentationCapabilities>,
        rx_frame_truesize: Option<u32>,
        burst_supported: bool,
        flow_marks: Vec<MockFlowRule>,
        next_flow_handle: u64,
    }

    impl MockBurstIo {
        fn new(incoming: &Queue, outgoing: &Queue, stats: Rc<BurstStats>) -> Self {
            Self {
                incoming: incoming.clone(),
                outgoing: outgoing.clone(),
                active_burst: Vec::new(),
                tx_stage: Vec::new(),
                stats,
                tx_ipv4_csum: true,
                tx_tcp_csum: false,
                rx_l3_good: true,
                rx_l4_good: true,
                tx_completion: ntcp_io::TxCompletion::Synchronous,
                tso: None,
                rx_frame_truesize: None,
                burst_supported: true,
                flow_marks: Vec::new(),
                next_flow_handle: 1,
            }
        }

        fn with_tso(mut self, caps: ntcp_io::TcpSegmentationCapabilities) -> Self {
            self.tso = Some(caps);
            self
        }

        fn with_rx_frame_truesize(mut self, truesize: u32) -> Self {
            self.rx_frame_truesize = Some(truesize);
            self
        }

        fn without_rx_burst(mut self) -> Self {
            self.burst_supported = false;
            self
        }

        fn with_tx_completion(mut self, completion: ntcp_io::TxCompletion) -> Self {
            self.tx_completion = completion;
            self
        }

        fn with_af_packet_sw_csum(mut self) -> Self {
            self.rx_l3_good = false;
            self.rx_l4_good = false;
            self.tx_ipv4_csum = false;
            self.tx_tcp_csum = false;
            self
        }

        fn lookup_mark(&self, frame: &[u8]) -> u32 {
            if frame.len() < 54 || frame[12] != 0x08 || frame[13] != 0x00 || frame[14] != 0x45 || frame[23] != 6 {
                return 0;
            }
            let src_ip = std::net::Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
            let dst_ip = std::net::Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
            let src_port = u16::from_be_bytes([frame[34], frame[35]]);
            let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
            for rule in &self.flow_marks {
                if rule.local_ip == dst_ip
                    && rule.remote_ip == src_ip
                    && rule.local_port == dst_port
                    && rule.remote_port == src_port
                {
                    return rule.mark;
                }
            }
            0
        }
    }

    impl PacketIo for MockBurstIo {
        fn layer(&self) -> PacketLayer {
            PacketLayer::Ethernet
        }
        fn max_packet_len(&self) -> Option<usize> {
            Some(1514)
        }
        fn tcp_checksum_offload(&self) -> bool {
            self.tx_tcp_csum
        }
        fn tx_completion(&self) -> ntcp_io::TxCompletion {
            self.tx_completion
        }
        fn tcp_segmentation_capabilities(&self) -> Option<ntcp_io::TcpSegmentationCapabilities> {
            self.tso
        }
        fn transmit_segmented(
            &mut self,
            packet: &[u8],
            request: ntcp_io::TcpSegmentationRequest,
        ) -> core::result::Result<TxOutcome, ntcp_io::TcpSegmentationError> {
            let caps = self.tso.ok_or(ntcp_io::TcpSegmentationError::Unsupported)?;
            assert!(packet.len() <= caps.max_aggregate_len);
            let segs = cut_eth_ipv4_tso(packet, request.segment_payload_len);
            self.stats.tso_calls.set(self.stats.tso_calls.get() + 1);
            self.stats
                .tso_segments
                .set(self.stats.tso_segments.get() + segs.len());
            let mut out = self.outgoing.borrow_mut();
            for seg in segs {
                out.push_back(seg);
            }
            Ok(TxOutcome::Submitted)
        }
        fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
            let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
                return Ok(None);
            };
            out[..pkt.len()].copy_from_slice(&pkt);
            Ok(Some(pkt.len()))
        }
        fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
            let block = self.stats.tx_block_remaining.get();
            if block != 0 {
                self.stats.tx_block_remaining.set(block - 1);
                return Ok(TxOutcome::WouldBlock);
            }
            self.outgoing.borrow_mut().push_back(packet.to_vec());
            Ok(TxOutcome::Submitted)
        }
        fn fast_path_burst_supported(&self) -> bool {
            self.burst_supported
        }
        fn rx_frame_truesize(&self) -> Option<u32> {
            self.rx_frame_truesize
        }
        fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
            let incoming = self.incoming.borrow();
            let avail = incoming.len().min(max);
            if avail == 0 {
                return None;
            }
            if avail < 2 {
                return Some(1);
            }
            let same_flow = |a: &[u8], b: &[u8]| -> bool {
                if a.len() < 54 || b.len() < 54 || a[12..14] != b[12..14] {
                    return false;
                }
                if a[12..14] == [0x08, 0x00] {
                    a[14] == 0x45
                        && b[14] == 0x45
                        && a[23] == 6
                        && b[23] == 6
                        && a[34..38] == b[34..38]
                        && a[26..34] == b[26..34]
                } else if a[12..14] == [0x86, 0xdd] {
                    a.len() >= 74
                        && b.len() >= 74
                        && a[20] == 6
                        && b[20] == 6
                        && a[54..58] == b[54..58]
                        && a[22..54] == b[22..54]
                } else {
                    false
                }
            };
            let first = &incoming[0];
            if !same_flow(first, &incoming[1]) {
                return Some(1);
            }
            let mut run = 2usize;
            while run < avail && same_flow(first, &incoming[run]) {
                run += 1;
            }
            Some(run)
        }
        fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
            self.stats
                .rx_burst_calls
                .set(self.stats.rx_burst_calls.get() + 1);
            self.active_burst.clear();
            let cap = out.len().min(RX_BURST_MAX);
            let mut n = 0;
            while n < cap {
                let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
                    break;
                };
                let fdir_mark = self.lookup_mark(&pkt);
                if fdir_mark != 0 {
                    self.stats
                        .marked_rx_hits
                        .set(self.stats.marked_rx_hits.get() + 1);
                }
                let boxed = pkt.into_boxed_slice();
                out[n] = RxBurstSlot {
                    data: boxed.as_ptr(),
                    len: boxed.len() as u16,
                    l3_good: self.rx_l3_good,
                    l4_good: self.rx_l4_good,
                    slot_token: n as u32,
                    rss_hash: 0,
                    fdir_mark,
                };
                self.active_burst.push(Some(boxed));
                n += 1;
            }
            Ok(n)
        }
        fn release_rx_burst(&mut self, count: usize) {
            self.stats
                .rx_release_calls
                .set(self.stats.rx_release_calls.get() + 1);
            let unpromoted = self.active_burst.iter().filter(|s| s.is_some()).count();
            assert!(count <= self.active_burst.len());
            self.stats
                .rx_released_slots
                .set(self.stats.rx_released_slots.get() + unpromoted);
            self.active_burst.clear();
        }
        fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
            self.stats
                .rx_promote_calls
                .set(self.stats.rx_promote_calls.get() + 1);
            let idx = slot_token as usize;
            let Some(slot) = self.active_burst.get_mut(idx) else {
                return Ok(None);
            };
            let Some(bytes) = slot.take() else {
                self.stats
                    .duplicate_promote_calls
                    .set(self.stats.duplicate_promote_calls.get() + 1);
                return Ok(None);
            };
            if self.stats.fail_promote_slot.get() == Some(slot_token) {
                self.stats.fail_promote_slot.set(None);
                // Dropping `bytes` here mirrors `shim.c:432` freeing the mbuf on error.
                drop(bytes);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "injected promotion failure",
                ));
            }
            Ok(Some(RxFrame::copy_from_slice(&bytes)))
        }
        fn transmit_fast_path_copy_staged(
            &mut self,
            header: &[u8],
            payload: &[u8],
            flags: FastPathTxFlags,
        ) -> core::result::Result<TxOutcome, TransmitError> {
            if flags.ipv4_checksum_offload && !self.tx_ipv4_csum {
                return Err(TransmitError::Unsupported);
            }
            if flags.tcp_checksum_offload && !self.tx_tcp_csum {
                return Err(TransmitError::Unsupported);
            }
            let reject = self.stats.fast_path_tx_reject_remaining.get();
            if reject != 0 {
                self.stats.fast_path_tx_reject_remaining.set(reject - 1);
                return Ok(TxOutcome::Rejected);
            }
            let block = self.stats.fast_path_tx_block_remaining.get();
            if block != 0 {
                self.stats.fast_path_tx_block_remaining.set(block - 1);
                return Ok(TxOutcome::WouldBlock);
            }
            self.stats
                .tx_staged_calls
                .set(self.stats.tx_staged_calls.get() + 1);
            let mut frame = Vec::with_capacity((header.len() + payload.len()).max(60));
            frame.extend_from_slice(header);
            frame.extend_from_slice(payload);
            if frame.len() < 60 {
                frame.resize(60, 0);
            }
            self.tx_stage.push(frame);
            Ok(TxOutcome::Submitted)
        }
        fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
            self.stats
                .tx_flush_calls
                .set(self.stats.tx_flush_calls.get() + 1);
            let mut out = self.outgoing.borrow_mut();
            for frame in self.tx_stage.drain(..) {
                out.push_back(frame);
            }
            Ok(0)
        }
        fn install_fast_path_flow_mark(
            &mut self,
            local_ip: std::net::Ipv4Addr,
            remote_ip: std::net::Ipv4Addr,
            local_port: u16,
            remote_port: u16,
            mark: u32,
        ) -> Option<u64> {
            let handle = self.next_flow_handle;
            self.next_flow_handle += 1;
            self.flow_marks.push(MockFlowRule {
                handle,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                mark,
            });
            self.stats
                .flow_mark_installs
                .set(self.stats.flow_mark_installs.get() + 1);
            Some(handle)
        }
        fn remove_fast_path_flow_mark(&mut self, handle: u64) {
            let before = self.flow_marks.len();
            self.flow_marks.retain(|r| r.handle != handle);
            if self.flow_marks.len() < before {
                self.stats
                    .flow_mark_removals
                    .set(self.stats.flow_mark_removals.get() + 1);
            }
        }
    }

    fn us_to_ticks(net: &Network<MockBurstIo>, us: u64) -> u64 {
        match net.config.tcp.connection.timebase.units_per_second {
            1_000_000 => us,
            1_000_000_000 => us * 1_000,
            u => us * (u / 1_000_000),
        }
    }

    fn make_pair_with_server_cfg(
        server_tso: bool,
        configure_server: impl FnOnce(&mut NetworkConfig),
    ) -> (
        Network<MockBurstIo>,
        Network<MockBurstIo>,
        ConnId,
        ConnId,
        Rc<BurstStats>,
        Queue,
        Queue,
    ) {
        make_pair_with_server_cfg_and_burst(server_tso, true, configure_server)
    }

    fn make_pair_with_server_cfg_and_burst(
        server_tso: bool,
        server_burst: bool,
        configure_server: impl FnOnce(&mut NetworkConfig),
    ) -> (
        Network<MockBurstIo>,
        Network<MockBurstIo>,
        ConnId,
        ConnId,
        Rc<BurstStats>,
        Queue,
        Queue,
    ) {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            // Keep scaled receive window constant across small unread quick-ACKs
            // on `0bcf5f24` (prior to B5 in-place peer window update in `ntcp`).
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [3; 32],
            0,
        )
        .unwrap();
        let mut server_cfg = make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        configure_server(&mut server_cfg);
        let mut server_io = if server_tso {
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()).with_tso(dpdk_tso_caps())
        } else {
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
        };
        if !server_burst {
            server_io = server_io.without_rx_burst();
        }
        let mut server = Network::new(server_cfg, server_io, [4; 32], 0).unwrap();
        assert_eq!(server.fast_path_supported(), server_burst);
        let listener = server.listen(7000, 8).unwrap();
        let c = client.connect(SocketAddr::from(([10, 99, 0, 2], 7000))).unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000, "handshake did not complete");
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        let mut init_events = [Event::NetworkStopped; 8];
        while client.drain_events(&mut init_events).more {}
        while server.drain_events(&mut init_events).more {}
        (client, server, c, s, server_stats, to_server, to_client)
    }

    fn make_pair_with_tso(
        server_tso: bool,
    ) -> (
        Network<MockBurstIo>,
        Network<MockBurstIo>,
        ConnId,
        ConnId,
        Rc<BurstStats>,
        Queue,
        Queue,
    ) {
        make_pair_with_server_cfg(server_tso, |_| {})
    }

    /// Drain initial `adaptive_ack` quick-ACK rounds naturally through the real
    /// slow path so `server` graduates onto `FAST_PATH_OK` with exact production
    /// `NetworkConfig::new` defaults (`adaptive_ack = true`).
    fn graduate_adaptive_ack(
        client: &mut Network<MockBurstIo>,
        server: &mut Network<MockBurstIo>,
        c: ConnId,
        s: ConnId,
        now: &mut u64,
    ) {
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let mut buf = [0u8; 64];
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        for iter in 0..24 {
            let info = server.transport_info(s).unwrap();
            if iter != 0
                && server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
                && info.unacked == 0
            {
                break;
            }
            client
                .try_write(c, b"w", WriteOptions::default())
                .unwrap();
            *now += us_to_ticks(server, 1_000);
            client.push(c, *now).unwrap();

            let _ = server.drive_fast_path(*now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            let n = server.try_read_len(s, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"w");
            server
                .try_write(s, b"k", WriteOptions::default())
                .unwrap();
            *now += us_to_ticks(server, 1_000);
            server.push(s, *now).unwrap();

            *now += us_to_ticks(server, 1_000);
            client.drive(*now, BUDGET).unwrap();
            let n = client.try_read_len(c, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"k");

            *now += us_to_ticks(server, 250_000);
            client.drive(*now, BUDGET).unwrap();
            let _ = server.drive_fast_path(*now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            server
                .drive(*now, WorkBudget::new(0, 16, 16, 16))
                .unwrap();
        }
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server slot failed to graduate after adaptive_ack warm-up"
        );
        let mut ev = [Event::NetworkStopped; 8];
        while client.drain_events(&mut ev).more {}
        while server.drain_events(&mut ev).more {}
    }

    fn make_pair() -> (
        Network<MockBurstIo>,
        Network<MockBurstIo>,
        ConnId,
        ConnId,
        Rc<BurstStats>,
        Queue,
    ) {
        let (client, server, c, s, stats, to_server, _to_client) = make_pair_with_tso(false);
        (client, server, c, s, stats, to_server)
    }

    #[test]
    fn ordinary_events_deliver_two_pipelined_read_write_streams() {
        const OPS: usize = 16;
        const BLOCK: usize = 4096;

        fn service(net: &mut Network<MockBurstIo>, now: u64) -> Vec<Event> {
            net.drive(now, BUDGET).unwrap();
            let mut events = Vec::new();
            let mut batch = [Event::NetworkStopped; 8];
            loop {
                let drain = net.drain_events(&mut batch);
                events.extend_from_slice(&batch[..drain.written]);
                if !drain.more {
                    return events;
                }
            }
        }

        // A write carries a block and receives its ID as an acknowledgement.
        // A read sends its ID and receives a block. The two streams have opposite mixes.
        fn record(flow: usize, op: usize, reply: bool) -> Vec<u8> {
            let write = (op % 4 != 0) == (flow == 0);
            let id = (flow * OPS + op) as u8 + if reply { 32 } else { 0 };
            vec![id; if write != reply { BLOCK } else { 1 }]
        }

        let to_client = Queue::default();
        let to_server = Queue::default();
        let network = |host, local_mac, peer_mac, incoming, outgoing| {
            let mut cfg = NetworkConfig::new(IpAddr::from([10, 99, 0, host]), 1500);
            cfg.tcp.max_connections = 2;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            Network::new(
                cfg,
                MockBurstIo::new(incoming, outgoing, BurstStats::new()),
                [host; 32],
                0,
            )
            .unwrap()
        };
        let mut client = network(1, CLIENT_MAC, SERVER_MAC, &to_client, &to_server);
        let mut server = network(2, SERVER_MAC, CLIENT_MAC, &to_server, &to_client);
        let listener = server.listen(7000, 2).unwrap();
        let tick = us_to_ticks(&server, 1_000);
        let mut now = 0;
        let pairs: [(_, _); 2] = std::array::from_fn(|_| {
            let c = client.connect(SocketAddr::from(([10, 99, 0, 2], 7000))).unwrap();
            for _ in 0..4 {
                now += tick;
                service(&mut client, now);
                service(&mut server, now);
            }
            (c, server.accept(listener).unwrap())
        });

        for reply in [false, true] {
            let (tx, rx) = if reply {
                (&mut server, &mut client)
            } else {
                (&mut client, &mut server)
            };
            let writers = pairs.map(|(c, s)| if reply { s } else { c });
            let readers = pairs.map(|(c, s)| if reply { c } else { s });
            let mut buf = [0; BLOCK];
            for r in readers {
                assert!(matches!(
                    rx.try_read_len(r, &mut buf),
                    Err(Error::WouldBlock(BlockReason::Receive))
                ));
            }
            // Submit all 16 IDs on both connections before servicing either reader.
            for op in 0..OPS {
                for (flow, w) in writers.into_iter().enumerate() {
                    let bytes = record(flow, op, reply);
                    assert_eq!(
                        tx.try_write(w, &bytes, WriteOptions::default()).unwrap().accepted,
                        bytes.len()
                    );
                }
            }
            // Twelve blocks on the busier stream cross the ordinary poll write-space threshold.
            let busy = usize::from(reply);
            for (flow, w) in writers.into_iter().enumerate() {
                assert_eq!(tx.readiness(w).unwrap().writable, flow != busy);
                tx.push(w, now).unwrap();
            }

            let mut writable = [0; 2];
            let mut consumed = [0; 2];
            let mut offset = [0; 2];
            for _ in 0..128 {
                now += 5 * tick;
                for event in service(tx, now) {
                    if let Event::Writable(w) = event {
                        writable[writers.iter().position(|&id| id == w).unwrap()] += 1;
                    }
                }
                for event in service(rx, now) {
                    let Event::Readable(r) = event else { continue };
                    let flow = readers.iter().position(|&id| id == r).unwrap();
                    while consumed[flow] < OPS {
                        let expected = record(flow, consumed[flow], reply);
                        let rest = &expected[offset[flow]..];
                        match rx.try_read_len(r, &mut buf[..rest.len()]) {
                            Ok(n) => {
                                assert!(
                                    n > 0 && buf[..n] == rest[..n],
                                    "flow {flow} op {}",
                                    consumed[flow]
                                );
                                offset[flow] += n;
                                if offset[flow] == expected.len() {
                                    consumed[flow] += 1;
                                    offset[flow] = 0;
                                }
                            }
                            Err(Error::WouldBlock(BlockReason::Receive)) => break,
                            other => panic!("unexpected read on {r:?}: {other:?}"),
                        }
                    }
                }
                if consumed == [OPS; 2] && writable[busy] != 0 {
                    break;
                }
            }
            assert_eq!(consumed, [OPS; 2], "reply={reply}");
            assert_eq!(writable[busy], 1);
            assert_eq!(writable[1 - busy], 0);
            for r in readers {
                assert!(matches!(
                    rx.try_read_len(r, &mut buf),
                    Err(Error::WouldBlock(BlockReason::Receive))
                ));
            }
        }
    }

    #[test]
    fn drive_fast_path_end_to_end_fast_rx_tx_and_slow_promotion() {
        let (mut client, mut server, c, s, server_stats, _) = make_pair();
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        // Established connections now graduate immediately onto `FAST_PATH_OK`
        // (even with `adaptive_ack = true`, handling `ack_quick` in-place on RX/TX).
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "established connection must graduate immediately onto FAST_PATH_OK"
        );
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);

        // B2(a): `set_nodelay` + `push` on a graduated slot preserves `FAST_PATH_OK`.
        server.set_nodelay(s, true).unwrap();
        now += 1_000;
        server.push(s, now).unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server slot must stay RPC_FAST_OK after set_nodelay + push"
        );
        let promotes_base = server_stats.rx_promote_calls.get();
        let releases_base = server_stats.rx_release_calls.get();
        let staged_base = server_stats.tx_staged_calls.get();
        let flush_base = server_stats.tx_flush_calls.get();

        // --- Round 1: full fast RX -> fast read -> EAGAIN read -> fast TX ---
        client
            .try_write(c, b"GET key001", WriteOptions::default())
            .unwrap();
        now += 1_000;
        client.push(c, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 16];
        let summary = server.drive_fast_path(now, 16, &mut ready).unwrap();
        assert_eq!(summary.rx_packets, 1);
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);
        assert_eq!(ready[0].conn_id, s);
        assert_eq!(ready[0].payload_len, 10);
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_base);
        assert!(server.has_active_fast_path_rx_burst());

        let mut buf = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(10));
        assert_eq!(&buf[..10], b"GET key001");

        // B4: second nonblocking read polling for EAGAIN must NOT clear RPC_FAST_OK.
        assert!(matches!(
            server.try_read_len(s, &mut buf),
            Err(Error::WouldBlock(BlockReason::Receive))
        ));
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Idle-direct fast TX reply emits straight to `transmit_fast_path_copy_staged`
        // without touching the coalescing pool and flushes on finish.
        now += 500;
        assert_eq!(
            server.try_write_fast_path(s, b"VAL 001", now).unwrap().unwrap(),
            7
        );
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_base);
        assert_eq!(server_stats.rx_release_calls.get(), releases_base + 1);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_base + 1);
        assert_eq!(server_stats.tx_flush_calls.get(), flush_base + 1);

        // Client validates the real wire Ethernet+IPv4+TCP frame and reads exact reply.
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL 001");

        // --- Round 2: next fast RX retires Round 1's tx_slot; try_read_len keeps fast_ok ---
        client
            .try_write(c, b"GET key002", WriteOptions::default())
            .unwrap();
        now += 1_000;
        client.push(c, now).unwrap();

        let summary2 = server.drive_fast_path(now, 16, &mut ready).unwrap();
        // Client may send a quick-ACK before GET key002 (2 fast packets: 1 FastPureAck + 1 FastData)
        // or piggyback the ACK on GET key002 (1 FastData packet). Both stay 100% on the fast path.
        assert_eq!(
            (summary2.fast_acks, summary2.fast_ready, summary2.slow_packets),
            (summary2.rx_packets - 1, 1, 0),
            "Round 2 summary={summary2:?}, hot={:?}",
            server.endpoint.fast_path_slot_hot(core_slot)
        );
        // Piggybacked ACK from Round 2 retired Round 1's `FastPathRetxRing` entry!
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);

        // B4: `try_read_len` with `out.len() > payload_len` drains fast RX and keeps RPC_FAST_OK.
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"GET key002");
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        now += 500;
        assert_eq!(
            server.try_write_fast_path(s, b"VAL 002", now).unwrap().unwrap(),
            7
        );
        server.finish_fast_path_rx_burst().unwrap();

        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL 002");

        // Let client's delayed ACK for Round 2 arrive and retire `VAL 002` on the
        // fast path (`FastPureAck`, BEFORE PTO check!), then test FIN slow promotion.
        now += 250_000;
        client.drive(now, BUDGET).unwrap();
        let ack_summary = server.drive_fast_path(now, 16, &mut ready).unwrap();
        assert_eq!(ack_summary.rx_packets, 1);
        assert_eq!(ack_summary.fast_acks, 1);
        assert_eq!(ack_summary.slow_packets, 0);
        assert_eq!(ack_summary.timeouts_promoted, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);

        // --- Slow packet fallback: FIN promotes cleanly via `promote_rx_slot` ---
        client.shutdown_write(c).unwrap();
        now += 1_000;
        client.push(c, now).unwrap();
        let promotes_before = server_stats.rx_promote_calls.get();
        let summary3 = server.drive_fast_path(now, 16, &mut ready).unwrap();
        assert_eq!(summary3.rx_packets, 1);
        assert_eq!(summary3.fast_ready, 0);
        assert_eq!(summary3.slow_packets, 1);
        assert!(summary3.slow_work_pending);
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_before + 1);
        assert!(!server.has_active_fast_path_rx_burst());
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 0);
    }

    #[test]
    fn shared_neighbors_arp_graduates_and_runs_fast_fast_path_path() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_arp_cfg = |ip: [u8; 4], local_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Arp {
                    prefix_len: 24,
                    gateway: None,
                },
            };
            cfg
        };

        let units_per_second = make_arp_cfg([10, 99, 0, 2], SERVER_MAC)
            .tcp
            .connection
            .timebase
            .units_per_second;
        let server_neighbors = crate::SharedNeighbors::new(
            SERVER_MAC,
            units_per_second,
            crate::SharedNeighborLimits {
                members: 1,
                entries: 16,
                held: 16,
                replies: 8,
            },
        )
        .unwrap();
        let client_neighbors = crate::SharedNeighbors::new(
            CLIENT_MAC,
            units_per_second,
            crate::SharedNeighborLimits {
                members: 1,
                entries: 16,
                held: 16,
                replies: 8,
            },
        )
        .unwrap();

        let mut client = Network::with_shared_neighbors(
            make_arp_cfg([10, 99, 0, 1], CLIENT_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [5; 32],
            0,
            &client_neighbors,
        )
        .unwrap();
        let mut server = Network::with_shared_neighbors(
            make_arp_cfg([10, 99, 0, 2], SERVER_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()),
            [6; 32],
            0,
            &server_neighbors,
        )
        .unwrap();

        let listener = server.listen(7001, 8).unwrap();
        let c = client.connect(SocketAddr::from(([10, 99, 0, 2], 7001))).unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 10_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 10_000_000, "ARP + TCP handshake did not complete");
        };
        now += 10_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += 1_000;
        server.push(s, now).unwrap();

        // Warm up slow-path RPCs so server confirms the client's ARP entry
        // from `Stale`/`Delay` to `Reachable` (RFC 4861 NUD) AND finishes its
        // `adaptive_ack` quick-ACK budget, graduating onto `FAST_PATH_OK`.
        let mut buf = [0u8; 64];
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        server.push(s, now).unwrap();

        // B1: SharedNeighbors::Member implements `generation()` + `connected()`,
        // so the server connection graduates to `FAST_PATH_OK` over real ARP!
        client
            .try_write(c, b"GET arp-fast", WriteOptions::default())
            .unwrap();
        now += 1_000;
        client.push(c, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 16];
        let summary = server.drive_fast_path(now, 16, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);

        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(12));
        assert_eq!(&buf[..12], b"GET arp-fast");
        now += 500;
        assert_eq!(
            server
                .try_write_fast_path(s, b"VAL arp-fast", now)
                .unwrap()
                .unwrap(),
            12
        );
        server.finish_fast_path_rx_burst().unwrap();

        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL arp-fast");
    }

    #[test]
    fn fast_rx_delayed_ack_promotes_after_threshold() {
        let (mut client, mut server, c, s, _stats, _) = make_pair();
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        now += 1_000;
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        client
            .try_write(c, b"one-way-no-reply", WriteOptions::default())
            .unwrap();
        now += 1_000;
        client.push(c, now).unwrap();

        let rx_at = now;
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let summary = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(16));
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);

        // App does NOT reply. `FastPathDelayedAckRing` tracks this connection's exact
        // per-connection ATO (`Endpoint::fast_path_delayed_ack_us(core_slot)`) and
        // publishes it through `Network::next_deadline()` / `timer_deadline()`.
        let exact_ato_us = server.endpoint.fast_path_delayed_ack_us(core_slot) as u64;
        let expected_due = rx_at + us_to_ticks(&server, exact_ato_us);
        assert_eq!(server.next_deadline(), Some(expected_due));

        // 1 ms before exact ATO: still on fast path (no premature promotion).
        if exact_ato_us > 1_000 {
            let early = rx_at + us_to_ticks(&server, exact_ato_us - 1_000);
            let s_early = server.drive_fast_path(early, 8, &mut ready).unwrap();
            assert_eq!(s_early.timeouts_promoted, 0);
            assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
        }

        // At exact ATO: promoted AND ACK emitted immediately.
        now = expected_due;
        let summary2 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(summary2.timeouts_promoted, 1);
        assert_eq!(server.fast_path_stats().delack_promotions, 1);
        assert!(summary2.slow_work_pending);
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);

        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        server.drive(now, slow_budget).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);
    }

    #[test]
    fn fast_rx_delayed_ack_parity_adaptive_floor_custom_fixed_and_zero() {
        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 64];

        // 1. Adaptive ACK (`delayed_ack_us = 200_000`) converged to 40 ms floor:
        //    must promote and emit ACK at exact 40 ms (NOT 100 ms!).
        {
            let (mut client, mut server, c, s, _stats, _, _) =
                make_pair_with_server_cfg(false, |cfg| {
                    cfg.tcp.connection.adaptive_ack = true;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                });
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            let core_slot =
                server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            // Rapid 1 ms RPC exchanges converge `ack_ato` to exact 40 ms floor.
            for _ in 0..8 {
                client
                    .try_write(c, b"ping", WriteOptions::default())
                    .unwrap();
                now += us_to_ticks(&server, 1_000);
                client.push(c, now).unwrap();
                let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
                if sum.fast_ready == 1 {
                    assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(4));
                    assert_eq!(
                        server.try_write_fast_path(s, b"pong", now).unwrap().unwrap(),
                        4
                    );
                } else {
                    server.finish_fast_path_rx_burst().unwrap();
                    assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
                    server.write_turn(s, b"pong", true, || now).unwrap();
                }
                server.finish_fast_path_rx_burst().unwrap();
                now += us_to_ticks(&server, 1_000);
                client.drive(now, BUDGET).unwrap();
                assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
                // Let client ACK return via next request or drive.
            }
            // Wait for client's ACK of last reply so server has no TX flight.
            now += us_to_ticks(&server, 5_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(server.endpoint.fast_path_default_delayed_ack_us(), 40_000);
            assert_eq!(server.endpoint.fast_path_delayed_ack_us(core_slot), 40_000);
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            // Send one-way fast-RX request without reply.
            client
                .try_write(c, b"no-reply-40ms", WriteOptions::default())
                .unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();
            let rx_at = now;
            let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(13));
            server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);

            // At rx_at + 39 ms: NOT promoted yet, no ACK sent.
            now = rx_at + us_to_ticks(&server, 39_000);
            let s39 = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(s39.timeouts_promoted, 0);
            assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);
            assert!(client.transport_info(c).unwrap().unacked > 0);

            // At exact rx_at + 40 ms: promoted AND ACK emitted immediately (no 100 ms wait).
            now = rx_at + us_to_ticks(&server, 40_000);
            let s40 = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(s40.timeouts_promoted, 1);
            assert_eq!(server.fast_path_stats().delack_promotions, 1);
            assert!(s40.slow_work_pending);
            server.drive(now, slow_budget).unwrap();
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.transport_info(c).unwrap().unacked, 0);
        }

        // 2 & 3. Fixed non-adaptive delayed_ack_us = 60 ms and 200 ms:
        //        must promote & ACK at exact 60 ms / 200 ms (never 30 ms or 100 ms!).
        for (fixed_us, check_before_us) in [(60_000u64, 59_000u64), (200_000u64, 100_000u64)] {
            let (mut client, mut server, c, s, _stats, _, _) =
                make_pair_with_server_cfg(false, |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = fixed_us;
                });
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            let core_slot =
                server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert_eq!(server.endpoint.fast_path_default_delayed_ack_us(), fixed_us as u32);
            assert_eq!(server.endpoint.fast_path_delayed_ack_us(core_slot), fixed_us as u32);

            client
                .try_write(c, b"fixed-delack", WriteOptions::default())
                .unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();
            let rx_at = now;
            let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(12));
            server.finish_fast_path_rx_burst().unwrap();

            // Must NOT promote at check_before_us (e.g. 100 ms for 200 ms config).
            now = rx_at + us_to_ticks(&server, check_before_us);
            let s_mid = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(s_mid.timeouts_promoted, 0);
            assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            // At exact rx_at + fixed_us: promotes and emits ACK immediately.
            now = rx_at + us_to_ticks(&server, fixed_us);
            let s_due = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(s_due.timeouts_promoted, 1);
            assert_eq!(server.fast_path_stats().delack_promotions, 1);
            server.drive(now, slow_budget).unwrap();
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.transport_info(c).unwrap().unacked, 0);
        }

        // 4. Disabled delayed ACK (`delayed_ack_us = 0`): emits an immediate
        //    fast-path pure ACK right at `finish_fast_path_rx_burst()` without
        //    leaving `FAST_PATH_OK`!
        {
            let (mut client, mut server, c, s, _stats, _, _) =
                make_pair_with_server_cfg(false, |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                });
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            let core_slot =
                server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert_eq!(server.endpoint.fast_path_default_delayed_ack_us(), 0);

            let imm_before = server.fast_path_stats().fast_immediate_acks;
            client
                .try_write(c, b"imm-delack", WriteOptions::default())
                .unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();
            let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(10));
            server.finish_fast_path_rx_burst().unwrap();

            assert_eq!(
                server.fast_path_stats().fast_immediate_acks - imm_before,
                1
            );
            assert_eq!(server.fast_path_stats().delack_promotions, 0);
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.transport_info(c).unwrap().unacked, 0);
        }
    }

    #[test]
    fn fast_rx_full_read_partial_read_and_unconsumed_promotion() {
        let (_client, mut server, _c, s, server_stats, _to_server) = make_pair();
        let conn_slot = s.slot();
        let core_slot = server.connections[conn_slot].value.as_ref().unwrap().core.index() as u32;
        let generation = s.generation();

        // Build a synthetic 64 B frame whose TCP payload starts at offset 54 ("GET key123").
        let mut frame_bytes = vec![0u8; 64];
        frame_bytes[54..64].copy_from_slice(b"GET key123");

        // Helper to inject an active burst with 2 slots (slot 0 = target frame, slot 1 = pure ACK)
        // and stash slot 0 in `fast_rx_slots[conn_slot]`.
        let inject_fast_rx = |server: &mut Network<MockBurstIo>, frame: &[u8]| {
            let boxed0 = frame.to_vec().into_boxed_slice();
            let boxed1 = vec![0xAAu8; 60].into_boxed_slice();
            let ptr0 = boxed0.as_ptr();
            server.io.active_burst.clear();
            server.io.active_burst.push(Some(boxed0));
            server.io.active_burst.push(Some(boxed1));
            server.set_fast_path_active(true);
            let fast_path = server.fast_path.as_deref_mut().unwrap();
            fast_path.active_rx_burst_len = 2;
            fast_path.active_fast_rx[0] = ActiveFastRx {
                conn_slot: conn_slot as u32,
                core_slot,
            };
            fast_path.native_to_core[conn_slot].burst_idx = 0;
            fast_path.active_fast_rx_count = 1;
            fast_path.active_fast_rx_live = 1;
            fast_path.burst_replied_mask = 0;
            fast_path.fast_rx_slots[conn_slot] = FastRxSlot {
                payload_ptr: ptr0.wrapping_add(54),
                generation,
                slot_token: 0,
                payload_len: 10,
                frame_payload_off: 54,
            };
        };

        // --- Subtest A: Full fast read (~5 cyc copy, zero promote, bulk release of both slots) ---
        let promotes_base = server_stats.rx_promote_calls.get();
        let releases_base = server_stats.rx_release_calls.get();
        let released_slots_base = server_stats.rx_released_slots.get();
        inject_fast_rx(&mut server, &frame_bytes);
        assert!(server.readiness(s).unwrap().readable);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(10));
        assert_eq!(&buf[..10], b"GET key123");
        // Second fast read sees empty fast slot -> None.
        assert_eq!(server.try_read_fast_rx(s, &mut buf), None);
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_base);
        assert_eq!(server_stats.rx_release_calls.get(), releases_base + 1);
        assert_eq!(server_stats.rx_released_slots.get(), released_slots_base + 2);

        // --- Subtest B: Partial read -> remaining tail promoted and readable by try_read_len ---
        inject_fast_rx(&mut server, &frame_bytes);
        let mut small = [0u8; 4];
        assert_eq!(server.try_read_fast_rx(s, &mut small), Some(4));
        assert_eq!(&small, b"GET ");
        // Remaining 6 bytes stay readable even AFTER finish_rpc_rx_burst releases the burst!
        server.finish_fast_path_rx_burst().unwrap();
        assert!(server.readiness(s).unwrap().readable);
        let mut rest = [0u8; 16];
        let n = server.try_read_len(s, &mut rest).unwrap();
        assert_eq!(&rest[..n], b"key123");
        // After draining tail, try_read returns WouldBlock.
        assert!(matches!(
            server.try_read(s, &mut rest),
            Err(Error::WouldBlock(BlockReason::Receive))
        ));

        // --- Subtest C: Unconsumed fast_rx_slot promoted cleanly on finish_rpc_rx_burst ---
        let promotes_before = server_stats.rx_promote_calls.get();
        let released_before = server_stats.rx_released_slots.get();
        inject_fast_rx(&mut server, &frame_bytes);
        // Caller does NOT read `s` before finishing the burst!
        server.finish_fast_path_rx_burst().unwrap();
        // `#341` copybreak: 10 B payload (`<= 256 B`) copies into `SmallRxPool`
        // without calling `promote_rx_slot`, so BOTH burst slots are bulk-released.
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_before);
        assert_eq!(server_stats.rx_released_slots.get(), released_before + 2);
        // Readiness & drain_events report `s` as readable, and normal `try_read` gets all 10 bytes.
        assert!(server.readiness(s).unwrap().readable);
        let mut events = [Event::NetworkStopped; 8];
        let drained = server.drain_events(&mut events);
        assert!(
            events[..drained.written]
                .iter()
                .any(|e| matches!(e, Event::Readable(id) if *id == s)),
            "expected Readable event for unconsumed promoted fast slot, got {:?}",
            &events[..drained.written]
        );
        match server.try_read(s, &mut buf).unwrap() {
            ReadOutcome::Data { len, .. } => assert_eq!(&buf[..len], b"GET key123"),
            other => panic!("expected Data, got {other:?}"),
        }
    }

    #[test]
    fn burst_clock_and_checksum_helpers_match_wire_format() {
        let ns_tb = CallerTimebase {
            units_per_second: 1_000_000_000,
            ..CallerTimebase::default()
        };
        assert_eq!(burst_now_us(12_345_678, ns_tb), 12_345);
        assert_eq!(
            burst_ts_tick(12_345_678, ns_tb, ntcp::TimestampGranularity::Milliseconds),
            12
        );
        assert_eq!(
            burst_ts_tick(12_345_678, ns_tb, ntcp::TimestampGranularity::Microseconds),
            12_345
        );

        // Verify 20-byte IPv4 header checksum matches RFC 1071 standard vector.
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let csum = ipv4_header_checksum_20b(&hdr);
        assert_eq!(csum, 0xb861);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(ipv4_header_checksum_20b(&hdr), 0xb861);
    }

    #[test]
    fn timeout_promotion_and_slow_drive_drain_live_retx_ring() {
        let to_server = Queue::default();
        let to_client = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.rto_min_us = 900_000;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [11; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [12; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7030, 8).unwrap();
        let c1 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7030))).unwrap();
        let c2 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7030))).unwrap();
        let mut now = 0u64;
        let mut accepted = Vec::new();
        while accepted.len() < 2 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                accepted.push(s);
            }
            assert!(now < 1_000_000);
        }
        let (s1, s2) = (accepted[0], accepted[1]);
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        graduate_adaptive_ack(&mut client, &mut server, c1, s1, &mut now);
        graduate_adaptive_ack(&mut client, &mut server, c2, s2, &mut now);
        let core_slot1 = server.connections[s1.slot()].value.as_ref().unwrap().core.index() as u32;
        let core_slot2 = server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

        server.fast_path.as_deref_mut().unwrap().min_pto_us = 2_000;
        server.fast_path.as_deref_mut().unwrap().pto_deferred_until = 0;
        let step_10ms = us_to_ticks(&server, 10_000);

        // Send two real fast replies on two real graduated connections:
        // `s1` sent at `t0`, `s2` sent 10 ms later so `s1` reaches its exact
        // RFC 8985 §7.2 `fast_path_flight_pto_deadline` strictly before `s2`.
        let t0 = now + 1_000;
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let _ = server.drive_fast_path(t0, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s1, b"reply0", t0).unwrap().unwrap(),
            6
        );
        assert_eq!(
            server
                .try_write_fast_path(s2, b"reply1", t0 + step_10ms)
                .unwrap()
                .unwrap(),
            6
        );
        server.flush_fast_path_tx().unwrap();
        to_client.borrow_mut().clear();
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 2);

        // Advance to `s1`'s exact RFC 8985 §7.2 PTO deadline: `s1` promotes, `s2` stays in ring.
        let pto1 = server.endpoint.fast_path_flight_pto_deadline(core_slot1).unwrap();
        let pto2 = server.endpoint.fast_path_flight_pto_deadline(core_slot2).unwrap();
        assert!(pto1 < pto2, "s1 deadline ({pto1}) must precede s2 ({pto2})");
        let summary = server.drive_fast_path(pto1, 8, &mut ready).unwrap();
        assert_eq!(summary.timeouts_promoted, 1);
        assert_eq!(server.fast_path_stats().pto_promotions, 1);
        assert!(summary.slow_work_pending);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        assert!(server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].is_empty());
        assert!(!server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot2 as usize].is_empty());
        assert_eq!(server.transport_info(s1).unwrap().unacked, 1);
        assert_eq!(server.transport_info(s1).unwrap().send_used, 6);

        // Under transparent always-on mode (`enabled == true`), standard `drive()`
        // before `s2`'s PTO deadline keeps healthy `s2` hot in `retx_ring`, and
        // `drive(pto2, BUDGET)` promotes `s2` automatically via post-RX PTO check!
        server.drive(pto1 + 1_000, BUDGET).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        assert!(!server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot2 as usize].is_empty());

        server.drive(pto2, BUDGET).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot2 as usize].is_empty());
        assert_eq!(server.transport_info(s2).unwrap().unacked, 1);
        assert_eq!(server.transport_info(s2).unwrap().send_used, 6);
    }

    #[test]
    fn tier_a_plus_flow_mark_deferred_delack_and_record_cursor_sync() {
        let (mut client, mut server, c, s, server_stats, _) = make_pair();
        let mut now = server.now();
        let key = RecordKey {
            index: 42,
            generation: 7,
        };
        server.bind_record(s, key).unwrap();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        now += 1_000;
        server.push(s, now).unwrap();
        let cursor_before = server.connections[s.slot()].value.as_ref().unwrap().read_cursor;
        let marked_before = server_stats.marked_rx_hits.get();

        // A6: graduation installed a hardware flow mark rule for `s`.
        assert_eq!(server_stats.flow_mark_installs.get(), 1);
        assert_eq!(server.fast_path.as_ref().unwrap().flow_marks_live, 1);
        assert_eq!(server.fast_path_stats().flow_marks_installed, 1);
        assert_eq!(server.fast_path_stats().flow_mark_failures, 0);

        // Send a fast-path RPC request -> arrives with hardware `fdir_mark != 0`!
        client
            .try_write(c, b"GET tier-a-plus!", WriteOptions::default())
            .unwrap();
        now += 1_000;
        client.push(c, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let summary = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);
        // A1: RecordKey came from flat `core_to_native` without touching cold `Connection`.
        assert_eq!(ready[0].conn_id, s);
        assert_eq!(ready[0].record, Some(key));
        assert_eq!(ready[0].payload_len, 16);
        // A6: hardware flow mark tagged the packet.
        assert_eq!(server_stats.marked_rx_hits.get(), marked_before + 1);
        // A3: `delack_ring` was NOT touched during `drive_fast_path`.
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);

        let mut buf = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(16));
        assert_eq!(&buf[..16], b"GET tier-a-plus!");
        // Immediate reply in same burst -> sets `burst_replied_mask` bit!
        assert_eq!(
            server
                .try_write_fast_path(s, b"OK-tier-a-plus!!", now)
                .unwrap()
                .unwrap(),
            16
        );
        server.finish_fast_path_rx_burst().unwrap();
        // A3: immediate reply left `delack_ring` completely untouched (0 entries)!
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);

        // A1: deferred `read_cursor_delta` flushes cleanly when slow `try_read` checks cursor.
        match server.try_read(s, &mut []).unwrap() {
            ReadOutcome::EmptyBuffer => {}
            other => panic!("expected EmptyBuffer, got {other:?}"),
        }
        assert_eq!(
            server.connections[s.slot()].value.as_ref().unwrap().read_cursor,
            cursor_before + 16
        );

        // Client receives reply cleanly.
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"OK-tier-a-plus!!");

        // A6: graceful `close(s)` defers hardware `rte_flow_destroy` until
        // close completes (avoiding synchronous FW stalls ahead of FIN+ACK),
        // then removes the mark cleanly on `endpoint.release`/reclamation.
        client.close(c).unwrap();
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        server.close(s).unwrap();
        assert_eq!(server_stats.flow_mark_removals.get(), 0);
        let mut ev = [Event::NetworkStopped; 8];
        for _ in 0..10 {
            now += 1_000;
            server.drive(now, BUDGET).unwrap();
            while server.drain_events(&mut ev).more {}
            client.drive(now, BUDGET).unwrap();
            while client.drain_events(&mut ev).more {}
            if server_stats.flow_mark_removals.get() == 1 {
                break;
            }
        }
        assert_eq!(server_stats.flow_mark_removals.get(), 1);
        assert_eq!(server.fast_path.as_ref().unwrap().flow_marks_live, 0);
    }

    // =========================================================================
    // 3. General-purpose compliance: Loss / Reorder / TSO-Fallback E2E tests
    // =========================================================================

    #[test]
    fn fast_path_dropped_reply_retransmits_and_regraduates() {
        let (mut client, mut server, c, s, _stats, _to_server, to_client) =
            make_pair_with_tso(false);
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();

        // Ring scan floor matches `fast_path_default_min_pto_us()` (default 2 ms) so
        // multi-segment full-MSS flights can fire TLP at `2 * SRTT + margin`, while
        // the single short reply below still respects the RFC 8985 §7.2 delayed-ACK floor.
        assert_eq!(
            server.fast_path.as_ref().unwrap().min_pto_us,
            server.endpoint.fast_path_default_min_pto_us(),
        );

        // Round 1: fast RX -> fast TX reply, then DROP the reply on the wire!
        client
            .try_write(c, b"GET drop-me", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let summary = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);
        let mut buf = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(11));
        assert_eq!(&buf[..11], b"GET drop-me");
        assert_eq!(
            server
                .try_write_fast_path(s, b"VAL-dropped-reply", now)
                .unwrap()
                .unwrap(),
            17
        );
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Drop the server's fast-path reply frame on the wire!
        let dropped = to_client.borrow_mut().pop_front();
        assert!(dropped.is_some(), "expected fast-path reply frame on wire");
        assert!(to_client.borrow().is_empty());

        // 2.5 ms later: MUST NOT prematurely promote under the 40 ms PTO floor.
        now += us_to_ticks(&server, 2_500);
        let early = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(early.timeouts_promoted, 0);
        assert_eq!(server.fast_path_stats().pto_promotions, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Advance past exact RFC 8985 §7.2 `fast_path_flight_pto_deadline` -> promotes cleanly.
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let exact_pto = server.endpoint.fast_path_flight_pto_deadline(core_slot).unwrap();
        now = exact_pto.max(now + us_to_ticks(&server, 45_000));
        let promoted = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(promoted.timeouts_promoted, 1);
        assert!(promoted.slow_work_pending);
        assert_eq!(server.fast_path_stats().pto_promotions, 1);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);

        // Drive cold loss recovery (TLP/RTO) until client receives the exact reply.
        let mut received = Vec::new();
        for _ in 0..80 {
            server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
            client.drive(now, BUDGET).unwrap();
            match client.try_read_len(c, &mut buf) {
                Ok(n) if n > 0 => {
                    received.extend_from_slice(&buf[..n]);
                    if received.len() >= 17 {
                        break;
                    }
                }
                Ok(_) | Err(Error::WouldBlock(BlockReason::Receive)) => {}
                Err(e) => panic!("unexpected client read error: {e:?}"),
            }
            now += us_to_ticks(&server, 10_000);
        }
        assert_eq!(received.as_slice(), b"VAL-dropped-reply");

        // Let client's ACK reach server through `drive_fast_path` so server retires
        // flight and re-graduates onto `FAST_PATH_OK`.
        for _ in 0..30 {
            now += us_to_ticks(&server, 10_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
            if server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // Round 2: one post-TLP RPC advances `ack > tlp_end` so RFC 8985 §7.4
        // completes tail-loss detection (clearing `tlp_end` without dropping
        // off TCP semantics) and re-graduates the connection onto `FAST_PATH_OK`.
        client
            .try_write(c, b"GET confirm-tlp", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"GET confirm-tlp");
        if server.try_write_fast_path(s, b"VAL-confirm", now).is_none() {
            server
                .try_write(s, b"VAL-confirm", WriteOptions::default())
                .unwrap();
            server.push(s, now).unwrap();
        }
        server.finish_fast_path_rx_burst().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL-confirm");
        for _ in 0..30 {
            now += us_to_ticks(&server, 10_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
            if server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // Round 3: back on 100% fast path after RFC 8985 §7.4 recovery completes!
        client
            .try_write(c, b"GET after-drop", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();

        let summary2 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(summary2.fast_ready, 1);
        assert_eq!(summary2.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(14));
        assert_eq!(&buf[..14], b"GET after-drop");
        assert_eq!(
            server
                .try_write_fast_path(s, b"VAL-recovered", now)
                .unwrap()
                .unwrap(),
            13
        );
        server.finish_fast_path_rx_burst().unwrap();

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL-recovered");
        assert_eq!(server.fast_path_stats().retx_ring_evictions, 0);
        assert_eq!(server.counters().dsack_received, 0);
    }

    #[test]
    fn fast_path_ooo_and_duplicate_arrival_fallback_and_regraduation() {
        let (mut client, mut server, c, s, _stats, to_server, _to_client) =
            make_pair_with_tso(false);
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 64];

        // Round 1: establish steady-state fast path.
        client
            .try_write(c, b"GET r1", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let s1 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!((s1.fast_ready, s1.slow_packets), (1, 0));
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(6));
        assert_eq!(
            server.try_write_fast_path(s, b"VAL r1", now).unwrap().unwrap(),
            6
        );
        server.finish_fast_path_rx_burst().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL r1");

        // Flush any pure ACK from client before capturing two distinct data segments.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        if !to_server.borrow().is_empty() {
            let ack = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!(ack.slow_packets, 0);
            server.finish_fast_path_rx_burst().unwrap();
        }
        assert!(to_server.borrow().is_empty());

        // Produce seg1 ("PART-ONE-") and seg2 ("PART-TWO!") on the client.
        client.set_nodelay(c, true).unwrap();
        client
            .try_write(c, b"PART-ONE-", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let seg1 = to_server.borrow_mut().pop_front().expect("seg1 frame");
        assert!(to_server.borrow().is_empty());

        client
            .try_write(c, b"PART-TWO!", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let seg2 = to_server.borrow_mut().pop_front().expect("seg2 frame");
        assert!(to_server.borrow().is_empty());

        // Deliver seg2 (OOO!) + duplicate seg2 BEFORE seg1 into `drive_fast_path`.
        to_server.borrow_mut().push_back(seg2.clone());
        to_server.borrow_mut().push_back(seg2);

        now += us_to_ticks(&server, 1_000);
        let ooo = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(ooo.rx_packets, 2);
        assert_eq!(ooo.fast_ready, 0);
        assert_eq!(ooo.slow_packets, 2);
        assert!(ooo.slow_work_pending);
        server.finish_fast_path_rx_burst().unwrap();
        // Server emits cold SACK/DSACK ACK back to client.
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        client.drive(now, BUDGET).unwrap();

        // Now deliver the missing seg1 -> fills OOO hole cleanly (client may
        // also have fast-retransmitted seg1 on SACK, yielding a real duplicate
        // segment that cold TCP must deduplicate with DSACK).
        to_server.borrow_mut().push_back(seg1);
        now += us_to_ticks(&server, 1_000);
        let fill = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert!(fill.rx_packets >= 1);
        assert_eq!(fill.slow_packets, fill.rx_packets);
        assert_eq!(fill.fast_ready, 0);
        server.finish_fast_path_rx_burst().unwrap();

        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"PART-ONE-PART-TWO!");

        // Reply on server (may graduate right on read or after slow reply+ACK).
        if server.try_write_fast_path(s, b"OK-OOO", now).is_none() {
            server
                .try_write(s, b"OK-OOO", WriteOptions::default())
                .unwrap();
            server.push(s, now).unwrap();
        }
        server.finish_fast_path_rx_burst().unwrap();

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"OK-OOO");

        // Let client's ACK retire server flight and re-graduate onto RPC_FAST_OK.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();

        // Round 3: back on 100% fast path!
        client
            .try_write(c, b"GET after-ooo", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let s3 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(s3.fast_ready, 1);
        assert_eq!(s3.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(13));
        assert_eq!(&buf[..13], b"GET after-ooo");
        assert_eq!(
            server
                .try_write_fast_path(s, b"VAL-after-ooo", now)
                .unwrap()
                .unwrap(),
            13
        );
        server.finish_fast_path_rx_burst().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL-after-ooo");
    }

    #[test]
    fn fast_path_large_tso_write_fallback_and_regraduation() {
        let (mut client, mut server, c, s, server_stats, _to_server, _to_client) =
            make_pair_with_tso(true);
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 2048];

        // Round 1: small RPC on a TSO=ON queue uses the fast burst path (0 TSO calls).
        client
            .try_write(c, b"GET small-1", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let r1 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!((r1.fast_ready, r1.slow_packets), (1, 0));
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(11));
        assert_eq!(&buf[..11], b"GET small-1");
        assert_eq!(
            server
                .try_write_fast_path(s, b"VAL small-1", now)
                .unwrap()
                .unwrap(),
            11
        );
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server_stats.tso_calls.get(), 0);

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL small-1");

        // Round 2: client requests a large >MSS (6 KiB) response on the graduated
        // `FAST_PATH_OK` connection with TSO=ON.
        client
            .try_write(c, b"GET big-6k", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let r2 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!((r2.fast_ready, r2.slow_packets), (1, 0));
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(10));
        assert_eq!(&buf[..10], b"GET big-6k");
        server.finish_fast_path_rx_burst().unwrap();

        let big_payload: Vec<u8> = (0..6_144usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        // Multi-segment (>1 MSS) write now stays on the fast path and emits hardware TSO!
        let mut written = server
            .try_write_fast_path(s, &big_payload, now)
            .expect("multi-segment try_write_fast_path must run on fast path")
            .unwrap();
        assert_eq!(written, big_payload.len());

        // Drain any remaining unsent segments + ACKs while staying `FAST_PATH_OK`.
        let mut got = Vec::with_capacity(big_payload.len());
        for _ in 0..40 {
            if written < big_payload.len() {
                match server.try_write(s, &big_payload[written..], WriteOptions::default()) {
                    Ok(w) => written += w.accepted,
                    Err(Error::WouldBlock(BlockReason::SendBuffer)) => {}
                    Err(e) => panic!("unexpected server write error: {e:?}"),
                }
            }
            let _ = server.push(s, now);
            server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
            client.drive(now, BUDGET).unwrap();
            loop {
                match client.try_read_len(c, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("unexpected client read error: {e:?}"),
                }
            }
            let _ = server.drive_fast_path(now, 16, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            if written == big_payload.len()
                && got.len() == big_payload.len()
                && server.transport_info(s).unwrap().unacked == 0
            {
                break;
            }
            now += us_to_ticks(&server, 10_000);
        }
        assert_eq!(written, big_payload.len());
        assert_eq!(got, big_payload);
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);
        assert!(
            server_stats.tso_calls.get() >= 1 && server_stats.tso_segments.get() >= 4,
            "expected fast-path TSO aggregate cut into >=4 segments, got calls={} segs={}",
            server_stats.tso_calls.get(),
            server_stats.tso_segments.get()
        );
        assert_eq!(server.fast_path_stats().total_tx_core_fallbacks(), 0);

        // Round 3: connection re-graduated onto `FAST_PATH_OK` for subsequent small RPCs!
        client
            .try_write(c, b"GET small-after-tso", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let r3 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(r3.fast_ready, 1);
        assert_eq!(r3.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(19));
        assert_eq!(&buf[..19], b"GET small-after-tso");
        assert_eq!(
            server
                .try_write_fast_path(s, b"VAL small-after-tso", now)
                .unwrap()
                .unwrap(),
            19
        );
        server.finish_fast_path_rx_burst().unwrap();

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL small-after-tso");
        assert_eq!(server.fast_path_stats().retx_ring_evictions, 0);
        assert_eq!(server.fast_path_stats().pto_promotions, 0);
    }

    #[test]
    fn normal_path_without_fast_path_burst_never_graduates_or_installs_flow_mark() {
        let (mut client, mut server, c, s, server_stats, _, _) =
            make_pair_with_server_cfg_and_burst(false, false, |_| {});
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index();
        let mut buf = [0u8; 64];

        // 10 normal `drive` + `write_turn` round-trips on an unsupported backend
        // must never latch `burst_active`, allocate `retx_ring`, graduate, or install flow marks.
        for i in 0..10u8 {
            let req = [b'a' + i; 16];
            let rep = [b'A' + i; 16];
            client.try_write(c, &req, WriteOptions::default()).unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();

            server.drive(now, BUDGET).unwrap();
            let n = server.try_read_len(s, &mut buf).unwrap();
            assert_eq!(&buf[..n], &req);
            let (written, push) = server.write_turn(s, &rep, true, || now).unwrap();
            assert_eq!(written, rep.len());
            push.unwrap().1.unwrap();

            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            let n = client.try_read_len(c, &mut buf).unwrap();
            assert_eq!(&buf[..n], &rep);
            now += us_to_ticks(&server, 250_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }

        assert!(server.fast_path.is_none(), "unsupported backend must keep fast-path state unallocated");
        assert!(!server.fast_path_supported());
        assert!(!server.fast_path_active());
        assert_eq!(server_stats.flow_mark_installs.get(), 0);
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot as u32)
                .is_some_and(|h| h.fast_ok())
        );
    }

    #[test]
    fn bulk_rx_and_bulk_tx_never_thrash_fast_path_graduation() {
        let (mut client, mut server, c, s, server_stats, _, _) = make_pair_with_tso(true);
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index();
        let mut ready = [FastPathReadyEvent::EMPTY; 16];
        let mut rx_buf = vec![0u8; 65_536];

        // 1. Bulk RX stream (8 KiB from client -> server via `drive_fast_path`):
        //    graduates once at establishment and never thrashes/oscillates!
        let bulk_in: Vec<u8> = (0..8_192usize).map(|i| (i & 0xff) as u8).collect();
        let mut sent_in = 0usize;
        let mut got_in = Vec::with_capacity(bulk_in.len());
        for _ in 0..40 {
            if sent_in < bulk_in.len() {
                if let Ok(w) = client.try_write(c, &bulk_in[sent_in..], WriteOptions::default()) {
                    sent_in += w.accepted;
                }
                let _ = client.push(c, now);
            }
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_fast_path(now, 16, &mut ready).unwrap();
            loop {
                match server.try_read_len(s, &mut rx_buf) {
                    Ok(0) => break,
                    Ok(n) => got_in.extend_from_slice(&rx_buf[..n]),
                    Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("unexpected server read error: {e:?}"),
                }
            }
            server.finish_fast_path_rx_burst().unwrap();
            server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
            loop {
                match server.try_read_len(s, &mut rx_buf) {
                    Ok(0) => break,
                    Ok(n) => got_in.extend_from_slice(&rx_buf[..n]),
                    Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("unexpected server read error: {e:?}"),
                }
            }
            if got_in.len() == bulk_in.len() {
                break;
            }
            now += us_to_ticks(&server, 5_000);
        }
        assert_eq!(got_in, bulk_in);
        assert!(server.fast_path.as_ref().unwrap().burst_active);
        assert_ne!(server.fast_path.as_ref().unwrap().conn_egress_epoch[core_slot], 0);
        assert_eq!(server_stats.flow_mark_installs.get(), 1);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot as u32)
                .is_some_and(|h| h.fast_ok())
        );

        // 2. Bulk TX stream (8 KiB from server -> client with pure ACKs returning to `drive_fast_path`):
        //    runs continuously on the fast path via hardware TSO without oscillating!
        let bulk_out: Vec<u8> = (0..8_192usize).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
        let mut sent_out = 0usize;
        let mut got_out = Vec::with_capacity(bulk_out.len());
        for _ in 0..40 {
            if sent_out < bulk_out.len() {
                if let Ok(w) = server.try_write(s, &bulk_out[sent_out..], WriteOptions::default()) {
                    sent_out += w.accepted;
                }
                let _ = server.push(s, now);
            }
            server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
            client.drive(now, BUDGET).unwrap();
            loop {
                match client.try_read_len(c, &mut rx_buf) {
                    Ok(0) => break,
                    Ok(n) => got_out.extend_from_slice(&rx_buf[..n]),
                    Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("unexpected client read error: {e:?}"),
                }
            }
            let _ = server.drive_fast_path(now, 16, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            if got_out.len() == bulk_out.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
            now += us_to_ticks(&server, 5_000);
        }
        assert_eq!(got_out, bulk_out);
        assert_eq!(server_stats.flow_mark_installs.get(), 1);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot as u32)
                .is_some_and(|h| h.fast_ok())
        );
        let st = server.fast_path_stats();
        assert!(st.tx_fast_writes > 0);
        assert!(st.tx_fast_wire_packets >= 6);
        assert_eq!(st.total_tx_core_fallbacks(), 0);
    }

    #[test]
    fn try_read_frames_zero_copy_fast_rx_cold_and_eof() {
        let (mut client, mut server, c, s, _, _) = make_pair();
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);

        // 1. Empty slice returns EmptyBuffer.
        assert_eq!(
            server.try_read_frames(s, &mut []).unwrap(),
            crate::ReadFramesOutcome::EmptyBuffer
        );

        // 2. Active fast-RX slot returns promoted owned RxFrame without copy.
        client
            .try_write(c, b"frame-fast-rx", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let summary = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);

        let mut out: [Option<RxFrame>; 4] = [None, None, None, None];
        let outcome = server.try_read_frames(s, &mut out).unwrap();
        match outcome {
            crate::ReadFramesOutcome::Data { frames, bytes, range } => {
                assert_eq!(frames, 1);
                assert_eq!(bytes, 13);
                assert_eq!(range.end - range.start, 13);
            }
            other => panic!("expected Data, got {other:?}"),
        }
        assert_eq!(out[0].take().unwrap().as_slice(), b"frame-fast-rx");
        // Second read blocks with WouldBlock(Receive).
        assert!(matches!(
            server.try_read_frames(s, &mut out),
            Err(Error::WouldBlock(BlockReason::Receive))
        ));
        server.finish_fast_path_rx_burst().unwrap();

        // 3. Cold Endpoint data + graceful FIN -> Data then Eof.
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let _ = server.endpoint.fast_path_invalidate_slot(core_slot);
        client.set_nodelay(c, true).unwrap();
        client
            .try_write(c, b"cold-frame-data", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        server.drive(now, BUDGET).unwrap();

        let outcome = server.try_read_frames(s, &mut out).unwrap();
        match outcome {
            crate::ReadFramesOutcome::Data { frames, bytes, .. } => {
                assert_eq!(frames, 1);
                assert_eq!(bytes, 15);
            }
            other => panic!("expected Data, got {other:?}"),
        }
        assert_eq!(out[0].take().unwrap().as_slice(), b"cold-frame-data");

        client.shutdown_write(c).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(
            server.try_read_frames(s, &mut out).unwrap(),
            crate::ReadFramesOutcome::Eof
        );
    }

    #[test]
    fn fresh_gso_synchronous_group_tx_and_zero_copy_read_frames() {
        let (mut client, mut server, c, s, server_stats, _, _) = make_pair_with_tso(true);
        let mut now = server.now();
        let payload: Vec<u8> = (0..16_384usize).map(|i| ((i * 29 + 11) & 0xff) as u8).collect();
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(payload.len());
        let mut out_frames: [Option<RxFrame>; 16] = core::array::from_fn(|_| None);

        for _ in 0..40 {
            if sent < payload.len() {
                if let Ok(w) = server.try_write(s, &payload[sent..], WriteOptions::default()) {
                    sent += w.accepted;
                }
                let _ = server.push(s, now);
            }
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
            loop {
                match client.try_read_frames(c, &mut out_frames) {
                    Ok(crate::ReadFramesOutcome::Data { frames, bytes, .. }) => {
                        let mut sum = 0usize;
                        for slot in &mut out_frames[..frames] {
                            let f = slot.take().expect("populated frame slot");
                            sum += f.len();
                            got.extend_from_slice(&f);
                        }
                        assert_eq!(sum, bytes);
                    }
                    Ok(crate::ReadFramesOutcome::Eof | crate::ReadFramesOutcome::EmptyBuffer)
                    | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("unexpected client try_read_frames error: {e:?}"),
                }
            }
            if sent == payload.len()
                && got.len() == payload.len()
                && server.transport_info(s).unwrap().unacked == 0
            {
                break;
            }
            now += us_to_ticks(&server, 5_000);
        }

        assert_eq!(got, payload);
        assert!(
            server.counters().segmented >= 1,
            "expected synchronous fresh GSO segmented count >= 1, got {}",
            server.counters().segmented
        );
        assert!(server_stats.tso_calls.get() >= 1 && server_stats.tso_segments.get() >= 8);
    }

    #[test]
    fn drive_fast_path_bulk_rx_batches_sw_gro_and_pure_acks() {
        // Use a TCP-level exclusion (keepalive) so this test exercises the cold
        // `deliver_burst_slow_run` SW GRO + pure-ACK batching path with zero graduation thrash.
        let (mut client, mut server, c, s, server_stats, to_server, _) =
            make_pair_with_server_cfg(true, |cfg| {
                cfg.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig {
                    idle_us: 7_200_000_000,
                    interval_us: 75_000_000,
                    probes: 9,
                    send_garbage: false,
                });
            });
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index();
        let bulk: Vec<u8> = (0..11_584usize).map(|i| ((i * 17 + 5) & 0xff) as u8).collect();
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(bulk.len());
        let mut ready = [FastPathReadyEvent::EMPTY; 32];
        let mut out_frames: [Option<RxFrame>; 16] = core::array::from_fn(|_| None);

        // Queue a full window of consecutive MSS segments on client before server polls
        // `drive_fast_path` so `deliver_burst_slow_run` batches them through `input_batch`.
        for _ in 0..40 {
            if sent < bulk.len() {
                if let Ok(w) = client.try_write(c, &bulk[sent..], WriteOptions::default()) {
                    sent += w.accepted;
                }
                let _ = client.push(c, now);
            }
            client.drive(now, BUDGET).unwrap();
            let queued = to_server.borrow().len();
            if queued != 0 {
                let summary = server.drive_fast_path(now, 32, &mut ready).unwrap();
                assert_eq!(summary.fast_ready, 0);
                assert_eq!(summary.slow_packets, queued);
                server.finish_fast_path_rx_burst().unwrap();
            }
            server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
            loop {
                match server.try_read_frames(s, &mut out_frames) {
                    Ok(crate::ReadFramesOutcome::Data { frames, .. }) => {
                        for slot in &mut out_frames[..frames] {
                            got.extend_from_slice(&slot.take().unwrap());
                        }
                    }
                    Ok(crate::ReadFramesOutcome::Eof | crate::ReadFramesOutcome::EmptyBuffer)
                    | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("unexpected server try_read_frames error: {e:?}"),
                }
            }
            if got.len() == bulk.len() {
                break;
            }
            now += us_to_ticks(&server, 5_000);
        }

        assert_eq!(got, bulk);
        assert_eq!(server.fast_path.as_ref().unwrap().conn_egress_epoch[core_slot], 0);
        assert_eq!(server_stats.flow_mark_installs.get(), 0);
    }

    #[test]
    fn ipv6_plain_tcp6_fast_path_and_burst_gro() {
        let to_server: Queue = Rc::new(RefCell::new(VecDeque::new()));
        let to_client: Queue = Rc::new(RefCell::new(VecDeque::new()));
        let c_stats = BurstStats::new();
        let s_stats = BurstStats::new();
        let c_io = MockBurstIo::new(&to_client, &to_server, c_stats);
        let s_io = MockBurstIo::new(&to_server, &to_client, s_stats);

        let c_ip: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let s_ip: std::net::IpAddr = "2001:db8::2".parse().unwrap();
        let mut c_cfg = NetworkConfig::new(c_ip, 1500);
        c_cfg.link = Link::Ethernet {
            local_mac: [0x02, 0, 0, 0, 0, 1],
            next_hop: EthernetNextHop::Fixed([0x02, 0, 0, 0, 0, 2]),
        };
        let mut s_cfg = NetworkConfig::new(s_ip, 1500);
        s_cfg.link = Link::Ethernet {
            local_mac: [0x02, 0, 0, 0, 0, 2],
            next_hop: EthernetNextHop::Fixed([0x02, 0, 0, 0, 0, 1]),
        };

        let mut client = Network::new(c_cfg, c_io, [1u8; 32], 1_000_000).unwrap();
        let mut server = Network::new(s_cfg, s_io, [2u8; 32], 1_000_000).unwrap();
        let listener = server.listen(8080, 16).unwrap();
        let c = client
            .connect(std::net::SocketAddr::new(s_ip, 8080))
            .unwrap();
        let mut now = 1_000_000u64;
        for _ in 0..8 {
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            now += 1_000;
        }
        let s = server.accept(listener).unwrap();

        let payload: Vec<u8> = (0..8_192usize).map(|i| ((i * 13 + 9) & 0xff) as u8).collect();
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(payload.len());
        let mut out_frames: [Option<RxFrame>; 16] = core::array::from_fn(|_| None);
        for _ in 0..30 {
            if sent < payload.len() {
                if let Ok(w) = client.try_write(c, &payload[sent..], WriteOptions::default()) {
                    sent += w.accepted;
                }
                let _ = client.push(c, now);
            }
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            loop {
                match server.try_read_frames(s, &mut out_frames) {
                    Ok(crate::ReadFramesOutcome::Data { frames, .. }) => {
                        for slot in &mut out_frames[..frames] {
                            got.extend_from_slice(&slot.take().unwrap());
                        }
                    }
                    Ok(crate::ReadFramesOutcome::Eof | crate::ReadFramesOutcome::EmptyBuffer)
                    | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("unexpected IPv6 try_read_frames error: {e:?}"),
                }
            }
            if got.len() == payload.len() {
                break;
            }
            now += 5_000;
        }
        assert_eq!(got, payload);

        client.shutdown_write(c).unwrap();
        for _ in 0..4 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        assert_eq!(
            server.try_read_frames(s, &mut out_frames).unwrap(),
            crate::ReadFramesOutcome::Eof
        );
    }

    fn build_eth_ipv4_tcp_data_frame(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20 + payload.len()];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&src_mac);
        frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
        let ip_len = (20 + 20 + payload.len()) as u16;
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
        frame[20] = 0x40; // DF
        frame[22] = 64; // TTL
        frame[23] = 6; // TCP
        frame[26..30].copy_from_slice(&src_ip);
        frame[30..34].copy_from_slice(&dst_ip);
        let ip_hdr: &[u8; 20] = frame[14..34].try_into().unwrap();
        let ip_csum = ipv4_header_checksum_20b(ip_hdr);
        frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
        let tcp = 34;
        frame[tcp..tcp + 2].copy_from_slice(&src_port.to_be_bytes());
        frame[tcp + 2..tcp + 4].copy_from_slice(&dst_port.to_be_bytes());
        frame[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
        frame[tcp + 8..tcp + 12].copy_from_slice(&ack.to_be_bytes());
        frame[tcp + 12] = 5 << 4;
        frame[tcp + 13] = 0x10; // ACK (no PSH)
        frame[tcp + 14..tcp + 16].copy_from_slice(&65_535u16.to_be_bytes());
        frame[tcp + 20..].copy_from_slice(payload);
        let addrs = ntcp::IpMetadata {
            source: IpAddr::from(src_ip),
            destination: IpAddr::from(dst_ip),
        };
        let tcp_csum = ntcp::wire::checksum(addrs, &frame[tcp..]).unwrap();
        frame[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        frame
    }

    fn build_eth_ipv6_tcp_data_frame(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: std::net::Ipv6Addr,
        dst_ip: std::net::Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 40 + 20 + payload.len()];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&src_mac);
        frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
        frame[14] = 0x60;
        let payload_len = (20 + payload.len()) as u16;
        frame[18..20].copy_from_slice(&payload_len.to_be_bytes());
        frame[20] = 6; // TCP
        frame[21] = 64; // Hop limit
        frame[22..38].copy_from_slice(&src_ip.octets());
        frame[38..54].copy_from_slice(&dst_ip.octets());
        let tcp = 54;
        frame[tcp..tcp + 2].copy_from_slice(&src_port.to_be_bytes());
        frame[tcp + 2..tcp + 4].copy_from_slice(&dst_port.to_be_bytes());
        frame[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
        frame[tcp + 8..tcp + 12].copy_from_slice(&ack.to_be_bytes());
        frame[tcp + 12] = 5 << 4;
        frame[tcp + 13] = 0x10; // ACK (no PSH)
        frame[tcp + 14..tcp + 16].copy_from_slice(&65_535u16.to_be_bytes());
        frame[tcp + 20..].copy_from_slice(payload);
        let addrs = ntcp::IpMetadata {
            source: IpAddr::V6(src_ip),
            destination: IpAddr::V6(dst_ip),
        };
        let tcp_csum = ntcp::wire::checksum(addrs, &frame[tcp..]).unwrap();
        frame[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        frame
    }

    #[test]
    fn deliver_burst_slow_run_foreign_dst_ip_never_revisits_or_double_promotes() {
        let (_client, mut server, _c, _s, server_stats, to_server, _) = make_pair_with_tso(false);
        let now = server.now() + us_to_ticks(&server, 1_000);
        let seg0 = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 99], // foreign dst IP
            40_000,
            8080,
            1_000,
            1,
            &[0xaa; 64],
        );
        let seg1 = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 99], // foreign dst IP
            40_000,
            8080,
            1_064,
            1,
            &[0xbb; 64],
        );

        // Subtest A: `drive_rx_burst` (`Network::drive`)
        let promotes_before = server_stats.rx_promote_calls.get();
        let drops_before = server.counters().discarded;
        to_server.borrow_mut().push_back(seg0.clone());
        to_server.borrow_mut().push_back(seg1.clone());
        let report = server.drive(now, BUDGET).unwrap();
        assert_eq!(report.received, 2);
        assert_eq!(server_stats.rx_promote_calls.get() - promotes_before, 2);
        assert_eq!(server_stats.duplicate_promote_calls.get(), 0);
        assert_eq!(server.counters().discarded - drops_before, 2);

        // Subtest B: `drive_fast_path`
        let promotes_before = server_stats.rx_promote_calls.get();
        let drops_before = server.counters().discarded;
        let received_before = server.counters().received;
        to_server.borrow_mut().push_back(seg0);
        to_server.borrow_mut().push_back(seg1);
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let summary = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(summary.fast_ready, 0);
        assert_eq!(summary.rx_packets, 2);
        assert_eq!(summary.slow_packets, 2);
        assert_eq!(server.counters().received - received_before, 2);
        assert_eq!(server_stats.rx_promote_calls.get() - promotes_before, 2);
        assert_eq!(server_stats.duplicate_promote_calls.get(), 0);
        assert_eq!(server.counters().discarded - drops_before, 2);

        // Subtest C: IPv6 foreign dst IP contiguous data frames via `drive_rx_burst`
        let v6_in: Queue = Rc::new(RefCell::new(VecDeque::new()));
        let v6_out: Queue = Rc::new(RefCell::new(VecDeque::new()));
        let v6_stats = BurstStats::new();
        let v6_io = MockBurstIo::new(&v6_in, &v6_out, v6_stats.clone());
        let s_ip6: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut s_cfg = NetworkConfig::new(IpAddr::V6(s_ip6), 1500);
        s_cfg.link = Link::Ethernet {
            local_mac: [0x02, 0, 0, 0, 0, 2],
            next_hop: EthernetNextHop::Fixed([0x02, 0, 0, 0, 0, 1]),
        };
        let mut v6_server = Network::new(s_cfg, v6_io, [3u8; 32], 1_000_000).unwrap();
        let src6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let foreign6: std::net::Ipv6Addr = "2001:db8::99".parse().unwrap();
        v6_in.borrow_mut().push_back(build_eth_ipv6_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            src6,
            foreign6,
            40_001,
            8080,
            2_000,
            1,
            &[0xcc; 64],
        ));
        v6_in.borrow_mut().push_back(build_eth_ipv6_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            src6,
            foreign6,
            40_001,
            8080,
            2_064,
            1,
            &[0xdd; 64],
        ));
        let report6 = v6_server.drive(1_001_000, BUDGET).unwrap();
        assert_eq!(report6.received, 2);
        assert_eq!(v6_stats.rx_promote_calls.get(), 2);
        assert_eq!(v6_stats.duplicate_promote_calls.get(), 0);
        assert_eq!(v6_server.counters().discarded, 2);
    }

    #[test]
    fn deliver_burst_slow_run_mid_run_promote_error_flushes_and_skips_freed_slot() {
        // Use a TCP-level exclusion (keepalive) so this test exercises the cold
        // `deliver_burst_slow_run` mid-run `promote_rx_slot` error recovery path.
        let (mut client, mut server, c, s, server_stats, to_server, _) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig {
                    idle_us: 7_200_000_000,
                    interval_us: 75_000_000,
                    probes: 9,
                    send_garbage: false,
                });
            });
        let mut now = server.now() + us_to_ticks(&server, 1_000);

        // Subtest A: mid-run promotion error on slot 1 in `drive_rx_burst`.
        let chunk_len = 1448usize;
        let payload: Vec<u8> = (0..(chunk_len * 3))
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        client
            .try_write(c, &payload, WriteOptions::default())
            .unwrap();
        client.push(c, now).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert_eq!(
            to_server.borrow().len(),
            3,
            "expected 3 contiguous MSS segments queued for SW GRO"
        );

        let promotes_before = server_stats.rx_promote_calls.get();
        let drops_before = server.counters().discarded;
        server_stats.fail_promote_slot.set(Some(1));
        let report = server.drive(now, BUDGET).unwrap();
        assert_eq!(report.received, 3);
        assert_eq!(server_stats.rx_promote_calls.get() - promotes_before, 3);
        assert_eq!(server_stats.duplicate_promote_calls.get(), 0);
        assert_eq!(server.counters().discarded - drops_before, 1);

        // Segment 0 was flushed before returning `Ok(2)`, so its bytes are readable now.
        let mut got = vec![0u8; chunk_len * 3];
        let n = match server.try_read(s, &mut got).unwrap() {
            crate::ReadOutcome::Data { len, .. } => len,
            other => panic!("expected ReadOutcome::Data, got {other:?}"),
        };
        assert_eq!(n, chunk_len);
        assert_eq!(&got[..n], &payload[..chunk_len]);

        // Subtest B: slot-0 promotion error (`admitted == 0 -> Ok(1)`) in `drive_fast_path`.
        now += us_to_ticks(&server, 1_000);
        let seg_a = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            55_555,
            8080,
            9_000,
            1,
            &[0x11; 64],
        );
        let seg_b = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            55_555,
            8080,
            9_064,
            1,
            &[0x22; 64],
        );
        to_server.borrow_mut().push_back(seg_a);
        to_server.borrow_mut().push_back(seg_b);
        let promotes_before = server_stats.rx_promote_calls.get();
        let drops_before = server.counters().discarded;
        server_stats.fail_promote_slot.set(Some(0));
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let summary = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(summary.rx_packets, 2);
        assert_eq!(summary.slow_packets, 2);
        assert_eq!(server_stats.rx_promote_calls.get() - promotes_before, 2);
        assert_eq!(server_stats.duplicate_promote_calls.get(), 0);
        assert!(server.counters().discarded > drops_before);
    }

    #[test]
    fn burst_pair_may_batch_filters_mixed_flows_and_non_tcp() {
        let slot_of = |frame: &[u8]| RxBurstSlot {
            data: frame.as_ptr(),
            len: frame.len() as u16,
            l3_good: true,
            l4_good: true,
            slot_token: 0,
            rss_hash: 0,
            fdir_mark: 0,
        };
        let v4_a = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            40_000,
            8080,
            1_000,
            1,
            &[0xaa; 64],
        );
        let v4_same = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            40_000,
            8080,
            1_064,
            1,
            &[0xbb; 64],
        );
        let v4_diff_port = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            40_001,
            8080,
            1_000,
            1,
            &[0xaa; 64],
        );
        let v4_diff_ip = build_eth_ipv4_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 9],
            [10, 0, 0, 2],
            40_000,
            8080,
            1_000,
            1,
            &[0xaa; 64],
        );
        assert!(crate::driver::burst_pair_may_batch(
            slot_of(&v4_a),
            slot_of(&v4_same)
        ));
        assert!(!crate::driver::burst_pair_may_batch(
            slot_of(&v4_a),
            slot_of(&v4_diff_port)
        ));
        assert!(!crate::driver::burst_pair_may_batch(
            slot_of(&v4_a),
            slot_of(&v4_diff_ip)
        ));
        assert!(!crate::driver::burst_pair_may_batch(
            RxBurstSlot::default(),
            slot_of(&v4_a)
        ));

        let src6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst6: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
        let v6_a = build_eth_ipv6_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            src6,
            dst6,
            40_000,
            8080,
            1_000,
            1,
            &[0xcc; 64],
        );
        let v6_same = build_eth_ipv6_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            src6,
            dst6,
            40_000,
            8080,
            1_064,
            1,
            &[0xdd; 64],
        );
        let v6_diff = build_eth_ipv6_tcp_data_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            src6,
            dst6,
            40_001,
            8080,
            1_000,
            1,
            &[0xdd; 64],
        );
        assert!(crate::driver::burst_pair_may_batch(
            slot_of(&v6_a),
            slot_of(&v6_same)
        ));
        assert!(!crate::driver::burst_pair_may_batch(
            slot_of(&v6_a),
            slot_of(&v6_diff)
        ));
        assert!(!crate::driver::burst_pair_may_batch(
            slot_of(&v4_a),
            slot_of(&v6_a)
        ));
    }

    #[test]
    fn fast_rx_write_before_read_window_parity_matches_normal_path() {
        fn tcp_window_from_eth_ipv4(frame: &[u8]) -> u16 {
            assert!(frame.len() >= 14 + 20 + 20, "frame too short: {}", frame.len());
            assert_eq!(&frame[12..14], &[0x08, 0x00], "expected IPv4 ethertype");
            let ihl = usize::from(frame[14] & 0x0f) * 4;
            let tcp_off = 14 + ihl;
            assert!(frame.len() >= tcp_off + 20);
            u16::from_be_bytes([frame[tcp_off + 14], frame[tcp_off + 15]])
        }

        // Cases with `receive_capacity = 262_144` (`local_scale = 7`, `2048 << 7`):
        // - 64 B (< window_threshold): scaled floor `2047` (not `2048`!).
        // - 1448 B (full MSS >= window_threshold): `2036` (not reopened to `2048`!).
        // - 1448 B with 1000 B partial read before write: `2036` (pinned frame truesize).
        // - 1448 B with direct `write_turn` (skipping `try_write_fast_path`): `2036`.
        let cases = [
            (64usize, 0usize, true, 2047u16),
            (1448usize, 0usize, true, 2036u16),
            (1448usize, 1000usize, true, 2036u16),
            (1448usize, 0usize, false, 2036u16),
        ];

        for (req_len, pre_read, via_try_write_fast, expected_wire_wnd) in cases {
            let setup = |burst: bool| {
                make_pair_with_server_cfg_and_burst(false, burst, |cfg| {
                    // Negotiate exact `local_scale = 7` (`65535 << 7`) on SYN-ACK.
                    cfg.tcp.connection.receive_capacity = 262_144;
                    cfg.tcp.connection.receive_capacity_max = 65_535 << 7;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                })
            };
            let (mut cf, mut sf, id_cf, id_sf, _st_f, _to_sf, to_cf) = setup(true);
            let (mut cn, mut sn, id_cn, id_sn, _st_n, _to_sn, to_cn) = setup(false);
            // Lock both servers at exact `262_144` (`2048 << 7`) so DRS does not alter ceiling.
            sf.set_receive_buffer(id_sf, 262_144).unwrap();
            sn.set_receive_buffer(id_sn, 262_144).unwrap();
            let mut now_f = sf.now();
            let mut now_n = sn.now();

            // Graduate the fast server via identical warmup rounds, and run the
            // exact same warmup on the normal (non-burst) server.
            graduate_adaptive_ack(&mut cf, &mut sf, id_cf, id_sf, &mut now_f);
            // Run one normal round on `sn` to match warmup state and keep `to_cn` drained.
            let mut sink = [0u8; 64];
            cn.try_write(id_cn, b"w", WriteOptions::default()).unwrap();
            now_n += us_to_ticks(&sn, 1_000);
            cn.push(id_cn, now_n).unwrap();
            sn.drive(now_n, BUDGET).unwrap();
            assert_eq!(sn.try_read_len(id_sn, &mut sink).unwrap(), 1);
            sn.write_turn(id_sn, b"k", true, || now_n).unwrap();
            now_n += us_to_ticks(&sn, 1_000);
            cn.drive(now_n, BUDGET).unwrap();
            assert_eq!(cn.try_read_len(id_cn, &mut sink).unwrap(), 1);
            now_n += us_to_ticks(&sn, 250_000);
            cn.drive(now_n, BUDGET).unwrap();
            sn.drive(now_n, BUDGET).unwrap();

            // Verify fast server is armed on `FAST_PATH_OK` with clean `to_cf` / `to_cn`.
            let core_slot_f = sf.connections[id_sf.slot()]
                .value
                .as_ref()
                .unwrap()
                .core
                .index() as u32;
            assert!(
                sf.endpoint
                    .fast_path_slot_hot(core_slot_f)
                    .is_some_and(|h| h.fast_ok()),
                "fast server should be armed on RPC_FAST_OK"
            );
            assert!(to_cf.borrow().is_empty());
            assert!(to_cn.borrow().is_empty());

            // Client sends `req_len`-byte request to both servers.
            let req: Vec<u8> = (0..req_len)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
                .collect();
            cf.try_write(id_cf, &req, WriteOptions::default()).unwrap();
            now_f += us_to_ticks(&sf, 1_000);
            cf.push(id_cf, now_f).unwrap();

            cn.try_write(id_cn, &req, WriteOptions::default()).unwrap();
            now_n += us_to_ticks(&sn, 1_000);
            cn.push(id_cn, now_n).unwrap();

            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            let sum_f = sf.drive_fast_path(now_f, 8, &mut ready).unwrap();
            assert_eq!(
                sum_f.fast_ready, 1,
                "expected fast-RX admission for req_len={req_len}"
            );
            sn.drive(now_n, BUDGET).unwrap();

            if pre_read != 0 {
                let mut part_f = vec![0u8; pre_read];
                let mut part_n = vec![0u8; pre_read];
                assert_eq!(sf.try_read_fast_rx(id_sf, &mut part_f), Some(pre_read));
                assert_eq!(sn.try_read_len(id_sn, &mut part_n).unwrap(), pre_read);
                assert_eq!(part_f, req[..pre_read]);
                assert_eq!(part_n, req[..pre_read]);
            }

            // Write reply BEFORE draining the remaining unread request bytes.
            // On Phase 2 pipelined fast path, `try_write_fast_path` stays on
            // `FAST_PATH_OK` and computes the bit-exact receive window with
            // unread fast-RX deducted; direct `write_turn` syncs to cold first.
            if via_try_write_fast {
                assert_eq!(
                    sf.try_write_fast_path(id_sf, b"reply", now_f)
                        .expect("pipelined try_write_rpc_fast succeeds with unread fast-RX")
                        .unwrap(),
                    5
                );
                assert!(
                    sf.endpoint
                        .fast_path_slot_hot(core_slot_f)
                        .is_some_and(|h| h.fast_ok()),
                    "write-before-read should stay on RPC_FAST_OK \
                     (req_len={req_len}, pre_read={pre_read})"
                );
            } else {
                let (wf, push_f) = sf.write_turn(id_sf, b"reply", true, || now_f).unwrap();
                assert_eq!(wf, 5);
                push_f.unwrap().1.unwrap();
            }

            let (wn, push_n) = sn.write_turn(id_sn, b"reply", true, || now_n).unwrap();
            assert_eq!(wn, 5);
            push_n.unwrap().1.unwrap();

            sf.finish_fast_path_rx_burst().unwrap();

            // Inspect emitted reply TCP window on the wire: must match normal path bit-for-bit!
            assert_eq!(to_cf.borrow().len(), 1);
            assert_eq!(to_cn.borrow().len(), 1);
            let fast_wnd = tcp_window_from_eth_ipv4(&to_cf.borrow()[0]);
            let norm_wnd = tcp_window_from_eth_ipv4(&to_cn.borrow()[0]);
            assert_eq!(
                fast_wnd, norm_wnd,
                "write-before-read wire window mismatch for req_len={req_len} \
                 pre_read={pre_read} via_try_write_fast={via_try_write_fast}"
            );
            assert_eq!(
                fast_wnd, expected_wire_wnd,
                "expected exact wire window {expected_wire_wnd} for req_len={req_len} \
                 pre_read={pre_read} via_try_write_fast={via_try_write_fast}"
            );

            // Unread byte accounting in `Connection` must match normal path before reading.
            let expected_unread = req_len - pre_read;
            assert_eq!(sf.transport_info(id_sf).unwrap().receive_used, expected_unread);
            assert_eq!(sn.transport_info(id_sn).unwrap().receive_used, expected_unread);

            // Subsequent ordinary read must receive the exact remaining bytes intact.
            let mut rest_f = vec![0u8; req_len];
            let mut rest_n = vec![0u8; req_len];
            let nf = sf.try_read_len(id_sf, &mut rest_f).unwrap();
            let nn = sn.try_read_len(id_sn, &mut rest_n).unwrap();
            assert_eq!(nf, expected_unread);
            assert_eq!(nn, expected_unread);
            assert_eq!(&rest_f[..nf], &req[pre_read..]);
            assert_eq!(&rest_n[..nn], &req[pre_read..]);
            assert_eq!(sf.transport_info(id_sf).unwrap().receive_used, 0);

            // Clients receive the reply cleanly.
            now_f += us_to_ticks(&sf, 1_000);
            cf.drive(now_f, BUDGET).unwrap();
            assert_eq!(cf.try_read_len(id_cf, &mut sink).unwrap(), 5);
            assert_eq!(&sink[..5], b"reply");

            now_n += us_to_ticks(&sn, 1_000);
            cn.drive(now_n, BUDGET).unwrap();
            assert_eq!(cn.try_read_len(id_cn, &mut sink).unwrap(), 5);
            assert_eq!(&sink[..5], b"reply");
        }
    }

    #[test]
    fn normal_drive_bypasses_rx_burst_on_mixed_flows_and_batches_same_flow_runs() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [11; 32],
            0,
        )
        .unwrap();
        let mut server_cfg = make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        // Keep server flows on cold path (keepalive exclusion) to test cold
        // `rx_next_batch_hint` mixed-flow bypass vs same-flow SW GRO batching.
        server_cfg.tcp.connection.keepalive = Some(ntcp::KeepaliveConfig {
            idle_us: 7_200_000_000,
            interval_us: 75_000_000,
            probes: 9,
            send_garbage: false,
        });
        let mut server = Network::new(
            server_cfg,
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()),
            [12; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7010, 8).unwrap();
        let c1 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7010))).unwrap();
        let c2 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7010))).unwrap();
        let mut now = 0u64;
        let mut accepted = Vec::new();
        while accepted.len() < 2 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                accepted.push(s);
            }
            assert!(now < 1_000_000);
        }
        let (s1, s2) = (accepted[0], accepted[1]);
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        client.set_nodelay(c1, true).unwrap();
        client.set_nodelay(c2, true).unwrap();

        // 1. Interleaved mixed-flow packets on normal `Network::drive`:
        //    `rx_next_batch_hint` returns `Some(1)` -> ZERO `receive_rx_burst`
        //    and ZERO `promote_rx_slot` calls!
        let bursts_before = server_stats.rx_burst_calls.get();
        let promotes_before = server_stats.rx_promote_calls.get();
        for round in 0..4u8 {
            let m1 = [b'A' + round; 32];
            let m2 = [b'a' + round; 32];
            client.try_write(c1, &m1, WriteOptions::default()).unwrap();
            now += 1_000;
            client.push(c1, now).unwrap();
            client.try_write(c2, &m2, WriteOptions::default()).unwrap();
            now += 1_000;
            client.push(c2, now).unwrap();
        }
        assert_eq!(to_server.borrow().len(), 8);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(
            server_stats.rx_burst_calls.get(),
            bursts_before,
            "mixed-flow normal Network::drive must bypass receive_rx_burst"
        );
        assert_eq!(
            server_stats.rx_promote_calls.get(),
            promotes_before,
            "mixed-flow normal Network::drive must bypass promote_rx_slot"
        );
        let mut buf = [0u8; 256];
        let mut total = 0usize;
        for s in [s1, s2] {
            while let Ok(n) = server.try_read_len(s, &mut buf) {
                if n == 0 {
                    break;
                }
                total += n;
            }
        }
        assert_eq!(total, 256);

        // 2. Consecutive same-flow packets on normal `Network::drive`:
        //    `rx_next_batch_hint` returns `Some(run >= 2)` -> batches via
        //    `drive_rx_burst` (preserving SW GRO / pure-ACK compression).
        let bursts_before_same = server_stats.rx_burst_calls.get();
        let bulk = vec![0x5Au8; 4 * 1448];
        client.try_write(c1, &bulk, WriteOptions::default()).unwrap();
        now += 1_000;
        client.push(c1, now).unwrap();
        assert!(to_server.borrow().len() >= 2);
        server.drive(now, BUDGET).unwrap();
        assert!(
            server_stats.rx_burst_calls.get() > bursts_before_same,
            "consecutive same-flow packets must still enter drive_rx_burst for SW GRO"
        );
        let mut got = Vec::new();
        let mut chunk = [0u8; 8192];
        for s in [s1, s2] {
            while let Ok(n) = server.try_read_len(s, &mut chunk) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..n]);
            }
        }
        assert_eq!(got, bulk);
    }

    #[test]
    fn fast_path_fast_supported_and_active_status_contract() {
        let (mut client, mut server, c, s, _stats, _) = make_pair();
        // Established connection already graduated onto `FAST_PATH_OK` (`supported && active`).
        assert!(server.fast_path_supported());
        assert!(server.fast_path_active());

        // Ordinary `Network::drive` traffic on a small RPC transparently
        // activates the fast path (`supported == true && active == true`).
        let mut now = server.now() + us_to_ticks(&server, 1_000);
        client.try_write(c, b"hi", WriteOptions::default()).unwrap();
        client.push(c, now).unwrap();
        server.drive(now, BUDGET).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 2);
        assert!(server.fast_path_supported());
        assert!(server.fast_path_active());

        // Calling `drive_fast_path` stays active (`supported == true && active == true`).
        let mut ready = [FastPathReadyEvent::EMPTY; 4];
        now += us_to_ticks(&server, 1_000);
        server.drive_fast_path(now, 4, &mut ready).unwrap();
        assert!(server.fast_path_supported());
        assert!(server.fast_path_active());

        // An unsupported backend reports both `supported == false` and `active == false`.
        let (_c2, unsupported_srv, _cid2, _sid2, _, _, _) =
            make_pair_with_server_cfg_and_burst(false, false, |_| {});
        assert!(!unsupported_srv.fast_path_supported());
        assert!(!unsupported_srv.fast_path_active());
    }

    #[test]
    fn per_conn_heterogeneous_delack_ato_avoids_hol_blocking_and_reports_exact_timer_deadline() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.adaptive_ack = true;
            cfg.tcp.connection.delayed_ack_us = 200_000;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client_cfg = make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC);
        client_cfg.tcp.connection.adaptive_ack = false;
        client_cfg.tcp.connection.delayed_ack_us = 0;
        let mut client = Network::new(
            client_cfg,
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [21; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [22; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7020, 8).unwrap();
        let c_slow = client.connect(SocketAddr::from(([10, 99, 0, 2], 7020))).unwrap();
        let c_fast = client.connect(SocketAddr::from(([10, 99, 0, 2], 7020))).unwrap();
        let mut now = 0u64;
        let mut accepted = Vec::new();
        while accepted.len() < 2 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                accepted.push(s);
            }
            assert!(now < 1_000_000);
        }
        let (s_slow, s_fast) = (accepted[0], accepted[1]);
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        // Graduate `s_fast` first, then `s_slow`, then ramp ONLY `s_slow`'s
        // adaptive `ack_ato` cleanly via progressive gaps (`min/2 < gap < ack_ato`
        // -> `ack_ato = ack_ato/2 + gap`) starting from a fresh anchor!
        graduate_adaptive_ack(&mut client, &mut server, c_fast, s_fast, &mut now);
        graduate_adaptive_ack(&mut client, &mut server, c_slow, s_slow, &mut now);

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 64];
        // Fresh anchor on `s_slow` (gap=1ms) + progressive ramp `[35, 50, 70, 100] ms`
        // raises `s_slow`'s `ack_ato` from 40 ms -> 55 -> 77.5 -> 108.75 -> 154.375 ms.
        for gap_us in [1_000u64, 35_000, 50_000, 70_000, 100_000] {
            now += us_to_ticks(&server, gap_us);
            client.try_write(c_slow, b"slow", WriteOptions::default()).unwrap();
            client.push(c_slow, now).unwrap();
            let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
            if sum.fast_ready == 1 {
                assert_eq!(server.try_read_fast_rx(s_slow, &mut buf), Some(4));
                assert_eq!(
                    server.try_write_fast_path(s_slow, b"ok!!", now).unwrap().unwrap(),
                    4
                );
            } else {
                server.finish_fast_path_rx_burst().unwrap();
                assert_eq!(server.try_read_len(s_slow, &mut buf).unwrap(), 4);
                server.write_turn(s_slow, b"ok!!", true, || now).unwrap();
            }
            server.finish_fast_path_rx_burst().unwrap();
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c_slow, &mut buf).unwrap(), 4);
            let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
        }
        // Keep `s_fast` graduated at its 40 ms adaptive floor (note total elapsed
        // on `s_fast` was ~260 ms so run quick 1 ms rounds to re-graduate `s_fast`
        // without disturbing `s_slow`'s `154 ms` ATO!).
        for _ in 0..16 {
            now += us_to_ticks(&server, 1_000);
            client.try_write(c_fast, b"fast", WriteOptions::default()).unwrap();
            client.push(c_fast, now).unwrap();
            let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
            if sum.fast_ready == 1 {
                assert_eq!(server.try_read_fast_rx(s_fast, &mut buf), Some(4));
                if let Some(res) = server.try_write_fast_path(s_fast, b"ok!!", now) {
                    assert_eq!(res.unwrap(), 4);
                } else {
                    // After ~260 ms idle while `s_slow` ramped, in-place adaptive RX
                    // stayed fast while TX rightly fell back for RFC 5681 §4.1 idle restart.
                    server.finish_fast_path_rx_burst().unwrap();
                    server.write_turn(s_fast, b"ok!!", true, || now).unwrap();
                }
            } else {
                server.finish_fast_path_rx_burst().unwrap();
                assert_eq!(server.try_read_len(s_fast, &mut buf).unwrap(), 4);
                server.write_turn(s_fast, b"ok!!", true, || now).unwrap();
            }
            server.finish_fast_path_rx_burst().unwrap();
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c_fast, &mut buf).unwrap(), 4);
        }
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();

        let slot_slow = server.connections[s_slow.slot()].value.as_ref().unwrap().core.index() as u32;
        let slot_fast = server.connections[s_fast.slot()].value.as_ref().unwrap().core.index() as u32;

        // Send unreplied fast-RX request on `s_slow` FIRST (at t0), then on `s_fast` at t0 + 1 ms.
        client.try_write(c_slow, b"slow-req", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c_slow, now).unwrap();
        let t_slow = now;
        let sum_s = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(sum_s.fast_ready, 1);
        assert_eq!(server.try_read_fast_rx(s_slow, &mut buf), Some(8));
        server.finish_fast_path_rx_burst().unwrap();
        let ato_slow_us = server.endpoint.fast_path_delayed_ack_us(slot_slow) as u64;
        let due_slow = t_slow + us_to_ticks(&server, ato_slow_us);
        assert_eq!(server.next_deadline(), Some(due_slow));

        client.try_write(c_fast, b"fast-req", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c_fast, now).unwrap();
        let t_fast = now;
        let sum_f = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(sum_f.fast_ready, 1);
        assert_eq!(server.try_read_fast_rx(s_fast, &mut buf), Some(8));
        server.finish_fast_path_rx_burst().unwrap();
        let ato_fast_us = server.endpoint.fast_path_delayed_ack_us(slot_fast) as u64;
        assert_eq!(ato_fast_us, 40_000);
        assert!(
            ato_slow_us > ato_fast_us + 20_000,
            "expected heterogeneous ATOs: slow={ato_slow_us} us, fast={ato_fast_us} us"
        );
        let due_fast = t_fast + us_to_ticks(&server, ato_fast_us);
        assert!(due_fast < due_slow);

        // `Network::next_deadline()` must report `due_fast` (min across heterogeneous ATOs).
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 2);
        assert_eq!(server.next_deadline(), Some(due_fast));

        // 1 ms before `due_fast`: neither promoted.
        let s_before = server
            .drive_fast_path(due_fast - us_to_ticks(&server, 1_000), 8, &mut ready)
            .unwrap();
        assert_eq!(s_before.timeouts_promoted, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 2);

        // At exact `due_fast`: ONLY `s_fast` promotes (no HOL blocking by `s_slow`!),
        // `s_slow` stays on `FAST_PATH_OK`, and `next_deadline()` updates to `due_slow`!
        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        let s_at_fast = server.drive_fast_path(due_fast, 8, &mut ready).unwrap();
        assert_eq!(s_at_fast.timeouts_promoted, 1);
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(slot_slow)
                .is_some_and(|h| h.fast_ok()),
            "s_slow must stay on RPC_FAST_OK until its own exact ATO"
        );
        server.drive(due_fast, slow_budget).unwrap();
        client.drive(due_fast, BUDGET).unwrap();
        assert_eq!(client.transport_info(c_fast).unwrap().unacked, 0);
        assert!(client.transport_info(c_slow).unwrap().unacked > 0);
        assert_eq!(server.next_deadline(), Some(due_slow));

        // Waking at `due_slow` via plain `Network::drive(due_slow, receive=0)`
        // fires `s_slow`'s delayed ACK cleanly via `promote_due_fast_path_timers`.
        server.drive(due_slow, slow_budget).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
        client.drive(due_slow, BUDGET).unwrap();
        assert_eq!(client.transport_info(c_slow).unwrap().unacked, 0);
    }

    #[test]
    fn timer_deadline_tracks_retx_ring_pto_and_fires_on_slow_drive() {
        let (mut client, mut server, c, s, _stats, _to_server, to_client) =
            make_pair_with_tso(false);
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.fast_path.as_deref_mut().unwrap().min_pto_us = 10_000;
        server.fast_path.as_deref_mut().unwrap().pto_deferred_until = 0;

        client.try_write(c, b"drop-rep", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(sum.fast_ready, 1);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(8));
        let tx_at = now;
        assert_eq!(
            server
                .try_write_fast_path(s, b"lost-val", tx_at)
                .unwrap()
                .unwrap(),
            8
        );
        server.finish_fast_path_rx_burst().unwrap();
        // Drop the server's fast reply on the wire.
        assert_eq!(to_client.borrow_mut().drain(..).count(), 1);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // `Network::next_deadline()` must report exact RFC 8985 §7.2 fast-path PTO deadline!
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let pto_due = server
            .endpoint
            .fast_path_flight_pto_deadline(core_slot)
            .unwrap()
            .max(tx_at + us_to_ticks(&server, 10_000));
        assert_eq!(server.next_deadline(), Some(pto_due));

        // Wake at exact `pto_due` using `Network::drive(pto_due, receive=0)`:
        // `promote_due_fast_path_timers` retires the unacked fast reply into cold TCP
        // recovery and arms the cold loss timer.
        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        server.drive(pto_due, slow_budget).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(server.fast_path_stats().pto_promotions, 1);
        assert!(
            server.next_deadline().is_some(),
            "cold recovery timer must be armed after PTO promotion"
        );
    }

    #[test]
    fn try_read_fast_rx_greedy_full_fill_across_overflow_and_active_slot() {
        let (mut client, mut server, c, s, _stats, _to_server, _to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
                cfg.tcp.connection.receive_capacity = 262_144;
                cfg.tcp.connection.send_capacity = 262_144;
            });
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Push 3 distinct 100-byte TCP segments (300 B total) that arrive in ONE burst!
        let mut expected = Vec::with_capacity(300);
        for seg_idx in 0u8..3 {
            let chunk: Vec<u8> = (0u8..100)
                .map(|j| seg_idx.wrapping_mul(100).wrapping_add(j))
                .collect();
            expected.extend_from_slice(&chunk);
            client.try_write(c, &chunk, WriteOptions::default()).unwrap();
            now += us_to_ticks(&server, 50);
            client.push(c, now).unwrap();
        }

        // Single burst receives all 3 segments: `out_ready` MUST be deduplicated
        // to 1 entry (no duplicate EPOLLIN), and connection MUST stay `FAST_PATH_OK`!
        let mut ready = [FastPathReadyEvent::EMPTY; 16];
        let sum = server.drive_fast_path(now, 16, &mut ready).unwrap();
        assert_eq!(sum.rx_packets, 3);
        assert_eq!(sum.fast_ready, 1, "out_ready must deduplicate same-conn segments");
        assert_eq!(sum.slow_packets, 0);
        assert_eq!(ready[0].conn_id, s);
        assert_eq!(ready[0].payload_len, 300);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 1);
        assert_eq!(
            server.fast_path.as_ref().unwrap().conn_pending_rx_segs(s.slot()),
            2
        );
        assert_eq!(
            server.fast_path.as_ref().unwrap().conn_pending_rx_bytes(s.slot()),
            200
        );
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 1);

        // Greedy full-fill reads:
        // 1) Read 150 B -> drains frame 0 (100 B) + first 50 B of frame 1!
        let mut got = Vec::new();
        let mut b150 = [0u8; 150];
        assert_eq!(server.try_read_fast_rx(s, &mut b150), Some(150));
        got.extend_from_slice(&b150);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "partial read must keep RPC_FAST_OK armed"
        );
        // 2) Read 120 B -> drains remaining 50 B of frame 1 + first 70 B of active slot 2!
        let mut b120 = [0u8; 120];
        assert_eq!(server.try_read_fast_rx(s, &mut b120), Some(120));
        got.extend_from_slice(&b120);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        // 3) Read 64 B -> returns 30 B (< 64 => 0 unread bytes remain!).
        let mut b64 = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s, &mut b64), Some(30));
        got.extend_from_slice(&b64[..30]);
        assert_eq!(server.try_read_fast_rx(s, &mut b64), None);
        assert_eq!(got, expected);

        // Unreplied 3-segment burst MUST trigger an immediate fast pure ACK at
        // `finish_fast_path_rx_burst()` (RFC 5681 §4.2) while staying on `FAST_PATH_OK`!
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.fast_path_stats().fast_immediate_acks, 1);
        assert_eq!(server.fast_path_stats().delack_promotions, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);
    }

    #[test]
    fn pipelined_retx_ring_partial_ack_and_self_wrap_eviction_preserve_all_flights() {
        // Part A: Multi-flight FIFO retirement on cumulative AND partial mid-segment ACKs.
        let mut ring = FastPathRetxRing::try_new().unwrap();
        let mut fifo = ConnTxFifo::default();
        let s0 = ring.alloc_slot_for_conn(&mut fifo, 7, 100, 1000, 1010, b"0123456789");
        let s1 = ring.alloc_slot_for_conn(&mut fifo, 7, 110, 1010, 1020, b"abcdefghij");
        let s2 = ring.alloc_slot_for_conn(&mut fifo, 7, 120, 1020, 1025, b"VWXYZ");
        assert_eq!(ring.live_count(), 3);
        assert_eq!((fifo.head, fifo.tail), (s0, s2));

        // Partial ACK to 1014 retires s0 completely AND trims first 4 bytes of s1!
        ring.retire_conn_acked(&mut fifo, 1014, 2);
        assert!(!ring.is_live(s0));
        assert!(ring.is_live(s1));
        assert!(ring.is_live(s2));
        assert_eq!(ring.live_count(), 2);
        assert_eq!((fifo.head, fifo.tail), (s1, s2));

        let mut detached = Vec::new();
        ring.collect_conn_fifo(&fifo, &mut detached);
        assert_eq!(detached, vec![s1, s2]);
        let f1 = ring.flight_slice(s1);
        assert_eq!((f1.seq_start, f1.seq_end, f1.payload), (1014, 1020, b"efghij".as_slice()));
        let f2 = ring.flight_slice(s2);
        assert_eq!((f2.seq_start, f2.seq_end, f2.payload), (1020, 1025, b"VWXYZ".as_slice()));
        ring.commit_detach_conn_fifo(&mut fifo);
        assert!(fifo.is_empty());
        assert_eq!(ring.live_count(), 0);

        // Part B: End-to-end self-wrap eviction on `try_write_fast_path` records
        // `retx_ring_evictions`, `tx_retx_ring_full`, and `tx_fallbacks[RetxRingFull]`
        // and hands the live flight cleanly to cold TCP without data loss.
        let (mut client, mut server, c, s, _stats, _to_server) = make_pair();
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        client.try_write(c, b"req1", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        assert_eq!(server.drive_fast_path(now, 8, &mut ready).unwrap().fast_ready, 1);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(4));
        assert_eq!(
            server.try_write_fast_path(s, b"rep1", now).unwrap().unwrap(),
            4
        );
        server.finish_fast_path_rx_burst().unwrap();

        // Expand to max `FAST_PATH_RETX_SLOTS` and fill the remaining slots live
        // (`tx_instant = now + 1`, keeping `s`'s slot strictly oldest) so
        // `next_slot_occupied() == Some(core_slot)` on both wrap and LIFO rings!
        let mut dummy_fifo = ConnTxFifo::default();
        {
            let fast_path = server.fast_path.as_deref_mut().unwrap();
            let ring = fast_path.retx_ring.get_or_init().unwrap();
            while ring.active_cap() < FAST_PATH_RETX_SLOTS {
                assert!(ring.expand_active_window(&mut fast_path.conn_tx_fifo));
            }
            let mut i = 1usize;
            while ring.next_slot_occupied().is_none() && i < FAST_PATH_RETX_SLOTS {
                let _ = ring.alloc_slot_for_conn(
                    &mut dummy_fifo,
                    9999,
                    now + 1,
                    i as u32,
                    i as u32 + 1,
                    b"x",
                );
                i += 1;
            }
            assert_eq!(ring.next_slot_occupied(), Some(core_slot));
        }

        // Next `try_write_fast_path` on `s` collides with its own live slot ->
        // evicts cleanly, records exact `RetxRingFull` counters, and returns `None`!
        assert!(server.try_write_fast_path(s, b"rep2", now).is_none());
        if let Some(ring) = server.fast_path.as_deref_mut().unwrap().retx_ring.as_mut() {
            ring.commit_detach_conn_fifo(&mut dummy_fifo);
        }
        let stats = server.fast_path_stats();
        assert_eq!(stats.retx_ring_evictions, 1);
        assert_eq!(stats.tx_retx_ring_full, 1);
        assert_eq!(stats.tx_fallback_count(FastPathTxFallbackReason::RetxRingFull), 1);

        // Fallback `write_turn` writes `"rep2"`, and client receives BOTH `"rep1"` + `"rep2"`!
        let (w, push) = server.write_turn(s, b"rep2", true, || now).unwrap();
        assert_eq!(w, 4);
        push.unwrap().1.unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"rep1rep2");
    }

    #[test]
    fn per_reason_rx_and_tx_fallback_counters_and_quick_admission_gate() {
        let (mut client, mut server, c, s, _stats, to_server, _to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
            });
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // 1. Multi-segment (`> FAST_PATH_RETX_SLOT_BYTES`) write stays on the fast path!
        let big = [0x5Au8; FAST_PATH_RETX_SLOT_BYTES + 1];
        assert_eq!(
            server
                .try_write_fast_path(s, &big, now)
                .expect("multi-segment write must run on fast path")
                .unwrap(),
            big.len()
        );
        server.flush_fast_path_tx().unwrap();
        assert_eq!(server.fast_path_stats().tx_payload_too_large, 0);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        // Drain client RX + ACK so `s` is idle again before testing `IdleRestart`.
        let mut drain_buf = [0u8; 2048];
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut drain_buf).unwrap(), big.len());
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // 2. TX `IdleRestart` (RFC 5681 §4.1 idle >= RTO).
        let idle_now = now + us_to_ticks(&server, 5_000_000);
        assert!(server.try_write_fast_path(s, b"after-idle", idle_now).is_none());
        assert_eq!(
            server
                .fast_path_stats()
                .tx_fallback_count(FastPathTxFallbackReason::IdleRestart),
            1
        );

        // 3. Cold unsent queued bytes make `s` ineligible for BOTH idle AND in-flight
        //    fast-path graduation -> `maybe_graduate_fast_path` MUST skip
        //    `fast_path_prepare_egress` (preserving `egress_valid` without touching `Host`)!
        now = idle_now;
        let core = server.connections[s.slot()].value.as_ref().unwrap().core;
        assert!(server.sync_fast_path_conn_to_cold(core));
        let big_cold = [0x42u8; FAST_PATH_RETX_SLOT_BYTES + 64];
        assert_eq!(server.endpoint.write(core, &big_cold).unwrap(), big_cold.len());
        assert!(!server.endpoint.fast_path_candidate_quick(core));
        // `try_write_fast_path` on cold connection records `SlotNotFast`.
        assert!(server.try_write_fast_path(s, b"x", now).is_none());
        assert!(
            server
                .fast_path_stats()
                .tx_fallback_count(FastPathTxFallbackReason::SlotNotFast)
                >= 1
        );
        // Set `egress_valid = true` as a canary: calling `maybe_graduate_fast_path`
        // while ineligible MUST NOT clear `egress_valid`
        // (proving it exited BEFORE `Host::fast_path_egress_table` / `fast_path_prepare_egress`).
        server.fast_path.as_deref_mut().unwrap().egress_valid = true;
        server.maybe_graduate_fast_path(core);
        assert!(
            server.fast_path.as_ref().unwrap().egress_valid,
            "maybe_graduate_fast_path must skip Host egress prep when ineligible"
        );

        // Push `big_cold` and let client ACK -> server re-graduates onto `FAST_PATH_OK`!
        server.push(s, now).unwrap();
        let mut buf = [0u8; 2048];
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), big_cold.len());
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server must re-graduate immediately once ACKs drain"
        );

        // 4. RX `SeqOutOfOrder` fallback counter: send 2 client frames, drop frame 0
        //    so frame 1 arrives out-of-order!
        client.try_write(c, b"aaaa", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        client.try_write(c, b"bbbb", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let seg0 = to_server.borrow_mut().pop_front().unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server
                .fast_path_stats()
                .rx_fallback_count(FastPathRxFallbackReason::SeqOutOfOrder),
            1
        );
        // Deliver dropped seg0 so stream finishes cleanly and verify all 8 bytes arrive.
        to_server.borrow_mut().push_back(seg0);
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"aaaabbbb");
    }

    /// §6.7 1,024-in-flight open-loop pipelined regression test:
    /// - Drives 1,024 pipelined 64 B requests/replies concurrently in flight on
    ///   one graduated connection (coalesced multi-request TCP segments +
    ///   multi-segment RX bursts + greedy 4 KiB fast reads + 1,024 concurrent
    ///   fast TX replies + cumulative ACKs), verifying 100% fast-path admission
    ///   during the entire 1,024-flight window, >99% total fast-path rate,
    ///   exact byte integrity, and 0 leaked ring/RX slots.
    /// - Then exercises mid-pipeline loss + DupACK/OOO fallback with 32 replies
    ///   in flight and unread fast-RX queued, verifying exact per-reason
    ///   fallback counters, lossless RACK/SACK recovery, and clean re-graduation.
    #[test]
    fn pipelined_1024_in_flight_open_loop_coalesced_rx_fast_tx_and_mid_flight_loss_recovery() {
        const REQ_BYTES: usize = 64;
        const PIPE_DEPTH: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize; // 1024

        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_pipe_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 200_000;
            cfg.tcp.connection.rto_min_us = 500_000;
            cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
            cfg.tcp.connection.receive_capacity = 512 * 1024;
            cfg.tcp.connection.receive_capacity_max = 512 * 1024;
            cfg.tcp.connection.send_capacity = 512 * 1024;
            cfg.tcp.connection.send_capacity_max = 512 * 1024;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_pipe_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [3; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_pipe_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [4; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7000, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7000)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(accepted) = server.accept(listener) {
                break accepted;
            }
        };
        for _ in 0..4 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        server.set_fast_path_tx_flush_threshold(8);

        // Phase A0: Warm both endpoints' `cwnd` past 160 KiB via ordinary TCP
        // transfer before graduating onto `FAST_PATH_OK` so even after
        // `graduate_adaptive_ack`'s 250 ms idle step, both sides comfortably
        // cover all `1,024 × 64 B = 65,536 B` simultaneously in flight.
        {
            let chunk = vec![0xA5u8; 64 * 1024];
            let mut sink = [0u8; 8192];
            let mut warm_spin = 0usize;
            while server.transport_info(s).unwrap().cwnd < 150 * 1024
                || client.transport_info(c).unwrap().cwnd < 150 * 1024
            {
                warm_spin += 1;
                assert!(
                    warm_spin < 2000,
                    "cwnd warmup stalled: s_cwnd={} c_cwnd={}",
                    server.transport_info(s).unwrap().cwnd,
                    client.transport_info(c).unwrap().cwnd
                );
                let _ = server.try_write(s, &chunk, WriteOptions::default());
                let _ = server.push(s, now);
                let _ = client.try_write(c, &chunk, WriteOptions::default());
                let _ = client.push(c, now);
                now += us_to_ticks(&server, 200);
                client.drive(now, BUDGET).unwrap();
                server.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut sink) {
                    if n == 0 {
                        break;
                    }
                }
                while let Ok(n) = server.try_read_len(s, &mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            }
            // Drain all warmup bytes and ACKs so both streams are clean idle.
            for _ in 0..400 {
                let si = server.transport_info(s).unwrap();
                let ci = client.transport_info(c).unwrap();
                if si.unacked == 0
                    && si.send_used == 0
                    && si.receive_used == 0
                    && ci.unacked == 0
                    && ci.send_used == 0
                    && ci.receive_used == 0
                    && to_server.borrow().is_empty()
                    && to_client.borrow().is_empty()
                {
                    break;
                }
                now += us_to_ticks(&server, 5_000);
                client.drive(now, BUDGET).unwrap();
                server.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut sink) {
                    if n == 0 {
                        break;
                    }
                }
                while let Ok(n) = server.try_read_len(s, &mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            }
        }

        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        client.set_nodelay(c, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server must start on RPC_FAST_OK"
        );

        let make_msg = |tag: u8, id: usize| -> [u8; REQ_BYTES] {
            let mut msg = [0u8; REQ_BYTES];
            msg[0] = tag;
            msg[1..5].copy_from_slice(&(id as u32).to_le_bytes());
            for (k, b) in msg[5..].iter_mut().enumerate() {
                *b = ((id.wrapping_mul(17) ^ k.wrapping_mul(31)) & 0xff) as u8;
            }
            msg
        };

        // Helper: drive a full pipelined open-loop wave of `count` concurrent 64 B
        // requests -> coalesced multi-segment RX bursts -> greedy 4 KiB reads ->
        // `count` concurrent `try_write_fast_path` replies -> client receive & ACK.
        let mut total_fast_rx_pkts = 0usize;
        let mut total_slow_rx_pkts = 0usize;
        let mut total_fast_tx_replies = 0usize;
        let mut total_slow_tx_replies = 0usize;
        let mut max_concurrent_retx_live = 0u16;

        let run_pipelined_wave = |client: &mut Network<MockBurstIo>,
                                  server: &mut Network<MockBurstIo>,
                                  now: &mut u64,
                                  base_id: usize,
                                  count: usize,
                                  total_fast_rx_pkts: &mut usize,
                                  total_slow_rx_pkts: &mut usize,
                                  total_fast_tx_replies: &mut usize,
                                  total_slow_tx_replies: &mut usize,
                                  max_concurrent_retx_live: &mut u16| {
            // 1. Client writes all `count` × 64 B requests open-loop (coalesced
            //    into ~1448 B TCP segments on the wire).
            let mut req_blob = Vec::with_capacity(count * REQ_BYTES);
            for k in 0..count {
                req_blob.extend_from_slice(&make_msg(b'Q', base_id + k));
            }
            let mut written = 0usize;
            while written < req_blob.len() {
                let n = client
                    .try_write(c, &req_blob[written..], WriteOptions::default())
                    .unwrap()
                    .accepted;
                assert!(n > 0);
                written += n;
                *now += us_to_ticks(server, 50);
                let _ = client.push(c, *now);
                client.drive(*now, BUDGET).unwrap();
            }
            while client.work_pending() {
                *now += us_to_ticks(server, 50);
                client.drive(*now, BUDGET).unwrap();
            }

            // 2. Server drains RX bursts (up to 32 packets/burst), reads via
            //    greedy 4 KiB `try_read_fast_rx`, and fires ALL `count` replies
            //    concurrently via `try_write_fast_path`!
            let mut server_rx_accum = Vec::with_capacity(req_blob.len());
            let mut replies_sent = 0usize;
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let mut read_buf = [0u8; 4096];
            let mut spin = 0usize;
            while replies_sent < count {
                spin += 1;
                assert!(spin < 2000, "pipelined wave stalled at replies_sent={replies_sent}/{count}");
                *now += us_to_ticks(server, 50);
                if to_server.borrow().is_empty() && server_rx_accum.len() < req_blob.len() {
                    client.drive(*now, BUDGET).unwrap();
                }
                let sum = server.drive_fast_path(*now, RX_BURST_MAX, &mut ready).unwrap();
                assert!(
                    sum.fast_ready <= 1,
                    "single connection must never emit duplicate out_ready events"
                );
                if sum.rx_packets != 0 {
                    *total_fast_rx_pkts += sum.rx_packets - sum.slow_packets;
                    *total_slow_rx_pkts += sum.slow_packets;
                }
                // Greedy drain all fast-RX bytes (verifying full-fill contract).
                loop {
                    match server.try_read_fast_rx(s, &mut read_buf) {
                        Some(n) => {
                            server_rx_accum.extend_from_slice(&read_buf[..n]);
                            if n < read_buf.len() {
                                assert_eq!(
                                    server.try_read_fast_rx(s, &mut read_buf),
                                    None,
                                    "short try_read_fast_rx must mean 0 unread fast-RX bytes remain"
                                );
                                break;
                            }
                        }
                        None => break,
                    }
                }
                // Also drain cold RX if any packet fell back.
                if sum.slow_packets != 0 {
                    while let Ok(n) = server.try_read_len(s, &mut read_buf) {
                        if n == 0 {
                            break;
                        }
                        server_rx_accum.extend_from_slice(&read_buf[..n]);
                    }
                }
                // Fire a 64 B reply for every complete request received so far!
                let complete_reqs = server_rx_accum.len() / REQ_BYTES;
                while replies_sent < complete_reqs {
                    let rep = make_msg(b'A', base_id + replies_sent);
                    if let Some(res) = server.try_write_fast_path(s, &rep, *now) {
                        assert_eq!(res.unwrap(), REQ_BYTES);
                        *total_fast_tx_replies += 1;
                    } else {
                        let (w, push) = server.write_turn(s, &rep, true, || *now).unwrap();
                        assert_eq!(w, REQ_BYTES);
                        if let Some((_, pr)) = push {
                            let _ = pr.unwrap();
                        }
                        *total_slow_tx_replies += 1;
                    }
                    replies_sent += 1;
                    let live = server.fast_path.as_ref().unwrap().retx_ring.live_count();
                    *max_concurrent_retx_live = (*max_concurrent_retx_live).max(live);
                }
                server.finish_fast_path_rx_burst().unwrap();
                let live = server.fast_path.as_ref().unwrap().retx_ring.live_count();
                *max_concurrent_retx_live = (*max_concurrent_retx_live).max(live);
                if sum.slow_work_pending {
                    server.drive(*now, BUDGET).unwrap();
                }
            }
            assert_eq!(server_rx_accum, req_blob, "server received corrupted request stream");

            // 3. Client drains all `count` × 64 B replies and returns cumulative ACKs;
            //    server retires all in-flight TX slots on the fast path!
            let mut client_rx_accum = Vec::with_capacity(count * REQ_BYTES);
            let mut ack_spin = 0usize;
            while client_rx_accum.len() < count * REQ_BYTES
                || server.fast_path.as_ref().unwrap().retx_ring.live_count() != 0
                || server.transport_info(s).unwrap().unacked != 0
            {
                ack_spin += 1;
                assert!(
                    ack_spin < 2000,
                    "ACK drain stalled: client_rx={}/{}, retx_live={}, unacked={}",
                    client_rx_accum.len(),
                    count * REQ_BYTES,
                    server.fast_path.as_ref().unwrap().retx_ring.live_count(),
                    server.transport_info(s).unwrap().unacked
                );
                *now += us_to_ticks(server, 500);
                client.drive(*now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut read_buf) {
                    if n == 0 {
                        break;
                    }
                    client_rx_accum.extend_from_slice(&read_buf[..n]);
                }
                let sum = server.drive_fast_path(*now, RX_BURST_MAX, &mut ready).unwrap();
                if sum.rx_packets != 0 {
                    *total_fast_rx_pkts += sum.rx_packets - sum.slow_packets;
                    *total_slow_rx_pkts += sum.slow_packets;
                }
                server.finish_fast_path_rx_burst().unwrap();
                let live = server.fast_path.as_ref().unwrap().retx_ring.live_count();
                *max_concurrent_retx_live = (*max_concurrent_retx_live).max(live);
                if sum.slow_work_pending {
                    server.drive(*now, BUDGET).unwrap();
                }
            }
            let mut expected_rep_blob = Vec::with_capacity(count * REQ_BYTES);
            for k in 0..count {
                expected_rep_blob.extend_from_slice(&make_msg(b'A', base_id + k));
            }
            assert_eq!(
                client_rx_accum, expected_rep_blob,
                "client received corrupted reply stream"
            );
        };

        // Phase A1: Run a 256-in-flight pipelined wave on `FAST_PATH_OK`.
        let mut next_id = 0usize;
        run_pipelined_wave(
            &mut client,
            &mut server,
            &mut now,
            next_id,
            256,
            &mut total_fast_rx_pkts,
            &mut total_slow_rx_pkts,
            &mut total_fast_tx_replies,
            &mut total_slow_tx_replies,
            &mut max_concurrent_retx_live,
        );
        next_id += 256;
        let expected_total_tx = next_id + PIPE_DEPTH;

        // Phase A2: Full 1,024-in-flight open-loop wave! Snapshot counters first
        // to assert **100% fast-path execution** across all 1,024 pipelined RPCs
        // with all 1,024 replies concurrently live in `FastPathRetxRing`!
        let slow_rx_before_1024 = total_slow_rx_pkts;
        let slow_tx_before_1024 = total_slow_tx_replies;
        run_pipelined_wave(
            &mut client,
            &mut server,
            &mut now,
            next_id,
            PIPE_DEPTH,
            &mut total_fast_rx_pkts,
            &mut total_slow_rx_pkts,
            &mut total_fast_tx_replies,
            &mut total_slow_tx_replies,
            &mut max_concurrent_retx_live,
        );
        next_id += PIPE_DEPTH;

        assert_eq!(
            total_slow_rx_pkts, slow_rx_before_1024,
            "1,024-in-flight wave must have 0 slow RX fallbacks (stats={:?})",
            server.fast_path_stats()
        );
        assert_eq!(
            total_slow_tx_replies, slow_tx_before_1024,
            "1,024-in-flight wave must have 0 slow TX fallbacks (stats={:?})",
            server.fast_path_stats()
        );
        // Write #0 emits idle-direct; writes #1..#1023 coalesce up to full MSS
        // (`min(hot.mss, FAST_PATH_RETX_SLOT_BYTES)` = 1,448 B -> 22 × 64 B = 1,408 B/pkt).
        let mss = usize::from(server.endpoint.fast_path_slot_hot(core_slot).unwrap().mss)
            .min(FAST_PATH_RETX_SLOT_BYTES);
        let per_pkt = mss / REQ_BYTES;
        let min_coalesced_flights = 1 + (FAST_PATH_MAX_PIPE_FLIGHT as usize - 1).div_ceil(per_pkt);
        assert!(
            (max_concurrent_retx_live as usize) >= min_coalesced_flights
                && (max_concurrent_retx_live as usize) <= min_coalesced_flights + 4,
            "expected 1,024 × 64 B replies to coalesce to ~{min_coalesced_flights} concurrent full-MSS RpcRetxRing slots (got {max_concurrent_retx_live})"
        );
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server must remain on RPC_FAST_OK throughout 1,024-in-flight wave"
        );
        // Overall fast-path rate across all pipelined RPCs must be > 99%!
        let total_tx = total_fast_tx_replies + total_slow_tx_replies;
        assert_eq!(total_tx, expected_total_tx);
        assert!(
            total_fast_tx_replies * 100 >= total_tx * 99,
            "expected >99% fast TX rate, got {total_fast_tx_replies}/{total_tx}"
        );
        let total_rx = total_fast_rx_pkts + total_slow_rx_pkts;
        assert!(
            total_fast_rx_pkts * 100 >= total_rx * 99,
            "expected >99% fast RX rate, got {total_fast_rx_pkts}/{total_rx}"
        );
        assert_eq!(server.fast_path_stats().retx_ring_evictions, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);

        // Phase B: Mid-pipeline loss + OOO fallback while 32 fast replies are
        // simultaneously in flight AND unread fast-RX frames are queued!
        const LOSS_WAVE: usize = 32;
        let mut req_32 = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
        for k in 0..LOSS_WAVE {
            req_32.extend_from_slice(&make_msg(b'Q', next_id + k));
        }
        client.try_write(c, &req_32, WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        client.drive(now, BUDGET).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        assert_eq!(sum.fast_ready, 1);
        assert_eq!(sum.slow_packets, 0);

        // Read ONLY the first 24 requests (leaving 8 × 64 B = 512 B UNREAD in
        // `pending_fast_rx`), then fire 32 replies concurrently in flight via
        // `try_write_fast_path` (exercising write-before-read + 32 live flights)!
        let mut partial_buf = vec![0u8; 24 * REQ_BYTES];
        assert_eq!(server.try_read_fast_rx(s, &mut partial_buf), Some(24 * REQ_BYTES));
        assert_eq!(partial_buf, req_32[..24 * REQ_BYTES]);
        for k in 0..LOSS_WAVE {
            let rep = make_msg(b'A', next_id + k);
            assert_eq!(
                server.try_write_fast_path(s, &rep, now).unwrap().unwrap(),
                REQ_BYTES
            );
        }
        server.finish_fast_path_rx_burst().unwrap();
        // Write #0 emits idle-direct; remaining 31 × 64 B coalesce into full-MSS packets!
        let coalesced_pkts = 1 + (LOSS_WAVE - 1).div_ceil(per_pkt);
        assert_eq!(
            server.fast_path.as_ref().unwrap().retx_ring.live_count(),
            coalesced_pkts as u16
        );
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 1);

        // Drop middle coalesced full-MSS reply packet (#1) so the client generates SACK/DupACKs!
        assert_eq!(to_client.borrow().len(), coalesced_pkts);
        let dropped = to_client.borrow_mut().remove(1).unwrap();
        assert!(!dropped.is_empty());

        // Deliver remaining 31 replies to client -> client sends ACK(0..3) + SACK/DupACKs!
        let mut client_loss_rx = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
        let mut read_buf = [0u8; 4096];
        let mut server_rem_rx = Vec::new();
        let mut loss_spin = 0usize;
        while client_loss_rx.len() < LOSS_WAVE * REQ_BYTES
            || server_rem_rx.len() < 8 * REQ_BYTES
            || !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        {
            loss_spin += 1;
            assert!(
                loss_spin < 400,
                "mid-pipeline recovery stalled: client_rx={}/{}, server_rem={}/{}, fast_ok={}, quick_cand={}, unacked={}, send_used={}, rcv_used={}",
                client_loss_rx.len(),
                LOSS_WAVE * REQ_BYTES,
                server_rem_rx.len(),
                8 * REQ_BYTES,
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                server.endpoint.fast_path_candidate_quick(
                    server.connections[s.slot()].value.as_ref().unwrap().core
                ),
                server.transport_info(s).unwrap().unacked,
                server.transport_info(s).unwrap().send_used,
                server.transport_info(s).unwrap().receive_used
            );
            now += us_to_ticks(&server, 5_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut read_buf) {
                if n == 0 {
                    break;
                }
                client_loss_rx.extend_from_slice(&read_buf[..n]);
            }
            let sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            if sum.slow_work_pending {
                server.drive(now, BUDGET).unwrap();
            }
            while let Ok(n) = server.try_read_len(s, &mut read_buf) {
                if n == 0 {
                    break;
                }
                server_rem_rx.extend_from_slice(&read_buf[..n]);
            }
        }

        // Verify 100% byte integrity on BOTH sides, non-zero structured RX fallback
        // counter (SACK header options / DuplicateAck), clean re-graduation onto
        // `FAST_PATH_OK`, and 0 leaked ring/RX slots!
        assert_eq!(server_rem_rx, req_32[24 * REQ_BYTES..]);
        let mut expected_loss_rep = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
        for k in 0..LOSS_WAVE {
            expected_loss_rep.extend_from_slice(&make_msg(b'A', next_id + k));
        }
        assert_eq!(client_loss_rx, expected_loss_rep);

        let final_stats = server.fast_path_stats();
        assert!(
            final_stats.total_rx_core_fallbacks() > 0,
            "expected structured RX core fallback counter on SACK/DupACK, got {final_stats:?}"
        );
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        assert!(server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot as usize].is_empty());
        assert!(to_server.borrow().is_empty());
        assert!(to_client.borrow().is_empty());
    }

    #[test]
    fn p0_atomic_handoff_failure_and_retry_1_flight_end_to_end() {
        let to_server = Queue::default();
        let to_client = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut server_cfg = make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        server_cfg.tcp.connection.adaptive_ack = false;
        server_cfg.tcp.connection.rto_min_us = 900_000;
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [41; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            server_cfg,
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [42; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7040, 8).unwrap();
        let c1 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7040))).unwrap();
        let c2 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7040))).unwrap();
        let mut now = 0u64;
        let mut accepted = Vec::new();
        while accepted.len() < 2 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                accepted.push(s);
            }
            assert!(now < 1_000_000);
        }
        let (s1, s2) = (accepted[0], accepted[1]);
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        // Graduate both `s1` and `s2` via first small request read (zero prior
        // slow-path TX on `server`, so `TxPool` has no pre-warmed send chunks).
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        for (c_id, s_id) in [(c1, s1), (c2, s2)] {
            client.try_write(c_id, b"w", WriteOptions::default()).unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c_id, now).unwrap();
            let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            let mut b = [0u8; 8];
            assert_eq!(server.try_read_len(s_id, &mut b).unwrap(), 1);
            // Send 1 fast warmup reply + ACK so `srtt` and `FAST_PATH_OK` are active
            // while `TxPool` remains completely empty (zero cold TX chunks!).
            let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(
                server.try_write_fast_path(s_id, b"ok", now).unwrap().unwrap(),
                2
            );
            server.flush_fast_path_tx().unwrap();
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c_id, &mut b).unwrap(), 2);
            now += us_to_ticks(&server, 250_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            server
                .drive(now, WorkBudget::new(0, 16, 16, 16))
                .unwrap();
            to_client.borrow_mut().clear();
        }

        let core1 = server.connections[s1.slot()].value.as_ref().unwrap().core;
        let core_slot1 = core1.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot1)
                .is_some_and(|h| h.fast_ok())
        );
        server.fast_path.as_deref_mut().unwrap().min_pto_us = 20_000;
        server.fast_path.as_deref_mut().unwrap().pto_deferred_until = 0;

        // 1. Send 1 real 64 B fast reply at exact departure instant `t_tx`, then drop wire frame.
        let mut reply0 = [0u8; 64];
        for (i, b) in reply0.iter_mut().enumerate() {
            *b = 0xa0u8.wrapping_add(i as u8);
        }
        let t_tx = now + us_to_ticks(&server, 5_000);
        let _ = server.drive_fast_path(t_tx, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s1, &reply0, t_tx).unwrap().unwrap(),
            reply0.len()
        );
        server.flush_fast_path_tx().unwrap();
        assert_eq!(to_client.borrow().len(), 1);
        to_client.borrow_mut().clear();

        let orig_slot = server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].head;
        assert_ne!(orig_slot, FAST_PATH_NONE_U16);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(
            server
                .fast_path
                .as_ref()
                .unwrap()
                .retx_ring
                .as_ref()
                .unwrap()
                .flight_slice(orig_slot)
                .tx_instant,
            t_tx
        );

        // 2. Saturate real `SharedBufferMemory` so cold handoff SendBuffer/TxPool growth fails.
        let base_bytes = server.endpoint.buffer_bytes();
        let tight = ntcp::BufferMemory {
            low: base_bytes + 512,
            pressure: base_bytes + 1_024,
            high: base_bytes + 2_048,
        };
        let shared = ntcp::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        server.endpoint.share_buffer_memory(&shared, 0).unwrap();

        // 3. Trigger PTO handoff at exact RFC 8985 §7.2 deadline -> MUST fail non-destructively.
        let pto1 = server.endpoint.fast_path_flight_pto_deadline(core_slot1).unwrap();
        now = pto1.max(t_tx + us_to_ticks(&server, 25_000));
        let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(sum.timeouts_promoted, 0);
        assert!(sum.slow_work_pending);
        assert!(server.is_fast_path_handoff_pending(core_slot1));
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot1)
                .is_some_and(|h| h.fast_ok())
        );
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].head, orig_slot);
        {
            let slice = server
                .fast_path
                .as_ref()
                .unwrap()
                .retx_ring
                .as_ref()
                .unwrap()
                .flight_slice(orig_slot);
            assert_eq!(slice.payload, &reply0);
            assert_eq!(slice.tx_instant, t_tx);
        }

        // 4. Synchronous write & control calls MUST refuse (never append ahead of un-injected fast flight).
        assert!(matches!(
            server.try_write(s1, b"after", WriteOptions::default()),
            Err(Error::WouldBlock(BlockReason::SendBuffer))
        ));
        assert!(matches!(
            server.write_turn(s1, b"after", true, || now),
            Err(Error::WouldBlock(BlockReason::SendBuffer))
        ));
        assert!(matches!(
            server.try_write_vectored(s1, &[std::io::IoSlice::new(b"after")]),
            Err(Error::WouldBlock(BlockReason::SendBuffer))
        ));
        assert!(matches!(server.shutdown_write(s1), Err(Error::NoMemory)));
        assert!(matches!(server.set_nodelay(s1, true), Err(Error::NoMemory)));

        // 5. Full-ring eviction at max capacity against `orig_slot`: MUST refuse
        //    overwrite and keep `s1` 100% intact!
        let mut dummy_fifo = ConnTxFifo::default();
        {
            let fast_path = server.fast_path.as_deref_mut().unwrap();
            let ring = fast_path.retx_ring.get_or_init().unwrap();
            while ring.active_cap() < FAST_PATH_RETX_SLOTS {
                assert!(ring.expand_active_window(&mut fast_path.conn_tx_fifo));
            }
            let mut steps = 0usize;
            while ring.next_slot_occupied().is_none() && steps < FAST_PATH_RETX_SLOTS {
                let _ = ring.alloc_slot_for_conn(
                    &mut dummy_fifo,
                    9999,
                    now + 1,
                    steps as u32,
                    steps as u32 + 1,
                    b"x",
                );
                steps += 1;
            }
            assert_eq!(ring.next_slot_occupied(), Some(core_slot1));
        }
        assert!(server.try_write_fast_path(s2, b"wrap-probe", now).is_none());
        if let Some(ring) = server.fast_path.as_deref_mut().unwrap().retx_ring.as_mut() {
            ring.commit_detach_conn_fifo(&mut dummy_fifo);
        }
        assert_eq!(server.fast_path_stats().tx_retx_ring_full, 1);
        assert_eq!(
            server
                .fast_path_stats()
                .tx_fallback_count(FastPathTxFallbackReason::RetxRingFull),
            1
        );
        assert_eq!(server.fast_path_stats().retx_ring_evictions, 0);
        {
            let slice = server
                .fast_path
                .as_ref()
                .unwrap()
                .retx_ring
                .as_ref()
                .unwrap()
                .flight_slice(orig_slot);
            assert_eq!(slice.payload, &reply0);
            assert_eq!(slice.tx_instant, t_tx);
        }

        // 6. Slow `drive()` while still saturated MUST keep flight intact; cold
        //    Endpoint still has 0 unacked while Network::transport_info accurately
        //    reflects the live fast-path flight (`#270` #4).
        now += us_to_ticks(&server, 5_000);
        server.drive(now, BUDGET).unwrap();
        assert!(server.is_fast_path_handoff_pending(core_slot1));
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(server.endpoint.transport_info(core1).unwrap().unacked, 0);
        assert_eq!(server.transport_info(s1).unwrap().unacked, 1);
        assert_eq!(server.transport_info(s1).unwrap().send_used, reply0.len());

        // 7. Release memory pressure -> retry via `drive()` completes handoff atomically!
        server.endpoint.leave_buffer_memory();
        now += us_to_ticks(&server, 5_000);
        server.drive(now, BUDGET).unwrap();
        assert!(!server.is_fast_path_handoff_pending(core_slot1));
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].is_empty());
        assert_eq!(server.fast_path_stats().pto_promotions, 1);
        let info = server.transport_info(s1).unwrap();
        assert_eq!(info.unacked, 1);
        assert!(info.send_used >= reply0.len());

        // 8. Verify loss timers were anchored to exact original `t_tx`, NOT retry time `now`:
        //    because `now == pto1 + 10ms` already exceeded the original TLP deadline
        //    anchored at `t_tx`, `server.drive(now, BUDGET)` in step 7 IMMEDIATELY
        //    emitted the TLP probe (whereas anchoring to retry time `now` would have
        //    delayed TLP by another full PTO!), and armed RFC 8985 §7.3 RTO at `now + rto`.
        let rto_ticks = us_to_ticks(&server, info.rto_us);
        assert_eq!(
            to_client.borrow().len(),
            1,
            "TLP probe anchored to original t_tx must fire immediately upon retry past pto1"
        );
        // Drop the TLP probe and confirm RFC 8985 §7.3 RTO fires at `now + rto_ticks`!
        to_client.borrow_mut().clear();
        let expected_post_tlp_rto = now + rto_ticks;
        let rto_deadline = server.next_deadline().expect("RTO deadline must follow TLP");
        assert_eq!(
            rto_deadline, expected_post_tlp_rto,
            "post-TLP RTO deadline must match retry_now + rto_ticks"
        );
        server.drive(expected_post_tlp_rto - 1, BUDGET).unwrap();
        assert!(to_client.borrow().is_empty());
        server.drive(expected_post_tlp_rto, BUDGET).unwrap();
        assert_eq!(to_client.borrow().len(), 1);
        let mut t = expected_post_tlp_rto;

        // Deliver retransmitted reply to client and cumulative ACK back to server.
        let mut rx_buf = [0u8; 128];
        let mut got = Vec::new();
        for _ in 0..16 {
            t += us_to_ticks(&server, 1_000);
            client.drive(t, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c1, &mut rx_buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&rx_buf[..n]);
            }
            let s_sum = server.drive_fast_path(t, 8, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            if s_sum.slow_work_pending {
                server.drive(t, BUDGET).unwrap();
            }
            if got.len() == reply0.len() && server.transport_info(s1).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got, reply0);
        assert_eq!(server.transport_info(s1).unwrap().unacked, 0);
        assert!(server.transport_info(s1).unwrap().total_retrans >= 1);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(!server.is_fast_path_handoff_pending(core_slot1));
    }

    #[test]
    fn p0_atomic_handoff_failure_and_retry_1024_flights_end_to_end() {
        const PIPE_DEPTH: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
        const REQ_BYTES: usize = 64;

        let to_server = Queue::default();
        let to_client = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.sack = true;
            cfg.tcp.connection.timestamps = true;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 200_000;
            cfg.tcp.connection.rto_min_us = 500_000;
            cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
            cfg.tcp.connection.send_capacity = 512 * 1024;
            cfg.tcp.connection.send_capacity_max = 512 * 1024;
            cfg.tcp.connection.receive_capacity = 512 * 1024;
            cfg.tcp.connection.receive_capacity_max = 512 * 1024;
            cfg.tcp.max_buffer_bytes = 8 * 1024 * 1024;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [51; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [52; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7050, 8).unwrap();
        let c = client.connect(SocketAddr::from(([10, 99, 0, 2], 7050))).unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(accepted) = server.accept(listener) {
                break accepted;
            }
            assert!(now < 1_000_000);
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();

        // Warm server cwnd >= 150 KiB so all 1,024 × 64 B = 64 KiB replies fit concurrently.
        {
            let warm_chunk = vec![0x33u8; 64 * 1024];
            let mut drain_buf = [0u8; 16 * 1024];
            let mut spins = 0usize;
            while server.transport_info(s).unwrap().cwnd < 150 * 1024 {
                spins += 1;
                assert!(spins < 2000, "cwnd warmup stalled");
                let _ = server.try_write(s, &warm_chunk, WriteOptions::default());
                let _ = server.push(s, now);
                now += us_to_ticks(&server, 200);
                server.drive(now, BUDGET).unwrap();
                client.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut drain_buf) {
                    if n == 0 {
                        break;
                    }
                }
            }
            while server.transport_info(s).unwrap().unacked != 0
                || server.transport_info(s).unwrap().send_used != 0
                || !to_client.borrow().is_empty()
                || !to_server.borrow().is_empty()
            {
                now += us_to_ticks(&server, 500);
                server.drive(now, BUDGET).unwrap();
                client.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut drain_buf) {
                    if n == 0 {
                        break;
                    }
                }
            }
        }

        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let make_reply = |k: usize| -> [u8; REQ_BYTES] {
            let mut msg = [0u8; REQ_BYTES];
            msg[0] = b'P';
            msg[1..9].copy_from_slice(&(k as u64).to_le_bytes());
            for (j, byte) in msg[9..].iter_mut().enumerate() {
                *byte = ((k.wrapping_mul(37).wrapping_add(j)) & 0xff) as u8;
            }
            msg
        };

        // 1. Fire 1,024 concurrent 64 B fast replies with distinct payloads & staggered `tx_instant`s.
        let base_tx = now + us_to_ticks(&server, 1_000);
        let step_10us = us_to_ticks(&server, 10);
        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(base_tx, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        let mut expected_bytes = Vec::with_capacity(PIPE_DEPTH * REQ_BYTES);
        for k in 0..PIPE_DEPTH {
            let msg = make_reply(k);
            expected_bytes.extend_from_slice(&msg);
            let t_k = base_tx + (k as u64) * step_10us;
            assert_eq!(
                server.try_write_fast_path(s, &msg, t_k).unwrap().unwrap(),
                REQ_BYTES,
                "fast reply #{k} must succeed"
            );
            // Flush each reply so this test exercises 1,024 distinct flights
            // with staggered `tx_instant`s (rather than coalescing into ~48 MSS flights).
            server.flush_fast_path_tx().unwrap();
        }
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);
        assert_eq!(to_client.borrow().len(), PIPE_DEPTH);

        // Drop Flight 0 on the wire so client receives Flights 1..1023 OOO and generates SACK/DupACKs!
        let _dropped0 = to_client.borrow_mut().pop_front().unwrap();

        // Deliver some OOO frames to client so client queues real SACK/DupACKs back to server.
        let mut t = base_tx + (PIPE_DEPTH as u64) * step_10us + us_to_ticks(&server, 1_000);
        client.drive(t, BUDGET).unwrap();
        assert!(
            !to_server.borrow().is_empty(),
            "client must emit SACK/DupACKs after Flight 0 loss"
        );

        // 2. Saturate real `SharedBufferMemory` so 1,024-flight cold handoff fails!
        let base_bytes = server.endpoint.buffer_bytes();
        let tight = ntcp::BufferMemory {
            low: base_bytes + 512,
            pressure: base_bytes + 1_024,
            high: base_bytes + 2_048,
        };
        let shared = ntcp::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        server.endpoint.share_buffer_memory(&shared, 0).unwrap();

        // 3. Trigger cold handoff via incoming SACK/DupACKs + slow `drive` + synchronous write/shutdown.
        let sum = server.drive_fast_path(t, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert!(sum.slow_work_pending);
        assert!(server.is_fast_path_handoff_pending(core_slot));
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Verify ZERO lost flights: all 1,024 slots, exact bytes, and exact original `tx_instant`s intact!
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);
        {
            let fast_path = server.fast_path.as_ref().unwrap();
            let ring = fast_path.retx_ring.as_ref().unwrap();
            let mut slots = Vec::new();
            ring.collect_conn_fifo(&fast_path.conn_tx_fifo[core_slot as usize], &mut slots);
            assert_eq!(slots.len(), PIPE_DEPTH);
            for (k, &slot) in slots.iter().enumerate() {
                let slice = ring.flight_slice(slot);
                assert_eq!(slice.payload, &make_reply(k));
                assert_eq!(slice.tx_instant, base_tx + (k as u64) * step_10us);
            }
        }
        // Synchronous writes & shutdown refused cleanly while handoff is blocked.
        assert!(matches!(
            server.try_write(s, b"blocked", WriteOptions::default()),
            Err(Error::WouldBlock(BlockReason::SendBuffer))
        ));
        assert!(matches!(server.shutdown_write(s), Err(Error::NoMemory)));

        // Even slow `drive()` while saturated preserves all 1,024 flights intact.
        t += us_to_ticks(&server, 2_000);
        server.drive(t, BUDGET).unwrap();
        assert!(server.is_fast_path_handoff_pending(core_slot));
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);

        // 4. Lift memory pressure -> retry completes all 1,024 flights atomically!
        server.endpoint.leave_buffer_memory();
        // Clear any leftover SACK packets so we can inspect the exact anchored RTO deadline first.
        to_server.borrow_mut().clear();
        t += us_to_ticks(&server, 2_000);
        server.drive(t, BUDGET).unwrap();
        assert!(!server.is_fast_path_handoff_pending(core_slot));
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(server.fast_path.as_ref().unwrap().conn_tx_fifo[core_slot as usize].is_empty());
        let info = server.transport_info(s).unwrap();
        assert_eq!(info.unacked, PIPE_DEPTH as u32);
        assert!(info.send_used >= PIPE_DEPTH * REQ_BYTES);

        // Verify cold RTO timer is anchored to Flight 0's exact original `base_tx`!
        let rto_ticks = us_to_ticks(&server, info.rto_us);
        let expected_rto_at = base_tx + rto_ticks;
        let deadline = server.next_deadline().expect("RTO deadline must be armed");
        assert_eq!(
            deadline, expected_rto_at,
            "1024-flight RTO deadline must be anchored to Flight 0's exact original tx_instant"
        );

        // 5. Fire RTO at `expected_rto_at` and drive client + server to full recovery!
        t = expected_rto_at;
        let mut client_rx = Vec::with_capacity(PIPE_DEPTH * REQ_BYTES);
        let mut rx_buf = [0u8; 16 * 1024];
        let mut spins = 0usize;
        while client_rx.len() < PIPE_DEPTH * REQ_BYTES
            || server.transport_info(s).unwrap().unacked != 0
            || !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        {
            spins += 1;
            assert!(
                spins < 600,
                "1024-flight post-retry recovery stalled: client_rx={}/{}, unacked={}, fast_ok={}",
                client_rx.len(),
                PIPE_DEPTH * REQ_BYTES,
                server.transport_info(s).unwrap().unacked,
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            server.drive(t, BUDGET).unwrap();
            client.drive(t, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut rx_buf) {
                if n == 0 {
                    break;
                }
                client_rx.extend_from_slice(&rx_buf[..n]);
            }
            let s_sum = server.drive_fast_path(t, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            if s_sum.slow_work_pending {
                server.drive(t, BUDGET).unwrap();
            }
            t += us_to_ticks(&server, 5_000);
        }

        // Verify 100% byte integrity across all 1,024 × 64 B replies, retransmission occurred,
        // 0 leaked ring slots, and clean re-graduation onto `FAST_PATH_OK`!
        assert_eq!(client_rx, expected_bytes);
        assert!(server.transport_info(s).unwrap().total_retrans >= 1);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(!server.is_fast_path_handoff_pending(core_slot));
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
    }

    #[test]
    fn retx_ring_dynamic_active_window_expansion_preserves_wrapped_fifos() {
        let mut ring = FastPathRetxRing::try_new().unwrap();
        assert_eq!(ring.active_cap(), FAST_PATH_RETX_INIT_SLOTS);

        let mut fifos = vec![ConnTxFifo::default(); 8];
        // Advance `tail_seq` near the initial 1,024-slot boundary so live flights
        // straddle the wrap boundary before each expansion (`1024 -> 2048 -> 4096 -> 8192`).
        let mut scratch = ConnTxFifo::default();
        for i in 0..(FAST_PATH_RETX_INIT_SLOTS - 5) {
            let s = ring.alloc_slot_for_conn(&mut scratch, 7, 10, i as u32, i as u32 + 1, b"s");
            ring.retire_conn_acked(&mut scratch, i as u32 + 1, 0);
            assert!(!ring.is_live(s));
        }

        let mut expected: Vec<Vec<(u32, u32, u64, [u8; 8])>> = vec![Vec::new(); 4];
        let mut seq_by_conn = [100u32; 4];
        let mut t = 1_000u64;

        // Fill across all 4 dynamic expansions (`512 -> 1024 -> 2048 -> 4096 -> 8192`) with 4
        // interleaved multi-flight FIFOs!
        for step in 0..5_000usize {
            if ring.next_slot_occupied().is_some() {
                let prev_cap = ring.active_cap();
                assert!(ring.expand_active_window(&mut fifos));
                assert_eq!(ring.active_cap(), prev_cap * 2);
                assert_eq!(ring.next_slot_occupied(), None);
            }
            let c = step & 3;
            let s0 = seq_by_conn[c];
            let s1 = s0.wrapping_add(8);
            seq_by_conn[c] = s1;
            let mut payload = [0u8; 8];
            payload[..4].copy_from_slice(&(step as u32).to_le_bytes());
            payload[4..8].copy_from_slice(&(c as u32).to_le_bytes());
            t += 5;
            let _ = ring.alloc_slot_for_conn(&mut fifos[c], c as u32, t, s0, s1, &payload);
            expected[c].push((s0, s1, t, payload));
        }
        assert_eq!(ring.active_cap(), FAST_PATH_RETX_SLOTS);
        assert_eq!(ring.live_count(), 5_000);

        // Verify every connection's FIFO order, payloads, seq ranges, and tx_instants
        // remained 100% intact across all 3 window doublings!
        let mut slots_buf = Vec::new();
        for c in 0..4 {
            ring.collect_conn_fifo(&fifos[c], &mut slots_buf);
            assert_eq!(slots_buf.len(), expected[c].len());
            for (slot, &(s0, s1, tx_at, payload)) in slots_buf.iter().zip(expected[c].iter()) {
                let fl = ring.flight_slice(*slot);
                assert_eq!(fl.seq_start, s0);
                assert_eq!(fl.seq_end, s1);
                assert_eq!(fl.tx_instant, tx_at);
                assert_eq!(fl.payload, &payload);
            }
            // Retire half cumulatively, then retire the rest.
            let half = expected[c].len() / 2;
            let mid_ack = expected[c][half - 1].1;
            ring.retire_conn_acked(
                &mut fifos[c],
                mid_ack,
                (expected[c].len() - half) as u16,
            );
            ring.collect_conn_fifo(&fifos[c], &mut slots_buf);
            assert_eq!(slots_buf.len(), expected[c].len() - half);
            assert_eq!(ring.flight_slice(slots_buf[0]).seq_start, expected[c][half].0);
            let final_ack = expected[c].last().unwrap().1;
            ring.retire_conn_acked(&mut fifos[c], final_ack, 0);
            assert!(fifos[c].is_empty());
        }
        assert_eq!(ring.live_count(), 0);
    }

    #[test]
    fn cross_connection_output_reservation_does_not_demote_fast_conn() {
        let to_server = Queue::default();
        let to_client = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [3; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()),
            [4; 32],
            0,
        )
        .unwrap();

        let mut now = 0u64;
        let listener = server.listen(9123, 8).unwrap();
        let c1 = client.connect(SocketAddr::from(([10, 99, 0, 2], 9123))).unwrap();
        let c2 = client.connect(SocketAddr::from(([10, 99, 0, 2], 9123))).unwrap();
        let mut accepted = Vec::new();
        for _ in 0..24 {
            now += us_to_ticks(&server, 500);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(a) = server.accept(listener) {
                accepted.push(a);
            }
            if accepted.len() == 2 {
                break;
            }
        }
        assert_eq!(accepted.len(), 2);
        let (s1, s2) = (accepted[0], accepted[1]);
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        client.set_nodelay(c1, true).unwrap();
        client.set_nodelay(c2, true).unwrap();
        server.set_nodelay(s1, true).unwrap();
        server.set_nodelay(s2, true).unwrap();

        // Graduate BOTH connections onto `FAST_PATH_OK`.
        graduate_adaptive_ack(&mut client, &mut server, c1, s1, &mut now);
        graduate_adaptive_ack(&mut client, &mut server, c2, s2, &mut now);
        let core2 = server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core2)
                .is_some_and(|h| h.fast_ok())
        );

        // Put `s1` on cold path and into a real active output reservation
        // (`has_output_reservations() == true` AND `tx_pending == 1`) by temporarily
        // returning `WouldBlock` on slow `transmit`.
        let core1 = server.connections[s1.slot()].value.as_ref().unwrap().core;
        assert!(server.sync_fast_path_conn_to_cold(core1));
        assert_eq!(server.endpoint.write(core1, b"blocked-slow-s1").unwrap(), 15);
        server_stats.tx_block_remaining.set(1);
        now += us_to_ticks(&server, 500);
        server.drive(now, WorkBudget::new(0, 1, 0, 1)).unwrap();
        assert!(
            server.endpoint.has_output_reservations(),
            "expected s1 to hold an active output reservation"
        );
        assert_eq!(server.tx_pending, 1);
        assert_eq!(server.tx_held, 0);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "s2 must still be RPC_FAST_OK before its request arrives"
        );

        let non_fast_before = server.fast_path_stats().rx_native_non_fast;

        // Send a packet to RESERVED `s1` (lands in `self.retained`) AND a fast RPC
        // request to innocent `s2` in the SAME burst!
        client
            .try_write(c1, b"for-reserved-s1", WriteOptions::default())
            .unwrap();
        client
            .try_write(c2, b"isolated-fast-req", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 100);
        client.push(c1, now).unwrap();
        client.push(c2, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(sum.fast_ready, 1, "s2 must take fast RX despite s1 reservation");
        assert_eq!(sum.slow_packets, 1, "only reserved s1 should fall to slow RX");
        assert_eq!(
            server.fast_path_stats().rx_native_non_fast,
            non_fast_before,
            "s1 output reservation must NOT cause rx_native_non_fast on s2"
        );
        assert!(
            !server.retained.is_empty(),
            "s1's frame should be retained while s1 holds its output reservation"
        );
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "s2 must stay RPC_FAST_OK"
        );

        let mut buf = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s2, &mut buf), Some(17));
        assert_eq!(&buf[..17], b"isolated-fast-req");
        assert_eq!(
            server
                .try_write_fast_path(s2, b"isolated-fast-rep", now)
                .unwrap()
                .unwrap(),
            17
        );
        server.finish_fast_path_rx_burst().unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "s2 must stay RPC_FAST_OK after fast reply while s1 is still reserved"
        );
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Egress-only slow `drive(receive=0)` flushes s1's reservation while `self.retained`
        // is STILL non-empty -> MUST NOT nuke s2's live fast TX flight or RPC_FAST_OK!
        now += us_to_ticks(&server, 100);
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        assert!(!server.endpoint.has_output_reservations());
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "egress-only drive(receive=0) with retained s1 frame MUST NOT demote s2"
        );
        assert_eq!(
            server.fast_path.as_ref().unwrap().retx_ring.live_count(),
            1,
            "egress-only drive(receive=0) MUST NOT evict s2's live retx_ring flight"
        );

        // Next `drive_fast_path` replays s1's retained frame cleanly without demoting s2!
        now += us_to_ticks(&server, 100);
        let sum2 = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert!(server.retained.is_empty(), "s1 retained frame must replay in drive_rpc_fast");
        assert_eq!(sum2.slow_packets, 1);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core2)
                .is_some_and(|h| h.fast_ok())
        );
        let n1 = server.try_read_len(s1, &mut buf).unwrap();
        assert_eq!(&buf[..n1], b"for-reserved-s1");

        // Verify `c2` receives `s2`'s exact fast reply and `c1` receives `s1`'s blocked reply!
        now += us_to_ticks(&server, 5_000);
        client.drive(now, BUDGET).unwrap();
        let n2 = client.try_read_len(c2, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"isolated-fast-rep");
        let n1c = client.try_read_len(c1, &mut buf).unwrap();
        assert_eq!(&buf[..n1c], b"blocked-slow-s1");
    }

    #[test]
    fn pipelined_in_flight_cold_to_fast_regraduation_without_draining_to_idle() {
        let (mut client, mut server, c, s, _stats, to_server, to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
                cfg.tcp.connection.send_capacity = 256 * 1024;
                cfg.tcp.connection.receive_capacity = 256 * 1024;
            });
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 500);
        server.push(s, now).unwrap();
        let core = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut expected_client_bytes = Vec::new();
        let mut client_rx = Vec::new();
        let mut rx_buf = [0u8; 4096];
        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let mut req_id = 0u32;

        // Helper: build a unique 64 B reply tagged by `id`.
        let make_msg = |tag: u8, id: u32| -> [u8; 64] {
            let mut m = [tag; 64];
            m[..4].copy_from_slice(&id.to_le_bytes());
            m
        };

        // 1. Send 8 fast pipelined replies, then DROP reply #0 on the wire so
        //    the client SACKs and forces server into cold TCP recovery!
        for _ in 0..8 {
            let req = make_msg(b'Q', req_id);
            let rep = make_msg(b'R', req_id);
            req_id += 1;
            client.try_write(c, &req, WriteOptions::default()).unwrap();
            now += us_to_ticks(&server, 100);
            client.push(c, now).unwrap();
            let sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut rx_buf), Some(64));
            assert_eq!(
                server.try_write_fast_path(s, &rep, now).unwrap().unwrap(),
                64
            );
            server.finish_fast_path_rx_burst().unwrap();
            expected_client_bytes.extend_from_slice(&rep);
        }
        // Drop the very first reply frame (leaving replies 1..8 on the wire -> SACK!).
        assert!(to_client.borrow_mut().pop_front().is_some());

        // Deliver replies 1..8 to client -> client sends SACKs back to server ->
        // server demotes to cold and enters loss recovery.
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        let sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert!(sum.slow_packets >= 1);
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "SACK must demote server to cold recovery"
        );
        // Server retransmits lost reply #0 and client completes replies 0..8,
        // WHILE server keeps sending new pipelined replies BEFORE old ones are
        // ACKed so `unacked` NEVER drops to 0!
        now += us_to_ticks(&server, 500);
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        // Queue 16 new pipelined replies on the cold server (holding frames in
        // `to_client` momentarily so they stay strictly unacked!).
        let mut held_new_replies: Vec<Vec<u8>> = Vec::new();
        // Deliver retransmission of reply #0 to client -> client completes 0..8.
        // Drop any standalone pure ACK from client so ONLY the piggybacked-ACK
        // request `req_ack` carries the recovery-completing ACK (realistic
        // pipelined RPC traffic where ACKs ride on requests!).
        client.drive(now, BUDGET).unwrap();
        while let Ok(n) = client.try_read_len(c, &mut rx_buf) {
            if n == 0 {
                break;
            }
            client_rx.extend_from_slice(&rx_buf[..n]);
        }
        assert_eq!(client_rx.len(), 8 * 64);
        to_server.borrow_mut().clear();

        let req_ack = make_msg(b'Q', req_id);
        client
            .try_write(c, &req_ack, WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 200);
        client.push(c, now).unwrap();

        // Server receives `req_ack` on cold path -> exits recovery, leaving `req_ack`
        // unread in cold `RxQueue` (blocking graduation until `try_read_len` runs!).
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "unread cold RxQueue keeps s cold until read"
        );

        // Send 16 clean original 64 B cold replies via `write_turn` while `req_ack`
        // sits in cold `RxQueue` and hold their frames on the wire so ALL 16 remain
        // strictly unacked in cold `SendBuffer`/`Rack` (`unacked == 16`, NEVER idle)!
        for _ in 0..16 {
            let rep = make_msg(b'R', req_id);
            req_id += 1;
            now += us_to_ticks(&server, 100);
            let (w, push) = server.write_turn(s, &rep, true, || now).unwrap();
            assert_eq!(w, 64);
            push.unwrap().1.unwrap();
            expected_client_bytes.extend_from_slice(&rep);
            while let Some(frame) = to_client.borrow_mut().pop_front() {
                held_new_replies.push(frame);
            }
        }
        assert_eq!(server.transport_info(s).unwrap().unacked, 16);
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Draining `req_ack` via `try_read_len` empties cold `RxQueue` while ALL 16
        // clean replies remain unacked in flight -> IMMEDIATELY re-graduates via
        // `fast_path_graduate_with_cold_flights`!
        let n = server.try_read_len(s, &mut rx_buf).unwrap();
        assert_eq!(n, 64);

        // MUST have re-graduated onto `FAST_PATH_OK` WITH all 16 live clean flights
        // moved straight into `FastPathRetxRing` (NEVER drained to idle)!
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "pipelined connection MUST re-graduate onto RPC_FAST_OK while 16 clean flights remain in flight!"
        );
        let extracted_flights = server.fast_path.as_ref().unwrap().retx_ring.live_count();
        assert_eq!(
            extracted_flights, 16,
            "all 16 extracted cold flights must now live in RpcRetxRing"
        );

        // Immediately reply to `req_ack` on the FAST path (`try_write_fast_path`) ->
        // +1 live flight in `FastPathRetxRing` with 0 `SlotNotFast`!
        let slot_not_fast_before = server
            .fast_path_stats()
            .tx_fallback_count(FastPathTxFallbackReason::SlotNotFast);
        let rep_fast = make_msg(b'R', req_id);
        assert_eq!(
            server
                .try_write_fast_path(s, &rep_fast, now)
                .unwrap()
                .unwrap(),
            64
        );
        server.finish_fast_path_rx_burst().unwrap();
        expected_client_bytes.extend_from_slice(&rep_fast);
        assert_eq!(
            server
                .fast_path_stats()
                .tx_fallback_count(FastPathTxFallbackReason::SlotNotFast),
            slot_not_fast_before
        );
        assert_eq!(
            server.fast_path.as_ref().unwrap().retx_ring.live_count(),
            extracted_flights + 1
        );

        // Release the 16 held frames (in order ahead of the 17th fast frame) and
        // verify client receives every single byte cleanly and retires all 17 ring slots!
        {
            let mut q = to_client.borrow_mut();
            let fast_tail: Vec<Vec<u8>> = q.drain(..).collect();
            for f in held_new_replies {
                q.push_back(f);
            }
            for f in fast_tail {
                q.push_back(f);
            }
        }
        now += us_to_ticks(&server, 1_000);
        for _ in 0..4 {
            let rep = client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut rx_buf) {
                if n == 0 {
                    break;
                }
                client_rx.extend_from_slice(&rx_buf[..n]);
            }
            if !rep.more_work {
                break;
            }
        }
        assert_eq!(client_rx, expected_client_bytes);

        // Client ACKs all 17 flights -> server retires all 17 fast ring slots cleanly!
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let ack_sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(ack_sum.slow_packets, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
    }

    #[test]
    fn pipelined_progressing_flow_past_40ms_does_not_spurious_pto_promote() {
        let (mut client, mut server, c, s, _stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
                cfg.tcp.connection.send_capacity = 256 * 1024;
                cfg.tcp.connection.receive_capacity = 256 * 1024;
            });
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 500);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        // Send 20 fast pipelined replies at `t = base`, holding frames 1..20 so they
        // remain in `FastPathRetxRing` while we gradually trickle-deliver & ACK frames
        // 0, 1, 2, ... every 8 ms across 56 ms (> 40 ms `min_pto_us`)!
        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let mut rx_buf = [0u8; 256];
        let base = now;
        let _ = server.drive_fast_path(base, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        let mut held: VecDeque<Vec<u8>> = VecDeque::new();
        for i in 0u8..20 {
            let rep = [0x30 + i; 64];
            assert_eq!(
                server.try_write_fast_path(s, &rep, base).unwrap().unwrap(),
                64
            );
            server.flush_fast_path_tx().unwrap();
            while let Some(f) = to_client.borrow_mut().pop_front() {
                held.push_back(f);
            }
        }
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 20);

        // Advance across 56 ms (> 40 ms `min_pto_us`!), delivering 1 reply every 8 ms
        // and piggybacking its ACK on a fresh client request so `last_ack_progress`
        // keeps advancing while the remaining replies from `t = base` age past 50 ms!
        let mut t = base;
        for step in 0..7u8 {
            t += us_to_ticks(&server, 8_000);
            to_client.borrow_mut().push_back(held.pop_front().unwrap());
            client.drive(t, BUDGET).unwrap();
            let _ = client.try_read_len(c, &mut rx_buf);
            // Send a tiny client request piggybacking the advancing ACK.
            client
                .try_write(c, &[0xA0 + step; 8], WriteOptions::default())
                .unwrap();
            client.push(c, t).unwrap();
            let sum = server.drive_fast_path(t, RX_BURST_MAX, &mut ready).unwrap();
            assert_eq!(
                sum.timeouts_promoted, 0,
                "active progressing pipelined flow MUST NOT spuriously PTO promote at +{}ms!",
                (step as u64 + 1) * 8
            );
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut rx_buf), Some(8));
            // Reply immediately (piggybacking the ACK so `delack_ring` stays empty)
            // and hold the new reply too so `retx_ring` remains loaded!
            assert_eq!(
                server
                    .try_write_fast_path(s, &[0xB0 + step; 64], t)
                    .unwrap()
                    .unwrap(),
                64
            );
            server.finish_fast_path_rx_burst().unwrap();
            while let Some(f) = to_client.borrow_mut().pop_front() {
                held.push_back(f);
            }
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            // `next_deadline()` must stay strictly in the future (zero epoll spin!).
            let next_dl = server.next_deadline().expect("live flights have a deadline");
            assert!(
                next_dl > t,
                "next_deadline ({next_dl}) must stay strictly > now ({t}) while progressing"
            );
        }
        assert_eq!(server.fast_path_stats().pto_promotions, 0);
        assert!(t - base >= us_to_ticks(&server, 56_000));

        // Now STOP ACKs completely and advance to exact `fast_path_flight_pto_deadline`:
        // MUST promote cleanly at the true RFC 8985 §7.2 deadline!
        let exact_due = server
            .endpoint
            .fast_path_flight_pto_deadline(core_slot)
            .expect("live flights must have an exact PTO deadline");
        assert!(exact_due > t);
        let prom_sum = server
            .drive_fast_path(exact_due, RX_BURST_MAX, &mut ready)
            .unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(prom_sum.timeouts_promoted, 1);
        assert_eq!(server.fast_path_stats().pto_promotions, 1);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
    }

    #[test]
    fn pipelined_in_place_drs_and_adaptive_ack_keep_fast_ok_zero_fallbacks() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.adaptive_ack = true;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [3; 32],
            0,
        )
        .unwrap();
        // Fixed 2,048 B DPDK-like RX mbuf truesize -> wired to `Endpoint::fast_path_set_rx_frame_truesize`.
        let server_io = MockBurstIo::new(&to_server, &to_client, server_stats)
            .with_rx_frame_truesize(2048);
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            server_io,
            [4; 32],
            0,
        )
        .unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().rx_frame_truesize, 2048);

        let listener = server.listen(7000, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7000)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 500);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let mut buf = [0u8; 256];

        // 1. Run 32 consecutive fast RPC rounds (triggering in-place DRS measurement /
        //    grow checks with 2,048 B truesize) -> 0 `DrsGrowNeeded` demotions!
        for i in 0u8..32 {
            now += us_to_ticks(&server, 500);
            client
                .try_write(c, &[0x10 + i; 64], WriteOptions::default())
                .unwrap();
            client.push(c, now).unwrap();
            let sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(sum.slow_packets, 0);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(64));
            assert_eq!(
                server
                    .try_write_fast_path(s, &[0x80 + i; 64], now)
                    .unwrap()
                    .unwrap(),
                64
            );
            server.finish_fast_path_rx_burst().unwrap();
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 64);
        }

        // Let client ACK the last reply so server is idle cleanly.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();

        // 2. Idle gap > RTO (`adaptive_ack` `gap > rto`): arrives on `FAST_PATH_OK`
        //    in-place with `need_immediate_ack == true` -> 0 `AdaptiveAckImmediate`
        //    fallbacks, stays `FAST_PATH_OK`, and emits a fast immediate pure ACK
        //    at `finish_fast_path_rx_burst()` when unreplied!
        let imm_before = server.fast_path_stats().fast_immediate_acks;
        now += us_to_ticks(&server, 600_000);
        client
            .try_write(c, b"after-idle-gap-req", WriteOptions::default())
            .unwrap();
        client.push(c, now).unwrap();
        let gap_sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        assert_eq!(gap_sum.fast_ready, 1, "gap > rto must stay on fast RX");
        assert_eq!(gap_sum.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(18));
        // Finish burst WITHOUT replying -> must emit an immediate fast pure ACK!
        server.finish_fast_path_rx_burst().unwrap();

        let stats = server.fast_path_stats();
        assert_eq!(
            stats.rx_fallback_count(FastPathRxFallbackReason::DrsGrowNeeded),
            0,
            "in-place DRS must never trigger DrsGrowNeeded fallback"
        );
        assert_eq!(
            stats.rx_fallback_count(FastPathRxFallbackReason::AdaptiveAckImmediate),
            0,
            "in-place adaptive_ack gap > rto must never trigger AdaptiveAckImmediate fallback"
        );
        assert!(
            stats.fast_immediate_acks > imm_before,
            "unreplied gap > rto fast-RX must emit fast immediate pure ACK"
        );
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "connection must stay RPC_FAST_OK across DRS + adaptive_ack gap > rto"
        );
    }

    #[test]
    fn fast_tx_coalescing_15x17b_packs_into_single_wire_packet_and_retx_slot() {
        let (mut client, mut server, c, s, server_stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |_| {});
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 500);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        to_client.borrow_mut().clear();

        let staged_before = server_stats.tx_staged_calls.get();
        // Write #0 on an idle connection (`!hot.has_flight()`) takes the idle-direct
        // path: emits immediately with zero `pending_tx_buf` copy!
        let first_msg = [0xAAu8; 68];
        let mut expected = Vec::with_capacity(22 * 68);
        expected.extend_from_slice(&first_msg);
        assert_eq!(
            server
                .try_write_fast_path(s, &first_msg, now)
                .unwrap()
                .unwrap(),
            68
        );
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Writes #1..#21 (21 × 68 B = 1,428 B <= 1,448 B MSS) while `hot.has_flight()`
        // pack into ONE coalesced full-MSS buffer: 0 additional staged packets,
        // 0 additional retx slots, and `transport_info().send_used` tracks all 1,428 B!
        for i in 0u8..21 {
            let mut msg = [0u8; 68];
            for (j, byte) in msg.iter_mut().enumerate() {
                *byte = i.wrapping_mul(19).wrapping_add(j as u8);
            }
            expected.extend_from_slice(&msg);
            assert_eq!(
                server.try_write_fast_path(s, &msg, now).unwrap().unwrap(),
                68
            );
        }
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 1);
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 21 * 68);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        let info = server.transport_info(s).unwrap();
        assert_eq!(info.notsent_bytes, 21 * 68);
        assert_eq!(info.send_used, 22 * 68);
        assert_eq!(info.unacked, 1);
        assert!(to_client.borrow().is_empty());

        server.flush_fast_path_tx().unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 2);
        assert_eq!(to_client.borrow().len(), 2);

        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        let mut got = [0u8; 2048];
        let n = client.try_read_len(c, &mut got).unwrap();
        assert_eq!(n, 22 * 68);
        assert_eq!(&got[..n], expected.as_slice());
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
    }

    #[test]
    fn fast_tx_coalescing_overflow_past_256b_flushes_and_starts_next_packet() {
        let (mut client, mut server, c, s, server_stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |_| {});
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 500);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let mss = usize::from(server.endpoint.fast_path_slot_hot(core_slot).unwrap().mss)
            .min(FAST_PATH_RETX_SLOT_BYTES);
        assert!(mss >= 1_448, "expected full Ethernet TCP MSS, got {mss}");

        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        to_client.borrow_mut().clear();

        // Write #0 (68 B) emits idle-direct -> pkt 1.
        let staged_before = server_stats.tx_staged_calls.get();
        let mut expected = Vec::with_capacity(24 * 68 + mss);
        let first = [0x33u8; 68];
        expected.extend_from_slice(&first);
        assert_eq!(
            server.try_write_fast_path(s, &first, now).unwrap().unwrap(),
            68
        );
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);

        // Writes #1..#22 (22 × 68 B = 1,496 B > mss=1,448 B): write #22 overflows `mss`,
        // flushes pkt 2 (21 × 68 B = 1,428 B), and buffers write #22 (68 B).
        let per_pkt = mss / 68;
        for i in 0u8..=(per_pkt as u8) {
            let mut msg = [0u8; 68];
            msg[0] = i;
            for (j, byte) in msg[1..].iter_mut().enumerate() {
                *byte = 0x40u8.wrapping_add(i.wrapping_mul(7)).wrapping_add(j as u8);
            }
            expected.extend_from_slice(&msg);
            assert_eq!(
                server.try_write_fast_path(s, &msg, now).unwrap().unwrap(),
                68
            );
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 2);
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 68);

        // Exact `mss` boundary: append `mss - 68` bytes -> total `mss` auto-emits pkt 3!
        let rem_len = mss - 68;
        let mut exact_tail = vec![0u8; rem_len];
        for (idx, b) in exact_tail.iter_mut().enumerate() {
            *b = (0xA0u8).wrapping_add((idx & 0x3f) as u8);
        }
        expected.extend_from_slice(&exact_tail);
        assert_eq!(
            server
                .try_write_fast_path(s, &exact_tail, now)
                .unwrap()
                .unwrap(),
            rem_len
        );
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 3);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 3);

        server.flush_fast_path_tx().unwrap();
        assert_eq!(to_client.borrow().len(), 3);

        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = client.try_read_len(c, &mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn fast_tx_coalescing_conn_switch_and_flush_preserve_exact_order() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [11; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()),
            [12; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7000, 8).unwrap();
        let c1 = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7000)))
            .unwrap();
        let c2 = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7000)))
            .unwrap();
        let mut now = 0u64;
        let mut accepted = Vec::new();
        while accepted.len() < 2 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                accepted.push(s);
            }
            assert!(now < 1_000_000);
        }
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        // Match server handles to client ports deterministically.
        let c1_port = client.connection_info(c1).unwrap().local.port();
        let (s1, s2) = if server.connection_info(accepted[0]).unwrap().peer.port() == c1_port {
            (accepted[0], accepted[1])
        } else {
            (accepted[1], accepted[0])
        };
        for &(c, s) in &[(c1, s1), (c2, s2)] {
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            now += us_to_ticks(&server, 500);
            server.push(s, now).unwrap();
        }
        // Keep both `s1` and `s2` fresh (within RTO) after sequential graduation.
        for &(c, s) in &[(c1, s1), (c2, s2)] {
            now += us_to_ticks(&server, 200);
            client.try_write(c, b"ping", WriteOptions::default()).unwrap();
            client.push(c, now).unwrap();
            let mut r = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut r).unwrap();
            let mut tmp = [0u8; 32];
            let _ = server.try_read_len(s, &mut tmp);
            let _ = server.write_turn(s, b"pong", true, || now).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            let _ = client.try_read_len(c, &mut tmp);
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }

        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        to_client.borrow_mut().clear();

        let s1_core = server.connections[s1.slot()].value.as_ref().unwrap().core.index() as u32;
        let s2_core = server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

        // Write #0 on `s1` (idle-direct, pkt 1), then writes #1..#3 coalesce into `s1`'s slot!
        let staged_before = server_stats.tx_staged_calls.get();
        let mut exp1 = Vec::new();
        let mut exp2 = Vec::new();
        for i in 0u8..4 {
            let msg = [0x10 + i; 17];
            exp1.extend_from_slice(&msg);
            assert_eq!(server.try_write_fast_path(s1, &msg, now).unwrap().unwrap(), 17);
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 1);
        assert_eq!(server.fast_path_pending_tx_bytes(s1, s1_core), 3 * 17);

        // Switch to `s2` (with advancing tick!): does NOT flush `s1`! Emits `s2` write #0
        // idle-direct (pkt 2) and buffers `s2` writes #1..#2 (40 B) in a second pool slot!
        for i in 0u8..3 {
            now += us_to_ticks(&server, 5);
            let msg = [0x50 + i; 20];
            exp2.extend_from_slice(&msg);
            assert_eq!(server.try_write_fast_path(s2, &msg, now).unwrap().unwrap(), 20);
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 2);
        assert_eq!(server.fast_path_pending_tx_bytes(s1, s1_core), 3 * 17);
        assert_eq!(server.fast_path_pending_tx_bytes(s2, s2_core), 2 * 20);

        // Switch back to `s1` (with advancing tick!): appends directly into `s1`'s existing
        // pool slot (51 + 34 = 85 B) with ZERO flush of `s2`!
        for i in 4u8..6 {
            now += us_to_ticks(&server, 5);
            let msg = [0x10 + i; 17];
            exp1.extend_from_slice(&msg);
            assert_eq!(server.try_write_fast_path(s1, &msg, now).unwrap().unwrap(), 17);
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 2);
        assert_eq!(server.fast_path_pending_tx_bytes(s1, s1_core), 5 * 17);
        assert_eq!(server.fast_path_pending_tx_bytes(s2, s2_core), 2 * 20);

        // One `flush_fast_path_tx()` emits BOTH coalesced packets (pkt 3 for s1, pkt 4 for s2)!
        server.flush_fast_path_tx().unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 4);
        assert_eq!(to_client.borrow().len(), 4);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 4);

        // Graceful `close(s2)` while `pending_tx` holds buffered bytes for `s2`
        // (`s2` already has flights in `conn_tx_fifo`, so write buffers in `s2`'s slot):
        // MUST flush those bytes strictly BEFORE FIN!
        let bye = b"goodbye-s2-buffered";
        exp2.extend_from_slice(bye);
        assert_eq!(
            server.try_write_fast_path(s2, bye, now).unwrap().unwrap(),
            bye.len()
        );
        assert_eq!(server.fast_path_pending_tx_bytes(s2, s2_core), bye.len());
        server.close(s2).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);

        let mut got1 = Vec::new();
        let mut got2 = Vec::new();
        let mut eof2 = false;
        let mut buf = [0u8; 512];
        for _ in 0..16 {
            now += us_to_ticks(&server, 500);
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c1, &mut buf) {
                if n == 0 {
                    break;
                }
                got1.extend_from_slice(&buf[..n]);
            }
            if !eof2 {
                loop {
                    match client.try_read_len(c2, &mut buf) {
                        Ok(0) => {
                            eof2 = true;
                            break;
                        }
                        Ok(n) => got2.extend_from_slice(&buf[..n]),
                        Err(Error::WouldBlock(BlockReason::Receive)) => break,
                        Err(e) => panic!("unexpected c2 read error: {e:?}"),
                    }
                }
            }
            if got1 == exp1 && got2 == exp2 && eof2 {
                break;
            }
        }
        assert_eq!(got1, exp1);
        assert_eq!(got2, exp2);
        assert!(eof2, "c2 must observe clean EOF strictly after buffered bytes");
    }

    #[test]
    fn fast_tx_coalescing_would_block_and_cwnd_fallback_zero_data_loss() {
        // Part A: Backend `WouldBlock` on `transmit_fast_path_copy_staged` when flushing
        // 10 × 17 B = 170 B coalesced bytes preserves 100% of bytes via cold recovery!
        {
            let (mut client, mut server, c, s, server_stats, _to_server, _to_client) =
                make_pair_with_server_cfg(false, |_| {});
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            now += us_to_ticks(&server, 500);
            server.push(s, now).unwrap();

            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();

            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            let mut expected = Vec::with_capacity(11 * 17);
            // Write #0 emits idle-direct; writes #1..#10 coalesce into `pending_tx`!
            for i in 0u8..11 {
                let msg = [0x30 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(
                    server.try_write_fast_path(s, &msg, now).unwrap().unwrap(),
                    17
                );
            }
            assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 170);

            // Inject `WouldBlock` on the fast-TX staged emit during `flush_fast_path_tx()`!
            server_stats.fast_path_tx_block_remaining.set(1);
            server.flush_fast_path_tx().unwrap();
            assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            assert_eq!(server.fast_path_stats().tx_ring_would_block, 1);

            // Cold TCP loss recovery retransmits all 187 B cleanly -> zero data loss!
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            for _ in 0..80 {
                now += us_to_ticks(&server, 10_000);
                server.drive(now, BUDGET).unwrap();
                client.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                if got.len() >= expected.len() {
                    break;
                }
            }
            assert_eq!(got, expected);
        }

        // Part B: Defensive `emit_fast_path_tx() -> None` at flush time (`IdleRestart`
        // after `advance_time` past RTO) triggers `flush_pending_fast_path_tx_cold_fallback`
        // and queues 100% of committed coalesced bytes into cold `SendBuffer`!
        {
            let (mut client, mut server, c, s, _server_stats, _to_server, _to_client) =
                make_pair_with_server_cfg(false, |_| {});
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            now += us_to_ticks(&server, 500);
            server.push(s, now).unwrap();

            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();

            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            let mut expected = Vec::with_capacity(6 * 17);
            // Write #0 emits idle-direct; writes #1..#5 coalesce into `pending_tx`!
            for i in 0u8..6 {
                let msg = [0x70 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(
                    server.try_write_fast_path(s, &msg, now).unwrap().unwrap(),
                    17
                );
            }
            assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 85);

            // Advance logical clock past RTO so `fast_path_tx_reply_pipelined` refuses
            // with `IdleRestart` at flush time -> defensive cold fallback MUST save all 85 B!
            now += us_to_ticks(&server, 5_000_000);
            server.advance_time(now).unwrap();
            server.flush_fast_path_tx().unwrap();
            assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            assert!(
                server.has_pending_fast_path_slow_work(),
                "has_pending_rpc_slow_work must report cold fallback egress immediately"
            );
            assert_eq!(
                server
                    .fast_path_stats()
                    .tx_fallback_count(FastPathTxFallbackReason::IdleRestart),
                1
            );
            assert!(server.work_pending());

            let mut got = Vec::new();
            let mut buf = [0u8; 256];
            for _ in 0..16 {
                now += us_to_ticks(&server, 1_000);
                server.drive(now, BUDGET).unwrap();
                client.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                if got.len() >= expected.len() {
                    break;
                }
            }
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn fast_tx_coalescing_pending_tx_spill_unblocks_on_peer_ack_zero_deadlock() {
        // Exercises BOTH slow `drive()` (`fast_path_drop_if_handoff_blocked_tcp`) and
        // `drive_fast_path()` (`SlowPath` / `drive_fast_path_slow_slot`) when
        // `flush_pending_fast_path_tx_cold_fallback` hits `WouldBlock` on a full
        // `SendBuffer` and spills committed coalesced bytes to `pending_tx_spill`:
        // incoming peer ACKs MUST NOT be dropped, MUST drain cold `SendBuffer`,
        // and MUST unblock `pending_tx_spill` + subsequent slow writes in exact order.
        for use_fast_rx_drive in [false, true] {
            let to_client = Queue::default();
            let to_server = Queue::default();
            let client_stats = BurstStats::new();
            let server_stats = BurstStats::new();

            let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
                let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
                cfg.tcp.max_connections = 8;
                cfg.tcp.max_listeners = 2;
                cfg.tcp.connection.send_capacity = 16_384;
                cfg.tcp.connection.send_capacity_min = 4_096;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 0;
                cfg.link = Link::Ethernet {
                    local_mac,
                    next_hop: EthernetNextHop::Fixed(peer_mac),
                };
                cfg
            };
            let mut client = Network::new(
                make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
                MockBurstIo::new(&to_client, &to_server, client_stats),
                [21; 32],
                0,
            )
            .unwrap();
            let mut server = Network::new(
                make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
                MockBurstIo::new(&to_server, &to_client, server_stats),
                [22; 32],
                0,
            )
            .unwrap();
            // Use 4 KiB `TxPool` chunks so 4,095 B of fast flights fills the
            // remaining chunk 0 capacity to `tail_remaining == 0`, forcing the
            // subsequent 85 B cold write to need chunk 1 (> `high` -> `WouldBlock`).
            server
                .endpoint
                .enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(4_096)))
                .unwrap();

            let listener = server.listen(7000, 8).unwrap();
            let c = client
                .connect(SocketAddr::from(([10, 99, 0, 2], 7000)))
                .unwrap();
            let mut now = 0u64;
            let s = loop {
                now += 1_000;
                client.drive(now, BUDGET).unwrap();
                server.drive(now, BUDGET).unwrap();
                if let Ok(s) = server.accept(listener) {
                    break s;
                }
                assert!(now < 1_000_000);
            };
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            // Prime 1 cold byte in the 4 KiB `TxPool` tail chunk so exactly 4,095 B
            // remain free in chunk 0 before `SharedBufferMemory` caps new chunks.
            let core_prime = server.connections[s.slot()].value.as_ref().unwrap().core;
            assert!(server.sync_fast_path_conn_to_cold(core_prime));
            assert_eq!(server.endpoint.write(core_prime, b"p").unwrap(), 1);
            server.push(s, now).unwrap();
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            let mut prime_buf = [0u8; 8];
            assert_eq!(client.try_read_len(c, &mut prime_buf).unwrap(), 1);
            now += us_to_ticks(&server, 250_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            now += us_to_ticks(&server, 500);
            server.push(s, now).unwrap();
            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();
            to_client.borrow_mut().clear();

            // 1. `graduate_adaptive_ack` wrote 1 B into the 4 KiB `TxPool` tail chunk,
            //    leaving exactly 4,095 B free. Put exact 4,095 B of unacked fast replies
            //    in flight (`conn_tx_fifo`) and flush them onto the wire.
            const FLIGHT_BYTES: usize = 4_095;
            let mut expected = Vec::with_capacity(FLIGHT_BYTES + 85 + 11);
            let mut rem = FLIGHT_BYTES;
            let mut chunk_idx = 0u8;
            while rem > 0 {
                let len = rem.min(256);
                let mut pkt = [0u8; 256];
                for (j, byte) in pkt[..len].iter_mut().enumerate() {
                    *byte = chunk_idx.wrapping_mul(13).wrapping_add(j as u8);
                }
                expected.extend_from_slice(&pkt[..len]);
                assert_eq!(
                    server
                        .try_write_fast_path(s, &pkt[..len], now)
                        .unwrap()
                        .unwrap(),
                    len
                );
                rem -= len;
                chunk_idx += 1;
            }
            server.flush_fast_path_tx().unwrap();
            assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            assert!(server.fast_path.as_ref().unwrap().retx_ring.live_count() >= 3);
            assert!(!to_client.borrow().is_empty());

            // 2. Coalesce 5 × 17 B = 85 B in `pending_tx` (`hot.has_flight()` is true,
            //    and `4,095 + 85 <= conn_send_cap = 16_384`).
            for i in 0u8..5 {
                let msg = [0x90 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(
                    server.try_write_fast_path(s, &msg, now).unwrap().unwrap(),
                    17
                );
            }
            assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 85);

            // 3. Cap `SharedBufferMemory` at `base_bytes` (zero new TxChunks allowed):
            //    `fast_path_inject_flights` (4,095 B) fills the remaining 4,095 B of
            //    chunk 0 (`tail_remaining == 0`) with 0 new chunks and succeeds, while
            //    `write_stream_checked(85 B)` needs chunk 1 (> `high`) and returns
            //    `WouldBlock`, spilling 85 B cleanly into `pending_tx_spill`!
            let base_bytes = server.endpoint.buffer_bytes();
            let tight = ntcp::BufferMemory {
                low: base_bytes / 2,
                pressure: base_bytes,
                high: base_bytes,
            };
            let shared = ntcp::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
            server.endpoint.share_buffer_memory(&shared, 0).unwrap();

            // Trigger `flush_pending_fast_path_tx_cold_fallback` via `IdleRestart`.
            now += us_to_ticks(&server, 5_000_000);
            server.advance_time(now).unwrap();
            server.flush_fast_path_tx().unwrap();

            assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
            assert!(
                !server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            assert!(
                !server.fast_path_state_unsynced(core_slot),
                "fast TX/RX/hot state must be 100% synced even when pending_tx_spill waits on SendBuffer"
            );
            assert!(server.is_fast_path_handoff_pending(core_slot));
            assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 85);

            // Slow writes MUST stay blocked ahead of `pending_tx_spill` (exact byte order!).
            assert!(matches!(
                server.try_write(s, b"after-spill", WriteOptions::default()),
                Err(Error::WouldBlock(BlockReason::SendBuffer))
            ));

            // 4. Deliver the 4,095 B to client -> client reads them and sends peer ACK!
            let mut got = Vec::new();
            let mut buf = [0u8; 4_096];
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got.len(), FLIGHT_BYTES);
            assert!(!to_server.borrow().is_empty(), "client must send ACK for 4,095 B");

            // 5. Feed peer ACK to server: MUST NOT drop the ACK! Cold `SendBuffer`
            //    drains 4,095 B -> `retry_pending_fast_path_handoffs` drains the 85 B spill!
            now += us_to_ticks(&server, 1_000);
            if use_fast_rx_drive {
                let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
                server.finish_fast_path_rx_burst().unwrap();
            } else {
                server.drive(now, BUDGET).unwrap();
            }
            assert!(
                !server.is_fast_path_handoff_pending(core_slot),
                "peer ACK must unblock pending_tx_spill (use_fast_rx_drive={use_fast_rx_drive})"
            );
            assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 0);

            // Now slow write succeeds strictly AFTER the 85 B spill!
            let after = b"after-spill";
            expected.extend_from_slice(after);
            assert_eq!(
                server
                    .try_write(s, after, WriteOptions::default())
                    .unwrap()
                    .accepted,
                after.len()
            );

            for _ in 0..24 {
                now += us_to_ticks(&server, 1_000);
                server.drive(now, BUDGET).unwrap();
                client.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                if got.len() >= expected.len() {
                    break;
                }
            }
            assert_eq!(
                got, expected,
                "client must receive 100% of 4,095 + 85 + 11 bytes in exact order (use_fast_rx_drive={use_fast_rx_drive})"
            );
        }
    }

    #[test]
    fn cold_rx_readable_with_active_fast_tx_and_pending_tx_zero_deadlock() {
        // Regression test for the `#235`/`#236` P0 stranded unread cold-RX bug
        // (`errs=2048, open=1, receive_used=2501 B`):
        // When `!hot.fast_ok()` and cold `Connection::receive` holds unread bytes,
        // `try_read_len` and `try_read_frames` MUST read 100% of cold RX immediately
        // (and flush any buffered `pending_tx` for `core`), NEVER returning spurious
        // `WouldBlock(Receive)` or clearing `READABLE` due to fast-TX state!
        for use_read_frames in [false, true] {
            let (mut client, mut server, c, s, _stats, _to_server, _to_client) =
                make_pair_with_server_cfg(false, |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                });
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            now += us_to_ticks(&server, 500);
            server.push(s, now).unwrap();
            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_fast_path_rx_burst().unwrap();

            // 1. Send 2,501 B of cold-path RX data from client (2 segments > MSS ->
            //    exceeds fast-RX single-segment path, lands directly in cold `Connection::receive`!).
            let req_blob: Vec<u8> = (0..2_501usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            assert_eq!(
                client
                    .try_write(c, &req_blob, WriteOptions::default())
                    .unwrap()
                    .accepted,
                req_blob.len()
            );
            now += us_to_ticks(&server, 500);
            client.push(c, now).unwrap();
            client.drive(now, BUDGET).unwrap();
            // Hand `s` off to cold so the 2,501 B lands in cold `Connection::receive`
            // with `!hot.fast_ok()`.
            let core = server.connections[s.slot()].value.as_ref().unwrap().core;
            assert!(server.sync_fast_path_conn_to_cold(core));
            server.drive(now, BUDGET).unwrap();
            assert!(
                !server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            assert_eq!(server.transport_info(s).unwrap().receive_used, 2_501);

            // 2. Simulate an unsynced fast-TX `conn_tx_fifo` flight + buffered `pending_tx`
            //    present alongside the 2,501 B unread cold RX (reproducing the exact
            //    `fast_path_state_unsynced == true` condition that previously cleared `READABLE`!).
            let buffered_reply = b"buffered-reply-before-cold-read";
            server.set_fast_path_active(true);
            {
                let fast_path = server.fast_path.as_deref_mut().unwrap();
                let fifo = &mut fast_path.conn_tx_fifo[core_slot as usize];
                let hot_nxt = server.endpoint.fast_path_slot_hot(core_slot).unwrap().snd_nxt;
                let _ = fast_path.retx_ring.get_or_init().unwrap().alloc_slot_for_conn(
                    fifo,
                    core_slot,
                    now,
                    hot_nxt,
                    hot_nxt.wrapping_add(4),
                    b"flgt",
                );
                copy_small_slice(&mut fast_path.pending_tx_bufs[0], buffered_reply);
                fast_path.pending_tx_meta[0] = PendingTxMeta {
                    generation: s.generation(),
                    last_now: now,
                    conn_slot: s.slot() as u32,
                    core_slot,
                    len: buffered_reply.len() as u16,
                    max_len: FAST_PATH_RETX_SLOT_BYTES as u16,
                };
                fast_path.pending_tx_mask[0] |= 1u64;
                fast_path.pending_tx_live = 1;
                fast_path.native_to_core[s.slot()].pending_tx_idx = 0;
            }
            assert!(server.fast_path_state_unsynced(core_slot));

            // 3. Reading cold RX via `try_read_len` / `try_read_frames` MUST succeed
            //    immediately for all 2,501 B (NEVER returning spurious `WouldBlock(Receive)`
            //    or dropping `READABLE`) AND flush `pending_tx` cleanly!
            let mut got_req = Vec::with_capacity(2_501);
            if use_read_frames {
                let mut frames: [Option<RxFrame>; 16] = Default::default();
                while got_req.len() < req_blob.len() {
                    match server.try_read_frames(s, &mut frames).unwrap() {
                        crate::ReadFramesOutcome::Data { frames: count, .. } => {
                            for slot in &mut frames[..count] {
                                if let Some(f) = slot.take() {
                                    got_req.extend_from_slice(&f);
                                }
                            }
                        }
                        other => panic!("unexpected try_read_frames outcome: {other:?}"),
                    }
                }
            } else {
                let mut rx_buf = [0u8; 4_096];
                while got_req.len() < req_blob.len() {
                    let n = server
                        .try_read_len(s, &mut rx_buf)
                        .expect("cold RX MUST NOT return spurious WouldBlock when fast-TX is unsynced");
                    assert!(n > 0);
                    got_req.extend_from_slice(&rx_buf[..n]);
                }
            }
            assert_eq!(got_req, req_blob);
            assert_eq!(server.transport_info(s).unwrap().receive_used, 0);
            // `#263` §3.2: read MUST NOT emit wire TX (`pending_tx` stays buffered
            // until explicit `push` / `flush_fast_path_tx` / `drive`).
            assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 1);
            server.flush_fast_path_tx().unwrap();
            assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        }
    }

    #[test]
    fn fast_tx_coalescing_round_robin_multi_conn_and_pool_saturation() {
        // Reproduces Masstree's exact `std::deque<conn*> ready` round-robin write
        // pattern across >64 concurrent connections (`N = 66 > FAST_PATH_PENDING_TX_SLOTS = 64`)
        // with monotonically advancing timestamps on every write:
        // - Round 0 (`!has_flight()`) emits idle-direct (0 pool touches).
        // - Rounds 1..=9 coalesce across round-robin conn switches and tick advances,
        //   evicting victim slots cleanly past 64 active connections with zero data loss
        //   and ~8-10× fewer wire packets than raw writes!
        const N: usize = FAST_PATH_PENDING_TX_SLOTS + 4;
        const ROUNDS: usize = 10;
        const REPLY_LEN: usize = 68;

        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 256;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 1, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [31; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 1, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()),
            [32; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7001, 256).unwrap();
        let mut c_handles = Vec::with_capacity(N);
        for _ in 0..N {
            c_handles.push(
                client
                    .connect(SocketAddr::from(([10, 99, 1, 2], 7001)))
                    .unwrap(),
            );
        }
        let mut now = 0u64;
        let mut accepted = Vec::with_capacity(N);
        while accepted.len() < N {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                accepted.push(s);
            }
            assert!(now < 10_000_000);
        }
        for _ in 0..4 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        // Match server handles to client ports deterministically.
        let mut pairs: Vec<(ConnId, ConnId)> = Vec::with_capacity(N);
        for &c in &c_handles {
            let cport = client.connection_info(c).unwrap().local.port();
            let s = accepted
                .iter()
                .copied()
                .find(|&s| server.connection_info(s).unwrap().peer.port() == cport)
                .expect("matching server handle");
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            pairs.push((c, s));
        }

        // Enable `fast_path.burst_active` first so small RPC exchanges graduate onto `FAST_PATH_OK`.
        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();

        // Graduate all `N` connections together via one batched ping-pong wave so
        // every connection's `last_tx_us` stays fresh (well within RTO).
        for &(c, _) in &pairs {
            client.try_write(c, b"hi", WriteOptions::default()).unwrap();
        }
        for _ in 0..8 {
            now += us_to_ticks(&server, 50);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        let mut tmp = [0u8; 64];
        for &(_, s) in &pairs {
            let n = server.try_read_len(s, &mut tmp).unwrap();
            assert_eq!(n, 2);
            server.try_write(s, b"ok", WriteOptions::default()).unwrap();
        }
        for _ in 0..8 {
            now += us_to_ticks(&server, 50);
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
        }
        for &(c, _) in &pairs {
            let n = client.try_read_len(c, &mut tmp).unwrap();
            assert_eq!(n, 2);
        }
        // Deliver client ACKs so every server connection drains idle and graduates.
        for _ in 0..8 {
            now += us_to_ticks(&server, 50);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        for &(c, s) in &pairs {
            let cs = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(
                server.endpoint.fast_path_slot_hot(cs).is_some_and(|h| h.fast_ok()),
                "conn {:?}/{:?} must graduate onto RPC_FAST_OK",
                c,
                s
            );
        }
        to_client.borrow_mut().clear();

        // Execute `ROUNDS` strict round-robin write waves across all `N = 66` conns
        // with advancing `now` on every write (`660` total writes!).
        let staged_before = server_stats.tx_staged_calls.get();
        let mut expected: Vec<Vec<u8>> = (0..N).map(|_| Vec::with_capacity(ROUNDS * REPLY_LEN)).collect();
        for round in 0..ROUNDS {
            for (idx, &(_, s)) in pairs.iter().enumerate() {
                now += us_to_ticks(&server, 1);
                let mut msg = [0u8; REPLY_LEN];
                msg[0] = idx as u8;
                msg[1] = round as u8;
                for (j, b) in msg[2..].iter_mut().enumerate() {
                    *b = ((idx * 17 + round * 31 + j) & 0xff) as u8;
                }
                expected[idx].extend_from_slice(&msg);
                assert_eq!(
                    server.try_write_fast_path(s, &msg, now).unwrap().unwrap(),
                    REPLY_LEN
                );
            }
            if round == 0 {
                // Round 0 is 100% idle-direct -> zero coalescing slots touched!
                assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);
                assert_eq!(server_stats.tx_staged_calls.get(), staged_before + N);
            }
        }
        // Pool saturated at 192 pinned slots while coalescing across 196 round-robin conns
        // (connections 192..195 bypass cleanly with zero FIFO thrashing!).
        assert_eq!(
            usize::from(server.fast_path.as_ref().unwrap().pending_tx_live),
            FAST_PATH_PENDING_TX_SLOTS
        );
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);

        let total_pkts = server_stats.tx_staged_calls.get() - staged_before;
        // Exact expected count: 196 (round 0 idle-direct) + 192 (pinned coalesced) +
        // 4 × 9 (bypass conns) = 424 pkts for 1,960 writes (vs 1,960 raw writes!).
        assert_eq!(
            total_pkts,
            N + FAST_PATH_PENDING_TX_SLOTS + (N - FAST_PATH_PENDING_TX_SLOTS) * (ROUNDS - 1),
            "pin-and-bypass must coalesce all 192 pinned connections with zero thrashing"
        );

        // Drain all 66 streams on the client and assert byte-exact equality!
        let mut got: Vec<Vec<u8>> = (0..N).map(|_| Vec::with_capacity(ROUNDS * REPLY_LEN)).collect();
        let mut buf = [0u8; 4096];
        for _ in 0..32 {
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            for (idx, &(c, _)) in pairs.iter().enumerate() {
                while let Ok(n) = client.try_read_len(c, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got[idx].extend_from_slice(&buf[..n]);
                }
            }
            if got.iter().zip(expected.iter()).all(|(g, e)| g == e) {
                break;
            }
        }
        for idx in 0..N {
            assert_eq!(got[idx], expected[idx], "byte mismatch on connection {idx}");
        }
    }

    #[test]
    fn finish_fast_path_rx_burst_surfaces_has_pending_fast_path_slow_work() {
        let (mut client, mut server, c, s, _stats, _to_server, _to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 0;
            });
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 500);
        server.push(s, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        let mut ev = [Event::NetworkStopped; 8];
        let _ = server.drain_events(&mut ev);
        assert!(
            !server.has_pending_fast_path_slow_work(),
            "idle graduated server must have no pending slow work"
        );

        // Case A: Client sends a fast-RX request; app does NOT read it before
        // `finish_fast_path_rx_burst()` -> promotes to `pending_fast_rx` and queues
        // `Event::Readable`, so `has_pending_fast_path_slow_work()` MUST return `true`!
        now += us_to_ticks(&server, 100);
        client.try_write(c, b"unread-req", WriteOptions::default()).unwrap();
        client.push(c, now).unwrap();
        let summary = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        server.finish_fast_path_rx_burst().unwrap();
        assert!(
            server.has_pending_fast_path_slow_work(),
            "unconsumed fast-RX promotion in finish_rpc_rx_burst must surface has_pending_rpc_slow_work()"
        );
        let drained = server.drain_events(&mut ev);
        assert!(
            ev[..drained.written]
                .iter()
                .any(|e| matches!(e, Event::Readable(id) if *id == s)),
            "promoted unread fast-RX must yield Event::Readable"
        );
        let mut rx_buf = [0u8; 64];
        assert_eq!(server.try_read_len(s, &mut rx_buf).unwrap(), 10);
        assert_eq!(&rx_buf[..10], b"unread-req");
    }

    // =========================================================================
    // 3. Transparent always-on RPC fast path tests (`#262` + `#263` + `#267`)
    // =========================================================================

    #[test]
    fn transparent_drive_write_turn_unmodified_mux_pattern() {
        // Exercises the exact unmodified `stackbench main` mux API: ONLY
        // `drive` + `drain_record_events` + `try_read_len` + `write_turn` +
        // `readiness` — NEVER calls `drive_fast_path` / `try_read_fast_rx` /
        // `try_write_fast_path` / `finish_fast_path_rx_burst`.
        let (mut client, mut server, c, s, server_stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 40_000;
            });
        let key = RecordKey {
            index: 7,
            generation: 3,
        };
        server.bind_record(s, key).unwrap();
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();

        let mut now = server.now();
        let mut buf = [0u8; 256];
        let mut ev = [Event::<crate::RecordTarget>::NetworkStopped; 8];

        // Track exact cumulative reports vs `server.counters()` from the very start
        // (zero double-counting on either fast or slow frames!).
        let mut expected_rx = server.counters().received;
        let mut expected_tx = server.counters().transmitted;

        // Warmup round 0 over standard APIs graduates both client & server automatically.
        client
            .try_write(c, b"GET warmup", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let rep0 = server.drive(now, BUDGET).unwrap();
        expected_rx += rep0.received as u64;
        expected_tx += rep0.transmitted as u64;
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 10);
        let (_, tp0) = server.write_turn(s, b"VAL warmup", true, || now).unwrap();
        let pr0 = tp0.unwrap().1.unwrap();
        expected_tx += pr0.transmitted as u64;
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 10);

        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(server.fast_path_active());
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server must graduate automatically via standard drive + write_turn"
        );

        let promotes_before = server_stats.rx_promote_calls.get();
        let staged_before = server_stats.tx_staged_calls.get();

        // 10 steady-state closed-loop RPC rounds using ONLY standard mux APIs!
        for round in 0u8..10 {
            let req = format!("GET key-{round:02}");
            let rep = format!("VAL val-{round:02}");
            let (cw, ctp) = client.write_turn(c, req.as_bytes(), true, || now).unwrap();
            assert_eq!(cw, req.len());
            assert_eq!(ctp.unwrap().1.unwrap().transmitted, 1);

            now += us_to_ticks(&server, 1_000);
            let releases_before = server_stats.rx_release_calls.get();
            let drep = server.drive(now, BUDGET).unwrap();
            expected_rx += drep.received as u64;
            expected_tx += drep.transmitted as u64;
            assert!(drep.events_pending);

            // `drain_record_events` delivers bound `RecordKey` on fast RX.
            let drained = server.drain_record_events(&mut ev);
            assert!(
                ev[..drained.written]
                    .iter()
                    .any(|e| matches!(e, Event::Readable(crate::RecordTarget::Bound(k)) if *k == key)),
                "expected bound RecordKey Event::Readable on round {round}"
            );

            // `readiness()` reports readable + writable with ZERO wire TX (`#263` §3.2).
            let wire_before = to_client.borrow().len();
            let rdy = server.readiness(s).unwrap();
            assert_eq!(
                rdy,
                Readiness {
                    readable: true,
                    writable: true,
                    read_closed: false,
                    closed: false,
                }
            );
            assert_eq!(to_client.borrow().len(), wire_before);

            // `try_read_len` drains borrowed `FastRxSlot` AND triggers `#263` §3.3
            // immediate early mbuf release BEFORE the next `drive()`!
            let n = server.try_read_len(s, &mut buf).unwrap();
            assert_eq!(&buf[..n], req.as_bytes());
            assert_eq!(
                server_stats.rx_release_calls.get(),
                releases_before + 1,
                "last fast-RX read must release burst mbufs immediately (#263 §3.3)"
            );
            assert_eq!(server.fast_path.as_ref().unwrap().active_rx_burst_len, 0);

            // `write_turn` emits & flushes immediately on the fast TX path!
            let (sw, stp) = server.write_turn(s, rep.as_bytes(), true, || now).unwrap();
            assert_eq!(sw, rep.len());
            let pr = stp.unwrap().1.unwrap();
            assert_eq!(pr.transmitted, 1);
            assert!(!pr.tx_blocked);
            assert!(!pr.more);
            assert!(!pr.more_work);
            expected_tx += pr.transmitted as u64;

            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            let cn = client.try_read_len(c, &mut buf).unwrap();
            assert_eq!(&buf[..cn], rep.as_bytes());
        }

        assert_eq!(
            server_stats.rx_promote_calls.get(),
            promotes_before,
            "hot transparent RPC rounds must perform zero promote_rx_slot calls"
        );
        assert_eq!(
            server_stats.tx_staged_calls.get(),
            staged_before + 10,
            "all 10 replies must go through fast staged TX"
        );
        assert_eq!(
            server.counters().received,
            expected_rx,
            "counters.received must match sum(DriveReport.received) with zero double-counting"
        );
        assert_eq!(
            server.counters().transmitted,
            expected_tx,
            "counters.transmitted must match sum(DriveReport + PushReport) with zero double-counting"
        );
    }

    #[test]
    fn transparent_try_write_push_xylem_pattern_and_nextpoll_autocorking() {
        // Exercises unmodified `try_write` + `push` + `readiness` + `try_read` +
        // `next_deadline` + `close` on a `TxCompletion::NextPoll` backend.
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 40_000;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 0, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [1u8; 32],
            1_000_000,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 0, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll),
            [2u8; 32],
            1_000_000,
        )
        .unwrap();

        let listener = server.listen(8080, 8).unwrap();
        let mut now = 1_000_000u64;
        let c = client
            .connect(SocketAddr::new(IpAddr::from([10, 0, 0, 2]), 8080))
            .unwrap();
        let mut s_opt = None;
        for _ in 0..8 {
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if s_opt.is_none()
                && let Ok(accepted) = server.accept(listener)
            {
                s_opt = Some(accepted);
            }
            now += us_to_ticks(&server, 500);
        }
        let s = s_opt.expect("accepted");
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();

        // Warmup round to graduate `server` transparently onto `FAST_PATH_OK`.
        let mut buf = [0u8; 512];
        client.try_write(c, b"init", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
        let r0 = server.try_write(s, b"okey", WriteOptions::default()).unwrap();
        assert_eq!(r0.accepted, 4);
        assert_eq!(r0.range, TxStreamRange { start: 0, end: 4 });
        assert_eq!(server.push(s, now).unwrap().transmitted, 1);
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
        // Settle client ACK so server starts idle on `FAST_PATH_OK`.
        now += us_to_ticks(&server, 45_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // 1. `try_write` buffers WITHOUT wire TX and reports exact 64-bit stream range!
        to_client.borrow_mut().clear();
        let w1 = server
            .try_write(s, &[0x11u8; 32], WriteOptions::default())
            .unwrap();
        assert_eq!(w1.accepted, 32);
        assert_eq!(w1.range, TxStreamRange { start: 4, end: 36 });
        assert!(to_client.borrow().is_empty(), "try_write MUST NOT emit wire TX");

        // `#263` §3.2: `readiness()` and `try_read()` MUST NOT emit wire TX!
        let _ = server.readiness(s).unwrap();
        assert!(matches!(
            server.try_read(s, &mut buf),
            Err(Error::WouldBlock(BlockReason::Receive))
        ));
        assert!(
            to_client.borrow().is_empty(),
            "readiness() / try_read() MUST NOT flush pending_tx onto wire (#263 §3.2)"
        );

        // 2. First `push()` while idle transmits immediately (marks tx_epoch in-device).
        let p1 = server.push(s, now).unwrap();
        assert_eq!(p1.transmitted, 1);
        assert!(!p1.more_work);
        assert_eq!(to_client.borrow().len(), 1);

        // 3. Second & third `try_write` + `push` in the SAME `tx_epoch` (still
        //    in-device + flight > 0) MUST autocork-coalesce (`counters.autocorked == 1`,
        //    `more_work == true`, `next_deadline() == Some(now)`)!
        let w2 = server
            .try_write(s, &[0x22u8; 32], WriteOptions::default())
            .unwrap();
        assert_eq!(w2.range, TxStreamRange { start: 36, end: 68 });
        let p2 = server.push(s, now).unwrap();
        assert_eq!(p2.transmitted, 0);
        assert!(p2.more_work);
        assert_eq!(server.counters().autocorked, 1);
        assert_eq!(server.next_deadline(), Some(now));
        assert_eq!(to_client.borrow().len(), 1);

        let w3 = server
            .try_write(s, &[0x33u8; 32], WriteOptions::default())
            .unwrap();
        assert_eq!(w3.range, TxStreamRange { start: 68, end: 100 });
        let p3 = server.push(s, now).unwrap();
        assert_eq!(p3.transmitted, 0);
        assert!(p3.more_work);
        assert_eq!(
            server.counters().autocorked,
            1,
            "repeated holds before TX submission must increment autocorked only once"
        );
        assert_eq!(to_client.borrow().len(), 1);

        // 4. Next `drive()` bumps `tx_epoch` and flushes coalesced 64 B in ONE wire packet!
        now += us_to_ticks(&server, 100);
        let drep = server.drive(now, BUDGET).unwrap();
        assert_eq!(drep.transmitted, 1);
        assert_eq!(to_client.borrow().len(), 2);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 0);

        // Client receives all 96 bytes (`[0x11; 32] || [0x22; 32] || [0x33; 32]`) in exact order!
        now += us_to_ticks(&server, 100);
        client.drive(now, BUDGET).unwrap();
        let mut got = Vec::new();
        while let Ok(n) = client.try_read_len(c, &mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        let mut expected = Vec::new();
        expected.extend_from_slice(&[0x11u8; 32]);
        expected.extend_from_slice(&[0x22u8; 32]);
        expected.extend_from_slice(&[0x33u8; 32]);
        assert_eq!(got, expected);

        // 5. `#263` §3.2: graceful `close()` while `pending_tx` is buffered MUST NOT
        //    emit wire TX inside `close()`; next `drive()` sends the buffered data + FIN!
        let w4 = server
            .try_write(s, b"goodbye-fast", WriteOptions::default())
            .unwrap();
        assert_eq!(w4.range, TxStreamRange { start: 100, end: 112 });
        let wire_before_close = to_client.borrow().len();
        server.close(s).unwrap();
        assert_eq!(
            to_client.borrow().len(),
            wire_before_close,
            "graceful close() MUST NOT emit wire TX (#263 §3.2)"
        );
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        client.drive(now, BUDGET).unwrap();
        let mut tail = Vec::new();
        loop {
            match client.try_read(c, &mut buf).unwrap() {
                ReadOutcome::Data { len, .. } => tail.extend_from_slice(&buf[..len]),
                ReadOutcome::Eof => break,
                ReadOutcome::EmptyBuffer => unreachable!(),
            }
        }
        assert_eq!(tail.as_slice(), b"goodbye-fast");
    }

    #[test]
    fn transparent_nagle_guard_blocks_sub_mss_while_in_flight_rfc896() {
        // `#263` §3.1 P0: with Nagle ON (default `!nodelay`), neither `try_write`+`push`,
        // `write_turn`, nor `drive()` may emit a sub-MSS packet while unacked data is in flight!
        let (mut client, mut server, c, s, _stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.nagle = true;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 40_000;
            });
        let mut now = server.now();
        let mut buf = [0u8; 256];

        // Graduate server transparently with Nagle still ON!
        client.try_write(c, b"req0", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
        server.write_turn(s, b"rep0", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
        now += us_to_ticks(&server, 45_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert_eq!(
            server.fast_path.as_ref().unwrap().conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY,
            0
        );

        // Write #1 (32 B, idle) emits immediately onto wire.
        to_client.borrow_mut().clear();
        let (w1, tp1) = server.write_turn(s, &[0xA1u8; 32], true, || now).unwrap();
        assert_eq!(w1, 32);
        assert_eq!(tp1.unwrap().1.unwrap().transmitted, 1);
        assert_eq!(to_client.borrow().len(), 1);

        // Write #2 (`try_write` 32 B) + `push` + `drive` while Write #1 is STILL
        // unacked MUST be held by Nagle (0 wire packets emitted)!
        server
            .try_write(s, &[0xB2u8; 32], WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 200);
        assert_eq!(server.push(s, now).unwrap().transmitted, 0);
        assert_eq!(server.drive(now, BUDGET).unwrap().transmitted, 0);
        assert_eq!(
            to_client.borrow().len(),
            1,
            "Nagle MUST NOT emit sub-MSS packet #2 while packet #1 is unacked (#263 §3.1)"
        );

        // Write #3 (`write_turn` 32 B) while still in flight MUST ALSO be held by Nagle!
        now += us_to_ticks(&server, 200);
        let (w3, tp3) = server.write_turn(s, &[0xC3u8; 32], true, || now).unwrap();
        assert_eq!(w3, 32);
        assert_eq!(tp3.unwrap().1.unwrap().transmitted, 0);
        assert_eq!(to_client.borrow().len(), 1);

        // Once client receives packet #1 and ACKs it (delayed ACK at +45 ms),
        // server immediately transmits the coalesced 64 B (`[0xB2; 32] || [0xC3; 32]`)!
        now += us_to_ticks(&server, 45_000);
        client.drive(now, BUDGET).unwrap();
        let n1 = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n1], &[0xA1u8; 32]);
        now += us_to_ticks(&server, 45_000);
        client.drive(now, BUDGET).unwrap();
        let drep = server.drive(now, BUDGET).unwrap();
        assert_eq!(drep.transmitted, 1);

        client.drive(now, BUDGET).unwrap();
        let n2 = client.try_read_len(c, &mut buf).unwrap();
        let mut expected_tail = Vec::new();
        expected_tail.extend_from_slice(&[0xB2u8; 32]);
        expected_tail.extend_from_slice(&[0xC3u8; 32]);
        assert_eq!(&buf[..n2], expected_tail.as_slice());
    }

    #[test]
    fn transparent_mid_flight_loss_pto_recovery_and_regraduation() {
        // Pure standard APIs (`drive` + `try_read_len` + `write_turn`):
        // drop a fast reply mid-flight -> standard `drive(pto)` promotes &
        // retransmits in the same drive -> ACK arrives -> auto-regraduates
        // back onto `FAST_PATH_OK`!
        let (mut client, mut server, c, s, server_stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 40_000;
            });
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        let mut now = server.now();
        let mut buf = [0u8; 256];

        // Warmup round over standard APIs -> graduates server onto `FAST_PATH_OK`.
        client.write_turn(c, b"warm", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
        server.write_turn(s, b"wrep", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);

        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Send request + fast reply, then DROP the server's reply on the wire!
        now += us_to_ticks(&server, 1_000);
        client.write_turn(c, b"req-loss", true, || now).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 8);
        to_client.borrow_mut().clear();
        let (_, tp) = server.write_turn(s, b"rep-lost-1", true, || now).unwrap();
        assert_eq!(tp.unwrap().1.unwrap().transmitted, 1);
        assert_eq!(to_client.borrow().len(), 1);
        to_client.borrow_mut().clear(); // DROP!

        // Advance to PTO deadline and call standard `drive()` -> promotes AND
        // retransmits in the SAME `drive()`!
        let pto = server
            .endpoint
            .fast_path_flight_pto_deadline(core_slot)
            .unwrap()
            .max(now + us_to_ticks(&server, 25_000));
        now = pto;
        let drep = server.drive(now, BUDGET).unwrap();
        assert!(
            drep.transmitted >= 1 && !to_client.borrow().is_empty(),
            "standard drive(pto) must promote & retransmit dropped fast reply in same drive"
        );
        assert_eq!(server.fast_path_stats().pto_promotions, 1);

        // Client receives retransmitted reply and sends ACK.
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"rep-lost-1");
        now += us_to_ticks(&server, 45_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // One post-TLP standard RPC round advances `ack > tlp_end` (RFC 8985 §7.4),
        // completing tail-loss detection and automatically re-graduating `s` onto
        // `FAST_PATH_OK` via standard `drive` + `write_turn`!
        now += us_to_ticks(&server, 1_000);
        client.write_turn(c, b"confirm-tlp", true, || now).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 11);
        server.write_turn(s, b"confirmed", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 9);
        now += us_to_ticks(&server, 45_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server must automatically re-graduate onto RPC_FAST_OK after PTO/TLP recovery"
        );

        // Verify next request hits the fast RX path with zero `promote_rx_slot`!
        let promotes_before = server_stats.rx_promote_calls.get();
        now += us_to_ticks(&server, 1_000);
        client.write_turn(c, b"after-recov", true, || now).unwrap();
        server.drive(now, BUDGET).unwrap();
        let n2 = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"after-recov");
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_before);
    }

    #[test]
    fn transparent_af_packet_sw_checksum_and_padded_pure_ack_and_bad_csum() {
        // Mirrors `ntcp-io-af-packet` burst (`l3_good = false`, `l4_good = false`,
        // `tcp_checksum_offload = false`): SW L3+L4 verification on RX (including
        // 60 B Ethernet-padded pure ACK), SW IPv4+TCP csum on TX, and bad-csum drop!
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.tcp_checksum_offload = false;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 40_000;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let mut client = Network::new(
            make_cfg([10, 0, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats).with_af_packet_sw_csum(),
            [3u8; 32],
            1_000_000,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 0, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()).with_af_packet_sw_csum(),
            [4u8; 32],
            1_000_000,
        )
        .unwrap();

        let listener = server.listen(8080, 8).unwrap();
        let mut now = 1_000_000u64;
        let c = client
            .connect(SocketAddr::new(IpAddr::from([10, 0, 0, 2]), 8080))
            .unwrap();
        let mut s_opt = None;
        for _ in 0..8 {
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if s_opt.is_none()
                && let Ok(accepted) = server.accept(listener)
            {
                s_opt = Some(accepted);
            }
            now += us_to_ticks(&server, 500);
        }
        let s = s_opt.expect("accepted");
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();

        // Warmup round graduates both sides with SW checksums.
        let mut buf = [0u8; 256];
        client.write_turn(c, b"sw-init", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 7);
        server.write_turn(s, b"sw-okay", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 7);

        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // 1. Valid fast RX + fast TX with `!l3_good && !l4_good` takes fast path (0 promotes)!
        let promotes_before = server_stats.rx_promote_calls.get();
        now += us_to_ticks(&server, 1_000);
        client.write_turn(c, b"sw-fast-req", true, || now).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(
            server_stats.rx_promote_calls.get(),
            promotes_before,
            "valid SW-checksum packet must take fast RX path without promote_rx_slot"
        );
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 11);
        assert_eq!(&buf[..11], b"sw-fast-req");
        server.write_turn(s, b"sw-fast-rep", true, || now).unwrap();

        // 2. Client receives SW-checksummed reply and emits a pure ACK; pad the
        //    pure ACK frame to 60 B (Ethernet min frame padding) and verify fast
        //    `FastPureAck` retires server's flight with zero `promote_rx_slot`!
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 11);
        assert_eq!(&buf[..11], b"sw-fast-rep");
        now += us_to_ticks(&server, 45_000);
        client.drive(now, BUDGET).unwrap();
        {
            let mut q = to_server.borrow_mut();
            assert_eq!(q.len(), 1);
            let ack = q.front_mut().unwrap();
            if ack.len() < 60 {
                ack.resize(60, 0x00);
            }
            assert!(ack.len() >= 60);
        }
        server.drive(now, BUDGET).unwrap();
        assert_eq!(
            server_stats.rx_promote_calls.get(),
            promotes_before,
            "Ethernet-padded pure ACK with !l4_good must retire on fast path"
        );
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);

        // 3. Corrupted TCP checksum with `!l4_good` MUST be rejected (never delivered)!
        now += us_to_ticks(&server, 1_000);
        client.write_turn(c, b"corrupt-me!", true, || now).unwrap();
        {
            let mut q = to_server.borrow_mut();
            let pkt = q.back_mut().unwrap();
            // Flip a byte in the TCP payload without updating the TCP checksum!
            let last = pkt.len() - 1;
            pkt[last] ^= 0xff;
        }
        let drep = server.drive(now, BUDGET).unwrap();
        assert!(drep.discarded >= 1, "bad SW TCP checksum must be discarded");
        assert!(matches!(
            server.try_read_len(s, &mut buf),
            Err(Error::WouldBlock(BlockReason::Receive))
        ));
    }

    #[test]
    fn transparent_drive_zero_receive_with_unread_fast_rx_no_duplicate_readable() {
        // After transparent `drive()` delivers `FastData` and caller drains
        // `Event::Readable` (WITHOUT reading yet), a subsequent `drive(receive=0)`
        // promotes the unread borrowed slot into `pending_fast_rx` and MUST NOT
        // emit a spurious duplicate `Event::Readable`!
        let (mut client, mut server, c, s, _stats, _to_server, _to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 40_000;
            });
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        let mut now = server.now();
        let mut buf = [0u8; 128];
        let mut ev = [Event::NetworkStopped; 8];

        // Warmup to graduate server transparently.
        client.write_turn(c, b"warm", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        let _ = server.drain_events(&mut ev);
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
        server.write_turn(s, b"wrep", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);

        // Deliver fast-RX request via standard `drive()` and drain `Event::Readable`,
        // leaving the borrowed `FastRxSlot` UNREAD!
        now += us_to_ticks(&server, 1_000);
        client.write_turn(c, b"stay-unread", true, || now).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 1);
        let d1 = server.drain_events(&mut ev);
        assert_eq!(
            ev[..d1.written]
                .iter()
                .filter(|e| matches!(e, Event::Readable(id) if *id == s))
                .count(),
            1
        );

        // Call `drive(receive = 0)`: promotes borrowed slot -> `pending_fast_rx`
        // and releases burst mbufs, with ZERO duplicate `Event::Readable`!
        now += us_to_ticks(&server, 500);
        let drep = server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
        assert!(!drep.events_pending);
        let d2 = server.drain_events(&mut ev);
        assert_eq!(
            d2.written, 0,
            "drive(receive=0) promoting unread fast-RX after drain_events must not emit duplicate Readable"
        );
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 1);

        // Preserved bytes still read out cleanly via standard `try_read_len`!
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"stay-unread");
    }

    #[test]
    fn transparent_mixed_bulk_and_fast_path_coexistence_and_pure_bulk_zero_latch() {
        // Part A: Pure Bulk (TSO + SW GRO) over standard `drive`/`try_write`/`push`
        // MUST leave `fast_path_active() == false`, `retx_ring` unallocated, and
        // `small_fast_path_conns == 0` (zero Bulk overhead!).
        let (mut client, mut server, c_bulk, s_bulk, server_stats, _, _) = make_pair_with_tso(true);
        let mut now = server.now();
        let listener = server.listen(8081, 8).unwrap();
        let c_fast = client
            .connect(SocketAddr::new(server.config.local_address, 8081))
            .unwrap();
        let mut s_fast_opt = None;
        for _ in 0..8 {
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if s_fast_opt.is_none()
                && let Ok(accepted) = server.accept(listener)
            {
                s_fast_opt = Some(accepted);
            }
            now += us_to_ticks(&server, 500);
        }
        let s_fast = s_fast_opt.expect("accepted rpc conn");

        let bulk_blob: Vec<u8> = (0..24_576usize).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
        let mut sent_bulk = 0usize;
        let mut got_bulk = Vec::with_capacity(bulk_blob.len());
        let mut buf = [0u8; 8192];
        for _ in 0..40 {
            if sent_bulk < bulk_blob.len() {
                if let Ok(w) = server.try_write(s_bulk, &bulk_blob[sent_bulk..], WriteOptions::default()) {
                    sent_bulk += w.accepted;
                }
                let _ = server.push(s_bulk, now);
            }
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c_bulk, &mut buf) {
                if n == 0 {
                    break;
                }
                got_bulk.extend_from_slice(&buf[..n]);
            }
            if sent_bulk == bulk_blob.len() && got_bulk.len() == bulk_blob.len() {
                break;
            }
            now += us_to_ticks(&server, 2_000);
        }
        assert_eq!(got_bulk, bulk_blob);
        assert!(server_stats.tso_calls.get() >= 1);
        assert!(
            server.fast_path_active(),
            "general-purpose TCP fast path must handle established bulk TSO streams"
        );
        let bulk_core = server.connections[s_bulk.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(bulk_core)
                .is_some_and(|h| h.fast_ok()),
            "bulk TSO stream must stay FAST_PATH_OK without oscillating to cold"
        );
        let st_bulk = server.fast_path_stats();
        assert!(st_bulk.tx_fast_writes > 0);
        assert!(st_bulk.tx_fast_wire_packets >= 16);
        assert_eq!(st_bulk.total_tx_core_fallbacks(), 0);

        // Part B: Same `Network` now runs small RPC on `s_fast` concurrently with
        // a second 24 KiB Bulk TSO transfer on `s_bulk` — BOTH on the fast path!
        client.set_nodelay(c_fast, true).unwrap();
        server.set_nodelay(s_fast, true).unwrap();
        client.write_turn(c_fast, b"rpc-warm", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s_fast, &mut buf).unwrap(), 8);
        server.write_turn(s_fast, b"rpc-wrep", true, || now).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c_fast, &mut buf).unwrap(), 8);

        let fast_path_core = server.connections[s_fast.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(server.fast_path_active());
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(fast_path_core)
                .is_some_and(|h| h.fast_ok())
        );
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(bulk_core)
                .is_some_and(|h| h.fast_ok())
        );

        // Interleave 4 small RPC round-trips with a 24 KiB Bulk TSO transfer on the same Network!
        let tso_before = server_stats.tso_calls.get();
        let mut sent2 = 0usize;
        let mut got2 = Vec::with_capacity(bulk_blob.len());
        let mut fast_path_done = 0usize;
        for step in 0..50usize {
            if sent2 < bulk_blob.len() {
                if let Ok(w) = server.try_write(s_bulk, &bulk_blob[sent2..], WriteOptions::default()) {
                    sent2 += w.accepted;
                }
                let _ = server.push(s_bulk, now);
            }
            if fast_path_done < 4 && step % 2 == 0 {
                let req = format!("rpc-mix-{fast_path_done}");
                client
                    .write_turn(c_fast, req.as_bytes(), true, || now)
                    .unwrap();
            }
            now += us_to_ticks(&server, 1_000);
            server.drive(now, BUDGET).unwrap();
            if let Ok(n) = server.try_read_len(s_fast, &mut buf)
                && n > 0
            {
                let expected_req = format!("rpc-mix-{fast_path_done}");
                assert_eq!(&buf[..n], expected_req.as_bytes());
                let rep = format!("rep-mix-{fast_path_done}");
                server
                    .write_turn(s_fast, rep.as_bytes(), true, || now)
                    .unwrap();
            }
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c_bulk, &mut buf) {
                if n == 0 {
                    break;
                }
                got2.extend_from_slice(&buf[..n]);
            }
            if let Ok(n) = client.try_read_len(c_fast, &mut buf)
                && n > 0
            {
                let expected_rep = format!("rep-mix-{fast_path_done}");
                assert_eq!(&buf[..n], expected_rep.as_bytes());
                fast_path_done += 1;
            }
            if sent2 == bulk_blob.len() && got2.len() == bulk_blob.len() && fast_path_done == 4 {
                break;
            }
        }
        assert_eq!(got2, bulk_blob);
        assert_eq!(fast_path_done, 4);
        assert!(
            server_stats.tso_calls.get() > tso_before,
            "Bulk connection must keep using TSO while RPC connection runs fast path"
        );
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(fast_path_core)
                .is_some_and(|h| h.fast_ok()),
            "RPC connection must remain RPC_FAST_OK alongside concurrent Bulk TSO"
        );
    }

    fn ones_complement_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut chunks = bytes.chunks_exact(2);
        for pair in &mut chunks {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let Some(&last) = chunks.remainder().first() {
            sum += u32::from(u16::from_be_bytes([last, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_eth_icmpv4_ptb_frame(
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        router_ip: [u8; 4],
        dst_ip: [u8; 4],
        next_hop_mtu: u16,
        quoted_eth_frame: &[u8],
    ) -> Vec<u8> {
        let quoted_ip_and_tcp8 = &quoted_eth_frame[14..42];
        let mut icmp = Vec::with_capacity(8 + quoted_ip_and_tcp8.len());
        icmp.extend_from_slice(&[
            3,
            4,
            0,
            0,
            0,
            0,
            (next_hop_mtu >> 8) as u8,
            next_hop_mtu as u8,
        ]);
        icmp.extend_from_slice(quoted_ip_and_tcp8);
        let icmp_sum = ones_complement_checksum(&icmp);
        icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());

        let ip_total_len = (20 + icmp.len()) as u16;
        let mut ip = vec![
            0x45,
            0,
            (ip_total_len >> 8) as u8,
            ip_total_len as u8,
            0,
            7,
            0x40,
            0,
            64,
            1, // ICMPv4
            0,
            0,
        ];
        ip.extend_from_slice(&router_ip);
        ip.extend_from_slice(&dst_ip);
        let ip_sum = ones_complement_checksum(&ip);
        ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        ip.extend_from_slice(&icmp);

        let mut frame = Vec::with_capacity((14 + ip.len()).max(60));
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ip);
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
        frame
    }

    #[test]
    fn audit_270_1a_fast_tx_prepare_commit_rejected_and_wouldblock_no_phantom_flight() {
        let (mut client, mut server, c, s, server_stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |_| {});
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        now += us_to_ticks(&server, 500);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        to_client.borrow_mut().clear();

        // Part A: `TxOutcome::Rejected` on `try_write_fast_path` drops uncommitted
        // token without mutating `HotFastPathConn::snd_nxt`, allocating a retx slot,
        // or arming a phantom RTO.
        let snd_nxt_before = server.endpoint.fast_path_slot_hot(core_slot).unwrap().snd_nxt;
        let tx_before = server.counters.transmitted;
        server_stats.fast_path_tx_reject_remaining.set(1);
        assert!(
            server
                .try_write_fast_path(s, b"reject-fast", now)
                .is_none(),
            "Rejected must return None cleanly before commit"
        );
        let hot_after = server.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert_eq!(hot_after.snd_nxt, snd_nxt_before);
        assert!(!hot_after.has_flight());
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(server.counters.transmitted, tx_before);
        assert!(to_client.borrow().is_empty());

        // `write_turn` hitting `TxOutcome::Rejected` on fast path falls back
        // uncommitted to cold `write_turn` which transmits immediately (no 200 ms RTO!).
        let wb_before = server.fast_path_stats().tx_ring_would_block;
        server_stats.fast_path_tx_reject_remaining.set(1);
        let turn = server
            .write_turn(s, b"reject-turn", true, || now)
            .unwrap();
        assert_eq!(turn.0, 11);
        assert_eq!(server.fast_path_stats().tx_ring_would_block, wb_before + 1);
        assert_eq!(to_client.borrow().len(), 1);

        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        let mut buf = [0u8; 64];
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"reject-turn");

        // ACK and re-graduate onto `FAST_PATH_OK`.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        client
            .write_turn(c, b"regrad", true, || now)
            .unwrap();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 6);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        to_client.borrow_mut().clear();

        // Part B: `TxOutcome::WouldBlock` on BOTH fast and cold TX rings during
        // `write_turn` leaves 0 phantom flights in `retx_ring` and stages cleanly
        // into cold `tx_pending` so the very next `drive` (+100 us) delivers it!
        server_stats.fast_path_tx_block_remaining.set(1);
        server_stats.tx_block_remaining.set(1);
        let turn2 = server
            .write_turn(s, b"block-turn", true, || now)
            .unwrap();
        assert_eq!(turn2.0, 10);
        assert!(turn2.1.unwrap().1.unwrap().tx_blocked);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(to_client.borrow().is_empty());

        now += us_to_ticks(&server, 100);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(to_client.borrow().len(), 1);
        now += us_to_ticks(&server, 100);
        client.drive(now, BUDGET).unwrap();
        let n2 = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"block-turn");
    }

    #[test]
    fn audit_270_1b_immediate_pure_ack_survives_wouldblock_and_rejected() {
        for use_reject in [false, true] {
            let (mut client, mut server, c, s, server_stats, _to_server, to_client) =
                make_pair_with_server_cfg(false, |_| {});
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            to_client.borrow_mut().clear();

            // Send 2 small segments in one burst -> triggers RFC 5681 §4.2
            // `need_immediate_ack == true` on the burst.
            client.write_turn(c, b"seg-one", true, || now).unwrap();
            client.write_turn(c, b"seg-two", true, || now).unwrap();

            if use_reject {
                server_stats.fast_path_tx_reject_remaining.set(1);
            } else {
                server_stats.fast_path_tx_block_remaining.set(1);
            }
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let sum = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            assert!(sum.fast_ready >= 1);
            // Finish without replying -> immediate fast pure ACK hits WouldBlock/Rejected.
            // Uncommitted pure ACK MUST preserve `FAST_PATH_FLAG_ACK_PENDING` across cold handoff!
            server.finish_fast_path_rx_burst().unwrap();
            assert!(to_client.borrow().is_empty());
            assert!(
                server.endpoint.has_pending_output(),
                "cold Endpoint must retain immediate ACK after uncommitted pure-ACK failure"
            );

            // Next drive (+100 us, NOT 200 ms!) emits the preserved cold pure ACK immediately.
            now += us_to_ticks(&server, 100);
            server.drive(now, BUDGET).unwrap();
            assert_eq!(to_client.borrow().len(), 1);
            now += us_to_ticks(&server, 100);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(
                client.transport_info(c).unwrap().unacked,
                0,
                "client flight must be ACKed immediately with zero lost ACK"
            );
        }
    }

    #[test]
    fn audit_270_2_icmpv4_ptb_syncs_fast_live_flight_into_pmtud_and_lowers_mtu() {
        let (mut client, mut server, c, s, _server_stats, to_server, to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                let mut pmtud = ntcp::PmtudConfig::new(1500);
                pmtud.policy.search_aging = ntcp::SearchAging::Infinity;
                cfg.tcp.connection.pmtud = Some(pmtud);
            });
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        let core_id = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core_id.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "quiescent PMTUD connection must graduate onto RPC_FAST_OK"
        );
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1500
        );
        to_client.borrow_mut().clear();

        // Send a 1,400 B fast reply while armed on `FAST_PATH_OK`, capture its real
        // wire frame, and drop it (simulating a 1280 MTU router dropping it).
        let payload = [0x5Au8; 1_400];
        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, &payload, now).unwrap().unwrap(),
            payload.len()
        );
        server.flush_fast_path_tx().unwrap();
        assert_eq!(to_client.borrow().len(), 1);
        let dropped_wire = to_client.borrow_mut().pop_front().unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok() && h.has_flight())
        );

        // Inject ICMPv4 Type 3 Code 4 (Fragmentation Needed, Next-Hop MTU 1280)
        // quoting the exact outbound fast-TX packet.
        let ptb_frame = build_eth_icmpv4_ptb_frame(
            SERVER_MAC,
            CLIENT_MAC,
            [10, 99, 0, 254],
            [10, 99, 0, 2],
            1280,
            &dropped_wire,
        );
        to_server.borrow_mut().push_back(ptb_frame);

        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();

        // Fast state must have synced into cold (`pmtud.sent` + `snd_nxt`) BEFORE
        // `Host::input_icmp_datagram`, so PMTUD accepted PTB and lowered MTU to 1280!
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok() || h.has_flight())
        );
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1280,
            "ICMPv4 PTB against a live fast-TX flight must lower current_mtu to 1280"
        );
    }

    #[test]
    fn audit_270_3_flush_transmit_does_not_flush_unrelated_conn_pending_tx() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [11; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [12; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7051, 8).unwrap();
        let c1 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7051))).unwrap();
        let c2 = client.connect(SocketAddr::from(([10, 99, 0, 2], 7051))).unwrap();
        let mut now = 0u64;
        let mut accepted = Vec::new();
        while accepted.len() < 2 {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                accepted.push(s);
            }
        }
        let (s1, s2) = (accepted[0], accepted[1]);
        graduate_adaptive_ack(&mut client, &mut server, c1, s1, &mut now);
        graduate_adaptive_ack(&mut client, &mut server, c2, s2, &mut now);
        server.set_nodelay(s2, true).unwrap();
        let core_slot2 = server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot2)
                .is_some_and(|h| h.fast_ok())
        );

        // Put `s2` in flight (1st write) and buffer a 2nd unpushed write in `pending_tx`.
        server.write_turn(s2, b"flt-s2", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        let mut buf = [0u8; 4096];
        assert_eq!(client.try_read_len(c2, &mut buf).unwrap(), 6);
        to_client.borrow_mut().clear();

        server
            .try_write(s2, b"hold-s2", WriteOptions::default())
            .unwrap();
        assert_eq!(server.fast_path_pending_tx_bytes(s2, core_slot2), 7);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 1);

        // Cold `push(s1)` with a 3 KiB write calls `flush_transmit()`: MUST NOT
        // flush unrelated `s2`'s buffered `pending_tx`!
        let bulk = [0x77u8; 3_000];
        server
            .try_write(s1, &bulk, WriteOptions::default())
            .unwrap();
        server.push(s1, now).unwrap();
        assert_eq!(
            server.fast_path_pending_tx_bytes(s2, core_slot2),
            7,
            "push(s1) / flush_transmit() must leave unrelated s2 pending_tx buffered"
        );
        assert_eq!(server.fast_path.as_ref().unwrap().pending_tx_live, 1);
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c1, &mut buf).unwrap(), 3_000);
        assert!(matches!(
            client.try_read_len(c2, &mut buf),
            Err(Error::WouldBlock(_))
        ));

        // Explicit `push(s2)` flushes `s2` cleanly.
        server.push(s2, now).unwrap();
        assert_eq!(server.fast_path_pending_tx_bytes(s2, core_slot2), 0);
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c2, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hold-s2");
    }

    #[test]
    fn audit_270_4_send_progress_and_transport_info_include_fast_flight_and_pending_tx() {
        let (mut client, mut server, c, s, _server_stats, _to_server, _to_client) =
            make_pair_with_server_cfg(false, |_| {});
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();

        // 1. Emit 68 B idle-direct fast flight (`hot.has_flight()`, `pending == 0`).
        let prog0 = server.send_progress(s).unwrap();
        assert_eq!(
            server.try_write_fast_path(s, &[0x11u8; 68], now).unwrap().unwrap(),
            68
        );
        let info1 = server.transport_info(s).unwrap();
        assert_eq!(info1.send_used, 68);
        assert_eq!(info1.unacked, 1);
        assert_eq!(info1.notsent_bytes, 0);
        let prog1 = server.send_progress(s).unwrap();
        assert_eq!(prog1.queued_end, prog0.queued_end + 68);
        assert_eq!(
            prog1.next_write_sequence,
            prog0.next_write_sequence.wrapping_add(68)
        );

        // 2. Buffer 3 x 68 = 204 B into `pending_tx` while flight #1 is unacked.
        for _ in 0..3 {
            assert_eq!(
                server.try_write_fast_path(s, &[0x22u8; 68], now).unwrap().unwrap(),
                68
            );
        }
        let info2 = server.transport_info(s).unwrap();
        assert_eq!(info2.notsent_bytes, 204);
        assert_eq!(info2.send_used, 272);
        assert_eq!(info2.unacked, 1);

        let prog2 = server.send_progress(s).unwrap();
        assert_eq!(prog2.queued_end, prog1.queued_end + 204);
        assert_eq!(
            prog2.next_write_sequence,
            prog1.next_write_sequence.wrapping_add(204)
        );
    }

    #[test]
    fn audit_270_5_write_waiting_blocks_graduation_until_drained() {
        let (mut client, mut server, c, s, _server_stats, _to_server, _to_client) =
            make_pair_with_server_cfg(false, |cfg| {
                cfg.tcp.connection.send_capacity = 4_096;
                cfg.tcp.connection.send_capacity_min = 4_096;
                cfg.tcp.connection.send_capacity_max = 4_096;
            });
        let mut now = server.now();
        let core_id = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core_id.index() as u32;
        // Start `s` on cold TCP so we verify that cold->fast graduation is blocked
        // while `c.write_waiting.is_some()` (since extracting cold flights empties
        // cold `SendBuffer` and must never race with a cold writer awaiting Writable).
        assert!(server.sync_fast_path_conn_to_cold(core_id));

        // Keep filling cold `send_buffer` on `s` until `WouldBlock(SendBuffer)` arms
        // `c.write_waiting = Some(...)`.
        let chunk = [0x44u8; 1_024];
        let mut total_written = 0usize;
        let mut hit_would_block = false;
        for _ in 0..32 {
            match server.endpoint.write(core_id, &chunk) {
                Ok(n) => total_written += n,
                Err(ntcp::EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                    server.connections[s.slot()].value.as_mut().unwrap().write_waiting =
                        Some(crate::TxTimestampRequest::default());
                    hit_would_block = true;
                    break;
                }
                Err(other) => panic!("unexpected write error: {other:?}"),
            }
        }
        assert!(hit_would_block, "must hit SendBuffer WouldBlock");
        assert!(
            server.connections[s.slot()]
                .value
                .as_ref()
                .unwrap()
                .write_waiting
                .is_some(),
            "write_waiting must be armed after SendBuffer WouldBlock"
        );

        // Push flights and explicitly attempt graduation while `write_waiting.is_some()`:
        // MUST stay off `FAST_PATH_OK`!
        server.push(s, now).unwrap();
        server.maybe_graduate_fast_path(core_id);
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "connection with armed write_waiting must never graduate onto RPC_FAST_OK"
        );

        // Drain via client read + ACK -> `Event::Writable` fires cleanly with zero panic!
        let mut got = 0usize;
        let mut buf = [0u8; 4_096];
        let mut saw_writable = false;
        let mut events = [crate::Event::Writable(s); 16];
        for _ in 0..40 {
            now += us_to_ticks(&server, 5_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got += n;
            }
            server.drive(now, BUDGET).unwrap();
            let drained = server.drain_events(&mut events);
            for ev in &events[..drained.written] {
                if matches!(ev, crate::Event::Writable(id) if *id == s) {
                    saw_writable = true;
                }
            }
            if got == total_written && saw_writable {
                break;
            }
        }
        assert_eq!(got, total_written);
        assert!(saw_writable, "Event::Writable must fire once buffer drains");
        assert!(
            server.connections[s.slot()]
                .value
                .as_ref()
                .unwrap()
                .write_waiting
                .is_none()
        );
    }

    #[test]
    fn audit_270_6_7_8_work_budget_tx_zero_nagle_guard_and_delack_disable_drain() {
        let (mut client, mut server, c, s, _server_stats, _to_server, to_client) =
            make_pair_with_server_cfg(false, |_| {});
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // --- P2 #6a: `WorkBudget.transmit == 0` must not flush `pending_tx` ---
        server.write_turn(s, b"flt-0", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        let mut buf = [0u8; 256];
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 5);
        to_client.borrow_mut().clear();

        server
            .try_write(s, b"budget0", WriteOptions::default())
            .unwrap();
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 7);
        let rep0 = server.drive(now, WorkBudget::new(16, 0, 16, 16)).unwrap();
        assert_eq!(rep0.transmitted, 0);
        assert!(to_client.borrow().is_empty());
        assert!(rep0.more_work);
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 7);

        let rep1 = server.drive(now, WorkBudget::new(16, 16, 16, 16)).unwrap();
        assert_eq!(rep1.transmitted, 1);
        assert_eq!(to_client.borrow().len(), 1);
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 0);

        // Drain client ACK so server is idle again on `FAST_PATH_OK`.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 7);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();

        // --- P2 #6b: `WorkBudget.transmit == 0` must not emit immediate burst ACKs ---
        client.write_turn(c, b"imm-1", true, || now).unwrap();
        client.write_turn(c, b"imm-2", true, || now).unwrap();
        let rep_imm0 = server.drive(now, WorkBudget::new(16, 0, 16, 16)).unwrap();
        assert_eq!(rep_imm0.transmitted, 0);
        assert!(to_client.borrow().is_empty());
        assert!(rep_imm0.more_work);
        let rep_imm1 = server.drive(now, WorkBudget::new(16, 16, 16, 16)).unwrap();
        assert_eq!(rep_imm1.transmitted, 1);
        assert_eq!(to_client.borrow().len(), 1);
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 10);
        to_client.borrow_mut().clear();

        // Re-graduate via 1 clean small round-trip.
        client.write_turn(c, b"re-ok", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 5);
        server.write_turn(s, b"re-rp", true, || now).unwrap();
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 5);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // --- P2 #7: explicit `try_write_fast_path` respects RFC 896 Nagle when pool saturated ---
        server.set_nodelay(s, false).unwrap();
        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, b"first", now).unwrap().unwrap(),
            5
        );
        let prev_live = server.fast_path.as_ref().unwrap().pending_tx_live;
        server.fast_path.as_deref_mut().unwrap().pending_tx_live = FAST_PATH_PENDING_TX_SLOTS as u8;
        assert!(
            server.try_write_fast_path(s, b"nagle-sub-mss", now).is_none(),
            "Nagle must block sub-MSS immediate emit when pending_tx pool is full"
        );
        server.fast_path.as_deref_mut().unwrap().pending_tx_live = prev_live;
        server.flush_fast_path_tx().unwrap();
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 5);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();
    }

    #[test]
    fn perf_275_1_drive_receive_breaks_after_single_fast_rx_burst_with_more_work() {
        const CONNS: usize = RX_BURST_MAX + 4;
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 128;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [21; 32],
            0,
        )
        .unwrap();
        let mut server_cfg = make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        server_cfg.tcp.connection.adaptive_ack = false;
        let mut server = Network::new(
            server_cfg,
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll),
            [22; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7061, 128).unwrap();
        let mut clients = Vec::with_capacity(CONNS);
        for _ in 0..CONNS {
            clients.push(
                client
                    .connect(SocketAddr::from(([10, 99, 0, 2], 7061)))
                    .unwrap(),
            );
        }
        let mut now = 0u64;
        let mut servers = Vec::with_capacity(CONNS);
        while servers.len() < CONNS {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                servers.push(s);
            }
        }
        assert_eq!(servers.len(), CONNS);
        // Pair each client with its accepted server connection via 1 small warmup RPC
        // so all 36 connections graduate onto `FAST_PATH_OK`.
        let mut buf = [0u8; 64];
        let mut pairs = Vec::with_capacity(CONNS);
        for (idx, &cid) in clients.iter().enumerate() {
            let tag = format!("w{idx:03}");
            client.set_nodelay(cid, true).unwrap();
            client.write_turn(cid, tag.as_bytes(), true, || now).unwrap();
            now += us_to_ticks(&server, 200);
            server.drive(now, BUDGET).unwrap();
            let mut matched = None;
            for &sid in &servers {
                if let Ok(n) = server.try_read_len(sid, &mut buf)
                    && n == 4
                    && &buf[..n] == tag.as_bytes()
                {
                    matched = Some(sid);
                    break;
                }
            }
            let sid = matched.expect("server must receive warmup tag");
            server.set_nodelay(sid, true).unwrap();
            server.write_turn(sid, b"ok", true, || now).unwrap();
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 2);
            pairs.push((cid, sid));
        }
        now += us_to_ticks(&server, 250_000);
        client
            .drive(now, WorkBudget::new(128, 128, 128, 128))
            .unwrap();
        server
            .drive(now, WorkBudget::new(128, 128, 128, 128))
            .unwrap();
        to_client.borrow_mut().clear();

        // Enqueue `RX_BURST_MAX + 4` fast-RX requests (exceeding `RX_BURST_MAX = 64`).
        for (i, &(cid, _)) in pairs.iter().enumerate() {
            let msg = format!("r{i:03}");
            client.write_turn(cid, msg.as_bytes(), true, || now).unwrap();
        }
        assert_eq!(to_server.borrow().len(), CONNS);

        let rx_burst_before = server_stats.rx_burst_calls.get();
        let rep = server
            .drive(now, WorkBudget::new(128, 128, 128, 128))
            .unwrap();
        // P0 Perf #1: `drive(budget.receive=128)` MUST break after 1 `RX_BURST_MAX`-pkt
        // burst with all borrowed slots live (0 promoted, 0 delack armed) and `more_work == true`!
        assert_eq!(server_stats.rx_burst_calls.get(), rx_burst_before + 1);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, RX_BURST_MAX);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
        assert!(rep.more_work);
        assert_eq!(to_server.borrow().len(), CONNS - RX_BURST_MAX);

        // Drain all borrowed slots zero-copy, then next `drive` delivers the remaining 4!
        let mut read_count = 0usize;
        for &(_, sid) in &pairs {
            if let Ok(n) = server.try_read_len(sid, &mut buf)
                && n == 4
            {
                read_count += 1;
            }
        }
        assert_eq!(read_count, RX_BURST_MAX);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);

        let rep2 = server
            .drive(now, WorkBudget::new(128, 128, 128, 128))
            .unwrap();
        assert_eq!(
            server.fast_path.as_ref().unwrap().active_fast_rx_live,
            CONNS - RX_BURST_MAX
        );
        assert!(!rep2.more_work);
        for &(_, sid) in &pairs {
            if let Ok(n) = server.try_read_len(sid, &mut buf)
                && n == 4
            {
                read_count += 1;
            }
        }
        assert_eq!(read_count, CONNS);
    }

    #[test]
    fn perf_275_2_next_poll_write_turn_and_push_stage_while_fast_rx_live_and_flush_on_last() {
        const CONNS: usize = 4;
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 16;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            // Use 10 ms delayed ACK (well below 200 ms RTO) so idle ACK settle
            // steps do not trigger RFC 2861 `IdleCwndRestart`.
            cfg.tcp.connection.delayed_ack_us = 10_000;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [31; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll),
            [32; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7062, 16).unwrap();
        let mut clients = Vec::with_capacity(CONNS);
        for _ in 0..CONNS {
            clients.push(
                client
                    .connect(SocketAddr::from(([10, 99, 0, 2], 7062)))
                    .unwrap(),
            );
        }
        let mut now = 0u64;
        let mut servers = Vec::with_capacity(CONNS);
        while servers.len() < CONNS {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                servers.push(s);
            }
        }
        let mut buf = [0u8; 64];
        let mut pairs = Vec::with_capacity(CONNS);
        for (idx, &cid) in clients.iter().enumerate() {
            let tag = format!("p{idx:03}");
            client.set_nodelay(cid, true).unwrap();
            client.write_turn(cid, tag.as_bytes(), true, || now).unwrap();
            now += us_to_ticks(&server, 200);
            server.drive(now, BUDGET).unwrap();
            let sid = servers
                .iter()
                .copied()
                .find(|&sid| {
                    server
                        .try_read_len(sid, &mut buf)
                        .is_ok_and(|n| n == 4 && &buf[..n] == tag.as_bytes())
                })
                .expect("matched server conn");
            server.set_nodelay(sid, true).unwrap();
            server.write_turn(sid, b"ok", true, || now).unwrap();
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 2);
            pairs.push((cid, sid));
        }
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();

        // (a) `B = 1`: single request -> `try_read_len` drops `active_fast_rx_live`
        // to `0` -> `write_turn` flushes IMMEDIATELY with 0 added latency!
        now += us_to_ticks(&server, 500);
        client.write_turn(pairs[0].0, b"b1rq", true, || now).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();
        let flush_before = server_stats.tx_flush_calls.get();
        let tx_before = server.counters.transmitted;
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 1);
        assert_eq!(server.try_read_len(pairs[0].1, &mut buf).unwrap(), 4);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
        let (_, push_b1) = server
            .write_turn(pairs[0].1, b"b1rp", true, || now)
            .unwrap();
        let rep_b1 = push_b1.unwrap().1.unwrap();
        assert_eq!(rep_b1.transmitted, 1);
        assert!(!rep_b1.more_work);
        assert_eq!(server_stats.tx_flush_calls.get(), flush_before + 1);
        assert_eq!(server.counters.transmitted, tx_before + 1);
        assert_eq!(to_client.borrow().len(), 1);
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(pairs[0].0, &mut buf).unwrap(), 4);
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();

        // (b) `B = 4` burst: replies 1..3 stage WITHOUT flushing while
        // `active_fast_rx_live > 0` (covering both `write_turn` and `try_write`+`push`),
        // and reply 4 (`active_fast_rx_live == 0`) flushes ALL 4 in ONE single burst!
        for &(cid, _) in &pairs {
            client.write_turn(cid, b"b4rq", true, || now).unwrap();
        }
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 4);
        let flush_b4 = server_stats.tx_flush_calls.get();
        let tx_b4 = server.counters.transmitted;

        // Reply #0 and #1 via `write_turn` while `active_fast_rx_live` = 3, 2.
        for idx in 0..2 {
            assert_eq!(server.try_read_len(pairs[idx].1, &mut buf).unwrap(), 4);
            let (_, push_res) = server
                .write_turn(pairs[idx].1, b"b4rp", true, || now)
                .unwrap();
            let rep = push_res.unwrap().1.unwrap();
            assert_eq!(rep.transmitted, 1);
            assert!(rep.more_work);
            assert_eq!(server_stats.tx_flush_calls.get(), flush_b4);
            assert!(to_client.borrow().is_empty());
            assert_eq!(server.next_deadline(), Some(server.now()));
        }
        // Reply #2 via `try_write` + `push` while `active_fast_rx_live` = 1.
        assert_eq!(server.try_read_len(pairs[2].1, &mut buf).unwrap(), 4);
        server
            .try_write(pairs[2].1, b"b4rp", WriteOptions::default())
            .unwrap();
        let rep2 = server.push(pairs[2].1, now).unwrap();
        assert_eq!(rep2.transmitted, 1);
        assert!(rep2.more_work);
        assert_eq!(server_stats.tx_flush_calls.get(), flush_b4);
        assert!(to_client.borrow().is_empty());

        // Reply #3: `try_read_len` drops `active_fast_rx_live` to `0` -> ONE flush for all 4!
        assert_eq!(server.try_read_len(pairs[3].1, &mut buf).unwrap(), 4);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
        let (_, push3) = server
            .write_turn(pairs[3].1, b"b4rp", true, || now)
            .unwrap();
        let rep3 = push3.unwrap().1.unwrap();
        assert_eq!(rep3.transmitted, 1);
        assert!(!rep3.more_work);
        assert_eq!(server_stats.tx_flush_calls.get(), flush_b4 + 1);
        assert_eq!(server.counters.transmitted, tx_b4 + 4);
        assert_eq!(to_client.borrow().len(), 4);

        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        for &(cid, _) in &pairs {
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
            assert_eq!(&buf[..4], b"b4rp");
        }
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();

        // (c) Early-stop mid-burst: caller replies to conn 0 while conn 1 stays unread ->
        // `next_deadline() == Some(now)` and next `drive()` flushes conn 0's staged reply!
        client.write_turn(pairs[0].0, b"es00", true, || now).unwrap();
        client.write_turn(pairs[1].0, b"es01", true, || now).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 2);
        assert_eq!(server.try_read_len(pairs[0].1, &mut buf).unwrap(), 4);
        let (_, push_es) = server
            .write_turn(pairs[0].1, b"rp00", true, || now)
            .unwrap();
        assert!(push_es.unwrap().1.unwrap().more_work);
        assert!(to_client.borrow().is_empty());
        assert_eq!(server.next_deadline(), Some(server.now()));

        // Next `drive()` flushes staged TX in `prepare_drive_fast_path` cleanly!
        server.drive(now, BUDGET).unwrap();
        assert_eq!(to_client.borrow().len(), 1);
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(pairs[0].0, &mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"rp00");
    }

    #[test]
    fn perf_286_pipelined_write_turn_60x68b_autocork_mss_wrap_stays_fast_zero_demotions() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.autocorking = true;
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.receive_capacity = 262_144;
            cfg.tcp.connection.delayed_ack_us = 10_000;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [41; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats)
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll),
            [42; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7071, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7071)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
        };
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        // Warmup 1 small RPC so `s` graduates onto `FAST_PATH_OK`.
        let mut buf = [0u8; 4096];
        client.write_turn(c, b"hi", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 2);
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 2);
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();

        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Issue 60 consecutive 68 B `write_turn` calls (4,080 B, crossing TWO 1,448 B
        // MSS wrap boundaries at #22 and #43): MUST flush at MSS wrap on the fast path
        // and stay `FAST_PATH_OK` with 0 cold demotions and 0 TX fallbacks!
        let fb_before = server.fast_path_stats().tx_fallbacks;
        let mut expected = Vec::with_capacity(60 * 68);
        let mut wire_emits = 0usize;
        for i in 0u8..60 {
            let mut msg = [0u8; 68];
            msg[0] = i;
            for (j, b) in msg[1..].iter_mut().enumerate() {
                *b = i.wrapping_mul(13).wrapping_add(j as u8);
            }
            expected.extend_from_slice(&msg);
            let (w, push_res) = server.write_turn(s, &msg, true, || now).unwrap();
            assert_eq!(w, 68);
            let rep = push_res.unwrap().1.unwrap();
            wire_emits += rep.transmitted;
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                "write_turn #{i} must stay RPC_FAST_OK across MSS wrap"
            );
        }
        assert_eq!(server.fast_path_stats().tx_fallbacks, fb_before);
        // 1 idle-direct (68 B) + 2 MSS wraps (1,428 B each) = 3 wire frames emitted,
        // remaining 17 × 68 = 1,156 B autocorked in `pending_tx`.
        assert_eq!(wire_emits, 3);
        assert_eq!(to_client.borrow().len(), 3);
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 17 * 68);
        assert!(server.counters.autocorked >= 3);

        // Drive server to flush trailing 1,156 B -> client receives all 4,080 B verbatim!
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 0);
        assert_eq!(to_client.borrow().len(), 4);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut got = Vec::with_capacity(expected.len());
        now += us_to_ticks(&server, 200);
        for _ in 0..4 {
            let rep = client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if !rep.more_work {
                break;
            }
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn perf_286_pipelined_try_write_plus_push_60x68b_autocork_mss_wrap_and_cold_fifo() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.autocorking = true;
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.receive_capacity = 262_144;
            cfg.tcp.connection.delayed_ack_us = 10_000;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [43; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll),
            [44; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7072, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7072)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
        };
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        let mut buf = [0u8; 4096];
        client.write_turn(c, b"hi", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 2);
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 2);
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();

        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Part 1: 60 consecutive 68 B `try_write` + `push` calls (unmodified `xylem`
        // pattern): `try_write` NEVER transmits, `push` emits exact 1,448 B full-MSS
        // fast segments at both wraps and stays `FAST_PATH_OK` with 0 TX fallbacks!
        let fb_before = server.fast_path_stats().tx_fallbacks;
        let mut expected = Vec::with_capacity(60 * 68);
        let mut wire_emits = 0usize;
        for i in 0u8..60 {
            let mut msg = [0u8; 68];
            msg[0] = i;
            for (j, b) in msg[1..].iter_mut().enumerate() {
                *b = i.wrapping_mul(17).wrapping_add(j as u8);
            }
            expected.extend_from_slice(&msg);
            let frames_before_write = to_client.borrow().len();
            let wr = server
                .try_write(s, &msg, WriteOptions::default())
                .unwrap();
            assert_eq!(wr.accepted, 68);
            assert_eq!(
                to_client.borrow().len(),
                frames_before_write,
                "try_write must never emit wire frames"
            );
            let rep = server.push(s, now).unwrap();
            wire_emits += rep.transmitted;
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                "try_write+push #{i} must stay RPC_FAST_OK across MSS wrap"
            );
        }
        assert_eq!(server.fast_path_stats().tx_fallbacks, fb_before);
        // 1 idle-direct (68 B) + 2 full-MSS (1,448 B each) = 3 wire frames,
        // remaining 4,080 - (68 + 1,448 + 1,448) = 1,116 B held in `pending_tx`.
        assert_eq!(wire_emits, 3);
        assert_eq!(to_client.borrow().len(), 3);
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 1_116);

        // Part 2: append 6 × 68 = 408 B via `try_write` (`1,116 + 408 = 1,524 > 1,448`)
        // and force `Rejected` on `push`: cold fallback MUST preserve all 1,524 B in
        // exact FIFO order with zero reversed or lost bytes!
        for i in 60u8..66 {
            let mut msg = [0u8; 68];
            msg[0] = i;
            for (j, b) in msg[1..].iter_mut().enumerate() {
                *b = i.wrapping_mul(17).wrapping_add(j as u8);
            }
            expected.extend_from_slice(&msg);
            server
                .try_write(s, &msg, WriteOptions::default())
                .unwrap();
        }
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), 1_524);
        server_stats.fast_path_tx_reject_remaining.set(1);
        server.push(s, now).unwrap();

        let mut got = Vec::with_capacity(expected.len());
        for _ in 0..8 {
            now += us_to_ticks(&server, 500);
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if got.len() == expected.len() {
                break;
            }
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn audit_297_1_stats_coalescing_ratio_and_ring_peak() {
        // Verify `FastPathStats` ring capacity/peak/live + coalescing write/wire counts.
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.autocorking = true;
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.receive_capacity = 262_144;
            cfg.tcp.connection.delayed_ack_us = 10_000;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [51; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats)
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll),
            [52; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7081, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7081)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        server.set_send_buffer(s, 131_072).unwrap();

        let mut buf = [0u8; 4096];
        assert!(server.fast_path_supported());
        assert!(server.fast_path_active());
        let core_id = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core_id.index() as u32;
        assert_ne!(
            server.fast_path.as_ref().unwrap().conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY,
            0
        );
        let expected_send_space = server.endpoint.fast_path_send_space(core_id).unwrap();
        assert!(expected_send_space <= 131_072 && expected_send_space >= 131_072 - 1_500);
        assert_eq!(
            server.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize],
            expected_send_space
        );
        let st0 = server.fast_path_stats();
        assert_eq!(st0.retx_ring_slots, 0);
        assert_eq!(st0.retx_ring_peak_slots, 0);
        assert_eq!(st0.retx_ring_live, 0);
        assert_eq!(st0.tx_fast_writes, 0);
        assert_eq!(st0.tx_fast_wire_packets, 0);

        // One small RPC triggers graduation onto `FAST_PATH_OK`.
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        client.write_turn(c, b"hi", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 2);
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 2);
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "existing connection must graduate after lazy fast-path enable"
        );

        // Issue 60 × 68 B autocorked fast writes -> 60 logical fast writes packed
        // into 4 fast wire packets (coalescing ratio 15.0x)!
        let before = server.fast_path_stats();
        for i in 0u8..60 {
            let msg = [i; 68];
            let (w, _) = server.write_turn(s, &msg, true, || now).unwrap();
            assert_eq!(w, 68);
        }
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();

        let mid = server.fast_path_stats();
        assert_eq!(mid.tx_fast_writes - before.tx_fast_writes, 60);
        assert_eq!(mid.tx_fast_wire_packets - before.tx_fast_wire_packets, 4);
        assert!(mid.retx_ring_slots >= 4);
        assert!(mid.retx_ring_peak_slots >= mid.retx_ring_slots);
        assert_eq!(mid.retx_ring_live, 4);
        let peak = mid.retx_ring_peak_slots;

        // Client drains & ACKs -> `retx_ring_live` drops to 0 while `peak` persists!
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        let mut drained = 0usize;
        while let Ok(n) = client.try_read_len(c, &mut buf) {
            if n == 0 {
                break;
            }
            drained += n;
        }
        assert_eq!(drained, 60 * 68);
        now += us_to_ticks(&server, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        let after = server.fast_path_stats();
        assert_eq!(after.retx_ring_live, 0);
        assert_eq!(after.retx_ring_peak_slots, peak);
        assert!(after.tx_fast_writes >= 60);
        assert!(after.tx_fast_wire_packets >= 4);
    }

    #[test]
    fn half_close_drains_peer_eof_writable_and_orderly_close_events() {
        use crate::{CloseReason, State};

        let (mut client, mut server, c, s, _, _, _) = make_pair_with_server_cfg(false, |cfg| {
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 0;
        });
        let now = server.now();
        let expect_event = |net: &mut Network<MockBurstIo>, expected, more| {
            let mut out = [Event::NetworkStopped; 2];
            let drain = net.drain_events(&mut out);
            assert_eq!(&out[..drain.written], &[expected]);
            assert_eq!(drain.more, more);
        };
        let closed = |connection| Event::Closed {
            connection,
            reason: Some(CloseReason::Normal),
        };

        // Arm a writer. The client's ACK makes the server writable, and its FIN
        // makes the server readable, before the application drains either event.
        server.set_send_buffer(s, 1).unwrap();
        let write = server.try_write(s, b"x", WriteOptions::default()).unwrap();
        assert_eq!(write.accepted, 1);
        assert!(matches!(
            server.try_write(s, b"y", WriteOptions::default()),
            Err(Error::WouldBlock(BlockReason::SendBuffer))
        ));
        server.drive(now, BUDGET).unwrap();
        client.drive(now, BUDGET).unwrap();
        expect_event(&mut client, Event::Readable(c), false);
        let mut byte = [0];
        assert_eq!(client.try_read_len(c, &mut byte).unwrap(), 1);
        assert_eq!(&byte, b"x");

        client.shutdown_write(c).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.connection_info(c).unwrap().state, State::FinWait1);
        server.drive(now, BUDGET).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.connection_info(c).unwrap().state, State::FinWait2);
        assert_eq!(server.connection_info(s).unwrap().state, State::CloseWait);
        expect_event(&mut server, Event::Readable(s), true);
        expect_event(&mut server, Event::Writable(s), false);
        assert_eq!(server.try_read(s, &mut byte).unwrap(), ReadOutcome::Eof);

        server.close(s).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.connection_info(s).unwrap().state, State::LastAck);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.connection_info(c).unwrap().state, State::TimeWait);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.connection_info(s).unwrap().state, State::Closed);
        expect_event(&mut server, closed(s), false);
        expect_event(&mut client, closed(c), true);
        expect_event(&mut client, Event::Readable(c), false);
        assert_eq!(client.try_read(c, &mut byte).unwrap(), ReadOutcome::Eof);
        // EOF stays readable. A read requeues it once on the retained handle.
        expect_event(&mut client, Event::Readable(c), false);
        server.drive(now, BUDGET).unwrap();
        assert!(matches!(
            server.connection_info(s),
            Err(Error::InvalidHandle)
        ));
    }

    #[test]
    fn audit_297_2_1_icmpv4_ptb_retained_across_oom_handoff_and_replayed_on_retry() {
        let to_server = Queue::default();
        let to_client = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut server_cfg = make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        let mut pmtud = ntcp::PmtudConfig::new(1500);
        pmtud.policy.search_aging = ntcp::SearchAging::Infinity;
        server_cfg.tcp.connection.pmtud = Some(pmtud);

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [61; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            server_cfg,
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [62; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7082, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7082)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        // Graduate with zero prior cold TX chunks so `SharedBufferMemory` saturation
        // cleanly blocks cold `SendBuffer` handoff allocation.
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut b = [0u8; 32];
        client.try_write(c, b"w", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.try_read_len(s, &mut b).unwrap(), 1);
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, b"ok", now).unwrap().unwrap(),
            2
        );
        server.flush_fast_path_tx().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut b).unwrap(), 2);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        server
            .drive(now, WorkBudget::new(0, 16, 16, 16))
            .unwrap();
        to_client.borrow_mut().clear();

        let core_id = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core_id.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1500
        );

        // 1. Send a 1,400 B fast reply, capture its exact wire frame, and drop it.
        let mut payload = [0u8; 1_400];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = (i.wrapping_mul(31).wrapping_add(7) & 0xff) as u8;
        }
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, &payload, now).unwrap().unwrap(),
            payload.len()
        );
        server.flush_fast_path_tx().unwrap();
        assert_eq!(to_client.borrow().len(), 1);
        let dropped_wire = to_client.borrow_mut().pop_front().unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // 2. Saturate `SharedBufferMemory` so cold handoff is OOM-blocked.
        let base_bytes = server.endpoint.buffer_bytes();
        let tight = ntcp::BufferMemory {
            low: base_bytes + 512,
            pressure: base_bytes + 1_024,
            high: base_bytes + 2_048,
        };
        let shared = ntcp::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        server.endpoint.share_buffer_memory(&shared, 0).unwrap();

        // 3. Inject THREE ICMPv4 PTBs (1400, then 1280, then 1350) while OOM:
        //    must retain the smallest non-zero MTU (1280) without dropping!
        for mtu in [1400u16, 1280u16, 1350u16] {
            let ptb_frame = build_eth_icmpv4_ptb_frame(
                SERVER_MAC,
                CLIENT_MAC,
                [10, 99, 0, 254],
                [10, 99, 0, 2],
                mtu,
                &dropped_wire,
            );
            to_server.borrow_mut().push_back(ptb_frame);
        }
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();

        assert!(server.is_fast_path_handoff_pending(core_slot));
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
        assert!(
            server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(core_slot),
            "smallest non-zero PTB MTU must be retained in HandoffTracker across OOM handoff refusal"
        );
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1500,
            "MTU remains 1500 while cold handoff is still OOM-blocked"
        );

        // 4. Release memory pressure -> `drive()` completes cold handoff AND
        //    immediately replays the retained 1280 PTB into `Host::input_icmp_datagram`!
        server.endpoint.leave_buffer_memory();
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();

        assert!(!server.is_fast_path_handoff_pending(core_slot));
        assert!(!server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(core_slot));
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1280,
            "replayed retained ICMPv4 PTB must lower current_mtu to 1280 immediately on handoff retry"
        );

        // 5. Verify all retransmitted frames respect the 1280 MTU and deliver all
        //    1,400 B verbatim to the client!
        let mut received = Vec::with_capacity(payload.len());
        let mut read_buf = [0u8; 2048];
        for _ in 0..20 {
            for f in to_client.borrow().iter() {
                assert!(
                    f.len() <= 1280 + 14,
                    "retransmitted Ethernet frame {} B exceeds lowered 1280 MTU + 14 B L2",
                    f.len()
                );
            }
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut read_buf) {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&read_buf[..n]);
            }
            if received.len() == payload.len() {
                break;
            }
            now += us_to_ticks(&server, 20_000);
            server.drive(now, BUDGET).unwrap();
        }
        assert_eq!(received, payload);
    }

    /// Parse `(tcp_seq, tcp_flags, payload)` from an Ethernet IPv4+TCP frame.
    fn parse_eth_ipv4_tcp(frame: &[u8]) -> Option<(u32, u8, &[u8])> {
        if frame.len() < 14 + 20 + 20 || &frame[12..14] != &[0x08, 0x00] {
            return None;
        }
        let ip = &frame[14..];
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        if ip[9] != 6 || ihl < 20 {
            return None;
        }
        let ip_total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if ip_total < ihl + 20 || ip.len() < ip_total {
            return None;
        }
        let tcp = &ip[ihl..ip_total];
        let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
        if tcp_hdr_len < 20 || tcp.len() < tcp_hdr_len {
            return None;
        }
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let flags = tcp[13];
        Some((seq, flags, &tcp[tcp_hdr_len..]))
    }

    /// Establish a clean Ethernet pair with explicit fast-path enabled and
    /// graduate `server` onto `FAST_PATH_OK` with 1 warmup small RPC round-trip.
    fn make_graduated_eth_pair(
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
        server_next_poll: bool,
        port: u16,
    ) -> (
        Network<MockBurstIo>,
        Network<MockBurstIo>,
        ConnId,
        ConnId,
        Queue,
        Queue,
        u64,
    ) {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_base = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.receive_capacity = 262_144;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 10_000;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client_cfg = make_base([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC);
        configure_client(&mut client_cfg);
        let mut server_cfg = make_base([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        configure_server(&mut server_cfg);

        let mut client = Network::new(
            client_cfg,
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [71; 32],
            0,
        )
        .unwrap();
        let mut server_io = MockBurstIo::new(&to_server, &to_client, server_stats);
        if server_next_poll {
            server_io = server_io.with_tx_completion(ntcp_io::TxCompletion::NextPoll);
        }
        let mut server = Network::new(server_cfg, server_io, [72; 32], 0).unwrap();

        let listener = server.listen(port, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], port)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();

        // Warmup small RPC to graduate `server` onto `FAST_PATH_OK`.
        let mut buf = [0u8; 64];
        client.write_turn(c, b"init", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
        server.write_turn(s, b"rdy!", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
        now += us_to_ticks(&server, 20_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();
        to_server.borrow_mut().clear();

        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "Ethernet connection must graduate onto RPC_FAST_OK"
        );
        (client, server, c, s, to_server, to_client, now)
    }

    // --- `#297` §1.3: Dedicated Ethernet (`PacketLayer::Ethernet`) fast-path-ON
    //     6-category coverage suite (loss, OOO, SACK, RTO, PMTUD, window) ---

    #[test]
    fn eth_fast_path_1_loss_recovery_and_regraduation() {
        let (mut client, mut server, c, s, _to_server, to_client, mut now) =
            make_graduated_eth_pair(|_| {}, |_| {}, false, 7101);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let stats0 = server.fast_path_stats();

        // Emit 4 pipelined fast replies over Ethernet.
        let mut expected = Vec::new();
        for i in 0u8..4 {
            let mut msg = [0u8; 64];
            msg.fill(0x10u8.wrapping_add(i));
            expected.extend_from_slice(&msg);
            let (w, _) = server.write_turn(s, &msg, true, || now).unwrap();
            assert_eq!(w, 64);
        }
        let stats1 = server.fast_path_stats();
        assert_eq!(stats1.tx_fast_writes - stats0.tx_fast_writes, 4);
        assert_eq!(stats1.tx_fast_wire_packets - stats0.tx_fast_wire_packets, 4);
        assert_eq!(stats1.retx_ring_live, 4);
        assert_eq!(to_client.borrow().len(), 4);

        // Drop Ethernet frame #1 (second reply) while delivering #0, #2, #3.
        let frames: Vec<_> = to_client.borrow_mut().drain(..).collect();
        to_client.borrow_mut().push_back(frames[0].clone());
        to_client.borrow_mut().push_back(frames[2].clone());
        to_client.borrow_mut().push_back(frames[3].clone());

        let mut got = Vec::new();
        let mut buf = [0u8; 512];
        for _ in 0..24 {
            now += us_to_ticks(&server, 5_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            server.drive(now, BUDGET).unwrap();
            if got.len() == expected.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got, expected);
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);
        assert!(
            server.transport_info(s).unwrap().total_retrans >= 1,
            "dropped Ethernet fast reply must trigger retransmission"
        );

        // Re-graduate onto `FAST_PATH_OK` and verify follow-up fast TX hit.
        let before_re = server.fast_path_stats();
        for _ in 0..2 {
            client.write_turn(c, b"ping", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            server.drive(now, BUDGET).unwrap();
            assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
            server.write_turn(s, b"pong", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
            now += us_to_ticks(&server, 20_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "connection must re-graduate onto RPC_FAST_OK after loss recovery"
        );
        assert!(
            server.fast_path_stats().tx_fast_writes > before_re.tx_fast_writes,
            "re-graduated Ethernet connection must record new fast-path TX hits"
        );
    }

    #[test]
    fn eth_fast_path_2_ooo_delivery_fallback_and_regraduation() {
        let (mut client, mut server, c, s, to_server, _to_client, mut now) =
            make_graduated_eth_pair(|_| {}, |_| {}, false, 7102);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        // First verify fast-path TX hit on the graduated Ethernet connection.
        let st0 = server.fast_path_stats();
        server.write_turn(s, b"fast-warm", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        let mut buf = [0u8; 512];
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 9);
        now += us_to_ticks(&server, 20_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert!(server.fast_path_stats().tx_fast_writes > st0.tx_fast_writes);
        assert!(server.fast_path_stats().tx_fast_wire_packets > st0.tx_fast_wire_packets);

        // Client transmits 3 distinct 64 B Ethernet frames; deliver them out of order (#1, #2, #0).
        let mut expected = Vec::new();
        for i in 0u8..3 {
            let mut msg = [0u8; 64];
            msg.fill(0x40u8.wrapping_add(i));
            expected.extend_from_slice(&msg);
            client.write_turn(c, &msg, true, || now).unwrap();
        }
        assert_eq!(to_server.borrow().len(), 3);
        let frames: Vec<_> = to_server.borrow_mut().drain(..).collect();
        to_server.borrow_mut().push_back(frames[1].clone());
        to_server.borrow_mut().push_back(frames[2].clone());
        to_server.borrow_mut().push_back(frames[0].clone());

        let rx_fb_before = server.fast_path_stats().rx_fallbacks;
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert!(
            server.fast_path_stats().rx_fallbacks > rx_fb_before,
            "OOO Ethernet frame on fast path must fall back to cold OOO reassembly"
        );

        let mut got = Vec::new();
        while let Ok(n) = server.try_read_len(s, &mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, expected, "OOO frames must reassemble in exact byte order");

        // Flush ACKs and confirm re-graduation onto `FAST_PATH_OK`.
        now += us_to_ticks(&server, 20_000);
        server.drive(now, BUDGET).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);

        let st_before_re = server.fast_path_stats();
        for _ in 0..2 {
            client.write_turn(c, b"next", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            server.drive(now, BUDGET).unwrap();
            assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
            server.write_turn(s, b"done", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
            now += us_to_ticks(&server, 20_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert!(server.fast_path_stats().tx_fast_writes > st_before_re.tx_fast_writes);
    }

    #[test]
    fn eth_fast_path_3_sack_selective_recovery_and_regraduation() {
        let (mut client, mut server, c, s, _to_server, to_client, mut now) =
            make_graduated_eth_pair(
                |cfg| {
                    cfg.tcp.connection.sack = true;
                },
                |cfg| {
                    cfg.tcp.connection.sack = true;
                },
                false,
                7103,
            );
        assert!(server.transport_info(s).unwrap().sack_negotiated);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let st0 = server.fast_path_stats();

        // Emit 6 pipelined 100 B fast replies over Ethernet.
        let mut expected = Vec::new();
        for i in 0u8..6 {
            let mut msg = [0u8; 100];
            msg.fill(0x60u8.wrapping_add(i));
            expected.extend_from_slice(&msg);
            assert_eq!(server.write_turn(s, &msg, true, || now).unwrap().0, 100);
        }
        let st1 = server.fast_path_stats();
        assert_eq!(st1.tx_fast_writes - st0.tx_fast_writes, 6);
        assert_eq!(st1.tx_fast_wire_packets - st0.tx_fast_wire_packets, 6);
        assert_eq!(st1.retx_ring_live, 6);
        assert_eq!(to_client.borrow().len(), 6);

        // Drop interior frames #1 and #3 so peer generates SACK blocks covering [#2] and [#4..#5].
        let frames: Vec<_> = to_client.borrow_mut().drain(..).collect();
        for idx in [0usize, 2, 4, 5] {
            to_client.borrow_mut().push_back(frames[idx].clone());
        }

        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        let mut saw_sacked = false;
        let mut recovery_data_frames = 0usize;
        for _ in 0..24 {
            now += us_to_ticks(&server, 5_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            server.drive(now, BUDGET).unwrap();
            if server.transport_info(s).unwrap().sacked > 0 {
                saw_sacked = true;
            }
            for f in to_client.borrow().iter() {
                if let Some((_, _, p)) = parse_eth_ipv4_tcp(f)
                    && !p.is_empty()
                {
                    recovery_data_frames += 1;
                }
            }
            if got.len() == expected.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert!(
            saw_sacked,
            "SACK blocks from peer must mark SACKed fast flights after handoff"
        );
        assert_eq!(got, expected);
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);
        assert!(
            recovery_data_frames <= 3,
            "SACK selective recovery must only retransmit the 2 holes, saw {recovery_data_frames} data frames"
        );

        // Confirm re-graduation onto `FAST_PATH_OK`.
        let st_before_re = server.fast_path_stats();
        for _ in 0..2 {
            client.write_turn(c, b"sack", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            server.drive(now, BUDGET).unwrap();
            assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
            server.write_turn(s, b"okay", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
            now += us_to_ticks(&server, 20_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert!(server.fast_path_stats().tx_fast_writes > st_before_re.tx_fast_writes);
    }

    #[test]
    fn eth_fast_path_4_rto_timeout_promotion_and_recovery() {
        let (mut client, mut server, c, s, _to_server, to_client, mut now) =
            make_graduated_eth_pair(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.rto_min_us = 200_000;
                },
                false,
                7104,
            );
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let st0 = server.fast_path_stats();

        let payload = [0x99u8; 64];
        assert_eq!(server.write_turn(s, &payload, true, || now).unwrap().0, 64);
        let st1 = server.fast_path_stats();
        assert_eq!(st1.tx_fast_writes - st0.tx_fast_writes, 1);
        assert_eq!(st1.tx_fast_wire_packets - st0.tx_fast_wire_packets, 1);
        assert_eq!(st1.retx_ring_live, 1);
        // Drop the original fast reply frame.
        assert_eq!(to_client.borrow_mut().drain(..).count(), 1);

        // Advance past PTO -> promotes fast flight into cold + emits TLP probe; drop TLP too!
        let pto_deadline = server
            .endpoint
            .fast_path_flight_pto_deadline(core_slot)
            .expect("live fast flight must have PTO deadline");
        now = pto_deadline + us_to_ticks(&server, 5_000);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path_stats().retx_ring_live, 0);
        assert!(server.fast_path_stats().pto_promotions >= 1);
        // Drop any TLP probe so full RTO must fire.
        to_client.borrow_mut().clear();

        // Advance past RTO so full RTO retransmit fires.
        let rto_us = server.transport_info(s).unwrap().rto_us;
        now += us_to_ticks(&server, rto_us + 50_000);
        server.drive(now, BUDGET).unwrap();
        assert!(
            server.transport_info(s).unwrap().rto_backoff >= 1,
            "full RTO must fire after dropped fast reply and TLP probe"
        );
        assert!(
            !to_client.borrow().is_empty(),
            "RTO must retransmit the promoted fast payload over Ethernet"
        );

        // Deliver RTO retransmission to client and drain ACK.
        let mut buf = [0u8; 128];
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 64);
        assert_eq!(&buf[..64], &payload);
        now += us_to_ticks(&server, 20_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // Confirm re-graduation onto `FAST_PATH_OK`.
        let st_before_re = server.fast_path_stats();
        for _ in 0..2 {
            client.write_turn(c, b"rto?", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            server.drive(now, BUDGET).unwrap();
            assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
            server.write_turn(s, b"rto!", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
            now += us_to_ticks(&server, 20_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert!(server.fast_path_stats().tx_fast_writes > st_before_re.tx_fast_writes);
    }

    #[test]
    fn eth_fast_path_5_pmtud_icmp_ptb_and_mtu_clamped_regraduation() {
        let (mut client, mut server, c, s, to_server, to_client, mut now) =
            make_graduated_eth_pair(
                |_| {},
                |cfg| {
                    let mut pmtud = ntcp::PmtudConfig::new(1500);
                    pmtud.policy.search_aging = ntcp::SearchAging::Infinity;
                    cfg.tcp.connection.pmtud = Some(pmtud);
                },
                false,
                7105,
            );
        let core_id = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core_id.index() as u32;
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1500
        );

        let st0 = server.fast_path_stats();
        let mut payload1 = [0u8; 1_400];
        for (i, b) in payload1.iter_mut().enumerate() {
            *b = (i.wrapping_mul(19) & 0xff) as u8;
        }
        assert_eq!(
            server.write_turn(s, &payload1, true, || now).unwrap().0,
            1_400
        );
        assert!(server.fast_path_stats().tx_fast_writes > st0.tx_fast_writes);
        assert!(server.fast_path_stats().tx_fast_wire_packets > st0.tx_fast_wire_packets);
        assert_eq!(to_client.borrow().len(), 1);
        let dropped_wire = to_client.borrow_mut().pop_front().unwrap();
        assert!(dropped_wire.len() > 1280 + 14);

        // Inject Ethernet ICMPv4 PTB (`next_hop_mtu = 1280`).
        let ptb = build_eth_icmpv4_ptb_frame(
            SERVER_MAC,
            CLIENT_MAC,
            [10, 99, 0, 254],
            [10, 99, 0, 2],
            1280,
            &dropped_wire,
        );
        to_server.borrow_mut().push_back(ptb);
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1280
        );

        // Client receives full 1,400 B payload over Ethernet frames `<= 1280 + 14 B`.
        let mut got1 = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..20 {
            for f in to_client.borrow().iter() {
                assert!(f.len() <= 1280 + 14, "frame {} B > 1280+14", f.len());
            }
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got1.extend_from_slice(&buf[..n]);
            }
            if got1.len() == payload1.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
            now += us_to_ticks(&server, 15_000);
            server.drive(now, BUDGET).unwrap();
        }
        assert_eq!(got1, payload1);

        // While PMTUD is actively searching (`current_mtu == 1280 < max 1500`),
        // `fast_path_try_graduate` must hold off fast-path graduation so RFC 8899
        // upward probing is never bypassed, AND follow-up 1,300 B replies must
        // stay strictly clamped to `<= 1280 + 14 B` on the wire!
        for _ in 0..2 {
            client.write_turn(c, b"mtu?", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            server.drive(now, BUDGET).unwrap();
            assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
            server.write_turn(s, b"1280", true, || now).unwrap();
            now += us_to_ticks(&server, 500);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
            now += us_to_ticks(&server, 20_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "active PMTUD search (1280 < 1500) must hold off fast-path graduation"
        );
        to_client.borrow_mut().clear();

        let payload2 = [0x77u8; 1_300];
        assert_eq!(
            server.write_turn(s, &payload2, true, || now).unwrap().0,
            1_300
        );
        let mut got2 = Vec::new();
        for _ in 0..10 {
            for f in to_client.borrow().iter() {
                assert!(
                    f.len() <= 1280 + 14,
                    "post-PTB frame {} B > 1280+14",
                    f.len()
                );
            }
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got2.extend_from_slice(&buf[..n]);
            }
            if got2.len() == payload2.len() {
                break;
            }
            now += us_to_ticks(&server, 10_000);
            server.drive(now, BUDGET).unwrap();
        }
        assert_eq!(got2, payload2);
    }

    #[test]
    fn eth_fast_path_6_window_zero_window_probe_drs_and_sws() {
        // Part A: Zero-Window Probe (ZWP) + SWS avoidance when peer window closes on fast path.
        let (mut client, mut server, c, s, _to_server, to_client, mut now) =
            make_graduated_eth_pair(
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 4_096;
                    cfg.tcp.connection.receive_capacity_max = 4_096;
                },
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 16_384;
                    cfg.tcp.connection.receive_capacity_max = 262_144;
                },
                false,
                7106,
            );
        client.set_receive_buffer(c, 4_096).unwrap();
        let st0 = server.fast_path_stats();

        // Send fast writes without reading on `client` until `client` advertises rwnd == 0.
        let mut expected = Vec::new();
        for i in 0u8..12 {
            let chunk = [0xA0u8.wrapping_add(i); 512];
            expected.extend_from_slice(&chunk);
            let (w, _) = server.write_turn(s, &chunk, true, || now).unwrap();
            assert_eq!(w, 512);
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }
        assert!(
            server.fast_path_stats().tx_fast_writes > st0.tx_fast_writes,
            "initial replies before peer window closes must take RPC fast path"
        );
        assert!(
            server.fast_path_stats().tx_fast_wire_packets > st0.tx_fast_wire_packets
        );
        // Peer receive buffer is full (`rwnd == 0`): server still has unsent/unacked bytes
        // and must probe via ZWP without losing data.
        assert!(server.transport_info(s).unwrap().notsent_bytes > 0);
        to_client.borrow_mut().clear();
        for _ in 0..8 {
            now += us_to_ticks(&server, 250_000);
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
        }
        assert!(server.transport_info(s).unwrap().rwnd_limited_us > 0);

        // SWS check: tiny 64 B partial read on `client` (< MSS/2) does NOT crash/corrupt;
        // draining full client receive buffer opens window and delivers all 6,144 B verbatim!
        let mut got = Vec::with_capacity(expected.len());
        let mut tiny = [0u8; 64];
        let n_tiny = client.try_read_len(c, &mut tiny).unwrap();
        assert_eq!(n_tiny, 64);
        got.extend_from_slice(&tiny[..n_tiny]);
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        let mut buf = [0u8; 2048];
        for _ in 0..32 {
            now += us_to_ticks(&server, 100_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            server.drive(now, BUDGET).unwrap();
            if got.len() == expected.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got, expected);
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // Part B: DRS (Dynamic Receive Scaling) on `server` (`16_384 -> > 16_384`) while
        // fast-path is enabled and traffic crosses multiple RTTs.
        let rcv_cap_before = server.transport_info(s).unwrap().receive_capacity;
        let burst = vec![0x55u8; 16_384];
        let mut srv_got = 0usize;
        for _ in 0..16 {
            let mut off = 0usize;
            while off < burst.len() {
                match client.write_turn(c, &burst[off..], true, || now) {
                    Ok((w, _)) => off += w,
                    Err(Error::WouldBlock(_)) => {}
                    Err(e) => panic!("unexpected write error: {e:?}"),
                }
                now += us_to_ticks(&server, 2_000);
                server.drive(now, BUDGET).unwrap();
                while let Ok(n) = server.try_read_len(s, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    srv_got += n;
                }
                now += us_to_ticks(&server, 2_000);
                client.drive(now, BUDGET).unwrap();
            }
        }
        for _ in 0..64 {
            if srv_got == 16 * burst.len() {
                break;
            }
            now += us_to_ticks(&server, 2_000);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(n) = server.try_read_len(s, &mut buf) {
                if n == 0 {
                    break;
                }
                srv_got += n;
            }
        }
        assert_eq!(srv_got, 16 * burst.len());
        assert!(
            server.transport_info(s).unwrap().receive_capacity > rcv_cap_before,
            "DRS must grow receive_capacity above {rcv_cap_before} on Ethernet fast-path-ON network"
        );
    }

    // --- `#297` §3.2: Required boundary tests ---

    #[test]
    fn boundary_3_2a_partial_read_fast_rx_to_cold_handoff() {
        let (mut client, mut server, c, s, _to_server, _to_client, mut now) =
            make_graduated_eth_pair(|_| {}, |_| {}, false, 7201);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        // Client transmits a real 100 B Ethernet request directly into `server`'s borrowed fast-RX slot.
        let mut req = [0u8; 100];
        for (i, b) in req.iter_mut().enumerate() {
            *b = i as u8;
        }
        client.write_turn(c, &req, true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(
            server.fast_path.as_ref().unwrap().active_fast_rx_live,
            1,
            "request must land in borrowed fast_rx_slots"
        );
        assert!(server.readiness(s).unwrap().readable);

        // Partial read of 30 B from fast-RX slot.
        let cursor_before = server.connections[s.slot()].value.as_ref().unwrap().read_cursor;
        let mut part1 = [0u8; 30];
        assert_eq!(server.try_read_len(s, &mut part1).unwrap(), 30);
        assert_eq!(&part1, &req[..30]);
        assert!(
            server.readiness(s).unwrap().readable,
            "remaining 70 B must keep connection readable after partial fast-RX read"
        );
        assert_eq!(
            server.connections[s.slot()].value.as_ref().unwrap().read_cursor,
            cursor_before + 30
        );
        assert_eq!(server.transport_info(s).unwrap().receive_used, 70);

        // Trigger cold handoff while the 70 B unread tail sits in `pending_fast_rx`.
        server.set_nodelay(s, true).unwrap();
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "control op must complete cold handoff"
        );
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        assert!(server.readiness(s).unwrap().readable);
        assert_eq!(server.transport_info(s).unwrap().receive_used, 70);

        // Read the remaining 70 B from cold TCP receive queue verbatim!
        let mut part2 = [0u8; 128];
        assert_eq!(server.try_read_len(s, &mut part2).unwrap(), 70);
        assert_eq!(&part2[..70], &req[30..]);
        assert!(!server.readiness(s).unwrap().readable);
        assert_eq!(
            server.connections[s.slot()].value.as_ref().unwrap().read_cursor,
            cursor_before + 100
        );
        assert_eq!(server.transport_info(s).unwrap().receive_used, 0);

        // Advance clock so server emits ACK/window update and client drains `unacked == 0`.
        now += us_to_ticks(&server, 20_000);
        server.drive(now, BUDGET).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);
    }

    #[test]
    fn boundary_3_2b_1024_inflight_full_1025th_cold_fallback_zero_loss() {
        let (mut client, mut server, c, s, _to_server, _to_client, mut now) =
            make_graduated_eth_pair(
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 262_144;
                    cfg.tcp.connection.send_capacity = 262_144;
                },
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 262_144;
                    cfg.tcp.connection.send_capacity = 262_144;
                    cfg.tcp.autocorking = false;
                },
                false,
                7202,
            );
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let st0 = server.fast_path_stats();

        // Fill all `FAST_PATH_MAX_PIPE_FLIGHT == 1,024` fast-path in-flight slots with
        // unique 12 B replies (`1,024 * 12 = 12,288 B < IW10 = 14,480 B`) without
        // letting `client` ACK yet!
        const MAX_FLIGHT: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
        const PAYLOAD_LEN: usize = 12;
        let mut expected = Vec::with_capacity((MAX_FLIGHT + 1) * PAYLOAD_LEN);
        let make_msg = |idx: usize| -> [u8; PAYLOAD_LEN] {
            let mut m = [0u8; PAYLOAD_LEN];
            m[..4].copy_from_slice(&(idx as u32).to_be_bytes());
            for (j, b) in m[4..].iter_mut().enumerate() {
                *b = ((idx * 17 + j * 13 + 5) & 0xff) as u8;
            }
            m
        };

        for idx in 0..MAX_FLIGHT {
            let msg = make_msg(idx);
            expected.extend_from_slice(&msg);
            let (w, _) = server.write_turn(s, &msg, true, || now).unwrap();
            assert_eq!(w, PAYLOAD_LEN);
        }

        let st_full = server.fast_path_stats();
        assert_eq!(
            st_full.retx_ring_live as usize, MAX_FLIGHT,
            "all 1,024 fast-path in-flight slots must be occupied"
        );
        assert_eq!(
            (st_full.tx_fast_writes - st0.tx_fast_writes) as usize,
            MAX_FLIGHT
        );
        assert_eq!(
            (st_full.tx_fast_wire_packets - st0.tx_fast_wire_packets) as usize,
            MAX_FLIGHT
        );
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "connection must stay RPC_FAST_OK up through the 1,024th in-flight reply"
        );

        // 1,025th reply MUST cleanly fall back to cold TCP with zero loss!
        let msg_1025 = make_msg(MAX_FLIGHT);
        expected.extend_from_slice(&msg_1025);
        let (w_1025, _) = server.write_turn(s, &msg_1025, true, || now).unwrap();
        assert_eq!(w_1025, PAYLOAD_LEN);
        assert_eq!(server.fast_path_stats().retx_ring_live, 0);
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "1,025th in-flight reply must demote cleanly to cold TCP"
        );

        // Resume client: read ALL 1,025 replies verbatim and drain cumulative ACK to `unacked == 0`.
        let mut got = Vec::with_capacity(expected.len());
        let mut buf = [0u8; 4096];
        for _ in 0..128 {
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            now += us_to_ticks(&server, 5_000);
            server.drive(now, BUDGET).unwrap();
            if got.len() == expected.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        assert_eq!(
            server.transport_info(s).unwrap().unacked,
            0,
            "cumulative ACK must drain all 1,025 flights to unacked == 0"
        );
    }

    #[test]
    fn boundary_3_2c_close_with_pending_tx_and_live_flights_orders_fin_after_payload() {
        let (mut client, mut server, c, s, _to_server, to_client, mut now) =
            make_graduated_eth_pair(
                |_| {},
                |cfg| {
                    cfg.tcp.autocorking = true;
                },
                true,
                7203,
            );
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let st0 = server.fast_path_stats();

        // 1. Live fast flight #1 leaves immediately on wire (`retx_ring_live == 1`).
        let flight1 = b"FLIGHT-1-LIVE-FAST";
        let (w1, _) = server.write_turn(s, flight1, true, || now).unwrap();
        assert_eq!(w1, flight1.len());
        assert_eq!(server.fast_path_stats().retx_ring_live, 1);
        assert_eq!(server.fast_path_stats().tx_fast_writes - st0.tx_fast_writes, 1);
        assert_eq!(
            server.fast_path_stats().tx_fast_wire_packets - st0.tx_fast_wire_packets,
            1
        );

        // 2. Reply #2 is autocorked into `pending_tx` while flight #1 is still live!
        let pending2 = b"PENDING-TX-AUTOCORKED-TAIL";
        let (w2, _) = server.write_turn(s, pending2, true, || now).unwrap();
        assert_eq!(w2, pending2.len());
        assert_eq!(server.fast_path_pending_tx_bytes(s, core_slot), pending2.len());
        assert_eq!(server.fast_path_stats().retx_ring_live, 1);

        // 3. Call `close(s)` while BOTH live fast flight #1 AND autocorked `pending_tx` #2 exist!
        server.close(s).unwrap();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();

        // Inspect EVERY emitted wire frame in `to_client` before feeding them to `client`:
        // verify FIN is strictly ordered AFTER all `flight1.len() + pending2.len()` payload bytes!
        let mut base_seq: Option<u32> = None;
        let mut max_payload_offset = 0u32;
        let mut fin_offset: Option<u32> = None;
        for f in to_client.borrow().iter() {
            if let Some((seq, flags, payload)) = parse_eth_ipv4_tcp(f) {
                let base = *base_seq.get_or_insert(seq);
                let rel_start = seq.wrapping_sub(base);
                let rel_end = rel_start.wrapping_add(payload.len() as u32);
                if !payload.is_empty() {
                    max_payload_offset = max_payload_offset.max(rel_end);
                }
                if (flags & 0x01) != 0 {
                    fin_offset = Some(rel_end);
                }
            }
        }
        let expected_total = (flight1.len() + pending2.len()) as u32;
        assert_eq!(
            max_payload_offset, expected_total,
            "wire must carry all flight1 + pending_tx bytes"
        );
        assert_eq!(
            fin_offset,
            Some(expected_total),
            "FIN sequence number must be strictly ordered after all payload bytes"
        );

        // 4. Drive client and verify full payload arrives verbatim followed immediately by `Eof`!
        let mut expected = Vec::new();
        expected.extend_from_slice(flight1);
        expected.extend_from_slice(pending2);
        let mut got = Vec::new();
        let mut saw_eof = false;
        let mut buf = [0u8; 256];
        for _ in 0..16 {
            client.drive(now, BUDGET).unwrap();
            loop {
                match client.try_read(c, &mut buf) {
                    Ok(ReadOutcome::Data { len, .. }) => got.extend_from_slice(&buf[..len]),
                    Ok(ReadOutcome::Eof) => {
                        saw_eof = true;
                        break;
                    }
                    Ok(ReadOutcome::EmptyBuffer) | Err(Error::WouldBlock(_)) => break,
                    Err(e) => panic!("unexpected client read error: {e:?}"),
                }
            }
            if saw_eof {
                break;
            }
            now += us_to_ticks(&server, 5_000);
            server.drive(now, BUDGET).unwrap();
        }
        assert_eq!(got, expected);
        assert!(
            saw_eof,
            "client must observe clean Eof strictly after full payload"
        );
    }

    #[test]
    fn audit_306_spoofed_out_of_window_icmpv4_ptb_ignored_and_never_overwrites_retained_ptb() {
        let to_server = Queue::default();
        let to_client = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut server_cfg = make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        let mut pmtud = ntcp::PmtudConfig::new(1500);
        pmtud.policy.search_aging = ntcp::SearchAging::Infinity;
        server_cfg.tcp.connection.pmtud = Some(pmtud);

        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [81; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            server_cfg,
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [82; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7204, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7204)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        // Graduate with zero prior cold TX chunks so `SharedBufferMemory` saturation
        // cleanly blocks cold `SendBuffer` handoff allocation.
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut b = [0u8; 32];
        client.try_write(c, b"w", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.try_read_len(s, &mut b).unwrap(), 1);
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, b"ok", now).unwrap().unwrap(),
            2
        );
        server.flush_fast_path_tx().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut b).unwrap(), 2);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        server
            .drive(now, WorkBudget::new(0, 16, 16, 16))
            .unwrap();
        to_client.borrow_mut().clear();

        let core_id = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core_id.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Emit one 1,400 B fast flight, capture its exact wire frame, and drop it.
        let payload = [0x42u8; 1_400];
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, &payload, now).unwrap().unwrap(),
            payload.len()
        );
        server.flush_fast_path_tx().unwrap();
        let dropped_wire = to_client.borrow_mut().pop_front().unwrap();

        // Build a spoofed copy of `dropped_wire` with an out-of-window TCP seq (`seq + 100_000`).
        let mut spoofed_wire = dropped_wire.clone();
        let q_ihl = usize::from(spoofed_wire[14] & 0x0f) * 4;
        let tcp_seq_off = 14 + q_ihl + 4;
        let orig_seq = u32::from_be_bytes([
            spoofed_wire[tcp_seq_off],
            spoofed_wire[tcp_seq_off + 1],
            spoofed_wire[tcp_seq_off + 2],
            spoofed_wire[tcp_seq_off + 3],
        ]);
        spoofed_wire[tcp_seq_off..tcp_seq_off + 4]
            .copy_from_slice(&orig_seq.wrapping_add(100_000).to_be_bytes());

        // 1. Off-path spoofed out-of-window PTB (MTU 68) on an active fast flow:
        //    MUST NOT demote `FAST_PATH_OK` or lower `current_mtu`!
        let spoofed_ptb_68 = build_eth_icmpv4_ptb_frame(
            SERVER_MAC,
            CLIENT_MAC,
            [10, 99, 0, 254],
            [10, 99, 0, 2],
            68,
            &spoofed_wire,
        );
        to_server.borrow_mut().push_back(spoofed_ptb_68.clone());

        // Also inject an RFC 6633 ICMPv4 Type 4 (Source Quench) quoting the real
        // in-window flight: MUST NOT demote `FAST_PATH_OK`!
        let mut source_quench = build_eth_icmpv4_ptb_frame(
            SERVER_MAC,
            CLIENT_MAC,
            [10, 99, 0, 254],
            [10, 99, 0, 2],
            0,
            &dropped_wire,
        );
        source_quench[34] = 4; // ICMP Type 4 = Source Quench
        source_quench[35] = 0;
        source_quench[36] = 0;
        source_quench[37] = 0;
        let sq_csum = ipv4_checksum_generic(&source_quench[34..]);
        source_quench[36..38].copy_from_slice(&sq_csum.to_be_bytes());
        to_server.borrow_mut().push_back(source_quench);

        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok() && h.has_flight()),
            "spoofed out-of-window PTB and RFC 6633 Source Quench must NOT demote active RPC_FAST_OK flow"
        );
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1500
        );

        // 2. Saturate `SharedBufferMemory` -> inject legitimate in-window PTB (1280)
        //    followed by spoofed out-of-window PTB with SMALLER MTU (68):
        //    spoofed MTU 68 MUST NOT overwrite the legitimately retained 1280 PTB!
        let base_bytes = server.endpoint.buffer_bytes();
        let tight = ntcp::BufferMemory {
            low: base_bytes + 512,
            pressure: base_bytes + 1_024,
            high: base_bytes + 2_048,
        };
        let shared = ntcp::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        server.endpoint.share_buffer_memory(&shared, 0).unwrap();

        let valid_ptb_1280 = build_eth_icmpv4_ptb_frame(
            SERVER_MAC,
            CLIENT_MAC,
            [10, 99, 0, 254],
            [10, 99, 0, 2],
            1280,
            &dropped_wire,
        );
        to_server.borrow_mut().push_back(valid_ptb_1280);
        to_server.borrow_mut().push_back(spoofed_ptb_68);

        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        assert!(server.is_fast_path_handoff_pending(core_slot));
        assert!(server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(core_slot));
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1500
        );

        // 3. Release memory pressure -> retry replays the legitimate 1280 PTB
        //    (NOT overwritten by spoofed MTU 68!), lowering current_mtu to 1280!
        server.endpoint.leave_buffer_memory();
        now += us_to_ticks(&server, 1_000);
        server.drive(now, BUDGET).unwrap();
        assert!(!server.is_fast_path_handoff_pending(core_slot));
        assert!(!server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(core_slot));
        assert_eq!(
            server
                .endpoint
                .path_mtu_info(core_id)
                .unwrap()
                .unwrap()
                .current_mtu,
            1280,
            "spoofed out-of-window MTU 68 must never overwrite legitimate retained 1280 PTB"
        );
    }

    fn ipv4_checksum_generic(bytes: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < bytes.len() {
            sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        if i < bytes.len() {
            sum += u32::from(bytes[i]) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn audit_312_push_blocked_handoff_returns_ok_tx_blocked_and_write_turn_returns_wouldblock() {
        let to_server = Queue::default();
        let to_client = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [91; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [92; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7212, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7212)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        // Graduate with zero prior cold TX chunks so `SharedBufferMemory` saturation
        // cleanly blocks cold `SendBuffer` handoff allocation.
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut b = [0u8; 64];
        client.try_write(c, b"w", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(server.try_read_len(s, &mut b).unwrap(), 1);
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, b"ok", now).unwrap().unwrap(),
            2
        );
        server.flush_fast_path_tx().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut b).unwrap(), 2);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        server
            .drive(now, WorkBudget::new(0, 16, 16, 16))
            .unwrap();
        to_client.borrow_mut().clear();

        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Emit one live 64 B fast flight, capture & drop wire frame.
        let flight = [0x5Au8; 64];
        let _ = server.drive_fast_path(now, 8, &mut ready).unwrap();
        server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            server.try_write_fast_path(s, &flight, now).unwrap().unwrap(),
            flight.len()
        );
        server.flush_fast_path_tx().unwrap();
        to_client.borrow_mut().clear();

        // Saturate `SharedBufferMemory` so `sync_fast_path_conn_to_cold` returns `false`.
        let base_bytes = server.endpoint.buffer_bytes();
        let tight = ntcp::BufferMemory {
            low: base_bytes + 512,
            pressure: base_bytes + 1_024,
            high: base_bytes + 2_048,
        };
        let shared = ntcp::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        server.endpoint.share_buffer_memory(&shared, 0).unwrap();

        // Trigger handoff refusal so `s` has `handoff_pending == true` & `!fast_ok()`.
        assert!(matches!(
            server.write_turn(s, b"blocked-write", true, || now),
            Err(Error::WouldBlock(BlockReason::SendBuffer))
        ));
        assert!(server.is_fast_path_handoff_pending(core_slot));
        assert!(!server.is_stopped());

        // `#312` P0 contract: `Network::push` MUST return `Ok(PushReport { transmitted: 0,
        // tx_blocked: true, more: false, more_work: true })` and leave the network running
        // (NEVER `Err(Error::NoMemory)` on a running network!).
        let rep = server.push(s, now).unwrap();
        assert_eq!(rep.transmitted, 0);
        assert!(rep.tx_blocked);
        assert!(!rep.more);
        assert!(rep.more_work);
        assert!(!server.is_stopped());

        // Backwards clock on blocked `push` still reports `TimeWentBackwards` without stopping!
        assert!(matches!(
            server.push(s, now.saturating_sub(1)),
            Err(Error::TimeWentBackwards)
        ));
        assert!(!server.is_stopped());

        // Release memory pressure -> `drive()` + `push()` recover cleanly and deliver `flight`!
        server.endpoint.leave_buffer_memory();
        now += us_to_ticks(&server, 5_000);
        server.drive(now, BUDGET).unwrap();
        assert!(!server.is_fast_path_handoff_pending(core_slot));
        let rep_ok = server.push(s, now).unwrap();
        assert!(!rep_ok.tx_blocked);
        assert!(!server.is_stopped());

        // Also deliver the retransmitted `flight` to client after RTO/TLP to verify zero loss.
        let mut got = Vec::new();
        for _ in 0..20 {
            now += us_to_ticks(&server, 50_000);
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut b) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&b[..n]);
            }
            if got.len() == flight.len() {
                break;
            }
        }
        assert_eq!(got, &flight);
    }

    #[test]
    fn audit_328_async_deferred_immediate_ack_piggybacks_on_reply_and_emits_if_unreplied() {
        let (mut client, mut server, c, s, _to_server, to_client, mut now) =
            make_graduated_eth_pair(|_| {}, |_| {}, true, 7228);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        let imm_before = server.fast_path_stats().fast_immediate_acks;
        let mut buf = [0u8; 256];

        // --- Part A: Async (`NextPoll`) reply piggybacks immediate ACK (0 pure ACKs!) ---
        client.write_turn(c, b"pipe-1", true, || now).unwrap();
        client.write_turn(c, b"pipe-2", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        let rep = server.drive(now, BUDGET).unwrap();
        // Deferred on async device: 0 wire TX during `drive()`, `more_work == true`,
        // `next_deadline() == Some(now)`, and `fast_immediate_acks` unchanged!
        assert_eq!(rep.received, 2);
        assert_eq!(rep.transmitted, 0);
        assert!(to_client.borrow().is_empty());
        assert!(rep.more_work);
        assert_eq!(server.next_deadline(), Some(server.now()));
        assert_eq!(server.fast_path_stats().fast_immediate_acks, imm_before);

        // Read both requests and write a reply in the same poll turn: reply piggybacks ACK!
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 12);
        assert_eq!(&buf[..12], b"pipe-1pipe-2");
        let (w, pushed) = server.write_turn(s, b"piggy-ok", true, || now).unwrap();
        assert_eq!(w, 8);
        assert_eq!(pushed.unwrap().1.unwrap().transmitted, 1);
        assert_eq!(to_client.borrow().len(), 1);
        // Next `drive()` emits ZERO standalone pure ACKs because the reply cleared the bit!
        let rep_after_reply = server.drive(now, BUDGET).unwrap();
        assert_eq!(rep_after_reply.transmitted, 0);
        assert_eq!(server.fast_path_stats().fast_immediate_acks, imm_before);

        // Client receives the reply and sees BOTH pipelined requests acknowledged!
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 8);
        assert_eq!(&buf[..8], b"piggy-ok");
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);
        // Drain client ACK so server returns to idle fast state.
        now += us_to_ticks(&server, 20_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_client.borrow_mut().clear();

        // --- Part B: Async unidirectional receiver (reads without replying) ---
        // MUST report `more_work == true` + `next_deadline() == Some(now)` and emit
        // the RFC 5681 §4.2 pure ACK immediately on the next `drive()`!
        client.write_turn(c, b"uni-01", true, || now).unwrap();
        client.write_turn(c, b"uni-02", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        let rep_u1 = server.drive(now, BUDGET).unwrap();
        assert_eq!(rep_u1.received, 2);
        assert_eq!(rep_u1.transmitted, 0);
        assert!(to_client.borrow().is_empty());
        assert!(rep_u1.more_work);
        assert_eq!(server.next_deadline(), Some(server.now()));
        assert_eq!(server.fast_path_stats().fast_immediate_acks, imm_before);

        // Application reads data without replying; `next_deadline()` stays `Some(now)`.
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 12);
        assert_eq!(&buf[..12], b"uni-01uni-02");
        assert_eq!(server.next_deadline(), Some(server.now()));

        // Next `drive()` immediately emits the standalone RFC 5681 §4.2 pure ACK!
        let rep_u2 = server.drive(now, BUDGET).unwrap();
        assert_eq!(rep_u2.transmitted, 1);
        assert_eq!(to_client.borrow().len(), 1);
        assert_eq!(server.fast_path_stats().fast_immediate_acks, imm_before + 1);
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);
    }

    #[test]
    fn audit_341_small_rx_copybreak_back_to_back_drive64_zero_promote_and_bulk_release() {
        const CONNS: usize = 2 * RX_BURST_MAX;
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 256;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [31; 32],
            0,
        )
        .unwrap();
        let mut server_cfg = make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        server_cfg.tcp.connection.adaptive_ack = false;
        let mut server = Network::new(
            server_cfg,
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll)
                .with_rx_frame_truesize(2048),
            [32; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7241, 256).unwrap();
        let mut clients = Vec::with_capacity(CONNS);
        for _ in 0..CONNS {
            clients.push(
                client
                    .connect(SocketAddr::from(([10, 99, 0, 2], 7241)))
                    .unwrap(),
            );
        }
        let mut now = 0u64;
        let mut servers = Vec::with_capacity(CONNS);
        while servers.len() < CONNS {
            now += 1_000;
            client
                .drive(now, WorkBudget::new(256, 256, 256, 256))
                .unwrap();
            server
                .drive(now, WorkBudget::new(256, 256, 256, 256))
                .unwrap();
            while let Ok(s) = server.accept(listener) {
                servers.push(s);
            }
        }
        let mut buf = [0u8; 256];
        let mut pairs = Vec::with_capacity(CONNS);
        for (idx, &cid) in clients.iter().enumerate() {
            let tag = format!("w{idx:03}");
            client.set_nodelay(cid, true).unwrap();
            client.write_turn(cid, tag.as_bytes(), true, || now).unwrap();
            now += us_to_ticks(&server, 200);
            server.drive(now, BUDGET).unwrap();
            let sid = servers
                .iter()
                .copied()
                .find(|&sid| {
                    server
                        .try_read_len(sid, &mut buf)
                        .is_ok_and(|n| n == 4 && &buf[..n] == tag.as_bytes())
                })
                .expect("server must receive warmup tag");
            server.set_nodelay(sid, true).unwrap();
            server.write_turn(sid, b"ok", true, || now).unwrap();
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 2);
            pairs.push((cid, sid));
        }
        now += us_to_ticks(&server, 250_000);
        client
            .drive(now, WorkBudget::new(256, 256, 256, 256))
            .unwrap();
        server
            .drive(now, WorkBudget::new(256, 256, 256, 256))
            .unwrap();
        to_client.borrow_mut().clear();

        // Enqueue 128 × 64 B (`<= 256 B`) requests across 128 distinct connections.
        let mut expected = Vec::with_capacity(CONNS);
        for (i, &(cid, _)) in pairs.iter().enumerate() {
            let mut msg = [0u8; 64];
            msg[0] = (i & 0xff) as u8;
            msg[1] = ((i >> 8) & 0xff) as u8;
            for (k, b) in msg[2..].iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(k as u8);
            }
            client.write_turn(cid, &msg, true, || now).unwrap();
            expected.push(msg);
        }
        assert_eq!(to_server.borrow().len(), CONNS);

        let promote_before = server_stats.rx_promote_calls.get();
        let released_before = server_stats.rx_released_slots.get();

        // Back-to-back `drive(64)` bursts WITHOUT reading between them!
        let r1 = server
            .drive(now, WorkBudget::new(RX_BURST_MAX, 64, 64, 64))
            .unwrap();
        assert_eq!(r1.received, RX_BURST_MAX);
        assert!(r1.more_work);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, RX_BURST_MAX);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        assert_eq!(server_stats.rx_promote_calls.get(), promote_before);

        let r2 = server
            .drive(now, WorkBudget::new(RX_BURST_MAX, 64, 64, 64))
            .unwrap();
        assert_eq!(r2.received, RX_BURST_MAX);
        assert!(r2.more_work);
        {
            let fast_path = server.fast_path.as_ref().unwrap();
            assert_eq!(fast_path.active_fast_rx_live, RX_BURST_MAX);
            assert_eq!(fast_path.pending_fast_rx_count, RX_BURST_MAX);
            assert_eq!(
                fast_path.small_rx_pool.free_count(),
                SMALL_RX_SLOTS - RX_BURST_MAX,
                "all 64 burst-1 <= 256 B payloads must copybreak into SmallRxPool"
            );
            assert!(
                pairs
                    .iter()
                    .all(|&(_, sid)| fast_path.pending_fast_rx[sid.slot()].is_empty()),
                "zero RxFrame spillover when SmallRxPool holds all 64 small payloads"
            );
        }
        assert_eq!(
            server_stats.rx_promote_calls.get(),
            promote_before,
            "SmallRxPool copybreak must call ZERO promote_rx_slot"
        );
        assert_eq!(
            server_stats.rx_released_slots.get() - released_before,
            RX_BURST_MAX,
            "all 64 burst-1 mbufs must be bulk-released via release_rx_burst"
        );

        // Drain all 128 connections via standard `try_read_len`: verbatim bytes,
        // zero `promote_rx_slot` calls, and all SmallRxPool slots returned!
        for (i, &(_, sid)) in pairs.iter().enumerate() {
            let n = server.try_read_len(sid, &mut buf).unwrap();
            assert_eq!(n, 64);
            assert_eq!(&buf[..64], &expected[i]);
        }
        assert_eq!(server_stats.rx_promote_calls.get(), promote_before);
        assert_eq!(
            server_stats.rx_released_slots.get() - released_before,
            CONNS
        );
        let fast_path = server.fast_path.as_ref().unwrap();
        assert_eq!(fast_path.active_fast_rx_live, 0);
        assert_eq!(fast_path.pending_fast_rx_count, 0);
        assert_eq!(fast_path.small_rx_pool.free_count(), SMALL_RX_SLOTS);
    }

    #[test]
    fn audit_341_small_rx_coalesce_spillover_partial_read_read_frames_and_oom_handoff_retry() {
        let (mut client, mut server, c, s, server_stats, to_server) = make_pair();
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_nodelay(s, true).unwrap();
        client.set_nodelay(c, true).unwrap();
        now += us_to_ticks(&server, 1_000);
        server.push(s, now).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        let _ = to_server;

        // --- Part A: In-place coalesced append (2×100 B = 200 B <= 256 B) +
        // spillover (3rd 100 B -> pending_fast_rx) + 4th 100 B live in fast_rx_slots ---
        let p0 = [0x11u8; 100];
        let p1 = [0x22u8; 100];
        let p2 = [0x33u8; 100];
        let p3 = [0x44u8; 100];
        let mut exp_a = Vec::with_capacity(400);
        for seg in [&p0, &p1, &p2, &p3] {
            exp_a.extend_from_slice(seg);
            client.write_turn(c, seg, true, || now).unwrap();
        }
        let promote_a0 = server_stats.rx_promote_calls.get();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        {
            let fast_path = server.fast_path.as_ref().unwrap();
            let entry = fast_path.small_rx[s.slot()];
            assert!(entry.is_active());
            assert_eq!(entry.len(), 200, "segs 0+1 must coalesce in-place into one 256 B slot");
            assert_eq!(entry.segs, 2);
            assert_eq!(fast_path.pending_fast_rx[s.slot()].frames.len(), 1);
            assert_eq!(fast_path.pending_fast_rx[s.slot()].bytes, 100);
            assert_eq!(fast_path.pending_fast_rx_count, 1);
            assert_eq!(fast_path.active_fast_rx_live, 1);
            assert_eq!(fast_path.small_rx_pool.free_count(), SMALL_RX_SLOTS - 1);
        }
        assert_eq!(
            server_stats.rx_promote_calls.get() - promote_a0,
            1,
            "only the spilled 3rd segment (200+100 > 256) may call promote_rx_slot"
        );
        // Partial reads spanning `small_rx` -> `pending_fast_rx` -> `fast_rx_slots`!
        let mut got_a = Vec::new();
        for chunk in [50usize, 170, 110, 70] {
            let mut tmp = vec![0u8; chunk];
            assert_eq!(server.try_read_len(s, &mut tmp).unwrap(), chunk);
            got_a.extend_from_slice(&tmp);
        }
        assert_eq!(got_a, exp_a);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
        assert_eq!(
            server.fast_path.as_ref().unwrap().small_rx_pool.free_count(),
            SMALL_RX_SLOTS
        );
        // Reply & settle back to idle fast state.
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        let mut tmp = [0u8; 64];
        assert_eq!(client.try_read_len(c, &mut tmp).unwrap(), 2);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        // --- Part B: `try_read_frames` pops coalesced `small_rx` FIRST, then
        // `pending_fast_rx`, then `fast_rx_slots` in strict FIFO order! ---
        let f0 = [0xA1u8; 80];
        let f1 = [0xB2u8; 80];
        let f2 = [0xC3u8; 120];
        let f3 = [0xD4u8; 120];
        let mut exp_b = Vec::with_capacity(400);
        for seg in [f0.as_slice(), f1.as_slice(), f2.as_slice(), f3.as_slice()] {
            exp_b.extend_from_slice(seg);
            client.write_turn(c, seg, true, || now).unwrap();
        }
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().small_rx[s.slot()].len(), 160);
        assert_eq!(
            server.fast_path.as_ref().unwrap().pending_fast_rx[s.slot()].frames.len(),
            1
        );
        let mut frames = [None, None, None, None];
        let outcome = server.try_read_frames(s, &mut frames).unwrap();
        let (cnt, bytes) = match outcome {
            crate::ReadFramesOutcome::Data { frames, bytes, .. } => (frames, bytes),
            other => panic!("expected Data from try_read_frames, got {other:?}"),
        };
        assert_eq!(cnt, 3);
        assert_eq!(bytes, 400);
        let mut got_b = Vec::with_capacity(400);
        for f in frames[..cnt].iter().flatten() {
            got_b.extend_from_slice(f.as_slice());
        }
        assert_eq!(got_b, exp_b);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        assert_eq!(
            server.fast_path.as_ref().unwrap().small_rx_pool.free_count(),
            SMALL_RX_SLOTS
        );
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut tmp).unwrap(), 2);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        // --- Part C: OOM-blocked cold handoff + retry with BOTH `small_rx` (128 B)
        // AND spilled `pending_fast_rx` (200 B) AND active `fast_rx_slots` (50 B) ---
        let h0 = [0x51u8; 64];
        let h1 = [0x52u8; 64];
        let h2 = [0x53u8; 200];
        let h3 = [0x54u8; 50];
        let mut exp_c = Vec::with_capacity(378);
        for seg in [h0.as_slice(), h1.as_slice(), h2.as_slice(), h3.as_slice()] {
            exp_c.extend_from_slice(seg);
            client.write_turn(c, seg, true, || now).unwrap();
        }
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().small_rx[s.slot()].len(), 128);
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx[s.slot()].bytes, 200);
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 1);

        // Queue > 4 KiB of live fast TX flights so cold handoff must allocate new
        // `SendBuffer` memory from `SharedBufferMemory` and hits `HandoffOutcome::Blocked`.
        let tx_chunk = [0x99u8; 1_000];
        for _ in 0..5 {
            assert_eq!(
                server.try_write_fast_path(s, &tx_chunk, now).unwrap().unwrap(),
                tx_chunk.len()
            );
        }
        server.flush_fast_path_tx().unwrap();

        let base_bytes = server.endpoint.buffer_bytes();
        let tight = ntcp::BufferMemory {
            low: base_bytes + 512,
            pressure: base_bytes + 1_024,
            high: base_bytes + 2_048,
        };
        let shared = ntcp::SharedBufferMemory::new(2, Some(tight), 1).unwrap();
        server.endpoint.share_buffer_memory(&shared, 0).unwrap();

        assert!(
            !server.sync_conn_fast_state_to_cold(core_slot).unwrap(),
            "tight SharedBufferMemory must block cold handoff"
        );
        assert!(server.is_fast_path_handoff_pending(core_slot));
        {
            let fast_path = server.fast_path.as_ref().unwrap();
            assert!(!fast_path.small_rx[s.slot()].is_active());
            assert_eq!(fast_path.small_rx_pool.free_count(), SMALL_RX_SLOTS);
            assert_eq!(fast_path.pending_fast_rx_count, 1);
            assert_eq!(fast_path.pending_fast_rx[s.slot()].bytes, 378);
        }
        // Partial read of 70 B even while cold handoff is blocked preserves strict FIFO order!
        let mut head70 = [0u8; 70];
        assert_eq!(server.try_read_len(s, &mut head70).unwrap(), 70);
        assert_eq!(&head70, &exp_c[..70]);

        // Release memory pressure -> next `drive()` retries handoff cleanly and
        // delivers remaining 308 B from cold TCP in strict FIFO order!
        server.endpoint.leave_buffer_memory();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert!(!server.is_fast_path_handoff_pending(core_slot));
        assert_eq!(server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
        let mut got_c = [0u8; 512];
        let n = server.try_read_len(s, &mut got_c).unwrap();
        assert_eq!(n, 308);
        assert_eq!(&got_c[..n], &exp_c[70..]);
    }

    #[test]
    fn audit_341_payload_over_256b_stays_zero_copy_promote_rx_slot() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [41; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
                .with_rx_frame_truesize(2048),
            [42; 32],
            0,
        )
        .unwrap();
        let listener = server.listen(7242, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], 7242)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();
        let mut buf = [0u8; 512];
        client.write_turn(c, b"hi", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 2);
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 2);
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        // Send a 300 B (> 256 B) payload and promote via `drive(receive = 0)`.
        let large: Vec<u8> = (0..300usize).map(|i| (i * 7 + 3) as u8).collect();
        client.write_turn(c, &large, true, || now).unwrap();
        now += us_to_ticks(&server, 500);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path.as_ref().unwrap().active_fast_rx_live, 1);

        let promote_before = server_stats.rx_promote_calls.get();
        now += us_to_ticks(&server, 500);
        server
            .drive(now, WorkBudget::new(0, 64, 64, 64))
            .unwrap();
        assert_eq!(
            server_stats.rx_promote_calls.get(),
            promote_before + 1,
            "> 256 B payloads MUST remain zero-copy promote_rx_slot"
        );
        {
            let fast_path = server.fast_path.as_ref().unwrap();
            assert!(!fast_path.small_rx[s.slot()].is_active());
            assert_eq!(fast_path.small_rx_pool.free_count(), SMALL_RX_SLOTS);
            assert_eq!(fast_path.pending_fast_rx_count, 1);
            assert_eq!(fast_path.pending_fast_rx[s.slot()].frames.len(), 1);
            assert_eq!(fast_path.pending_fast_rx[s.slot()].bytes, 300);
        }
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(n, 300);
        assert_eq!(&buf[..n], large.as_slice());
    }

    // -------------------------------------------------------------------------
    // General-Purpose Bulk / Multi-Segment / GSO Ethernet Fast-Path Suite
    // -------------------------------------------------------------------------

    fn make_eth_bulk_pair(
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
        tso_caps: Option<ntcp_io::TcpSegmentationCapabilities>,
        port: u16,
    ) -> (
        Network<MockBurstIo>,
        Network<MockBurstIo>,
        ConnId,
        ConnId,
        Rc<BurstStats>,
        Queue,
        Queue,
        u64,
    ) {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_base = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.receive_capacity = 262_144;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client_cfg = make_base([10, 99, 0, 1], CLIENT_MAC, SERVER_MAC);
        configure_client(&mut client_cfg);
        let mut server_cfg = make_base([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC);
        configure_server(&mut server_cfg);

        let mut server_io = MockBurstIo::new(&to_server, &to_client, server_stats.clone());
        if let Some(caps) = tso_caps {
            server_io = server_io.with_tso(caps);
        }
        let mut client = Network::new(
            client_cfg,
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [11; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(server_cfg, server_io, [12; 32], 0).unwrap();

        let listener = server.listen(port, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 99, 0, 2], port)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000);
        };
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "established Ethernet connection must graduate immediately without short-I/O warmup"
        );
        (client, server, c, s, server_stats, to_server, to_client, now)
    }

    fn default_bulk_tso_caps(allow_psh: bool) -> ntcp_io::TcpSegmentationCapabilities {
        ntcp_io::TcpSegmentationCapabilities {
            max_aggregate_len: 65_535,
            max_segments: 45,
            max_wire_bytes: 65_535,
            local_ip_mtu: 1500,
            allow_psh,
            allow_cwr: false,
        }
    }

    fn drive_bulk_transfer(
        server: &mut Network<MockBurstIo>,
        client: &mut Network<MockBurstIo>,
        s: ConnId,
        c: ConnId,
        payload: &[u8],
        now: &mut u64,
        step_us: u64,
    ) -> Vec<u8> {
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(payload.len());
        let mut buf = [0u8; 16_384];
        for _ in 0..400 {
            while sent < payload.len() {
                match server.try_write(s, &payload[sent..], WriteOptions::default()) {
                    Ok(w) => {
                        sent += w.accepted;
                        if w.accepted == 0 {
                            break;
                        }
                    }
                    Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                    Err(e) => panic!("unexpected bulk server write error: {e:?}"),
                }
            }
            let _ = server.push(s, *now);
            server.drive(*now, BUDGET).unwrap();
            client.drive(*now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if sent == payload.len()
                && got.len() == payload.len()
                && server.transport_info(s).unwrap().unacked == 0
            {
                break;
            }
            *now += us_to_ticks(server, step_us);
        }
        assert_eq!(sent, payload.len());
        assert_eq!(got, payload);
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);
        got
    }

    #[test]
    fn eth_bulk_fast_path_1_gso_tso_allow_psh_true_and_false_no_oscillation() {
        for allow_psh in [true, false] {
            let (mut client, mut server, c, s, server_stats, _to_server, _to_client, mut now) =
                make_eth_bulk_pair(
                    |_| {},
                    |_| {},
                    Some(default_bulk_tso_caps(allow_psh)),
                    if allow_psh { 7401 } else { 7402 },
                );
            let core_slot =
                server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            let payload: Vec<u8> = (0..65_536usize)
                .map(|i| ((i.wrapping_mul(37) + 13) & 0xff) as u8)
                .collect();

            drive_bulk_transfer(&mut server, &mut client, s, c, &payload, &mut now, 1_000);

            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                "allow_psh={allow_psh}: bulk TSO stream must remain FAST_PATH_OK"
            );
            assert_eq!(
                server_stats.flow_mark_installs.get(),
                1,
                "allow_psh={allow_psh}: bulk stream must graduate once with zero oscillation"
            );
            let st = server.fast_path_stats();
            assert!(st.tx_fast_writes > 0);
            assert!(
                st.tx_fast_wire_packets >= 40,
                "allow_psh={allow_psh}: expected >=40 fast-path wire segments, got {}",
                st.tx_fast_wire_packets
            );
            assert_eq!(
                st.total_tx_core_fallbacks(),
                0,
                "allow_psh={allow_psh}: clean bulk TSO must incur zero TX core fallbacks"
            );
            assert_eq!(
                st.total_rx_core_fallbacks(),
                0,
                "allow_psh={allow_psh}: clean bulk ACKs must incur zero RX core fallbacks"
            );
            assert!(
                server.counters().segmented >= 1 && server_stats.tso_calls.get() >= 1,
                "allow_psh={allow_psh}: expected fast-path GSO/TSO offloads"
            );
            assert!(server_stats.tso_segments.get() >= 30);
        }
    }

    #[test]
    fn eth_bulk_fast_path_2_loss_and_sack_recovery_regraduates() {
        let (mut client, mut server, c, s, server_stats, _to_server, to_client, mut now) =
            make_eth_bulk_pair(
                |cfg| cfg.tcp.connection.sack = true,
                |cfg| cfg.tcp.connection.sack = true,
                Some(default_bulk_tso_caps(true)),
                7403,
            );
        assert!(server.transport_info(s).unwrap().sack_negotiated);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let payload: Vec<u8> = (0..32_768usize)
            .map(|i| ((i.wrapping_mul(19) + 5) & 0xff) as u8)
            .collect();

        // Push initial bulk TSO burst onto the wire on `FAST_PATH_OK`.
        let mut sent = server
            .try_write(s, &payload, WriteOptions::default())
            .unwrap()
            .accepted;
        server.push(s, now).unwrap();
        let st_burst = server.fast_path_stats();
        assert!(st_burst.tx_fast_writes >= 1);
        assert!(st_burst.tx_fast_wire_packets >= 8);
        assert!(server.counters().segmented >= 1);
        assert!(server_stats.tso_calls.get() >= 1);
        assert!(st_burst.retx_ring_live >= 8);
        assert!(to_client.borrow().len() >= 8);

        // Drop 2 interior Ethernet frames (#2 and #5) so peer generates SACK blocks.
        let frames: Vec<_> = to_client.borrow_mut().drain(..).collect();
        for (i, frame) in frames.into_iter().enumerate() {
            if i != 2 && i != 5 {
                to_client.borrow_mut().push_back(frame);
            }
        }

        let mut got = Vec::with_capacity(payload.len());
        let mut buf = [0u8; 16_384];
        let mut saw_sacked = false;
        for _ in 0..200 {
            now += us_to_ticks(&server, 2_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if sent < payload.len()
                && let Ok(w) = server.try_write(s, &payload[sent..], WriteOptions::default())
            {
                sent += w.accepted;
            }
            let _ = server.push(s, now);
            server.drive(now, BUDGET).unwrap();
            if server.transport_info(s).unwrap().sacked > 0 {
                saw_sacked = true;
            }
            if sent == payload.len()
                && got.len() == payload.len()
                && server.transport_info(s).unwrap().unacked == 0
            {
                break;
            }
        }
        assert_eq!(got, payload);
        assert!(saw_sacked, "bulk interior drops must trigger SACK scoreboard");
        assert!(server.transport_info(s).unwrap().total_retrans >= 2);
        assert!(
            server.fast_path_stats().total_rx_core_fallbacks() > 0,
            "SACK arrival on fast bulk flow must fall back cleanly to cold SACK/RACK"
        );

        // Follow-up 16 KiB bulk transfer must re-graduate and run back on `FAST_PATH_OK`!
        let st_before = server.fast_path_stats();
        let seg_before = server.counters().segmented;
        let payload2: Vec<u8> = (0..16_384usize).map(|i| ((i * 23 + 1) & 0xff) as u8).collect();
        drive_bulk_transfer(&mut server, &mut client, s, c, &payload2, &mut now, 1_000);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "bulk connection must re-graduate onto FAST_PATH_OK after SACK recovery"
        );
        let st_after = server.fast_path_stats();
        assert!(st_after.tx_fast_wire_packets > st_before.tx_fast_wire_packets + 8);
        assert!(server.counters().segmented > seg_before);
    }

    #[test]
    fn eth_bulk_fast_path_3_ooo_bulk_arrival_fallback_and_regraduation() {
        let (mut client, mut server, c, s, _server_stats, to_server, _to_client, mut now) =
            make_eth_bulk_pair(|_| {}, |_| {}, Some(default_bulk_tso_caps(true)), 7404);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        // Client streams 16 KiB bulk burst over Ethernet; reorder the first 5 wire frames.
        let bulk_rx: Vec<u8> = (0..16_384usize).map(|i| ((i * 41 + 9) & 0xff) as u8).collect();
        let mut sent = client
            .try_write(c, &bulk_rx, WriteOptions::default())
            .unwrap()
            .accepted;
        client.push(c, now).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert!(to_server.borrow().len() >= 5);

        let frames: Vec<_> = to_server.borrow_mut().drain(..).collect();
        for &idx in &[2usize, 3, 4, 0, 1] {
            to_server.borrow_mut().push_back(frames[idx].clone());
        }
        for frame in frames.into_iter().skip(5) {
            to_server.borrow_mut().push_back(frame);
        }

        let rx_fb_before = server.fast_path_stats().total_rx_core_fallbacks();
        let mut got_rx = Vec::with_capacity(bulk_rx.len());
        let mut buf = [0u8; 16_384];
        for _ in 0..100 {
            now += us_to_ticks(&server, 2_000);
            server.drive(now, BUDGET).unwrap();
            while let Ok(n) = server.try_read_len(s, &mut buf) {
                if n == 0 {
                    break;
                }
                got_rx.extend_from_slice(&buf[..n]);
            }
            if sent < bulk_rx.len()
                && let Ok(w) = client.try_write(c, &bulk_rx[sent..], WriteOptions::default())
            {
                sent += w.accepted;
            }
            let _ = client.push(c, now);
            client.drive(now, BUDGET).unwrap();
            if sent == bulk_rx.len()
                && got_rx.len() == bulk_rx.len()
                && client.transport_info(c).unwrap().unacked == 0
            {
                break;
            }
        }
        assert_eq!(got_rx, bulk_rx);
        assert!(
            server.fast_path_stats().total_rx_core_fallbacks() > rx_fb_before,
            "OOO bulk Ethernet frames must fall back to cold OOO reassembly"
        );

        // Flush any delayed ACK and confirm follow-up 16 KiB bulk TX runs on `FAST_PATH_OK`.
        now += us_to_ticks(&server, 50_000);
        server.drive(now, BUDGET).unwrap();
        client.drive(now, BUDGET).unwrap();

        let st_before = server.fast_path_stats();
        let bulk_tx: Vec<u8> = (0..16_384usize).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();
        drive_bulk_transfer(&mut server, &mut client, s, c, &bulk_tx, &mut now, 1_000);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert!(server.fast_path_stats().tx_fast_wire_packets > st_before.tx_fast_wire_packets + 8);
    }

    #[test]
    fn eth_bulk_fast_path_4_rto_timeout_promotion_and_regraduation() {
        let (mut client, mut server, c, s, _server_stats, _to_server, to_client, mut now) =
            make_eth_bulk_pair(|_| {}, |_| {}, Some(default_bulk_tso_caps(true)), 7405);
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let payload: Vec<u8> = (0..16_384usize).map(|i| ((i * 29 + 3) & 0xff) as u8).collect();

        // Emit initial bulk TSO window on `FAST_PATH_OK`, then blackhole EVERY frame!
        let mut sent = server
            .try_write(s, &payload, WriteOptions::default())
            .unwrap()
            .accepted;
        server.push(s, now).unwrap();
        let st1 = server.fast_path_stats();
        assert!(st1.tx_fast_wire_packets >= 8);
        assert!(server.counters().segmented >= 1);
        assert!(st1.retx_ring_live >= 8);
        to_client.borrow_mut().clear();

        // Advance past PTO AND RTO while blackholing TLP probe so true RTO fires.
        for _ in 0..16 {
            now += us_to_ticks(&server, 50_000);
            server.drive(now, BUDGET).unwrap();
            if server.endpoint.loss_counters().timeouts >= 1 {
                break;
            }
            to_client.borrow_mut().clear();
        }
        assert!(
            server.fast_path_stats().pto_promotions >= 1,
            "blackholed bulk fast flight must promote via PTO"
        );
        assert!(
            server.endpoint.loss_counters().timeouts >= 1,
            "blackholed bulk flow must trigger real RTO timeout"
        );

        // Re-enable delivery: all 16 KiB must recover and arrive verbatim!
        let mut got = Vec::with_capacity(payload.len());
        let mut buf = [0u8; 16_384];
        for _ in 0..200 {
            now += us_to_ticks(&server, 20_000);
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if sent < payload.len()
                && let Ok(w) = server.try_write(s, &payload[sent..], WriteOptions::default())
            {
                sent += w.accepted;
            }
            let _ = server.push(s, now);
            if sent == payload.len()
                && got.len() == payload.len()
                && server.transport_info(s).unwrap().unacked == 0
            {
                break;
            }
        }
        assert_eq!(got, payload);
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // Follow-up 16 KiB bulk transfer re-graduates back onto `FAST_PATH_OK`!
        let st_before = server.fast_path_stats();
        let payload2: Vec<u8> = (0..16_384usize).map(|i| ((i * 11 + 4) & 0xff) as u8).collect();
        drive_bulk_transfer(&mut server, &mut client, s, c, &payload2, &mut now, 1_000);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "bulk flow must re-graduate onto FAST_PATH_OK after RTO recovery"
        );
        assert!(server.fast_path_stats().tx_fast_wire_packets > st_before.tx_fast_wire_packets + 8);
    }

    #[test]
    fn eth_bulk_fast_path_5_zero_window_persist_and_regraduation() {
        let (mut client, mut server, c, s, _server_stats, _to_server, to_client, mut now) =
            make_eth_bulk_pair(
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 8_192;
                    cfg.tcp.connection.receive_capacity_max = 8_192;
                },
                |_| {},
                Some(default_bulk_tso_caps(true)),
                7406,
            );
        client.set_receive_buffer(c, 8_192).unwrap();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let payload: Vec<u8> = (0..24_576usize).map(|i| ((i * 17 + 6) & 0xff) as u8).collect();

        // Stream 24 KiB without client reading so peer advertises `rwnd == 0`.
        let sent = server
            .try_write(s, &payload, WriteOptions::default())
            .unwrap()
            .accepted;
        assert_eq!(sent, payload.len());
        for _ in 0..8 {
            let _ = server.push(s, now);
            server.drive(now, BUDGET).unwrap();
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
        }
        assert!(server.fast_path_stats().tx_fast_writes > 0);
        assert!(server.fast_path_stats().tx_fast_wire_packets > 0);
        assert!(server.counters().segmented >= 1);
        assert!(server.transport_info(s).unwrap().notsent_bytes > 0);

        // Exercise zero-window persist probes while peer window stays closed.
        to_client.borrow_mut().clear();
        for _ in 0..8 {
            now += us_to_ticks(&server, 250_000);
            server.drive(now, BUDGET).unwrap();
            client.drive(now, BUDGET).unwrap();
        }
        assert!(server.transport_info(s).unwrap().rwnd_limited_us > 0);

        // Drain client buffer -> window reopens -> all 24 KiB arrive verbatim!
        let mut got = Vec::with_capacity(payload.len());
        let mut buf = [0u8; 8_192];
        for _ in 0..64 {
            now += us_to_ticks(&server, 50_000);
            client.drive(now, BUDGET).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            server.drive(now, BUDGET).unwrap();
            if got.len() == payload.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got, payload);
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // Follow-up 16 KiB bulk transfer re-graduates onto `FAST_PATH_OK`!
        let st_before = server.fast_path_stats();
        let payload2: Vec<u8> = (0..16_384usize).map(|i| ((i * 31 + 2) & 0xff) as u8).collect();
        drive_bulk_transfer(&mut server, &mut client, s, c, &payload2, &mut now, 1_000);
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "bulk flow must re-graduate onto FAST_PATH_OK after zero-window persist"
        );
        assert!(server.fast_path_stats().tx_fast_wire_packets > st_before.tx_fast_wire_packets + 8);
    }

    #[test]
    fn eth_bulk_fast_path_6_pacing_and_minshall_nagle_parity() {
        // Part A: General RFC 9937 pacing on `FAST_PATH_OK` (10 MB/s cap, 32 KiB bulk).
        {
            let (mut client, mut server, c, s, _server_stats, _to_server, _to_client, mut now) =
                make_eth_bulk_pair(
                    |_| {},
                    |cfg| {
                        cfg.tcp.connection.pacing = Some(ntcp::PacingConfig {
                            rate_gain_percent: 100,
                            max_bytes_per_second: Some(10_000_000),
                            max_burst_segments: 4,
                            initial_window_burst: false,
                        });
                    },
                    Some(default_bulk_tso_caps(true)),
                    7407,
                );
            let core_slot =
                server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                "paced connection must graduate onto FAST_PATH_OK"
            );

            let payload: Vec<u8> = (0..32_768usize).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
            let start_now = now;
            let mut saw_pacing_deadline = false;
            let mut sent = server
                .try_write(s, &payload, WriteOptions::default())
                .unwrap()
                .accepted;
            assert_eq!(sent, payload.len());
            let mut got = Vec::with_capacity(payload.len());
            let mut buf = [0u8; 16_384];
            for _ in 0..200 {
                let _ = server.push(s, now);
                server.drive(now, BUDGET).unwrap();
                if let Some(dl) = server.next_deadline()
                    && dl > now
                    && dl <= now + us_to_ticks(&server, 5_000)
                {
                    saw_pacing_deadline = true;
                }
                client.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                if sent < payload.len()
                    && let Ok(w) = server.try_write(s, &payload[sent..], WriteOptions::default())
                {
                    sent += w.accepted;
                }
                if got.len() == payload.len() && server.transport_info(s).unwrap().unacked == 0 {
                    break;
                }
                now += us_to_ticks(&server, 200);
            }
            let elapsed_us = (now - start_now) / us_to_ticks(&server, 1).max(1);
            assert_eq!(got, payload);
            assert!(saw_pacing_deadline, "paced fast bulk TX must publish pacing deadlines");
            assert!(
                elapsed_us >= 2_500,
                "32 KiB at 10 MB/s must be paced across >=2.5 ms, elapsed_us={elapsed_us}"
            );
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                "paced bulk stream must stay FAST_PATH_OK without demoting"
            );
            let st = server.fast_path_stats();
            assert!(st.tx_fast_wire_packets >= 20);
            assert_eq!(st.total_tx_core_fallbacks(), 0);
        }

        // Part B: Minshall Nagle (`nodelay = false`) holds second sub-MSS write on fast path
        // until first sub-MSS flight is ACKed or buffered bytes reach >= MSS!
        {
            let (mut client, mut server, c, s, _server_stats, _to_server, _to_client, mut now) =
                make_eth_bulk_pair(|_| {}, |_| {}, None, 7408);
            let core_slot =
                server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            server.set_nodelay(s, false).unwrap();
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            // First sub-MSS write while idle emits immediately on fast path.
            let m1 = [0x11u8; 100];
            let m2 = [0x22u8; 100];
            server.write_turn(s, &m1, true, || now).unwrap();
            let pkts_after_m1 = server.fast_path_stats().tx_fast_wire_packets;
            assert_eq!(pkts_after_m1, 1);

            // Second sub-MSS write while `m1` (sub-MSS) is unacked: Minshall Nagle
            // MUST hold `m2` on fast path (no wire packet, stays `FAST_PATH_OK`!).
            server.write_turn(s, &m2, true, || now).unwrap();
            assert_eq!(
                server.fast_path_stats().tx_fast_wire_packets,
                pkts_after_m1,
                "Minshall Nagle must hold second sub-MSS write while first sub-MSS is unacked"
            );
            assert!(
                server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                "Minshall Nagle hold must stay on FAST_PATH_OK without oscillating"
            );

            // Client reads `m1` and ACKs -> server immediately emits held `m2` on fast path!
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            for _ in 0..20 {
                now += us_to_ticks(&server, 10_000);
                client.drive(now, BUDGET).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                server.drive(now, BUDGET).unwrap();
                if got.len() == 200 && server.transport_info(s).unwrap().unacked == 0 {
                    break;
                }
            }
            assert_eq!(&got[..100], &m1);
            assert_eq!(&got[100..200], &m2);
            assert!(server.fast_path_stats().tx_fast_wire_packets >= pkts_after_m1 + 1);
            assert_eq!(server.fast_path_stats().total_tx_core_fallbacks(), 0);
        }
    }

    #[test]
    fn eth_bulk_fast_path_high_bdp_no_flight_queue_oscillation() {
        let (mut client, mut server, c, s, _server_stats, _to_server, _to_client, mut now) =
            make_eth_bulk_pair(
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 64 * 1024 * 1024;
                    cfg.tcp.connection.receive_capacity = 4 * 1024 * 1024;
                    cfg.tcp.connection.receive_capacity_max = 8 * 1024 * 1024;
                },
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 64 * 1024 * 1024;
                    cfg.tcp.connection.send_capacity = 4 * 1024 * 1024;
                    cfg.tcp.connection.send_capacity_max = 4 * 1024 * 1024;
                    cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
                },
                Some(dpdk_tso_caps()),
                7409,
            );
        let core = server.connections[s.slot()].value.as_ref().unwrap().core;
        let core_slot = core.index() as u32;
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "newly established connection starts on FAST_PATH_OK"
        );

        // Ramp cwnd organically past `FAST_PATH_MAX_PIPE_FLIGHT * eff_mss` (~1.48 MiB)
        // by feeding a continuous 4 MiB bulk stream until `FlightQueueFull` transitions
        // the connection once to cold TCP.
        let chunk = vec![0x5Au8; 65_536];
        let mut total_sent = 0usize;
        let mut total_recv = 0usize;
        let mut buf = vec![0u8; 65_536];
        let big_budget = WorkBudget::new(512, 512, 512, 512);
        for _ in 0..200 {
            if let Ok((accepted, _)) = server.write_turn(s, &chunk, true, || now) {
                total_sent += accepted;
            }
            server.drive(now, big_budget).unwrap();
            client.drive(now, big_budget).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                total_recv += n;
            }
            now += us_to_ticks(&server, 50);
            if !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
                && server.transport_info(s).unwrap().cwnd > 1024 * 1460
            {
                break;
            }
        }
        // Drain all in-flight data cleanly to idle (`unacked == 0`) and clear any
        // `Event::Writable` (`c.write_waiting`) armed during the 4 MiB ramp so
        // graduation is gated strictly by the effective-window check below.
        let mut events = [Event::NetworkStopped; 16];
        for _ in 0..500 {
            server.drive(now, big_budget).unwrap();
            let _ = server.drain_events(&mut events);
            client.drive(now, big_budget).unwrap();
            while let Ok(n) = client.try_read_len(c, &mut buf) {
                if n == 0 {
                    break;
                }
                total_recv += n;
            }
            if total_recv == total_sent && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
            now += us_to_ticks(&server, 200);
        }
        assert_eq!(total_recv, total_sent);
        assert!(
            server.connections[s.slot()]
                .value
                .as_ref()
                .unwrap()
                .write_waiting
                .is_none(),
            "write_waiting must be cleared so no-oscillation test exercises the capacity gate"
        );
        let info = server.transport_info(s).unwrap();
        assert!(
            info.cwnd > u32::from(FAST_PATH_MAX_PIPE_FLIGHT) * info.mss,
            "expected cwnd ({}) > 1024 * mss ({})",
            info.cwnd,
            u32::from(FAST_PATH_MAX_PIPE_FLIGHT) * info.mss
        );
        let st_after_ramp = server.fast_path_stats();
        assert!(
            st_after_ramp.tx_fast_wire_packets >= 1024,
            "bulk ramp must transmit on fast path before outgrowing 1024 flights"
        );
        let fqf_after_ramp =
            st_after_ramp.tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()];
        assert_eq!(
            fqf_after_ramp, 1,
            "high-BDP flow must hand off at most once on FlightQueueFull"
        );
        assert!(
            !server.endpoint.fast_path_candidate_quick(core),
            "connection with effective window > FAST_PATH_MAX_PIPE_FLIGHT * eff_mss must not re-graduate"
        );
        assert!(
            !server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Write 8 more 64 KiB bursts across idle boundaries (`unacked == 0` between bursts):
        // must NEVER oscillate back onto `FAST_PATH_OK` or increment `FlightQueueFull`.
        for _ in 0..8 {
            let (accepted, _) = server.write_turn(s, &chunk, true, || now).unwrap();
            assert_eq!(accepted, chunk.len());
            total_sent += accepted;
            for _ in 0..64 {
                server.drive(now, big_budget).unwrap();
                let _ = server.drain_events(&mut events);
                client.drive(now, big_budget).unwrap();
                while let Ok(n) = client.try_read_len(c, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    total_recv += n;
                }
                if total_recv == total_sent && server.transport_info(s).unwrap().unacked == 0 {
                    break;
                }
                now += us_to_ticks(&server, 1_000);
            }
            assert_eq!(total_recv, total_sent);
            assert!(
                !server
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                "high-BDP flow must not oscillate back onto FAST_PATH_OK across idle gaps"
            );
            assert_eq!(
                server.fast_path_stats().tx_fallbacks
                    [FastPathTxFallbackReason::FlightQueueFull.index()],
                fqf_after_ramp
            );
        }
        assert!(
            !server.has_fast_path_write_work() && !server.has_fast_path_drive_work(),
            "sole high-BDP bulk flow on cold TCP must bypass both fast write and fast drive paths"
        );

        // Once the effective send window fits within `FAST_PATH_MAX_PIPE_FLIGHT * eff_mss`
        // (e.g. locked `SO_SNDBUF <= 512 KiB`), the connection graduates cleanly and
        // stays on `FAST_PATH_OK` for multi-segment GSO writes.
        server.set_send_buffer(s, 512 * 1024).unwrap();
        assert!(
            server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "connection must graduate once effective send window fits within fast flight cap"
        );
        let fast_before = server.fast_path_stats().tx_fast_wire_packets;
        let (accepted, _) = server.write_turn(s, &chunk, true, || now).unwrap();
        assert_eq!(accepted, chunk.len());
        assert!(server.fast_path_stats().tx_fast_wire_packets >= fast_before + 40);
    }

    #[test]
    fn item1_zero_active_fast_flows_bypasses_fast_rx_and_regraduates_after_recovery() {
        let (mut client, mut server, c, s, _server_stats, _to_server, _to_client, mut now) =
            make_eth_bulk_pair(
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.max_buffer_bytes = 32 * 1024 * 1024;
                    cfg.tcp.connection.receive_capacity = 1024 * 1024;
                    cfg.tcp.connection.receive_capacity_max = 2 * 1024 * 1024;
                },
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 32 * 1024 * 1024;
                    cfg.tcp.connection.send_capacity = 512 * 1024;
                    cfg.tcp.connection.send_capacity_max = 1024 * 1024;
                },
                None,
                7421,
            );
        assert_eq!(server.fast_path_active_flows(), 1);
        assert!(server.has_active_fast_path_flows());

        // Demote the sole flow via invalidation -> live fast flow count drops to 0,
        // so `has_active_fast_path_flows()` returns false and pure ACKs bypass `drive_rx_burst_fast_path`.
        server.endpoint.fast_path_invalidate_all();
        assert_eq!(server.fast_path_active_flows(), 0);
        assert!(!server.has_active_fast_path_flows());

        let slot_not_fast_before = server
            .fast_path_stats()
            .rx_fallback_count(FastPathRxFallbackReason::SlotNotFast);
        let mut events = [Event::NetworkStopped; 32];
        let mut buf = [0u8; 8192];
        // Keep connection ineligible (`send_buffer = 4 MiB` + `cwnd > fast cap` or cold write in flight)
        // and send data + receive pure ACKs -> `SlotNotFast` must stay strictly unchanged.
        let payload = vec![0x77u8; 4096];
        server.try_write(s, &payload, WriteOptions::default()).unwrap();
        server.push(s, now).unwrap();
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        let _ = client.drain_events(&mut events);
        let _ = client.try_read(c, &mut buf);
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();
        let _ = server.drain_events(&mut events);
        assert_eq!(
            server
                .fast_path_stats()
                .rx_fallback_count(FastPathRxFallbackReason::SlotNotFast),
            slot_not_fast_before,
            "pure ACKs with 0 active fast flows must bypass drive_rx_burst_fast_path"
        );

        // After clean write_turn, the sole flow re-graduates automatically onto `FAST_PATH_OK`.
        server.write_turn(s, b"regrad", true, || now).unwrap();
        now += us_to_ticks(&server, 200);
        client.drive(now, BUDGET).unwrap();
        let _ = client.drain_events(&mut events);
        let _ = client.try_read(c, &mut buf);
        now += us_to_ticks(&server, 200);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.fast_path_active_flows(), 1);
        assert!(server.has_active_fast_path_flows());
    }

    #[test]
    fn item2_native_tail_loss_fires_tlp_within_two_srtt() {
        // Test BOTH:
        //  (a) tail loss while still on FAST_PATH_OK (`force_handoff = false`), and
        //  (b) tail loss on a connection freshly handed off from FAST_PATH_OK to cold TCP (`force_handoff = true`),
        // across both `tlp_timer_margin_us = 0` and default `2_000`.
        let cases = [
            (0u64, false),
            (2_000u64, false),
            (0u64, true),
            (2_000u64, true),
        ];
        for (idx, (margin_us, force_handoff)) in cases.into_iter().enumerate() {
            let (mut client, mut server, c, s, _server_stats, _to_server, to_client, mut now) =
                make_eth_bulk_pair(
                    |cfg| {
                        cfg.tcp.connection.sack = true;
                        cfg.tcp.connection.rack = true;
                        cfg.tcp.connection.delayed_ack_us = 0;
                        cfg.tcp.connection.adaptive_ack = false;
                    },
                    |cfg| {
                        cfg.tcp.connection.rto_min_us = 200_000;
                        cfg.tcp.connection.peer_max_ack_delay_us = 499_999;
                        cfg.tcp.connection.tlp_timer_margin_us = margin_us;
                        cfg.tcp.connection.sack = true;
                        cfg.tcp.connection.rack = true;
                        cfg.tcp.connection.tlp = true;
                        cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
                    },
                    None,
                    7430 + idx as u16,
                );
            let mut events = [Event::NetworkStopped; 32];
            let mut buf = [0u8; 32768];

            // Warm up 2 rounds at RTT = 1_000 us (1 ms) so SRTT converges to ~1 ms and server is on FAST_PATH_OK.
            for _ in 0..2 {
                client.try_write(c, b"ping", WriteOptions::default()).unwrap();
                client.push(c, now).unwrap();
                now += us_to_ticks(&server, 500);
                server.drive(now, BUDGET).unwrap();
                let _ = server.drain_events(&mut events);
                let _ = server.try_read(s, &mut buf);
                server.write_turn(s, &[0x11u8; 1448], true, || now).unwrap();
                now += us_to_ticks(&server, 500);
                client.drive(now, BUDGET).unwrap();
                let _ = client.drain_events(&mut events);
                let _ = client.try_read(c, &mut buf);
                now += us_to_ticks(&server, 500);
                server.drive(now, BUDGET).unwrap();
                let _ = server.drain_events(&mut events);
            }
            assert_eq!(server.fast_path_active_flows(), 1);
            let srtt_us = server.transport_info(s).unwrap().rtt_us.unwrap();

            // Transmit 6 full-MSS segments on FAST_PATH_OK.
            let t_tx = now + us_to_ticks(&server, 500);
            now = t_tx;
            let bulk = vec![0x5Au8; 6 * 1448];
            let (accepted, _) = server.write_turn(s, &bulk, true, || now).unwrap();
            assert_eq!(accepted, bulk.len());
            assert_eq!(server.fast_path_active_flows(), 1, "6-segment write must stay on FAST_PATH_OK");
            let total_pkts = to_client.borrow().len();
            assert!(total_pkts >= 6, "expected >=6 wire segments, got {total_pkts}");

            // Drop the trailing 3 segments (tail loss!).
            for _ in 0..3 {
                to_client.borrow_mut().pop_back();
            }
            // Deliver the surviving prefix to client and deliver client's cumulative ACK back to server.
            now += us_to_ticks(&server, 500);
            client.drive(now, BUDGET).unwrap();
            let _ = client.drain_events(&mut events);
            let _ = client.try_read(c, &mut buf);
            now += us_to_ticks(&server, 500);
            let t_ack = now;
            if force_handoff {
                // Force an immediate cold handoff right before/around the partial ACK so the
                // freshly handed-off cold connection owns the remaining 3 tail flights.
                let core = server.open_core(s).unwrap();
                assert!(server
                    .sync_conn_fast_state_to_cold_with_reason(
                        core.index() as u32,
                        now,
                        FastPathExitReason::ApiControl,
                    )
                    .unwrap());
                assert_eq!(server.fast_path_active_flows(), 0);
            }
            server.drive(now, BUDGET).unwrap();
            let _ = server.drain_events(&mut events);
            if !force_handoff {
                assert_eq!(server.fast_path_active_flows(), 1, "in-order partial ACK keeps flow on FAST_PATH_OK");
            }
            assert_eq!(server.counters().loss_probes, 0);
            assert_eq!(server.counters().timeouts, 0);

            // Advance to `t_ack + 2 * SRTT + margin + small slack` (still << 200 ms min RTO!).
            let pto_wait_us = srtt_us * 2 + margin_us + 200;
            assert!(pto_wait_us < 20_000, "TLP probe must fire well before 200ms RTO");
            let t_tlp = t_ack + us_to_ticks(&server, pto_wait_us);
            server.drive(t_tlp, BUDGET).unwrap();
            if !force_handoff {
                assert!(
                    server.fast_path_stats().pto_promotions >= 1,
                    "fast-path tail loss must promote at PTO for margin_us={margin_us}"
                );
            }
            assert!(
                server.counters().loss_probes >= 1,
                "expected TLP probe within ~2*SRTT (margin_us={margin_us}, force_handoff={force_handoff}), got loss_probes={}, timeouts={}",
                server.counters().loss_probes,
                server.counters().timeouts
            );
            assert_eq!(server.counters().timeouts, 0, "must fire TLP, not RTO");
            assert!(!to_client.borrow().is_empty(), "TLP probe packet must be transmitted on wire");
        }
    }

    #[test]
    fn item4_native_per_conn_state_and_exit_reject_counters() {
        let (_client, mut server, _c, s, _server_stats, _to_server, _to_client, _now) =
            make_eth_bulk_pair(|_| {}, |_| {}, None, 7440);

        let st = server.connection_fast_path_state(s).unwrap();
        assert_eq!(st.conn_id, Some(s));
        assert!(st.fast_ok);
        assert!(st.graduations >= 1);
        let all = server.fast_path_connection_states();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].conn_id, Some(s));

        // Force an exit via invalidation + verify exact accounting and per-connection state.
        server.endpoint.fast_path_invalidate_all();
        let st_after = server.connection_fast_path_state(s).unwrap();
        assert!(!st_after.fast_ok);
        assert!(st_after.exits >= 1);
        assert_eq!(st_after.last_exit_reason, Some(FastPathExitReason::EgressInvalidated));

        // Queue unsent cold data directly into cold Endpoint without pushing, then attempt
        // graduation -> records `SendOrFlightIneligible` without re-graduating.
        let core = server.open_core(s).unwrap();
        server.endpoint.write(core, b"cold-unsent").unwrap();
        server.maybe_graduate_fast_path(core);
        let stats = server.fast_path_stats();
        assert_eq!(
            stats.graduations,
            u64::from(stats.active_flows) + stats.total_exits(),
            "exact exit accounting invariant must always hold"
        );
        assert!(
            stats.graduate_reject_count(FastPathGraduateRejectReason::SendOrFlightIneligible) >= 1
        );
        assert_eq!(
            server.connection_fast_path_state(s).unwrap().last_graduate_reject,
            Some(FastPathGraduateRejectReason::SendOrFlightIneligible)
        );
    }

    #[test]
    fn try_write_regraduates_after_all_fast_flows_exit() {
        let (mut client, mut server, c, s, _server_stats, _to_server, _to_client, mut now) =
            make_eth_bulk_pair(|_| {}, |_| {}, None, 7440);
        let mut events = [Event::NetworkStopped; 16];
        let mut buf = [0u8; 512];

        // Ensure client has graduated onto fast path, then force its sole
        // connection off fast path so `active_flows == 0`.
        client.write_turn(c, b"warm", true, || now).unwrap();
        now += us_to_ticks(&server, 100);
        server.drive(now, BUDGET).unwrap();
        let _ = server.drain_events(&mut events);
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += us_to_ticks(&client, 100);
        client.drive(now, BUDGET).unwrap();
        let _ = client.drain_events(&mut events);
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 2);
        assert_eq!(client.fast_path_active_flows(), 1);
        let c_core = client.open_core(c).unwrap();
        assert!(client
            .sync_conn_fast_state_to_cold_with_reason(
                c_core.index() as u32,
                now,
                FastPathExitReason::ApiControl,
            )
            .unwrap());
        assert_eq!(client.fast_path_active_flows(), 0);

        // `try_write` + `push` (the `xylem` path) must re-graduate immediately
        // on write without waiting for a read even when `active_flows == 0`.
        let fp_before = client.fast_path_stats().tx_fast_writes;
        let rec = client
            .try_write(c, b"regrad-via-try-write", WriteOptions::default())
            .unwrap();
        assert_eq!(rec.accepted, 20);
        assert_eq!(client.fast_path_active_flows(), 1);
        assert!(client.fast_path_stats().tx_fast_writes > fp_before);
        now += us_to_ticks(&client, 100);
        let push = client.push(c, now).unwrap();
        assert!(push.transmitted >= 1);

        now += us_to_ticks(&server, 100);
        server.drive(now, BUDGET).unwrap();
        let _ = server.drain_events(&mut events);
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"regrad-via-try-write");
    }

    #[test]
    fn pipelined_cwnd_tight_stays_on_fast_path_via_unsent_tx() {
        let (mut client, mut server, c, s, _server_stats, _to_server, _to_client, mut now) =
            make_eth_bulk_pair(
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 262_144;
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.connection.send_capacity = 262_144;
                    cfg.tcp.autocorking = true;
                },
                None,
                7440,
            );
        server.set_nodelay(s, true).unwrap();
        let mut events = [Event::NetworkStopped; 16];
        let core_slot = server.open_core(s).unwrap().index() as u32;
        assert!(server.endpoint.fast_path_slot_hot(core_slot).unwrap().fast_ok());

        // Write 300 x 70 B = 21,000 B (> initial 14,480 B cwnd!) via `write_turn`
        // without draining client ACKs in between: connection must stay on
        // `FAST_PATH_OK` via `conn_unsent_tx` with zero cold evictions!
        let exits_before = server.fast_path_stats().total_exits();
        let cwnd_fb_before = server
            .fast_path_stats()
            .tx_fallback_count(FastPathTxFallbackReason::CwndOrWindowLimited);
        let mut expected = Vec::with_capacity(300 * 70);
        for i in 0..300u32 {
            let mut msg = [0u8; 70];
            msg[..4].copy_from_slice(&i.to_be_bytes());
            msg[4..].fill((i & 0xff) as u8);
            expected.extend_from_slice(&msg);
            let (written, pushed) = server.write_turn(s, &msg, true, || now).unwrap();
            assert_eq!(written, 70);
            assert!(pushed.unwrap().1.is_ok());
            now += us_to_ticks(&server, 1);
        }
        assert_eq!(
            server.fast_path_stats().total_exits(),
            exits_before,
            "cwnd-tight pipelined writes must stay on fast path via conn_unsent_tx"
        );
        assert_eq!(
            server
                .fast_path_stats()
                .tx_fallback_count(FastPathTxFallbackReason::CwndOrWindowLimited),
            cwnd_fb_before,
            "non-zero peer window cwnd tightness must not record a cold fallback"
        );
        assert!(server.endpoint.fast_path_slot_hot(core_slot).unwrap().fast_ok());

        // Pump client ACKs and server drives until all 21,000 bytes arrive intact.
        let mut received = Vec::with_capacity(expected.len());
        let mut buf = [0u8; 4096];
        for _ in 0..64 {
            now += us_to_ticks(&server, 50);
            server.drive(now, BUDGET).unwrap();
            let _ = server.drain_events(&mut events);
            now += us_to_ticks(&client, 50);
            client.drive(now, BUDGET).unwrap();
            let _ = client.drain_events(&mut events);
            loop {
                match client.try_read_len(c, &mut buf) {
                    Ok(n) if n > 0 => received.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            if received.len() == expected.len() {
                break;
            }
        }
        assert_eq!(received, expected, "all 21,000 bytes must arrive in exact order");
        assert!(
            server.endpoint.fast_path_slot_hot(core_slot).unwrap().fast_ok(),
            "connection must remain FAST_PATH_OK after draining cwnd-held unsent bytes"
        );
        assert_eq!(server.fast_path_stats().total_exits(), exits_before);
    }

    #[test]
    fn tx_budget_exhaustion_defers_immediate_acks_without_cold_exit() {
        let (mut client, mut server, c, s, _server_stats, _to_server, to_client, now) =
            make_eth_bulk_pair(
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                None,
                7440,
            );
        server.set_nodelay(s, true).unwrap();
        client.set_nodelay(c, true).unwrap();
        let core_slot = server.open_core(s).unwrap().index() as u32;
        let exits_before = server.fast_path_stats().total_exits();
        let imm_before = server.fast_path_stats().fast_immediate_acks;

        // Send 2 segments from client so server needs an immediate fast pure ACK,
        // then drive server with `WorkBudget.transmit == 0` (simulating transmit
        // budget exhausted by `pending_tx` flushes).
        client.write_turn(c, b"req-a", true, || now).unwrap();
        client.write_turn(c, b"req-b", true, || now).unwrap();
        let rep0 = server.drive(now, WorkBudget::new(16, 0, 16, 16)).unwrap();
        assert_eq!(rep0.transmitted, 0);
        assert!(rep0.more_work, "deferred fast immediate ACK must report more_work");
        assert!(to_client.borrow().is_empty());
        assert!(
            server.endpoint.fast_path_slot_hot(core_slot).unwrap().fast_ok(),
            "transmit budget exhaustion must NOT evict connection to cold TCP"
        );
        assert_eq!(server.fast_path_stats().total_exits(), exits_before);

        // Next drive with nonzero transmit budget drains the deferred fast ACK on the fast path.
        let rep1 = server.drive(now, WorkBudget::new(16, 16, 16, 16)).unwrap();
        assert_eq!(rep1.transmitted, 1);
        assert_eq!(to_client.borrow().len(), 1);
        assert!(server.fast_path_stats().fast_immediate_acks > imm_before);
        assert!(server.endpoint.fast_path_slot_hot(core_slot).unwrap().fast_ok());
        assert_eq!(server.fast_path_stats().total_exits(), exits_before);
    }

    #[test]
    fn perf_xylem_order_read_all_then_k_pushes_shares_one_tx_flush() {
        const CONNS: usize = 4;
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 16;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.delayed_ack_us = 10_000;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 1, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats.clone())
                .with_tx_completion(ntcp_io::TxCompletion::NextPoll),
            [41; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 1, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [42; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7091, 16).unwrap();
        let mut clients = Vec::with_capacity(CONNS);
        for _ in 0..CONNS {
            clients.push(
                client
                    .connect(SocketAddr::from(([10, 99, 1, 2], 7091)))
                    .unwrap(),
            );
        }
        let mut now = 0u64;
        let mut servers = Vec::with_capacity(CONNS);
        while servers.len() < CONNS {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            while let Ok(s) = server.accept(listener) {
                servers.push(s);
            }
        }
        let mut buf = [0u8; 64];
        let mut pairs = Vec::with_capacity(CONNS);
        for (idx, &cid) in clients.iter().enumerate() {
            let tag = format!("x{idx:03}");
            client.set_nodelay(cid, true).unwrap();
            client.write_turn(cid, tag.as_bytes(), true, || now).unwrap();
            now += us_to_ticks(&client, 200);
            server.drive(now, BUDGET).unwrap();
            let sid = servers
                .iter()
                .copied()
                .find(|&sid| {
                    server
                        .try_read_len(sid, &mut buf)
                        .is_ok_and(|n| n == 4 && &buf[..n] == tag.as_bytes())
                })
                .expect("matching server conn");
            server.set_nodelay(sid, true).unwrap();
            server.write_turn(sid, b"grad", true, || now).unwrap();
            now += us_to_ticks(&client, 200);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
            pairs.push((cid, sid));
        }
        now += us_to_ticks(&client, 15_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        to_server.borrow_mut().clear();

        // Server sends 4 replies in one burst; client reads ALL 4 first
        // (`active_fast_rx_live == 0`), then executes 4 `try_write` + `push`
        // calls (`xylem` order). All 4 pushes must coalesce into ONE flush.
        for &(_, sid) in &pairs {
            server.write_turn(sid, b"rp04", true, || now).unwrap();
        }
        client.drive(now, BUDGET).unwrap();
        to_server.borrow_mut().clear();
        assert_eq!(client.fast_path.as_ref().unwrap().active_fast_rx_live, CONNS);
        for &(cid, _) in &pairs {
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
            assert_eq!(&buf[..4], b"rp04");
        }
        assert_eq!(client.fast_path.as_ref().unwrap().active_fast_rx_live, 0);

        let flush_before = client_stats.tx_flush_calls.get();
        for &(cid, _) in &pairs[..CONNS - 1] {
            client
                .try_write(cid, b"rq04", WriteOptions::default())
                .unwrap();
            let rep = client.push(cid, now).unwrap();
            assert_eq!(rep.transmitted, 1);
            assert!(rep.more_work, "non-final burst push must defer flush and report more_work");
            assert_eq!(client_stats.tx_flush_calls.get(), flush_before);
            assert!(to_server.borrow().is_empty());
        }
        client
            .try_write(pairs[CONNS - 1].0, b"rq04", WriteOptions::default())
            .unwrap();
        let last = client.push(pairs[CONNS - 1].0, now).unwrap();
        assert_eq!(last.transmitted, 1);
        assert!(!last.more_work);
        assert_eq!(client_stats.tx_flush_calls.get(), flush_before + 1);
        assert_eq!(to_server.borrow().len(), CONNS);

        // Deliver those 4 requests, then test early-stop in xylem order:
        // read all 4 replies, push only 2, verify next `drive()` flushes both.
        now += us_to_ticks(&client, 200);
        server.drive(now, BUDGET).unwrap();
        for &(_, sid) in &pairs {
            assert_eq!(server.try_read_len(sid, &mut buf).unwrap(), 4);
            server.write_turn(sid, b"es04", true, || now).unwrap();
        }
        now += us_to_ticks(&client, 200);
        client.drive(now, BUDGET).unwrap();
        to_server.borrow_mut().clear();
        for &(cid, _) in &pairs {
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
        }
        let flush_es = client_stats.tx_flush_calls.get();
        for &(cid, _) in &pairs[..2] {
            client
                .try_write(cid, b"er02", WriteOptions::default())
                .unwrap();
            let rep = client.push(cid, now).unwrap();
            assert!(rep.more_work);
            assert_eq!(client_stats.tx_flush_calls.get(), flush_es);
        }
        assert!(to_server.borrow().is_empty());
        assert_eq!(client.next_deadline(), Some(client.now()));
        client.drive(now, BUDGET).unwrap();
        assert_eq!(to_server.borrow().len(), 2);
        assert_eq!(client_stats.tx_flush_calls.get(), flush_es + 1);

        // Drain server, then verify `B = 1` flushes immediately with zero latency.
        now += us_to_ticks(&client, 200);
        server.drive(now, BUDGET).unwrap();
        for &(_, sid) in &pairs[..2] {
            assert_eq!(server.try_read_len(sid, &mut buf).unwrap(), 4);
        }
        server.write_turn(pairs[0].1, b"b1rp", true, || now).unwrap();
        now += us_to_ticks(&client, 200);
        client.drive(now, BUDGET).unwrap();
        to_server.borrow_mut().clear();
        assert_eq!(client.try_read_len(pairs[0].0, &mut buf).unwrap(), 4);
        let flush_b1 = client_stats.tx_flush_calls.get();
        client
            .try_write(pairs[0].0, b"b1rq", WriteOptions::default())
            .unwrap();
        let rep_b1 = client.push(pairs[0].0, now).unwrap();
        assert!(!rep_b1.more_work);
        assert_eq!(client_stats.tx_flush_calls.get(), flush_b1 + 1);
        assert_eq!(to_server.borrow().len(), 1);
    }

    #[test]
    fn pipe_cc_active_clears_after_idle_restart_regraduation_and_reenters_cleanly() {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = BurstStats::new();
        let server_stats = BurstStats::new();
        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };
        let mut client = Network::new(
            make_cfg([10, 99, 2, 1], CLIENT_MAC, SERVER_MAC),
            MockBurstIo::new(&to_client, &to_server, client_stats),
            [51; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 99, 2, 2], SERVER_MAC, CLIENT_MAC),
            MockBurstIo::new(&to_server, &to_client, server_stats),
            [52; 32],
            0,
        )
        .unwrap();

        let listener = server.listen(7092, 8).unwrap();
        let cid = client
            .connect(SocketAddr::from(([10, 99, 2, 2], 7092)))
            .unwrap();
        let mut now = 0u64;
        let sid = loop {
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            if let Ok(s) = server.accept(listener) {
                break s;
            }
        };
        client.set_nodelay(cid, true).unwrap();
        server.set_nodelay(sid, true).unwrap();

        // Warm one round so both sides graduate to the 1-CL single-flight fast path.
        let mut buf = [0u8; 64];
        client.write_turn(cid, b"init", true, || now).unwrap();
        now += us_to_ticks(&client, 100);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(sid, &mut buf).unwrap(), 4);
        server.write_turn(sid, b"okey", true, || now).unwrap();
        now += us_to_ticks(&client, 100);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
        // Settle delayed ACK so both sides are completely idle.
        now += us_to_ticks(&client, 50_000);
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();

        let core_slot = client.open_core(cid).unwrap().index() as u32;
        let hot0 = client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(hot0.tx_slot, 0, "expected clean 1-CL idle state before idle pause");

        // Idle past rto_min_us (200 ms) so the next write hits IdleRestart,
        // sends on cold TCP, and re-graduates with 1 live cold flight (`0x8001`).
        now += us_to_ticks(&client, 300_000);
        client.try_write(cid, b"rq00", WriteOptions::default()).unwrap();
        client.push(cid, now).unwrap();
        assert_eq!(
            client
                .fast_path_stats()
                .tx_fallback_count(FastPathTxFallbackReason::IdleRestart),
            1
        );
        let hot_regrad = client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert!(hot_regrad.fast_ok());
        assert_eq!(
            hot_regrad.tx_slot,
            PIPE_SLOT_CC_ACTIVE | 1,
            "cold-flight re-graduation should set PIPE_SLOT_CC_ACTIVE | 1"
        );

        // Retiring the cold flight drains to idle and must CLEAR `PIPE_SLOT_CC_ACTIVE`.
        now += us_to_ticks(&client, 100);
        server.drive(now, BUDGET).unwrap();
        assert_eq!(server.try_read_len(sid, &mut buf).unwrap(), 4);
        server.write_turn(sid, b"rp00", true, || now).unwrap();
        now += us_to_ticks(&client, 100);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
        let hot_after_drain = client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert!(hot_after_drain.fast_ok());
        assert_eq!(
            hot_after_drain.tx_slot & PIPE_SLOT_CC_ACTIVE,
            0,
            "PIPE_SLOT_CC_ACTIVE must clear once cold flight drains to idle"
        );
        assert_eq!(hot_after_drain.tx_slot, 0);

        // 20 steady single-flight rounds must stay on 1-CL single-flight mode
        // (`tx_slot == 1` in flight, `tx_slot == 0` idle) with no sticky CC_ACTIVE,
        // and `FAST_PATH_FLAG_RX_TIME_IN_META` cleared once the post-idle quick-ACK
        // budget (up to 16) drains to floor.
        let exits_before = client.fast_path_stats().total_exits();
        for round in 1..=20u32 {
            now += us_to_ticks(&client, 100);
            client.try_write(cid, b"req1", WriteOptions::default()).unwrap();
            client.push(cid, now).unwrap();
            let hot_tx = client.endpoint.fast_path_slot_hot(core_slot).unwrap();
            assert_eq!(
                hot_tx.tx_slot, 1,
                "round {round}: single flight must not re-set PIPE_SLOT_CC_ACTIVE"
            );
            now += us_to_ticks(&client, 100);
            server.drive(now, BUDGET).unwrap();
            assert_eq!(server.try_read_len(sid, &mut buf).unwrap(), 4);
            server.write_turn(sid, b"rep1", true, || now).unwrap();
            now += us_to_ticks(&client, 100);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
            let hot_rx = client.endpoint.fast_path_slot_hot(core_slot).unwrap();
            assert_eq!(hot_rx.tx_slot, 0, "round {round}: must stay 1-CL idle");
            if round >= 18 {
                const RX_TIME_IN_META: u32 = 1 << 30;
                assert_eq!(
                    hot_rx.hot_flags & RX_TIME_IN_META,
                    0,
                    "round {round}: RX_TIME_IN_META must not stay sticky"
                );
            }
        }
        assert_eq!(client.fast_path_stats().total_exits(), exits_before);

        // Re-entering pipelined mode (2 flights in flight) after leaving
        // PIPE_SLOT_CC_ACTIVE must work cleanly and return to `tx_slot == 0` again.
        now += us_to_ticks(&client, 100);
        client.try_write(cid, b"pip1", WriteOptions::default()).unwrap();
        client.push(cid, now).unwrap();
        now += us_to_ticks(&client, 20);
        client.try_write(cid, b"pip2", WriteOptions::default()).unwrap();
        client.push(cid, now).unwrap();
        let hot_pipe2 = client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert_eq!(hot_pipe2.tx_slot, PIPE_SLOT_CC_ACTIVE | 2);

        now += us_to_ticks(&client, 100);
        server.drive(now, BUDGET).unwrap();
        let mut total_srv = 0usize;
        while let Ok(n) = server.try_read_len(sid, &mut buf[total_srv..]) {
            if n == 0 {
                break;
            }
            total_srv += n;
        }
        assert_eq!(&buf[..total_srv], b"pip1pip2");
        server.write_turn(sid, b"done", true, || now).unwrap();
        now += us_to_ticks(&client, 100);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(cid, &mut buf).unwrap(), 4);
        let hot_final = client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert!(hot_final.fast_ok());
        assert_eq!(
            hot_final.tx_slot, 0,
            "re-entered pipelined flights must again clear PIPE_SLOT_CC_ACTIVE on drain"
        );
    }
}
