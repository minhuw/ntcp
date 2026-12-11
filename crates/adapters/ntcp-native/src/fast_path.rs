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
    EgressPrefix, FAST_PATH_ETH_IPV4_LEN, emit_tx_eth_ipv4_34b, emit_tx_eth_ipv4_34b_with_csum,
    validate_rx_eth_ipv4_tcp, validate_rx_eth_ipv4_tcp_sw_l4,
};
use ntcp_io::{
    FastPathTxFlags, PacketLayer, RX_BURST_MAX, RxBurstSlot, RxChecksum, RxFrame,
    TcpSegmentationRequest, TransmitError, TransmitRequest, TxOutcome,
};
use ntcp_fast_path::{
    ChunkAllocError, ChunkRetxTable, ChunkUnsentQueue, ConnTxFifo, FAST_PATH_DELACK_MAX_SLOTS,
    FastPathChunkPool, FastPathClockCache, HandoffOutcome, HandoffTracker,
    LazyFastPathDelayedAckRing, LazyFastPathRetxRing, MAX_FAST_PATH_TX_PARTS, PendingFastRx,
    PendingIcmpPtb, complete_tcp_checksum_from_pseudo, complete_tcp_checksum_from_pseudo_parts,
    copy_small_slice, ipv4_header_checksum_20b, prefetch_t0, promoted_tcp_is_pure_ack,
    raw_eth_ipv4_tcp_demux_key, raw_ipv4_icmp_quoted_tcp_demux_key, raw_ipv4_tcp_demux_key,
    sync_core_slot_to_cold_with_chunks, ticks_from_us,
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

/// Stage one fast-path Ethernet+IPv4+TCP frame into `io`, using the zero-copy
/// in-place WQE writer ([`PacketIo::transmit_fast_path_in_place_staged`]) when
/// supported by the backend and falling back to
/// [`PacketIo::transmit_fast_path_copy_staged`] otherwise (or when a particular
/// frame cannot be staged in-place, e.g., larger than the NIC's inline WQE
/// limit or straddling an SQ ring wrap boundary).
///
/// `frame_hdr[FAST_PATH_ETH_IPV4_LEN..FAST_PATH_ETH_IPV4_LEN + tcp_len]` must
/// already contain the prepared TCP header (with pseudo-header checksum seed).
#[inline(always)]
fn write_eth_ipv4_hdr(
    dst: &mut [u8],
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    ip_total_len: u16,
    ipv4_csum_offload: bool,
) {
    let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut dst[..FAST_PATH_ETH_IPV4_LEN])
        .try_into()
        .expect("exact 34 B L2+L3 header");
    emit_tx_eth_ipv4_34b_with_csum(prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload, l2l3);
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn transmit_fast_path_frame_staged<P: PacketIo>(
    io: &mut P,
    tx_ipv4_offload: &mut bool,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    frame_hdr: &mut [u8; FAST_PATH_ETH_IPV4_LEN + 32],
    tcp_len: usize,
    payload: &[u8],
    tcp_csum_offload: bool,
) -> core::result::Result<TxOutcome, TransmitError> {
    let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
    let ip_total_len = (20 + tcp_len + payload.len()) as u16;
    if !tcp_csum_offload {
        complete_tcp_checksum_from_pseudo(&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len], payload);
    }

    let ipv4_csum_offload = *tx_ipv4_offload;
    let flags = |ipv4_checksum_offload| FastPathTxFlags {
        ipv4_checksum_offload,
        tcp_checksum_offload: tcp_csum_offload,
    };

    if io.fast_path_in_place_tx_supported() {
        let total_len = hdr_len + payload.len();
        let tcp_hdr_full: &[u8; 32] = (&frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
            .try_into()
            .expect("exact 32 B TCP header region");
        let mut result = io.transmit_fast_path_in_place_staged(
            total_len,
            flags(ipv4_csum_offload),
            |dst| {
                debug_assert_eq!(dst.len(), total_len);
                write_eth_ipv4_hdr(dst, prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload);
                if tcp_len == 32 {
                    dst[FAST_PATH_ETH_IPV4_LEN..FAST_PATH_ETH_IPV4_LEN + 32]
                        .copy_from_slice(tcp_hdr_full);
                } else if tcp_len == 20 {
                    dst[FAST_PATH_ETH_IPV4_LEN..FAST_PATH_ETH_IPV4_LEN + 20]
                        .copy_from_slice(&tcp_hdr_full[..20]);
                } else {
                    dst[FAST_PATH_ETH_IPV4_LEN..hdr_len].copy_from_slice(&tcp_hdr_full[..tcp_len]);
                }
                if !payload.is_empty() {
                    copy_small_slice(&mut dst[hdr_len..total_len], payload);
                }
            },
        );
        if matches!(result, Err(TransmitError::Unsupported)) {
            core::hint::cold_path();
            // Fallback #1: preserve hardware IPv4 checksum offload when in-place
            // declined this specific frame (e.g., exceeds inline WQE limit).
            write_eth_ipv4_hdr(frame_hdr, prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload);
            result = io.transmit_fast_path_copy_staged(
                &frame_hdr[..hdr_len],
                payload,
                flags(ipv4_csum_offload),
            );
            // Fallback #2: latch IPv4 offload off, fill SW IPv4 checksum, retry.
            if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
                *tx_ipv4_offload = false;
                write_eth_ipv4_hdr(frame_hdr, prefix, ipv4_dst_be, ip_total_len, false);
                let hdr_slice = &frame_hdr[..hdr_len];
                result = io.transmit_fast_path_in_place_staged(total_len, flags(false), |dst| {
                    debug_assert_eq!(dst.len(), total_len);
                    dst[..hdr_len].copy_from_slice(hdr_slice);
                    if !payload.is_empty() {
                        copy_small_slice(&mut dst[hdr_len..total_len], payload);
                    }
                });
                if matches!(result, Err(TransmitError::Unsupported)) {
                    result = io.transmit_fast_path_copy_staged(hdr_slice, payload, flags(false));
                }
            }
        }
        return result;
    }

    write_eth_ipv4_hdr(frame_hdr, prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload);
    let mut result =
        io.transmit_fast_path_copy_staged(&frame_hdr[..hdr_len], payload, flags(ipv4_csum_offload));
    if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
        core::hint::cold_path();
        *tx_ipv4_offload = false;
        let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
        let csum = ipv4_header_checksum_20b(ip_hdr);
        frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
        result = io.transmit_fast_path_copy_staged(&frame_hdr[..hdr_len], payload, flags(false));
    }
    result
}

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
    /// `SendBuffer` (when `synced == true`), or parked in `handoff_pending` /
    /// `conn_unsent_tx` / `pending_tx_spill` (when `synced == false`), with
    /// `emitted` fast wire frames emitted beforehand.
    HandedOffToCold { emitted: usize, synced: bool },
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
    /// Current live unacked logical flights held in `ChunkRetxTable` (GSO super-segments
    /// and jumbo / mixed-connection chunk-backed scalar segments).
    pub chunk_retx_live: u32,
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

/// Lazily allocated chunk-backed per-connection unsent TX FIFO for multi-segment
/// (`> 1 MSS`), jumbo scalar, cwnd/window-limited, paced, or Nagle/SWS-held writes
/// on `FAST_PATH_OK` connections so bulk/streaming flows stay zero-copy on the fast path.
pub(crate) type FastPathUnsentQueue = ChunkUnsentQueue;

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

#[derive(Clone, Copy, Debug)]
enum DrainStep {
    Submitted(usize),
    GsoRefused,
    TxBlocked,
    FallbackToCold,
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
    /// Per-`core_slot` graduation, chunk-retx, and Nagle flags (`FAST_PATH_CONN_*`).
    pub(crate) conn_fast_path_flags: Vec<u16>,
    /// Number of connections currently marked `FAST_PATH_CONN_WRITE_WAITING` (0 on
    /// RPC/RX workloads so hot ACK paths skip `self.connections[conn_slot]` loads).
    pub(crate) write_waiting_live: u32,
    /// Maximum connection slot capacity (for lazy `conn_unsent_tx` / `chunk_retx` sizing).
    pub(crate) max_connections: usize,
    /// Lazily initialized zero-copy `TxChunk` pool isolated from `Endpoint::tx_pool`
    /// (zero allocations and zero `io.tx_chunk_source()` calls on small-RPC workloads).
    pub(crate) chunk_pool: FastPathChunkPool,
    /// Lazily allocated chunk-backed retransmit flight table (1 entry per jumbo
    /// scalar or GSO super-segment, with O(1) global age list for PTO/TLP).
    pub(crate) chunk_retx: ChunkRetxTable,
    /// Lazily allocated per-`core_slot` chunk-backed unsent TX FIFO (`Vec::new()`
    /// until the first connection queues unsent multi-seg/jumbo/window/pacing-held bytes).
    pub(crate) conn_unsent_tx: Vec<Option<Box<FastPathUnsentQueue>>>,
    /// Compact deduplicated list of `core_slot`s with non-empty `conn_unsent_tx`.
    pub(crate) unsent_tx_conns: Vec<u32>,
    /// Total queued bytes across all `conn_unsent_tx` queues (for O(1) `BufferMemory` rule).
    pub(crate) unsent_tx_total_bytes: usize,
    /// Reusable lazily-allocated scratch buffer for materializing multi-span chunk
    /// flights during cold handoff (zero bytes allocated on scalar / single-span paths).
    pub(crate) handoff_payload_scratch: Vec<u8>,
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
    /// GSO / jumbo-scalar packets submitted via `io.transmit_packet` since the last flush.
    pub(crate) tx_packet_staged: usize,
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

fn try_vec_clone<T: Clone>(len: usize, val: T) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::Capacity)?;
    v.resize(len, val);
    Ok(v)
}

fn try_vec_with<T>(len: usize, f: impl FnMut() -> T) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::Capacity)?;
    v.resize_with(len, f);
    Ok(v)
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
        let default_send_cap = conn_cfg.send_capacity.min(u32::MAX as usize) as u32;

        Ok(Self {
            retx_ring,
            retx_ring_peak_slots: 0,
            conn_tx_fifo: try_vec_clone(max_connections, ConnTxFifo::default())?,
            delack_ring,
            conn_delack_slot: try_vec_clone(max_connections, FAST_PATH_NONE_U16)?,
            core_to_native: try_vec_clone(max_connections, FastCoreMeta::default())?,
            native_to_core: try_vec_clone(max_connections, FastNativeMeta::default())?,
            conn_flow_mark: try_vec_clone(max_connections, 0u64)?,
            flow_marks_live: 0,
            conn_egress_epoch: try_vec_clone(max_connections, 0u32)?,
            conn_fast_path_flags: try_vec_clone(max_connections, 0u16)?,
            write_waiting_live: 0,
            max_connections,
            chunk_pool: FastPathChunkPool::new(),
            chunk_retx: ChunkRetxTable::new(),
            conn_unsent_tx: Vec::new(),
            unsent_tx_conns: Vec::new(),
            unsent_tx_total_bytes: 0,
            handoff_payload_scratch: Vec::new(),
            handoff,
            egress_epoch: 1,
            burst_active: false,
            burst_signaled_readable: false,
            in_rx_burst_loop: false,
            fast_rx_slots: try_vec_clone(max_connections, FastRxSlot::default())?,
            active_fast_rx: [ActiveFastRx::default(); RX_BURST_MAX],
            active_fast_rx_count: 0,
            active_fast_rx_live: 0,
            active_rx_burst_len: 0,
            burst_now_instant: 0,
            burst_replied_mask: 0,
            burst_immediate_ack_mask: 0,
            small_rx: try_vec_clone(max_connections, SmallRxEntry::default())?,
            small_rx_pool: SmallRxPool::try_new()?,
            pending_fast_rx: try_vec_with(max_connections, PendingFastRx::default)?,
            pending_fast_rx_count: 0,
            tx_staged_since_flush: 0,
            tx_packet_staged: 0,
            tx_flush_threshold: FAST_PATH_TX_AUTO_FLUSH_THRESHOLD,
            egress_valid: false,
            tx_ipv4_offload,
            pending_tx_mask: [0u64; FAST_PATH_PENDING_TX_WORDS],
            pending_tx_live: 0,
            pending_tx_meta: try_vec_clone(FAST_PATH_PENDING_TX_SLOTS, PendingTxMeta::default())?
                .into_boxed_slice(),
            pending_tx_bufs: try_vec_clone(
                FAST_PATH_PENDING_TX_SLOTS,
                [0u8; FAST_PATH_PENDING_TX_BUF_BYTES],
            )?
            .into_boxed_slice(),
            conn_send_cap: try_vec_clone(max_connections, default_send_cap)?,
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

    /// Try to copy `bytes` into `small_rx[conn_slot]` (allocating a pool slot, or
    /// appending in-place when `allow_append` is true). Returns `true` if copied.
    #[inline]
    pub(crate) fn try_copybreak_small_rx(
        &mut self,
        conn_slot: usize,
        bytes: &[u8],
        orig_payload_len: u16,
        allow_append: bool,
    ) -> bool {
        if bytes.len() > SMALL_RX_BYTES || !self.pending_fast_rx[conn_slot].is_empty() {
            return false;
        }
        let seg_truesize = if self.rx_frame_truesize != 0 {
            self.rx_frame_truesize
        } else {
            u32::from(orig_payload_len)
        };
        let entry = self.small_rx[conn_slot];
        if !entry.is_active() {
            let Some(pslot) = self.small_rx_pool.pop() else {
                return false;
            };
            copy_small_slice(self.small_rx_pool.buf_mut(pslot), bytes);
            self.small_rx[conn_slot] = SmallRxEntry {
                pool_slot: pslot,
                off: 0,
                end: bytes.len() as u16,
                segs: 1,
                truesize: seg_truesize,
            };
            self.pending_fast_rx_count += 1;
            true
        } else if allow_append {
            let end = usize::from(entry.end);
            if end + bytes.len() > SMALL_RX_BYTES {
                return false;
            }
            copy_small_slice(&mut self.small_rx_pool.buf_mut(entry.pool_slot)[end..], bytes);
            let dst = &mut self.small_rx[conn_slot];
            dst.end = (end + bytes.len()) as u16;
            dst.segs = dst.segs.saturating_add(1);
            dst.truesize = dst.truesize.saturating_add(seg_truesize);
            true
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn push_pending_fast_rx_frame(&mut self, conn_slot: usize, frame: RxFrame) {
        if frame.is_empty() {
            return;
        }
        let was_active = self.conn_has_pending_rx(conn_slot);
        self.pending_fast_rx[conn_slot].push_back(frame);
        if !was_active {
            self.pending_fast_rx_count += 1;
        }
    }

    /// Clear all active RX burst tracking fields and return the previous
    /// `active_rx_burst_len` so the caller can invoke `io.release_rx_burst`.
    #[inline]
    pub(crate) fn take_and_reset_active_rx_burst(&mut self) -> usize {
        let n = self.active_rx_burst_len;
        self.active_fast_rx_count = 0;
        self.active_fast_rx_live = 0;
        self.active_rx_burst_len = 0;
        self.burst_replied_mask = 0;
        self.burst_immediate_ack_mask = 0;
        self.burst_signaled_readable = false;
        self.in_rx_burst_loop = false;
        n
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
    pub(crate) fn store_pending_tx_slot(
        &mut self,
        slot_idx: usize,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        max_len: usize,
        now: Instant,
    ) {
        debug_assert!(slot_idx < FAST_PATH_PENDING_TX_SLOTS);
        copy_small_slice(&mut self.pending_tx_bufs[slot_idx], data);
        self.pending_tx_meta[slot_idx] = PendingTxMeta {
            generation: id.generation,
            last_now: now,
            conn_slot: id.slot as u32,
            core_slot,
            len: data.len() as u16,
            max_len: max_len as u16,
        };
        self.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
        self.pending_tx_live += 1;
        self.native_to_core[id.slot].pending_tx_idx = slot_idx as u8;
    }

    #[inline(always)]
    pub(crate) fn try_alloc_and_store_pending_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        max_len: usize,
        now: Instant,
    ) -> Option<usize> {
        let slot_idx = self.alloc_free_pending_tx_slot()?;
        self.store_pending_tx_slot(slot_idx, id, core_slot, data, max_len, now);
        Some(slot_idx)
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
    pub(crate) fn conn_has_chunk_retx(&self, core_slot: u32) -> bool {
        self.chunk_retx.live_count() != 0
            && self
                .conn_fast_path_flags
                .get(core_slot as usize)
                .is_some_and(|&f| (f & FAST_PATH_CONN_HAS_CHUNK_RETX) != 0)
    }

    #[inline(always)]
    pub(crate) fn set_conn_has_chunk_retx(&mut self, core_slot: u32) {
        if let Some(f) = self.conn_fast_path_flags.get_mut(core_slot as usize) {
            *f |= FAST_PATH_CONN_HAS_CHUNK_RETX;
        }
    }

    #[inline(always)]
    pub(crate) fn clear_conn_has_chunk_retx(&mut self, core_slot: u32) {
        if let Some(f) = self.conn_fast_path_flags.get_mut(core_slot as usize) {
            *f &= !FAST_PATH_CONN_HAS_CHUNK_RETX;
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn retire_conn_chunk_acked(
        &mut self,
        core_slot: u32,
        acked_to: u32,
        in_flight_segs: u16,
    ) {
        let idx = core_slot as usize;
        if self
            .conn_fast_path_flags
            .get(idx)
            .is_none_or(|&f| (f & FAST_PATH_CONN_HAS_CHUNK_RETX) == 0)
        {
            return;
        }
        let still_has = self.chunk_retx.retire_conn_acked(
            core_slot,
            acked_to,
            in_flight_segs,
            &mut self.chunk_pool,
        );
        if !still_has {
            self.conn_fast_path_flags[idx] &= !FAST_PATH_CONN_HAS_CHUNK_RETX;
            if self.chunk_retx.live_count() == 0 && self.unsent_tx_total_bytes == 0 {
                self.chunk_pool.release_idle_tail();
            }
        }
    }

    #[inline]
    pub(crate) fn discard_chunk_retx_for_core(&mut self, core_slot: u32) {
        if !self.conn_has_chunk_retx(core_slot) {
            return;
        }
        self.chunk_retx
            .commit_detach_conn_fifo(core_slot, &mut self.chunk_pool);
        self.clear_conn_has_chunk_retx(core_slot);
        if self.chunk_retx.live_count() == 0 && self.unsent_tx_total_bytes == 0 {
            self.chunk_pool.release_idle_tail();
        }
    }

    /// Release every `ChunkRef` in `conn_unsent_tx`, `chunk_retx`, and `chunk_pool`'s tail.
    pub(crate) fn release_all_chunks(&mut self) {
        for q_opt in &mut self.conn_unsent_tx {
            if let Some(q) = q_opt.as_deref_mut() {
                q.clear(&mut self.chunk_pool);
            }
        }
        self.conn_unsent_tx.clear();
        self.unsent_tx_conns.clear();
        self.unsent_tx_total_bytes = 0;
        self.chunk_retx.clear_all(&mut self.chunk_pool);
        for f in &mut self.conn_fast_path_flags {
            *f &= !(FAST_PATH_CONN_HAS_UNSENT | FAST_PATH_CONN_HAS_CHUNK_RETX);
        }
        self.chunk_pool.release_tail();
    }

    /// Exact byte demand to pass to `Endpoint::fast_path_tx_memory_ok`, including
    /// all queued chunk-unsent bytes, all live chunk-retx bytes across connections,
    /// and any ring-only in-flight bytes of `core_slot`.
    #[inline]
    pub(crate) fn fast_path_tx_mem_need(
        &self,
        core_slot: u32,
        hot_flight_bytes: u32,
        extra_bytes: usize,
    ) -> usize {
        let conn_chunk_bytes = self.chunk_retx.conn_bytes(core_slot);
        let conn_ring_bytes = (hot_flight_bytes as usize).saturating_sub(conn_chunk_bytes);
        self.unsent_tx_total_bytes
            .saturating_add(self.chunk_retx.total_bytes())
            .saturating_add(conn_ring_bytes)
            .saturating_add(extra_bytes)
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
            .map_or(0, |q| q.len())
    }

    #[inline]
    pub(crate) fn push_unsent_tx<P: PacketIo>(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
        io: &mut P,
    ) -> core::result::Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        debug_assert!(
            !self.has_pending_tx_spill(core_slot) && !self.is_handoff_pending(core_slot)
        );
        let idx = core_slot as usize;
        if self.conn_unsent_tx.len() < self.max_connections {
            let need = self.max_connections - self.conn_unsent_tx.len();
            if self.conn_unsent_tx.try_reserve_exact(need).is_err() {
                return Err(ChunkAllocError::OutOfMemory);
            }
            self.conn_unsent_tx
                .resize_with(self.max_connections, || None);
        }
        let need_register = (self.conn_fast_path_flags[idx] & FAST_PATH_CONN_HAS_UNSENT) == 0;
        if need_register && self.unsent_tx_conns.try_reserve(1).is_err() {
            return Err(ChunkAllocError::OutOfMemory);
        }
        self.chunk_pool.ensure_source(|| io.tx_chunk_source());
        let entry = &mut self.conn_unsent_tx[idx];
        if entry.is_none() {
            *entry = Some(Box::new(FastPathUnsentQueue::new(
                id.slot as u32,
                id.generation,
                now,
            )));
        }
        let q = entry.as_deref_mut().unwrap();
        let mut reclaim = || io.reclaim_transmit(usize::MAX);
        q.push_bytes(&mut self.chunk_pool, data, now, &mut reclaim)?;
        q.conn_slot = id.slot as u32;
        q.generation = id.generation;
        self.unsent_tx_total_bytes = self.unsent_tx_total_bytes.saturating_add(data.len());
        if need_register {
            self.conn_fast_path_flags[idx] |= FAST_PATH_CONN_HAS_UNSENT;
            self.unsent_tx_conns.push(core_slot);
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn mark_unsent_empty_if_needed(&mut self, core_slot: u32) {
        let idx = core_slot as usize;
        let is_empty = self
            .conn_unsent_tx
            .get(idx)
            .and_then(|o| o.as_deref())
            .is_none_or(|q| q.is_empty());
        if is_empty && (self.conn_fast_path_flags[idx] & FAST_PATH_CONN_HAS_UNSENT) != 0 {
            self.conn_fast_path_flags[idx] &= !FAST_PATH_CONN_HAS_UNSENT;
            if let Some(pos) = self.unsent_tx_conns.iter().position(|&cs| cs == core_slot) {
                self.unsent_tx_conns.swap_remove(pos);
            }
            if self.unsent_tx_total_bytes == 0 && self.chunk_retx.live_count() == 0 {
                self.chunk_pool.release_idle_tail();
            }
        }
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
            self.unsent_tx_total_bytes = self.unsent_tx_total_bytes.saturating_sub(q.len());
            q.clear(&mut self.chunk_pool);
        }
        if self.unsent_tx_total_bytes == 0 && self.chunk_retx.live_count() == 0 {
            self.chunk_pool.release_idle_tail();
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

impl Drop for FastPathState {
    fn drop(&mut self) {
        self.release_all_chunks();
        if !std::thread::panicking() {
            debug_assert_eq!(
                self.chunk_pool.live(),
                0,
                "FastPathState dropped with live FastPathChunkPool ChunkRefs"
            );
        }
    }
}

/// Bit flags in `FastPathState::conn_fast_path_flags`.
const FAST_PATH_CONN_HAS_UNSENT: u16 = 1 << 0;
const FAST_PATH_CONN_FLOW_MARK_TRIED: u16 = 1 << 1;
const FAST_PATH_CONN_NODELAY: u16 = 1 << 2;
const FAST_PATH_CONN_NODELAY_PUSH: u16 = 1 << 3;
const FAST_PATH_CONN_WRITE_WAITING: u16 = 1 << 4;
/// Connection outgrew the 1,024-flight fast window (`EffectiveWindowTooLarge`).
/// Suppresses mid-stream bulk write re-graduation oscillation until `set_send_buffer`,
/// an idle interactive read, or connection close.
const FAST_PATH_CONN_HIGH_BDP: u16 = 1 << 5;
/// Connection is currently counted in `Network::fast_path_write_grad_candidates`.
const FAST_PATH_CONN_WRITE_GRAD_TRACKED: u16 = 1 << 6;
/// Already ran `fast_path_diagnose_graduate_reject` during the current cold episode
/// so streaming cold writes don't repeat `.text.unlikely` rejection diagnostics.
const FAST_PATH_CONN_REJECT_LOGGED: u16 = 1 << 7;
/// Connection holds >= 1 live flight in `FastPathState::chunk_retx` (strictly
/// newer than any `conn_tx_fifo` ring flights). Gated behind `chunk_retx.live_count() != 0`
/// so small-RPC workloads incur zero extra loads.
const FAST_PATH_CONN_HAS_CHUNK_RETX: u16 = 1 << 8;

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
    fast_path.discard_chunk_retx_for_core(core_slot);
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
            s.chunk_retx_live = fp.chunk_retx.live_count().min(u32::MAX as usize) as u32;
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
    pub(crate) fn set_fast_path_active(&mut self, active: bool) {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.burst_active = active;
        }
        self.fast_path_active_flag = active;
        if active {
            self.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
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
            && (self.has_fast_path_drive_work() || self.fast_path_write_grad_candidates != 0)
    }

    /// Internal: whether `drive()` currently has active fast-path work or any
    /// live/sync-pending fast-path flows (including after autonomous
    /// `Endpoint::fast_path_try_arm_slot_if_armed` re-arming while quiesced).
    /// When `FAST_PATH_DRIVE_INACTIVE`, returns `false` in one byte test without
    /// touching `Endpoint`.
    #[inline(always)]
    pub(crate) fn has_fast_path_drive_work(&self) -> bool {
        self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_INACTIVE
            && (self.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE
                || self.endpoint.fast_path_active_count() != 0
                || self.endpoint.fast_path_sync_pending_count() != 0)
    }

    /// Cold quiesce check run at the end of `drive_fast_enabled` when zero fast
    /// flows remain active: transitions `self.fast_path_drive_mode` to
    /// `FAST_PATH_DRIVE_QUIESCED` (or `INACTIVE`) once all residual fast-path
    /// queues/rings/handoffs have drained so subsequent cold `drive()` calls
    /// execute `drive_ethernet_ordinary` (zero AVX-512 / fast-RX).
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
                || fp.active_fast_rx_count != 0
                || fp.active_fast_rx_live != 0
                || fp.pending_fast_rx_count != 0
                || (fp.burst_immediate_ack_mask & !fp.burst_replied_mask) != 0
                || fp.pending_tx_live != 0
                || fp.tx_staged_since_flush != 0
                || fp.tx_packet_staged != 0
                || fp.retx_ring.live_count() != 0
                || fp.chunk_retx.live_count() != 0
                || fp.delack_ring.live_count() != 0
                || !fp.unsent_tx_conns.is_empty()
                || !fp.pending_imm_acks.is_empty()
                || !fp.pending_tx_spill.is_empty()
                || !fp.handoff.is_empty()
        });
        if !residual {
            if let Some(fp) = self.fast_path.as_deref_mut() {
                fp.egress_valid = false;
            }
            self.fast_path_drive_mode = if self.fast_path_active_flag {
                crate::FAST_PATH_DRIVE_QUIESCED
            } else {
                crate::FAST_PATH_DRIVE_INACTIVE
            };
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
    fn fast_path_high_bdp_flight_threshold(&self, eff_mss: u16) -> u32 {
        let max_flight = if self.segmentation.is_some() {
            u32::from(self.endpoint.fast_path_max_flight_payload())
        } else {
            u32::from(eff_mss)
        };
        u32::from(FAST_PATH_MAX_PIPE_FLIGHT).saturating_mul(max_flight) / 2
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
                    || r.tx_packet_staged != 0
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
        fast_path.discard_chunk_retx_for_core(core_slot);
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
        if fast_path.conn_has_pending_tx(core_slot) || fast_path.conn_has_chunk_retx(core_slot) {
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
    fn fast_path_sync_or_drop_cold_key(&mut self, rss_hash: u32, key: FastPathDemuxKey) -> bool {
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
        self.fast_path_sync_or_drop_cold_key(rss_hash, key)
    }

    /// Cold guard for general Ethernet fallback ingress (`deliver_promoted_frame`).
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_drop_cold_raw(&mut self, frame: &[u8]) -> bool {
        raw_eth_ipv4_tcp_demux_key(frame)
            .is_some_and(|key| self.fast_path_sync_or_drop_cold_key(0, key))
    }

    /// Cold guard for IP-layer ingress (`input` / `SharedFlows::take_handoff`).
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_drop_cold_ip(&mut self, ip_bytes: &[u8]) -> bool {
        raw_ipv4_tcp_demux_key(ip_bytes)
            .is_some_and(|key| self.fast_path_sync_or_drop_cold_key(0, key))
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
        // front of `pending_fast_rx` so `sync_core_slot_to_cold_with_chunks`
        // injects all unread bytes atomically in strict FIFO order.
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
                        // Leave chunk-backed `conn_unsent_tx[core_slot]` intact in place!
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

        // 2-5. Shared audited atomic handoff (`sync_core_slot_to_cold_with_chunks`):
        //      injects live TX flights in strict `[ring prefix, chunk suffix]` order,
        //      unread fast-RX frames, clears delack, syncs `HotFastPathConn` to cold,
        //      and fires any latched PTO/delack promotion. On `Blocked`, BOTH
        //      `conn_chunk_retx` and chunk-backed `conn_unsent_tx` stay 100% intact.
        let outcome = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let retx_ring = fast_path.retx_ring.as_mut();
            let fifo = fast_path.conn_tx_fifo.get_mut(idx);
            let pending_rx = rx_conn_slot.map(|cs| &mut fast_path.pending_fast_rx[cs]);
            let delack_ring = fast_path.delack_ring.as_mut();
            let conn_delack_slot = fast_path.conn_delack_slot.get_mut(idx);
            sync_core_slot_to_cold_with_chunks(
                &mut self.endpoint,
                retx_ring,
                fifo,
                &mut fast_path.chunk_retx,
                &mut fast_path.chunk_pool,
                &mut fast_path.handoff_payload_scratch,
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
                // Edge case 4: keep chunk-backed `conn_unsent_tx[core_slot]` completely
                // intact (and untouched in FIFO order) while cold handoff is blocked.
                return Ok((false, false));
            }
            HandoffOutcome::Synced {
                rx_injected,
                pto_promoted,
                delack_promoted,
                ..
            } => {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                if !fast_path.chunk_retx.conn_has_flights(core_slot) {
                    fast_path.clear_conn_has_chunk_retx(core_slot);
                    if fast_path.chunk_retx.live_count() == 0
                        && fast_path.unsent_tx_total_bytes == 0
                    {
                        fast_path.chunk_pool.release_idle_tail();
                    }
                }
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
                } else if let Some(conn_slot) = conn_slot_opt {
                    self.collect_core_events();
                    let wake = self.connections[conn_slot].value.as_ref().is_some_and(|conn| {
                        self.endpoint
                            .stream_state(conn.core)
                            .is_ok_and(|s| s.readable_bytes() != 0 || crate::read_closed(s.state()))
                    });
                    if wake {
                        if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                            conn.pending_events |= READABLE;
                            self.ready.push(conn_slot);
                        }
                        self.clear_empty_reader_slot(conn_slot);
                    }
                }
                pto_promoted || delack_promoted
            }
        };

        // 6. Strictly AFTER fast TX/RX and `HotFastPathConn` state are synced into
        //    cold `Endpoint`, drain remaining buffered TX in exact FIFO order:
        //    6a: `conn_unsent_tx` (can only be populated while `!handoff_pending`
        //        and `!has_pending_tx_spill`, so strictly oldest),
        //    6b: `pending_tx_spill` (any newer tails spilled while blocked),
        //    6c: `pending_slice` extracted in Step 0 (strictly newest).
        if self
            .fast_path
            .as_ref()
            .is_some_and(|r| r.conn_has_unsent_tx(core_slot))
            && !self.drain_unsent_tx_to_cold(core_slot)
        {
            if pending_len != 0 {
                self.spill_pending_fast_path_tx(pending_id, core_slot, pending_slice);
            } else {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .mark_handoff_pending(core_slot, false, false);
            }
            return Ok((false, promoted_in_sync));
        }
        if self
            .fast_path
            .as_ref()
            .is_some_and(|r| !r.pending_tx_spill.is_empty())
            && !self.drain_pending_tx_spill(core_slot)
        {
            if pending_len != 0 {
                self.spill_pending_fast_path_tx(pending_id, core_slot, pending_slice);
            } else {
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
            return Ok((false, promoted_in_sync));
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

    /// Stream chunk-backed `conn_unsent_tx[core_slot]` spans directly into cold
    /// `Endpoint::write_stream_checked` in exact FIFO order without intermediate
    /// buffer copies, releasing consumed `ChunkRef`s immediately. Returns `false`
    /// (leaving any unwritten tail intact at the front of `conn_unsent_tx`) on
    /// cold `WouldBlock` / `NoMemory`.
    #[cold]
    #[inline(never)]
    fn drain_unsent_tx_to_cold(&mut self, core_slot: u32) -> bool {
        let idx = core_slot as usize;
        let Some((conn_slot, generation)) = self
            .fast_path
            .as_ref()
            .and_then(|r| r.conn_unsent_tx.get(idx))
            .and_then(Option::as_deref)
            .map(|q| (q.conn_slot as usize, q.generation))
        else {
            if let Some(fast_path) = self.fast_path.as_deref_mut() {
                fast_path.mark_unsent_empty_if_needed(core_slot);
            }
            return true;
        };
        let Some(core) = self
            .connections
            .get(conn_slot)
            .filter(|s| s.generation == generation)
            .and_then(|s| s.value.as_ref())
            .filter(|c| !c.abort_requested && !c.released)
            .map(|c| c.core)
        else {
            if let Some(fast_path) = self.fast_path.as_deref_mut() {
                fast_path.discard_unsent_tx_for_core(core_slot);
            }
            return true;
        };
        loop {
            let write_outcome = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let Some(q) = fast_path.conn_unsent_tx.get(idx).and_then(Option::as_deref) else {
                    fast_path.mark_unsent_empty_if_needed(core_slot);
                    return true;
                };
                let Some(bytes) = q.front_span_bytes(&fast_path.chunk_pool) else {
                    fast_path.mark_unsent_empty_if_needed(core_slot);
                    return true;
                };
                let span_len = bytes.len();
                (
                    span_len,
                    self.endpoint
                        .write_stream_checked(core, bytes, None, crate::check_write_state),
                )
            };
            match write_outcome {
                (span_len, Ok(((), accepted))) => {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    if accepted != 0
                        && let Some(Some(q)) = fast_path.conn_unsent_tx.get_mut(idx)
                    {
                        q.consume_prefix(&mut fast_path.chunk_pool, accepted);
                        fast_path.unsent_tx_total_bytes =
                            fast_path.unsent_tx_total_bytes.saturating_sub(accepted);
                    }
                    if accepted < span_len {
                        if let Some(c) = self.connections[conn_slot].value.as_mut() {
                            c.write_waiting = Some(crate::TxTimestampRequest::default());
                        }
                        return false;
                    }
                }
                (
                    _,
                    Err(Error::Tcp(ntcp::EndpointError::Connection(
                        ntcp::Error::WouldBlock | ntcp::Error::NoMemory,
                    ))),
                ) => {
                    if let Some(c) = self.connections[conn_slot].value.as_mut() {
                        c.write_waiting = Some(crate::TxTimestampRequest::default());
                    }
                    return false;
                }
                (_, Err(_)) => {
                    self.fast_path
                        .as_deref_mut()
                        .unwrap()
                        .discard_unsent_tx_for_core(core_slot);
                    return true;
                }
            }
        }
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
            || fast_path.conn_has_chunk_retx(core_slot as u32)
            || fast_path.conn_has_pending_tx(core_slot as u32)
            || fast_path.conn_has_unsent_tx(core_slot as u32)
            || fast_path.has_pending_tx_spill(core_slot as u32)
            || fast_path.conn_delack_slot[core_slot] != FAST_PATH_NONE_U16
            || fast_path.is_handoff_pending(core_slot as u32)
            || self
                .endpoint
                .fast_path_slot_hot(core_slot as u32)
                .is_some_and(|hot| hot.fast_ok())
            || self.endpoint.fast_path_slot_sync_pending(core_slot as u32);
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

        // `#263` §3.2: graceful close syncs unpushed/in-flight TX to cold BEFORE
        // clearing side-table mappings; abort discards them cleanly.
        let synced = is_abort || self.sync_fast_path_conn_to_cold(core);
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
            if is_abort {
                fast_path.clear_delack_slot(core_slot);
                fast_path.discard_pending_tx_for_core(core_slot);
                fast_path.discard_chunk_retx_for_core(core_slot);
                let _ = fast_path.clear_handoff_pending(core_slot);
                if let Some(fifo) = fast_path.conn_tx_fifo.get_mut(core_slot as usize)
                    && !fifo.is_empty()
                    && let Some(ring) = fast_path.retx_ring.as_mut()
                {
                    ring.commit_detach_conn_fifo(fifo);
                }
            }
            fast_path.clear_fast_write_waiting(core_slot);
            if synced
                && let Some(entry) = fast_path.conn_fast_path_flags.get_mut(core_slot as usize)
            {
                *entry = 0;
            }
        }
        if is_abort {
            self.remove_fast_path_flow_mark_for_slot(core_slot);
        }
        if synced {
            self.invalidate_fast_path_slot(core_slot);
        }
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
            if self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_ACTIVE {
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
            || fast_path.conn_has_chunk_retx(core_slot)
            || fast_path.conn_has_unsent_tx(core_slot)
            || fast_path.is_handoff_pending(core_slot)
        {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::PendingFastState);
            return;
        }
        let max_flight_payload = self.endpoint.fast_path_max_flight_payload();
        // O(1) TCP eligibility pre-check FIRST: skip `Host::fast_path_egress_table()`,
        // `refresh_route`, `Member::connected`, and `fast_path_prepare_egress`
        // completely while the connection is recovering or otherwise ineligible
        // (~612 cyc/req saved on cold pipelined paths).
        if self
            .endpoint
            .fast_path_candidate_bounded_quick(core, max_flight_payload)
        {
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
                    self.disarm_unused_egress_if_inactive(core, idx);
                    let already_logged = (self.fast_path.as_ref().unwrap().conn_fast_path_flags[idx]
                        & FAST_PATH_CONN_REJECT_LOGGED)
                        != 0;
                    if !already_logged {
                        let reason = self.endpoint.fast_path_diagnose_graduate_reject(
                            core,
                            0,
                            max_flight_payload,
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
        // flights (scalar <= 1460 into `FastPathRetxRing`; jumbo scalar and GSO
        // flights with `seg_mss` into chunk-backed `chunk_retx`).
        let max_flights = if max_flight_payload <= FAST_PATH_RETX_SLOT_BYTES as u16 {
            let avail = FAST_PATH_RETX_SLOTS
                .saturating_sub(usize::from(fast_path.retx_ring.live_count()))
                .min(FAST_PATH_GRADUATE_MAX_FLIGHTS) as u16;
            if avail == 0 {
                self.endpoint
                    .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::RetxRingFull);
                return;
            }
            avail
        } else {
            FAST_PATH_GRADUATE_MAX_FLIGHTS as u16
        };
        let max_payload_bytes = u32::from(max_flights).saturating_mul(u32::from(max_flight_payload));
        if self.endpoint.fast_path_candidate_with_flights_bounded_quick(
            core,
            max_flights,
            max_flight_payload,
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
                    max_flights,
                    max_flight_payload,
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

    /// Disarm `Endpoint` egress if graduation failed while fast mode has never
    /// been activated (`!self.fast_path_active_flag`), preventing autonomous
    /// `fast_path_try_arm_slot_if_armed` from arming `FAST_PATH_OK` while
    /// `fast_path_active_flag == false`.
    #[cold]
    #[inline(never)]
    fn disarm_unused_egress_if_inactive(&mut self, core: ntcp::ConnectionId, idx: usize) {
        if !self.fast_path_active_flag {
            self.endpoint
                .fast_path_set_egress(core, FAST_PATH_NONE_U16, 0);
            if let Some(fp) = self.fast_path.as_deref_mut()
                && let Some(epoch) = fp.conn_egress_epoch.get_mut(idx)
            {
                *epoch = 0;
            }
        }
    }

    /// Cold-path pipelined graduation: prepares egress, atomically extracts clean
    /// original cold flights via `Endpoint::fast_path_graduate_with_cold_flights`
    /// using persistent scratch buffers (zero per-call `malloc`/`memset`/`free`),
    /// populates `conn_tx_fifo[core_slot]` (leading small scalars `<= 1460 B`)
    /// and/or `chunk_retx` (jumbo scalars and GSO flights with `seg_mss` in strict
    /// `[ring prefix, chunk suffix]` order), and installs any flow mark.
    #[cold]
    #[inline(never)]
    fn try_graduate_with_cold_flights(&mut self, core: ntcp::ConnectionId) {
        let core_slot = core.index() as u32;
        let idx = core_slot as usize;
        let max_flight_payload = self.endpoint.fast_path_max_flight_payload();
        let allow_chunks = max_flight_payload > FAST_PATH_RETX_SLOT_BYTES as u16;

        let flight_cap = {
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
                if !ring.expand_active_window() {
                    break;
                }
                fast_path.retx_ring_peak_slots =
                    fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
                run = ring.free_tail_run();
            }
            fast_path.retx_ring_peak_slots =
                fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
            if allow_chunks {
                if fast_path
                    .chunk_retx
                    .try_reserve_for_push(fast_path.max_connections, FAST_PATH_GRADUATE_MAX_FLIGHTS)
                    .is_err()
                {
                    self.endpoint.fast_path_record_graduate_reject(
                        core,
                        FastPathGraduateRejectReason::MemoryPressureOrResource,
                    );
                    return;
                }
                FAST_PATH_GRADUATE_MAX_FLIGHTS
            } else {
                run.min(FAST_PATH_GRADUATE_MAX_FLIGHTS)
            }
        };
        if flight_cap == 0 {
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
            self.disarm_unused_egress_if_inactive(core, idx);
            self.endpoint.fast_path_record_graduate_reject(
                core,
                FastPathGraduateRejectReason::EgressPrepareFailed,
            );
            return;
        };

        let unacked_bytes = self
            .endpoint
            .send_progress(core)
            .map_or(0, |p| p.queued_end.saturating_sub(p.acknowledged) as usize);
        let max_payload_cap = flight_cap.saturating_mul(usize::from(max_flight_payload));
        let payload_cap = unacked_bytes
            .max(FAST_PATH_RETX_SLOT_BYTES)
            .min(max_payload_cap);
        let (mut out_flights, mut payload_buf) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            (
                std::mem::take(&mut fast_path.extract_flights_scratch),
                std::mem::take(&mut fast_path.extract_payload_scratch),
            )
        };
        let grow_scratch = |v_len: usize, cap: usize| cap.saturating_sub(v_len);
        let flights_ok = out_flights
            .try_reserve_exact(grow_scratch(out_flights.len(), flight_cap))
            .is_ok();
        let payload_ok = flights_ok
            && payload_buf
                .try_reserve_exact(grow_scratch(payload_buf.len(), payload_cap))
                .is_ok();
        if !payload_ok {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.extract_flights_scratch = out_flights;
            fast_path.extract_payload_scratch = payload_buf;
            self.disarm_unused_egress_if_inactive(core, idx);
            self.endpoint.fast_path_record_graduate_reject(
                core,
                FastPathGraduateRejectReason::MemoryPressureOrResource,
            );
            return;
        }
        if out_flights.len() < flight_cap {
            out_flights.resize(flight_cap, FastPathExtractedFlight::default());
        }
        if payload_buf.len() < payload_cap {
            payload_buf.resize(payload_cap, 0u8);
        }

        let count_opt = self.endpoint.fast_path_graduate_with_cold_flights(
            core,
            neigh_id,
            path_mtu_payload,
            max_flight_payload,
            &mut out_flights[..flight_cap],
            &mut payload_buf[..payload_cap],
        );

        let mut graduated = count_opt.is_some();
        if let Some(count) = count_opt
            && count != 0
        {
            let slice_seg_mss = |f: &FastPathExtractedFlight| {
                if f.seg_mss != 0 && f.seg_mss < f.payload_len {
                    f.seg_mss
                } else {
                    0
                }
            };
            let push_chunk_flight = |io: &mut P,
                                     fast_path: &mut FastPathState,
                                     f: &FastPathExtractedFlight,
                                     payload: &[u8],
                                     allow_heap_fallback: bool|
             -> bool {
                fast_path.chunk_pool.ensure_source(|| io.tx_chunk_source());
                let mut reclaim = || io.reclaim_transmit(usize::MAX);
                let Ok(spans) = fast_path.chunk_pool.alloc_flight_spans_from_slice(
                    payload,
                    allow_heap_fallback,
                    &mut reclaim,
                ) else {
                    return false;
                };
                let _ = fast_path.chunk_retx.push_flight(
                    core_slot,
                    f.tx_instant,
                    f.seq_start,
                    f.seq_end,
                    u32::from(f.payload_len),
                    slice_seg_mss(f),
                    spans,
                );
                fast_path.set_conn_has_chunk_retx(core_slot);
                true
            };
            let mut used_chunks = false;
            let mut ring_added = false;
            let mut chunk_added = false;
            let mut chunk_exhausted = false;
            let (had_other_ring_live, had_other_chunk_live) = {
                let fast_path = self.fast_path.as_ref().unwrap();
                (
                    fast_path.retx_ring.live_count() != 0,
                    fast_path.chunk_retx.live_count() != 0,
                )
            };

            for f in &out_flights[..count] {
                let off = f.payload_offset as usize;
                let len = usize::from(f.payload_len);
                let payload = &payload_buf[off..off + len];
                if !used_chunks && slice_seg_mss(f) == 0 && len <= FAST_PATH_RETX_SLOT_BYTES {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                    if ring.next_slot_occupied().is_none() {
                        let _ = ring.alloc_slot_for_conn(
                            &mut fast_path.conn_tx_fifo[idx],
                            core_slot,
                            f.tx_instant,
                            f.seq_start,
                            f.seq_end,
                            payload,
                        );
                        ring_added = true;
                        continue;
                    }
                }
                used_chunks = true;
                if push_chunk_flight(
                    &mut self.io,
                    self.fast_path.as_deref_mut().unwrap(),
                    f,
                    payload,
                    false,
                ) {
                    chunk_added = true;
                } else {
                    chunk_exhausted = true;
                    break;
                }
            }

            if chunk_exhausted {
                // Roll back partial extraction and attempt clean reinjection into
                // cold TCP so `TxChunkSource` exhaustion never corrupts flights.
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    if ring_added {
                        let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                        ring.commit_detach_conn_fifo(&mut fast_path.conn_tx_fifo[idx]);
                    }
                    if chunk_added {
                        fast_path.discard_chunk_retx_for_core(core_slot);
                    }
                }
                let reinject: Vec<ntcp::FastPathFlightSlice<'_>> = out_flights[..count]
                    .iter()
                    .map(|f| {
                        let off = f.payload_offset as usize;
                        ntcp::FastPathFlightSlice {
                            seq_start: f.seq_start,
                            seq_end: f.seq_end,
                            payload: &payload_buf[off..off + usize::from(f.payload_len)],
                            tx_instant: f.tx_instant,
                            seg_mss: slice_seg_mss(f),
                        }
                    })
                    .collect();
                if self.endpoint.fast_path_inject_flights(core_slot, &reinject) {
                    graduated = false;
                } else {
                    // Simultaneous DMA-slab + BufferMemory exhaustion: store retx-only
                    // flights via heap fallback (never submitted to NIC DMA).
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    for f in &out_flights[..count] {
                        let off = f.payload_offset as usize;
                        let ok = push_chunk_flight(
                            &mut self.io,
                            fast_path,
                            f,
                            &payload_buf[off..off + usize::from(f.payload_len)],
                            true,
                        );
                        assert!(ok, "heap fallback for retx-only graduated flight");
                    }
                    if had_other_chunk_live {
                        fast_path.chunk_retx.note_out_of_order_tx();
                    }
                    fast_path.pto_deferred_until = 0;
                }
            } else {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                if ring_added && had_other_ring_live {
                    fast_path
                        .retx_ring
                        .as_mut()
                        .expect("initialized above")
                        .note_out_of_order_tx();
                }
                if chunk_added && had_other_chunk_live {
                    fast_path.chunk_retx.note_out_of_order_tx();
                }
                fast_path.pto_deferred_until = 0;
            }
        }
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.extract_flights_scratch = out_flights;
            fast_path.extract_payload_scratch = payload_buf;
        }
        if graduated {
            self.set_fast_path_active(true);
            self.maybe_install_fast_path_flow_mark(core, core_slot);
        } else {
            self.disarm_unused_egress_if_inactive(core, idx);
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
                || r.tx_packet_staged != 0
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
        let has_ring = fast_path.retx_ring.live_count() != 0;
        let has_chunks = fast_path.chunk_retx.live_count() != 0;
        if !has_ring && !has_chunks {
            return None;
        }
        let pto_ticks = ticks_from_us(
            self.config.tcp.connection.timebase,
            u64::from(fast_path.min_pto_us),
        );
        let mut deadline_for = |cs: u32, tx_at: Instant| {
            (!fast_path.is_handoff_pending(cs)).then(|| {
                self.endpoint
                    .fast_path_flight_pto_deadline(cs)
                    .unwrap_or_else(|| tx_at.saturating_add(pto_ticks))
            })
        };
        let mut best: Option<Instant> = None;
        if has_ring
            && let Some(ring) = fast_path.retx_ring.as_ref()
            && let Some(d) = ring.earliest_exact_deadline(&mut deadline_for)
        {
            best = Some(d);
        }
        if has_chunks
            && let Some(d) = fast_path.chunk_retx.earliest_exact_deadline(&mut deadline_for)
        {
            best = Some(best.map_or(d, |prev| prev.min(d)));
        }
        best
    }

    /// Cold helper: check floor-expired `FastPathRetxRing` and `ChunkRetxTable`
    /// entries against each connection's exact RFC 8985 §7.2 / RFC 6298 §5.3
    /// `fast_path_flight_pto_deadline`, promoting only truly due connections and
    /// caching `pto_deferred_until` so live progressing pipelined flows never
    /// spuriously promote or re-scan per burst.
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
            let handoff = &fast_path.handoff;
            let endpoint = &self.endpoint;
            let mut best_future: Option<Instant> = None;
            let visit_due = |cs: u32,
                             due_conns: &mut [u32; MAX_TIMEOUT_PROMOTIONS_PER_BURST],
                             due_len: &mut usize,
                             min_deferred: &mut Option<Instant>|
             -> bool {
                if let Some(deadline) = endpoint.fast_path_flight_pto_deadline(cs)
                    && now < deadline
                {
                    *min_deferred =
                        Some((*min_deferred).map_or(deadline, |prev| prev.min(deadline)));
                    return true;
                }
                if !due_conns[..*due_len].contains(&cs) {
                    due_conns[*due_len] = cs;
                    *due_len += 1;
                }
                *due_len < cap
            };
            if let Some(ring) = fast_path.retx_ring.as_ref()
                && ring.live_count() != 0
                && let Some(d) = ring.scan_floor_expired(
                    now,
                    pto_ticks,
                    |cs| handoff.is_pending(cs),
                    |cs| visit_due(cs, &mut due_conns, &mut due_len, &mut min_deferred),
                )
            {
                best_future = Some(d);
            }
            if due_len < cap
                && fast_path.chunk_retx.live_count() != 0
                && let Some(d) = fast_path.chunk_retx.scan_floor_expired(
                    now,
                    pto_ticks,
                    |cs| handoff.is_pending(cs),
                    |cs| visit_due(cs, &mut due_conns, &mut due_len, &mut min_deferred),
                )
            {
                best_future = Some(best_future.map_or(d, |prev| prev.min(d)));
            }
            best_future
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

    #[cold]
    #[inline(never)]
    fn promote_due_fast_path_delack_entries(&mut self, now: Instant) -> Result<(usize, bool)> {
        let mut promoted = 0usize;
        let mut blocked = false;
        while promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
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
                    promoted += 1;
                } else {
                    blocked = true;
                }
            }
        }
        Ok((promoted, blocked))
    }

    #[inline]
    fn check_and_promote_due_fast_path_pto(&mut self, now: Instant) -> Result<(usize, bool)> {
        if !self
            .fast_path
            .as_ref()
            .is_some_and(|r| r.retx_ring.live_count() != 0 || r.chunk_retx.live_count() != 0)
        {
            return Ok((0, false));
        }
        let pto_ticks = ticks_from_us(
            self.config.tcp.connection.timebase,
            u64::from(self.fast_path.as_ref().unwrap().min_pto_us),
        );
        let needs_check = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            now >= fast_path.pto_deferred_until
                && (fast_path
                    .retx_ring
                    .as_mut()
                    .is_some_and(|ring| ring.oldest_reached_floor(now, pto_ticks))
                    || fast_path.chunk_retx.oldest_reached_floor(now, pto_ticks))
        };
        if needs_check {
            core::hint::cold_path();
            return self.promote_due_fast_path_retx_timeouts(
                now,
                pto_ticks,
                MAX_TIMEOUT_PROMOTIONS_PER_BURST,
            );
        }
        Ok((0, false))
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
            let _ = self.promote_due_fast_path_delack_entries(now);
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
        self.check_and_promote_due_fast_path_pto(now)
            .is_ok_and(|(promoted, _)| promoted != 0)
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
            fast_path.clear_all_pending_tx();
            fast_path.release_all_chunks();
            if !std::thread::panicking() {
                debug_assert_eq!(
                    fast_path.chunk_pool.live(),
                    0,
                    "Network::drop_fast_path left live FastPathChunkPool ChunkRefs"
                );
            }
            fast_path.pending_tx_spill.clear();
            let burst_len = fast_path.take_and_reset_active_rx_burst();
            if burst_len != 0 {
                self.io.release_rx_burst(burst_len);
            }
        }
    }

    /// Promote a full active `FastRxSlot` out of the active RX burst into an
    /// owned payload-trimmed [`RxFrame`].
    #[inline]
    fn promote_fast_rx_slot_frame(&mut self, slot: FastRxSlot) -> Result<RxFrame> {
        let payload_len = usize::from(slot.payload_len);
        let payload_off = usize::from(slot.frame_payload_off);
        match self.io.promote_rx_slot(slot.slot_token) {
            Ok(Some(mut promoted)) if payload_off + payload_len <= promoted.len() => {
                promoted.advance(payload_off);
                promoted.truncate(payload_len);
                Ok(promoted)
            }
            Ok(_) => {
                #[allow(unsafe_code)]
                // SAFETY: `slot.payload_ptr` is valid inside the active burst.
                let bytes = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
                Ok(RxFrame::copy_from_slice(bytes))
            }
            Err(error) => {
                self.maybe_release_empty_fast_path_rx_burst();
                Err(self.stop_with_error(error))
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
        let frame = self.promote_fast_rx_slot_frame(slot)?;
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
    #[inline(always)]
    fn retire_fast_path_acked(
        &mut self,
        conn_slot: usize,
        accepted_slot: u32,
        acked_to: u32,
        acked_bytes: u32,
        in_flight_segs: u16,
    ) {
        if acked_bytes == 0 {
            return;
        }
        let wake_writer = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let fifo = &mut fast_path.conn_tx_fifo[accepted_slot as usize];
            if let Some(ring) = fast_path.retx_ring.as_mut() {
                ring.retire_conn_acked(fifo, acked_to, in_flight_segs);
            }
            if fast_path.chunk_retx.live_count() != 0 {
                core::hint::cold_path();
                fast_path.retire_conn_chunk_acked(accepted_slot, acked_to, in_flight_segs);
            }
            fast_path.write_waiting_live != 0
        };
        if wake_writer {
            core::hint::cold_path();
            self.on_fast_path_ack_write_waiting(conn_slot, accepted_slot);
        }
    }

    #[inline(always)]
    fn begin_fast_path_rx_burst(
        &mut self,
        now: Instant,
        received: usize,
        signaled_readable: bool,
    ) -> u32 {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let egress_ok = self.host.fast_path_egress_table().is_some();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if !egress_ok && fast_path.egress_valid {
            fast_path.bump_egress_epoch();
        }
        fast_path.egress_valid = egress_ok;
        if received != 0 {
            fast_path.active_rx_burst_len = received;
            fast_path.active_fast_rx_count = 0;
            fast_path.active_fast_rx_live = 0;
            fast_path.burst_now_instant = now;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            fast_path.burst_signaled_readable = signaled_readable;
            fast_path.in_rx_burst_loop = true;
        }
        let us = fast_path.cached_now_us(now, timebase);
        let _ = fast_path.cached_ts_tick(now, timebase, granularity);
        us
    }

    /// Shared hot RX burst loop for both explicit [`Self::drive_fast_path`]
    /// (`EXPLICIT = true`) and transparent [`Self::drive_rx_burst_fast_path`]
    /// (`EXPLICIT = false`). Zero-overhead monomorphized via `#[inline(always)]`.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn drive_rx_burst_core<const EXPLICIT: bool>(
        &mut self,
        slots: &[RxBurstSlot],
        now: Instant,
        now_us: u32,
        mut out_ready: Option<&mut [FastPathReadyEvent]>,
        mut summary: Option<&mut FastPathDriveSummary>,
        mut receive_work: Option<&mut usize>,
        mut report: Option<&mut DriveReport>,
    ) -> Result<()> {
        let received = slots.len();
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            unreachable!("RPC fast path requires Ethernet link")
        };
        let IpAddr::V4(local_ipv4) = self.config.local_address else {
            unreachable!("RPC fast path requires IPv4 address")
        };
        let local_ipv4_be = u32::from_ne_bytes(local_ipv4.octets());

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
            if EXPLICIT {
                summary.as_deref_mut().unwrap().rx_packets += 1;
                self.counters.received += 1;
            }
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
                                    if EXPLICIT {
                                        summary.as_deref_mut().unwrap().slow_work_pending = true;
                                    } else {
                                        *receive_work.as_deref_mut().unwrap() += 1;
                                        report.as_deref_mut().unwrap().received += 1;
                                    }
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
                                        ..
                                    } => {
                                        let frame_payload_off =
                                            FAST_PATH_ETH_IPV4_LEN + usize::from(payload_offset);
                                        debug_assert!(
                                            frame_payload_off + usize::from(payload_len)
                                                <= usize::from(slot.len)
                                        );
                                        let generation = core_meta.generation;
                                        self.retire_fast_path_acked(
                                            conn_slot,
                                            accepted_slot,
                                            acked_to,
                                            acked_bytes,
                                            in_flight_segs,
                                        );
                                        if self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot]
                                            .is_active()
                                        {
                                            core::hint::cold_path();
                                            self.move_active_fast_rx_to_pending(conn_slot)?;
                                        }
                                        let emit_new_idx = {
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
                                            let (bidx, is_new) = if existing_bidx == u8::MAX {
                                                let b = fast_path.active_fast_rx_count;
                                                fast_path.active_fast_rx[b] = ActiveFastRx {
                                                    conn_slot: conn_slot as u32,
                                                    core_slot: accepted_slot,
                                                };
                                                fast_path.native_to_core[conn_slot].burst_idx =
                                                    b as u8;
                                                fast_path.active_fast_rx_count = b + 1;
                                                (b, true)
                                            } else {
                                                (usize::from(existing_bidx), false)
                                            };
                                            if need_immediate_ack {
                                                fast_path.burst_immediate_ack_mask |= 1u64 << bidx;
                                            }
                                            if is_new { Ok(bidx) } else { Err(bidx) }
                                        };
                                        if EXPLICIT {
                                            self.clear_empty_reader_slot(conn_slot);
                                            let out = out_ready.as_deref_mut().unwrap();
                                            let sum = summary.as_deref_mut().unwrap();
                                            match emit_new_idx {
                                                Ok(bidx) => {
                                                    debug_assert_eq!(bidx, sum.fast_ready);
                                                    out[bidx] = FastPathReadyEvent {
                                                        conn_id: ConnId {
                                                            instance: self.instance,
                                                            slot: conn_slot,
                                                            generation,
                                                        },
                                                        record: core_meta.record(),
                                                        payload_len,
                                                    };
                                                    sum.fast_ready += 1;
                                                }
                                                Err(bidx) => {
                                                    out[bidx].payload_len = out[bidx]
                                                        .payload_len
                                                        .saturating_add(payload_len);
                                                }
                                            }
                                        } else {
                                            if let Some(conn) =
                                                self.connections[conn_slot].value.as_mut()
                                            {
                                                conn.pending_events |= READABLE;
                                                self.ready.push(conn_slot);
                                            }
                                            self.clear_empty_reader_slot(conn_slot);
                                            *receive_work.as_deref_mut().unwrap() += 1;
                                            report.as_deref_mut().unwrap().received += 1;
                                        }
                                        i += 1;
                                        continue;
                                    }
                                    FastPathPipeRxOutcome::FastPureAck {
                                        slot: accepted_slot,
                                        acked_to,
                                        acked_bytes,
                                        in_flight_segs,
                                        ..
                                    } => {
                                        self.retire_fast_path_acked(
                                            conn_slot,
                                            accepted_slot,
                                            acked_to,
                                            acked_bytes,
                                            in_flight_segs,
                                        );
                                        if EXPLICIT {
                                            summary.as_deref_mut().unwrap().fast_acks += 1;
                                        } else {
                                            *receive_work.as_deref_mut().unwrap() += 1;
                                            report.as_deref_mut().unwrap().received += 1;
                                        }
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
                                            if EXPLICIT {
                                                summary.as_deref_mut().unwrap().slow_work_pending =
                                                    true;
                                            } else {
                                                *receive_work.as_deref_mut().unwrap() += 1;
                                                report.as_deref_mut().unwrap().received += 1;
                                            }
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
            let consumed = self.drive_fast_path_slow_from_burst_inner(slots, i, now)?;
            if EXPLICIT {
                let sum = summary.as_deref_mut().unwrap();
                sum.rx_packets += consumed - 1;
                self.counters.received += (consumed - 1) as u64;
                sum.slow_packets += consumed;
                sum.slow_work_pending = true;
            } else {
                *receive_work.as_deref_mut().unwrap() += consumed;
                report.as_deref_mut().unwrap().received += consumed;
            }
            i += consumed;
        }
        Ok(())
    }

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
        self.advance_fast_path_clock_raw(now)?;

        let mut summary = FastPathDriveSummary::default();
        let now_us = self.begin_fast_path_rx_burst(now, 0, false);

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
        //     reservation has cleared.
        if !self.retained.is_empty() {
            core::hint::cold_path();
            let (_, delivered) = self.replay_retained_inputs(now, self.retained.len());
            if delivered != 0 {
                summary.slow_packets += delivered;
                summary.slow_work_pending = true;
            }
        }

        // 1. O(1) earliest-deadline delayed-ACK check over prior unreplied requests.
        if self.fast_path.as_ref().unwrap().delack_ring.has_due(now) {
            core::hint::cold_path();
            let (promoted, blocked) = self.promote_due_fast_path_delack_entries(now)?;
            summary.timeouts_promoted += promoted;
            if blocked {
                summary.slow_work_pending = true;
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

        // 3. Process each packet in the burst via shared monomorphized RX core.
        let loop_res = self.drive_rx_burst_core::<true>(
            &slots[..received],
            now,
            now_us,
            Some(out_ready),
            Some(&mut summary),
            None,
            None,
        );
        if received != 0 {
            self.fast_path.as_deref_mut().unwrap().in_rx_burst_loop = false;
        }
        if let Err(err) = loop_res {
            let release_len = self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .take_and_reset_active_rx_burst();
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

        // 4. O(1) FIFO oldest-bit TX PTO timeout check over `FastPathRetxRing` and
        //    `ChunkRetxTable` after draining the RX burst.
        let (pto_promoted, pending_blocked) = self.check_and_promote_due_fast_path_pto(now)?;
        summary.timeouts_promoted += pto_promoted;
        if pending_blocked || summary.timeouts_promoted > 0 {
            summary.slow_work_pending = true;
        }

        // If the burst produced no active fast-RX slots, bulk-release immediately.
        if received != 0 && self.fast_path.as_ref().is_some_and(|r| r.active_fast_rx_live == 0) {
            let burst_len = self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .take_and_reset_active_rx_burst();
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

    /// Out-of-line slow/bulk RX fallback for both `drive_fast_path` and
    /// `drive_rx_burst_fast_path`: tries consecutive same-flow batching
    /// (`deliver_burst_slow_run`) when the next slot shares the 4-tuple,
    /// otherwise promotes the single slow slot. Returns slots consumed.
    #[cold]
    #[inline(never)]
    fn drive_fast_path_slow_from_burst_inner(
        &mut self,
        slots: &[RxBurstSlot],
        index: usize,
        now: Instant,
    ) -> Result<usize> {
        if index + 1 < slots.len()
            && crate::driver::burst_pair_may_batch(slots[index], slots[index + 1])
        {
            // Capture pure-ACK graduation metadata from `slots[index]` BEFORE
            // `deliver_burst_slow_run` promotes or frees any burst slot mbuf.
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
            let needs_sync = self.fast_path_state_unsynced(core_slot)
                || self.fast_path.as_ref().is_some_and(|r| {
                    r.is_handoff_pending(core_slot) || r.conn_has_unsent_tx(core_slot)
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
        let live_core_at = |idx: usize| -> Option<ntcp::ConnectionId> {
            let cmeta = self
                .fast_path
                .as_ref()
                .and_then(|r| r.core_to_native.get(idx).copied())?;
            if !cmeta.active {
                return None;
            }
            let slot_entry = self.connections.get(cmeta.conn_slot as usize)?;
            if slot_entry.generation != cmeta.generation {
                return None;
            }
            let conn = slot_entry.value.as_ref()?;
            (!conn.close_requested && !conn.abort_requested && !conn.released).then_some(conn.core)
        };
        let grad_core = target_core_slot
            .and_then(|core_slot| live_core_at(core_slot as usize))
            .or_else(|| {
                let key = raw_key?;
                let IpAddr::V4(local_ip) = self.config.local_address else {
                    return None;
                };
                let tuple = ntcp::Tuple {
                    local: std::net::SocketAddr::new(
                        IpAddr::V4(local_ip),
                        (key.wire_ports >> 16) as u16,
                    ),
                    remote: std::net::SocketAddr::new(
                        IpAddr::V4(std::net::Ipv4Addr::from(key.peer_ipv4_be.to_ne_bytes())),
                        (key.wire_ports & 0xffff) as u16,
                    ),
                };
                let core = self.endpoint.connection_id(tuple)?;
                live_core_at(core.index())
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

    /// Spill the unread tail `[consumed..]` of an active burst `FastRxSlot` into
    /// copybreak `small_rx` (or promoted `pending_fast_rx`) and release empty burst.
    /// Returns `true` if unread bytes remain queued.
    #[cold]
    #[inline(never)]
    fn spill_active_fast_rx_tail(
        &mut self,
        conn_slot: usize,
        slot: FastRxSlot,
        consumed: usize,
    ) -> bool {
        let payload_len = usize::from(slot.payload_len);
        #[allow(unsafe_code)]
        // SAFETY: `slot` is active inside the current RX burst and `consumed < payload_len`.
        let tail_bytes =
            unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
        let copied_tail = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let ok = fast_path.try_copybreak_small_rx(
                conn_slot,
                &tail_bytes[consumed..payload_len],
                slot.payload_len,
                false,
            );
            fast_path.fast_rx_slots[conn_slot].clear();
            fast_path.active_fast_rx_live -= 1;
            ok
        };
        if copied_tail {
            self.maybe_release_empty_fast_path_rx_burst();
            return true;
        }
        let tail = self.promote_partial_fast_rx_frame(slot, consumed);
        // `#263` §3.3: release active RX burst mbufs AFTER `promote_partial_fast_rx_frame`
        // finishes reading/promoting `slot`.
        self.maybe_release_empty_fast_path_rx_burst();
        if let Some(frame) = tail
            && !frame.is_empty()
        {
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .push_pending_fast_rx_frame(conn_slot, frame);
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn try_read_fast_rx_partial_slot(&mut self, id: ConnId, out: &mut [u8]) -> usize {
        let take = out.len();
        let slot = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let s = fast_path.fast_rx_slots[id.slot];
            #[allow(unsafe_code)]
            // SAFETY: `s` is active inside the current RX burst and `take < s.payload_len`.
            let src = unsafe { core::slice::from_raw_parts(s.payload_ptr, usize::from(s.payload_len)) };
            out.copy_from_slice(&src[..take]);
            fast_path.native_to_core[id.slot].read_cursor_delta += take as u64;
            s
        };
        let in_burst = {
            let fast_path = self.fast_path.as_ref().unwrap();
            fast_path.active_fast_rx_count != 0
                && !fast_path.burst_signaled_readable
                && fast_path.native_to_core[id.slot].burst_idx != u8::MAX
        };
        if self.spill_active_fast_rx_tail(id.slot, slot, take)
            && !in_burst
            && let Some(conn) = self.connections[id.slot].value.as_mut()
        {
            conn.pending_events |= READABLE;
            self.ready.push(id.slot);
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
                copied += fast_path.pending_fast_rx[id.slot].read_into(&mut out[copied..]);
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
                    let _ = self.spill_active_fast_rx_tail(id.slot, slot, rem);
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
    #[inline(always)]
    fn advance_fast_path_clock_raw(&mut self, now: Instant) -> Result<()> {
        match advance_clock(
            &mut self.endpoint,
            &mut self.empty_reader,
            &mut self.now,
            now,
        ) {
            Ok(()) => Ok(()),
            Err(
                error @ Error::Tcp(ntcp::EndpointError::Connection(
                    ntcp::Error::AmbiguousTimeJump,
                )),
            ) => {
                core::hint::cold_path();
                Err(self.stop_with_cause(error))
            }
            Err(error) => {
                core::hint::cold_path();
                Err(error)
            }
        }
    }

    #[inline(always)]
    fn advance_fast_path_clock_if_needed(&mut self, now: Instant) -> Result<()> {
        if now != self.now {
            return self.advance_fast_path_clock_raw(now);
        }
        Ok(())
    }

    #[inline(always)]
    fn try_advance_fast_path_clock(&mut self, now: Instant) -> bool {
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
            return false;
        }
        true
    }

    #[inline(always)]
    fn ensure_fast_path_drive_active(&mut self) {
        if self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_ACTIVE || !self.fast_path_active_flag
        {
            core::hint::cold_path();
            self.set_fast_path_active(true);
        }
    }

    #[inline(always)]
    fn ensure_fast_path_egress_valid<const RECORD_STAT: bool>(&mut self) -> bool {
        if self.fast_path.as_ref().unwrap().egress_valid {
            return true;
        }
        self.refresh_fast_path_egress_valid_cold::<RECORD_STAT>()
    }

    #[cold]
    #[inline(never)]
    fn refresh_fast_path_egress_valid_cold<const RECORD_STAT: bool>(&mut self) -> bool {
        let valid = self.host.fast_path_egress_table().is_some();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.egress_valid = valid;
        if !valid && RECORD_STAT {
            fast_path.stats.tx_egress_not_ready += 1;
        }
        valid
    }

    #[inline(always)]
    fn flush_opposite_staged_tx<const CHECK_PACKET: bool>(&mut self) -> Result<bool> {
        let has_opposite = {
            let fp = self.fast_path.as_ref().unwrap();
            if CHECK_PACKET {
                fp.tx_packet_staged != 0
            } else {
                fp.tx_staged_since_flush != 0
            }
        };
        if !has_opposite {
            return Ok(true);
        }
        self.flush_opposite_staged_tx_cold()
    }

    #[cold]
    #[inline(never)]
    fn flush_opposite_staged_tx_cold(&mut self) -> Result<bool> {
        if self.flush_fast_path_staged_only()? != 0 {
            self.counters.backend_backpressure += 1;
            self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
            return Ok(false);
        }
        Ok(true)
    }

    #[inline(always)]
    fn fast_path_tx_mark(&self) -> u64 {
        match self.tx_completion {
            ntcp_io::TxCompletion::Counter => self.tx_submitted,
            _ => self.tx_epoch,
        }
    }

    #[inline(always)]
    fn fast_path_conn_in_device(&self, conn_slot: usize) -> bool {
        match self.tx_completion {
            ntcp_io::TxCompletion::Synchronous => false,
            ntcp_io::TxCompletion::Counter => {
                let mark =
                    self.fast_path.as_ref().unwrap().native_to_core[conn_slot].tx_mark & !HELD;
                mark > self.io.tx_submissions_completed()
            }
            ntcp_io::TxCompletion::NextPoll => {
                let mark =
                    self.fast_path.as_ref().unwrap().native_to_core[conn_slot].tx_mark & !HELD;
                mark == self.tx_epoch
            }
        }
    }

    #[inline(always)]
    fn mark_fast_path_autocork_held(&mut self, conn_slot: usize) {
        let nmeta = &mut self.fast_path.as_deref_mut().unwrap().native_to_core[conn_slot];
        if (nmeta.tx_mark & HELD) == 0 {
            nmeta.tx_mark |= HELD;
            nmeta.fast_tx_dirty = true;
            self.counters.autocorked += 1;
        }
    }

    #[inline(always)]
    fn take_fast_path_nodelay_push(&mut self, core_slot: u32) -> bool {
        let f =
            &mut self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize];
        let had = (*f & FAST_PATH_CONN_NODELAY_PUSH) != 0;
        *f &= !FAST_PATH_CONN_NODELAY_PUSH;
        had
    }

    #[inline(always)]
    fn resolve_or_graduate_fast_path_hot(
        &mut self,
        id: ConnId,
        core_slot: u32,
    ) -> Option<ntcp::HotFastPathConn> {
        match self.endpoint.fast_path_slot_hot(core_slot) {
            Some(h) if h.fast_ok() => Some(*h),
            _ => self.graduate_and_get_fast_path_hot_cold(id, core_slot),
        }
    }

    #[cold]
    #[inline(never)]
    fn graduate_and_get_fast_path_hot_cold(
        &mut self,
        id: ConnId,
        core_slot: u32,
    ) -> Option<ntcp::HotFastPathConn> {
        if let Ok(core) = self.open_core(id) {
            self.maybe_graduate_fast_path(core);
        }
        let h = self.endpoint.fast_path_slot_hot(core_slot)?;
        h.fast_ok().then_some(*h)
    }

    #[inline(always)]
    fn check_fast_path_pipe_flight_room(
        &mut self,
        core_slot: u32,
        hot: &ntcp::HotFastPathConn,
    ) -> bool {
        if !hot.has_flight() {
            return true;
        }
        let in_flight = if hot.tx_slot == FAST_PATH_NONE_U16 {
            1
        } else {
            hot.tx_slot & PIPE_SLOT_COUNT_MASK
        };
        if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
            if hot.flight_bytes() >= self.fast_path_high_bdp_flight_threshold(hot.mss) {
                self.mark_conn_high_bdp(core_slot as usize);
            }
            return false;
        }
        true
    }

    #[inline(always)]
    fn record_fast_path_tx_submitted<const PACKET_STAGED: bool>(
        &mut self,
        conn_slot: usize,
        core_slot: u32,
        wire_segs: u64,
        is_gso: bool,
        unsent_consumed: usize,
    ) -> Result<()> {
        count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, wire_segs);
        if is_gso {
            self.counters.segmented += 1;
        }
        self.counters.transmitted += wire_segs;
        let tx_mark = self.fast_path_tx_mark();
        let should_flush = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.mark_burst_conn_done(conn_slot);
            if fast_path.delack_ring.live_count() != 0 {
                fast_path.clear_delack_slot(core_slot);
            }
            if unsent_consumed != 0 {
                fast_path.unsent_tx_total_bytes =
                    fast_path.unsent_tx_total_bytes.saturating_sub(unsent_consumed);
                fast_path.mark_unsent_empty_if_needed(core_slot);
            }
            let meta = &mut fast_path.native_to_core[conn_slot];
            meta.tx_mark = tx_mark;
            meta.fast_tx_dirty = true;
            fast_path.stats.tx_fast_wire_packets += wire_segs;
            let staged = if PACKET_STAGED {
                &mut fast_path.tx_packet_staged
            } else {
                &mut fast_path.tx_staged_since_flush
            };
            *staged += 1;
            *staged >= fast_path.tx_flush_threshold
        };
        if should_flush {
            let _ = self.flush_fast_path_staged_only()?;
        }
        Ok(())
    }

    #[inline(always)]
    fn finish_fast_path_push_report(
        &mut self,
        transmitted: usize,
        tx_blocked: bool,
        more: bool,
        defer: bool,
    ) -> Result<PushReport> {
        if defer {
            return Ok(PushReport {
                transmitted,
                tx_blocked,
                more,
                more_work: true,
            });
        }
        let rem = self.flush_fast_path_staged_only()?;
        Ok(PushReport {
            transmitted,
            tx_blocked,
            more,
            more_work: more
                || tx_blocked
                || rem != 0
                || self.tx_staged != 0
                || self.has_staged_fast_path_tx(),
        })
    }

    #[cold]
    #[inline(never)]
    fn finish_cold_handoff_push(
        &mut self,
        id: ConnId,
        now: Instant,
        emitted: usize,
        synced: bool,
        had_nodelay_push: bool,
        flush_staged: bool,
    ) -> Result<PushReport> {
        if flush_staged {
            let _ = self.flush_fast_path_staged_only()?;
        }
        if had_nodelay_push
            && let Some(c) = self.connections[id.slot].value.as_mut()
        {
            c.nodelay_push = true;
        }
        if !synced {
            return Ok(PushReport {
                transmitted: emitted,
                tx_blocked: true,
                more: false,
                more_work: true,
            });
        }
        self.push(id, now).map(|mut rep| {
            rep.transmitted = rep.transmitted.saturating_add(emitted);
            rep
        })
    }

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

        if (self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_ACTIVE
            || !self.fast_path_active_flag)
            && self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        {
            core::hint::cold_path();
            self.set_fast_path_active(true);
        }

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
            let fast_path = self.fast_path.as_deref_mut().unwrap();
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
            || fast_path.conn_has_chunk_retx(core_slot)
            || self.endpoint.fast_path_has_pacing()
        {
            return self.try_write_fast_path_multi(id, core_slot, data, now);
        }
        if now < self.now {
            core::hint::cold_path();
            fast_path.stats.tx_slow_queue_busy += 1;
            return None;
        }
        if !self.ensure_fast_path_egress_valid::<true>() {
            return None;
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
        // coalescing slots are already occupied by other active connections.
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
            if !self.try_advance_fast_path_clock(now) {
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

        if !self.try_advance_fast_path_clock(now) {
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
        if fast_path
            .try_alloc_and_store_pending_tx(id, core_slot, data, max_room, now)
            .is_none()
        {
            if !nodelay && data.len() < hot_mss {
                return None;
            }
            return self.emit_fast_path_tx(id, core_slot, data, now);
        }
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
            Ok(FastTxEmit::HandedOffToCold { .. }) => Some(Ok(data.len())),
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
        debug_assert!(!self.fast_path.as_ref().unwrap().conn_has_chunk_retx(core_slot));
        if !self.flush_opposite_staged_tx::<true>()? {
            return Ok(FastTxEmit::FallbackToCold);
        }
        if !self.ensure_fast_path_egress_valid::<true>() {
            return Ok(FastTxEmit::FallbackToCold);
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
        // Pre-check `FastPathRetxRing` wrap collision BEFORE mutating `HotFastPathConn`.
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

        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let result = transmit_fast_path_frame_staged(
            &mut self.io,
            &mut self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload,
            prefix,
            prepared.ipv4_dst_be,
            &mut frame_hdr,
            tcp_len,
            data,
            tcp_csum_offload,
        );

        match result {
            Ok(TxOutcome::Submitted) => {
                // Backend accepted the frame: commit `HotFastPathConn` + `FastPathRetxRing`.
                let seq_start = prepared.seq_start;
                let seq_end = prepared.seq_end;
                let _ = self.endpoint.fast_path_tx_reply_commit_pipelined(prepared);
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let fifo = &mut fast_path.conn_tx_fifo[core_slot as usize];
                    let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                    let _slot = ring.alloc_slot_for_conn(
                        fifo,
                        core_slot,
                        now,
                        seq_start,
                        seq_end,
                        data,
                    );
                }
                self.record_fast_path_tx_submitted::<false>(id.slot, core_slot, 1, false, 0)?;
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
        // Zero-window persist requires cold TCP's persist timer; a pending
        // handoff must drain before accepting new fast-path unsent bytes.
        if !open
            || !hot.fast_ok()
            || hot.peer_wnd_wire == 0
            || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot)
        {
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
        let mem_need = self.fast_path.as_ref().unwrap().fast_path_tx_mem_need(
            core_slot,
            hot.flight_bytes(),
            data.len(),
        );
        if used_after > send_cap || !self.endpoint.fast_path_tx_memory_ok(mem_need) {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        }
        let push_res = {
            let io = &mut self.io;
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.push_unsent_tx(id, core_slot, data, now, io)
        };
        match push_res {
            Ok(()) => {}
            Err(ChunkAllocError::Io(io_err)) => return Err(self.stop_with_error(io_err)),
            Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
                return Ok(FastTxEmit::FallbackToCold);
            }
        }
        // Emit at most 1 partial segment immediately if `cwnd` has partial room,
        // respecting 1-frame caller transmit budgets.
        let drain = self.drain_fast_path_tx_conn(id, core_slot, now, 1)?;
        if drain.fallback_to_cold {
            let _ = self.flush_fast_path_staged_only()?;
            let synced = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(FastTxEmit::HandedOffToCold {
                emitted: drain.submissions,
                synced,
            });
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
                FastTxEmit::QueuedUnsent(n) | FastTxEmit::HandedOffToCold { emitted: n, .. } => {
                    emitted += n;
                }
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
            let _ = self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, self.now)?;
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
            let _ = self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, tx_now)?;
            return Ok(FastTxEmit::FallbackToCold);
        }
        match self.emit_fast_path_tx_outcome(id, core_slot, &payload[..chunk], tx_now)? {
            FastTxEmit::Submitted => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    if self
                        .fast_path
                        .as_deref_mut()
                        .unwrap()
                        .try_alloc_and_store_pending_tx(id, core_slot, tail, chunk_cap, tx_now)
                        .is_none()
                    {
                        let _ = self.flush_pending_fast_path_tx_cold_fallback(
                            id, core_slot, tail, tx_now,
                        )?;
                    }
                }
                Ok(FastTxEmit::Submitted)
            }
            FastTxEmit::QueuedUnsent(n) => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    match self.queue_cwnd_limited_fast_tx(id, core_slot, tail, tx_now)? {
                        FastTxEmit::QueuedUnsent(n2) => return Ok(FastTxEmit::QueuedUnsent(n + n2)),
                        FastTxEmit::HandedOffToCold {
                            emitted: n2,
                            synced,
                        } => {
                            return Ok(FastTxEmit::HandedOffToCold {
                                emitted: n + n2,
                                synced,
                            });
                        }
                        FastTxEmit::Submitted => return Ok(FastTxEmit::QueuedUnsent(n + 1)),
                        FastTxEmit::FallbackToCold => {
                            let synced = self.flush_pending_fast_path_tx_cold_fallback(
                                id, core_slot, tail, tx_now,
                            )?;
                            return Ok(FastTxEmit::HandedOffToCold { emitted: n, synced });
                        }
                    }
                }
                Ok(FastTxEmit::QueuedUnsent(n))
            }
            FastTxEmit::HandedOffToCold {
                emitted,
                mut synced,
            } => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    if synced {
                        synced = self.write_pending_tx_to_cold_or_spill(id, core_slot, tail);
                    } else {
                        self.spill_pending_fast_path_tx(id, core_slot, tail);
                    }
                }
                Ok(FastTxEmit::HandedOffToCold { emitted, synced })
            }
            FastTxEmit::FallbackToCold => {
                core::hint::cold_path();
                let _ = self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, tx_now)?;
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
        if let Some(fp) = self.fast_path.as_ref() {
            debug_assert!(!fp.conn_has_unsent_tx(core_slot));
            debug_assert!(!fp.has_pending_tx_spill(core_slot));
            debug_assert!(fp.conn_tx_fifo[core_slot as usize].is_empty());
            debug_assert!(!fp.conn_has_chunk_retx(core_slot));
        }
        debug_assert!(
            self.endpoint
                .fast_path_slot_hot(core_slot)
                .is_none_or(|hot| !hot.fast_ok())
        );
        debug_assert!(
            self.endpoint
                .fast_path_conn_state(core)
                .is_none_or(|core_state| !core_state.sync_pending)
        );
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
    ) -> Result<bool> {
        if !self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            now,
            FastPathExitReason::TxFallback,
        )? {
            self.spill_pending_fast_path_tx(id, core_slot, payload);
            return Ok(false);
        }
        Ok(self.write_pending_tx_to_cold_or_spill(id, core_slot, payload))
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
                && ring.expand_active_window()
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
        if r.tx_staged_since_flush == 0 && r.tx_packet_staged == 0 {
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
        let (has_fast_staged, has_pkt_staged) = self
            .fast_path
            .as_ref()
            .map_or((false, false), |r| {
                (r.tx_staged_since_flush != 0, r.tx_packet_staged != 0)
            });
        if !has_fast_staged && !has_pkt_staged && self.tx_staged == 0 {
            return Ok(0);
        }
        let mut rem_fast = 0usize;
        if has_fast_staged {
            rem_fast = match self.io.flush_fast_path_staged() {
                Ok(rem) => rem,
                Err(error) => return Err(self.stop_with_error(error)),
            };
        }
        let mut rem_pkt = 0usize;
        if has_pkt_staged || self.tx_staged != 0 {
            rem_pkt = match self.io.flush_transmit() {
                Ok(rem) => rem,
                Err(error) => return Err(self.stop_with_error(error)),
            };
        }
        let remaining = rem_fast.saturating_add(rem_pkt);
        self.tx_staged = remaining;
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.tx_staged_since_flush = rem_fast;
            fast_path.tx_packet_staged = rem_pkt;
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
    fn prepare_fast_path_ack_batch_ctx(&mut self) -> (u32, u32, bool) {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let egress_ok = self.host.fast_path_egress_table().is_some();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.egress_valid = egress_ok;
        let now = self.now;
        (
            fast_path.cached_now_us(now, timebase),
            fast_path.cached_ts_tick(now, timebase, granularity),
            tcp_csum_offload,
        )
    }

    #[cold]
    #[inline(never)]
    fn emit_immediate_burst_acks_budgeted(
        &mut self,
        mut imm_mask: u64,
        max_tx: usize,
    ) -> Result<usize> {
        let (now_us, ts_tick, tcp_csum_offload) = self.prepare_fast_path_ack_batch_ctx();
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
        let (now_us, ts_tick, tcp_csum_offload) = self.prepare_fast_path_ack_batch_ctx();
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
        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let prepared = if !self.fast_path.as_ref().unwrap().egress_valid {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            None
        } else {
            let (unread_rx_truesize, unread_rx_segs) =
                self.fast_path_unread_rx_accounting(conn_slot, generation);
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
                Ok(p) => Some(p),
                Err(reason) => {
                    self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
                    None
                }
            }
        };
        let Some(prepared) = prepared else {
            let _ = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                self.now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(false);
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
        let result = transmit_fast_path_frame_staged(
            &mut self.io,
            &mut self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload,
            prefix,
            prepared.ipv4_dst_be,
            &mut frame_hdr,
            tcp_len,
            &[],
            tcp_csum_offload,
        );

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
            #[allow(unsafe_code)]
            // SAFETY: `slot.payload_ptr` is valid inside the active
            // burst prior to `maybe_release_empty_fast_path_rx_burst`.
            let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
            let copied = self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .try_copybreak_small_rx(conn_slot, src, slot.payload_len, true);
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
        let frame = self.promote_fast_rx_slot_frame(slot)?;
        // `#263` §3.3: release active RX burst mbufs AFTER `promote_rx_slot` and
        // any `slot.payload_ptr` copy finish.
        self.maybe_release_empty_fast_path_rx_burst();
        self.fast_path
            .as_deref_mut()
            .unwrap()
            .push_pending_fast_rx_frame(conn_slot, frame);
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

        let now_us = self.begin_fast_path_rx_burst(now, received, true);

        let result: Result<()> = (|| {
            self.drive_rx_burst_core::<false>(
                &slots[..received],
                now,
                now_us,
                None,
                None,
                Some(receive_work),
                Some(report),
            )?;

            // All slots[..received] have been processed: clear `in_rx_burst_loop`
            // BEFORE emitting immediate ACKs or returning so early mbuf release
            // may run once the loop is complete.
            self.fast_path.as_deref_mut().unwrap().in_rx_burst_loop = false;

            // Emit immediate pure ACKs (RFC 5681 §4.2 / delayed_ack_us == 0)
            // inline on Synchronous backends, and defer on async backends
            // (`NextPoll` / `Counter`) so replies written in the same poll turn
            // piggyback the ACK for free (`#327` §1(a) / `#328` §1.2).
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
            let release_len = self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .take_and_reset_active_rx_burst();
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
        let (core_slot, pending_idx, has_unsent, has_chunk_retx) = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active || meta.generation != id.generation {
                return None;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
                fast_path.conn_has_chunk_retx(meta.core_slot),
            )
        };
        let hot = self.resolve_or_graduate_fast_path_hot(id, core_slot)?;
        self.ensure_fast_path_drive_active();
        let fast_path = self.fast_path.as_ref()?;
        if fast_path.is_handoff_pending(core_slot) {
            return None;
        }
        if !has_unsent
            && !has_chunk_retx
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
                let stored = if pending_idx != u8::MAX {
                    let slot_idx = usize::from(pending_idx);
                    copy_small_slice(
                        &mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len],
                        data,
                    );
                    let pmeta = &mut fast_path.pending_tx_meta[slot_idx];
                    pmeta.len = new_len as u16;
                    pmeta.max_len = pmeta.max_len.max(max_coalesce as u16);
                    pmeta.last_now = pmeta.last_now.max(self.now);
                    true
                } else {
                    fast_path
                        .try_alloc_and_store_pending_tx(
                            id,
                            core_slot,
                            data,
                            max_coalesce,
                            self.now,
                        )
                        .is_some()
                };
                if stored {
                    let start = stream_end.wrapping_add(pend_len as u64);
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
        let hot = self.resolve_or_graduate_fast_path_hot(id, core_slot)?;
        self.ensure_fast_path_drive_active();
        if !self.check_fast_path_pipe_flight_room(core_slot, &hot)
            || self
                .fast_path
                .as_ref()
                .is_none_or(|r| r.is_handoff_pending(core_slot))
        {
            return None;
        }
        self.try_write_slices_fast_path_unsent(id, core_slot, bufs, total_offered)
    }

    /// Queue arbitrary-length write bytes onto `conn_unsent_tx[core_slot]` on a
    /// `FAST_PATH_OK` connection without leaving the fast path.
    #[inline(always)]
    fn try_write_fast_path_unsent(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
    ) -> Option<Result<WriteReceipt>> {
        self.try_write_slices_fast_path_unsent(id, core_slot, &[io::IoSlice::new(data)], data.len())
    }

    #[inline(never)]
    fn try_write_slices_fast_path_unsent(
        &mut self,
        id: ConnId,
        core_slot: u32,
        bufs: &[io::IoSlice<'_>],
        total_offered: usize,
    ) -> Option<Result<WriteReceipt>> {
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
        match self.migrate_pending_tx_to_unsent(id, core_slot) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(err) => return Some(Err(err)),
        }
        let hot = *self.endpoint.fast_path_slot_hot(core_slot)?;
        if !hot.fast_ok() {
            return None;
        }
        let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
        let used = (hot.flight_bytes() as usize).saturating_add(unsent_len);
        let mut send_cap =
            self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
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
        let mem_need = self.fast_path.as_ref().unwrap().fast_path_tx_mem_need(
            core_slot,
            hot.flight_bytes(),
            to_accept,
        );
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
            let push_res = {
                let io = &mut self.io;
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                fast_path.push_unsent_tx(id, core_slot, &slice[..take], self.now, io)
            };
            match push_res {
                Ok(()) => {}
                Err(ChunkAllocError::Io(io_err)) => {
                    return Some(Err(self.stop_with_error(io_err)));
                }
                Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => {
                    if accepted == 0 {
                        return None;
                    }
                    break;
                }
            }
            accepted += take;
            if accepted == to_accept {
                break;
            }
        }
        self.ensure_fast_path_drive_active();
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

    /// Move any existing `pending_tx` bytes for `core_slot` into `conn_unsent_tx`
    /// so `pending_tx` and `conn_unsent_tx` stay strictly mutually exclusive in FIFO order.
    #[inline]
    fn migrate_pending_tx_to_unsent(&mut self, id: ConnId, core_slot: u32) -> Result<bool> {
        let pending_idx = self.fast_path.as_ref().unwrap().native_to_core[id.slot].pending_tx_idx;
        if pending_idx == u8::MAX {
            return Ok(true);
        }
        let slot_idx = usize::from(pending_idx);
        let mut local = core::mem::MaybeUninit::<[u8; FAST_PATH_PENDING_TX_BUF_BYTES]>::uninit();
        let (len, last_now) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let pmeta = fast_path.pending_tx_meta[slot_idx];
            let len = usize::from(pmeta.len);
            if len == 0 {
                fast_path.clear_pending_tx_slot(slot_idx);
                return Ok(true);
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
        let push_res = {
            let io = &mut self.io;
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.push_unsent_tx(id, core_slot, slice, last_now, io)
        };
        match push_res {
            Ok(()) => {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .clear_pending_tx_slot(slot_idx);
                Ok(true)
            }
            Err(ChunkAllocError::Io(io_err)) => Err(self.stop_with_error(io_err)),
            Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => Ok(false),
        }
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
        let (core_slot, pending_idx, has_unsent, is_handoff) = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active || meta.generation != id.generation {
                return None;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
                fast_path.is_handoff_pending(meta.core_slot),
            )
        };
        let hot = *self.endpoint.fast_path_slot_hot(core_slot)?;
        if !hot.fast_ok() || is_handoff {
            return None;
        }
        if now < self.now {
            return Some(Err(Error::TimeWentBackwards));
        }
        self.ensure_fast_path_drive_active();

        if has_unsent {
            return self.push_fast_path_unsent(id, core_slot, now);
        }

        if pending_idx == u8::MAX {
            if let Err(err) = self.advance_fast_path_clock_if_needed(now) {
                return Some(Err(err));
            }
            self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize] &=
                !FAST_PATH_CONN_NODELAY_PUSH;
            if self.has_staged_fast_path_tx()
                && let Err(err) = self.flush_fast_path_staged_only()
            {
                return Some(Err(err));
            }
            return Some(Ok(PushReport {
                transmitted: 0,
                tx_blocked: false,
                more: false,
                more_work: self.tx_staged != 0 || self.has_staged_fast_path_tx(),
            }));
        }

        let fast_path = self.fast_path.as_ref().unwrap();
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
        if let Err(err) = self.advance_fast_path_clock_if_needed(now) {
            return Some(Err(err));
        }

        let had_nodelay_push = self.take_fast_path_nodelay_push(core_slot);
        let should_autocork = self.config.tcp.autocorking
            && !had_nodelay_push
            && self.fast_path_conn_in_device(id.slot)
            && has_flight
            && pend_len < max_coalesce;
        if should_autocork {
            let pmeta = &mut self.fast_path.as_deref_mut().unwrap().pending_tx_meta[slot_idx];
            pmeta.last_now = pmeta.last_now.max(now);
            self.mark_fast_path_autocork_held(id.slot);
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
                    let autocork_tail = self.config.tcp.autocorking
                        && !had_nodelay_push
                        && self.fast_path_conn_in_device(id.slot)
                        && rem_len < max_coalesce;
                    if autocork_tail {
                        self.mark_fast_path_autocork_held(id.slot);
                    } else {
                        match self.flush_pending_fast_path_tx_slot_outcome(tslot) {
                            Ok(FastTxEmit::Submitted) => emitted += 1,
                            Ok(FastTxEmit::QueuedUnsent(n)) => emitted += n,
                            Ok(FastTxEmit::HandedOffToCold { emitted: n, synced }) => {
                                return Some(self.finish_cold_handoff_push(
                                    id,
                                    now,
                                    emitted + n,
                                    synced,
                                    had_nodelay_push,
                                    true,
                                ));
                            }
                            Ok(FastTxEmit::FallbackToCold) => {
                                return Some(self.finish_cold_handoff_push(
                                    id,
                                    now,
                                    emitted,
                                    true,
                                    had_nodelay_push,
                                    true,
                                ));
                            }
                            Err(err) => return Some(Err(err)),
                        }
                    }
                }
                let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                Some(self.finish_fast_path_push_report(emitted, false, false, defer))
            }
            Ok(FastTxEmit::QueuedUnsent(emitted)) => {
                let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                Some(self.finish_fast_path_push_report(emitted, false, false, defer))
            }
            Ok(FastTxEmit::HandedOffToCold { emitted, synced }) => Some(
                self.finish_cold_handoff_push(id, now, emitted, synced, had_nodelay_push, false),
            ),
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
        let (core_slot, pending_idx, has_unsent, has_chunk_retx) = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active || meta.generation != id.generation {
                return None;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
                fast_path.conn_has_chunk_retx(meta.core_slot),
            )
        };
        if data.len() > FAST_PATH_RETX_SLOT_BYTES
            || has_unsent
            || has_chunk_retx
            || self.endpoint.fast_path_has_pacing()
        {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(id, core_slot, data, push_short, now);
        }
        let hot = self.resolve_or_graduate_fast_path_hot(id, core_slot)?;
        debug_assert!(
            self.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE
                && self.fast_path_active_flag
        );
        if !hot.fast_ok()
            || hot.neigh_id == FAST_PATH_NONE_U16
            || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot)
        {
            return None;
        }
        if !self.ensure_fast_path_egress_valid::<false>() {
            return None;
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
        let should_autocork = !wrap_pending
            && self.config.tcp.autocorking
            && !had_nodelay_push
            && self.fast_path_conn_in_device(id.slot)
            && hot.has_flight()
            && new_len < max_coalesce;
        if should_autocork
            && pending_idx == u8::MAX
            && usize::from(self.fast_path.as_ref().unwrap().pending_tx_live)
                >= FAST_PATH_PENDING_TX_SLOTS
        {
            return None;
        }

        // All pre-write gates passed: sample `now()` once and never return `None`.
        let t = (now.take().expect("clock closure available"))();
        let push_res: Result<PushReport> = (|| {
            if t < self.now {
                core::hint::cold_path();
                self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
                return Err(Error::TimeWentBackwards);
            }
            if t != self.now
                && let Err(error) = advance_clock(
                    &mut self.endpoint,
                    &mut self.empty_reader,
                    &mut self.now,
                    t,
                )
            {
                core::hint::cold_path();
                self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
                return Err(if matches!(
                    error,
                    Error::Tcp(ntcp::EndpointError::Connection(
                        ntcp::Error::AmbiguousTimeJump
                    ))
                ) {
                    self.stop_with_cause(error)
                } else {
                    error
                });
            }

            if should_autocork {
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    if pending_idx != u8::MAX {
                        let slot_idx = usize::from(pending_idx);
                        copy_small_slice(
                            &mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len],
                            data,
                        );
                        let pmeta = &mut fast_path.pending_tx_meta[slot_idx];
                        pmeta.len = new_len as u16;
                        pmeta.max_len = pmeta.max_len.max(max_coalesce as u16);
                        pmeta.last_now = pmeta.last_now.max(t);
                    } else {
                        fast_path
                            .try_alloc_and_store_pending_tx(id, core_slot, data, max_coalesce, t)
                            .expect("checked pending_tx_live < FAST_PATH_PENDING_TX_SLOTS above");
                    }
                    fast_path.stats.tx_fast_writes += 1;
                }
                self.mark_fast_path_autocork_held(id.slot);
                return Ok(PushReport {
                    transmitted: 0,
                    tx_blocked: false,
                    more: false,
                    more_work: true,
                });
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
                return match self.flush_pending_fast_path_tx_slot_outcome(slot_idx) {
                    Ok(FastTxEmit::Submitted) => {
                        let mut emitted = 1usize;
                        let autocork_tail = self.config.tcp.autocorking
                            && !had_nodelay_push
                            && self.fast_path_conn_in_device(id.slot)
                            && data.len() < max_coalesce;
                        if autocork_tail {
                            {
                                let fast_path = self.fast_path.as_deref_mut().unwrap();
                                fast_path
                                    .try_alloc_and_store_pending_tx(
                                        id,
                                        core_slot,
                                        data,
                                        max_coalesce,
                                        t,
                                    )
                                    .expect("pending_tx slot_idx was just freed");
                                fast_path.stats.tx_fast_writes += 1;
                            }
                            self.mark_fast_path_autocork_held(id.slot);
                        } else {
                            let tail_res = if !nodelay && data.len() < usize::from(hot.mss) {
                                FastTxEmit::FallbackToCold
                            } else {
                                self.emit_fast_path_tx_outcome(id, core_slot, data, t)?
                            };
                            match tail_res {
                                FastTxEmit::Submitted => {
                                    emitted += 1;
                                    self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                                }
                                FastTxEmit::QueuedUnsent(n) => {
                                    emitted += n;
                                    self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                                }
                                FastTxEmit::HandedOffToCold { emitted: n, synced } => {
                                    core::hint::cold_path();
                                    return self.finish_cold_handoff_push(
                                        id,
                                        t,
                                        emitted + n,
                                        synced,
                                        had_nodelay_push,
                                        true,
                                    );
                                }
                                FastTxEmit::FallbackToCold => {
                                    core::hint::cold_path();
                                    let _ = self.flush_fast_path_staged_only()?;
                                    let _ = self.flush_pending_fast_path_tx_cold_fallback(
                                        id, core_slot, data, t,
                                    )?;
                                    return self.finish_cold_handoff_push(
                                        id,
                                        t,
                                        emitted,
                                        true,
                                        had_nodelay_push,
                                        false,
                                    );
                                }
                            }
                        }
                        let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                        self.finish_fast_path_push_report(emitted, false, false, defer)
                    }
                    Ok(FastTxEmit::QueuedUnsent(emitted)) => {
                        match self.queue_cwnd_limited_fast_tx(id, core_slot, data, t)? {
                            FastTxEmit::QueuedUnsent(n2) => {
                                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                                let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                                self.finish_fast_path_push_report(emitted + n2, false, false, defer)
                            }
                            FastTxEmit::Submitted => {
                                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                                self.finish_fast_path_push_report(emitted + 1, false, false, false)
                            }
                            FastTxEmit::HandedOffToCold {
                                emitted: n2,
                                synced,
                            } => self.finish_cold_handoff_push(
                                id,
                                t,
                                emitted + n2,
                                synced,
                                had_nodelay_push,
                                false,
                            ),
                            FastTxEmit::FallbackToCold => {
                                let _ = self.flush_pending_fast_path_tx_cold_fallback(
                                    id, core_slot, data, t,
                                )?;
                                self.finish_cold_handoff_push(
                                    id,
                                    t,
                                    emitted,
                                    true,
                                    had_nodelay_push,
                                    false,
                                )
                            }
                        }
                    }
                    Ok(FastTxEmit::HandedOffToCold { emitted, synced }) => {
                        core::hint::cold_path();
                        let fully_synced = if synced {
                            self.write_pending_tx_to_cold_or_spill(id, core_slot, data)
                        } else {
                            self.spill_pending_fast_path_tx(id, core_slot, data);
                            false
                        };
                        self.finish_cold_handoff_push(
                            id,
                            t,
                            emitted,
                            fully_synced,
                            had_nodelay_push,
                            false,
                        )
                    }
                    Ok(FastTxEmit::FallbackToCold) => {
                        core::hint::cold_path();
                        let _ = self.flush_pending_fast_path_tx_cold_fallback(
                            id, core_slot, data, t,
                        )?;
                        self.finish_cold_handoff_push(id, t, 0, true, had_nodelay_push, false)
                    }
                    Err(err) => {
                        self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
                        Err(err)
                    }
                };
            }

            let emit_res = if pending_idx == u8::MAX {
                self.emit_fast_path_tx_outcome(id, core_slot, data, t)?
            } else {
                let slot_idx = usize::from(pending_idx);
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    copy_small_slice(
                        &mut fast_path.pending_tx_bufs[slot_idx][pend_len..new_len],
                        data,
                    );
                    let pmeta = &mut fast_path.pending_tx_meta[slot_idx];
                    pmeta.len = new_len as u16;
                    pmeta.last_now = t;
                }
                self.flush_pending_fast_path_tx_slot_outcome(slot_idx)?
            };

            match emit_res {
                FastTxEmit::Submitted => {
                    self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                    let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                    self.finish_fast_path_push_report(1, false, false, defer)
                }
                FastTxEmit::QueuedUnsent(emitted) => {
                    self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                    let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                    self.finish_fast_path_push_report(emitted, false, false, defer)
                }
                FastTxEmit::HandedOffToCold { emitted, synced } => {
                    core::hint::cold_path();
                    self.finish_cold_handoff_push(id, t, emitted, synced, had_nodelay_push, false)
                }
                FastTxEmit::FallbackToCold => {
                    core::hint::cold_path();
                    if pending_idx == u8::MAX {
                        let _ = self.flush_pending_fast_path_tx_cold_fallback(
                            id, core_slot, data, t,
                        )?;
                    }
                    self.finish_cold_handoff_push(id, t, 0, true, had_nodelay_push, false)
                }
            }
        })();
        Some(Ok((data.len(), Some((t, push_res)))))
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
        } else if self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .try_alloc_and_store_pending_tx(id, core_slot, data, max_coalesce, self.now)
            .is_some()
        {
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
        let readable = self.has_fast_path_rx_slot(id.slot);
        if !readable || !writable {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                if !readable {
                    c.read_waiting = true;
                }
                if !writable && c.write_waiting.is_none() {
                    c.write_waiting = Some(crate::TxTimestampRequest::default());
                }
            }
            if !writable {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .set_fast_write_waiting(core_slot);
            }
        }
        Some(Readiness {
            readable,
            writable,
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
        let eff_mss = usize::from(limits.mss).max(1);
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
                if !ring.expand_active_window() {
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
        if !self.ensure_fast_path_egress_valid::<true>() {
            return None;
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
                if lim.flight_bytes >= self.fast_path_high_bdp_flight_threshold(lim.mss) {
                    self.mark_conn_high_bdp(core_slot as usize);
                }
                return None;
            }
        } else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::SlotNotFast.index()] += 1;
            return None;
        }
        if !self.try_advance_fast_path_clock(now) {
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
        let hot = self.resolve_or_graduate_fast_path_hot(id, core_slot)?;
        if !self.check_fast_path_pipe_flight_room(core_slot, &hot)
            || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot)
        {
            return None;
        }
        let receipt = match self.try_write_fast_path_unsent(id, core_slot, data)? {
            Ok(r) => r,
            Err(err) => return Some(Err(err)),
        };
        let accepted = receipt.accepted;
        if accepted == 0 || (accepted != data.len() && !push_short) {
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
        self.ensure_fast_path_drive_active();
        if let Err(err) = self.advance_fast_path_clock_if_needed(now) {
            return Some(Err(err));
        }
        let had_nodelay_push = self.take_fast_path_nodelay_push(core_slot);
        if self.config.tcp.autocorking
            && !had_nodelay_push
            && self.fast_path_conn_in_device(id.slot)
        {
            let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
            if let Some(limits) = self.endpoint.fast_path_tx_limits(core_slot, now)
                && limits.flight_bytes != 0
                && !limits.idle_restart_due
            {
                let eff_mss = usize::from(limits.mss).max(1);
                let size_goal = self.fast_path_size_goal(eff_mss, limits.max_snd_wnd);
                if unsent_len < size_goal {
                    if let Some(Some(q)) = self
                        .fast_path
                        .as_deref_mut()
                        .unwrap()
                        .conn_unsent_tx
                        .get_mut(core_slot as usize)
                    {
                        q.last_now = q.last_now.max(now);
                    }
                    self.mark_fast_path_autocork_held(id.slot);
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
            let synced = match self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::TxFallback,
            ) {
                Ok(s) => s,
                Err(err) => return Some(Err(err)),
            };
            if synced && res.transmitted_segs == 0 {
                if had_nodelay_push
                    && let Some(c) = self.connections[id.slot].value.as_mut()
                {
                    c.nodelay_push = true;
                }
                return None;
            }
            return Some(self.finish_cold_handoff_push(
                id,
                now,
                res.transmitted_segs,
                synced,
                synced && had_nodelay_push,
                false,
            ));
        }
        let more = res.more_runnable && res.submissions == PUSH_FRAMES && !res.tx_blocked;
        let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
        Some(self.finish_fast_path_push_report(res.transmitted_segs, res.tx_blocked, more, defer))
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
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn prepare_fast_path_multi_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        now_us: u32,
        ts_tick: u32,
        payload_len: usize,
        eff_mss: usize,
        push_end: bool,
        is_gso: bool,
        unsent_len: usize,
        frame_hdr: &mut [u8; FAST_PATH_ETH_IPV4_LEN + 32],
    ) -> Option<ntcp::FastPathMultiTxPrepared> {
        let (unread_rx_truesize, unread_rx_segs) =
            self.fast_path_unread_rx_accounting(id.slot, id.generation);
        let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
            .try_into()
            .expect("exact 32 B TCP header region");
        match self.endpoint.fast_path_tx_multi_prepare_pipelined(
            core_slot,
            now,
            now_us,
            ts_tick,
            payload_len as u32,
            eff_mss as u16,
            push_end,
            is_gso,
            unsent_len.saturating_sub(payload_len).min(u32::MAX as usize) as u32,
            unread_rx_truesize,
            unread_rx_segs,
            tcp_hdr,
        ) {
            Ok(p) => Some(p),
            Err(reason) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
                None
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn map_drain_tx_non_submit(
        &mut self,
        res: core::result::Result<TxOutcome, TransmitError>,
        is_gso: bool,
    ) -> Result<DrainStep> {
        match res {
            Ok(TxOutcome::WouldBlock) => {
                self.counters.backend_backpressure += 1;
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                Ok(DrainStep::TxBlocked)
            }
            Err(TransmitError::Unsupported | TransmitError::InvalidInput) if is_gso => {
                self.counters.segmentation_refused += 1;
                Ok(DrainStep::GsoRefused)
            }
            Ok(TxOutcome::Rejected)
            | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                Ok(DrainStep::FallbackToCold)
            }
            Err(TransmitError::Other(io_err)) => Err(self.stop_with_error(io_err)),
            Ok(TxOutcome::Submitted) => unreachable!("handled by caller"),
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn emit_fast_path_chunk_tx<const IS_GSO: bool>(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        now_us: u32,
        ts_tick: u32,
        tcp_csum_offload: bool,
        segs: usize,
        payload_len: usize,
        eff_mss: usize,
        push_end: bool,
        unsent_len: usize,
    ) -> Result<DrainStep> {
        // Pre-reserve 1 `chunk_retx` node BEFORE submitting to NIC so commit is infallible.
        if {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let max_conns = fast_path.max_connections;
            fast_path.chunk_retx.try_reserve_for_push(max_conns, 1)
        }
        .is_err()
        {
            return Ok(DrainStep::FallbackToCold);
        }
        if !IS_GSO {
            let sge_fit = {
                let fast_path = self.fast_path.as_ref().unwrap();
                let q = fast_path.conn_unsent_tx[core_slot as usize]
                    .as_deref()
                    .expect("unsent queue active");
                q.max_bytes_within_parts(
                    &fast_path.chunk_pool,
                    payload_len,
                    MAX_FAST_PATH_TX_PARTS,
                )
            };
            if sge_fit < payload_len {
                let compact_res = {
                    let io = &mut self.io;
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let q = fast_path.conn_unsent_tx[core_slot as usize]
                        .as_deref_mut()
                        .expect("unsent queue active");
                    let mut reclaim = || io.reclaim_transmit(usize::MAX);
                    q.compact_prefix(&mut fast_path.chunk_pool, payload_len, &mut reclaim)
                };
                match compact_res {
                    Ok(()) => {}
                    Err(ChunkAllocError::Io(io_err)) => return Err(self.stop_with_error(io_err)),
                    Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => {
                        return Ok(DrainStep::FallbackToCold);
                    }
                }
            }
        }
        // Flush any previously staged scalar frames FIRST for strict wire FIFO order.
        if !self.flush_opposite_staged_tx::<false>()? {
            return Ok(DrainStep::TxBlocked);
        }
        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let Some(prepared) = self.prepare_fast_path_multi_tx(
            id,
            core_slot,
            now,
            now_us,
            ts_tick,
            payload_len,
            eff_mss,
            push_end,
            IS_GSO,
            unsent_len,
            &mut frame_hdr,
        ) else {
            return Ok(DrainStep::FallbackToCold);
        };
        let tcp_len = usize::from(prepared.tcp_header_len);
        let Some(prefix) = self
            .host
            .fast_path_egress_table_unchecked()
            .get(prepared.neigh_id)
        else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            return Ok(DrainStep::FallbackToCold);
        };
        let ip_total_len = (20 + tcp_len + payload_len) as u16;
        if IS_GSO {
            let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut frame_hdr
                [..FAST_PATH_ETH_IPV4_LEN])
                .try_into()
                .expect("exact 34 B L2+L3 header");
            emit_tx_eth_ipv4_34b(prefix, prepared.ipv4_dst_be, ip_total_len, l2l3);
        } else {
            write_eth_ipv4_hdr(
                &mut frame_hdr,
                prefix,
                prepared.ipv4_dst_be,
                ip_total_len,
                false,
            );
        }
        let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
        let tx_res = {
            let io = &mut self.io;
            let fast_path = self.fast_path.as_ref().unwrap();
            let q = fast_path.conn_unsent_tx[core_slot as usize]
                .as_deref()
                .expect("unsent queue active");
            q.with_prefix_tx_parts(&fast_path.chunk_pool, payload_len, |parts| {
                if IS_GSO {
                    // CRITICAL backend contract (DPDK & mlx5): BOTH `ipv4_checksum_offload`
                    // and `tcp_checksum_offload` MUST be `false` when `segmentation.is_some()`.
                    io.transmit_packet(
                        &ntcp::TxPacket {
                            header: &frame_hdr[..hdr_len],
                            payload: parts,
                        },
                        TransmitRequest {
                            segmentation: Some(TcpSegmentationRequest {
                                segment_payload_len: eff_mss,
                            }),
                            ipv4_checksum_offload: false,
                            tcp_checksum_offload: false,
                            ..Default::default()
                        },
                    )
                } else {
                    if !tcp_csum_offload {
                        complete_tcp_checksum_from_pseudo_parts(
                            &mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len],
                            parts,
                        );
                    }
                    let req = TransmitRequest {
                        tcp_checksum_offload: tcp_csum_offload,
                        ..Default::default()
                    };
                    if hdr_len + payload_len < 60 {
                        let mut padded = [0u8; 60];
                        padded[..hdr_len].copy_from_slice(&frame_hdr[..hdr_len]);
                        let mut dst = hdr_len;
                        for part in parts {
                            let b = part.bytes();
                            padded[dst..dst + b.len()].copy_from_slice(b);
                            dst += b.len();
                        }
                        io.transmit_packet(
                            &ntcp::TxPacket {
                                header: &padded[..60],
                                payload: &[],
                            },
                            req,
                        )
                    } else {
                        io.transmit_packet(
                            &ntcp::TxPacket {
                                header: &frame_hdr[..hdr_len],
                                payload: parts,
                            },
                            req,
                        )
                    }
                }
            })
        };
        match tx_res {
            Ok(TxOutcome::Submitted) => {
                let seq_start = prepared.seq_start;
                let seq_end = prepared.seq_end;
                let _ = self.endpoint.fast_path_tx_multi_commit_pipelined(prepared);
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let spans = fast_path.conn_unsent_tx[core_slot as usize]
                        .as_deref_mut()
                        .expect("unsent queue active")
                        .take_prefix_flight_spans(&mut fast_path.chunk_pool, payload_len);
                    let _ = fast_path.chunk_retx.push_flight(
                        core_slot,
                        now,
                        seq_start,
                        seq_end,
                        payload_len as u32,
                        if IS_GSO { eff_mss as u16 } else { 0 },
                        spans,
                    );
                    fast_path.set_conn_has_chunk_retx(core_slot);
                }
                self.record_fast_path_tx_submitted::<true>(
                    id.slot,
                    core_slot,
                    segs as u64,
                    IS_GSO,
                    payload_len,
                )?;
                Ok(DrainStep::Submitted(segs))
            }
            other => self.map_drain_tx_non_submit(other, IS_GSO),
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn emit_fast_path_small_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        now_us: u32,
        ts_tick: u32,
        tcp_csum_offload: bool,
        seg_len: usize,
        eff_mss: usize,
        push_end: bool,
        unsent_len: usize,
    ) -> Result<DrainStep> {
        if !self.flush_opposite_staged_tx::<true>()? {
            return Ok(DrainStep::TxBlocked);
        }
        if self.ensure_fast_path_retx_room(core_slot, 1) == 0 {
            let stats = &mut self.fast_path.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[FastPathTxFallbackReason::RetxRingFull.index()] += 1;
            return Ok(DrainStep::FallbackToCold);
        }
        if !self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok())
        {
            return Ok(DrainStep::FallbackToCold);
        }
        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let Some(prepared) = self.prepare_fast_path_multi_tx(
            id,
            core_slot,
            now,
            now_us,
            ts_tick,
            seg_len,
            eff_mss,
            push_end,
            false,
            unsent_len,
            &mut frame_hdr,
        ) else {
            return Ok(DrainStep::FallbackToCold);
        };
        let tcp_len = usize::from(prepared.tcp_header_len);
        let Some(prefix) = self
            .host
            .fast_path_egress_table_unchecked()
            .get(prepared.neigh_id)
        else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            return Ok(DrainStep::FallbackToCold);
        };
        let mut seg_scratch = [0u8; FAST_PATH_RETX_SLOT_BYTES];
        let used_scratch = {
            let fast_path = self.fast_path.as_ref().unwrap();
            let q = fast_path.conn_unsent_tx[core_slot as usize]
                .as_deref()
                .expect("unsent queue active");
            if q.front_contiguous_slice(&fast_path.chunk_pool, seg_len).is_some() {
                false
            } else {
                q.copy_prefix_into(&fast_path.chunk_pool, &mut seg_scratch[..seg_len]);
                true
            }
        };
        let was_ipv4_offload = self.fast_path.as_ref().unwrap().tx_ipv4_offload;
        let mut ipv4_csum_offload = was_ipv4_offload;
        let tx_res = {
            let fast_path = self.fast_path.as_ref().unwrap();
            let payload_slice: &[u8] = if used_scratch {
                &seg_scratch[..seg_len]
            } else {
                fast_path.conn_unsent_tx[core_slot as usize]
                    .as_deref()
                    .unwrap()
                    .front_contiguous_slice(&fast_path.chunk_pool, seg_len)
                    .expect("contiguous front span")
            };
            transmit_fast_path_frame_staged(
                &mut self.io,
                &mut ipv4_csum_offload,
                prefix,
                prepared.ipv4_dst_be,
                &mut frame_hdr,
                tcp_len,
                payload_slice,
                tcp_csum_offload,
            )
        };
        if was_ipv4_offload && !ipv4_csum_offload {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload = false;
        }
        match tx_res {
            Ok(TxOutcome::Submitted) => {
                let seq_start = prepared.seq_start;
                let seq_end = prepared.seq_end;
                let _ = self.endpoint.fast_path_tx_multi_commit_pipelined(prepared);
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                    let fifo = &mut fast_path.conn_tx_fifo[core_slot as usize];
                    let q = fast_path.conn_unsent_tx[core_slot as usize]
                        .as_deref_mut()
                        .expect("unsent queue active");
                    let payload_slice: &[u8] = if used_scratch {
                        &seg_scratch[..seg_len]
                    } else {
                        q.front_contiguous_slice(&fast_path.chunk_pool, seg_len)
                            .expect("contiguous front span")
                    };
                    let _ = ring.alloc_slot_for_conn(
                        fifo,
                        core_slot,
                        now,
                        seq_start,
                        seq_end,
                        payload_slice,
                    );
                    q.consume_prefix(&mut fast_path.chunk_pool, seg_len);
                }
                self.record_fast_path_tx_submitted::<false>(id.slot, core_slot, 1, false, seg_len)?;
                Ok(DrainStep::Submitted(1))
            }
            other => self.map_drain_tx_non_submit(other, false),
        }
    }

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
        if !self.ensure_fast_path_egress_valid::<true>() {
            out.fallback_to_cold = true;
            return Ok(out);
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
            let eff_mss = usize::from(limits.mss).max(1);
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
                if limits.flight_bytes >= self.fast_path_high_bdp_flight_threshold(limits.mss) {
                    self.mark_conn_high_bdp(core_slot as usize);
                }
                out.fallback_to_cold = true;
                break;
            }

            // Try zero-copy hardware GSO/TSO aggregate when >= 2 segments fit.
            let allow_burst_push = !limits.output_group_flush
                || self.segmentation.is_none()
                || limits.startup_flush;
            let mut gso_plan: Option<(usize, usize, bool)> = None;
            if !gso_refused_this_call
                && sendable > eff_mss
                && pipe_room >= 1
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
                        .min(limits.paced_gso_cap)
                        .min(flush_seg_cap);
                    let sge_cap_bytes = {
                        let fast_path = self.fast_path.as_ref().unwrap();
                        let q = fast_path.conn_unsent_tx[core_slot as usize]
                            .as_deref()
                            .expect("unsent queue active");
                        q.max_bytes_within_parts(
                            &fast_path.chunk_pool,
                            sendable.min(max_gso_bytes),
                            MAX_FAST_PATH_TX_PARTS,
                        )
                    };
                    let bounded = sendable.min(max_gso_bytes).min(sge_cap_bytes);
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
                                segs -= 1;
                                total = segs * eff_mss;
                                push_end = false;
                            }
                        }
                        if segs >= 2 {
                            gso_plan = Some((segs, total, push_end));
                        }
                    }
                }
            }

            if let Some((gso_segs, gso_total, push_end)) = gso_plan {
                match self.emit_fast_path_chunk_tx::<true>(
                    id,
                    core_slot,
                    now,
                    now_us,
                    ts_tick,
                    tcp_csum_offload,
                    gso_segs,
                    gso_total,
                    eff_mss,
                    push_end,
                    unsent_len,
                )? {
                    DrainStep::Submitted(n) => {
                        out.transmitted_segs += n;
                        out.submissions += 1;
                        continue;
                    }
                    DrainStep::GsoRefused => gso_refused_this_call = true,
                    DrainStep::TxBlocked => {
                        out.tx_blocked = true;
                        out.more_runnable = true;
                        break;
                    }
                    DrainStep::FallbackToCold => {
                        out.fallback_to_cold = true;
                        break;
                    }
                }
            }

            // Scalar single segment (up to full `eff_mss`, supporting 9000 MTU
            // jumbo frames), preserving exact `PSH` on queue-emptying and
            // window-filling (`burst_push`) segments.
            let seg_len = sendable.min(eff_mss);
            let push_end = seg_len == unsent_len
                || (allow_burst_push
                    && (limits.flight_bytes as usize).saturating_add(seg_len) == win_limit);
            let use_chunk_retx = seg_len > FAST_PATH_RETX_SLOT_BYTES
                || self.fast_path.as_ref().unwrap().conn_has_chunk_retx(core_slot);
            let step = if use_chunk_retx {
                self.emit_fast_path_chunk_tx::<false>(
                    id,
                    core_slot,
                    now,
                    now_us,
                    ts_tick,
                    tcp_csum_offload,
                    1,
                    seg_len,
                    eff_mss,
                    push_end,
                    unsent_len,
                )?
            } else {
                self.emit_fast_path_small_tx(
                    id,
                    core_slot,
                    now,
                    now_us,
                    ts_tick,
                    tcp_csum_offload,
                    seg_len,
                    eff_mss,
                    push_end,
                    unsent_len,
                )?
            };
            match step {
                DrainStep::Submitted(n) => {
                    out.transmitted_segs += n;
                    out.submissions += 1;
                }
                DrainStep::TxBlocked => {
                    out.tx_blocked = true;
                    out.more_runnable = true;
                    break;
                }
                DrainStep::FallbackToCold | DrainStep::GsoRefused => {
                    out.fallback_to_cold = true;
                    break;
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
        BlockReason, CloseReason, EthernetNextHop, Event, NetworkConfig, ReadOutcome, State,
        WorkBudget, WriteOptions, test_support::*,
    };
    use ntcp_fast_path::{FastPathRetxRing, burst_now_us, burst_ts_tick};
    use ntcp_io::{RxBurstSlot, TxCompletion};
    use std::{
        collections::VecDeque,
        net::{IpAddr, Ipv6Addr, SocketAddr},
    };

    // =========================================================================
    // 1. Core lifecycle, RX/TX basics, ARP, flow marks, bursts & GRO
    // =========================================================================

    #[test]
    fn ordinary_events_deliver_two_pipelined_read_write_streams() {
        const OPS: usize = 16;
        const BLOCK: usize = 4096;
        fn record(flow: usize, op: usize, reply: bool) -> Vec<u8> {
            let write = (op % 4 != 0) == (flow == 0);
            let id = (flow * OPS + op) as u8 + if reply { 32 } else { 0 };
            vec![id; if write != reply { BLOCK } else { 1 }]
        }

        let mut h = FastPathHarness::builder().connect(false).build_with(
            |cfg| cfg.tcp.max_connections = 2,
            |cfg| cfg.tcp.max_connections = 2,
        );
        let pairs_vec = h.connect_n(2, false);
        let pairs = [pairs_vec[0], pairs_vec[1]];

        for reply in [false, true] {
            let (tx, rx) = if reply {
                (&mut h.server, &mut h.client)
            } else {
                (&mut h.client, &mut h.server)
            };
            let writers = pairs.map(|(c, s)| if reply { s } else { c });
            let readers = pairs.map(|(c, s)| if reply { c } else { s });
            let mut buf = [0u8; BLOCK];
            for r in readers {
                assert!(matches!(
                    rx.try_read_len(r, &mut buf),
                    Err(Error::WouldBlock(BlockReason::Receive))
                ));
            }
            for op in 0..OPS {
                for (flow, w) in writers.into_iter().enumerate() {
                    let bytes = record(flow, op, reply);
                    assert_eq!(
                        tx.try_write(w, &bytes, WriteOptions::default())
                            .unwrap()
                            .accepted,
                        bytes.len()
                    );
                }
            }
            let busy = usize::from(reply);
            for (flow, w) in writers.into_iter().enumerate() {
                assert_eq!(tx.readiness(w).unwrap().writable, flow != busy);
                tx.push(w, h.now).unwrap();
            }

            let mut writable = [0; 2];
            let mut consumed = [0; 2];
            let mut offset = [0; 2];
            let tick = us_to_ticks(tx, 5_000);
            for _ in 0..128 {
                h.now += tick;
                tx.drive(h.now, BUDGET).unwrap();
                for event in drain_all_events(tx) {
                    if let Event::Writable(w) = event {
                        writable[writers.iter().position(|&id| id == w).unwrap()] += 1;
                    }
                }
                rx.drive(h.now, BUDGET).unwrap();
                for event in drain_all_events(rx) {
                    let Event::Readable(r) = event else { continue };
                    let flow = readers.iter().position(|&id| id == r).unwrap();
                    while consumed[flow] < OPS {
                        let expected = record(flow, consumed[flow], reply);
                        let rest = &expected[offset[flow]..];
                        match rx.try_read_len(r, &mut buf[..rest.len()]) {
                            Ok(n) => {
                                assert!(n > 0 && buf[..n] == rest[..n]);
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
    fn drive_fast_path_end_to_end_rx_tx_flow_marks_arp_and_unsupported() {
        // Part A: Explicit `drive_fast_path` E2E + hardware flow mark + bound RecordKey +
        // deferred delack + read_cursor sync + `has_pending_fast_path_slow_work` + FIN slow promotion.
        {
            let mut h = FastPathHarness::new();
            let key = RecordKey {
                index: 42,
                generation: 7,
            };
            h.server.bind_record(h.s, key).unwrap();
            assert!(h.server.fast_path_supported() && h.server.fast_path_active());
            assert!(h.server_fast_ok());
            h.graduate_adaptive_ack();
            h.server.set_nodelay(h.s, true).unwrap();
            let now = h.tick(1_000);
            h.server.push(h.s, now).unwrap();
            assert!(h.server_fast_ok());
            assert_eq!(h.server_stats.flow_mark_installs.get(), 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().flow_marks_live, 1);
            assert_eq!(h.server.fast_path_stats().flow_marks_installed, 1);
            assert_eq!(h.server.fast_path_stats().flow_mark_failures, 0);

            let cursor_before = h.server.connections[h.s.slot()]
                .value
                .as_ref()
                .unwrap()
                .read_cursor;
            let promotes_base = h.server_stats.rx_promote_calls.get();
            let releases_base = h.server_stats.rx_release_calls.get();
            let staged_base = h.server_stats.tx_staged_calls.get();
            let flush_base = h.server_stats.tx_flush_calls.get();
            let marked_base = h.server_stats.marked_rx_hits.get();

            // Round 1: fast RX -> fast read -> EAGAIN preserves fast_ok -> fast TX -> burst release.
            h.client
                .try_write(h.c, b"GET key001", WriteOptions::default())
                .unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();

            let mut ready = [FastPathReadyEvent::EMPTY; 16];
            let sum = h.server.drive_fast_path(now, 16, &mut ready).unwrap();
            assert_eq!((sum.rx_packets, sum.fast_ready, sum.slow_packets), (1, 1, 0));
            assert_eq!(ready[0].conn_id, h.s);
            assert_eq!(ready[0].record, Some(key));
            assert_eq!(ready[0].payload_len, 10);
            assert_eq!(h.server_stats.rx_promote_calls.get(), promotes_base);
            assert_eq!(h.server_stats.marked_rx_hits.get(), marked_base + 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
            assert!(h.server.has_active_fast_path_rx_burst());

            let mut buf = [0u8; 64];
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(10));
            assert_eq!(&buf[..10], b"GET key001");
            assert!(matches!(
                h.server.try_read_len(h.s, &mut buf),
                Err(Error::WouldBlock(BlockReason::Receive))
            ));
            assert!(h.server_fast_ok());

            let now = h.tick(500);
            assert_eq!(
                h.server.try_write_fast_path(h.s, b"VAL 001", now).unwrap().unwrap(),
                7
            );
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server_stats.rx_promote_calls.get(), promotes_base);
            assert_eq!(h.server_stats.rx_release_calls.get(), releases_base + 1);
            assert_eq!(h.server_stats.tx_staged_calls.get(), staged_base + 1);
            assert_eq!(h.server_stats.tx_flush_calls.get(), flush_base + 1);

            // Deferred read_cursor_delta flushes cleanly on slow `try_read`.
            assert_eq!(h.server.try_read(h.s, &mut []).unwrap(), ReadOutcome::EmptyBuffer);
            assert_eq!(
                h.server.connections[h.s.slot()].value.as_ref().unwrap().read_cursor,
                cursor_before + 10
            );

            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"VAL 001");

            // Round 2: piggybacked ACK retires Round 1's retx slot; `try_read_len` keeps fast_ok.
            h.client
                .try_write(h.c, b"GET key002", WriteOptions::default())
                .unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let sum2 = h.server.drive_fast_path(now, 16, &mut ready).unwrap();
            assert_eq!(
                (sum2.fast_acks, sum2.fast_ready, sum2.slow_packets),
                (sum2.rx_packets - 1, 1, 0)
            );
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
            let n = h.server.try_read_len(h.s, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"GET key002");
            assert!(h.server_fast_ok());
            let now = h.tick(500);
            assert_eq!(
                h.server.try_write_fast_path(h.s, b"VAL 002", now).unwrap().unwrap(),
                7
            );
            h.server.finish_fast_path_rx_burst().unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"VAL 002");

            // Delayed pure ACK from client retires Round 2 on fast path BEFORE PTO check.
            let now = h.tick(250_000);
            h.client.drive(now, BUDGET).unwrap();
            let ack = h.server.drive_fast_path(now, 16, &mut ready).unwrap();
            assert_eq!((ack.rx_packets, ack.fast_acks, ack.slow_packets, ack.timeouts_promoted), (1, 1, 0, 0));
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
            h.server.finish_fast_path_rx_burst().unwrap();

            // Unconsumed fast-RX promotion surfaces `has_pending_fast_path_slow_work()` + `Readable`.
            drain_all_events(&mut h.server);
            assert!(!h.server.has_pending_fast_path_slow_work());
            h.client.try_write(h.c, b"unread-req", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            assert_eq!(h.server.drive_fast_path(now, 16, &mut ready).unwrap().fast_ready, 1);
            h.server.finish_fast_path_rx_burst().unwrap();
            assert!(h.server.has_pending_fast_path_slow_work());
            assert!(drain_all_events(&mut h.server)
                .iter()
                .any(|e| matches!(e, Event::Readable(id) if *id == h.s)));
            assert_eq!(h.read_server_str(), b"unread-req");

            // Slow FIN promotes via `promote_rx_slot`; graceful close defers flow mark removal until Closed.
            h.client.close(h.c).unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            let prom_before = h.server_stats.rx_promote_calls.get();
            let sum3 = h.server.drive_fast_path(now, 16, &mut ready).unwrap();
            assert_eq!((sum3.rx_packets, sum3.fast_ready, sum3.slow_packets), (1, 0, 1));
            assert!(sum3.slow_work_pending);
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom_before + 1);
            assert!(!h.server.has_active_fast_path_rx_burst());
            assert_eq!(h.server.try_read_len(h.s, &mut buf).unwrap(), 0);

            h.server.close(h.s).unwrap();
            assert_eq!(h.server_stats.flow_mark_removals.get(), 0);
            for _ in 0..10 {
                h.step(1_000);
                drain_all_events(&mut h.server);
                drain_all_events(&mut h.client);
                if h.server_stats.flow_mark_removals.get() == 1 {
                    break;
                }
            }
            assert_eq!(h.server_stats.flow_mark_removals.get(), 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().flow_marks_live, 0);
        }

        // Part B: SharedNeighbors ARP graduates and runs fast-path RPC cleanly.
        {
            let to_client = Queue::default();
            let to_server = Queue::default();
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
            let ups = make_arp_cfg([10, 99, 0, 2], SERVER_MAC)
                .tcp
                .connection
                .timebase
                .units_per_second;
            let limits = crate::SharedNeighborLimits {
                members: 1,
                entries: 16,
                held: 16,
                replies: 8,
            };
            let c_nb = crate::SharedNeighbors::new(CLIENT_MAC, ups, limits).unwrap();
            let s_nb = crate::SharedNeighbors::new(SERVER_MAC, ups, limits).unwrap();
            let mut client = Network::with_shared_neighbors(
                make_arp_cfg([10, 99, 0, 1], CLIENT_MAC),
                TestIo::new(&to_client, &to_server, TestIoStats::new()),
                [5; 32],
                0,
                &c_nb,
            )
            .unwrap();
            let mut server = Network::with_shared_neighbors(
                make_arp_cfg([10, 99, 0, 2], SERVER_MAC),
                TestIo::new(&to_server, &to_client, TestIoStats::new()),
                [6; 32],
                0,
                &s_nb,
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
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            let mut buf = [0u8; 64];
            let cs = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            for _ in 0..8 {
                if server.endpoint.fast_path_slot_hot(cs).is_some_and(|hot| hot.fast_ok()) {
                    break;
                }
                client.write_turn(c, b"w", true, || now).unwrap();
                now += us_to_ticks(&server, 1_000);
                server.drive(now, BUDGET).unwrap();
                assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 1);
                server.write_turn(s, b"k", true, || now).unwrap();
                now += us_to_ticks(&server, 1_000);
                client.drive(now, BUDGET).unwrap();
                assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 1);
                now += us_to_ticks(&server, 250_000);
                client.drive(now, BUDGET).unwrap();
                server.drive(now, BUDGET).unwrap();
            }
            client.try_write(c, b"GET arp-fast", WriteOptions::default()).unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();
            let sum = server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!((sum.fast_ready, sum.slow_packets), (1, 0));
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(12));
            assert_eq!(&buf[..12], b"GET arp-fast");
            now += us_to_ticks(&server, 500);
            assert_eq!(
                server.try_write_fast_path(s, b"VAL arp-fast", now).unwrap().unwrap(),
                12
            );
            server.finish_fast_path_rx_burst().unwrap();
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(read_all_len(&mut client, c), b"VAL arp-fast");
        }

        // Part C: Unsupported backend never allocates fast-path state or installs flow marks.
        {
            let mut h = FastPathHarness::builder().server_burst(false).build();
            assert!(!h.server.fast_path_supported());
            assert!(!h.server.fast_path_active());
            for i in 0..6u8 {
                let req = [b'a' + i; 16];
                let rep = [b'A' + i; 16];
                h.client.try_write(h.c, &req, WriteOptions::default()).unwrap();
                let now = h.tick(1_000);
                h.client.push(h.c, now).unwrap();
                h.server.drive(now, BUDGET).unwrap();
                assert_eq!(h.read_server_str(), req);
                let (w, push) = h.server.write_turn(h.s, &rep, true, || now).unwrap();
                assert_eq!(w, rep.len());
                push.unwrap().1.unwrap();
                let now = h.tick(1_000);
                h.client.drive(now, BUDGET).unwrap();
                assert_eq!(h.read_client_str(), rep);
                h.step(250_000);
            }
            assert!(h.server.fast_path.is_none());
            assert_eq!(h.server_stats.flow_mark_installs.get(), 0);
            assert!(!h.server_fast_ok());
        }
    }

    #[test]
    fn fast_rx_read_modes_greedy_partial_unconsumed_frames_and_cold_handoff() {
        // Part A: Synthetic active burst -> full read, partial read, unconsumed copybreak promotion.
        {
            let mut h = FastPathHarness::new();
            let conn_slot = h.s.slot();
            let core_slot = h.server_core_slot();
            let generation = h.s.generation();
            let mut frame_bytes = vec![0u8; 64];
            frame_bytes[54..64].copy_from_slice(b"GET key123");

            let inject = |server: &mut Network<TestIo>| {
                let boxed0 = frame_bytes.clone().into_boxed_slice();
                let boxed1 = vec![0xAAu8; 60].into_boxed_slice();
                let ptr0 = boxed0.as_ptr();
                server.io.active_burst.clear();
                server.io.active_burst.push(Some(boxed0));
                server.io.active_burst.push(Some(boxed1));
                server.set_fast_path_active(true);
                let fp = server.fast_path.as_deref_mut().unwrap();
                fp.active_rx_burst_len = 2;
                fp.active_fast_rx[0] = ActiveFastRx {
                    conn_slot: conn_slot as u32,
                    core_slot,
                };
                fp.native_to_core[conn_slot].burst_idx = 0;
                fp.active_fast_rx_count = 1;
                fp.active_fast_rx_live = 1;
                fp.burst_replied_mask = 0;
                fp.fast_rx_slots[conn_slot] = FastRxSlot {
                    payload_ptr: ptr0.wrapping_add(54),
                    generation,
                    slot_token: 0,
                    payload_len: 10,
                    frame_payload_off: 54,
                };
            };

            let mut buf = [0u8; 32];
            let prom0 = h.server_stats.rx_promote_calls.get();
            let rel_s0 = h.server_stats.rx_released_slots.get();
            inject(&mut h.server);
            assert!(h.server.readiness(h.s).unwrap().readable);
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(10));
            assert_eq!(&buf[..10], b"GET key123");
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), None);
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom0);
            assert_eq!(h.server_stats.rx_released_slots.get(), rel_s0 + 2);

            inject(&mut h.server);
            let mut small = [0u8; 4];
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut small), Some(4));
            assert_eq!(&small, b"GET ");
            h.server.finish_fast_path_rx_burst().unwrap();
            assert!(h.server.readiness(h.s).unwrap().readable);
            assert_eq!(h.read_server_str(), b"key123");
            assert!(matches!(
                h.server.try_read(h.s, &mut buf),
                Err(Error::WouldBlock(BlockReason::Receive))
            ));

            let prom1 = h.server_stats.rx_promote_calls.get();
            let rel_s1 = h.server_stats.rx_released_slots.get();
            inject(&mut h.server);
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom1);
            assert_eq!(h.server_stats.rx_released_slots.get(), rel_s1 + 2);
            assert!(drain_all_events(&mut h.server)
                .iter()
                .any(|e| matches!(e, Event::Readable(id) if *id == h.s)));
            match h.server.try_read(h.s, &mut buf).unwrap() {
                ReadOutcome::Data { len, .. } => assert_eq!(&buf[..len], b"GET key123"),
                other => panic!("expected Data, got {other:?}"),
            }
        }

        // Part B: `try_read_frames` (EmptyBuffer, fast-RX zero-copy, cold data, EOF).
        {
            let mut h = FastPathHarness::new();
            h.graduate_adaptive_ack();
            assert_eq!(
                h.server.try_read_frames(h.s, &mut []).unwrap(),
                crate::ReadFramesOutcome::EmptyBuffer
            );
            h.client.try_write(h.c, b"frame-fast-rx", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            assert_eq!(h.server.drive_fast_path(now, 8, &mut ready).unwrap().fast_ready, 1);
            let mut out: [Option<RxFrame>; 4] = [None, None, None, None];
            match h.server.try_read_frames(h.s, &mut out).unwrap() {
                crate::ReadFramesOutcome::Data { frames, bytes, range } => {
                    assert_eq!((frames, bytes, range.end - range.start), (1, 13, 13));
                }
                other => panic!("expected Data, got {other:?}"),
            }
            assert_eq!(out[0].take().unwrap().as_slice(), b"frame-fast-rx");
            assert!(matches!(
                h.server.try_read_frames(h.s, &mut out),
                Err(Error::WouldBlock(BlockReason::Receive))
            ));
            h.server.finish_fast_path_rx_burst().unwrap();

            let _ = h.server.endpoint.fast_path_invalidate_slot(h.server_core_slot());
            h.client.set_nodelay(h.c, true).unwrap();
            h.client.try_write(h.c, b"cold-frame-data", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(read_all_frames(&mut h.server, h.s), b"cold-frame-data");
            h.client.shutdown_write(h.c).unwrap();
            h.step(1_000);
            assert_eq!(
                h.server.try_read_frames(h.s, &mut out).unwrap(),
                crate::ReadFramesOutcome::Eof
            );
        }

        // Part C: Greedy full-fill across overflow + active slot + 3-seg immediate ACK,
        // boundary 3.2a partial fast-RX -> cold handoff, and `drive(receive=0)` zero dup Readable.
        {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                },
                false,
                7011,
            );
            let mut expected = Vec::with_capacity(300);
            for seg in 0u8..3 {
                let chunk: Vec<u8> = (0u8..100).map(|j| seg.wrapping_mul(100).wrapping_add(j)).collect();
                expected.extend_from_slice(&chunk);
                h.client.try_write(h.c, &chunk, WriteOptions::default()).unwrap();
                let now = h.tick(50);
                h.client.push(h.c, now).unwrap();
            }
            let mut ready = [FastPathReadyEvent::EMPTY; 16];
            let sum = h.server.drive_fast_path(h.now, 16, &mut ready).unwrap();
            assert_eq!((sum.rx_packets, sum.fast_ready, sum.slow_packets), (3, 1, 0));
            assert_eq!(ready[0].payload_len, 300);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_pending_rx_segs(h.s.slot()), 2);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_pending_rx_bytes(h.s.slot()), 200);
            let (mut b150, mut b120, mut b64) = ([0u8; 150], [0u8; 120], [0u8; 64]);
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut b150), Some(150));
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut b120), Some(120));
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut b64), Some(30));
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut b64), None);
            let mut got = Vec::new();
            got.extend_from_slice(&b150);
            got.extend_from_slice(&b120);
            got.extend_from_slice(&b64[..30]);
            assert_eq!(got, expected);
            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server.fast_path_stats().fast_immediate_acks, imm0 + 1);
            assert!(h.server_fast_ok());
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);

            // Transparent `drive(receive=0)` with unread fast-RX emits zero duplicate Readable.
            drain_all_events(&mut h.server);
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"stay-unread", true, || now).unwrap();
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().active_fast_rx_live, 1);
            let ev1 = drain_all_events(&mut h.server);
            assert_eq!(
                ev1.iter().filter(|e| matches!(e, Event::Readable(id) if *id == h.s)).count(),
                1
            );
            let now = h.tick(500);
            let drep = h.server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
            assert!(!drep.events_pending);
            assert!(drain_all_events(&mut h.server).is_empty());
            assert_eq!(h.server.fast_path.as_ref().unwrap().active_fast_rx_live, 0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_fast_rx_count, 1);
            assert_eq!(h.read_server_str(), b"stay-unread");

            // Boundary 3.2a: partial fast-RX (30/100B) -> cold handoff -> remaining 70B intact.
            let req: Vec<u8> = (0..100u8).collect();
            let now = h.tick(500);
            h.client.write_turn(h.c, &req, true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().active_fast_rx_live, 1);
            let cur0 = h.server.connections[h.s.slot()].value.as_ref().unwrap().read_cursor;
            let mut p1 = [0u8; 30];
            assert_eq!(h.server.try_read_len(h.s, &mut p1).unwrap(), 30);
            assert_eq!(&p1, &req[..30]);
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 70);
            h.server.set_nodelay(h.s, true).unwrap();
            assert!(!h.server_fast_ok());
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
            assert_eq!(h.read_server_str(), req[30..]);
            assert!(!h.server.readiness(h.s).unwrap().readable);
            assert_eq!(
                h.server.connections[h.s.slot()].value.as_ref().unwrap().read_cursor,
                cur0 + 100
            );
        }
    }

    #[test]
    fn burst_clock_checksum_and_batch_helpers() {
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
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let csum = ipv4_header_checksum_20b(&hdr);
        assert_eq!(csum, 0xb861);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(ipv4_header_checksum_20b(&hdr), 0xb861);

        let slot_of = |frame: &[u8]| RxBurstSlot {
            data: frame.as_ptr(),
            len: frame.len() as u16,
            l3_good: true,
            l4_good: true,
            slot_token: 0,
            rss_hash: 0,
            fdir_mark: 0,
        };
        let (sm, dm) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let v4_a = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 40_000, 8080, 1_000, 1, &[0xaa; 64]);
        let v4_same = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 40_000, 8080, 1_064, 1, &[0xbb; 64]);
        let v4_dp = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 40_001, 8080, 1_000, 1, &[0xaa; 64]);
        let v4_di = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 9], [10, 0, 0, 2], 40_000, 8080, 1_000, 1, &[0xaa; 64]);
        assert!(crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v4_same)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v4_dp)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v4_di)));
        assert!(!crate::driver::burst_pair_may_batch(RxBurstSlot::default(), slot_of(&v4_a)));

        let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let v6_a = build_eth_ipv6_tcp_data_frame(sm, dm, src6, dst6, 40_000, 8080, 1_000, 1, &[0xcc; 64]);
        let v6_same = build_eth_ipv6_tcp_data_frame(sm, dm, src6, dst6, 40_000, 8080, 1_064, 1, &[0xdd; 64]);
        let v6_dp = build_eth_ipv6_tcp_data_frame(sm, dm, src6, dst6, 40_001, 8080, 1_000, 1, &[0xdd; 64]);
        assert!(crate::driver::burst_pair_may_batch(slot_of(&v6_a), slot_of(&v6_same)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v6_a), slot_of(&v6_dp)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v6_a)));
    }

    #[test]
    fn burst_gro_ipv4_ipv6_foreign_dst_promote_error_and_mixed_flow_bypass() {
        let keepalive = Some(ntcp::KeepaliveConfig {
            idle_us: 7_200_000_000,
            interval_us: 75_000_000,
            probes: 9,
            send_garbage: false,
        });

        // Part A: Cold SW GRO batching (keepalive exclusion) + mid-run & slot-0 promote errors.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| cfg.tcp.connection.keepalive = keepalive,
            );
            let bulk = make_pattern(11_584, 17, 5);
            let mut sent = 0usize;
            let mut got = Vec::new();
            let mut ready = [FastPathReadyEvent::EMPTY; 32];
            for _ in 0..40 {
                if sent < bulk.len() {
                    if let Ok(w) = h.client.try_write(h.c, &bulk[sent..], WriteOptions::default()) {
                        sent += w.accepted;
                    }
                    let _ = h.client.push(h.c, h.now);
                }
                h.client.drive(h.now, BUDGET).unwrap();
                let queued = h.to_server.borrow().len();
                if queued != 0 {
                    let sum = h.server.drive_fast_path(h.now, 32, &mut ready).unwrap();
                    assert_eq!((sum.fast_ready, sum.slow_packets), (0, queued));
                    h.server.finish_fast_path_rx_burst().unwrap();
                }
                h.server.drive(h.now, WorkBudget::new(0, 64, 64, 64)).unwrap();
                got.extend_from_slice(&read_all_frames(&mut h.server, h.s));
                if got.len() == bulk.len() {
                    break;
                }
                h.tick(5_000);
            }
            assert_eq!(got, bulk);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_egress_epoch[h.server_core_slot() as usize], 0);
            assert_eq!(h.server_stats.flow_mark_installs.get(), 0);

            // Mid-run promotion error on slot 1 flushes slot 0 and skips freed slot 1.
            let chunk_len = 1448usize;
            let p3 = make_pattern(chunk_len * 3, 31, 7);
            h.client.try_write(h.c, &p3, WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.to_server.borrow().len(), 3);
            let (p0, d0) = (h.server_stats.rx_promote_calls.get(), h.server.counters().discarded);
            h.server_stats.fail_promote_slot.set(Some(1));
            assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 3);
            assert_eq!(h.server_stats.rx_promote_calls.get() - p0, 3);
            assert_eq!(h.server_stats.duplicate_promote_calls.get(), 0);
            assert_eq!(h.server.counters().discarded - d0, 1);
            assert_eq!(h.read_server_str(), p3[..chunk_len]);

            // Slot-0 promotion error in `drive_fast_path`.
            let (sm, dm) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
            h.to_server.borrow_mut().push_back(build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 55_555, 8080, 9_000, 1, &[0x11; 64]));
            h.to_server.borrow_mut().push_back(build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 55_555, 8080, 9_064, 1, &[0x22; 64]));
            let (p0, d0) = (h.server_stats.rx_promote_calls.get(), h.server.counters().discarded);
            h.server_stats.fail_promote_slot.set(Some(0));
            let now = h.tick(1_000);
            let sum = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!((sum.rx_packets, sum.slow_packets), (2, 2));
            assert_eq!(h.server_stats.rx_promote_calls.get() - p0, 2);
            assert_eq!(h.server_stats.duplicate_promote_calls.get(), 0);
            assert!(h.server.counters().discarded > d0);
        }

        // Part B: Foreign dst IP (IPv4 `drive` & `drive_fast_path`, IPv6 `drive`) never double-promotes.
        {
            let mut h = FastPathHarness::new();
            let (sm, dm) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
            let s0 = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 99], 40_000, 8080, 1_000, 1, &[0xaa; 64]);
            let s1 = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 99], 40_000, 8080, 1_064, 1, &[0xbb; 64]);
            let now = h.tick(1_000);
            for explicit in [false, true] {
                let (p0, d0, r0) = (
                    h.server_stats.rx_promote_calls.get(),
                    h.server.counters().discarded,
                    h.server.counters().received,
                );
                h.to_server.borrow_mut().push_back(s0.clone());
                h.to_server.borrow_mut().push_back(s1.clone());
                if explicit {
                    let mut ready = [FastPathReadyEvent::EMPTY; 8];
                    let sum = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
                    h.server.finish_fast_path_rx_burst().unwrap();
                    assert_eq!((sum.rx_packets, sum.fast_ready, sum.slow_packets), (2, 0, 2));
                } else {
                    assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 2);
                }
                assert_eq!(h.server.counters().received - r0, 2);
                assert_eq!(h.server_stats.rx_promote_calls.get() - p0, 2);
                assert_eq!(h.server_stats.duplicate_promote_calls.get(), 0);
                assert_eq!(h.server.counters().discarded - d0, 2);
            }
        }

        // Part C: IPv6 plain TCP6 fast path + burst GRO + EOF + foreign dst IPv6.
        {
            let mut h = FastPathHarness::builder().ipv6().port(8080).build();
            let payload = make_pattern(8_192, 13, 9);
            let mut sent = 0usize;
            let mut got = Vec::new();
            for _ in 0..30 {
                if sent < payload.len() {
                    if let Ok(w) = h.client.try_write(h.c, &payload[sent..], WriteOptions::default()) {
                        sent += w.accepted;
                    }
                    let _ = h.client.push(h.c, h.now);
                }
                h.step(5_000);
                got.extend_from_slice(&read_all_frames(&mut h.server, h.s));
                if got.len() == payload.len() {
                    break;
                }
            }
            assert_eq!(got, payload);
            h.client.shutdown_write(h.c).unwrap();
            for _ in 0..4 {
                h.step(1_000);
            }
            let mut out: [Option<RxFrame>; 4] = [None, None, None, None];
            assert_eq!(h.server.try_read_frames(h.s, &mut out).unwrap(), crate::ReadFramesOutcome::Eof);

            let (p0, d0) = (h.server_stats.rx_promote_calls.get(), h.server.counters().discarded);
            let src6: Ipv6Addr = "fd00::1".parse().unwrap();
            let foreign6: Ipv6Addr = "fd00::99".parse().unwrap();
            h.to_server.borrow_mut().push_back(build_eth_ipv6_tcp_data_frame(CLIENT_MAC, SERVER_MAC, src6, foreign6, 40_001, 8080, 2_000, 1, &[0xcc; 64]));
            h.to_server.borrow_mut().push_back(build_eth_ipv6_tcp_data_frame(CLIENT_MAC, SERVER_MAC, src6, foreign6, 40_001, 8080, 2_064, 1, &[0xdd; 64]));
            let now = h.tick(1_000);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 2);
            assert_eq!(h.server_stats.rx_promote_calls.get() - p0, 2);
            assert_eq!(h.server_stats.duplicate_promote_calls.get(), 0);
            assert_eq!(h.server.counters().discarded - d0, 2);
        }

        // Part D: Mixed-flow normal `drive` bypasses `receive_rx_burst`; same-flow enters it.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7010).build_with(
                |_| {},
                |cfg| cfg.tcp.connection.keepalive = keepalive,
            );
            let pairs = h.connect_n(2, false);
            let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
            let (b0, p0) = (h.server_stats.rx_burst_calls.get(), h.server_stats.rx_promote_calls.get());
            for r in 0..4u8 {
                h.client.try_write(c1, &[b'A' + r; 32], WriteOptions::default()).unwrap();
                let now = h.tick(1_000);
                h.client.push(c1, now).unwrap();
                h.client.try_write(c2, &[b'a' + r; 32], WriteOptions::default()).unwrap();
                let now = h.tick(1_000);
                h.client.push(c2, now).unwrap();
            }
            assert_eq!(h.to_server.borrow().len(), 8);
            h.server.drive(h.now, BUDGET).unwrap();
            assert_eq!(h.server_stats.rx_burst_calls.get(), b0);
            assert_eq!(h.server_stats.rx_promote_calls.get(), p0);
            assert_eq!(read_all_len(&mut h.server, s1).len() + read_all_len(&mut h.server, s2).len(), 256);

            let b1 = h.server_stats.rx_burst_calls.get();
            let bulk = vec![0x5Au8; 4 * 1448];
            h.client.try_write(c1, &bulk, WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(c1, now).unwrap();
            assert!(h.to_server.borrow().len() >= 2);
            h.server.drive(now, BUDGET).unwrap();
            assert!(h.server_stats.rx_burst_calls.get() > b1);
            assert_eq!(read_all_len(&mut h.server, s1), bulk);
        }
    }

    #[test]
    fn fast_rx_write_before_read_window_accounting() {
        let tcp_window = |frame: &[u8]| -> u16 {
            let ihl = usize::from(frame[14] & 0x0f) * 4;
            let tcp = 14 + ihl;
            u16::from_be_bytes([frame[tcp + 14], frame[tcp + 15]])
        };
        // `receive_capacity = 262_144` (`local_scale = 7`, `2048 << 7`):
        // 64B -> 2047; 1448B -> 2036 (full, partial 1000B pre-read, and via `write_turn`).
        for (req_len, pre_read, via_fast_write, expected_wnd) in [
            (64usize, 0usize, true, 2047u16),
            (1448, 0, true, 2036),
            (1448, 1000, true, 2036),
            (1448, 0, false, 2036),
        ] {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 262_144;
                    cfg.tcp.connection.receive_capacity_max = 65_535 << 7;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                },
            );
            h.server.set_receive_buffer(h.s, 262_144).unwrap();
            h.graduate_adaptive_ack();
            assert!(h.server_fast_ok() && h.to_client.borrow().is_empty());

            let req = make_pattern(req_len, 31, 7);
            h.client.try_write(h.c, &req, WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            assert_eq!(h.server.drive_fast_path(now, 8, &mut ready).unwrap().fast_ready, 1);

            if pre_read != 0 {
                let mut part = vec![0u8; pre_read];
                assert_eq!(h.server.try_read_fast_rx(h.s, &mut part), Some(pre_read));
                assert_eq!(part, req[..pre_read]);
            }
            if via_fast_write {
                assert_eq!(
                    h.server.try_write_fast_path(h.s, b"reply", now).unwrap().unwrap(),
                    5
                );
                assert!(h.server_fast_ok());
            } else {
                let (w, push) = h.server.write_turn(h.s, b"reply", true, || now).unwrap();
                assert_eq!(w, 5);
                push.unwrap().1.unwrap();
            }
            h.server.finish_fast_path_rx_burst().unwrap();

            assert_eq!(h.to_client.borrow().len(), 1);
            assert_eq!(tcp_window(&h.to_client.borrow()[0]), expected_wnd);
            let expected_unread = req_len - pre_read;
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, expected_unread);
            assert_eq!(h.read_server_str(), req[pre_read..]);
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 0);
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"reply");
        }
    }

    #[test]
    fn asymmetric_mss_fast_path_rx_accepts_jumbo_and_rejects_oversize() {
        for timestamps in [true, false] {
            let expected_send_mss: u16 = if timestamps { 1448 } else { 1460 };
            let expected_rx_seg: usize = if timestamps { 8948 } else { 8960 };
            let mut h = FastPathHarness::builder()
                .mtu(9000)
                .max_packet_len(9216)
                .port(7100)
                .build_with(
                    |cfg| {
                        cfg.tcp.connection.timestamps = timestamps;
                        cfg.tcp.connection.nagle = false;
                        cfg.tcp.connection.send_capacity = 262_144;
                        cfg.tcp.connection.receive_capacity = 262_144;
                        cfg.tcp.connection.receive_capacity_max = 262_144;
                    },
                    |cfg| {
                        cfg.tcp.connection.mss = 1460;
                        cfg.tcp.connection.timestamps = timestamps;
                        cfg.tcp.connection.nagle = false;
                        cfg.tcp.connection.send_capacity = 262_144;
                        cfg.tcp.connection.receive_capacity = 262_144;
                        cfg.tcp.connection.receive_capacity_max = 262_144;
                    },
                );
            h.graduate_adaptive_ack();
            let core_s = h.server_core_slot();
            assert_eq!(h.server.endpoint.fast_path_slot_hot(core_s).unwrap().mss, expected_send_mss);
            let exits0 = h.server.fast_path_stats().exit_count(FastPathExitReason::RxFallback);

            let payload = make_pattern(4 * expected_rx_seg + 512, 17, 5);
            let (mut sent, mut got, mut saw_jumbo, mut fast_ev) = (0, Vec::new(), false, 0);
            let mut ready = [FastPathReadyEvent::EMPTY; 16];
            for _ in 0..200 {
                if sent < payload.len()
                    && let Ok(r) = h.client.try_write(h.c, &payload[sent..], WriteOptions::default())
                {
                    sent += r.accepted;
                }
                let now = h.tick(1_000);
                h.client.drive(now, BUDGET).unwrap();
                for f in h.to_server.borrow().iter() {
                    if let Some((_, _, p)) = parse_eth_ipv4_tcp(f)
                        && p.len() == expected_rx_seg
                    {
                        saw_jumbo = true;
                    }
                }
                fast_ev += h.server.drive_fast_path(now, 16, &mut ready).unwrap().fast_ready;
                got.extend_from_slice(&h.read_server_str());
                h.server.finish_fast_path_rx_burst().unwrap();
                if got.len() == payload.len() {
                    break;
                }
            }
            assert_eq!(got, payload);
            assert!(saw_jumbo && fast_ev > 0);
            let st = h.server.fast_path_stats();
            assert_eq!(st.active_flows, 1);
            assert_eq!(st.rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge), 0);
            assert_eq!(st.exit_count(FastPathExitReason::RxFallback) - exits0, 0);

            // Inject oversize 8961B segment (> 8960 rcv_mss) -> `PayloadTooLarge == 1`.
            let hot = *h.server.endpoint.fast_path_slot_hot(core_s).unwrap();
            let (src_port, dst_port) = ((hot.wire_ports & 0xffff) as u16, (hot.wire_ports >> 16) as u16);
            let tcp_hdr_len = if timestamps { 32 } else { 20 };
            let mut f = vec![0u8; 14 + 20 + tcp_hdr_len + 8961];
            f[0..6].copy_from_slice(&SERVER_MAC);
            f[6..12].copy_from_slice(&CLIENT_MAC);
            f[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
            f[14] = 0x45;
            f[16..18].copy_from_slice(&((20 + tcp_hdr_len + 8961) as u16).to_be_bytes());
            f[20] = 0x40;
            f[22] = 64;
            f[23] = 6;
            f[26..30].copy_from_slice(&[10, 99, 0, 1]);
            f[30..34].copy_from_slice(&[10, 99, 0, 2]);
            let ip_csum = ipv4_header_checksum_20b(f[14..34].try_into().unwrap());
            f[24..26].copy_from_slice(&ip_csum.to_be_bytes());
            f[34..36].copy_from_slice(&src_port.to_be_bytes());
            f[36..38].copy_from_slice(&dst_port.to_be_bytes());
            f[38..42].copy_from_slice(&hot.rcv_nxt.to_be_bytes());
            f[42..46].copy_from_slice(&hot.snd_nxt.to_be_bytes());
            f[46] = ((tcp_hdr_len / 4) as u8) << 4;
            f[47] = 0x18;
            f[48..50].copy_from_slice(&hot.peer_wnd_wire.to_be_bytes());
            if timestamps {
                f[54..58].copy_from_slice(&[1, 1, 8, 10]);
                f[58..62].copy_from_slice(&hot.ts_recent.wrapping_add(1).to_be_bytes());
            }
            f[34 + tcp_hdr_len..].fill(0xEE);
            let addrs = ntcp::IpMetadata {
                source: IpAddr::from([10, 99, 0, 1]),
                destination: IpAddr::from([10, 99, 0, 2]),
            };
            let tcp_csum = ntcp::wire::checksum(addrs, &f[34..]).unwrap();
            f[50..52].copy_from_slice(&tcp_csum.to_be_bytes());
            h.to_server.borrow_mut().push_back(f);
            let now = h.tick(1_000);
            let _ = h.server.drive_fast_path(now, 16, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(
                h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge),
                1
            );
        }
    }

    #[test]
    fn per_reason_fallback_counters_per_conn_state_and_quick_admission() {
        let mut h = FastPathHarness::builder().build_with(
            |_| {},
            |cfg| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
            },
        );
        h.graduate_adaptive_ack();
        h.client.set_nodelay(h.c, true).unwrap();
        h.server.set_nodelay(h.s, true).unwrap();
        let now = h.tick(1_000);
        h.server.push(h.s, now).unwrap();

        // Per-conn diagnostic state & listing (`item4`).
        let st = h.server.connection_fast_path_state(h.s).unwrap();
        assert_eq!(st.conn_id, Some(h.s));
        assert!(st.fast_ok && st.graduations >= 1);
        assert_eq!(h.server.fast_path_connection_states().len(), 1);

        // 1. Multi-segment (`> FAST_PATH_RETX_SLOT_BYTES`) stays on fast path.
        let big = [0x5Au8; FAST_PATH_RETX_SLOT_BYTES + 1];
        assert_eq!(h.server.try_write_fast_path(h.s, &big, h.now).unwrap().unwrap(), big.len());
        h.server.flush_fast_path_tx().unwrap();
        assert_eq!(h.server.fast_path_stats().tx_payload_too_large, 0);
        assert!(h.server_fast_ok());
        let now = h.tick(1_000);
        h.client.drive(now, BUDGET).unwrap();
        assert_eq!(h.read_client_str().len(), big.len());
        let now = h.tick(250_000);
        h.client.drive(now, BUDGET).unwrap();
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
        h.server.finish_fast_path_rx_burst().unwrap();

        // 2. TX `IdleRestart` (idle >= RTO).
        let idle_now = h.tick(5_000_000);
        assert!(h.server.try_write_fast_path(h.s, b"after-idle", idle_now).is_none());
        assert_eq!(
            h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::IdleRestart),
            1
        );

        // 3. Invalidation + cold unsent -> `EgressInvalidated`, `SlotNotFast`, `SendOrFlightIneligible`,
        //    `egress_valid` canary skipped, and exact exit accounting invariant.
        let core = h.server_core();
        h.server.endpoint.fast_path_invalidate_all();
        let st_inv = h.server.connection_fast_path_state(h.s).unwrap();
        assert!(!st_inv.fast_ok && st_inv.exits >= 1);
        assert_eq!(st_inv.last_exit_reason, Some(FastPathExitReason::EgressInvalidated));

        let big_cold = [0x42u8; FAST_PATH_RETX_SLOT_BYTES + 64];
        assert_eq!(h.server.endpoint.write(core, &big_cold).unwrap(), big_cold.len());
        assert!(!h.server.endpoint.fast_path_candidate_quick(core));
        assert!(h.server.try_write_fast_path(h.s, b"x", idle_now).is_none());
        assert!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::SlotNotFast) >= 1);

        h.server.fast_path.as_deref_mut().unwrap().egress_valid = true;
        h.server.maybe_graduate_fast_path(core);
        assert!(h.server.fast_path.as_ref().unwrap().egress_valid);
        let fp_st = h.server.fast_path_stats();
        assert_eq!(fp_st.graduations, u64::from(fp_st.active_flows) + fp_st.total_exits());
        assert!(fp_st.graduate_reject_count(FastPathGraduateRejectReason::SendOrFlightIneligible) >= 1);
        assert_eq!(
            h.server.connection_fast_path_state(h.s).unwrap().last_graduate_reject,
            Some(FastPathGraduateRejectReason::SendOrFlightIneligible)
        );

        // Drain cold data + ACK -> re-graduates, then verify RX `SeqOutOfOrder` counter.
        h.server.push(h.s, idle_now).unwrap();
        let now = h.tick(1_000);
        h.client.drive(now, BUDGET).unwrap();
        assert_eq!(h.read_client_str().len(), big_cold.len());
        let now = h.tick(250_000);
        h.client.drive(now, BUDGET).unwrap();
        let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
        h.server.finish_fast_path_rx_burst().unwrap();
        assert!(h.server_fast_ok());

        h.client.try_write(h.c, b"aaaa", WriteOptions::default()).unwrap();
        let now = h.tick(1_000);
        h.client.push(h.c, now).unwrap();
        h.client.try_write(h.c, b"bbbb", WriteOptions::default()).unwrap();
        let now = h.tick(1_000);
        h.client.push(h.c, now).unwrap();
        let seg0 = h.to_server.borrow_mut().pop_front().unwrap();
        let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
        h.server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(
            h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SeqOutOfOrder),
            1
        );
        h.to_server.borrow_mut().push_back(seg0);
        let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
        h.server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(h.read_server_str(), b"aaaabbbb");
    }

    #[test]
    fn half_close_and_close_with_pending_tx_fin_ordering() {
        // Part A: Half-close EOF / Writable / Closed / InvalidHandle event sequence.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            let now = h.now;
            let expect_event = |net: &mut Network<TestIo>, expected, more| {
                let mut out = [Event::NetworkStopped; 2];
                let d = net.drain_events(&mut out);
                assert_eq!(&out[..d.written], &[expected]);
                assert_eq!(d.more, more);
            };
            let closed = |connection| Event::Closed {
                connection,
                reason: Some(CloseReason::Normal),
            };
            h.server.set_send_buffer(h.s, 1).unwrap();
            assert_eq!(h.server.try_write(h.s, b"x", WriteOptions::default()).unwrap().accepted, 1);
            assert!(matches!(
                h.server.try_write(h.s, b"y", WriteOptions::default()),
                Err(Error::WouldBlock(BlockReason::SendBuffer))
            ));
            h.server.drive(now, BUDGET).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            expect_event(&mut h.client, Event::Readable(h.c), false);
            let mut byte = [0u8; 1];
            assert_eq!(h.client.try_read_len(h.c, &mut byte).unwrap(), 1);
            assert_eq!(&byte, b"x");

            h.client.shutdown_write(h.c).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.client.connection_info(h.c).unwrap().state, State::FinWait1);
            h.server.drive(now, BUDGET).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.client.connection_info(h.c).unwrap().state, State::FinWait2);
            assert_eq!(h.server.connection_info(h.s).unwrap().state, State::CloseWait);
            expect_event(&mut h.server, Event::Readable(h.s), true);
            expect_event(&mut h.server, Event::Writable(h.s), false);
            assert_eq!(h.server.try_read(h.s, &mut byte).unwrap(), ReadOutcome::Eof);

            h.server.close(h.s).unwrap();
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.connection_info(h.s).unwrap().state, State::LastAck);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.client.connection_info(h.c).unwrap().state, State::TimeWait);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.connection_info(h.s).unwrap().state, State::Closed);
            expect_event(&mut h.server, closed(h.s), false);
            expect_event(&mut h.client, closed(h.c), true);
            expect_event(&mut h.client, Event::Readable(h.c), false);
            assert_eq!(h.client.try_read(h.c, &mut byte).unwrap(), ReadOutcome::Eof);
            expect_event(&mut h.client, Event::Readable(h.c), false);
            h.server.drive(now, BUDGET).unwrap();
            assert!(matches!(h.server.connection_info(h.s), Err(Error::InvalidHandle)));
        }

        // Part B (Boundary 3.2c): `close(s)` with live fast flight + autocorked `pending_tx`
        // orders FIN strictly after all payload bytes.
        {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| cfg.tcp.autocorking = true,
                true,
                7203,
            );
            let cs = h.server_core_slot();
            let flight1 = b"FLIGHT-1-LIVE-FAST";
            let pending2 = b"PENDING-TX-AUTOCORKED-TAIL";
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, flight1, true, || now).unwrap().0, flight1.len());
            assert_eq!(h.server.fast_path_stats().retx_ring_live, 1);
            assert_eq!(h.server.write_turn(h.s, pending2, true, || now).unwrap().0, pending2.len());
            assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), pending2.len());

            h.server.close(h.s).unwrap();
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();

            let (mut base_seq, mut max_off, mut fin_off) = (None, 0u32, None);
            for f in h.to_client.borrow().iter() {
                if let Some((seq, flags, p)) = parse_eth_ipv4_tcp(f) {
                    let base = *base_seq.get_or_insert(seq);
                    let end = seq.wrapping_sub(base).wrapping_add(p.len() as u32);
                    if !p.is_empty() {
                        max_off = max_off.max(end);
                    }
                    if (flags & 0x01) != 0 {
                        fin_off = Some(end);
                    }
                }
            }
            let total = (flight1.len() + pending2.len()) as u32;
            assert_eq!(max_off, total);
            assert_eq!(fin_off, Some(total));

            let mut expected = Vec::new();
            expected.extend_from_slice(flight1);
            expected.extend_from_slice(pending2);
            let (mut got, mut saw_eof, mut buf) = (Vec::new(), false, [0u8; 256]);
            for _ in 0..16 {
                h.client.drive(h.now, BUDGET).unwrap();
                loop {
                    match h.client.try_read(h.c, &mut buf) {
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
                let now = h.tick(5_000);
                h.server.drive(now, BUDGET).unwrap();
            }
            assert_eq!(got, expected);
            assert!(saw_eof);
        }
    }

    #[test]
    fn cross_connection_output_reservation_isolates_fast_conn() {
        let mut h = FastPathHarness::builder().connect(false).port(9123).build();
        let pairs = h.connect_n(2, true);
        let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
        let core1 = h.server.connections[s1.slot()].value.as_ref().unwrap().core;
        let core2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(h.server.endpoint.fast_path_slot_hot(core2).is_some_and(|hot| hot.fast_ok()));

        // Put `s1` on cold path holding an active output reservation via TX WouldBlock.
        assert!(h.server.sync_fast_path_conn_to_cold(core1));
        assert_eq!(h.server.endpoint.write(core1, b"blocked-slow-s1").unwrap(), 15);
        h.server_stats.tx_block_remaining.set(1);
        let now = h.tick(500);
        h.server.drive(now, WorkBudget::new(0, 1, 0, 1)).unwrap();
        assert!(h.server.endpoint.has_output_reservations());
        assert_eq!((h.server.tx_pending, h.server.tx_held), (1, 0));

        // Send a packet to reserved `s1` AND a fast RPC to innocent `s2` in one burst.
        let nf0 = h.server.fast_path_stats().rx_native_non_fast;
        h.client.try_write(c1, b"for-reserved-s1", WriteOptions::default()).unwrap();
        h.client.try_write(c2, b"isolated-fast-req", WriteOptions::default()).unwrap();
        let now = h.tick(100);
        h.client.push(c1, now).unwrap();
        h.client.push(c2, now).unwrap();

        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let sum = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!((sum.fast_ready, sum.slow_packets), (1, 1));
        assert_eq!(h.server.fast_path_stats().rx_native_non_fast, nf0);
        assert!(!h.server.retained.is_empty());

        let mut buf = [0u8; 64];
        assert_eq!(h.server.try_read_fast_rx(s2, &mut buf), Some(17));
        assert_eq!(&buf[..17], b"isolated-fast-req");
        assert_eq!(
            h.server.try_write_fast_path(s2, b"isolated-fast-rep", now).unwrap().unwrap(),
            17
        );
        h.server.finish_fast_path_rx_burst().unwrap();
        assert!(h.server.endpoint.fast_path_slot_hot(core2).is_some_and(|hot| hot.fast_ok()));
        assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Egress-only `drive(receive=0)` flushes `s1`'s reservation without demoting `s2`.
        let now = h.tick(100);
        h.server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        assert!(!h.server.endpoint.has_output_reservations());
        assert!(h.server.endpoint.fast_path_slot_hot(core2).is_some_and(|hot| hot.fast_ok()));
        assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Next `drive_fast_path` replays `s1`'s retained frame without touching `s2`.
        let now = h.tick(100);
        let sum2 = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
        h.server.finish_fast_path_rx_burst().unwrap();
        assert!(h.server.retained.is_empty() && sum2.slow_packets == 1);
        assert_eq!(read_all_len(&mut h.server, s1), b"for-reserved-s1");

        let now = h.tick(5_000);
        h.client.drive(now, BUDGET).unwrap();
        assert_eq!(read_all_len(&mut h.client, c2), b"isolated-fast-rep");
        assert_eq!(read_all_len(&mut h.client, c1), b"blocked-slow-s1");
    }

    #[test]
    fn fast_path_in_place_tx_staging_fallback_and_would_block() {
        for (timestamps, ipv4_csum, tcp_csum, max_inline) in [
            (true, true, true, 188usize),
            (false, false, false, usize::MAX),
        ] {
            let mut h = FastPathHarness::builder()
                .server_tx_csum(ipv4_csum, tcp_csum)
                .server_in_place(max_inline)
                .build_with(
                    |cfg| cfg.tcp.connection.timestamps = timestamps,
                    |cfg| cfg.tcp.connection.timestamps = timestamps,
                );
            h.client.set_nodelay(h.c, true).unwrap();
            h.graduate_adaptive_ack();
            h.server_stats.in_place_records.borrow_mut().clear();
            h.server_stats.copy_records.borrow_mut().clear();
            h.server_stats.write_invocations.set(0);

            let replies = [b"pong".to_vec(), make_pattern(300, 13, 5)];
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            let mut received = Vec::new();
            for reply in &replies {
                h.client.try_write(h.c, b"req!", WriteOptions::default()).unwrap();
                let now = h.tick(200);
                h.client.push(h.c, now).unwrap();
                assert_eq!(h.server.drive_fast_path(now, 8, &mut ready).unwrap().fast_ready, 1);
                assert_eq!(h.read_server_str(), b"req!");
                assert_eq!(
                    h.server.try_write_fast_path(h.s, reply, now).unwrap().unwrap(),
                    reply.len()
                );
                h.server.finish_fast_path_rx_burst().unwrap();
                let now = h.tick(200);
                h.client.drive(now, BUDGET).unwrap();
                received.extend_from_slice(&h.read_client_str());
                h.step(50_000);
            }
            for seg in [b"seg1".as_slice(), b"seg2".as_slice()] {
                h.client.try_write(h.c, seg, WriteOptions::default()).unwrap();
                let now = h.tick(200);
                h.client.push(h.c, now).unwrap();
            }
            let _ = h.server.drive_fast_path(h.now, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert!(h.server.fast_path_stats().fast_immediate_acks >= 1);

            let mut expected = Vec::new();
            for r in &replies {
                expected.extend_from_slice(r);
            }
            assert_eq!(received, expected);
            let ip_rec = h.server_stats.in_place_records.borrow();
            let fb_rec = h.server_stats.copy_records.borrow();
            let expected_flags = FastPathTxFlags {
                ipv4_checksum_offload: ipv4_csum,
                tcp_checksum_offload: tcp_csum,
            };
            assert!(!ip_rec.is_empty());
            assert_eq!(h.server_stats.write_invocations.get(), ip_rec.len());
            for (bytes, flags) in ip_rec.iter() {
                assert!(bytes.len() <= max_inline && *flags == expected_flags);
            }
            if max_inline == 188 {
                assert!(!fb_rec.is_empty());
                for (bytes, flags) in fb_rec.iter() {
                    assert!(bytes.len() > 188 && *flags == expected_flags);
                }
            } else {
                assert!(fb_rec.is_empty());
            }
        }

        // WouldBlock on `transmit_fast_path_in_place_staged` must NOT invoke write closure or commit.
        let mut h = FastPathHarness::builder()
            .server_tx_csum(true, true)
            .server_in_place(usize::MAX)
            .build();
        h.client.set_nodelay(h.c, true).unwrap();
        h.graduate_adaptive_ack();
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        h.client.try_write(h.c, b"ping", WriteOptions::default()).unwrap();
        let now = h.tick(200);
        h.client.push(h.c, now).unwrap();
        let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
        assert_eq!(h.read_server_str(), b"ping");
        let w0 = h.server_stats.write_invocations.get();
        let r0 = h.server_stats.in_place_records.borrow().len();
        h.server_stats.fast_path_tx_block_remaining.set(1);
        h.server.try_write(h.s, b"pong", WriteOptions::default()).unwrap();
        h.server.push(h.s, now).unwrap();
        h.server.finish_fast_path_rx_burst().unwrap();
        assert_eq!(h.server_stats.write_invocations.get(), w0);
        assert_eq!(h.server_stats.in_place_records.borrow().len(), r0);
        assert!(h.server_stats.copy_records.borrow().is_empty());
        assert_eq!(h.server.fast_path_stats().tx_ring_would_block, 1);
        let now = h.tick(200);
        h.client.drive(now, BUDGET).unwrap();
        assert_eq!(h.read_client_str(), b"pong");
    }

    #[test]
    fn pipe_cc_active_clears_after_idle_restart_and_reenters_cleanly() {
        let mut h = FastPathHarness::builder().port(7092).warmup_rpc(true).build();
        let core_slot = h.client.open_core(h.c).unwrap().index() as u32;
        h.step(50_000);
        let hot0 = h.client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert!(hot0.fast_ok() && hot0.tx_slot == 0);

        // Idle past RTO (300 ms) -> IdleRestart cold send + regrad with `PIPE_SLOT_CC_ACTIVE | 1`.
        let now = h.tick(300_000);
        h.client.try_write(h.c, b"rq00", WriteOptions::default()).unwrap();
        h.client.push(h.c, now).unwrap();
        assert_eq!(
            h.client.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::IdleRestart),
            1
        );
        let hot_re = h.client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert!(hot_re.fast_ok() && hot_re.tx_slot == (PIPE_SLOT_CC_ACTIVE | 1));

        let now = h.tick(100);
        h.server.drive(now, BUDGET).unwrap();
        assert_eq!(h.read_server_str(), b"rq00");
        h.server.write_turn(h.s, b"rp00", true, || now).unwrap();
        let now = h.tick(100);
        h.client.drive(now, BUDGET).unwrap();
        assert_eq!(h.read_client_str(), b"rp00");
        assert_eq!(h.client.endpoint.fast_path_slot_hot(core_slot).unwrap().tx_slot, 0);

        // 20 single-flight rounds stay on 1-CL mode and clear `RX_TIME_IN_META`.
        let exits0 = h.client.fast_path_stats().total_exits();
        for round in 1..=20u32 {
            let now = h.tick(100);
            h.client.try_write(h.c, b"req1", WriteOptions::default()).unwrap();
            h.client.push(h.c, now).unwrap();
            assert_eq!(h.client.endpoint.fast_path_slot_hot(core_slot).unwrap().tx_slot, 1);
            let now = h.tick(100);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_server_str(), b"req1");
            h.server.write_turn(h.s, b"rep1", true, || now).unwrap();
            let now = h.tick(100);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"rep1");
            let hot_rx = h.client.endpoint.fast_path_slot_hot(core_slot).unwrap();
            assert_eq!(hot_rx.tx_slot, 0);
            if round >= 18 {
                assert_eq!(hot_rx.hot_flags & (1 << 30), 0);
            }
        }
        assert_eq!(h.client.fast_path_stats().total_exits(), exits0);

        // Re-entering 2-flight pipelining sets `PIPE_SLOT_CC_ACTIVE | 2` and drains cleanly to 0.
        let now = h.tick(100);
        h.client.try_write(h.c, b"pip1", WriteOptions::default()).unwrap();
        h.client.push(h.c, now).unwrap();
        let now = h.tick(20);
        h.client.try_write(h.c, b"pip2", WriteOptions::default()).unwrap();
        h.client.push(h.c, now).unwrap();
        assert_eq!(
            h.client.endpoint.fast_path_slot_hot(core_slot).unwrap().tx_slot,
            PIPE_SLOT_CC_ACTIVE | 2
        );
        let now = h.tick(100);
        h.server.drive(now, BUDGET).unwrap();
        assert_eq!(h.read_server_str(), b"pip1pip2");
        h.server.write_turn(h.s, b"done", true, || now).unwrap();
        let now = h.tick(100);
        h.client.drive(now, BUDGET).unwrap();
        assert_eq!(h.read_client_str(), b"done");
        let hot_end = h.client.endpoint.fast_path_slot_hot(core_slot).unwrap();
        assert!(hot_end.fast_ok() && hot_end.tx_slot == 0);
    }

    // =========================================================================
    // 2. Delayed ACK, PTO/TLP/RTO, Loss, SACK, OOO, PMTUD/PTB
    // =========================================================================

    #[test]
    fn delayed_ack_threshold_modes_and_heterogeneous_ato() {
        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 64];

        // Part A: Adaptive ACK (`delayed_ack_us = 200_000`) converged to 40 ms floor.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = true;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                },
            );
            h.graduate_adaptive_ack();
            let cs = h.server_core_slot();
            for _ in 0..8 {
                h.client.try_write(h.c, b"ping", WriteOptions::default()).unwrap();
                let now = h.tick(1_000);
                h.client.push(h.c, now).unwrap();
                let sum = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
                if sum.fast_ready == 1 {
                    assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(4));
                    assert_eq!(h.server.try_write_fast_path(h.s, b"pong", now).unwrap().unwrap(), 4);
                } else {
                    h.server.finish_fast_path_rx_burst().unwrap();
                    assert_eq!(h.server.try_read_len(h.s, &mut buf).unwrap(), 4);
                    h.server.write_turn(h.s, b"pong", true, || now).unwrap();
                }
                h.server.finish_fast_path_rx_burst().unwrap();
                let now = h.tick(1_000);
                h.client.drive(now, BUDGET).unwrap();
                assert_eq!(h.client.try_read_len(h.c, &mut buf).unwrap(), 4);
            }
            let now = h.tick(5_000);
            h.client.drive(now, BUDGET).unwrap();
            let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server.endpoint.fast_path_default_delayed_ack_us(), 40_000);
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_us(cs), 40_000);

            h.client.try_write(h.c, b"no-reply-40ms", WriteOptions::default()).unwrap();
            let rx_at = h.tick(1_000);
            h.client.push(h.c, rx_at).unwrap();
            assert_eq!(h.server.drive_fast_path(rx_at, 8, &mut ready).unwrap().fast_ready, 1);
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(13));
            h.server.finish_fast_path_rx_burst().unwrap();
            let due = rx_at + us_to_ticks(&h.server, 40_000);
            assert_eq!(h.server.next_deadline(), Some(due));

            let s39 = h.server.drive_fast_path(rx_at + us_to_ticks(&h.server, 39_000), 8, &mut ready).unwrap();
            assert_eq!(s39.timeouts_promoted, 0);
            assert!(h.client.transport_info(h.c).unwrap().unacked > 0);

            let s40 = h.server.drive_fast_path(due, 8, &mut ready).unwrap();
            assert_eq!(s40.timeouts_promoted, 1);
            assert_eq!(h.server.fast_path_stats().delack_promotions, 1);
            h.server.drive(due, slow_budget).unwrap();
            h.client.drive(due, BUDGET).unwrap();
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }

        // Part B: Fixed non-adaptive delayed ACK (60 ms and 200 ms) + disabled (0 ms immediate ACK).
        for (fixed_us, check_before_us) in [(60_000u64, 59_000u64), (200_000, 100_000)] {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = fixed_us;
                },
            );
            h.graduate_adaptive_ack();
            let cs = h.server_core_slot();
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_us(cs), fixed_us as u32);
            h.client.try_write(h.c, b"fixed-delack", WriteOptions::default()).unwrap();
            let rx_at = h.tick(1_000);
            h.client.push(h.c, rx_at).unwrap();
            assert_eq!(h.server.drive_fast_path(rx_at, 8, &mut ready).unwrap().fast_ready, 1);
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(12));
            h.server.finish_fast_path_rx_burst().unwrap();
            let due = rx_at + us_to_ticks(&h.server, fixed_us);
            assert_eq!(h.server.next_deadline(), Some(due));

            let mid = rx_at + us_to_ticks(&h.server, check_before_us);
            assert_eq!(h.server.drive_fast_path(mid, 8, &mut ready).unwrap().timeouts_promoted, 0);
            assert!(h.server_fast_ok());

            let s_due = h.server.drive_fast_path(due, 8, &mut ready).unwrap();
            assert_eq!(s_due.timeouts_promoted, 1);
            assert_eq!(h.server.fast_path_stats().delack_promotions, 1);
            h.server.drive(due, slow_budget).unwrap();
            h.client.drive(due, BUDGET).unwrap();
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            h.graduate_adaptive_ack();
            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            h.client.try_write(h.c, b"imm-delack", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            assert_eq!(h.server.drive_fast_path(now, 8, &mut ready).unwrap().fast_ready, 1);
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(10));
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server.fast_path_stats().fast_immediate_acks - imm0, 1);
            assert_eq!(h.server.fast_path_stats().delack_promotions, 0);
            assert!(h.server_fast_ok());
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }

        // Part C: Per-conn heterogeneous adaptive ATO avoids HOL blocking & reports exact deadline.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7020).build_with(
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = true;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                },
            );
            let pairs = h.connect_n(2, false);
            let ((c_slow, s_slow), (c_fast, s_fast)) = (pairs[0], pairs[1]);
            for (c_id, s_id) in [(c_fast, s_fast), (c_slow, s_slow)] {
                h.c = c_id;
                h.s = s_id;
                h.graduate_adaptive_ack();
            }
            // Ramp `s_slow` ATO via progressive gaps `[1, 35, 50, 70, 100] ms`.
            for gap_us in [1_000u64, 35_000, 50_000, 70_000, 100_000] {
                let now = h.tick(gap_us);
                h.client.try_write(c_slow, b"slow", WriteOptions::default()).unwrap();
                h.client.push(c_slow, now).unwrap();
                let sum = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
                if sum.fast_ready == 1 {
                    assert_eq!(h.server.try_read_fast_rx(s_slow, &mut buf), Some(4));
                    assert_eq!(h.server.try_write_fast_path(s_slow, b"ok!!", now).unwrap().unwrap(), 4);
                } else {
                    h.server.finish_fast_path_rx_burst().unwrap();
                    assert_eq!(h.server.try_read_len(s_slow, &mut buf).unwrap(), 4);
                    h.server.write_turn(s_slow, b"ok!!", true, || now).unwrap();
                }
                h.server.finish_fast_path_rx_burst().unwrap();
                h.client.drive(now, BUDGET).unwrap();
                assert_eq!(h.client.try_read_len(c_slow, &mut buf).unwrap(), 4);
                let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
                h.server.finish_fast_path_rx_burst().unwrap();
            }
            for _ in 0..16 {
                let now = h.tick(1_000);
                h.client.try_write(c_fast, b"fast", WriteOptions::default()).unwrap();
                h.client.push(c_fast, now).unwrap();
                let sum = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
                if sum.fast_ready == 1 {
                    assert_eq!(h.server.try_read_fast_rx(s_fast, &mut buf), Some(4));
                    if let Some(res) = h.server.try_write_fast_path(s_fast, b"ok!!", now) {
                        assert_eq!(res.unwrap(), 4);
                    } else {
                        h.server.finish_fast_path_rx_burst().unwrap();
                        h.server.write_turn(s_fast, b"ok!!", true, || now).unwrap();
                    }
                } else {
                    h.server.finish_fast_path_rx_burst().unwrap();
                    assert_eq!(h.server.try_read_len(s_fast, &mut buf).unwrap(), 4);
                    h.server.write_turn(s_fast, b"ok!!", true, || now).unwrap();
                }
                h.server.finish_fast_path_rx_burst().unwrap();
                h.client.drive(now, BUDGET).unwrap();
                assert_eq!(h.client.try_read_len(c_fast, &mut buf).unwrap(), 4);
            }
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            h.server.drive(now, slow_budget).unwrap();

            let slot_slow = h.server.connections[s_slow.slot()].value.as_ref().unwrap().core.index() as u32;
            let slot_fast = h.server.connections[s_fast.slot()].value.as_ref().unwrap().core.index() as u32;

            // Unreplied request on `s_slow` first, then `s_fast` 1 ms later.
            h.client.try_write(c_slow, b"slow-req", WriteOptions::default()).unwrap();
            let t_slow = h.tick(1_000);
            h.client.push(c_slow, t_slow).unwrap();
            assert_eq!(h.server.drive_fast_path(t_slow, 8, &mut ready).unwrap().fast_ready, 1);
            assert_eq!(h.server.try_read_fast_rx(s_slow, &mut buf), Some(8));
            h.server.finish_fast_path_rx_burst().unwrap();
            let ato_slow = h.server.endpoint.fast_path_delayed_ack_us(slot_slow) as u64;
            let due_slow = t_slow + us_to_ticks(&h.server, ato_slow);
            assert_eq!(h.server.next_deadline(), Some(due_slow));

            h.client.try_write(c_fast, b"fast-req", WriteOptions::default()).unwrap();
            let t_fast = h.tick(1_000);
            h.client.push(c_fast, t_fast).unwrap();
            assert_eq!(h.server.drive_fast_path(t_fast, 8, &mut ready).unwrap().fast_ready, 1);
            assert_eq!(h.server.try_read_fast_rx(s_fast, &mut buf), Some(8));
            h.server.finish_fast_path_rx_burst().unwrap();
            let ato_fast = h.server.endpoint.fast_path_delayed_ack_us(slot_fast) as u64;
            assert_eq!(ato_fast, 40_000);
            assert!(ato_slow > ato_fast + 20_000);
            let due_fast = t_fast + us_to_ticks(&h.server, ato_fast);
            assert!(due_fast < due_slow && h.server.next_deadline() == Some(due_fast));

            assert_eq!(
                h.server.drive_fast_path(due_fast - us_to_ticks(&h.server, 1_000), 8, &mut ready).unwrap().timeouts_promoted,
                0
            );
            let at_fast = h.server.drive_fast_path(due_fast, 8, &mut ready).unwrap();
            assert_eq!(at_fast.timeouts_promoted, 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().delack_ring.live_count(), 1);
            assert!(h.server.endpoint.fast_path_slot_hot(slot_slow).is_some_and(|hot| hot.fast_ok()));
            h.server.drive(due_fast, slow_budget).unwrap();
            h.client.drive(due_fast, BUDGET).unwrap();
            assert_eq!(h.client.transport_info(c_fast).unwrap().unacked, 0);
            assert!(h.client.transport_info(c_slow).unwrap().unacked > 0);
            assert_eq!(h.server.next_deadline(), Some(due_slow));

            h.server.drive(due_slow, slow_budget).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
            h.client.drive(due_slow, BUDGET).unwrap();
            assert_eq!(h.client.transport_info(c_slow).unwrap().unacked, 0);
        }
    }

    #[test]
    fn pto_tlp_and_rto_timeouts_staggered_progressing_and_recovery() {
        let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];

        // Part A: Staggered 2-conn PTO + `next_deadline` tracking + slow `drive(receive=0)` firing.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7030).build_with(
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.rto_min_us = 900_000;
                },
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.rto_min_us = 900_000;
                },
            );
            let pairs = h.connect_n(2, false);
            let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
            for (c_id, s_id) in [(c1, s1), (c2, s2)] {
                h.c = c_id;
                h.s = s_id;
                h.graduate_adaptive_ack();
            }
            let cs1 = h.server.connections[s1.slot()].value.as_ref().unwrap().core.index() as u32;
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
            h.server.fast_path.as_deref_mut().unwrap().min_pto_us = 2_000;
            h.server.fast_path.as_deref_mut().unwrap().pto_deferred_until = 0;

            let t0 = h.tick(1_000);
            let _ = h.server.drive_fast_path(t0, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server.try_write_fast_path(s1, b"reply0", t0).unwrap().unwrap(), 6);
            let t1 = t0 + us_to_ticks(&h.server, 10_000);
            assert_eq!(h.server.try_write_fast_path(s2, b"reply1", t1).unwrap().unwrap(), 6);
            h.server.flush_fast_path_tx().unwrap();
            h.to_client.borrow_mut().clear();

            let pto1 = h.server.endpoint.fast_path_flight_pto_deadline(cs1).unwrap();
            let pto2 = h.server.endpoint.fast_path_flight_pto_deadline(cs2).unwrap();
            assert!(pto1 < pto2);
            assert_eq!(h.server.next_deadline(), Some(pto1));

            let sum = h.server.drive_fast_path(pto1, 8, &mut ready).unwrap();
            assert_eq!(sum.timeouts_promoted, 1);
            assert_eq!(h.server.fast_path_stats().pto_promotions, 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
            assert!(h.server.fast_path.as_ref().unwrap().conn_tx_fifo[cs1 as usize].is_empty());
            assert_eq!(h.server.transport_info(s1).unwrap().unacked, 1);

            h.server.drive(pto1 + 1_000, BUDGET).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
            h.server.drive(pto2, WorkBudget::new(0, 16, 16, 16)).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
            assert_eq!(h.server.transport_info(s2).unwrap().unacked, 1);
            assert!(h.server.next_deadline().is_some());
        }

        // Part B: Progressing pipelined flow past 40 ms never spuriously PTO-promotes;
        // stopping ACKs promotes cleanly at exact `fast_path_flight_pto_deadline`.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                    cfg.tcp.connection.send_capacity = 256 * 1024;
                    cfg.tcp.connection.receive_capacity = 256 * 1024;
                },
            );
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let base = h.tick(500);
            h.server.push(h.s, base).unwrap();
            let cs = h.server_core_slot();
            let _ = h.server.drive_fast_path(base, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            let mut held: VecDeque<Vec<u8>> = VecDeque::new();
            for i in 0u8..20 {
                assert_eq!(h.server.try_write_fast_path(h.s, &[0x30 + i; 64], base).unwrap().unwrap(), 64);
                h.server.flush_fast_path_tx().unwrap();
                held.extend(h.to_client.borrow_mut().drain(..));
            }
            let mut rx_buf = [0u8; 256];
            let mut t = base;
            for step in 0..7u8 {
                t += us_to_ticks(&h.server, 8_000);
                h.to_client.borrow_mut().push_back(held.pop_front().unwrap());
                h.client.drive(t, BUDGET).unwrap();
                let _ = h.client.try_read_len(h.c, &mut rx_buf);
                h.client.try_write(h.c, &[0xA0 + step; 8], WriteOptions::default()).unwrap();
                h.client.push(h.c, t).unwrap();
                let sum = h.server.drive_fast_path(t, RX_BURST_MAX, &mut ready).unwrap();
                assert_eq!((sum.timeouts_promoted, sum.fast_ready), (0, 1));
                assert_eq!(h.server.try_read_fast_rx(h.s, &mut rx_buf), Some(8));
                assert_eq!(h.server.try_write_fast_path(h.s, &[0xB0 + step; 64], t).unwrap().unwrap(), 64);
                h.server.finish_fast_path_rx_burst().unwrap();
                held.extend(h.to_client.borrow_mut().drain(..));
                assert!(h.server_fast_ok() && h.server.next_deadline().unwrap() > t);
            }
            assert_eq!(h.server.fast_path_stats().pto_promotions, 0);
            let due = h.server.endpoint.fast_path_flight_pto_deadline(cs).unwrap();
            assert!(due > t);
            let prom = h.server.drive_fast_path(due, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!((prom.timeouts_promoted, h.server.fast_path_stats().pto_promotions), (1, 1));
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        }

        // Part C: Dropped fast reply + dropped TLP -> full RTO backoff & regraduation.
        {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| cfg.tcp.connection.rto_min_us = 200_000,
                false,
                7104,
            );
            let cs = h.server_core_slot();
            let payload = [0x99u8; 64];
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &payload, true, || now).unwrap().0, 64);
            assert_eq!(h.to_client.borrow_mut().drain(..).count(), 1);
            let pto = h.server.endpoint.fast_path_flight_pto_deadline(cs).unwrap();
            h.now = pto + us_to_ticks(&h.server, 5_000);
            h.server.drive(h.now, BUDGET).unwrap();
            assert_eq!(h.server.fast_path_stats().retx_ring_live, 0);
            assert!(h.server.fast_path_stats().pto_promotions >= 1);
            h.to_client.borrow_mut().clear();

            let rto_us = h.server.transport_info(h.s).unwrap().rto_us;
            let now = h.tick(rto_us + 50_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(h.server.transport_info(h.s).unwrap().rto_backoff >= 1);
            assert!(!h.to_client.borrow().is_empty());

            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), payload);
            h.step(20_000);
            assert_eq!(h.server.transport_info(h.s).unwrap().unacked, 0);
            let before = h.server.fast_path_stats().tx_fast_writes;
            h.regraduate_rpc(2);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().tx_fast_writes > before);
        }

        // Part D (`item2`): Tail loss fires TLP within ~2*SRTT (<< 200 ms RTO) across
        // `(margin_us, force_handoff)` matrix.
        for (idx, (margin_us, force_handoff)) in [
            (0u64, false),
            (2_000, false),
            (0, true),
            (2_000, true),
        ]
        .into_iter()
        .enumerate()
        {
            let mut h = FastPathHarness::bulk(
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
            for _ in 0..2 {
                h.client.try_write(h.c, b"ping", WriteOptions::default()).unwrap();
                h.client.push(h.c, h.now).unwrap();
                let now = h.tick(500);
                h.server.drive(now, BUDGET).unwrap();
                let _ = h.read_server_str();
                h.server.write_turn(h.s, &[0x11u8; 1448], true, || now).unwrap();
                let now = h.tick(500);
                h.client.drive(now, BUDGET).unwrap();
                let _ = h.read_client_str();
                let now = h.tick(500);
                h.server.drive(now, BUDGET).unwrap();
            }
            let srtt_us = h.server.transport_info(h.s).unwrap().rtt_us.unwrap();
            let now = h.tick(500);
            let bulk = vec![0x5Au8; 6 * 1448];
            assert_eq!(h.server.write_turn(h.s, &bulk, true, || now).unwrap().0, bulk.len());
            assert!(h.to_client.borrow().len() >= 6);
            for _ in 0..3 {
                h.to_client.borrow_mut().pop_back();
            }
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            let _ = h.read_client_str();
            let t_ack = h.tick(500);
            if force_handoff {
                let cs = h.server_core_slot();
                assert!(h.server
                    .sync_conn_fast_state_to_cold_with_reason(cs, t_ack, FastPathExitReason::ApiControl)
                    .unwrap());
            }
            h.server.drive(t_ack, BUDGET).unwrap();
            assert_eq!((h.server.counters().loss_probes, h.server.counters().timeouts), (0, 0));

            let pto_wait = srtt_us * 2 + margin_us + 200;
            assert!(pto_wait < 20_000);
            h.server.drive(t_ack + us_to_ticks(&h.server, pto_wait), BUDGET).unwrap();
            if !force_handoff {
                assert!(h.server.fast_path_stats().pto_promotions >= 1);
            }
            assert!(h.server.counters().loss_probes >= 1 && h.server.counters().timeouts == 0);
            assert!(!h.to_client.borrow().is_empty());
        }
    }

    #[test]
    fn loss_recovery_sack_and_regraduation_explicit_transparent_and_zero_flows() {
        // Part A: Explicit `drive_fast_path` dropped reply -> no early promote at 2.5 ms ->
        // exact PTO promote -> cold TLP/RTO recovery -> confirm RPC -> 100% fast path.
        {
            let mut h = FastPathHarness::new();
            h.graduate_adaptive_ack();
            h.server.set_nodelay(h.s, true).unwrap();
            let now = h.tick(1_000);
            h.server.push(h.s, now).unwrap();
            assert_eq!(
                h.server.fast_path.as_ref().unwrap().min_pto_us,
                h.server.endpoint.fast_path_default_min_pto_us()
            );

            h.client.try_write(h.c, b"GET drop-me", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            let mut buf = [0u8; 64];
            assert_eq!(h.server.drive_fast_path(now, 8, &mut ready).unwrap().fast_ready, 1);
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(11));
            assert_eq!(
                h.server.try_write_fast_path(h.s, b"VAL-dropped-reply", now).unwrap().unwrap(),
                17
            );
            h.server.finish_fast_path_rx_burst().unwrap();
            assert!(h.to_client.borrow_mut().pop_front().is_some() && h.to_client.borrow().is_empty());

            let early = h.tick(2_500);
            assert_eq!(h.server.drive_fast_path(early, 8, &mut ready).unwrap().timeouts_promoted, 0);

            let exact_pto = h.server.endpoint.fast_path_flight_pto_deadline(h.server_core_slot()).unwrap();
            h.now = exact_pto.max(h.now + us_to_ticks(&h.server, 45_000));
            let prom = h.server.drive_fast_path(h.now, 8, &mut ready).unwrap();
            assert_eq!((prom.timeouts_promoted, h.server.fast_path_stats().pto_promotions), (1, 1));
            assert!(prom.slow_work_pending);

            let mut received = Vec::new();
            for _ in 0..80 {
                h.server.drive(h.now, WorkBudget::new(0, 16, 16, 16)).unwrap();
                h.client.drive(h.now, BUDGET).unwrap();
                received.extend_from_slice(&h.read_client_str());
                if received.len() >= 17 {
                    break;
                }
                h.tick(10_000);
            }
            assert_eq!(received, b"VAL-dropped-reply");
            for _ in 0..30 {
                let now = h.tick(10_000);
                h.client.drive(now, BUDGET).unwrap();
                let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
                h.server.finish_fast_path_rx_burst().unwrap();
                h.server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
                if h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
            }
            // Post-TLP confirm RPC clears `tlp_end` and re-graduates.
            h.regraduate_rpc(1);
            h.client.try_write(h.c, b"GET after-drop", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let s2 = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!((s2.fast_ready, s2.slow_packets), (1, 0));
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(14));
            assert_eq!(
                h.server.try_write_fast_path(h.s, b"VAL-recovered", now).unwrap().unwrap(),
                13
            );
            h.server.finish_fast_path_rx_burst().unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"VAL-recovered");
            assert_eq!((h.server.fast_path_stats().retx_ring_evictions, h.server.counters().dsack_received), (0, 0));
        }

        // Part B: Transparent `drive` + `write_turn` single drop -> same-drive PTO retx + regrad.
        {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| cfg.tcp.connection.delayed_ack_us = 40_000,
                false,
                7101,
            );
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"req-loss", true, || now).unwrap();
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_server_str(), b"req-loss");
            h.to_client.borrow_mut().clear();
            let (_, tp) = h.server.write_turn(h.s, b"rep-lost-1", true, || now).unwrap();
            assert_eq!(tp.unwrap().1.unwrap().transmitted, 1);
            h.to_client.borrow_mut().clear();

            let pto = h.server.endpoint.fast_path_flight_pto_deadline(h.server_core_slot()).unwrap();
            h.now = pto.max(h.now + us_to_ticks(&h.server, 25_000));
            let drep = h.server.drive(h.now, BUDGET).unwrap();
            assert!(drep.transmitted >= 1 && !h.to_client.borrow().is_empty());
            assert_eq!(h.server.fast_path_stats().pto_promotions, 1);

            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"rep-lost-1");
            h.step(45_000);
            h.regraduate_rpc(1);
            assert!(h.server_fast_ok());

            let prom0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"after-recov", true, || now).unwrap();
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_server_str(), b"after-recov");
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom0);
        }

        // Part C: Ethernet 6-flight SACK selective recovery (2 interior drops -> <= 3 retx + regrad).
        {
            let mut h = FastPathHarness::graduated(
                |cfg| cfg.tcp.connection.sack = true,
                |cfg| cfg.tcp.connection.sack = true,
                false,
                7103,
            );
            assert!(h.server.transport_info(h.s).unwrap().sack_negotiated);
            let mut expected = Vec::new();
            let now = h.now;
            for i in 0u8..6 {
                let msg = [0x60u8 + i; 100];
                expected.extend_from_slice(&msg);
                assert_eq!(h.server.write_turn(h.s, &msg, true, || now).unwrap().0, 100);
            }
            assert_eq!(h.to_client.borrow().len(), 6);
            let frames: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
            for idx in [0usize, 2, 4, 5] {
                h.to_client.borrow_mut().push_back(frames[idx].clone());
            }
            let (mut got, mut saw_sacked, mut retx_frames) = (Vec::new(), false, 0usize);
            for _ in 0..24 {
                let now = h.tick(5_000);
                h.client.drive(now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                h.server.drive(now, BUDGET).unwrap();
                if h.server.transport_info(h.s).unwrap().sacked > 0 {
                    saw_sacked = true;
                }
                retx_frames += h.to_client
                    .borrow()
                    .iter()
                    .filter(|f| parse_eth_ipv4_tcp(f).is_some_and(|(_, _, p)| !p.is_empty()))
                    .count();
                if got.len() == expected.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
            }
            assert!(saw_sacked && got == expected && retx_frames <= 3);
            let before = h.server.fast_path_stats().tx_fast_writes;
            h.regraduate_rpc(2);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().tx_fast_writes > before);
        }

        // Part D (`item1` + `try_write` regrad): 0 active fast flows bypasses fast RX on pure ACKs,
        // and both `write_turn` and `try_write` re-graduate cleanly from 0 active flows.
        {
            let mut h = FastPathHarness::bulk(
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |_| {},
                None,
                7421,
            );
            assert_eq!(h.server.fast_path_active_flows(), 1);
            h.server.endpoint.fast_path_invalidate_all();
            assert!(!h.server.has_active_fast_path_flows());
            let snf0 = h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SlotNotFast);
            h.server.try_write(h.s, &[0x77u8; 4096], WriteOptions::default()).unwrap();
            h.server.push(h.s, h.now).unwrap();
            let now = h.tick(200);
            h.client.drive(now, BUDGET).unwrap();
            let _ = h.read_client_str();
            let now = h.tick(200);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(
                h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SlotNotFast),
                snf0
            );
            h.server.write_turn(h.s, b"regrad", true, || now).unwrap();
            let now = h.tick(200);
            h.client.drive(now, BUDGET).unwrap();
            let _ = h.read_client_str();
            let now = h.tick(200);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.fast_path_active_flows(), 1);

            // `try_write` re-graduates client immediately when its `active_flows == 0`.
            let c_core = h.client.open_core(h.c).unwrap().index() as u32;
            assert!(h.client
                .sync_conn_fast_state_to_cold_with_reason(c_core, now, FastPathExitReason::ApiControl)
                .unwrap());
            assert_eq!(h.client.fast_path_active_flows(), 0);
            let fp0 = h.client.fast_path_stats().tx_fast_writes;
            assert_eq!(
                h.client.try_write(h.c, b"regrad-via-try-write", WriteOptions::default()).unwrap().accepted,
                20
            );
            assert_eq!(h.client.fast_path_active_flows(), 1);
            assert!(h.client.fast_path_stats().tx_fast_writes > fp0);
            let now = h.tick(100);
            assert!(h.client.push(h.c, now).unwrap().transmitted >= 1);
            let now = h.tick(100);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_server_str(), b"regrad-via-try-write");
        }
    }

    #[test]
    fn ooo_and_duplicate_arrival_fallback_and_regraduation() {
        // Part A: Explicit `drive_fast_path` OOO + duplicate seg2 before seg1 -> DSACK + regrad.
        {
            let mut h = FastPathHarness::new();
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let now = h.tick(1_000);
            h.server.push(h.s, now).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            let mut buf = [0u8; 64];

            h.client.try_write(h.c, b"PART-ONE-", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let seg1 = h.to_server.borrow_mut().pop_front().unwrap();
            h.client.try_write(h.c, b"PART-TWO!", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let seg2 = h.to_server.borrow_mut().pop_front().unwrap();

            h.to_server.borrow_mut().push_back(seg2.clone());
            h.to_server.borrow_mut().push_back(seg2);
            let now = h.tick(1_000);
            let ooo = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!((ooo.rx_packets, ooo.fast_ready, ooo.slow_packets), (2, 0, 2));
            h.server.finish_fast_path_rx_burst().unwrap();
            h.server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
            h.client.drive(now, BUDGET).unwrap();

            h.to_server.borrow_mut().push_back(seg1);
            let now = h.tick(1_000);
            let fill = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert!(fill.rx_packets >= 1 && fill.slow_packets == fill.rx_packets);
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.read_server_str(), b"PART-ONE-PART-TWO!");

            if h.server.try_write_fast_path(h.s, b"OK-OOO", now).is_none() {
                h.server.write_turn(h.s, b"OK-OOO", true, || now).unwrap();
            }
            h.server.finish_fast_path_rx_burst().unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"OK-OOO");
            let now = h.tick(250_000);
            h.client.drive(now, BUDGET).unwrap();
            let _ = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            h.server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();

            h.client.try_write(h.c, b"GET after-ooo", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let s3 = h.server.drive_fast_path(now, 8, &mut ready).unwrap();
            assert_eq!((s3.fast_ready, s3.slow_packets), (1, 0));
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(13));
            h.server.finish_fast_path_rx_burst().unwrap();
        }

        // Part B: Transparent Ethernet 3-frame OOO (`#1, #2, #0`) -> fallback + regrad.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7102);
            let mut expected = Vec::new();
            let now = h.now;
            for i in 0u8..3 {
                let msg = [0x40 + i; 64];
                expected.extend_from_slice(&msg);
                h.client.write_turn(h.c, &msg, true, || now).unwrap();
            }
            let frames: Vec<_> = h.to_server.borrow_mut().drain(..).collect();
            for idx in [1usize, 2, 0] {
                h.to_server.borrow_mut().push_back(frames[idx].clone());
            }
            let fb0 = h.server.fast_path_stats().rx_fallbacks;
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            assert!(h.server.fast_path_stats().rx_fallbacks > fb0);
            assert_eq!(h.read_server_str(), expected);
            h.step(20_000);
            let tx0 = h.server.fast_path_stats().tx_fast_writes;
            h.regraduate_rpc(2);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().tx_fast_writes > tx0);
        }
    }

    #[test]
    fn icmpv4_ptb_pmtud_oom_retention_and_spoof_rejection() {
        let with_pmtud = |cfg: &mut NetworkConfig| {
            let mut pmtud = ntcp::PmtudConfig::new(1500);
            pmtud.policy.search_aging = ntcp::SearchAging::Infinity;
            cfg.tcp.connection.pmtud = Some(pmtud);
        };

        // Part A: Live-flight ICMPv4 PTB lowers MTU to 1280, active PMTUD search holds off
        // graduation, and all retransmitted + follow-up frames stay `<= 1280 + 14`.
        {
            let mut h = FastPathHarness::graduated(|_| {}, with_pmtud, false, 7105);
            let core_id = h.server_core();
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1500);
            let p1 = make_pattern(1_400, 19, 0);
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &p1, true, || now).unwrap().0, 1_400);
            let dropped = h.to_client.borrow_mut().pop_front().unwrap();
            assert!(dropped.len() > 1280 + 14);
            h.to_server.borrow_mut().push_back(build_eth_icmpv4_ptb_frame(
                SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1280, &dropped,
            ));
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1280);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);

            let mut got1 = Vec::new();
            for _ in 0..20 {
                assert!(h.to_client.borrow().iter().all(|f| f.len() <= 1280 + 14));
                h.client.drive(h.now, BUDGET).unwrap();
                got1.extend_from_slice(&h.read_client_str());
                if got1.len() == p1.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
                let now = h.tick(15_000);
                h.server.drive(now, BUDGET).unwrap();
            }
            assert_eq!(got1, p1);
            h.regraduate_rpc(2);
            assert!(!h.server_fast_ok(), "active PMTUD search (1280 < 1500) must hold off graduation");

            let p2 = [0x77u8; 1_300];
            h.to_client.borrow_mut().clear();
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &p2, true, || now).unwrap().0, 1_300);
            let mut got2 = Vec::new();
            for _ in 0..10 {
                assert!(h.to_client.borrow().iter().all(|f| f.len() <= 1280 + 14));
                h.client.drive(h.now, BUDGET).unwrap();
                got2.extend_from_slice(&h.read_client_str());
                if got2.len() == p2.len() {
                    break;
                }
                let now = h.tick(10_000);
                h.server.drive(now, BUDGET).unwrap();
            }
            assert_eq!(got2, p2);
        }

        // Part B: Spoofed out-of-window PTB(68) + RFC 6633 Source Quench ignored on active fast
        // flow; under OOM, retains smallest valid PTB (`[1400, 1280, 1350] -> 1280`), spoofed
        // MTU 68 never overwrites 1280, and retry replays 1280 delivering all 1400B `<= 1280+14`.
        {
            let mut h = FastPathHarness::builder().port(7204).build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    with_pmtud(cfg);
                },
            );
            let pair = [(h.c, h.s)];
            h.graduate_zero_cold_tx(&pair);
            let core_id = h.server_core();
            let cs = h.server_core_slot();
            let payload = make_pattern(1_400, 31, 7);
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            let _ = h.server.drive_fast_path(h.now, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server.try_write_fast_path(h.s, &payload, h.now).unwrap().unwrap(), 1_400);
            h.server.flush_fast_path_tx().unwrap();
            let dropped = h.to_client.borrow_mut().pop_front().unwrap();

            // Build spoofed out-of-window PTB (MTU=68) & RFC 6633 Source Quench (Type 4).
            let mut spoofed = dropped.clone();
            let seq_off = 14 + usize::from(spoofed[14] & 0x0f) * 4 + 4;
            let orig_seq = u32::from_be_bytes(spoofed[seq_off..seq_off + 4].try_into().unwrap());
            spoofed[seq_off..seq_off + 4].copy_from_slice(&orig_seq.wrapping_add(100_000).to_be_bytes());
            let spoofed_ptb_68 = build_eth_icmpv4_ptb_frame(
                SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 68, &spoofed,
            );
            let mut sq = build_eth_icmpv4_ptb_frame(
                SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 0, &dropped,
            );
            sq[34] = 4;
            sq[35..38].fill(0);
            let sq_sum = ones_complement_checksum(&sq[34..]);
            sq[36..38].copy_from_slice(&sq_sum.to_be_bytes());

            h.to_server.borrow_mut().push_back(spoofed_ptb_68.clone());
            h.to_server.borrow_mut().push_back(sq);
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(h.server.endpoint.fast_path_slot_hot(cs).is_some_and(|hot| hot.fast_ok() && hot.has_flight()));
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1500);

            // Saturate SharedBufferMemory, inject `[1400, 1280, 1350]` + spoofed `68`.
            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(base, base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            for mtu in [1400u16, 1280, 1350] {
                h.to_server.borrow_mut().push_back(build_eth_icmpv4_ptb_frame(
                    SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], mtu, &dropped,
                ));
            }
            h.to_server.borrow_mut().push_back(spoofed_ptb_68);
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1500);

            // Release memory -> replays legitimate retained 1280 PTB and delivers verbatim.
            h.server.endpoint.leave_buffer_memory();
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1280);
            let mut got = Vec::new();
            for _ in 0..20 {
                assert!(h.to_client.borrow().iter().all(|f| f.len() <= 1280 + 14));
                h.client.drive(h.now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                if got.len() == payload.len() {
                    break;
                }
                let now = h.tick(20_000);
                h.server.drive(now, BUDGET).unwrap();
            }
            assert_eq!(got, payload);
        }
    }

    // =========================================================================
    // 3. Pipelined 1024-flight, OOM handoff, Bug-A spill, Bug-C, Rxlife
    // =========================================================================

    #[test]
    fn pipelined_1024_inflight_open_loop_boundary_wrap_and_mid_flight_loss() {
        // Part A: `FastPathRetxRing` partial mid-segment ACK trim + self-wrap `RetxRingFull` eviction.
        {
            let mut ring = FastPathRetxRing::try_new().unwrap();
            let mut fifo = ConnTxFifo::default();
            let s0 = ring.alloc_slot_for_conn(&mut fifo, 7, 100, 1000, 1010, b"0123456789");
            let s1 = ring.alloc_slot_for_conn(&mut fifo, 7, 110, 1010, 1020, b"abcdefghij");
            let s2 = ring.alloc_slot_for_conn(&mut fifo, 7, 120, 1020, 1025, b"VWXYZ");
            assert_eq!((ring.live_count(), fifo.head, fifo.tail), (3, s0, s2));
            ring.retire_conn_acked(&mut fifo, 1014, 2);
            assert_eq!((ring.live_count(), fifo.head, fifo.tail), (2, s1, s2));
            let mut detached = Vec::new();
            ring.collect_conn_fifo(&fifo, &mut detached);
            assert_eq!(detached, vec![s1, s2]);
            let f1 = ring.flight_slice(s1);
            assert_eq!((f1.seq_start, f1.seq_end, f1.payload), (1014, 1020, b"efghij".as_slice()));
            ring.commit_detach_conn_fifo(&mut fifo);
            assert!(fifo.is_empty() && ring.live_count() == 0);

            let mut h = FastPathHarness::new();
            h.graduate_adaptive_ack();
            h.server.set_nodelay(h.s, true).unwrap();
            let cs = h.server_core_slot();
            h.client.try_write(h.c, b"req1", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            assert_eq!(h.server.drive_fast_path(now, 8, &mut ready).unwrap().fast_ready, 1);
            let mut buf = [0u8; 32];
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(4));
            assert_eq!(h.server.try_write_fast_path(h.s, b"rep1", now).unwrap().unwrap(), 4);
            h.server.finish_fast_path_rx_burst().unwrap();

            let mut dummy = ConnTxFifo::default();
            {
                let ring = h.server.fast_path.as_deref_mut().unwrap().retx_ring.get_or_init().unwrap();
                while ring.active_cap() < FAST_PATH_RETX_SLOTS {
                    assert!(ring.expand_active_window());
                }
                let mut i = 1usize;
                while ring.next_slot_occupied().is_none() && i < FAST_PATH_RETX_SLOTS {
                    let _ = ring.alloc_slot_for_conn(&mut dummy, 9999, now + 1, i as u32, i as u32 + 1, b"x");
                    i += 1;
                }
                assert_eq!(ring.next_slot_occupied(), Some(cs));
            }
            assert!(h.server.try_write_fast_path(h.s, b"rep2", now).is_none());
            h.server.fast_path.as_deref_mut().unwrap().retx_ring.as_mut().unwrap().commit_detach_conn_fifo(&mut dummy);
            let st = h.server.fast_path_stats();
            assert_eq!((st.retx_ring_evictions, st.tx_retx_ring_full, st.tx_fallback_count(FastPathTxFallbackReason::RetxRingFull)), (1, 1, 1));
            let (w, push) = h.server.write_turn(h.s, b"rep2", true, || now).unwrap();
            assert_eq!(w, 4);
            push.unwrap().1.unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"rep1rep2");
        }

        // Part B: 256 & 1,024 open-loop pipelined 64 B waves + 32-flight mid-pipeline drop/SACK.
        {
            const REQ_BYTES: usize = 64;
            const PIPE_DEPTH: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
            let pipe_cfg = |cfg: &mut NetworkConfig| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
                cfg.tcp.connection.rto_min_us = 500_000;
                cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
                cfg.tcp.connection.receive_capacity = 512 * 1024;
                cfg.tcp.connection.receive_capacity_max = 512 * 1024;
                cfg.tcp.connection.send_capacity = 512 * 1024;
                cfg.tcp.connection.send_capacity_max = 512 * 1024;
            };
            let mut h = FastPathHarness::builder().build_with(pipe_cfg, pipe_cfg);
            h.server.set_fast_path_tx_flush_threshold(8);
            h.warm_cwnd(150 * 1024, true);
            h.graduate_adaptive_ack();
            h.server.set_nodelay(h.s, true).unwrap();
            h.client.set_nodelay(h.c, true).unwrap();
            let now = h.tick(1_000);
            h.server.push(h.s, now).unwrap();
            let cs = h.server_core_slot();
            assert!(h.server_fast_ok());

            let make_msg = |tag: u8, id: usize| -> [u8; REQ_BYTES] {
                let mut m = [0u8; REQ_BYTES];
                m[0] = tag;
                m[1..5].copy_from_slice(&(id as u32).to_le_bytes());
                for (k, b) in m[5..].iter_mut().enumerate() {
                    *b = ((id.wrapping_mul(17) ^ k.wrapping_mul(31)) & 0xff) as u8;
                }
                m
            };

            let (mut fast_rx, mut slow_rx, mut fast_tx, mut slow_tx, mut max_live) = (0, 0, 0, 0, 0u16);
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let mut read_buf = [0u8; 4096];
            let mut next_id = 0usize;

            for (idx, count) in [256usize, PIPE_DEPTH].into_iter().enumerate() {
                let (srx0, stx0) = (slow_rx, slow_tx);
                let mut req_blob = Vec::with_capacity(count * REQ_BYTES);
                for k in 0..count {
                    req_blob.extend_from_slice(&make_msg(b'Q', next_id + k));
                }
                let mut written = 0;
                while written < req_blob.len() {
                    written += h.client.try_write(h.c, &req_blob[written..], WriteOptions::default()).unwrap().accepted;
                    let now = h.tick(50);
                    let _ = h.client.push(h.c, now);
                    h.client.drive(now, BUDGET).unwrap();
                }
                while h.client.work_pending() {
                    let now = h.tick(50);
                    h.client.drive(now, BUDGET).unwrap();
                }
                let (mut srv_rx, mut reps) = (Vec::with_capacity(req_blob.len()), 0usize);
                for _ in 0..2000 {
                    if reps >= count {
                        break;
                    }
                    let now = h.tick(50);
                    if h.to_server.borrow().is_empty() && srv_rx.len() < req_blob.len() {
                        h.client.drive(now, BUDGET).unwrap();
                    }
                    let sum = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
                    assert!(sum.fast_ready <= 1);
                    fast_rx += sum.rx_packets - sum.slow_packets;
                    slow_rx += sum.slow_packets;
                    while let Some(n) = h.server.try_read_fast_rx(h.s, &mut read_buf) {
                        srv_rx.extend_from_slice(&read_buf[..n]);
                        if n < read_buf.len() {
                            assert_eq!(h.server.try_read_fast_rx(h.s, &mut read_buf), None);
                            break;
                        }
                    }
                    if sum.slow_packets != 0 {
                        srv_rx.extend_from_slice(&h.read_server_str());
                    }
                    while reps < srv_rx.len() / REQ_BYTES {
                        let rep = make_msg(b'A', next_id + reps);
                        if let Some(res) = h.server.try_write_fast_path(h.s, &rep, now) {
                            assert_eq!(res.unwrap(), REQ_BYTES);
                            fast_tx += 1;
                        } else {
                            let (w, p) = h.server.write_turn(h.s, &rep, true, || now).unwrap();
                            assert_eq!(w, REQ_BYTES);
                            if let Some((_, pr)) = p {
                                let _ = pr.unwrap();
                            }
                            slow_tx += 1;
                        }
                        reps += 1;
                        max_live = max_live.max(h.server.fast_path.as_ref().unwrap().retx_ring.live_count());
                    }
                    h.server.finish_fast_path_rx_burst().unwrap();
                    max_live = max_live.max(h.server.fast_path.as_ref().unwrap().retx_ring.live_count());
                    if sum.slow_work_pending {
                        h.server.drive(now, BUDGET).unwrap();
                    }
                }
                assert_eq!(srv_rx, req_blob);

                let mut cli_rx = Vec::with_capacity(count * REQ_BYTES);
                for _ in 0..2000 {
                    if cli_rx.len() >= count * REQ_BYTES
                        && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 0
                        && h.server.transport_info(h.s).unwrap().unacked == 0
                    {
                        break;
                    }
                    let now = h.tick(500);
                    h.client.drive(now, BUDGET).unwrap();
                    cli_rx.extend_from_slice(&h.read_client_str());
                    let sum = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
                    fast_rx += sum.rx_packets - sum.slow_packets;
                    slow_rx += sum.slow_packets;
                    h.server.finish_fast_path_rx_burst().unwrap();
                    max_live = max_live.max(h.server.fast_path.as_ref().unwrap().retx_ring.live_count());
                    if sum.slow_work_pending {
                        h.server.drive(now, BUDGET).unwrap();
                    }
                }
                let mut exp_rep = Vec::with_capacity(count * REQ_BYTES);
                for k in 0..count {
                    exp_rep.extend_from_slice(&make_msg(b'A', next_id + k));
                }
                assert_eq!(cli_rx, exp_rep);
                if idx == 1 {
                    assert_eq!((slow_rx, slow_tx), (srx0, stx0));
                }
                next_id += count;
            }
            let mss = usize::from(h.server.endpoint.fast_path_slot_hot(cs).unwrap().mss).min(FAST_PATH_RETX_SLOT_BYTES);
            let per_pkt = mss / REQ_BYTES;
            let min_coal = 1 + (PIPE_DEPTH - 1).div_ceil(per_pkt);
            assert!((max_live as usize) >= min_coal && (max_live as usize) <= min_coal + 4);
            assert!(fast_tx * 100 >= (fast_tx + slow_tx) * 99 && fast_rx * 100 >= (fast_rx + slow_rx) * 99);
            assert_eq!(h.server.fast_path_stats().retx_ring_evictions, 0);

            // Mid-pipeline 32-flight loss with 8 requests left unread in `pending_fast_rx`.
            const LOSS_WAVE: usize = 32;
            let mut req_32 = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
            for k in 0..LOSS_WAVE {
                req_32.extend_from_slice(&make_msg(b'Q', next_id + k));
            }
            h.client.try_write(h.c, &req_32, WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap().fast_ready, 1);
            let mut part = vec![0u8; 24 * REQ_BYTES];
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut part), Some(24 * REQ_BYTES));
            assert_eq!(part, req_32[..24 * REQ_BYTES]);
            for k in 0..LOSS_WAVE {
                assert_eq!(
                    h.server.try_write_fast_path(h.s, &make_msg(b'A', next_id + k), now).unwrap().unwrap(),
                    REQ_BYTES
                );
            }
            h.server.finish_fast_path_rx_burst().unwrap();
            let coal_pkts = 1 + (LOSS_WAVE - 1).div_ceil(per_pkt);
            assert_eq!(h.to_client.borrow().len(), coal_pkts);
            assert!(h.to_client.borrow_mut().remove(1).is_some());

            let (mut cli_loss, mut srv_rem) = (Vec::new(), Vec::new());
            for _ in 0..400 {
                if cli_loss.len() >= LOSS_WAVE * REQ_BYTES
                    && srv_rem.len() >= 8 * REQ_BYTES
                    && h.server_fast_ok()
                {
                    break;
                }
                let now = h.tick(5_000);
                h.client.drive(now, BUDGET).unwrap();
                cli_loss.extend_from_slice(&h.read_client_str());
                let sum = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
                h.server.finish_fast_path_rx_burst().unwrap();
                if sum.slow_work_pending {
                    h.server.drive(now, BUDGET).unwrap();
                }
                srv_rem.extend_from_slice(&h.read_server_str());
            }
            assert_eq!(srv_rem, req_32[24 * REQ_BYTES..]);
            let mut exp_loss = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
            for k in 0..LOSS_WAVE {
                exp_loss.extend_from_slice(&make_msg(b'A', next_id + k));
            }
            assert_eq!(cli_loss, exp_loss);
            assert!(h.server.fast_path_stats().total_rx_core_fallbacks() > 0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
        }

        // Part C (Boundary 3.2b): 1,024 flights (`autocorking = false`) stay fast; 1,025th falls back cleanly.
        {
            const MAX_FLIGHT: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| cfg.tcp.autocorking = false,
                false,
                7202,
            );
            let mut expected = Vec::with_capacity((MAX_FLIGHT + 1) * 12);
            let make_12 = |idx: usize| -> [u8; 12] {
                let mut m = [0u8; 12];
                m[..4].copy_from_slice(&(idx as u32).to_be_bytes());
                for (j, b) in m[4..].iter_mut().enumerate() {
                    *b = ((idx * 17 + j * 13 + 5) & 0xff) as u8;
                }
                m
            };
            let now = h.now;
            for idx in 0..MAX_FLIGHT {
                let msg = make_12(idx);
                expected.extend_from_slice(&msg);
                assert_eq!(h.server.write_turn(h.s, &msg, true, || now).unwrap().0, 12);
            }
            assert_eq!(h.server.fast_path_stats().retx_ring_live as usize, MAX_FLIGHT);
            assert!(h.server_fast_ok());

            let m1025 = make_12(MAX_FLIGHT);
            expected.extend_from_slice(&m1025);
            assert_eq!(h.server.write_turn(h.s, &m1025, true, || now).unwrap().0, 12);
            assert_eq!(h.server.fast_path_stats().retx_ring_live, 0);
            assert!(!h.server_fast_ok());
            h.pump_server_to_client(&expected, 128, 5_000);
        }
    }

    #[test]
    fn pipelined_in_flight_regraduation_and_in_place_drs_adaptive_ack() {
        // Part A: Cold->fast re-graduation while 16 clean flights remain unacked (never drained idle).
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                    cfg.tcp.connection.send_capacity = 256 * 1024;
                    cfg.tcp.connection.receive_capacity = 256 * 1024;
                },
            );
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let now = h.tick(500);
            h.server.push(h.s, now).unwrap();

            let make_64 = |tag: u8, id: u32| -> [u8; 64] {
                let mut m = [tag; 64];
                m[..4].copy_from_slice(&id.to_le_bytes());
                m
            };
            let (mut exp_cli, mut cli_rx, mut req_id) = (Vec::new(), Vec::new(), 0u32);
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let mut rx_buf = [0u8; 256];

            for _ in 0..8 {
                let (req, rep) = (make_64(b'Q', req_id), make_64(b'R', req_id));
                req_id += 1;
                h.client.try_write(h.c, &req, WriteOptions::default()).unwrap();
                let now = h.tick(100);
                h.client.push(h.c, now).unwrap();
                assert_eq!(h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap().fast_ready, 1);
                assert_eq!(h.server.try_read_fast_rx(h.s, &mut rx_buf), Some(64));
                assert_eq!(h.server.try_write_fast_path(h.s, &rep, now).unwrap().unwrap(), 64);
                h.server.finish_fast_path_rx_burst().unwrap();
                exp_cli.extend_from_slice(&rep);
            }
            assert!(h.to_client.borrow_mut().pop_front().is_some());
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            let sum = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert!(sum.slow_packets >= 1 && !h.server_fast_ok());

            let now = h.tick(500);
            h.server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            cli_rx.extend_from_slice(&h.read_client_str());
            assert_eq!(cli_rx.len(), 8 * 64);
            h.to_server.borrow_mut().clear();

            h.client.try_write(h.c, &make_64(b'Q', req_id), WriteOptions::default()).unwrap();
            let now = h.tick(200);
            h.client.push(h.c, now).unwrap();
            let _ = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert!(!h.server_fast_ok());

            let mut held = Vec::new();
            for _ in 0..16 {
                let rep = make_64(b'R', req_id);
                req_id += 1;
                let now = h.tick(100);
                assert_eq!(h.server.write_turn(h.s, &rep, true, || now).unwrap().0, 64);
                exp_cli.extend_from_slice(&rep);
                held.extend(h.to_client.borrow_mut().drain(..));
            }
            assert_eq!(h.server.transport_info(h.s).unwrap().unacked, 16);
            assert!(!h.server_fast_ok());

            // Reading `req_ack` empties cold RxQueue -> immediately re-graduates with 16 live flights!
            assert_eq!(h.read_server_str().len(), 64);
            assert!(h.server_fast_ok());
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 16);

            let snf0 = h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::SlotNotFast);
            let rep_fast = make_64(b'R', req_id);
            assert_eq!(h.server.try_write_fast_path(h.s, &rep_fast, h.now).unwrap().unwrap(), 64);
            h.server.finish_fast_path_rx_burst().unwrap();
            exp_cli.extend_from_slice(&rep_fast);
            assert_eq!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::SlotNotFast), snf0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 17);

            {
                let mut q = h.to_client.borrow_mut();
                let tail: Vec<_> = q.drain(..).collect();
                q.extend(held);
                q.extend(tail);
            }
            let now = h.tick(1_000);
            for _ in 0..4 {
                let r = h.client.drive(now, BUDGET).unwrap();
                cli_rx.extend_from_slice(&h.read_client_str());
                if !r.more_work {
                    break;
                }
            }
            assert_eq!(cli_rx, exp_cli);
            let now = h.tick(250_000);
            h.client.drive(now, BUDGET).unwrap();
            let ack = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!((ack.slow_packets, h.server.fast_path.as_ref().unwrap().retx_ring.live_count()), (0, 0));
            assert!(h.server_fast_ok());
        }

        // Part B: In-place DRS (2,048 B truesize) + adaptive ACK `gap > rto` stays fast with
        // 0 fallbacks, plus multi-RTT DRS `receive_capacity` growth (`16_384 -> > 16_384`).
        {
            let mut h = FastPathHarness::builder().server_rx_truesize(2048).build_with(
                |cfg| cfg.tcp.connection.adaptive_ack = true,
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = true;
                    cfg.tcp.connection.receive_capacity = 16_384;
                    cfg.tcp.connection.receive_capacity_max = 262_144;
                },
            );
            assert_eq!(h.server.fast_path.as_ref().unwrap().rx_frame_truesize, 2048);
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let mut buf = [0u8; 256];
            for i in 0u8..32 {
                let now = h.tick(500);
                h.client.try_write(h.c, &[0x10 + i; 64], WriteOptions::default()).unwrap();
                h.client.push(h.c, now).unwrap();
                let sum = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
                assert_eq!((sum.fast_ready, sum.slow_packets), (1, 0));
                assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(64));
                assert_eq!(h.server.try_write_fast_path(h.s, &[0x80 + i; 64], now).unwrap().unwrap(), 64);
                h.server.finish_fast_path_rx_burst().unwrap();
                let now = h.tick(200);
                h.client.drive(now, BUDGET).unwrap();
                assert_eq!(h.read_client_str().len(), 64);
            }
            let now = h.tick(250_000);
            h.client.drive(now, BUDGET).unwrap();
            let _ = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();

            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            let now = h.tick(600_000);
            h.client.try_write(h.c, b"after-idle-gap-req", WriteOptions::default()).unwrap();
            h.client.push(h.c, now).unwrap();
            let gap = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            assert_eq!((gap.fast_ready, gap.slow_packets), (1, 0));
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(18));
            h.server.finish_fast_path_rx_burst().unwrap();
            let st = h.server.fast_path_stats();
            assert_eq!(st.rx_fallback_count(FastPathRxFallbackReason::DrsGrowNeeded), 0);
            assert_eq!(st.rx_fallback_count(FastPathRxFallbackReason::AdaptiveAckImmediate), 0);
            assert!(st.fast_immediate_acks > imm0 && h.server_fast_ok());

            // Multi-RTT DRS growth on Ethernet fast-path-ON network.
            let cap0 = h.server.transport_info(h.s).unwrap().receive_capacity;
            let burst = vec![0x55u8; 16_384];
            let mut got = 0usize;
            for _ in 0..16 {
                let mut off = 0;
                while off < burst.len() {
                    let now = h.now;
                    match h.client.write_turn(h.c, &burst[off..], true, || now) {
                        Ok((w, _)) => off += w,
                        Err(Error::WouldBlock(_)) => {}
                        Err(e) => panic!("unexpected write error: {e:?}"),
                    }
                    let now = h.tick(2_000);
                    h.server.drive(now, BUDGET).unwrap();
                    got += h.read_server_str().len();
                    let now = h.tick(2_000);
                    h.client.drive(now, BUDGET).unwrap();
                }
            }
            for _ in 0..64 {
                if got == 16 * burst.len() {
                    break;
                }
                h.step(2_000);
                got += h.read_server_str().len();
            }
            assert_eq!(got, 16 * burst.len());
            assert!(h.server.transport_info(h.s).unwrap().receive_capacity > cap0);
        }
    }

    #[test]
    fn atomic_oom_handoff_retry_and_blocked_api_contracts() {
        // Part A: 1-flight OOM handoff + blocked API contracts (`audit_312`) +
        // full-ring eviction protection + exact `t_tx`-anchored TLP/RTO.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7040).build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.rto_min_us = 900_000;
                },
            );
            let pairs = h.connect_n(2, false);
            let ((c1, s1), (_c2, s2)) = (pairs[0], pairs[1]);
            h.graduate_zero_cold_tx(&pairs);
            let core1 = h.server.connections[s1.slot()].value.as_ref().unwrap().core;
            let cs1 = core1.index() as u32;
            h.server.fast_path.as_deref_mut().unwrap().min_pto_us = 20_000;
            h.server.fast_path.as_deref_mut().unwrap().pto_deferred_until = 0;

            let reply0 = make_pattern(64, 1, 0xa0);
            let t_tx = h.tick(5_000);
            let mut ready = [FastPathReadyEvent::EMPTY; 8];
            let _ = h.server.drive_fast_path(t_tx, 8, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server.try_write_fast_path(s1, &reply0, t_tx).unwrap().unwrap(), 64);
            h.server.flush_fast_path_tx().unwrap();
            h.to_client.borrow_mut().clear();
            let orig_slot = h.server.fast_path.as_ref().unwrap().conn_tx_fifo[cs1 as usize].head;

            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(base, base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();

            let pto1 = h.server.endpoint.fast_path_flight_pto_deadline(cs1).unwrap();
            h.now = pto1.max(t_tx + us_to_ticks(&h.server, 25_000));
            let sum = h.server.drive_fast_path(h.now, 8, &mut ready).unwrap();
            assert_eq!(sum.timeouts_promoted, 0);
            assert!(sum.slow_work_pending && h.server.is_fast_path_handoff_pending(cs1));
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

            // Blocked synchronous write/control/push API contracts (`#312` + P0).
            let now = h.now;
            assert!(matches!(h.server.try_write(s1, b"after", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert!(matches!(h.server.write_turn(s1, b"after", true, || now), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert!(matches!(h.server.try_write_vectored(s1, &[std::io::IoSlice::new(b"after")]), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert!(matches!(h.server.shutdown_write(s1), Err(Error::NoMemory)));
            assert!(matches!(h.server.set_nodelay(s1, true), Err(Error::NoMemory)));
            let pr = h.server.push(s1, now).unwrap();
            assert!((pr.transmitted == 0) && pr.tx_blocked && !pr.more && pr.more_work && !h.server.is_stopped());
            assert!(matches!(h.server.push(s1, now.saturating_sub(1)), Err(Error::TimeWentBackwards)));
            assert!(!h.server.is_stopped());

            // Full-ring eviction refuses overwrite of `orig_slot`.
            let mut dummy = ConnTxFifo::default();
            {
                let ring = h.server.fast_path.as_deref_mut().unwrap().retx_ring.get_or_init().unwrap();
                while ring.active_cap() < FAST_PATH_RETX_SLOTS {
                    assert!(ring.expand_active_window());
                }
                let mut k = 0usize;
                while ring.next_slot_occupied().is_none() && k < FAST_PATH_RETX_SLOTS {
                    let _ = ring.alloc_slot_for_conn(&mut dummy, 9999, now + 1, k as u32, k as u32 + 1, b"x");
                    k += 1;
                }
                assert_eq!(ring.next_slot_occupied(), Some(cs1));
            }
            assert!(h.server.try_write_fast_path(s2, b"wrap-probe", now).is_none());
            h.server.fast_path.as_deref_mut().unwrap().retx_ring.as_mut().unwrap().commit_detach_conn_fifo(&mut dummy);
            assert_eq!((h.server.fast_path_stats().tx_retx_ring_full, h.server.fast_path_stats().retx_ring_evictions), (1, 0));
            assert_eq!(
                h.server.fast_path.as_ref().unwrap().retx_ring.as_ref().unwrap().flight_slice(orig_slot).tx_instant,
                t_tx
            );

            // Slow `drive()` under pressure preserves flight & `transport_info`.
            let now = h.tick(5_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(h.server.is_fast_path_handoff_pending(cs1));
            assert_eq!(h.server.endpoint.transport_info(core1).unwrap().unacked, 0);
            assert_eq!((h.server.transport_info(s1).unwrap().unacked, h.server.transport_info(s1).unwrap().send_used), (1, 64));

            // Release memory -> atomic retry fires TLP immediately (anchored to `t_tx`) + post-TLP RTO!
            h.server.endpoint.leave_buffer_memory();
            let retry_now = h.tick(5_000);
            h.server.drive(retry_now, BUDGET).unwrap();
            assert!(!h.server.is_fast_path_handoff_pending(cs1));
            assert_eq!(h.server.fast_path_stats().pto_promotions, 1);
            assert_eq!(h.to_client.borrow().len(), 1);
            h.to_client.borrow_mut().clear();

            let rto_ticks = us_to_ticks(&h.server, h.server.transport_info(s1).unwrap().rto_us);
            let rto_at = retry_now + rto_ticks;
            assert_eq!(h.server.next_deadline(), Some(rto_at));
            h.server.drive(rto_at - 1, BUDGET).unwrap();
            assert!(h.to_client.borrow().is_empty());
            h.server.drive(rto_at, BUDGET).unwrap();
            assert_eq!(h.to_client.borrow().len(), 1);

            h.now = rto_at;
            let mut got = Vec::new();
            for _ in 0..16 {
                let t = h.tick(1_000);
                h.client.drive(t, BUDGET).unwrap();
                got.extend_from_slice(&read_all_len(&mut h.client, c1));
                let s_sum = h.server.drive_fast_path(t, 8, &mut ready).unwrap();
                h.server.finish_fast_path_rx_burst().unwrap();
                if s_sum.slow_work_pending {
                    h.server.drive(t, BUDGET).unwrap();
                }
                if got.len() == reply0.len() && h.server.transport_info(s1).unwrap().unacked == 0 {
                    break;
                }
            }
            assert_eq!(got, reply0);
            assert!(h.server.transport_info(s1).unwrap().total_retrans >= 1);
        }

        // Part B: 1,024-flight OOM handoff + exact `base_tx`-anchored RTO + full recovery & regrad.
        {
            const PIPE_DEPTH: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
            let cfg_1024 = |cfg: &mut NetworkConfig| {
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
            };
            let mut h = FastPathHarness::builder().port(7050).build_with(cfg_1024, cfg_1024);
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            h.warm_cwnd(150 * 1024, false);
            h.graduate_adaptive_ack();
            let cs = h.server_core_slot();
            let make_rep = |k: usize| -> [u8; 64] {
                let mut m = [0u8; 64];
                m[0] = b'P';
                m[1..9].copy_from_slice(&(k as u64).to_le_bytes());
                for (j, b) in m[9..].iter_mut().enumerate() {
                    *b = ((k.wrapping_mul(37).wrapping_add(j)) & 0xff) as u8;
                }
                m
            };
            let base_tx = h.tick(1_000);
            let step_10us = us_to_ticks(&h.server, 10);
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = h.server.drive_fast_path(base_tx, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            let mut expected = Vec::with_capacity(PIPE_DEPTH * 64);
            for k in 0..PIPE_DEPTH {
                let m = make_rep(k);
                expected.extend_from_slice(&m);
                assert_eq!(h.server.try_write_fast_path(h.s, &m, base_tx + (k as u64) * step_10us).unwrap().unwrap(), 64);
                h.server.flush_fast_path_tx().unwrap();
            }
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);
            let _ = h.to_client.borrow_mut().pop_front().unwrap();
            h.now = base_tx + (PIPE_DEPTH as u64) * step_10us + us_to_ticks(&h.server, 1_000);
            h.client.drive(h.now, BUDGET).unwrap();
            assert!(!h.to_server.borrow().is_empty());

            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(base, base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            let sum = h.server.drive_fast_path(h.now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert!(sum.slow_work_pending && h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);
            {
                let fp = h.server.fast_path.as_ref().unwrap();
                let ring = fp.retx_ring.as_ref().unwrap();
                let mut slots = Vec::new();
                ring.collect_conn_fifo(&fp.conn_tx_fifo[cs as usize], &mut slots);
                assert_eq!(slots.len(), PIPE_DEPTH);
                for (k, &sl) in slots.iter().enumerate() {
                    let s = ring.flight_slice(sl);
                    assert_eq!((s.payload, s.tx_instant), (make_rep(k).as_slice(), base_tx + (k as u64) * step_10us));
                }
            }
            h.server.endpoint.leave_buffer_memory();
            h.to_server.borrow_mut().clear();
            let now = h.tick(2_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            let info = h.server.transport_info(h.s).unwrap();
            assert_eq!(info.unacked, PIPE_DEPTH as u32);
            let expected_rto = base_tx + us_to_ticks(&h.server, info.rto_us);
            assert_eq!(h.server.next_deadline(), Some(expected_rto));
            h.now = expected_rto;
            let mut got = Vec::with_capacity(expected.len());
            for _ in 0..600 {
                h.server.drive(h.now, BUDGET).unwrap();
                h.client.drive(h.now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                let s_sum = h.server.drive_fast_path(h.now, RX_BURST_MAX, &mut ready).unwrap();
                h.server.finish_fast_path_rx_burst().unwrap();
                if s_sum.slow_work_pending {
                    h.server.drive(h.now, BUDGET).unwrap();
                }
                if got.len() == expected.len() && h.server.transport_info(h.s).unwrap().unacked == 0 && h.server_fast_ok() {
                    break;
                }
                h.tick(5_000);
            }
            assert_eq!(got, expected);
            assert!(h.server_fast_ok() && h.server.transport_info(h.s).unwrap().total_retrans >= 1);
        }

        // Part C: `sync_pending` drains fast-RX prefix then blocks cold `try_read_len` & `try_read_frames`.
        {
            let mut h = FastPathHarness::builder()
                .port(2118)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .build_with(
                    |cfg| cfg.tcp.max_buffer_bytes = 256 * 1024,
                    |cfg| cfg.tcp.max_buffer_bytes = 256 * 1024,
                );
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let core_c = h.client.fast_path.as_ref().unwrap().native_to_core[h.c.slot].core_slot;
            for i in 0..32u8 {
                if h.client.endpoint.fast_path_slot_hot(core_c).is_some_and(|hot| hot.fast_ok()) {
                    break;
                }
                let now = h.tick(100);
                let _ = h.client.try_write(h.c, &[b'a', i], WriteOptions::default());
                let _ = h.client.push(h.c, now);
                h.client.drive(now, BUDGET).unwrap();
                h.server.drive(now, BUDGET).unwrap();
                let _ = h.read_server_str();
                let _ = h.server.write_turn(h.s, b"ok-reply", true, || now);
                h.server.drive(now, BUDGET).unwrap();
                h.client.drive(now, BUDGET).unwrap();
                let _ = h.read_client_str();
            }
            let now = h.tick(100);
            let _ = h.client.try_write(h.c, b"in-flight-client-req", WriteOptions::default());
            let _ = h.client.push(h.c, now);
            h.client.drive(now, BUDGET).unwrap();
            h.to_server.borrow_mut().clear();

            let prefix = b"fast-rx-prefix-before-park";
            let _ = h.server.write_turn(h.s, prefix, true, || now);
            h.server.drive(now, BUDGET).unwrap();
            let now = h.tick(100);
            h.client.drive(now, BUDGET).unwrap();
            assert!(h.client.has_fast_path_rx_slot(h.c.slot));

            h.client.endpoint.set_embedding_charge(256 * 1024);
            assert!(!h.client.sync_conn_fast_state_to_cold_at(core_c, now).unwrap());
            assert!(h.client.endpoint.fast_path_slot_sync_pending(core_c));

            let mut rbuf = [0u8; 64];
            assert_eq!(h.client.try_read_len(h.c, &mut rbuf[..10]).unwrap(), 10);
            assert_eq!(&rbuf[..10], &prefix[..10]);
            let mut fbuf: [Option<RxFrame>; 4] = [None, None, None, None];
            let crate::ReadFramesOutcome::Data { frames, bytes, .. } = h.client.try_read_frames(h.c, &mut fbuf).unwrap() else {
                panic!("expected fast-RX frame");
            };
            assert_eq!((frames, bytes), (1, prefix.len() - 10));
            assert_eq!(fbuf[0].take().unwrap().as_slice(), &prefix[10..]);
            assert!(matches!(h.client.try_read_len(h.c, &mut rbuf), Err(Error::WouldBlock(BlockReason::Receive))));
            assert!(h.client.connections[h.c.slot].value.as_ref().unwrap().read_waiting);
            assert_eq!(h.client.connections[h.c.slot].value.as_ref().unwrap().pending_events & READABLE, 0);
            assert!(matches!(h.client.try_read_frames(h.c, &mut fbuf), Err(Error::WouldBlock(BlockReason::Receive))));

            h.client.endpoint.set_embedding_charge(0);
            let now = h.tick(100);
            h.client.drive(now, BUDGET).unwrap();
            assert!(!h.client.endpoint.fast_path_slot_sync_pending(core_c));
            let _ = h.server.write_turn(h.s, b"post-handoff-tail-data", true, || now);
            h.server.drive(now, BUDGET).unwrap();
            let now = h.tick(100);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"post-handoff-tail-data");
        }
    }

    #[test]
    fn bug_a_pending_tx_spill_and_refused_unsent_drain_fifo_and_gate_tg() {
        // Part A: `pending_tx_spill` unblocks on peer ACK across both slow `drive()` and `drive_fast_path()`.
        for use_fast_rx in [false, true] {
            let mut h = FastPathHarness::builder().connect(false).build_with(
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
                |cfg| {
                    cfg.tcp.connection.send_capacity = 16_384;
                    cfg.tcp.connection.send_capacity_min = 4_096;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            h.server
                .endpoint
                .enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(4_096)))
                .unwrap();
            let (c, s) = h.connect_extra();
            h.c = c;
            h.s = s;
            let core = h.server_core();
            let cs = h.server_core_slot();
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            assert_eq!(h.server.endpoint.write(core, b"p").unwrap(), 1);
            h.server.push(h.s, h.now).unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"p");
            h.step(250_000);
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = h.server.drive_fast_path(h.now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            h.to_client.borrow_mut().clear();

            const FLIGHT_BYTES: usize = 4_095;
            let mut expected = Vec::new();
            let (mut rem, mut ci) = (FLIGHT_BYTES, 0u8);
            while rem > 0 {
                let len = rem.min(256);
                let pkt = make_pattern(len, 1, usize::from(ci.wrapping_mul(13)));
                expected.extend_from_slice(&pkt);
                assert_eq!(h.server.try_write_fast_path(h.s, &pkt, h.now).unwrap().unwrap(), len);
                rem -= len;
                ci += 1;
            }
            h.server.flush_fast_path_tx().unwrap();
            for i in 0u8..5 {
                let msg = [0x90 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(h.server.try_write_fast_path(h.s, &msg, h.now).unwrap().unwrap(), 17);
            }
            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(base, base / 2, base, base);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            let now = h.tick(5_000_000);
            h.server.advance_time(now).unwrap();
            h.server.flush_fast_path_tx().unwrap();
            assert!(!h.server.fast_path_state_unsynced(cs) && h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 85);
            assert!(matches!(h.server.try_write(h.s, b"after-spill", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));

            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            let mut got = h.read_client_str();
            assert_eq!(got.len(), FLIGHT_BYTES);
            let now = h.tick(1_000);
            if use_fast_rx {
                let _ = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
                h.server.finish_fast_path_rx_burst().unwrap();
            } else {
                h.server.drive(now, BUDGET).unwrap();
            }
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            expected.extend_from_slice(b"after-spill");
            assert_eq!(h.server.try_write(h.s, b"after-spill", WriteOptions::default()).unwrap().accepted, 11);
            for _ in 0..24 {
                h.step(1_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() >= expected.len() {
                    break;
                }
            }
            assert_eq!(got, expected);
        }

        // Part B & C (Bug-A Case B & Case C + Gate T-G):
        // - `refuse_flight_sync = true`: flight inject refused (`sync_pending = true`), `tail` spills
        //   without wedging cold SendBuffer, `abort(s2)` unblocks `[flight || chunk || tail]`.
        // - `refuse_flight_sync = false`: flight inject succeeds (`active == 0, sync_pending == 0`),
        //   Step 6a refused, Gate T-G blocks cold `b"NEW"`, peer ACK unblocks `[flight || chunk || tail || NEW]`.
        for refuse_flight_sync in [true, false] {
            let chunk_sz = if refuse_flight_sync { 4_096 } else { 8_192 };
            let mut h = FastPathHarness::builder().connect(false).port(if refuse_flight_sync { 7100 } else { 7101 }).build_with(
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 2_400;
                    cfg.tcp.connection.receive_capacity_min = 2_400;
                    cfg.tcp.connection.receive_capacity_max = 2_400;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
                |cfg| {
                    cfg.tcp.connection.send_capacity = 16_384;
                    cfg.tcp.connection.send_capacity_min = 4_096;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            h.server
                .endpoint
                .enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(chunk_sz)))
                .unwrap();
            let n_conns = if refuse_flight_sync { 2 } else { 1 };
            let cids: Vec<_> = (0..n_conns).map(|_| h.client.connect(h.peer_addr).unwrap()).collect();
            let mut sids = Vec::with_capacity(n_conns);
            while sids.len() < n_conns {
                h.step(1_000);
                while let Ok(s) = h.server.accept(h.listener) {
                    sids.push(s);
                }
            }
            h.step(1_000);
            let (c1, s1) = (cids[0], sids[0]);
            h.c = c1;
            h.s = s1;
            let core1 = h.server_core();
            let cs1 = h.server_core_slot();
            if refuse_flight_sync {
                let core2 = h.server.connections[sids[1].slot()].value.as_ref().unwrap().core;
                assert_eq!(h.server.endpoint.write(core2, &[0xEEu8; 4_096]).unwrap(), 4_096);
                assert_eq!(h.server.endpoint.write(core1, b"p").unwrap(), 1);
                h.server.push(s1, h.now).unwrap();
                let now = h.tick(1_000);
                h.client.drive(now, BUDGET).unwrap();
                assert_eq!(h.read_client_str(), b"p");
                h.step(250_000);
            } else {
                for plen in [1_448usize, 1_448, 1_448, 1_448, 1_377] {
                    assert_eq!(h.server.endpoint.write(core1, &vec![0x55u8; plen]).unwrap(), plen);
                    let mut gp = 0;
                    for _ in 0..8 {
                        let now = h.tick(1_000);
                        h.server.drive(now, BUDGET).unwrap();
                        h.client.drive(now, BUDGET).unwrap();
                        gp += h.read_client_str().len();
                        if gp == plen && h.server.transport_info(s1).unwrap().unacked == 0 {
                            break;
                        }
                    }
                    assert_eq!(gp, plen);
                    h.step(10_000);
                }
            }
            h.graduate_adaptive_ack();
            h.client.set_nodelay(c1, true).unwrap();
            h.server.set_nodelay(s1, true).unwrap();
            let now = h.tick(500);
            h.server.push(s1, now).unwrap();
            h.to_client.borrow_mut().clear();

            let mss = usize::from(h.server.endpoint.fast_path_slot_hot(cs1).unwrap().mss);
            let mut expected = Vec::new();
            for seg in 0u8..32 {
                let len = if seg == 31 { 31 } else { 32 };
                let pkt = make_pattern(len, 3, usize::from(0x10u8 + seg));
                expected.extend_from_slice(&pkt);
                assert_eq!(h.server.try_write_fast_path(s1, &pkt, h.now).unwrap().unwrap(), len);
                h.server.flush_fast_path_tx().unwrap();
            }
            assert_eq!(h.server.endpoint.fast_path_slot_hot(cs1).unwrap().flight_bytes(), 1_023);
            let chunk = make_pattern(mss, 1, 0x40);
            let tail = make_pattern(200, 1, 0xA0);
            expected.extend_from_slice(&chunk);
            expected.extend_from_slice(&tail);
            assert_eq!(h.server.try_write(s1, &chunk, WriteOptions::default()).unwrap().accepted, chunk.len());
            assert_eq!(h.server.try_write(s1, &tail, WriteOptions::default()).unwrap().accepted, tail.len());

            let base = h.server.endpoint.buffer_bytes();
            let room = if refuse_flight_sync { 0 } else { 8_192 };
            let shared = tight_buffer_memory(base, base / 2, base + room, base + room);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            h.server_stats.fast_path_tx_reject_remaining.set(1);
            let pr = h.server.push(s1, h.now).unwrap();
            assert!(pr.tx_blocked && pr.more_work);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_unsent_tx_len(cs1), chunk.len());
            assert!(h.server.fast_path.as_ref().unwrap().has_pending_tx_spill(cs1));
            assert!(h.server.is_fast_path_handoff_pending(cs1));

            let mut got = Vec::new();
            if refuse_flight_sync {
                assert!(h.server.endpoint.fast_path_conn_state(core1).unwrap().sync_pending);
                let prog = h.server.endpoint.send_progress(core1).unwrap();
                assert_eq!(prog.queued_end - prog.acknowledged, 1_023);
                h.server.abort(sids[1]).unwrap();
                let now = h.tick(1_000);
                h.server.drive(now, BUDGET).unwrap();
                assert!(!h.server.endpoint.fast_path_conn_state(core1).unwrap().sync_pending);
            } else {
                assert_eq!((h.server.endpoint.fast_path_active_count(), h.server.endpoint.fast_path_sync_pending_count()), (0, 0));
                assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
                assert!(matches!(h.server.try_write(s1, b"NEW", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
                for _ in 0..8 {
                    let now = h.tick(1_000);
                    h.client.drive(now, BUDGET).unwrap();
                    got.extend_from_slice(&h.read_client_str());
                    if got.len() == 1_023 {
                        break;
                    }
                }
                assert_eq!(got.len(), 1_023);
                for _ in 0..4 {
                    let now = h.tick(1_000);
                    h.server.drive(now, BUDGET).unwrap();
                    if !h.server.is_fast_path_handoff_pending(cs1) {
                        break;
                    }
                }
                assert!(!h.server.is_fast_path_handoff_pending(cs1));
                expected.extend_from_slice(b"NEW");
                assert_eq!(h.server.try_write(s1, b"NEW", WriteOptions::default()).unwrap().accepted, 3);
            }
            for _ in 0..80 {
                h.step(2_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() >= expected.len() {
                    break;
                }
            }
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn bug_c_quiesce_autonomous_rearm_and_residual_guards() {
        // Part A: SACK demote -> quiesce -> cumulative ACK autonomously re-arms -> autocorked write_turn flushes.
        {
            let cfg_c = |cfg: &mut NetworkConfig| {
                cfg.tcp.autocorking = true;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 0;
            };
            let mut h = FastPathHarness::builder()
                .port(7102)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .build_with(cfg_c, cfg_c);
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let now = h.tick(500);
            h.server.push(h.s, now).unwrap();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            h.to_client.borrow_mut().clear();

            let (seg1, seg2) = (vec![0x31u8; 400], vec![0x32u8; 400]);
            let mut expected = [seg1.as_slice(), seg2.as_slice()].concat();
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &seg1, true, || now).unwrap().0, 400);
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.write_turn(h.s, &seg2, true, || now).unwrap().0, 400);
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.to_client.borrow().len(), 2);

            let _ = h.to_client.borrow_mut().pop_front().unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.endpoint.fast_path_active_count(), 0);
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_QUIESCED);

            let mut got = Vec::new();
            for _ in 0..40 {
                let now = h.tick(20_000);
                h.server.drive(now, BUDGET).unwrap();
                h.client.drive(now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                if got.len() == 800 && !h.to_server.borrow().is_empty() {
                    break;
                }
            }
            assert_eq!(got, expected);
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_QUIESCED);

            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(h.server_fast_ok() && h.server.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE);

            let (w1, w2) = (b"post-rearm-msg-one-payload-bytes", b"post-rearm-msg-two-autocorked-bytes");
            expected.extend_from_slice(w1);
            expected.extend_from_slice(w2);
            assert_eq!(h.server.write_turn(h.s, w1, true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
            let rep2 = h.server.write_turn(h.s, w2, true, || now).unwrap().1.unwrap().1.unwrap();
            assert!(rep2.transmitted == 0 && rep2.more_work);
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 1);

            let now = h.tick(1_000);
            let drep = h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            assert!(drep.transmitted >= 1);
            if !drep.more_work {
                assert!(!h.server.work_pending() && h.server.next_deadline() == h.server.timer_deadline());
            }
            for _ in 0..20 {
                h.step(1_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() >= expected.len() {
                    break;
                }
            }
            assert_eq!(got, expected);
        }

        // Part B: Cold-read re-arm, buffered `try_write` re-arm, Gap 4 `conn_unsent_tx` drain,
        // and Gap 2 `maybe_quiesce_fast_path_drive()` residual guards.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let core = h.server_core();
            let cs = h.server_core_slot();
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            h.client.try_write(h.c, b"q", WriteOptions::default()).unwrap();
            h.client.push(h.c, h.now).unwrap();
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_QUIESCED);
            assert_eq!(h.read_server_str(), b"q");
            assert!(h.server_fast_ok() && h.server.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE);

            h.server.fast_path.as_deref_mut().unwrap().egress_valid = false;
            h.server.fast_path_drive_mode = crate::FAST_PATH_DRIVE_QUIESCED;
            let msg_a = b"buffered-try-write-after-autonomous-rearm";
            assert_eq!(h.server.try_write(h.s, msg_a, WriteOptions::default()).unwrap().accepted, msg_a.len());
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            h.pump_server_to_client(msg_a, 20, 1_000);

            // Gap 4: `conn_unsent_tx` non-empty with `!has_flight()` + `fast_path_invalidate_all()`.
            let msg_b = make_pattern(3_000, 7, 1);
            assert_eq!(h.server.try_write(h.s, &msg_b, WriteOptions::default()).unwrap().accepted, msg_b.len());
            assert!(h.server.fast_path.as_ref().unwrap().conn_has_unsent_tx(cs));
            h.server.endpoint.fast_path_invalidate_all();
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            assert!(!h.server.fast_path.as_ref().unwrap().conn_has_unsent_tx(cs));
            h.pump_server_to_client(&msg_b, 40, 1_000);

            // Gap 2: `maybe_quiesce_fast_path_drive()` residual guards & `egress_valid = false`.
            h.server.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                fp.egress_valid = true;
                fp.active_fast_rx_count = 1;
            }
            h.server.maybe_quiesce_fast_path_drive();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                fp.active_fast_rx_count = 0;
                fp.burst_immediate_ack_mask = 1;
                fp.burst_replied_mask = 0;
            }
            h.server.maybe_quiesce_fast_path_drive();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                fp.burst_immediate_ack_mask = 0;
                fp.pending_tx_spill.push((h.s, cs, Box::from(&b"x"[..])));
            }
            h.server.maybe_quiesce_fast_path_drive();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            h.server.fast_path.as_deref_mut().unwrap().pending_tx_spill.clear();
            h.server.maybe_quiesce_fast_path_drive();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_QUIESCED);
            assert!(!h.server.fast_path.as_ref().unwrap().egress_valid);
        }
    }

    #[test]
    fn rxlife_drive_modes_and_forced_inactive_parked_slot_byte_exact() {
        #[derive(Clone, Copy)]
        struct RxTcp {
            t: usize,
            doff: usize,
            payload: usize,
            len: usize,
            seq: u32,
            ack: u32,
            dst_port: u16,
            flags: u8,
        }
        fn parse(f: &[u8]) -> Option<RxTcp> {
            if f.len() < 54 || f[12..14] != [0x08, 0x00] || f[14] != 0x45 || f[23] != 6 {
                return None;
            }
            let end = 14 + usize::from(u16::from_be_bytes([f[16], f[17]]));
            let doff = usize::from(f[46] >> 4) * 4;
            let payload = 34 + doff;
            (end <= f.len() && payload <= end).then(|| RxTcp {
                t: 34,
                doff,
                payload,
                len: end - payload,
                seq: u32::from_be_bytes(f[38..42].try_into().unwrap()),
                ack: u32::from_be_bytes(f[42..46].try_into().unwrap()),
                dst_port: u16::from_be_bytes([f[36], f[37]]),
                flags: f[47],
            })
        }
        fn build(tpl: &[u8], seq: u32, payload: &[u8], extra: &[u8]) -> Vec<u8> {
            let v = parse(tpl).unwrap();
            let mut f = tpl[..v.payload].to_vec();
            f.extend_from_slice(extra);
            f[v.t + 12] = (((v.doff + extra.len()) / 4) as u8) << 4 | (f[v.t + 12] & 0x0f);
            f[v.t + 4..v.t + 8].copy_from_slice(&seq.to_be_bytes());
            f[v.t + 13] &= !0x07;
            f.extend_from_slice(payload);
            let ip_len = (f.len() - 14) as u16;
            f[16..18].copy_from_slice(&ip_len.to_be_bytes());
            f[24..26].fill(0);
            let ip_csum = ipv4_header_checksum_20b(f[14..34].try_into().unwrap());
            f[24..26].copy_from_slice(&ip_csum.to_be_bytes());
            let addrs = ntcp::IpMetadata {
                source: IpAddr::from(<[u8; 4]>::try_from(&f[26..30]).unwrap()),
                destination: IpAddr::from(<[u8; 4]>::try_from(&f[30..34]).unwrap()),
            };
            f[v.t + 16..v.t + 18].fill(0);
            let csum = ntcp::wire::checksum(addrs, &f[v.t..]).unwrap();
            f[v.t + 16..v.t + 18].copy_from_slice(&csum.to_be_bytes());
            if f.len() < 60 {
                f.resize(60, 0);
            }
            f
        }
        fn dsack(ack: u32) -> Vec<u8> {
            let mut o = vec![1, 1, 5, 10];
            o.extend_from_slice(&ack.wrapping_sub(16).to_be_bytes());
            o.extend_from_slice(&ack.to_be_bytes());
            o
        }
        fn client_hot(h: &FastPathHarness) -> Option<ntcp::HotFastPathConn> {
            let cs = h.client.fast_path.as_ref()?.native_to_core[h.c.slot].core_slot;
            h.client.endpoint.fast_path_slot_hot(cs).copied().filter(|hot| hot.fast_ok())
        }
        struct Fx {
            h: FastPathHarness,
            core: u32,
            base: u32,
            g_off: usize,
            hot0: ntcp::HotFastPathConn,
            tpl: Vec<u8>,
            s_sent: Vec<u8>,
            c_recv: Vec<u8>,
            run_frames: usize,
        }
        fn setup(extra: u32) -> Fx {
            let mut h = FastPathHarness::builder()
                .port(2117)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .client_rx_truesize(2048)
                .server_rx_truesize(2048)
                .build();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let port = h.client.connection_info(h.c).unwrap().local.port();
            let core = h.client.fast_path.as_ref().unwrap().native_to_core[h.c.slot].core_slot;
            let (mut s_sent, mut c_recv, mut base, mut tpl) = (Vec::new(), Vec::new(), None, None);
            let write_srv = |h: &mut FastPathHarness, s_sent: &mut Vec<u8>, data: &[u8]| {
                let mut off = 0;
                while off < data.len() {
                    let now = h.now;
                    let n = h.server.write_turn(h.s, &data[off..], true, || now).unwrap().0;
                    s_sent.extend_from_slice(&data[off..off + n]);
                    off += n;
                }
            };
            let scan = |q: &Queue, base: &mut Option<u32>, tpl: &mut Option<Vec<u8>>, s_sent: &[u8]| {
                for f in q.borrow().iter() {
                    let Some(v) = parse(f) else { continue };
                    if v.dst_port != port || v.flags & 0x02 != 0 {
                        continue;
                    }
                    *tpl = Some(f.clone());
                    if v.len != 0 {
                        let b = *base.get_or_insert(v.seq);
                        let off = v.seq.wrapping_sub(b) as usize;
                        assert_eq!(&f[v.payload..v.payload + v.len], &s_sent[off..off + v.len]);
                    }
                }
            };
            for i in 0..200u32 {
                if client_hot(&h).is_some() && i > 2 {
                    break;
                }
                let now = h.tick(50);
                let _ = h.client.try_write(h.c, &[b'R', i as u8], WriteOptions::default());
                let _ = h.client.push(h.c, now);
                h.client.drive(now, BUDGET).unwrap();
                h.server.drive(now, BUDGET).unwrap();
                let _ = h.read_server_str();
                write_srv(&mut h, &mut s_sent, &make_pattern(1448, 7, (i * 131) as usize));
                h.server.drive(now, BUDGET).unwrap();
                scan(&h.to_client, &mut base, &mut tpl, &s_sent);
                h.client.drive(now, BUDGET).unwrap();
                c_recv.extend_from_slice(&h.read_client_str());
                h.server.drive(now, BUDGET).unwrap();
            }
            let base = base.unwrap();
            // Force DSACK cold-sync then re-graduate so cold RCV.NXT == base + g_off.
            write_srv(&mut h, &mut s_sent, &make_pattern(1400, 3, 1));
            h.server.drive(h.now, BUDGET).unwrap();
            for f in h.to_client.borrow_mut().iter_mut() {
                if let Some(v) = parse(f)
                    && v.dst_port == port
                    && v.len != 0
                    && v.doff == 32
                {
                    let p = f[v.payload..v.payload + v.len].to_vec();
                    *f = build(f, v.seq, &p, &dsack(v.ack));
                }
            }
            scan(&h.to_client, &mut Some(base), &mut tpl, &s_sent);
            let now = h.tick(50);
            h.client.drive(now, BUDGET).unwrap();
            c_recv.extend_from_slice(&h.read_client_str());
            h.server.drive(now, BUDGET).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            assert!(client_hot(&h).is_some());
            let g_off = c_recv.len();

            for i in 0..extra {
                let now = h.tick(50);
                let _ = h.client.try_write(h.c, &[b'S', i as u8], WriteOptions::default());
                let _ = h.client.push(h.c, now);
                h.client.drive(now, BUDGET).unwrap();
                h.to_server.borrow_mut().clear();
                write_srv(&mut h, &mut s_sent, &make_pattern(1448, 5, (i * 77 + 9) as usize));
                h.server.drive(now, BUDGET).unwrap();
                scan(&h.to_client, &mut Some(base), &mut tpl, &s_sent);
                h.client.drive(now, BUDGET).unwrap();
                c_recv.extend_from_slice(&h.read_client_str());
                h.to_server.borrow_mut().clear();
            }
            let hot0 = client_hot(&h).unwrap();
            assert_eq!(hot0.rcv_nxt, base.wrapping_add(c_recv.len() as u32));

            let now = h.tick(50);
            let _ = h.client.try_write(h.c, b"Q-lost-request!!", WriteOptions::default());
            let _ = h.client.push(h.c, now);
            h.client.drive(now, BUDGET).unwrap();
            h.to_server.borrow_mut().clear();
            assert!(h.client.endpoint.fast_path_slot_hot(core).is_some_and(|hot| hot.fast_ok() && hot.has_flight()));

            write_srv(&mut h, &mut s_sent, &make_pattern(3 * 1448, 13, 5));
            h.server.drive(now, BUDGET).unwrap();
            scan(&h.to_client, &mut Some(base), &mut tpl, &s_sent);
            let run_frames = h.to_client.borrow().len();
            assert!(run_frames >= 3);
            Fx { h, core, base, g_off, hot0, tpl: tpl.unwrap(), s_sent, c_recv, run_frames }
        }
        fn verify_retx(fx: &mut Fx) {
            let h0_off = fx.hot0.rcv_nxt.wrapping_sub(fx.base) as usize;
            let mut retx = vec![(fx.g_off, 1448), (fx.g_off + 1448, 1448)];
            for back in [2usize, 1] {
                if h0_off >= back * 1448 {
                    retx.push((h0_off - back * 1448, 1448));
                }
            }
            retx.push((h0_off.saturating_sub(700), 1448));
            for k in 0..3 {
                retx.push((h0_off + k * 1448, 1448));
            }
            for (o, l) in retx {
                if o >= fx.s_sent.len() {
                    continue;
                }
                let l = l.min(fx.s_sent.len() - o);
                let f = build(&fx.tpl, fx.base.wrapping_add(o as u32), &fx.s_sent[o..o + l], &[]);
                fx.h.to_client.borrow_mut().push_back(f);
                let now = fx.h.tick(50);
                fx.h.client.drive(now, BUDGET).unwrap();
                fx.c_recv.extend_from_slice(&fx.h.read_client_str());
                assert_eq!(fx.c_recv.as_slice(), &fx.s_sent[..fx.c_recv.len()]);
            }
            assert_eq!(fx.c_recv, fx.s_sent);
            assert_eq!(fx.h.client.endpoint.drop_counts()[ntcp::DropReason::FastPathRxRewind], 0);
        }

        for extra in [0u32, 1, 2, 3, 5] {
            // 1. ACTIVE & QUIESCED control modes.
            for mode in [crate::FAST_PATH_DRIVE_ACTIVE, crate::FAST_PATH_DRIVE_QUIESCED] {
                let mut fx = setup(extra);
                let now = fx.h.tick(50);
                fx.h.client.fast_path_drive_mode = mode;
                fx.h.client.drive(now, BUDGET).unwrap();
                assert_eq!(fx.h.client.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
                fx.c_recv.extend_from_slice(&fx.h.read_client_str());
                verify_retx(&mut fx);
            }
            // 2. QUIESCED via ordinary `drive_rx_burst`.
            {
                let mut fx = setup(extra);
                let now = fx.h.tick(50);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_QUIESCED;
                let (mut rw, mut rep) = (0, crate::DriveReport::default());
                fx.h.client.drive_rx_burst(now, 64, &mut rw, &mut rep).unwrap();
                assert!(!fx.h.client.endpoint.fast_path_slot_sync_pending(fx.core));
                assert_eq!(fx.h.client.endpoint.drop_counts()[ntcp::DropReason::FastPathSyncPending], 0);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
                fx.c_recv.extend_from_slice(&fx.h.read_client_str());
                verify_retx(&mut fx);
            }
            // 3. Forced INACTIVE parks slot in `sync_pending`, drops all run frames, blocks reads, recovers exact.
            {
                let mut fx = setup(extra);
                let pre = fx.c_recv.len();
                let now = fx.h.tick(50);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_INACTIVE;
                let (mut rw, mut rep) = (0, crate::DriveReport::default());
                fx.h.client.drive_rx_burst(now, 64, &mut rw, &mut rep).unwrap();
                assert!(fx.h.client.endpoint.fast_path_slot_sync_pending(fx.core));
                assert_eq!(
                    fx.h.client.endpoint.drop_counts()[ntcp::DropReason::FastPathSyncPending],
                    fx.run_frames as u64
                );
                let mut tmp = [0u8; 64];
                assert!(matches!(fx.h.client.try_read_len(fx.h.c, &mut tmp), Err(Error::WouldBlock(BlockReason::Receive))));
                assert_eq!(fx.c_recv.len(), pre);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
                verify_retx(&mut fx);
            }
        }
    }

    // =========================================================================
    // 4. TX Coalescing, Autocorking, Flush Batching, Audit #270, Copybreak #341
    // =========================================================================

    #[test]
    fn fast_tx_coalescing_packing_overflow_multi_conn_fallback_and_pool_saturation() {
        // Part A: Packing (idle-direct + 21x68B) & MSS overflow + exact-MSS auto-emit.
        {
            let mut h = FastPathHarness::new();
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let cs = h.server_core_slot();
            let mss = usize::from(h.server.endpoint.fast_path_slot_hot(cs).unwrap().mss)
                .min(FAST_PATH_RETX_SLOT_BYTES);
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = h.server.drive_fast_path(h.now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            h.to_client.borrow_mut().clear();

            let s0 = h.server_stats.tx_staged_calls.get();
            let mut exp = Vec::new();
            let first = [0xAAu8; 68];
            exp.extend_from_slice(&first);
            assert_eq!(h.server.try_write_fast_path(h.s, &first, h.now).unwrap().unwrap(), 68);
            assert_eq!((h.server.fast_path.as_ref().unwrap().pending_tx_live, h.server_stats.tx_staged_calls.get()), (0, s0 + 1));

            for i in 0u8..21 {
                let msg = make_pattern(68, 1, usize::from(i.wrapping_mul(19)));
                exp.extend_from_slice(&msg);
                assert_eq!(h.server.try_write_fast_path(h.s, &msg, h.now).unwrap().unwrap(), 68);
            }
            assert_eq!((h.server.fast_path.as_ref().unwrap().pending_tx_live, h.server.fast_path_pending_tx_bytes(h.s, cs)), (1, 21 * 68));
            let info = h.server.transport_info(h.s).unwrap();
            assert_eq!((info.notsent_bytes, info.send_used, info.unacked), (21 * 68, 22 * 68, 1));
            // Write #22 overflows `mss` -> flushes pkt 2 & buffers 68 B; `mss - 68` auto-emits pkt 3!
            let w22 = [0x44u8; 68];
            exp.extend_from_slice(&w22);
            assert_eq!(h.server.try_write_fast_path(h.s, &w22, h.now).unwrap().unwrap(), 68);
            assert_eq!((h.server_stats.tx_staged_calls.get(), h.server.fast_path_pending_tx_bytes(h.s, cs)), (s0 + 2, 68));
            let rem = make_pattern(mss - 68, 1, 0xA0);
            exp.extend_from_slice(&rem);
            assert_eq!(h.server.try_write_fast_path(h.s, &rem, h.now).unwrap().unwrap(), rem.len());
            assert_eq!((h.server.fast_path.as_ref().unwrap().pending_tx_live, h.server_stats.tx_staged_calls.get()), (0, s0 + 3));
            h.server.flush_fast_path_tx().unwrap();
            assert_eq!(h.to_client.borrow().len(), 3);
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), exp);
        }

        // Part B: 2-conn switch preserves slots + `close()` flushes buffered `pending_tx` before FIN.
        {
            let mut h = FastPathHarness::builder().connect(false).build_with(
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            let pairs = h.connect_n(2, true);
            let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
            let s1_cs = h.server.connections[s1.slot()].value.as_ref().unwrap().core.index() as u32;
            let s2_cs = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = h.server.drive_fast_path(h.now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            h.to_client.borrow_mut().clear();

            let s0 = h.server_stats.tx_staged_calls.get();
            let (mut exp1, mut exp2) = (Vec::new(), Vec::new());
            for i in 0u8..4 {
                let m = [0x10 + i; 17];
                exp1.extend_from_slice(&m);
                assert_eq!(h.server.try_write_fast_path(s1, &m, h.now).unwrap().unwrap(), 17);
            }
            for i in 0u8..3 {
                let now = h.tick(5);
                let m = [0x50 + i; 20];
                exp2.extend_from_slice(&m);
                assert_eq!(h.server.try_write_fast_path(s2, &m, now).unwrap().unwrap(), 20);
            }
            for i in 4u8..6 {
                let now = h.tick(5);
                let m = [0x10 + i; 17];
                exp1.extend_from_slice(&m);
                assert_eq!(h.server.try_write_fast_path(s1, &m, now).unwrap().unwrap(), 17);
            }
            assert_eq!(h.server_stats.tx_staged_calls.get(), s0 + 2);
            assert_eq!((h.server.fast_path_pending_tx_bytes(s1, s1_cs), h.server.fast_path_pending_tx_bytes(s2, s2_cs)), (85, 40));
            h.server.flush_fast_path_tx().unwrap();
            assert_eq!((h.server_stats.tx_staged_calls.get(), h.to_client.borrow().len()), (s0 + 4, 4));

            let bye = b"goodbye-s2-buffered";
            exp2.extend_from_slice(bye);
            assert_eq!(h.server.try_write_fast_path(s2, bye, h.now).unwrap().unwrap(), bye.len());
            h.server.close(s2).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            let (mut g1, mut g2, mut eof2, mut buf) = (Vec::new(), Vec::new(), false, [0u8; 512]);
            for _ in 0..16 {
                h.step(500);
                g1.extend_from_slice(&read_all_len(&mut h.client, c1));
                if !eof2 {
                    loop {
                        match h.client.try_read_len(c2, &mut buf) {
                            Ok(0) => {
                                eof2 = true;
                                break;
                            }
                            Ok(n) => g2.extend_from_slice(&buf[..n]),
                            Err(Error::WouldBlock(_)) => break,
                            Err(e) => panic!("c2 err: {e:?}"),
                        }
                    }
                }
                if g1 == exp1 && g2 == exp2 && eof2 {
                    break;
                }
            }
            assert!(g1 == exp1 && g2 == exp2 && eof2);
        }

        // Part C: `WouldBlock` & `IdleRestart` cold fallbacks at flush time lose zero bytes.
        for idle_fallback in [false, true] {
            let mut h = FastPathHarness::new();
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = h.server.drive_fast_path(h.now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            let mut exp = Vec::new();
            for i in 0u8..8 {
                let m = [0x30 + i; 17];
                exp.extend_from_slice(&m);
                assert_eq!(h.server.try_write_fast_path(h.s, &m, h.now).unwrap().unwrap(), 17);
            }
            if idle_fallback {
                let now = h.tick(5_000_000);
                h.server.advance_time(now).unwrap();
                h.server.flush_fast_path_tx().unwrap();
                assert!(h.server.has_pending_fast_path_slow_work() && h.server.work_pending());
                assert_eq!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::IdleRestart), 1);
            } else {
                h.server_stats.fast_path_tx_block_remaining.set(1);
                h.server.flush_fast_path_tx().unwrap();
                assert_eq!(h.server.fast_path_stats().tx_ring_would_block, 1);
            }
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            h.pump_server_to_client(&exp, 80, 10_000);
        }

        // Part D: Cold RX readable (2,501 B) with unsynced fast-TX & `pending_tx` (both read APIs).
        for use_frames in [false, true] {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let core = h.server_core();
            let cs = h.server_core_slot();
            let req = make_pattern(2_501, 31, 7);
            assert_eq!(h.client.try_write(h.c, &req, WriteOptions::default()).unwrap().accepted, req.len());
            let now = h.tick(500);
            h.client.push(h.c, now).unwrap();
            h.client.drive(now, BUDGET).unwrap();
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 2_501);

            h.server.set_fast_path_active(true);
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                let hot_nxt = h.server.endpoint.fast_path_slot_hot(cs).unwrap().snd_nxt;
                let _ = fp.retx_ring.get_or_init().unwrap().alloc_slot_for_conn(
                    &mut fp.conn_tx_fifo[cs as usize], cs, now, hot_nxt, hot_nxt.wrapping_add(4), b"flgt",
                );
                let br = b"buffered-reply-before-cold-read";
                copy_small_slice(&mut fp.pending_tx_bufs[0], br);
                fp.pending_tx_meta[0] = PendingTxMeta {
                    generation: h.s.generation(),
                    last_now: now,
                    conn_slot: h.s.slot() as u32,
                    core_slot: cs,
                    len: br.len() as u16,
                    max_len: FAST_PATH_RETX_SLOT_BYTES as u16,
                };
                fp.pending_tx_mask[0] |= 1;
                fp.pending_tx_live = 1;
                fp.native_to_core[h.s.slot()].pending_tx_idx = 0;
            }
            assert!(h.server.fast_path_state_unsynced(cs));
            let got = if use_frames {
                read_all_frames(&mut h.server, h.s)
            } else {
                h.read_server_str()
            };
            assert_eq!(got, req);
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 1);
            h.server.flush_fast_path_tx().unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        }

        // Part E: Pin-and-bypass pool saturation across `FAST_PATH_PENDING_TX_SLOTS + 4` conns.
        {
            const N: usize = FAST_PATH_PENDING_TX_SLOTS + 4;
            const ROUNDS: usize = 10;
            let cfg_n = |cfg: &mut NetworkConfig| {
                cfg.tcp.max_connections = 256;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 0;
            };
            let mut h = FastPathHarness::builder().connect(false).port(7001).build_with(cfg_n, cfg_n);
            let pairs = h.connect_n(N, true);
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = h.server.drive_fast_path(h.now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            h.to_client.borrow_mut().clear();

            let s0 = h.server_stats.tx_staged_calls.get();
            let mut expected: Vec<Vec<u8>> = (0..N).map(|_| Vec::with_capacity(ROUNDS * 68)).collect();
            for round in 0..ROUNDS {
                for (idx, &(_, s)) in pairs.iter().enumerate() {
                    let now = h.tick(1);
                    let mut msg = make_pattern(68, 1, idx * 17 + round * 31);
                    msg[0] = idx as u8;
                    msg[1] = round as u8;
                    expected[idx].extend_from_slice(&msg);
                    assert_eq!(h.server.try_write_fast_path(s, &msg, now).unwrap().unwrap(), 68);
                }
                if round == 0 {
                    assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
                    assert_eq!(h.server_stats.tx_staged_calls.get(), s0 + N);
                }
            }
            assert_eq!(usize::from(h.server.fast_path.as_ref().unwrap().pending_tx_live), FAST_PATH_PENDING_TX_SLOTS);
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(
                h.server_stats.tx_staged_calls.get() - s0,
                N + FAST_PATH_PENDING_TX_SLOTS + (N - FAST_PATH_PENDING_TX_SLOTS) * (ROUNDS - 1)
            );
            let mut got: Vec<Vec<u8>> = (0..N).map(|_| Vec::new()).collect();
            for _ in 0..32 {
                h.step(200);
                for (idx, &(c, _)) in pairs.iter().enumerate() {
                    got[idx].extend_from_slice(&read_all_len(&mut h.client, c));
                }
                if got == expected {
                    break;
                }
            }
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn transparent_mux_xylem_nagle_sw_csum_and_nextpoll_autocorking() {
        // Part A: Unmodified mux pattern (`drive` + `drain_record_events` + `readiness` + `write_turn`).
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 40_000;
                },
            );
            let key = RecordKey { index: 7, generation: 3 };
            h.server.bind_record(h.s, key).unwrap();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let mut exp_rx = h.server.counters().received;
            let mut exp_tx = h.server.counters().transmitted;

            // Warmup round 0.
            h.client.try_write(h.c, b"GET warmup", WriteOptions::default()).unwrap();
            let now = h.tick(1_000);
            h.client.push(h.c, now).unwrap();
            let r0 = h.server.drive(now, BUDGET).unwrap();
            exp_rx += r0.received as u64;
            exp_tx += r0.transmitted as u64;
            assert_eq!(h.read_server_str(), b"GET warmup");
            exp_tx += h.server.write_turn(h.s, b"VAL warmup", true, || now).unwrap().1.unwrap().1.unwrap().transmitted as u64;
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"VAL warmup");
            assert!(h.server.fast_path_active() && h.server_fast_ok());

            let (prom0, stg0) = (h.server_stats.rx_promote_calls.get(), h.server_stats.tx_staged_calls.get());
            let mut ev = [Event::<crate::RecordTarget>::NetworkStopped; 8];
            for round in 0u8..10 {
                let (req, rep) = (format!("GET key-{round:02}"), format!("VAL val-{round:02}"));
                let now = h.now;
                assert_eq!(h.client.write_turn(h.c, req.as_bytes(), true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
                let now = h.tick(1_000);
                let rel0 = h.server_stats.rx_release_calls.get();
                let drep = h.server.drive(now, BUDGET).unwrap();
                exp_rx += drep.received as u64;
                exp_tx += drep.transmitted as u64;
                let drained = h.server.drain_record_events(&mut ev);
                assert!(ev[..drained.written].iter().any(|e| matches!(e, Event::Readable(crate::RecordTarget::Bound(k)) if *k == key)));
                let w0 = h.to_client.borrow().len();
                assert_eq!(
                    h.server.readiness(h.s).unwrap(),
                    Readiness { readable: true, writable: true, read_closed: false, closed: false }
                );
                assert_eq!(h.to_client.borrow().len(), w0);
                assert_eq!(h.read_server_str(), req.as_bytes());
                assert_eq!(h.server_stats.rx_release_calls.get(), rel0 + 1);
                assert_eq!(h.server.fast_path.as_ref().unwrap().active_rx_burst_len, 0);
                let pr = h.server.write_turn(h.s, rep.as_bytes(), true, || now).unwrap().1.unwrap().1.unwrap();
                assert_eq!((pr.transmitted, pr.tx_blocked, pr.more, pr.more_work), (1, false, false, false));
                exp_tx += pr.transmitted as u64;
                let now = h.tick(1_000);
                h.client.drive(now, BUDGET).unwrap();
                assert_eq!(h.read_client_str(), rep.as_bytes());
            }
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom0);
            assert_eq!(h.server_stats.tx_staged_calls.get(), stg0 + 10);
            assert_eq!((h.server.counters().received, h.server.counters().transmitted), (exp_rx, exp_tx));
        }

        // Part B: Unmodified xylem pattern on `NextPoll` (autocorking + zero TX on try_write/readiness/close).
        {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| cfg.tcp.connection.delayed_ack_us = 40_000,
                true,
                8080,
            );
            let base = h.server.send_progress(h.s).unwrap().queued_end;
            let w1 = h.server.try_write(h.s, &[0x11u8; 32], WriteOptions::default()).unwrap();
            assert_eq!(w1.range, TxStreamRange { start: base, end: base + 32 });
            assert!(h.to_client.borrow().is_empty());
            let _ = h.server.readiness(h.s).unwrap();
            let mut tmp = [0u8; 16];
            assert!(matches!(h.server.try_read(h.s, &mut tmp), Err(Error::WouldBlock(BlockReason::Receive))));
            assert!(h.to_client.borrow().is_empty());

            let p1 = h.server.push(h.s, h.now).unwrap();
            assert_eq!((p1.transmitted, p1.more_work, h.to_client.borrow().len()), (1, false, 1));
            for b in [0x22u8, 0x33] {
                h.server.try_write(h.s, &[b; 32], WriteOptions::default()).unwrap();
                let p = h.server.push(h.s, h.now).unwrap();
                assert_eq!((p.transmitted, p.more_work, h.server.counters().autocorked), (0, true, 1));
                assert_eq!(h.server.next_deadline(), Some(h.now));
            }
            let now = h.tick(100);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 1);
            assert_eq!(h.to_client.borrow().len(), 2);
            let now = h.tick(100);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), [&[0x11u8; 32][..], &[0x22; 32], &[0x33; 32]].concat());

            h.server.try_write(h.s, b"goodbye-fast", WriteOptions::default()).unwrap();
            let w0 = h.to_client.borrow().len();
            h.server.close(h.s).unwrap();
            assert_eq!(h.to_client.borrow().len(), w0);
            h.step(500);
            h.step(500);
            let mut tail = Vec::new();
            let mut buf = [0u8; 64];
            loop {
                match h.client.try_read(h.c, &mut buf).unwrap() {
                    ReadOutcome::Data { len, .. } => tail.extend_from_slice(&buf[..len]),
                    ReadOutcome::Eof => break,
                    ReadOutcome::EmptyBuffer => unreachable!(),
                }
            }
            assert_eq!(tail, b"goodbye-fast");
        }

        // Part C: RFC 896 Nagle guard holds sub-MSS writes while in flight.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.nagle = true;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 40_000;
                },
            );
            h.exchange_transparent_rpc(b"req0", b"rep0");
            h.server.set_nodelay(h.s, false).unwrap();
            h.step(45_000);
            assert!(h.server_fast_ok());
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_fast_path_flags[h.server_core_slot() as usize] & FAST_PATH_CONN_NODELAY, 0);
            h.to_client.borrow_mut().clear();

            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &[0xA1u8; 32], true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
            h.server.try_write(h.s, &[0xB2u8; 32], WriteOptions::default()).unwrap();
            let now = h.tick(200);
            assert_eq!(h.server.push(h.s, now).unwrap().transmitted, 0);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 0);
            let now = h.tick(200);
            assert_eq!(h.server.write_turn(h.s, &[0xC3u8; 32], true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 0);
            assert_eq!(h.to_client.borrow().len(), 1);

            let now = h.tick(45_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), [0xA1u8; 32]);
            let now = h.tick(45_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 1);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), [&[0xB2u8; 32][..], &[0xC3; 32]].concat());
        }

        // Part D: AF_PACKET SW checksums + 60 B padded pure ACK + bad checksum drop.
        {
            let sw_cfg = |cfg: &mut NetworkConfig| {
                cfg.tcp.connection.tcp_checksum_offload = false;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 40_000;
            };
            let mut h = FastPathHarness::builder()
                .client_af_packet_sw()
                .server_af_packet_sw()
                .warmup_rpc(true)
                .assert_graduated(true)
                .build_with(sw_cfg, sw_cfg);
            let prom0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"sw-fast-req", true, || now).unwrap();
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom0);
            assert_eq!(h.read_server_str(), b"sw-fast-req");
            h.server.write_turn(h.s, b"sw-fast-rep", true, || now).unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"sw-fast-rep");
            let now = h.tick(45_000);
            h.client.drive(now, BUDGET).unwrap();
            {
                let mut q = h.to_server.borrow_mut();
                assert_eq!(q.len(), 1);
                let ack = q.front_mut().unwrap();
                if ack.len() < 60 {
                    ack.resize(60, 0);
                }
            }
            h.server.drive(now, BUDGET).unwrap();
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);

            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"corrupt-me!", true, || now).unwrap();
            {
                let mut q = h.to_server.borrow_mut();
                let pkt = q.back_mut().unwrap();
                let last = pkt.len() - 1;
                pkt[last] ^= 0xff;
            }
            assert!(h.server.drive(now, BUDGET).unwrap().discarded >= 1);
            assert!(h.read_server_str().is_empty());
        }
    }

    #[test]
    fn perf_batching_single_rx_burst_next_poll_flush_xylem_order_and_mss_wrap() {
        // Part A (`perf_275_1`): `drive(128)` breaks after 1 `RX_BURST_MAX` burst with `more_work`.
        {
            const CONNS: usize = RX_BURST_MAX + 4;
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(7061)
                .server_completion(TxCompletion::NextPoll)
                .build_with(
                    |cfg| cfg.tcp.max_connections = 128,
                    |cfg| {
                        cfg.tcp.max_connections = 128;
                        cfg.tcp.connection.adaptive_ack = false;
                    },
                );
            let pairs = h.connect_n(CONNS, true);
            for (i, &(cid, _)) in pairs.iter().enumerate() {
                let now = h.now;
                h.client.write_turn(cid, format!("r{i:03}").as_bytes(), true, || now).unwrap();
            }
            let b0 = h.server_stats.rx_burst_calls.get();
            let rep = h.server.drive(h.now, WorkBudget::new(128, 128, 128, 128)).unwrap();
            assert_eq!(h.server_stats.rx_burst_calls.get(), b0 + 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().active_fast_rx_live, RX_BURST_MAX);
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_fast_rx_count, 0);
            assert!(rep.more_work && h.to_server.borrow().len() == CONNS - RX_BURST_MAX);
            let mut read_cnt = 0;
            let mut buf = [0u8; 16];
            for &(_, sid) in &pairs {
                if h.server.try_read_len(sid, &mut buf).is_ok_and(|n| n == 4) {
                    read_cnt += 1;
                }
            }
            assert_eq!(read_cnt, RX_BURST_MAX);
            let rep2 = h.server.drive(h.now, WorkBudget::new(128, 128, 128, 128)).unwrap();
            assert!(!rep2.more_work);
            for &(_, sid) in &pairs {
                if h.server.try_read_len(sid, &mut buf).is_ok_and(|n| n == 4) {
                    read_cnt += 1;
                }
            }
            assert_eq!(read_cnt, CONNS);
        }

        // Part B (`perf_275_2` + `perf_xylem_order`): NextPoll `B=1`/`B=4`/early-stop flush batching
        // on server (`write_turn`/`push`) AND client xylem order (read all then K pushes).
        {
            const CONNS: usize = 4;
            let cfg4 = |cfg: &mut NetworkConfig| {
                cfg.tcp.max_connections = 16;
                cfg.tcp.connection.delayed_ack_us = 10_000;
                cfg.tcp.connection.adaptive_ack = false;
            };
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(7062)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .build_with(cfg4, cfg4);
            let pairs = h.connect_n(CONNS, true);
            let mut buf = [0u8; 64];

            // Server `B = 1` flushes immediately.
            let now = h.tick(500);
            h.client.write_turn(pairs[0].0, b"b1rq", true, || now).unwrap();
            h.server.drive(now, BUDGET).unwrap();
            h.to_client.borrow_mut().clear();
            let f0 = h.server_stats.tx_flush_calls.get();
            assert_eq!(h.server.try_read_len(pairs[0].1, &mut buf).unwrap(), 4);
            let rep_b1 = h.server.write_turn(pairs[0].1, b"b1rp", true, || now).unwrap().1.unwrap().1.unwrap();
            assert!(!rep_b1.more_work && h.server_stats.tx_flush_calls.get() == f0 + 1 && h.to_client.borrow().len() == 1);
            h.step(500);
            assert_eq!(read_all_len(&mut h.client, pairs[0].0), b"b1rp");
            h.step(15_000);
            h.to_client.borrow_mut().clear();

            // Server `B = 4` stages 3 (2 `write_turn`, 1 `try_write+push`) and flushes all 4 on last.
            for &(cid, _) in &pairs {
                let now = h.now;
                h.client.write_turn(cid, b"b4rq", true, || now).unwrap();
            }
            h.server.drive(h.now, BUDGET).unwrap();
            h.to_client.borrow_mut().clear();
            let f4 = h.server_stats.tx_flush_calls.get();
            for idx in 0..2 {
                assert_eq!(h.server.try_read_len(pairs[idx].1, &mut buf).unwrap(), 4);
                let r = h.server.write_turn(pairs[idx].1, b"b4rp", true, || h.now).unwrap().1.unwrap().1.unwrap();
                assert!(r.more_work && h.server_stats.tx_flush_calls.get() == f4 && h.to_client.borrow().is_empty());
            }
            assert_eq!(h.server.try_read_len(pairs[2].1, &mut buf).unwrap(), 4);
            h.server.try_write(pairs[2].1, b"b4rp", WriteOptions::default()).unwrap();
            let r2 = h.server.push(pairs[2].1, h.now).unwrap();
            assert!(r2.more_work && h.server_stats.tx_flush_calls.get() == f4);
            assert_eq!(h.server.try_read_len(pairs[3].1, &mut buf).unwrap(), 4);
            let r3 = h.server.write_turn(pairs[3].1, b"b4rp", true, || h.now).unwrap().1.unwrap().1.unwrap();
            assert!(!r3.more_work && h.server_stats.tx_flush_calls.get() == f4 + 1 && h.to_client.borrow().len() == 4);

            // Client xylem order: read all 4 first, then 4 `try_write+push` share 1 flush!
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            h.to_server.borrow_mut().clear();
            assert_eq!(h.client.fast_path.as_ref().unwrap().active_fast_rx_live, CONNS);
            for &(cid, _) in &pairs {
                assert_eq!(read_all_len(&mut h.client, cid), b"b4rp");
            }
            let cf0 = h.client_stats.tx_flush_calls.get();
            for &(cid, _) in &pairs[..CONNS - 1] {
                h.client.try_write(cid, b"rq04", WriteOptions::default()).unwrap();
                let r = h.client.push(cid, now).unwrap();
                assert!(r.more_work && h.client_stats.tx_flush_calls.get() == cf0 && h.to_server.borrow().is_empty());
            }
            h.client.try_write(pairs[CONNS - 1].0, b"rq04", WriteOptions::default()).unwrap();
            let clast = h.client.push(pairs[CONNS - 1].0, now).unwrap();
            assert!(!clast.more_work && h.client_stats.tx_flush_calls.get() == cf0 + 1 && h.to_server.borrow().len() == CONNS);

            // Early-stop mid-burst: server replies all 4, client reads all 4 then pushes only 2 ->
            // `next_deadline() == Some(now)` -> next `drive()` flushes both!
            let now = h.tick(200);
            h.server.drive(now, BUDGET).unwrap();
            for &(_, sid) in &pairs {
                assert_eq!(read_all_len(&mut h.server, sid), b"rq04");
                h.server.write_turn(sid, b"es04", true, || now).unwrap();
            }
            let now = h.tick(200);
            h.client.drive(now, BUDGET).unwrap();
            h.to_server.borrow_mut().clear();
            for &(cid, _) in &pairs {
                assert_eq!(read_all_len(&mut h.client, cid), b"es04");
            }
            let fes = h.client_stats.tx_flush_calls.get();
            for &(cid, _) in &pairs[..2] {
                h.client.try_write(cid, b"er02", WriteOptions::default()).unwrap();
                let r = h.client.push(cid, now).unwrap();
                assert!(r.more_work && h.client_stats.tx_flush_calls.get() == fes);
            }
            assert!(h.to_server.borrow().is_empty() && h.client.next_deadline() == Some(h.client.now()));
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!((h.to_server.borrow().len(), h.client_stats.tx_flush_calls.get()), (2, fes + 1));
        }

        // Part C (`perf_286` + `audit_297_1`): 60x68B autocork MSS wrap (`write_turn` + `try_write/push`),
        // stats coalescing ratio & ring peak, and cold FIFO fallback on reject.
        for use_try_write_push in [false, true] {
            let mut h = FastPathHarness::graduated(
                |cfg| cfg.tcp.autocorking = true,
                |cfg| cfg.tcp.autocorking = true,
                true,
                if use_try_write_push { 7072 } else { 7071 },
            );
            h.server.set_send_buffer(h.s, 131_072).unwrap();
            let cs = h.server_core_slot();
            let exp_space = h.server.endpoint.fast_path_send_space(h.server_core()).unwrap();
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_send_cap[cs as usize], exp_space);

            let st0 = h.server.fast_path_stats();
            let mut expected = Vec::with_capacity(66 * 68);
            let mut wire_emits = 0usize;
            for i in 0u8..60 {
                let mut msg = make_pattern(68, 1, usize::from(i.wrapping_mul(13)));
                msg[0] = i;
                expected.extend_from_slice(&msg);
                if use_try_write_push {
                    let f0 = h.to_client.borrow().len();
                    assert_eq!(h.server.try_write(h.s, &msg, WriteOptions::default()).unwrap().accepted, 68);
                    assert_eq!(h.to_client.borrow().len(), f0);
                    wire_emits += h.server.push(h.s, h.now).unwrap().transmitted;
                } else {
                    let now = h.now;
                    wire_emits += h.server.write_turn(h.s, &msg, true, || now).unwrap().1.unwrap().1.unwrap().transmitted;
                }
                assert!(h.server_fast_ok());
            }
            assert_eq!(h.server.fast_path_stats().tx_fallbacks, st0.tx_fallbacks);
            assert_eq!((wire_emits, h.to_client.borrow().len()), (3, 3));

            if use_try_write_push {
                assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 1_116);
                for i in 60u8..66 {
                    let msg = make_pattern(68, 1, usize::from(i.wrapping_mul(17)));
                    expected.extend_from_slice(&msg);
                    h.server.try_write(h.s, &msg, WriteOptions::default()).unwrap();
                }
                assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 1_524);
                h.server_stats.fast_path_tx_reject_remaining.set(1);
                h.server.push(h.s, h.now).unwrap();
                h.pump_server_to_client(&expected, 16, 500);
            } else {
                assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 17 * 68);
                let now = h.tick(200);
                h.server.drive(now, BUDGET).unwrap();
                let mid = h.server.fast_path_stats();
                assert_eq!(mid.tx_fast_writes - st0.tx_fast_writes, 60);
                assert_eq!(mid.tx_fast_wire_packets - st0.tx_fast_wire_packets, 4);
                assert_eq!(mid.retx_ring_live, 4);
                let peak = mid.retx_ring_peak_slots;
                h.pump_server_to_client(&expected, 16, 2_000);
                let after = h.server.fast_path_stats();
                assert_eq!((after.retx_ring_live, after.retx_ring_peak_slots), (0, peak));
            }
        }

        // Part D (`audit_328`): Async (`NextPoll`) deferred immediate ACK piggybacks on reply
        // and emits standalone pure ACK on next `drive()` if unreplied.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, true, 7228);
            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            let now = h.now;
            h.client.write_turn(h.c, b"pipe-1", true, || now).unwrap();
            h.client.write_turn(h.c, b"pipe-2", true, || now).unwrap();
            let now = h.tick(500);
            let rep = h.server.drive(now, BUDGET).unwrap();
            assert_eq!((rep.received, rep.transmitted, rep.more_work), (2, 0, true));
            assert!(h.to_client.borrow().is_empty() && h.server.next_deadline() == Some(h.server.now()));
            assert_eq!(h.read_server_str(), b"pipe-1pipe-2");
            assert_eq!(h.server.write_turn(h.s, b"piggy-ok", true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 0);
            assert_eq!(h.server.fast_path_stats().fast_immediate_acks, imm0);
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"piggy-ok");
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
            h.step(20_000);
            h.to_client.borrow_mut().clear();

            let now = h.now;
            h.client.write_turn(h.c, b"uni-01", true, || now).unwrap();
            h.client.write_turn(h.c, b"uni-02", true, || now).unwrap();
            let now = h.tick(500);
            let r1 = h.server.drive(now, BUDGET).unwrap();
            assert_eq!((r1.received, r1.transmitted, r1.more_work), (2, 0, true));
            assert_eq!(h.read_server_str(), b"uni-01uni-02");
            assert_eq!(h.server.next_deadline(), Some(h.server.now()));
            let r2 = h.server.drive(now, BUDGET).unwrap();
            assert_eq!((r2.transmitted, h.server.fast_path_stats().fast_immediate_acks), (1, imm0 + 1));
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }
    }

    #[test]
    fn audit_270_tx_prepare_commit_isolation_progress_write_waiting_and_budgets() {
        // Part A (`1a` + `1b`): Prepare/commit `Rejected` & `WouldBlock` leave 0 phantom flights,
        // and immediate pure ACK survives both `WouldBlock` and `Rejected`.
        {
            let mut h = FastPathHarness::new();
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let cs = h.server_core_slot();
            h.to_client.borrow_mut().clear();

            let snd0 = h.server.endpoint.fast_path_slot_hot(cs).unwrap().snd_nxt;
            let tx0 = h.server.counters.transmitted;
            h.server_stats.fast_path_tx_reject_remaining.set(1);
            assert!(h.server.try_write_fast_path(h.s, b"reject-fast", h.now).is_none());
            let hot = h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            assert!(hot.snd_nxt == snd0 && !hot.has_flight() && h.server.counters.transmitted == tx0);

            let wb0 = h.server.fast_path_stats().tx_ring_would_block;
            h.server_stats.fast_path_tx_reject_remaining.set(1);
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, b"reject-turn", true, || now).unwrap().0, 11);
            assert_eq!(h.server.fast_path_stats().tx_ring_would_block, wb0 + 1);
            let now = h.tick(500);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"reject-turn");
            h.step(250_000);
            h.regraduate_rpc(1);
            assert!(h.server_fast_ok());
            h.to_client.borrow_mut().clear();

            h.server_stats.fast_path_tx_block_remaining.set(1);
            h.server_stats.tx_block_remaining.set(1);
            let now = h.now;
            let t2 = h.server.write_turn(h.s, b"block-turn", true, || now).unwrap();
            assert!(t2.1.unwrap().1.unwrap().tx_blocked && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 0);
            let now = h.tick(100);
            h.server.drive(now, BUDGET).unwrap();
            let now = h.tick(100);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(h.read_client_str(), b"block-turn");

            for use_reject in [false, true] {
                let mut h2 = FastPathHarness::new();
                h2.graduate_adaptive_ack();
                h2.client.set_nodelay(h2.c, true).unwrap();
                h2.server.set_nodelay(h2.s, true).unwrap();
                h2.to_client.borrow_mut().clear();
                let now = h2.now;
                h2.client.write_turn(h2.c, b"seg-one", true, || now).unwrap();
                h2.client.write_turn(h2.c, b"seg-two", true, || now).unwrap();
                if use_reject {
                    h2.server_stats.fast_path_tx_reject_remaining.set(1);
                } else {
                    h2.server_stats.fast_path_tx_block_remaining.set(1);
                }
                let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
                assert!(h2.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap().fast_ready >= 1);
                h2.server.finish_fast_path_rx_burst().unwrap();
                assert!(h2.to_client.borrow().is_empty() && h2.server.endpoint.has_pending_output());
                let now = h2.tick(100);
                h2.server.drive(now, BUDGET).unwrap();
                let now = h2.tick(100);
                h2.client.drive(now, BUDGET).unwrap();
                assert_eq!(h2.client.transport_info(h2.c).unwrap().unacked, 0);
            }
        }

        // Part B (`3` + `4` + `6` + `7` + `tx_budget_exhaustion`): `flush_transmit` isolation,
        // `send_progress`/`transport_info`, `WorkBudget.transmit == 0` without cold exit, pool-full Nagle.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7051).build_with(
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
            );
            let pairs = h.connect_n(2, true);
            let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

            // `send_progress` + `transport_info` include fast flight + `pending_tx`; `push(s1)` isolates `s2`.
            let p0 = h.server.send_progress(s2).unwrap();
            let now = h.now;
            h.server.write_turn(s2, &[0x11u8; 68], true, || now).unwrap();
            let p1 = h.server.send_progress(s2).unwrap();
            assert_eq!((p1.queued_end, p1.next_write_sequence), (p0.queued_end + 68, p0.next_write_sequence.wrapping_add(68)));
            h.server.try_write(s2, b"hold-s2", WriteOptions::default()).unwrap();
            let i2 = h.server.transport_info(s2).unwrap();
            let p2 = h.server.send_progress(s2).unwrap();
            assert_eq!((i2.notsent_bytes, i2.send_used, i2.unacked), (7, 75, 1));
            assert_eq!(p2.queued_end, p1.queued_end + 7);

            h.server.try_write(s1, &[0x77u8; 3_000], WriteOptions::default()).unwrap();
            h.server.push(s1, now).unwrap();
            assert_eq!(h.server.fast_path_pending_tx_bytes(s2, cs2), 7);
            // `WorkBudget.transmit == 0` must not flush `s2`'s `pending_tx`.
            let rep0 = h.server.drive(now, WorkBudget::new(16, 0, 16, 16)).unwrap();
            assert!(rep0.transmitted == 0 && rep0.more_work && h.server.fast_path_pending_tx_bytes(s2, cs2) == 7);
            assert_eq!(h.server.drive(now, WorkBudget::new(16, 16, 16, 16)).unwrap().transmitted, 1);
            assert_eq!(h.server.fast_path_pending_tx_bytes(s2, cs2), 0);
            let now = h.tick(200);
            h.client.drive(now, BUDGET).unwrap();
            assert_eq!(read_all_len(&mut h.client, c1).len(), 3_000);
            assert_eq!(read_all_len(&mut h.client, c2).len(), 75);
            h.step(200);
            h.to_client.borrow_mut().clear();

            // `WorkBudget.transmit == 0` defers immediate burst ACKs without cold exit!
            let exits0 = h.server.fast_path_stats().total_exits();
            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            let now = h.now;
            h.client.write_turn(c2, b"req-a", true, || now).unwrap();
            h.client.write_turn(c2, b"req-b", true, || now).unwrap();
            let r_imm0 = h.server.drive(now, WorkBudget::new(16, 0, 16, 16)).unwrap();
            assert!(r_imm0.transmitted == 0 && r_imm0.more_work && h.to_client.borrow().is_empty());
            assert_eq!(h.server.fast_path_stats().total_exits(), exits0);
            let r_imm1 = h.server.drive(now, WorkBudget::new(16, 16, 16, 16)).unwrap();
            assert!(r_imm1.transmitted == 1 && h.server.fast_path_stats().fast_immediate_acks > imm0);
            assert_eq!(h.server.fast_path_stats().total_exits(), exits0);
            assert_eq!(read_all_len(&mut h.server, s2), b"req-areq-b");

            // Pool-full Nagle blocks sub-MSS `try_write_fast_path`.
            h.server.set_nodelay(s2, false).unwrap();
            let mut ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = h.server.drive_fast_path(now, RX_BURST_MAX, &mut ready).unwrap();
            h.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(h.server.try_write_fast_path(s2, b"first", now).unwrap().unwrap(), 5);
            let prev = h.server.fast_path.as_ref().unwrap().pending_tx_live;
            h.server.fast_path.as_deref_mut().unwrap().pending_tx_live = FAST_PATH_PENDING_TX_SLOTS as u8;
            assert!(h.server.try_write_fast_path(s2, b"nagle-sub-mss", now).is_none());
            h.server.fast_path.as_deref_mut().unwrap().pending_tx_live = prev;
            h.server.flush_fast_path_tx().unwrap();
        }

        // Part C (`5`): `write_waiting` blocks graduation until drained and `Event::Writable` fires.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.send_capacity = 4_096;
                    cfg.tcp.connection.send_capacity_min = 4_096;
                    cfg.tcp.connection.send_capacity_max = 4_096;
                },
            );
            let core = h.server_core();
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            let mut total = 0usize;
            for _ in 0..32 {
                match h.server.endpoint.write(core, &[0x44u8; 1_024]) {
                    Ok(n) => total += n,
                    Err(ntcp::EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                        h.server.connections[h.s.slot()].value.as_mut().unwrap().write_waiting =
                            Some(crate::TxTimestampRequest::default());
                        break;
                    }
                    Err(e) => panic!("write err: {e:?}"),
                }
            }
            h.server.push(h.s, h.now).unwrap();
            h.server.maybe_graduate_fast_path(core);
            assert!(!h.server_fast_ok());
            let (mut got, mut saw_w) = (0usize, false);
            for _ in 0..40 {
                h.step(5_000);
                got += h.read_client_str().len();
                if drain_all_events(&mut h.server)
                    .iter()
                    .any(|e| matches!(e, Event::Writable(id) if *id == h.s))
                {
                    saw_w = true;
                }
                if got == total && saw_w {
                    break;
                }
            }
            assert!(got == total && saw_w);
            assert!(h.server.connections[h.s.slot()].value.as_ref().unwrap().write_waiting.is_none());
        }
    }

    #[test]
    fn small_rx_copybreak_zero_promote_coalesce_spillover_oom_and_large_zero_copy() {
        // Part A: 128-conn back-to-back `drive(64)` copybreaks all <=256B into `SmallRxPool`
        // with ZERO `promote_rx_slot` calls and bulk releases every mbuf.
        {
            const CONNS: usize = 2 * RX_BURST_MAX;
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(7241)
                .server_completion(TxCompletion::NextPoll)
                .server_rx_truesize(2048)
                .build_with(
                    |cfg| cfg.tcp.max_connections = 256,
                    |cfg| {
                        cfg.tcp.max_connections = 256;
                        cfg.tcp.connection.adaptive_ack = false;
                    },
                );
            let pairs = h.connect_n(CONNS, true);
            let mut expected = Vec::with_capacity(CONNS);
            for (i, &(cid, _)) in pairs.iter().enumerate() {
                let mut msg = make_pattern(64, 1, i);
                msg[0] = (i & 0xff) as u8;
                msg[1] = ((i >> 8) & 0xff) as u8;
                let now = h.now;
                h.client.write_turn(cid, &msg, true, || now).unwrap();
                expected.push(msg);
            }
            let (p0, rel0) = (h.server_stats.rx_promote_calls.get(), h.server_stats.rx_released_slots.get());
            let r1 = h.server.drive(h.now, WorkBudget::new(RX_BURST_MAX, 64, 64, 64)).unwrap();
            assert!(r1.received == RX_BURST_MAX && r1.more_work);
            let r2 = h.server.drive(h.now, WorkBudget::new(RX_BURST_MAX, 64, 64, 64)).unwrap();
            assert!(r2.received == RX_BURST_MAX && r2.more_work);
            {
                let fp = h.server.fast_path.as_ref().unwrap();
                assert_eq!((fp.active_fast_rx_live, fp.pending_fast_rx_count), (RX_BURST_MAX, RX_BURST_MAX));
                assert_eq!(fp.small_rx_pool.free_count(), SMALL_RX_SLOTS - RX_BURST_MAX);
                assert!(pairs.iter().all(|&(_, sid)| fp.pending_fast_rx[sid.slot()].is_empty()));
            }
            assert_eq!(h.server_stats.rx_promote_calls.get(), p0);
            assert_eq!(h.server_stats.rx_released_slots.get() - rel0, RX_BURST_MAX);
            for (i, &(_, sid)) in pairs.iter().enumerate() {
                assert_eq!(read_all_len(&mut h.server, sid), expected[i]);
            }
            assert_eq!(h.server_stats.rx_promote_calls.get(), p0);
            assert_eq!(h.server_stats.rx_released_slots.get() - rel0, CONNS);
            assert_eq!(h.server.fast_path.as_ref().unwrap().small_rx_pool.free_count(), SMALL_RX_SLOTS);
        }

        // Part B: Coalesce (2x100B) + spillover (3rd 100B) + active (4th 100B), partial reads,
        // `try_read_frames` FIFO, OOM handoff retry, and `> 256B` staying zero-copy `promote_rx_slot`.
        {
            let mut h = FastPathHarness::builder().server_rx_truesize(2048).build();
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let cs = h.server_core_slot();

            let segs = [[0x11u8; 100], [0x22; 100], [0x33; 100], [0x44; 100]];
            let mut exp_a = Vec::new();
            for s in &segs {
                exp_a.extend_from_slice(s);
                let now = h.now;
                h.client.write_turn(h.c, s, true, || now).unwrap();
            }
            let p0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            {
                let fp = h.server.fast_path.as_ref().unwrap();
                assert_eq!((fp.small_rx[h.s.slot()].len(), fp.small_rx[h.s.slot()].segs), (200, 2));
                assert_eq!(fp.pending_fast_rx[h.s.slot()].bytes, 100);
                assert_eq!(fp.active_fast_rx_live, 1);
            }
            assert_eq!(h.server_stats.rx_promote_calls.get() - p0, 1);
            let mut got_a = Vec::new();
            for sz in [50usize, 170, 110, 70] {
                let mut tmp = vec![0u8; sz];
                assert_eq!(h.server.try_read_len(h.s, &mut tmp).unwrap(), sz);
                got_a.extend_from_slice(&tmp);
            }
            assert_eq!(got_a, exp_a);
            assert_eq!(h.server.fast_path.as_ref().unwrap().small_rx_pool.free_count(), SMALL_RX_SLOTS);
            h.server.write_turn(h.s, b"ok", true, || h.now).unwrap();
            h.step(500);
            assert_eq!(h.read_client_str(), b"ok");
            h.step(20_000);

            // `try_read_frames` strict FIFO across `small_rx` -> `pending_fast_rx` -> `fast_rx_slots`.
            let f_segs: [&[u8]; 4] = [&[0xA1u8; 80], &[0xB2; 80], &[0xC3; 120], &[0xD4; 120]];
            let mut exp_b = Vec::new();
            for s in f_segs {
                exp_b.extend_from_slice(s);
                let now = h.now;
                h.client.write_turn(h.c, s, true, || now).unwrap();
            }
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            let mut frames: [Option<RxFrame>; 4] = [None, None, None, None];
            let crate::ReadFramesOutcome::Data { frames: cnt, bytes, .. } =
                h.server.try_read_frames(h.s, &mut frames).unwrap()
            else {
                panic!("expected Data");
            };
            assert_eq!((cnt, bytes), (3, 400));
            let got_b: Vec<u8> = frames[..cnt].iter().flatten().flat_map(|f| f.as_slice().iter().copied()).collect();
            assert_eq!(got_b, exp_b);
            h.server.write_turn(h.s, b"ok", true, || h.now).unwrap();
            h.step(500);
            assert_eq!(h.read_client_str(), b"ok");
            h.step(20_000);

            // `> 256 B` (300 B) promoted via `drive(receive=0)` uses zero-copy `promote_rx_slot`.
            let large = make_pattern(300, 7, 3);
            let now = h.now;
            h.client.write_turn(h.c, &large, true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            let pl0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(500);
            h.server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
            assert_eq!(h.server_stats.rx_promote_calls.get(), pl0 + 1);
            assert!(!h.server.fast_path.as_ref().unwrap().small_rx[h.s.slot()].is_active());
            assert_eq!(h.read_server_str(), large);
            h.server.write_turn(h.s, b"ok", true, || h.now).unwrap();
            h.step(500);
            assert_eq!(h.read_client_str(), b"ok");
            h.step(20_000);

            // OOM-blocked handoff flattens `small_rx` + `pending_fast_rx` + `fast_rx_slots` cleanly.
            let h_segs: [&[u8]; 4] = [&[0x51u8; 64], &[0x52; 64], &[0x53; 200], &[0x54; 50]];
            let mut exp_c = Vec::new();
            for s in h_segs {
                exp_c.extend_from_slice(s);
                let now = h.now;
                h.client.write_turn(h.c, s, true, || now).unwrap();
            }
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            for _ in 0..5 {
                assert_eq!(h.server.try_write_fast_path(h.s, &[0x99u8; 1_000], now).unwrap().unwrap(), 1_000);
            }
            h.server.flush_fast_path_tx().unwrap();
            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(base, base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            assert!(!h.server.sync_conn_fast_state_to_cold(cs).unwrap());
            assert!(h.server.is_fast_path_handoff_pending(cs));
            assert!(!h.server.fast_path.as_ref().unwrap().small_rx[h.s.slot()].is_active());
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_fast_rx[h.s.slot()].bytes, 378);
            let mut h70 = [0u8; 70];
            assert_eq!(h.server.try_read_len(h.s, &mut h70).unwrap(), 70);
            assert_eq!(&h70, &exp_c[..70]);
            h.server.endpoint.leave_buffer_memory();
            let now = h.tick(500);
            h.server.drive(now, BUDGET).unwrap();
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.read_server_str(), exp_c[70..]);
        }
    }

    // =========================================================================
    // 5. Bulk / TSO / GSO / Stage 2 Zero-Copy Chunks
    // =========================================================================

    #[test]
    fn bulk_tso_gso_coexistence_allow_psh_pacing_minshall_and_cwnd_tight() {
        // Part A: `allow_psh = {true, false}` 64 KiB bulk TSO (0 fallbacks, 0 oscillation)
        // + bulk RX 8 KiB + explicit `try_write_fast_path` 6 KiB TSO + `try_read_frames` fresh GSO.
        for allow_psh in [true, false] {
            let mut h = FastPathHarness::bulk(
                |_| {},
                |_| {},
                Some(default_bulk_tso_caps(allow_psh)),
                if allow_psh { 7401 } else { 7402 },
            );
            let payload = make_pattern(65_536, 37, 13);
            h.drive_bulk_transfer(&payload, 1_000);
            assert!(h.server_fast_ok() && h.server_stats.flow_mark_installs.get() == 1);
            let st = h.server.fast_path_stats();
            assert!(st.tx_fast_writes > 0 && st.tx_fast_wire_packets >= 40);
            assert_eq!((st.total_tx_core_fallbacks(), st.total_rx_core_fallbacks()), (0, 0));
            assert!(h.server.counters().segmented >= 1 && h.server_stats.tso_segments.get() >= 30);

            if allow_psh {
                // Explicit `try_write_fast_path` 6 KiB multi-segment stays fast with TSO.
                let big = make_pattern(6_144, 31, 7);
                assert_eq!(h.server.try_write_fast_path(h.s, &big, h.now).unwrap().unwrap(), big.len());
                h.pump_server_to_client(&big, 40, 5_000);
                assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), 0);
                // Bulk RX 8 KiB via `drive_fast_path` never thrashes graduation.
                let bulk_in = make_pattern(8_192, 1, 0);
                let (mut sent, mut got) = (0usize, Vec::new());
                let mut ready = [FastPathReadyEvent::EMPTY; 16];
                for _ in 0..40 {
                    if sent < bulk_in.len() {
                        if let Ok(w) = h.client.try_write(h.c, &bulk_in[sent..], WriteOptions::default()) {
                            sent += w.accepted;
                        }
                        let _ = h.client.push(h.c, h.now);
                    }
                    h.client.drive(h.now, BUDGET).unwrap();
                    let _ = h.server.drive_fast_path(h.now, 16, &mut ready).unwrap();
                    got.extend_from_slice(&h.read_server_str());
                    h.server.finish_fast_path_rx_burst().unwrap();
                    h.server.drive(h.now, WorkBudget::new(0, 64, 64, 64)).unwrap();
                    got.extend_from_slice(&h.read_server_str());
                    if got.len() == bulk_in.len() {
                        break;
                    }
                    h.tick(5_000);
                }
                assert_eq!(got, bulk_in);
                assert_eq!(h.server_stats.flow_mark_installs.get(), 1);
                assert!(h.server_fast_ok());
            }
        }

        // Part B: Concurrent Bulk TSO (24 KiB + `try_read_frames`) + small RPC (4 rounds) on one Network.
        {
            let mut h = FastPathHarness::bulk(|_| {}, |_| {}, Some(dpdk_tso_caps()), 7403);
            let (c_bulk, s_bulk) = (h.c, h.s);
            let (c_rpc, s_rpc) = h.connect_extra();
            let bulk_blob = make_pattern(24_576, 17, 3);
            let tso0 = h.server_stats.tso_calls.get();
            let (mut sent, mut got_bulk, mut rpc_done) = (0, Vec::new(), 0usize);
            for step in 0..50usize {
                if sent < bulk_blob.len() {
                    if let Ok(w) = h.server.try_write(s_bulk, &bulk_blob[sent..], WriteOptions::default()) {
                        sent += w.accepted;
                    }
                    let _ = h.server.push(s_bulk, h.now);
                }
                if rpc_done < 4 && step % 2 == 0 {
                    let now = h.now;
                    h.client.write_turn(c_rpc, format!("rpc-mix-{rpc_done}").as_bytes(), true, || now).unwrap();
                }
                let now = h.tick(1_000);
                h.server.drive(now, BUDGET).unwrap();
                let req = read_all_len(&mut h.server, s_rpc);
                if !req.is_empty() {
                    assert_eq!(req, format!("rpc-mix-{rpc_done}").as_bytes());
                    h.server.write_turn(s_rpc, format!("rep-mix-{rpc_done}").as_bytes(), true, || now).unwrap();
                }
                let now = h.tick(1_000);
                h.client.drive(now, BUDGET).unwrap();
                got_bulk.extend_from_slice(&read_all_frames(&mut h.client, c_bulk));
                let rep = read_all_len(&mut h.client, c_rpc);
                if !rep.is_empty() {
                    assert_eq!(rep, format!("rep-mix-{rpc_done}").as_bytes());
                    rpc_done += 1;
                }
                if sent == bulk_blob.len() && got_bulk.len() == bulk_blob.len() && rpc_done == 4 {
                    break;
                }
            }
            assert_eq!((got_bulk, rpc_done), (bulk_blob, 4));
            assert!(h.server_stats.tso_calls.get() > tso0 && h.server_fast_ok());
            let rpc_cs = h.server.connections[s_rpc.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(h.server.endpoint.fast_path_slot_hot(rpc_cs).is_some_and(|hot| hot.fast_ok()));
        }

        // Part C: RFC 9937 pacing (10 MB/s) & Minshall Nagle parity on `FAST_PATH_OK`.
        {
            let mut h = FastPathHarness::bulk(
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
            let payload = make_pattern(32_768, 13, 7);
            let start = h.now;
            let mut saw_dl = false;
            assert_eq!(h.server.try_write(h.s, &payload, WriteOptions::default()).unwrap().accepted, payload.len());
            let mut got = Vec::new();
            for _ in 0..200 {
                let _ = h.server.push(h.s, h.now);
                h.server.drive(h.now, BUDGET).unwrap();
                if let Some(dl) = h.server.next_deadline()
                    && dl > h.now
                    && dl <= h.now + us_to_ticks(&h.server, 5_000)
                {
                    saw_dl = true;
                }
                h.client.drive(h.now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                if got.len() == payload.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
                h.tick(200);
            }
            let elapsed_us = (h.now - start) / us_to_ticks(&h.server, 1).max(1);
            assert!(got == payload && saw_dl && elapsed_us >= 2_500 && h.server_fast_ok());
            assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), 0);
        }
        {
            let mut h = FastPathHarness::bulk(|_| {}, |_| {}, None, 7408);
            h.server.set_nodelay(h.s, false).unwrap();
            let (m1, m2) = ([0x11u8; 100], [0x22u8; 100]);
            let now = h.now;
            h.server.write_turn(h.s, &m1, true, || now).unwrap();
            let p1 = h.server.fast_path_stats().tx_fast_wire_packets;
            h.server.write_turn(h.s, &m2, true, || now).unwrap();
            assert_eq!(h.server.fast_path_stats().tx_fast_wire_packets, p1);
            assert!(h.server_fast_ok());
            h.pump_server_to_client(&[&m1[..], &m2[..]].concat(), 20, 10_000);
            assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), 0);
        }

        // Part D: `cwnd`-tight pipelined writes (`300 x 70B > IW10`) stay fast via `conn_unsent_tx`.
        {
            let mut h = FastPathHarness::bulk(
                |cfg| {
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| cfg.tcp.autocorking = true,
                None,
                7440,
            );
            h.server.set_nodelay(h.s, true).unwrap();
            let exits0 = h.server.fast_path_stats().total_exits();
            let cwnd0 = h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::CwndOrWindowLimited);
            let mut expected = Vec::with_capacity(300 * 70);
            for i in 0..300u32 {
                let mut msg = [0u8; 70];
                msg[..4].copy_from_slice(&i.to_be_bytes());
                msg[4..].fill((i & 0xff) as u8);
                expected.extend_from_slice(&msg);
                let now = h.tick(1);
                assert_eq!(h.server.write_turn(h.s, &msg, true, || now).unwrap().0, 70);
            }
            assert_eq!(h.server.fast_path_stats().total_exits(), exits0);
            assert_eq!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::CwndOrWindowLimited), cwnd0);
            assert!(h.server_fast_ok());
            h.pump_server_to_client(&expected, 64, 100);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().total_exits() == exits0);
        }
    }

    #[test]
    fn bulk_fast_path_loss_sack_ooo_rto_zwp_and_high_bdp_cap() {
        // Part A: Bulk TSO Loss/SACK + OOO + RTO recovery & regraduation.
        {
            let mut h = FastPathHarness::bulk(
                |cfg| cfg.tcp.connection.sack = true,
                |cfg| cfg.tcp.connection.sack = true,
                Some(default_bulk_tso_caps(true)),
                7403,
            );
            // 1. Interior SACK drops (#2 & #5).
            let p_sack = make_pattern(32_768, 19, 5);
            let mut sent = h.server.try_write(h.s, &p_sack, WriteOptions::default()).unwrap().accepted;
            h.server.push(h.s, h.now).unwrap();
            assert!(h.server.fast_path_stats().chunk_retx_live >= 1 && h.to_client.borrow().len() >= 8);
            let frames: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
            for (i, f) in frames.into_iter().enumerate() {
                if i != 2 && i != 5 {
                    h.to_client.borrow_mut().push_back(f);
                }
            }
            let (mut got, mut saw_sacked) = (Vec::new(), false);
            for _ in 0..200 {
                let now = h.tick(2_000);
                h.client.drive(now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                if sent < p_sack.len()
                    && let Ok(w) = h.server.try_write(h.s, &p_sack[sent..], WriteOptions::default())
                {
                    sent += w.accepted;
                }
                let _ = h.server.push(h.s, now);
                h.server.drive(now, BUDGET).unwrap();
                if h.server.transport_info(h.s).unwrap().sacked > 0 {
                    saw_sacked = true;
                }
                if sent == p_sack.len() && got.len() == p_sack.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
            }
            assert!(saw_sacked && got == p_sack && h.server.transport_info(h.s).unwrap().total_retrans >= 2);
            let seg0 = h.server.counters().segmented;
            h.drive_bulk_transfer(&make_pattern(16_384, 23, 1), 1_000);
            assert!(h.server_fast_ok() && h.server.counters().segmented > seg0);

            // 2. Bulk OOO arrival (`#2,#3,#4,#0,#1`) -> cold OOO reassembly + regrad.
            let p_ooo = make_pattern(16_384, 41, 9);
            let mut c_sent = h.client.try_write(h.c, &p_ooo, WriteOptions::default()).unwrap().accepted;
            h.client.push(h.c, h.now).unwrap();
            h.client.drive(h.now, BUDGET).unwrap();
            assert!(h.to_server.borrow().len() >= 5);
            let fs: Vec<_> = h.to_server.borrow_mut().drain(..).collect();
            for &idx in &[2usize, 3, 4, 0, 1] {
                h.to_server.borrow_mut().push_back(fs[idx].clone());
            }
            h.to_server.borrow_mut().extend(fs.into_iter().skip(5));
            let rxfb0 = h.server.fast_path_stats().total_rx_core_fallbacks();
            let mut got_rx = Vec::new();
            for _ in 0..100 {
                let now = h.tick(2_000);
                h.server.drive(now, BUDGET).unwrap();
                got_rx.extend_from_slice(&h.read_server_str());
                if c_sent < p_ooo.len()
                    && let Ok(w) = h.client.try_write(h.c, &p_ooo[c_sent..], WriteOptions::default())
                {
                    c_sent += w.accepted;
                }
                let _ = h.client.push(h.c, now);
                h.client.drive(now, BUDGET).unwrap();
                if c_sent == p_ooo.len() && got_rx.len() == p_ooo.len() && h.client.transport_info(h.c).unwrap().unacked == 0 {
                    break;
                }
            }
            assert!(got_rx == p_ooo && h.server.fast_path_stats().total_rx_core_fallbacks() > rxfb0);
            h.step(50_000);
            h.drive_bulk_transfer(&make_pattern(16_384, 53, 7), 1_000);
            assert!(h.server_fast_ok());

            // 3. Bulk blackhole -> PTO + real RTO -> recover & regrad.
            let p_rto = make_pattern(16_384, 29, 3);
            let mut s_rto = h.server.try_write(h.s, &p_rto, WriteOptions::default()).unwrap().accepted;
            h.server.push(h.s, h.now).unwrap();
            h.to_client.borrow_mut().clear();
            let to0 = h.server.endpoint.loss_counters().timeouts;
            for _ in 0..16 {
                let now = h.tick(50_000);
                h.server.drive(now, BUDGET).unwrap();
                if h.server.endpoint.loss_counters().timeouts > to0 {
                    break;
                }
                h.to_client.borrow_mut().clear();
            }
            assert!(h.server.fast_path_stats().pto_promotions >= 1 && h.server.endpoint.loss_counters().timeouts > to0);
            let mut got_rto = Vec::new();
            for _ in 0..200 {
                let now = h.tick(20_000);
                h.server.drive(now, BUDGET).unwrap();
                h.client.drive(now, BUDGET).unwrap();
                got_rto.extend_from_slice(&h.read_client_str());
                if s_rto < p_rto.len()
                    && let Ok(w) = h.server.try_write(h.s, &p_rto[s_rto..], WriteOptions::default())
                {
                    s_rto += w.accepted;
                }
                let _ = h.server.push(h.s, now);
                if s_rto == p_rto.len() && got_rto.len() == p_rto.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
            }
            assert_eq!(got_rto, p_rto);
            h.drive_bulk_transfer(&make_pattern(16_384, 11, 4), 1_000);
            assert!(h.server_fast_ok());
        }

        // Part B: Zero-window persist + tiny 64B SWS read + reopen & regrad.
        {
            let mut h = FastPathHarness::bulk(
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 8_192;
                    cfg.tcp.connection.receive_capacity_max = 8_192;
                },
                |_| {},
                Some(default_bulk_tso_caps(true)),
                7406,
            );
            h.client.set_receive_buffer(h.c, 8_192).unwrap();
            let payload = make_pattern(24_576, 17, 6);
            assert_eq!(h.server.try_write(h.s, &payload, WriteOptions::default()).unwrap().accepted, payload.len());
            for _ in 0..8 {
                let _ = h.server.push(h.s, h.now);
                h.server.drive(h.now, BUDGET).unwrap();
                let now = h.tick(1_000);
                h.client.drive(now, BUDGET).unwrap();
            }
            assert!(h.server.transport_info(h.s).unwrap().notsent_bytes > 0);
            h.to_client.borrow_mut().clear();
            for _ in 0..8 {
                let now = h.tick(250_000);
                h.server.drive(now, BUDGET).unwrap();
                h.client.drive(now, BUDGET).unwrap();
            }
            assert!(h.server.transport_info(h.s).unwrap().rwnd_limited_us > 0);
            let mut tiny = [0u8; 64];
            assert_eq!(h.client.try_read_len(h.c, &mut tiny).unwrap(), 64);
            let mut got = tiny.to_vec();
            for _ in 0..64 {
                h.step(50_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() == payload.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
            }
            assert_eq!(got, payload);
            h.drive_bulk_transfer(&make_pattern(16_384, 31, 2), 1_000);
            assert!(h.server_fast_ok());
        }

        // Part C: High-BDP (> 1024 flights, non-TSO) transitions once on `FlightQueueFull`,
        // never oscillates across idle gaps, and re-graduates when `SO_SNDBUF <= 512 KiB`.
        {
            let mut h = FastPathHarness::bulk(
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
                None,
                7409,
            );
            let core = h.server_core();
            let chunk = vec![0x5Au8; 65_536];
            let big = WorkBudget::new(512, 512, 512, 512);
            let (mut total_sent, mut total_recv) = (0usize, 0usize);
            for _ in 0..200 {
                let now = h.now;
                if let Ok((a, _)) = h.server.write_turn(h.s, &chunk, true, || now) {
                    total_sent += a;
                }
                h.server.drive(now, big).unwrap();
                h.client.drive(now, big).unwrap();
                total_recv += h.read_client_str().len();
                h.tick(50);
                if !h.server_fast_ok() && h.server.transport_info(h.s).unwrap().cwnd > 1024 * 1460 {
                    break;
                }
            }
            for _ in 0..500 {
                h.server.drive(h.now, big).unwrap();
                drain_all_events(&mut h.server);
                h.client.drive(h.now, big).unwrap();
                total_recv += h.read_client_str().len();
                if total_recv == total_sent && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
                h.tick(200);
            }
            assert_eq!(total_recv, total_sent);
            let fqf = h.server.fast_path_stats().tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()];
            assert!(fqf == 1 && !h.server.endpoint.fast_path_candidate_quick(core) && !h.server_fast_ok());

            for _ in 0..8 {
                let now = h.now;
                total_sent += h.server.write_turn(h.s, &chunk, true, || now).unwrap().0;
                for _ in 0..64 {
                    h.server.drive(h.now, big).unwrap();
                    drain_all_events(&mut h.server);
                    h.client.drive(h.now, big).unwrap();
                    total_recv += h.read_client_str().len();
                    if total_recv == total_sent && h.server.transport_info(h.s).unwrap().unacked == 0 {
                        break;
                    }
                    h.tick(1_000);
                }
                assert!(!h.server_fast_ok());
                assert_eq!(h.server.fast_path_stats().tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()], fqf);
            }
            assert!(!h.server.has_fast_path_write_work() && !h.server.has_fast_path_drive_work());

            h.server.set_send_buffer(h.s, 512 * 1024).unwrap();
            assert!(h.server_fast_ok());
            let wp0 = h.server.fast_path_stats().tx_fast_wire_packets;
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &chunk, true, || now).unwrap().0, chunk.len());
            assert!(h.server.fast_path_stats().tx_fast_wire_packets >= wp0 + 40);
        }
    }

    #[test]
    fn stage2_zero_copy_gso_and_9000_mtu_jumbo_scalar_and_recovery() {
        // Part A (Stage 2.1): 1500 MTU 256 KiB zero-copy GSO `TxPart::Chunk`, 1 flight, 0 `retx_ring`.
        {
            let mut h = FastPathHarness::stage2(1500, 65_536, 256, Some(dpdk_tso_caps()), true, |_| {}, |_| {}, 7501);
            let pool = h.server_pool.clone().unwrap();
            let cs = h.server_core_slot();
            let payload = make_pattern(262_144, 41, 7);
            let mut sent = h.server.try_write(h.s, &payload[..65_536], WriteOptions::default()).unwrap().accepted;
            h.server.push(h.s, h.now).unwrap();
            let st_mid = h.server.fast_path_stats();
            assert!(h.server_stats.tx_packet_tso_calls.get() >= 1 && h.server_stats.tx_packet_chunk_calls.get() >= 1);
            assert!(st_mid.retx_ring_live == 0 && st_mid.chunk_retx_live >= 1);
            let hot = *h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            let in_flight = if hot.tx_slot == FAST_PATH_NONE_U16 { 1 } else { hot.tx_slot & PIPE_SLOT_COUNT_MASK };
            assert_eq!(u32::from(in_flight), st_mid.chunk_retx_live);
            assert!(st_mid.tx_fast_wire_packets > u64::from(in_flight));

            let mut got = Vec::with_capacity(payload.len());
            for _ in 0..400 {
                while sent < payload.len() {
                    match h.server.try_write(h.s, &payload[sent..], WriteOptions::default()) {
                        Ok(w) if w.accepted > 0 => sent += w.accepted,
                        Ok(_) | Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                        Err(e) => panic!("write err: {e:?}"),
                    }
                }
                let _ = h.server.push(h.s, h.now);
                h.server.drive(h.now, BUDGET).unwrap();
                h.client.drive(h.now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                if sent == payload.len() && got.len() == payload.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
                h.tick(500);
            }
            assert!(got == payload && h.server_fast_ok());
            assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), 0);
            drop(h);
            assert_eq!(pool.live(), 0);
        }

        // Part B (Stage 2.2): 9000 MTU jumbo scalar (`tx_tcp_csum = false/true`) + GSO + GSO refuse +
        // SACK + RTO + zero-window persist + regrad.
        for tx_tcp_csum in [false, true] {
            let mut h = FastPathHarness::stage2(
                9000, 65_536, 256, None, tx_tcp_csum, |_| {}, |_| {}, if tx_tcp_csum { 7502 } else { 7503 },
            );
            let pool = h.server_pool.clone().unwrap();
            assert_eq!(h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap().mss, 8948);
            h.drive_bulk_transfer(&make_pattern(72_000, 23, 11), 1_000);
            assert!(h.server_fast_ok() && h.server_stats.tx_packet_jumbo_scalar_calls.get() >= 7);
            assert_eq!(h.server_stats.tx_packet_max_scalar_payload.get(), 8948);
            assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), 0);
            drop(h);
            assert_eq!(pool.live(), 0);
        }
        {
            let cap_256k = |cfg: &mut NetworkConfig| {
                cfg.tcp.connection.send_capacity = 256 * 1024;
                cfg.tcp.connection.send_capacity_max = 256 * 1024;
                cfg.tcp.connection.receive_capacity = 256 * 1024;
                cfg.tcp.connection.receive_capacity_max = 256 * 1024;
            };
            let mut h = FastPathHarness::stage2(9000, 65_536, 512, Some(jumbo_tso_caps(true)), true, cap_256k, cap_256k, 7504);
            let pool = h.server_pool.clone().unwrap();
            h.drive_bulk_transfer(&make_pattern(180_000, 17, 0), 1_000);
            assert!(h.server_stats.tx_packet_tso_calls.get() >= 2 && h.server_stats.tx_packet_max_tso_payload.get() >= 6 * 8948);

            // GSO refusal -> immediate jumbo scalar fallback with 0 cold fallbacks.
            let j0 = h.server_stats.tx_packet_jumbo_scalar_calls.get();
            let fb0 = h.server.fast_path_stats().total_tx_core_fallbacks();
            h.server_stats.gso_refuse_remaining.set(1);
            h.drive_bulk_transfer(&make_pattern(26_844, 31, 5), 1_000);
            assert!(h.server.counters().segmentation_refused >= 1 && h.server_stats.tx_packet_jumbo_scalar_calls.get() > j0);
            assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), fb0);

            // Loss/SACK recovery + regrad.
            let p_loss = make_pattern(53_688, 19, 2);
            let mut sent = h.server.try_write(h.s, &p_loss, WriteOptions::default()).unwrap().accepted;
            h.server.push(h.s, h.now).unwrap();
            let frames: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
            for (i, f) in frames.into_iter().enumerate() {
                if i != 2 {
                    h.to_client.borrow_mut().push_back(f);
                }
            }
            let (mut got, mut saw_sacked) = (Vec::new(), false);
            for _ in 0..300 {
                let now = h.tick(2_000);
                h.client.drive(now, BUDGET).unwrap();
                got.extend_from_slice(&h.read_client_str());
                if sent < p_loss.len()
                    && let Ok(w) = h.server.try_write(h.s, &p_loss[sent..], WriteOptions::default())
                {
                    sent += w.accepted;
                }
                let _ = h.server.push(h.s, now);
                h.server.drive(now, BUDGET).unwrap();
                if h.server.transport_info(h.s).unwrap().sacked > 0 {
                    saw_sacked = true;
                }
                if sent == p_loss.len() && got.len() == p_loss.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
            }
            assert!(saw_sacked && got == p_loss && h.server_fast_ok());

            // Blackhole -> RTO -> recovery & regrad.
            let p_rto = make_pattern(26_844, 7, 9);
            assert_eq!(h.server.try_write(h.s, &p_rto, WriteOptions::default()).unwrap().accepted, p_rto.len());
            h.server.push(h.s, h.now).unwrap();
            let to0 = h.server.endpoint.loss_counters().timeouts;
            h.to_client.borrow_mut().clear();
            for _ in 0..16 {
                let now = h.tick(50_000);
                h.server.drive(now, BUDGET).unwrap();
                if h.server.endpoint.loss_counters().timeouts > to0 {
                    break;
                }
                h.to_client.borrow_mut().clear();
            }
            assert!(h.server.endpoint.loss_counters().timeouts > to0);
            h.pump_server_to_client(&p_rto, 200, 10_000);
            assert!(h.server_fast_ok());

            // Zero-window persist -> reopen & regrad.
            h.client.set_receive_buffer(h.c, 32 * 1024).unwrap();
            let p_z = make_pattern(120_000, 53, 1);
            let (mut sz, mut saw_z) = (0, false);
            for _ in 0..60 {
                if sz < p_z.len()
                    && let Ok(w) = h.server.try_write(h.s, &p_z[sz..], WriteOptions::default())
                {
                    sz += w.accepted;
                }
                let _ = h.server.push(h.s, h.now);
                h.server.drive(h.now, BUDGET).unwrap();
                h.client.drive(h.now, BUDGET).unwrap();
                if h.server.transport_info(h.s).unwrap().notsent_bytes > 0 && !h.server_fast_ok() {
                    saw_z = true;
                    break;
                }
                h.tick(5_000);
            }
            assert!(saw_z);
            let mut got_z = Vec::new();
            for _ in 0..300 {
                got_z.extend_from_slice(&h.read_client_str());
                if sz < p_z.len()
                    && let Ok(w) = h.server.try_write(h.s, &p_z[sz..], WriteOptions::default())
                {
                    sz += w.accepted;
                }
                let _ = h.server.push(h.s, h.now);
                h.server.drive(h.now, BUDGET).unwrap();
                h.client.drive(h.now, BUDGET).unwrap();
                if sz == p_z.len() && got_z.len() == p_z.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
                h.tick(10_000);
            }
            assert!(got_z == p_z && h.server_fast_ok());
            drop(h);
            assert_eq!(pool.live(), 0);
        }
    }

    #[test]
    fn stage2_large_bdp_8mib_sustained_zero_flight_queue_full() {
        let mut h = FastPathHarness::stage2(
            1500,
            65_536,
            2048,
            Some(dpdk_tso_caps()),
            true,
            |cfg| {
                cfg.tcp.connection.receive_capacity = 8 * 1024 * 1024;
                cfg.tcp.connection.receive_capacity_max = 12 * 1024 * 1024;
            },
            |cfg| {
                cfg.tcp.connection.send_capacity = 8 * 1024 * 1024;
                cfg.tcp.connection.send_capacity_max = 8 * 1024 * 1024;
                cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
            },
            7505,
        );
        let pool = h.server_pool.clone().unwrap();
        let cs = h.server_core_slot();
        let big = WorkBudget::new(2048, 2048, 2048, 2048);
        let chunk = vec![0x6Cu8; 65_536];
        let (mut total_sent, mut total_recv) = (0usize, 0usize);

        for _ in 0..600 {
            for _ in 0..8 {
                match h.server.try_write(h.s, &chunk, WriteOptions::default()) {
                    Ok(w) if w.accepted > 0 => total_sent += w.accepted,
                    _ => break,
                }
            }
            let _ = h.server.push(h.s, h.now);
            h.server.drive(h.now, big).unwrap();
            h.client.drive(h.now, big).unwrap();
            total_recv += h.read_client_str().len();
            h.tick(50);
            if h.server.transport_info(h.s).unwrap().cwnd >= 8 * 1024 * 1024 {
                break;
            }
        }
        assert!(h.server.transport_info(h.s).unwrap().cwnd >= 8 * 1024 * 1024);

        let (mut in_transit, mut peak_bytes, mut peak_flights) = (Vec::new(), 0u32, 0u16);
        for _ in 0..160 {
            if let Ok(w) = h.server.try_write(h.s, &chunk, WriteOptions::default()) {
                total_sent += w.accepted;
            }
            let _ = h.server.push(h.s, h.now);
            h.server.drive(h.now, big).unwrap();
            in_transit.extend(h.to_client.borrow_mut().drain(..));
            let hot = *h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            assert!(hot.fast_ok());
            peak_bytes = peak_bytes.max(hot.flight_bytes());
            let fl = if hot.tx_slot == FAST_PATH_NONE_U16 { u16::from(hot.has_flight()) } else { hot.tx_slot & PIPE_SLOT_COUNT_MASK };
            peak_flights = peak_flights.max(fl);
            if peak_bytes >= 6 * 1024 * 1024 {
                break;
            }
            h.tick(10);
        }
        assert!(peak_bytes >= 6 * 1024 * 1024 && peak_flights < 512);
        h.to_client.borrow_mut().extend(in_transit);
        for _ in 0..400 {
            h.client.drive(h.now, big).unwrap();
            total_recv += h.read_client_str().len();
            h.server.drive(h.now, big).unwrap();
            if total_recv == total_sent && h.server.transport_info(h.s).unwrap().unacked == 0 {
                break;
            }
            h.tick(50);
        }
        assert_eq!(total_recv, total_sent);
        let st = h.server.fast_path_stats();
        assert_eq!(st.tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()], 0);
        assert_eq!(h.server.fast_path.as_ref().unwrap().conn_fast_path_flags[cs as usize] & FAST_PATH_CONN_HIGH_BDP, 0);
        assert_eq!((st.retx_ring_live, st.chunk_retx_live), (0, 0));
        assert!(h.server_stats.tx_packet_tso_calls.get() >= 100);
        drop(h);
        assert_eq!(pool.live(), 0);
    }

    #[test]
    fn stage2_partial_ack_multi_chunk_mixed_ring_chunk_and_chunk_only_pto_tlp() {
        let mut h = FastPathHarness::stage2(
            1500,
            4096,
            256,
            Some(dpdk_tso_caps()),
            true,
            |cfg| {
                cfg.tcp.connection.delayed_ack_us = 0;
                cfg.tcp.connection.adaptive_ack = false;
            },
            |cfg| cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10,
            7506,
        );
        let pool = h.server_pool.clone().unwrap();
        // Warm cwnd + ~4 ms SRTT.
        let warm = vec![0x11u8; 32_768];
        let (mut ws, mut wg) = (0, 0);
        for _ in 0..80 {
            if ws < warm.len()
                && let Ok(w) = h.server.try_write(h.s, &warm[ws..], WriteOptions::default())
            {
                ws += w.accepted;
            }
            let _ = h.server.push(h.s, h.now);
            h.server.drive(h.now, BUDGET).unwrap();
            let now = h.tick(2_000);
            h.client.drive(now, BUDGET).unwrap();
            wg += h.read_client_str().len();
            let now = h.tick(2_000);
            h.server.drive(now, BUDGET).unwrap();
            if wg == warm.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(wg, warm.len());

        // Part A: Mixed `[ring (512B), multi-chunk GSO (14,480B), trailing scalar (200B)]` + partial ACK.
        let (p_ring, p_gso, p_tail) = (vec![0xAAu8; 512], make_pattern(14_480, 13, 7), vec![0xCCu8; 200]);
        for p in [&p_ring, &p_gso, &p_tail] {
            assert_eq!(h.server.try_write(h.s, p, WriteOptions::default()).unwrap().accepted, p.len());
            h.server.push(h.s, h.now).unwrap();
        }
        assert_eq!(h.server.fast_path_stats().retx_ring_live, 1);
        assert!(h.server.fast_path_stats().chunk_retx_live >= 2);
        let live_before = pool.live();

        let mut all: VecDeque<Vec<u8>> = h.to_client.borrow_mut().drain(..).collect();
        for _ in 0..6 {
            h.to_client.borrow_mut().push_back(all.pop_front().unwrap());
        }
        let now = h.tick(2_000);
        h.client.drive(now, BUDGET).unwrap();
        let mut got = h.read_client_str();
        let now = h.tick(2_000);
        h.server.drive(now, BUDGET).unwrap();
        assert!(h.server_fast_ok() && h.server.fast_path_stats().retx_ring_live == 0);
        assert!(pool.live() < live_before, "partial ACK must immediately release acked leading 4KiB chunks");

        h.to_client.borrow_mut().extend(all);
        for _ in 0..20 {
            h.step(1_000);
            got.extend_from_slice(&h.read_client_str());
            if h.server.transport_info(h.s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got, [p_ring.as_slice(), p_gso.as_slice(), p_tail.as_slice()].concat());
        assert_eq!(h.server.fast_path_stats().chunk_retx_live, 0);

        // Part B: Chunk-only tail loss -> PTO/TLP fires within ~2*SRTT (<< 200 ms RTO).
        let p_tlp = make_pattern(14_480, 29, 1);
        assert_eq!(h.server.try_write(h.s, &p_tlp, WriteOptions::default()).unwrap().accepted, p_tlp.len());
        h.server.push(h.s, h.now).unwrap();
        let mut tlp_f: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
        for _ in 0..3 {
            let _ = tlp_f.pop();
        }
        h.to_client.borrow_mut().extend(tlp_f);
        let now = h.tick(2_000);
        h.client.drive(now, BUDGET).unwrap();
        let mut got_tlp = h.read_client_str();
        let now = h.tick(2_000);
        h.server.drive(now, BUDGET).unwrap();
        assert!(h.server.fast_path_stats().retx_ring_live == 0 && h.server.fast_path_stats().chunk_retx_live >= 1);

        let dl = h.server.next_deadline().unwrap();
        let max_wait = now + us_to_ticks(&h.server, 50_000);
        assert!(dl <= max_wait);
        let (pto0, to0, pr0) = (
            h.server.fast_path_stats().pto_promotions,
            h.server.endpoint.loss_counters().timeouts,
            h.server.counters().loss_probes,
        );
        while h.now < max_wait {
            let now = h.tick(1_000);
            h.server.drive(now, BUDGET).unwrap();
            let now = h.tick(1_000);
            h.client.drive(now, BUDGET).unwrap();
            got_tlp.extend_from_slice(&h.read_client_str());
            if got_tlp.len() == p_tlp.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                break;
            }
        }
        assert!(h.server.fast_path_stats().pto_promotions > pto0 && h.server.counters().loss_probes > pr0);
        assert_eq!(h.server.endpoint.loss_counters().timeouts, to0);
        for _ in 0..80 {
            if got_tlp.len() == p_tlp.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                break;
            }
            h.step(10_000);
            got_tlp.extend_from_slice(&h.read_client_str());
        }
        assert_eq!(got_tlp, p_tlp);
        drop(h);
        assert_eq!(pool.live(), 0);
    }

    #[test]
    fn stage2_chunk_exhaustion_reclaim_blocked_handoff_drop_and_partial_flush() {
        // Part A (Stage 2.5): Reclaim on exhaustion, un-reclaimable `WouldBlock`, blocked handoff
        // rollback & retry, and `Network::drop` with live chunks -> zero leaks.
        {
            let mut h = FastPathHarness::stage2(
                1500,
                4096,
                4,
                Some(dpdk_tso_caps()),
                true,
                |_| {},
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 256 * 1024;
                    cfg.tcp.connection.send_capacity = 64 * 1024;
                    cfg.tcp.connection.send_capacity_max = 64 * 1024;
                },
                7507,
            );
            let pool = h.server_pool.clone().unwrap();
            let cs = h.server_core_slot();
            for _ in 0..4 {
                h.server.io.reclaimable_chunks.push(pool.try_alloc_chunk().unwrap());
            }
            let rec0 = h.server_stats.reclaim_calls.get();
            let p_rec = make_pattern(8_688, 11, 3);
            assert_eq!(h.server.try_write(h.s, &p_rec, WriteOptions::default()).unwrap().accepted, p_rec.len());
            assert!(h.server_stats.reclaim_calls.get() > rec0 && h.server_stats.reclaimed_chunks.get() == 4);
            h.server.push(h.s, h.now).unwrap();
            h.pump_server_to_client(&p_rec, 40, 1_000);

            h.server.fast_path.as_deref_mut().unwrap().chunk_pool.release_tail();
            let pinned: Vec<_> = (0..4).map(|_| pool.try_alloc_chunk().unwrap()).collect();
            let p_fb = make_pattern(6_000, 5, 9);
            assert!(matches!(h.server.try_write(h.s, &p_fb, WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_unsent_tx_len(cs), 0);
            drop(pinned);
            assert_eq!(h.server.try_write(h.s, &p_fb, WriteOptions::default()).unwrap().accepted, p_fb.len());
            h.server.push(h.s, h.now).unwrap();
            h.pump_server_to_client(&p_fb, 60, 1_000);

            pool.limit.store(32, std::sync::atomic::Ordering::Release);
            let (p_fl, p_un) = (vec![0x33u8; 5_792], vec![0x44u8; 4_096]);
            assert_eq!(h.server.try_write(h.s, &p_fl, WriteOptions::default()).unwrap().accepted, p_fl.len());
            h.server.push(h.s, h.now).unwrap();
            assert_eq!(h.server.try_write(h.s, &p_un, WriteOptions::default()).unwrap().accepted, p_un.len());
            h.to_client.borrow_mut().clear();

            h.server.endpoint.set_embedding_charge(256 * 1024);
            assert!(!h.server.sync_conn_fast_state_to_cold_with_reason(cs, h.now, FastPathExitReason::TxFallback).unwrap());
            assert!(h.server.fast_path_stats().chunk_retx_live >= 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_unsent_tx_len(cs), p_un.len());

            h.server.endpoint.set_embedding_charge(0);
            assert!(h.server.sync_conn_fast_state_to_cold_with_reason(cs, h.now, FastPathExitReason::TxFallback).unwrap());
            h.pump_server_to_client(&[p_fl.as_slice(), p_un.as_slice()].concat(), 80, 20_000);

            // Drop with live `chunk_retx` + `conn_unsent_tx` -> zero leaks.
            assert!(h.server_fast_ok());
            let _ = h.server.try_write(h.s, &p_fl, WriteOptions::default()).unwrap();
            h.server.push(h.s, h.now).unwrap();
            let _ = h.server.try_write(h.s, &p_un, WriteOptions::default()).unwrap();
            assert!(pool.live() > 0);
            drop(h);
            assert_eq!(pool.live(), 0);
        }

        // Part B (Stage 2.6): Partial flush preserves staged counts & enforces cross-queue ordering barriers.
        {
            let mut h = FastPathHarness::stage2(1500, 65_536, 256, Some(dpdk_tso_caps()), true, |_| {}, |_| {}, 7508);
            let pool = h.server_pool.clone().unwrap();
            let (_c2, s2) = h.connect_extra();
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

            // Case A: partial `flush_fast_path_staged` blocks GSO cross-queue submit.
            h.server_stats.fast_flush_cap.set(0);
            let p1 = vec![0xA5u8; 512];
            assert_eq!(h.server.try_write_fast_path(h.s, &p1, h.now).unwrap().unwrap(), 512);
            let p2 = make_pattern(11_584, 19, 3);
            assert_eq!(h.server.try_write(h.s, &p2, WriteOptions::default()).unwrap().accepted, p2.len());
            let pr = h.server.push(h.s, h.now).unwrap();
            assert!(pr.tx_blocked && pr.more_work && h.server_stats.tx_packet_tso_calls.get() == 0);
            assert_eq!((h.server.fast_path.as_ref().unwrap().tx_staged_since_flush, h.server.tx_staged), (1, 1));
            assert!(h.server.drive(h.now, BUDGET).unwrap().more_work && h.server_stats.tx_packet_tso_calls.get() == 0);

            h.server_stats.fast_flush_cap.set(usize::MAX);
            h.server.drive(h.now, BUDGET).unwrap();
            assert_eq!((h.server.fast_path.as_ref().unwrap().tx_staged_since_flush, h.server.tx_staged), (0, 0));
            assert!(h.server_stats.tx_packet_tso_calls.get() >= 1);
            assert_eq!(parse_eth_ipv4_tcp(&h.to_client.borrow()[0]).unwrap().2.len(), p1.len());
            h.pump_server_to_client(&[p1.as_slice(), p2.as_slice()].concat(), 40, 1_000);

            // Case B: partial `flush_transmit` preserves `tx_packet_staged` & blocks `emit_fast_path_tx_outcome`.
            h.server_stats.pkt_flush_cap.set(0);
            let p3 = make_pattern(8_688, 7, 1);
            assert_eq!(h.server.try_write_fast_path(h.s, &p3, h.now).unwrap().unwrap(), p3.len());
            assert!(h.server.drive(h.now, BUDGET).unwrap().more_work);
            let pkt_rem = h.server.fast_path.as_ref().unwrap().tx_packet_staged;
            assert!(pkt_rem >= 1 && h.server.tx_staged == pkt_rem);
            let stg0 = h.server_stats.tx_staged_calls.get();
            assert!(matches!(
                h.server.emit_fast_path_tx_outcome(s2, cs2, b"ordered-after-pkt-queue", h.now).unwrap(),
                FastTxEmit::FallbackToCold
            ));
            assert_eq!(h.server_stats.tx_staged_calls.get(), stg0);

            // Case C: cold `self.tx_staged > 0` (`tx_packet_staged == 0`) flushes via `io.flush_transmit`.
            h.server.fast_path.as_deref_mut().unwrap().tx_packet_staged = 0;
            assert_eq!(h.server.flush_fast_path_staged_only().unwrap(), pkt_rem);
            h.server_stats.pkt_flush_cap.set(usize::MAX);
            assert_eq!(h.server.flush_fast_path_staged_only().unwrap(), 0);
            assert_eq!(h.server.tx_staged, 0);
            h.pump_server_to_client(&p3, 40, 1_000);
            drop(h);
            assert_eq!(pool.live(), 0);
        }
    }
}
