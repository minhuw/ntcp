//! Tier A single-small-packet RPC burst bypass for `ntcp-native`.
//!
//! Owns:
//! - [`RpcRetxRing`]: 2,048 × 256 B sequential retransmit payload ring with a
//!   256 B L1D-resident live bitmap, O(1) amortized FIFO oldest-bit timeout
//!   promotion, and lazy wrap eviction into cold `SendBuffer` storage.
//! - Transient `FastRxSlot` table and promoted unread-tail fallback (`PendingFastRx`)
//!   that bypass `RxFrame`, `RxQueue`, `SlotQueue`, and `RxFrameCount` atomics
//!   on single-packet in-order RPC requests while preserving 100% exact
//!   POSIX/epoll stream semantics on partial reads, pipelining, and unconsumed
//!   burst slots.
//! - [`Network::drive_rpc_fast`], [`Network::try_read_fast_rx`],
//!   [`Network::try_write_rpc_fast`], [`Network::flush_rpc_tx`], and
//!   [`Network::finish_rpc_rx_burst`].

use crate::driver::count_tcp_frame;
use crate::{
    ConnId, Error, Instant, Link, Network, PacketIo, READABLE, RecordKey, Result, advance_clock,
};
use ntcp::{
    CallerTimebase, RPC_FLAG_ACK_PENDING, RPC_MAX_PIPE_FLIGHT, RPC_NONE_U16, RpcDemuxKey,
    RpcExtractedFlight, RpcFastConfig, RpcFlightSlice, RpcPipeRxOutcome, RpcPipeTxOutcome,
    RpcRxFallbackReason, RpcTxFallbackReason,
};
use ntcp_host::{RPC_ETH_IPV4_LEN, emit_tx_eth_ipv4_34b, validate_rx_eth_ipv4_tcp};
use ntcp_io::{
    PacketLayer, RX_BURST_MAX, RpcTxFlags, RxBurstSlot, RxChecksum, RxFrame, TransmitError,
    TxOutcome,
};
use std::{collections::VecDeque, io, net::IpAddr, ptr};

/// Maximum sequential slots in [`RpcRetxRing`] (power of two, fits `u16`).
/// `8,192` full-MSS (`1,460 B`) slots hold up to `~11.96 MiB` (8× `RPC_MAX_PIPE_FLIGHT`)
/// of concurrently pipelined/coalesced replies without premature wrap eviction.
pub const RPC_RETX_SLOTS: usize = 8192;
/// Initial L2-resident active window in [`RpcRetxRing`] (`512` slots; on 68 B
/// closed-loop RPCs only the first 2 cache lines of each slot are touched,
/// keeping the active payload working set ~64 KiB + 12 KiB owners + 64 B bitmap).
/// Expands infallibly on demand (`512 -> 1024 -> 2048 -> 4096 -> 8192`) on wrap
/// collision without heap reallocation.
const RPC_RETX_INIT_SLOTS: usize = 512;
const RPC_RETX_BITMAP_WORDS: usize = RPC_RETX_SLOTS / 64;

/// Number of concurrent per-connection fast-TX coalescing slots in one burst
/// turn (`192 = 3 × 64` bitmask words, fitting `< u8::MAX` in `FastNativeMeta`).
/// Covers all active connections in round-robin event loops (e.g., Masstree's
/// `std::deque<conn*> ready` at 128 connections) with zero eviction thrashing;
/// any connection beyond 192 in the same turn emits directly (pin-and-bypass)
/// so the 192 pinned connections always coalesce to full MSS.
pub const RPC_PENDING_TX_SLOTS: usize = 192;
const RPC_PENDING_TX_WORDS: usize = RPC_PENDING_TX_SLOTS / 64;

/// Number of per-connection slots in `RpcDelayedAckRing` (`256 B` L1D bitmap).
const RPC_DELACK_SLOTS: usize = 2048;
const RPC_DELACK_MASK: usize = RPC_DELACK_SLOTS - 1;
const RPC_DELACK_BITMAP_WORDS: usize = RPC_DELACK_SLOTS / 64;

/// Maximum TCP reply payload stored inline per [`RpcRetxRing`] slot (full IPv4 TCP MSS).
pub const RPC_RETX_SLOT_BYTES: usize = 1460;

/// Maximum single application read/write size that qualifies a connection as a
/// small-RPC flow for initial fast-path graduation (prevents bulk/TSO streams
/// whose trailing segment is `< MSS` from graduating onto the RPC fast path).
pub(crate) const RPC_SMALL_GRADUATE_BYTES: usize = 256;

/// Maximum cold flights extracted per `try_graduate_with_cold_flights` call
/// (bounds persistent scratch buffer size to `256 * 1,460 B = 373 KiB`).
const RPC_GRADUATE_MAX_FLIGHTS: usize = 256;

/// Default staged RPC TX reply count that triggers an automatic batch doorbell.
/// At `B = 1`, [`Network::finish_rpc_rx_burst`] / [`Network::flush_rpc_tx`]
/// flushes immediately with zero added latency.
pub const RPC_TX_AUTO_FLUSH_THRESHOLD: usize = 8;

/// Maximum lingering in-flight RPC connections promoted per burst timeout check.
const MAX_TIMEOUT_PROMOTIONS_PER_BURST: usize = 32;

/// Mirrors `ntcp::rpc_fast::{PIPE_SLOT_CC_ACTIVE, PIPE_SLOT_COUNT_MASK}` for
/// read-only pre-validation of `HotRpcConn::tx_slot` before TX coalescing.
const PIPE_SLOT_CC_ACTIVE: u16 = 1 << 15;
const PIPE_SLOT_COUNT_MASK: u16 = 0x0fff;

const _: () = {
    assert!(RPC_RETX_INIT_SLOTS.is_power_of_two());
    assert!(RPC_RETX_SLOTS.is_power_of_two());
    assert!(RPC_RETX_INIT_SLOTS <= RPC_RETX_SLOTS);
    assert!(RPC_RETX_SLOTS < RPC_NONE_U16 as usize);
    assert!(RPC_PENDING_TX_SLOTS == RPC_PENDING_TX_WORDS * 64);
    assert!(RPC_PENDING_TX_SLOTS < u8::MAX as usize);
    assert!(RPC_DELACK_SLOTS.is_power_of_two());
    assert!(RPC_DELACK_SLOTS < RPC_NONE_U16 as usize);
    assert!(RPC_DELACK_BITMAP_WORDS * 8 == 256);
    assert!(core::mem::size_of::<RetxOwner>() == 24);
};

#[inline(always)]
fn prefetch_t0<T>(ptr: *const T) {
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(unsafe_code)]
        // SAFETY: x86 `_mm_prefetch` is a non-faulting cache hint; null or
        // unmapped addresses are architecturally ignored.
        unsafe {
            core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(
                ptr.cast::<i8>(),
            );
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ptr;
}

/// Copy `src` into `dst[..src.len()]`, keeping small RPC replies (`<= 128 B`,
/// including 68 B Masstree responses) inline without a `memcpy@PLT` call.
#[inline(always)]
fn copy_small_slice(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    debug_assert!(dst.len() >= len);
    if len <= 128 {
        if len >= 64 {
            dst[..64].copy_from_slice(&src[..64]);
            dst[len - 64..len].copy_from_slice(&src[len - 64..len]);
        } else if len >= 32 {
            dst[..32].copy_from_slice(&src[..32]);
            dst[len - 32..len].copy_from_slice(&src[len - 32..len]);
        } else if len >= 16 {
            dst[..16].copy_from_slice(&src[..16]);
            dst[len - 16..len].copy_from_slice(&src[len - 16..len]);
        } else if len >= 8 {
            dst[..8].copy_from_slice(&src[..8]);
            dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
        } else {
            dst[..len].copy_from_slice(src);
        }
    } else {
        dst[..len].copy_from_slice(src);
    }
}

/// Copy `src` (`<= RPC_RETX_SLOT_BYTES`) into `dst[..src.len()]`, keeping small
/// RPC replies (`<= 128 B`, including 68 B Masstree responses) inline without a
/// `memcpy@PLT` call.
#[inline(always)]
fn copy_small_payload(dst: &mut [u8; RPC_RETX_SLOT_BYTES], src: &[u8]) {
    copy_small_slice(dst, src);
}

/// One fast-path RPC request ready for immediate application read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcReadyEvent {
    pub conn_id: ConnId,
    pub record: Option<RecordKey>,
    pub payload_len: u16,
}

impl RpcReadyEvent {
    /// Placeholder value for initializing stack arrays (`[RpcReadyEvent::EMPTY; 16]`).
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

impl Default for RpcReadyEvent {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Summary returned by [`Network::drive_rpc_fast`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RpcDriveSummary {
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
pub struct RpcFastStats {
    /// Live unacked replies lazily evicted from `RpcRetxRing` on ring wrap.
    pub retx_ring_evictions: u64,
    /// In-flight replies promoted from `RpcRetxRing` to cold loss timers at `min_pto_us`.
    pub pto_promotions: u64,
    /// Unreplied fast-RX requests promoted from `RpcDelayedAckRing` to cold delayed-ACK timers.
    pub delack_promotions: u64,
    /// Fast-path pure ACKs emitted immediately on RFC 5681 §4.2 (`need_immediate_ack`).
    pub fast_immediate_acks: u64,
    /// Hardware `rte_flow` MARK rules installed on fast-path graduation.
    pub flow_marks_installed: u64,
    /// Failed/refused `install_rpc_flow_mark` attempts (fell back to software demux).
    pub flow_mark_failures: u64,
    /// Per-reason `Endpoint::rpc_rx_accept_pipelined` fallback counts, indexed by
    /// [`RpcRxFallbackReason::index`].
    pub rx_fallbacks: [u64; RpcRxFallbackReason::COUNT],
    /// Per-reason `Endpoint::rpc_tx_reply_pipelined` / `rpc_tx_pure_ack_pipelined`
    /// fallback counts, indexed by [`RpcTxFallbackReason::index`].
    pub tx_fallbacks: [u64; RpcTxFallbackReason::COUNT],
    /// Native-layer RX packets routed to slow path before `rpc_rx_accept_pipelined`
    /// (ARP/IPv6/non-TCP, failed L3/L4 validation, or demux miss such as
    /// handshakes / cold connections).
    pub rx_native_non_fast: u64,
    /// Native-layer RX fallbacks on a matched core slot (inactive native mapping).
    pub rx_slot_fallback: u64,
    /// Native-layer TX fallbacks: reply payload exceeded `RPC_RETX_SLOT_BYTES` (1,460 B).
    pub tx_payload_too_large: u64,
    /// Native-layer TX fallbacks: `Host::rpc_egress_table()` not ready/invalid.
    pub tx_egress_not_ready: u64,
    /// Native-layer TX fallbacks: slow TX queue busy (`tx_pending != 0 || tx_held != 0`)
    /// or non-monotonic clock.
    pub tx_slow_queue_busy: u64,
    /// Native-layer TX fallbacks: backend `transmit_rpc_copy_staged` returned
    /// `WouldBlock` / `Rejected` / `Unsupported` / `InvalidInput`.
    pub tx_ring_would_block: u64,
    /// Native-layer TX fallbacks: `RpcRetxRing` wrapped onto the same connection's
    /// still-live slot (also tallied under `tx_fallbacks[RetxRingFull]`).
    pub tx_retx_ring_full: u64,
}

impl RpcFastStats {
    #[inline]
    pub const fn rx_fallback_count(&self, reason: RpcRxFallbackReason) -> u64 {
        self.rx_fallbacks[reason.index()]
    }

    #[inline]
    pub const fn tx_fallback_count(&self, reason: RpcTxFallbackReason) -> u64 {
        self.tx_fallbacks[reason.index()]
    }

    #[inline]
    pub fn total_rx_core_fallbacks(&self) -> u64 {
        self.rx_fallbacks.iter().sum()
    }

    #[inline]
    pub fn total_tx_core_fallbacks(&self) -> u64 {
        self.tx_fallbacks.iter().sum()
    }
}

/// Per-connection intrusive FIFO endpoints into [`RpcRetxRing`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConnTxFifo {
    pub(crate) head: u16,
    pub(crate) tail: u16,
}

impl Default for ConnTxFifo {
    fn default() -> Self {
        Self {
            head: RPC_NONE_U16,
            tail: RPC_NONE_U16,
        }
    }
}

impl ConnTxFifo {
    #[inline(always)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.head == RPC_NONE_U16
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RetxOwner {
    tx_instant: Instant,
    core_slot: u32,
    seq_start: u32,
    seq_end: u32,
    payload_len: u16,
    next_in_conn: u16,
}

impl Default for RetxOwner {
    fn default() -> Self {
        Self {
            tx_instant: 0,
            core_slot: 0,
            seq_start: 0,
            seq_end: 0,
            payload_len: 0,
            next_in_conn: RPC_NONE_U16,
        }
    }
}

/// Up to 8,192 × 256 B sequential RPC retransmit ring with intrusive
/// per-connection FIFO links (`1..=RPC_MAX_PIPE_FLIGHT` flights per connection)
/// and a 1 KiB live bitmap. Starts with an L2-resident 1,024-slot active window
/// (`~280 KiB` working set) and doubles infallibly (`1024 -> 2048 -> 4096 -> 8192`)
/// on demand under pipelined wrap.
///
/// Closed-loop single-flight replies (`head == tail`, `in_flight == 0`) allocate
/// sequentially and retire in 4 instructions without touching `owners`; multi-
/// flight pipelined replies link onto `fifo.tail`, retire in O(acked) on
/// cumulative ACKs, and hand off atomically via [`RpcFlightSlice`] on fallback,
/// wrap eviction, or O(1) oldest-bit PTO timeout.
pub(crate) struct RpcRetxRing {
    /// 1 KiB bitmap of live unacknowledged TX slots.
    live_bitmap: [u64; RPC_RETX_BITMAP_WORDS],
    /// Active power-of-two ring mask (`RPC_RETX_INIT_SLOTS - 1` .. `RPC_RETX_SLOTS - 1`).
    active_mask: usize,
    /// Monotonic sequence number of the oldest possibly-live slot.
    head_seq: u32,
    /// Monotonic sequence number of the next slot to allocate.
    tail_seq: u32,
    /// Exact count of set bits in `live_bitmap` (`0..=active_cap()`).
    live_count: u16,
    /// Whether an in-flight cold->fast re-graduation inserted slots whose
    /// `tx_instant` may precede earlier slots up to `out_of_order_until_seq`.
    has_out_of_order_tx: bool,
    out_of_order_until_seq: u32,
    /// Metadata and intrusive per-connection FIFO links, indexed by `seq & active_mask`.
    owners: Box<[RetxOwner; RPC_RETX_SLOTS]>,
    /// Saved unacked reply payloads, indexed by `seq & active_mask`.
    payloads: Box<[[u8; RPC_RETX_SLOT_BYTES]; RPC_RETX_SLOTS]>,
}

impl RpcRetxRing {
    pub(crate) fn try_new() -> Result<Self> {
        let mut owners_vec = Vec::new();
        owners_vec
            .try_reserve_exact(RPC_RETX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        owners_vec.resize(RPC_RETX_SLOTS, RetxOwner::default());
        let owners: Box<[RetxOwner; RPC_RETX_SLOTS]> = owners_vec
            .into_boxed_slice()
            .try_into()
            .expect("exact owners length");

        let mut payloads_vec = Vec::new();
        payloads_vec
            .try_reserve_exact(RPC_RETX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        payloads_vec.resize(RPC_RETX_SLOTS, [0u8; RPC_RETX_SLOT_BYTES]);
        let payloads: Box<[[u8; RPC_RETX_SLOT_BYTES]; RPC_RETX_SLOTS]> = payloads_vec
            .into_boxed_slice()
            .try_into()
            .expect("exact payloads length");

        Ok(Self {
            live_bitmap: [0u64; RPC_RETX_BITMAP_WORDS],
            active_mask: RPC_RETX_INIT_SLOTS - 1,
            head_seq: 0,
            tail_seq: 0,
            live_count: 0,
            has_out_of_order_tx: false,
            out_of_order_until_seq: 0,
            owners,
            payloads,
        })
    }

    #[inline(always)]
    pub(crate) fn active_cap(&self) -> usize {
        self.active_mask + 1
    }

    #[inline(always)]
    pub(crate) fn live_count(&self) -> u16 {
        self.live_count
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn next_slot(&self) -> u16 {
        ((self.tail_seq as usize) & self.active_mask) as u16
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn is_live(&self, slot: u16) -> bool {
        let idx = usize::from(slot);
        if idx >= self.active_cap() {
            return false;
        }
        (self.live_bitmap[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    /// Exact number of guaranteed-free sequential slots starting at `tail_seq`
    /// without colliding with any live slot.
    #[inline]
    pub(crate) fn free_tail_run(&mut self) -> usize {
        let _ = self.advance_head_to_oldest();
        let used = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        self.active_cap().saturating_sub(used)
    }

    /// Record that slots just appended up to `tail_seq` may have `tx_instant`
    /// older than previously allocated live slots (cold->fast re-graduation).
    #[inline]
    pub(crate) fn note_out_of_order_tx(&mut self) {
        self.has_out_of_order_tx = true;
        self.out_of_order_until_seq = self.tail_seq;
    }

    /// Double the active ring window (`1024 -> 2048 -> 4096 -> 8192`) in place
    /// with zero heap reallocation, preserving `head_seq`, `tail_seq`, exact
    /// FIFO links, payloads, and `tx_instant`s. Guarantees `next_slot_occupied()`
    /// becomes `None` whenever it returns `true`.
    #[cold]
    #[inline(never)]
    pub(crate) fn expand_active_window(&mut self, conn_tx_fifo: &mut [ConnTxFifo]) -> bool {
        let old_cap = self.active_mask + 1;
        if old_cap >= RPC_RETX_SLOTS {
            return false;
        }
        let new_cap = old_cap * 2;
        let old_mask = self.active_mask;
        let new_mask = new_cap - 1;
        if self.live_count == 0 {
            self.head_seq = self.tail_seq;
            self.active_mask = new_mask;
            return true;
        }
        let _ = self.advance_head_to_oldest();
        let span = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        debug_assert!(span <= old_cap);
        let mut remap = [RPC_NONE_U16; RPC_RETX_SLOTS / 2];
        for (i, entry) in remap[..old_cap].iter_mut().enumerate() {
            *entry = i as u16;
        }
        let (lo_payloads, hi_payloads) = self.payloads.split_at_mut(old_cap);
        let mut any_moved = false;
        for off in 0..span {
            let seq = self.head_seq.wrapping_add(off as u32);
            let old_idx = (seq as usize) & old_mask;
            let old_word = old_idx >> 6;
            let old_bit = 1u64 << (old_idx & 63);
            if (self.live_bitmap[old_word] & old_bit) == 0 {
                continue;
            }
            if (seq as usize) & old_cap != 0 {
                let new_idx = old_idx + old_cap;
                self.live_bitmap[old_word] &= !old_bit;
                self.live_bitmap[new_idx >> 6] |= 1u64 << (new_idx & 63);
                let owner = self.owners[old_idx];
                self.owners[new_idx] = owner;
                let len = usize::from(owner.payload_len);
                hi_payloads[old_idx][..len].copy_from_slice(&lo_payloads[old_idx][..len]);
                remap[old_idx] = new_idx as u16;
                any_moved = true;
            }
        }
        if any_moved {
            for off in 0..span {
                let seq = self.head_seq.wrapping_add(off as u32);
                let idx = (seq as usize) & new_mask;
                if (self.live_bitmap[idx >> 6] & (1u64 << (idx & 63))) == 0 {
                    continue;
                }
                let next = self.owners[idx].next_in_conn;
                if next != RPC_NONE_U16 {
                    self.owners[idx].next_in_conn = remap[usize::from(next)];
                }
            }
            for fifo in conn_tx_fifo.iter_mut() {
                if fifo.head != RPC_NONE_U16 {
                    fifo.head = remap[usize::from(fifo.head)];
                    fifo.tail = remap[usize::from(fifo.tail)];
                }
            }
        }
        self.active_mask = new_mask;
        true
    }

    /// If the next sequential ring slot is still live (wrap collision), returns
    /// the owning `core_slot` so the caller can expand or evict that connection's
    /// entire FIFO cleanly BEFORE mutating `HotRpcConn`.
    #[inline(always)]
    pub(crate) fn next_slot_occupied(&self) -> Option<u32> {
        let idx = (self.tail_seq as usize) & self.active_mask;
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        if (self.live_bitmap[word] & mask) != 0 {
            Some(self.owners[idx].core_slot)
        } else {
            None
        }
    }

    /// Retire one acknowledged TX slot in 4 instructions.
    #[inline(always)]
    pub(crate) fn retire(&mut self, slot: u16) {
        if slot == RPC_NONE_U16 {
            return;
        }
        let idx = usize::from(slot);
        debug_assert!(idx < self.active_cap());
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        let prev = self.live_bitmap[word];
        if (prev & mask) != 0 {
            self.live_bitmap[word] = prev & !mask;
            self.live_count -= 1;
            if self.live_count == 0 {
                self.head_seq = self.tail_seq;
                self.has_out_of_order_tx = false;
            }
        }
    }

    /// Retire all FIFO slots of a connection acknowledged by cumulative `acked_to`.
    ///
    /// On the closed-loop single-flight common path (`in_flight_segs == 0 &&
    /// fifo.head == fifo.tail`), clears the single live bit in 4 instructions
    /// without touching `owners`.
    #[inline(always)]
    pub(crate) fn retire_conn_acked(
        &mut self,
        fifo: &mut ConnTxFifo,
        acked_to: u32,
        in_flight_segs: u16,
    ) {
        let head = fifo.head;
        if head == RPC_NONE_U16 {
            return;
        }
        if in_flight_segs == 0 && head == fifo.tail {
            fifo.head = RPC_NONE_U16;
            fifo.tail = RPC_NONE_U16;
            self.retire(head);
            return;
        }
        self.retire_conn_acked_multi(fifo, acked_to);
    }

    #[inline]
    fn retire_conn_acked_multi(&mut self, fifo: &mut ConnTxFifo, acked_to: u32) {
        let mut cur = fifo.head;
        while cur != RPC_NONE_U16 {
            let idx = usize::from(cur);
            let owner = self.owners[idx];
            if (acked_to.wrapping_sub(owner.seq_end) as i32) >= 0 {
                let next = owner.next_in_conn;
                self.owners[idx].next_in_conn = RPC_NONE_U16;
                self.retire(cur);
                cur = next;
            } else {
                // Rare partial ACK within a segment: trim the already-acked
                // prefix in place so `fifo.head` stays contiguous with
                // `hot.snd_una` for `rpc_inject_fast_flights`.
                let partial = acked_to.wrapping_sub(owner.seq_start) as i32;
                if partial > 0 {
                    let delta = partial as usize;
                    let len = usize::from(owner.payload_len);
                    debug_assert!(delta < len);
                    if delta < len {
                        self.payloads[idx].copy_within(delta..len, 0);
                        self.owners[idx].seq_start = acked_to;
                        self.owners[idx].payload_len = (len - delta) as u16;
                    }
                }
                break;
            }
        }
        fifo.head = cur;
        if cur == RPC_NONE_U16 {
            fifo.tail = RPC_NONE_U16;
        }
    }

    /// Allocate the next sequential slot (must be unoccupied — checked via
    /// [`Self::next_slot_occupied`] beforehand), copy `payload`, and append to
    /// `fifo`.
    #[inline(always)]
    pub(crate) fn alloc_slot_for_conn(
        &mut self,
        fifo: &mut ConnTxFifo,
        core_slot: u32,
        tx_instant: Instant,
        seq_start: u32,
        seq_end: u32,
        payload: &[u8],
    ) -> u16 {
        debug_assert!(payload.len() <= RPC_RETX_SLOT_BYTES);
        let active_mask = self.active_mask;
        let active_cap = active_mask + 1;
        let idx = (self.tail_seq as usize) & active_mask;
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        debug_assert!((self.live_bitmap[word] & mask) == 0);
        // Maintain unbreakable `tail_seq - head_seq <= active_cap` invariant
        // even when slots are retired out of order before wrap.
        if self.tail_seq.wrapping_sub(self.head_seq) >= active_cap as u32 {
            self.head_seq = self.tail_seq.wrapping_sub(active_cap as u32 - 1);
        }
        copy_small_payload(&mut self.payloads[idx], payload);
        self.owners[idx] = RetxOwner {
            tx_instant,
            core_slot,
            seq_start,
            seq_end,
            payload_len: payload.len() as u16,
            next_in_conn: RPC_NONE_U16,
        };
        self.live_bitmap[word] |= mask;
        self.live_count += 1;
        self.tail_seq = self.tail_seq.wrapping_add(1);
        debug_assert!(self.tail_seq.wrapping_sub(self.head_seq) <= active_cap as u32);
        let slot = idx as u16;
        if fifo.head == RPC_NONE_U16 {
            fifo.head = slot;
            fifo.tail = slot;
        } else {
            self.owners[usize::from(fifo.tail)].next_in_conn = slot;
            fifo.tail = slot;
        }
        slot
    }

    /// Non-destructively peek the sole live slot when `fifo` holds a single
    /// live flight (`head == tail`).
    #[inline]
    pub(crate) fn peek_single_slot(&self, fifo: &ConnTxFifo) -> Option<u16> {
        let head = fifo.head;
        (head != RPC_NONE_U16 && head == fifo.tail).then_some(head)
    }

    /// Non-destructively collect all live slots in `fifo` in exact FIFO order
    /// into `out_slots`. Call [`Self::commit_detach_conn_fifo`] only after
    /// `Endpoint::rpc_inject_fast_flights` confirms `true`.
    pub(crate) fn collect_conn_fifo(&self, fifo: &ConnTxFifo, out_slots: &mut Vec<u16>) {
        out_slots.clear();
        let mut cur = fifo.head;
        while cur != RPC_NONE_U16 {
            out_slots.push(cur);
            cur = self.owners[usize::from(cur)].next_in_conn;
        }
    }

    /// Commit-detach and retire a single-flight `fifo` after
    /// `Endpoint::rpc_inject_fast_flights` confirmed `true`.
    #[inline]
    pub(crate) fn commit_detach_single_slot(&mut self, fifo: &mut ConnTxFifo, slot: u16) {
        debug_assert_eq!(fifo.head, slot);
        debug_assert_eq!(fifo.tail, slot);
        fifo.head = RPC_NONE_U16;
        fifo.tail = RPC_NONE_U16;
        self.owners[usize::from(slot)].next_in_conn = RPC_NONE_U16;
        self.retire(slot);
    }

    /// Commit-detach and retire all live slots in `fifo` after
    /// `Endpoint::rpc_inject_fast_flights` confirmed `true` (or on `abort()`).
    pub(crate) fn commit_detach_conn_fifo(&mut self, fifo: &mut ConnTxFifo) {
        let mut cur = fifo.head;
        fifo.head = RPC_NONE_U16;
        fifo.tail = RPC_NONE_U16;
        while cur != RPC_NONE_U16 {
            let idx = usize::from(cur);
            let next = self.owners[idx].next_in_conn;
            self.owners[idx].next_in_conn = RPC_NONE_U16;
            self.retire(cur);
            cur = next;
        }
    }

    /// Non-destructively collect the unique `core_slot`s of all live slots
    /// currently in the ring.
    pub(crate) fn collect_live_core_slots(&self, out: &mut Vec<u32>) {
        out.clear();
        if self.live_count == 0 {
            return;
        }
        let active_mask = self.active_mask;
        let mut dist = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        let mut pos = (self.head_seq as usize) & active_mask;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let step = (64 - bit_off).min(dist);
            let mask = if step == 64 {
                u64::MAX
            } else {
                (1u64 << step) - 1
            };
            let mut bits = (self.live_bitmap[word_idx] >> bit_off) & mask;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (pos + tz) & active_mask;
                let cs = self.owners[idx].core_slot;
                if out.last().copied() != Some(cs) {
                    out.push(cs);
                }
            }
            pos = (pos + step) & active_mask;
            dist -= step;
        }
        if out.len() > 1 {
            out.sort_unstable();
            out.dedup();
        }
    }

    /// Zero-allocation detach when `fifo` holds a single live flight (unit tests).
    #[cfg(test)]
    #[inline]
    pub(crate) fn detach_single_slot(&mut self, fifo: &mut ConnTxFifo) -> Option<u16> {
        let head = self.peek_single_slot(fifo)?;
        self.commit_detach_single_slot(fifo, head);
        Some(head)
    }

    /// Detach and retire all live slots in `fifo` (unit tests).
    #[cfg(test)]
    pub(crate) fn detach_conn_fifo(&mut self, fifo: &mut ConnTxFifo, out_slots: &mut Vec<u16>) {
        self.collect_conn_fifo(fifo, out_slots);
        self.commit_detach_conn_fifo(fifo);
    }

    /// Borrow one detached slot as an [`RpcFlightSlice`] for `rpc_inject_fast_flights`.
    #[inline(always)]
    pub(crate) fn flight_slice(&self, slot: u16) -> RpcFlightSlice<'_> {
        let idx = usize::from(slot);
        let owner = self.owners[idx];
        RpcFlightSlice {
            seq_start: owner.seq_start,
            seq_end: owner.seq_end,
            payload: &self.payloads[idx][..usize::from(owner.payload_len)],
            tx_instant: owner.tx_instant,
        }
    }

    /// Read-only O(1) amortized lookup of the oldest live slot's `tx_instant`.
    #[cfg(test)]
    #[inline]
    pub(crate) fn oldest_live_tx_instant(&self) -> Option<Instant> {
        self.oldest_live_entry().map(|(_, tx_instant)| tx_instant)
    }

    /// Read-only O(1) amortized lookup of `(core_slot, tx_instant)` for the
    /// oldest live slot.
    #[inline]
    pub(crate) fn oldest_live_entry(&self) -> Option<(u32, Instant)> {
        if self.live_count == 0 {
            return None;
        }
        let active_mask = self.active_mask;
        let mut dist = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        let mut pos = (self.head_seq as usize) & active_mask;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let shifted = self.live_bitmap[word_idx] >> bit_off;
            if shifted != 0 {
                let tz = shifted.trailing_zeros() as usize;
                if tz < dist {
                    let idx = (pos + tz) & active_mask;
                    let owner = self.owners[idx];
                    return Some((owner.core_slot, owner.tx_instant));
                }
            }
            let step = (64 - bit_off).min(dist);
            pos = (pos + step) & active_mask;
            dist -= step;
        }
        None
    }

    /// O(1) amortized pre-check for whether the oldest live slot has reached
    /// `pto_ticks` (or an out-of-order re-graduated slot may be present).
    #[inline(always)]
    pub(crate) fn oldest_reached_floor(&mut self, now: Instant, pto_ticks: u64) -> bool {
        let Some(oldest_idx) = self.advance_head_to_oldest() else {
            return false;
        };
        if self.has_out_of_order_tx {
            return true;
        }
        now.saturating_sub(self.owners[usize::from(oldest_idx)].tx_instant) >= pto_ticks
    }

    /// Cold scan over all live slots whose age meets `pto_ticks`, skipping
    /// `skip(core_slot)` and consecutive duplicate `core_slot`s. Calls
    /// `visit(core_slot)` for each candidate (returning `false` stops early).
    /// Returns the earliest `tx_instant + pto_ticks` of any non-expired live
    /// slot encountered.
    #[cold]
    #[inline(never)]
    pub(crate) fn scan_floor_expired(
        &self,
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
        mut visit: impl FnMut(u32) -> bool,
    ) -> Option<Instant> {
        if self.live_count == 0 {
            return None;
        }
        let active_mask = self.active_mask;
        let mut dist = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        let mut cur_seq = self.head_seq;
        let mut pos = (cur_seq as usize) & active_mask;
        let mut last_visited = u32::MAX;
        let mut earliest_future: Option<Instant> = None;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let step = (64 - bit_off).min(dist);
            let mask = if step == 64 {
                u64::MAX
            } else {
                (1u64 << step) - 1
            };
            let mut bits = (self.live_bitmap[word_idx] >> bit_off) & mask;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (pos + tz) & active_mask;
                let seq = cur_seq.wrapping_add(tz as u32);
                let owner = self.owners[idx];
                if now.saturating_sub(owner.tx_instant) < pto_ticks {
                    let due = owner.tx_instant.saturating_add(pto_ticks);
                    earliest_future = Some(match earliest_future {
                        Some(prev) => prev.min(due),
                        None => due,
                    });
                    if !self.has_out_of_order_tx
                        || (seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0
                    {
                        return earliest_future;
                    }
                    continue;
                }
                if owner.core_slot == last_visited {
                    continue;
                }
                last_visited = owner.core_slot;
                if skip(owner.core_slot) {
                    continue;
                }
                if !visit(owner.core_slot) {
                    return None;
                }
            }
            cur_seq = cur_seq.wrapping_add(step as u32);
            pos = (pos + step) & active_mask;
            dist -= step;
        }
        earliest_future
    }

    /// Cold scan over all live slots computing the earliest exact promotion
    /// deadline via `deadline_for(core_slot, slot_tx_instant)`.
    #[cold]
    #[inline(never)]
    pub(crate) fn earliest_exact_deadline(
        &self,
        mut deadline_for: impl FnMut(u32, Instant) -> Option<Instant>,
    ) -> Option<Instant> {
        if self.live_count == 0 {
            return None;
        }
        let active_mask = self.active_mask;
        let mut dist = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        let mut pos = (self.head_seq as usize) & active_mask;
        let mut last_cs = u32::MAX;
        let mut best: Option<Instant> = None;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let step = (64 - bit_off).min(dist);
            let mask = if step == 64 {
                u64::MAX
            } else {
                (1u64 << step) - 1
            };
            let mut bits = (self.live_bitmap[word_idx] >> bit_off) & mask;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (pos + tz) & active_mask;
                let owner = self.owners[idx];
                if owner.core_slot == last_cs {
                    continue;
                }
                last_cs = owner.core_slot;
                if let Some(d) = deadline_for(owner.core_slot, owner.tx_instant) {
                    best = Some(match best {
                        Some(prev) => prev.min(d),
                        None => d,
                    });
                }
            }
            pos = (pos + step) & active_mask;
            dist -= step;
        }
        best
    }

    /// Advance `head_seq` to the oldest live bit in O(1) amortized time using
    /// 64-bit `trailing_zeros`.
    #[inline(always)]
    fn advance_head_to_oldest(&mut self) -> Option<u16> {
        if self.live_count == 0 {
            self.head_seq = self.tail_seq;
            self.has_out_of_order_tx = false;
            return None;
        }
        let active_mask = self.active_mask;
        let mut dist = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        let mut pos = (self.head_seq as usize) & active_mask;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let shifted = self.live_bitmap[word_idx] >> bit_off;
            if shifted != 0 {
                let tz = shifted.trailing_zeros() as usize;
                if tz < dist {
                    self.head_seq = self.head_seq.wrapping_add(tz as u32);
                    if self.has_out_of_order_tx
                        && (self.head_seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0
                    {
                        self.has_out_of_order_tx = false;
                    }
                    return Some(((pos + tz) & active_mask) as u16);
                }
            }
            let step = (64 - bit_off).min(dist);
            self.head_seq = self.head_seq.wrapping_add(step as u32);
            pos = (pos + step) & active_mask;
            dist -= step;
        }
        debug_assert_eq!(self.live_count, 0);
        None
    }

    /// Peek `(core_slot, ring_slot)` if the oldest live slot's elapsed time
    /// since `tx_instant` meets or exceeds `pto_ticks`. The caller retires the
    /// owning connection's entire FIFO atomically via `rpc_inject_fast_flights`.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn peek_timed_out(&mut self, now: Instant, pto_ticks: u64) -> Option<(u32, u16)> {
        self.peek_timed_out_skipping(now, pto_ticks, |_| false)
    }

    /// Like `peek_timed_out`, keeping the exact O(1) oldest-bit fast path when
    /// the oldest live slot is not skipped, and scanning forward only past
    /// connections whose handoff is already pending (`skip(core_slot) == true`)
    /// so blocked handoffs neither spin nor head-of-line block other connections.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn peek_timed_out_skipping(
        &mut self,
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
    ) -> Option<(u32, u16)> {
        let oldest_idx = self.advance_head_to_oldest()?;
        let owner = self.owners[usize::from(oldest_idx)];
        if now.saturating_sub(owner.tx_instant) < pto_ticks && !self.has_out_of_order_tx {
            return None;
        }
        if now.saturating_sub(owner.tx_instant) >= pto_ticks && !skip(owner.core_slot) {
            return Some((owner.core_slot, oldest_idx));
        }
        self.peek_timed_out_scan_after_head(now, pto_ticks, skip)
    }

    #[cfg(test)]
    #[cold]
    #[inline(never)]
    fn peek_timed_out_scan_after_head(
        &self,
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
    ) -> Option<(u32, u16)> {
        let total = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        if total <= 1 {
            return None;
        }
        let active_mask = self.active_mask;
        let mut dist = total - 1;
        let mut cur_seq = self.head_seq.wrapping_add(1);
        let mut pos = (cur_seq as usize) & active_mask;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let step = (64 - bit_off).min(dist);
            let mask = if step == 64 {
                u64::MAX
            } else {
                (1u64 << step) - 1
            };
            let mut bits = (self.live_bitmap[word_idx] >> bit_off) & mask;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (pos + tz) & active_mask;
                let seq = cur_seq.wrapping_add(tz as u32);
                let owner = self.owners[idx];
                if now.saturating_sub(owner.tx_instant) < pto_ticks {
                    if !self.has_out_of_order_tx
                        || (seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0
                    {
                        return None;
                    }
                    continue;
                }
                if !skip(owner.core_slot) {
                    return Some((owner.core_slot, idx as u16));
                }
            }
            cur_seq = cur_seq.wrapping_add(step as u32);
            pos = (pos + step) & active_mask;
            dist -= step;
        }
        None
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DelayedAckEntry {
    due_at: Instant,
    core_slot: u32,
}

/// 2,048-slot per-connection delayed-ACK tracker with a 256 B L1D live bitmap
/// and cached O(1) earliest-deadline tracking (`min_due_at` / `min_slot`).
/// Each unreplied fast-RX connection records its own exact `due_at` from
/// `Endpoint::rpc_delayed_ack_us(slot)`, preventing head-of-line blocking
/// across heterogeneous adaptive ATOs and feeding `Network::timer_deadline()`.
pub(crate) struct RpcDelayedAckRing {
    live_bitmap: [u64; RPC_DELACK_BITMAP_WORDS],
    entries: Box<[DelayedAckEntry; RPC_DELACK_SLOTS]>,
    tail: usize,
    live_count: usize,
    min_due_at: Instant,
    min_slot: u16,
}

impl RpcDelayedAckRing {
    pub(crate) fn try_new() -> Result<Self> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(RPC_DELACK_SLOTS)
            .map_err(|_| Error::Capacity)?;
        entries.resize(RPC_DELACK_SLOTS, DelayedAckEntry::default());
        let entries: Box<[DelayedAckEntry; RPC_DELACK_SLOTS]> = entries
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            live_bitmap: [0; RPC_DELACK_BITMAP_WORDS],
            entries,
            tail: 0,
            live_count: 0,
            min_due_at: Instant::MAX,
            min_slot: RPC_NONE_U16,
        })
    }

    #[inline(always)]
    pub(crate) fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline(always)]
    pub(crate) fn earliest_deadline(&self) -> Option<Instant> {
        (self.live_count != 0).then_some(self.min_due_at)
    }

    #[cold]
    #[inline(never)]
    fn recompute_min(&mut self) {
        let mut best_due = Instant::MAX;
        let mut best_slot = RPC_NONE_U16;
        for (word_idx, &word_val) in self.live_bitmap.iter().enumerate() {
            let mut bits = word_val;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (word_idx << 6) | tz;
                let due = self.entries[idx].due_at;
                if due < best_due || (due == best_due && best_slot == RPC_NONE_U16) {
                    best_due = due;
                    best_slot = idx as u16;
                }
            }
        }
        self.min_due_at = best_due;
        self.min_slot = best_slot;
    }

    #[inline(always)]
    pub(crate) fn retire(&mut self, slot: u16) {
        let idx = usize::from(slot);
        debug_assert!(idx < RPC_DELACK_SLOTS);
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.live_bitmap[word] & bit) != 0 {
            self.live_bitmap[word] &= !bit;
            self.live_count -= 1;
            if self.live_count == 0 {
                self.min_due_at = Instant::MAX;
                self.min_slot = RPC_NONE_U16;
            } else if slot == self.min_slot {
                self.recompute_min();
            }
        }
    }

    #[inline]
    pub(crate) fn arm(&mut self, core_slot: u32, due_at: Instant, mut on_evict: impl FnMut(u32)) -> u16 {
        let idx = self.tail & RPC_DELACK_MASK;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        let mut evicted_min = false;
        if (self.live_bitmap[word] & bit) != 0 {
            core::hint::cold_path();
            self.live_bitmap[word] &= !bit;
            self.live_count -= 1;
            evicted_min = idx as u16 == self.min_slot;
            let evicted = self.entries[idx].core_slot;
            on_evict(evicted);
        }
        self.entries[idx] = DelayedAckEntry { due_at, core_slot };
        self.live_bitmap[word] |= bit;
        self.live_count += 1;
        self.tail = self.tail.wrapping_add(1);
        if evicted_min {
            self.recompute_min();
        } else if self.live_count == 1 || due_at < self.min_due_at {
            self.min_due_at = due_at;
            self.min_slot = idx as u16;
        }
        idx as u16
    }

    #[inline(always)]
    pub(crate) fn pop_due(&mut self, now: Instant) -> Option<(u32, u16)> {
        if self.live_count == 0 || now < self.min_due_at {
            return None;
        }
        let slot = self.min_slot;
        let core_slot = self.entries[usize::from(slot)].core_slot;
        self.retire(slot);
        Some((core_slot, slot))
    }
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
/// cache misses in `drive_rpc_fast`.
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
/// `try_read_fast_rx` and `try_write_rpc_fast`.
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
    /// Active slot in `RpcBurstState::pending_tx_{meta,bufs}` (`0..64`), or `u8::MAX`.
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

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ActiveFastRx {
    pub(crate) conn_slot: u32,
    pub(crate) core_slot: u32,
}

/// Reusable per-connection FIFO overflow queue of owned unread fast-RX frames
/// (always strictly older than `fast_rx_slots[conn_slot]`).
///
/// Tracks exact unread byte count and pinned frame truesize so pipelined
/// `try_write_rpc_fast` / `rpc_tx_pure_ack_pipelined` compute bit-exact
/// `select_receive_window` while staying on `RPC_FAST_OK`.
#[derive(Default)]
pub(crate) struct PendingFastRx {
    pub(crate) frames: VecDeque<RxFrame>,
    pub(crate) bytes: usize,
    pub(crate) truesize: u32,
}

impl PendingFastRx {
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    #[inline(always)]
    pub(crate) fn push_back(&mut self, frame: RxFrame) {
        self.bytes += frame.len();
        self.truesize = self
            .truesize
            .saturating_add(frame.truesize().min(u32::MAX as usize) as u32);
        self.frames.push_back(frame);
    }

    #[inline(always)]
    pub(crate) fn pop_front(&mut self) -> Option<RxFrame> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.len();
        self.truesize = self
            .truesize
            .saturating_sub(frame.truesize().min(u32::MAX as usize) as u32);
        Some(frame)
    }

    #[inline]
    pub(crate) fn clear(&mut self) -> bool {
        let had = !self.frames.is_empty();
        self.frames.clear();
        self.bytes = 0;
        self.truesize = 0;
        had
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn drain_to_options(&mut self) -> Vec<Option<RxFrame>> {
        let mut out = Vec::with_capacity(self.frames.len());
        while let Some(frame) = self.frames.pop_front() {
            out.push(Some(frame));
        }
        self.bytes = 0;
        self.truesize = 0;
        out
    }
}

/// Per-network state for the Tier A atomic RPC burst bypass.
pub(crate) struct RpcBurstState {
    pub(crate) retx_ring: RpcRetxRing,
    /// Per-`core_slot` intrusive FIFO of live `RpcRetxRing` slots (`1..=RPC_MAX_PIPE_FLIGHT`).
    pub(crate) conn_tx_fifo: Vec<ConnTxFifo>,
    /// O(1) delayed-ACK tracker for fast-RX requests awaiting a reply.
    pub(crate) delack_ring: RpcDelayedAckRing,
    /// Current live `RpcDelayedAckRing` slot per endpoint `core_slot`, or `RPC_NONE_U16`.
    pub(crate) conn_delack_slot: Vec<u16>,
    /// Flat 32 B `core_slot -> native` hot side table (A1).
    pub(crate) core_to_native: Vec<FastCoreMeta>,
    /// Flat 32 B `native_slot -> core` hot side table (A1).
    pub(crate) native_to_core: Vec<FastNativeMeta>,
    /// Active hardware `rte_flow` MARK handle per endpoint `core_slot` (0 = none, A6).
    pub(crate) conn_flow_mark: Vec<u64>,
    /// Count of nonzero entries currently in `conn_flow_mark`.
    pub(crate) flow_marks_live: usize,
    /// Per-`core_slot` egress epoch for which `host.rpc_prepare_fast_egress`
    /// already published `neigh_id` to `endpoint` (0 = unprepared / invalidated).
    pub(crate) conn_egress_epoch: Vec<u32>,
    /// Per-`core_slot` graduation and handoff flags (`RPC_CONN_SMALL_SEEN`,
    /// `RPC_CONN_FLOW_MARK_TRIED`, `RPC_CONN_HANDOFF_*`).
    pub(crate) conn_rpc_flags: Vec<u8>,
    /// Connections whose cold handoff (`rpc_inject_fast_flights` or
    /// `rpc_inject_unread_rx_batch`) failed due to memory pressure and must be
    /// retried non-destructively before cold ingress/writes proceed.
    pub(crate) handoff_pending_conns: Vec<u32>,
    /// Monotonic nonzero epoch of `Host::rpc_egress_table()`; bumped on invalidation.
    pub(crate) egress_epoch: u32,
    /// Runtime enable flag controlled by `set_rpc_fast_config(RpcFastConfig::enabled)`.
    pub(crate) enabled: bool,
    /// Latched `true` on the first `drive_rpc_fast` or `try_write_rpc_fast` call
    /// while `enabled` is true. Stays `false` on normal `Network::drive` workloads
    /// (`NTCP_RPC_FAST=0`) so slow paths pay zero graduation/sync overhead.
    pub(crate) burst_active: bool,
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
    /// during the current burst so `finish_rpc_rx_burst` skips ACK handling (A3).
    pub(crate) burst_replied_mask: u32,
    /// Bitmask of `active_fast_rx` indices that require an immediate fast pure
    /// ACK (RFC 5681 §4.2) at `finish_rpc_rx_burst` if unreplied.
    pub(crate) burst_immediate_ack_mask: u32,
    /// Owned unread fast-RX overflow queues per native `conn_slot` (strictly
    /// older than `fast_rx_slots[conn_slot]` and drained ahead of cold `RxQueue`).
    pub(crate) pending_fast_rx: Vec<PendingFastRx>,
    /// Number of non-empty queues currently in `pending_fast_rx`.
    pub(crate) pending_fast_rx_count: usize,
    /// Replies staged via `transmit_rpc_copy_staged` since the last flush.
    pub(crate) tx_staged_since_flush: usize,
    /// Auto-flush threshold in staged replies (`1..=32`, default 8).
    pub(crate) tx_flush_threshold: usize,
    /// Whether `Host::rpc_egress_table()` validated clean at burst entry (A4).
    pub(crate) egress_valid: bool,
    /// Whether the backend accepts `RpcTxFlags::ipv4_checksum_offload = true`.
    /// Starts `true` when TX TCP checksum offload is on; latches `false` on `Unsupported`.
    pub(crate) tx_ipv4_offload: bool,
    /// Multi-connection per-turn fast-TX coalescing pool (`192 × 1,460 B` boxed
    /// so idle-direct workloads like `closed-c128` never touch a single byte).
    /// Accumulates pipelined writes (`hot.has_flight()`) across round-robin
    /// connection switches until full MSS, `finish_rpc_rx_burst`, or a per-conn
    /// slow boundary (pin-and-bypass when all 192 slots are occupied so active
    /// slots never FIFO-thrash).
    pub(crate) pending_tx_mask: [u64; RPC_PENDING_TX_WORDS],
    pub(crate) pending_tx_live: u8,
    pub(crate) pending_tx_meta: Box<[PendingTxMeta]>,
    pub(crate) pending_tx_bufs: Box<[[u8; RPC_RETX_SLOT_BYTES]]>,
    /// Cached per-`core_slot` send buffer capacity for lockless coalescing
    /// window pre-validation without touching cold `Connection` state.
    pub(crate) conn_send_cap: Vec<u32>,
    /// Rare cold OOM spill for committed coalesced TX bytes whose defensive
    /// cold write hit `WouldBlock` / `NoMemory`, drained atomically in
    /// `sync_conn_fast_state_to_cold_at` right after `conn_tx_fifo` injection.
    pub(crate) pending_tx_spill: Vec<(ConnId, u32, Box<[u8]>)>,
    /// Persistent lazily-allocated scratch buffers reused across
    /// `try_graduate_with_cold_flights` calls (zero per-call `malloc`/`memset`/`free`).
    pub(crate) extract_flights_scratch: Vec<RpcExtractedFlight>,
    pub(crate) extract_payload_scratch: Vec<u8>,
    /// Minimum PTO threshold (microseconds) for the O(1) FIFO oldest-bit check.
    pub(crate) min_pto_us: u32,
    /// Cached backend fixed RX frame truesize (`0` = use payload length).
    pub(crate) rx_frame_truesize: u32,
    /// Earliest instant at which a deferred `RpcRetxRing` PTO scan must re-run
    /// (prevents per-burst scanning while a healthy pipelined flow holds >40ms flights).
    pub(crate) pto_deferred_until: Instant,
    /// Cumulative cold-path eviction/promotion/flow-mark/fallback counters.
    pub(crate) stats: RpcFastStats,
    /// Cached `[base, next)` window for `burst_ts_tick` to avoid per-reply `u64` division.
    cached_ts_base: Instant,
    cached_ts_next: Instant,
    cached_ts_tick: u32,
    /// Cached `[base, next)` window for `burst_now_us`.
    cached_us_base: Instant,
    cached_us_next: Instant,
    cached_now_us: u32,
}

impl RpcBurstState {
    pub(crate) fn try_new(
        max_connections: usize,
        conn_cfg: &ntcp::ConnectionConfig,
        default_min_pto_us: u32,
        rx_frame_truesize: u32,
    ) -> Result<Self> {
        let tx_ipv4_offload = conn_cfg.tcp_checksum_offload;
        let retx_ring = RpcRetxRing::try_new()?;
        let delack_ring = RpcDelayedAckRing::try_new()?;
        let mut conn_tx_fifo = Vec::new();
        conn_tx_fifo
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_tx_fifo.resize(max_connections, ConnTxFifo::default());

        let mut conn_delack_slot = Vec::new();
        conn_delack_slot
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_delack_slot.resize(max_connections, RPC_NONE_U16);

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

        let mut conn_rpc_flags = Vec::new();
        conn_rpc_flags
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_rpc_flags.resize(max_connections, 0u8);

        let mut fast_rx_slots = Vec::new();
        fast_rx_slots
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        fast_rx_slots.resize(max_connections, FastRxSlot::default());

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
            .try_reserve_exact(RPC_PENDING_TX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        pending_tx_meta.resize(RPC_PENDING_TX_SLOTS, PendingTxMeta::default());

        let mut pending_tx_bufs = Vec::new();
        pending_tx_bufs
            .try_reserve_exact(RPC_PENDING_TX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        pending_tx_bufs.resize(RPC_PENDING_TX_SLOTS, [0u8; RPC_RETX_SLOT_BYTES]);

        Ok(Self {
            retx_ring,
            conn_tx_fifo,
            delack_ring,
            conn_delack_slot,
            core_to_native,
            native_to_core,
            conn_flow_mark,
            flow_marks_live: 0,
            conn_egress_epoch,
            conn_rpc_flags,
            handoff_pending_conns: Vec::new(),
            egress_epoch: 1,
            enabled: true,
            burst_active: false,
            fast_rx_slots,
            active_fast_rx: [ActiveFastRx::default(); RX_BURST_MAX],
            active_fast_rx_count: 0,
            active_fast_rx_live: 0,
            active_rx_burst_len: 0,
            burst_now_instant: 0,
            burst_replied_mask: 0,
            burst_immediate_ack_mask: 0,
            pending_fast_rx,
            pending_fast_rx_count: 0,
            tx_staged_since_flush: 0,
            tx_flush_threshold: RPC_TX_AUTO_FLUSH_THRESHOLD,
            egress_valid: false,
            tx_ipv4_offload,
            pending_tx_mask: [0u64; RPC_PENDING_TX_WORDS],
            pending_tx_live: 0,
            pending_tx_meta: pending_tx_meta.into_boxed_slice(),
            pending_tx_bufs: pending_tx_bufs.into_boxed_slice(),
            conn_send_cap,
            pending_tx_spill: Vec::new(),
            extract_flights_scratch: Vec::new(),
            extract_payload_scratch: Vec::new(),
            min_pto_us: default_min_pto_us,
            rx_frame_truesize,
            pto_deferred_until: 0,
            stats: RpcFastStats::default(),
            cached_ts_base: 0,
            cached_ts_next: 0,
            cached_ts_tick: 0,
            cached_us_base: 0,
            cached_us_next: 0,
            cached_now_us: 0,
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
        !self.handoff_pending_conns.is_empty()
            && self
                .conn_rpc_flags
                .get(core_slot as usize)
                .is_some_and(|&f| (f & RPC_CONN_HANDOFF_PENDING) != 0)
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
        if usize::from(self.pending_tx_live) >= RPC_PENDING_TX_SLOTS {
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

    #[inline]
    pub(crate) fn discard_pending_tx_for_core(&mut self, core_slot: u32) {
        if let Some(slot_idx) = self.pending_tx_slot_for_core(core_slot) {
            self.clear_pending_tx_slot(slot_idx);
        }
        if !self.pending_tx_spill.is_empty() {
            self.pending_tx_spill.retain(|(_, cs, _)| *cs != core_slot);
        }
    }

    #[inline]
    pub(crate) fn clear_all_pending_tx(&mut self) {
        while let Some(slot_idx) = self.first_live_pending_tx_slot() {
            self.clear_pending_tx_slot(slot_idx);
        }
        self.pending_tx_mask = [0u64; RPC_PENDING_TX_WORDS];
        self.pending_tx_live = 0;
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn mark_handoff_pending(
        &mut self,
        core_slot: u32,
        promote_timeout: bool,
        is_delack: bool,
    ) {
        let Some(flags) = self.conn_rpc_flags.get_mut(core_slot as usize) else {
            return;
        };
        if (*flags & RPC_CONN_HANDOFF_PENDING) == 0 {
            *flags |= RPC_CONN_HANDOFF_PENDING;
            self.handoff_pending_conns.push(core_slot);
        }
        if promote_timeout {
            *flags |= RPC_CONN_HANDOFF_PTO;
            if is_delack {
                *flags |= RPC_CONN_HANDOFF_DELACK;
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn clear_handoff_pending(&mut self, core_slot: u32) -> (bool, bool) {
        let Some(flags) = self.conn_rpc_flags.get_mut(core_slot as usize) else {
            return (false, false);
        };
        let was_pending = (*flags & RPC_CONN_HANDOFF_PENDING) != 0;
        let had_pto = (*flags & RPC_CONN_HANDOFF_PTO) != 0;
        let is_delack = (*flags & RPC_CONN_HANDOFF_DELACK) != 0;
        *flags &= !(RPC_CONN_HANDOFF_PENDING | RPC_CONN_HANDOFF_PTO | RPC_CONN_HANDOFF_DELACK);
        if was_pending
            && let Some(pos) = self
                .handoff_pending_conns
                .iter()
                .position(|&cs| cs == core_slot)
        {
            self.handoff_pending_conns.swap_remove(pos);
        }
        (had_pto, is_delack)
    }

    #[inline(always)]
    pub(crate) fn clear_delack_slot(&mut self, core_slot: u32) {
        if self.delack_ring.live_count() == 0 {
            return;
        }
        if let Some(entry) = self.conn_delack_slot.get_mut(core_slot as usize) {
            let dslot = *entry;
            if dslot != RPC_NONE_U16 {
                *entry = RPC_NONE_U16;
                self.delack_ring.retire(dslot);
            }
        }
    }

    #[inline(always)]
    pub(crate) fn mark_burst_conn_done(&mut self, conn_slot: usize) {
        if let Some(meta) = self.native_to_core.get_mut(conn_slot) {
            let bidx = meta.burst_idx;
            if bidx != u8::MAX {
                let bit = 1u32 << bidx;
                self.burst_replied_mask |= bit;
                self.burst_immediate_ack_mask &= !bit;
                meta.burst_idx = u8::MAX;
            }
        }
    }

    #[inline(always)]
    pub(crate) fn cached_now_us(&mut self, now: Instant, timebase: CallerTimebase) -> u32 {
        if now >= self.cached_us_base && now < self.cached_us_next {
            return self.cached_now_us;
        }
        self.refresh_now_us(now, timebase)
    }

    #[cold]
    #[inline(never)]
    fn refresh_now_us(&mut self, now: Instant, timebase: CallerTimebase) -> u32 {
        let step = match timebase.units_per_second {
            1_000_000 => 1u64,
            1_000_000_000 => 1_000u64,
            units => (units / 1_000_000).max(1),
        };
        let us = burst_now_us(now, timebase);
        let base = (now / step).saturating_mul(step);
        self.cached_us_base = base;
        self.cached_us_next = base.saturating_add(step);
        self.cached_now_us = us;
        us
    }

    #[inline(always)]
    pub(crate) fn cached_ts_tick(
        &mut self,
        now: Instant,
        timebase: CallerTimebase,
        granularity: ntcp::TimestampGranularity,
    ) -> u32 {
        if now >= self.cached_ts_base && now < self.cached_ts_next {
            return self.cached_ts_tick;
        }
        self.refresh_ts_tick(now, timebase, granularity)
    }

    #[cold]
    #[inline(never)]
    fn refresh_ts_tick(
        &mut self,
        now: Instant,
        timebase: CallerTimebase,
        granularity: ntcp::TimestampGranularity,
    ) -> u32 {
        let step = match (timebase.units_per_second, granularity) {
            (1_000_000, ntcp::TimestampGranularity::Microseconds) => 1u64,
            (1_000_000_000, ntcp::TimestampGranularity::Milliseconds) => 1_000_000u64,
            (1_000_000, ntcp::TimestampGranularity::Milliseconds)
            | (1_000_000_000, ntcp::TimestampGranularity::Microseconds) => 1_000u64,
            (units, ntcp::TimestampGranularity::Milliseconds) => (units / 1_000).max(1),
            (units, ntcp::TimestampGranularity::Microseconds) => (units / 1_000_000).max(1),
        };
        let tick = burst_ts_tick(now, timebase, granularity);
        let base = (now / step).saturating_mul(step);
        self.cached_ts_base = base;
        self.cached_ts_next = base.saturating_add(step);
        self.cached_ts_tick = tick;
        tick
    }
}

#[inline(always)]
pub(crate) fn ticks_from_us(timebase: CallerTimebase, us: u64) -> u64 {
    match timebase.units_per_second {
        1_000_000 => us,
        1_000_000_000 => us.saturating_mul(1_000),
        units => us.saturating_mul(units / 1_000_000),
    }
}

#[inline(always)]
pub(crate) fn burst_now_us(now: Instant, timebase: CallerTimebase) -> u32 {
    let us = match timebase.units_per_second {
        1_000_000 => now,
        1_000_000_000 => now / 1_000,
        units => now / (units / 1_000_000),
    };
    us as u32
}

#[inline(always)]
pub(crate) fn burst_ts_tick(
    now: Instant,
    timebase: CallerTimebase,
    granularity: ntcp::TimestampGranularity,
) -> u32 {
    let tick = match (timebase.units_per_second, granularity) {
        (1_000_000, ntcp::TimestampGranularity::Microseconds) => now,
        (1_000_000_000, ntcp::TimestampGranularity::Milliseconds) => now / 1_000_000,
        (1_000_000, ntcp::TimestampGranularity::Milliseconds)
        | (1_000_000_000, ntcp::TimestampGranularity::Microseconds) => now / 1_000,
        (units, ntcp::TimestampGranularity::Milliseconds) => (now / (units / 1_000_000)) / 1_000,
        (units, ntcp::TimestampGranularity::Microseconds) => now / (units / 1_000_000),
    };
    tick as u32
}

#[inline]
fn fold_checksum_add(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, rem) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

#[inline]
fn fold_checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn ipv4_header_checksum_20b(ip_hdr: &[u8; 20]) -> u16 {
    let mut sum = 0u32;
    for chunk in ip_hdr.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    // Subtract bytes 10..12 if caller did not zero them (fast path zeroes them).
    sum = sum.wrapping_sub(u32::from(u16::from_be_bytes([ip_hdr[10], ip_hdr[11]])));
    fold_checksum_finish(sum)
}

#[inline]
fn complete_tcp_checksum_from_pseudo(tcp_hdr: &mut [u8], payload: &[u8]) {
    // `tcp_hdr[16..18]` holds the non-inverted IPv4 pseudo-header sum emitted
    // by `rpc_tx_reply`. Summing all words of `tcp_hdr` (including the seed at
    // `[16..18]` once) plus `payload` and taking the 1's complement completes
    // the wire checksum.
    let sum = fold_checksum_add(0, tcp_hdr);
    let sum = fold_checksum_add(sum, payload);
    let csum = fold_checksum_finish(sum);
    tcp_hdr[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Bit flags in `RpcBurstState::conn_rpc_flags`.
const RPC_CONN_SMALL_SEEN: u8 = 1 << 0;
const RPC_CONN_FLOW_MARK_TRIED: u8 = 1 << 1;
const RPC_CONN_HANDOFF_PENDING: u8 = 1 << 2;
const RPC_CONN_HANDOFF_PTO: u8 = 1 << 3;
const RPC_CONN_HANDOFF_DELACK: u8 = 1 << 4;

/// Returns `true` when `frame` is an Ethernet + IPv4 + TCP pure ACK carrying
/// zero payload bytes and no SYN/FIN/RST flags. Used by `drive_rpc_slow_slot`
/// so bulk data-bearing RX packets never trigger `maybe_graduate_rpc_fast`.
#[inline]
fn promoted_tcp_is_pure_ack(frame: &[u8]) -> bool {
    if frame.len() < 54 || frame[12] != 0x08 || frame[13] != 0x00 {
        return false;
    }
    let ver_ihl = frame[14];
    if (ver_ihl >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || frame[23] != 6 {
        return false;
    }
    let ip_total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    if ip_total < ihl + 20 || 14 + ip_total > frame.len() {
        return false;
    }
    let tcp = &frame[14 + ihl..14 + ip_total];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp.len() != tcp_hdr_len {
        return false;
    }
    // ACK set (0x10), SYN/FIN/RST all clear (0x07).
    (tcp[13] & 0x17) == 0x10
}

/// Extract `(peer_ipv4_be, wire_ports)` from a raw Ethernet IPv4/TCP frame for
/// slow-path `RpcRetxRing` retirement before cold ingress runs.
#[inline]
fn raw_eth_ipv4_tcp_demux_key(frame: &[u8]) -> Option<RpcDemuxKey> {
    if frame.len() < 54 || frame[12] != 0x08 || frame[13] != 0x00 {
        return None;
    }
    let ver_ihl = frame[14];
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || frame[23] != 6 || frame.len() < 14 + ihl + 4 {
        return None;
    }
    let peer_ipv4_be = u32::from_ne_bytes([frame[26], frame[27], frame[28], frame[29]]);
    let tcp = &frame[14 + ihl..];
    let wire_ports = u32::from_be_bytes([tcp[0], tcp[1], tcp[2], tcp[3]]).rotate_left(16);
    Some(RpcDemuxKey {
        peer_ipv4_be,
        wire_ports,
    })
}

/// Clear A1 side tables, fast-RX slots, pending queues, TX FIFO bits, and A6
/// hardware flow mark when a released connection is reclaimed while `endpoint`
/// is borrowed (`driver.rs`).
#[inline]
pub(crate) fn clear_rpc_reclaimed_slot<P: PacketIo>(
    rpc: &mut Option<Box<RpcBurstState>>,
    io: &mut P,
    conn_slot: usize,
    core: ntcp::ConnectionId,
) {
    let Some(rpc) = rpc.as_deref_mut() else {
        return;
    };
    let core_slot = core.index() as u32;
    let cidx = core_slot as usize;
    rpc.mark_burst_conn_done(conn_slot);
    if rpc.fast_rx_slots[conn_slot].is_active() {
        rpc.fast_rx_slots[conn_slot].clear();
        rpc.active_fast_rx_live -= 1;
    }
    if rpc.pending_fast_rx[conn_slot].clear() {
        rpc.pending_fast_rx_count -= 1;
    }
    rpc.clear_delack_slot(core_slot);
    rpc.discard_pending_tx_for_core(core_slot);
    if let Some(fifo) = rpc.conn_tx_fifo.get_mut(cidx)
        && !fifo.is_empty()
    {
        let mut cur = fifo.head;
        *fifo = ConnTxFifo::default();
        while cur != RPC_NONE_U16 {
            let next = rpc.retx_ring.owners[usize::from(cur)].next_in_conn;
            rpc.retx_ring.owners[usize::from(cur)].next_in_conn = RPC_NONE_U16;
            rpc.retx_ring.retire(cur);
            cur = next;
        }
    }
    let generation = rpc.native_to_core[conn_slot].generation;
    rpc.native_to_core[conn_slot].active = false;
    let cmeta = &mut rpc.core_to_native[cidx];
    if cmeta.conn_slot == conn_slot as u32 && cmeta.generation == generation {
        cmeta.active = false;
    }
    if let Some(entry) = rpc.conn_egress_epoch.get_mut(cidx) {
        *entry = 0;
    }
    let _ = rpc.clear_handoff_pending(core_slot);
    if let Some(entry) = rpc.conn_rpc_flags.get_mut(cidx) {
        *entry = 0;
    }
    if rpc.flow_marks_live != 0
        && let Some(entry) = rpc.conn_flow_mark.get_mut(cidx)
    {
        let handle = std::mem::take(entry);
        if handle != 0 {
            rpc.flow_marks_live -= 1;
            io.remove_rpc_flow_mark(handle);
        }
    }
}

impl<P: PacketIo> Network<P> {
    /// Whether the Tier A atomic RPC burst bypass is enabled on this network.
    #[inline]
    pub fn rpc_fast_supported(&self) -> bool {
        self.rpc.as_ref().is_some_and(|r| r.enabled)
    }

    /// Whether the RPC fast path is currently enabled on this network (backed by
    /// a burst-capable backend and `RpcFastConfig::enabled == true`).
    #[inline]
    pub fn rpc_fast_enabled(&self) -> bool {
        self.rpc.as_ref().is_some_and(|r| r.enabled)
    }

    /// Whether the RPC fast path is actively engaged on this network (`enabled`
    /// and at least one `drive_rpc_fast` / `try_write_rpc_fast` call has latched
    /// burst mode). Always `false` on pure `Network::drive` workloads.
    #[inline]
    pub fn rpc_fast_active(&self) -> bool {
        self.rpc.as_ref().is_some_and(|r| r.enabled && r.burst_active)
    }

    /// Cumulative cold-path eviction, promotion, and flow-mark counters for the
    /// RPC fast path (zeros when disabled).
    #[inline]
    pub fn rpc_fast_stats(&self) -> RpcFastStats {
        self.rpc.as_ref().map_or_else(RpcFastStats::default, |r| r.stats)
    }

    /// Update the RPC fast-path parameters (`enabled`, `min_pto_us`).
    pub fn set_rpc_fast_config(&mut self, config: RpcFastConfig) {
        if self.rpc.is_none() {
            return;
        }
        if !config.enabled {
            let _ = self.finish_rpc_rx_burst();
            if self
                .rpc
                .as_ref()
                .is_some_and(|r| r.retx_ring.live_count() != 0)
            {
                self.retire_all_rpc_tx_to_cold();
            }
            if self
                .rpc
                .as_ref()
                .is_some_and(|r| r.pending_fast_rx_count != 0)
            {
                self.flush_all_pending_fast_rx_to_cold();
            }
            if self.rpc.as_ref().is_some_and(|r| r.burst_active) {
                let slots = self.connections.len();
                for conn_slot in 0..slots {
                    if self.rpc.as_ref().unwrap().native_to_core[conn_slot].active {
                        self.flush_fast_conn_meta(conn_slot);
                    }
                }
            }
            let still_pending = self.rpc.as_ref().is_some_and(|r| {
                r.retx_ring.live_count() != 0
                    || r.pending_fast_rx_count != 0
                    || !r.handoff_pending_conns.is_empty()
                    || !r.pending_tx_spill.is_empty()
            });
            if !still_pending {
                self.endpoint.rpc_invalidate_fast_all();
                if let Some(rpc) = self.rpc.as_deref_mut() {
                    rpc.enabled = false;
                    rpc.burst_active = false;
                    rpc.egress_valid = false;
                    rpc.conn_egress_epoch.fill(0);
                }
            } else if let Some(rpc) = self.rpc.as_deref_mut() {
                // Keep `burst_active = true` solely so `drive()` retries the
                // blocked handoff until memory frees up; `enabled = false`
                // prevents any new fast TX or graduation.
                rpc.enabled = false;
                rpc.egress_valid = false;
                rpc.conn_egress_epoch.fill(0);
            }
            return;
        }
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.min_pto_us = config.min_pto_us.max(1);
            rpc.pto_deferred_until = 0;
            rpc.enabled = true;
        }
    }

    /// Set the staged RPC TX reply count that triggers an automatic flush
    /// (`1..=32`, default [`RPC_TX_AUTO_FLUSH_THRESHOLD`]).
    pub fn set_rpc_tx_flush_threshold(&mut self, threshold: usize) {
        if let Some(rpc) = &mut self.rpc {
            rpc.tx_flush_threshold = threshold.clamp(1, RX_BURST_MAX);
        }
    }

    /// Internal: whether `Network::build` should allocate `RpcBurstState`.
    pub(crate) fn should_enable_rpc_burst(config: &crate::NetworkConfig, io: &P) -> bool {
        io.rpc_burst_supported()
            && config.rx_timestamp_ranges == 0
            && config.local_address.is_ipv4()
            && matches!(config.link, Link::Ethernet { .. })
            && io.layer() == PacketLayer::Ethernet
    }

    /// Internal: whether burst RPC mode has been entered on this network.
    /// Stays `false` for pure normal-path `Network::drive` workloads so
    /// `try_read`/`try_write`/`write_turn`/`push_turn` never touch `RpcBurstState`.
    #[inline(always)]
    pub(crate) fn rpc_burst_active(&self) -> bool {
        self.rpc.as_ref().is_some_and(|r| r.burst_active)
    }

    /// Internal: whether any connection slot has active or promoted fast-RX bytes.
    #[inline(always)]
    pub(crate) fn has_any_rpc_rx(&self) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| r.active_fast_rx_live != 0 || r.pending_fast_rx_count != 0)
    }

    /// Internal: whether native `conn_slot` currently has unread fast-RX bytes
    /// (either active in the burst or queued in `pending_fast_rx`).
    #[inline]
    pub(crate) fn has_rpc_rx_slot(&self, conn_slot: usize) -> bool {
        let Some(rpc) = self.rpc.as_ref() else {
            return false;
        };
        if rpc.active_fast_rx_live == 0 && rpc.pending_fast_rx_count == 0 {
            return false;
        }
        !rpc.pending_fast_rx[conn_slot].is_empty()
            || (rpc.fast_rx_slots[conn_slot].is_active()
                && rpc.fast_rx_slots[conn_slot].generation == self.connections[conn_slot].generation)
    }

    /// Internal: whether native `conn_slot` has owned unread fast-RX bytes in
    /// `pending_fast_rx` outside an active burst's `out_ready` delivery, which
    /// must keep `READABLE` armed and queued in `self.ready`.
    #[inline]
    pub(crate) fn has_pending_fast_rx_slot(&self, conn_slot: usize) -> bool {
        self.rpc.as_ref().is_some_and(|r| {
            r.pending_fast_rx_count != 0
                && !r.pending_fast_rx[conn_slot].is_empty()
                && !(r.active_rx_burst_len != 0
                    && r.native_to_core[conn_slot].burst_idx != u8::MAX)
        })
    }

    /// Internal: total unread fast-RX byte count for `conn_slot` (active burst
    /// slot + overflow queue) for `Network::transport_info`.
    #[inline]
    pub(crate) fn rpc_unread_rx_bytes(&self, conn_slot: usize) -> usize {
        let Some(rpc) = self.rpc.as_ref() else {
            return 0;
        };
        let mut total = if rpc.pending_fast_rx_count != 0 {
            rpc.pending_fast_rx[conn_slot].bytes
        } else {
            0
        };
        if rpc.active_fast_rx_live != 0 {
            let slot = rpc.fast_rx_slots[conn_slot];
            if slot.is_active() && slot.generation == self.connections[conn_slot].generation {
                total += usize::from(slot.payload_len);
            }
        }
        total
    }

    /// Internal: exact `(unread_rx_truesize, unread_rx_segs)` for `conn_slot`
    /// passed to `Endpoint::rpc_tx_reply_pipelined` / `rpc_tx_pure_ack_pipelined`.
    /// Returns `(0, 0)` inline without calling `.text.unlikely` whenever this
    /// connection's own `fast_rx_slots[conn_slot]` has already been read (common
    /// on multi-connection bursts like `closed-c128`, where other connections in
    /// the same burst still keep `active_fast_rx_live != 0`).
    #[inline(always)]
    fn rpc_unread_rx_accounting(&self, conn_slot: usize, generation: u64) -> (u32, u16) {
        let rpc = self.rpc.as_ref().unwrap();
        if rpc.pending_fast_rx_count == 0
            && (rpc.active_fast_rx_live == 0 || !rpc.fast_rx_slots[conn_slot].is_active())
        {
            return (0, 0);
        }
        self.rpc_unread_rx_accounting_slow(conn_slot, generation)
    }

    #[cold]
    #[inline(never)]
    fn rpc_unread_rx_accounting_slow(&self, conn_slot: usize, generation: u64) -> (u32, u16) {
        let rpc = self.rpc.as_ref().unwrap();
        let mut truesize = 0u32;
        let mut segs = 0u16;
        if rpc.pending_fast_rx_count != 0 {
            let pending = &rpc.pending_fast_rx[conn_slot];
            if !pending.is_empty() {
                truesize = pending.truesize;
                segs = pending.frames.len().min(usize::from(u16::MAX)) as u16;
            }
        }
        if rpc.active_fast_rx_live != 0 {
            let slot = rpc.fast_rx_slots[conn_slot];
            if slot.is_active() && slot.generation == generation {
                let slot_truesize = if rpc.rx_frame_truesize != 0 {
                    rpc.rx_frame_truesize
                } else {
                    u32::from(slot.payload_len)
                };
                truesize = truesize.saturating_add(slot_truesize);
                segs = segs.saturating_add(1);
            }
        }
        (truesize, segs)
    }

    /// Internal: whether an RX burst from `receive_rx_burst` is still active.
    #[inline(always)]
    pub(crate) fn has_active_rpc_rx_burst(&self) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| r.active_rx_burst_len != 0)
    }

    /// Internal: whether any RPC TX replies are staged, buffered for coalescing,
    /// and unflushed.
    #[inline(always)]
    pub(crate) fn has_staged_rpc_tx(&self) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| r.tx_staged_since_flush != 0 || r.pending_tx_live != 0)
    }

    /// Internal: total buffered fast-TX coalescing + spill bytes for `id`
    /// (`Network::transport_info`).
    #[inline]
    pub(crate) fn rpc_pending_tx_bytes(&self, id: ConnId, core_slot: u32) -> usize {
        let Some(rpc) = self.rpc.as_ref() else {
            return 0;
        };
        let mut total = if rpc.pending_tx_live != 0
            && let Some(nmeta) = rpc.native_to_core.get(id.slot)
            && nmeta.pending_tx_idx != u8::MAX
        {
            let pmeta = rpc.pending_tx_meta[usize::from(nmeta.pending_tx_idx)];
            if pmeta.conn_slot == id.slot as u32 && pmeta.generation == id.generation {
                usize::from(pmeta.len)
            } else {
                0
            }
        } else {
            0
        };
        if !rpc.pending_tx_spill.is_empty() {
            for (_, cs, bytes) in &rpc.pending_tx_spill {
                if *cs == core_slot {
                    total += bytes.len();
                }
            }
        }
        total
    }

    /// Internal: update cached `conn_send_cap` for `core` after `set_send_buffer`.
    #[inline]
    pub(crate) fn update_rpc_send_cap(&mut self, core: ntcp::ConnectionId, bytes: usize) {
        if let Some(rpc) = self.rpc.as_deref_mut()
            && let Some(cap) = rpc.conn_send_cap.get_mut(core.index())
        {
            *cap = bytes.min(u32::MAX as usize) as u32;
        }
    }

    #[inline]
    fn refresh_rpc_send_cap(&mut self, core: ntcp::ConnectionId) {
        if self.rpc.is_none() {
            return;
        }
        if let Ok((send_cap, _)) = self.endpoint.buffer_capacities(core)
            && let Some(cap) = self
                .rpc
                .as_deref_mut()
                .unwrap()
                .conn_send_cap
                .get_mut(core.index())
        {
            *cap = send_cap.min(u32::MAX as usize) as u32;
        }
    }

    /// Internal: register a newly installed connection in the flat 32 B A1 side
    /// tables (`install`). Removes any stale hardware flow mark on `core_slot`.
    #[inline]
    pub(crate) fn register_rpc_conn_meta(
        &mut self,
        conn_slot: usize,
        core: ntcp::ConnectionId,
        generation: u64,
    ) {
        if self.rpc.is_none() {
            return;
        }
        let core_slot = core.index() as u32;
        self.remove_rpc_flow_mark_for_slot(core_slot);
        let send_cap = self
            .endpoint
            .buffer_capacities(core)
            .map(|(s, _)| s.min(u32::MAX as usize) as u32)
            .unwrap_or(self.config.tcp.connection.send_capacity.min(u32::MAX as usize) as u32);
        let rpc = self.rpc.as_deref_mut().unwrap();
        rpc.native_to_core[conn_slot] = FastNativeMeta {
            generation,
            read_cursor_delta: 0,
            tx_mark: 0,
            core_slot,
            active: true,
            fast_tx_dirty: false,
            burst_idx: u8::MAX,
            pending_tx_idx: u8::MAX,
        };
        rpc.core_to_native[core_slot as usize] = FastCoreMeta {
            generation,
            record_index: 0,
            record_gen: 0,
            conn_slot: conn_slot as u32,
            has_record: false,
            active: true,
        };
        rpc.conn_egress_epoch[core_slot as usize] = 0;
        rpc.conn_rpc_flags[core_slot as usize] = 0;
        if let Some(cap) = rpc.conn_send_cap.get_mut(core_slot as usize) {
            *cap = send_cap;
        }
    }

    /// Internal: mirror `bind_record` into `core_to_native` (A1).
    #[inline]
    pub(crate) fn bind_rpc_conn_record(
        &mut self,
        conn_slot: usize,
        generation: u64,
        key: RecordKey,
    ) {
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        let meta = rpc.native_to_core[conn_slot];
        if meta.active && meta.generation == generation {
            let core_meta = &mut rpc.core_to_native[meta.core_slot as usize];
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
    #[inline]
    pub(crate) fn flush_fast_read_cursor(&mut self, conn_slot: usize) {
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        let delta = std::mem::take(&mut rpc.native_to_core[conn_slot].read_cursor_delta);
        if delta != 0
            && let Some(c) = self.connections[conn_slot].value.as_mut()
        {
            c.read_cursor += delta;
        }
    }

    /// Internal: flush deferred fast-RX `read_cursor_delta` and fast-TX `tx_mark`
    /// into cold `Connection` on cold-path transition (A1).
    #[inline]
    fn flush_fast_conn_meta(&mut self, conn_slot: usize) {
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        let meta = &mut rpc.native_to_core[conn_slot];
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
    pub(crate) fn remove_rpc_flow_mark_for_slot(&mut self, core_slot: u32) {
        let handle = match self.rpc.as_deref_mut() {
            Some(rpc) if rpc.flow_marks_live != 0 => {
                match rpc.conn_flow_mark.get_mut(core_slot as usize) {
                    Some(entry) => {
                        let h = std::mem::take(entry);
                        if h != 0 {
                            rpc.flow_marks_live -= 1;
                        }
                        h
                    }
                    None => 0,
                }
            }
            _ => 0,
        };
        if handle != 0 {
            self.io.remove_rpc_flow_mark(handle);
        }
    }

    #[cold]
    #[inline(never)]
    fn maybe_install_rpc_flow_mark(&mut self, core: ntcp::ConnectionId, core_slot: u32) {
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        let idx = core_slot as usize;
        if idx >= rpc.conn_flow_mark.len()
            || rpc.conn_flow_mark[idx] != 0
            || (rpc.conn_rpc_flags[idx] & RPC_CONN_FLOW_MARK_TRIED) != 0
            || !rpc.core_to_native[idx].active
        {
            return;
        }
        rpc.conn_rpc_flags[idx] |= RPC_CONN_FLOW_MARK_TRIED;
        let Ok(tuple) = self.endpoint.tuple(core) else {
            return;
        };
        let (std::net::SocketAddr::V4(local), std::net::SocketAddr::V4(remote)) =
            (tuple.local, tuple.remote)
        else {
            return;
        };
        let mark = core_slot + 1;
        if let Some(handle) = self.io.install_rpc_flow_mark(
            *local.ip(),
            *remote.ip(),
            local.port(),
            remote.port(),
            mark,
        ) && handle != 0
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            rpc.conn_flow_mark[idx] = handle;
            rpc.flow_marks_live += 1;
            rpc.stats.flow_marks_installed += 1;
        } else {
            self.rpc.as_deref_mut().unwrap().stats.flow_mark_failures += 1;
        }
    }

    #[inline]
    fn invalidate_rpc_slot(&mut self, core_slot: u32) {
        if let Some(rpc) = self.rpc.as_deref_mut()
            && let Some(entry) = rpc.conn_egress_epoch.get_mut(core_slot as usize)
        {
            *entry = 0;
        }
        self.endpoint.rpc_invalidate_slot(core_slot);
    }

    /// Whether any connection currently has a memory-blocked cold handoff
    /// pending retry (1-branch predicted-not-taken fast check).
    #[inline(always)]
    pub(crate) fn rpc_has_handoff_pending(&self) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| !r.handoff_pending_conns.is_empty())
    }

    /// Whether `core_slot` currently has a memory-blocked cold handoff pending.
    #[inline(always)]
    pub(crate) fn is_rpc_handoff_pending(&self, core_slot: u32) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| r.is_handoff_pending(core_slot))
    }

    /// Whether `core_slot` still holds unsynced fast-path TCP state (`pending_tx`,
    /// `conn_tx_fifo`, active/queued fast-RX, or `HotRpcConn::{fast_ok,has_flight}`),
    /// as distinct from `pending_tx_spill` (cold-spilled TX bytes waiting only on
    /// cold `SendBuffer` room, which MUST NOT cause incoming ACKs to be dropped).
    #[inline]
    pub(crate) fn rpc_fast_state_unsynced(&self, core_slot: u32) -> bool {
        if self
            .endpoint
            .rpc_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok() || h.has_flight())
        {
            return true;
        }
        let Some(rpc) = self.rpc.as_ref() else {
            return false;
        };
        let idx = core_slot as usize;
        if rpc.conn_has_pending_tx(core_slot) {
            return true;
        }
        if rpc.conn_tx_fifo.get(idx).is_some_and(|f| !f.is_empty()) {
            return true;
        }
        if let Some(cmeta) = rpc.core_to_native.get(idx)
            && cmeta.active
            && self.has_rpc_rx_slot(cmeta.conn_slot as usize)
        {
            return true;
        }
        false
    }

    /// Cold guard for slow plain-TCP ingress (`deliver_plain_tcp_with_hash`):
    /// if the incoming packet targets a connection whose fast TX/RX state has
    /// not yet been handed off to cold `Endpoint`, retry handoff first and
    /// return `true` (drop packet cleanly) ONLY while fast TX/RX/hot state is
    /// still unsynced. When only `pending_tx_spill` remains, return `false` so
    /// incoming ACKs reach cold `Endpoint`, free `SendBuffer`, and unblock spill
    /// draining via `retry_pending_rpc_handoffs`.
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_drop_if_handoff_blocked_tcp(
        &mut self,
        tcp: ntcp_ip::PlainTcp<'_>,
        rss_hash: u32,
    ) -> bool {
        let tp = tcp.payload();
        if tp.len() < 4 {
            return false;
        }
        let (src_ip, _) = tcp.addresses();
        let key = RpcDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(src_ip.octets()),
            wire_ports: u32::from_be_bytes([tp[0], tp[1], tp[2], tp[3]]).rotate_left(16),
        };
        let Some(core_slot) = self.endpoint.rpc_demux_lookup(0, rss_hash, key) else {
            return false;
        };
        if !self.is_rpc_handoff_pending(core_slot) {
            return false;
        }
        let _ = self.sync_conn_fast_state_to_cold_at(core_slot, self.now);
        self.rpc_fast_state_unsynced(core_slot)
    }

    /// Cold guard for general Ethernet fallback ingress (`deliver_promoted_frame`).
    #[cold]
    #[inline(never)]
    pub(crate) fn rpc_drop_if_handoff_blocked_raw(&mut self, frame: &[u8]) -> bool {
        let Some(key) = raw_eth_ipv4_tcp_demux_key(frame) else {
            return false;
        };
        let Some(core_slot) = self.endpoint.rpc_demux_lookup(0, 0, key) else {
            return false;
        };
        if !self.is_rpc_handoff_pending(core_slot) {
            return false;
        }
        let _ = self.sync_conn_fast_state_to_cold_at(core_slot, self.now);
        self.rpc_fast_state_unsynced(core_slot)
    }

    /// Retry all connections whose cold handoff was previously blocked by memory
    /// pressure. Returns the number of connections whose handoff completed.
    #[cold]
    #[inline(never)]
    pub(crate) fn retry_pending_rpc_handoffs(&mut self, now: Instant) -> Result<usize> {
        if !self.rpc_has_handoff_pending() {
            return Ok(0);
        }
        let effective_now = self.now.max(now);
        let pending = self.rpc.as_ref().unwrap().handoff_pending_conns.clone();
        let mut completed = 0usize;
        for core_slot in pending {
            if self.sync_conn_fast_state_to_cold_at(core_slot, effective_now)? {
                completed += 1;
            }
        }
        if self.rpc.as_ref().is_some_and(|r| {
            !r.enabled
                && r.burst_active
                && r.retx_ring.live_count() == 0
                && r.pending_fast_rx_count == 0
                && r.handoff_pending_conns.is_empty()
                && r.pending_tx_spill.is_empty()
        }) {
            self.endpoint.rpc_invalidate_fast_all();
            if let Some(rpc) = self.rpc.as_deref_mut() {
                rpc.burst_active = false;
                rpc.egress_valid = false;
                rpc.conn_egress_epoch.fill(0);
            }
        }
        Ok(completed)
    }

    /// Try to atomically hand off `core_slot` to cold and promote cold timers
    /// (`rpc_promote_timeout`) at `now`. If handoff is blocked (`Ok(false)`),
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
        let already_latched_pto = self.rpc.as_ref().is_some_and(|r| {
            r.conn_rpc_flags
                .get(core_slot as usize)
                .is_some_and(|&f| (f & RPC_CONN_HANDOFF_PTO) != 0)
        });
        if self.sync_conn_fast_state_to_cold_at(core_slot, now)? {
            if !already_latched_pto {
                self.endpoint.rpc_promote_timeout(core_slot, now);
                if let Some(rpc) = self.rpc.as_deref_mut() {
                    if is_delack {
                        rpc.stats.delack_promotions += 1;
                    } else {
                        rpc.stats.pto_promotions += 1;
                    }
                }
            }
            return Ok(true);
        }
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.mark_handoff_pending(core_slot, true, is_delack);
        }
        Ok(false)
    }

    /// Atomically synchronize one connection's fast-path state (active burst
    /// fast-RX slot, queued `pending_fast_rx` frames, live `conn_tx_fifo`
    /// flights, `delack_ring`, and deferred `read_cursor`/`tx_mark`) into cold
    /// `Endpoint` + `Connection` state, clearing `RPC_FAST_OK` while preserving
    /// `meta.neigh_id` for immediate automatic re-graduation once idle.
    ///
    /// Returns `Ok(true)` only when all live fast TX flights and unread fast-RX
    /// frames have been accepted by cold `Endpoint`. Returns `Ok(false)` when
    /// cold handoff is blocked (e.g., `BufferMemory` / `SendBuffer` growth
    /// refused): all unacked TX flights and original `tx_instant`s stay 100%
    /// intact in `ConnTxFifo` / `RpcRetxRing` and the connection is marked
    /// `handoff_pending` for non-destructive retry.
    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_to_cold(&mut self, core_slot: u32) -> Result<bool> {
        self.sync_conn_fast_state_to_cold_at(core_slot, self.now)
    }

    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_to_cold_at(&mut self, core_slot: u32, now: Instant) -> Result<bool> {
        let idx = core_slot as usize;
        // 0. Extract any buffered coalesced fast-TX bytes belonging to `core_slot`
        //    non-reentrantly onto the stack (and push staged wire frames out ahead
        //    of any subsequent cold TX) so Steps 1-5b move prior flights cleanly
        //    and Step 6 appends these bytes strictly in FIFO order into cold
        //    `SendBuffer` (or `pending_tx_spill` under OOM) with zero re-entrancy.
        let mut pending_local = core::mem::MaybeUninit::<[u8; RPC_RETX_SLOT_BYTES]>::uninit();
        let mut pending_len = 0usize;
        let mut pending_id = RpcReadyEvent::EMPTY.conn_id;
        if let Some(slot_idx) = self
            .rpc
            .as_ref()
            .and_then(|r| r.pending_tx_slot_for_core(core_slot))
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let pmeta = rpc.pending_tx_meta[slot_idx];
            pending_len = usize::from(pmeta.len);
            pending_id = ConnId {
                instance: self.instance,
                slot: pmeta.conn_slot as usize,
                generation: pmeta.generation,
            };
            #[allow(unsafe_code)]
            // SAFETY: `pending_len <= RPC_RETX_SLOT_BYTES`; source and destination are disjoint.
            unsafe {
                ptr::copy_nonoverlapping(
                    rpc.pending_tx_bufs[slot_idx].as_ptr(),
                    pending_local.as_mut_ptr().cast::<u8>(),
                    pending_len,
                );
            }
            rpc.clear_pending_tx_slot(slot_idx);
            if self
                .rpc
                .as_ref()
                .is_some_and(|r| r.tx_staged_since_flush != 0)
            {
                let _ = self.flush_rpc_staged_only()?;
            }
        }
        #[allow(unsafe_code)]
        // SAFETY: `pending_local[..pending_len]` was initialized when `pending_len != 0`.
        let pending_slice = unsafe {
            core::slice::from_raw_parts(pending_local.as_ptr().cast::<u8>(), pending_len)
        };
        let Some(core_meta) = self
            .rpc
            .as_ref()
            .and_then(|r| r.core_to_native.get(idx).copied())
        else {
            return Ok(true);
        };
        let conn_slot_opt = core_meta.active.then_some(core_meta.conn_slot as usize);

        // 1. Move any active borrowed burst fast-RX slot onto the back of
        //    `pending_fast_rx[conn_slot]` so all unread fast-RX frames form one
        //    contiguous owned FIFO batch, mark burst slot done, and flush deferred meta.
        if let Some(conn_slot) = conn_slot_opt {
            let slot_active = self.rpc.as_ref().unwrap().active_fast_rx_live != 0
                && self.rpc.as_ref().unwrap().fast_rx_slots[conn_slot].is_active()
                && self.rpc.as_ref().unwrap().fast_rx_slots[conn_slot].generation
                    == core_meta.generation;
            if slot_active {
                self.move_active_fast_rx_to_pending(conn_slot)?;
            }
            self.rpc.as_deref_mut().unwrap().mark_burst_conn_done(conn_slot);
            self.flush_fast_conn_meta(conn_slot);
        }

        // 2. Inject all live unacked TX flights from `conn_tx_fifo[core_slot]`
        //    in exact FIFO order via `Endpoint::rpc_inject_fast_flights`
        //    NON-DESTRUCTIVELY: detach and retire ring slots ONLY after
        //    `rpc_inject_fast_flights` confirms `true`.
        let had_tx = self
            .rpc
            .as_ref()
            .unwrap()
            .conn_tx_fifo
            .get(idx)
            .is_some_and(|f| !f.is_empty());
        if had_tx {
            let single_opt = {
                let rpc = self.rpc.as_ref().unwrap();
                rpc.retx_ring.peek_single_slot(&rpc.conn_tx_fifo[idx])
            };
            let injected = if let Some(single) = single_opt {
                let rpc = self.rpc.as_ref().unwrap();
                let slice = [rpc.retx_ring.flight_slice(single)];
                self.endpoint.rpc_inject_fast_flights(core_slot, &slice)
            } else {
                let mut slots_buf = Vec::new();
                let rpc = self.rpc.as_ref().unwrap();
                rpc.retx_ring
                    .collect_conn_fifo(&rpc.conn_tx_fifo[idx], &mut slots_buf);
                let mut flights = Vec::with_capacity(slots_buf.len());
                for &slot in &slots_buf {
                    flights.push(rpc.retx_ring.flight_slice(slot));
                }
                self.endpoint.rpc_inject_fast_flights(core_slot, &flights)
            };
            if !injected {
                // Atomic failure: leave every slot, byte, and original `tx_instant`
                // untouched in `ConnTxFifo` / `RpcRetxRing` and queue for retry.
                if pending_len != 0 {
                    self.spill_pending_rpc_tx(pending_id, core_slot, pending_slice);
                } else {
                    self.rpc
                        .as_deref_mut()
                        .unwrap()
                        .mark_handoff_pending(core_slot, false, false);
                }
                return Ok(false);
            }
            let rpc = self.rpc.as_deref_mut().unwrap();
            let fifo = &mut rpc.conn_tx_fifo[idx];
            if let Some(single) = single_opt {
                rpc.retx_ring.commit_detach_single_slot(fifo, single);
            } else {
                rpc.retx_ring.commit_detach_conn_fifo(fifo);
            }
            rpc.clear_delack_slot(core_slot);
            // If an earlier PTO/delack attempt was latched while TX handoff was
            // blocked, arm cold loss timers immediately now that flights landed.
            if let Some(flags) = rpc.conn_rpc_flags.get_mut(idx)
                && (*flags & RPC_CONN_HANDOFF_PTO) != 0
            {
                let is_delack = (*flags & RPC_CONN_HANDOFF_DELACK) != 0;
                *flags &= !(RPC_CONN_HANDOFF_PTO | RPC_CONN_HANDOFF_DELACK);
                if is_delack {
                    rpc.stats.delack_promotions += 1;
                } else {
                    rpc.stats.pto_promotions += 1;
                }
                self.endpoint.rpc_promote_timeout(core_slot, now);
            }
        }

        // 3. Inject all queued unread fast-RX frames from `pending_fast_rx[conn_slot]`
        //    atomically into cold `Connection::receive` via `rpc_inject_unread_rx_batch`.
        if let Some(conn_slot) = conn_slot_opt {
            let has_pending = self.rpc.as_ref().unwrap().pending_fast_rx_count != 0
                && !self.rpc.as_ref().unwrap().pending_fast_rx[conn_slot].is_empty();
            if has_pending {
                let live = self.connections[conn_slot].generation == core_meta.generation
                    && self.connections[conn_slot]
                        .value
                        .as_ref()
                        .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);
                let mut frames_vec = {
                    let rpc = self.rpc.as_deref_mut().unwrap();
                    let q = &mut rpc.pending_fast_rx[conn_slot];
                    let v = q.drain_to_options();
                    rpc.pending_fast_rx_count -= 1;
                    v
                };
                if live && !frames_vec.is_empty() {
                    let injected = self.endpoint.rpc_inject_unread_rx_batch(
                        core_slot,
                        &mut frames_vec,
                        self.now,
                    );
                    if injected == frames_vec.len() {
                        self.collect_core_events();
                        if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                            conn.pending_events |= READABLE;
                            self.ready.push(conn_slot);
                        }
                        self.clear_empty_reader_slot(conn_slot);
                    } else {
                        // Refused (atomic: every frame untouched): restore into
                        // `pending_fast_rx`, keep `READABLE`, and mark pending so
                        // slow RX does not overtake unread fast-RX frames.
                        let rpc = self.rpc.as_deref_mut().unwrap();
                        let q = &mut rpc.pending_fast_rx[conn_slot];
                        let was_empty = q.is_empty();
                        for frame in frames_vec.into_iter().flatten() {
                            q.push_back(frame);
                        }
                        if was_empty && !q.is_empty() {
                            rpc.pending_fast_rx_count += 1;
                        }
                        if pending_len != 0 {
                            self.spill_pending_rpc_tx(pending_id, core_slot, pending_slice);
                        } else {
                            rpc.mark_handoff_pending(core_slot, false, false);
                        }
                        if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                            conn.pending_events |= READABLE;
                            self.ready.push(conn_slot);
                        }
                        self.clear_empty_reader_slot(conn_slot);
                        return Ok(false);
                    }
                }
            }
        }

        // 4. Clear any pending delayed-ACK tracker entry.
        self.rpc.as_deref_mut().unwrap().clear_delack_slot(core_slot);

        // 5. If `HotRpcConn` is still `fast_ok()` (0 flights and 0 unread RX),
        //    sync hot state to cold and clear `RPC_FAST_OK` without wiping
        //    `meta.neigh_id`.
        if self
            .endpoint
            .rpc_slot_hot(core_slot)
            .is_some_and(|hot| hot.fast_ok())
        {
            if !self.endpoint.rpc_inject_fast_flights(core_slot, &[]) {
                if pending_len != 0 {
                    self.spill_pending_rpc_tx(pending_id, core_slot, pending_slice);
                } else {
                    self.rpc
                        .as_deref_mut()
                        .unwrap()
                        .mark_handoff_pending(core_slot, false, false);
                }
                return Ok(false);
            }
        }

        // 5b. Cold `Endpoint` now owns 100% of fast TX flights, unread fast-RX,
        //     and `HotRpcConn` state. Fire any latched PTO/delack promotion now
        //     so cold timers never stall behind `pending_tx_spill`.
        if let Some(flags) = self.rpc.as_deref_mut().unwrap().conn_rpc_flags.get_mut(idx)
            && (*flags & RPC_CONN_HANDOFF_PTO) != 0
        {
            let is_delack = (*flags & RPC_CONN_HANDOFF_DELACK) != 0;
            *flags &= !(RPC_CONN_HANDOFF_PTO | RPC_CONN_HANDOFF_DELACK);
            let rpc = self.rpc.as_deref_mut().unwrap();
            if is_delack {
                rpc.stats.delack_promotions += 1;
            } else {
                rpc.stats.pto_promotions += 1;
            }
            self.endpoint.rpc_promote_timeout(core_slot, now);
        }

        // 6. Drain any older cold-spilled coalesced TX bytes strictly AFTER fast
        //    TX/RX and `HotRpcConn` state are synced into cold `Endpoint`, then
        //    append any bytes extracted in Step 0 in exact FIFO order.
        if self
            .rpc
            .as_ref()
            .is_some_and(|r| !r.pending_tx_spill.is_empty())
            && !self.drain_pending_tx_spill(core_slot)
        {
            if pending_len != 0 {
                self.spill_pending_rpc_tx(pending_id, core_slot, pending_slice);
            } else {
                self.rpc
                    .as_deref_mut()
                    .unwrap()
                    .mark_handoff_pending(core_slot, false, false);
            }
            return Ok(false);
        }
        if pending_len != 0
            && !self.write_pending_tx_to_cold_or_spill(pending_id, core_slot, pending_slice)
        {
            return Ok(false);
        }

        let _ = self
            .rpc
            .as_deref_mut()
            .unwrap()
            .clear_handoff_pending(core_slot);

        Ok(true)
    }

    /// Internal: retire any live `RpcRetxRing` flights and unread fast-RX
    /// frames for `core` into cold `Endpoint` before a slow-path connection
    /// mutation (`try_write`, `close`, `abort`, `shutdown_write`, `set_nodelay`,
    /// `set_send_buffer`, `set_receive_buffer`, `push_turn`).
    ///
    /// Returns `true` when cold `Endpoint` owns all state cleanly, or `false`
    /// when cold handoff is still blocked by memory pressure (caller MUST NOT
    /// append cold bytes or mutate cold state ahead of un-injected fast flights!).
    #[inline]
    pub(crate) fn sync_rpc_conn_to_cold(&mut self, core: ntcp::ConnectionId) -> bool {
        let Some(rpc) = self.rpc.as_ref() else {
            return true;
        };
        if !rpc.burst_active {
            return true;
        }
        let core_slot = core.index();
        let core_meta = rpc.core_to_native[core_slot];
        let needs_native_sync = if core_meta.active {
            let conn_slot = core_meta.conn_slot as usize;
            let nmeta = rpc.native_to_core[conn_slot];
            nmeta.read_cursor_delta != 0
                || nmeta.fast_tx_dirty
                || nmeta.burst_idx != u8::MAX
                || (rpc.active_fast_rx_live != 0 && rpc.fast_rx_slots[conn_slot].is_active())
                || (rpc.pending_fast_rx_count != 0 && !rpc.pending_fast_rx[conn_slot].is_empty())
        } else {
            false
        };
        let needs_tx_or_hot = !rpc.conn_tx_fifo[core_slot].is_empty()
            || rpc.conn_has_pending_tx(core_slot as u32)
            || rpc.has_pending_tx_spill(core_slot as u32)
            || rpc.conn_delack_slot[core_slot] != RPC_NONE_U16
            || rpc.is_handoff_pending(core_slot as u32)
            || self
                .endpoint
                .rpc_slot_hot(core_slot as u32)
                .is_some_and(|hot| hot.fast_ok());
        if needs_native_sync || needs_tx_or_hot {
            core::hint::cold_path();
            return self
                .sync_conn_fast_state_to_cold(core_slot as u32)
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
    pub(crate) fn clear_rpc_conn_state(
        &mut self,
        conn_slot: usize,
        core: ntcp::ConnectionId,
        is_abort: bool,
    ) {
        if self.rpc.is_none() {
            return;
        }
        let core_slot = core.index() as u32;
        if !is_abort {
            // Graceful close: flush any buffered coalesced fast-TX bytes BEFORE
            // clearing active side-table mappings or queuing FIN on cold `Endpoint`.
            let _ = self.flush_pending_rpc_tx_for_core(core_slot);
            if self
                .rpc
                .as_ref()
                .is_some_and(|r| r.tx_staged_since_flush != 0)
            {
                let _ = self.flush_rpc_staged_only();
            }
        }
        self.flush_fast_conn_meta(conn_slot);
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.mark_burst_conn_done(conn_slot);
            if rpc.fast_rx_slots[conn_slot].is_active() {
                rpc.fast_rx_slots[conn_slot].clear();
                rpc.active_fast_rx_live -= 1;
            }
            if rpc.pending_fast_rx[conn_slot].clear() {
                rpc.pending_fast_rx_count -= 1;
            }
            let generation = rpc.native_to_core[conn_slot].generation;
            rpc.native_to_core[conn_slot].active = false;
            let cmeta = &mut rpc.core_to_native[core_slot as usize];
            if cmeta.conn_slot == conn_slot as u32 && cmeta.generation == generation {
                cmeta.active = false;
            }
            if let Some(entry) = rpc.conn_egress_epoch.get_mut(core_slot as usize) {
                *entry = 0;
            }
            if is_abort {
                rpc.clear_delack_slot(core_slot);
                rpc.discard_pending_tx_for_core(core_slot);
                let _ = rpc.clear_handoff_pending(core_slot);
                if let Some(fifo) = rpc.conn_tx_fifo.get_mut(core_slot as usize)
                    && !fifo.is_empty()
                {
                    rpc.retx_ring.commit_detach_conn_fifo(fifo);
                }
                if let Some(entry) = rpc.conn_rpc_flags.get_mut(core_slot as usize) {
                    *entry = 0;
                }
            }
        }
        if is_abort {
            self.remove_rpc_flow_mark_for_slot(core_slot);
            self.invalidate_rpc_slot(core_slot);
            return;
        }
        // Graceful close: hand off any live unacked TX flights non-destructively.
        if self.sync_rpc_conn_to_cold(core) {
            if let Some(rpc) = self.rpc.as_deref_mut()
                && let Some(entry) = rpc.conn_rpc_flags.get_mut(core_slot as usize)
            {
                *entry = 0;
            }
            self.invalidate_rpc_slot(core_slot);
        }
    }

    /// Internal: record that `core` exchanged a small RPC payload
    /// (`<= RPC_RETX_SLOT_BYTES`) while burst RPC mode is active.
    /// Returns `true` if `RPC_CONN_SMALL_SEEN` was newly set.
    #[inline]
    pub(crate) fn mark_small_rpc_conn(&mut self, core: ntcp::ConnectionId) -> bool {
        if let Some(rpc) = self.rpc.as_deref_mut()
            && rpc.enabled
            && rpc.burst_active
            && let Some(flags) = rpc.conn_rpc_flags.get_mut(core.index())
        {
            let was_set = (*flags & RPC_CONN_SMALL_SEEN) != 0;
            *flags |= RPC_CONN_SMALL_SEEN;
            return !was_set;
        }
        false
    }

    /// Internal: mark `core` as a small-RPC connection and attempt one-time
    /// fast-egress graduation.
    #[inline]
    pub(crate) fn note_small_rpc_activity(&mut self, core: ntcp::ConnectionId) {
        if !self
            .rpc
            .as_ref()
            .is_some_and(|r| r.enabled && r.burst_active)
        {
            return;
        }
        self.mark_small_rpc_conn(core);
        self.maybe_graduate_rpc_fast(core);
    }

    /// Internal: prepare/graduate an established small-RPC connection onto
    /// `RPC_FAST_OK` and install an optional A6 hardware `rte_flow` MARK rule.
    ///
    /// No-ops immediately when `NTCP_RPC_FAST` burst mode is inactive, when
    /// the connection has never exchanged a small (`<= 256 B`) RPC payload
    /// (preventing Bulk RX/TX thrash), or when fast egress was already
    /// published under the current valid egress epoch (`Endpoint` auto-arms
    /// `RPC_FAST_OK` internally on `read()` / `refresh_in_turn()`).
    #[inline]
    pub(crate) fn maybe_graduate_rpc_fast(&mut self, core: ntcp::ConnectionId) {
        let Some(rpc) = self.rpc.as_ref() else {
            return;
        };
        if !rpc.enabled || !rpc.burst_active {
            return;
        }
        let core_slot = core.index() as u32;
        let idx = core_slot as usize;
        if !rpc.core_to_native.get(idx).is_some_and(|m| m.active) {
            return;
        }
        if self
            .endpoint
            .rpc_slot_hot(core_slot)
            .is_some_and(|hot| hot.fast_ok())
        {
            if rpc.conn_flow_mark[idx] == 0
                && (rpc.conn_rpc_flags[idx] & RPC_CONN_FLOW_MARK_TRIED) == 0
            {
                self.maybe_install_rpc_flow_mark(core, core_slot);
            }
            return;
        }
        if (rpc.conn_rpc_flags[idx] & RPC_CONN_SMALL_SEEN) == 0 {
            return;
        }
        if !rpc.conn_tx_fifo[idx].is_empty() || rpc.is_handoff_pending(core_slot) {
            return;
        }
        // O(1) TCP eligibility pre-check FIRST: skip `Host::rpc_egress_table()`,
        // `refresh_route`, `Member::connected`, and `rpc_prepare_fast_egress`
        // completely while the connection is recovering or otherwise ineligible
        // (~612 cyc/req saved on cold pipelined paths).
        if self.endpoint.rpc_fast_candidate_quick(core) {
            if self.host.rpc_egress_table().is_none() {
                self.rpc.as_deref_mut().unwrap().bump_egress_epoch();
            }
            self.rpc.as_deref_mut().unwrap().egress_valid = false;
            if self
                .host
                .rpc_prepare_fast_egress(&mut self.endpoint, core, self.now)
                .is_some()
            {
                let rpc = self.rpc.as_deref_mut().unwrap();
                rpc.conn_egress_epoch[idx] = rpc.egress_epoch;
                self.refresh_rpc_send_cap(core);
                if self
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|hot| hot.fast_ok())
                {
                    self.maybe_install_rpc_flow_mark(core, core_slot);
                }
            }
            return;
        }
        // Pipelined cold->fast re-graduation with `1..=k` clean unacked original
        // flights (never requires a pipelined connection to drain to idle!).
        let max_ring_avail = RPC_RETX_SLOTS
            .saturating_sub(usize::from(rpc.retx_ring.live_count()))
            .min(RPC_GRADUATE_MAX_FLIGHTS) as u16;
        if max_ring_avail == 0 {
            return;
        }
        let max_payload_bytes = u32::from(max_ring_avail) * (RPC_RETX_SLOT_BYTES as u32);
        if self.endpoint.rpc_fast_candidate_with_flights_quick(
            core,
            max_ring_avail,
            max_payload_bytes,
        ) {
            self.try_graduate_with_cold_flights(core);
        }
    }

    /// Cold-path pipelined graduation: prepares egress, ensures infallible
    /// contiguous space in `RpcRetxRing`, atomically extracts clean original
    /// cold flights via `Endpoint::rpc_graduate_with_cold_flights` using
    /// persistent scratch buffers (zero per-call `malloc`/`memset`/`free`),
    /// populates `conn_tx_fifo[core_slot]` + `RpcRetxRing`, and installs any flow mark.
    #[cold]
    #[inline(never)]
    fn try_graduate_with_cold_flights(&mut self, core: ntcp::ConnectionId) {
        let core_slot = core.index() as u32;
        let idx = core_slot as usize;
        // Check contiguous ring room BEFORE touching `Host::rpc_prepare_fast_egress`
        // or scratch buffers so a full ring skips graduation cleanly in O(1).
        let free_run = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let mut run = rpc.retx_ring.free_tail_run();
            while run < RPC_GRADUATE_MAX_FLIGHTS && rpc.retx_ring.active_cap() < RPC_RETX_SLOTS {
                if !rpc.retx_ring.expand_active_window(&mut rpc.conn_tx_fifo) {
                    break;
                }
                run = rpc.retx_ring.free_tail_run();
            }
            run.min(RPC_GRADUATE_MAX_FLIGHTS)
        };
        if free_run == 0 {
            return;
        }
        if self.host.rpc_egress_table().is_none() {
            self.rpc.as_deref_mut().unwrap().bump_egress_epoch();
        }
        self.rpc.as_deref_mut().unwrap().egress_valid = false;
        let Some(neigh_id) = self
            .host
            .rpc_prepare_fast_egress(&mut self.endpoint, core, self.now)
        else {
            return;
        };
        self.rpc.as_deref_mut().unwrap().conn_egress_epoch[idx] =
            self.rpc.as_ref().unwrap().egress_epoch;
        self.refresh_rpc_send_cap(core);
        if self
            .endpoint
            .rpc_slot_hot(core_slot)
            .is_some_and(|hot| hot.fast_ok())
        {
            self.maybe_install_rpc_flow_mark(core, core_slot);
            return;
        }
        let Some(path_mtu_payload) = self
            .host
            .rpc_egress_table()
            .and_then(|t| t.get(neigh_id))
            .map(|p| p.mtu_payload)
        else {
            return;
        };

        let payload_cap = free_run * RPC_RETX_SLOT_BYTES;
        let (mut out_flights, mut payload_buf) = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            (
                std::mem::take(&mut rpc.extract_flights_scratch),
                std::mem::take(&mut rpc.extract_payload_scratch),
            )
        };
        if out_flights.len() < free_run {
            let extra = free_run - out_flights.len();
            if out_flights.try_reserve_exact(extra).is_err() {
                let rpc = self.rpc.as_deref_mut().unwrap();
                rpc.extract_flights_scratch = out_flights;
                rpc.extract_payload_scratch = payload_buf;
                return;
            }
            out_flights.resize(free_run, RpcExtractedFlight::default());
        }
        if payload_buf.len() < payload_cap {
            let extra = payload_cap - payload_buf.len();
            if payload_buf.try_reserve_exact(extra).is_err() {
                let rpc = self.rpc.as_deref_mut().unwrap();
                rpc.extract_flights_scratch = out_flights;
                rpc.extract_payload_scratch = payload_buf;
                return;
            }
            payload_buf.resize(payload_cap, 0u8);
        }

        let count_opt = self.endpoint.rpc_graduate_with_cold_flights(
            core,
            neigh_id,
            path_mtu_payload,
            RPC_RETX_SLOT_BYTES as u16,
            &mut out_flights[..free_run],
            &mut payload_buf[..payload_cap],
        );

        if let Some(count) = count_opt
            && count != 0
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let had_other_live = rpc.retx_ring.live_count() != 0;
            let fifo = &mut rpc.conn_tx_fifo[idx];
            debug_assert!(fifo.is_empty());
            for f in &out_flights[..count] {
                let off = f.payload_offset as usize;
                let len = usize::from(f.payload_len);
                debug_assert!(rpc.retx_ring.next_slot_occupied().is_none());
                let _ = rpc.retx_ring.alloc_slot_for_conn(
                    fifo,
                    core_slot,
                    f.tx_instant,
                    f.seq_start,
                    f.seq_end,
                    &payload_buf[off..off + len],
                );
            }
            if had_other_live {
                rpc.retx_ring.note_out_of_order_tx();
            }
            rpc.pto_deferred_until = 0;
        }
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            rpc.extract_flights_scratch = out_flights;
            rpc.extract_payload_scratch = payload_buf;
        }
        if count_opt.is_some() {
            self.maybe_install_rpc_flow_mark(core, core_slot);
        }
    }

    /// Internal: prepare before a slow `Network::drive(now, budget)` call.
    /// Finishes any active fast RX burst and, when `budget.receive != 0`,
    /// retires all live `RpcRetxRing` flights and queued `pending_fast_rx`
    /// frames into cold `Endpoint` so slow ingress preserves exact byte order
    /// and receive-window accounting on hot->cold transitions.
    #[inline(always)]
    pub(crate) fn prepare_slow_drive(&mut self, receive_budget: usize) -> Result<()> {
        if !self.rpc.as_ref().is_some_and(|r| r.burst_active) {
            return Ok(());
        }
        self.prepare_slow_drive_active(receive_budget)
    }

    #[cold]
    #[inline(never)]
    fn prepare_slow_drive_active(&mut self, receive_budget: usize) -> Result<()> {
        if self.has_active_rpc_rx_burst() {
            self.finish_rpc_rx_burst()?;
        }
        self.flush_pending_rpc_tx_if_any()?;
        self.rpc.as_deref_mut().unwrap().egress_valid = false;
        // Only retire all live fast connections when slow `drive()` will
        // actually consume ingress (`receive_budget != 0`). Egress/timer-only
        // `drive(now, receive=0)` calls never touch `self.retained` or
        // `self.inlet` and MUST NOT demote unrelated healthy `RPC_FAST_OK`
        // connections!
        if receive_budget != 0 {
            if self
                .rpc
                .as_ref()
                .is_some_and(|r| r.retx_ring.live_count() != 0)
            {
                self.retire_all_rpc_tx_to_cold();
            }
            if self
                .rpc
                .as_ref()
                .is_some_and(|r| r.pending_fast_rx_count != 0)
            {
                self.flush_all_pending_fast_rx_to_cold();
            }
        }
        Ok(())
    }

    /// Internal: earliest fast-path timer deadline (delayed ACK or TX PTO) for
    /// `Network::timer_deadline()`. Returns `None` immediately when `!burst_active`.
    #[inline]
    pub(crate) fn rpc_timer_deadline(&self) -> Option<Instant> {
        let rpc = self.rpc.as_ref()?;
        if !rpc.burst_active {
            return None;
        }
        let delack = rpc.delack_ring.earliest_deadline();
        let retx = self.rpc_retx_timer_deadline(rpc);
        match (delack, retx) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    #[inline]
    fn rpc_retx_timer_deadline(&self, rpc: &RpcBurstState) -> Option<Instant> {
        if rpc.retx_ring.live_count() == 0 {
            return None;
        }
        let pto_ticks = ticks_from_us(self.config.tcp.connection.timebase, u64::from(rpc.min_pto_us));
        if rpc.retx_ring.live_count() == 1 && !rpc.retx_ring.has_out_of_order_tx {
            let (cs, tx_at) = rpc.retx_ring.oldest_live_entry()?;
            if rpc.is_handoff_pending(cs) {
                return None;
            }
            let floor = tx_at.saturating_add(pto_ticks);
            return Some(
                self.endpoint
                    .rpc_flight_pto_deadline(cs)
                    .map_or(floor, |d| d.max(floor)),
            );
        }
        rpc.retx_ring.earliest_exact_deadline(|cs, tx_at| {
            if rpc.is_handoff_pending(cs) {
                return None;
            }
            let floor = tx_at.saturating_add(pto_ticks);
            Some(
                self.endpoint
                    .rpc_flight_pto_deadline(cs)
                    .map_or(floor, |d| d.max(floor)),
            )
        })
    }

    /// Cold helper: check floor-expired `RpcRetxRing` entries against each
    /// connection's exact RFC 8985 §7.2 / RFC 6298 §5.3 `rpc_flight_pto_deadline`,
    /// promoting only truly due connections and caching `pto_deferred_until` so
    /// live progressing pipelined flows never spuriously promote or re-scan per burst.
    #[cold]
    #[inline(never)]
    fn promote_due_rpc_retx_timeouts(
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
            let rpc = self.rpc.as_ref().unwrap();
            let flags = &rpc.conn_rpc_flags;
            let has_pending = !rpc.handoff_pending_conns.is_empty();
            let endpoint = &self.endpoint;
            rpc.retx_ring.scan_floor_expired(
                now,
                pto_ticks,
                |cs| {
                    has_pending
                        && flags
                            .get(cs as usize)
                            .is_some_and(|&f| (f & RPC_CONN_HANDOFF_PENDING) != 0)
                },
                |cs| {
                    if let Some(deadline) = endpoint.rpc_flight_pto_deadline(cs)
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

        let rpc = self.rpc.as_deref_mut().unwrap();
        if due_len >= cap {
            rpc.pto_deferred_until = 0;
        } else {
            let max_defer = now.saturating_add((pto_ticks / 4).max(1));
            let next_check = match (min_deferred, earliest_future) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) | (None, Some(a)) => a,
                (None, None) => max_defer,
            };
            rpc.pto_deferred_until = next_check.min(max_defer);
        }
        Ok((promoted, blocked))
    }

    /// Internal: promote any due fast-path delayed-ACK or TX PTO entries at `now`
    /// into cold `Endpoint` timers (called from `Network::drive_inner` when
    /// `burst_active`, so waking at `Network::next_deadline()` and running
    /// `Network::drive(now, receive=0)` fires fast-path timers cleanly).
    #[cold]
    #[inline(never)]
    pub(crate) fn promote_due_rpc_timers(&mut self, now: Instant) {
        let timebase = self.config.tcp.connection.timebase;
        if self.rpc.is_none() {
            return;
        }
        if self.rpc_has_handoff_pending() {
            let _ = self.retry_pending_rpc_handoffs(now);
        }
        if self
            .rpc
            .as_ref()
            .unwrap()
            .delack_ring
            .earliest_deadline()
            .is_some_and(|d| d <= now)
        {
            let mut promoted = 0usize;
            while promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                let popped = {
                    let rpc = self.rpc.as_deref_mut().unwrap();
                    let Some((core_slot, dslot)) = rpc.delack_ring.pop_due(now) else {
                        break;
                    };
                    if let Some(entry) = rpc.conn_delack_slot.get_mut(core_slot as usize)
                        && *entry == dslot
                    {
                        *entry = RPC_NONE_U16;
                    }
                    core_slot
                };
                if self
                    .endpoint
                    .rpc_slot_hot(popped)
                    .is_some_and(|h| h.fast_ok())
                    && self
                        .sync_conn_fast_state_and_promote_timeout(popped, now, true)
                        .unwrap_or(false)
                {
                    promoted += 1;
                }
            }
        }
        if self.rpc.as_ref().unwrap().retx_ring.live_count() != 0 {
            let pto_ticks = ticks_from_us(timebase, u64::from(self.rpc.as_ref().unwrap().min_pto_us));
            let needs_check = self
                .rpc
                .as_deref_mut()
                .unwrap()
                .retx_ring
                .oldest_reached_floor(now, pto_ticks);
            if needs_check {
                let _ = self.promote_due_rpc_retx_timeouts(
                    now,
                    pto_ticks,
                    MAX_TIMEOUT_PROMOTIONS_PER_BURST,
                );
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn retire_all_rpc_tx_to_cold(&mut self) {
        let Some(rpc) = self.rpc.as_ref() else {
            return;
        };
        if rpc.retx_ring.live_count() == 0 {
            return;
        }
        let mut live_conns = Vec::new();
        rpc.retx_ring.collect_live_core_slots(&mut live_conns);
        for core_slot in live_conns {
            if self
                .rpc
                .as_ref()
                .is_some_and(|r| !r.conn_tx_fifo[core_slot as usize].is_empty())
            {
                let _ = self.sync_conn_fast_state_to_cold(core_slot);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_all_pending_fast_rx_to_cold(&mut self) {
        let Some(len) = self.rpc.as_ref().map(|r| r.pending_fast_rx.len()) else {
            return;
        };
        for conn_slot in 0..len {
            if self.rpc.as_ref().unwrap().pending_fast_rx_count == 0 {
                break;
            }
            let core_slot = {
                let rpc = self.rpc.as_ref().unwrap();
                if rpc.pending_fast_rx[conn_slot].is_empty() {
                    continue;
                }
                let meta = rpc.native_to_core[conn_slot];
                if !meta.active {
                    continue;
                }
                meta.core_slot
            };
            let _ = self.sync_conn_fast_state_to_cold(core_slot);
        }
    }

    /// Internal: release any active RX burst and remove installed hardware
    /// `rte_flow` MARK rules on `Network::drop`.
    pub(crate) fn drop_rpc_burst(&mut self) {
        if let Some(rpc) = self.rpc.as_deref_mut() {
            if rpc.flow_marks_live != 0 {
                for entry in &mut rpc.conn_flow_mark {
                    let handle = std::mem::take(entry);
                    if handle != 0 {
                        self.io.remove_rpc_flow_mark(handle);
                    }
                }
                rpc.flow_marks_live = 0;
            }
            let burst_len = rpc.active_rx_burst_len;
            rpc.clear_all_pending_tx();
            rpc.pending_tx_spill.clear();
            if burst_len != 0 {
                rpc.active_fast_rx_count = 0;
                rpc.active_fast_rx_live = 0;
                rpc.active_rx_burst_len = 0;
                rpc.burst_replied_mask = 0;
                rpc.burst_immediate_ack_mask = 0;
                self.io.release_rx_burst(burst_len);
            }
        }
    }

    /// Internal: drain any active/queued fast-RX bytes for `id` into `out`,
    /// returning the number of bytes copied (0 if none). Called by `read_into`
    /// so `try_read` / `try_read_len` stay 100% consistent with fast RX.
    #[inline]
    pub(crate) fn read_rpc_rx_prefix(&mut self, id: ConnId, out: &mut [u8]) -> usize {
        if !self.has_any_rpc_rx() || out.is_empty() {
            return 0;
        }
        self.try_read_fast_rx(id, out).unwrap_or(0)
    }

    /// Internal: pop one owned payload-trimmed [`RxFrame`] from `pending_fast_rx`
    /// or promote the active `fast_rx_slots[id.slot]` without copying its payload
    /// into a user buffer (used by [`Network::try_read_frames`]).
    pub(crate) fn take_rpc_rx_frame(&mut self, id: ConnId) -> Result<Option<RxFrame>> {
        if !self.has_any_rpc_rx() {
            return Ok(None);
        }
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return Ok(None);
        };
        let Some(meta) = rpc.native_to_core.get_mut(id.slot) else {
            return Ok(None);
        };
        if !meta.active || meta.generation != id.generation {
            return Ok(None);
        }
        if rpc.pending_fast_rx_count != 0
            && let Some(frame) = rpc.pending_fast_rx[id.slot].pop_front()
        {
            if rpc.pending_fast_rx[id.slot].is_empty() {
                rpc.pending_fast_rx_count -= 1;
            }
            meta.read_cursor_delta += frame.len() as u64;
            self.clear_empty_reader_slot(id.slot);
            return Ok(Some(frame));
        }
        let slot = rpc.fast_rx_slots[id.slot];
        if !slot.is_active() || slot.generation != id.generation {
            return Ok(None);
        }
        rpc.fast_rx_slots[id.slot].clear();
        rpc.active_fast_rx_live -= 1;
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
            Err(error) => return Err(self.stop_with_error(error)),
        };
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.native_to_core[id.slot].read_cursor_delta += frame.len() as u64;
        }
        self.clear_empty_reader_slot(id.slot);
        Ok(Some(frame))
    }

    /// Internal: check whether slow work, timers, or queued events are pending.
    #[inline]
    fn rpc_slow_work_pending(&self, now: Instant) -> bool {
        self.work_pending()
            || self.events_pending()
            || self.rpc_has_handoff_pending()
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
    ///    `RpcRetxRing`, promoting lingering unacked replies to cold recovery
    ///    via `rpc_retire_evicted_slot` + `rpc_promote_timeout`.
    /// 2. Drains up to `max_burst.min(out_ready.len()).min(RX_BURST_MAX)`
    ///    direct packet descriptors via [`PacketIo::receive_rx_burst`].
    /// 3. For each descriptor: runs `validate_rx_eth_ipv4_tcp` →
    ///    `endpoint.rpc_demux_lookup` → `endpoint.rpc_rx_accept`.
    ///    - `FastData`: retires prior `tx_slot` in `RpcRetxRing`, stashes the
    ///      borrowed payload pointer in `fast_rx_slots[conn_slot]`, and writes
    ///      an [`RpcReadyEvent`] directly into `out_ready` (zero `RxFrame`,
    ///      zero `RxQueue`, zero `SlotQueue`, zero `RxFrameCount` atomic).
    ///    - `FastPureAck`: retires prior `tx_slot`; slot released in bulk at
    ///      [`Self::finish_rpc_rx_burst`].
    ///    - Any slow/non-fast packet: promotes via [`PacketIo::promote_rx_slot`]
    ///      into the general slow ingress pipeline seamlessly.
    ///
    /// Callers MUST invoke [`Self::finish_rpc_rx_burst`] after reading ready
    /// requests (or before the next blocking wait) to flush staged TX replies,
    /// promote any unconsumed fast-RX slots, and bulk-free the burst's mbufs.
    pub fn drive_rpc_fast(
        &mut self,
        now: Instant,
        max_burst: usize,
        out_ready: &mut [RpcReadyEvent],
    ) -> Result<RpcDriveSummary> {
        self.running()?;
        if self.has_active_rpc_rx_burst() {
            self.finish_rpc_rx_burst()?;
        }
        self.flush_pending_rpc_tx_if_any()?;
        if !self.rpc.as_ref().is_some_and(|r| r.enabled) {
            return Ok(RpcDriveSummary {
                slow_work_pending: self.rpc_slow_work_pending(now),
                ..Default::default()
            });
        }
        self.rpc.as_deref_mut().unwrap().burst_active = true;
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

        let mut summary = RpcDriveSummary::default();
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let now_us = {
            let egress_ok = self.host.rpc_egress_table().is_some();
            let rpc = self.rpc.as_deref_mut().unwrap();
            if !egress_ok && rpc.egress_valid {
                rpc.bump_egress_epoch();
            }
            rpc.egress_valid = egress_ok;
            let us = rpc.cached_now_us(now, timebase);
            let _ = rpc.cached_ts_tick(now, timebase, granularity);
            us
        };

        // 0. Retry any connections whose previous cold handoff was blocked by
        //    memory pressure (1 predicted-not-taken branch on the common path).
        if self.rpc_has_handoff_pending() {
            core::hint::cold_path();
            let completed = self.retry_pending_rpc_handoffs(now)?;
            if completed != 0 || self.rpc_has_handoff_pending() {
                summary.slow_work_pending = true;
            }
        }

        // 0b. Replay any retained cold packets whose owning connection's output
        //     reservation has cleared, without perturbing unrelated `RPC_FAST_OK`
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
        //    `Endpoint::rpc_delayed_ack_us(slot)`; checking before RX ensures a
        //    `delayed_ack_us == 0` request arriving in THIS burst still gets a
        //    chance to piggyback its ACK on the application reply).
        if self
            .rpc
            .as_ref()
            .unwrap()
            .delack_ring
            .earliest_deadline()
            .is_some_and(|d| d <= now)
        {
            core::hint::cold_path();
            while summary.timeouts_promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                let core_slot = {
                    let rpc = self.rpc.as_deref_mut().unwrap();
                    let Some((cs, dslot)) = rpc.delack_ring.pop_due(now) else {
                        break;
                    };
                    if let Some(entry) = rpc.conn_delack_slot.get_mut(cs as usize)
                        && *entry == dslot
                    {
                        *entry = RPC_NONE_U16;
                    }
                    cs
                };
                if self
                    .endpoint
                    .rpc_slot_hot(core_slot)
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
        //    already present in the NIC ring retire their `RpcRetxRing` slots first.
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
            let rpc = self.rpc.as_deref_mut().unwrap();
            rpc.active_rx_burst_len = received;
            rpc.active_fast_rx_count = 0;
            rpc.active_fast_rx_live = 0;
            rpc.burst_now_instant = now;
            rpc.burst_replied_mask = 0;
            rpc.burst_immediate_ack_mask = 0;
        }

        let Link::Ethernet { local_mac, .. } = self.config.link else {
            unreachable!("RPC fast path requires Ethernet link")
        };
        let IpAddr::V4(local_ipv4) = self.config.local_address else {
            unreachable!("RPC fast path requires IPv4 address")
        };
        let local_ipv4_be = u32::from_ne_bytes(local_ipv4.octets());

        // 3. Process each packet in the burst with 2-ahead RX data prefetch and
        //    1-ahead `HotRpcConn` / `RpcDemuxTable` prefetch (A2).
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
                    self.endpoint.rpc_prefetch_hot(next_slot);
                    if let Some(meta) = self
                        .rpc
                        .as_ref()
                        .unwrap()
                        .core_to_native
                        .get(next_slot as usize)
                    {
                        prefetch_t0(meta);
                    }
                } else if !next.data.is_null() && next.len >= (RPC_ETH_IPV4_LEN + 20) as u16 {
                    #[allow(unsafe_code)]
                    // SAFETY: `receive_rx_burst` guarantees `next.data` has
                    // `next.len >= 54` initialized bytes valid for this burst.
                    let next_hdr =
                        unsafe { core::slice::from_raw_parts(next.data, RPC_ETH_IPV4_LEN + 4) };
                    let next_key = RpcDemuxKey {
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
                        .rpc_prefetch_demux(next_key, next.rss_hash, 0);
                }
            }

            let slot = slots[i];
            summary.rx_packets += 1;
            self.counters.received += 1;
            let mut rx_classified = false;

            if !slot.data.is_null() && slot.len >= (RPC_ETH_IPV4_LEN + 20) as u16 {
                #[allow(unsafe_code)]
                // SAFETY: `receive_rx_burst` guarantees `slot.data` points to
                // `slot.len` initialized frame bytes valid until `release_rx_burst`
                // or `promote_rx_slot`, neither of which has run for `slot.slot_token`.
                let frame = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };

                if let Some(l2l3) = validate_rx_eth_ipv4_tcp(
                    frame,
                    local_mac,
                    local_ipv4_be,
                    slot.l3_good,
                    slot.l4_good,
                ) && l2l3.tcp_bytes.len() >= 20
                {
                    let wire_ports = u32::from_be_bytes([
                        l2l3.tcp_bytes[0],
                        l2l3.tcp_bytes[1],
                        l2l3.tcp_bytes[2],
                        l2l3.tcp_bytes[3],
                    ])
                    .rotate_left(16);
                    let key = RpcDemuxKey {
                        peer_ipv4_be: l2l3.peer_ipv4_be,
                        wire_ports,
                    };
                    if let Some(core_slot) =
                        self.endpoint
                            .rpc_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
                    {
                        rx_classified = true;
                        // A1: flat 32 B lookup — zero touch of 224 B `Endpoint::Slot`,
                        // `core_slots`, or cold `self.connections[conn_slot]`.
                        let core_meta = self.rpc.as_ref().unwrap().core_to_native[core_slot as usize];
                        if !core_meta.active {
                            core::hint::cold_path();
                            self.rpc.as_deref_mut().unwrap().stats.rx_slot_fallback += 1;
                        } else {
                            let conn_slot = core_meta.conn_slot as usize;
                            let queue_full = {
                                let rpc = self.rpc.as_ref().unwrap();
                                rpc.pending_fast_rx_count != 0
                                    && rpc.pending_fast_rx[conn_slot].frames.len()
                                        >= usize::from(RPC_MAX_PIPE_FLIGHT)
                            };
                            if queue_full {
                                core::hint::cold_path();
                                self.rpc.as_deref_mut().unwrap().stats.rx_fallbacks
                                    [RpcRxFallbackReason::RxQueueDepthLimit.index()] += 1;
                                if !self.sync_conn_fast_state_to_cold_at(core_slot, now)?
                                    && self.rpc_fast_state_unsynced(core_slot)
                                {
                                    summary.slow_work_pending = true;
                                    i += 1;
                                    continue;
                                }
                            } else {
                                match self.endpoint.rpc_rx_accept_pipelined(
                                    core_slot,
                                    now_us,
                                    key,
                                    l2l3.tcp_bytes,
                                ) {
                                    RpcPipeRxOutcome::FastData {
                                        slot: accepted_slot,
                                        payload_offset,
                                        payload_len,
                                        acked_to,
                                        acked_bytes,
                                        in_flight_segs,
                                        need_immediate_ack,
                                    } => {
                                        let frame_payload_off =
                                            RPC_ETH_IPV4_LEN + usize::from(payload_offset);
                                        debug_assert!(
                                            frame_payload_off + usize::from(payload_len)
                                                <= usize::from(slot.len)
                                        );
                                        let generation = core_meta.generation;
                                        let record = core_meta.record();
                                        if acked_bytes != 0 {
                                            let rpc = self.rpc.as_deref_mut().unwrap();
                                            let fifo =
                                                &mut rpc.conn_tx_fifo[accepted_slot as usize];
                                            rpc.retx_ring.retire_conn_acked(
                                                fifo,
                                                acked_to,
                                                in_flight_segs,
                                            );
                                        }
                                        // Pipelined multi-segment RX within one burst:
                                        // spill the older active slot to `pending_fast_rx`
                                        // while keeping `RPC_FAST_OK` armed!
                                        if self.rpc.as_ref().unwrap().fast_rx_slots[conn_slot]
                                            .is_active()
                                        {
                                            core::hint::cold_path();
                                            self.move_active_fast_rx_to_pending(conn_slot)?;
                                        }
                                        let emit_new_idx = {
                                            let rpc = self.rpc.as_deref_mut().unwrap();
                                            // A3: defer `delack_ring` arming until
                                            // `finish_rpc_rx_burst` for unreplied slots.
                                            if rpc.delack_ring.live_count() != 0 {
                                                rpc.clear_delack_slot(accepted_slot);
                                            }
                                            rpc.fast_rx_slots[conn_slot] = FastRxSlot {
                                                payload_ptr: slot
                                                    .data
                                                    .wrapping_add(frame_payload_off),
                                                generation,
                                                slot_token: slot.slot_token,
                                                payload_len,
                                                frame_payload_off: frame_payload_off as u16,
                                            };
                                            rpc.active_fast_rx_live += 1;
                                            let existing_bidx =
                                                rpc.native_to_core[conn_slot].burst_idx;
                                            if existing_bidx == u8::MAX {
                                                let bidx = rpc.active_fast_rx_count;
                                                rpc.active_fast_rx[bidx] = ActiveFastRx {
                                                    conn_slot: conn_slot as u32,
                                                    core_slot: accepted_slot,
                                                };
                                                rpc.native_to_core[conn_slot].burst_idx =
                                                    bidx as u8;
                                                rpc.active_fast_rx_count = bidx + 1;
                                                if need_immediate_ack {
                                                    rpc.burst_immediate_ack_mask |= 1u32 << bidx;
                                                }
                                                Ok(bidx)
                                            } else {
                                                let bidx = usize::from(existing_bidx);
                                                if need_immediate_ack {
                                                    rpc.burst_immediate_ack_mask |= 1u32 << bidx;
                                                }
                                                Err(bidx)
                                            }
                                        };
                                        self.clear_empty_reader_slot(conn_slot);
                                        match emit_new_idx {
                                            Ok(bidx) => {
                                                debug_assert_eq!(bidx, summary.fast_ready);
                                                out_ready[bidx] = RpcReadyEvent {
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
                                    RpcPipeRxOutcome::FastPureAck {
                                        slot: accepted_slot,
                                        acked_to,
                                        acked_bytes,
                                        in_flight_segs,
                                    } => {
                                        if acked_bytes != 0 {
                                            let rpc = self.rpc.as_deref_mut().unwrap();
                                            let fifo =
                                                &mut rpc.conn_tx_fifo[accepted_slot as usize];
                                            rpc.retx_ring.retire_conn_acked(
                                                fifo,
                                                acked_to,
                                                in_flight_segs,
                                            );
                                        }
                                        summary.fast_acks += 1;
                                        i += 1;
                                        continue;
                                    }
                                    RpcPipeRxOutcome::SlowPath(reason) => {
                                        core::hint::cold_path();
                                        self.rpc.as_deref_mut().unwrap().stats.rx_fallbacks
                                            [reason.index()] += 1;
                                        if !self.sync_conn_fast_state_to_cold_at(core_slot, now)?
                                            && self.rpc_fast_state_unsynced(core_slot)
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
            // `drive_rpc_fast`'s hot loop.
            core::hint::cold_path();
            if !rx_classified {
                self.rpc.as_deref_mut().unwrap().stats.rx_native_non_fast += 1;
            }
            i += self.drive_rpc_slow_from_burst(&slots[..received], i, now, &mut summary)?;
        }

        // 4. O(1) FIFO oldest-bit TX PTO timeout check over `RpcRetxRing` after
        //    draining the RX burst so already-arrived ACKs retire first.
        //    Gated against exact RFC 8985 §7.2 / RFC 6298 §5.3 `rpc_flight_pto_deadline`
        //    on the cold path so live progressing pipelined flows never spuriously promote.
        if self.rpc.as_ref().unwrap().retx_ring.live_count() != 0 {
            let pto_ticks = ticks_from_us(timebase, u64::from(self.rpc.as_ref().unwrap().min_pto_us));
            let needs_check = {
                let rpc = self.rpc.as_deref_mut().unwrap();
                rpc.retx_ring.oldest_reached_floor(now, pto_ticks)
                    && now >= rpc.pto_deferred_until
            };
            if needs_check {
                core::hint::cold_path();
                let (promoted, pending_blocked) = self.promote_due_rpc_retx_timeouts(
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
        if received != 0 && self.rpc.as_ref().is_some_and(|r| r.active_fast_rx_live == 0) {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let burst_len = rpc.active_rx_burst_len;
            rpc.active_fast_rx_count = 0;
            rpc.active_rx_burst_len = 0;
            rpc.burst_replied_mask = 0;
            rpc.burst_immediate_ack_mask = 0;
            self.io.release_rx_burst(burst_len);
        }

        if summary.slow_packets != 0 {
            self.collect_core_events();
            if self.rpc_has_handoff_pending() {
                core::hint::cold_path();
                let _ = self.retry_pending_rpc_handoffs(now)?;
            }
            self.maintain_connections()?;
        }
        summary.slow_work_pending |= self.rpc_slow_work_pending(now);
        Ok(summary)
    }

    /// Out-of-line slow/bulk RX fallback for `drive_rpc_fast`: tries consecutive
    /// same-flow batching (`deliver_burst_slow_run`) when the next slot shares
    /// the 4-tuple, otherwise promotes the single slow slot.
    #[cold]
    #[inline(never)]
    fn drive_rpc_slow_from_burst(
        &mut self,
        slots: &[RxBurstSlot],
        index: usize,
        now: Instant,
        summary: &mut RpcDriveSummary,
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
                if let Some(rpc) = self.rpc.as_deref_mut() {
                    rpc.egress_valid = false;
                }
                if let Some((key, fdir_mark, rss_hash)) = pure_ack_grad {
                    let target_core_slot =
                        self.endpoint.rpc_demux_lookup(fdir_mark, rss_hash, key);
                    self.maybe_graduate_pure_ack_flow(target_core_slot, Some(key));
                }
                summary.rx_packets += consumed - 1;
                self.counters.received += (consumed - 1) as u64;
                summary.slow_packets += consumed;
                summary.slow_work_pending = true;
                return Ok(consumed);
            }
        }
        self.drive_rpc_slow_slot(slots[index], now)?;
        summary.slow_packets += 1;
        summary.slow_work_pending = true;
        Ok(1)
    }

    /// Promote a single non-fast packet from the active RX burst and deliver it
    /// through the general slow TCP/IP/ARP ingress pipeline.
    #[cold]
    #[inline(never)]
    fn drive_rpc_slow_slot(&mut self, slot: RxBurstSlot, now: Instant) -> Result<()> {
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.egress_valid = false;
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
                .rpc_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
        });
        if let Some(core_slot) = target_core_slot {
            let needs_sync = self
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
                || self.rpc.as_ref().is_some_and(|r| {
                    let idx = core_slot as usize;
                    r.is_handoff_pending(core_slot)
                        || r.conn_tx_fifo.get(idx).is_some_and(|f| !f.is_empty())
                        || r.core_to_native
                            .get(idx)
                            .is_some_and(|m| m.active && self.has_rpc_rx_slot(m.conn_slot as usize))
                });
            if needs_sync
                && !self.sync_conn_fast_state_to_cold_at(core_slot, now)?
                && self.rpc_fast_state_unsynced(core_slot)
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
        // and LRO packets must never trigger `maybe_graduate_rpc_fast`.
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
        raw_key: Option<RpcDemuxKey>,
    ) {
        let grad_core = target_core_slot
            .and_then(|core_slot| {
                let cmeta = self
                    .rpc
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
                // the connection was ever inserted into `rpc_demux`).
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
                    .rpc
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
            self.maybe_graduate_rpc_fast(core);
        }
    }

    /// Read fast-path RPC request bytes straight from `fast_rx_slots[id.slot]`
    /// (~5 cyc on closed-loop single-segment RPC) and/or `pending_fast_rx[id.slot]`.
    ///
    /// Full-fill contract (POSIX `read()` parity): fills `out` greedily across
    /// any queued overflow frames + the active burst slot so `Some(len)` with
    /// `len < out.len()` guarantees **zero** remaining unread fast-RX bytes for
    /// `id`. Partial reads keep `RPC_FAST_OK` armed and preserve remaining bytes
    /// (and pinned frame truesize) in `pending_fast_rx[id.slot]`.
    #[inline]
    pub fn try_read_fast_rx(&mut self, id: ConnId, out: &mut [u8]) -> Option<usize> {
        if self.stopped || id.instance != self.instance || out.is_empty() {
            return None;
        }
        let rpc = self.rpc.as_deref_mut()?;
        if rpc.active_fast_rx_live == 0 && rpc.pending_fast_rx_count == 0 {
            return None;
        }
        let meta = rpc.native_to_core.get_mut(id.slot)?;
        if !meta.active || meta.generation != id.generation {
            return None;
        }

        // Pipelined/overflow queue path: drain `pending_fast_rx` first and
        // greedily continue into `fast_rx_slots[id.slot]` so `copied == out.len()`
        // whenever any unread bytes remain.
        if rpc.pending_fast_rx_count != 0 && !rpc.pending_fast_rx[id.slot].is_empty() {
            core::hint::cold_path();
            return self.try_read_fast_rx_queued(id, out);
        }

        // Hot closed-loop path: copy straight out of the active burst's borrowed
        // mbuf without touching cold `self.connections[id.slot]` (A1).
        let slot = &mut rpc.fast_rx_slots[id.slot];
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
            rpc.active_fast_rx_live -= 1;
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
        let slot = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let s = rpc.fast_rx_slots[id.slot];
            let payload_len = usize::from(s.payload_len);
            #[allow(unsafe_code)]
            // SAFETY: `s` is active inside the current RX burst and `take < payload_len`.
            let src = unsafe { core::slice::from_raw_parts(s.payload_ptr, payload_len) };
            out.copy_from_slice(&src[..take]);
            rpc.fast_rx_slots[id.slot].clear();
            rpc.active_fast_rx_live -= 1;
            rpc.native_to_core[id.slot].read_cursor_delta += take as u64;
            s
        };
        let in_burst = {
            let rpc = self.rpc.as_ref().unwrap();
            rpc.active_rx_burst_len != 0 && rpc.native_to_core[id.slot].burst_idx != u8::MAX
        };
        let tail = self.promote_partial_fast_rx_frame(slot, take);
        if let Some(frame) = tail
            && !frame.is_empty()
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let q = &mut rpc.pending_fast_rx[id.slot];
            let was_empty = q.is_empty();
            q.push_back(frame);
            if was_empty {
                rpc.pending_fast_rx_count += 1;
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

    /// Greedy full-fill read across `pending_fast_rx[id.slot]` followed by
    /// `fast_rx_slots[id.slot]` in strict TCP stream order.
    #[cold]
    #[inline(never)]
    fn try_read_fast_rx_queued(&mut self, id: ConnId, out: &mut [u8]) -> Option<usize> {
        let mut copied = 0usize;
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let q = &mut rpc.pending_fast_rx[id.slot];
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
            if q.is_empty() {
                rpc.pending_fast_rx_count -= 1;
            }
        }

        // If `out` still has room and the active burst slot belongs to `id`,
        // continue filling seamlessly so `copied == out.len()` whenever any
        // unread fast-RX bytes remain.
        if copied < out.len() {
            let slot_opt = {
                let rpc = self.rpc.as_ref().unwrap();
                let s = rpc.fast_rx_slots[id.slot];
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
                    let rpc = self.rpc.as_deref_mut().unwrap();
                    rpc.fast_rx_slots[id.slot].clear();
                    rpc.active_fast_rx_live -= 1;
                } else {
                    out[copied..copied + rem].copy_from_slice(&src[..rem]);
                    copied += rem;
                    {
                        let rpc = self.rpc.as_deref_mut().unwrap();
                        rpc.fast_rx_slots[id.slot].clear();
                        rpc.active_fast_rx_live -= 1;
                    }
                    if let Some(tail) = self.promote_partial_fast_rx_frame(slot, rem)
                        && !tail.is_empty()
                    {
                        let rpc = self.rpc.as_deref_mut().unwrap();
                        let q = &mut rpc.pending_fast_rx[id.slot];
                        let was_empty = q.is_empty();
                        q.push_back(tail);
                        if was_empty {
                            rpc.pending_fast_rx_count += 1;
                        }
                    }
                }
            }
        }

        if copied == 0 {
            return None;
        }
        let (still_unread, in_burst) = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            rpc.native_to_core[id.slot].read_cursor_delta += copied as u64;
            let unread = !rpc.pending_fast_rx[id.slot].is_empty()
                || (rpc.fast_rx_slots[id.slot].is_active()
                    && rpc.fast_rx_slots[id.slot].generation == id.generation);
            let burst =
                rpc.active_rx_burst_len != 0 && rpc.native_to_core[id.slot].burst_idx != u8::MAX;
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

    /// Fast-path single-segment RPC reply write with per-connection multi-slot
    /// same-turn coalescing (`64 × min(hot.mss, RPC_RETX_SLOT_BYTES)`).
    ///
    /// - **Idle-direct (`!hot.has_flight()`)**: emits immediately without touching
    ///   the coalescing pool (zero added latency and zero extra copy on closed-loop
    ///   and single-flight open-loop RPC).
    /// - **Pipelined (`hot.has_flight()`)**: packs replies per connection across
    ///   round-robin event-loop connection switches (and monotonic tick advances)
    ///   up to full MSS (`min(hot.mss, RPC_RETX_SLOT_BYTES)`) into a boxed 64-slot
    ///   pool, flushing into one wire packet and one `RpcRetxRing` slot on MSS fill,
    ///   `flush_rpc_tx`, `finish_rpc_rx_burst`, pool-full eviction, or any per-conn
    ///   slow-path boundary.
    ///
    /// Returns:
    /// - `None` when the reply or connection is ineligible for the fast path
    ///   (with exact per-reason diagnostic counter recorded in [`RpcFastStats`]).
    /// - `Some(Ok(data.len()))` when the reply was accepted on the fast path.
    /// - `Some(Err(err))` on a fatal backend error (which stops the network).
    pub fn try_write_rpc_fast(
        &mut self,
        id: ConnId,
        data: &[u8],
        now: Instant,
    ) -> Option<Result<usize>> {
        if self.stopped || data.is_empty() || id.instance != self.instance {
            return None;
        }
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return None;
        };
        if !rpc.enabled {
            return None;
        }
        // A1: flat 32 B lookup — zero touch of cold `self.connections[id.slot]`.
        let (core_slot, pending_idx) = {
            let Some(meta) = rpc.native_to_core.get(id.slot) else {
                rpc.stats.tx_fallbacks[RpcTxFallbackReason::SlotNotFast.index()] += 1;
                return None;
            };
            if !meta.active || meta.generation != id.generation {
                rpc.stats.tx_fallbacks[RpcTxFallbackReason::SlotNotFast.index()] += 1;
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
                if let Err(err) = self.flush_pending_rpc_tx_slot(slot_idx) {
                    return Some(Err(err));
                }
                self.rpc.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
                return None;
            }
            let pmeta = &mut rpc.pending_tx_meta[slot_idx];
            let pend_len = usize::from(pmeta.len);
            let max_len = usize::from(pmeta.max_len);
            let new_len = pend_len + data.len();
            if new_len <= max_len {
                copy_small_slice(&mut rpc.pending_tx_bufs[slot_idx][pend_len..new_len], data);
                pmeta.len = new_len as u16;
                pmeta.last_now = pmeta.last_now.max(now);
                if new_len == max_len
                    && let Err(err) = self.flush_pending_rpc_tx_slot(slot_idx)
                {
                    return Some(Err(err));
                }
                return Some(Ok(data.len()));
            }
            if let Err(err) = self.flush_pending_rpc_tx_slot(slot_idx) {
                return Some(Err(err));
            }
        }

        let rpc = self.rpc.as_deref_mut().unwrap();
        if data.len() > RPC_RETX_SLOT_BYTES {
            core::hint::cold_path();
            rpc.stats.tx_payload_too_large += 1;
            return None;
        }
        if now < self.now {
            core::hint::cold_path();
            rpc.stats.tx_slow_queue_busy += 1;
            return None;
        }
        rpc.burst_active = true;
        // A4: burst-hoisted egress check (validated once per burst in `drive_rpc_fast`;
        // cold fallback refreshes here if caller writes before `drive_rpc_fast`).
        if !rpc.egress_valid {
            core::hint::cold_path();
            let valid = self.host.rpc_egress_table().is_some();
            let rpc = self.rpc.as_deref_mut().unwrap();
            rpc.egress_valid = valid;
            if !valid {
                rpc.stats.tx_egress_not_ready += 1;
                return None;
            }
        }

        // Early 1-CL hot-record pre-validation BEFORE `advance_clock` /
        // `cached_now_us`: avoids ~56+ cyc/req wasted clock work on cold
        // fallbacks and computes the exact coalescing ceiling `max_room` once
        // for the connection's coalescing slot.
        let Some(hot) = self.endpoint.rpc_slot_hot(core_slot) else {
            core::hint::cold_path();
            self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks
                [RpcTxFallbackReason::SlotNotFast.index()] += 1;
            return None;
        };
        if !hot.fast_ok() || self.rpc.as_ref().unwrap().is_handoff_pending(core_slot) {
            core::hint::cold_path();
            self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks
                [RpcTxFallbackReason::SlotNotFast.index()] += 1;
            return None;
        }

        // Idle-direct path (0 bytes in flight) OR pin-and-bypass when all 192
        // coalescing slots are already occupied by other active connections
        // (avoids FIFO/Belady thrashing when >192 connections round-robin in
        // one burst while keeping all 192 pinned connections coalescing to MSS).
        if !hot.has_flight()
            || usize::from(self.rpc.as_ref().unwrap().pending_tx_live) >= RPC_PENDING_TX_SLOTS
        {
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
                self.rpc.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
                return None;
            }
            return self.emit_rpc_fast_tx(id, core_slot, data, now);
        }

        let max_coalesce = usize::from(hot.mss).min(RPC_RETX_SLOT_BYTES);
        if data.len() > max_coalesce {
            core::hint::cold_path();
            self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks
                [RpcTxFallbackReason::PayloadLenInvalid.index()] += 1;
            return None;
        }
        if hot.neigh_id == RPC_NONE_U16 {
            core::hint::cold_path();
            self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks
                [RpcTxFallbackReason::NoEgress.index()] += 1;
            return None;
        }
        let in_flight = if hot.tx_slot == RPC_NONE_U16 {
            1
        } else {
            hot.tx_slot & PIPE_SLOT_COUNT_MASK
        };
        let cc_active = hot.tx_slot != RPC_NONE_U16 && (hot.tx_slot & PIPE_SLOT_CC_ACTIVE) != 0;
        let max_room = if in_flight != 0 || cc_active {
            if in_flight >= RPC_MAX_PIPE_FLIGHT {
                core::hint::cold_path();
                self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks
                    [RpcTxFallbackReason::FlightQueueFull.index()] += 1;
                return None;
            }
            let peer_shift = (hot.hot_flags >> ntcp::RPC_PEER_SCALE_SHIFT) & 0xF;
            let snd_wnd = u32::from(hot.peer_wnd_wire) << peer_shift;
            let send_cap = self.rpc.as_ref().unwrap().conn_send_cap[core_slot as usize];
            let eff_wnd = snd_wnd.min(send_cap);
            let avail = eff_wnd.saturating_sub(hot.flight_bytes()) as usize;
            if data.len() > avail {
                core::hint::cold_path();
                self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks
                    [RpcTxFallbackReason::CwndOrWindowLimited.index()] += 1;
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
            self.rpc.as_deref_mut().unwrap().stats.tx_slow_queue_busy += 1;
            return None;
        }

        let timebase = self.config.tcp.connection.timebase;
        let now_us = self.rpc.as_deref_mut().unwrap().cached_now_us(now, timebase);
        let idle_16us = now_us.wrapping_sub(hot_last_tx_us) >> 4;
        if idle_16us >= u32::from(hot_rto_16us) {
            core::hint::cold_path();
            self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks
                [RpcTxFallbackReason::IdleRestart.index()] += 1;
            return None;
        }

        // Pre-check `RpcRetxRing` wrap collision BEFORE committing bytes into
        // the coalescing pool or mutating `HotRpcConn`.
        if let Some(evicted_core_slot) = self.rpc.as_ref().unwrap().retx_ring.next_slot_occupied() {
            core::hint::cold_path();
            if !self.handle_retx_ring_wrap_eviction(evicted_core_slot, core_slot) {
                return None;
            }
        }

        if data.len() == max_room {
            // Exact full coalesced packet or tight window boundary: emit
            // directly without an extra copy through the coalescing pool.
            return self.emit_rpc_fast_tx(id, core_slot, data, now);
        }

        let rpc = self.rpc.as_deref_mut().unwrap();
        let Some(slot_idx) = rpc.alloc_free_pending_tx_slot() else {
            return self.emit_rpc_fast_tx(id, core_slot, data, now);
        };
        debug_assert!(slot_idx < RPC_PENDING_TX_SLOTS);
        copy_small_payload(&mut rpc.pending_tx_bufs[slot_idx], data);
        rpc.pending_tx_meta[slot_idx] = PendingTxMeta {
            generation: id.generation,
            last_now: now,
            conn_slot: id.slot as u32,
            core_slot,
            len: data.len() as u16,
            max_len: max_room as u16,
        };
        rpc.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
        rpc.pending_tx_live += 1;
        rpc.native_to_core[id.slot].pending_tx_idx = slot_idx as u8;
        Some(Ok(data.len()))
    }

    /// Emit one pre-validated fast-path RPC TX packet (`1..=RPC_RETX_SLOT_BYTES`)
    /// through `rpc_tx_reply_pipelined`, `RpcRetxRing`, and `transmit_rpc_copy_staged`.
    fn emit_rpc_fast_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> Option<Result<usize>> {
        if !self.rpc.as_ref().unwrap().egress_valid {
            core::hint::cold_path();
            let valid = self.host.rpc_egress_table().is_some();
            let rpc = self.rpc.as_deref_mut().unwrap();
            rpc.egress_valid = valid;
            if !valid {
                rpc.stats.tx_egress_not_ready += 1;
                return None;
            }
        }
        // Pre-check `RpcRetxRing` wrap collision BEFORE mutating `HotRpcConn`:
        // evicts any other connection's full FIFO cleanly, or falls back safely
        // if the ring wrapped onto this same connection's still-live flight.
        if let Some(evicted_core_slot) = self.rpc.as_ref().unwrap().retx_ring.next_slot_occupied() {
            core::hint::cold_path();
            if !self.handle_retx_ring_wrap_eviction(evicted_core_slot, core_slot) {
                return None;
            }
        }

        let (unread_rx_truesize, unread_rx_segs) =
            self.rpc_unread_rx_accounting(id.slot, id.generation);

        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let (now_us, ts_tick) = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            (
                rpc.cached_now_us(now, timebase),
                rpc.cached_ts_tick(now, timebase, granularity),
            )
        };

        // A4: single 66 B frame header buffer — write TCP header directly into
        // `[34..66]` and Eth+IPv4 directly into `[0..34]`.
        let mut frame_hdr = [0u8; RPC_ETH_IPV4_LEN + 32];
        let outcome = {
            let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[RPC_ETH_IPV4_LEN..])
                .try_into()
                .expect("exact 32 B TCP header region");
            self.endpoint.rpc_tx_reply_pipelined(
                core_slot,
                now_us,
                ts_tick,
                data.len() as u16,
                unread_rx_truesize,
                unread_rx_segs,
                tcp_hdr,
            )
        };
        let RpcPipeTxOutcome::Fast {
            tcp_header_len,
            neigh_id,
            ipv4_dst_be,
            seq_start,
            seq_end,
            in_flight_segs: _,
        } = outcome
        else {
            core::hint::cold_path();
            if let RpcPipeTxOutcome::SlowPath(reason) = outcome {
                self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
            }
            return None;
        };

        // From this point on, `HotRpcConn` has advanced `snd_nxt` by `data.len()`.
        // Never return `None` (which would cause the caller to write `data` twice).
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            // A3: mark burst slot replied; skip `delack_ring` unless nonempty.
            rpc.mark_burst_conn_done(id.slot);
            if rpc.delack_ring.live_count() != 0 {
                rpc.clear_delack_slot(core_slot);
            }
            let fifo = &mut rpc.conn_tx_fifo[core_slot as usize];
            let _slot = rpc.retx_ring.alloc_slot_for_conn(
                fifo,
                core_slot,
                now,
                seq_start,
                seq_end,
                data,
            );
        }

        let tcp_len = usize::from(tcp_header_len);
        // A4: burst-hoisted unchecked egress prefix lookup (zero vtable / atomic
        // `SharedNeighbors::generation` call per reply).
        let Some(prefix) = self.host.rpc_egress_table_unchecked().get(neigh_id) else {
            // Defensively retire all flights into cold SendBuffer if prefix vanished.
            core::hint::cold_path();
            self.rpc.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            self.retire_failed_rpc_tx(core_slot, now);
            return Some(Ok(data.len()));
        };

        let ip_total_len = (20 + tcp_len + data.len()) as u16;
        {
            let l2l3: &mut [u8; RPC_ETH_IPV4_LEN] = (&mut frame_hdr[..RPC_ETH_IPV4_LEN])
                .try_into()
                .expect("exact 34 B L2+L3 header");
            emit_tx_eth_ipv4_34b(prefix, ipv4_dst_be, ip_total_len, l2l3);
        }
        let hdr_len = RPC_ETH_IPV4_LEN + tcp_len;

        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        if !tcp_csum_offload {
            complete_tcp_checksum_from_pseudo(&mut frame_hdr[RPC_ETH_IPV4_LEN..hdr_len], data);
        }

        let ipv4_csum_offload = self.rpc.as_ref().unwrap().tx_ipv4_offload;
        if !ipv4_csum_offload {
            let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
            let csum = ipv4_header_checksum_20b(ip_hdr);
            frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
        }

        let mut result = self.io.transmit_rpc_copy_staged(
            &frame_hdr[..hdr_len],
            data,
            RpcTxFlags {
                ipv4_checksum_offload: ipv4_csum_offload,
                tcp_checksum_offload: tcp_csum_offload,
            },
        );
        if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
            core::hint::cold_path();
            self.rpc.as_deref_mut().unwrap().tx_ipv4_offload = false;
            let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
            let csum = ipv4_header_checksum_20b(ip_hdr);
            frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
            result = self.io.transmit_rpc_copy_staged(
                &frame_hdr[..hdr_len],
                data,
                RpcTxFlags {
                    ipv4_checksum_offload: false,
                    tcp_checksum_offload: tcp_csum_offload,
                },
            );
        }

        match result {
            Ok(TxOutcome::Submitted) => {
                count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                self.counters.transmitted += 1;
                let tx_mark = match self.tx_completion {
                    ntcp_io::TxCompletion::Counter => self.tx_submitted,
                    _ => self.tx_epoch,
                };
                let should_flush = {
                    let rpc = self.rpc.as_deref_mut().unwrap();
                    let meta = &mut rpc.native_to_core[id.slot];
                    meta.tx_mark = tx_mark;
                    meta.fast_tx_dirty = true;
                    rpc.tx_staged_since_flush += 1;
                    rpc.tx_staged_since_flush >= rpc.tx_flush_threshold
                };
                if should_flush {
                    if let Err(err) = self.flush_rpc_staged_only() {
                        return Some(Err(err));
                    }
                }
                Some(Ok(data.len()))
            }
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected)
            | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                core::hint::cold_path();
                self.counters.backend_backpressure += 1;
                self.rpc.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                self.retire_failed_rpc_tx(core_slot, now);
                Some(Ok(data.len()))
            }
            Err(TransmitError::Other(io_err)) => {
                core::hint::cold_path();
                self.retire_failed_rpc_tx(core_slot, now);
                Some(Err(self.stop_with_error(io_err)))
            }
        }
    }

    /// Inline 1-branch guard: flush all active buffered coalesced fast-TX slots.
    #[inline(always)]
    pub(crate) fn flush_pending_rpc_tx_if_any(&mut self) -> Result<()> {
        if self.rpc.as_ref().is_some_and(|r| r.pending_tx_live != 0) {
            return self.flush_all_pending_rpc_tx();
        }
        Ok(())
    }

    /// Inline O(1) guard: flush the buffered coalesced fast-TX slot belonging to
    /// `core_slot`, if any.
    #[inline(always)]
    pub(crate) fn flush_pending_rpc_tx_for_core(&mut self, core_slot: u32) -> Result<()> {
        if let Some(slot_idx) = self
            .rpc
            .as_ref()
            .and_then(|r| r.pending_tx_slot_for_core(core_slot))
        {
            return self.flush_pending_rpc_tx_slot(slot_idx);
        }
        Ok(())
    }

    /// Drain every live slot in the per-turn coalescing pool. Re-reads
    /// `pending_tx_mask` on every iteration so any wrap-eviction cold handoff
    /// that clears another connection's slot is never double-flushed.
    #[inline(never)]
    fn flush_all_pending_rpc_tx(&mut self) -> Result<()> {
        while let Some(slot_idx) = self
            .rpc
            .as_deref()
            .and_then(RpcBurstState::first_live_pending_tx_slot)
        {
            self.flush_pending_rpc_tx_slot(slot_idx)?;
        }
        Ok(())
    }

    /// Flush one coalescing slot (`slot_idx`) through [`Self::emit_rpc_fast_tx`],
    /// falling back cleanly to cold TCP if the fast emitter refuses (100%
    /// zero-data-loss invariant).
    ///
    /// Kept in hot `.text` (NOT `#[cold]`) for pipelined workloads, and marked
    /// `#[inline(never)]` so its `RPC_RETX_SLOT_BYTES` (1,460 B) staging buffer
    /// never inflates `try_write_rpc_fast`'s stack frame on idle-direct calls.
    #[inline(never)]
    fn flush_pending_rpc_tx_slot(&mut self, slot_idx: usize) -> Result<()> {
        let mut local = core::mem::MaybeUninit::<[u8; RPC_RETX_SLOT_BYTES]>::uninit();
        let (id, core_slot, len, pending_now) = {
            let Some(rpc) = self.rpc.as_deref_mut() else {
                return Ok(());
            };
            if (rpc.pending_tx_mask[slot_idx >> 6] & (1u64 << (slot_idx & 63))) == 0 {
                return Ok(());
            }
            let pmeta = rpc.pending_tx_meta[slot_idx];
            let len = usize::from(pmeta.len);
            if len == 0 {
                rpc.clear_pending_tx_slot(slot_idx);
                return Ok(());
            }
            let id = ConnId {
                instance: self.instance,
                slot: pmeta.conn_slot as usize,
                generation: pmeta.generation,
            };
            let core_slot = pmeta.core_slot;
            let pending_now = pmeta.last_now;
            #[allow(unsafe_code)]
            // SAFETY: `len <= RPC_RETX_SLOT_BYTES`; `pending_tx_bufs[slot_idx][..len]`
            // is initialized and disjoint from stack-local `local`.
            unsafe {
                ptr::copy_nonoverlapping(
                    rpc.pending_tx_bufs[slot_idx].as_ptr(),
                    local.as_mut_ptr().cast::<u8>(),
                    len,
                );
            }
            // Clear pending state BEFORE emitting so re-entrant cold sync or
            // backend auto-flush can never double-emit these bytes.
            rpc.clear_pending_tx_slot(slot_idx);
            (id, core_slot, len, pending_now)
        };
        if self.stopped {
            return Ok(());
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
            return self.flush_pending_rpc_tx_cold_fallback(id, core_slot, payload, self.now);
        }
        match self.emit_rpc_fast_tx(id, core_slot, payload, tx_now) {
            Some(Ok(_)) => Ok(()),
            Some(Err(err)) => Err(err),
            None => {
                core::hint::cold_path();
                self.flush_pending_rpc_tx_cold_fallback(id, core_slot, payload, tx_now)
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
                self.spill_pending_rpc_tx(id, core_slot, &payload[accepted..]);
                false
            }
            Err(Error::Tcp(ntcp::EndpointError::Connection(
                ntcp::Error::WouldBlock | ntcp::Error::NoMemory,
            ))) => {
                if let Some(c) = self.connections[id.slot].value.as_mut() {
                    c.write_waiting = Some(crate::TxTimestampRequest::default());
                }
                self.spill_pending_rpc_tx(id, core_slot, payload);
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
    fn flush_pending_rpc_tx_cold_fallback(
        &mut self,
        id: ConnId,
        core_slot: u32,
        payload: &[u8],
        now: Instant,
    ) -> Result<()> {
        if !self.sync_conn_fast_state_to_cold_at(core_slot, now)? {
            self.spill_pending_rpc_tx(id, core_slot, payload);
            return Ok(());
        }
        let _ = self.write_pending_tx_to_cold_or_spill(id, core_slot, payload);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn spill_pending_rpc_tx(&mut self, id: ConnId, core_slot: u32, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let rpc = self.rpc.as_deref_mut().unwrap();
        rpc.pending_tx_spill.push((id, core_slot, bytes.into()));
        rpc.mark_handoff_pending(core_slot, false, false);
    }

    #[cold]
    #[inline(never)]
    fn drain_pending_tx_spill(&mut self, core_slot: u32) -> bool {
        loop {
            let pos_opt = self
                .rpc
                .as_ref()
                .and_then(|r| r.pending_tx_spill.iter().position(|(_, cs, _)| *cs == core_slot));
            let Some(pos) = pos_opt else {
                return true;
            };
            let (id, _, bytes) = self.rpc.as_deref_mut().unwrap().pending_tx_spill.remove(pos);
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
                    self.rpc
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
                    self.rpc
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

    /// Expand `RpcRetxRing`'s active window or evict an occupied target slot
    /// before `rpc_tx_reply_pipelined` runs.
    /// Returns `true` when the caller (`current_core_slot`) can proceed on the
    /// fast path, or `false` if eviction failed (preserving the occupied slot
    /// 100% intact!) or the ring wrapped onto `current_core_slot` itself at max
    /// capacity (`RPC_RETX_SLOTS`).
    #[cold]
    #[inline(never)]
    fn handle_retx_ring_wrap_eviction(
        &mut self,
        evicted_core_slot: u32,
        current_core_slot: u32,
    ) -> bool {
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            if rpc.retx_ring.active_cap() < RPC_RETX_SLOTS
                && rpc.retx_ring.expand_active_window(&mut rpc.conn_tx_fifo)
            {
                debug_assert!(rpc.retx_ring.next_slot_occupied().is_none());
                return true;
            }
        }
        if !self
            .sync_conn_fast_state_to_cold(evicted_core_slot)
            .unwrap_or(false)
        {
            // Cold handoff refused (e.g., memory budget full): DO NOT retire
            // or overwrite the occupied slot — reject the new fast TX cleanly.
            let stats = &mut self.rpc.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[RpcTxFallbackReason::RetxRingFull.index()] += 1;
            return false;
        }
        self.rpc.as_deref_mut().unwrap().stats.retx_ring_evictions += 1;
        if evicted_core_slot == current_core_slot
            || self
                .rpc
                .as_ref()
                .unwrap()
                .retx_ring
                .next_slot_occupied()
                .is_some()
        {
            let stats = &mut self.rpc.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[RpcTxFallbackReason::RetxRingFull.index()] += 1;
            return false;
        }
        true
    }

    #[cold]
    #[inline(never)]
    fn retire_failed_rpc_tx(&mut self, core_slot: u32, now: Instant) {
        let _ = self.sync_conn_fast_state_and_promote_timeout(core_slot, now, false);
    }

    /// Internal: push already-staged backend RPC TX frames without re-checking
    /// `pending_tx_mask`.
    #[inline]
    pub(crate) fn flush_rpc_staged_only(&mut self) -> Result<usize> {
        let has_staged = self.tx_staged != 0
            || self
                .rpc
                .as_ref()
                .is_some_and(|r| r.tx_staged_since_flush != 0);
        if !has_staged {
            return Ok(0);
        }
        let remaining = match self.io.flush_rpc_staged() {
            Ok(rem) => rem,
            Err(error) => return Err(self.stop_with_error(error)),
        };
        self.tx_staged = remaining;
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.tx_staged_since_flush = 0;
        }
        Ok(remaining)
    }

    /// Flush any buffered coalesced fast-TX packet and push all staged RPC
    /// transmit replies to the backend in one batch.
    #[inline]
    pub fn flush_rpc_tx(&mut self) -> Result<usize> {
        self.running()?;
        self.flush_pending_rpc_tx_if_any()?;
        self.flush_rpc_staged_only()
    }

    /// Whether cold TCP output, queued connection events, or memory-blocked RPC
    /// handoffs are pending (e.g., produced by [`Self::finish_rpc_rx_burst`]
    /// promoting unconsumed fast-RX slots or falling back a coalesced TX reply
    /// to cold `SendBuffer`). Callers integrating [`Self::drive_rpc_fast`] should
    /// check this after [`Self::finish_rpc_rx_burst`] before returning early on
    /// unrelated ready descriptors so cold egress and promoted `READABLE` events
    /// are never starved.
    #[inline]
    pub fn has_pending_rpc_slow_work(&self) -> bool {
        self.events_pending() || self.work_pending() || self.rpc_has_handoff_pending()
    }

    /// Complete the current RPC burst:
    /// 0. Flush all active per-connection coalesced TX buffers BEFORE inspecting
    ///    `burst_replied_mask` so every replied connection marks itself replied
    ///    and never emits a spurious pure ACK or arms delack.
    /// 1. Promote any unconsumed `fast_rx_slot` into owned `pending_fast_rx`
    ///    storage (keeping `RPC_FAST_OK` armed and arming `READABLE`) so
    ///    POSIX/epoll semantics stay 100% exact.
    /// 2. Emit immediate fast pure ACKs (RFC 5681 §4.2) for unreplied burst
    ///    connections with `need_immediate_ack` set, and enroll remaining
    ///    unreplied connections into `RpcDelayedAckRing` (A3).
    /// 3. Flush all staged RPC TX replies and immediate pure ACKs in one batch
    ///    (zero added latency at `B = 1`).
    /// 4. Release all unpromoted RX burst mbufs in one bulk call via
    ///    [`PacketIo::release_rx_burst`].
    pub fn finish_rpc_rx_burst(&mut self) -> Result<()> {
        let Some(burst_len) = self.rpc.as_ref().map(|r| r.active_rx_burst_len) else {
            return Ok(());
        };
        self.flush_pending_rpc_tx_if_any()?;
        if burst_len == 0 {
            let _ = self.flush_rpc_staged_only()?;
            return Ok(());
        }
        if self.rpc.as_ref().unwrap().active_fast_rx_live != 0
            || self.rpc.as_ref().unwrap().pending_fast_rx_count != 0
        {
            core::hint::cold_path();
            self.promote_unconsumed_fast_rx_slots()?;
        }
        let count = self.rpc.as_ref().unwrap().active_fast_rx_count;
        if count != 0 {
            let full_mask = if count >= 32 {
                u32::MAX
            } else {
                (1u32 << count) - 1
            };
            let rpc_ref = self.rpc.as_ref().unwrap();
            let unreplied = full_mask & !rpc_ref.burst_replied_mask;
            if unreplied != 0 {
                core::hint::cold_path();
                let imm_mask = unreplied & rpc_ref.burst_immediate_ack_mask;
                let delack_mask = unreplied & !imm_mask;
                if imm_mask != 0 {
                    self.emit_immediate_burst_acks(imm_mask)?;
                }
                if delack_mask != 0 {
                    self.arm_unreplied_burst_delacks(delack_mask);
                }
            }
        }
        let _ = self.flush_rpc_staged_only()?;
        let rpc = self.rpc.as_deref_mut().unwrap();
        rpc.active_fast_rx_count = 0;
        rpc.active_fast_rx_live = 0;
        rpc.active_rx_burst_len = 0;
        rpc.burst_replied_mask = 0;
        rpc.burst_immediate_ack_mask = 0;
        self.io.release_rx_burst(burst_len);
        Ok(())
    }

    /// Emit immediate fast-path pure ACKs (RFC 5681 §4.2) for unreplied burst
    /// connections flagged by `RpcPipeRxOutcome::FastData { need_immediate_ack: true }`,
    /// keeping them on `RPC_FAST_OK`.
    #[cold]
    #[inline(never)]
    fn emit_immediate_burst_acks(&mut self, mut imm_mask: u32) -> Result<()> {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let (now_us, ts_tick) = {
            let egress_ok = self.host.rpc_egress_table().is_some();
            let rpc = self.rpc.as_deref_mut().unwrap();
            rpc.egress_valid = egress_ok;
            let now = self.now;
            (
                rpc.cached_now_us(now, timebase),
                rpc.cached_ts_tick(now, timebase, granularity),
            )
        };
        while imm_mask != 0 {
            let idx = imm_mask.trailing_zeros() as usize;
            imm_mask &= imm_mask - 1;
            let (conn_slot, core_slot, generation, active) = {
                let rpc = self.rpc.as_deref_mut().unwrap();
                let active = rpc.active_fast_rx[idx];
                let conn_slot = active.conn_slot as usize;
                let core_slot = active.core_slot;
                if rpc.native_to_core[conn_slot].burst_idx == idx as u8 {
                    rpc.native_to_core[conn_slot].burst_idx = u8::MAX;
                }
                let cmeta = rpc.core_to_native[core_slot as usize];
                (conn_slot, core_slot, cmeta.generation, cmeta.active)
            };
            if !active {
                continue;
            }
            let Some(hot) = self.endpoint.rpc_slot_hot(core_slot) else {
                continue;
            };
            if !hot.fast_ok() || (hot.hot_flags & RPC_FLAG_ACK_PENDING) == 0 {
                continue;
            }
            if !self.rpc.as_ref().unwrap().egress_valid {
                self.rpc.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
                let _ = self.sync_conn_fast_state_and_promote_timeout(core_slot, self.now, true)?;
                continue;
            }
            self.rpc.as_deref_mut().unwrap().clear_delack_slot(core_slot);
            let (unread_rx_truesize, unread_rx_segs) =
                self.rpc_unread_rx_accounting(conn_slot, generation);

            let mut frame_hdr = [0u8; RPC_ETH_IPV4_LEN + 32];
            let outcome = {
                let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[RPC_ETH_IPV4_LEN..])
                    .try_into()
                    .expect("exact 32 B TCP header region");
                self.endpoint.rpc_tx_pure_ack_pipelined(
                    core_slot,
                    now_us,
                    ts_tick,
                    unread_rx_truesize,
                    unread_rx_segs,
                    tcp_hdr,
                )
            };
            let RpcPipeTxOutcome::Fast {
                tcp_header_len,
                neigh_id,
                ipv4_dst_be,
                ..
            } = outcome
            else {
                if let RpcPipeTxOutcome::SlowPath(reason) = outcome {
                    self.rpc.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
                }
                let _ = self.sync_conn_fast_state_and_promote_timeout(core_slot, self.now, true)?;
                continue;
            };

            let tcp_len = usize::from(tcp_header_len);
            let Some(prefix) = self.host.rpc_egress_table_unchecked().get(neigh_id) else {
                self.rpc.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
                let _ = self.sync_conn_fast_state_and_promote_timeout(core_slot, self.now, true)?;
                continue;
            };
            let ip_total_len = (20 + tcp_len) as u16;
            {
                let l2l3: &mut [u8; RPC_ETH_IPV4_LEN] = (&mut frame_hdr[..RPC_ETH_IPV4_LEN])
                    .try_into()
                    .expect("exact 34 B L2+L3 header");
                emit_tx_eth_ipv4_34b(prefix, ipv4_dst_be, ip_total_len, l2l3);
            }
            let hdr_len = RPC_ETH_IPV4_LEN + tcp_len;
            if !tcp_csum_offload {
                complete_tcp_checksum_from_pseudo(&mut frame_hdr[RPC_ETH_IPV4_LEN..hdr_len], &[]);
            }
            let ipv4_csum_offload = self.rpc.as_ref().unwrap().tx_ipv4_offload;
            if !ipv4_csum_offload {
                let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
                let csum = ipv4_header_checksum_20b(ip_hdr);
                frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
            }

            let mut result = self.io.transmit_rpc_copy_staged(
                &frame_hdr[..hdr_len],
                &[],
                RpcTxFlags {
                    ipv4_checksum_offload: ipv4_csum_offload,
                    tcp_checksum_offload: tcp_csum_offload,
                },
            );
            if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
                self.rpc.as_deref_mut().unwrap().tx_ipv4_offload = false;
                let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
                let csum = ipv4_header_checksum_20b(ip_hdr);
                frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
                result = self.io.transmit_rpc_copy_staged(
                    &frame_hdr[..hdr_len],
                    &[],
                    RpcTxFlags {
                        ipv4_checksum_offload: false,
                        tcp_checksum_offload: tcp_csum_offload,
                    },
                );
            }

            match result {
                Ok(TxOutcome::Submitted) => {
                    count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                    self.counters.transmitted += 1;
                    let should_flush = {
                        let rpc = self.rpc.as_deref_mut().unwrap();
                        rpc.stats.fast_immediate_acks += 1;
                        rpc.tx_staged_since_flush += 1;
                        rpc.tx_staged_since_flush >= rpc.tx_flush_threshold
                    };
                    if should_flush {
                        let _ = self.flush_rpc_staged_only()?;
                    }
                }
                Ok(TxOutcome::WouldBlock | TxOutcome::Rejected)
                | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                    self.counters.backend_backpressure += 1;
                    self.rpc.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                    let _ =
                        self.sync_conn_fast_state_and_promote_timeout(core_slot, self.now, true)?;
                }
                Err(TransmitError::Other(io_err)) => {
                    let _ = self.sync_conn_fast_state_to_cold(core_slot);
                    return Err(self.stop_with_error(io_err));
                }
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn arm_unreplied_burst_delacks(&mut self, mut unreplied: u32) {
        let mut evicted_slots = [0u32; RX_BURST_MAX];
        let mut evicted_len = 0usize;
        let timebase = self.config.tcp.connection.timebase;
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let rx_instant = rpc.burst_now_instant;
            while unreplied != 0 {
                let idx = unreplied.trailing_zeros() as usize;
                unreplied &= unreplied - 1;
                let active = rpc.active_fast_rx[idx];
                let conn_slot = active.conn_slot as usize;
                let core_slot = active.core_slot;
                if rpc.native_to_core[conn_slot].burst_idx == idx as u8 {
                    rpc.native_to_core[conn_slot].burst_idx = u8::MAX;
                }
                if rpc.core_to_native[core_slot as usize].active
                    && self
                        .endpoint
                        .rpc_slot_hot(core_slot)
                        .is_some_and(|h| h.fast_ok())
                {
                    if rpc.delack_ring.live_count() != 0 {
                        rpc.clear_delack_slot(core_slot);
                    }
                    let delay_us = self.endpoint.rpc_delayed_ack_us(core_slot);
                    let due_at =
                        rx_instant.saturating_add(ticks_from_us(timebase, u64::from(delay_us)));
                    let conn_delack_slot = &mut rpc.conn_delack_slot;
                    let dslot = rpc.delack_ring.arm(core_slot, due_at, |evicted_slot| {
                        if let Some(e) = conn_delack_slot.get_mut(evicted_slot as usize) {
                            *e = RPC_NONE_U16;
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

    /// Promote an active borrowed `FastRxSlot` for `conn_slot` into an owned
    /// payload-trimmed `RxFrame` at the back of `pending_fast_rx[conn_slot]`,
    /// preserving strict TCP stream order and keeping `RPC_FAST_OK` armed.
    #[cold]
    #[inline(never)]
    fn move_active_fast_rx_to_pending(&mut self, conn_slot: usize) -> Result<()> {
        let slot = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let s = rpc.fast_rx_slots[conn_slot];
            if !s.is_active() {
                return Ok(());
            }
            rpc.fast_rx_slots[conn_slot].clear();
            rpc.active_fast_rx_live -= 1;
            s
        };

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
            Err(error) => return Err(self.stop_with_error(error)),
        };

        if let Some(frame) = frame_opt
            && !frame.is_empty()
        {
            let live = self.connections[conn_slot].generation == slot.generation
                && self.connections[conn_slot]
                    .value
                    .as_ref()
                    .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);
            if live {
                let rpc = self.rpc.as_deref_mut().unwrap();
                let q = &mut rpc.pending_fast_rx[conn_slot];
                let was_empty = q.is_empty();
                q.push_back(frame);
                if was_empty {
                    rpc.pending_fast_rx_count += 1;
                }
            }
        }
        Ok(())
    }

    /// Promote all unconsumed active `FastRxSlot`s at burst finish into owned
    /// `pending_fast_rx` queues, keeping `RPC_FAST_OK` armed and arming
    /// `READABLE` so subsequent `try_read_fast_rx`, `try_read`, `drain_events`,
    /// and pipelined writes preserve 100% exact semantics.
    #[cold]
    #[inline(never)]
    fn promote_unconsumed_fast_rx_slots(&mut self) -> Result<()> {
        let count = self.rpc.as_ref().unwrap().active_fast_rx_count;
        for i in 0..count {
            let conn_slot = self.rpc.as_ref().unwrap().active_fast_rx[i].conn_slot as usize;
            if self.rpc.as_ref().unwrap().fast_rx_slots[conn_slot].is_active() {
                self.move_active_fast_rx_to_pending(conn_slot)?;
            }
            if !self.rpc.as_ref().unwrap().pending_fast_rx[conn_slot].is_empty() {
                if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                    conn.pending_events |= READABLE;
                    self.ready.push(conn_slot);
                }
                self.clear_empty_reader_slot(conn_slot);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlockReason, EthernetNextHop, Event, NetworkConfig, ReadOutcome, WorkBudget, WriteOptions,
    };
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
        let mut ring = RpcRetxRing::try_new().unwrap();
        assert_eq!(ring.live_count(), 0);
        assert_eq!(ring.next_slot(), 0);

        // Fill all `RPC_RETX_SLOTS` slots across separate FIFOs (expanding the
        // initial L2-resident 1,024-slot window on demand to full capacity).
        let mut fifos = vec![ConnTxFifo::default(); RPC_RETX_SLOTS + 4];
        while ring.active_cap() < RPC_RETX_SLOTS {
            assert!(ring.expand_active_window(&mut fifos));
        }
        for i in 0..RPC_RETX_SLOTS {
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
        assert_eq!(ring.live_count(), RPC_RETX_SLOTS as u16);

        // Retire slot 0 and slot 2 before wrap; leave slot 1 live!
        ring.retire_conn_acked(&mut fifos[0], 1004, 0);
        ring.retire_conn_acked(&mut fifos[2], 1004, 0);
        assert_eq!(ring.live_count(), (RPC_RETX_SLOTS - 2) as u16);
        assert!(!ring.is_live(0));
        assert!(ring.is_live(1));
        assert!(!ring.is_live(2));

        // Wrap slot 0 (retired -> no collision, and head_seq advances cleanly).
        assert_eq!(ring.next_slot_occupied(), None);
        let s0 = ring.alloc_slot_for_conn(
            &mut fifos[RPC_RETX_SLOTS],
            9000,
            50_000,
            2000,
            2008,
            b"wrapped0",
        );
        assert_eq!(s0, 0);
        // Oldest live slot is STILL slot 1 (`tx_instant == 10`), NOT newly written slot 0 (`50_000`)!
        assert_eq!(ring.oldest_live_tx_instant(), Some(10));

        // Wrap slot 1 (STILL LIVE -> `next_slot_occupied` reports owner 1 so caller
        // detaches owner 1's entire FIFO cleanly BEFORE overwriting!).
        assert_eq!(ring.next_slot_occupied(), Some(1));
        let evicted_slot = ring.detach_single_slot(&mut fifos[1]).unwrap();
        assert_eq!(evicted_slot, 1);
        let evicted_slice = ring.flight_slice(evicted_slot);
        assert_eq!(evicted_slice.payload, &[1, 0, 0xAA, 0x55]);
        assert_eq!(evicted_slice.seq_start, 1000);
        assert_eq!(evicted_slice.seq_end, 1004);
        assert_eq!(ring.next_slot_occupied(), None);

        let s1 = ring.alloc_slot_for_conn(
            &mut fifos[RPC_RETX_SLOTS + 1],
            9001,
            50_010,
            3000,
            3008,
            b"wrapped1",
        );
        assert_eq!(s1, 1);
        let detached = ring.detach_single_slot(&mut fifos[RPC_RETX_SLOTS + 1]).unwrap();
        assert_eq!(detached, 1);
        assert_eq!(ring.flight_slice(detached).payload, b"wrapped1");
        assert!(!ring.is_live(1));
    }

    #[test]
    fn retx_ring_oldest_bit_timeout_and_wrap_around() {
        let mut ring = RpcRetxRing::try_new().unwrap();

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
        assert_eq!(ring.next_slot(), start as u16);
        assert_eq!(ring.oldest_live_tx_instant(), None);

        // Allocate across the wrap boundary: slots start, start+1, start+2, 0, 1.
        let base = (u32::MAX as u64) + 1;
        let mut fifos = [ConnTxFifo::default(); 5];
        let s_a = ring.alloc_slot_for_conn(&mut fifos[0], 10, base - 500, 0, 5, b"slotA");
        let s_b = ring.alloc_slot_for_conn(&mut fifos[1], 11, base - 200, 0, 5, b"slotB");
        let s_c = ring.alloc_slot_for_conn(&mut fifos[2], 12, base + 100, 0, 5, b"slotC");
        let s_d = ring.alloc_slot_for_conn(&mut fifos[3], 13, base + 500, 0, 5, b"slotD");
        let s_e = ring.alloc_slot_for_conn(&mut fifos[4], 14, base + 900, 0, 5, b"slotE");
        assert_eq!(
            [s_a, s_b, s_c, s_d, s_e],
            [start as u16, (start + 1) as u16, (start + 2) as u16, 0, 1]
        );

        // Retire out-of-order: retire s_a and s_c, leaving s_b, s_d (0), s_e (1) live.
        ring.retire_conn_acked(&mut fifos[0], 5, 0);
        ring.retire_conn_acked(&mut fifos[2], 5, 0);
        assert_eq!(ring.live_count(), 3);
        assert_eq!(ring.oldest_live_tx_instant(), Some(base - 200));

        // At base + 1_500, elapsed for s_b (base - 200) is 1_700 < 2_000.
        assert_eq!(ring.peek_timed_out(base + 1_500, 2_000), None);
        assert_eq!(ring.live_count(), 3);

        // At base + 1_800, elapsed for s_b is 2_000 >= 2_000 -> promotes s_b ONLY!
        let (c_b, idx_b) = ring.peek_timed_out(base + 1_800, 2_000).unwrap();
        assert_eq!((c_b, idx_b), (11, (start + 1) as u16));
        let det_b = ring.detach_single_slot(&mut fifos[1]).unwrap();
        assert_eq!(ring.flight_slice(det_b).payload, b"slotB");
        assert_eq!(ring.live_count(), 2);
        assert_eq!(ring.oldest_live_tx_instant(), Some(base + 500));

        // s_d (base + 500) elapsed is 1_300 < 2_000 -> stops immediately in O(1)!
        assert_eq!(ring.peek_timed_out(base + 1_800, 2_000), None);

        // Advance to base + 2_500 -> s_d (base + 500, elapsed 2_000) promotes across wrap!
        let (c_d, idx_d) = ring.peek_timed_out(base + 2_500, 2_000).unwrap();
        assert_eq!((c_d, idx_d), (13, 0));
        let det_d = ring.detach_single_slot(&mut fifos[3]).unwrap();
        assert_eq!(ring.flight_slice(det_d).payload, b"slotD");
        assert_eq!(ring.peek_timed_out(base + 2_500, 2_000), None);

        // Advance to base + 2_900 -> s_e (base + 900, elapsed 2_000) promotes; ring empty.
        let (c_e, idx_e) = ring.peek_timed_out(base + 2_900, 2_000).unwrap();
        assert_eq!((c_e, idx_e), (14, 1));
        let det_e = ring.detach_single_slot(&mut fifos[4]).unwrap();
        assert_eq!(ring.flight_slice(det_e).payload, b"slotE");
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
        rpc_tx_block_remaining: Cell<usize>,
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
                rpc_tx_block_remaining: Cell::new(0),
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
        tso: Option<ntcp_io::TcpSegmentationCapabilities>,
        rx_frame_truesize: Option<u32>,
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
                tso: None,
                rx_frame_truesize: None,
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
        fn rpc_burst_supported(&self) -> bool {
            true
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
                    l3_good: true,
                    l4_good: true,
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
        fn transmit_rpc_copy_staged(
            &mut self,
            header: &[u8],
            payload: &[u8],
            flags: RpcTxFlags,
        ) -> core::result::Result<TxOutcome, TransmitError> {
            if flags.ipv4_checksum_offload && !self.tx_ipv4_csum {
                return Err(TransmitError::Unsupported);
            }
            if flags.tcp_checksum_offload && !self.tx_tcp_csum {
                return Err(TransmitError::Unsupported);
            }
            let block = self.stats.rpc_tx_block_remaining.get();
            if block != 0 {
                self.stats.rpc_tx_block_remaining.set(block - 1);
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
        fn flush_rpc_staged(&mut self) -> io::Result<usize> {
            self.stats
                .tx_flush_calls
                .set(self.stats.tx_flush_calls.get() + 1);
            let mut out = self.outgoing.borrow_mut();
            for frame in self.tx_stage.drain(..) {
                out.push_back(frame);
            }
            Ok(0)
        }
        fn install_rpc_flow_mark(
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
        fn remove_rpc_flow_mark(&mut self, handle: u64) {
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
        let server_io = if server_tso {
            MockBurstIo::new(&to_server, &to_client, server_stats.clone()).with_tso(dpdk_tso_caps())
        } else {
            MockBurstIo::new(&to_server, &to_client, server_stats.clone())
        };
        let mut server = Network::new(server_cfg, server_io, [4; 32], 0).unwrap();
        assert!(server.rpc_fast_supported());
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
    /// slow path so `server` graduates onto `RPC_FAST_OK` with exact production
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
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        for _ in 0..24 {
            if server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
                && server.transport_info(s).unwrap().unacked == 0
            {
                break;
            }
            client
                .try_write(c, b"w", WriteOptions::default())
                .unwrap();
            *now += us_to_ticks(server, 1_000);
            client.push(c, *now).unwrap();

            let _ = server.drive_rpc_fast(*now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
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
            let _ = server.drive_rpc_fast(*now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            server
                .drive(*now, WorkBudget::new(0, 16, 16, 16))
                .unwrap();
        }
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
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
    fn drive_rpc_fast_end_to_end_fast_rx_tx_and_slow_promotion() {
        let (mut client, mut server, c, s, server_stats, _) = make_pair();
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;

        // With production `adaptive_ack = true`, a brand-new accepted connection
        // stays off `RPC_FAST_OK` until `ack_quick` completes its ordinary phase,
        // then automatically graduates onto `RPC_FAST_OK`.
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "adaptive_ack quick phase must gate initial graduation"
        );
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);

        // B2(a): `set_nodelay` + `push` on a graduated slot preserves `RPC_FAST_OK`.
        server.set_nodelay(s, true).unwrap();
        now += 1_000;
        server.push(s, now).unwrap();
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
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

        let mut ready = [RpcReadyEvent::EMPTY; 16];
        let summary = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
        assert_eq!(summary.rx_packets, 1);
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);
        assert_eq!(ready[0].conn_id, s);
        assert_eq!(ready[0].payload_len, 10);
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_base);
        assert!(server.has_active_rpc_rx_burst());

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
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Idle-direct fast TX reply emits straight to `transmit_rpc_copy_staged`
        // without touching the coalescing pool and flushes on finish.
        now += 500;
        assert_eq!(
            server.try_write_rpc_fast(s, b"VAL 001", now).unwrap().unwrap(),
            7
        );
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 0);
        server.finish_rpc_rx_burst().unwrap();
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

        let summary2 = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
        // Client may send a quick-ACK before GET key002 (2 fast packets: 1 FastPureAck + 1 FastData)
        // or piggyback the ACK on GET key002 (1 FastData packet). Both stay 100% on the fast path.
        assert_eq!(
            (summary2.fast_acks, summary2.fast_ready, summary2.slow_packets),
            (summary2.rx_packets - 1, 1, 0),
            "Round 2 summary={summary2:?}, hot={:?}",
            server.endpoint.rpc_slot_hot(core_slot)
        );
        // Piggybacked ACK from Round 2 retired Round 1's `RpcRetxRing` entry!
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);

        // B4: `try_read_len` with `out.len() > payload_len` drains fast RX and keeps RPC_FAST_OK.
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"GET key002");
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        now += 500;
        assert_eq!(
            server.try_write_rpc_fast(s, b"VAL 002", now).unwrap().unwrap(),
            7
        );
        server.finish_rpc_rx_burst().unwrap();

        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL 002");

        // Let client's delayed ACK for Round 2 arrive and retire `VAL 002` on the
        // fast path (`FastPureAck`, BEFORE PTO check!), then test FIN slow promotion.
        now += 250_000;
        client.drive(now, BUDGET).unwrap();
        let ack_summary = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
        assert_eq!(ack_summary.rx_packets, 1);
        assert_eq!(ack_summary.fast_acks, 1);
        assert_eq!(ack_summary.slow_packets, 0);
        assert_eq!(ack_summary.timeouts_promoted, 0);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);

        // --- Slow packet fallback: FIN promotes cleanly via `promote_rx_slot` ---
        client.shutdown_write(c).unwrap();
        now += 1_000;
        client.push(c, now).unwrap();
        let promotes_before = server_stats.rx_promote_calls.get();
        let summary3 = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
        assert_eq!(summary3.rx_packets, 1);
        assert_eq!(summary3.fast_ready, 0);
        assert_eq!(summary3.slow_packets, 1);
        assert!(summary3.slow_work_pending);
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_before + 1);
        assert!(!server.has_active_rpc_rx_burst());
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 0);
    }

    #[test]
    fn shared_neighbors_arp_graduates_and_runs_fast_rpc_path() {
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
        // `adaptive_ack` quick-ACK budget, graduating onto `RPC_FAST_OK`.
        let mut buf = [0u8; 64];
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        server.push(s, now).unwrap();

        // B1: SharedNeighbors::Member implements `generation()` + `connected()`,
        // so the server connection graduates to `RPC_FAST_OK` over real ARP!
        client
            .try_write(c, b"GET arp-fast", WriteOptions::default())
            .unwrap();
        now += 1_000;
        client.push(c, now).unwrap();

        let mut ready = [RpcReadyEvent::EMPTY; 16];
        let summary = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);

        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(12));
        assert_eq!(&buf[..12], b"GET arp-fast");
        now += 500;
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"VAL arp-fast", now)
                .unwrap()
                .unwrap(),
            12
        );
        server.finish_rpc_rx_burst().unwrap();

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
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let summary = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(16));
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 1);

        // App does NOT reply. `RpcDelayedAckRing` tracks this connection's exact
        // per-connection ATO (`Endpoint::rpc_delayed_ack_us(core_slot)`) and
        // publishes it through `Network::next_deadline()` / `timer_deadline()`.
        let exact_ato_us = server.endpoint.rpc_delayed_ack_us(core_slot) as u64;
        let expected_due = rx_at + us_to_ticks(&server, exact_ato_us);
        assert_eq!(server.next_deadline(), Some(expected_due));

        // 1 ms before exact ATO: still on fast path (no premature promotion).
        if exact_ato_us > 1_000 {
            let early = rx_at + us_to_ticks(&server, exact_ato_us - 1_000);
            let s_early = server.drive_rpc_fast(early, 8, &mut ready).unwrap();
            assert_eq!(s_early.timeouts_promoted, 0);
            assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 1);
            assert!(
                server
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
        }

        // At exact ATO: promoted AND ACK emitted immediately.
        now = expected_due;
        let summary2 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(summary2.timeouts_promoted, 1);
        assert_eq!(server.rpc_fast_stats().delack_promotions, 1);
        assert!(summary2.slow_work_pending);
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 0);

        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        server.drive(now, slow_budget).unwrap();
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);
    }

    #[test]
    fn fast_rx_delayed_ack_parity_adaptive_floor_custom_fixed_and_zero() {
        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        let mut ready = [RpcReadyEvent::EMPTY; 8];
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
                let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
                if sum.fast_ready == 1 {
                    assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(4));
                    assert_eq!(
                        server.try_write_rpc_fast(s, b"pong", now).unwrap().unwrap(),
                        4
                    );
                } else {
                    server.finish_rpc_rx_burst().unwrap();
                    assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 4);
                    server.write_turn(s, b"pong", true, || now).unwrap();
                }
                server.finish_rpc_rx_burst().unwrap();
                now += us_to_ticks(&server, 1_000);
                client.drive(now, BUDGET).unwrap();
                assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 4);
                // Let client ACK return via next request or drive.
            }
            // Wait for client's ACK of last reply so server has no TX flight.
            now += us_to_ticks(&server, 5_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            assert_eq!(server.endpoint.rpc_default_delayed_ack_us(), 40_000);
            assert_eq!(server.endpoint.rpc_delayed_ack_us(core_slot), 40_000);
            assert!(
                server
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            // Send one-way fast-RX request without reply.
            client
                .try_write(c, b"no-reply-40ms", WriteOptions::default())
                .unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();
            let rx_at = now;
            let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(13));
            server.finish_rpc_rx_burst().unwrap();
            assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 1);

            // At rx_at + 39 ms: NOT promoted yet, no ACK sent.
            now = rx_at + us_to_ticks(&server, 39_000);
            let s39 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(s39.timeouts_promoted, 0);
            assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 1);
            assert!(client.transport_info(c).unwrap().unacked > 0);

            // At exact rx_at + 40 ms: promoted AND ACK emitted immediately (no 100 ms wait).
            now = rx_at + us_to_ticks(&server, 40_000);
            let s40 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(s40.timeouts_promoted, 1);
            assert_eq!(server.rpc_fast_stats().delack_promotions, 1);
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
            assert_eq!(server.endpoint.rpc_default_delayed_ack_us(), fixed_us as u32);
            assert_eq!(server.endpoint.rpc_delayed_ack_us(core_slot), fixed_us as u32);

            client
                .try_write(c, b"fixed-delack", WriteOptions::default())
                .unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();
            let rx_at = now;
            let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(12));
            server.finish_rpc_rx_burst().unwrap();

            // Must NOT promote at check_before_us (e.g. 100 ms for 200 ms config).
            now = rx_at + us_to_ticks(&server, check_before_us);
            let s_mid = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(s_mid.timeouts_promoted, 0);
            assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 1);
            assert!(
                server
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            // At exact rx_at + fixed_us: promotes and emits ACK immediately.
            now = rx_at + us_to_ticks(&server, fixed_us);
            let s_due = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(s_due.timeouts_promoted, 1);
            assert_eq!(server.rpc_fast_stats().delack_promotions, 1);
            server.drive(now, slow_budget).unwrap();
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.transport_info(c).unwrap().unacked, 0);
        }

        // 4. Disabled delayed ACK (`delayed_ack_us = 0`): emits an immediate
        //    fast-path pure ACK right at `finish_rpc_rx_burst()` without
        //    leaving `RPC_FAST_OK`!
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
            assert_eq!(server.endpoint.rpc_default_delayed_ack_us(), 0);

            client
                .try_write(c, b"imm-delack", WriteOptions::default())
                .unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c, now).unwrap();
            let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(10));
            server.finish_rpc_rx_burst().unwrap();

            assert_eq!(server.rpc_fast_stats().fast_immediate_acks, 1);
            assert_eq!(server.rpc_fast_stats().delack_promotions, 0);
            assert!(
                server
                    .endpoint
                    .rpc_slot_hot(core_slot)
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
            let rpc = server.rpc.as_deref_mut().unwrap();
            rpc.active_rx_burst_len = 2;
            rpc.active_fast_rx[0] = ActiveFastRx {
                conn_slot: conn_slot as u32,
                core_slot,
            };
            rpc.native_to_core[conn_slot].burst_idx = 0;
            rpc.active_fast_rx_count = 1;
            rpc.active_fast_rx_live = 1;
            rpc.burst_replied_mask = 0;
            rpc.fast_rx_slots[conn_slot] = FastRxSlot {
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
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_base);
        assert_eq!(server_stats.rx_release_calls.get(), releases_base + 1);
        assert_eq!(server_stats.rx_released_slots.get(), released_slots_base + 2);

        // --- Subtest B: Partial read -> remaining tail promoted and readable by try_read_len ---
        inject_fast_rx(&mut server, &frame_bytes);
        let mut small = [0u8; 4];
        assert_eq!(server.try_read_fast_rx(s, &mut small), Some(4));
        assert_eq!(&small, b"GET ");
        // Remaining 6 bytes stay readable even AFTER finish_rpc_rx_burst releases the burst!
        server.finish_rpc_rx_burst().unwrap();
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
        server.finish_rpc_rx_burst().unwrap();
        // Slot 0 was promoted via `promote_rx_slot`; only slot 1 was bulk-released.
        assert_eq!(server_stats.rx_promote_calls.get(), promotes_before + 1);
        assert_eq!(server_stats.rx_released_slots.get(), released_before + 1);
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

        server.set_rpc_fast_config(RpcFastConfig {
            enabled: true,
            min_pto_us: 2_000,
            ..RpcFastConfig::default()
        });
        let step_10ms = us_to_ticks(&server, 10_000);

        // Send two real fast replies on two real graduated connections:
        // `s1` sent at `t0`, `s2` sent 10 ms later so `s1` reaches its exact
        // RFC 8985 §7.2 `rpc_flight_pto_deadline` strictly before `s2`.
        let t0 = now + 1_000;
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let _ = server.drive_rpc_fast(t0, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(
            server.try_write_rpc_fast(s1, b"reply0", t0).unwrap().unwrap(),
            6
        );
        assert_eq!(
            server
                .try_write_rpc_fast(s2, b"reply1", t0 + step_10ms)
                .unwrap()
                .unwrap(),
            6
        );
        server.flush_rpc_tx().unwrap();
        to_client.borrow_mut().clear();
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 2);

        // Advance to `s1`'s exact RFC 8985 §7.2 PTO deadline: `s1` promotes, `s2` stays in ring.
        let pto1 = server.endpoint.rpc_flight_pto_deadline(core_slot1).unwrap();
        let pto2 = server.endpoint.rpc_flight_pto_deadline(core_slot2).unwrap();
        assert!(pto1 < pto2, "s1 deadline ({pto1}) must precede s2 ({pto2})");
        let summary = server.drive_rpc_fast(pto1, 8, &mut ready).unwrap();
        assert_eq!(summary.timeouts_promoted, 1);
        assert_eq!(server.rpc_fast_stats().pto_promotions, 1);
        assert!(summary.slow_work_pending);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);
        assert!(server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].is_empty());
        assert!(!server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot2 as usize].is_empty());
        assert_eq!(server.transport_info(s1).unwrap().unacked, 1);
        assert_eq!(server.transport_info(s1).unwrap().send_used, 6);

        // Calling slow `drive` with nonzero receive budget drains remaining live ring entries.
        server.drive(pto1 + 1_000, BUDGET).unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot2 as usize].is_empty());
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
        assert_eq!(server.rpc.as_ref().unwrap().flow_marks_live, 1);
        assert_eq!(server.rpc_fast_stats().flow_marks_installed, 1);
        assert_eq!(server.rpc_fast_stats().flow_mark_failures, 0);

        // Send a fast-path RPC request -> arrives with hardware `fdir_mark != 0`!
        client
            .try_write(c, b"GET tier-a-plus!", WriteOptions::default())
            .unwrap();
        now += 1_000;
        client.push(c, now).unwrap();

        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let summary = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);
        // A1: RecordKey came from flat `core_to_native` without touching cold `Connection`.
        assert_eq!(ready[0].conn_id, s);
        assert_eq!(ready[0].record, Some(key));
        assert_eq!(ready[0].payload_len, 16);
        // A6: hardware flow mark tagged the packet.
        assert_eq!(server_stats.marked_rx_hits.get(), marked_before + 1);
        // A3: `delack_ring` was NOT touched during `drive_rpc_fast`.
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 0);

        let mut buf = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(16));
        assert_eq!(&buf[..16], b"GET tier-a-plus!");
        // Immediate reply in same burst -> sets `burst_replied_mask` bit!
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"OK-tier-a-plus!!", now)
                .unwrap()
                .unwrap(),
            16
        );
        server.finish_rpc_rx_burst().unwrap();
        // A3: immediate reply left `delack_ring` completely untouched (0 entries)!
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 0);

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
        assert_eq!(server.rpc.as_ref().unwrap().flow_marks_live, 0);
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

        // Default min_pto_us must respect the >=40 ms RFC 8985 §7.2 delayed-ACK floor.
        assert!(
            server.rpc.as_ref().unwrap().min_pto_us >= RpcFastConfig::default().min_pto_us,
            "default min_pto_us={}",
            server.rpc.as_ref().unwrap().min_pto_us
        );

        // Round 1: fast RX -> fast TX reply, then DROP the reply on the wire!
        client
            .try_write(c, b"GET drop-me", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();

        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let summary = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        assert_eq!(summary.slow_packets, 0);
        let mut buf = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(11));
        assert_eq!(&buf[..11], b"GET drop-me");
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"VAL-dropped-reply", now)
                .unwrap()
                .unwrap(),
            17
        );
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);

        // Drop the server's fast-path reply frame on the wire!
        let dropped = to_client.borrow_mut().pop_front();
        assert!(dropped.is_some(), "expected fast-path reply frame on wire");
        assert!(to_client.borrow().is_empty());

        // 2.5 ms later: MUST NOT prematurely promote under the 40 ms PTO floor.
        now += us_to_ticks(&server, 2_500);
        let early = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(early.timeouts_promoted, 0);
        assert_eq!(server.rpc_fast_stats().pto_promotions, 0);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);

        // Advance past exact RFC 8985 §7.2 `rpc_flight_pto_deadline` -> promotes cleanly.
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let exact_pto = server.endpoint.rpc_flight_pto_deadline(core_slot).unwrap();
        now = exact_pto.max(now + us_to_ticks(&server, 45_000));
        let promoted = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(promoted.timeouts_promoted, 1);
        assert!(promoted.slow_work_pending);
        assert_eq!(server.rpc_fast_stats().pto_promotions, 1);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);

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

        // Let client's ACK reach server through `drive_rpc_fast` so server retires
        // flight and re-graduates onto `RPC_FAST_OK`.
        for _ in 0..30 {
            now += us_to_ticks(&server, 10_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
            if server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(server.transport_info(s).unwrap().unacked, 0);

        // Round 2: one post-TLP RPC advances `ack > tlp_end` so RFC 8985 §7.4
        // completes tail-loss detection (clearing `tlp_end` without dropping
        // off TCP semantics) and re-graduates the connection onto `RPC_FAST_OK`.
        client
            .try_write(c, b"GET confirm-tlp", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"GET confirm-tlp");
        if server.try_write_rpc_fast(s, b"VAL-confirm", now).is_none() {
            server
                .try_write(s, b"VAL-confirm", WriteOptions::default())
                .unwrap();
            server.push(s, now).unwrap();
        }
        server.finish_rpc_rx_burst().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL-confirm");
        for _ in 0..30 {
            now += us_to_ticks(&server, 10_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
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

        let summary2 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(summary2.fast_ready, 1);
        assert_eq!(summary2.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(14));
        assert_eq!(&buf[..14], b"GET after-drop");
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"VAL-recovered", now)
                .unwrap()
                .unwrap(),
            13
        );
        server.finish_rpc_rx_burst().unwrap();

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL-recovered");
        assert_eq!(server.rpc_fast_stats().retx_ring_evictions, 0);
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

        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 64];

        // Round 1: establish steady-state fast path.
        client
            .try_write(c, b"GET r1", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let s1 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!((s1.fast_ready, s1.slow_packets), (1, 0));
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(6));
        assert_eq!(
            server.try_write_rpc_fast(s, b"VAL r1", now).unwrap().unwrap(),
            6
        );
        server.finish_rpc_rx_burst().unwrap();
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL r1");

        // Flush any pure ACK from client before capturing two distinct data segments.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        if !to_server.borrow().is_empty() {
            let ack = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(ack.slow_packets, 0);
            server.finish_rpc_rx_burst().unwrap();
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

        // Deliver seg2 (OOO!) + duplicate seg2 BEFORE seg1 into `drive_rpc_fast`.
        to_server.borrow_mut().push_back(seg2.clone());
        to_server.borrow_mut().push_back(seg2);

        now += us_to_ticks(&server, 1_000);
        let ooo = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(ooo.rx_packets, 2);
        assert_eq!(ooo.fast_ready, 0);
        assert_eq!(ooo.slow_packets, 2);
        assert!(ooo.slow_work_pending);
        server.finish_rpc_rx_burst().unwrap();
        // Server emits cold SACK/DSACK ACK back to client.
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        client.drive(now, BUDGET).unwrap();

        // Now deliver the missing seg1 -> fills OOO hole cleanly (client may
        // also have fast-retransmitted seg1 on SACK, yielding a real duplicate
        // segment that cold TCP must deduplicate with DSACK).
        to_server.borrow_mut().push_back(seg1);
        now += us_to_ticks(&server, 1_000);
        let fill = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert!(fill.rx_packets >= 1);
        assert_eq!(fill.slow_packets, fill.rx_packets);
        assert_eq!(fill.fast_ready, 0);
        server.finish_rpc_rx_burst().unwrap();

        let n = server.try_read_len(s, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"PART-ONE-PART-TWO!");

        // Reply on server (may graduate right on read or after slow reply+ACK).
        if server.try_write_rpc_fast(s, b"OK-OOO", now).is_none() {
            server
                .try_write(s, b"OK-OOO", WriteOptions::default())
                .unwrap();
            server.push(s, now).unwrap();
        }
        server.finish_rpc_rx_burst().unwrap();

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"OK-OOO");

        // Let client's ACK retire server flight and re-graduate onto RPC_FAST_OK.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();

        // Round 3: back on 100% fast path!
        client
            .try_write(c, b"GET after-ooo", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let s3 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(s3.fast_ready, 1);
        assert_eq!(s3.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(13));
        assert_eq!(&buf[..13], b"GET after-ooo");
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"VAL-after-ooo", now)
                .unwrap()
                .unwrap(),
            13
        );
        server.finish_rpc_rx_burst().unwrap();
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

        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 2048];

        // Round 1: small RPC on a TSO=ON queue uses the fast burst path (0 TSO calls).
        client
            .try_write(c, b"GET small-1", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let r1 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!((r1.fast_ready, r1.slow_packets), (1, 0));
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(11));
        assert_eq!(&buf[..11], b"GET small-1");
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"VAL small-1", now)
                .unwrap()
                .unwrap(),
            11
        );
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(server_stats.tso_calls.get(), 0);

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL small-1");

        // Round 2: client requests a large >MSS (6 KiB) response on the graduated
        // `RPC_FAST_OK` connection with TSO=ON.
        client
            .try_write(c, b"GET big-6k", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let r2 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!((r2.fast_ready, r2.slow_packets), (1, 0));
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(10));
        assert_eq!(&buf[..10], b"GET big-6k");
        server.finish_rpc_rx_burst().unwrap();

        let big_payload: Vec<u8> = (0..6_144usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        // >256 B write MUST refuse fast path cleanly (`None`, zero mutation).
        assert!(server.try_write_rpc_fast(s, &big_payload, now).is_none());

        // Fallback to ordinary `try_write` + `push`/`drive` emits real TSO aggregate!
        let mut written = 0usize;
        let mut got = Vec::with_capacity(big_payload.len());
        for _ in 0..40 {
            if written < big_payload.len() {
                match server.try_write(s, &big_payload[written..], WriteOptions::default()) {
                    Ok(w) => written += w.accepted,
                    Err(Error::WouldBlock(BlockReason::SendBuffer)) => {}
                    Err(e) => panic!("unexpected server write error: {e:?}"),
                }
                let _ = server.push(s, now);
            }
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
            // Deliver client ACKs through `drive_rpc_fast` (triggers instant re-graduation
            // once the final ACK retires `snd_una == snd_nxt`).
            let _ = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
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
            "expected TSO aggregate cut into >=4 segments, got calls={} segs={}",
            server_stats.tso_calls.get(),
            server_stats.tso_segments.get()
        );

        // Round 3: connection re-graduated onto `RPC_FAST_OK` for subsequent small RPCs!
        client
            .try_write(c, b"GET small-after-tso", WriteOptions::default())
            .unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let r3 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(r3.fast_ready, 1);
        assert_eq!(r3.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(19));
        assert_eq!(&buf[..19], b"GET small-after-tso");
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"VAL small-after-tso", now)
                .unwrap()
                .unwrap(),
            19
        );
        server.finish_rpc_rx_burst().unwrap();

        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VAL small-after-tso");
        assert_eq!(server.rpc_fast_stats().retx_ring_evictions, 0);
        assert_eq!(server.rpc_fast_stats().pto_promotions, 0);
    }

    #[test]
    fn normal_path_without_rpc_burst_never_graduates_or_installs_flow_mark() {
        let (mut client, mut server, c, s, server_stats, _) = make_pair();
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index();
        let mut buf = [0u8; 64];

        // 10 normal `drive` + `write_turn` round-trips WITHOUT ever calling `drive_rpc_fast`.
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

        let rpc = server.rpc.as_ref().unwrap();
        assert!(!rpc.burst_active, "normal path must not latch burst_active");
        assert_eq!(rpc.conn_egress_epoch[core_slot], 0);
        assert_eq!(rpc.conn_rpc_flags[core_slot], 0);
        assert_eq!(server_stats.flow_mark_installs.get(), 0);
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot as u32)
                .is_some_and(|h| h.fast_ok())
        );
    }

    #[test]
    fn bulk_rx_and_bulk_tx_never_thrash_rpc_graduation() {
        let (mut client, mut server, c, s, server_stats, _, _) = make_pair_with_tso(true);
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index();
        let mut ready = [RpcReadyEvent::EMPTY; 16];
        let mut rx_buf = vec![0u8; 65_536];

        // 1. Bulk RX stream (8 KiB from client -> server via `drive_rpc_fast`):
        //    no small RPC reads/writes -> server must NOT graduate or install flow marks.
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
            let summary = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
            assert_eq!(summary.fast_ready, 0);
            server.finish_rpc_rx_burst().unwrap();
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
        assert!(server.rpc.as_ref().unwrap().burst_active);
        assert_eq!(server.rpc.as_ref().unwrap().conn_egress_epoch[core_slot], 0);
        assert_eq!(server_stats.flow_mark_installs.get(), 0);
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot as u32)
                .is_some_and(|h| h.fast_ok())
        );

        // 2. Bulk TX stream (8 KiB from server -> client with pure ACKs returning to `drive_rpc_fast`):
        //    writes > RPC_RETX_SLOT_BYTES -> server must STILL not graduate or install flow marks.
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
            let _ = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            if got_out.len() == bulk_out.len() && server.transport_info(s).unwrap().unacked == 0 {
                break;
            }
            now += us_to_ticks(&server, 5_000);
        }
        assert_eq!(got_out, bulk_out);
        assert_eq!(server.rpc.as_ref().unwrap().conn_egress_epoch[core_slot], 0);
        assert_eq!(server_stats.flow_mark_installs.get(), 0);
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot as u32)
                .is_some_and(|h| h.fast_ok())
        );
    }

    #[test]
    fn set_rpc_fast_config_disabled_disarms_and_retires_live_state() {
        let (mut client, mut server, c, s, _, _) = make_pair();
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        assert!(server.rpc_fast_supported());

        // Send one fast request + fast reply so `RpcRetxRing` holds a live unacked reply.
        client.try_write(c, b"ping", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        assert_eq!(server.drive_rpc_fast(now, 8, &mut ready).unwrap().fast_ready, 1);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(4));
        assert_eq!(server.try_write_rpc_fast(s, b"pong", now).unwrap().unwrap(), 4);
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);

        // Disable RPC fast path at runtime -> disarms slots & retires live retx ring cleanly.
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: false,
            ..RpcFastConfig::default()
        });
        assert!(!server.rpc_fast_supported());
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert!(server.try_write_rpc_fast(s, b"nope", now).is_none());

        // Client still receives the earlier fast reply cleanly over normal TCP.
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let n = client.try_read_len(c, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong");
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
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let summary = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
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
        server.finish_rpc_rx_burst().unwrap();

        // 3. Cold Endpoint data + graceful FIN -> Data then Eof.
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: false,
            ..RpcFastConfig::default()
        });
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
    fn drive_rpc_fast_bulk_rx_batches_sw_gro_and_pure_acks() {
        let (mut client, mut server, c, s, server_stats, to_server, _) = make_pair_with_tso(true);
        let mut now = server.now();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index();
        let bulk: Vec<u8> = (0..11_584usize).map(|i| ((i * 17 + 5) & 0xff) as u8).collect();
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(bulk.len());
        let mut ready = [RpcReadyEvent::EMPTY; 32];
        let mut out_frames: [Option<RxFrame>; 16] = core::array::from_fn(|_| None);

        // Queue a full window of consecutive MSS segments on client before server polls
        // `drive_rpc_fast` so `deliver_burst_slow_run` batches them through `input_batch`.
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
                let summary = server.drive_rpc_fast(now, 32, &mut ready).unwrap();
                assert_eq!(summary.fast_ready, 0);
                assert_eq!(summary.slow_packets, queued);
                server.finish_rpc_rx_burst().unwrap();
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
        assert_eq!(server.rpc.as_ref().unwrap().conn_egress_epoch[core_slot], 0);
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
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: false,
            ..RpcFastConfig::default()
        });
        let promotes_before = server_stats.rx_promote_calls.get();
        let drops_before = server.counters().discarded;
        to_server.borrow_mut().push_back(seg0.clone());
        to_server.borrow_mut().push_back(seg1.clone());
        let report = server.drive(now, BUDGET).unwrap();
        assert_eq!(report.received, 2);
        assert_eq!(server_stats.rx_promote_calls.get() - promotes_before, 2);
        assert_eq!(server_stats.duplicate_promote_calls.get(), 0);
        assert_eq!(server.counters().discarded - drops_before, 2);

        // Subtest B: `drive_rpc_fast`
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: true,
            ..RpcFastConfig::default()
        });
        let promotes_before = server_stats.rx_promote_calls.get();
        let drops_before = server.counters().discarded;
        let received_before = server.counters().received;
        to_server.borrow_mut().push_back(seg0);
        to_server.borrow_mut().push_back(seg1);
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let summary = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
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
        let (mut client, mut server, c, s, server_stats, to_server, _) = make_pair_with_tso(false);
        let mut now = server.now() + us_to_ticks(&server, 1_000);

        // Subtest A: mid-run promotion error on slot 1 in `drive_rx_burst`.
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: false,
            ..RpcFastConfig::default()
        });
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

        // Subtest B: slot-0 promotion error (`admitted == 0 -> Ok(1)`) in `drive_rpc_fast`.
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: true,
            ..RpcFastConfig::default()
        });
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
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let summary = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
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
        // - 1448 B with direct `write_turn` (skipping `try_write_rpc_fast`): `2036`.
        let cases = [
            (64usize, 0usize, true, 2047u16),
            (1448usize, 0usize, true, 2036u16),
            (1448usize, 1000usize, true, 2036u16),
            (1448usize, 0usize, false, 2036u16),
        ];

        for (req_len, pre_read, via_try_write_fast, expected_wire_wnd) in cases {
            let setup = || {
                make_pair_with_server_cfg(false, |cfg| {
                    // Negotiate exact `local_scale = 7` (`65535 << 7`) on SYN-ACK.
                    cfg.tcp.connection.receive_capacity = 262_144;
                    cfg.tcp.connection.receive_capacity_max = 65_535 << 7;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                })
            };
            let (mut cf, mut sf, id_cf, id_sf, _st_f, _to_sf, to_cf) = setup();
            let (mut cn, mut sn, id_cn, id_sn, _st_n, _to_sn, to_cn) = setup();
            // Lock both servers at exact `262_144` (`2048 << 7`) so DRS does not alter ceiling.
            sf.set_receive_buffer(id_sf, 262_144).unwrap();
            sn.set_receive_buffer(id_sn, 262_144).unwrap();
            let mut now_f = sf.now();
            let mut now_n = sn.now();

            // Graduate the fast server via identical warmup rounds, and run the
            // exact same warmup on the normal server with RPC fast path disabled.
            graduate_adaptive_ack(&mut cf, &mut sf, id_cf, id_sf, &mut now_f);
            sn.set_rpc_fast_config(RpcFastConfig {
                enabled: false,
                ..RpcFastConfig::default()
            });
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

            // Verify fast server is armed on `RPC_FAST_OK` with clean `to_cf` / `to_cn`.
            let core_slot_f = sf.connections[id_sf.slot()]
                .value
                .as_ref()
                .unwrap()
                .core
                .index() as u32;
            assert!(
                sf.endpoint
                    .rpc_slot_hot(core_slot_f)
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

            let mut ready = [RpcReadyEvent::EMPTY; 8];
            let sum_f = sf.drive_rpc_fast(now_f, 8, &mut ready).unwrap();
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
            // On Phase 2 pipelined fast path, `try_write_rpc_fast` stays on
            // `RPC_FAST_OK` and computes the bit-exact receive window with
            // unread fast-RX deducted; direct `write_turn` syncs to cold first.
            if via_try_write_fast {
                assert_eq!(
                    sf.try_write_rpc_fast(id_sf, b"reply", now_f)
                        .expect("pipelined try_write_rpc_fast succeeds with unread fast-RX")
                        .unwrap(),
                    5
                );
                assert!(
                    sf.endpoint
                        .rpc_slot_hot(core_slot_f)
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

            sf.finish_rpc_rx_burst().unwrap();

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
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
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
    fn rpc_fast_enabled_and_active_status_contract() {
        let (mut client, mut server, c, s, _stats, _) = make_pair();
        assert!(server.rpc_fast_enabled());
        assert!(server.rpc_fast_supported());
        assert!(!server.rpc_fast_active());

        // Ordinary `Network::drive` traffic leaves `rpc_fast_active() == false`
        // (zero fast-path overhead for `main` mux).
        let mut now = server.now() + us_to_ticks(&server, 1_000);
        client.try_write(c, b"hi", WriteOptions::default()).unwrap();
        client.push(c, now).unwrap();
        server.drive(now, BUDGET).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(server.try_read_len(s, &mut buf).unwrap(), 2);
        assert!(server.rpc_fast_enabled());
        assert!(!server.rpc_fast_active());

        // Calling `drive_rpc_fast` activates fast path (`enabled == true && active == true`).
        let mut ready = [RpcReadyEvent::EMPTY; 4];
        now += us_to_ticks(&server, 1_000);
        server.drive_rpc_fast(now, 4, &mut ready).unwrap();
        assert!(server.rpc_fast_enabled());
        assert!(server.rpc_fast_active());

        // Disabling via `set_rpc_fast_config` clears both `enabled` and `active`.
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: false,
            ..RpcFastConfig::default()
        });
        assert!(!server.rpc_fast_enabled());
        assert!(!server.rpc_fast_active());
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

        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let mut buf = [0u8; 64];
        // Fresh anchor on `s_slow` (gap=1ms) + progressive ramp `[35, 50, 70, 100] ms`
        // raises `s_slow`'s `ack_ato` from 40 ms -> 55 -> 77.5 -> 108.75 -> 154.375 ms.
        for gap_us in [1_000u64, 35_000, 50_000, 70_000, 100_000] {
            now += us_to_ticks(&server, gap_us);
            client.try_write(c_slow, b"slow", WriteOptions::default()).unwrap();
            client.push(c_slow, now).unwrap();
            let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            if sum.fast_ready == 1 {
                assert_eq!(server.try_read_fast_rx(s_slow, &mut buf), Some(4));
                assert_eq!(
                    server.try_write_rpc_fast(s_slow, b"ok!!", now).unwrap().unwrap(),
                    4
                );
            } else {
                server.finish_rpc_rx_burst().unwrap();
                assert_eq!(server.try_read_len(s_slow, &mut buf).unwrap(), 4);
                server.write_turn(s_slow, b"ok!!", true, || now).unwrap();
            }
            server.finish_rpc_rx_burst().unwrap();
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c_slow, &mut buf).unwrap(), 4);
            let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
        }
        // Keep `s_fast` graduated at its 40 ms adaptive floor (note total elapsed
        // on `s_fast` was ~260 ms so run quick 1 ms rounds to re-graduate `s_fast`
        // without disturbing `s_slow`'s `154 ms` ATO!).
        for _ in 0..16 {
            now += us_to_ticks(&server, 1_000);
            client.try_write(c_fast, b"fast", WriteOptions::default()).unwrap();
            client.push(c_fast, now).unwrap();
            let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            if sum.fast_ready == 1 {
                assert_eq!(server.try_read_fast_rx(s_fast, &mut buf), Some(4));
                if let Some(res) = server.try_write_rpc_fast(s_fast, b"ok!!", now) {
                    assert_eq!(res.unwrap(), 4);
                } else {
                    // After ~260 ms idle while `s_slow` ramped, in-place adaptive RX
                    // stayed fast while TX rightly fell back for RFC 5681 §4.1 idle restart.
                    server.finish_rpc_rx_burst().unwrap();
                    server.write_turn(s_fast, b"ok!!", true, || now).unwrap();
                }
            } else {
                server.finish_rpc_rx_burst().unwrap();
                assert_eq!(server.try_read_len(s_fast, &mut buf).unwrap(), 4);
                server.write_turn(s_fast, b"ok!!", true, || now).unwrap();
            }
            server.finish_rpc_rx_burst().unwrap();
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c_fast, &mut buf).unwrap(), 4);
        }
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();

        let slot_slow = server.connections[s_slow.slot()].value.as_ref().unwrap().core.index() as u32;
        let slot_fast = server.connections[s_fast.slot()].value.as_ref().unwrap().core.index() as u32;

        // Send unreplied fast-RX request on `s_slow` FIRST (at t0), then on `s_fast` at t0 + 1 ms.
        client.try_write(c_slow, b"slow-req", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c_slow, now).unwrap();
        let t_slow = now;
        let sum_s = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(sum_s.fast_ready, 1);
        assert_eq!(server.try_read_fast_rx(s_slow, &mut buf), Some(8));
        server.finish_rpc_rx_burst().unwrap();
        let ato_slow_us = server.endpoint.rpc_delayed_ack_us(slot_slow) as u64;
        let due_slow = t_slow + us_to_ticks(&server, ato_slow_us);
        assert_eq!(server.next_deadline(), Some(due_slow));

        client.try_write(c_fast, b"fast-req", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c_fast, now).unwrap();
        let t_fast = now;
        let sum_f = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(sum_f.fast_ready, 1);
        assert_eq!(server.try_read_fast_rx(s_fast, &mut buf), Some(8));
        server.finish_rpc_rx_burst().unwrap();
        let ato_fast_us = server.endpoint.rpc_delayed_ack_us(slot_fast) as u64;
        assert_eq!(ato_fast_us, 40_000);
        assert!(
            ato_slow_us > ato_fast_us + 20_000,
            "expected heterogeneous ATOs: slow={ato_slow_us} us, fast={ato_fast_us} us"
        );
        let due_fast = t_fast + us_to_ticks(&server, ato_fast_us);
        assert!(due_fast < due_slow);

        // `Network::next_deadline()` must report `due_fast` (min across heterogeneous ATOs).
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 2);
        assert_eq!(server.next_deadline(), Some(due_fast));

        // 1 ms before `due_fast`: neither promoted.
        let s_before = server
            .drive_rpc_fast(due_fast - us_to_ticks(&server, 1_000), 8, &mut ready)
            .unwrap();
        assert_eq!(s_before.timeouts_promoted, 0);
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 2);

        // At exact `due_fast`: ONLY `s_fast` promotes (no HOL blocking by `s_slow`!),
        // `s_slow` stays on `RPC_FAST_OK`, and `next_deadline()` updates to `due_slow`!
        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        let s_at_fast = server.drive_rpc_fast(due_fast, 8, &mut ready).unwrap();
        assert_eq!(s_at_fast.timeouts_promoted, 1);
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 1);
        assert!(
            server
                .endpoint
                .rpc_slot_hot(slot_slow)
                .is_some_and(|h| h.fast_ok()),
            "s_slow must stay on RPC_FAST_OK until its own exact ATO"
        );
        server.drive(due_fast, slow_budget).unwrap();
        client.drive(due_fast, BUDGET).unwrap();
        assert_eq!(client.transport_info(c_fast).unwrap().unacked, 0);
        assert!(client.transport_info(c_slow).unwrap().unacked > 0);
        assert_eq!(server.next_deadline(), Some(due_slow));

        // Waking at `due_slow` via plain `Network::drive(due_slow, receive=0)`
        // fires `s_slow`'s delayed ACK cleanly via `promote_due_rpc_timers`.
        server.drive(due_slow, slow_budget).unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().delack_ring.live_count(), 0);
        client.drive(due_slow, BUDGET).unwrap();
        assert_eq!(client.transport_info(c_slow).unwrap().unacked, 0);
    }

    #[test]
    fn timer_deadline_tracks_retx_ring_pto_and_fires_on_slow_drive() {
        let (mut client, mut server, c, s, _stats, _to_server, to_client) =
            make_pair_with_tso(false);
        let mut now = server.now();
        graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: true,
            min_pto_us: 10_000,
            ..RpcFastConfig::default()
        });

        client.try_write(c, b"drop-rep", WriteOptions::default()).unwrap();
        now += us_to_ticks(&server, 1_000);
        client.push(c, now).unwrap();

        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(sum.fast_ready, 1);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(8));
        let tx_at = now;
        assert_eq!(
            server
                .try_write_rpc_fast(s, b"lost-val", tx_at)
                .unwrap()
                .unwrap(),
            8
        );
        server.finish_rpc_rx_burst().unwrap();
        // Drop the server's fast reply on the wire.
        assert_eq!(to_client.borrow_mut().drain(..).count(), 1);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);

        // `Network::next_deadline()` must report exact RFC 8985 §7.2 fast-path PTO deadline!
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        let pto_due = server
            .endpoint
            .rpc_flight_pto_deadline(core_slot)
            .unwrap()
            .max(tx_at + us_to_ticks(&server, 10_000));
        assert_eq!(server.next_deadline(), Some(pto_due));

        // Wake at exact `pto_due` using `Network::drive(pto_due, receive=0)`:
        // `promote_due_rpc_timers` retires the unacked fast reply into cold TCP
        // recovery and arms the cold loss timer.
        let slow_budget = WorkBudget::new(0, 16, 16, 16);
        server.drive(pto_due, slow_budget).unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(server.rpc_fast_stats().pto_promotions, 1);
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
                .rpc_slot_hot(core_slot)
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
        // to 1 entry (no duplicate EPOLLIN), and connection MUST stay `RPC_FAST_OK`!
        let mut ready = [RpcReadyEvent::EMPTY; 16];
        let sum = server.drive_rpc_fast(now, 16, &mut ready).unwrap();
        assert_eq!(sum.rx_packets, 3);
        assert_eq!(sum.fast_ready, 1, "out_ready must deduplicate same-conn segments");
        assert_eq!(sum.slow_packets, 0);
        assert_eq!(ready[0].conn_id, s);
        assert_eq!(ready[0].payload_len, 300);
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        assert_eq!(server.rpc.as_ref().unwrap().pending_fast_rx_count, 1);
        assert_eq!(
            server.rpc.as_ref().unwrap().pending_fast_rx[s.slot()]
                .frames
                .len(),
            2
        );
        assert_eq!(server.rpc.as_ref().unwrap().active_fast_rx_live, 1);

        // Greedy full-fill reads:
        // 1) Read 150 B -> drains frame 0 (100 B) + first 50 B of frame 1!
        let mut got = Vec::new();
        let mut b150 = [0u8; 150];
        assert_eq!(server.try_read_fast_rx(s, &mut b150), Some(150));
        got.extend_from_slice(&b150);
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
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
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        // 3) Read 64 B -> returns 30 B (< 64 => 0 unread bytes remain!).
        let mut b64 = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s, &mut b64), Some(30));
        got.extend_from_slice(&b64[..30]);
        assert_eq!(server.try_read_fast_rx(s, &mut b64), None);
        assert_eq!(got, expected);

        // Unreplied 3-segment burst MUST trigger an immediate fast pure ACK at
        // `finish_rpc_rx_burst()` (RFC 5681 §4.2) while staying on `RPC_FAST_OK`!
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(server.rpc_fast_stats().fast_immediate_acks, 1);
        assert_eq!(server.rpc_fast_stats().delack_promotions, 0);
        assert_eq!(server.rpc.as_ref().unwrap().pending_fast_rx_count, 0);
        assert_eq!(server.rpc.as_ref().unwrap().active_fast_rx_live, 0);
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.transport_info(c).unwrap().unacked, 0);
    }

    #[test]
    fn pipelined_retx_ring_partial_ack_and_self_wrap_eviction_preserve_all_flights() {
        // Part A: Multi-flight FIFO retirement on cumulative AND partial mid-segment ACKs.
        let mut ring = RpcRetxRing::try_new().unwrap();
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
        ring.detach_conn_fifo(&mut fifo, &mut detached);
        assert_eq!(detached, vec![s1, s2]);
        assert!(fifo.is_empty());
        assert_eq!(ring.live_count(), 0);
        let f1 = ring.flight_slice(s1);
        assert_eq!((f1.seq_start, f1.seq_end, f1.payload), (1014, 1020, b"efghij".as_slice()));
        let f2 = ring.flight_slice(s2);
        assert_eq!((f2.seq_start, f2.seq_end, f2.payload), (1020, 1025, b"VWXYZ".as_slice()));

        // Part B: End-to-end self-wrap eviction on `try_write_rpc_fast` records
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
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        assert_eq!(server.drive_rpc_fast(now, 8, &mut ready).unwrap().fast_ready, 1);
        let mut buf = [0u8; 32];
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(4));
        assert_eq!(
            server.try_write_rpc_fast(s, b"rep1", now).unwrap().unwrap(),
            4
        );
        server.finish_rpc_rx_burst().unwrap();

        // Expand to max `RPC_RETX_SLOTS` and advance `retx_ring.tail_seq` all the
        // way around to collide with `s`'s own live slot 0!
        {
            let rpc = server.rpc.as_deref_mut().unwrap();
            while rpc.retx_ring.active_cap() < RPC_RETX_SLOTS {
                assert!(rpc.retx_ring.expand_active_window(&mut rpc.conn_tx_fifo));
            }
            let mut dummy_fifo = ConnTxFifo::default();
            for i in 1..RPC_RETX_SLOTS {
                let sl = rpc
                    .retx_ring
                    .alloc_slot_for_conn(&mut dummy_fifo, 9999, now, i as u32, i as u32 + 1, b"x");
                rpc.retx_ring.retire_conn_acked(&mut dummy_fifo, i as u32 + 1, 0);
                assert!(!rpc.retx_ring.is_live(sl));
            }
            assert_eq!(rpc.retx_ring.next_slot_occupied(), Some(core_slot));
        }

        // Next `try_write_rpc_fast` on `s` collides with its own live slot ->
        // evicts cleanly, records exact `RetxRingFull` counters, and returns `None`!
        assert!(server.try_write_rpc_fast(s, b"rep2", now).is_none());
        let stats = server.rpc_fast_stats();
        assert_eq!(stats.retx_ring_evictions, 1);
        assert_eq!(stats.tx_retx_ring_full, 1);
        assert_eq!(stats.tx_fallback_count(RpcTxFallbackReason::RetxRingFull), 1);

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
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // 1. TX `tx_payload_too_large` (> 256 B).
        let big = [0x5Au8; RPC_RETX_SLOT_BYTES + 1];
        assert!(server.try_write_rpc_fast(s, &big, now).is_none());
        assert_eq!(server.rpc_fast_stats().tx_payload_too_large, 1);

        // 2. TX `IdleRestart` (RFC 5681 §4.1 idle >= RTO).
        let idle_now = now + us_to_ticks(&server, 5_000_000);
        assert!(server.try_write_rpc_fast(s, b"after-idle", idle_now).is_none());
        assert_eq!(
            server
                .rpc_fast_stats()
                .tx_fallback_count(RpcTxFallbackReason::IdleRestart),
            1
        );

        // 3. Unsent queued bytes (`try_write` without push) make `s` ineligible for
        //    BOTH idle AND in-flight RPC graduation -> `maybe_graduate_rpc_fast`
        //    MUST skip `rpc_prepare_fast_egress` (preserving `egress_valid` without
        //    touching `Host`)!
        now = idle_now;
        let big_cold = [0x42u8; RPC_RETX_SLOT_BYTES + 64];
        let _ = server
            .try_write(s, &big_cold, WriteOptions::default())
            .unwrap();
        assert!(!server.endpoint.rpc_fast_candidate_quick(
            server.connections[s.slot()].value.as_ref().unwrap().core
        ));
        // `try_write_rpc_fast` on cold connection records `SlotNotFast`.
        assert!(server.try_write_rpc_fast(s, b"x", now).is_none());
        assert!(
            server
                .rpc_fast_stats()
                .tx_fallback_count(RpcTxFallbackReason::SlotNotFast)
                >= 1
        );
        // Set `egress_valid = true` as a canary: calling `maybe_graduate_rpc_fast`
        // while ineligible MUST NOT clear `egress_valid`
        // (proving it exited BEFORE `Host::rpc_egress_table` / `rpc_prepare_fast_egress`).
        server.rpc.as_deref_mut().unwrap().egress_valid = true;
        let core = server.connections[s.slot()].value.as_ref().unwrap().core;
        server.maybe_graduate_rpc_fast(core);
        assert!(
            server.rpc.as_ref().unwrap().egress_valid,
            "maybe_graduate_rpc_fast must skip Host egress prep when ineligible"
        );

        // Push `big_cold` and let client ACK -> server re-graduates onto `RPC_FAST_OK`!
        server.push(s, now).unwrap();
        let mut buf = [0u8; 2048];
        now += us_to_ticks(&server, 1_000);
        client.drive(now, BUDGET).unwrap();
        assert_eq!(client.try_read_len(c, &mut buf).unwrap(), big_cold.len());
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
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
        let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(
            server
                .rpc_fast_stats()
                .rx_fallback_count(RpcRxFallbackReason::SeqOutOfOrder),
            1
        );
        // Deliver dropped seg0 so stream finishes cleanly and verify all 8 bytes arrive.
        to_server.borrow_mut().push_back(seg0);
        let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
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
        const PIPE_DEPTH: usize = RPC_MAX_PIPE_FLIGHT as usize; // 1024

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
        server.set_rpc_tx_flush_threshold(8);

        // Phase A0: Warm both endpoints' `cwnd` past 160 KiB via ordinary TCP
        // transfer before graduating onto `RPC_FAST_OK` so even after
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
                .rpc_slot_hot(core_slot)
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
        // `count` concurrent `try_write_rpc_fast` replies -> client receive & ACK.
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
            //    concurrently via `try_write_rpc_fast`!
            let mut server_rx_accum = Vec::with_capacity(req_blob.len());
            let mut replies_sent = 0usize;
            let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
            let mut read_buf = [0u8; 4096];
            let mut spin = 0usize;
            while replies_sent < count {
                spin += 1;
                assert!(spin < 2000, "pipelined wave stalled at replies_sent={replies_sent}/{count}");
                *now += us_to_ticks(server, 50);
                if to_server.borrow().is_empty() && server_rx_accum.len() < req_blob.len() {
                    client.drive(*now, BUDGET).unwrap();
                }
                let sum = server.drive_rpc_fast(*now, RX_BURST_MAX, &mut ready).unwrap();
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
                    if let Some(res) = server.try_write_rpc_fast(s, &rep, *now) {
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
                    let live = server.rpc.as_ref().unwrap().retx_ring.live_count();
                    *max_concurrent_retx_live = (*max_concurrent_retx_live).max(live);
                }
                server.finish_rpc_rx_burst().unwrap();
                let live = server.rpc.as_ref().unwrap().retx_ring.live_count();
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
                || server.rpc.as_ref().unwrap().retx_ring.live_count() != 0
                || server.transport_info(s).unwrap().unacked != 0
            {
                ack_spin += 1;
                assert!(
                    ack_spin < 2000,
                    "ACK drain stalled: client_rx={}/{}, retx_live={}, unacked={}",
                    client_rx_accum.len(),
                    count * REQ_BYTES,
                    server.rpc.as_ref().unwrap().retx_ring.live_count(),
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
                let sum = server.drive_rpc_fast(*now, RX_BURST_MAX, &mut ready).unwrap();
                if sum.rx_packets != 0 {
                    *total_fast_rx_pkts += sum.rx_packets - sum.slow_packets;
                    *total_slow_rx_pkts += sum.slow_packets;
                }
                server.finish_rpc_rx_burst().unwrap();
                let live = server.rpc.as_ref().unwrap().retx_ring.live_count();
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

        // Phase A1: Run a 256-in-flight pipelined wave on `RPC_FAST_OK`.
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
        // with all 1,024 replies concurrently live in `RpcRetxRing`!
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
            server.rpc_fast_stats()
        );
        assert_eq!(
            total_slow_tx_replies, slow_tx_before_1024,
            "1,024-in-flight wave must have 0 slow TX fallbacks (stats={:?})",
            server.rpc_fast_stats()
        );
        // Write #0 emits idle-direct; writes #1..#1023 coalesce up to full MSS
        // (`min(hot.mss, RPC_RETX_SLOT_BYTES)` = 1,448 B -> 22 × 64 B = 1,408 B/pkt).
        let mss = usize::from(server.endpoint.rpc_slot_hot(core_slot).unwrap().mss)
            .min(RPC_RETX_SLOT_BYTES);
        let per_pkt = mss / REQ_BYTES;
        let min_coalesced_flights = 1 + (RPC_MAX_PIPE_FLIGHT as usize - 1).div_ceil(per_pkt);
        assert!(
            (max_concurrent_retx_live as usize) >= min_coalesced_flights
                && (max_concurrent_retx_live as usize) <= min_coalesced_flights + 4,
            "expected 1,024 × 64 B replies to coalesce to ~{min_coalesced_flights} concurrent full-MSS RpcRetxRing slots (got {max_concurrent_retx_live})"
        );
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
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
        assert_eq!(server.rpc_fast_stats().retx_ring_evictions, 0);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(server.rpc.as_ref().unwrap().active_fast_rx_live, 0);
        assert_eq!(server.rpc.as_ref().unwrap().pending_fast_rx_count, 0);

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

        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let sum = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        assert_eq!(sum.fast_ready, 1);
        assert_eq!(sum.slow_packets, 0);

        // Read ONLY the first 24 requests (leaving 8 × 64 B = 512 B UNREAD in
        // `pending_fast_rx`), then fire 32 replies concurrently in flight via
        // `try_write_rpc_fast` (exercising write-before-read + 32 live flights)!
        let mut partial_buf = vec![0u8; 24 * REQ_BYTES];
        assert_eq!(server.try_read_fast_rx(s, &mut partial_buf), Some(24 * REQ_BYTES));
        assert_eq!(partial_buf, req_32[..24 * REQ_BYTES]);
        for k in 0..LOSS_WAVE {
            let rep = make_msg(b'A', next_id + k);
            assert_eq!(
                server.try_write_rpc_fast(s, &rep, now).unwrap().unwrap(),
                REQ_BYTES
            );
        }
        server.finish_rpc_rx_burst().unwrap();
        // Write #0 emits idle-direct; remaining 31 × 64 B coalesce into full-MSS packets!
        let coalesced_pkts = 1 + (LOSS_WAVE - 1).div_ceil(per_pkt);
        assert_eq!(
            server.rpc.as_ref().unwrap().retx_ring.live_count(),
            coalesced_pkts as u16
        );
        assert_eq!(server.rpc.as_ref().unwrap().pending_fast_rx_count, 1);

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
                .rpc_slot_hot(core_slot)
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
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok()),
                server.endpoint.rpc_fast_candidate_quick(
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
            let sum = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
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
        // `RPC_FAST_OK`, and 0 leaked ring/RX slots!
        assert_eq!(server_rem_rx, req_32[24 * REQ_BYTES..]);
        let mut expected_loss_rep = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
        for k in 0..LOSS_WAVE {
            expected_loss_rep.extend_from_slice(&make_msg(b'A', next_id + k));
        }
        assert_eq!(client_loss_rx, expected_loss_rep);

        let final_stats = server.rpc_fast_stats();
        assert!(
            final_stats.total_rx_core_fallbacks() > 0,
            "expected structured RX core fallback counter on SACK/DupACK, got {final_stats:?}"
        );
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(server.rpc.as_ref().unwrap().active_fast_rx_live, 0);
        assert_eq!(server.rpc.as_ref().unwrap().pending_fast_rx_count, 0);
        assert!(server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot as usize].is_empty());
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
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        for (c_id, s_id) in [(c1, s1), (c2, s2)] {
            client.try_write(c_id, b"w", WriteOptions::default()).unwrap();
            now += us_to_ticks(&server, 1_000);
            client.push(c_id, now).unwrap();
            let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            let mut b = [0u8; 8];
            assert_eq!(server.try_read_len(s_id, &mut b).unwrap(), 1);
            // Send 1 fast warmup reply + ACK so `srtt` and `RPC_FAST_OK` are active
            // while `TxPool` remains completely empty (zero cold TX chunks!).
            let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            assert_eq!(
                server.try_write_rpc_fast(s_id, b"ok", now).unwrap().unwrap(),
                2
            );
            server.flush_rpc_tx().unwrap();
            now += us_to_ticks(&server, 1_000);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c_id, &mut b).unwrap(), 2);
            now += us_to_ticks(&server, 250_000);
            client.drive(now, BUDGET).unwrap();
            let _ = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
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
                .rpc_slot_hot(core_slot1)
                .is_some_and(|h| h.fast_ok())
        );
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: true,
            min_pto_us: 20_000,
            ..RpcFastConfig::default()
        });

        // 1. Send 1 real 64 B fast reply at exact departure instant `t_tx`, then drop wire frame.
        let mut reply0 = [0u8; 64];
        for (i, b) in reply0.iter_mut().enumerate() {
            *b = 0xa0u8.wrapping_add(i as u8);
        }
        let t_tx = now + us_to_ticks(&server, 5_000);
        let _ = server.drive_rpc_fast(t_tx, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(
            server.try_write_rpc_fast(s1, &reply0, t_tx).unwrap().unwrap(),
            reply0.len()
        );
        server.flush_rpc_tx().unwrap();
        assert_eq!(to_client.borrow().len(), 1);
        to_client.borrow_mut().clear();

        let orig_slot = server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].head;
        assert_ne!(orig_slot, RPC_NONE_U16);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(
            server.rpc.as_ref().unwrap().retx_ring.flight_slice(orig_slot).tx_instant,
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
        let pto1 = server.endpoint.rpc_flight_pto_deadline(core_slot1).unwrap();
        now = pto1.max(t_tx + us_to_ticks(&server, 25_000));
        let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(sum.timeouts_promoted, 0);
        assert!(sum.slow_work_pending);
        assert!(server.is_rpc_handoff_pending(core_slot1));
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot1)
                .is_some_and(|h| h.fast_ok())
        );
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].head, orig_slot);
        {
            let slice = server.rpc.as_ref().unwrap().retx_ring.flight_slice(orig_slot);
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

        // 5. Ring-wrap eviction at max capacity against `orig_slot`: MUST refuse
        //    overwrite and keep `s1` 100% intact!
        let saved_tail = {
            let rpc = server.rpc.as_deref_mut().unwrap();
            while rpc.retx_ring.active_cap() < RPC_RETX_SLOTS {
                assert!(rpc.retx_ring.expand_active_window(&mut rpc.conn_tx_fifo));
            }
            let ring = &mut rpc.retx_ring;
            let saved = ring.tail_seq;
            ring.tail_seq = ring.head_seq.wrapping_add(RPC_RETX_SLOTS as u32);
            assert_eq!(ring.next_slot_occupied(), Some(core_slot1));
            saved
        };
        assert!(server.try_write_rpc_fast(s2, b"wrap-probe", now).is_none());
        assert_eq!(server.rpc_fast_stats().tx_retx_ring_full, 1);
        assert_eq!(
            server
                .rpc_fast_stats()
                .tx_fallback_count(RpcTxFallbackReason::RetxRingFull),
            1
        );
        assert_eq!(server.rpc_fast_stats().retx_ring_evictions, 0);
        server.rpc.as_deref_mut().unwrap().retx_ring.tail_seq = saved_tail;
        {
            let slice = server.rpc.as_ref().unwrap().retx_ring.flight_slice(orig_slot);
            assert_eq!(slice.payload, &reply0);
            assert_eq!(slice.tx_instant, t_tx);
        }

        // 6. Slow `drive()` while still saturated MUST keep flight intact.
        now += us_to_ticks(&server, 5_000);
        server.drive(now, BUDGET).unwrap();
        assert!(server.is_rpc_handoff_pending(core_slot1));
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(server.transport_info(s1).unwrap().unacked, 0);

        // 7. Release memory pressure -> retry via `drive()` completes handoff atomically!
        server.endpoint.leave_buffer_memory();
        now += us_to_ticks(&server, 5_000);
        server.drive(now, BUDGET).unwrap();
        assert!(!server.is_rpc_handoff_pending(core_slot1));
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot1 as usize].is_empty());
        assert_eq!(server.rpc_fast_stats().pto_promotions, 1);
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
            let s_sum = server.drive_rpc_fast(t, 8, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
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
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(!server.is_rpc_handoff_pending(core_slot1));
    }

    #[test]
    fn p0_atomic_handoff_failure_and_retry_1024_flights_end_to_end() {
        const PIPE_DEPTH: usize = RPC_MAX_PIPE_FLIGHT as usize;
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
                .rpc_slot_hot(core_slot)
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
        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_rpc_fast(base_tx, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        let mut expected_bytes = Vec::with_capacity(PIPE_DEPTH * REQ_BYTES);
        for k in 0..PIPE_DEPTH {
            let msg = make_reply(k);
            expected_bytes.extend_from_slice(&msg);
            let t_k = base_tx + (k as u64) * step_10us;
            assert_eq!(
                server.try_write_rpc_fast(s, &msg, t_k).unwrap().unwrap(),
                REQ_BYTES,
                "fast reply #{k} must succeed"
            );
            // Flush each reply so this test exercises 1,024 distinct flights
            // with staggered `tx_instant`s (rather than coalescing into ~48 MSS flights).
            server.flush_rpc_tx().unwrap();
        }
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);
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
        let sum = server.drive_rpc_fast(t, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert!(sum.slow_work_pending);
        assert!(server.is_rpc_handoff_pending(core_slot));
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Verify ZERO lost flights: all 1,024 slots, exact bytes, and exact original `tx_instant`s intact!
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);
        {
            let rpc = server.rpc.as_ref().unwrap();
            let mut slots = Vec::new();
            rpc.retx_ring
                .collect_conn_fifo(&rpc.conn_tx_fifo[core_slot as usize], &mut slots);
            assert_eq!(slots.len(), PIPE_DEPTH);
            for (k, &slot) in slots.iter().enumerate() {
                let slice = rpc.retx_ring.flight_slice(slot);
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
        assert!(server.is_rpc_handoff_pending(core_slot));
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);

        // 4. Lift memory pressure -> retry completes all 1,024 flights atomically!
        server.endpoint.leave_buffer_memory();
        // Clear any leftover SACK packets so we can inspect the exact anchored RTO deadline first.
        to_server.borrow_mut().clear();
        t += us_to_ticks(&server, 2_000);
        server.drive(t, BUDGET).unwrap();
        assert!(!server.is_rpc_handoff_pending(core_slot));
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(server.rpc.as_ref().unwrap().conn_tx_fifo[core_slot as usize].is_empty());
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
                .rpc_slot_hot(core_slot)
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
                    .rpc_slot_hot(core_slot)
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
            let s_sum = server.drive_rpc_fast(t, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            if s_sum.slow_work_pending {
                server.drive(t, BUDGET).unwrap();
            }
            t += us_to_ticks(&server, 5_000);
        }

        // Verify 100% byte integrity across all 1,024 × 64 B replies, retransmission occurred,
        // 0 leaked ring slots, and clean re-graduation onto `RPC_FAST_OK`!
        assert_eq!(client_rx, expected_bytes);
        assert!(server.transport_info(s).unwrap().total_retrans >= 1);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(!server.is_rpc_handoff_pending(core_slot));
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );
    }

    #[test]
    fn retx_ring_dynamic_active_window_expansion_preserves_wrapped_fifos() {
        let mut ring = RpcRetxRing::try_new().unwrap();
        assert_eq!(ring.active_cap(), RPC_RETX_INIT_SLOTS);

        let mut fifos = vec![ConnTxFifo::default(); 8];
        // Advance `tail_seq` near the initial 1,024-slot boundary so live flights
        // straddle the wrap boundary before each expansion (`1024 -> 2048 -> 4096 -> 8192`).
        let mut scratch = ConnTxFifo::default();
        for i in 0..(RPC_RETX_INIT_SLOTS - 5) {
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
        assert_eq!(ring.active_cap(), RPC_RETX_SLOTS);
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

        // Graduate BOTH connections onto `RPC_FAST_OK`.
        graduate_adaptive_ack(&mut client, &mut server, c1, s1, &mut now);
        graduate_adaptive_ack(&mut client, &mut server, c2, s2, &mut now);
        let core2 = server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core2)
                .is_some_and(|h| h.fast_ok())
        );

        // Put `s1` into a real active output reservation (`has_output_reservations() == true`
        // AND `tx_pending == 1`) by temporarily returning `WouldBlock` on slow `transmit`.
        server_stats.tx_block_remaining.set(1);
        server.try_write(s1, b"blocked-slow-s1", WriteOptions::default()).unwrap();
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
                .rpc_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "s2 must still be RPC_FAST_OK before its request arrives"
        );

        let non_fast_before = server.rpc_fast_stats().rx_native_non_fast;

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

        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let sum = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        assert_eq!(sum.fast_ready, 1, "s2 must take fast RX despite s1 reservation");
        assert_eq!(sum.slow_packets, 1, "only reserved s1 should fall to slow RX");
        assert_eq!(
            server.rpc_fast_stats().rx_native_non_fast,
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
                .rpc_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "s2 must stay RPC_FAST_OK"
        );

        let mut buf = [0u8; 64];
        assert_eq!(server.try_read_fast_rx(s2, &mut buf), Some(17));
        assert_eq!(&buf[..17], b"isolated-fast-req");
        assert_eq!(
            server
                .try_write_rpc_fast(s2, b"isolated-fast-rep", now)
                .unwrap()
                .unwrap(),
            17
        );
        server.finish_rpc_rx_burst().unwrap();
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "s2 must stay RPC_FAST_OK after fast reply while s1 is still reserved"
        );
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);

        // Egress-only slow `drive(receive=0)` flushes s1's reservation while `self.retained`
        // is STILL non-empty -> MUST NOT nuke s2's live fast TX flight or RPC_FAST_OK!
        now += us_to_ticks(&server, 100);
        server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
        assert!(!server.endpoint.has_output_reservations());
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core2)
                .is_some_and(|h| h.fast_ok()),
            "egress-only drive(receive=0) with retained s1 frame MUST NOT demote s2"
        );
        assert_eq!(
            server.rpc.as_ref().unwrap().retx_ring.live_count(),
            1,
            "egress-only drive(receive=0) MUST NOT evict s2's live retx_ring flight"
        );

        // Next `drive_rpc_fast` replays s1's retained frame cleanly without demoting s2!
        now += us_to_ticks(&server, 100);
        let sum2 = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert!(server.retained.is_empty(), "s1 retained frame must replay in drive_rpc_fast");
        assert_eq!(sum2.slow_packets, 1);
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core2)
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
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut expected_client_bytes = Vec::new();
        let mut client_rx = Vec::new();
        let mut rx_buf = [0u8; 4096];
        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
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
            let sum = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(server.try_read_fast_rx(s, &mut rx_buf), Some(64));
            assert_eq!(
                server.try_write_rpc_fast(s, &rep, now).unwrap().unwrap(),
                64
            );
            server.finish_rpc_rx_burst().unwrap();
            expected_client_bytes.extend_from_slice(&rep);
        }
        // Drop the very first reply frame (leaving replies 1..8 on the wire -> SACK!).
        assert!(to_client.borrow_mut().pop_front().is_some());

        // Deliver replies 1..8 to client -> client sends SACKs back to server ->
        // server demotes to cold and enters loss recovery.
        now += us_to_ticks(&server, 500);
        client.drive(now, BUDGET).unwrap();
        let sum = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert!(sum.slow_packets >= 1);
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot)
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
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert!(
            !server
                .endpoint
                .rpc_slot_hot(core_slot)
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
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        // Draining `req_ack` via `try_read_len` empties cold `RxQueue` while ALL 16
        // clean replies remain unacked in flight -> IMMEDIATELY re-graduates via
        // `rpc_graduate_with_cold_flights`!
        let n = server.try_read_len(s, &mut rx_buf).unwrap();
        assert_eq!(n, 64);

        // MUST have re-graduated onto `RPC_FAST_OK` WITH all 16 live clean flights
        // moved straight into `RpcRetxRing` (NEVER drained to idle)!
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "pipelined connection MUST re-graduate onto RPC_FAST_OK while 16 clean flights remain in flight!"
        );
        let extracted_flights = server.rpc.as_ref().unwrap().retx_ring.live_count();
        assert_eq!(
            extracted_flights, 16,
            "all 16 extracted cold flights must now live in RpcRetxRing"
        );

        // Immediately reply to `req_ack` on the FAST path (`try_write_rpc_fast`) ->
        // +1 live flight in `RpcRetxRing` with 0 `SlotNotFast`!
        let slot_not_fast_before = server
            .rpc_fast_stats()
            .tx_fallback_count(RpcTxFallbackReason::SlotNotFast);
        let rep_fast = make_msg(b'R', req_id);
        assert_eq!(
            server
                .try_write_rpc_fast(s, &rep_fast, now)
                .unwrap()
                .unwrap(),
            64
        );
        server.finish_rpc_rx_burst().unwrap();
        expected_client_bytes.extend_from_slice(&rep_fast);
        assert_eq!(
            server
                .rpc_fast_stats()
                .tx_fallback_count(RpcTxFallbackReason::SlotNotFast),
            slot_not_fast_before
        );
        assert_eq!(
            server.rpc.as_ref().unwrap().retx_ring.live_count(),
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
        client.drive(now, BUDGET).unwrap();
        while let Ok(n) = client.try_read_len(c, &mut rx_buf) {
            if n == 0 {
                break;
            }
            client_rx.extend_from_slice(&rx_buf[..n]);
        }
        assert_eq!(client_rx, expected_client_bytes);

        // Client ACKs all 17 flights -> server retires all 17 fast ring slots cleanly!
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let ack_sum = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(ack_sum.slow_packets, 0);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert!(
            server
                .endpoint
                .rpc_slot_hot(core_slot)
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
        // remain in `RpcRetxRing` while we gradually trickle-deliver & ACK frames
        // 0, 1, 2, ... every 8 ms across 56 ms (> 40 ms `min_pto_us`)!
        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let mut rx_buf = [0u8; 256];
        let base = now;
        let _ = server.drive_rpc_fast(base, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        let mut held: VecDeque<Vec<u8>> = VecDeque::new();
        for i in 0u8..20 {
            let rep = [0x30 + i; 64];
            assert_eq!(
                server.try_write_rpc_fast(s, &rep, base).unwrap().unwrap(),
                64
            );
            server.flush_rpc_tx().unwrap();
            while let Some(f) = to_client.borrow_mut().pop_front() {
                held.push_back(f);
            }
        }
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 20);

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
            let sum = server.drive_rpc_fast(t, RX_BURST_MAX, &mut ready).unwrap();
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
                    .try_write_rpc_fast(s, &[0xB0 + step; 64], t)
                    .unwrap()
                    .unwrap(),
                64
            );
            server.finish_rpc_rx_burst().unwrap();
            while let Some(f) = to_client.borrow_mut().pop_front() {
                held.push_back(f);
            }
            assert!(
                server
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            // `next_deadline()` must stay strictly in the future (zero epoll spin!).
            let next_dl = server.next_deadline().expect("live flights have a deadline");
            assert!(
                next_dl > t,
                "next_deadline ({next_dl}) must stay strictly > now ({t}) while progressing"
            );
        }
        assert_eq!(server.rpc_fast_stats().pto_promotions, 0);
        assert!(t - base >= us_to_ticks(&server, 56_000));

        // Now STOP ACKs completely and advance to exact `rpc_flight_pto_deadline`:
        // MUST promote cleanly at the true RFC 8985 §7.2 deadline!
        let exact_due = server
            .endpoint
            .rpc_flight_pto_deadline(core_slot)
            .expect("live flights must have an exact PTO deadline");
        assert!(exact_due > t);
        let prom_sum = server
            .drive_rpc_fast(exact_due, RX_BURST_MAX, &mut ready)
            .unwrap();
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(prom_sum.timeouts_promoted, 1);
        assert_eq!(server.rpc_fast_stats().pto_promotions, 1);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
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
        // Fixed 2,048 B DPDK-like RX mbuf truesize -> wired to `Endpoint::rpc_set_rx_frame_truesize`.
        let server_io = MockBurstIo::new(&to_server, &to_client, server_stats)
            .with_rx_frame_truesize(2048);
        let mut server = Network::new(
            make_cfg([10, 99, 0, 2], SERVER_MAC, CLIENT_MAC),
            server_io,
            [4; 32],
            0,
        )
        .unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().rx_frame_truesize, 2048);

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
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let mut buf = [0u8; 256];

        // 1. Run 32 consecutive fast RPC rounds (triggering in-place DRS measurement /
        //    grow checks with 2,048 B truesize) -> 0 `DrsGrowNeeded` demotions!
        for i in 0u8..32 {
            now += us_to_ticks(&server, 500);
            client
                .try_write(c, &[0x10 + i; 64], WriteOptions::default())
                .unwrap();
            client.push(c, now).unwrap();
            let sum = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
            assert_eq!(sum.fast_ready, 1);
            assert_eq!(sum.slow_packets, 0);
            assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(64));
            assert_eq!(
                server
                    .try_write_rpc_fast(s, &[0x80 + i; 64], now)
                    .unwrap()
                    .unwrap(),
                64
            );
            server.finish_rpc_rx_burst().unwrap();
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            assert_eq!(client.try_read_len(c, &mut buf).unwrap(), 64);
        }

        // Let client ACK the last reply so server is idle cleanly.
        now += us_to_ticks(&server, 250_000);
        client.drive(now, BUDGET).unwrap();
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();

        // 2. Idle gap > RTO (`adaptive_ack` `gap > rto`): arrives on `RPC_FAST_OK`
        //    in-place with `need_immediate_ack == true` -> 0 `AdaptiveAckImmediate`
        //    fallbacks, stays `RPC_FAST_OK`, and emits a fast immediate pure ACK
        //    at `finish_rpc_rx_burst()` when unreplied!
        let imm_before = server.rpc_fast_stats().fast_immediate_acks;
        now += us_to_ticks(&server, 600_000);
        client
            .try_write(c, b"after-idle-gap-req", WriteOptions::default())
            .unwrap();
        client.push(c, now).unwrap();
        let gap_sum = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        assert_eq!(gap_sum.fast_ready, 1, "gap > rto must stay on fast RX");
        assert_eq!(gap_sum.slow_packets, 0);
        assert_eq!(server.try_read_fast_rx(s, &mut buf), Some(18));
        // Finish burst WITHOUT replying -> must emit an immediate fast pure ACK!
        server.finish_rpc_rx_burst().unwrap();

        let stats = server.rpc_fast_stats();
        assert_eq!(
            stats.rx_fallback_count(RpcRxFallbackReason::DrsGrowNeeded),
            0,
            "in-place DRS must never trigger DrsGrowNeeded fallback"
        );
        assert_eq!(
            stats.rx_fallback_count(RpcRxFallbackReason::AdaptiveAckImmediate),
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
                .rpc_slot_hot(core_slot)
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
                .rpc_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
        );

        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        to_client.borrow_mut().clear();

        let staged_before = server_stats.tx_staged_calls.get();
        // Write #0 on an idle connection (`!hot.has_flight()`) takes the idle-direct
        // path: emits immediately with zero `pending_tx_buf` copy!
        let first_msg = [0xAAu8; 68];
        let mut expected = Vec::with_capacity(22 * 68);
        expected.extend_from_slice(&first_msg);
        assert_eq!(
            server
                .try_write_rpc_fast(s, &first_msg, now)
                .unwrap()
                .unwrap(),
            68
        );
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);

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
                server.try_write_rpc_fast(s, &msg, now).unwrap().unwrap(),
                68
            );
        }
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 1);
        assert_eq!(server.rpc_pending_tx_bytes(s, core_slot), 21 * 68);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);
        assert_eq!(server.transport_info(s).unwrap().send_used, 21 * 68);
        assert!(to_client.borrow().is_empty());

        server.flush_rpc_tx().unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 2);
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
                .rpc_slot_hot(core_slot)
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
        let mss = usize::from(server.endpoint.rpc_slot_hot(core_slot).unwrap().mss)
            .min(RPC_RETX_SLOT_BYTES);
        assert!(mss >= 1_448, "expected full Ethernet TCP MSS, got {mss}");

        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        to_client.borrow_mut().clear();

        // Write #0 (68 B) emits idle-direct -> pkt 1.
        let staged_before = server_stats.tx_staged_calls.get();
        let mut expected = Vec::with_capacity(24 * 68 + mss);
        let first = [0x33u8; 68];
        expected.extend_from_slice(&first);
        assert_eq!(
            server.try_write_rpc_fast(s, &first, now).unwrap().unwrap(),
            68
        );
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);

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
                server.try_write_rpc_fast(s, &msg, now).unwrap().unwrap(),
                68
            );
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 2);
        assert_eq!(server.rpc_pending_tx_bytes(s, core_slot), 68);

        // Exact `mss` boundary: append `mss - 68` bytes -> total `mss` auto-emits pkt 3!
        let rem_len = mss - 68;
        let mut exact_tail = vec![0u8; rem_len];
        for (idx, b) in exact_tail.iter_mut().enumerate() {
            *b = (0xA0u8).wrapping_add((idx & 0x3f) as u8);
        }
        expected.extend_from_slice(&exact_tail);
        assert_eq!(
            server
                .try_write_rpc_fast(s, &exact_tail, now)
                .unwrap()
                .unwrap(),
            rem_len
        );
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 3);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 3);

        server.flush_rpc_tx().unwrap();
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
            let mut r = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut r).unwrap();
            let mut tmp = [0u8; 32];
            let _ = server.try_read_len(s, &mut tmp);
            let _ = server.write_turn(s, b"pong", true, || now).unwrap();
            server.finish_rpc_rx_burst().unwrap();
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            let _ = client.try_read_len(c, &mut tmp);
            now += us_to_ticks(&server, 200);
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
        }

        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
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
            assert_eq!(server.try_write_rpc_fast(s1, &msg, now).unwrap().unwrap(), 17);
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 1);
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 1);
        assert_eq!(server.rpc_pending_tx_bytes(s1, s1_core), 3 * 17);

        // Switch to `s2` (with advancing tick!): does NOT flush `s1`! Emits `s2` write #0
        // idle-direct (pkt 2) and buffers `s2` writes #1..#2 (40 B) in a second pool slot!
        for i in 0u8..3 {
            now += us_to_ticks(&server, 5);
            let msg = [0x50 + i; 20];
            exp2.extend_from_slice(&msg);
            assert_eq!(server.try_write_rpc_fast(s2, &msg, now).unwrap().unwrap(), 20);
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 2);
        assert_eq!(server.rpc_pending_tx_bytes(s1, s1_core), 3 * 17);
        assert_eq!(server.rpc_pending_tx_bytes(s2, s2_core), 2 * 20);

        // Switch back to `s1` (with advancing tick!): appends directly into `s1`'s existing
        // pool slot (51 + 34 = 85 B) with ZERO flush of `s2`!
        for i in 4u8..6 {
            now += us_to_ticks(&server, 5);
            let msg = [0x10 + i; 17];
            exp1.extend_from_slice(&msg);
            assert_eq!(server.try_write_rpc_fast(s1, &msg, now).unwrap().unwrap(), 17);
        }
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 2);
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 2);
        assert_eq!(server.rpc_pending_tx_bytes(s1, s1_core), 5 * 17);
        assert_eq!(server.rpc_pending_tx_bytes(s2, s2_core), 2 * 20);

        // One `flush_rpc_tx()` emits BOTH coalesced packets (pkt 3 for s1, pkt 4 for s2)!
        server.flush_rpc_tx().unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
        assert_eq!(server_stats.tx_staged_calls.get(), staged_before + 4);
        assert_eq!(to_client.borrow().len(), 4);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 4);

        // Graceful `close(s2)` while `pending_tx` holds buffered bytes for `s2`
        // (`s2` already has flights in `conn_tx_fifo`, so write buffers in `s2`'s slot):
        // MUST flush those bytes strictly BEFORE FIN!
        let bye = b"goodbye-s2-buffered";
        exp2.extend_from_slice(bye);
        assert_eq!(
            server.try_write_rpc_fast(s2, bye, now).unwrap().unwrap(),
            bye.len()
        );
        assert_eq!(server.rpc_pending_tx_bytes(s2, s2_core), bye.len());
        server.close(s2).unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);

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
        // Part A: Backend `WouldBlock` on `transmit_rpc_copy_staged` when flushing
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

            let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();

            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            let mut expected = Vec::with_capacity(11 * 17);
            // Write #0 emits idle-direct; writes #1..#10 coalesce into `pending_tx`!
            for i in 0u8..11 {
                let msg = [0x30 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(
                    server.try_write_rpc_fast(s, &msg, now).unwrap().unwrap(),
                    17
                );
            }
            assert_eq!(server.rpc_pending_tx_bytes(s, core_slot), 170);

            // Inject `WouldBlock` on the fast-TX staged emit during `flush_rpc_tx()`!
            server_stats.rpc_tx_block_remaining.set(1);
            server.flush_rpc_tx().unwrap();
            assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
            assert_eq!(server.rpc_fast_stats().tx_ring_would_block, 1);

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

        // Part B: Defensive `emit_rpc_fast_tx() -> None` at flush time (`IdleRestart`
        // after `advance_time` past RTO) triggers `flush_pending_rpc_tx_cold_fallback`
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

            let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();

            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            let mut expected = Vec::with_capacity(6 * 17);
            // Write #0 emits idle-direct; writes #1..#5 coalesce into `pending_tx`!
            for i in 0u8..6 {
                let msg = [0x70 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(
                    server.try_write_rpc_fast(s, &msg, now).unwrap().unwrap(),
                    17
                );
            }
            assert_eq!(server.rpc_pending_tx_bytes(s, core_slot), 85);

            // Advance logical clock past RTO so `rpc_tx_reply_pipelined` refuses
            // with `IdleRestart` at flush time -> defensive cold fallback MUST save all 85 B!
            now += us_to_ticks(&server, 5_000_000);
            server.advance_time(now).unwrap();
            server.flush_rpc_tx().unwrap();
            assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
            assert!(
                server.has_pending_rpc_slow_work(),
                "has_pending_rpc_slow_work must report cold fallback egress immediately"
            );
            assert_eq!(
                server
                    .rpc_fast_stats()
                    .tx_fallback_count(RpcTxFallbackReason::IdleRestart),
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
        // Exercises BOTH slow `drive()` (`rpc_drop_if_handoff_blocked_tcp`) and
        // `drive_rpc_fast()` (`SlowPath` / `drive_rpc_slow_slot`) when
        // `flush_pending_rpc_tx_cold_fallback` hits `WouldBlock` on a full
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
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
            client.set_nodelay(c, true).unwrap();
            server.set_nodelay(s, true).unwrap();
            now += us_to_ticks(&server, 500);
            server.push(s, now).unwrap();
            let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(
                server
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();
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
                        .try_write_rpc_fast(s, &pkt[..len], now)
                        .unwrap()
                        .unwrap(),
                    len
                );
                rem -= len;
                chunk_idx += 1;
            }
            server.flush_rpc_tx().unwrap();
            assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
            assert!(server.rpc.as_ref().unwrap().retx_ring.live_count() >= 3);
            assert!(!to_client.borrow().is_empty());

            // 2. Coalesce 5 × 17 B = 85 B in `pending_tx` (`hot.has_flight()` is true,
            //    and `4,095 + 85 <= conn_send_cap = 16_384`).
            for i in 0u8..5 {
                let msg = [0x90 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(
                    server.try_write_rpc_fast(s, &msg, now).unwrap().unwrap(),
                    17
                );
            }
            assert_eq!(server.rpc_pending_tx_bytes(s, core_slot), 85);

            // 3. Cap `SharedBufferMemory` at `base_bytes` (zero new TxChunks allowed):
            //    `rpc_inject_fast_flights` (4,095 B) fills the remaining 4,095 B of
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

            // Trigger `flush_pending_rpc_tx_cold_fallback` via `IdleRestart`.
            now += us_to_ticks(&server, 5_000_000);
            server.advance_time(now).unwrap();
            server.flush_rpc_tx().unwrap();

            assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
            assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
            assert!(
                !server
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            assert!(
                !server.rpc_fast_state_unsynced(core_slot),
                "fast TX/RX/hot state must be 100% synced even when pending_tx_spill waits on SendBuffer"
            );
            assert!(server.is_rpc_handoff_pending(core_slot));
            assert_eq!(server.rpc_pending_tx_bytes(s, core_slot), 85);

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
            //    drains 4,095 B -> `retry_pending_rpc_handoffs` drains the 85 B spill!
            now += us_to_ticks(&server, 1_000);
            if use_fast_rx_drive {
                let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
                server.finish_rpc_rx_burst().unwrap();
            } else {
                server.drive(now, BUDGET).unwrap();
            }
            assert!(
                !server.is_rpc_handoff_pending(core_slot),
                "peer ACK must unblock pending_tx_spill (use_fast_rx_drive={use_fast_rx_drive})"
            );
            assert_eq!(server.rpc_pending_tx_bytes(s, core_slot), 0);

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
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );

            let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
            let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
            server.finish_rpc_rx_burst().unwrap();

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
            // Deliver via slow `drive` so `s` is cold (`!hot.fast_ok()`) with 2,501 B in cold RX.
            server.drive(now, BUDGET).unwrap();
            assert!(
                !server
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            );
            assert_eq!(server.transport_info(s).unwrap().receive_used, 2_501);

            // 2. Simulate an unsynced fast-TX `conn_tx_fifo` flight + buffered `pending_tx`
            //    present alongside the 2,501 B unread cold RX (reproducing the exact
            //    `rpc_fast_state_unsynced == true` condition that previously cleared `READABLE`!).
            let buffered_reply = b"buffered-reply-before-cold-read";
            {
                let rpc = server.rpc.as_deref_mut().unwrap();
                rpc.burst_active = true;
                let fifo = &mut rpc.conn_tx_fifo[core_slot as usize];
                let hot_nxt = server.endpoint.rpc_slot_hot(core_slot).unwrap().snd_nxt;
                let _ = rpc.retx_ring.alloc_slot_for_conn(
                    fifo,
                    core_slot,
                    now,
                    hot_nxt,
                    hot_nxt.wrapping_add(4),
                    b"flgt",
                );
                copy_small_payload(&mut rpc.pending_tx_bufs[0], buffered_reply);
                rpc.pending_tx_meta[0] = PendingTxMeta {
                    generation: s.generation(),
                    last_now: now,
                    conn_slot: s.slot() as u32,
                    core_slot,
                    len: buffered_reply.len() as u16,
                    max_len: RPC_RETX_SLOT_BYTES as u16,
                };
                rpc.pending_tx_mask[0] |= 1u64;
                rpc.pending_tx_live = 1;
                rpc.native_to_core[s.slot()].pending_tx_idx = 0;
            }
            assert!(server.rpc_fast_state_unsynced(core_slot));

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
            assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
        }
    }

    #[test]
    fn fast_tx_coalescing_round_robin_multi_conn_and_pool_saturation() {
        // Reproduces Masstree's exact `std::deque<conn*> ready` round-robin write
        // pattern across >64 concurrent connections (`N = 66 > RPC_PENDING_TX_SLOTS = 64`)
        // with monotonically advancing timestamps on every write:
        // - Round 0 (`!has_flight()`) emits idle-direct (0 pool touches).
        // - Rounds 1..=9 coalesce across round-robin conn switches and tick advances,
        //   evicting victim slots cleanly past 64 active connections with zero data loss
        //   and ~8-10× fewer wire packets than raw writes!
        const N: usize = RPC_PENDING_TX_SLOTS + 4;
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

        // Enable `rpc.burst_active` first so small RPC exchanges graduate onto `RPC_FAST_OK`.
        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();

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
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        for &(c, s) in &pairs {
            let cs = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(
                server.endpoint.rpc_slot_hot(cs).is_some_and(|h| h.fast_ok()),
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
                    server.try_write_rpc_fast(s, &msg, now).unwrap().unwrap(),
                    REPLY_LEN
                );
            }
            if round == 0 {
                // Round 0 is 100% idle-direct -> zero coalescing slots touched!
                assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);
                assert_eq!(server_stats.tx_staged_calls.get(), staged_before + N);
            }
        }
        // Pool saturated at 192 pinned slots while coalescing across 196 round-robin conns
        // (connections 192..195 bypass cleanly with zero FIFO thrashing!).
        assert_eq!(
            usize::from(server.rpc.as_ref().unwrap().pending_tx_live),
            RPC_PENDING_TX_SLOTS
        );
        server.finish_rpc_rx_burst().unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().pending_tx_live, 0);

        let total_pkts = server_stats.tx_staged_calls.get() - staged_before;
        // Exact expected count: 196 (round 0 idle-direct) + 192 (pinned coalesced) +
        // 4 × 9 (bypass conns) = 424 pkts for 1,960 writes (vs 1,960 raw writes!).
        assert_eq!(
            total_pkts,
            N + RPC_PENDING_TX_SLOTS + (N - RPC_PENDING_TX_SLOTS) * (ROUNDS - 1),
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
    fn finish_rpc_rx_burst_surfaces_has_pending_rpc_slow_work() {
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

        let mut ready = [RpcReadyEvent::EMPTY; RX_BURST_MAX];
        let _ = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        server.finish_rpc_rx_burst().unwrap();
        let mut ev = [Event::NetworkStopped; 8];
        let _ = server.drain_events(&mut ev);
        assert!(
            !server.has_pending_rpc_slow_work(),
            "idle graduated server must have no pending slow work"
        );

        // Case A: Client sends a fast-RX request; app does NOT read it before
        // `finish_rpc_rx_burst()` -> promotes to `pending_fast_rx` and queues
        // `Event::Readable`, so `has_pending_rpc_slow_work()` MUST return `true`!
        now += us_to_ticks(&server, 100);
        client.try_write(c, b"unread-req", WriteOptions::default()).unwrap();
        client.push(c, now).unwrap();
        let summary = server.drive_rpc_fast(now, RX_BURST_MAX, &mut ready).unwrap();
        assert_eq!(summary.fast_ready, 1);
        server.finish_rpc_rx_burst().unwrap();
        assert!(
            server.has_pending_rpc_slow_work(),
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
}
