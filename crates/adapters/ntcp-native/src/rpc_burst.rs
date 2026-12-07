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
use ntcp::{CallerTimebase, RPC_NONE_U16, RpcDemuxKey, RpcFastConfig, RpcRxOutcome, RpcTxOutcome};
use ntcp_host::{RPC_ETH_IPV4_LEN, emit_tx_eth_ipv4_34b, validate_rx_eth_ipv4_tcp};
use ntcp_io::{
    PacketLayer, RX_BURST_MAX, RpcTxFlags, RxBurstSlot, RxChecksum, RxFrame, TransmitError,
    TxOutcome,
};
use std::{io, net::IpAddr, ptr};

/// Number of sequential slots in [`RpcRetxRing`] (power of two, fits `u16`).
/// `2,048 × 256 B = 512 KiB` fits inside 1 MiB L2 while giving >1.4 ms wrap
/// headroom at 1.4M RPS across 256–512 concurrent connections without spurious
/// tail evictions (256 B L1D bitmap = 4 cache lines).
pub const RPC_RETX_SLOTS: usize = 2048;
const RPC_RETX_MASK: usize = RPC_RETX_SLOTS - 1;
const RPC_RETX_BITMAP_WORDS: usize = RPC_RETX_SLOTS / 64;

/// Maximum TCP reply payload stored inline per [`RpcRetxRing`] slot.
pub const RPC_RETX_SLOT_BYTES: usize = 256;

/// Default staged RPC TX reply count that triggers an automatic batch doorbell.
/// At `B = 1`, [`Network::finish_rpc_rx_burst`] / [`Network::flush_rpc_tx`]
/// flushes immediately with zero added latency.
pub const RPC_TX_AUTO_FLUSH_THRESHOLD: usize = 8;

/// Maximum lingering in-flight RPC connections promoted per burst timeout check.
const MAX_TIMEOUT_PROMOTIONS_PER_BURST: usize = 32;

const _: () = {
    assert!(RPC_RETX_SLOTS.is_power_of_two());
    assert!(RPC_RETX_SLOTS < RPC_NONE_U16 as usize);
    assert!(RPC_RETX_BITMAP_WORDS * 8 == 256);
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

/// Copy `src` (`<= RPC_RETX_SLOT_BYTES`) into `dst[..src.len()]`, keeping small
/// RPC replies (`<= 64 B`) inline without a `memcpy@PLT` call.
#[inline(always)]
fn copy_small_payload(dst: &mut [u8; RPC_RETX_SLOT_BYTES], src: &[u8]) {
    let len = src.len();
    if len <= 64 {
        if len >= 32 {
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
/// Updated only on rare eviction, timeout-promotion, and flow-mark events
/// (zero cost on steady-state fast-path hits).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RpcFastStats {
    /// Live unacked replies lazily evicted from `RpcRetxRing` on ring wrap.
    pub retx_ring_evictions: u64,
    /// In-flight replies promoted from `RpcRetxRing` to cold loss timers at `min_pto_us`.
    pub pto_promotions: u64,
    /// Unreplied fast-RX requests promoted from `RpcDelayedAckRing` to cold delayed-ACK timers.
    pub delack_promotions: u64,
    /// Hardware `rte_flow` MARK rules installed on fast-path graduation.
    pub flow_marks_installed: u64,
    /// Failed/refused `install_rpc_flow_mark` attempts (fell back to software demux).
    pub flow_mark_failures: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct RetxOwner {
    tx_instant: Instant,
    core_slot: u32,
    payload_len: u16,
}

/// 2,048 × 256 B sequential RPC retransmit ring + 256 B L1D live bitmap.
///
/// Single-flight replies allocate sequentially (`tail_seq`), retire in 4
/// instructions on ACK (`retire`), and check the oldest live slot in O(1)
/// amortized time via `trailing_zeros` (`pop_timed_out`). On rare ring wrap
/// into an occupied slot, the evicted connection's saved payload is handed to
/// the eviction callback before overwriting.
pub(crate) struct RpcRetxRing {
    /// 256-byte L1D-resident bitmap of live unacknowledged TX slots.
    live_bitmap: [u64; RPC_RETX_BITMAP_WORDS],
    /// Monotonic sequence number of the oldest possibly-live slot.
    head_seq: u32,
    /// Monotonic sequence number of the next slot to allocate.
    tail_seq: u32,
    /// Exact count of set bits in `live_bitmap` (`0..=2048`).
    live_count: u16,
    /// Metadata for each ring slot, indexed by `seq & RPC_RETX_MASK`.
    owners: Box<[RetxOwner; RPC_RETX_SLOTS]>,
    /// Saved unacked reply payloads, indexed by `seq & RPC_RETX_MASK`.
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
            head_seq: 0,
            tail_seq: 0,
            live_count: 0,
            owners,
            payloads,
        })
    }

    #[inline(always)]
    pub(crate) fn live_count(&self) -> u16 {
        self.live_count
    }

    #[inline(always)]
    pub(crate) fn next_slot(&self) -> u16 {
        ((self.tail_seq as usize) & RPC_RETX_MASK) as u16
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn is_live(&self, slot: u16) -> bool {
        let idx = usize::from(slot);
        if idx >= RPC_RETX_SLOTS {
            return false;
        }
        (self.live_bitmap[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    /// Retire an acknowledged TX slot in 4 instructions.
    #[inline(always)]
    pub(crate) fn retire(&mut self, slot: u16) {
        if slot == RPC_NONE_U16 {
            return;
        }
        let idx = usize::from(slot);
        debug_assert!(idx < RPC_RETX_SLOTS);
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        let prev = self.live_bitmap[word];
        if (prev & mask) != 0 {
            self.live_bitmap[word] = prev & !mask;
            self.live_count -= 1;
            if self.live_count == 0 {
                self.head_seq = self.tail_seq;
            }
        }
    }

    /// Remove a live slot and borrow its saved payload slice until the next
    /// allocation overwrites the ring entry.
    #[inline]
    pub(crate) fn take_live_payload(&mut self, slot: u16, expected_core_slot: u32) -> Option<&[u8]> {
        if slot == RPC_NONE_U16 {
            return None;
        }
        let idx = usize::from(slot);
        if idx >= RPC_RETX_SLOTS {
            return None;
        }
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        let prev = self.live_bitmap[word];
        if (prev & mask) == 0 {
            return None;
        }
        let owner = self.owners[idx];
        if owner.core_slot != expected_core_slot {
            return None;
        }
        self.live_bitmap[word] = prev & !mask;
        self.live_count -= 1;
        if self.live_count == 0 {
            self.head_seq = self.tail_seq;
        }
        Some(&self.payloads[idx][..usize::from(owner.payload_len)])
    }

    /// Allocate the next sequential slot, copying `payload` into it.
    ///
    /// On rare ring wrap when the target slot still has its live bit set,
    /// clears the bit and invokes `on_evict(evicted_core_slot, evicted_payload)`
    /// BEFORE overwriting the slot bytes.
    #[inline(always)]
    pub(crate) fn alloc_slot(
        &mut self,
        core_slot: u32,
        tx_instant: Instant,
        payload: &[u8],
        on_evict: impl FnOnce(u32, &[u8]),
    ) -> u16 {
        debug_assert!(payload.len() <= RPC_RETX_SLOT_BYTES);
        let idx = (self.tail_seq as usize) & RPC_RETX_MASK;
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        if (self.live_bitmap[word] & mask) != 0 {
            core::hint::cold_path();
            self.live_bitmap[word] &= !mask;
            self.live_count -= 1;
            if self.tail_seq.wrapping_sub(self.head_seq) >= RPC_RETX_SLOTS as u32 {
                self.head_seq = self.tail_seq.wrapping_sub(RPC_RETX_SLOTS as u32 - 1);
            }
            let evicted = self.owners[idx];
            let evicted_len = usize::from(evicted.payload_len);
            on_evict(evicted.core_slot, &self.payloads[idx][..evicted_len]);
        }
        copy_small_payload(&mut self.payloads[idx], payload);
        self.owners[idx] = RetxOwner {
            tx_instant,
            core_slot,
            payload_len: payload.len() as u16,
        };
        self.live_bitmap[word] |= mask;
        self.live_count += 1;
        self.tail_seq = self.tail_seq.wrapping_add(1);
        idx as u16
    }

    /// Read-only O(1) amortized lookup of the oldest live slot's `tx_instant`
    /// (for `Network::timer_deadline()`).
    #[inline]
    pub(crate) fn oldest_live_tx_instant(&self) -> Option<Instant> {
        if self.live_count == 0 {
            return None;
        }
        let mut dist = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        let mut pos = (self.head_seq as usize) & RPC_RETX_MASK;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let shifted = self.live_bitmap[word_idx] >> bit_off;
            if shifted != 0 {
                let tz = shifted.trailing_zeros() as usize;
                if tz < dist {
                    let idx = (pos + tz) & RPC_RETX_MASK;
                    return Some(self.owners[idx].tx_instant);
                }
            }
            let step = (64 - bit_off).min(dist);
            pos = (pos + step) & RPC_RETX_MASK;
            dist -= step;
        }
        None
    }

    /// Advance `head_seq` to the oldest live bit in O(1) amortized time using
    /// 64-bit `trailing_zeros`.
    #[inline(always)]
    fn advance_head_to_oldest(&mut self) -> Option<u16> {
        if self.live_count == 0 {
            self.head_seq = self.tail_seq;
            return None;
        }
        let mut dist = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        let mut pos = (self.head_seq as usize) & RPC_RETX_MASK;
        while dist > 0 {
            let word_idx = pos >> 6;
            let bit_off = pos & 63;
            let shifted = self.live_bitmap[word_idx] >> bit_off;
            if shifted != 0 {
                let tz = shifted.trailing_zeros() as usize;
                if tz < dist {
                    self.head_seq = self.head_seq.wrapping_add(tz as u32);
                    return Some(((pos + tz) & RPC_RETX_MASK) as u16);
                }
            }
            let step = (64 - bit_off).min(dist);
            self.head_seq = self.head_seq.wrapping_add(step as u32);
            pos = (pos + step) & RPC_RETX_MASK;
            dist -= step;
        }
        debug_assert_eq!(self.live_count, 0);
        None
    }

    /// Pop the oldest live slot if its elapsed time since `tx_instant` meets or
    /// exceeds `pto_ticks`. Returns `(core_slot, tx_slot, payload_len)`.
    #[inline(always)]
    pub(crate) fn pop_timed_out(&mut self, now: Instant, pto_ticks: u64) -> Option<(u32, u16, u16)> {
        let oldest_idx = self.advance_head_to_oldest()?;
        let owner = self.owners[usize::from(oldest_idx)];
        if now.saturating_sub(owner.tx_instant) < pto_ticks {
            return None;
        }
        let idx = usize::from(oldest_idx);
        let word = idx >> 6;
        let mask = 1u64 << (idx & 63);
        self.live_bitmap[word] &= !mask;
        self.live_count -= 1;
        self.head_seq = self.head_seq.wrapping_add(1);
        if self.live_count == 0 {
            self.head_seq = self.tail_seq;
        }
        Some((owner.core_slot, oldest_idx, owner.payload_len))
    }

    #[inline(always)]
    pub(crate) fn payload_slice(&self, slot: u16, len: u16) -> &[u8] {
        &self.payloads[usize::from(slot)][..usize::from(len)]
    }

    /// Drain all currently live slots (walking only set bits in the 256 B
    /// bitmap) into `on_evict(core_slot, tx_slot, payload)`.
    pub(crate) fn drain_all_live(&mut self, mut on_evict: impl FnMut(u32, u16, &[u8])) {
        if self.live_count == 0 {
            return;
        }
        for word_idx in 0..RPC_RETX_BITMAP_WORDS {
            let mut word = self.live_bitmap[word_idx];
            if word == 0 {
                continue;
            }
            self.live_bitmap[word_idx] = 0;
            while word != 0 {
                let tz = word.trailing_zeros() as usize;
                word &= word - 1;
                let idx = (word_idx << 6) | tz;
                self.live_count -= 1;
                let owner = self.owners[idx];
                let payload = &self.payloads[idx][..usize::from(owner.payload_len)];
                on_evict(owner.core_slot, idx as u16, payload);
            }
        }
        debug_assert_eq!(self.live_count, 0);
        self.head_seq = self.tail_seq;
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
    live_bitmap: [u64; RPC_RETX_BITMAP_WORDS],
    entries: Box<[DelayedAckEntry; RPC_RETX_SLOTS]>,
    tail: usize,
    live_count: usize,
    min_due_at: Instant,
    min_slot: u16,
}

impl RpcDelayedAckRing {
    pub(crate) fn try_new() -> Result<Self> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(RPC_RETX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        entries.resize(RPC_RETX_SLOTS, DelayedAckEntry::default());
        let entries: Box<[DelayedAckEntry; RPC_RETX_SLOTS]> = entries
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            live_bitmap: [0; RPC_RETX_BITMAP_WORDS],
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
        debug_assert!(idx < RPC_RETX_SLOTS);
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
        let idx = self.tail & RPC_RETX_MASK;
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
    pub(crate) payload_len: u16,
    pub(crate) frame_payload_off: u16,
    pub(crate) slot_token: u32,
    pub(crate) core_slot: u32,
    pub(crate) generation: u64,
}

impl Default for FastRxSlot {
    fn default() -> Self {
        Self {
            payload_ptr: ptr::null(),
            payload_len: 0,
            frame_payload_off: 0,
            slot_token: 0,
            core_slot: 0,
            generation: 0,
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
        }
    }
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<FastCoreMeta>() == 32);
    assert!(core::mem::size_of::<FastNativeMeta>() == 32);
};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ActiveFastRx {
    pub(crate) conn_slot: u32,
    pub(crate) core_slot: u32,
}

/// Per-network state for the Tier A atomic RPC burst bypass.
pub(crate) struct RpcBurstState {
    pub(crate) retx_ring: RpcRetxRing,
    /// Current live `RpcRetxRing` slot per endpoint `core_slot`, or `RPC_NONE_U16`.
    pub(crate) conn_tx_slot: Vec<u16>,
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
    /// Per-`core_slot` graduation flags (`RPC_CONN_SMALL_SEEN`, `RPC_CONN_FLOW_MARK_TRIED`).
    pub(crate) conn_rpc_flags: Vec<u8>,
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
    /// Entries populated in the current RX burst (at most `RX_BURST_MAX`).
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
    /// during the current burst so `finish_rpc_rx_burst` skips `delack_ring` (A3).
    pub(crate) burst_replied_mask: u32,
    /// Owned unread fast-RX bytes promoted on partial read or burst finish,
    /// drained strictly ahead of cold `RxQueue` bytes to preserve TCP stream order.
    pub(crate) pending_fast_rx: Vec<Option<RxFrame>>,
    /// Number of occupied slots in `pending_fast_rx`.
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
    /// Minimum PTO threshold (microseconds) for the O(1) FIFO oldest-bit check.
    pub(crate) min_pto_us: u32,
    /// Cumulative cold-path eviction/promotion/flow-mark counters.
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
    ) -> Result<Self> {
        let tx_ipv4_offload = conn_cfg.tcp_checksum_offload;
        let retx_ring = RpcRetxRing::try_new()?;
        let delack_ring = RpcDelayedAckRing::try_new()?;
        let mut conn_tx_slot = Vec::new();
        conn_tx_slot
            .try_reserve_exact(max_connections)
            .map_err(|_| Error::Capacity)?;
        conn_tx_slot.resize(max_connections, RPC_NONE_U16);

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
        pending_fast_rx.resize_with(max_connections, || None);

        Ok(Self {
            retx_ring,
            conn_tx_slot,
            delack_ring,
            conn_delack_slot,
            core_to_native,
            native_to_core,
            conn_flow_mark,
            flow_marks_live: 0,
            conn_egress_epoch,
            conn_rpc_flags,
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
            pending_fast_rx,
            pending_fast_rx_count: 0,
            tx_staged_since_flush: 0,
            tx_flush_threshold: RPC_TX_AUTO_FLUSH_THRESHOLD,
            egress_valid: false,
            tx_ipv4_offload,
            min_pto_us: default_min_pto_us,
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
                self.burst_replied_mask |= 1u32 << bidx;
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

/// Clear A1 side tables, fast-RX slots, and A6 hardware flow mark when a
/// released connection is reclaimed while `endpoint` is borrowed (`driver.rs`).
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
    rpc.mark_burst_conn_done(conn_slot);
    if rpc.fast_rx_slots[conn_slot].is_active() {
        rpc.fast_rx_slots[conn_slot].clear();
        rpc.active_fast_rx_live -= 1;
    }
    if rpc.pending_fast_rx[conn_slot].take().is_some() {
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
    if let Some(entry) = rpc.conn_rpc_flags.get_mut(core_slot as usize) {
        *entry = 0;
    }
    if rpc.flow_marks_live != 0
        && let Some(entry) = rpc.conn_flow_mark.get_mut(core_slot as usize)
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
            if self.rpc.as_ref().is_some_and(|r| r.burst_active) {
                let slots = self.connections.len();
                for conn_slot in 0..slots {
                    if self.rpc.as_ref().unwrap().native_to_core[conn_slot].active {
                        self.flush_fast_conn_meta(conn_slot);
                    }
                }
            }
            self.endpoint.rpc_invalidate_fast_all();
            if let Some(rpc) = self.rpc.as_deref_mut() {
                rpc.enabled = false;
                rpc.burst_active = false;
                rpc.egress_valid = false;
                rpc.conn_egress_epoch.fill(0);
            }
            return;
        }
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.min_pto_us = config.min_pto_us.max(1);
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
    /// (either active in the burst or promoted in `pending_fast_rx`).
    #[inline]
    pub(crate) fn has_rpc_rx_slot(&self, conn_slot: usize) -> bool {
        let Some(rpc) = self.rpc.as_ref() else {
            return false;
        };
        if rpc.active_fast_rx_live == 0 && rpc.pending_fast_rx_count == 0 {
            return false;
        }
        rpc.pending_fast_rx[conn_slot].is_some()
            || (rpc.fast_rx_slots[conn_slot].is_active()
                && rpc.fast_rx_slots[conn_slot].generation == self.connections[conn_slot].generation)
    }

    /// Internal: whether native `conn_slot` has promoted (non-burst) unread
    /// fast-RX bytes in `pending_fast_rx`, which must be queued in `self.ready`.
    #[inline]
    pub(crate) fn has_pending_fast_rx_slot(&self, conn_slot: usize) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| r.pending_fast_rx_count != 0 && r.pending_fast_rx[conn_slot].is_some())
    }

    /// Internal: whether an RX burst from `receive_rx_burst` is still active.
    #[inline(always)]
    pub(crate) fn has_active_rpc_rx_burst(&self) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| r.active_rx_burst_len != 0)
    }

    /// Internal: whether any RPC TX replies are staged and unflushed.
    #[inline(always)]
    pub(crate) fn has_staged_rpc_tx(&self) -> bool {
        self.rpc
            .as_ref()
            .is_some_and(|r| r.tx_staged_since_flush != 0)
    }

    /// Internal: register a newly installed connection in the flat 32 B A1 side
    /// tables (`install`). Removes any stale hardware flow mark on `core_slot`.
    #[inline]
    pub(crate) fn register_rpc_conn_meta(
        &mut self,
        conn_slot: usize,
        core_slot: u32,
        generation: u64,
    ) {
        if self.rpc.is_none() {
            return;
        }
        self.remove_rpc_flow_mark_for_slot(core_slot);
        let rpc = self.rpc.as_deref_mut().unwrap();
        rpc.native_to_core[conn_slot] = FastNativeMeta {
            generation,
            read_cursor_delta: 0,
            tx_mark: 0,
            core_slot,
            active: true,
            fast_tx_dirty: false,
            burst_idx: u8::MAX,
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

    /// Internal: retire any live `RpcRetxRing` payload for `core_slot` into
    /// cold `SendBuffer` and invalidate `RPC_FAST_OK` before a slow-path
    /// connection mutation (`try_write`, `close`, `abort`, `shutdown_write`,
    /// `set_nodelay`, `set_send_buffer`, `set_receive_buffer`, `push_turn`).
    #[inline]
    pub(crate) fn sync_rpc_conn_to_cold(&mut self, core: ntcp::ConnectionId) {
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        if !rpc.burst_active {
            return;
        }
        let core_slot = core.index();
        let core_meta = rpc.core_to_native[core_slot];
        if core_meta.active {
            let conn_slot = core_meta.conn_slot as usize;
            if rpc.active_fast_rx_live != 0
                && rpc.fast_rx_slots[conn_slot].is_active()
                && rpc.fast_rx_slots[conn_slot].generation == core_meta.generation
            {
                core::hint::cold_path();
                let _ = self.promote_single_fast_rx_slot(conn_slot);
                return;
            }
            rpc.mark_burst_conn_done(conn_slot);
            self.flush_fast_conn_meta(conn_slot);
        }
        let rpc = self.rpc.as_deref_mut().unwrap();
        rpc.clear_delack_slot(core_slot as u32);
        let tx_slot = rpc.conn_tx_slot[core_slot];
        if tx_slot != RPC_NONE_U16 {
            core::hint::cold_path();
            rpc.conn_tx_slot[core_slot] = RPC_NONE_U16;
            if let Some(payload) = rpc.retx_ring.take_live_payload(tx_slot, core_slot as u32) {
                self.endpoint
                    .rpc_retire_evicted_slot(core_slot as u32, payload);
                return;
            }
        }
        if self
            .endpoint
            .rpc_slot_hot(core_slot as u32)
            .is_some_and(|hot| hot.fast_ok())
        {
            core::hint::cold_path();
            self.invalidate_rpc_slot(core_slot as u32);
        }
    }

    /// Internal: retire ONLY an active `RpcRetxRing` payload for `core_slot`
    /// without touching `HotRpcConn` if no `tx_slot` is live.
    #[inline]
    fn retire_rpc_tx_slot_only(&mut self, core_slot: u32) {
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        let idx = core_slot as usize;
        if idx >= rpc.conn_tx_slot.len() {
            return;
        }
        rpc.clear_delack_slot(core_slot);
        let tx_slot = rpc.conn_tx_slot[idx];
        if tx_slot != RPC_NONE_U16 {
            rpc.conn_tx_slot[idx] = RPC_NONE_U16;
            if let Some(payload) = rpc.retx_ring.take_live_payload(tx_slot, core_slot) {
                self.endpoint.rpc_retire_evicted_slot(core_slot, payload);
            }
        }
    }

    /// Internal: drop any active/promoted fast-RX state for `conn_slot` (called
    /// on `close` or `abort`), optionally tear down any A6 flow mark (deferred
    /// on graceful `close` until slot reclamation so `FIN+ACK` leaves without FW
    /// stalls), and sync `core` to cold.
    #[inline]
    pub(crate) fn clear_rpc_conn_state(
        &mut self,
        conn_slot: usize,
        core: ntcp::ConnectionId,
        remove_flow_mark: bool,
    ) {
        if self.rpc.is_none() {
            return;
        }
        self.flush_fast_conn_meta(conn_slot);
        let core_slot = core.index() as u32;
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.mark_burst_conn_done(conn_slot);
            if rpc.fast_rx_slots[conn_slot].is_active() {
                rpc.fast_rx_slots[conn_slot].clear();
                rpc.active_fast_rx_live -= 1;
            }
            if rpc.pending_fast_rx[conn_slot].take().is_some() {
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
            if let Some(entry) = rpc.conn_rpc_flags.get_mut(core_slot as usize) {
                *entry = 0;
            }
        }
        if remove_flow_mark {
            self.remove_rpc_flow_mark_for_slot(core_slot);
        }
        self.sync_rpc_conn_to_cold(core);
    }

    /// Internal: record that `core` exchanged a small RPC payload
    /// (`<= RPC_RETX_SLOT_BYTES`) while burst RPC mode is active.
    #[inline]
    pub(crate) fn mark_small_rpc_conn(&mut self, core: ntcp::ConnectionId) {
        if let Some(rpc) = self.rpc.as_deref_mut()
            && rpc.enabled
            && rpc.burst_active
            && let Some(flags) = rpc.conn_rpc_flags.get_mut(core.index())
        {
            *flags |= RPC_CONN_SMALL_SEEN;
        }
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
        if self.host.rpc_egress_table().is_some() {
            if rpc.conn_egress_epoch[idx] == rpc.egress_epoch {
                return;
            }
        } else {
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
            if self
                .endpoint
                .rpc_slot_hot(core_slot)
                .is_some_and(|hot| hot.fast_ok())
            {
                self.maybe_install_rpc_flow_mark(core, core_slot);
            }
        }
    }

    /// Internal: prepare before a slow `Network::drive(now, budget)` call.
    /// Finishes any active fast RX burst and, when `budget.receive != 0`,
    /// retires all live `RpcRetxRing` payloads into cold `SendBuffer` so slow
    /// ingress can never drop an unacked reply on a hot->cold transition.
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
        self.rpc.as_deref_mut().unwrap().egress_valid = false;
        let may_receive_slow = receive_budget != 0
            || !self.retained.is_empty()
            || self.inlet.as_ref().is_some_and(crate::flows::Inlet::pending);
        if may_receive_slow
            && self
                .rpc
                .as_ref()
                .is_some_and(|r| r.retx_ring.live_count() != 0)
        {
            self.retire_all_rpc_tx_to_cold();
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
        let retx = rpc.retx_ring.oldest_live_tx_instant().map(|tx_at| {
            let pto_ticks = ticks_from_us(
                self.config.tcp.connection.timebase,
                u64::from(rpc.min_pto_us),
            );
            tx_at.saturating_add(pto_ticks)
        });
        match (delack, retx) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Internal: promote any due fast-path delayed-ACK or TX PTO entries at `now`
    /// into cold `Endpoint` timers (called from `Network::drive_inner` when
    /// `burst_active`, so waking at `Network::next_deadline()` and running
    /// `Network::drive(now, receive=0)` fires fast-path timers cleanly).
    #[cold]
    #[inline(never)]
    pub(crate) fn promote_due_rpc_timers(&mut self, now: Instant) {
        let timebase = self.config.tcp.connection.timebase;
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        if rpc.delack_ring.earliest_deadline().is_some_and(|d| d <= now) {
            let mut promoted = 0usize;
            while promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                let Some((core_slot, dslot)) = rpc.delack_ring.pop_due(now) else {
                    break;
                };
                if let Some(entry) = rpc.conn_delack_slot.get_mut(core_slot as usize)
                    && *entry == dslot
                {
                    *entry = RPC_NONE_U16;
                }
                if self
                    .endpoint
                    .rpc_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
                {
                    let tx_slot = rpc.conn_tx_slot[core_slot as usize];
                    if tx_slot != RPC_NONE_U16 {
                        rpc.conn_tx_slot[core_slot as usize] = RPC_NONE_U16;
                        if let Some(payload) =
                            rpc.retx_ring.take_live_payload(tx_slot, core_slot)
                        {
                            self.endpoint.rpc_retire_evicted_slot(core_slot, payload);
                        }
                    }
                    self.endpoint.rpc_promote_timeout(core_slot, now);
                    rpc.stats.delack_promotions += 1;
                    promoted += 1;
                }
            }
        }
        if rpc.retx_ring.live_count() != 0 {
            let pto_ticks = ticks_from_us(timebase, u64::from(rpc.min_pto_us));
            let mut promoted = 0usize;
            while promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                let Some((core_slot, tx_slot, payload_len)) =
                    rpc.retx_ring.pop_timed_out(now, pto_ticks)
                else {
                    break;
                };
                if let Some(entry) = rpc.conn_tx_slot.get_mut(core_slot as usize)
                    && *entry == tx_slot
                {
                    *entry = RPC_NONE_U16;
                }
                rpc.clear_delack_slot(core_slot);
                let payload = rpc.retx_ring.payload_slice(tx_slot, payload_len);
                self.endpoint.rpc_retire_evicted_slot(core_slot, payload);
                self.endpoint.rpc_promote_timeout(core_slot, now);
                rpc.stats.pto_promotions += 1;
                promoted += 1;
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn retire_all_rpc_tx_to_cold(&mut self) {
        let Some(rpc) = self.rpc.as_deref_mut() else {
            return;
        };
        let conn_tx_slot = &mut rpc.conn_tx_slot;
        let conn_delack_slot = &mut rpc.conn_delack_slot;
        let delack_ring = &mut rpc.delack_ring;
        let endpoint = &mut self.endpoint;
        rpc.retx_ring
            .drain_all_live(|core_slot, tx_slot, payload| {
                if let Some(entry) = conn_tx_slot.get_mut(core_slot as usize)
                    && *entry == tx_slot
                {
                    *entry = RPC_NONE_U16;
                }
                if let Some(dentry) = conn_delack_slot.get_mut(core_slot as usize) {
                    let dslot = *dentry;
                    if dslot != RPC_NONE_U16 {
                        *dentry = RPC_NONE_U16;
                        delack_ring.retire(dslot);
                    }
                }
                endpoint.rpc_retire_evicted_slot(core_slot, payload);
            });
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
            if burst_len != 0 {
                rpc.active_fast_rx_count = 0;
                rpc.active_fast_rx_live = 0;
                rpc.active_rx_burst_len = 0;
                rpc.burst_replied_mask = 0;
                self.io.release_rx_burst(burst_len);
            }
        }
    }

    /// Internal: drain any active/promoted fast-RX bytes for `id` into `out`,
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
            && let Some(frame) = rpc.pending_fast_rx[id.slot].take()
        {
            rpc.pending_fast_rx_count -= 1;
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

        // 1. O(1) earliest-deadline delayed-ACK check over prior unreplied
        //    fast-RX requests (each connection carries its own exact ATO from
        //    `Endpoint::rpc_delayed_ack_us(slot)`; checking before RX ensures a
        //    `delayed_ack_us == 0` request arriving in THIS burst still gets a
        //    chance to piggyback its ACK on the application reply).
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            if rpc.delack_ring.earliest_deadline().is_some_and(|d| d <= now) {
                core::hint::cold_path();
                while summary.timeouts_promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                    let Some((core_slot, dslot)) = rpc.delack_ring.pop_due(now) else {
                        break;
                    };
                    if let Some(entry) = rpc.conn_delack_slot.get_mut(core_slot as usize)
                        && *entry == dslot
                    {
                        *entry = RPC_NONE_U16;
                    }
                    if self
                        .endpoint
                        .rpc_slot_hot(core_slot)
                        .is_some_and(|h| h.fast_ok())
                    {
                        let tx_slot = rpc.conn_tx_slot[core_slot as usize];
                        if tx_slot != RPC_NONE_U16 {
                            rpc.conn_tx_slot[core_slot as usize] = RPC_NONE_U16;
                            if let Some(payload) =
                                rpc.retx_ring.take_live_payload(tx_slot, core_slot)
                            {
                                self.endpoint.rpc_retire_evicted_slot(core_slot, payload);
                            }
                        }
                        self.endpoint.rpc_promote_timeout(core_slot, now);
                        rpc.stats.delack_promotions += 1;
                        summary.timeouts_promoted += 1;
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

            if !slot.data.is_null()
                && slot.len >= (RPC_ETH_IPV4_LEN + 20) as u16
                && !self.endpoint.has_output_reservations()
            {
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
                        // A1: flat 32 B lookup — zero touch of 224 B `Endpoint::Slot`,
                        // `core_slots`, or cold `self.connections[conn_slot]`.
                        let core_meta = self.rpc.as_ref().unwrap().core_to_native[core_slot as usize];
                        if core_meta.active {
                            let conn_slot = core_meta.conn_slot as usize;
                            // Guard against back-to-back pipelined packets for the
                            // same connection in one burst or pre-existing unread
                            // promoted bytes: preserve strict TCP byte order by
                            // promoting the earlier fast slot and taking this
                            // packet on the slow path.
                            let has_unread = {
                                let rpc = self.rpc.as_ref().unwrap();
                                rpc.fast_rx_slots[conn_slot].is_active()
                                    || (rpc.pending_fast_rx_count != 0
                                        && rpc.pending_fast_rx[conn_slot].is_some())
                            };
                            if has_unread {
                                core::hint::cold_path();
                                self.promote_single_fast_rx_slot(conn_slot)?;
                                self.retire_rpc_tx_slot_only(core_slot);
                                self.invalidate_rpc_slot(core_slot);
                            } else {
                                match self.endpoint.rpc_rx_accept(
                                    core_slot,
                                    now_us,
                                    key,
                                    l2l3.tcp_bytes,
                                ) {
                                    RpcRxOutcome::FastData {
                                        slot: accepted_slot,
                                        payload_offset,
                                        payload_len,
                                        retired_tx_slot,
                                    } => {
                                        let frame_payload_off =
                                            RPC_ETH_IPV4_LEN + usize::from(payload_offset);
                                        debug_assert!(
                                            frame_payload_off + usize::from(payload_len)
                                                <= usize::from(slot.len)
                                        );
                                        let generation = core_meta.generation;
                                        let record = core_meta.record();
                                        {
                                            let rpc = self.rpc.as_deref_mut().unwrap();
                                            if retired_tx_slot != RPC_NONE_U16 {
                                                rpc.retx_ring.retire(retired_tx_slot);
                                                if let Some(entry) =
                                                    rpc.conn_tx_slot.get_mut(accepted_slot as usize)
                                                    && *entry == retired_tx_slot
                                                {
                                                    *entry = RPC_NONE_U16;
                                                }
                                            }
                                            // A3: do NOT arm `delack_ring` here — only
                                            // unreplied burst slots enroll at `finish_rpc_rx_burst`.
                                            if rpc.delack_ring.live_count() != 0 {
                                                rpc.clear_delack_slot(accepted_slot);
                                            }
                                            let burst_idx = rpc.active_fast_rx_count;
                                            rpc.fast_rx_slots[conn_slot] = FastRxSlot {
                                                payload_ptr: slot
                                                    .data
                                                    .wrapping_add(frame_payload_off),
                                                payload_len,
                                                frame_payload_off: frame_payload_off as u16,
                                                slot_token: slot.slot_token,
                                                core_slot: accepted_slot,
                                                generation,
                                            };
                                            rpc.active_fast_rx[burst_idx] = ActiveFastRx {
                                                conn_slot: conn_slot as u32,
                                                core_slot: accepted_slot,
                                            };
                                            rpc.native_to_core[conn_slot].burst_idx =
                                                burst_idx as u8;
                                            rpc.active_fast_rx_count = burst_idx + 1;
                                            rpc.active_fast_rx_live += 1;
                                        }
                                        self.clear_empty_reader_slot(conn_slot);
                                        out_ready[summary.fast_ready] = RpcReadyEvent {
                                            conn_id: ConnId {
                                                instance: self.instance,
                                                slot: conn_slot,
                                                generation,
                                            },
                                            record,
                                            payload_len,
                                        };
                                        summary.fast_ready += 1;
                                        i += 1;
                                        continue;
                                    }
                                    RpcRxOutcome::FastPureAck {
                                        slot: accepted_slot,
                                        retired_tx_slot,
                                    } => {
                                        if retired_tx_slot != RPC_NONE_U16 {
                                            let rpc = self.rpc.as_deref_mut().unwrap();
                                            rpc.retx_ring.retire(retired_tx_slot);
                                            if let Some(entry) =
                                                rpc.conn_tx_slot.get_mut(accepted_slot as usize)
                                                && *entry == retired_tx_slot
                                            {
                                                *entry = RPC_NONE_U16;
                                            }
                                        }
                                        summary.fast_acks += 1;
                                        i += 1;
                                        continue;
                                    }
                                    RpcRxOutcome::SlowPath => {
                                        self.retire_rpc_tx_slot_only(core_slot);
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
            i += self.drive_rpc_slow_from_burst(&slots[..received], i, now, &mut summary)?;
        }

        // 4. O(1) FIFO oldest-bit TX PTO timeout check over `RpcRetxRing` after
        //    draining the RX burst so already-arrived ACKs retire first.
        {
            let rpc = self.rpc.as_deref_mut().unwrap();
            if rpc.retx_ring.live_count() != 0 {
                let pto_ticks = ticks_from_us(timebase, u64::from(rpc.min_pto_us));
                while summary.timeouts_promoted < MAX_TIMEOUT_PROMOTIONS_PER_BURST {
                    let Some((core_slot, tx_slot, payload_len)) =
                        rpc.retx_ring.pop_timed_out(now, pto_ticks)
                    else {
                        break;
                    };
                    if let Some(entry) = rpc.conn_tx_slot.get_mut(core_slot as usize)
                        && *entry == tx_slot
                    {
                        *entry = RPC_NONE_U16;
                    }
                    rpc.clear_delack_slot(core_slot);
                    let payload = rpc.retx_ring.payload_slice(tx_slot, payload_len);
                    // Handoff order confirmed with impl-tcp (#46): transfer payload
                    // into cold SendBuffer FIRST, then arm cold loss timers at `now`.
                    self.endpoint.rpc_retire_evicted_slot(core_slot, payload);
                    self.endpoint.rpc_promote_timeout(core_slot, now);
                    rpc.stats.pto_promotions += 1;
                    summary.timeouts_promoted += 1;
                }
            }
            if summary.timeouts_promoted > 0 {
                summary.slow_work_pending = true;
            }
        }

        // If the burst produced no fast-ready slots (e.g., pure ACKs and/or
        // promoted slow packets only), bulk-release the burst immediately.
        if received != 0 && self.rpc.as_ref().is_some_and(|r| r.active_fast_rx_live == 0) {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let burst_len = rpc.active_rx_burst_len;
            rpc.active_fast_rx_count = 0;
            rpc.active_rx_burst_len = 0;
            rpc.burst_replied_mask = 0;
            self.io.release_rx_burst(burst_len);
        }

        if summary.slow_packets != 0 {
            self.collect_core_events();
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
            let consumed = self.deliver_burst_slow_run(slots, index, now, true)?;
            if consumed != 0 {
                if let Some(rpc) = self.rpc.as_deref_mut() {
                    rpc.egress_valid = false;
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

        // If this slow packet targets a hot connection with an unacked reply
        // sitting in RpcRetxRing (e.g., OOO/FIN/RST/options/bad-csum), retire
        // that reply to cold SendBuffer before slow TCP processes the segment.
        let target_core_slot = raw_eth_ipv4_tcp_demux_key(&promoted).and_then(|key| {
            self.endpoint
                .rpc_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
        });
        if let Some(core_slot) = target_core_slot
            && self
                .rpc
                .as_ref()
                .is_some_and(|r| r.retx_ring.live_count() != 0)
        {
            self.retire_rpc_tx_slot_only(core_slot);
            self.invalidate_rpc_slot(core_slot);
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

        if is_pure_ack
            && let Some(core_slot) = target_core_slot
            && let Some(cmeta) = self
                .rpc
                .as_ref()
                .and_then(|r| r.core_to_native.get(core_slot as usize).copied())
            && cmeta.active
            && let Some(slot_entry) = self.connections.get(cmeta.conn_slot as usize)
            && slot_entry.generation == cmeta.generation
            && let Some(conn) = slot_entry.value.as_ref()
            && !conn.close_requested
            && !conn.abort_requested
            && !conn.released
        {
            let core = conn.core;
            self.maybe_graduate_rpc_fast(core);
        }
        Ok(())
    }

    /// Read a fast-path RPC request straight from `fast_rx_slots[id.slot]` (~5 cyc).
    ///
    /// Returns:
    /// - `Some(n)` when `n` bytes were copied from the fast-RX slot (or a
    ///   previously promoted unread tail). If `out.len() < payload_len`, the
    ///   remaining bytes are promoted into `pending_fast_rx[id.slot]`, the
    ///   connection exits `RPC_FAST_OK`, and `READABLE` is armed so subsequent
    ///   reads (`try_read_fast_rx`, `try_read`, `try_read_len`) receive the
    ///   exact tail.
    /// - `None` when no fast-RX data is present for `id` (caller falls back to
    ///   `try_read_len` / `try_read`).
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

        // Cold case: drain any previously promoted unread tail first to preserve
        // strict TCP byte stream order.
        if rpc.pending_fast_rx_count != 0
            && let Some(pending) = rpc.pending_fast_rx[id.slot].as_mut()
        {
            core::hint::cold_path();
            let take = out.len().min(pending.len());
            out[..take].copy_from_slice(&pending[..take]);
            meta.read_cursor_delta += take as u64;
            if take == pending.len() {
                rpc.pending_fast_rx[id.slot] = None;
                rpc.pending_fast_rx_count -= 1;
            } else {
                pending.advance(take);
                if let Some(conn) = self.connections[id.slot].value.as_mut() {
                    conn.pending_events |= READABLE;
                    self.ready.push(id.slot);
                }
            }
            self.clear_empty_reader_slot(id.slot);
            return Some(take);
        }

        // Hot case: copy straight out of the active burst's borrowed mbuf
        // without touching cold `self.connections[id.slot]` (A1).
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

        // Rare partial read: copy prefix into `out`, promote remaining tail
        // into cold `Connection::receive` (preserving pinned frame truesize
        // for exact receive-window parity), and fall back to `pending_fast_rx`
        // only if cold injection refuses.
        core::hint::cold_path();
        let take = out.len();
        out.copy_from_slice(&src[..take]);
        let mut tail = RxFrame::copy_from_slice(src);
        tail.advance(take);
        let core_slot = slot.core_slot;
        meta.read_cursor_delta += take as u64;
        slot.clear();
        rpc.active_fast_rx_live -= 1;
        rpc.mark_burst_conn_done(id.slot);
        self.flush_fast_conn_meta(id.slot);
        self.retire_rpc_tx_slot_only(core_slot);
        let mut tail_opt = Some(tail);
        if self
            .endpoint
            .rpc_inject_unread_rx(core_slot, &mut tail_opt, self.now)
        {
            self.collect_core_events();
        } else if let Some(tail) = tail_opt {
            let rpc = self.rpc.as_deref_mut().unwrap();
            debug_assert!(rpc.pending_fast_rx[id.slot].is_none());
            rpc.pending_fast_rx[id.slot] = Some(tail);
            rpc.pending_fast_rx_count += 1;
        }
        if let Some(conn) = self.connections[id.slot].value.as_mut() {
            conn.pending_events |= READABLE;
            self.ready.push(id.slot);
        }
        self.clear_empty_reader_slot(id.slot);
        self.invalidate_rpc_slot(core_slot);
        Some(take)
    }

    /// Fast-path single-segment RPC reply write.
    ///
    /// Builds the 34 B Ethernet+IPv4 header (`emit_tx_eth_ipv4_34b`), 20/32 B
    /// TCP header (`endpoint.rpc_tx_reply`), saves `data` in [`RpcRetxRing`],
    /// and stages the frame via [`PacketIo::transmit_rpc_copy_staged`],
    /// auto-flushing every `tx_flush_threshold` replies (default 8).
    ///
    /// Returns:
    /// - `None` when the reply or connection is ineligible for the fast path
    ///   (including when unread fast-RX bytes exist for `id`, which are first
    ///   promoted into cold `Connection::receive` so the fallback `write_turn`
    ///   deducts unread bytes from the advertised receive window identically to
    ///   normal TCP).
    /// - `Some(Ok(data.len()))` when the reply was accepted on the fast path.
    /// - `Some(Err(err))` on a fatal backend error (which stops the network).
    pub fn try_write_rpc_fast(
        &mut self,
        id: ConnId,
        data: &[u8],
        now: Instant,
    ) -> Option<Result<usize>> {
        if self.stopped
            || data.is_empty()
            || data.len() > RPC_RETX_SLOT_BYTES
            || now < self.now
            || self.tx_pending != 0
            || self.tx_held != 0
            || id.instance != self.instance
            || !self.rpc.as_ref().is_some_and(|r| r.enabled)
        {
            return None;
        }
        self.rpc.as_deref_mut().unwrap().burst_active = true;
        // A4: burst-hoisted egress check (validated once per burst in `drive_rpc_fast`;
        // cold fallback refreshes here if caller writes before `drive_rpc_fast`).
        if !self.rpc.as_ref().unwrap().egress_valid {
            core::hint::cold_path();
            let valid = self.host.rpc_egress_table().is_some();
            self.rpc.as_deref_mut().unwrap().egress_valid = valid;
            if !valid {
                return None;
            }
        }
        // A1: flat 32 B lookup — zero touch of cold `self.connections[id.slot]`.
        let core_slot = {
            let meta = self.rpc.as_ref().unwrap().native_to_core.get(id.slot)?;
            if !meta.active || meta.generation != id.generation {
                return None;
            }
            meta.core_slot
        };
        // Write-before-read window parity: if unread fast-RX bytes exist for
        // this connection, promote any active slot into cold `Connection::receive`
        // and fall back cleanly to the general write path so `select_receive_window`
        // deducts the unread bytes identically to normal TCP.
        let (has_active_fast_rx, has_pending_fast_rx) = {
            let rpc = self.rpc.as_ref().unwrap();
            let active = rpc.active_fast_rx_live != 0
                && rpc.fast_rx_slots[id.slot].is_active()
                && rpc.fast_rx_slots[id.slot].generation == id.generation;
            let pending = rpc.pending_fast_rx_count != 0 && rpc.pending_fast_rx[id.slot].is_some();
            (active, pending)
        };
        if has_active_fast_rx || has_pending_fast_rx {
            core::hint::cold_path();
            if has_active_fast_rx {
                if let Err(err) = self.promote_single_fast_rx_slot(id.slot) {
                    return Some(Err(err));
                }
            }
            return None;
        }
        // Early 1-CL hot-record eligibility gate BEFORE `advance_clock` /
        // `cached_now_us` (u64 division): avoids ~56+ cyc/req wasted clock work
        // when a pipelined/slow connection falls back to `write_turn`.
        if !self
            .endpoint
            .rpc_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok() && !h.has_flight())
        {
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
            return None;
        }

        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let (now_us, ts_tick, new_tx_slot) = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            (
                rpc.cached_now_us(now, timebase),
                rpc.cached_ts_tick(now, timebase, granularity),
                rpc.retx_ring.next_slot(),
            )
        };

        // A4: single 66 B frame header buffer — write TCP header directly into
        // `[34..66]` and Eth+IPv4 directly into `[0..34]` (no separate `tcp_hdr`
        // buffer, no `copy_from_slice`).
        let mut frame_hdr = [0u8; RPC_ETH_IPV4_LEN + 32];
        let outcome = {
            let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[RPC_ETH_IPV4_LEN..])
                .try_into()
                .expect("exact 32 B TCP header region");
            self.endpoint.rpc_tx_reply(
                core_slot,
                now_us,
                ts_tick,
                data.len() as u16,
                new_tx_slot,
                tcp_hdr,
            )
        };
        let RpcTxOutcome::Fast {
            tcp_header_len,
            neigh_id,
            ipv4_dst_be,
            replaced_tx_slot,
        } = outcome
        else {
            return None;
        };

        // From this point on, `HotRpcConn` has advanced `[snd_una, snd_nxt)` by
        // `data.len()`. Never return `None` (which would cause the caller to
        // write `data` a second time via `write_turn`).
        let allocated_slot = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            // A3: mark burst slot replied; skip `delack_ring` unless nonempty.
            rpc.mark_burst_conn_done(id.slot);
            if rpc.delack_ring.live_count() != 0 {
                rpc.clear_delack_slot(core_slot);
            }
            if replaced_tx_slot != RPC_NONE_U16 {
                rpc.retx_ring.retire(replaced_tx_slot);
            }
            let conn_tx_slot = &mut rpc.conn_tx_slot;
            let stats = &mut rpc.stats;
            let endpoint = &mut self.endpoint;
            let slot = rpc.retx_ring.alloc_slot(
                core_slot,
                now,
                data,
                |evicted_core_slot, evicted_payload| {
                    if let Some(entry) = conn_tx_slot.get_mut(evicted_core_slot as usize) {
                        *entry = RPC_NONE_U16;
                    }
                    stats.retx_ring_evictions += 1;
                    endpoint.rpc_retire_evicted_slot(evicted_core_slot, evicted_payload);
                },
            );
            debug_assert_eq!(slot, new_tx_slot);
            conn_tx_slot[core_slot as usize] = slot;
            slot
        };

        let tcp_len = usize::from(tcp_header_len);
        // A4: burst-hoisted unchecked egress prefix lookup (zero vtable / atomic
        // `SharedNeighbors::generation` call per reply).
        let Some(prefix) = self.host.rpc_egress_table_unchecked().get(neigh_id) else {
            // Defensively retire into cold SendBuffer if prefix vanished.
            core::hint::cold_path();
            self.retire_failed_rpc_tx(core_slot, allocated_slot, data, now);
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
                    if let Err(err) = self.flush_rpc_tx() {
                        return Some(Err(err));
                    }
                }
                Some(Ok(data.len()))
            }
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected)
            | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                core::hint::cold_path();
                self.counters.backend_backpressure += 1;
                self.retire_failed_rpc_tx(core_slot, allocated_slot, data, now);
                Some(Ok(data.len()))
            }
            Err(TransmitError::Other(io_err)) => {
                core::hint::cold_path();
                self.retire_failed_rpc_tx(core_slot, allocated_slot, data, now);
                Some(Err(self.stop_with_error(io_err)))
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn retire_failed_rpc_tx(&mut self, core_slot: u32, tx_slot: u16, data: &[u8], now: Instant) {
        if let Some(rpc) = self.rpc.as_deref_mut() {
            rpc.retx_ring.retire(tx_slot);
            if let Some(entry) = rpc.conn_tx_slot.get_mut(core_slot as usize)
                && *entry == tx_slot
            {
                *entry = RPC_NONE_U16;
            }
        }
        self.endpoint.rpc_retire_evicted_slot(core_slot, data);
        self.endpoint.rpc_promote_timeout(core_slot, now);
    }

    /// Flush all staged RPC transmit replies to the backend in one batch.
    #[inline]
    pub fn flush_rpc_tx(&mut self) -> Result<usize> {
        self.running()?;
        let has_staged = self.tx_staged != 0 || self.has_staged_rpc_tx();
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

    /// Complete the current RPC burst:
    /// 1. Flush any staged RPC TX replies (zero added latency at `B = 1`).
    /// 2. Promote any unconsumed `fast_rx_slot` into owned `pending_fast_rx`
    ///    storage (and sync the connection to cold + arm `READABLE`) so
    ///    POSIX/epoll semantics stay 100% exact.
    /// 3. Enroll any read-but-unreplied burst slots into `RpcDelayedAckRing`
    ///    (A3: zero cost when all requests received immediate replies).
    /// 4. Release all unpromoted RX burst mbufs in one bulk call via
    ///    [`PacketIo::release_rx_burst`].
    pub fn finish_rpc_rx_burst(&mut self) -> Result<()> {
        let _ = self.flush_rpc_tx()?;
        let Some(rpc) = self.rpc.as_ref() else {
            return Ok(());
        };
        let burst_len = rpc.active_rx_burst_len;
        if burst_len == 0 {
            return Ok(());
        }
        if rpc.active_fast_rx_live != 0 {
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
            let unreplied = full_mask & !self.rpc.as_ref().unwrap().burst_replied_mask;
            if unreplied != 0 {
                core::hint::cold_path();
                self.arm_unreplied_burst_delacks(unreplied);
            }
        }
        let rpc = self.rpc.as_deref_mut().unwrap();
        rpc.active_fast_rx_count = 0;
        rpc.active_fast_rx_live = 0;
        rpc.active_rx_burst_len = 0;
        rpc.burst_replied_mask = 0;
        self.io.release_rx_burst(burst_len);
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
                    let due_at = rx_instant.saturating_add(ticks_from_us(timebase, u64::from(delay_us)));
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
            self.retire_rpc_tx_slot_only(evicted_slot);
            self.endpoint.rpc_promote_timeout(evicted_slot, self.now);
            self.rpc.as_deref_mut().unwrap().stats.delack_promotions += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn promote_unconsumed_fast_rx_slots(&mut self) -> Result<()> {
        let count = self.rpc.as_ref().unwrap().active_fast_rx_count;
        for i in 0..count {
            let conn_slot = self.rpc.as_ref().unwrap().active_fast_rx[i].conn_slot as usize;
            if self.rpc.as_ref().unwrap().fast_rx_slots[conn_slot].is_active() {
                self.promote_single_fast_rx_slot(conn_slot)?;
            }
        }
        Ok(())
    }

    /// Promote one unconsumed active `FastRxSlot` into cold `Connection::receive`
    /// via `Endpoint::rpc_inject_unread_rx` (falling back to `pending_fast_rx`
    /// only if cold injection refuses).
    #[cold]
    #[inline(never)]
    fn promote_single_fast_rx_slot(&mut self, conn_slot: usize) -> Result<()> {
        let slot = {
            let rpc = self.rpc.as_deref_mut().unwrap();
            let s = rpc.fast_rx_slots[conn_slot];
            if !s.is_active() {
                return Ok(());
            }
            rpc.fast_rx_slots[conn_slot].clear();
            rpc.active_fast_rx_live -= 1;
            rpc.mark_burst_conn_done(conn_slot);
            s
        };

        // Try zero-copy promotion from the backend's RX burst first; fall back
        // to copying the payload slice if the backend returns `None` (e.g., if
        // the slot was already detached).
        let mut frame_opt = match self.io.promote_rx_slot(slot.slot_token) {
            Ok(Some(mut frame)) => {
                let off = usize::from(slot.frame_payload_off);
                let len = usize::from(slot.payload_len);
                if off + len <= frame.len() {
                    frame.advance(off);
                    frame.truncate(len);
                    Some(frame)
                } else {
                    None
                }
            }
            Ok(None) => {
                #[allow(unsafe_code)]
                // SAFETY: `slot.payload_ptr` was valid inside the active burst
                // and `promote_rx_slot` returned `None` (no ownership freed).
                let bytes = unsafe {
                    core::slice::from_raw_parts(slot.payload_ptr, usize::from(slot.payload_len))
                };
                Some(RxFrame::copy_from_slice(bytes))
            }
            Err(error) => return Err(self.stop_with_error(error)),
        };

        self.flush_fast_conn_meta(conn_slot);
        self.retire_rpc_tx_slot_only(slot.core_slot);

        let live = frame_opt.as_ref().is_some_and(|f| !f.is_empty())
            && self.connections[conn_slot].generation == slot.generation
            && self.connections[conn_slot]
                .value
                .as_ref()
                .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);

        if live {
            if self
                .endpoint
                .rpc_inject_unread_rx(slot.core_slot, &mut frame_opt, self.now)
            {
                self.collect_core_events();
            } else if let Some(frame) = frame_opt {
                let rpc = self.rpc.as_deref_mut().unwrap();
                debug_assert!(rpc.pending_fast_rx[conn_slot].is_none());
                rpc.pending_fast_rx[conn_slot] = Some(frame);
                rpc.pending_fast_rx_count += 1;
            }
            if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                conn.pending_events |= READABLE;
                self.ready.push(conn_slot);
            }
            self.clear_empty_reader_slot(conn_slot);
        }

        self.invalidate_rpc_slot(slot.core_slot);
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

        // Fill all 2,048 slots without triggering any eviction.
        let mut evicted = Vec::new();
        for i in 0..RPC_RETX_SLOTS {
            let payload = [(i & 0xff) as u8, ((i >> 8) & 0xff) as u8, 0xAA, 0x55];
            let slot = ring.alloc_slot(i as u32, (i as u64) * 10, &payload, |c, p| {
                evicted.push((c, p.to_vec()));
            });
            assert_eq!(slot, i as u16);
        }
        assert_eq!(ring.live_count(), RPC_RETX_SLOTS as u16);
        assert!(evicted.is_empty());

        // Retire slot 0 and slot 2 before wrap; leave slot 1 live!
        ring.retire(0);
        ring.retire(2);
        assert_eq!(ring.live_count(), (RPC_RETX_SLOTS - 2) as u16);
        assert!(!ring.is_live(0));
        assert!(ring.is_live(1));
        assert!(!ring.is_live(2));

        // Wrap slot 0 (retired -> no eviction).
        let s0 = ring.alloc_slot(9000, 50_000, b"wrapped0", |c, p| {
            evicted.push((c, p.to_vec()));
        });
        assert_eq!(s0, 0);
        assert!(evicted.is_empty());

        // Wrap slot 1 (STILL LIVE -> MUST invoke eviction callback with slot 1's
        // original owner and saved payload BEFORE overwriting!).
        let s1 = ring.alloc_slot(9001, 50_010, b"wrapped1", |c, p| {
            evicted.push((c, p.to_vec()));
        });
        assert_eq!(s1, 1);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0], (1, vec![1, 0, 0xAA, 0x55]));
        // Verify new payload is now stored in slot 1.
        assert_eq!(ring.take_live_payload(1, 9001), Some(b"wrapped1".as_slice()));
        assert!(!ring.is_live(1));
    }

    #[test]
    fn retx_ring_oldest_bit_timeout_and_wrap_around() {
        let mut ring = RpcRetxRing::try_new().unwrap();

        // Advance near end of ring so live slots wrap past `RPC_RETX_SLOTS - 1 -> 0`.
        let start = RPC_RETX_SLOTS - 3;
        for i in 0..start {
            let s = ring.alloc_slot(i as u32, 100, b"x", |_, _| panic!("no evict"));
            ring.retire(s);
        }
        assert_eq!(ring.live_count(), 0);
        assert_eq!(ring.next_slot(), start as u16);
        assert_eq!(ring.oldest_live_tx_instant(), None);

        // Allocate across the wrap boundary: slots start, start+1, start+2, 0, 1.
        let base = (u32::MAX as u64) + 1;
        let s_a = ring.alloc_slot(10, base - 500, b"slotA", |_, _| panic!());
        let s_b = ring.alloc_slot(11, base - 200, b"slotB", |_, _| panic!());
        let s_c = ring.alloc_slot(12, base + 100, b"slotC", |_, _| panic!());
        let s_d = ring.alloc_slot(13, base + 500, b"slotD", |_, _| panic!());
        let s_e = ring.alloc_slot(14, base + 900, b"slotE", |_, _| panic!());
        assert_eq!(
            [s_a, s_b, s_c, s_d, s_e],
            [start as u16, (start + 1) as u16, (start + 2) as u16, 0, 1]
        );

        // Retire out-of-order: retire s_a and s_c, leaving s_b, s_d (0), s_e (1) live.
        ring.retire(s_a);
        ring.retire(s_c);
        assert_eq!(ring.live_count(), 3);
        assert_eq!(ring.oldest_live_tx_instant(), Some(base - 200));

        // At base + 1_500, elapsed for s_b (base - 200) is 1_700 < 2_000.
        assert_eq!(ring.pop_timed_out(base + 1_500, 2_000), None);
        assert_eq!(ring.live_count(), 3);

        // At base + 1_800, elapsed for s_b is 2_000 >= 2_000 -> promotes s_b ONLY!
        let promoted = ring.pop_timed_out(base + 1_800, 2_000).unwrap();
        assert_eq!(promoted, (11, (start + 1) as u16, 5));
        assert_eq!(ring.payload_slice(promoted.1, promoted.2), b"slotB");
        assert_eq!(ring.live_count(), 2);
        assert_eq!(ring.oldest_live_tx_instant(), Some(base + 500));

        // s_d (base + 500) elapsed is 1_300 < 2_000 -> stops immediately in O(1)!
        assert_eq!(ring.pop_timed_out(base + 1_800, 2_000), None);

        // Advance to base + 2_500 -> s_d (base + 500, elapsed 2_000) promotes across wrap!
        let promoted2 = ring.pop_timed_out(base + 2_500, 2_000).unwrap();
        assert_eq!(promoted2, (13, 0, 5));
        assert_eq!(ring.payload_slice(promoted2.1, promoted2.2), b"slotD");
        assert_eq!(ring.pop_timed_out(base + 2_500, 2_000), None);

        // Advance to base + 2_900 -> s_e (base + 900, elapsed 2_000) promotes; ring empty.
        let promoted3 = ring.pop_timed_out(base + 2_900, 2_000).unwrap();
        assert_eq!(promoted3, (14, 1, 5));
        assert_eq!(ring.payload_slice(promoted3.1, promoted3.2), b"slotE");
        assert_eq!(ring.live_count(), 0);
        assert_eq!(ring.oldest_live_tx_instant(), None);
        assert_eq!(ring.pop_timed_out(base + 10_000, 2_000), None);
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
                flow_marks: Vec::new(),
                next_flow_handle: 1,
            }
        }

        fn with_tso(mut self, caps: ntcp_io::TcpSegmentationCapabilities) -> Self {
            self.tso = Some(caps);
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
            self.outgoing.borrow_mut().push_back(packet.to_vec());
            Ok(TxOutcome::Submitted)
        }
        fn rpc_burst_supported(&self) -> bool {
            true
        }
        fn rx_frame_truesize(&self) -> Option<u32> {
            Some(2368)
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

        // Fast TX reply stages via `transmit_rpc_copy_staged` and flushes on finish.
        now += 500;
        assert_eq!(
            server.try_write_rpc_fast(s, b"VAL 001", now).unwrap().unwrap(),
            7
        );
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

        // 4. Disabled delayed ACK (`delayed_ack_us = 0`): promotes immediately on next poll.
        {
            let (mut client, mut server, c, s, _stats, _, _) =
                make_pair_with_server_cfg(false, |cfg| {
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                });
            let mut now = server.now();
            graduate_adaptive_ack(&mut client, &mut server, c, s, &mut now);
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

            // Next drive_rpc_fast at the same timestamp promotes immediately.
            let s_imm = server.drive_rpc_fast(now, 8, &mut ready).unwrap();
            assert_eq!(s_imm.timeouts_promoted, 1);
            server.drive(now, slow_budget).unwrap();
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
                payload_len: 10,
                frame_payload_off: 54,
                slot_token: 0,
                core_slot,
                generation,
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
        let (_client, mut server, _c, s, _stats, _) = make_pair();
        let core_slot = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        server.set_rpc_fast_config(RpcFastConfig {
            enabled: true,
            min_pto_us: 2_000,
            ..RpcFastConfig::default()
        });
        let now = server.now();
        let step_2ms = us_to_ticks(&server, 2_000);

        // Simulate two live replies sitting in RpcRetxRing:
        // slot 0 sent at `now` (will time out at `now + 2_500 us`),
        // slot 1 sent at `now + 2_000 us` (will NOT time out yet at `now + 2_500 us`).
        {
            let rpc = server.rpc.as_deref_mut().unwrap();
            let s0 = rpc
                .retx_ring
                .alloc_slot(core_slot, now, b"reply0", |_, _| panic!());
            let s1 = rpc.retx_ring.alloc_slot(
                core_slot,
                now + step_2ms,
                b"reply1",
                |_, _| panic!(),
            );
            rpc.conn_tx_slot[core_slot as usize] = s1;
            assert_eq!((s0, s1), (0, 1));
            assert_eq!(rpc.retx_ring.live_count(), 2);
        }

        // Advance 2,500 us (2,500,000 ns if ns timebase; convert via timebase).
        let delta_ticks = match server.config.tcp.connection.timebase.units_per_second {
            1_000_000 => 2_500,
            1_000_000_000 => 2_500_000,
            u => 2_500 * (u / 1_000_000),
        };
        let mut ready = [RpcReadyEvent::EMPTY; 8];
        let summary = server
            .drive_rpc_fast(now + delta_ticks, 8, &mut ready)
            .unwrap();
        assert_eq!(summary.timeouts_promoted, 1);
        assert_eq!(server.rpc_fast_stats().pto_promotions, 1);
        assert!(summary.slow_work_pending);
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 1);

        // Calling slow `drive` with nonzero receive budget drains remaining live ring entries.
        server.drive(now + delta_ticks + 1_000, BUDGET).unwrap();
        assert_eq!(server.rpc.as_ref().unwrap().retx_ring.live_count(), 0);
        assert_eq!(
            server.rpc.as_ref().unwrap().conn_tx_slot[core_slot as usize],
            RPC_NONE_U16
        );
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

        // Advance past min_pto_us (45 ms total) -> promotes cleanly from RpcRetxRing.
        now += us_to_ticks(&server, 45_000);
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
            if via_try_write_fast {
                assert!(
                    sf.try_write_rpc_fast(id_sf, b"reply", now_f).is_none(),
                    "try_write_rpc_fast must fall back when unread fast-RX bytes exist \
                     (req_len={req_len}, pre_read={pre_read})"
                );
            }
            let (wf, push_f) = sf.write_turn(id_sf, b"reply", true, || now_f).unwrap();
            assert_eq!(wf, 5);
            push_f.unwrap().1.unwrap();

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
                assert_eq!(
                    server.try_write_rpc_fast(s_fast, b"ok!!", now).unwrap().unwrap(),
                    4
                );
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

        // `Network::next_deadline()` must report exact fast-path PTO deadline!
        let pto_due = tx_at + us_to_ticks(&server, 10_000);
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
}
