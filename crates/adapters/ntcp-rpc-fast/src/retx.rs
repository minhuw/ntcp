// SPDX-License-Identifier: MIT
//! Configurable sequential RPC retransmit payload ring (`RpcRetxRing`),
//! lazy wrapper (`LazyRpcRetxRing`), and intrusive per-connection FIFO
//! endpoints (`ConnTxFifo`).

use crate::{AllocError, copy_small_payload};
use ntcp::{Instant, RPC_NONE_U16, RpcFlightSlice};

/// Minimum configurable slot capacity in [`RpcRetxRing`] (one 64-bit bitmap word).
pub const RPC_RETX_MIN_SLOTS: usize = 64;
/// Default initial active window in [`RpcRetxRing`] (`512` slots; doubles
/// infallibly up to `max_slots` on wrap collision without reallocating).
pub const RPC_RETX_INIT_SLOTS: usize = 512;
/// Maximum configurable slot capacity in [`RpcRetxRing`] (power of two, fits `u16`).
pub const RPC_RETX_MAX_SLOTS: usize = 8192;
const RPC_RETX_BITMAP_WORDS: usize = RPC_RETX_MAX_SLOTS / 64;

/// Maximum TCP reply payload stored inline per [`RpcRetxRing`] slot (full IPv4 TCP MSS).
pub const RPC_RETX_SLOT_BYTES: usize = 1460;

const _: () = {
    assert!(RPC_RETX_MIN_SLOTS.is_power_of_two());
    assert!(RPC_RETX_INIT_SLOTS.is_power_of_two());
    assert!(RPC_RETX_MAX_SLOTS.is_power_of_two());
    assert!(RPC_RETX_MIN_SLOTS <= RPC_RETX_INIT_SLOTS);
    assert!(RPC_RETX_INIT_SLOTS <= RPC_RETX_MAX_SLOTS);
    assert!(RPC_RETX_MAX_SLOTS < RPC_NONE_U16 as usize);
    assert!(core::mem::size_of::<RetxOwner>() == 24);
};

/// Per-connection intrusive FIFO endpoints into [`RpcRetxRing`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnTxFifo {
    pub head: u16,
    pub tail: u16,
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
    pub const fn is_empty(&self) -> bool {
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

/// Configurable up-to-8,192 × 1,460 B sequential RPC retransmit ring with
/// intrusive per-connection FIFO links (`1..=RPC_MAX_PIPE_FLIGHT` flights per
/// connection) and a 1 KiB L1D live bitmap. Starts with an L2-resident active
/// window (`init_slots`) and doubles infallibly up to `max_slots` on demand
/// under pipelined wrap.
pub struct RpcRetxRing {
    /// 1 KiB bitmap of live unacknowledged TX slots.
    live_bitmap: [u64; RPC_RETX_BITMAP_WORDS],
    /// Active power-of-two ring mask (`init_slots - 1` .. `max_slots - 1`).
    active_mask: usize,
    /// Allocated maximum capacity (`64..=RPC_RETX_MAX_SLOTS`, power of two).
    max_slots: usize,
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
    owners: Box<[RetxOwner]>,
    /// Saved unacked reply payloads, indexed by `seq & active_mask`.
    payloads: Box<[[u8; RPC_RETX_SLOT_BYTES]]>,
}

impl RpcRetxRing {
    /// Allocate a full-capacity ring (`init = 512`, `max = 8,192`), matching
    /// `ntcp-native`'s DPDK configuration.
    pub fn try_new() -> Result<Self, AllocError> {
        Self::try_new_with_capacity(RPC_RETX_INIT_SLOTS, RPC_RETX_MAX_SLOTS)
    }

    /// Allocate a ring with configurable power-of-two `init_slots` and
    /// `max_slots` (`64 <= init_slots <= max_slots <= 8192`).
    pub fn try_new_with_capacity(init_slots: usize, max_slots: usize) -> Result<Self, AllocError> {
        if !init_slots.is_power_of_two()
            || !max_slots.is_power_of_two()
            || init_slots < RPC_RETX_MIN_SLOTS
            || init_slots > max_slots
            || max_slots > RPC_RETX_MAX_SLOTS
        {
            return Err(AllocError::InvalidCapacity);
        }

        let mut owners_vec = Vec::new();
        owners_vec
            .try_reserve_exact(max_slots)
            .map_err(|_| AllocError::OutOfMemory)?;
        owners_vec.resize(max_slots, RetxOwner::default());

        let mut payloads_vec = Vec::new();
        payloads_vec
            .try_reserve_exact(max_slots)
            .map_err(|_| AllocError::OutOfMemory)?;
        payloads_vec.resize(max_slots, [0u8; RPC_RETX_SLOT_BYTES]);

        Ok(Self {
            live_bitmap: [0u64; RPC_RETX_BITMAP_WORDS],
            active_mask: init_slots - 1,
            max_slots,
            head_seq: 0,
            tail_seq: 0,
            live_count: 0,
            has_out_of_order_tx: false,
            out_of_order_until_seq: 0,
            owners: owners_vec.into_boxed_slice(),
            payloads: payloads_vec.into_boxed_slice(),
        })
    }

    #[inline(always)]
    pub fn active_cap(&self) -> usize {
        self.active_mask + 1
    }

    #[inline(always)]
    pub fn max_cap(&self) -> usize {
        self.max_slots
    }

    #[inline(always)]
    pub fn live_count(&self) -> u16 {
        self.live_count
    }

    #[inline(always)]
    pub fn next_slot(&self) -> u16 {
        ((self.tail_seq as usize) & self.active_mask) as u16
    }

    #[inline(always)]
    pub fn is_live(&self, slot: u16) -> bool {
        let idx = usize::from(slot);
        if idx >= self.active_cap() {
            return false;
        }
        (self.live_bitmap[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    /// Exact number of guaranteed-free sequential slots starting at `tail_seq`
    /// without colliding with any live slot.
    #[inline]
    pub fn free_tail_run(&mut self) -> usize {
        let _ = self.advance_head_to_oldest();
        let used = self.tail_seq.wrapping_sub(self.head_seq) as usize;
        self.active_cap().saturating_sub(used)
    }

    /// Record that slots just appended up to `tail_seq` may have `tx_instant`
    /// older than previously allocated live slots (cold->fast re-graduation).
    #[inline]
    pub fn note_out_of_order_tx(&mut self) {
        self.has_out_of_order_tx = true;
        self.out_of_order_until_seq = self.tail_seq;
    }

    /// Double the active ring window in place (up to `max_slots`) with zero
    /// heap reallocation, preserving `head_seq`, `tail_seq`, exact FIFO links,
    /// payloads, and `tx_instant`s. Guarantees `next_slot_occupied()` becomes
    /// `None` whenever it returns `true`.
    #[cold]
    #[inline(never)]
    pub fn expand_active_window(&mut self, conn_tx_fifo: &mut [ConnTxFifo]) -> bool {
        let old_cap = self.active_mask + 1;
        if old_cap >= self.max_slots {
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
        let mut remap = [RPC_NONE_U16; RPC_RETX_MAX_SLOTS / 2];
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
    pub fn next_slot_occupied(&self) -> Option<u32> {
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
    pub fn retire(&mut self, slot: u16) {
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
    pub fn retire_conn_acked(&mut self, fifo: &mut ConnTxFifo, acked_to: u32, in_flight_segs: u16) {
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
    pub fn alloc_slot_for_conn(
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
    pub fn peek_single_slot(&self, fifo: &ConnTxFifo) -> Option<u16> {
        let head = fifo.head;
        (head != RPC_NONE_U16 && head == fifo.tail).then_some(head)
    }

    /// Non-destructively collect all live slots in `fifo` in exact FIFO order
    /// into `out_slots`. Call [`Self::commit_detach_conn_fifo`] only after
    /// `Endpoint::rpc_inject_fast_flights` confirms `true`.
    pub fn collect_conn_fifo(&self, fifo: &ConnTxFifo, out_slots: &mut Vec<u16>) {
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
    pub fn commit_detach_single_slot(&mut self, fifo: &mut ConnTxFifo, slot: u16) {
        debug_assert_eq!(fifo.head, slot);
        debug_assert_eq!(fifo.tail, slot);
        fifo.head = RPC_NONE_U16;
        fifo.tail = RPC_NONE_U16;
        self.owners[usize::from(slot)].next_in_conn = RPC_NONE_U16;
        self.retire(slot);
    }

    /// Commit-detach and retire all live slots in `fifo` after
    /// `Endpoint::rpc_inject_fast_flights` confirmed `true` (or on `abort()`).
    pub fn commit_detach_conn_fifo(&mut self, fifo: &mut ConnTxFifo) {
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
    pub fn collect_live_core_slots(&self, out: &mut Vec<u32>) {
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

    /// Borrow one ring slot as an [`RpcFlightSlice`] for `rpc_inject_fast_flights`.
    #[inline(always)]
    pub fn flight_slice(&self, slot: u16) -> RpcFlightSlice<'_> {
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
    #[inline]
    pub fn oldest_live_tx_instant(&self) -> Option<Instant> {
        self.oldest_live_entry().map(|(_, tx_instant)| tx_instant)
    }

    /// Read-only O(1) amortized lookup of `(core_slot, tx_instant)` for the
    /// oldest live slot.
    #[inline]
    pub fn oldest_live_entry(&self) -> Option<(u32, Instant)> {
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
    pub fn oldest_reached_floor(&mut self, now: Instant, pto_ticks: u64) -> bool {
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
    pub fn scan_floor_expired(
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
    pub fn earliest_exact_deadline(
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
    /// since `tx_instant` meets or exceeds `pto_ticks`.
    #[inline(always)]
    pub fn peek_timed_out(&mut self, now: Instant, pto_ticks: u64) -> Option<(u32, u16)> {
        self.peek_timed_out_skipping(now, pto_ticks, |_| false)
    }

    /// Like `peek_timed_out`, keeping the exact O(1) oldest-bit fast path when
    /// the oldest live slot is not skipped, and scanning forward only past
    /// connections whose handoff is already pending (`skip(core_slot) == true`).
    #[inline(always)]
    pub fn peek_timed_out_skipping(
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

/// Lazily allocated wrapper around [`RpcRetxRing`] occupying zero heap bytes
/// until the first IPv4 connection graduates onto the RPC fast path.
pub struct LazyRpcRetxRing {
    init_slots: usize,
    max_slots: usize,
    inner: Option<Box<RpcRetxRing>>,
}

impl LazyRpcRetxRing {
    /// Construct a lazy ring with validated power-of-two `(init_slots, max_slots)`.
    pub fn new(init_slots: usize, max_slots: usize) -> Result<Self, AllocError> {
        if !init_slots.is_power_of_two()
            || !max_slots.is_power_of_two()
            || init_slots < RPC_RETX_MIN_SLOTS
            || init_slots > max_slots
            || max_slots > RPC_RETX_MAX_SLOTS
        {
            return Err(AllocError::InvalidCapacity);
        }
        Ok(Self {
            init_slots,
            max_slots,
            inner: None,
        })
    }

    /// Size a bounded lazy ring for an endpoint with `max_connections`
    /// (`max_slots = (max_connections * 4).next_power_of_two().clamp(256, 4096)`),
    /// keeping `ntcp-socket` unit tests and `packetdrill` memory-bounded while
    /// supporting full pipelining under real workloads.
    pub fn for_connections(max_connections: usize) -> Self {
        let max_slots = max_connections
            .saturating_mul(4)
            .checked_next_power_of_two()
            .unwrap_or(4096)
            .clamp(256, 4096);
        let init_slots = max_slots.min(256);
        Self {
            init_slots,
            max_slots,
            inner: None,
        }
    }

    /// Full DPDK capacity (`init = 512`, `max = 8,192`), lazily allocated.
    pub const fn default_native() -> Self {
        Self {
            init_slots: RPC_RETX_INIT_SLOTS,
            max_slots: RPC_RETX_MAX_SLOTS,
            inner: None,
        }
    }

    #[inline(always)]
    pub fn is_allocated(&self) -> bool {
        self.inner.is_some()
    }

    #[inline(always)]
    pub fn live_count(&self) -> u16 {
        self.inner.as_deref().map_or(0, RpcRetxRing::live_count)
    }

    #[inline(always)]
    pub fn as_ref(&self) -> Option<&RpcRetxRing> {
        self.inner.as_deref()
    }

    #[inline(always)]
    pub fn as_mut(&mut self) -> Option<&mut RpcRetxRing> {
        self.inner.as_deref_mut()
    }

    /// Allocate the underlying [`RpcRetxRing`] on first use.
    #[inline]
    pub fn get_or_init(&mut self) -> Result<&mut RpcRetxRing, AllocError> {
        if self.inner.is_none() {
            self.init_cold()?;
        }
        Ok(self.inner.as_deref_mut().expect("initialized above"))
    }

    #[cold]
    #[inline(never)]
    fn init_cold(&mut self) -> Result<(), AllocError> {
        let ring = RpcRetxRing::try_new_with_capacity(self.init_slots, self.max_slots)?;
        self.inner = Some(Box::new(ring));
        Ok(())
    }
}
