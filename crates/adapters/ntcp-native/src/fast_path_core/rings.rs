// SPDX-License-Identifier: MIT
//! Shared intrusive age-list/freelist, inline RPC retransmit ring, and delayed-ACK ring.

use super::{AllocError, copy_small_slice};
use core::cell::Cell;
use ntcp::{FAST_PATH_NONE_U16, FastPathFlightSlice, Instant};

pub(crate) trait AgeIdx: Copy + Eq {
    const NONE: Self;
    fn to_usize(self) -> usize;
}
impl AgeIdx for u16 {
    const NONE: Self = FAST_PATH_NONE_U16;
    #[inline(always)]
    fn to_usize(self) -> usize {
        usize::from(self)
    }
}
impl AgeIdx for u32 {
    const NONE: Self = u32::MAX;
    #[inline(always)]
    fn to_usize(self) -> usize {
        self as usize
    }
}

pub(crate) trait AgeNode<I: AgeIdx> {
    fn age_prev(&self) -> I;
    fn age_next(&self) -> I;
    fn set_age_prev(&mut self, idx: I);
    fn set_age_next(&mut self, idx: I);
    fn tx_instant(&self) -> Instant;
    fn core_slot(&self) -> u32;
    fn alloc_seq(&self) -> u32;
}

/// Intrusive LIFO freelist + doubly-linked insertion-order age list.
pub(crate) struct AgeList<I: AgeIdx> {
    pub(crate) free_head: I,
    pub(crate) age_head: I,
    pub(crate) age_tail: I,
    pub(crate) live_count: usize,
    pub(crate) has_out_of_order_tx: bool,
    pub(crate) alloc_seq: u32,
    pub(crate) out_of_order_until_seq: u32,
}

impl<I: AgeIdx> AgeList<I> {
    #[inline(always)]
    pub(crate) const fn new(none: I) -> Self {
        Self {
            free_head: none,
            age_head: none,
            age_tail: none,
            live_count: 0,
            has_out_of_order_tx: false,
            alloc_seq: 0,
            out_of_order_until_seq: 0,
        }
    }
    #[inline(always)]
    pub(crate) fn next_alloc_seq(&mut self) -> u32 {
        let seq = self.alloc_seq;
        self.alloc_seq = seq.wrapping_add(1);
        seq
    }
    #[inline(always)]
    pub(crate) fn pop_free<N: AgeNode<I>>(&mut self, nodes: &[N]) -> Option<I> {
        let head = self.free_head;
        if head == I::NONE {
            return None;
        }
        self.free_head = nodes[head.to_usize()].age_next();
        Some(head)
    }
    #[inline(always)]
    pub(crate) fn link_tail<N: AgeNode<I>>(&mut self, nodes: &mut [N], idx: I) {
        let old_tail = self.age_tail;
        if old_tail != I::NONE {
            nodes[old_tail.to_usize()].set_age_next(idx);
        } else {
            self.age_head = idx;
        }
        self.age_tail = idx;
        self.live_count += 1;
    }
    #[inline(always)]
    pub(crate) fn unlink_and_free<N: AgeNode<I>>(&mut self, nodes: &mut [N], idx: I) {
        let prev = nodes[idx.to_usize()].age_prev();
        let next = nodes[idx.to_usize()].age_next();
        if prev != I::NONE {
            nodes[prev.to_usize()].set_age_next(next);
        } else {
            self.age_head = next;
        }
        if next != I::NONE {
            nodes[next.to_usize()].set_age_prev(prev);
        } else {
            self.age_tail = prev;
        }
        let free_next = self.free_head;
        let node = &mut nodes[idx.to_usize()];
        node.set_age_prev(I::NONE);
        node.set_age_next(free_next);
        self.free_head = idx;
        self.live_count -= 1;
        if self.live_count == 0 {
            self.has_out_of_order_tx = false;
        } else if self.has_out_of_order_tx {
            let head_seq = nodes[self.age_head.to_usize()].alloc_seq();
            if (head_seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0 {
                self.has_out_of_order_tx = false;
            }
        }
    }
    #[inline]
    pub(crate) fn note_out_of_order_tx(&mut self) {
        if self.live_count != 0 {
            self.has_out_of_order_tx = true;
            self.out_of_order_until_seq = self.alloc_seq;
        }
    }
    #[inline(always)]
    pub(crate) fn oldest_reached_floor<N: AgeNode<I>>(&self, nodes: &[N], now: Instant, pto_ticks: u64) -> bool {
        let head = self.age_head;
        if head == I::NONE {
            return false;
        }
        self.has_out_of_order_tx || now.saturating_sub(nodes[head.to_usize()].tx_instant()) >= pto_ticks
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn scan_floor_expired<N: AgeNode<I>>(
        &self,
        nodes: &[N],
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
        mut visit: impl FnMut(u32) -> bool,
    ) -> Option<Instant> {
        let mut cur = self.age_head;
        let mut last_visited = u32::MAX;
        let mut earliest_future: Option<Instant> = None;
        while cur != I::NONE {
            let node = &nodes[cur.to_usize()];
            cur = node.age_next();
            let tx_instant = node.tx_instant();
            if now.saturating_sub(tx_instant) < pto_ticks {
                let due = tx_instant.saturating_add(pto_ticks);
                earliest_future = Some(earliest_future.map_or(due, |prev| prev.min(due)));
                if !self.has_out_of_order_tx
                    || (node.alloc_seq().wrapping_sub(self.out_of_order_until_seq) as i32) >= 0
                {
                    return earliest_future;
                }
                continue;
            }
            let cs = node.core_slot();
            if cs == last_visited {
                continue;
            }
            last_visited = cs;
            if skip(cs) {
                continue;
            }
            if !visit(cs) {
                return None;
            }
        }
        earliest_future
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn earliest_exact_deadline<N: AgeNode<I>>(
        &self,
        nodes: &[N],
        mut deadline_for: impl FnMut(u32, Instant) -> Option<Instant>,
    ) -> Option<Instant> {
        let mut cur = self.age_head;
        let mut last_cs = u32::MAX;
        let mut best: Option<Instant> = None;
        while cur != I::NONE {
            let node = &nodes[cur.to_usize()];
            cur = node.age_next();
            let cs = node.core_slot();
            if cs == last_cs {
                continue;
            }
            last_cs = cs;
            if let Some(d) = deadline_for(cs, node.tx_instant()) {
                best = Some(best.map_or(d, |prev| prev.min(d)));
            }
        }
        best
    }
}

pub(crate) const FAST_PATH_RETX_MIN_SLOTS: usize = 64;
pub(crate) const FAST_PATH_RETX_INIT_SLOTS: usize = 512;
pub const FAST_PATH_RETX_MAX_SLOTS: usize = 8192;
pub const FAST_PATH_RETX_SLOT_BYTES: usize = 1460;
const FREE_PAYLOAD_LEN: u16 = u16::MAX;

const _: () = {
    assert!(FAST_PATH_RETX_MIN_SLOTS.is_power_of_two());
    assert!(FAST_PATH_RETX_INIT_SLOTS.is_power_of_two());
    assert!(FAST_PATH_RETX_MAX_SLOTS.is_power_of_two());
    assert!(FAST_PATH_RETX_MAX_SLOTS < FAST_PATH_NONE_U16 as usize);
    assert!(FAST_PATH_RETX_SLOT_BYTES < FREE_PAYLOAD_LEN as usize);
    assert!(core::mem::size_of::<RetxOwner>() == 32);
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ConnTxFifo {
    pub(crate) head: u16,
    pub(crate) tail: u16,
}
impl Default for ConnTxFifo {
    fn default() -> Self {
        Self { head: FAST_PATH_NONE_U16, tail: FAST_PATH_NONE_U16 }
    }
}
impl ConnTxFifo {
    #[inline(always)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.head == FAST_PATH_NONE_U16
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
    age_prev: u16,
    age_next: u16,
    alloc_seq: u32,
}
impl Default for RetxOwner {
    fn default() -> Self {
        Self {
            tx_instant: 0,
            core_slot: 0,
            seq_start: 0,
            seq_end: 0,
            payload_len: FREE_PAYLOAD_LEN,
            next_in_conn: FAST_PATH_NONE_U16,
            age_prev: FAST_PATH_NONE_U16,
            age_next: FAST_PATH_NONE_U16,
            alloc_seq: 0,
        }
    }
}
impl AgeNode<u16> for RetxOwner {
    #[inline(always)] fn age_prev(&self) -> u16 { self.age_prev }
    #[inline(always)] fn age_next(&self) -> u16 { self.age_next }
    #[inline(always)] fn set_age_prev(&mut self, idx: u16) { self.age_prev = idx; }
    #[inline(always)] fn set_age_next(&mut self, idx: u16) { self.age_next = idx; }
    #[inline(always)] fn tx_instant(&self) -> Instant { self.tx_instant }
    #[inline(always)] fn core_slot(&self) -> u32 { self.core_slot }
    #[inline(always)] fn alloc_seq(&self) -> u32 { self.alloc_seq }
}

/// Up-to-8,192 × 1,460 B LIFO-freelist inline retransmit payload ring.
pub(crate) struct FastPathRetxRing {
    active_cap: u16,
    max_slots: u16,
    fresh_next: u16,
    age: AgeList<u16>,
    owners: Box<[RetxOwner]>,
    payloads: Box<[[u8; FAST_PATH_RETX_SLOT_BYTES]]>,
}

impl FastPathRetxRing {
    #[cfg(test)]
    pub(crate) fn try_new() -> Result<Self, AllocError> {
        Self::try_new_with_capacity(FAST_PATH_RETX_INIT_SLOTS, FAST_PATH_RETX_MAX_SLOTS)
    }

    pub(crate) fn try_new_with_capacity(init_slots: usize, max_slots: usize) -> Result<Self, AllocError> {
        if !init_slots.is_power_of_two()
            || !max_slots.is_power_of_two()
            || init_slots < FAST_PATH_RETX_MIN_SLOTS
            || init_slots > max_slots
            || max_slots > FAST_PATH_RETX_MAX_SLOTS
        {
            return Err(AllocError::InvalidCapacity);
        }
        let mut owners = Vec::new();
        owners.try_reserve_exact(max_slots).map_err(|_| AllocError::OutOfMemory)?;
        owners.resize(max_slots, RetxOwner::default());
        let mut payloads = Vec::new();
        payloads.try_reserve_exact(max_slots).map_err(|_| AllocError::OutOfMemory)?;
        payloads.resize(max_slots, [0u8; FAST_PATH_RETX_SLOT_BYTES]);
        Ok(Self {
            active_cap: init_slots as u16,
            max_slots: max_slots as u16,
            fresh_next: 0,
            age: AgeList::new(FAST_PATH_NONE_U16),
            owners: owners.into_boxed_slice(),
            payloads: payloads.into_boxed_slice(),
        })
    }

    #[inline(always)] pub(crate) fn active_cap(&self) -> usize { usize::from(self.active_cap) }
    #[inline(always)] pub(crate) fn live_count(&self) -> u16 { self.age.live_count as u16 }
    #[inline(always)] pub(crate) fn free_tail_run(&mut self) -> usize { usize::from(self.active_cap) - self.age.live_count }
    #[inline] pub(crate) fn note_out_of_order_tx(&mut self) { self.age.note_out_of_order_tx(); }

    #[cold]
    #[inline(never)]
    pub(crate) fn expand_active_window(&mut self) -> bool {
        let old_cap = usize::from(self.active_cap);
        if old_cap >= usize::from(self.max_slots) {
            return false;
        }
        self.active_cap = (old_cap * 2) as u16;
        true
    }

    #[inline(always)]
    pub(crate) fn next_slot_occupied(&self) -> Option<u32> {
        if self.age.live_count < usize::from(self.active_cap) {
            return None;
        }
        let oldest = self.age.age_head;
        debug_assert_ne!(oldest, FAST_PATH_NONE_U16);
        Some(self.owners[usize::from(oldest)].core_slot)
    }

    #[inline(always)]
    pub(crate) fn oldest_for_eviction(&self) -> Option<(u16, u32)> {
        let head = self.age.age_head;
        (head != FAST_PATH_NONE_U16).then(|| (head, self.owners[usize::from(head)].core_slot))
    }

    #[inline(always)]
    pub(crate) fn retire(&mut self, slot: u16) {
        if slot == FAST_PATH_NONE_U16 {
            return;
        }
        let idx = usize::from(slot);
        debug_assert!(idx < usize::from(self.active_cap));
        let entry = &mut self.owners[idx];
        if entry.payload_len == FREE_PAYLOAD_LEN {
            return;
        }
        entry.payload_len = FREE_PAYLOAD_LEN;
        entry.next_in_conn = FAST_PATH_NONE_U16;
        self.age.unlink_and_free(&mut self.owners, slot);
    }

    #[inline(always)]
    pub(crate) fn retire_conn_acked(&mut self, fifo: &mut ConnTxFifo, acked_to: u32, in_flight_segs: u16) {
        let head = fifo.head;
        if head == FAST_PATH_NONE_U16 {
            return;
        }
        if in_flight_segs == 0 && head == fifo.tail {
            fifo.head = FAST_PATH_NONE_U16;
            fifo.tail = FAST_PATH_NONE_U16;
            self.retire(head);
            return;
        }
        self.retire_conn_acked_multi(fifo, acked_to);
    }

    #[inline]
    fn retire_conn_acked_multi(&mut self, fifo: &mut ConnTxFifo, acked_to: u32) {
        let mut cur = fifo.head;
        while cur != FAST_PATH_NONE_U16 {
            let idx = usize::from(cur);
            let owner = self.owners[idx];
            if (acked_to.wrapping_sub(owner.seq_end) as i32) >= 0 {
                let next = owner.next_in_conn;
                self.retire(cur);
                cur = next;
            } else {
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
        if cur == FAST_PATH_NONE_U16 {
            fifo.tail = FAST_PATH_NONE_U16;
        }
    }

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
        debug_assert!(payload.len() <= FAST_PATH_RETX_SLOT_BYTES);
        debug_assert!(self.age.live_count < usize::from(self.active_cap));
        let slot = if let Some(s) = self.age.pop_free(&self.owners) {
            s
        } else {
            debug_assert!(self.fresh_next < self.active_cap);
            let s = self.fresh_next;
            self.fresh_next += 1;
            s
        };
        let idx = usize::from(slot);
        debug_assert_eq!(self.owners[idx].payload_len, FREE_PAYLOAD_LEN);
        copy_small_slice(&mut self.payloads[idx], payload);
        let seq = self.age.next_alloc_seq();
        self.owners[idx] = RetxOwner {
            tx_instant,
            core_slot,
            seq_start,
            seq_end,
            payload_len: payload.len() as u16,
            next_in_conn: FAST_PATH_NONE_U16,
            age_prev: self.age.age_tail,
            age_next: FAST_PATH_NONE_U16,
            alloc_seq: seq,
        };
        self.age.link_tail(&mut self.owners, slot);
        if fifo.head == FAST_PATH_NONE_U16 {
            fifo.head = slot;
            fifo.tail = slot;
        } else {
            self.owners[usize::from(fifo.tail)].next_in_conn = slot;
            fifo.tail = slot;
        }
        slot
    }

    #[inline]
    pub(crate) fn peek_single_slot(&self, fifo: &ConnTxFifo) -> Option<u16> {
        let head = fifo.head;
        (head != FAST_PATH_NONE_U16 && head == fifo.tail).then_some(head)
    }

    pub(crate) fn collect_conn_fifo(&self, fifo: &ConnTxFifo, out_slots: &mut Vec<u16>) {
        out_slots.clear();
        let mut cur = fifo.head;
        while cur != FAST_PATH_NONE_U16 {
            out_slots.push(cur);
            cur = self.owners[usize::from(cur)].next_in_conn;
        }
    }

    #[inline]
    pub(crate) fn commit_detach_single_slot(&mut self, fifo: &mut ConnTxFifo, slot: u16) {
        debug_assert_eq!(fifo.head, slot);
        debug_assert_eq!(fifo.tail, slot);
        fifo.head = FAST_PATH_NONE_U16;
        fifo.tail = FAST_PATH_NONE_U16;
        self.retire(slot);
    }

    pub(crate) fn commit_detach_conn_fifo(&mut self, fifo: &mut ConnTxFifo) {
        let mut cur = fifo.head;
        fifo.head = FAST_PATH_NONE_U16;
        fifo.tail = FAST_PATH_NONE_U16;
        while cur != FAST_PATH_NONE_U16 {
            let next = self.owners[usize::from(cur)].next_in_conn;
            self.retire(cur);
            cur = next;
        }
    }

    #[inline(always)]
    pub(crate) fn flight_slice(&self, slot: u16) -> FastPathFlightSlice<'_> {
        let idx = usize::from(slot);
        let owner = self.owners[idx];
        debug_assert_ne!(owner.payload_len, FREE_PAYLOAD_LEN);
        FastPathFlightSlice {
            seq_start: owner.seq_start,
            seq_end: owner.seq_end,
            payload: &self.payloads[idx][..usize::from(owner.payload_len)],
            tx_instant: owner.tx_instant,
            seg_mss: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn oldest_reached_floor(&mut self, now: Instant, pto_ticks: u64) -> bool {
        self.age.oldest_reached_floor(&self.owners, now, pto_ticks)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn scan_floor_expired(
        &self,
        now: Instant,
        pto_ticks: u64,
        skip: impl FnMut(u32) -> bool,
        visit: impl FnMut(u32) -> bool,
    ) -> Option<Instant> {
        self.age.scan_floor_expired(&self.owners, now, pto_ticks, skip, visit)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn earliest_exact_deadline(
        &self,
        deadline_for: impl FnMut(u32, Instant) -> Option<Instant>,
    ) -> Option<Instant> {
        self.age.earliest_exact_deadline(&self.owners, deadline_for)
    }
}

pub(crate) struct LazyFastPathRetxRing {
    init_slots: usize,
    max_slots: usize,
    inner: Option<Box<FastPathRetxRing>>,
}

impl LazyFastPathRetxRing {
    pub(crate) const fn default_native() -> Self {
        Self {
            init_slots: FAST_PATH_RETX_INIT_SLOTS,
            max_slots: FAST_PATH_RETX_MAX_SLOTS,
            inner: None,
        }
    }
    #[inline(always)] pub(crate) fn live_count(&self) -> u16 { self.inner.as_deref().map_or(0, FastPathRetxRing::live_count) }
    #[inline(always)] pub(crate) fn as_ref(&self) -> Option<&FastPathRetxRing> { self.inner.as_deref() }
    #[inline(always)] pub(crate) fn as_mut(&mut self) -> Option<&mut FastPathRetxRing> { self.inner.as_deref_mut() }
    #[inline]
    pub(crate) fn get_or_init(&mut self) -> Result<&mut FastPathRetxRing, AllocError> {
        if self.inner.is_none() {
            self.init_cold()?;
        }
        Ok(self.inner.as_deref_mut().expect("initialized above"))
    }
    #[cold]
    #[inline(never)]
    fn init_cold(&mut self) -> Result<(), AllocError> {
        self.inner = Some(Box::new(FastPathRetxRing::try_new_with_capacity(
            self.init_slots,
            self.max_slots,
        )?));
        Ok(())
    }
}

pub(crate) const FAST_PATH_DELACK_MIN_SLOTS: usize = 64;
pub(crate) const FAST_PATH_DELACK_MAX_SLOTS: usize = 2048;
const FAST_PATH_DELACK_BITMAP_WORDS: usize = FAST_PATH_DELACK_MAX_SLOTS / 64;

#[derive(Clone, Copy, Debug, Default)]
struct DelayedAckEntry {
    due_at: Instant,
    core_slot: u32,
}

/// 2,048-slot per-connection delayed-ACK tracker with 256 B L1D bitmap and O(1) lazy min.
pub(crate) struct FastPathDelayedAckRing {
    live_bitmap: [u64; FAST_PATH_DELACK_BITMAP_WORDS],
    entries: Box<[DelayedAckEntry]>,
    mask: usize,
    bitmap_words: usize,
    tail: usize,
    live_count: usize,
    min_due_at: Cell<Instant>,
    min_slot: Cell<u16>,
    min_dirty: Cell<bool>,
}

impl FastPathDelayedAckRing {
    pub(crate) fn try_new_with_capacity(slots: usize) -> Result<Self, AllocError> {
        if !slots.is_power_of_two()
            || !(FAST_PATH_DELACK_MIN_SLOTS..=FAST_PATH_DELACK_MAX_SLOTS).contains(&slots)
        {
            return Err(AllocError::InvalidCapacity);
        }
        let mut entries = Vec::new();
        entries.try_reserve_exact(slots).map_err(|_| AllocError::OutOfMemory)?;
        entries.resize(slots, DelayedAckEntry::default());
        Ok(Self {
            live_bitmap: [0; FAST_PATH_DELACK_BITMAP_WORDS],
            entries: entries.into_boxed_slice(),
            mask: slots - 1,
            bitmap_words: slots / 64,
            tail: 0,
            live_count: 0,
            min_due_at: Cell::new(Instant::MAX),
            min_slot: Cell::new(FAST_PATH_NONE_U16),
            min_dirty: Cell::new(false),
        })
    }

    #[inline(always)] pub(crate) fn live_count(&self) -> usize { self.live_count }

    #[inline(always)]
    pub(crate) fn earliest_deadline(&self) -> Option<Instant> {
        if self.live_count == 0 {
            return None;
        }
        if self.min_dirty.get() {
            self.recompute_min();
        }
        Some(self.min_due_at.get())
    }

    #[inline(always)]
    pub(crate) fn has_due(&self, now: Instant) -> bool {
        if self.live_count == 0 || now < self.min_due_at.get() {
            return false;
        }
        if self.min_dirty.get() {
            self.recompute_min();
            if now < self.min_due_at.get() {
                return false;
            }
        }
        true
    }

    #[cold]
    #[inline(never)]
    fn recompute_min(&self) {
        let mut best_due = Instant::MAX;
        let mut best_slot = FAST_PATH_NONE_U16;
        for (word_idx, &word_val) in self.live_bitmap[..self.bitmap_words].iter().enumerate() {
            let mut bits = word_val;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (word_idx << 6) | tz;
                let due = self.entries[idx].due_at;
                if due < best_due || (due == best_due && best_slot == FAST_PATH_NONE_U16) {
                    best_due = due;
                    best_slot = idx as u16;
                }
            }
        }
        self.min_due_at.set(best_due);
        self.min_slot.set(best_slot);
        self.min_dirty.set(false);
    }

    #[inline(always)]
    pub(crate) fn retire(&mut self, slot: u16) {
        let idx = usize::from(slot);
        debug_assert!(idx <= self.mask);
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.live_bitmap[word] & bit) != 0 {
            self.live_bitmap[word] &= !bit;
            self.live_count -= 1;
            if self.live_count == 0 {
                self.min_due_at.set(Instant::MAX);
                self.min_slot.set(FAST_PATH_NONE_U16);
                self.min_dirty.set(false);
            } else if slot == self.min_slot.get() {
                self.min_slot.set(FAST_PATH_NONE_U16);
                self.min_dirty.set(true);
            }
        }
    }

    #[inline]
    pub(crate) fn arm(&mut self, core_slot: u32, due_at: Instant, mut on_evict: impl FnMut(u32)) -> u16 {
        let idx = self.tail & self.mask;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (self.live_bitmap[word] & bit) != 0 {
            self.live_bitmap[word] &= !bit;
            self.live_count -= 1;
            if idx as u16 == self.min_slot.get() {
                self.min_slot.set(FAST_PATH_NONE_U16);
                self.min_dirty.set(true);
            }
            on_evict(self.entries[idx].core_slot);
        }
        self.entries[idx] = DelayedAckEntry { due_at, core_slot };
        self.live_bitmap[word] |= bit;
        self.live_count += 1;
        self.tail = self.tail.wrapping_add(1);
        let cur_min = self.min_due_at.get();
        if self.live_count == 1 || due_at < cur_min || (self.min_dirty.get() && due_at == cur_min) {
            self.min_due_at.set(due_at);
            self.min_slot.set(idx as u16);
            self.min_dirty.set(false);
        }
        idx as u16
    }

    #[inline(always)]
    pub(crate) fn pop_due(&mut self, now: Instant) -> Option<(u32, u16)> {
        if self.live_count == 0 || now < self.min_due_at.get() {
            return None;
        }
        if self.min_dirty.get() {
            self.recompute_min();
            if now < self.min_due_at.get() {
                return None;
            }
        }
        let slot = self.min_slot.get();
        let core_slot = self.entries[usize::from(slot)].core_slot;
        self.retire(slot);
        Some((core_slot, slot))
    }
}

pub(crate) struct LazyFastPathDelayedAckRing {
    slots: usize,
    inner: Option<Box<FastPathDelayedAckRing>>,
}

impl LazyFastPathDelayedAckRing {
    pub(crate) const fn new_native() -> Self {
        Self { slots: FAST_PATH_DELACK_MAX_SLOTS, inner: None }
    }
    #[inline(always)] pub(crate) fn live_count(&self) -> usize { self.inner.as_deref().map_or(0, FastPathDelayedAckRing::live_count) }
    #[inline(always)] pub(crate) fn earliest_deadline(&self) -> Option<Instant> { self.inner.as_deref().and_then(FastPathDelayedAckRing::earliest_deadline) }
    #[inline(always)] pub(crate) fn has_due(&self, now: Instant) -> bool { self.inner.as_deref().is_some_and(|r| r.has_due(now)) }
    #[inline(always)] pub(crate) fn as_mut(&mut self) -> Option<&mut FastPathDelayedAckRing> { self.inner.as_deref_mut() }
    #[inline]
    pub(crate) fn get_or_init(&mut self) -> Result<&mut FastPathDelayedAckRing, AllocError> {
        if self.inner.is_none() {
            self.init_cold()?;
        }
        Ok(self.inner.as_deref_mut().expect("initialized above"))
    }
    #[cold]
    #[inline(never)]
    fn init_cold(&mut self) -> Result<(), AllocError> {
        self.inner = Some(Box::new(FastPathDelayedAckRing::try_new_with_capacity(self.slots)?));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn delack_ring_lazy_min_matches_oracle() {
        let mut ring = FastPathDelayedAckRing::try_new_with_capacity(64).unwrap();
        let mut oracle: HashMap<u16, (u32, Instant)> = HashMap::new();
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for step in 0..2000u32 {
            match next_u64() % 10 {
                0..=4 => {
                    let due = 1_000 + (next_u64() % 500);
                    let mut evicted = None;
                    let slot = ring.arm(step, due, |old| evicted = Some(old));
                    assert_eq!(evicted, oracle.insert(slot, (step, due)).map(|(c, _)| c));
                }
                5..=6 => {
                    let target = if next_u64() & 1 == 0 {
                        oracle.iter().min_by_key(|&(_, &(_, d))| d).map(|(&s, _)| s)
                    } else {
                        oracle.keys().next().copied()
                    };
                    if let Some(slot) = target {
                        ring.retire(slot);
                        oracle.remove(&slot);
                    }
                }
                7 => assert_eq!(ring.earliest_deadline(), oracle.values().map(|&(_, d)| d).min()),
                _ => {
                    let now = 1_000 + (next_u64() % 600);
                    assert_eq!(ring.has_due(now), oracle.values().any(|&(_, d)| d <= now));
                    let mut prev = 0u64;
                    while let Some((cs, slot)) = ring.pop_due(now) {
                        let (exp_cs, due) = oracle.remove(&slot).unwrap();
                        assert!(cs == exp_cs && due <= now && due >= prev);
                        prev = due;
                    }
                }
            }
            assert_eq!(ring.live_count(), oracle.len());
        }
        while let Some((cs, slot)) = ring.pop_due(Instant::MAX) {
            assert_eq!(cs, oracle.remove(&slot).unwrap().0);
        }
        assert!(oracle.is_empty() && ring.earliest_deadline().is_none() && !ring.min_dirty.get());
    }

    #[test]
    fn retx_ring_lifo_zero_hol_age_order_expand_and_partial_ack() {
        let mut ring = FastPathRetxRing::try_new_with_capacity(64, 128).unwrap();
        let (mut slow, mut fast) = (ConnTxFifo::default(), ConnTxFifo::default());
        let s0 = ring.alloc_slot_for_conn(&mut slow, 1, 10, 100, 104, b"abcd");
        for i in 0u32..100 {
            let s = ring.alloc_slot_for_conn(&mut fast, 2, 20 + u64::from(i), i * 2, i * 2 + 2, b"xy");
            ring.retire_conn_acked(&mut fast, i * 2 + 2, 0);
            assert_eq!(s, 1, "LIFO freelist must recycle slot 1 without expanding");
        }
        assert_eq!((ring.active_cap(), ring.live_count(), ring.oldest_for_eviction()), (64, 1, Some((s0, 1))));
        // Partial ACK trims slot 0 in place.
        ring.retire_conn_acked(&mut slow, 102, 1);
        assert_eq!(ring.flight_slice(s0).payload, b"cd");
        // Fill remaining 63 slots -> full -> expand to 128 -> accept slot 64.
        let mut fill = ConnTxFifo::default();
        for i in 0u32..63 {
            ring.alloc_slot_for_conn(&mut fill, 3, 200 + u64::from(i), i, i + 1, b"z");
        }
        assert_eq!(ring.next_slot_occupied(), Some(1));
        assert!(ring.expand_active_window() && ring.active_cap() == 128 && ring.next_slot_occupied().is_none());
        ring.commit_detach_conn_fifo(&mut slow);
        ring.commit_detach_conn_fifo(&mut fill);
        assert_eq!(ring.live_count(), 0);
    }
}
