// SPDX-License-Identifier: MIT
//! Configurable LIFO-freelist RPC retransmit payload pool (`FastPathRetxRing`),
//! lazy wrapper (`LazyFastPathRetxRing`), and intrusive per-connection FIFO
//! endpoints (`ConnTxFifo`).

use crate::{AllocError, copy_small_payload};
use ntcp::{Instant, FAST_PATH_NONE_U16, FastPathFlightSlice};

/// Minimum configurable slot capacity in [`FastPathRetxRing`].
pub const FAST_PATH_RETX_MIN_SLOTS: usize = 64;
/// Default initial active window in [`FastPathRetxRing`] (`512` slots; doubles
/// infallibly up to `max_slots` ONLY on true occupancy `live_count == active_cap`).
pub const FAST_PATH_RETX_INIT_SLOTS: usize = 512;
/// Maximum configurable slot capacity in [`FastPathRetxRing`] (power of two, fits `u16`).
pub const FAST_PATH_RETX_MAX_SLOTS: usize = 8192;

/// Maximum TCP reply payload stored inline per [`FastPathRetxRing`] slot (full IPv4 TCP MSS).
pub const FAST_PATH_RETX_SLOT_BYTES: usize = 1460;

/// Sentinel `RetxOwner::payload_len` marking a slot as free (impossible for any
/// valid TCP payload `<= FAST_PATH_RETX_SLOT_BYTES`).
const FREE_PAYLOAD_LEN: u16 = u16::MAX;

const _: () = {
    assert!(FAST_PATH_RETX_MIN_SLOTS.is_power_of_two());
    assert!(FAST_PATH_RETX_INIT_SLOTS.is_power_of_two());
    assert!(FAST_PATH_RETX_MAX_SLOTS.is_power_of_two());
    assert!(FAST_PATH_RETX_MIN_SLOTS <= FAST_PATH_RETX_INIT_SLOTS);
    assert!(FAST_PATH_RETX_INIT_SLOTS <= FAST_PATH_RETX_MAX_SLOTS);
    assert!(FAST_PATH_RETX_MAX_SLOTS < FAST_PATH_NONE_U16 as usize);
    assert!(FAST_PATH_RETX_SLOT_BYTES < FREE_PAYLOAD_LEN as usize);
    assert!(core::mem::size_of::<RetxOwner>() == 32);
};

/// Per-connection intrusive FIFO endpoints into [`FastPathRetxRing`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnTxFifo {
    pub head: u16,
    pub tail: u16,
}

impl Default for ConnTxFifo {
    fn default() -> Self {
        Self {
            head: FAST_PATH_NONE_U16,
            tail: FAST_PATH_NONE_U16,
        }
    }
}

impl ConnTxFifo {
    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.head == FAST_PATH_NONE_U16
    }
}

/// 32-byte (exact half-cacheline, zero straddling) slot metadata holding
/// per-connection FIFO link, global intrusive age-list links, and LIFO
/// freelist link (reusing `age_next` when `payload_len == FREE_PAYLOAD_LEN`).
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

/// Configurable up-to-8,192 × 1,460 B RPC retransmit payload pool with:
/// - **LIFO freelist (`free_head`)** + bump cursor (`fresh_next`) so recycled
///   slots stay L1d/L2-hot and a single slow connection NEVER head-of-line
///   blocks or forces needless window expansion;
/// - **O(1) intrusive doubly-linked global age list (`age_head`..`age_tail`)**
///   for exact O(1) `oldest_live()` / eviction selection and O(expired) PTO scan;
/// - **Intrusive per-connection FIFO links (`1..=FAST_PATH_MAX_PIPE_FLIGHT` flights)**;
/// - **O(1) zero-copy `expand_active_window`** doubling `active_cap` up to
///   `max_slots` ONLY on true full occupancy (`live_count == active_cap`).
pub struct FastPathRetxRing {
    /// Active power-of-two slot capacity (`init_slots..=max_slots`).
    active_cap: u16,
    /// Allocated maximum capacity (`64..=FAST_PATH_RETX_MAX_SLOTS`, power of two).
    max_slots: u16,
    /// Next never-allocated slot index (`0..=active_cap`).
    fresh_next: u16,
    /// LIFO freelist head (`FAST_PATH_NONE_U16` when empty; free slots chain via `age_next`).
    free_head: u16,
    /// Oldest live slot in global insertion order (`FAST_PATH_NONE_U16` when empty).
    age_head: u16,
    /// Newest live slot in global insertion order (`FAST_PATH_NONE_U16` when empty).
    age_tail: u16,
    /// Exact count of live slots (`0..=active_cap`).
    live_count: u16,
    /// Whether an in-flight cold->fast re-graduation inserted slots whose
    /// `tx_instant` may precede earlier slots up to `out_of_order_until_seq`.
    has_out_of_order_tx: bool,
    /// Monotonic allocation ticket for `out_of_order_until_seq` aging.
    alloc_seq: u32,
    out_of_order_until_seq: u32,
    /// Metadata and intrusive per-connection / age / free links, indexed by `slot`.
    owners: Box<[RetxOwner]>,
    /// Saved unacked reply payloads, indexed by `slot`.
    payloads: Box<[[u8; FAST_PATH_RETX_SLOT_BYTES]]>,
}

impl FastPathRetxRing {
    /// Allocate a full-capacity pool (`init = 512`, `max = 8,192`), matching
    /// `ntcp-native`'s DPDK configuration.
    pub fn try_new() -> Result<Self, AllocError> {
        Self::try_new_with_capacity(FAST_PATH_RETX_INIT_SLOTS, FAST_PATH_RETX_MAX_SLOTS)
    }

    /// Allocate a pool with configurable power-of-two `init_slots` and
    /// `max_slots` (`64 <= init_slots <= max_slots <= 8192`).
    pub fn try_new_with_capacity(init_slots: usize, max_slots: usize) -> Result<Self, AllocError> {
        if !init_slots.is_power_of_two()
            || !max_slots.is_power_of_two()
            || init_slots < FAST_PATH_RETX_MIN_SLOTS
            || init_slots > max_slots
            || max_slots > FAST_PATH_RETX_MAX_SLOTS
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
        payloads_vec.resize(max_slots, [0u8; FAST_PATH_RETX_SLOT_BYTES]);

        Ok(Self {
            active_cap: init_slots as u16,
            max_slots: max_slots as u16,
            fresh_next: 0,
            free_head: FAST_PATH_NONE_U16,
            age_head: FAST_PATH_NONE_U16,
            age_tail: FAST_PATH_NONE_U16,
            live_count: 0,
            has_out_of_order_tx: false,
            alloc_seq: 0,
            out_of_order_until_seq: 0,
            owners: owners_vec.into_boxed_slice(),
            payloads: payloads_vec.into_boxed_slice(),
        })
    }

    #[inline(always)]
    pub fn active_cap(&self) -> usize {
        usize::from(self.active_cap)
    }

    #[inline(always)]
    pub fn max_cap(&self) -> usize {
        usize::from(self.max_slots)
    }

    #[inline(always)]
    pub fn live_count(&self) -> u16 {
        self.live_count
    }

    /// Slot index that the next allocation will use (LIFO `free_head` first,
    /// then fresh bump cursor `fresh_next`, or `age_head` when full).
    #[inline(always)]
    pub fn next_slot(&self) -> u16 {
        if self.free_head != FAST_PATH_NONE_U16 {
            self.free_head
        } else if self.fresh_next < self.active_cap {
            self.fresh_next
        } else {
            self.age_head
        }
    }

    #[inline(always)]
    pub fn is_live(&self, slot: u16) -> bool {
        let idx = usize::from(slot);
        idx < usize::from(self.active_cap) && self.owners[idx].payload_len != FREE_PAYLOAD_LEN
    }

    /// Exact number of immediately allocatable free slots in the active window
    /// (`active_cap - live_count`; zero HOL blocking).
    #[inline(always)]
    pub fn free_tail_run(&mut self) -> usize {
        usize::from(self.active_cap - self.live_count)
    }

    /// Record that slots just appended up to `alloc_seq` may have `tx_instant`
    /// older than previously allocated live slots (cold->fast re-graduation).
    #[inline]
    pub fn note_out_of_order_tx(&mut self) {
        if self.live_count != 0 {
            self.has_out_of_order_tx = true;
            self.out_of_order_until_seq = self.alloc_seq;
        }
    }

    /// Double the active slot window in O(1) up to `max_slots` with zero heap
    /// reallocation, zero payload copying, and zero FIFO remapping. Guarantees
    /// `next_slot_occupied()` becomes `None` whenever it returns `true`.
    #[cold]
    #[inline(never)]
    pub fn expand_active_window(&mut self, _conn_tx_fifo: &mut [ConnTxFifo]) -> bool {
        let old_cap = usize::from(self.active_cap);
        if old_cap >= usize::from(self.max_slots) {
            return false;
        }
        self.active_cap = (old_cap * 2) as u16;
        true
    }

    /// If the active window is completely full (`live_count == active_cap`),
    /// returns the `core_slot` owning the globally oldest live slot (`age_head`)
    /// so the caller can expand or evict that connection's entire FIFO cleanly
    /// BEFORE mutating `HotFastPathConn`. Returns `None` whenever any free slot exists.
    #[inline(always)]
    pub fn next_slot_occupied(&self) -> Option<u32> {
        if self.live_count < self.active_cap {
            return None;
        }
        let oldest = self.age_head;
        debug_assert_ne!(oldest, FAST_PATH_NONE_U16);
        Some(self.owners[usize::from(oldest)].core_slot)
    }

    /// Exact O(1) lookup of the globally oldest live slot `(slot, core_slot, tx_instant)`.
    #[inline(always)]
    pub fn oldest_live(&self) -> Option<(u16, u32, Instant)> {
        let head = self.age_head;
        if head == FAST_PATH_NONE_U16 {
            return None;
        }
        let owner = self.owners[usize::from(head)];
        Some((head, owner.core_slot, owner.tx_instant))
    }

    /// Exact O(1) lookup of `(slot, core_slot)` for the globally oldest live
    /// slot eligible for eviction when full. Non-destructive so OOM handoff
    /// refusal leaves the slot intact until the caller commits detachment.
    #[inline(always)]
    pub fn oldest_for_eviction(&self) -> Option<(u16, u32)> {
        let head = self.age_head;
        if head == FAST_PATH_NONE_U16 {
            return None;
        }
        Some((head, self.owners[usize::from(head)].core_slot))
    }

    /// Retire one acknowledged TX slot in O(1), unlinking it from the global
    /// age list and pushing it onto the LIFO freelist (`free_head`).
    #[inline(always)]
    pub fn retire(&mut self, slot: u16) {
        if slot == FAST_PATH_NONE_U16 {
            return;
        }
        let idx = usize::from(slot);
        debug_assert!(idx < usize::from(self.active_cap));
        let owner = self.owners[idx];
        if owner.payload_len == FREE_PAYLOAD_LEN {
            return;
        }
        let prev = owner.age_prev;
        let next = owner.age_next;
        if prev != FAST_PATH_NONE_U16 {
            self.owners[usize::from(prev)].age_next = next;
        } else {
            self.age_head = next;
        }
        if next != FAST_PATH_NONE_U16 {
            self.owners[usize::from(next)].age_prev = prev;
        } else {
            self.age_tail = prev;
        }
        let free_next = self.free_head;
        let entry = &mut self.owners[idx];
        entry.payload_len = FREE_PAYLOAD_LEN;
        entry.next_in_conn = FAST_PATH_NONE_U16;
        entry.age_prev = FAST_PATH_NONE_U16;
        entry.age_next = free_next;
        self.free_head = slot;
        self.live_count -= 1;
        if self.live_count == 0 {
            self.has_out_of_order_tx = false;
        } else if self.has_out_of_order_tx {
            let head_seq = self.owners[usize::from(self.age_head)].alloc_seq;
            if (head_seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0 {
                self.has_out_of_order_tx = false;
            }
        }
    }

    /// Retire all FIFO slots of a connection acknowledged by cumulative `acked_to`.
    ///
    /// On the closed-loop single-flight common path (`in_flight_segs == 0 &&
    /// fifo.head == fifo.tail`), retires the single slot directly in O(1).
    #[inline(always)]
    pub fn retire_conn_acked(&mut self, fifo: &mut ConnTxFifo, acked_to: u32, in_flight_segs: u16) {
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
                // Rare partial ACK within a segment: trim the already-acked
                // prefix in place so `fifo.head` stays contiguous with
                // `hot.snd_una` for `fast_path_inject_flights`.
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

    /// Allocate one free slot (LIFO `free_head` first for L1d/L2 locality, then
    /// fresh bump cursor `fresh_next`; caller ensures `next_slot_occupied().is_none()`
    /// beforehand), copy `payload`, append to global age list and `fifo`.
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
        debug_assert!(payload.len() <= FAST_PATH_RETX_SLOT_BYTES);
        debug_assert!(self.live_count < self.active_cap);
        let slot = if self.free_head != FAST_PATH_NONE_U16 {
            let s = self.free_head;
            self.free_head = self.owners[usize::from(s)].age_next;
            s
        } else {
            debug_assert!(self.fresh_next < self.active_cap);
            let s = self.fresh_next;
            self.fresh_next += 1;
            s
        };
        let idx = usize::from(slot);
        debug_assert_eq!(self.owners[idx].payload_len, FREE_PAYLOAD_LEN);
        copy_small_payload(&mut self.payloads[idx], payload);
        let seq = self.alloc_seq;
        self.alloc_seq = seq.wrapping_add(1);
        let old_tail = self.age_tail;
        self.owners[idx] = RetxOwner {
            tx_instant,
            core_slot,
            seq_start,
            seq_end,
            payload_len: payload.len() as u16,
            next_in_conn: FAST_PATH_NONE_U16,
            age_prev: old_tail,
            age_next: FAST_PATH_NONE_U16,
            alloc_seq: seq,
        };
        if old_tail != FAST_PATH_NONE_U16 {
            self.owners[usize::from(old_tail)].age_next = slot;
        } else {
            self.age_head = slot;
        }
        self.age_tail = slot;
        self.live_count += 1;
        if fifo.head == FAST_PATH_NONE_U16 {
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
        (head != FAST_PATH_NONE_U16 && head == fifo.tail).then_some(head)
    }

    /// Non-destructively collect all live slots in `fifo` in exact FIFO order
    /// into `out_slots`. Call [`Self::commit_detach_conn_fifo`] only after
    /// `Endpoint::fast_path_inject_flights` confirms `true`.
    pub fn collect_conn_fifo(&self, fifo: &ConnTxFifo, out_slots: &mut Vec<u16>) {
        out_slots.clear();
        let mut cur = fifo.head;
        while cur != FAST_PATH_NONE_U16 {
            out_slots.push(cur);
            cur = self.owners[usize::from(cur)].next_in_conn;
        }
    }

    /// Commit-detach and retire a single-flight `fifo` after
    /// `Endpoint::fast_path_inject_flights` confirmed `true`.
    #[inline]
    pub fn commit_detach_single_slot(&mut self, fifo: &mut ConnTxFifo, slot: u16) {
        debug_assert_eq!(fifo.head, slot);
        debug_assert_eq!(fifo.tail, slot);
        fifo.head = FAST_PATH_NONE_U16;
        fifo.tail = FAST_PATH_NONE_U16;
        self.retire(slot);
    }

    /// Commit-detach and retire all live slots in `fifo` after
    /// `Endpoint::fast_path_inject_flights` confirmed `true` (or on `abort()`).
    pub fn commit_detach_conn_fifo(&mut self, fifo: &mut ConnTxFifo) {
        let mut cur = fifo.head;
        fifo.head = FAST_PATH_NONE_U16;
        fifo.tail = FAST_PATH_NONE_U16;
        while cur != FAST_PATH_NONE_U16 {
            let next = self.owners[usize::from(cur)].next_in_conn;
            self.retire(cur);
            cur = next;
        }
    }

    /// Non-destructively collect the unique `core_slot`s of all live slots
    /// currently in the pool (visits only the `live_count` live slots).
    pub fn collect_live_core_slots(&self, out: &mut Vec<u32>) {
        out.clear();
        let mut cur = self.age_head;
        while cur != FAST_PATH_NONE_U16 {
            let owner = self.owners[usize::from(cur)];
            let cs = owner.core_slot;
            if out.last().copied() != Some(cs) {
                out.push(cs);
            }
            cur = owner.age_next;
        }
        if out.len() > 1 {
            out.sort_unstable();
            out.dedup();
        }
    }

    /// Borrow one pool slot as an [`FastPathFlightSlice`] for `fast_path_inject_flights`.
    #[inline(always)]
    pub fn flight_slice(&self, slot: u16) -> FastPathFlightSlice<'_> {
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

    /// Read-only O(1) lookup of the oldest live slot's `tx_instant`.
    #[inline(always)]
    pub fn oldest_live_tx_instant(&self) -> Option<Instant> {
        let head = self.age_head;
        (head != FAST_PATH_NONE_U16).then(|| self.owners[usize::from(head)].tx_instant)
    }

    /// Read-only O(1) lookup of `(core_slot, tx_instant)` for the oldest live slot.
    #[inline(always)]
    pub fn oldest_live_entry(&self) -> Option<(u32, Instant)> {
        let head = self.age_head;
        if head == FAST_PATH_NONE_U16 {
            return None;
        }
        let owner = self.owners[usize::from(head)];
        Some((owner.core_slot, owner.tx_instant))
    }

    /// Exact O(1) pre-check for whether the oldest live slot has reached
    /// `pto_ticks` (or an out-of-order re-graduated slot may be present).
    #[inline(always)]
    pub fn oldest_reached_floor(&mut self, now: Instant, pto_ticks: u64) -> bool {
        let head = self.age_head;
        if head == FAST_PATH_NONE_U16 {
            return false;
        }
        if self.has_out_of_order_tx {
            return true;
        }
        now.saturating_sub(self.owners[usize::from(head)].tx_instant) >= pto_ticks
    }

    /// Cold scan over live slots in exact oldest-to-newest insertion order
    /// whose age meets `pto_ticks`, skipping `skip(core_slot)` and consecutive
    /// duplicate `core_slot`s. Calls `visit(core_slot)` for each candidate
    /// (returning `false` stops early). Returns the earliest `tx_instant +
    /// pto_ticks` of any non-expired live slot encountered.
    #[cold]
    #[inline(never)]
    pub fn scan_floor_expired(
        &self,
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
        mut visit: impl FnMut(u32) -> bool,
    ) -> Option<Instant> {
        let mut cur = self.age_head;
        let mut last_visited = u32::MAX;
        let mut earliest_future: Option<Instant> = None;
        while cur != FAST_PATH_NONE_U16 {
            let owner = self.owners[usize::from(cur)];
            cur = owner.age_next;
            if now.saturating_sub(owner.tx_instant) < pto_ticks {
                let due = owner.tx_instant.saturating_add(pto_ticks);
                earliest_future = Some(match earliest_future {
                    Some(prev) => prev.min(due),
                    None => due,
                });
                if !self.has_out_of_order_tx
                    || (owner.alloc_seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0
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
        let mut cur = self.age_head;
        let mut last_cs = u32::MAX;
        let mut best: Option<Instant> = None;
        while cur != FAST_PATH_NONE_U16 {
            let owner = self.owners[usize::from(cur)];
            cur = owner.age_next;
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
        best
    }

    /// Peek `(core_slot, slot)` if the oldest live slot's elapsed time since
    /// `tx_instant` meets or exceeds `pto_ticks`.
    #[inline(always)]
    pub fn peek_timed_out(&mut self, now: Instant, pto_ticks: u64) -> Option<(u32, u16)> {
        self.peek_timed_out_skipping(now, pto_ticks, |_| false)
    }

    /// Like `peek_timed_out`, keeping the exact O(1) oldest-entry fast path
    /// when the oldest live slot is not skipped, and scanning forward along
    /// the age list only past skipped connections or out-of-order entries.
    #[inline(always)]
    pub fn peek_timed_out_skipping(
        &mut self,
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
    ) -> Option<(u32, u16)> {
        let head = self.age_head;
        if head == FAST_PATH_NONE_U16 {
            return None;
        }
        let owner = self.owners[usize::from(head)];
        if now.saturating_sub(owner.tx_instant) < pto_ticks && !self.has_out_of_order_tx {
            return None;
        }
        if now.saturating_sub(owner.tx_instant) >= pto_ticks && !skip(owner.core_slot) {
            return Some((owner.core_slot, head));
        }
        self.peek_timed_out_scan_after_head(owner.age_next, now, pto_ticks, skip)
    }

    #[cold]
    #[inline(never)]
    fn peek_timed_out_scan_after_head(
        &self,
        mut cur: u16,
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
    ) -> Option<(u32, u16)> {
        while cur != FAST_PATH_NONE_U16 {
            let slot = cur;
            let owner = self.owners[usize::from(slot)];
            cur = owner.age_next;
            if now.saturating_sub(owner.tx_instant) < pto_ticks {
                if !self.has_out_of_order_tx
                    || (owner.alloc_seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0
                {
                    return None;
                }
                continue;
            }
            if !skip(owner.core_slot) {
                return Some((owner.core_slot, slot));
            }
        }
        None
    }
}

/// Lazily allocated wrapper around [`FastPathRetxRing`] occupying zero heap bytes
/// until the first IPv4 connection graduates onto the RPC fast path.
pub struct LazyFastPathRetxRing {
    init_slots: usize,
    max_slots: usize,
    inner: Option<Box<FastPathRetxRing>>,
}

impl LazyFastPathRetxRing {
    /// Construct a lazy ring with validated power-of-two `(init_slots, max_slots)`.
    pub fn new(init_slots: usize, max_slots: usize) -> Result<Self, AllocError> {
        if !init_slots.is_power_of_two()
            || !max_slots.is_power_of_two()
            || init_slots < FAST_PATH_RETX_MIN_SLOTS
            || init_slots > max_slots
            || max_slots > FAST_PATH_RETX_MAX_SLOTS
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
            init_slots: FAST_PATH_RETX_INIT_SLOTS,
            max_slots: FAST_PATH_RETX_MAX_SLOTS,
            inner: None,
        }
    }

    #[inline(always)]
    pub fn is_allocated(&self) -> bool {
        self.inner.is_some()
    }

    #[inline(always)]
    pub fn live_count(&self) -> u16 {
        self.inner.as_deref().map_or(0, FastPathRetxRing::live_count)
    }

    #[inline(always)]
    pub fn as_ref(&self) -> Option<&FastPathRetxRing> {
        self.inner.as_deref()
    }

    #[inline(always)]
    pub fn as_mut(&mut self) -> Option<&mut FastPathRetxRing> {
        self.inner.as_deref_mut()
    }

    /// Allocate the underlying [`FastPathRetxRing`] on first use.
    #[inline]
    pub fn get_or_init(&mut self) -> Result<&mut FastPathRetxRing, AllocError> {
        if self.inner.is_none() {
            self.init_cold()?;
        }
        Ok(self.inner.as_deref_mut().expect("initialized above"))
    }

    #[cold]
    #[inline(never)]
    fn init_cold(&mut self) -> Result<(), AllocError> {
        let ring = FastPathRetxRing::try_new_with_capacity(self.init_slots, self.max_slots)?;
        self.inner = Some(Box::new(ring));
        Ok(())
    }
}
