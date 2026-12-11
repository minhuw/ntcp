// SPDX-License-Identifier: MIT
//! Shared intrusive doubly-linked global age list, LIFO freelist, and PTO/RTO
//! expiration scan machinery shared by [`crate::FastPathRetxRing`] (`u16`
//! indices) and [`crate::ChunkRetxTable`] (`u32` indices).

use ntcp::{FAST_PATH_NONE_U16, Instant};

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

/// Intrusive LIFO freelist + doubly-linked global insertion-order age list
/// with out-of-order re-graduation tracking (`has_out_of_order_tx`).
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

    /// Link a newly written node at `idx` (whose `age_prev == self.age_tail`
    /// and `age_next == I::NONE`) onto the tail of the global age list.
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

    /// Unlink live node `idx` from the global age list, push it onto the LIFO
    /// freelist (`free_head`), decrement `live_count`, and clear
    /// `has_out_of_order_tx` once the age head passes `out_of_order_until_seq`.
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
    pub(crate) fn oldest_reached_floor<N: AgeNode<I>>(
        &self,
        nodes: &[N],
        now: Instant,
        pto_ticks: u64,
    ) -> bool {
        let head = self.age_head;
        if head == I::NONE {
            return false;
        }
        if self.has_out_of_order_tx {
            return true;
        }
        now.saturating_sub(nodes[head.to_usize()].tx_instant()) >= pto_ticks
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
