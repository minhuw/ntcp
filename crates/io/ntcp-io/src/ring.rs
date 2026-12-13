//! Lock-free bounded Vyukov MPMC index ring for cross-thread DMA buffer/chunk return.

use std::{
    cell::UnsafeCell,
    sync::atomic::{AtomicUsize, Ordering},
};

struct IndexSlot {
    seq: AtomicUsize,
    val: UnsafeCell<u32>,
}

/// Lock-free bounded Vyukov MPMC ring storing `u32` buffer/chunk indices.
pub struct FreeIndexRing {
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: Box<[IndexSlot]>,
}

// SAFETY: slot payloads are synchronized by Vyukov per-slot Acquire/Release
// sequence transitions.
unsafe impl Send for FreeIndexRing {}
unsafe impl Sync for FreeIndexRing {}

impl FreeIndexRing {
    pub fn new(min_capacity: usize) -> Self {
        let cap = min_capacity
            .max(2)
            .checked_next_power_of_two()
            .expect("FreeIndexRing capacity overflow");
        let slots: Box<[IndexSlot]> = (0..cap)
            .map(|i| IndexSlot {
                seq: AtomicUsize::new(i),
                val: UnsafeCell::new(0),
            })
            .collect();
        Self {
            mask: cap - 1,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots,
        }
    }

    /// Pre-populate indices `0..count`.
    pub fn populate_range(&self, count: u32) {
        for idx in 0..count {
            let ok = self.try_push(idx);
            debug_assert!(ok, "FreeIndexRing capacity too small for initial populate");
        }
    }

    #[inline]
    pub fn try_push(&self, value: u32) -> bool {
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as isize;
            if diff == 0 {
                match self.tail.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: we exclusively claimed this slot (`seq == pos`).
                        unsafe { *slot.val.get() = value };
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return true;
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return false;
            } else {
                pos = self.tail.load(Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub fn try_pop(&self) -> Option<u32> {
        let mut pos = self.head.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos.wrapping_add(1)) as isize;
            if diff == 0 {
                match self.head.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: we exclusively claimed this slot (`seq == pos + 1`).
                        let value = unsafe { *slot.val.get() };
                        slot.seq
                            .store(pos.wrapping_add(self.mask + 1), Ordering::Release);
                        return Some(value);
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.head.load(Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub fn approx_len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let delta = tail.wrapping_sub(head) as isize;
        if delta <= 0 {
            0
        } else {
            (delta as usize).min(self.mask + 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_index_ring_fifo_and_bounds() {
        let ring = FreeIndexRing::new(4);
        assert_eq!(ring.try_pop(), None);
        ring.populate_range(4);
        assert_eq!(ring.approx_len(), 4);
        assert!(!ring.try_push(99));
        for expected in 0..4u32 {
            assert_eq!(ring.try_pop(), Some(expected));
        }
        assert_eq!(ring.try_pop(), None);
        assert_eq!(ring.approx_len(), 0);

        // Simulated concurrent snapshot where `head` slightly leads `tail` must clamp to 0, not full.
        ring.head.store(11, Ordering::Relaxed);
        ring.tail.store(10, Ordering::Relaxed);
        assert_eq!(ring.approx_len(), 0);

        // Counter wraparound across `usize::MAX`.
        ring.head.store(usize::MAX - 1, Ordering::Relaxed);
        ring.tail.store(1, Ordering::Relaxed);
        assert_eq!(ring.approx_len(), 3);
    }

    #[test]
    #[should_panic(expected = "FreeIndexRing capacity overflow")]
    fn free_index_ring_capacity_overflow_panics() {
        let _ = FreeIndexRing::new(usize::MAX);
    }
}
