// SPDX-License-Identifier: MIT
//! Configurable O(1) earliest-deadline delayed-ACK ring (`FastPathDelayedAckRing`)
//! and lazy wrapper (`LazyFastPathDelayedAckRing`).

use crate::AllocError;
use core::cell::Cell;
use ntcp::{Instant, FAST_PATH_NONE_U16};

/// Minimum configurable slot capacity in [`FastPathDelayedAckRing`].
pub const FAST_PATH_DELACK_MIN_SLOTS: usize = 64;
/// Maximum (and default) slot capacity in [`FastPathDelayedAckRing`] (`256 B` bitmap).
pub const FAST_PATH_DELACK_MAX_SLOTS: usize = 2048;
const FAST_PATH_DELACK_BITMAP_WORDS: usize = FAST_PATH_DELACK_MAX_SLOTS / 64;

const _: () = {
    assert!(FAST_PATH_DELACK_MIN_SLOTS.is_power_of_two());
    assert!(FAST_PATH_DELACK_MAX_SLOTS.is_power_of_two());
    assert!(FAST_PATH_DELACK_MAX_SLOTS < FAST_PATH_NONE_U16 as usize);
    assert!(FAST_PATH_DELACK_BITMAP_WORDS * 8 == 256);
};

#[derive(Clone, Copy, Debug, Default)]
struct DelayedAckEntry {
    due_at: Instant,
    core_slot: u32,
}

/// Up to 2,048-slot per-connection delayed-ACK tracker with a 256 B L1D live
/// bitmap and lazy O(1) earliest-deadline tracking (`min_due_at` / `min_slot` /
/// `min_dirty`). Each unreplied fast-RX connection records its own exact
/// `due_at` from `Endpoint::fast_path_delayed_ack_us(slot)`, preventing head-of-line
/// blocking across heterogeneous adaptive ATOs.
///
/// Invariant:
/// - `live_count == 0`: `min_due_at == Instant::MAX`, `min_slot == FAST_PATH_NONE_U16`,
///   `min_dirty == false`.
/// - `live_count > 0 && !min_dirty`: `min_slot` is live with `due_at == min_due_at`
///   and every live entry has `due_at >= min_due_at`.
/// - `live_count > 0 && min_dirty`: `min_slot == FAST_PATH_NONE_U16`, and `min_due_at`
///   remains a valid lower bound (`<=` every live entry's `due_at`), so
///   `pop_due(now)` / `has_due(now)` still exit in O(1) whenever `now < min_due_at`
///   without scanning the bitmap.
pub struct FastPathDelayedAckRing {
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
    /// Allocate a full 2,048-slot ring (matching `ntcp-native`).
    pub fn try_new() -> Result<Self, AllocError> {
        Self::try_new_with_capacity(FAST_PATH_DELACK_MAX_SLOTS)
    }

    /// Allocate a ring with configurable power-of-two `slots` (`64..=2048`).
    pub fn try_new_with_capacity(slots: usize) -> Result<Self, AllocError> {
        if !slots.is_power_of_two()
            || !(FAST_PATH_DELACK_MIN_SLOTS..=FAST_PATH_DELACK_MAX_SLOTS).contains(&slots)
        {
            return Err(AllocError::InvalidCapacity);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(slots)
            .map_err(|_| AllocError::OutOfMemory)?;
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

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.mask + 1
    }

    #[inline(always)]
    pub fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline(always)]
    pub fn earliest_deadline(&self) -> Option<Instant> {
        if self.live_count == 0 {
            return None;
        }
        if self.min_dirty.get() {
            self.recompute_min();
        }
        Some(self.min_due_at.get())
    }

    /// Whether at least one live delayed ACK is due at or before `now`.
    /// Exits in O(1) without rescanning when `now` has not yet reached the
    /// cached lower bound `min_due_at`.
    #[inline(always)]
    pub fn has_due(&self, now: Instant) -> bool {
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
    pub fn retire(&mut self, slot: u16) {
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
                // O(1) lazy invalidation: keep `min_due_at` as a valid lower
                // bound on all remaining live entries and rescan only when
                // `earliest_deadline()` or an overdue `pop_due()` needs it.
                self.min_slot.set(FAST_PATH_NONE_U16);
                self.min_dirty.set(true);
            }
        }
    }

    #[inline]
    pub fn arm(&mut self, core_slot: u32, due_at: Instant, mut on_evict: impl FnMut(u32)) -> u16 {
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
            let evicted = self.entries[idx].core_slot;
            on_evict(evicted);
        }
        self.entries[idx] = DelayedAckEntry { due_at, core_slot };
        self.live_bitmap[word] |= bit;
        self.live_count += 1;
        self.tail = self.tail.wrapping_add(1);
        let cur_min = self.min_due_at.get();
        if self.live_count == 1
            || due_at < cur_min
            || (self.min_dirty.get() && due_at == cur_min)
        {
            self.min_due_at.set(due_at);
            self.min_slot.set(idx as u16);
            self.min_dirty.set(false);
        }
        idx as u16
    }

    #[inline(always)]
    pub fn pop_due(&mut self, now: Instant) -> Option<(u32, u16)> {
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

/// Lazily allocated wrapper around [`FastPathDelayedAckRing`] occupying zero heap
/// bytes until the first delayed ACK is armed.
pub struct LazyFastPathDelayedAckRing {
    slots: usize,
    inner: Option<Box<FastPathDelayedAckRing>>,
}

impl LazyFastPathDelayedAckRing {
    pub fn new(slots: usize) -> Result<Self, AllocError> {
        if !slots.is_power_of_two()
            || !(FAST_PATH_DELACK_MIN_SLOTS..=FAST_PATH_DELACK_MAX_SLOTS).contains(&slots)
        {
            return Err(AllocError::InvalidCapacity);
        }
        Ok(Self { slots, inner: None })
    }

    pub fn for_connections(max_connections: usize) -> Self {
        let slots = max_connections
            .checked_next_power_of_two()
            .unwrap_or(FAST_PATH_DELACK_MAX_SLOTS)
            .clamp(FAST_PATH_DELACK_MIN_SLOTS, FAST_PATH_DELACK_MAX_SLOTS);
        Self { slots, inner: None }
    }

    #[inline(always)]
    pub fn is_allocated(&self) -> bool {
        self.inner.is_some()
    }

    #[inline(always)]
    pub fn live_count(&self) -> usize {
        self.inner.as_deref().map_or(0, FastPathDelayedAckRing::live_count)
    }

    #[inline(always)]
    pub fn earliest_deadline(&self) -> Option<Instant> {
        self.inner
            .as_deref()
            .and_then(FastPathDelayedAckRing::earliest_deadline)
    }

    #[inline(always)]
    pub fn has_due(&self, now: Instant) -> bool {
        self.inner
            .as_deref()
            .is_some_and(|ring| ring.has_due(now))
    }

    #[inline(always)]
    pub fn as_ref(&self) -> Option<&FastPathDelayedAckRing> {
        self.inner.as_deref()
    }

    #[inline(always)]
    pub fn as_mut(&mut self) -> Option<&mut FastPathDelayedAckRing> {
        self.inner.as_deref_mut()
    }

    #[inline]
    pub fn get_or_init(&mut self) -> Result<&mut FastPathDelayedAckRing, AllocError> {
        if self.inner.is_none() {
            self.init_cold()?;
        }
        Ok(self.inner.as_deref_mut().expect("initialized above"))
    }

    #[cold]
    #[inline(never)]
    fn init_cold(&mut self) -> Result<(), AllocError> {
        let ring = FastPathDelayedAckRing::try_new_with_capacity(self.slots)?;
        self.inner = Some(Box::new(ring));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn lazy_retire_defers_rescan_and_preserves_exact_ordering() {
        let mut ring = FastPathDelayedAckRing::try_new_with_capacity(64).unwrap();
        let s1 = ring.arm(1, 100, |_| panic!("unexpected eviction"));
        let s2 = ring.arm(2, 200, |_| panic!("unexpected eviction"));
        let s3 = ring.arm(3, 150, |_| panic!("unexpected eviction"));
        assert!(!ring.min_dirty.get());
        assert_eq!(ring.earliest_deadline(), Some(100));

        // Retiring the current minimum marks dirty in O(1) while retaining 100 as lower bound.
        ring.retire(s1);
        assert!(ring.min_dirty.get());
        assert_eq!(ring.min_slot.get(), FAST_PATH_NONE_U16);
        assert_eq!(ring.min_due_at.get(), 100);

        // `pop_due` and `has_due` below lower bound 100 exit in O(1) WITHOUT clearing `min_dirty`.
        assert!(!ring.has_due(99));
        assert_eq!(ring.pop_due(99), None);
        assert!(ring.min_dirty.get());

        // `arm` with a deadline <= cached lower bound heals `min_dirty` in O(1) without scanning.
        let s4 = ring.arm(4, 100, |_| panic!("unexpected eviction"));
        assert!(!ring.min_dirty.get());
        assert_eq!(ring.min_slot.get(), s4);
        assert_eq!(ring.earliest_deadline(), Some(100));

        // Retire s4 -> dirty again with lower bound 100; `pop_due(120)` rescans to 150 and returns None.
        ring.retire(s4);
        assert!(ring.min_dirty.get());
        assert_eq!(ring.pop_due(120), None);
        assert!(!ring.min_dirty.get());
        assert_eq!(ring.earliest_deadline(), Some(150));

        // `pop_due(150)` pops s3 (150) and marks dirty lazily; retiring s2 resets cleanly to empty.
        assert_eq!(ring.pop_due(150), Some((3, s3)));
        assert!(ring.min_dirty.get());
        assert_eq!(ring.live_count(), 1);
        ring.retire(s2);
        assert_eq!(ring.live_count(), 0);
        assert!(!ring.min_dirty.get());
        assert_eq!(ring.min_due_at.get(), Instant::MAX);
        assert_eq!(ring.min_slot.get(), FAST_PATH_NONE_U16);
        assert_eq!(ring.earliest_deadline(), None);
        assert!(!ring.has_due(Instant::MAX));

        // Instant::MAX deadline edge case.
        let smax = ring.arm(99, Instant::MAX, |_| panic!("unexpected eviction"));
        assert_eq!(ring.earliest_deadline(), Some(Instant::MAX));
        assert!(ring.has_due(Instant::MAX));
        assert_eq!(ring.pop_due(Instant::MAX), Some((99, smax)));
        assert_eq!(ring.earliest_deadline(), None);
    }

    #[test]
    fn lazy_ring_matches_oracle_under_interleaved_arms_retires_evictions_and_pops() {
        let mut ring = FastPathDelayedAckRing::try_new_with_capacity(64).unwrap();
        let mut oracle: HashMap<u16, (u32, Instant)> = HashMap::new();
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0..3000u32 {
            let op = next_u64() % 10;
            match op {
                0..=4 => {
                    // Arm new entry (may evict oldest slot on wraparound).
                    let due = 1_000 + (next_u64() % 500);
                    let mut evicted = None;
                    let slot = ring.arm(step, due, |old_cs| {
                        evicted = Some(old_cs);
                    });
                    if let Some((old_cs, _)) = oracle.insert(slot, (step, due)) {
                        assert_eq!(evicted, Some(old_cs));
                    } else {
                        assert_eq!(evicted, None);
                    }
                }
                5..=6 => {
                    // Retire a live slot (often the current minimum to stress dirty transitions).
                    let target = if next_u64() & 1 == 0 {
                        oracle
                            .iter()
                            .min_by_key(|&(_, &(_, due))| due)
                            .map(|(&slot, _)| slot)
                    } else {
                        oracle.keys().next().copied()
                    };
                    if let Some(slot) = target {
                        ring.retire(slot);
                        oracle.remove(&slot);
                    }
                }
                7 => {
                    // Query `earliest_deadline()` and compare to exact oracle minimum.
                    let expected = oracle.values().map(|&(_, due)| due).min();
                    assert_eq!(ring.earliest_deadline(), expected);
                }
                _ => {
                    // Query `has_due(now)` and drain all due entries via `pop_due(now)`.
                    let now = 1_000 + (next_u64() % 600);
                    let expected_due = oracle.values().any(|&(_, due)| due <= now);
                    assert_eq!(ring.has_due(now), expected_due);
                    let mut prev_due = 0u64;
                    while let Some((cs, slot)) = ring.pop_due(now) {
                        let (exp_cs, due) = oracle.remove(&slot).expect("popped slot must be live");
                        assert_eq!(cs, exp_cs);
                        assert!(due <= now);
                        assert!(due >= prev_due, "pop_due must pop in non-decreasing deadline order");
                        prev_due = due;
                    }
                    assert!(
                        oracle.values().all(|&(_, due)| due > now),
                        "all remaining entries must have due > now"
                    );
                }
            }
            assert_eq!(ring.live_count(), oracle.len());
        }

        // Drain everything and verify clean empty reset.
        while let Some((cs, slot)) = ring.pop_due(Instant::MAX) {
            let (exp_cs, _) = oracle.remove(&slot).unwrap();
            assert_eq!(cs, exp_cs);
        }
        assert!(oracle.is_empty());
        assert_eq!(ring.live_count(), 0);
        assert_eq!(ring.earliest_deadline(), None);
        assert!(!ring.min_dirty.get());
    }
}
