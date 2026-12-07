// SPDX-License-Identifier: MIT
//! Configurable O(1) earliest-deadline delayed-ACK ring (`RpcDelayedAckRing`)
//! and lazy wrapper (`LazyRpcDelayedAckRing`).

use crate::AllocError;
use ntcp::{Instant, RPC_NONE_U16};

/// Minimum configurable slot capacity in [`RpcDelayedAckRing`].
pub const RPC_DELACK_MIN_SLOTS: usize = 64;
/// Maximum (and default) slot capacity in [`RpcDelayedAckRing`] (`256 B` bitmap).
pub const RPC_DELACK_MAX_SLOTS: usize = 2048;
const RPC_DELACK_BITMAP_WORDS: usize = RPC_DELACK_MAX_SLOTS / 64;

const _: () = {
    assert!(RPC_DELACK_MIN_SLOTS.is_power_of_two());
    assert!(RPC_DELACK_MAX_SLOTS.is_power_of_two());
    assert!(RPC_DELACK_MAX_SLOTS < RPC_NONE_U16 as usize);
    assert!(RPC_DELACK_BITMAP_WORDS * 8 == 256);
};

#[derive(Clone, Copy, Debug, Default)]
struct DelayedAckEntry {
    due_at: Instant,
    core_slot: u32,
}

/// Up to 2,048-slot per-connection delayed-ACK tracker with a 256 B L1D live
/// bitmap and cached O(1) earliest-deadline tracking (`min_due_at` / `min_slot`).
/// Each unreplied fast-RX connection records its own exact `due_at` from
/// `Endpoint::rpc_delayed_ack_us(slot)`, preventing head-of-line blocking
/// across heterogeneous adaptive ATOs.
pub struct RpcDelayedAckRing {
    live_bitmap: [u64; RPC_DELACK_BITMAP_WORDS],
    entries: Box<[DelayedAckEntry]>,
    mask: usize,
    bitmap_words: usize,
    tail: usize,
    live_count: usize,
    min_due_at: Instant,
    min_slot: u16,
}

impl RpcDelayedAckRing {
    /// Allocate a full 2,048-slot ring (matching `ntcp-native`).
    pub fn try_new() -> Result<Self, AllocError> {
        Self::try_new_with_capacity(RPC_DELACK_MAX_SLOTS)
    }

    /// Allocate a ring with configurable power-of-two `slots` (`64..=2048`).
    pub fn try_new_with_capacity(slots: usize) -> Result<Self, AllocError> {
        if !slots.is_power_of_two()
            || !(RPC_DELACK_MIN_SLOTS..=RPC_DELACK_MAX_SLOTS).contains(&slots)
        {
            return Err(AllocError::InvalidCapacity);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(slots)
            .map_err(|_| AllocError::OutOfMemory)?;
        entries.resize(slots, DelayedAckEntry::default());
        Ok(Self {
            live_bitmap: [0; RPC_DELACK_BITMAP_WORDS],
            entries: entries.into_boxed_slice(),
            mask: slots - 1,
            bitmap_words: slots / 64,
            tail: 0,
            live_count: 0,
            min_due_at: Instant::MAX,
            min_slot: RPC_NONE_U16,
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
        (self.live_count != 0).then_some(self.min_due_at)
    }

    #[cold]
    #[inline(never)]
    fn recompute_min(&mut self) {
        let mut best_due = Instant::MAX;
        let mut best_slot = RPC_NONE_U16;
        for (word_idx, &word_val) in self.live_bitmap[..self.bitmap_words].iter().enumerate() {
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
    pub fn retire(&mut self, slot: u16) {
        let idx = usize::from(slot);
        debug_assert!(idx <= self.mask);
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
    pub fn arm(&mut self, core_slot: u32, due_at: Instant, mut on_evict: impl FnMut(u32)) -> u16 {
        let idx = self.tail & self.mask;
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        let mut evicted_min = false;
        if (self.live_bitmap[word] & bit) != 0 {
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
    pub fn pop_due(&mut self, now: Instant) -> Option<(u32, u16)> {
        if self.live_count == 0 || now < self.min_due_at {
            return None;
        }
        let slot = self.min_slot;
        let core_slot = self.entries[usize::from(slot)].core_slot;
        self.retire(slot);
        Some((core_slot, slot))
    }
}

/// Lazily allocated wrapper around [`RpcDelayedAckRing`] occupying zero heap
/// bytes until the first delayed ACK is armed.
pub struct LazyRpcDelayedAckRing {
    slots: usize,
    inner: Option<Box<RpcDelayedAckRing>>,
}

impl LazyRpcDelayedAckRing {
    pub fn new(slots: usize) -> Result<Self, AllocError> {
        if !slots.is_power_of_two()
            || !(RPC_DELACK_MIN_SLOTS..=RPC_DELACK_MAX_SLOTS).contains(&slots)
        {
            return Err(AllocError::InvalidCapacity);
        }
        Ok(Self { slots, inner: None })
    }

    pub fn for_connections(max_connections: usize) -> Self {
        let slots = max_connections
            .checked_next_power_of_two()
            .unwrap_or(RPC_DELACK_MAX_SLOTS)
            .clamp(RPC_DELACK_MIN_SLOTS, RPC_DELACK_MAX_SLOTS);
        Self { slots, inner: None }
    }

    #[inline(always)]
    pub fn is_allocated(&self) -> bool {
        self.inner.is_some()
    }

    #[inline(always)]
    pub fn live_count(&self) -> usize {
        self.inner.as_deref().map_or(0, RpcDelayedAckRing::live_count)
    }

    #[inline(always)]
    pub fn earliest_deadline(&self) -> Option<Instant> {
        self.inner
            .as_deref()
            .and_then(RpcDelayedAckRing::earliest_deadline)
    }

    #[inline(always)]
    pub fn as_ref(&self) -> Option<&RpcDelayedAckRing> {
        self.inner.as_deref()
    }

    #[inline(always)]
    pub fn as_mut(&mut self) -> Option<&mut RpcDelayedAckRing> {
        self.inner.as_deref_mut()
    }

    #[inline]
    pub fn get_or_init(&mut self) -> Result<&mut RpcDelayedAckRing, AllocError> {
        if self.inner.is_none() {
            self.init_cold()?;
        }
        Ok(self.inner.as_deref_mut().expect("initialized above"))
    }

    #[cold]
    #[inline(never)]
    fn init_cold(&mut self) -> Result<(), AllocError> {
        let ring = RpcDelayedAckRing::try_new_with_capacity(self.slots)?;
        self.inner = Some(Box::new(ring));
        Ok(())
    }
}
