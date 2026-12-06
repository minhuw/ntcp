//! 4-way 64-byte-aligned SIMD-friendly hash table for the RPC fast path.
//!
//! Replaces `TupleTable::hints` (eliminating its `u16` truncation above 32,768
//! connections and SipHash fallback) when hardware `rte_flow` MARK is absent.
//!
//! Each [`RpcDemuxBucket`] occupies one 64-byte cache line with four packed
//! 64-bit `(peer_ipv4_be, wire_ports)` keys at bytes `0..32`, four `u32` slot
//! indices at `32..48`, and four `u32` effective hashes at `48..64`.
//!
//! Occupied lanes within each bucket are compacted into `0..count` so that
//! `slots[3] == RPC_DEMUX_EMPTY` is an O(1) probe-chain terminator. Deletion
//! uses bucket-level backward-shift compaction (zero tombstones).

use alloc::vec::Vec;

use crate::rpc_fast::RpcDemuxKey;

/// Sentinel slot value for an unoccupied lane in [`RpcDemuxBucket`].
pub const RPC_DEMUX_EMPTY: u32 = u32::MAX;

/// Default keyed fallback seed for standalone [`RpcDemuxTable::new`] tables.
const DEFAULT_SEED: u64 = 0x243f_6a88_85a3_08d3;

/// Multiplicative constant for 128-bit folded fallback hashing.
const MIX_MUL: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;

/// Upper bound on bucket linear-probe steps for a single operation.
const MAX_PROBE_BUCKETS: usize = 64;

/// One 64-byte cache-line-aligned 4-way associative bucket.
///
/// Each lane stores a packed 8-byte `(peer_ipv4_be, wire_ports)` key, a 4-byte
/// `u32` connection slot index (`RPC_DEMUX_EMPTY` when unoccupied), and a
/// 4-byte hash tag for fast filtering / linear-probe chaining.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct RpcDemuxBucket {
    pub keys: [u64; 4],
    pub slots: [u32; 4],
    pub hashes: [u32; 4],
}

impl Default for RpcDemuxBucket {
    fn default() -> Self {
        Self {
            keys: [0; 4],
            slots: [RPC_DEMUX_EMPTY; 4],
            hashes: [0; 4],
        }
    }
}

impl RpcDemuxBucket {
    /// Count of occupied lanes (valid because occupied lanes are compacted in `0..count`).
    #[inline(always)]
    fn occupied_count(&self) -> usize {
        if self.slots[3] != RPC_DEMUX_EMPTY {
            4
        } else if self.slots[2] != RPC_DEMUX_EMPTY {
            3
        } else if self.slots[1] != RPC_DEMUX_EMPTY {
            2
        } else if self.slots[0] != RPC_DEMUX_EMPTY {
            1
        } else {
            0
        }
    }

    /// True if all four lanes are occupied.
    #[inline(always)]
    fn is_full(&self) -> bool {
        self.slots[3] != RPC_DEMUX_EMPTY
    }

    /// Remove `lane` and shift the last occupied lane into `lane` to keep
    /// occupied lanes compacted in `0..new_count`. Returns whether the bucket
    /// was full before removal.
    #[inline(always)]
    fn remove_compact(&mut self, lane: usize) -> bool {
        let count = self.occupied_count();
        debug_assert!(lane < count);
        let last = count - 1;
        if lane != last {
            self.keys[lane] = self.keys[last];
            self.slots[lane] = self.slots[last];
            self.hashes[lane] = self.hashes[last];
        }
        self.keys[last] = 0;
        self.slots[last] = RPC_DEMUX_EMPTY;
        self.hashes[last] = 0;
        count == 4
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<RpcDemuxBucket>() == 64);
    assert!(align_of::<RpcDemuxBucket>() == 64);
    assert!(offset_of!(RpcDemuxBucket, keys) == 0);
    assert!(offset_of!(RpcDemuxBucket, slots) == 32);
    assert!(offset_of!(RpcDemuxBucket, hashes) == 48);
};

/// Prefetch a cache line for reading into L1D (`T0`). No-op on non-x86_64.
#[inline(always)]
pub(crate) fn prefetch_read_t0(ptr: *const i8) {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
        // SAFETY: `_mm_prefetch` is an architectural hint that never faults
        // even on invalid addresses, and callers only pass in-bounds slab pointers.
        unsafe {
            _mm_prefetch(ptr, _MM_HINT_T0);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = ptr;
    }
}

/// Compare `key_u64` against all 4 64-bit keys in a 64-byte-aligned bucket,
/// returning a 4-bit mask where bit `i` is set iff `keys[i] == key_u64`.
#[inline(always)]
fn match_keys_4(keys: &[u64; 4], key_u64: u64) -> u32 {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use core::arch::x86_64::{
            __m256i, _mm256_castsi256_pd, _mm256_cmpeq_epi64, _mm256_load_si256,
            _mm256_movemask_pd, _mm256_set1_epi64x,
        };
        // SAFETY: `RpcDemuxBucket` is `align(64)` with `keys` at offset 0 (32 B).
        unsafe {
            let needle = _mm256_set1_epi64x(key_u64 as i64);
            let lanes = _mm256_load_si256(keys.as_ptr().cast::<__m256i>());
            let eq = _mm256_cmpeq_epi64(needle, lanes);
            _mm256_movemask_pd(_mm256_castsi256_pd(eq)) as u32
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        u32::from(keys[0] == key_u64)
            | (u32::from(keys[1] == key_u64) << 1)
            | (u32::from(keys[2] == key_u64) << 2)
            | (u32::from(keys[3] == key_u64) << 3)
    }
}

/// Fast keyed 32-bit hash fallback for `RpcDemuxKey` when NIC `rss_hash == 0`.
#[inline(always)]
fn mix_fallback_hash(key_u64: u64, seed: u64) -> u32 {
    let x = key_u64 ^ seed;
    let prod = u128::from(x).wrapping_mul(MIX_MUL);
    let folded = (prod as u64) ^ ((prod >> 64) as u64);
    let h = (folded ^ (folded >> 32)) as u32;
    // Keep non-zero so stored hash tags are cleanly distinguished from empty 0.
    if h == 0 { 1 } else { h }
}

/// 4-way SIMD-probeable hash table mapping `(peer_ipv4_be, wire_ports)` to
/// `HotRpcConn` slot index.
#[derive(Debug)]
pub struct RpcDemuxTable {
    buckets: Vec<RpcDemuxBucket>,
    mask: usize,
    seed: u64,
    len: usize,
}

impl Default for RpcDemuxTable {
    fn default() -> Self {
        Self {
            buckets: Vec::new(),
            mask: 0,
            seed: DEFAULT_SEED,
            len: 0,
        }
    }
}

impl RpcDemuxTable {
    pub fn new(min_entries: usize) -> Self {
        if min_entries == 0 {
            return Self::default();
        }
        let bucket_count = min_entries.div_ceil(4).next_power_of_two();
        let mut buckets = Vec::with_capacity(bucket_count);
        buckets.resize(bucket_count, RpcDemuxBucket::default());
        Self {
            buckets,
            mask: bucket_count - 1,
            seed: DEFAULT_SEED,
            len: 0,
        }
    }

    /// Fallible preallocation for `Endpoint` construction (respects OOM tests).
    pub(crate) fn try_new(min_entries: usize, seed: u64) -> Result<Self, crate::Error> {
        let seed = if seed == 0 { DEFAULT_SEED } else { seed };
        if min_entries == 0 {
            return Ok(Self {
                buckets: Vec::new(),
                mask: 0,
                seed,
                len: 0,
            });
        }
        let bucket_count = min_entries
            .div_ceil(4)
            .checked_next_power_of_two()
            .ok_or(crate::Error::NoMemory)?;
        let mut buckets = Vec::new();
        buckets
            .try_reserve_exact(bucket_count)
            .map_err(|_| crate::Error::NoMemory)?;
        buckets.resize(bucket_count, RpcDemuxBucket::default());
        Ok(Self {
            buckets,
            mask: bucket_count - 1,
            seed,
            len: 0,
        })
    }

    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    #[inline]
    pub fn mask(&self) -> usize {
        self.mask
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    fn effective_hash(&self, hash: u32, key_u64: u64) -> u32 {
        if hash != 0 {
            hash
        } else {
            mix_fallback_hash(key_u64, self.seed)
        }
    }

    /// Prefetch the home bucket for `(hash, key)` into L1D (`T0`).
    #[inline(always)]
    pub fn prefetch_bucket(&self, hash: u32, key: RpcDemuxKey) {
        let count = self.buckets.len();
        if count == 0 {
            return;
        }
        let eff_hash = self.effective_hash(hash, key.as_u64());
        let home = (eff_hash as usize) & (count - 1);
        prefetch_read_t0((&raw const self.buckets[home]).cast::<i8>());
    }

    /// Look up `key` using `hash` (or keyed fallback hash when `hash == 0`).
    #[inline(always)]
    pub fn lookup(&self, hash: u32, key: RpcDemuxKey) -> Option<u32> {
        let count = self.buckets.len();
        if count == 0 {
            return None;
        }
        let key_u64 = key.as_u64();
        let eff_hash = self.effective_hash(hash, key_u64);
        let home = (eff_hash as usize) & (count - 1);
        let bucket = &self.buckets[home];
        let m = match_keys_4(&bucket.keys, key_u64);
        if m != 0 {
            // Occupied lanes are compacted into `0..used`, so the lowest
            // matching lane is guaranteed to be the occupied match if present
            // (even when `key_u64 == 0`).
            let lane = m.trailing_zeros() as usize;
            let slot = bucket.slots[lane];
            if slot != RPC_DEMUX_EMPTY {
                return Some(slot);
            }
        }
        if !bucket.is_full() {
            return None;
        }
        self.lookup_overflow(home, key_u64)
    }

    #[cold]
    #[inline(never)]
    fn lookup_overflow(&self, home: usize, key_u64: u64) -> Option<u32> {
        let count = self.buckets.len();
        let mask = count - 1;
        let max_steps = count.min(MAX_PROBE_BUCKETS);
        for step in 1..max_steps {
            let bucket = &self.buckets[(home + step) & mask];
            let m = match_keys_4(&bucket.keys, key_u64);
            if m != 0 {
                let lane = m.trailing_zeros() as usize;
                let slot = bucket.slots[lane];
                if slot != RPC_DEMUX_EMPTY {
                    return Some(slot);
                }
            }
            if !bucket.is_full() {
                return None;
            }
        }
        None
    }

    /// Insert or update `(key -> slot)` using `hash` (or keyed fallback when
    /// `hash == 0`). Automatically grows when load exceeds 75% (fallible on OOM).
    #[inline]
    pub fn insert(&mut self, hash: u32, key: RpcDemuxKey, slot: u32) -> bool {
        if slot == RPC_DEMUX_EMPTY {
            return false;
        }
        let key_u64 = key.as_u64();
        let eff_hash = self.effective_hash(hash, key_u64);

        if self.buckets.is_empty() && !self.grow_to(4) {
            return false;
        }

        // Fast path: update existing entry in-place if already present.
        if self.update_existing(eff_hash, key_u64, slot) {
            return true;
        }

        // Maintain <= 75% load factor (for Endpoint, preallocated at <= 50%,
        // so this branch is never taken on runtime inserts).
        let capacity = self.buckets.len() * 4;
        if self.len.saturating_mul(4) >= capacity.saturating_mul(3) {
            let new_buckets = self.buckets.len().saturating_mul(2).max(4);
            if !self.grow_to(new_buckets) {
                return false;
            }
        }

        if self.insert_fresh(eff_hash, key_u64, slot) {
            return true;
        }

        // Probe window saturated; attempt one grow + rehash.
        let new_buckets = self.buckets.len().saturating_mul(2).max(4);
        if !self.grow_to(new_buckets) {
            return false;
        }
        self.insert_fresh(eff_hash, key_u64, slot)
    }

    fn update_existing(&mut self, eff_hash: u32, key_u64: u64, slot: u32) -> bool {
        let count = self.buckets.len();
        let home = (eff_hash as usize) & self.mask;
        let max_steps = count.min(MAX_PROBE_BUCKETS);
        for step in 0..max_steps {
            let bucket = &mut self.buckets[(home + step) & self.mask];
            let mut m = match_keys_4(&bucket.keys, key_u64);
            while m != 0 {
                let lane = m.trailing_zeros() as usize;
                if bucket.slots[lane] != RPC_DEMUX_EMPTY {
                    bucket.slots[lane] = slot;
                    bucket.hashes[lane] = eff_hash;
                    return true;
                }
                m &= m - 1;
            }
            if !bucket.is_full() {
                return false;
            }
        }
        false
    }

    fn insert_fresh(&mut self, eff_hash: u32, key_u64: u64, slot: u32) -> bool {
        let count = self.buckets.len();
        let home = (eff_hash as usize) & self.mask;
        let max_steps = count.min(MAX_PROBE_BUCKETS);
        for step in 0..max_steps {
            let bucket = &mut self.buckets[(home + step) & self.mask];
            let used = bucket.occupied_count();
            if used < 4 {
                bucket.keys[used] = key_u64;
                bucket.slots[used] = slot;
                bucket.hashes[used] = eff_hash;
                self.len += 1;
                return true;
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn grow_to(&mut self, new_bucket_count: usize) -> bool {
        let Some(new_bucket_count) = new_bucket_count.checked_next_power_of_two() else {
            return false;
        };
        let mut new_buckets = Vec::new();
        if new_buckets.try_reserve_exact(new_bucket_count).is_err() {
            return false;
        }
        new_buckets.resize(new_bucket_count, RpcDemuxBucket::default());
        let new_mask = new_bucket_count - 1;
        let max_steps = new_bucket_count.min(MAX_PROBE_BUCKETS);

        for old_bucket in &self.buckets {
            let used = old_bucket.occupied_count();
            for lane in 0..used {
                let key_u64 = old_bucket.keys[lane];
                let slot = old_bucket.slots[lane];
                let eff_hash = old_bucket.hashes[lane];
                let home = (eff_hash as usize) & new_mask;
                let mut placed = false;
                for step in 0..max_steps {
                    let dst = &mut new_buckets[(home + step) & new_mask];
                    let dst_used = dst.occupied_count();
                    if dst_used < 4 {
                        dst.keys[dst_used] = key_u64;
                        dst.slots[dst_used] = slot;
                        dst.hashes[dst_used] = eff_hash;
                        placed = true;
                        break;
                    }
                }
                if !placed {
                    return false;
                }
            }
        }

        self.buckets = new_buckets;
        self.mask = new_mask;
        true
    }

    /// Remove `key` using zero-tombstone bucket-level backward-shift compaction.
    #[inline]
    pub fn remove(&mut self, hash: u32, key: RpcDemuxKey) -> bool {
        let count = self.buckets.len();
        if count == 0 {
            return false;
        }
        let key_u64 = key.as_u64();
        let eff_hash = self.effective_hash(hash, key_u64);
        let home = (eff_hash as usize) & self.mask;
        let max_steps = count.min(MAX_PROBE_BUCKETS);

        let mut found_bucket = None;
        let mut found_lane = 0usize;
        for step in 0..max_steps {
            let b = (home + step) & self.mask;
            let bucket = &self.buckets[b];
            let mut m = match_keys_4(&bucket.keys, key_u64);
            while m != 0 {
                let lane = m.trailing_zeros() as usize;
                if bucket.slots[lane] != RPC_DEMUX_EMPTY {
                    found_bucket = Some(b);
                    found_lane = lane;
                    break;
                }
                m &= m - 1;
            }
            if found_bucket.is_some() {
                break;
            }
            if !bucket.is_full() {
                return false;
            }
        }

        let Some(mut hole) = found_bucket else {
            return false;
        };
        let was_full = self.buckets[hole].remove_compact(found_lane);
        self.len -= 1;

        if !was_full || count == 1 {
            return true;
        }

        // Backward-shift compaction: pull any overflowed entry whose probe path
        // crosses `hole` back into `hole`'s empty lane 3, preserving the exact
        // invariant that every bucket between any entry's home and current
        // position is full (zero tombstones).
        let mask = self.mask;
        let mut cur = (hole + 1) & mask;
        while cur != hole {
            let cur_used = self.buckets[cur].occupied_count();
            let mut candidate = None;
            for lane in 0..cur_used {
                let entry_home = (self.buckets[cur].hashes[lane] as usize) & mask;
                let dist_to_hole = hole.wrapping_sub(entry_home) & mask;
                let dist_to_cur = cur.wrapping_sub(entry_home) & mask;
                if dist_to_hole < dist_to_cur {
                    candidate = Some(lane);
                    break;
                }
            }
            if let Some(lane) = candidate {
                let moved_key = self.buckets[cur].keys[lane];
                let moved_slot = self.buckets[cur].slots[lane];
                let moved_hash = self.buckets[cur].hashes[lane];
                let cur_was_full = self.buckets[cur].remove_compact(lane);
                let dst = &mut self.buckets[hole];
                debug_assert_eq!(dst.occupied_count(), 3);
                dst.keys[3] = moved_key;
                dst.slots[3] = moved_slot;
                dst.hashes[3] = moved_hash;
                if !cur_was_full {
                    break;
                }
                hole = cur;
                cur = (cur + 1) & mask;
            } else {
                if cur_used < 4 {
                    break;
                }
                cur = (cur + 1) & mask;
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ip: u32, local_port: u16, remote_port: u16) -> RpcDemuxKey {
        RpcDemuxKey {
            peer_ipv4_be: ip.to_be(),
            wire_ports: (u32::from(local_port) << 16) | u32::from(remote_port),
        }
    }

    #[test]
    fn empty_table_lookup_and_remove_return_none() {
        let mut table = RpcDemuxTable::default();
        let k = key(0x0a00_0001, 8080, 40000);
        assert_eq!(table.lookup(0, k), None);
        assert_eq!(table.lookup(12345, k), None);
        assert!(!table.remove(0, k));
        assert!(table.is_empty());
    }

    #[test]
    fn insert_lookup_update_remove_with_explicit_and_fallback_hash() {
        let mut table = RpcDemuxTable::new(16);
        let k1 = key(0x0a00_0001, 8080, 40001);
        let k2 = key(0x0a00_0002, 8080, 40002);
        let k_zero = RpcDemuxKey::default();

        // Prefetching an empty or populated table must never fault.
        RpcDemuxTable::default().prefetch_bucket(0, k1);
        table.prefetch_bucket(0xdead_beef, k1);
        table.prefetch_bucket(0, k2);

        assert!(table.insert(0xdead_beef, k1, 7));
        assert!(table.insert(0, k2, 42));
        assert!(table.insert(0, k_zero, 99));
        assert_eq!(table.len(), 3);

        assert_eq!(table.lookup(0xdead_beef, k1), Some(7));
        assert_eq!(table.lookup(0, k2), Some(42));
        assert_eq!(table.lookup(0, k_zero), Some(99));

        // Update existing key in-place without duplicating.
        assert!(table.insert(0xdead_beef, k1, 77));
        assert_eq!(table.len(), 3);
        assert_eq!(table.lookup(0xdead_beef, k1), Some(77));

        // Sentinel slot value is rejected.
        assert!(!table.insert(0, key(0x0a00_0003, 80, 1), RPC_DEMUX_EMPTY));

        assert!(table.remove(0xdead_beef, k1));
        assert_eq!(table.lookup(0xdead_beef, k1), None);
        assert_eq!(table.lookup(0, k2), Some(42));
        assert_eq!(table.lookup(0, k_zero), Some(99));
        assert_eq!(table.len(), 2);

        assert!(table.remove(0, k_zero));
        assert_eq!(table.lookup(0, k_zero), None);
        assert!(table.remove(0, k2));
        assert!(table.is_empty());
    }

    #[test]
    fn four_way_bucket_overflow_and_backward_shift_delete_preserve_probe_chain() {
        // 8 buckets (32 lanes). Force 10 entries to collide on the exact same
        // home bucket (hash = 5) so they spill across buckets 5, 6, 7.
        let mut table = RpcDemuxTable::new(32);
        assert_eq!(table.bucket_count(), 8);

        let keys: Vec<RpcDemuxKey> = (0..10u16)
            .map(|i| key(0x0a00_0001 + u32::from(i), 8080, 50000 + i))
            .collect();
        for (i, &k) in keys.iter().enumerate() {
            assert!(table.insert(5, k, i as u32));
        }
        assert_eq!(table.len(), 10);

        // Delete entries from the front/middle of the collision chain; every
        // remaining entry in the overflow buckets must still be found!
        for &rm in &[0usize, 1, 2, 3, 5, 7] {
            assert!(table.remove(5, keys[rm]), "failed removing {rm}");
            assert_eq!(table.lookup(5, keys[rm]), None);
            for (i, &k) in keys.iter().enumerate() {
                let removed = [0, 1, 2, 3, 5, 7]
                    .iter()
                    .take_while(|&&x| x != rm)
                    .any(|&x| x == i)
                    || i == rm;
                let expected = (!removed).then_some(i as u32);
                assert_eq!(
                    table.lookup(5, k),
                    expected,
                    "after removing {rm}, lookup of {i} broke"
                );
            }
        }

        // Also test wrap-around collision at the last bucket (hash = 7 -> wraps to 0, 1).
        let wrap_keys: Vec<RpcDemuxKey> = (0..9u16)
            .map(|i| key(0x0b00_0001 + u32::from(i), 9090, 60000 + i))
            .collect();
        for (i, &k) in wrap_keys.iter().enumerate() {
            assert!(table.insert(7, k, 100 + i as u32));
        }
        assert!(table.remove(7, wrap_keys[0]));
        assert!(table.remove(7, wrap_keys[4]));
        for (i, &k) in wrap_keys.iter().enumerate() {
            let expected = (i != 0 && i != 4).then_some(100 + i as u32);
            assert_eq!(table.lookup(7, k), expected);
        }
    }

    #[test]
    fn high_churn_and_rehash_keep_zero_tombstones_and_exact_results() {
        let mut table = RpcDemuxTable::new(8);
        // Trigger multiple rehashes with 200 live entries, then churn.
        for i in 0..200u32 {
            let k = key(0x0a01_0000 + i, 8000, 10000 + i as u16);
            assert!(table.insert(0, k, i));
        }
        assert_eq!(table.len(), 200);
        for i in 0..200u32 {
            let k = key(0x0a01_0000 + i, 8000, 10000 + i as u16);
            assert_eq!(table.lookup(0, k), Some(i));
        }
        // Remove evens, keep odds, then reinsert new entries.
        for i in (0..200u32).step_by(2) {
            let k = key(0x0a01_0000 + i, 8000, 10000 + i as u16);
            assert!(table.remove(0, k));
        }
        assert_eq!(table.len(), 100);
        for i in 0..200u32 {
            let k = key(0x0a01_0000 + i, 8000, 10000 + i as u16);
            assert_eq!(table.lookup(0, k), (i % 2 == 1).then_some(i));
        }
    }
}
