//! 4-way 64-byte-aligned SIMD-friendly hash table for the RPC fast path.
//!
//! Replaces `TupleTable::hints` (eliminating its `u16` truncation above 32,768
//! connections and SipHash fallback) when hardware `rte_flow` MARK is absent.
//!
//! Each [`FastPathDemuxBucket`] occupies one 64-byte cache line with four packed
//! 64-bit `(peer_ipv4_be, wire_ports)` keys at bytes `0..32`, four `u32` slot
//! indices at `32..48`, and four `u32` effective hashes at `48..64`.
//!
//! Occupied lanes within each bucket are compacted into `0..count` so that
//! `slots[3] == FAST_PATH_DEMUX_EMPTY` is an O(1) probe-chain terminator. Deletion
//! uses bucket-level backward-shift compaction (zero tombstones).

use alloc::vec::Vec;

use crate::fast_path::FastPathDemuxKey;

/// Sentinel slot value for an unoccupied lane in [`FastPathDemuxBucket`].
pub const FAST_PATH_DEMUX_EMPTY: u32 = u32::MAX;

/// Default keyed fallback seed for standalone [`FastPathDemuxTable::new`] tables.
const DEFAULT_SEED: u64 = 0x243f_6a88_85a3_08d3;

/// Multiplicative constant for 128-bit folded fallback hashing.
const MIX_MUL: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;

/// Upper bound on bucket linear-probe steps for a single operation.
const MAX_PROBE_BUCKETS: usize = 64;

/// One 64-byte cache-line-aligned 4-way associative bucket.
///
/// Each lane stores a packed 8-byte `(peer_ipv4_be, wire_ports)` key, a 4-byte
/// `u32` connection slot index (`FAST_PATH_DEMUX_EMPTY` when unoccupied), and a
/// 4-byte hash tag for fast filtering / linear-probe chaining.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct FastPathDemuxBucket {
    pub keys: [u64; 4],
    pub slots: [u32; 4],
    pub hashes: [u32; 4],
}

impl Default for FastPathDemuxBucket {
    fn default() -> Self {
        Self {
            keys: [0; 4],
            slots: [FAST_PATH_DEMUX_EMPTY; 4],
            hashes: [0; 4],
        }
    }
}

impl FastPathDemuxBucket {
    /// Count of occupied lanes (valid because occupied lanes are compacted in `0..count`).
    #[inline(always)]
    fn occupied_count(&self) -> usize {
        if self.slots[3] != FAST_PATH_DEMUX_EMPTY {
            4
        } else if self.slots[2] != FAST_PATH_DEMUX_EMPTY {
            3
        } else if self.slots[1] != FAST_PATH_DEMUX_EMPTY {
            2
        } else if self.slots[0] != FAST_PATH_DEMUX_EMPTY {
            1
        } else {
            0
        }
    }

    /// True if all four lanes are occupied.
    #[inline(always)]
    fn is_full(&self) -> bool {
        self.slots[3] != FAST_PATH_DEMUX_EMPTY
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
        self.slots[last] = FAST_PATH_DEMUX_EMPTY;
        self.hashes[last] = 0;
        count == 4
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<FastPathDemuxBucket>() == 64);
    assert!(align_of::<FastPathDemuxBucket>() == 64);
    assert!(offset_of!(FastPathDemuxBucket, keys) == 0);
    assert!(offset_of!(FastPathDemuxBucket, slots) == 32);
    assert!(offset_of!(FastPathDemuxBucket, hashes) == 48);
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
        // SAFETY: `FastPathDemuxBucket` is `align(64)` with `keys` at offset 0 (32 B).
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

/// Fast keyed 32-bit hash fallback for `FastPathDemuxKey` when NIC `rss_hash == 0`.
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
/// `HotFastPathConn` slot index.
#[derive(Debug)]
pub struct FastPathDemuxTable {
    buckets: Vec<FastPathDemuxBucket>,
    mask: usize,
    seed: u64,
    len: usize,
}

impl Default for FastPathDemuxTable {
    fn default() -> Self {
        Self {
            buckets: Vec::new(),
            mask: 0,
            seed: DEFAULT_SEED,
            len: 0,
        }
    }
}

impl FastPathDemuxTable {
    pub fn new(min_entries: usize) -> Self {
        if min_entries == 0 {
            return Self::default();
        }
        let bucket_count = min_entries.div_ceil(4).next_power_of_two();
        let mut buckets = Vec::with_capacity(bucket_count);
        buckets.resize(bucket_count, FastPathDemuxBucket::default());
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
        buckets.resize(bucket_count, FastPathDemuxBucket::default());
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
    pub fn prefetch_bucket(&self, hash: u32, key: FastPathDemuxKey) {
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
    pub fn lookup(&self, hash: u32, key: FastPathDemuxKey) -> Option<u32> {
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
            if slot != FAST_PATH_DEMUX_EMPTY {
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
                if slot != FAST_PATH_DEMUX_EMPTY {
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
    pub fn insert(&mut self, hash: u32, key: FastPathDemuxKey, slot: u32) -> bool {
        if slot == FAST_PATH_DEMUX_EMPTY {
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
                if bucket.slots[lane] != FAST_PATH_DEMUX_EMPTY {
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
        new_buckets.resize(new_bucket_count, FastPathDemuxBucket::default());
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
    pub fn remove(&mut self, hash: u32, key: FastPathDemuxKey) -> bool {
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
                if bucket.slots[lane] != FAST_PATH_DEMUX_EMPTY {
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

/// One 64-byte cache-line-aligned 4-way associative bucket for ordinary IPv4
/// TCP demux. Stores four packed 64-bit `(remote_ipv4_be, wire_ports)` keys at
/// bytes `0..32` for single-instruction AVX2 comparison, four `local_ipv4_be`
/// discriminators at `32..48` for multi-homed hosts, and four full `u32` slot
/// indices at `48..64` (eliminating `u16` truncation above 32,768 flows).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct Ipv4FlowBucket {
    keys: [u64; 4],
    local_ips: [u32; 4],
    slots: [u32; 4],
}

impl Default for Ipv4FlowBucket {
    fn default() -> Self {
        Self {
            keys: [0; 4],
            local_ips: [0; 4],
            slots: [FAST_PATH_DEMUX_EMPTY; 4],
        }
    }
}

impl Ipv4FlowBucket {
    #[inline(always)]
    fn occupied_count(&self) -> usize {
        if self.slots[3] != FAST_PATH_DEMUX_EMPTY {
            4
        } else if self.slots[2] != FAST_PATH_DEMUX_EMPTY {
            3
        } else if self.slots[1] != FAST_PATH_DEMUX_EMPTY {
            2
        } else if self.slots[0] != FAST_PATH_DEMUX_EMPTY {
            1
        } else {
            0
        }
    }

    #[inline(always)]
    fn is_full(&self) -> bool {
        self.slots[3] != FAST_PATH_DEMUX_EMPTY
    }

    #[inline(always)]
    fn find_lane(&self, key_u64: u64, local_ip_be: u32) -> Option<usize> {
        #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
        {
            let mut m = match_keys_4(&self.keys, key_u64);
            while m != 0 {
                let lane = m.trailing_zeros() as usize;
                if self.local_ips[lane] == local_ip_be && self.slots[lane] != FAST_PATH_DEMUX_EMPTY
                {
                    return Some(lane);
                }
                m &= m - 1;
            }
            None
        }
        #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
        {
            // Entries are compacted into `0..count` by `remove_compact`, so
            // checking lane 0 first hits immediately on low-load buckets and
            // stops at the first empty slot.
            if self.keys[0] == key_u64
                && self.local_ips[0] == local_ip_be
                && self.slots[0] != FAST_PATH_DEMUX_EMPTY
            {
                return Some(0);
            }
            if self.slots[1] != FAST_PATH_DEMUX_EMPTY {
                if self.keys[1] == key_u64 && self.local_ips[1] == local_ip_be {
                    return Some(1);
                }
                if self.slots[2] != FAST_PATH_DEMUX_EMPTY {
                    if self.keys[2] == key_u64 && self.local_ips[2] == local_ip_be {
                        return Some(2);
                    }
                    if self.slots[3] != FAST_PATH_DEMUX_EMPTY
                        && self.keys[3] == key_u64
                        && self.local_ips[3] == local_ip_be
                    {
                        return Some(3);
                    }
                }
            }
            None
        }
    }

    #[inline(always)]
    fn remove_compact(&mut self, lane: usize) -> bool {
        let count = self.occupied_count();
        debug_assert!(lane < count);
        let last = count - 1;
        if lane != last {
            self.keys[lane] = self.keys[last];
            self.local_ips[lane] = self.local_ips[last];
            self.slots[lane] = self.slots[last];
        }
        self.keys[last] = 0;
        self.local_ips[last] = 0;
        self.slots[last] = FAST_PATH_DEMUX_EMPTY;
        count == 4
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Ipv4FlowBucket>() == 64);
    assert!(align_of::<Ipv4FlowBucket>() == 64);
    assert!(offset_of!(Ipv4FlowBucket, keys) == 0);
    assert!(offset_of!(Ipv4FlowBucket, local_ips) == 32);
    assert!(offset_of!(Ipv4FlowBucket, slots) == 48);
};

#[inline(always)]
pub(crate) fn pack_ipv4_flow_key(remote_ip_be: u32, wire_ports: u32) -> u64 {
    u64::from(remote_ip_be) | (u64::from(wire_ports) << 32)
}

#[inline(always)]
fn mix_ipv4_flow_hash(key_u64: u64, local_ip_be: u32, seed: u64) -> usize {
    let x = key_u64 ^ seed ^ u64::from(local_ip_be).rotate_left(17);
    let prod = u128::from(x).wrapping_mul(MIX_MUL);
    let folded = (prod as u64) ^ ((prod >> 64) as u64);
    folded as usize
}

/// Primary 64-byte-aligned 4-way SIMD hash table for ordinary unscoped IPv4
/// TCP flows, plus an optional 4-way direct-mapped NIC `rss_hash` cache with
/// O(1) exact slot invalidation.
pub(crate) struct Ipv4FlowDemux {
    buckets: Vec<Ipv4FlowBucket>,
    mask: usize,
    seed: u64,
    // Direct-mapped 4-way SIMD cache indexed by NIC `rss_hash & rss_mask`.
    rss_buckets: Vec<Ipv4FlowBucket>,
    rss_mask: usize,
    // For each slot index, the `rss_buckets` index that currently caches it
    // (or `FAST_PATH_DEMUX_EMPTY` if uncached), so `remove`/`replace` invalidate O(1).
    rss_slot_bucket: Vec<u32>,
}

impl Ipv4FlowDemux {
    pub(crate) fn try_new(capacity: usize, seed: u64) -> Result<Self, ()> {
        // 50% max load factor across 4-way buckets (at least 1 bucket).
        let bucket_count = capacity
            .saturating_mul(2)
            .div_ceil(4)
            .max(1)
            .checked_next_power_of_two()
            .ok_or(())?;
        let mut buckets = Vec::new();
        buckets.try_reserve_exact(bucket_count).map_err(|_| ())?;
        buckets.resize(bucket_count, Ipv4FlowBucket::default());

        let mut rss_buckets = Vec::new();
        rss_buckets
            .try_reserve_exact(bucket_count)
            .map_err(|_| ())?;
        rss_buckets.resize(bucket_count, Ipv4FlowBucket::default());

        let mut rss_slot_bucket = Vec::new();
        rss_slot_bucket
            .try_reserve_exact(capacity)
            .map_err(|_| ())?;
        rss_slot_bucket.resize(capacity, FAST_PATH_DEMUX_EMPTY);

        Ok(Self {
            buckets,
            mask: bucket_count - 1,
            seed: if seed == 0 { DEFAULT_SEED } else { seed },
            rss_buckets,
            rss_mask: bucket_count - 1,
            rss_slot_bucket,
        })
    }

    #[inline(always)]
    fn home(&self, key_u64: u64, local_ip_be: u32) -> usize {
        mix_ipv4_flow_hash(key_u64, local_ip_be, self.seed) & self.mask
    }

    /// 1-CL 4-way SIMD lookup in the primary table (used when `rss_hash == 0`
    /// or after an `rss_cache` miss).
    #[inline(always)]
    pub(crate) fn lookup(&self, local_ip_be: u32, remote_ip_be: u32, wire_ports: u32) -> Option<usize> {
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let start = self.home(key_u64, local_ip_be);
        let b = &self.buckets[start];
        if let Some(lane) = b.find_lane(key_u64, local_ip_be) {
            return Some(b.slots[lane] as usize);
        }
        if !b.is_full() {
            return None;
        }
        self.lookup_overflow(start, key_u64, local_ip_be)
    }

    #[cold]
    #[inline(never)]
    fn lookup_overflow(&self, start: usize, key_u64: u64, local_ip_be: u32) -> Option<usize> {
        let mask = self.mask;
        let max_steps = (mask + 1).min(MAX_PROBE_BUCKETS);
        for step in 1..max_steps {
            let b = &self.buckets[(start + step) & mask];
            if let Some(lane) = b.find_lane(key_u64, local_ip_be) {
                return Some(b.slots[lane] as usize);
            }
            if !b.is_full() {
                return None;
            }
        }
        None
    }

    /// Lookup using a NIC-supplied `rss_hash` when non-zero: checks the single
    /// 64 B `rss_buckets[rss_hash & rss_mask]` cache line first; on miss,
    /// probes the primary 4-way SIMD table and populates the cache line.
    #[inline(always)]
    pub(crate) fn lookup_with_rss(
        &mut self,
        local_ip_be: u32,
        remote_ip_be: u32,
        wire_ports: u32,
        rss_hash: u32,
    ) -> Option<usize> {
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        if rss_hash != 0 {
            let rb_idx = (rss_hash as usize) & self.rss_mask;
            let rb = &self.rss_buckets[rb_idx];
            if let Some(lane) = rb.find_lane(key_u64, local_ip_be) {
                return Some(rb.slots[lane] as usize);
            }
            let slot = self.lookup(local_ip_be, remote_ip_be, wire_ports)?;
            self.cache_rss_entry(rb_idx, key_u64, local_ip_be, slot);
            return Some(slot);
        }
        self.lookup(local_ip_be, remote_ip_be, wire_ports)
    }

    #[cold]
    #[inline(never)]
    fn cache_rss_entry(&mut self, rb_idx: usize, key_u64: u64, local_ip_be: u32, slot: usize) {
        if slot >= self.rss_slot_bucket.len() {
            return;
        }
        let prev = self.rss_slot_bucket[slot];
        if prev != FAST_PATH_DEMUX_EMPTY && prev as usize != rb_idx {
            self.evict_slot_from_rss_bucket(prev as usize, slot as u32);
        }
        let rb = &mut self.rss_buckets[rb_idx];
        let count = rb.occupied_count();
        let lane = if count < 4 {
            count
        } else {
            // Rotate-evict lane 0..3 deterministically using the key bits.
            let victim = ((key_u64 >> 32) as usize) & 3;
            let old_slot = rb.slots[victim] as usize;
            if old_slot < self.rss_slot_bucket.len() && self.rss_slot_bucket[old_slot] == rb_idx as u32 {
                self.rss_slot_bucket[old_slot] = FAST_PATH_DEMUX_EMPTY;
            }
            victim
        };
        rb.keys[lane] = key_u64;
        rb.local_ips[lane] = local_ip_be;
        rb.slots[lane] = slot as u32;
        self.rss_slot_bucket[slot] = rb_idx as u32;
    }

    #[inline]
    fn evict_slot_from_rss_bucket(&mut self, rb_idx: usize, slot_u32: u32) {
        let rb = &mut self.rss_buckets[rb_idx];
        let count = rb.occupied_count();
        for lane in 0..count {
            if rb.slots[lane] == slot_u32 {
                rb.remove_compact(lane);
                return;
            }
        }
    }

    #[inline]
    fn invalidate_rss_slot(&mut self, slot: usize) {
        if slot < self.rss_slot_bucket.len() {
            let rb_idx = core::mem::replace(&mut self.rss_slot_bucket[slot], FAST_PATH_DEMUX_EMPTY);
            if rb_idx != FAST_PATH_DEMUX_EMPTY {
                self.evict_slot_from_rss_bucket(rb_idx as usize, slot as u32);
            }
        }
    }

    pub(crate) fn insert(
        &mut self,
        local_ip_be: u32,
        remote_ip_be: u32,
        wire_ports: u32,
        slot: usize,
    ) -> bool {
        let Ok(slot_u32) = u32::try_from(slot) else {
            return false;
        };
        if slot_u32 == FAST_PATH_DEMUX_EMPTY {
            return false;
        }
        self.invalidate_rss_slot(slot);
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let mask = self.mask;
        let start = self.home(key_u64, local_ip_be);
        let max_steps = (mask + 1).min(MAX_PROBE_BUCKETS);
        for step in 0..max_steps {
            let b = &mut self.buckets[(start + step) & mask];
            if let Some(lane) = b.find_lane(key_u64, local_ip_be) {
                let old = b.slots[lane] as usize;
                b.slots[lane] = slot_u32;
                if old != slot {
                    self.invalidate_rss_slot(old);
                }
                return true;
            }
            let count = b.occupied_count();
            if count < 4 {
                b.keys[count] = key_u64;
                b.local_ips[count] = local_ip_be;
                b.slots[count] = slot_u32;
                return true;
            }
        }
        false
    }

    pub(crate) fn replace(
        &mut self,
        local_ip_be: u32,
        remote_ip_be: u32,
        wire_ports: u32,
        old: usize,
        new: usize,
    ) -> bool {
        let Ok(new_u32) = u32::try_from(new) else {
            return false;
        };
        if new_u32 == FAST_PATH_DEMUX_EMPTY {
            return false;
        }
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let mask = self.mask;
        let start = self.home(key_u64, local_ip_be);
        let max_steps = (mask + 1).min(MAX_PROBE_BUCKETS);
        for step in 0..max_steps {
            let b = &mut self.buckets[(start + step) & mask];
            if let Some(lane) = b.find_lane(key_u64, local_ip_be)
                && b.slots[lane] as usize == old
            {
                b.slots[lane] = new_u32;
                self.invalidate_rss_slot(old);
                self.invalidate_rss_slot(new);
                return true;
            }
            if !b.is_full() {
                return false;
            }
        }
        false
    }

    /// Zero-tombstone delete with bucket-level backward-shift compaction.
    pub(crate) fn remove(
        &mut self,
        local_ip_be: u32,
        remote_ip_be: u32,
        wire_ports: u32,
        owner: usize,
    ) -> bool {
        self.invalidate_rss_slot(owner);
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let mask = self.mask;
        let start = self.home(key_u64, local_ip_be);
        let max_steps = (mask + 1).min(MAX_PROBE_BUCKETS);
        let mut found_bucket = None;
        let mut was_full = false;
        for step in 0..max_steps {
            let idx = (start + step) & mask;
            let b = &mut self.buckets[idx];
            if let Some(lane) = b.find_lane(key_u64, local_ip_be)
                && b.slots[lane] as usize == owner
            {
                was_full = b.remove_compact(lane);
                found_bucket = Some(idx);
                break;
            }
            if !b.is_full() {
                return false;
            }
        }
        let Some(mut hole) = found_bucket else {
            return false;
        };
        if !was_full {
            return true;
        }
        // Backward-shift any displaced entry whose home distance shrinks.
        let mut cur = (hole + 1) & mask;
        while cur != hole {
            let cur_used = self.buckets[cur].occupied_count();
            if cur_used == 0 {
                break;
            }
            let mut move_lane = None;
            for lane in 0..cur_used {
                let k = self.buckets[cur].keys[lane];
                let lip = self.buckets[cur].local_ips[lane];
                let h = self.home(k, lip);
                let dist_cur = cur.wrapping_sub(h) & mask;
                let dist_hole = hole.wrapping_sub(h) & mask;
                if dist_hole < dist_cur {
                    move_lane = Some(lane);
                    break;
                }
            }
            if let Some(lane) = move_lane {
                let k = self.buckets[cur].keys[lane];
                let lip = self.buckets[cur].local_ips[lane];
                let s = self.buckets[cur].slots[lane];
                let cur_was_full = self.buckets[cur].remove_compact(lane);
                let h_slot = self.buckets[hole].occupied_count();
                debug_assert!(h_slot < 4);
                self.buckets[hole].keys[h_slot] = k;
                self.buckets[hole].local_ips[h_slot] = lip;
                self.buckets[hole].slots[h_slot] = s;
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
pub(crate) mod tests {
    use super::*;

    fn key(ip: u32, local_port: u16, remote_port: u16) -> FastPathDemuxKey {
        FastPathDemuxKey {
            peer_ipv4_be: ip.to_be(),
            wire_ports: (u32::from(local_port) << 16) | u32::from(remote_port),
        }
    }

    #[test]
    fn empty_table_lookup_and_remove_return_none() {
        let mut table = FastPathDemuxTable::default();
        let k = key(0x0a00_0001, 8080, 40000);
        assert_eq!(table.lookup(0, k), None);
        assert_eq!(table.lookup(12345, k), None);
        assert!(!table.remove(0, k));
        assert!(table.is_empty());
    }

    #[test]
    fn insert_lookup_update_remove_with_explicit_and_fallback_hash() {
        let mut table = FastPathDemuxTable::new(16);
        let k1 = key(0x0a00_0001, 8080, 40001);
        let k2 = key(0x0a00_0002, 8080, 40002);
        let k_zero = FastPathDemuxKey::default();

        // Prefetching an empty or populated table must never fault.
        FastPathDemuxTable::default().prefetch_bucket(0, k1);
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
        assert!(!table.insert(0, key(0x0a00_0003, 80, 1), FAST_PATH_DEMUX_EMPTY));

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
        let mut table = FastPathDemuxTable::new(32);
        assert_eq!(table.bucket_count(), 8);

        let keys: Vec<FastPathDemuxKey> = (0..10u16)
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
        let wrap_keys: Vec<FastPathDemuxKey> = (0..9u16)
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
        let mut table = FastPathDemuxTable::new(8);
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

    #[test]
    pub(crate) fn ipv4_flow_demux_preserves_colliding_flows_after_removal() {
        let mut demux = Ipv4FlowDemux::try_new(16, 0x1234_5678).unwrap();
        let local = u32::from_be_bytes([10, 0, 0, 1]);
        let first_peer = u32::from_be_bytes([10, 0, 1, 1]);
        let ports = (40000u32 << 16) | 80;

        // Eight peers per bucket plus one guarantees nine peers with the same home.
        let mut by_home = alloc::vec![Vec::new(); demux.buckets.len()];
        for offset in 0..=8 * by_home.len() {
            let peer = first_peer + offset as u32;
            let home = demux.home(pack_ipv4_flow_key(peer, ports), local);
            by_home[home].push(peer);
        }
        let group = by_home.iter().find(|group| group.len() >= 9).unwrap();
        let peers = &group[..9];
        for (owner, &peer) in peers.iter().enumerate() {
            assert!(demux.insert(local, peer, ports, owner));
        }
        for (owner, &peer) in peers.iter().enumerate() {
            assert_eq!(demux.lookup(local, peer, ports), Some(owner));
        }

        // With occupancy 4, 4, 1, deleting from home must backshift across both boundaries.
        assert!(demux.remove(local, peers[0], ports, 0));
        assert_eq!(demux.lookup(local, peers[0], ports), None);
        for (owner, &peer) in peers.iter().enumerate().skip(1) {
            assert_eq!(demux.lookup(local, peer, ports), Some(owner));
        }

        let new_owner = peers.len();
        assert!(demux.insert(local, peers[0], ports, new_owner));
        assert_eq!(demux.lookup(local, peers[0], ports), Some(new_owner));
    }

    #[test]
    fn ipv4_flow_demux_handles_large_slots_multihomed_rss_replace_and_delete() {
        let mut demux = Ipv4FlowDemux::try_new(64, 0x1234_5678_9abc_def0).unwrap();
        let local_a = u32::from_be_bytes([10, 0, 0, 1]);
        let local_b = u32::from_be_bytes([10, 0, 0, 2]);
        let peer = u32::from_be_bytes([10, 0, 1, 1]);
        let ports = (40000u32 << 16) | 80u32;

        // Slot indices well beyond u16::MAX (no truncation).
        let big_a = 100_005usize;
        let big_b = 250_009usize;
        assert!(demux.insert(local_a, peer, ports, big_a));
        assert!(demux.insert(local_b, peer, ports, big_b));
        assert_eq!(demux.lookup(local_a, peer, ports), Some(big_a));
        assert_eq!(demux.lookup(local_b, peer, ports), Some(big_b));

        // NIC rss_hash lookup caches and invalidates cleanly on replace/remove.
        assert!(demux.insert(local_a, peer + 1, ports, 7));
        assert_eq!(demux.lookup_with_rss(local_a, peer + 1, ports, 0xdead_beef), Some(7));
        assert_eq!(demux.lookup_with_rss(local_a, peer + 1, ports, 0xdead_beef), Some(7));
        assert!(demux.replace(local_a, peer + 1, ports, 7, 11));
        assert_eq!(demux.lookup_with_rss(local_a, peer + 1, ports, 0xdead_beef), Some(11));
        assert!(demux.remove(local_a, peer + 1, ports, 11));
        assert_eq!(demux.lookup_with_rss(local_a, peer + 1, ports, 0xdead_beef), None);
        assert_eq!(demux.lookup(local_a, peer + 1, ports), None);

        // Zero-tombstone churn across colliding keys.
        for i in 0..40usize {
            assert!(demux.insert(local_a, peer + 100 + i as u32, ports + i as u32, i));
        }
        for i in (0..40usize).step_by(2) {
            assert!(demux.remove(local_a, peer + 100 + i as u32, ports + i as u32, i));
        }
        for i in 0..40usize {
            let expected = (i % 2 == 1).then_some(i);
            assert_eq!(demux.lookup(local_a, peer + 100 + i as u32, ports + i as u32), expected);
            assert_eq!(
                demux.lookup_with_rss(local_a, peer + 100 + i as u32, ports + i as u32, (i as u32) + 1),
                expected
            );
        }
    }
}
