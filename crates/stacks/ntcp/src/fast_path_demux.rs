//! 4-way 64-byte-aligned SIMD-friendly hash tables for the RPC fast path and
//! ordinary unscoped IPv4 TCP demux.
//!
//! Each bucket occupies one 64-byte cache line with four packed 64-bit keys at
//! bytes `0..32`, four `u32` slot indices, and four `u32` auxiliary tags
//! (`hashes` for [`FastPathDemuxBucket`], `local_ips` for `Ipv4FlowBucket`).
//!
//! Occupied lanes within each bucket are compacted into `0..count` so that
//! `slots[3] == FAST_PATH_DEMUX_EMPTY` is an O(1) probe-chain terminator.
//! Deletion uses bucket-level backward-shift compaction (zero tombstones).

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
        // SAFETY: Both bucket structs are `align(64)` with `keys` at offset 0 (32 B).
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

/// Shared 4-way cache-line bucket interface for both [`FastPathDemuxBucket`]
/// and `Ipv4FlowBucket` (monomorphized so every method inlines identically).
trait DemuxBucket4: Copy + Default {
    fn keys(&self) -> &[u64; 4];
    fn slots(&self) -> &[u32; 4];
    fn meta(&self) -> &[u32; 4];
    fn write_lane(&mut self, lane: usize, key: u64, slot: u32, meta: u32);
    fn find_lane(&self, key: u64, filter: u32) -> Option<usize>;

    #[inline(always)]
    fn occupied_count(&self) -> usize {
        let slots = self.slots();
        if slots[3] != FAST_PATH_DEMUX_EMPTY {
            4
        } else if slots[2] != FAST_PATH_DEMUX_EMPTY {
            3
        } else if slots[1] != FAST_PATH_DEMUX_EMPTY {
            2
        } else if slots[0] != FAST_PATH_DEMUX_EMPTY {
            1
        } else {
            0
        }
    }

    #[inline(always)]
    fn is_full(&self) -> bool {
        self.slots()[3] != FAST_PATH_DEMUX_EMPTY
    }

    #[inline(always)]
    fn remove_compact(&mut self, lane: usize) -> bool {
        let count = self.occupied_count();
        debug_assert!(lane < count);
        let last = count - 1;
        if lane != last {
            let (k, s, m) = (self.keys()[last], self.slots()[last], self.meta()[last]);
            self.write_lane(lane, k, s, m);
        }
        self.write_lane(last, 0, FAST_PATH_DEMUX_EMPTY, 0);
        count == 4
    }
}

#[inline(always)]
fn lookup_in<B: DemuxBucket4>(buckets: &[B], home: usize, key: u64, filter: u32) -> Option<u32> {
    let b = &buckets[home];
    if let Some(lane) = b.find_lane(key, filter) {
        return Some(b.slots()[lane]);
    }
    if !b.is_full() {
        return None;
    }
    lookup_overflow_in(buckets, home, key, filter)
}

#[cold]
#[inline(never)]
fn lookup_overflow_in<B: DemuxBucket4>(
    buckets: &[B],
    home: usize,
    key: u64,
    filter: u32,
) -> Option<u32> {
    let count = buckets.len();
    let mask = count - 1;
    let max_steps = count.min(MAX_PROBE_BUCKETS);
    for step in 1..max_steps {
        let b = &buckets[(home + step) & mask];
        if let Some(lane) = b.find_lane(key, filter) {
            return Some(b.slots()[lane]);
        }
        if !b.is_full() {
            return None;
        }
    }
    None
}

/// Remove an entry matching `(key, filter)` (and `owner` when `Some`) using
/// zero-tombstone bucket-level backward-shift compaction.
#[inline]
fn remove_backshift<B: DemuxBucket4>(
    buckets: &mut [B],
    home: usize,
    key: u64,
    filter: u32,
    owner: Option<u32>,
    home_of: impl Fn(u64, u32) -> usize,
) -> bool {
    let count = buckets.len();
    if count == 0 {
        return false;
    }
    let mask = count - 1;
    let max_steps = count.min(MAX_PROBE_BUCKETS);
    let mut found = None;
    for step in 0..max_steps {
        let idx = (home + step) & mask;
        let b = &buckets[idx];
        if let Some(lane) = b.find_lane(key, filter)
            && owner.is_none_or(|o| b.slots()[lane] == o)
        {
            found = Some((idx, lane));
            break;
        }
        if !b.is_full() {
            return false;
        }
    }
    let Some((mut hole, lane)) = found else {
        return false;
    };
    let was_full = buckets[hole].remove_compact(lane);
    if !was_full || count == 1 {
        return true;
    }
    let mut cur = (hole + 1) & mask;
    while cur != hole {
        let cur_used = buckets[cur].occupied_count();
        if cur_used == 0 {
            break;
        }
        let mut candidate = None;
        for l in 0..cur_used {
            let entry_home = home_of(buckets[cur].keys()[l], buckets[cur].meta()[l]);
            let dist_hole = hole.wrapping_sub(entry_home) & mask;
            let dist_cur = cur.wrapping_sub(entry_home) & mask;
            if dist_hole < dist_cur {
                candidate = Some(l);
                break;
            }
        }
        if let Some(l) = candidate {
            let (k, s, m) = (
                buckets[cur].keys()[l],
                buckets[cur].slots()[l],
                buckets[cur].meta()[l],
            );
            let cur_was_full = buckets[cur].remove_compact(l);
            let dst = &mut buckets[hole];
            let dst_lane = dst.occupied_count();
            debug_assert_eq!(dst_lane, 3);
            dst.write_lane(dst_lane, k, s, m);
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

fn try_alloc_buckets<B: DemuxBucket4>(count: usize) -> Result<Vec<B>, ()> {
    let mut buckets = Vec::new();
    buckets.try_reserve_exact(count).map_err(|_| ())?;
    buckets.resize(count, B::default());
    Ok(buckets)
}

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

impl DemuxBucket4 for FastPathDemuxBucket {
    #[inline(always)]
    fn keys(&self) -> &[u64; 4] {
        &self.keys
    }
    #[inline(always)]
    fn slots(&self) -> &[u32; 4] {
        &self.slots
    }
    #[inline(always)]
    fn meta(&self) -> &[u32; 4] {
        &self.hashes
    }
    #[inline(always)]
    fn write_lane(&mut self, lane: usize, key: u64, slot: u32, meta: u32) {
        self.keys[lane] = key;
        self.slots[lane] = slot;
        self.hashes[lane] = meta;
    }
    #[inline(always)]
    fn find_lane(&self, key: u64, _filter: u32) -> Option<usize> {
        let m = match_keys_4(&self.keys, key);
        if m != 0 {
            let lane = m.trailing_zeros() as usize;
            if self.slots[lane] != FAST_PATH_DEMUX_EMPTY {
                return Some(lane);
            }
        }
        None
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

/// Fast keyed 32-bit hash fallback for `FastPathDemuxKey` when NIC `rss_hash == 0`.
#[inline(always)]
fn mix_fallback_hash(key_u64: u64, seed: u64) -> u32 {
    let x = key_u64 ^ seed;
    let prod = u128::from(x).wrapping_mul(MIX_MUL);
    let folded = (prod as u64) ^ ((prod >> 64) as u64);
    let h = (folded ^ (folded >> 32)) as u32;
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
        Self::try_new(min_entries, DEFAULT_SEED).expect("FastPathDemuxTable allocation failed")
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
        let buckets = try_alloc_buckets(bucket_count).map_err(|()| crate::Error::NoMemory)?;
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
        let home = (self.effective_hash(hash, key.as_u64()) as usize) & (count - 1);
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
        let home = (self.effective_hash(hash, key_u64) as usize) & (count - 1);
        lookup_in(&self.buckets, home, key_u64, 0)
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
        if self.update_existing(eff_hash, key_u64, slot) {
            return true;
        }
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
        let new_buckets = self.buckets.len().saturating_mul(2).max(4);
        if !self.grow_to(new_buckets) {
            return false;
        }
        self.insert_fresh(eff_hash, key_u64, slot)
    }

    fn update_existing(&mut self, eff_hash: u32, key_u64: u64, slot: u32) -> bool {
        let count = self.buckets.len();
        let home = (eff_hash as usize) & self.mask;
        for step in 0..count.min(MAX_PROBE_BUCKETS) {
            let b = &mut self.buckets[(home + step) & self.mask];
            if let Some(lane) = b.find_lane(key_u64, 0) {
                b.slots[lane] = slot;
                b.hashes[lane] = eff_hash;
                return true;
            }
            if !b.is_full() {
                return false;
            }
        }
        false
    }

    fn insert_fresh(&mut self, eff_hash: u32, key_u64: u64, slot: u32) -> bool {
        let count = self.buckets.len();
        let home = (eff_hash as usize) & self.mask;
        for step in 0..count.min(MAX_PROBE_BUCKETS) {
            let b = &mut self.buckets[(home + step) & self.mask];
            let used = b.occupied_count();
            if used < 4 {
                b.write_lane(used, key_u64, slot, eff_hash);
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
        let Ok(mut new_buckets) = try_alloc_buckets::<FastPathDemuxBucket>(new_bucket_count) else {
            return false;
        };
        let new_mask = new_bucket_count - 1;
        let max_steps = new_bucket_count.min(MAX_PROBE_BUCKETS);

        for old_bucket in &self.buckets {
            for lane in 0..old_bucket.occupied_count() {
                let (k, s, h) = (
                    old_bucket.keys[lane],
                    old_bucket.slots[lane],
                    old_bucket.hashes[lane],
                );
                let home = (h as usize) & new_mask;
                let mut placed = false;
                for step in 0..max_steps {
                    let dst = &mut new_buckets[(home + step) & new_mask];
                    let dst_used = dst.occupied_count();
                    if dst_used < 4 {
                        dst.write_lane(dst_used, k, s, h);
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
        if self.buckets.is_empty() {
            return false;
        }
        let key_u64 = key.as_u64();
        let mask = self.mask;
        let home = (self.effective_hash(hash, key_u64) as usize) & mask;
        let removed = remove_backshift(&mut self.buckets, home, key_u64, 0, None, |_, h| {
            (h as usize) & mask
        });
        if removed {
            self.len -= 1;
        }
        removed
    }
}

/// One 64-byte cache-line-aligned 4-way associative bucket for ordinary IPv4
/// TCP demux.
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

impl DemuxBucket4 for Ipv4FlowBucket {
    #[inline(always)]
    fn keys(&self) -> &[u64; 4] {
        &self.keys
    }
    #[inline(always)]
    fn slots(&self) -> &[u32; 4] {
        &self.slots
    }
    #[inline(always)]
    fn meta(&self) -> &[u32; 4] {
        &self.local_ips
    }
    #[inline(always)]
    fn write_lane(&mut self, lane: usize, key: u64, slot: u32, meta: u32) {
        self.keys[lane] = key;
        self.local_ips[lane] = meta;
        self.slots[lane] = slot;
    }
    #[inline(always)]
    fn find_lane(&self, key_u64: u64, local_ip_be: u32) -> Option<usize> {
        let mut m = match_keys_4(&self.keys, key_u64);
        while m != 0 {
            let lane = m.trailing_zeros() as usize;
            if self.local_ips[lane] == local_ip_be && self.slots[lane] != FAST_PATH_DEMUX_EMPTY {
                return Some(lane);
            }
            m &= m - 1;
        }
        None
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
    ((prod as u64) ^ ((prod >> 64) as u64)) as usize
}

/// Primary 64-byte-aligned 4-way SIMD hash table for ordinary unscoped IPv4
/// TCP flows, plus an optional 4-way direct-mapped NIC `rss_hash` cache with
/// O(1) exact slot invalidation.
pub(crate) struct Ipv4FlowDemux {
    buckets: Vec<Ipv4FlowBucket>,
    mask: usize,
    seed: u64,
    rss_buckets: Vec<Ipv4FlowBucket>,
    rss_mask: usize,
    rss_slot_bucket: Vec<u32>,
}

impl Ipv4FlowDemux {
    pub(crate) fn try_new(capacity: usize, seed: u64) -> Result<Self, ()> {
        let bucket_count = capacity
            .saturating_mul(2)
            .div_ceil(4)
            .max(1)
            .checked_next_power_of_two()
            .ok_or(())?;
        let buckets = try_alloc_buckets(bucket_count)?;
        let rss_buckets = try_alloc_buckets(bucket_count)?;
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

    #[inline(always)]
    pub(crate) fn lookup(&self, local_ip_be: u32, remote_ip_be: u32, wire_ports: u32) -> Option<usize> {
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let start = self.home(key_u64, local_ip_be);
        lookup_in(&self.buckets, start, key_u64, local_ip_be).map(|s| s as usize)
    }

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
            let victim = ((key_u64 >> 32) as usize) & 3;
            let old_slot = rb.slots[victim] as usize;
            if old_slot < self.rss_slot_bucket.len()
                && self.rss_slot_bucket[old_slot] == rb_idx as u32
            {
                self.rss_slot_bucket[old_slot] = FAST_PATH_DEMUX_EMPTY;
            }
            victim
        };
        rb.write_lane(lane, key_u64, slot as u32, local_ip_be);
        self.rss_slot_bucket[slot] = rb_idx as u32;
    }

    #[inline]
    fn evict_slot_from_rss_bucket(&mut self, rb_idx: usize, slot_u32: u32) {
        let rb = &mut self.rss_buckets[rb_idx];
        for lane in 0..rb.occupied_count() {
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
        for step in 0..(mask + 1).min(MAX_PROBE_BUCKETS) {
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
                b.write_lane(count, key_u64, slot_u32, local_ip_be);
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
        for step in 0..(mask + 1).min(MAX_PROBE_BUCKETS) {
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

    pub(crate) fn remove(
        &mut self,
        local_ip_be: u32,
        remote_ip_be: u32,
        wire_ports: u32,
        owner: usize,
    ) -> bool {
        let Ok(owner_u32) = u32::try_from(owner) else {
            return false;
        };
        self.invalidate_rss_slot(owner);
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let (mask, seed) = (self.mask, self.seed);
        let start = mix_ipv4_flow_hash(key_u64, local_ip_be, seed) & mask;
        remove_backshift(
            &mut self.buckets,
            start,
            key_u64,
            local_ip_be,
            Some(owner_u32),
            |k, lip| mix_ipv4_flow_hash(k, lip, seed) & mask,
        )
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

        assert!(table.insert(0xdead_beef, k1, 77));
        assert_eq!(table.len(), 3);
        assert_eq!(table.lookup(0xdead_beef, k1), Some(77));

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
        let mut table = FastPathDemuxTable::new(32);
        assert_eq!(table.bucket_count(), 8);

        let keys: Vec<FastPathDemuxKey> = (0..10u16)
            .map(|i| key(0x0a00_0001 + u32::from(i), 8080, 50000 + i))
            .collect();
        for (i, &k) in keys.iter().enumerate() {
            assert!(table.insert(5, k, i as u32));
        }
        assert_eq!(table.len(), 10);

        for &rm in &[0usize, 1, 2, 3, 5, 7] {
            assert!(table.remove(5, keys[rm]), "failed removing {rm}");
            assert_eq!(table.lookup(5, keys[rm]), None);
            for (i, &k) in keys.iter().enumerate() {
                let removed = [0, 1, 2, 3, 5, 7]
                    .iter()
                    .take_while(|&&x| x != rm)
                    .any(|&x| x == i)
                    || i == rm;
                assert_eq!(table.lookup(5, k), (!removed).then_some(i as u32));
            }
        }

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
        for i in 0..200u32 {
            let k = key(0x0a01_0000 + i, 8000, 10000 + i as u16);
            assert!(table.insert(0, k, i));
        }
        assert_eq!(table.len(), 200);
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
        assert!(demux.remove(local, peers[0], ports, 0));
        assert_eq!(demux.lookup(local, peers[0], ports), None);
        for (owner, &peer) in peers.iter().enumerate().skip(1) {
            assert_eq!(demux.lookup(local, peer, ports), Some(owner));
        }
        assert!(demux.insert(local, peers[0], ports, peers.len()));
        assert_eq!(demux.lookup(local, peers[0], ports), Some(peers.len()));
    }

    #[test]
    fn ipv4_flow_demux_handles_large_slots_multihomed_rss_replace_and_delete() {
        let mut demux = Ipv4FlowDemux::try_new(64, 0x1234_5678_9abc_def0).unwrap();
        let local_a = u32::from_be_bytes([10, 0, 0, 1]);
        let local_b = u32::from_be_bytes([10, 0, 0, 2]);
        let peer = u32::from_be_bytes([10, 0, 1, 1]);
        let ports = (40000u32 << 16) | 80u32;

        let big_a = 100_005usize;
        let big_b = 250_009usize;
        assert!(demux.insert(local_a, peer, ports, big_a));
        assert!(demux.insert(local_b, peer, ports, big_b));
        assert_eq!(demux.lookup(local_a, peer, ports), Some(big_a));
        assert_eq!(demux.lookup(local_b, peer, ports), Some(big_b));

        assert!(demux.insert(local_a, peer + 1, ports, 7));
        assert_eq!(demux.lookup_with_rss(local_a, peer + 1, ports, 0xdead_beef), Some(7));
        assert!(demux.replace(local_a, peer + 1, ports, 7, 11));
        assert_eq!(demux.lookup_with_rss(local_a, peer + 1, ports, 0xdead_beef), Some(11));
        assert!(demux.remove(local_a, peer + 1, ports, 11));
        assert_eq!(demux.lookup_with_rss(local_a, peer + 1, ports, 0xdead_beef), None);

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
