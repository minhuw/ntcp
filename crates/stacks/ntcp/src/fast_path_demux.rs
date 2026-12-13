//! 4-way 64-byte-aligned SIMD-friendly hash tables for RPC fast-path and IPv4 TCP demux.
use alloc::vec::Vec;
use crate::fast_path::FastPathDemuxKey;

/// Sentinel slot value for an unoccupied lane in [`FastPathDemuxBucket`].
pub const FAST_PATH_DEMUX_EMPTY: u32 = u32::MAX;
const DEFAULT_SEED: u64 = 0x243f_6a88_85a3_08d3;
const MIX_MUL: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;
const MAX_PROBE_BUCKETS: usize = 64;

#[inline(always)]
pub(crate) fn prefetch_read_t0(ptr: *const i8) {
    #[cfg(target_arch = "x86_64")]
    unsafe { core::arch::x86_64::_mm_prefetch(ptr, core::arch::x86_64::_MM_HINT_T0); }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ptr;
}

#[inline(always)]
fn match_keys_4(keys: &[u64; 4], key_u64: u64) -> u32 {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    unsafe {
        use core::arch::x86_64::{
            __m256i, _mm256_castsi256_pd, _mm256_cmpeq_epi64, _mm256_load_si256,
            _mm256_movemask_pd, _mm256_set1_epi64x,
        };
        // SAFETY: Both bucket structs are `align(64)` with `keys` at offset 0 (32 B).
        let eq = _mm256_cmpeq_epi64(
            _mm256_set1_epi64x(key_u64 as i64),
            _mm256_load_si256(keys.as_ptr().cast::<__m256i>()),
        );
        _mm256_movemask_pd(_mm256_castsi256_pd(eq)) as u32
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        u32::from(keys[0] == key_u64)
            | (u32::from(keys[1] == key_u64) << 1)
            | (u32::from(keys[2] == key_u64) << 2)
            | (u32::from(keys[3] == key_u64) << 3)
    }
}

#[inline(always)]
fn mix128(x: u64) -> u64 {
    let prod = u128::from(x).wrapping_mul(MIX_MUL);
    (prod as u64) ^ ((prod >> 64) as u64)
}

fn try_alloc_vec<T: Clone>(count: usize, val: T) -> Result<Vec<T>, ()> {
    let mut v = Vec::new();
    v.try_reserve_exact(count).map_err(|_| ())?;
    v.resize(count, val);
    Ok(v)
}

trait DemuxBucket4: Copy + Default {
    fn keys(&self) -> &[u64; 4];
    fn slots(&self) -> &[u32; 4];
    fn meta(&self) -> &[u32; 4];
    fn write_lane(&mut self, lane: usize, key: u64, slot: u32, meta: u32);
    fn find_lane(&self, key: u64, filter: u32) -> Option<usize>;

    #[inline(always)]
    fn occupied_count(&self) -> usize {
        let s = self.slots();
        if s[3] != FAST_PATH_DEMUX_EMPTY { 4 }
        else if s[2] != FAST_PATH_DEMUX_EMPTY { 3 }
        else if s[1] != FAST_PATH_DEMUX_EMPTY { 2 }
        else { usize::from(s[0] != FAST_PATH_DEMUX_EMPTY) }
    }

    #[inline(always)]
    fn is_full(&self) -> bool { self.slots()[3] != FAST_PATH_DEMUX_EMPTY }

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
    if let Some(lane) = b.find_lane(key, filter) { return Some(b.slots()[lane]); }
    if !b.is_full() { return None; }
    lookup_overflow_in(buckets, home, key, filter)
}

#[cold]
#[inline(never)]
fn lookup_overflow_in<B: DemuxBucket4>(buckets: &[B], home: usize, key: u64, filter: u32) -> Option<u32> {
    let (count, mask) = (buckets.len(), buckets.len() - 1);
    for step in 1..count.min(MAX_PROBE_BUCKETS) {
        let b = &buckets[(home + step) & mask];
        if let Some(lane) = b.find_lane(key, filter) { return Some(b.slots()[lane]); }
        if !b.is_full() { return None; }
    }
    None
}

#[inline]
fn find_in<B: DemuxBucket4>(buckets: &[B], home: usize, key: u64, filter: u32) -> Option<(usize, usize)> {
    let count = buckets.len();
    if count == 0 { return None; }
    let mask = count - 1;
    for step in 0..count.min(MAX_PROBE_BUCKETS) {
        let idx = (home + step) & mask;
        let b = &buckets[idx];
        if let Some(lane) = b.find_lane(key, filter) { return Some((idx, lane)); }
        if !b.is_full() { return None; }
    }
    None
}

#[inline]
fn place_in<B: DemuxBucket4>(buckets: &mut [B], home: usize, key: u64, slot: u32, meta: u32) -> bool {
    let (count, mask) = (buckets.len(), buckets.len() - 1);
    for step in 0..count.min(MAX_PROBE_BUCKETS) {
        let b = &mut buckets[(home + step) & mask];
        let used = b.occupied_count();
        if used < 4 {
            b.write_lane(used, key, slot, meta);
            return true;
        }
    }
    false
}

#[inline]
fn remove_backshift<B: DemuxBucket4>(
    buckets: &mut [B],
    home: usize,
    key: u64,
    filter: u32,
    owner: Option<u32>,
    home_of: impl Fn(u64, u32) -> usize,
) -> bool {
    let Some((mut hole, lane)) = find_in(buckets, home, key, filter) else { return false };
    if owner.is_some_and(|o| buckets[hole].slots()[lane] != o) { return false; }
    let count = buckets.len();
    if !buckets[hole].remove_compact(lane) || count == 1 { return true; }
    let mask = count - 1;
    let mut cur = (hole + 1) & mask;
    while cur != hole {
        let cur_used = buckets[cur].occupied_count();
        if cur_used == 0 { break; }
        let cand = (0..cur_used).find(|&l| {
            let h = home_of(buckets[cur].keys()[l], buckets[cur].meta()[l]);
            (hole.wrapping_sub(h) & mask) < (cur.wrapping_sub(h) & mask)
        });
        if let Some(l) = cand {
            let (k, s, m) = (buckets[cur].keys()[l], buckets[cur].slots()[l], buckets[cur].meta()[l]);
            let cur_was_full = buckets[cur].remove_compact(l);
            let dst = &mut buckets[hole];
            let dst_lane = dst.occupied_count();
            debug_assert_eq!(dst_lane, 3);
            dst.write_lane(dst_lane, k, s, m);
            if !cur_was_full { break; }
            hole = cur;
        } else if cur_used < 4 {
            break;
        }
        cur = (cur + 1) & mask;
    }
    true
}

/// 64-byte cache-line-aligned 4-way associative bucket.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct FastPathDemuxBucket {
    pub keys: [u64; 4],
    pub slots: [u32; 4],
    pub hashes: [u32; 4],
}

impl Default for FastPathDemuxBucket {
    fn default() -> Self { Self { keys: [0; 4], slots: [FAST_PATH_DEMUX_EMPTY; 4], hashes: [0; 4] } }
}

impl DemuxBucket4 for FastPathDemuxBucket {
    #[inline(always)] fn keys(&self) -> &[u64; 4] { &self.keys }
    #[inline(always)] fn slots(&self) -> &[u32; 4] { &self.slots }
    #[inline(always)] fn meta(&self) -> &[u32; 4] { &self.hashes }
    #[inline(always)]
    fn write_lane(&mut self, lane: usize, key: u64, slot: u32, meta: u32) {
        (self.keys[lane], self.slots[lane], self.hashes[lane]) = (key, slot, meta);
    }
    #[inline(always)]
    fn find_lane(&self, key: u64, _filter: u32) -> Option<usize> {
        let m = match_keys_4(&self.keys, key);
        if m != 0 {
            let lane = m.trailing_zeros() as usize;
            if self.slots[lane] != FAST_PATH_DEMUX_EMPTY { return Some(lane); }
        }
        None
    }
}

#[inline(always)]
fn mix_fallback_hash(key_u64: u64, seed: u64) -> u32 {
    let f = mix128(key_u64 ^ seed);
    let h = (f ^ (f >> 32)) as u32;
    if h == 0 { 1 } else { h }
}

/// 4-way SIMD-probeable hash table mapping `(peer_ipv4_be, wire_ports)` to `HotFastPathConn` slot.
#[derive(Debug)]
pub struct FastPathDemuxTable {
    buckets: Vec<FastPathDemuxBucket>,
    mask: usize,
    seed: u64,
    len: usize,
}

impl Default for FastPathDemuxTable {
    fn default() -> Self { Self { buckets: Vec::new(), mask: 0, seed: DEFAULT_SEED, len: 0 } }
}

impl FastPathDemuxTable {
    pub fn new(min_entries: usize) -> Self {
        Self::try_new(min_entries, DEFAULT_SEED).expect("FastPathDemuxTable allocation failed")
    }

    pub(crate) fn try_new(min_entries: usize, seed: u64) -> Result<Self, crate::Error> {
        let seed = if seed == 0 { DEFAULT_SEED } else { seed };
        if min_entries == 0 { return Ok(Self { buckets: Vec::new(), mask: 0, seed, len: 0 }); }
        let n = min_entries.div_ceil(4).checked_next_power_of_two().ok_or(crate::Error::NoMemory)?;
        let buckets = try_alloc_vec(n, FastPathDemuxBucket::default()).map_err(|()| crate::Error::NoMemory)?;
        Ok(Self { buckets, mask: n - 1, seed, len: 0 })
    }

    #[inline] pub fn bucket_count(&self) -> usize { self.buckets.len() }
    #[inline] pub fn mask(&self) -> usize { self.mask }
    #[inline] pub fn len(&self) -> usize { self.len }
    #[inline] pub fn is_empty(&self) -> bool { self.len == 0 }

    #[inline(always)]
    fn effective_hash(&self, hash: u32, key_u64: u64) -> u32 {
        if hash != 0 { hash } else { mix_fallback_hash(key_u64, self.seed) }
    }

    #[inline(always)]
    pub fn prefetch_bucket(&self, hash: u32, key: FastPathDemuxKey) {
        let count = self.buckets.len();
        if count != 0 {
            let home = (self.effective_hash(hash, key.as_u64()) as usize) & (count - 1);
            prefetch_read_t0((&raw const self.buckets[home]).cast::<i8>());
        }
    }

    #[inline(always)]
    pub fn lookup(&self, hash: u32, key: FastPathDemuxKey) -> Option<u32> {
        let count = self.buckets.len();
        if count == 0 { return None; }
        let key_u64 = key.as_u64();
        lookup_in(&self.buckets, (self.effective_hash(hash, key_u64) as usize) & (count - 1), key_u64, 0)
    }

    #[inline]
    pub fn insert(&mut self, hash: u32, key: FastPathDemuxKey, slot: u32) -> bool {
        if slot == FAST_PATH_DEMUX_EMPTY { return false; }
        let key_u64 = key.as_u64();
        let eff_hash = self.effective_hash(hash, key_u64);
        if self.buckets.is_empty() && !self.grow_to(4) { return false; }
        if let Some((idx, lane)) = find_in(&self.buckets, (eff_hash as usize) & self.mask, key_u64, 0) {
            (self.buckets[idx].slots[lane], self.buckets[idx].hashes[lane]) = (slot, eff_hash);
            return true;
        }
        if self.len.saturating_mul(4) >= self.buckets.len().saturating_mul(12)
            && !self.grow_to(self.buckets.len().saturating_mul(2).max(4))
        {
            return false;
        }
        let placed = place_in(&mut self.buckets, (eff_hash as usize) & self.mask, key_u64, slot, eff_hash)
            || (self.grow_to(self.buckets.len().saturating_mul(2).max(4))
                && place_in(&mut self.buckets, (eff_hash as usize) & self.mask, key_u64, slot, eff_hash));
        if placed { self.len += 1; }
        placed
    }

    #[cold]
    #[inline(never)]
    fn grow_to(&mut self, new_bucket_count: usize) -> bool {
        let Some(n) = new_bucket_count.checked_next_power_of_two() else { return false };
        let Ok(mut new_buckets) = try_alloc_vec(n, FastPathDemuxBucket::default()) else { return false };
        let new_mask = n - 1;
        for old in &self.buckets {
            for lane in 0..old.occupied_count() {
                let (k, s, h) = (old.keys[lane], old.slots[lane], old.hashes[lane]);
                if !place_in(&mut new_buckets, (h as usize) & new_mask, k, s, h) { return false; }
            }
        }
        (self.buckets, self.mask) = (new_buckets, new_mask);
        true
    }

    #[inline]
    pub fn remove(&mut self, hash: u32, key: FastPathDemuxKey) -> bool {
        if self.buckets.is_empty() { return false; }
        let (key_u64, mask) = (key.as_u64(), self.mask);
        let home = (self.effective_hash(hash, key_u64) as usize) & mask;
        let removed = remove_backshift(&mut self.buckets, home, key_u64, 0, None, |_, h| (h as usize) & mask);
        if removed { self.len -= 1; }
        removed
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
struct Ipv4FlowBucket {
    keys: [u64; 4],
    local_ips: [u32; 4],
    slots: [u32; 4],
}

impl Default for Ipv4FlowBucket {
    fn default() -> Self { Self { keys: [0; 4], local_ips: [0; 4], slots: [FAST_PATH_DEMUX_EMPTY; 4] } }
}

impl DemuxBucket4 for Ipv4FlowBucket {
    #[inline(always)] fn keys(&self) -> &[u64; 4] { &self.keys }
    #[inline(always)] fn slots(&self) -> &[u32; 4] { &self.slots }
    #[inline(always)] fn meta(&self) -> &[u32; 4] { &self.local_ips }
    #[inline(always)]
    fn write_lane(&mut self, lane: usize, key: u64, slot: u32, meta: u32) {
        (self.keys[lane], self.local_ips[lane], self.slots[lane]) = (key, meta, slot);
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
    assert!(size_of::<FastPathDemuxBucket>() == 64 && align_of::<FastPathDemuxBucket>() == 64);
    assert!(offset_of!(FastPathDemuxBucket, keys) == 0 && offset_of!(FastPathDemuxBucket, slots) == 32 && offset_of!(FastPathDemuxBucket, hashes) == 48);
    assert!(size_of::<Ipv4FlowBucket>() == 64 && align_of::<Ipv4FlowBucket>() == 64);
    assert!(offset_of!(Ipv4FlowBucket, keys) == 0 && offset_of!(Ipv4FlowBucket, local_ips) == 32 && offset_of!(Ipv4FlowBucket, slots) == 48);
};

#[inline(always)]
pub(crate) fn pack_ipv4_flow_key(remote_ip_be: u32, wire_ports: u32) -> u64 {
    u64::from(remote_ip_be) | (u64::from(wire_ports) << 32)
}

#[inline(always)]
fn mix_ipv4_flow_hash(key_u64: u64, local_ip_be: u32, seed: u64) -> usize {
    mix128(key_u64 ^ seed ^ u64::from(local_ip_be).rotate_left(17)) as usize
}

/// 4-way SIMD hash table for ordinary unscoped IPv4 TCP flows with direct-mapped RSS cache.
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
        let n = capacity.saturating_mul(2).div_ceil(4).max(1).checked_next_power_of_two().ok_or(())?;
        Ok(Self {
            buckets: try_alloc_vec(n, Ipv4FlowBucket::default())?,
            mask: n - 1,
            seed: if seed == 0 { DEFAULT_SEED } else { seed },
            rss_buckets: try_alloc_vec(n, Ipv4FlowBucket::default())?,
            rss_mask: n - 1,
            rss_slot_bucket: try_alloc_vec(capacity, FAST_PATH_DEMUX_EMPTY)?,
        })
    }

    #[inline(always)]
    fn home(&self, key_u64: u64, local_ip_be: u32) -> usize {
        mix_ipv4_flow_hash(key_u64, local_ip_be, self.seed) & self.mask
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, local_ip_be: u32, remote_ip_be: u32, wire_ports: u32) -> Option<usize> {
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        lookup_in(&self.buckets, self.home(key_u64, local_ip_be), key_u64, local_ip_be).map(|s| s as usize)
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
        if slot >= self.rss_slot_bucket.len() { return; }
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
            let old = rb.slots[victim] as usize;
            if old < self.rss_slot_bucket.len() && self.rss_slot_bucket[old] == rb_idx as u32 {
                self.rss_slot_bucket[old] = FAST_PATH_DEMUX_EMPTY;
            }
            victim
        };
        rb.write_lane(lane, key_u64, slot as u32, local_ip_be);
        self.rss_slot_bucket[slot] = rb_idx as u32;
    }

    #[inline]
    fn evict_slot_from_rss_bucket(&mut self, rb_idx: usize, slot_u32: u32) {
        let rb = &mut self.rss_buckets[rb_idx];
        if let Some(lane) = (0..rb.occupied_count()).find(|&l| rb.slots[l] == slot_u32) {
            rb.remove_compact(lane);
        }
    }

    #[inline]
    fn invalidate_rss_slot(&mut self, slot: usize) {
        if let Some(entry) = self.rss_slot_bucket.get_mut(slot) {
            let rb_idx = core::mem::replace(entry, FAST_PATH_DEMUX_EMPTY);
            if rb_idx != FAST_PATH_DEMUX_EMPTY {
                self.evict_slot_from_rss_bucket(rb_idx as usize, slot as u32);
            }
        }
    }

    pub(crate) fn insert(&mut self, local_ip_be: u32, remote_ip_be: u32, wire_ports: u32, slot: usize) -> bool {
        let Some(slot_u32) = u32::try_from(slot).ok().filter(|&s| s != FAST_PATH_DEMUX_EMPTY) else { return false };
        self.invalidate_rss_slot(slot);
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let start = self.home(key_u64, local_ip_be);
        if let Some((idx, lane)) = find_in(&self.buckets, start, key_u64, local_ip_be) {
            let old = core::mem::replace(&mut self.buckets[idx].slots[lane], slot_u32) as usize;
            if old != slot { self.invalidate_rss_slot(old); }
            return true;
        }
        place_in(&mut self.buckets, start, key_u64, slot_u32, local_ip_be)
    }

    pub(crate) fn replace(&mut self, local_ip_be: u32, remote_ip_be: u32, wire_ports: u32, old: usize, new: usize) -> bool {
        let Some(new_u32) = u32::try_from(new).ok().filter(|&s| s != FAST_PATH_DEMUX_EMPTY) else { return false };
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let Some((idx, lane)) = find_in(&self.buckets, self.home(key_u64, local_ip_be), key_u64, local_ip_be) else { return false };
        if self.buckets[idx].slots[lane] as usize != old { return false; }
        self.buckets[idx].slots[lane] = new_u32;
        self.invalidate_rss_slot(old);
        self.invalidate_rss_slot(new);
        true
    }

    pub(crate) fn remove(&mut self, local_ip_be: u32, remote_ip_be: u32, wire_ports: u32, owner: usize) -> bool {
        let Ok(owner_u32) = u32::try_from(owner) else { return false };
        self.invalidate_rss_slot(owner);
        let key_u64 = pack_ipv4_flow_key(remote_ip_be, wire_ports);
        let (mask, seed) = (self.mask, self.seed);
        let start = mix_ipv4_flow_hash(key_u64, local_ip_be, seed) & mask;
        remove_backshift(&mut self.buckets, start, key_u64, local_ip_be, Some(owner_u32), |k, lip| {
            mix_ipv4_flow_hash(k, lip, seed) & mask
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn key(ip: u32, lp: u16, rp: u16) -> FastPathDemuxKey {
        FastPathDemuxKey { peer_ipv4_be: ip.to_be(), wire_ports: (u32::from(lp) << 16) | u32::from(rp) }
    }

    #[test]
    fn fast_path_demux_basic_crud_and_empty() {
        let (mut empty, k1, k2, k0) = (FastPathDemuxTable::default(), key(0x0a00_0001, 8080, 40001), key(0x0a00_0002, 8080, 40002), FastPathDemuxKey::default());
        assert_eq!((empty.lookup(0, k1), empty.lookup(12345, k1), empty.remove(0, k1), empty.is_empty()), (None, None, false, true));
        empty.prefetch_bucket(0, k1);
        let mut t = FastPathDemuxTable::new(16);
        t.prefetch_bucket(0xdead_beef, k1);
        t.prefetch_bucket(0, k2);
        assert!(t.insert(0xdead_beef, k1, 7) && t.insert(0, k2, 42) && t.insert(0, k0, 99));
        assert_eq!((t.len(), t.lookup(0xdead_beef, k1), t.lookup(0, k2), t.lookup(0, k0)), (3, Some(7), Some(42), Some(99)));
        assert!(t.insert(0xdead_beef, k1, 77) && t.len() == 3 && t.lookup(0xdead_beef, k1) == Some(77));
        assert!(!t.insert(0, key(0x0a00_0003, 80, 1), FAST_PATH_DEMUX_EMPTY));
        assert!(t.remove(0xdead_beef, k1) && t.lookup(0xdead_beef, k1).is_none() && t.lookup(0, k2) == Some(42) && t.lookup(0, k0) == Some(99));
        assert!(t.remove(0, k0) && t.lookup(0, k0).is_none() && t.remove(0, k2) && t.is_empty());
    }

    #[test]
    fn fast_path_demux_overflow_backshift_and_churn() {
        let mut t = FastPathDemuxTable::new(32);
        assert_eq!(t.bucket_count(), 8);
        let keys: Vec<_> = (0..10u16).map(|i| key(0x0a00_0001 + u32::from(i), 8080, 50000 + i)).collect();
        for (i, &k) in keys.iter().enumerate() { assert!(t.insert(5, k, i as u32)); }
        let mut removed = [false; 10];
        for rm in [0, 1, 2, 3, 5, 7] {
            assert!(t.remove(5, keys[rm]));
            removed[rm] = true;
            for (i, &k) in keys.iter().enumerate() { assert_eq!(t.lookup(5, k), (!removed[i]).then_some(i as u32)); }
        }
        let wrap: Vec<_> = (0..9u16).map(|i| key(0x0b00_0001 + u32::from(i), 9090, 60000 + i)).collect();
        for (i, &k) in wrap.iter().enumerate() { assert!(t.insert(7, k, 100 + i as u32)); }
        assert!(t.remove(7, wrap[0]) && t.remove(7, wrap[4]));
        for (i, &k) in wrap.iter().enumerate() { assert_eq!(t.lookup(7, k), (i != 0 && i != 4).then_some(100 + i as u32)); }

        let mut churn = FastPathDemuxTable::new(8);
        for i in 0..200u32 { assert!(churn.insert(0, key(0x0a01_0000 + i, 8000, 10000 + i as u16), i)); }
        for i in (0..200u32).step_by(2) { assert!(churn.remove(0, key(0x0a01_0000 + i, 8000, 10000 + i as u16))); }
        assert_eq!(churn.len(), 100);
        for i in 0..200u32 { assert_eq!(churn.lookup(0, key(0x0a01_0000 + i, 8000, 10000 + i as u16)), (i % 2 == 1).then_some(i)); }
    }

    #[test]
    pub(crate) fn ipv4_flow_demux_preserves_colliding_flows_after_removal() {
        let mut demux = Ipv4FlowDemux::try_new(16, 0x1234_5678).unwrap();
        let (local, first_peer, ports) = (u32::from_be_bytes([10, 0, 0, 1]), u32::from_be_bytes([10, 0, 1, 1]), (40000u32 << 16) | 80);
        let mut by_home = alloc::vec![Vec::new(); demux.buckets.len()];
        for off in 0..=8 * by_home.len() {
            let peer = first_peer + off as u32;
            by_home[demux.home(pack_ipv4_flow_key(peer, ports), local)].push(peer);
        }
        let peers = &by_home.iter().find(|g| g.len() >= 9).unwrap()[..9];
        for (owner, &peer) in peers.iter().enumerate() { assert!(demux.insert(local, peer, ports, owner)); }
        assert!(demux.remove(local, peers[0], ports, 0) && demux.lookup(local, peers[0], ports).is_none());
        for (owner, &peer) in peers.iter().enumerate().skip(1) { assert_eq!(demux.lookup(local, peer, ports), Some(owner)); }
        assert!(demux.insert(local, peers[0], ports, peers.len()) && demux.lookup(local, peers[0], ports) == Some(peers.len()));
    }

    #[test]
    fn ipv4_flow_demux_multihomed_rss_replace_and_delete() {
        let mut d = Ipv4FlowDemux::try_new(64, 0x1234_5678_9abc_def0).unwrap();
        let (la, lb, peer, ports) = (u32::from_be_bytes([10, 0, 0, 1]), u32::from_be_bytes([10, 0, 0, 2]), u32::from_be_bytes([10, 0, 1, 1]), (40000u32 << 16) | 80);
        assert!(d.insert(la, peer, ports, 100_005) && d.insert(lb, peer, ports, 250_009));
        assert_eq!((d.lookup(la, peer, ports), d.lookup(lb, peer, ports)), (Some(100_005), Some(250_009)));
        assert!(d.insert(la, peer + 1, ports, 7) && d.lookup_with_rss(la, peer + 1, ports, 0xdead_beef) == Some(7));
        assert!(d.replace(la, peer + 1, ports, 7, 11) && d.lookup_with_rss(la, peer + 1, ports, 0xdead_beef) == Some(11));
        assert!(d.remove(la, peer + 1, ports, 11) && d.lookup_with_rss(la, peer + 1, ports, 0xdead_beef).is_none());
        for i in 0..40usize { assert!(d.insert(la, peer + 100 + i as u32, ports + i as u32, i)); }
        for i in (0..40usize).step_by(2) { assert!(d.remove(la, peer + 100 + i as u32, ports + i as u32, i)); }
        for i in 0..40usize {
            let exp = (i % 2 == 1).then_some(i);
            assert_eq!((d.lookup(la, peer + 100 + i as u32, ports + i as u32), d.lookup_with_rss(la, peer + 100 + i as u32, ports + i as u32, i as u32 + 1)), (exp, exp));
        }
    }
}
