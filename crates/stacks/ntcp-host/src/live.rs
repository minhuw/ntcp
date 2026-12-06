//! The occupied slots of a fixed table, kept in ascending order, so that
//! passes made on every service call visit live entries rather than the
//! configured capacity.
//!
//! Backed by a 3-level 64-ary bitmap (`words` -> `summary` -> `root`):
//! `insert`, `remove`, `contains`, `len`, and `next` are O(1) with zero
//! `memmove` and zero allocation after `Live::new`, while `next` and `iter`
//! preserve exact ascending slot order.

use crate::Error;
use alloc::vec::Vec;

pub(crate) struct Live {
    capacity: usize,
    len: usize,
    words: Vec<u64>,
    summary: Vec<u64>,
    root: Vec<u64>,
}

fn alloc_zeroed_words(count: usize) -> Result<Vec<u64>, Error> {
    count
        .checked_mul(core::mem::size_of::<u64>())
        .filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or(Error::Allocation)?;
    let mut vec = Vec::new();
    vec.try_reserve_exact(count)
        .map_err(|_| Error::Allocation)?;
    vec.resize(count, 0);
    Ok(vec)
}

impl Live {
    /// Room for every slot of a `capacity`-slot table is allocated once, so
    /// that `insert` never allocates.
    pub fn new(capacity: usize) -> Result<Self, Error> {
        let word_count = capacity.div_ceil(64);
        let summary_count = word_count.div_ceil(64);
        let root_count = summary_count.div_ceil(64);
        let words = alloc_zeroed_words(word_count)?;
        let summary = alloc_zeroed_words(summary_count)?;
        let root = alloc_zeroed_words(root_count)?;
        Ok(Self {
            capacity,
            len: 0,
            words,
            summary,
            root,
        })
    }

    #[inline]
    pub fn insert(&mut self, slot: usize) {
        debug_assert!(slot < self.capacity && !self.contains(slot));
        let w = slot >> 6;
        let s = w >> 6;
        let r = s >> 6;
        self.words[w] |= 1u64 << (slot & 63);
        self.summary[s] |= 1u64 << (w & 63);
        self.root[r] |= 1u64 << (s & 63);
        self.len += 1;
    }

    #[inline]
    pub fn remove(&mut self, slot: usize) {
        debug_assert!(slot < self.capacity && self.contains(slot));
        let w = slot >> 6;
        self.words[w] &= !(1u64 << (slot & 63));
        if self.words[w] == 0 {
            let s = w >> 6;
            self.summary[s] &= !(1u64 << (w & 63));
            if self.summary[s] == 0 {
                let r = s >> 6;
                self.root[r] &= !(1u64 << (s & 63));
            }
        }
        self.len -= 1;
    }

    /// The first occupied slot at or after `from`. Stepping with it visits
    /// what a pass over every slot in order would find occupied, also when
    /// the pass frees the slots it visits.
    #[inline]
    pub fn next(&self, from: usize) -> Option<usize> {
        if self.len == 0 || from >= self.capacity {
            return None;
        }
        let w = from >> 6;
        let w_tail = self.words[w] & (!0u64 << (from & 63));
        if w_tail != 0 {
            return Some((w << 6) + w_tail.trailing_zeros() as usize);
        }
        let s = w >> 6;
        let w_bit = w & 63;
        if w_bit < 63 {
            let s_tail = self.summary[s] & (!0u64 << (w_bit + 1));
            if s_tail != 0 {
                let next_w = (s << 6) + s_tail.trailing_zeros() as usize;
                return Some((next_w << 6) + self.words[next_w].trailing_zeros() as usize);
            }
        }
        let r = s >> 6;
        let s_bit = s & 63;
        if s_bit < 63 {
            let r_tail = self.root[r] & (!0u64 << (s_bit + 1));
            if r_tail != 0 {
                let next_s = (r << 6) + r_tail.trailing_zeros() as usize;
                let next_w = (next_s << 6) + self.summary[next_s].trailing_zeros() as usize;
                return Some((next_w << 6) + self.words[next_w].trailing_zeros() as usize);
            }
        }
        for next_r in (r + 1)..self.root.len() {
            let rw = self.root[next_r];
            if rw != 0 {
                let next_s = (next_r << 6) + rw.trailing_zeros() as usize;
                let next_w = (next_s << 6) + self.summary[next_s].trailing_zeros() as usize;
                return Some((next_w << 6) + self.words[next_w].trailing_zeros() as usize);
            }
        }
        None
    }

    #[inline]
    pub fn contains(&self, slot: usize) -> bool {
        slot < self.capacity && (self.words[slot >> 6] & (1u64 << (slot & 63))) != 0
    }

    #[inline]
    pub fn iter(&self) -> LiveIter<'_> {
        LiveIter {
            live: self,
            word_base: 0,
            word_bits: 0,
            next_word: 0,
            remaining: self.len,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether these are exactly the occupied slots of `table`: the full
    /// scan the index replaces, for debug assertions.
    pub fn matches<T>(&self, table: &[Option<T>]) -> bool {
        self.iter()
            .eq((0..table.len()).filter(|&i| table[i].is_some()))
    }
}

pub(crate) struct LiveIter<'a> {
    live: &'a Live,
    word_base: usize,
    word_bits: u64,
    next_word: usize,
    remaining: usize,
}

impl Iterator for LiveIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        if self.remaining == 0 {
            return None;
        }
        if self.word_bits == 0 {
            let slot = self.live.next(self.next_word << 6)?;
            let w = slot >> 6;
            self.word_base = w << 6;
            self.word_bits = self.live.words[w];
            self.next_word = w + 1;
        }
        let tz = self.word_bits.trailing_zeros() as usize;
        self.word_bits &= self.word_bits - 1;
        self.remaining -= 1;
        Some(self.word_base + tz)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for LiveIter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn zero_capacity_is_empty() {
        let live = Live::new(0).unwrap();
        assert_eq!(live.len(), 0);
        assert!(!live.contains(0));
        assert_eq!(live.next(0), None);
        assert_eq!(live.iter().count(), 0);
        assert!(live.matches::<u8>(&[]));
    }

    #[test]
    fn word_summary_and_root_boundaries() {
        // Crosses leaf (64), summary (4096), and root (262_144) boundaries.
        let cap = 262_200;
        let mut live = Live::new(cap).unwrap();
        let slots = [
            0, 1, 63, 64, 65, 127, 128, 4095, 4096, 4097, 8191, 8192, 262_143, 262_144, 262_199,
        ];
        for &s in slots.iter().rev() {
            live.insert(s);
        }
        assert_eq!(live.len(), slots.len());
        let collected: Vec<usize> = live.iter().collect();
        assert_eq!(collected, slots);

        for &s in &slots {
            assert!(live.contains(s));
            assert_eq!(live.next(s), Some(s));
        }
        assert!(!live.contains(cap));
        assert_eq!(live.next(cap), None);
        assert_eq!(live.next(2), Some(63));
        assert_eq!(live.next(66), Some(127));
        assert_eq!(live.next(129), Some(4095));
        assert_eq!(live.next(4098), Some(8191));
        assert_eq!(live.next(8193), Some(262_143));
        assert_eq!(live.next(262_145), Some(262_199));

        // Remove while stepping with `next` (exact usage pattern in Host and Ledger).
        let mut visited = Vec::new();
        let mut cursor = 0;
        while let Some(s) = live.next(cursor) {
            cursor = s + 1;
            visited.push(s);
            if s % 2 == 1 {
                live.remove(s);
            }
        }
        assert_eq!(visited, slots);
        let remaining: Vec<usize> = live.iter().collect();
        let expected: Vec<usize> = slots.into_iter().filter(|s| s % 2 == 0).collect();
        assert_eq!(remaining, expected);
        assert_eq!(live.len(), expected.len());
    }

    #[test]
    fn matches_reference_set_across_mutations() {
        let cap = 5000;
        let mut live = Live::new(cap).unwrap();
        let mut table: Vec<Option<usize>> = vec![None; cap];
        let mut model = BTreeSet::new();

        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        for step in 0..4000 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let slot = (rng >> 32) as usize % cap;
            if model.contains(&slot) {
                model.remove(&slot);
                live.remove(slot);
                table[slot] = None;
            } else {
                model.insert(slot);
                live.insert(slot);
                table[slot] = Some(slot);
            }
            assert_eq!(live.len(), model.len());
            assert_eq!(live.contains(slot), model.contains(&slot));
            if step % 200 == 0 {
                assert!(live.matches(&table));
                let probe = (rng as usize) % (cap + 10);
                let expected_next = model.range(probe..).next().copied();
                assert_eq!(live.next(probe), expected_next);
            }
        }
        assert!(live.matches(&table));
        let all: Vec<usize> = live.iter().collect();
        let expected: Vec<usize> = model.into_iter().collect();
        assert_eq!(all, expected);
    }
}
