//! Hierarchical 3-level 64-ary bitmap of occupied slots in a fixed table,
//! providing O(1) insert, remove, contains, len, and ascending next/iter with
//! zero runtime allocation after `Live::new`.

use crate::Error;
use alloc::vec::Vec;

pub(crate) struct Live {
    capacity: usize,
    len: usize,
    words: Vec<u64>,
    summary: Vec<u64>,
    root: Vec<u64>,
}

impl Live {
    pub(crate) fn new(capacity: usize) -> Result<Self, Error> {
        let word_count = capacity.div_ceil(64);
        let summary_count = word_count.div_ceil(64);
        let root_count = summary_count.div_ceil(64);
        Ok(Self {
            capacity,
            len: 0,
            words: crate::table(word_count, 0)?,
            summary: crate::table(summary_count, 0)?,
            root: crate::table(root_count, 0)?,
        })
    }

    #[inline]
    pub(crate) fn insert(&mut self, slot: usize) {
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
    pub(crate) fn remove(&mut self, slot: usize) {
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

    #[inline]
    pub(crate) fn contains(&self, slot: usize) -> bool {
        slot < self.capacity && (self.words[slot >> 6] & (1u64 << (slot & 63))) != 0
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn next(&self, from: usize) -> Option<usize> {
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
    pub(crate) fn iter(&self) -> LiveIter<'_> {
        LiveIter { live: self, word_base: 0, word_bits: 0, next_word: 0, remaining: self.len }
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

    #[test]
    fn sparse_high_slots_and_boundaries() {
        let empty = Live::new(0).unwrap();
        assert_eq!((empty.len(), empty.contains(0), empty.next(0), empty.iter().count()), (0, false, None, 0));

        let cap = 262_200;
        let mut live = Live::new(cap).unwrap();
        let slots = [0, 63, 64, 4095, 4096, 8192, 262_143, 262_144, 262_199];
        for &s in slots.iter().rev() { live.insert(s); }
        let got: Vec<usize> = live.iter().collect();
        assert_eq!((live.len(), got.as_slice()), (slots.len(), &slots[..]));
        assert_eq!((live.next(1), live.next(65), live.next(4097), live.next(8193), live.next(262_145), live.next(cap)),
            (Some(63), Some(4095), Some(8192), Some(262_143), Some(262_199), None));
        for &s in &slots { if s % 2 == 1 { live.remove(s); } }
        let even: Vec<usize> = live.iter().collect();
        assert_eq!(even, alloc::vec![0, 64, 4096, 8192, 262_144]);
    }
}
