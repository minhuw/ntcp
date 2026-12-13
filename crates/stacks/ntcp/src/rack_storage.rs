use super::Interval;
use alloc::vec::Vec;
use core::{
    mem::size_of,
    ops::{Index, IndexMut},
};

const BLOCK: usize = 64 * 1024 / size_of::<Interval>();

#[cfg_attr(test, derive(Clone))]
pub(super) struct Intervals {
    blocks: Blocks,
    head: usize,
    len: usize,
    pub(super) originals: usize,
    capacity: usize,
    allocation: usize,
}

impl core::fmt::Debug for Intervals {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        struct Live<'a>(&'a Intervals);
        impl core::fmt::Debug for Live<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_list().entries(self.0.iter()).finish()
            }
        }
        f.debug_struct("Intervals")
            .field("live", &Live(self))
            .field("originals", &self.originals)
            .field("capacity", &self.capacity)
            .field("allocation", &self.allocation)
            .finish()
    }
}

pub(crate) struct Growth {
    blocks: Blocks,
    capacity: usize,
}

#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
enum Blocks {
    Single(Vec<Interval>),
    Multiple(Vec<Vec<Interval>>),
}

impl Blocks {
    fn table(&self) -> &[Vec<Interval>] {
        match self {
            Self::Single(b) => core::slice::from_ref(b),
            Self::Multiple(t) => t,
        }
    }

    fn table_mut(&mut self) -> &mut [Vec<Interval>] {
        match self {
            Self::Single(b) => core::slice::from_mut(b),
            Self::Multiple(t) => t,
        }
    }

    fn allocation(&self) -> usize {
        match self {
            Self::Single(b) => b.capacity() * size_of::<Interval>(),
            Self::Multiple(t) => {
                t.capacity() * size_of::<Vec<Interval>>()
                    + t.iter().map(|b| b.capacity() * size_of::<Interval>()).sum::<usize>()
            }
        }
    }

    fn at(&self, slot: usize) -> &Interval {
        match self {
            Self::Single(b) => &b[slot],
            Self::Multiple(t) => &t[slot / BLOCK][slot % BLOCK],
        }
    }

    fn at_mut(&mut self, slot: usize) -> &mut Interval {
        match self {
            Self::Single(b) => &mut b[slot],
            Self::Multiple(t) => &mut t[slot / BLOCK][slot % BLOCK],
        }
    }
}

fn table_bytes(blocks: usize) -> Option<usize> {
    if blocks <= 1 { Some(0) } else { blocks.checked_mul(size_of::<Vec<Interval>>()) }
}

impl Growth {
    pub(crate) fn allocation_bytes(&self) -> usize {
        self.blocks.allocation()
    }
}

impl Intervals {
    pub(super) fn new(capacity: usize) -> Result<Self, ()> {
        let mut s = Self {
            blocks: Blocks::Single(Vec::new()),
            head: 0,
            len: 0,
            originals: 0,
            capacity: 0,
            allocation: 0,
        };
        let growth = s.prepare_growth(capacity)?;
        s.commit_growth(growth);
        Ok(s)
    }

    pub(super) fn storage_bytes(capacity: usize) -> Option<usize> {
        capacity
            .checked_mul(size_of::<Interval>())?
            .checked_add(table_bytes(capacity.div_ceil(BLOCK))?)
    }

    pub(super) fn allocation_bytes(&self) -> usize {
        debug_assert_eq!(self.allocation, self.blocks.allocation());
        self.allocation
    }

    pub(super) fn growth_bytes(&self, capacity: usize) -> Option<usize> {
        if capacity < self.capacity {
            return None;
        }
        let count = capacity.div_ceil(BLOCK);
        let mut bytes = table_bytes(count)?;
        for i in 0..count {
            let needed = (capacity - i * BLOCK).min(BLOCK);
            if self.blocks.table().get(i).is_some_and(|b| b.capacity() >= needed) {
                continue;
            }
            bytes = bytes.checked_add(needed.checked_mul(size_of::<Interval>())?)?;
        }
        Some(bytes)
    }

    pub(super) fn prepare_growth(&self, capacity: usize) -> Result<Growth, ()> {
        if capacity < self.capacity {
            return Err(());
        }
        let count = capacity.div_ceil(BLOCK);
        let grow = |i: usize| -> Result<Vec<Interval>, ()> {
            let needed = (capacity - i * BLOCK).min(BLOCK);
            let mut block = Vec::new();
            if self.blocks.table().get(i).is_none_or(|b| b.capacity() < needed) {
                block.try_reserve_exact(needed).map_err(|_| ())?;
                if let Some(old) = self.blocks.table().get(i) {
                    block.extend_from_slice(old);
                }
            }
            Ok(block)
        };
        let blocks = if count <= 1 {
            Blocks::Single(grow(0)?)
        } else {
            let mut table = Vec::new();
            table.try_reserve_exact(count).map_err(|_| ())?;
            for i in 0..count {
                table.push(grow(i)?);
            }
            Blocks::Multiple(table)
        };
        Ok(Growth { blocks, capacity })
    }

    pub(super) fn commit_growth(&mut self, mut growth: Growth) {
        for (old, new) in self.blocks.table_mut().iter_mut().zip(growth.blocks.table_mut()) {
            if new.capacity() == 0 {
                core::mem::swap(old, new);
            }
        }
        self.blocks = growth.blocks;
        self.capacity = growth.capacity;
        self.allocation = self.blocks.allocation();
    }

    pub(super) fn len(&self) -> usize { self.len }
    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize { self.capacity }
    pub(super) fn is_empty(&self) -> bool { self.len == 0 }
    pub(super) fn first(&self) -> Option<&Interval> { (!self.is_empty()).then(|| &self[0]) }
    pub(super) fn last(&self) -> Option<&Interval> { self.len.checked_sub(1).map(|i| &self[i]) }
    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = &Interval> { self.range(0, self.len) }
    pub(super) fn iter_mut(&mut self) -> impl DoubleEndedIterator<Item = &mut Interval> { self.range_mut(0, self.len) }

    #[cfg(test)]
    pub(super) fn as_ptr(&self) -> *const Interval {
        self.blocks.table().first().map_or(core::ptr::null(), Vec::as_ptr)
    }

    pub(super) fn range(&self, start: usize, end: usize) -> impl DoubleEndedIterator<Item = &Interval> {
        assert!(start <= end && end <= self.len);
        let blocks = self.blocks.table();
        (self.head + start..self.head + end).map(move |slot| &blocks[slot / BLOCK][slot % BLOCK])
    }

    pub(super) fn range_mut(&mut self, start: usize, end: usize) -> impl DoubleEndedIterator<Item = &mut Interval> {
        assert!(start <= end && end <= self.len);
        if start != end {
            self.originals = self.originals.min(start);
        }
        let (start, end) = (self.head + start, self.head + end);
        let first = start / BLOCK;
        self.blocks.table_mut()[first..end.div_ceil(BLOCK)]
            .iter_mut()
            .enumerate()
            .flat_map(move |(i, b)| {
                let offset = (first + i) * BLOCK;
                let last = end.saturating_sub(offset).min(b.len());
                b[start.saturating_sub(offset)..last].iter_mut()
            })
    }

    #[inline]
    fn set_slot(&mut self, slot: usize, value: Interval) {
        let (block, offset) = match &mut self.blocks {
            Blocks::Single(b) => (b, slot),
            Blocks::Multiple(t) => (&mut t[slot / BLOCK], slot % BLOCK),
        };
        if offset == block.len() { block.push(value); } else { block[offset] = value; }
    }

    #[inline(never)]
    fn compact(&mut self) {
        for i in 0..self.len {
            let v = *self.blocks.at(self.head + i);
            self.set_slot(i, v);
        }
        self.head = 0;
    }

    #[inline]
    pub(super) fn push(&mut self, value: Interval) {
        assert!(self.len < self.capacity);
        if self.head + self.len == self.capacity {
            self.compact();
        }
        self.set_slot(self.head + self.len, value);
        self.len += 1;
    }

    pub(super) fn insert(&mut self, index: usize, value: Interval) {
        assert!(index <= self.len && self.len < self.capacity);
        self.originals = self.originals.min(index);
        let room_after = self.head + self.len < self.capacity;
        if self.head > 0 && (index < self.len - index || !room_after) {
            for slot in self.head..self.head + index {
                let v = *self.blocks.at(slot);
                self.set_slot(slot - 1, v);
            }
            self.head -= 1;
        } else {
            if !room_after {
                self.compact();
            }
            for slot in (self.head + index..self.head + self.len).rev() {
                let v = *self.blocks.at(slot);
                self.set_slot(slot + 1, v);
            }
        }
        self.len += 1;
        self.set_slot(self.head + index, value);
    }

    #[inline]
    pub(super) fn replace_head_preserving_originals(&mut self, value: Interval) {
        assert!(!self.is_empty());
        self.set_slot(self.head, value);
    }

    pub(super) fn split_preserving_originals(&mut self, index: usize, left: Interval, right: Interval) {
        assert!(index < self.len && self.len < self.capacity);
        let next_orig = self.originals + usize::from(index < self.originals);
        self.set_slot(self.head + index, left);
        self.insert(index + 1, right);
        self.originals = next_orig;
    }

    pub(super) fn remove_prefix(&mut self, count: usize) {
        assert!(count <= self.len);
        self.originals = self.originals.saturating_sub(count);
        self.len -= count;
        self.head = if self.len == 0 { 0 } else { self.head + count };
    }

    pub(super) fn clear(&mut self) {
        (self.originals, self.head, self.len) = (0, 0, 0);
    }

    pub(super) fn release(&mut self) {
        assert!(self.len == 0);
        self.blocks = Blocks::Single(Vec::new());
        (self.head, self.capacity, self.allocation) = (0, 0, 0);
    }
}

impl Index<usize> for Intervals {
    type Output = Interval;
    fn index(&self, index: usize) -> &Interval {
        assert!(index < self.len);
        self.blocks.at(self.head + index)
    }
}

impl IndexMut<usize> for Intervals {
    fn index_mut(&mut self, index: usize) -> &mut Interval {
        assert!(index < self.len);
        self.originals = self.originals.min(index);
        self.blocks.at_mut(self.head + index)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Interval, Rack, Seq};
    use super::{BLOCK, Blocks, Intervals};

    fn iv(start: u32) -> Interval {
        Interval::original(Seq(start), Seq(start.wrapping_add(1)), 1, true, true)
    }

    #[test]
    fn growth_release_and_originals_invariants() {
        let mut rack = Rack::with_capacity(BLOCK).unwrap();
        let base = Seq(u32::MAX - 7);
        for i in 0..BLOCK as u32 {
            rack.transmit(base.wrapping_add(i), base.wrapping_add(i + 1), 10, false);
        }
        rack.trim_cumulative(base.wrapping_add(5));
        let (first, prior, cap) = (rack.intervals.as_ptr(), rack.intervals.allocation_bytes(), BLOCK + 2);
        let g = rack.prepare_growth(cap).unwrap();
        let extra = g.allocation_bytes();
        assert_eq!(rack.intervals.growth_bytes(cap), Some(extra));
        crate::allocation_tests::fail_after(0, || {
            rack.commit_growth(g, cap);
            for i in BLOCK as u32..cap as u32 {
                rack.transmit(base.wrapping_add(i), base.wrapping_add(i + 1), 11, false);
            }
        });
        assert_eq!((rack.intervals.as_ptr(), rack.intervals.allocation_bytes(), rack.intervals.len()), (first, prior + extra, cap - 5));
        for (i, r) in (5..cap as u32).zip(rack.intervals.iter()) {
            assert_eq!((r.start, r.end), (base.wrapping_add(i), base.wrapping_add(i + 1)));
        }

        let mut ivs = Intervals::new(4).unwrap();
        for i in 0..4u32 { ivs.push(iv(i)); }
        for &c in &[16, BLOCK, BLOCK + 5, 2 * BLOCK + 3] {
            let g = ivs.prepare_growth(c).unwrap();
            assert_eq!(ivs.growth_bytes(c), Some(g.allocation_bytes()));
            ivs.commit_growth(g);
            assert_eq!((ivs.capacity(), ivs.allocation_bytes(), ivs.len()), (c, Intervals::storage_bytes(c).unwrap(), 4));
            assert_eq!(matches!(ivs.blocks, Blocks::Single(_)), c <= BLOCK);
        }
        ivs.clear(); ivs.release();
        assert!(ivs.allocation_bytes() == 0 && Intervals::storage_bytes(0) == Some(0) && matches!(ivs.blocks, Blocks::Single(_)));
        for &c in &[12, BLOCK + 4] {
            let g = ivs.prepare_growth(c).unwrap();
            ivs.commit_growth(g);
            assert_eq!((ivs.allocation_bytes(), matches!(ivs.blocks, Blocks::Single(_))), (Intervals::storage_bytes(c).unwrap(), c <= BLOCK));
        }

        for cap in [16, BLOCK + 8] {
            let mut ivs = Intervals::new(cap).unwrap();
            let n = if cap > BLOCK { BLOCK + 4 } else { 8 };
            for i in 0..n as u32 { ivs.push(iv(i)); }
            ivs.originals = n;
            ivs[n - 2].sent = 2; assert_eq!(ivs.originals, n - 2);
            ivs[2].sent = 4; assert_eq!(ivs.originals, 2);
            ivs.originals = n;
            assert_eq!(ivs.range_mut(3, 3).count(), 0); assert_eq!(ivs.originals, n);
            for r in ivs.range_mut(4, 6) { r.sent = 5; } assert_eq!(ivs.originals, 4);
            for r in ivs.iter_mut() { r.sent = 7; } assert_eq!(ivs.originals, 0);
            ivs.originals = n;
            ivs.insert(n - 3, iv(99_000)); assert_eq!(ivs.originals, n - 3);
            ivs.remove_prefix(2); assert_eq!(ivs.originals, n - 5);
            ivs.clear(); assert_eq!(ivs.originals, 0);
            for i in 0..4u32 { ivs.push(iv(i * 10)); }
            ivs.originals = 4;
            ivs.replace_head_preserving_originals(iv(5));
            assert_eq!((ivs.originals, ivs[0].start), (4, Seq(5)));
            ivs.split_preserving_originals(1, iv(10), iv(15));
            assert_eq!((ivs.originals, ivs.len()), (5, 5));
        }
    }
}
