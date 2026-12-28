use alloc::vec::Vec;
use core::mem::size_of;

const INLINE_CAP: usize = 4;

// Sorted, disjoint, non-adjacent half-open [start, end) byte intervals relative to SendBuffer::head.
// Up to INLINE_CAP runs stay inline with zero heap allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RangeSet {
    Inline { len: u8, items: [(u32, u32); INLINE_CAP] },
    Heap(Vec<(u32, u32)>),
}

impl Default for RangeSet {
    #[inline]
    fn default() -> Self {
        Self::Inline { len: 0, items: [(0, 0); INLINE_CAP] }
    }
}

impl RangeSet {
    #[inline]
    fn as_slice(&self) -> &[(u32, u32)] {
        match self {
            Self::Inline { len, items } => &items[..*len as usize],
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool { self.as_slice().is_empty() }

    #[inline]
    fn clear(&mut self) { *self = Self::default(); }

    #[inline]
    fn storage_bytes(&self) -> usize {
        match self {
            Self::Inline { .. } => 0,
            Self::Heap(v) => v.capacity() * size_of::<(u32, u32)>(),
        }
    }

    #[cfg(debug_assertions)]
    fn debug_check(&self) {
        let s = self.as_slice();
        if s.is_empty() { debug_assert_eq!(*self, Self::default()); }
        for w in s { debug_assert!(w.0 < w.1, "empty or inverted range {w:?}"); }
        for p in s.windows(2) { debug_assert!(p[0].1 < p[1].0, "unsorted/adjacent: {p:?}"); }
    }

    /// What the next step of a full list takes: beside the old one until that is copied.
    fn growth(&self) -> usize {
        let (len, capacity) = match self {
            Self::Inline { len, .. } => (*len as usize, INLINE_CAP),
            Self::Heap(v) => (v.len(), v.capacity()),
        };
        if len < capacity { 0 } else { 2 * capacity * size_of::<(u32, u32)>() }
    }

    /// Whether one more run finds a place, now or after a step that `room` allows.
    fn admits_run(&self, room: usize) -> bool { self.growth() <= room }

    /// Refused, with nothing changed, if the list has to grow and `room` doesn't allow that.
    fn splice(&mut self, i: usize, j: usize, rep: &[(u32, u32)], room: &mut usize) -> bool {
        let (old_span, rep_len) = (j - i, rep.len());
        if rep_len > old_span {
            let growth = self.growth();
            if growth > *room { return false; }
            if growth != 0 && *room != usize::MAX { *room -= growth; }
        }
        match self {
            Self::Inline { len, items } => {
                let (old_len, new_len) = (*len as usize, *len as usize - old_span + rep_len);
                if new_len == 0 {
                    *self = Self::default();
                } else if new_len <= INLINE_CAP {
                    if j < old_len && i + rep_len != j { items.copy_within(j..old_len, i + rep_len); }
                    items[i..i + rep_len].copy_from_slice(rep);
                    *len = new_len as u8;
                } else {
                    let mut v = Vec::with_capacity((INLINE_CAP * 2).max(new_len));
                    v.extend_from_slice(&items[..i]);
                    v.extend_from_slice(rep);
                    v.extend_from_slice(&items[j..old_len]);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => {
                if rep_len <= old_span {
                    v[i..i + rep_len].copy_from_slice(rep);
                    if old_span > rep_len { v.drain(i + rep_len..j); }
                    if v.is_empty() { *self = Self::default(); }
                } else {
                    v.splice(i..j, rep.iter().copied());
                }
            }
        }
        #[cfg(debug_assertions)]
        self.debug_check();
        true
    }

    /// Marks nothing if there is no room for that.
    fn insert(&mut self, start: u32, end: u32, room: &mut usize) -> usize {
        if start >= end { return 0; }
        let s = self.as_slice();
        let i = s.partition_point(|&(_, e)| e < start);
        let j = i + s[i..].partition_point(|&(a, _)| a <= end);
        let already: usize = s[i..j].iter().map(|&(a, b)| b.min(end).saturating_sub(a.max(start)) as usize).sum();
        let merged = if i < j { (s[i].0.min(start), s[j - 1].1.max(end)) } else { (start, end) };
        if !self.splice(i, j, &[merged], room) { return 0; }
        (end - start) as usize - already
    }

    /// Where a removal of `start..end` ends: at the end of its run if that would fall in two and there is no
    /// room for another one.
    fn removal_end(&self, start: u32, end: u32, room: usize) -> u32 {
        let s = self.as_slice();
        match s.get(s.partition_point(|&(_, e)| e <= start)) {
            Some(&(a, b)) if a < start && end < b && !self.admits_run(room) => b,
            _ => end,
        }
    }

    fn remove(&mut self, start: u32, end: u32, room: &mut usize) -> usize {
        if start >= end { return 0; }
        let end = self.removal_end(start, end, *room);
        let s = self.as_slice();
        let i = s.partition_point(|&(_, e)| e <= start);
        let j = i + s[i..].partition_point(|&(a, _)| a < end);
        if i == j { return 0; }
        let removed: usize = s[i..j].iter().map(|&(a, b)| (b.min(end) - a.max(start)) as usize).sum();
        let (mut rep, mut n) = ([(0u32, 0u32); 2], 0);
        if s[i].0 < start { rep[n] = (s[i].0, start); n += 1; }
        if s[j - 1].1 > end { rep[n] = (end, s[j - 1].1); n += 1; }
        let done = self.splice(i, j, &rep[..n], room);
        debug_assert!(done);
        removed
    }

    fn insert_excluding(&mut self, start: u32, end: u32, excluded: &RangeSet, room: &mut usize) -> usize {
        if start >= end { return 0; }
        let ex = excluded.as_slice();
        if ex.is_empty() { return self.insert(start, end, room); }
        let (mut cur, mut added, mut k) = (start, 0usize, ex.partition_point(|&(_, e)| e <= start));
        while k < ex.len() && cur < end && ex[k].0 < end {
            if cur < ex[k].0 { added += self.insert(cur, ex[k].0, room); }
            cur = ex[k].1.min(end);
            k += 1;
        }
        if cur < end { added += self.insert(cur, end, room); }
        added
    }

    fn count(&self, start: u32, end: u32) -> usize {
        if start >= end { return 0; }
        let s = self.as_slice();
        let k = s.partition_point(|&(_, e)| e <= start);
        s[k..].iter().take_while(|&&(a, _)| a < end).map(|&(a, b)| (b.min(end) - a.max(start)) as usize).sum()
    }

    fn next_run(&self, offset: u32, end: u32, limit: usize) -> Option<(usize, usize)> {
        if offset >= end { return None; }
        let s = self.as_slice();
        let &(a, b) = s.get(s.partition_point(|&(_, e)| e <= offset))?;
        if a >= end { return None; }
        let run_start = a.max(offset);
        Some((run_start as usize, ((b.min(end) - run_start) as usize).min(limit)))
    }

    #[cfg(test)]
    fn contains(&self, offset: u32) -> bool {
        let s = self.as_slice();
        s.get(s.partition_point(|&(_, e)| e <= offset)).is_some_and(|&(a, b)| offset >= a && offset < b)
    }

    fn drop_prefix(&mut self, count: u32) {
        if count == 0 || self.is_empty() { return; }
        match self {
            Self::Inline { len, items } => {
                let (old_len, mut dst) = (*len as usize, 0);
                for src in 0..old_len {
                    let (a, b) = items[src];
                    if b > count { items[dst] = (a.saturating_sub(count), b - count); dst += 1; }
                }
                if dst == 0 { *self = Self::default(); } else { *len = dst as u8; }
            }
            Self::Heap(v) => {
                let first = v.partition_point(|&(_, e)| e <= count);
                if first > 0 { v.drain(..first); }
                for (a, b) in v.iter_mut() { *a = a.saturating_sub(count); *b -= count; }
                if v.is_empty() { *self = Self::default(); }
            }
        }
        #[cfg(debug_assertions)]
        self.debug_check();
    }

    fn truncate(&mut self, limit: u32) {
        if self.is_empty() { return; }
        match self {
            Self::Inline { len, items } => {
                let mut n = *len as usize;
                while n > 0 && items[n - 1].0 >= limit { n -= 1; }
                if n > 0 && items[n - 1].1 > limit { items[n - 1].1 = limit; }
                if n == 0 { *self = Self::default(); } else { *len = n as u8; }
            }
            Self::Heap(v) => {
                while v.last().is_some_and(|&(a, _)| a >= limit) { v.pop(); }
                if let Some((_, b)) = v.last_mut() && *b > limit { *b = limit; }
                if v.is_empty() { *self = Self::default(); }
            }
        }
        #[cfg(debug_assertions)]
        self.debug_check();
    }
}

#[derive(Clone, Debug)]
pub(super) struct PtbMarks {
    pending: RangeSet,
    copy: RangeSet,
    retransmitted: RangeSet,
    /// How far the lists may still grow. `usize::MAX`, as in a connection without an endpoint, is no bound.
    room: usize,
}

impl Default for PtbMarks {
    fn default() -> Self {
        Self { pending: RangeSet::default(), copy: RangeSet::default(), retransmitted: RangeSet::default(), room: usize::MAX }
    }
}

// The room is no mark.
impl PartialEq for PtbMarks {
    fn eq(&self, other: &Self) -> bool {
        self.pending == other.pending && self.copy == other.copy && self.retransmitted == other.retransmitted
    }
}

#[inline]
fn clamp_range(offset: usize, count: usize, buf_len: usize) -> (u32, u32) {
    debug_assert!(buf_len <= u32::MAX as usize);
    let s = offset.min(buf_len);
    (s as u32, s.saturating_add(count).min(buf_len) as u32)
}

#[inline]
fn clamp_bounds(offset: usize, end: usize, buf_len: usize) -> (u32, u32) {
    debug_assert!(buf_len <= u32::MAX as usize);
    let e = end.min(buf_len);
    (offset.min(e) as u32, e as u32)
}

impl PtbMarks {
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.copy.is_empty() && self.retransmitted.is_empty()
    }

    pub(super) fn storage_bytes(&self) -> usize {
        self.pending.storage_bytes() + self.copy.storage_bytes() + self.retransmitted.storage_bytes()
    }

    /// What to charge: what the lists hold, and the next step of each that is full.
    pub(super) fn wanted_bytes(&self) -> usize {
        self.storage_bytes() + self.pending.growth() + self.copy.growth() + self.retransmitted.growth()
    }

    /// Lets the lists grow until they hold `charged` octets.
    pub(super) fn set_room(&mut self, charged: usize) { self.room = charged - self.storage_bytes(); }

    pub(super) fn room(&self) -> usize { self.room }

    /// Where a removal of pending marks ends if there is no room to split a run.
    pub(super) fn removal_end(&self, offset: usize, count: usize, buf_len: usize) -> usize {
        let (s, e) = clamp_range(offset, count, buf_len);
        self.pending.removal_end(s, e, self.room) as usize
    }

    pub(super) fn mark_ptb(&mut self, offset: usize, count: usize, buf_len: usize) -> usize {
        let (s, e) = clamp_range(offset, count, buf_len);
        self.pending.insert_excluding(s, e, &self.retransmitted, &mut self.room)
    }

    pub(super) fn release_ptb(&mut self, offset: usize, count: usize, buf_len: usize) -> (usize, usize) {
        let (s, e) = clamp_range(offset, count, buf_len);
        (self.pending.remove(s, e, &mut self.room), self.copy.remove(s, e, &mut self.room))
    }

    pub(super) fn mark_ptb_copy(&mut self, offset: usize, count: usize, buf_len: usize) -> usize {
        let (s, e) = clamp_range(offset, count, buf_len);
        self.copy.insert(s, e, &mut self.room)
    }

    pub(super) fn clear_ptb_copy(&mut self, offset: usize, count: usize, buf_len: usize) -> usize {
        let (s, e) = clamp_range(offset, count, buf_len);
        self.copy.remove(s, e, &mut self.room)
    }

    pub(super) fn mark_retransmitted(&mut self, offset: usize, count: usize, buf_len: usize) -> usize {
        let (s, e) = clamp_range(offset, count, buf_len);
        let cleared = self.pending.remove(s, e, &mut self.room);
        self.retransmitted.insert(s, e, &mut self.room);
        cleared
    }

    pub(super) fn next_ptb(&self, offset: usize, end: usize, limit: usize, buf_len: usize) -> Option<(usize, usize)> {
        let (s, e) = clamp_bounds(offset, end, buf_len);
        self.pending.next_run(s, e, limit)
    }

    pub(super) fn next_ptb_copy(&self, offset: usize, end: usize, buf_len: usize) -> Option<(usize, usize)> {
        let (s, e) = clamp_bounds(offset, end, buf_len);
        self.copy.next_run(s, e, usize::MAX)
    }

    pub(super) fn count_ptb(&self, offset: usize, count: usize, buf_len: usize) -> usize {
        let (s, e) = clamp_range(offset, count, buf_len);
        self.pending.count(s, e)
    }

    pub(super) fn drop_prefix(&mut self, count: usize) {
        let c = u32::try_from(count).unwrap_or(u32::MAX);
        for set in [&mut self.pending, &mut self.copy, &mut self.retransmitted] { set.drop_prefix(c); }
    }

    pub(super) fn truncate(&mut self, len: usize) {
        let l = u32::try_from(len).unwrap_or(u32::MAX);
        for set in [&mut self.pending, &mut self.copy, &mut self.retransmitted] { set.truncate(l); }
    }

    pub(super) fn clear(&mut self) {
        for set in [&mut self.pending, &mut self.copy, &mut self.retransmitted] { set.clear(); }
    }

    #[cfg(test)]
    pub(super) fn ptb_pending(&self, offset: usize, buf_len: usize) -> bool {
        offset < buf_len && self.pending.contains(offset as u32)
    }
    #[cfg(test)]
    pub(super) fn ptb_copy(&self, offset: usize, buf_len: usize) -> bool {
        offset < buf_len && self.copy.contains(offset as u32)
    }
    #[cfg(test)]
    pub(super) fn retransmitted(&self, offset: usize, buf_len: usize) -> bool {
        offset < buf_len && self.retransmitted.contains(offset as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_runs_allocate_zero_heap_bytes() {
        let (mut m, len) = (PtbMarks::default(), 1024);
        crate::allocation_tests::fail_after(0, || {
            for off in [10, 50, 100, 200] {
                assert_eq!(m.mark_ptb(off, 20, len), 20);
                assert_eq!(m.mark_ptb_copy(off, 15, len), 15);
            }
            assert_eq!(m.mark_ptb(30, 20, len), 20);
            assert_eq!(m.next_ptb(0, len, usize::MAX, len), Some((10, 60)));
            assert_eq!(m.release_ptb(25, 10, len), (10, 0));
            assert_eq!(m.clear_ptb_copy(50, 15, len), 15);
            assert_eq!(m.mark_retransmitted(10, 5, len), 5);
            assert_eq!(m.storage_bytes(), 0);
            m.drop_prefix(12);
            m.truncate(150);
            m.clear();
            assert_eq!(m.storage_bytes(), 0);
        });
    }

    #[test]
    fn heap_spill_splits_exclusions_prefix_truncate_and_return_to_inline() {
        let (mut m, len) = (PtbMarks::default(), 256);
        // Spill to heap on 5th disjoint run; splitting at cap=4 also spills cleanly.
        for k in 0..4 { assert_eq!(m.mark_ptb(k * 20, 10, len), 10); }
        assert_eq!(m.storage_bytes(), 0);
        assert_eq!(m.release_ptb(24, 2, len), (2, 0));
        assert!(m.storage_bytes() > 0);
        assert_eq!(m.count_ptb(0, len, len), 38);
        assert_eq!(m.next_ptb(20, 30, 3, len), Some((20, 3)));
        assert_eq!(m.next_ptb(24, 30, 10, len), Some((26, 4)));

        // Retransmitted ranges withdraw pending and exclude future mark_ptb.
        assert_eq!(m.mark_retransmitted(5, 25, len), 13);
        assert!(m.retransmitted(5, len) && !m.ptb_pending(5, len) && m.ptb_pending(4, len));
        assert_eq!(m.mark_ptb(0, 45, len), 10);
        assert_eq!(m.count_ptb(0, 45, len), 20);
        assert_eq!(m.next_ptb(5, 45, 50, len), Some((30, 15)));

        // Copy + release across multiple runs and partial bounds.
        for k in 0..6 { assert_eq!(m.mark_ptb_copy(k * 10, 5, len), 5); }
        assert_eq!(m.next_ptb_copy(12, 40, len), Some((12, 3)));
        assert_eq!(m.release_ptb(0, 40, len), (15, 20));
        assert!(!m.ptb_copy(12, len) && m.ptb_copy(40, len));

        // drop_prefix shifts runs and drops consumed prefix; truncate trims tail; emptying returns to inline.
        m.drop_prefix(42);
        assert_eq!(m.next_ptb(0, 200, 100, len), Some((0, 8)));
        assert_eq!(m.next_ptb_copy(0, 200, len), Some((0, 3)));
        m.truncate(10);
        assert_eq!(m.count_ptb(0, 200, len), 8);
        assert_eq!(m.release_ptb(0, 200, len), (8, 5));
        assert_eq!(m.storage_bytes(), 0);

        // Out-of-bounds clamping and drop_prefix/truncate emptying from heap.
        for k in 0..6 { assert_eq!(m.mark_ptb(k * 10, 4, 60), 4); }
        assert!(m.storage_bytes() > 0 && m.mark_ptb(60, 10, 60) == 0 && m.count_ptb(52, 50, 60) == 2);
        m.drop_prefix(60);
        assert_eq!(m.storage_bytes(), 0);
        for k in 0..6 { assert_eq!(m.mark_ptb(k * 10, 4, 60), 4); }
        assert!(m.storage_bytes() > 0);
        m.truncate(0);
        assert_eq!(m.storage_bytes(), 0);
    }
}
