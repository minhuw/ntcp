extern crate alloc;

use alloc::{collections::VecDeque, vec::Vec};
use core::mem::size_of;

use ntcp_buffer::{ChunkArena, ChunkRef, ChunkSlice, PayloadSlice, TxPart};

use crate::{
    Payload,
    output_reservation::OwnedTxPart,
    tx_pool::{TxPartsBuf, TxPool},
};

#[path = "send_marks.rs"]
mod send_marks;
use send_marks::PtbMarks;

const FLAG_PUSH: u8 = 1 << 0;
const FLAG_EOR: u8 = 1 << 1;
const FLAG_MARK_MASK: u8 = FLAG_PUSH | FLAG_EOR;
const FLAG_CONTIGUOUS_SHARED: u8 = 1 << 2;

pub(crate) const SEND_ENTRY_RESERVE: usize = 8;
pub(crate) const ENTRY_SPLIT_SPARE: usize = 2;
pub(crate) const FIRST_SEGMENT_ENTRY_BYTES: usize = SEND_ENTRY_RESERVE * size_of::<TxSeg>();

const _: () = {
    if size_of::<usize>() == 8 {
        assert!(size_of::<TxSeg>() == 56);
        assert!(FIRST_SEGMENT_ENTRY_BYTES == 448);
    }
};

#[derive(Debug)]
enum TxSegData {
    Chunk { chunk: ChunkRef, offset: u32, len: u32 },
    Shared(Payload),
    Released(u32),
}

#[derive(Debug)]
struct TxSeg {
    start: u32,
    data: TxSegData,
    flags: u8,
}

impl TxSeg {
    #[inline]
    fn len(&self) -> usize {
        match &self.data {
            TxSegData::Chunk { len, .. } | TxSegData::Released(len) => *len as usize,
            TxSegData::Shared(p) => p.len(),
        }
    }
}

#[derive(Debug)]
enum EntryMode {
    Unallocated,
    Empty,
    Copied { chunk: ChunkRef, offset: u32 },
    Deque { chunk_bytes: usize },
}

impl EntryMode {
    fn deque_bytes_mut(&mut self) -> &mut usize {
        match self {
            Self::Deque { chunk_bytes } => chunk_bytes,
            _ => unreachable!("expected materialized send entries"),
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub(crate) struct SendBuffer {
    mode: EntryMode,
    len: usize,
    shared_spans: usize,
    entries: VecDeque<TxSeg>,
    shared_entries: usize,
    push_end: usize,
    single_push_len: usize,
    eor_end: usize,
    head: u32,
    has_ptb: bool,
    ptb: PtbMarks,
    shared_output: Option<usize>,
    capacity: usize,
}

impl SendBuffer {
    #[cfg(test)]
    pub(crate) fn new(capacity: usize) -> Result<Self, ()> {
        if capacity > (1 << 30) { return Err(()); }
        let mut send = Self::unallocated(capacity);
        if capacity > 0 { send.reserve_entries(0)?; }
        Ok(send)
    }

    pub(crate) fn unallocated(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(), len: 0, mode: EntryMode::Unallocated, capacity, head: 0,
            shared_entries: 0, shared_spans: 0, shared_output: None, push_end: 0,
            single_push_len: 0, eor_end: 0, has_ptb: false, ptb: PtbMarks::default(),
        }
    }

    #[inline]
    pub(crate) fn entries_storage_bytes(&self) -> usize { self.entries.capacity() * size_of::<TxSeg>() }

    #[inline]
    pub(crate) fn ptb_storage_bytes(&self) -> usize {
        if !self.has_ptb { debug_assert_eq!(self.ptb, PtbMarks::default()); return 0; }
        self.ptb.storage_bytes()
    }

    /// What to charge for the marks. See [`PtbMarks::wanted_bytes`].
    #[inline]
    pub(crate) fn ptb_wanted_bytes(&self) -> usize {
        if self.has_ptb { self.ptb.wanted_bytes() } else { 0 }
    }

    pub(crate) fn set_ptb_room(&mut self, charged: usize) { self.ptb.set_room(charged); }

    pub(crate) fn ptb_charge(&self) -> usize { self.ptb.storage_bytes() + self.ptb.room() }

    pub(crate) fn ptb_removal_end(&self, offset: usize, count: usize) -> usize {
        self.ptb.removal_end(offset, count, self.len)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn storage_bytes(&self) -> usize { self.entries_storage_bytes() + self.ptb_storage_bytes() }

    #[inline]
    pub(crate) fn chunk_bytes(&self) -> usize {
        match self.mode { EntryMode::Copied { .. } => self.len, EntryMode::Deque { chunk_bytes } => chunk_bytes, _ => 0 }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize { self.len }
    #[inline]
    pub(crate) fn capacity(&self) -> usize { self.capacity }
    #[inline]
    pub(crate) fn remaining(&self) -> usize { self.capacity.saturating_sub(self.len) }
    #[inline]
    pub(crate) fn has_shared(&self) -> bool { self.shared_entries != 0 }
    #[inline]
    pub(crate) fn has_ptb_marks(&self) -> bool { self.has_ptb }
    pub(crate) fn set_limit(&mut self, capacity: usize) { self.capacity = capacity; }

    #[cfg(test)]
    pub(crate) fn has_no_chunks(&self) -> bool {
        !matches!(self.mode, EntryMode::Copied { .. })
            && self.entries.iter().all(|s| !matches!(s.data, TxSegData::Chunk { .. }))
    }

    #[inline]
    pub(crate) fn clear_chunks(&mut self, pool: &mut TxPool) {
        match core::mem::replace(&mut self.mode, EntryMode::Empty) {
            EntryMode::Copied { chunk, .. } => pool.release(chunk),
            EntryMode::Deque { .. } => self.clear_deque(pool),
            EntryMode::Unallocated => self.mode = EntryMode::Unallocated,
            EntryMode::Empty => {}
        }
        if self.has_ptb { self.ptb.clear(); self.has_ptb = false; }
        (self.len, self.push_end, self.single_push_len, self.eor_end) = (0, 0, 0, 0);
    }

    #[cold]
    #[inline(never)]
    fn clear_deque(&mut self, pool: &mut TxPool) {
        while let Some(seg) = self.entries.pop_front() {
            if let TxSegData::Chunk { chunk, .. } = seg.data { pool.release(chunk); }
        }
        (self.shared_entries, self.shared_spans) = (0, 0);
    }

    pub(crate) fn release(&mut self) {
        assert!(self.len == 0 && self.entries.is_empty());
        debug_assert!((self.chunk_bytes(), self.shared_entries, self.shared_spans, self.push_end, self.eor_end) == (0, 0, 0, 0, 0));
        self.entries = VecDeque::new();
        self.mode = EntryMode::Unallocated;
        if self.has_ptb { self.ptb.clear(); self.has_ptb = false; }
        debug_assert_eq!(self.ptb, PtbMarks::default());
        (self.push_end, self.single_push_len, self.eor_end) = (0, 0, 0);
    }

    pub(crate) fn admission_room(&self, notsent: usize, lowat: Option<u32>) -> usize {
        let rem = self.remaining();
        lowat.filter(|&v| v != u32::MAX).map_or(rem, |l| rem.min((l as usize).saturating_sub(notsent)))
    }

    #[inline]
    pub(crate) fn can_extend_tail(&self, pool: &TxPool) -> bool {
        self.unmarked_tail().is_some_and(|(chunk, end)| pool.tail_continues(chunk, end))
    }

    fn unmarked_tail(&self) -> Option<(&ChunkRef, u32)> {
        match &self.mode {
            EntryMode::Copied { chunk, offset } if self.push_end == 0 && self.eor_end == 0 => {
                Some((chunk, *offset + self.len as u32))
            }
            EntryMode::Deque { .. } => match self.entries.back()? {
                TxSeg { data: TxSegData::Chunk { chunk, offset, len }, flags: 0, .. } => Some((chunk, *offset + *len)),
                _ => None,
            },
            _ => None,
        }
    }

    pub(crate) fn needed_entries_for_copy(&self, pool: &TxPool, copy_bytes: usize) -> usize {
        if copy_bytes == 0 { return 0; }
        let tail_rem = pool.tail_remaining();
        if copy_bytes <= tail_rem { return usize::from(!self.can_extend_tail(pool)); }
        usize::from(tail_rem > 0 && !self.can_extend_tail(pool))
            + (copy_bytes - tail_rem).div_ceil(pool.chunk_size().max(1))
    }

    fn entry_count(&self) -> usize {
        match self.mode { EntryMode::Copied { .. } => 1, EntryMode::Deque { .. } => self.entries.len(), _ => 0 }
    }

    pub(crate) fn exact_entry_target(&self, new_entries: usize) -> usize {
        (self.entry_count() + new_entries + ENTRY_SPLIT_SPARE).max(SEND_ENTRY_RESERVE)
    }

    pub(crate) fn entry_target(&self, new_entries: usize) -> usize {
        let needed = self.entry_count().saturating_add(new_entries).saturating_add(ENTRY_SPLIT_SPARE);
        if self.entries.capacity() >= needed { return self.entries.capacity(); }
        needed.max(SEND_ENTRY_RESERVE).max(self.entries.capacity().saturating_mul(2))
            .checked_next_power_of_two().unwrap_or(needed)
    }

    #[inline]
    pub(crate) fn has_entry_room(&self, new_entries: usize) -> bool {
        if new_entries <= 1 && matches!(self.mode, EntryMode::Empty | EntryMode::Copied { .. }) {
            return true;
        }
        new_entries.checked_add(ENTRY_SPLIT_SPARE)
            .is_some_and(|needed| self.entries.capacity() - self.entry_count() >= needed)
    }

    pub(crate) fn entry_growth_bytes(&self, new_entries: usize) -> Option<usize> {
        let needed = self.entry_count().checked_add(new_entries)?.checked_add(ENTRY_SPLIT_SPARE)?;
        if self.entries.capacity() >= needed { return Some(0); }
        Self::entry_bytes(self.entry_target(new_entries))
    }

    pub(crate) fn entry_bytes(target: usize) -> Option<usize> {
        target.checked_mul(size_of::<TxSeg>())
    }

    pub(crate) fn reserve_entries(&mut self, new_entries: usize) -> Result<(), ()> {
        let needed = self.entry_count().checked_add(new_entries)
            .and_then(|n| n.checked_add(ENTRY_SPLIT_SPARE)).ok_or(())?;
        if self.entries.capacity() >= needed { return Ok(()); }
        self.grow_entries(self.entry_target(new_entries))
    }

    pub(crate) fn grow_entries(&mut self, target: usize) -> Result<(), ()> {
        let additional = target.saturating_sub(self.entries.len());
        self.entries.try_reserve_exact(additional).map_err(|_| ())?;
        if matches!(self.mode, EntryMode::Unallocated) { self.mode = EntryMode::Empty; }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn append(&mut self, pool: &mut TxPool, input: &[u8]) -> usize {
        debug_assert!(input.len() <= self.remaining());
        self.append_sent(pool, input)
    }

    /// `append` for bytes that have been sent already: the limit, which may have been cut since,
    /// is for new ones.
    #[inline(always)]
    pub(crate) fn append_sent(&mut self, pool: &mut TxPool, input: &[u8]) -> usize {
        let n = input.len();
        if n == 0 { return 0; }
        if n <= pool.tail_remaining() {
            if matches!(self.mode, EntryMode::Empty) {
                let (chunk, offset) = pool.append_to_tail_and_dup(input);
                (self.mode, self.len) = (EntryMode::Copied { chunk, offset }, n);
            } else if self.can_extend_tail(pool) {
                let (_, taken) = pool.append_to_tail_no_dup([input]);
                debug_assert_eq!(taken, n);
                self.extend_copy(taken as u32);
            } else {
                let (chunk, off) = pool.append_to_tail_and_dup(input);
                self.push_copy(chunk, off, n as u32);
            }
            return n;
        }
        self.append_slow(pool, input)
    }

    #[cold]
    #[inline(never)]
    fn append_slow(&mut self, pool: &mut TxPool, input: &[u8]) -> usize {
        pool.append_into(input, |arena, tail, offset, taken| {
            if self.unmarked_tail().is_some_and(|(c, end)| end == offset && arena.same_chunk(c, tail)) {
                self.extend_copy(taken);
            } else {
                self.push_copy(arena.dup(tail), offset, taken);
            }
        })
    }

    /// Copy a ring flight at its sequence offset. Two runs separated by a flight in chunks
    /// need distinct entries even when the copies touch in the pool. Until the copies all
    /// succeed the gaps are empty, so rollback gives back only the copies.
    pub(crate) fn append_slot(&mut self, pool: &mut TxPool, start: usize, input: &[u8]) -> usize {
        if start == self.len { return self.append_sent(pool, input); }
        self.materialize();
        self.len = start;
        pool.append_into(input, |arena, chunk, offset, len| self.push_copy(arena.dup(chunk), offset, len))
    }

    /// Take an existing range. Only a younger ring flight can have put an entry ahead of it.
    pub(crate) fn take_flight(&mut self, start: usize, chunk: ChunkRef, offset: u32, len: u32) {
        if start == self.len { return self.push_copy(chunk, offset, len); }
        assert!(self.entries.len() < self.entries.capacity(), "TxSeg entries not reserved before insert");
        let index = self.entries.partition_point(|s| self.seg_start(s) < start);
        let data = TxSegData::Chunk { chunk, offset, len };
        self.entries.insert(index, TxSeg { start: self.head.wrapping_add(start as u32), data, flags: 0 });
        *self.mode.deque_bytes_mut() += len as usize;
    }

    fn extend_copy(&mut self, taken: u32) {
        if let EntryMode::Deque { chunk_bytes } = &mut self.mode {
            let TxSegData::Chunk { len, .. } = &mut self.entries.back_mut().unwrap().data else { unreachable!() };
            *len += taken;
            *chunk_bytes += taken as usize;
        }
        self.len += taken as usize;
    }

    pub(crate) fn push_copy(&mut self, chunk: ChunkRef, offset: u32, taken: u32) {
        if matches!(self.mode, EntryMode::Empty) {
            self.mode = EntryMode::Copied { chunk, offset };
        } else {
            self.materialize();
            assert!(self.entries.len() < self.entries.capacity(), "TxSeg entries not reserved before append");
            self.entries.push_back(TxSeg {
                start: self.head.wrapping_add(self.len as u32),
                data: TxSegData::Chunk { chunk, offset, len: taken },
                flags: 0,
            });
            *self.mode.deque_bytes_mut() += taken as usize;
        }
        self.len += taken as usize;
    }

    fn materialize(&mut self) {
        if matches!(self.mode, EntryMode::Deque { .. }) { return; }
        match core::mem::replace(&mut self.mode, EntryMode::Deque { chunk_bytes: self.len }) {
            EntryMode::Copied { chunk, offset } => {
                debug_assert!(self.entries.is_empty() && self.entries.capacity() >= SEND_ENTRY_RESERVE);
                self.entries.push_back(TxSeg {
                    start: self.head,
                    data: TxSegData::Chunk { chunk, offset, len: self.len as u32 },
                    flags: u8::from(self.push_end != 0) | (u8::from(self.eor_end != 0) << 1),
                });
            }
            EntryMode::Empty => {}
            _ => unreachable!("send entries must be reserved before materialization"),
        }
    }

    #[cfg(test)]
    pub(crate) fn write(&mut self, pool: &mut TxPool, input: &[u8]) -> usize {
        let count = input.len().min(self.remaining());
        if count == 0 { return 0; }
        let needed = self.needed_entries_for_copy(pool, count);
        self.reserve_entries(needed).expect("test SendBuffer::write entry reservation failed");
        self.append(pool, &input[..count])
    }

    #[inline]
    fn seg_start(&self, seg: &TxSeg) -> usize { seg.start.wrapping_sub(self.head) as usize }

    #[inline]
    fn entry_at(&self, offset: usize) -> Option<usize> {
        if offset >= self.len || !matches!(self.mode, EntryMode::Deque { .. }) { return None; }
        if offset < self.entries[0].len() { return Some(0); }
        let last = self.entries.len() - 1;
        if offset >= self.seg_start(&self.entries[last]) { return Some(last); }
        let head = self.head;
        let idx = self.entries.partition_point(|s| s.start.wrapping_sub(head) as usize <= offset) - 1;
        debug_assert!(idx < self.entries.len());
        Some(idx)
    }

    #[inline]
    fn visit_range<'a>(&'a self, offset: usize, count: usize, mut f: impl FnMut(&'a TxSeg, usize, usize) -> bool) -> usize {
        let Some(first) = self.entry_at(offset) else { return 0 };
        let (mut rel, mut covered) = (offset - self.seg_start(&self.entries[first]), 0);
        for seg in self.entries.range(first..) {
            let take = (seg.len() - rel).min(count - covered);
            if !f(seg, rel, take) { break; }
            covered += take;
            if covered == count { break; }
            rel = 0;
        }
        covered
    }

    fn find_flag_in(&self, offset: usize, end: usize, flag: u8) -> Option<usize> {
        if offset >= end { return None; }
        let first = self.entry_at(offset)?;
        for seg in self.entries.range(first..) {
            let seg_end = self.seg_start(seg) + seg.len();
            if seg_end > end { break; }
            if seg.flags & flag != 0 { return Some(seg_end); }
        }
        None
    }

    /// Marks the byte at `offset`, which splits its entry unless it is the entry's last. It never
    /// allocates: a split that a full ring has no room for is left out, and so is the mark.
    fn set_flags_at(&mut self, pool: &mut TxPool, offset: usize, bits: u8) -> bool {
        if offset >= self.len { return false; }
        if bits == 0 { return true; }
        if matches!(self.mode, EntryMode::Copied { .. }) {
            if offset + 1 == self.len { return true; }
            self.materialize();
        }
        let idx = self.entry_at(offset).unwrap();
        let (seg_start, seg_len) = (self.seg_start(&self.entries[idx]), self.entries[idx].len());
        if offset + 1 == seg_start + seg_len {
            self.entries[idx].flags |= bits;
            return true;
        }
        if self.entries.len() == self.entries.capacity() { return false; }
        let (left_len, right_len) = (offset + 1 - seg_start, seg_len - (offset + 1 - seg_start));
        let (left_contig, mut right_flags) = (
            self.entries[idx].flags & FLAG_CONTIGUOUS_SHARED,
            self.entries[idx].flags & FLAG_MARK_MASK,
        );
        let right_start = self.entries[idx].start.wrapping_add(left_len as u32);
        let right_data = match &mut self.entries[idx].data {
            TxSegData::Chunk { chunk, offset: coff, len } => {
                *len = left_len as u32;
                TxSegData::Chunk { chunk: pool.dup(chunk), offset: *coff + left_len as u32, len: right_len as u32 }
            }
            TxSegData::Shared(p) => {
                let right = p.slice(left_len..seg_len).unwrap();
                *p = p.slice(0..left_len).unwrap();
                self.shared_entries += 1;
                right_flags |= FLAG_CONTIGUOUS_SHARED;
                TxSegData::Shared(right)
            }
            TxSegData::Released(len) => { *len = left_len as u32; TxSegData::Released(right_len as u32) }
        };
        self.entries[idx].flags = left_contig | bits;
        self.entries.insert(idx + 1, TxSeg { start: right_start, data: right_data, flags: right_flags });
        true
    }

    fn try_coalesce_with_next(&mut self, pool: &mut TxPool, idx: usize) -> bool {
        if idx + 1 >= self.entries.len() || (self.entries[idx].flags & FLAG_MARK_MASK) != 0 { return false; }
        let can_merge = match (&self.entries[idx].data, &self.entries[idx + 1].data) {
            (TxSegData::Chunk { chunk: c1, offset: o1, len: l1 }, TxSegData::Chunk { chunk: c2, offset: o2, .. }) => {
                pool.same_chunk(c1, c2) && *o1 + *l1 == *o2
            }
            (TxSegData::Shared(p1), TxSegData::Shared(p2)) => p1.join(p2).is_some(),
            (TxSegData::Released(_), TxSegData::Released(_)) => true,
            _ => false,
        };
        if !can_merge { return false; }
        let next = self.entries.remove(idx + 1).unwrap();
        let cur = &mut self.entries[idx];
        cur.flags = (cur.flags & FLAG_CONTIGUOUS_SHARED) | (next.flags & FLAG_MARK_MASK);
        match (&mut cur.data, next.data) {
            (TxSegData::Chunk { len: l1, .. }, TxSegData::Chunk { chunk: c2, len: l2, .. }) => {
                *l1 += l2;
                pool.release(c2);
            }
            (TxSegData::Shared(p1), TxSegData::Shared(p2)) => {
                *p1 = p1.join(&p2).unwrap();
                self.shared_entries -= 1;
                if next.flags & FLAG_CONTIGUOUS_SHARED == 0 { self.shared_spans -= 1; }
            }
            (TxSegData::Released(l1), TxSegData::Released(l2)) => *l1 += l2,
            _ => unreachable!(),
        }
        true
    }

    pub(crate) fn mark_push(&mut self) {
        if self.len != 0 {
            self.set_tail_flags(FLAG_PUSH);
            self.note_push(self.len - 1);
        }
    }

    #[inline]
    fn push_offset(&self) -> Option<usize> { self.push_end.checked_sub(1) }

    #[inline]
    pub(crate) fn push_after(&self, offset: usize) -> bool { self.push_end > offset }

    fn note_push(&mut self, offset: usize) {
        match self.push_offset() {
            Some(last) if offset < last => self.single_push_len = self.single_push_len.min(last - offset),
            Some(last) if offset == last => {}
            prev => {
                self.single_push_len = prev.map_or(offset + 1, |last| offset - last);
                self.push_end = offset + 1;
            }
        }
    }

    fn find_last_flag(&self, flag: u8) -> usize {
        self.entries.iter().rev().find(|s| s.flags & flag != 0)
            .map_or(0, |s| self.seg_start(s) + s.len())
    }

    fn find_last_push(&mut self) {
        self.push_end = self.find_last_flag(FLAG_PUSH);
        self.single_push_len = 1;
    }

    #[inline]
    pub(crate) fn pushed(&self, offset: usize, count: usize) -> bool {
        let Some(last) = self.push_offset().filter(|&l| l >= offset) else { return false };
        let dist = last - offset;
        dist < count || (dist >= self.single_push_len && self.pushed_slow(offset, count))
    }

    #[cold]
    #[inline(never)]
    fn pushed_slow(&self, offset: usize, count: usize) -> bool {
        self.find_flag_in(offset, offset.saturating_add(count).min(self.len), FLAG_PUSH).is_some()
    }

    pub(crate) fn first_pushed_segment(&self, offset: usize, size: usize, segments: usize) -> Option<usize> {
        let dist = self.push_offset().filter(|&l| l >= offset)? - offset;
        let holding_last = dist / size;
        if dist < self.single_push_len {
            return (holding_last < segments).then_some(holding_last);
        }
        let scan_end = offset.saturating_add(holding_last.min(segments).saturating_mul(size)).min(self.len);
        self.find_flag_in(offset, scan_end, FLAG_PUSH)
            .map(|seg_end| (seg_end - 1 - offset) / size)
            .or_else(|| (holding_last < segments).then_some(holding_last))
    }

    #[inline]
    pub(crate) fn push_at_end(&self, offset: usize, count: usize) -> bool {
        count != 0 && offset.checked_add(count) == Some(self.push_end) && count <= self.single_push_len
    }

    /// One mark at the end of the range in place of all within it. With a full ring the range may end
    /// without its mark, which costs a retransmission from the middle of the queue its PSH and nothing
    /// else; in Linux the first half of a split packet never keeps it (`tcp_fragment`). The end of the
    /// queue takes no split, so the last buffered segment always keeps it.
    pub(crate) fn collapse_push(&mut self, pool: &mut TxPool, offset: usize, count: usize) {
        if count == 0 || self.push_at_end(offset, count) { return; }
        let range_end = offset.saturating_add(count).min(self.len);
        if matches!(self.mode, EntryMode::Copied { .. }) {
            if offset.checked_add(count) == Some(self.len) { self.note_push(self.len - 1); return; }
            self.materialize();
        }
        let mut cleared_last = false;
        if offset < range_end && let Some(mut idx) = self.entry_at(offset) {
            while idx < self.entries.len() {
                let seg_end = self.seg_start(&self.entries[idx]) + self.entries[idx].len();
                if seg_end > range_end { break; }
                if self.entries[idx].flags & FLAG_PUSH != 0 {
                    cleared_last |= Some(seg_end - 1) == self.push_offset();
                    self.entries[idx].flags &= !FLAG_PUSH;
                    if (self.entries[idx].flags & FLAG_MARK_MASK) == 0 && self.try_coalesce_with_next(pool, idx) {
                        continue;
                    }
                }
                idx += 1;
            }
        }
        let end = offset + count - 1;
        if self.set_flags_at(pool, end, FLAG_PUSH) {
            self.note_push(end);
        } else if cleared_last {
            self.find_last_push();
        }
    }

    /// Whether `finish_send` finds no room to mark `offset`, which lies within an entry.
    pub(crate) fn mark_needs_entry(&self, offset: usize) -> bool {
        matches!(self.mode, EntryMode::Deque { .. })
            && self.entries.len() == self.entries.capacity()
            && self.entry_at(offset).is_some_and(|i| offset + 1 != self.seg_start(&self.entries[i]) + self.entries[i].len())
    }

    pub(crate) fn finish_send(&mut self, pool: &mut TxPool, offset: usize, push: bool, end_of_record: bool) {
        let bits = u8::from(push) | (u8::from(end_of_record) << 1);
        if self.set_flags_at(pool, offset, bits) {
            if push { self.note_push(offset); }
            if end_of_record && self.eor_end <= offset { self.eor_end = offset + 1; }
        }
    }

    #[inline]
    pub(crate) fn finish_append(&mut self, push: bool, end_of_record: bool) {
        if push || end_of_record {
            let end = self.len;
            self.set_tail_flags(u8::from(push) | (u8::from(end_of_record) << 1));
            if push {
                debug_assert!(end > self.push_end);
                self.single_push_len = end - self.push_end;
                self.push_end = end;
            }
            if end_of_record { self.eor_end = end; }
        }
    }

    fn set_tail_flags(&mut self, bits: u8) {
        if !matches!(self.mode, EntryMode::Copied { .. }) {
            self.entries.back_mut().expect("mark requires a nonempty buffer").flags |= bits;
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_end_of_record(&mut self) {
        if self.len != 0 { self.set_tail_flags(FLAG_EOR); self.eor_end = self.len; }
    }

    pub(crate) fn ends_record(&self) -> bool { self.len != 0 && self.record_ends_after(self.len - 1) }

    #[inline]
    pub(crate) fn record_ends_after(&self, offset: usize) -> bool { self.eor_end > offset }

    #[inline]
    pub(crate) fn record_len(&self, offset: usize, limit: usize) -> usize {
        self.record_len_within(offset, limit.min(self.len.saturating_sub(offset)))
    }

    #[inline]
    pub(crate) fn record_len_within(&self, offset: usize, limit: usize) -> usize {
        debug_assert!(limit <= self.len.saturating_sub(offset));
        if !self.record_ends_after(offset) || limit == 0 { return limit; }
        self.record_len_eor(offset, limit)
    }

    #[cold]
    #[inline(never)]
    fn record_len_eor(&self, offset: usize, limit: usize) -> usize {
        self.find_flag_in(offset, offset + limit, FLAG_EOR).map_or(limit, |seg_end| seg_end - offset)
    }

    pub(crate) fn tail_record_offset(&self, offset: usize, count: usize) -> usize {
        let count = count.min(self.len.saturating_sub(offset));
        if count <= 1 || !self.record_ends_after(offset) { return offset; }
        let search_end = offset + count - 1;
        let Some(mut idx) = self.entry_at(search_end - 1) else { return offset };
        loop {
            let seg = &self.entries[idx];
            let seg_end = self.seg_start(seg) + seg.len();
            if seg_end <= offset { break; }
            if seg_end <= search_end && seg.flags & FLAG_EOR != 0 { return seg_end; }
            if idx == 0 { break; }
            idx -= 1;
        }
        offset
    }

    #[inline]
    fn settle_ptb(&mut self) {
        if self.ptb.is_empty() {
            debug_assert_eq!(self.ptb, PtbMarks::default());
            self.has_ptb = false;
        }
    }

    pub(crate) fn mark_ptb(&mut self, offset: usize, count: usize) -> usize {
        if count == 0 || offset >= self.len { return 0; }
        let added = self.ptb.mark_ptb(offset, count, self.len);
        self.has_ptb = !self.ptb.is_empty();
        added
    }

    pub(crate) fn release_ptb(&mut self, offset: usize, count: usize) -> (usize, usize) {
        if !self.has_ptb { debug_assert_eq!(self.ptb, PtbMarks::default()); return (0, 0); }
        let res = self.ptb.release_ptb(offset, count, self.len);
        self.settle_ptb();
        res
    }

    pub(crate) fn mark_ptb_copy(&mut self, offset: usize, count: usize) -> usize {
        if count == 0 || offset >= self.len { return 0; }
        let added = self.ptb.mark_ptb_copy(offset, count, self.len);
        self.has_ptb = !self.ptb.is_empty();
        added
    }

    pub(crate) fn clear_ptb_copy(&mut self, offset: usize, count: usize) -> usize {
        if !self.has_ptb { debug_assert_eq!(self.ptb, PtbMarks::default()); return 0; }
        let cleared = self.ptb.clear_ptb_copy(offset, count, self.len);
        self.settle_ptb();
        cleared
    }

    pub(crate) fn mark_retransmitted(&mut self, offset: usize, count: usize) -> usize {
        if count == 0 || offset >= self.len { return 0; }
        let cleared = self.ptb.mark_retransmitted(offset, count, self.len);
        self.has_ptb = !self.ptb.is_empty();
        cleared
    }

    pub(crate) fn next_ptb(&self, offset: usize, end: usize, limit: usize) -> Option<(usize, usize)> {
        if !self.has_ptb { debug_assert_eq!(self.ptb, PtbMarks::default()); return None; }
        self.ptb.next_ptb(offset, end, limit, self.len)
    }

    pub(crate) fn next_ptb_copy(&self, offset: usize, end: usize) -> Option<(usize, usize)> {
        if !self.has_ptb { debug_assert_eq!(self.ptb, PtbMarks::default()); return None; }
        self.ptb.next_ptb_copy(offset, end, self.len)
    }

    pub(crate) fn count_ptb(&self, offset: usize, count: usize) -> usize {
        if !self.has_ptb { debug_assert_eq!(self.ptb, PtbMarks::default()); return 0; }
        self.ptb.count_ptb(offset, count, self.len)
    }

    #[cfg(test)]
    pub(crate) fn ptb_pending(&self, offset: usize) -> bool { self.has_ptb && self.ptb.ptb_pending(offset, self.len) }
    #[cfg(test)]
    pub(crate) fn ptb_copy(&self, offset: usize) -> bool { self.has_ptb && self.ptb.ptb_copy(offset, self.len) }
    #[cfg(test)]
    pub(crate) fn retransmitted(&self, offset: usize) -> bool { self.has_ptb && self.ptb.retransmitted(offset, self.len) }

    fn release_seg(&mut self, pool: &mut TxPool, seg: TxSeg) {
        match seg.data {
            TxSegData::Chunk { chunk, len, .. } => {
                *self.mode.deque_bytes_mut() -= len as usize;
                pool.release(chunk);
            }
            TxSegData::Shared(_) => {
                self.shared_entries -= 1;
                if seg.flags & FLAG_CONTIGUOUS_SHARED == 0 { self.shared_spans -= 1; }
            }
            TxSegData::Released(_) => {}
        }
    }

    pub(crate) fn truncate(&mut self, pool: &mut TxPool, len: usize) {
        if len >= self.len { return; }
        if len == 0 { self.clear_chunks(pool); return; }
        self.materialize();
        let mut drop_bytes = self.len - len;
        while drop_bytes > 0 {
            let back_len = self.entries.back().unwrap().len();
            if drop_bytes >= back_len {
                let seg = self.entries.pop_back().unwrap();
                self.release_seg(pool, seg);
                drop_bytes -= back_len;
            } else {
                let (back, keep) = (self.entries.back_mut().unwrap(), back_len - drop_bytes);
                back.flags &= !FLAG_MARK_MASK;
                match &mut back.data {
                    TxSegData::Chunk { len: n, .. } => { *self.mode.deque_bytes_mut() -= drop_bytes; *n = keep as u32; }
                    TxSegData::Shared(p) => *p = p.slice(0..keep).unwrap(),
                    TxSegData::Released(n) => *n = keep as u32,
                }
                drop_bytes = 0;
            }
        }
        self.len = len;
        if self.has_ptb {
            self.ptb.truncate(len);
            self.settle_ptb();
        }
        if self.push_end > len { self.find_last_push(); }
        if self.eor_end > len { self.eor_end = self.find_last_flag(FLAG_EOR); }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
    //# The acknowledgment mechanism employed is cumulative so that an acknowledgment of
    //# sequence number X indicates that all octets up to but not including X have been
    //# received.
    #[inline(always)]
    pub(crate) fn acknowledge(&mut self, pool: &mut TxPool, count: usize) -> Result<(), ()> {
        if count == 0 { return Ok(()); }
        if count == self.len {
            self.clear_chunks(pool);
            self.head = self.head.wrapping_add(count as u32);
            return Ok(());
        }
        if count > self.len { return Err(()); }
        self.acknowledge_partial(pool, count);
        Ok(())
    }

    #[inline(never)]
    fn acknowledge_partial(&mut self, pool: &mut TxPool, count: usize) {
        self.materialize();
        let mut rem = count;
        while rem > 0 {
            let front_len = self.entries.front().unwrap().len();
            if rem >= front_len {
                let seg = self.entries.pop_front().unwrap();
                self.release_seg(pool, seg);
                rem -= front_len;
            } else {
                let front = self.entries.front_mut().unwrap();
                front.start = front.start.wrapping_add(rem as u32);
                match &mut front.data {
                    TxSegData::Chunk { offset, len: n, .. } => {
                        *offset += rem as u32;
                        *n -= rem as u32;
                        *self.mode.deque_bytes_mut() -= rem;
                    }
                    TxSegData::Shared(p) => *p = p.slice(rem..p.len()).unwrap(),
                    TxSegData::Released(n) => *n -= rem as u32,
                }
                rem = 0;
            }
        }
        if self.shared_entries != 0
            && let Some(front) = self.entries.front_mut()
            && front.flags & FLAG_CONTIGUOUS_SHARED != 0
        {
            front.flags &= !FLAG_CONTIGUOUS_SHARED;
            self.shared_spans += 1;
        }
        self.len -= count;
        self.head = self.head.wrapping_add(count as u32);
        if self.has_ptb {
            self.ptb.drop_prefix(count);
            self.settle_ptb();
        }
        self.push_end = self.push_end.saturating_sub(count);
        self.eor_end = self.eor_end.saturating_sub(count);
    }

    #[cfg(test)]
    pub(crate) fn contiguous<'a>(&'a self, arena: &'a ChunkArena, offset: usize, limit: usize) -> Option<&'a [u8]> {
        self.selected_slice(arena, offset, self.record_len(offset, limit))
    }

    #[cfg(test)]
    pub(crate) fn selected_slice<'a>(&'a self, arena: &'a ChunkArena, offset: usize, count: usize) -> Option<&'a [u8]> {
        debug_assert_eq!(self.record_len(offset, count), count);
        if self.shared_entries != 0 { return None; }
        if count == 0 { return (offset <= self.len).then_some(&[][..]); }
        self.single_tx_slice(arena, offset, count)
    }

    #[inline]
    pub(crate) fn plan_len(&self, offset: usize, limit: usize) -> usize {
        self.selection_len(offset, self.record_len(offset, limit))
    }

    #[cfg(test)]
    pub(crate) fn copy(&self, arena: &ChunkArena, offset: usize, out: &mut [u8]) -> usize {
        let count = self.plan_len(offset, out.len());
        if count == 0 || (self.shared_output.is_some() && self.shared_prefix(offset, count, usize::MAX) == count) {
            return count;
        }
        if let Some((chunk, range)) = self.front_chunk_range(offset, count) {
            out[..count].copy_from_slice(arena.get(chunk).bytes(range));
            return count;
        }
        let mut written = 0;
        self.visit_range(offset, count, |seg, rel, take| {
            match &seg.data {
                TxSegData::Chunk { chunk, offset: coff, .. } => {
                    let s = *coff as usize + rel;
                    out[written..written + take].copy_from_slice(arena.get(chunk).bytes(s..s + take));
                }
                TxSegData::Shared(p) => out[written..written + take].copy_from_slice(&p.as_slice()[rel..rel + take]),
                TxSegData::Released(_) => { debug_assert!(false, "copy from released shared segment"); out[written..written + take].fill(0); }
            }
            written += take;
            true
        })
    }

    pub(crate) fn copy_exact_chunks(&self, arena: &ChunkArena, offset: usize, out: &mut [u8]) -> bool {
        let count = out.len();
        if self.shared_entries != 0 || offset.checked_add(count).is_none_or(|e| e > self.len) { return false; }
        if count == 0 { return true; }
        if let Some((chunk, range)) = self.front_chunk_range(offset, count) {
            out.copy_from_slice(arena.get(chunk).bytes(range));
            return true;
        }
        let mut written = 0;
        self.visit_range(offset, count, |seg, rel, take| match &seg.data {
            TxSegData::Chunk { chunk, offset: coff, .. } => {
                let s = *coff as usize + rel;
                out[written..written + take].copy_from_slice(arena.get(chunk).bytes(s..s + take));
                written += take;
                true
            }
            _ => false,
        }) == count
    }

    #[inline]
    pub(crate) fn front_tx_part<'a>(&'a self, arena: &'a ChunkArena, offset: usize, count: usize) -> Option<TxPart<'a>> {
        let (chunk, range) = self.front_chunk_range(offset, count)?;
        ChunkSlice::new(arena.get(chunk), range).map(TxPart::Chunk)
    }

    fn front_chunk_range(&self, offset: usize, count: usize) -> Option<(&ChunkRef, core::ops::Range<usize>)> {
        let (chunk, start, len) = match &self.mode {
            EntryMode::Copied { chunk, offset } => (chunk, *offset, self.len),
            EntryMode::Deque { .. } => match &self.entries.front()?.data {
                TxSegData::Chunk { chunk, offset, len } => (chunk, *offset, *len as usize),
                _ => return None,
            },
            _ => return None,
        };
        if offset.checked_add(count)? > len { return None; }
        let s = start as usize + offset;
        Some((chunk, s..s + count))
    }

    #[inline(always)]
    pub(crate) fn single_tx_slice<'a>(&'a self, arena: &'a ChunkArena, offset: usize, count: usize) -> Option<&'a [u8]> {
        if count == 0 { return None; }
        if let Some((chunk, range)) = self.front_chunk_range(offset, count) {
            return Some(arena.get(chunk).bytes(range));
        }
        self.single_tx_slice_slow(arena, offset, count)
    }

    #[inline(never)]
    fn single_tx_slice_slow<'a>(&'a self, arena: &'a ChunkArena, offset: usize, count: usize) -> Option<&'a [u8]> {
        let seg = &self.entries[self.entry_at(offset)?];
        let rel = offset - self.seg_start(seg);
        if rel.checked_add(count)? > seg.len() { return None; }
        match &seg.data {
            TxSegData::Chunk { chunk, offset: coff, .. } => {
                let s = *coff as usize + rel;
                Some(arena.get(chunk).bytes(s..s + count))
            }
            TxSegData::Shared(p) => Some(&p.as_slice()[rel..rel + count]),
            TxSegData::Released(_) => None,
        }
    }

    pub(crate) fn tx_parts<'a>(&'a self, arena: &'a ChunkArena, offset: usize, count: usize, out: &mut TxPartsBuf<'a>) -> usize {
        let count = count.min(self.len.saturating_sub(offset));
        if count == 0 { return 0; }
        if let Some(part) = self.front_tx_part(arena, offset, count) {
            out.push_merged(part);
            return count;
        }
        self.visit_range(offset, count, |seg, rel, take| match &seg.data {
            TxSegData::Chunk { chunk, offset: coff, .. } => {
                let s = *coff as usize + rel;
                out.push_merged(TxPart::Chunk(ChunkSlice::new(arena.get(chunk), s..s + take).expect("chunk slice in bounds")));
                true
            }
            TxSegData::Shared(p) => {
                out.push(TxPart::Shared(PayloadSlice::new(p, rel..rel + take).expect("payload slice in bounds")));
                true
            }
            TxSegData::Released(_) => { debug_assert!(false, "tx_parts from released shared segment"); false }
        })
    }

    pub(crate) fn dup_tx_parts(&self, pool: &mut TxPool, offset: usize, count: usize, out: &mut Vec<OwnedTxPart>) -> usize {
        let count = count.min(self.len.saturating_sub(offset));
        if count == 0 { return 0; }
        if let Some((chunk, range)) = self.front_chunk_range(offset, count) {
            Self::dup_chunk_part(pool, chunk, range.start as u32, count as u32, out);
            return count;
        }
        self.visit_range(offset, count, |seg, rel, take| match &seg.data {
            TxSegData::Chunk { chunk, offset: coff, .. } => {
                Self::dup_chunk_part(pool, chunk, *coff + rel as u32, take as u32, out);
                true
            }
            TxSegData::Shared(p) => {
                let sliced = p.slice(rel..rel + take).unwrap();
                if let Some(OwnedTxPart::Shared(prev)) = out.last_mut() && let Some(joined) = prev.join(&sliced) {
                    *prev = joined;
                } else {
                    out.push(OwnedTxPart::Shared(sliced));
                }
                true
            }
            TxSegData::Released(_) => { debug_assert!(false, "dup_tx_parts from released shared segment"); false }
        })
    }

    fn dup_chunk_part(pool: &mut TxPool, chunk: &ChunkRef, start: u32, len: u32, out: &mut Vec<OwnedTxPart>) {
        if let Some(OwnedTxPart::Chunk { chunk: pc, offset: po, len: pl }) = out.last_mut()
            && pool.same_chunk(pc, chunk) && *po + *pl == start
        {
            *pl += len;
        } else {
            out.push(OwnedTxPart::Chunk { chunk: pool.dup(chunk), offset: start, len });
        }
    }

    #[inline]
    pub(crate) fn shared_spans(&self) -> usize { self.shared_spans }

    /// Entries in use and entries the ring holds.
    #[cfg(test)]
    pub(crate) fn entry_ring(&self) -> (usize, usize) { (self.entry_count(), self.entries.capacity()) }

    fn continues_shared(&self, payload: &Payload) -> bool {
        matches!(self.entries.back(), Some(TxSeg { data: TxSegData::Shared(e), .. }) if e.join(payload).is_some())
    }

    pub(crate) fn shared_room(&self, payload: &Payload, max_spans: usize) -> bool {
        self.shared_spans < max_spans || self.continues_shared(payload)
    }

    pub(crate) fn needed_entries_for_shared(&self, payload: &Payload) -> usize {
        usize::from(!payload.is_empty() && self.joined_shared(payload).is_none())
    }

    fn joined_shared(&self, payload: &Payload) -> Option<Payload> {
        let back = self.entries.back().filter(|b| b.flags & FLAG_MARK_MASK == 0)?;
        match &back.data { TxSegData::Shared(e) => e.join(payload), _ => None }
    }

    #[cfg(test)]
    pub(crate) fn prepare_shared(&mut self, payload: &Payload, peak_room: usize) -> Result<(), ()> {
        let needed = self.needed_entries_for_shared(payload);
        if self.entry_growth_bytes(needed).ok_or(())? > peak_room { return Err(()); }
        self.reserve_entries(needed)
    }

    pub(crate) fn write_shared(&mut self, payload: Payload) -> usize {
        let count = payload.len().min(self.remaining());
        if count == 0 { return 0; }
        let payload = payload.slice(0..count).unwrap();
        self.materialize();
        if let Some(joined) = self.joined_shared(&payload) {
            self.entries.back_mut().unwrap().data = TxSegData::Shared(joined);
        } else {
            assert!(self.entries.len() < self.entries.capacity(), "TxSeg entries not reserved before write_shared");
            let contiguous = self.continues_shared(&payload);
            self.entries.push_back(TxSeg {
                start: self.head.wrapping_add(self.len as u32),
                data: TxSegData::Shared(payload),
                flags: if contiguous { FLAG_CONTIGUOUS_SHARED } else { 0 },
            });
            self.shared_entries += 1;
            if !contiguous { self.shared_spans += 1; }
        }
        self.len += count;
        count
    }

    pub(crate) fn set_shared_output(&mut self, segments: Option<usize>) { self.shared_output = segments; }

    fn shared_prefix(&self, offset: usize, count: usize, max_segments: usize) -> usize {
        if self.shared_entries == 0 || count == 0 || max_segments == 0 { return 0; }
        let mut used = 0;
        self.visit_range(offset, count, |seg, _, _| {
            if !matches!(seg.data, TxSegData::Shared(_)) { return false; }
            if used == 0 || (seg.flags & FLAG_CONTIGUOUS_SHARED) == 0 {
                if used >= max_segments { return false; }
                used += 1;
            }
            true
        })
    }

    pub(crate) fn selection_len(&self, offset: usize, count: usize) -> usize {
        let Some(max) = self.shared_output else { return count };
        if self.shared_entries == 0 || count == 0 { return count; }
        let shared = self.shared_prefix(offset, count, max);
        if shared != 0 { return shared; }
        let Some(first) = self.entry_at(offset) else { return count };
        let limit = offset.saturating_add(count);
        for seg in self.entries.range(first..) {
            let start = self.seg_start(seg);
            if start >= limit { break; }
            if matches!(seg.data, TxSegData::Shared(_)) { return start - offset; }
        }
        count
    }

    pub(crate) fn shared_slices(&self, offset: usize, count: usize, out: &mut Vec<Payload>) -> bool {
        if count == 0 || self.shared_prefix(offset, count, out.capacity()) != count { return false; }
        self.visit_range(offset, count, |seg, rel, take| {
            let TxSegData::Shared(p) = &seg.data else { unreachable!("shared_prefix verified Shared") };
            let slice = p.slice(rel..rel + take).unwrap();
            if (seg.flags & FLAG_CONTIGUOUS_SHARED) != 0 && let Some(last) = out.last_mut() {
                *last = last.join(&slice).expect("contiguous shared entries must join");
            } else {
                out.push(slice);
            }
            true
        }) == count
    }

    pub(crate) fn release_shared(&mut self) {
        if self.shared_entries == 0 { return; }
        for seg in &mut self.entries {
            if let TxSegData::Shared(p) = &seg.data {
                seg.data = TxSegData::Released(p.len() as u32);
                seg.flags &= !FLAG_CONTIGUOUS_SHARED;
            }
        }
        (self.shared_entries, self.shared_spans) = (0, 0);
    }

    #[cfg(test)]
    fn debug_check_invariants(&self) {
        assert_eq!(self.has_ptb, !self.ptb.is_empty());
        if !self.has_ptb {
            assert_eq!(self.ptb, PtbMarks::default());
        }
        if matches!(self.mode, EntryMode::Copied { .. }) {
            assert!(self.len > 0 && self.entries.is_empty() && self.entries.capacity() >= SEND_ENTRY_RESERVE);
            assert!((self.push_end == 0 || self.push_end == self.len) && (self.eor_end == 0 || self.eor_end == self.len));
            assert_eq!((self.shared_entries, self.shared_spans), (0, 0));
            return;
        }
        let (mut pos, mut chunk_sum, mut shared_count, mut span_count) = (0, 0, 0, 0);
        for (i, seg) in self.entries.iter().enumerate() {
            assert!(seg.len() > 0 && self.seg_start(seg) == pos);
            match &seg.data {
                TxSegData::Chunk { len, .. } => { assert_eq!(seg.flags & FLAG_CONTIGUOUS_SHARED, 0); chunk_sum += *len as usize; }
                TxSegData::Shared(cur) => {
                    shared_count += 1;
                    if seg.flags & FLAG_CONTIGUOUS_SHARED == 0 { span_count += 1; }
                    else {
                        assert!(i > 0);
                        let TxSegData::Shared(prev) = &self.entries[i - 1].data else { panic!("bad contig shared"); };
                        assert!(prev.join(cur).is_some());
                    }
                }
                TxSegData::Released(_) => assert_eq!(seg.flags & FLAG_CONTIGUOUS_SHARED, 0),
            }
            pos += seg.len();
        }
        assert_eq!((pos, chunk_sum, shared_count, span_count, self.push_end, self.eor_end),
            (self.len, self.chunk_bytes(), self.shared_entries, self.shared_spans, self.find_last_flag(FLAG_PUSH), self.find_last_flag(FLAG_EOR)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_shrink_saturates_and_failed_growth_preserves_data() {
        let (mut pool, mut send) = (TxPool::heap(16), SendBuffer::new(8).unwrap());
        send.write(&mut pool, b"abcdef");
        send.mark_push();
        send.set_limit(2);
        assert!(send.remaining() == 0 && send.write(&mut pool, b"!") == 0 && send.reserve_entries(usize::MAX).is_err());
        send.set_limit(16);
        let mut out = [0; 6];
        assert!(send.copy(pool.arena(), 0, &mut out) == 6 && &out == b"abcdef" && send.pushed(0, 6));
        send.acknowledge(&mut pool, 5).unwrap();
        send.set_limit(2);
        assert_eq!(send.write(&mut pool, b"xy"), 1);
        send.clear_chunks(&mut pool);
    }

    #[test]
    // Checks prefix removal by byte count, not wire ACK validation.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
    //= type=test
    //# The acknowledgment mechanism employed is cumulative so that an acknowledgment of
    //# sequence number X indicates that all octets up to but not including X have been
    //# received.
    fn send_retains_partial_copy_and_acknowledges_without_growth() {
        let (mut pool, mut send) = (TxPool::heap(16), SendBuffer::new(4).unwrap());
        assert_eq!((send.capacity(), send.remaining(), send.write(&mut pool, b"abcdef"), send.write(&mut pool, b"x")), (4, 4, 4, 0));
        assert_eq!(send.acknowledge(&mut pool, 5), Err(()));
        let mut out = [b'!'; 6];
        assert_eq!((send.copy(pool.arena(), 1, &mut out), &out), (3, b"bcd!!!"));
        assert_eq!((send.copy(pool.arena(), usize::MAX, &mut out), send.len()), (0, 4));
        assert_eq!(send.acknowledge(&mut pool, 2), Ok(()));
        assert_eq!((send.write(&mut pool, b"efg"), send.copy(pool.arena(), 0, &mut out[..4]), &out[..4]), (2, 4, &b"cdef"[..]));
        assert_eq!((send.acknowledge(&mut pool, 4), send.acknowledge(&mut pool, 0), send.remaining()), (Ok(()), Ok(()), 4));
        assert!(SendBuffer::new(0).unwrap().write(&mut pool, b"a") == 0 && SendBuffer::new(usize::MAX).is_err());
        pool.release_tail();
        assert_eq!(pool.live(), 0);
    }

    #[test]
    fn eor_boundaries_tail_wrap_lowat_release_and_reservation() {
        let (mut pool, mut send) = (TxPool::heap(16), SendBuffer::new(8).unwrap());
        assert_eq!(send.write(&mut pool, b"abc"), 3);
        send.mark_end_of_record(); send.mark_push();
        send.write(&mut pool, b"defgh"); send.mark_end_of_record();
        send.collapse_push(&mut pool, 0, 5);
        let mut bytes = [0; 8];
        assert_eq!((send.record_len(0, 8), send.tail_record_offset(0, 8), send.tail_record_offset(0, 3), send.copy(pool.arena(), 0, &mut bytes), &bytes[..3]), (3, 3, 0, 3, &b"abc"[..]));
        send.set_limit(16);
        send.acknowledge(&mut pool, 2).unwrap();
        assert_eq!((send.copy(pool.arena(), 0, &mut bytes), bytes[0]), (1, b'c'));
        send.acknowledge(&mut pool, 1).unwrap();
        send.truncate(&mut pool, 3);
        send.write(&mut pool, b"ij");
        assert_eq!((send.copy(pool.arena(), 0, &mut bytes), &bytes[..5]), (5, &b"defij"[..]));
        send.clear_chunks(&mut pool); pool.release_tail(); assert_eq!(pool.live(), 0);

        // Drained send owns remaining bytes of pool tail.
        let (mut pool, mut send) = (TxPool::heap(8), SendBuffer::new(8).unwrap());
        assert_eq!(send.write(&mut pool, b"abc"), 3);
        send.finish_append(true, true); send.acknowledge(&mut pool, 3).unwrap();
        assert_eq!((pool.tail_remaining(), send.append(&mut pool, b""), send.append(&mut pool, b"defgh"), pool.tail_remaining(), send.chunk_bytes()), (5, 0, 5, 0, 5));
        assert!(send.contiguous(pool.arena(), 0, 5) == Some(&b"defgh"[..]) && !send.pushed(0, 5) && !send.ends_record());
        send.acknowledge(&mut pool, 5).unwrap(); assert_eq!(pool.live(), 0);

        // Stream position wrap & lowat admission.
        let (mut pool, mut send) = (TxPool::heap(64), SendBuffer::new(64).unwrap());
        send.head = u32::MAX - 4;
        let data = b"abcdefghijklmnopqr";
        for part in [&data[..3], &data[3..7], &data[7..12], &data[12..]] { assert_eq!(send.write(&mut pool, part), part.len()); send.mark_push(); }
        assert_eq!((send.entry_at(6), send.entry_at(8)), (Some(1), Some(2)));
        send.acknowledge(&mut pool, 5).unwrap();
        assert_eq!((send.entry_at(2), send.copy(pool.arena(), 1, &mut bytes), bytes.as_slice()), (Some(1), 8, &data[6..14]));
        send.clear_chunks(&mut pool);
        for cap in [0, 1, 6, 16384, 65536] {
            let mut s = SendBuffer::new(cap).unwrap();
            let charge = s.storage_bytes();
            assert_eq!((s.admission_room(0, Some(0)), s.admission_room(0, None), s.admission_room(0, Some(u32::MAX))), (0, cap, cap));
            s.write(&mut pool, &alloc::vec![1; cap.min(3)]);
            for n in [0, 3, 4, usize::MAX] { assert_eq!(s.admission_room(n, Some(4)), s.remaining().min(4usize.saturating_sub(n))); }
            assert_eq!(s.storage_bytes(), charge);
            s.clear_chunks(&mut pool);
        }
        let mut s = SendBuffer::new(32).unwrap();
        s.write(&mut pool, &[1; 8]); s.mark_end_of_record(); s.mark_push();
        s.set_limit(64); assert_eq!(s.admission_room(8, Some(10)), 2);
        s.truncate(&mut pool, 5); assert_eq!(s.admission_room(5, Some(10)), 5);
        s.set_limit(6); assert_eq!(s.admission_room(5, Some(10)), 1);
        s.set_limit(4); assert_eq!(s.admission_room(5, Some(10)), 0);
        s.acknowledge(&mut pool, 5).unwrap(); assert_eq!(s.admission_room(0, Some(10)), 4);
        pool.release_tail(); assert_eq!(pool.live(), 0);

        // Release/reuse & failed reservation atomicity.
        let (mut pool, mut send) = (TxPool::heap(16), SendBuffer::new(64).unwrap());
        send.write(&mut pool, &[1; 12]); send.acknowledge(&mut pool, 8).unwrap();
        send.write(&mut pool, b"abcdefghij"); send.mark_push();
        let storage = send.storage_bytes();
        assert_eq!(crate::allocation_tests::fail_after(0, || send.reserve_entries(1)), Ok(()));
        assert_eq!(crate::allocation_tests::fail_after(0, || send.reserve_entries(64)), Err(()));
        assert!(send.storage_bytes() == storage && crate::allocation_tests::fail_after(0, || SendBuffer::new(1).is_err()));
        assert!(send.reserve_entries(64).is_ok() && send.storage_bytes() > storage);
        let mut out14 = [0; 14];
        assert!(send.copy(pool.arena(), 0, &mut out14) == 14 && &out14 == b"\x01\x01\x01\x01abcdefghij" && send.pushed(13, 1) && !send.pushed(0, 13));
        send.acknowledge(&mut pool, 14).unwrap(); send.release(); assert_eq!(send.storage_bytes(), 0);
        let payload = Payload::from_vec(alloc::vec![9; 5]);
        send.prepare_shared(&payload, usize::MAX).unwrap();
        assert!(send.write_shared(payload.clone()) == 5 && send.shared_slices(0, 5, &mut Vec::with_capacity(4)));
        send.acknowledge(&mut pool, 5).unwrap(); send.release(); assert_eq!(send.storage_bytes(), 0);
        send.prepare_shared(&payload, usize::MAX).unwrap();
        assert!(send.write_shared(payload) == 5 && send.copy(pool.arena(), 0, &mut bytes) == 5 && &bytes[..5] == &[9; 5]);
        send.clear_chunks(&mut pool); pool.release_tail(); assert_eq!(pool.live(), 0);
    }

    #[test]
    fn collapse_push_multi_chunk_shared_parts_ptb_and_invariants() {
        let (mut pool, mut send) = (TxPool::heap(16), SendBuffer::new(128).unwrap());
        assert_eq!(send.write(&mut pool, b"abcdef"), 6);
        send.mark_push(); assert_eq!(send.single_push_len, 6);
        send.collapse_push(&mut pool, 0, 6); assert!(send.pushed(5, 1) && !send.pushed(0, 5));
        send.finish_send(&mut pool, 2, true, false); assert_eq!(send.single_push_len, 3);
        send.collapse_push(&mut pool, 3, 3); assert!(send.pushed(2, 1) && send.pushed(5, 1) && !send.pushed(3, 2));
        send.collapse_push(&mut pool, 2, 4); assert!(!send.pushed(0, 5) && send.pushed(5, 1));
        send.acknowledge(&mut pool, 3).unwrap();
        send.finish_send(&mut pool, 0, true, false);
        send.collapse_push(&mut pool, 1, 2); assert!(send.pushed(0, 1) && send.pushed(2, 1));
        send.collapse_push(&mut pool, 0, 3); assert!(!send.pushed(0, 2) && send.pushed(2, 1));
        send.finish_send(&mut pool, 0, true, false); send.truncate(&mut pool, 2);
        assert_eq!(send.single_push_len, 1);
        send.collapse_push(&mut pool, 0, 1); assert!(send.pushed(0, 1) && !send.pushed(1, 1));
        send.acknowledge(&mut pool, 2).unwrap(); send.release(); pool.release_tail();

        // Multi-chunk copied + contiguous & discontiguous shared spans + interior split/coalesce/parts.
        assert_eq!(send.write(&mut pool, b"0123456789abcdef"), 16);
        assert_eq!(send.write(&mut pool, b"ABCDEFGHIJ"), 10);
        let mut out = [0; 64];
        assert_eq!((send.contiguous(pool.arena(), 0, 16), send.contiguous(pool.arena(), 16, 10), send.contiguous(pool.arena(), 15, 2)), (Some(&b"0123456789abcdef"[..]), Some(&b"ABCDEFGHIJ"[..]), None));
        assert!(send.copy_exact_chunks(pool.arena(), 10, &mut out[..10]) && &out[..10] == b"abcdefABCD");
        send.finish_send(&mut pool, 0, false, true);
        assert_eq!(send.contiguous(pool.arena(), 0, send.len()), Some(&b"0"[..]));

        send.set_shared_output(Some(2));
        let backing = Payload::from_vec(b"klmnopqrstUVWXYZ".to_vec());
        let (p1, p2, p3) = (backing.slice(0..6).unwrap(), backing.slice(6..10).unwrap(), Payload::from_vec(b"1234".to_vec()));
        for p in [&p1, &p2, &p3] { send.prepare_shared(p, usize::MAX).unwrap(); send.write_shared(p.clone()); }
        assert!(send.shared_spans() == 2 && send.shared_room(&backing.slice(10..12).unwrap(), 2) == false && send.contiguous(pool.arena(), 0, 1).is_none());
        assert!(!send.copy_exact_chunks(pool.arena(), 0, &mut out[..1]));
        assert_eq!((send.selection_len(1, 30), send.selection_len(26, 20)), (25, 14));
        send.finish_send(&mut pool, 28, true, false); // interior split of contiguous shared entry
        send.debug_check_invariants();
        assert_eq!((send.shared_spans(), send.first_pushed_segment(26, 4, 4)), (2, Some(0)));
        let mut sv = Vec::with_capacity(4);
        assert!(send.shared_slices(26, 14, &mut sv) && sv.len() == 2 && sv[0].as_slice() == b"klmnopqrst" && sv[1].as_slice() == b"1234");

        // tx_parts & dup_tx_parts match byte-for-byte across chunk + shared boundary.
        let (mut parts, mut owned) = (TxPartsBuf::new(), Vec::new());
        let covered = send.tx_parts(pool.arena(), 12, 24, &mut parts);
        let flat: Vec<u8> = parts.as_slice().iter().flat_map(|p| p.bytes().iter().copied()).collect();
        drop(parts);
        let owned_n = send.dup_tx_parts(&mut pool, 12, 24, &mut owned);
        let mut owned_flat = Vec::new();
        for p in owned.drain(..) {
            match p {
                OwnedTxPart::Chunk { chunk, offset, len } => {
                    owned_flat.extend_from_slice(pool.arena().get(&chunk).bytes(offset as usize..(offset + len) as usize));
                    pool.release(chunk);
                }
                OwnedTxPart::Shared(s) => owned_flat.extend_from_slice(s.as_slice()),
            }
        }
        assert_eq!((covered, owned_n, flat.as_slice(), owned_flat.as_slice()), (24, 24, &b"cdefABCDEFGHIJklmnopqrst"[..], &b"cdefABCDEFGHIJklmnopqrst"[..]));

        // PTB marks + partial ack across contiguous shared boundary + truncate + release_shared.
        assert_eq!((send.mark_ptb(20, 12), send.mark_ptb_copy(24, 6), send.count_ptb(20, 12)), (12, 6, 12));
        assert_eq!((send.next_ptb(0, 40, 5), send.next_ptb_copy(0, 40)), (Some((20, 5)), Some((24, 6))));
        assert_eq!(send.mark_retransmitted(20, 4), 4);
        assert_eq!(send.release_ptb(24, 4), (4, 4));
        send.acknowledge(&mut pool, 29).unwrap(); // drops prefix into split shared entry
        send.debug_check_invariants();
        assert!(send.shared_spans() == 2 && send.ptb_pending(0) && send.ptb_copy(0));
        send.collapse_push(&mut pool, 0, send.len());
        send.release_shared();
        send.debug_check_invariants();
        assert!(!send.has_shared());
        send.truncate(&mut pool, 3);
        send.debug_check_invariants();
        send.clear_chunks(&mut pool);
        pool.release_tail();
        assert_eq!(pool.live(), 0);
    }

    #[test]
    fn ptb_marks_clear_has_ptb_across_inline_and_heap_partial_removals() {
        let (mut pool, mut send) = (TxPool::heap(64), SendBuffer::new(256).unwrap());

        for heap_spilled in [false, true] {
            let runs = if heap_spilled { 6 } else { 3 };
            assert_eq!(send.write(&mut pool, &[0xAB; 200]), 200);
            assert!(!send.has_ptb_marks());
            // Empty/out-of-range marks must never set `has_ptb`.
            assert_eq!((send.mark_ptb(0, 0), send.mark_ptb(200, 8), send.mark_ptb_copy(0, 0), send.mark_retransmitted(200, 4)), (0, 0, 0, 0));
            assert!(!send.has_ptb_marks());
            send.debug_check_invariants();

            // 1. `acknowledge_partial`: retires retransmitted prefix while `send.len() > 0` (never empties buffer).
            for k in 0..runs {
                assert_eq!(send.mark_retransmitted(k * 16, 8), 0);
            }
            assert!(send.has_ptb_marks());
            assert_eq!(send.ptb_storage_bytes() > 0, heap_spilled);
            send.debug_check_invariants();
            send.acknowledge(&mut pool, 16).unwrap();
            assert!(send.len() > 0 && send.has_ptb_marks());
            send.debug_check_invariants();
            let prefix_end = (runs - 1) * 16;
            send.acknowledge(&mut pool, prefix_end).unwrap();
            assert!(send.len() > 0 && !send.has_ptb_marks() && send.ptb_storage_bytes() == 0);
            assert_eq!(send.ptb, PtbMarks::default());
            assert_eq!((send.next_ptb(0, send.len(), 64), send.next_ptb_copy(0, send.len()), send.count_ptb(0, send.len())), (None, None, 0));
            send.debug_check_invariants();

            // 2. `truncate`: drops marked tail while `send.len() > 0`.
            send.clear_chunks(&mut pool);
            assert_eq!(send.write(&mut pool, &[0xCD; 200]), 200);
            for k in 0..runs {
                let off = 40 + k * 16;
                assert_eq!(send.mark_ptb(off, 8), 8);
                assert_eq!(send.mark_ptb_copy(off, 4), 4);
                assert_eq!(send.mark_retransmitted(off + 8, 4), 0);
            }
            assert!(send.has_ptb_marks() && (send.ptb_storage_bytes() > 0) == heap_spilled);
            send.truncate(&mut pool, 40);
            assert!(send.len() == 40 && !send.has_ptb_marks() && send.ptb_storage_bytes() == 0);
            assert_eq!(send.ptb, PtbMarks::default());
            assert_eq!(send.release_ptb(0, 40), (0, 0));
            send.debug_check_invariants();

            // 3. `release_ptb`: clears all pending + copy marks while `send.len() > 0`.
            send.clear_chunks(&mut pool);
            assert_eq!(send.write(&mut pool, &[0xEF; 200]), 200);
            for k in 0..runs {
                let off = 10 + k * 16;
                assert_eq!(send.mark_ptb(off, 8), 8);
                assert_eq!(send.mark_ptb_copy(off, 8), 8);
            }
            assert!(send.has_ptb_marks() && (send.ptb_storage_bytes() > 0) == heap_spilled);
            assert_eq!(send.release_ptb(10, 8), (8, 8));
            assert!(send.has_ptb_marks());
            send.debug_check_invariants();
            let rem_bytes = (runs - 1) * 8;
            assert_eq!(send.release_ptb(0, 200), (rem_bytes, rem_bytes));
            assert!(!send.has_ptb_marks() && send.ptb_storage_bytes() == 0 && send.ptb == PtbMarks::default());
            assert_eq!(send.clear_ptb_copy(0, 200), 0);
            send.debug_check_invariants();

            // `release_ptb` must keep `has_ptb == true` while `retransmitted` remains, then partial ACK clears it.
            assert_eq!(send.mark_ptb(0, 8), 8);
            assert_eq!(send.mark_retransmitted(0, 4), 4);
            assert_eq!(send.release_ptb(0, 8), (4, 0));
            assert!(send.has_ptb_marks());
            send.debug_check_invariants();
            send.acknowledge(&mut pool, 4).unwrap();
            assert!(send.len() > 0 && !send.has_ptb_marks() && send.ptb == PtbMarks::default());
            send.debug_check_invariants();

            // 4. `clear_ptb_copy`: clears copy-only marks while `send.len() > 0`.
            for k in 0..runs {
                assert_eq!(send.mark_ptb_copy(k * 16, 8), 8);
            }
            assert!(send.has_ptb_marks() && (send.ptb_storage_bytes() > 0) == heap_spilled);
            assert_eq!(send.clear_ptb_copy(0, 16), 8);
            assert!(send.has_ptb_marks());
            send.debug_check_invariants();
            assert_eq!(send.clear_ptb_copy(0, send.len()), (runs - 1) * 8);
            assert!(!send.has_ptb_marks() && send.ptb_storage_bytes() == 0 && send.ptb == PtbMarks::default());
            send.debug_check_invariants();

            send.clear_chunks(&mut pool);
        }
        pool.release_tail();
        assert_eq!(pool.live(), 0);
    }
}
