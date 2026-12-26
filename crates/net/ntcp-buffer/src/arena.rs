use crate::TxChunk;
use alloc::{boxed::Box, vec::Vec};

const SHIFT: u32 = 6;
const PAGE: usize = 1 << SHIFT;
const NIL: u32 = u32::MAX;
const MAX_PAGES: usize = (NIL >> SHIFT) as usize;

/// A counted reference to a chunk in one owner's `ChunkArena`: a slab
/// index and the generation the slot had when the reference was taken.
///
/// # Handle invariant
/// - Only the owner of the arena that issued a `ChunkRef` holds it, inside
///   that owner's state (a send-queue entry of one of its connections), and
///   uses it only with that arena. A `ChunkRef` never reaches a backend or
///   another owner: the device holds its own references to chunk memory
///   (`TxChunkVtable`), and a backend sees chunk bytes only as a
///   `ChunkSlice` borrowed for one call.
/// - Each `ChunkRef` is one count on its chunk. It is not `Clone`: `dup`
///   takes another count, and `release` gives one back, consuming the
///   handle. Every path that discards what holds a `ChunkRef` (an ACK that
///   frees a queue entry, abort, reset, reclaim, TIME-WAIT) releases it
///   first. A dropped `ChunkRef` leaks its count, keeping its chunk until
///   the arena is dropped; it is never undefined behaviour.
/// - After `release` or the arena's drop the handle is gone; a copy of its
///   index and generation must not survive anywhere.
///
/// # Stale handles are checked in debug builds only (user decision, D3)
/// Every use compares the handle's generation with its slot's in a
/// `debug_assert!`, which also checks that the handle came from this arena.
/// Release builds do not check, by the user's deliberate choice (2026-11-15)
/// against the study's recommendation of a release assert (+2.4 ns per
/// send). The consequence: in a release build a stale handle is not
/// detected, and can read, extend the life of, or free another chunk, which
/// can put another connection's bytes on the wire. It cannot cause undefined
/// behaviour: the arena has no unsafe code, every index is bounds-checked,
/// and a handle into an empty slot panics. The safeguards are the debug
/// check, which runs in every test profile, and the release-path property
/// test of allocate/release/reuse.
#[must_use = "a ChunkRef holds a count on its chunk: give it back with ChunkArena::release"]
#[derive(Debug)]
pub struct ChunkRef {
    index: u32,
    generation: u32,
    #[cfg(debug_assertions)]
    arena: u32,
}

enum Slot {
    Free { next: u32 },
    Live { count: u32, chunk: TxChunk },
}

struct Entry {
    generation: u32,
    slot: Slot,
}

struct Page {
    entries: Option<Box<[Entry; PAGE]>>,
    // The generation a page recreated in this slot starts at: above every
    // generation a handle into the freed page can hold.
    next_generation: u32,
    // Free entries counted during shrink.
    scratch: u16,
    kind: Kind,
}

// Whether `storage_bytes` covers a page. All chunks in a page are of its kind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Counted = 0,
    Uncounted = 1,
}

const PAGE_BYTES: usize = size_of::<[Entry; PAGE]>();

/// One owner's transmit chunks, each with the count of `ChunkRef`s held on
/// it: a slab of pages of 64 entries, allocated as needed, with one LIFO
/// free list, so a released slot is the next one reused while its page is
/// still cached. Not thread-safe and not shared: the counts are plain
/// integers, as an owner's connections all run on its thread.
///
/// Chunks are counted or not. The owner charges the counted ones to its
/// memory budget, and the pages they lie in: these have a free list of their
/// own, and `live`, `page_count`, `capacity`, `storage_bytes`, `growth_bytes`
/// and `shrink` are about them alone, as if they had the arena to themselves.
/// Everything that takes a `ChunkRef` is the same for both.
pub struct ChunkArena {
    pages: Vec<Page>,
    // Page slots shrink emptied, refilled before the table grows.
    empty: Vec<u32>,
    // By `Kind`.
    free: [u32; 2],
    live: [u32; 2],
    // Counted pages, and how long a table with only those would be: a page
    // that shrink frees keeps its place in it.
    present: u32,
    slots: u32,
    #[cfg(debug_assertions)]
    id: u32,
}

#[cfg(debug_assertions)]
static ARENAS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

impl Default for ChunkArena {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkArena {
    pub fn new() -> Self {
        Self {
            pages: Vec::new(),
            empty: Vec::new(),
            free: [NIL; 2],
            live: [0; 2],
            present: 0,
            slots: 0,
            #[cfg(debug_assertions)]
            id: ARENAS.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Counted chunks with at least one reference.
    #[inline]
    pub fn live(&self) -> usize {
        self.live[Kind::Counted as usize] as usize
    }

    /// Uncounted chunks with at least one reference.
    #[inline]
    pub fn live_uncounted(&self) -> usize {
        self.live[Kind::Uncounted as usize] as usize
    }

    /// Whether the chunk `handle` references is a counted one.
    #[inline]
    pub fn is_counted(&self, handle: &ChunkRef) -> bool {
        self.pages[(handle.index >> SHIFT) as usize].kind == Kind::Counted
    }

    /// Pages currently allocated for counted chunks.
    #[inline]
    pub fn page_count(&self) -> usize {
        self.present as usize
    }

    /// Total chunk slots across the pages allocated for counted chunks.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.page_count() * PAGE
    }

    /// Exact heap bytes an arena of only the counted chunks holds itself (its
    /// allocated pages and tables), not the chunks' memory, which their owner
    /// charges per chunk.
    #[inline]
    pub fn storage_bytes(&self) -> usize {
        self.page_count() * PAGE_BYTES + Self::table_bytes(self.slots as usize)
    }

    // The tables of `slots` pages: try_grow doubles both together.
    #[inline]
    fn table_bytes(slots: usize) -> usize {
        Self::table_capacity(slots) * (size_of::<Page>() + size_of::<u32>())
    }

    #[inline]
    fn table_capacity(slots: usize) -> usize {
        if slots == 0 { 0 } else { slots.next_power_of_two().clamp(4, MAX_PAGES) }
    }

    /// Peak additional bytes the next `try_insert` will allocate if no free
    /// slot is available, or `0` when a free slot is ready. Returns
    /// `usize::MAX` if the arena's index space is exhausted.
    pub fn growth_bytes(&self) -> usize {
        if self.free[Kind::Counted as usize] != NIL {
            return 0;
        }
        let slots = self.slots as usize;
        if self.present != self.slots {
            return PAGE_BYTES;
        }
        if self.pages.len() >= MAX_PAGES {
            return usize::MAX;
        }
        if Self::table_capacity(slots) > slots {
            PAGE_BYTES
        } else {
            PAGE_BYTES + Self::table_bytes(slots + 1)
        }
    }

    #[inline]
    fn entry(&self, index: u32) -> &Entry {
        let page = self.pages[(index >> SHIFT) as usize]
            .entries
            .as_ref()
            .expect("handle into a freed page");
        &page[index as usize & (PAGE - 1)]
    }

    #[inline]
    fn entry_mut(&mut self, index: u32) -> &mut Entry {
        let page = self.pages[(index >> SHIFT) as usize]
            .entries
            .as_mut()
            .expect("handle into a freed page");
        &mut page[index as usize & (PAGE - 1)]
    }

    #[inline]
    fn check(&self, entry: &Entry, handle: &ChunkRef) {
        #[cfg(debug_assertions)]
        Self::check_entry(self.id, entry, handle);
        #[cfg(not(debug_assertions))]
        Self::check_entry(entry, handle);
    }

    #[inline]
    fn check_entry(
        #[cfg(debug_assertions)] arena_id: u32,
        entry: &Entry,
        handle: &ChunkRef,
    ) {
        #[cfg(debug_assertions)]
        assert_eq!(handle.arena, arena_id, "ChunkRef from another arena");
        debug_assert_eq!(entry.generation, handle.generation, "stale ChunkRef");
    }

    /// Stores `chunk`, a counted one, with one reference, the returned handle,
    /// or returns `chunk` untouched if allocating a new page fails or the
    /// arena's index space is exhausted.
    pub fn try_insert(&mut self, chunk: TxChunk) -> Result<ChunkRef, TxChunk> {
        self.try_insert_as(Kind::Counted, chunk)
    }

    /// `try_insert` for a chunk that is not counted.
    pub fn try_insert_uncounted(&mut self, chunk: TxChunk) -> Result<ChunkRef, TxChunk> {
        self.try_insert_as(Kind::Uncounted, chunk)
    }

    #[inline]
    fn try_insert_as(&mut self, kind: Kind, chunk: TxChunk) -> Result<ChunkRef, TxChunk> {
        if self.free[kind as usize] == NIL && self.try_grow(kind).is_err() {
            return Err(chunk);
        }
        let index = self.free[kind as usize];
        let entry = self.entry_mut(index);
        let Slot::Free { next } = entry.slot else {
            unreachable!("free list through a live slot")
        };
        entry.slot = Slot::Live { count: 1, chunk };
        let generation = entry.generation;
        self.free[kind as usize] = next;
        self.live[kind as usize] += 1;
        Ok(ChunkRef {
            index,
            generation,
            #[cfg(debug_assertions)]
            arena: self.id,
        })
    }

    /// Stores `chunk`, a counted one, with one reference, the returned handle.
    pub fn insert(&mut self, chunk: TxChunk) -> ChunkRef {
        self.try_insert(chunk)
            .unwrap_or_else(|_| panic!("chunk arena page allocation failed"))
    }

    fn alloc_page(base: u32, generation: u32) -> Result<Box<[Entry; PAGE]>, ()> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(PAGE).map_err(|_| ())?;
        debug_assert_eq!(entries.capacity(), PAGE);
        for k in 0..PAGE {
            entries.push(Entry {
                generation,
                slot: Slot::Free {
                    next: if k + 1 < PAGE { base + k as u32 + 1 } else { NIL },
                },
            });
        }
        Ok(Box::<[Entry; PAGE]>::try_from(entries.into_boxed_slice())
            .unwrap_or_else(|_| unreachable!("page has PAGE entries")))
    }

    // Only for a kind without a free slot.
    #[cold]
    #[inline(never)]
    fn try_grow(&mut self, kind: Kind) -> Result<(), ()> {
        debug_assert_eq!(self.free[kind as usize], NIL);
        let slot = if let Some(&slot) = self.empty.last() {
            let page = &mut self.pages[slot as usize];
            page.entries = Some(Self::alloc_page(slot << SHIFT, page.next_generation)?);
            page.kind = kind;
            self.empty.pop();
            slot
        } else {
            let slot = self.pages.len();
            if slot >= MAX_PAGES {
                return Err(());
            }
            let entries = Self::alloc_page((slot as u32) << SHIFT, 0)?;
            let capacity = Self::table_capacity(slot + 1);
            if self.empty.capacity() < capacity {
                debug_assert!(self.empty.is_empty());
                let mut empty = Vec::new();
                empty.try_reserve_exact(capacity).map_err(|_| ())?;
                self.pages.try_reserve_exact(capacity - slot).map_err(|_| ())?;
                self.empty = empty;
            }
            self.pages.push(Page {
                entries: Some(entries),
                next_generation: 0,
                scratch: 0,
                kind,
            });
            slot as u32
        };
        self.free[kind as usize] = slot << SHIFT;
        if kind == Kind::Counted {
            self.slots += u32::from(self.present == self.slots);
            self.present += 1;
        }
        Ok(())
    }

    /// The chunk `handle` references.
    #[inline]
    pub fn get(&self, handle: &ChunkRef) -> &TxChunk {
        let entry = self.entry(handle.index);
        self.check(entry, handle);
        match &entry.slot {
            Slot::Live { chunk, .. } => chunk,
            Slot::Free { .. } => panic!("ChunkRef into a free slot"),
        }
    }

    /// Whether `a` and `b` reference the same chunk in this arena.
    #[inline]
    pub fn same_chunk(&self, a: &ChunkRef, b: &ChunkRef) -> bool {
        #[cfg(debug_assertions)]
        {
            let _ = self.get(a);
            let _ = self.get(b);
        }
        a.index == b.index
    }

    /// The chunk `handle` references, to append to its unfilled part while
    /// other references cover its filled prefix.
    #[inline]
    pub fn get_mut(&mut self, handle: &ChunkRef) -> &mut TxChunk {
        #[cfg(debug_assertions)]
        let id = self.id;
        let entry = self.entry_mut(handle.index);
        #[cfg(debug_assertions)]
        Self::check_entry(id, entry, handle);
        #[cfg(not(debug_assertions))]
        Self::check_entry(entry, handle);
        match &mut entry.slot {
            Slot::Live { chunk, .. } => chunk,
            Slot::Free { .. } => panic!("ChunkRef into a free slot"),
        }
    }

    /// Appends `bytes` into `handle`'s chunk and takes another reference to it
    /// in a single slot lookup. Returns `(offset, taken, is_full, dup)`.
    ///
    /// # Panics
    /// If `handle` does not refer to a live slot or `bytes` is empty / chunk is full.
    #[inline]
    pub fn append_and_dup(
        &mut self,
        handle: &ChunkRef,
        bytes: &[u8],
    ) -> (u32, usize, bool, ChunkRef) {
        #[cfg(debug_assertions)]
        let id = self.id;
        let entry = self.entry_mut(handle.index);
        #[cfg(debug_assertions)]
        Self::check_entry(id, entry, handle);
        #[cfg(not(debug_assertions))]
        Self::check_entry(entry, handle);
        match &mut entry.slot {
            Slot::Live { count, chunk } => {
                let offset = chunk.len() as u32;
                let taken = chunk.append(bytes);
                debug_assert!(taken > 0);
                let full = chunk.is_full();
                *count += 1;
                (
                    offset,
                    taken,
                    full,
                    ChunkRef {
                        index: handle.index,
                        generation: handle.generation,
                        #[cfg(debug_assertions)]
                        arena: handle.arena,
                    },
                )
            }
            Slot::Free { .. } => panic!("ChunkRef into a free slot"),
        }
    }

    /// References held on `handle`'s chunk.
    #[inline]
    pub fn references(&self, handle: &ChunkRef) -> u32 {
        let entry = self.entry(handle.index);
        self.check(entry, handle);
        match entry.slot {
            Slot::Live { count, .. } => count,
            Slot::Free { .. } => panic!("ChunkRef into a free slot"),
        }
    }

    /// Another reference to `handle`'s chunk.
    #[inline]
    pub fn dup(&mut self, handle: &ChunkRef) -> ChunkRef {
        #[cfg(debug_assertions)]
        let id = self.id;
        let entry = self.entry_mut(handle.index);
        #[cfg(debug_assertions)]
        Self::check_entry(id, entry, handle);
        #[cfg(not(debug_assertions))]
        Self::check_entry(entry, handle);
        match &mut entry.slot {
            Slot::Live { count, .. } => *count += 1,
            Slot::Free { .. } => panic!("ChunkRef into a free slot"),
        }
        ChunkRef {
            index: handle.index,
            generation: handle.generation,
            #[cfg(debug_assertions)]
            arena: handle.arena,
        }
    }

    /// Gives `handle`'s reference back. The last one frees the slot and
    /// returns the chunk, for the owner to keep for reuse or drop.
    #[inline]
    pub fn release(&mut self, handle: ChunkRef) -> Option<TxChunk> {
        if self.drop_reference(&handle) { Some(self.take_last(handle.index)) } else { None }
    }

    /// Gives `handle`'s reference back and drops the chunk if it was the last
    /// reference, returning the freed chunk's capacity (or `0` if references
    /// remain). Keeps the common decrement path free of `TxChunk` drop glue
    /// and 40-byte `Option<TxChunk>` return copies.
    #[inline]
    pub fn release_drop(&mut self, handle: ChunkRef) -> usize {
        if self.drop_reference(&handle) { self.release_last(handle.index) } else { 0 }
    }

    // Whether `handle` is the last reference. Any other is given back.
    #[inline]
    fn drop_reference(&mut self, handle: &ChunkRef) -> bool {
        #[cfg(debug_assertions)]
        let id = self.id;
        let entry = self.entry_mut(handle.index);
        #[cfg(debug_assertions)]
        Self::check_entry(id, entry, handle);
        #[cfg(not(debug_assertions))]
        Self::check_entry(entry, handle);
        match &mut entry.slot {
            Slot::Live { count, .. } if *count > 1 => {
                *count -= 1;
                false
            }
            Slot::Live { .. } => true,
            Slot::Free { .. } => panic!("ChunkRef into a free slot"),
        }
    }

    #[cold]
    #[inline(never)]
    fn release_last(&mut self, index: u32) -> usize {
        let chunk = self.take_last(index);
        chunk.capacity()
    }

    fn take_last(&mut self, index: u32) -> TxChunk {
        let page = &mut self.pages[(index >> SHIFT) as usize];
        let kind = page.kind as usize;
        let entry = &mut page.entries.as_mut().expect("handle into a freed page")
            [index as usize & (PAGE - 1)];
        let free = Slot::Free { next: self.free[kind] };
        let Slot::Live { chunk, .. } = core::mem::replace(&mut entry.slot, free) else {
            unreachable!()
        };
        entry.generation = entry.generation.wrapping_add(1);
        self.free[kind] = index;
        self.live[kind] -= 1;
        chunk
    }

    /// Frees the counted pages with no live entry, as an owner gives memory
    /// back under pressure; returns how many. Linear in free entries and
    /// pages: never on a per-packet path.
    #[cold]
    pub fn shrink(&mut self) -> usize {
        for page in &mut self.pages {
            page.scratch = 0;
        }
        let mut index = self.free[Kind::Counted as usize];
        while index != NIL {
            self.pages[(index >> SHIFT) as usize].scratch += 1;
            index = self.next_free(index);
        }
        let mut head = NIL;
        let mut index = self.free[Kind::Counted as usize];
        while index != NIL {
            let next = self.next_free(index);
            if self.pages[(index >> SHIFT) as usize].scratch as usize != PAGE {
                self.entry_mut(index).slot = Slot::Free { next: head };
                head = index;
            }
            index = next;
        }
        self.free[Kind::Counted as usize] = head;
        self.free_pages(|page| page.scratch as usize == PAGE)
    }

    /// Frees all pages for counted chunks, of which none may be live, and
    /// their share of the tables: `storage_bytes` is 0 afterwards.
    #[cold]
    pub fn clear_counted(&mut self) {
        assert_eq!(self.live(), 0, "counted chunks are live");
        if self.pages.iter().any(|page| page.kind == Kind::Uncounted && page.entries.is_some()) {
            self.free[Kind::Counted as usize] = NIL;
            self.free_pages(|page| page.kind == Kind::Counted);
            self.slots = 0;
        } else {
            *self = Self::new();
        }
    }

    // Frees the counted pages `which` picks, whose entries are in no free list.
    fn free_pages(&mut self, which: impl Fn(&Page) -> bool) -> usize {
        debug_assert!(self.empty.capacity() >= self.pages.len());
        let mut freed = 0;
        for (slot, page) in self.pages.iter_mut().enumerate() {
            if which(page) && let Some(entries) = page.entries.take() {
                // Each entry's generation moved past its last handle's when
                // it was released, so no handle holds the page's maximum.
                page.next_generation = entries.iter().map(|e| e.generation).max().unwrap();
                self.empty.push(slot as u32);
                freed += 1;
            }
        }
        self.present -= freed;
        freed as usize
    }

    fn next_free(&self, index: u32) -> u32 {
        match self.entry(index).slot {
            Slot::Free { next } => next,
            Slot::Live { .. } => unreachable!("free list through a live slot"),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    fn chunk(bytes: &[u8]) -> TxChunk {
        let mut chunk = TxChunk::heap(32);
        chunk.append(bytes);
        chunk
    }

    #[test]
    fn references_count_and_the_last_release_returns_the_chunk() {
        let mut arena = ChunkArena::new();
        assert_eq!((arena.live(), arena.storage_bytes()), (0, 0));
        let a = arena.insert(chunk(&[1, 2, 3]));
        let b = arena.dup(&a);
        assert_eq!(arena.references(&a), 2);
        assert_eq!(arena.get(&b).bytes(0..3), &[1, 2, 3]);
        assert_eq!(arena.get_mut(&b).append(&[4]), 1);
        assert_eq!(arena.get(&a).bytes(0..4), &[1, 2, 3, 4]);
        assert!(arena.release(a).is_none());
        assert_eq!(arena.live(), 1);
        let back = arena.release(b).unwrap();
        assert_eq!(back.bytes(0..4), &[1, 2, 3, 4]);
        assert_eq!(arena.live(), 0);
        // The slot is reused first, under a new generation.
        let c = arena.insert(back);
        assert_eq!(c.index, 0);
        assert_eq!(c.generation, 1);
        assert!(arena.storage_bytes() >= PAGE * size_of::<Entry>());
        let _ = arena.release(c);
    }

    #[test]
    fn shrink_frees_empty_pages_and_their_handles_stay_stale() {
        let mut arena = ChunkArena::new();
        let handles: Vec<ChunkRef> = (0..3 * PAGE as u8)
            .map(|k| arena.insert(chunk(&[k])))
            .collect();
        let held = arena.storage_bytes();
        let mut kept = Vec::new();
        for (k, handle) in handles.into_iter().enumerate() {
            // Keep one entry of the middle page live.
            if k == PAGE + 5 {
                kept.push(handle);
            } else {
                assert!(arena.release(handle).is_some());
            }
        }
        assert_eq!(arena.shrink(), 2);
        assert!(arena.storage_bytes() < held);
        assert_eq!(arena.get(&kept[0]).bytes(0..1), &[PAGE as u8 + 5]);
        // Refilled: the middle page's free entries first, then a recreated
        // page whose generations start past every old handle's.
        let again: Vec<ChunkRef> = (0..3 * PAGE - 1)
            .map(|_| arena.insert(chunk(&[0])))
            .collect();
        assert!(again.iter().all(|h| h.generation >= 1));
        assert_eq!(arena.shrink(), 0);
        for handle in again.into_iter().chain(kept) {
            assert!(arena.release(handle).is_some());
        }
        assert_eq!(arena.live(), 0);
        assert_eq!(arena.shrink(), 3);
        assert_eq!(arena.shrink(), 0);
    }

    #[test]
    fn dropping_the_arena_drops_every_chunk() {
        let mut arena = ChunkArena::new();
        let handles: Vec<ChunkRef> = (0..100).map(|_| arena.insert(chunk(&[7; 32]))).collect();
        drop(arena);
        // The handles are stale now; they hold nothing to release.
        drop(handles);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "stale ChunkRef")]
    fn a_stale_handle_panics_in_debug_builds() {
        let mut arena = ChunkArena::new();
        let a = arena.insert(chunk(&[1]));
        let stale = ChunkRef {
            index: a.index,
            generation: a.generation,
            arena: a.arena,
        };
        let _ = arena.release(a);
        let _b = arena.insert(chunk(&[2]));
        let _ = arena.get(&stale);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "ChunkRef from another arena")]
    fn a_handle_from_another_arena_panics_in_debug_builds() {
        let mut first = ChunkArena::new();
        let mut second = ChunkArena::new();
        let _a = second.insert(chunk(&[2]));
        let b = first.insert(chunk(&[1]));
        let _ = second.get(&b);
    }

    // The consequence the user accepted (D3): in release a stale handle
    // reaches whatever chunk now holds its slot.
    #[test]
    #[cfg(not(debug_assertions))]
    fn a_stale_handle_reads_the_slots_new_chunk_in_release_builds() {
        let mut arena = ChunkArena::new();
        let a = arena.insert(chunk(&[1]));
        let stale = ChunkRef {
            index: a.index,
            generation: a.generation,
        };
        let _ = arena.release(a);
        let b = arena.insert(chunk(&[2]));
        assert_eq!(arena.get(&stale).bytes(0..1), &[2]);
        let _ = arena.release(b);
    }

    #[test]
    #[should_panic(expected = "ChunkRef into a free slot")]
    fn a_handle_into_a_free_slot_panics_in_every_build() {
        let mut arena = ChunkArena::new();
        let a = arena.insert(chunk(&[1]));
        let stale = ChunkRef {
            index: a.index,
            generation: a.generation.wrapping_add(1),
            #[cfg(debug_assertions)]
            arena: a.arena,
        };
        let _ = arena.release(a);
        let _ = arena.get(&stale);
    }

    // Allocate/release/reuse against a model, run in release builds as in
    // debug (`cargo test --release -p ntcp-buffer`): correct use of handles
    // keeps every chunk's bytes and count, returns a chunk exactly at its
    // last release, and reuses slots, through shrink and regrowth.
    #[test]
    fn handles_through_random_allocate_release_reuse_match_a_model() {
        struct Held {
            handle: ChunkRef,
            id: u32,
        }
        let (seeds, steps) = if cfg!(miri) { (2, 300) } else { (64, 5000) };
        let (mut pages_freed, mut most_live) = (0, 0);
        for seed in 0..seeds {
            let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ (seed as u64 + 1);
            let mut next = move |bound: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state % bound as u64) as usize
            };
            let mut arena = ChunkArena::new();
            let mut held: Vec<Held> = Vec::new();
            // Model: per chunk id, its expected bytes and reference count.
            let mut model: Vec<(Vec<u8>, u32)> = Vec::new();
            let mut slots_seen = std::collections::BTreeSet::new();
            let mut last_freed: Option<u32> = None;
            for step in 0..steps {
                // Alternate phases that mostly allocate and mostly release,
                // so pages fill, empty, shrink and regrow.
                let growing = (step / (steps / 10)) % 2 == 0;
                let op = match (growing, next(10)) {
                    (_, 0) | (true, 1..=3) => 0,
                    (false, 1..=3) => 2,
                    (_, 4) => 1,
                    (_, 5..=7) => 2,
                    (_, 8) => 5,
                    _ => 6,
                };
                match op {
                    0 => {
                        let id = model.len() as u32;
                        let bytes = vec![(id % 251) as u8; 1 + next(8)];
                        let mut new = TxChunk::heap(16);
                        new.append(&bytes);
                        let handle = arena.insert(new);
                        if let Some(freed) = last_freed.take() {
                            assert_eq!(handle.index, freed, "LIFO reuse");
                        }
                        slots_seen.insert(handle.index);
                        model.push((bytes, 1));
                        held.push(Held { handle, id });
                    }
                    1 if !held.is_empty() => {
                        let k = next(held.len());
                        let id = held[k].id;
                        let handle = arena.dup(&held[k].handle);
                        model[id as usize].1 += 1;
                        held.push(Held { handle, id });
                    }
                    2..=4 if !held.is_empty() => {
                        let Held { handle, id } = held.swap_remove(next(held.len()));
                        let index = handle.index;
                        let expected = &mut model[id as usize];
                        expected.1 -= 1;
                        match arena.release(handle) {
                            Some(chunk) => {
                                assert_eq!(expected.1, 0, "returned before the last release");
                                assert_eq!(chunk.bytes(0..chunk.len()), &expected.0[..]);
                                last_freed = Some(index);
                            }
                            None => assert_ne!(expected.1, 0, "kept after the last release"),
                        }
                    }
                    5 if !held.is_empty() => {
                        let k = next(held.len());
                        let id = held[k].id as usize;
                        let chunk = arena.get_mut(&held[k].handle);
                        let byte = next(256) as u8;
                        if chunk.append(&[byte]) == 1 {
                            model[id].0.push(byte);
                        }
                    }
                    6 if next(8) == 0 => {
                        pages_freed += arena.shrink();
                        last_freed = None;
                    }
                    _ => {}
                }
                for Held { handle, id } in &held {
                    let (bytes, count) = &model[*id as usize];
                    let chunk = arena.get(handle);
                    assert_eq!(chunk.bytes(0..chunk.len()), &bytes[..]);
                    assert_eq!(arena.references(handle), *count);
                }
                let live = model.iter().filter(|(_, count)| *count > 0).count();
                assert_eq!(arena.live(), live);
                most_live = most_live.max(live);
            }
            assert!(slots_seen.len() < model.len(), "slots were reused");
            for Held { handle, .. } in held {
                let _ = arena.release(handle);
            }
            assert_eq!(arena.live(), 0);
        }
        assert!(pages_freed > 0, "shrink freed pages");
        assert!(cfg!(miri) || most_live > PAGE, "more than one page in use");
    }

    #[test]
    fn try_insert_across_page_boundaries_matches_storage_and_growth_accounting() {
        let page_bytes = size_of::<[Entry; PAGE]>();
        let mut arena = ChunkArena::new();
        assert_eq!(
            (
                arena.live(),
                arena.page_count(),
                arena.capacity(),
                arena.storage_bytes(),
            ),
            (0, 0, 0, 0)
        );
        // First insert allocates page 0 plus initial table capacity (4) for pages & empty.
        assert_eq!(
            arena.growth_bytes(),
            page_bytes + 4 * size_of::<Page>() + 4 * size_of::<u32>()
        );

        let mut handles = Vec::new();
        // Fill pages 0..4 (4 * PAGE entries).
        for page in 0..4 {
            let expected_growth = if page == 0 {
                page_bytes + 4 * size_of::<Page>() + 4 * size_of::<u32>()
            } else {
                page_bytes
            };
            let before = arena.storage_bytes();
            assert_eq!(arena.growth_bytes(), expected_growth);
            for k in 0..PAGE {
                let h = arena.try_insert(chunk(&[(page * PAGE + k) as u8])).unwrap();
                handles.push(h);
                if k + 1 < PAGE {
                    assert_eq!(arena.growth_bytes(), 0);
                }
            }
            assert_eq!(arena.page_count(), page + 1);
            assert_eq!(arena.capacity(), (page + 1) * PAGE);
            assert_eq!(arena.live(), (page + 1) * PAGE);
            assert_eq!(arena.storage_bytes(), before + expected_growth);
        }

        // Page 4 (5th page) doubles table capacity from 4 to 8.
        let before = arena.storage_bytes();
        let expected_peak = page_bytes + 8 * size_of::<Page>() + 8 * size_of::<u32>();
        assert_eq!(arena.growth_bytes(), expected_peak);
        let first_on_fifth = arena.try_insert(chunk(&[99])).unwrap();
        assert_eq!(arena.growth_bytes(), 0);
        assert_eq!(arena.page_count(), 5);
        assert_eq!(arena.capacity(), 5 * PAGE);
        assert_eq!(arena.live(), 4 * PAGE + 1);
        let expected_net = page_bytes + 4 * size_of::<Page>() + 4 * size_of::<u32>();
        assert_eq!(arena.storage_bytes(), before + expected_net);
        assert!(arena.storage_bytes() <= before + expected_peak);
        assert_eq!(arena.get(&first_on_fifth).bytes(0..1), &[99]);

        // Release everything and shrink: storage_bytes drops by exactly 5 pages,
        // with no hidden allocation in `empty`.
        assert!(arena.release(first_on_fifth).is_some());
        for h in handles {
            assert!(arena.release(h).is_some());
        }
        assert_eq!(arena.live(), 0);
        let before_shrink = arena.storage_bytes();
        assert_eq!(arena.shrink(), 5);
        assert_eq!(arena.page_count(), 0);
        assert_eq!(arena.capacity(), 0);
        assert_eq!(arena.storage_bytes(), before_shrink - 5 * page_bytes);
        assert_eq!(
            arena.storage_bytes(),
            8 * size_of::<Page>() + 8 * size_of::<u32>()
        );

        // Regrowing from `empty` allocates only one page (tables already sized).
        assert_eq!(arena.growth_bytes(), page_bytes);
        let before_regrow = arena.storage_bytes();
        let h = arena.try_insert(chunk(&[42])).unwrap();
        assert_eq!(arena.page_count(), 1);
        assert_eq!(arena.capacity(), PAGE);
        assert_eq!(arena.storage_bytes(), before_regrow + page_bytes);
        assert_eq!(arena.growth_bytes(), 0);
        assert_eq!(arena.get(&h).bytes(0..1), &[42]);
        assert!(arena.release(h).is_some());
    }

    fn figures(arena: &ChunkArena) -> [usize; 5] {
        [arena.live(), arena.page_count(), arena.capacity(), arena.storage_bytes(), arena.growth_bytes()]
    }

    // Inserts a counted chunk into an arena without others: its figures are what it allocates.
    fn insert_measured(alone: &mut ChunkArena) -> ChunkRef {
        let tables = |a: &ChunkArena| a.pages.capacity() * size_of::<Page>() + a.empty.capacity() * size_of::<u32>();
        let pages = |a: &ChunkArena| a.pages.iter().filter(|p| p.entries.is_some()).count() * PAGE_BYTES;
        let (growth, page_bytes, table_bytes) = (alone.growth_bytes(), pages(alone), tables(alone));
        let handle = alone.insert(chunk(&[1]));
        // Tables that grow are there twice for a moment.
        let new_tables = if tables(alone) == table_bytes { 0 } else { tables(alone) };
        assert_eq!(growth, pages(alone) - page_bytes + new_tables);
        assert_eq!(alone.storage_bytes(), pages(alone) + tables(alone));
        handle
    }

    #[test]
    fn freed_places_of_counted_pages_are_filled_before_their_table_grows() {
        let (mut both, mut alone) = (ChunkArena::new(), ChunkArena::new());
        let (mut counted, mut uncounted) = (Vec::new(), Vec::new());
        for pages in [4, 5, 9] {
            while counted.len() < pages * PAGE {
                counted.push((both.insert(chunk(&[1])), insert_measured(&mut alone)));
                uncounted.push(both.try_insert_uncounted(chunk(&[2])).unwrap());
                assert_eq!(figures(&both), figures(&alone), "{} counted chunks", counted.len());
            }
            for (a, b) in counted.drain(1..) {
                assert_eq!(both.release_drop(a), alone.release_drop(b));
            }
            assert_eq!((both.shrink(), alone.shrink()), (pages - 1, pages - 1));
            assert_eq!(figures(&both), figures(&alone));
        }
        assert_eq!((both.live(), both.live_uncounted()), (1, uncounted.len()));
    }

    // What the owner charges must not depend on the uncounted chunks beside it: every figure is that
    // of a second arena, which gets the counted chunks alone.
    #[test]
    fn counted_chunks_are_charged_as_if_they_were_alone() {
        let (seeds, steps) = if cfg!(miri) { (2, 600) } else { (48, 12_000) };
        let (mut cleared, mut reused, mut most_pages) = ([0, 0], 0, 0);
        for seed in 0..seeds {
            let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ (seed as u64 + 1);
            let mut next = move |bound: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state % bound as u64) as usize
            };
            let (mut both, mut alone) = (ChunkArena::new(), ChunkArena::new());
            let (mut counted, mut uncounted) = (Vec::new(), Vec::new());
            for step in 0..steps {
                let growing = (step / (steps / 6)) % 2 == 0;
                match (next(20), growing) {
                    (0..=6, true) | (0..=1, false) => {
                        let id = (step % 251) as u8;
                        counted.push((both.insert(chunk(&[id])), alone.insert(chunk(&[id])), id));
                    }
                    (7..=11, true) | (2, false) => {
                        let empty = both.empty.len();
                        let handle = both.try_insert_uncounted(chunk(&[7])).unwrap();
                        reused += usize::from(both.empty.len() < empty);
                        uncounted.push(handle);
                    }
                    (12..=13, _) | (3..=7, false) if !counted.is_empty() => {
                        let (a, b, _) = counted.swap_remove(next(counted.len()));
                        assert_eq!(both.release_drop(a), alone.release_drop(b));
                    }
                    (14..=15, _) | (8..=11, false) if !uncounted.is_empty() => {
                        assert_eq!(both.release_drop(uncounted.swap_remove(next(uncounted.len()))), 32);
                    }
                    (16..=17, _) if next(8) == 0 => assert_eq!(both.shrink(), alone.shrink()),
                    (18, _) if next(60) == 0 => {
                        // All pages but one at most are empty now.
                        for (a, b, _) in counted.drain(next(2).min(counted.len())..) {
                            assert_eq!(both.release_drop(a), alone.release_drop(b));
                        }
                        if counted.is_empty() {
                            cleared[usize::from(uncounted.is_empty())] += 1;
                            both.clear_counted();
                            alone = ChunkArena::new();
                        } else {
                            assert_eq!(both.shrink(), alone.shrink());
                        }
                    }
                    (19, false) if next(60) == 0 => {
                        uncounted.drain(..).for_each(|handle| assert_eq!(both.release_drop(handle), 32));
                    }
                    _ => {}
                }
                assert_eq!(figures(&both), figures(&alone), "seed {seed}, step {step}");
                assert_eq!(both.live_uncounted(), uncounted.len());
                most_pages = most_pages.max(both.page_count());
            }
            assert!(counted.iter().all(|(a, _, id)| both.is_counted(a) && both.get(a).bytes(0..1) == [*id]));
            assert!(uncounted.iter().all(|h| !both.is_counted(h) && both.get(h).bytes(0..1) == [7]));
        }
        assert!(cfg!(miri) || cleared.iter().all(|&n| n > 0) && reused > 0 && most_pages > 4, "{cleared:?} {reused} {most_pages}");
    }

    #[test]
    fn max_pages_keeps_every_slot_index_below_nil() {
        let last_base = ((MAX_PAGES - 1) << SHIFT) as u32;
        let last_index = last_base + (PAGE as u32 - 1);
        assert!(last_index < NIL);
        assert_eq!(last_index, NIL - PAGE as u32);
    }
}
