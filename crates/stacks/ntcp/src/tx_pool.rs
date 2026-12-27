use alloc::{boxed::Box, vec::Vec};
use core::{fmt, mem::MaybeUninit};

use ntcp_buffer::{ChunkArena, ChunkRef, ChunkSlice, HeapChunkSource, TxChunkSource, TxPart};

pub(crate) struct TxPartsBuf<'a, const N: usize = 8> {
    inline: [MaybeUninit<TxPart<'a>>; N],
    len: usize,
    overflow: Vec<TxPart<'a>>,
}

impl<'a, const N: usize> TxPartsBuf<'a, N> {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            inline: [const { MaybeUninit::uninit() }; N],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, part: TxPart<'a>) {
        if !self.overflow.is_empty() {
            self.overflow.push(part);
        } else if self.len < N {
            self.inline[self.len].write(part);
            self.len += 1;
        } else {
            self.overflow.reserve(N.saturating_mul(2).max(1));
            // SAFETY: `self.inline[..self.len]` are initialized when overflow is empty.
            let inline = unsafe {
                core::slice::from_raw_parts(self.inline.as_ptr().cast::<TxPart<'a>>(), self.len)
            };
            self.overflow.extend_from_slice(inline);
            self.overflow.push(part);
            self.len = 0;
        }
    }

    #[inline]
    pub(crate) fn push_merged(&mut self, part: TxPart<'a>) {
        if part.is_empty() {
            return;
        }
        if let TxPart::Chunk(slice) = part
            && let Some(TxPart::Chunk(prev)) = self.last_mut()
            && core::ptr::eq(prev.chunk(), slice.chunk())
            && prev.offset() + prev.len() == slice.offset()
        {
            *prev = ChunkSlice::new(
                prev.chunk(),
                prev.offset()..prev.offset() + prev.len() + slice.len(),
            )
            .expect("merged chunk slice within filled prefix");
            return;
        }
        self.push(part);
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[TxPart<'a>] {
        if !self.overflow.is_empty() {
            &self.overflow
        } else {
            // SAFETY: `self.inline[..self.len]` are initialized by `push`.
            unsafe { core::slice::from_raw_parts(self.inline.as_ptr().cast(), self.len) }
        }
    }

    #[inline]
    fn last_mut(&mut self) -> Option<&mut TxPart<'a>> {
        if !self.overflow.is_empty() {
            self.overflow.last_mut()
        } else if self.len > 0 {
            // SAFETY: `self.inline[self.len - 1]` was initialized by `push`.
            Some(unsafe { self.inline[self.len - 1].assume_init_mut() })
        } else {
            None
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn len(&self) -> usize {
        if !self.overflow.is_empty() { self.overflow.len() } else { self.len }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.len = 0;
        self.overflow.clear();
    }
}

const ARENA_PAGE_SLOTS: usize = 64;

// Why `TxPool` checks each reference in debug builds: a chunk with octets of both would be charged for some of them only.
const FOREIGN: &str = "a chunk of the fast path in the stack";

enum TxSource {
    Heap(HeapChunkSource),
    Custom(Box<dyn TxChunkSource>),
}

impl TxSource {
    #[inline]
    fn chunk_size(&self) -> usize {
        match self { Self::Heap(s) => s.chunk_size(), Self::Custom(s) => s.chunk_size() }
    }

    fn allocate_for_write(&mut self, bytes: usize) -> Option<ntcp_buffer::TxChunk> {
        match self { Self::Heap(s) => s.allocate_for_write(bytes), Self::Custom(s) => s.allocate_for_write(bytes) }
    }

    #[inline]
    fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> {
        match self { Self::Heap(s) => s.allocate(), Self::Custom(s) => s.allocate() }
    }
}

/// The transmit chunks of one network thread, and where it gets new ones: `TxPool`, and the fast path that an
/// adapter keeps beside the stack. Each of the two opens and fills chunks of its own. The stack's are counted
/// (`ChunkArena`) and charged to the buffer memory as a whole, the fast path's are neither.
pub struct TxStore {
    arena: ChunkArena,
    source: TxSource,
}

impl TxStore {
    pub fn new(source: Box<dyn TxChunkSource>) -> Self {
        Self::with_source(TxSource::Custom(source))
    }

    fn with_source(source: TxSource) -> Self {
        Self { arena: ChunkArena::new(), source }
    }

    #[inline(always)]
    pub fn arena(&self) -> &ChunkArena { &self.arena }

    /// For the fast path, which inserts uncounted chunks and gives back only references to those.
    #[inline(always)]
    pub fn arena_mut(&mut self) -> &mut ChunkArena { &mut self.arena }

    /// An empty chunk, or `None` while the source has none.
    #[inline]
    pub fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> { self.source.allocate() }
}

// Filled prefix `0..chunk.len()` is frozen forever (DMA may still reference it); writes only append.
pub(crate) struct TxPool {
    store: TxStore,
    tail: Option<ChunkRef>,
    tail_remaining: u32,
    takes_over: bool,
    pub(crate) preparing: bool,
    chunk_bytes: usize,
    storage_bytes: usize,
    pub(crate) refusals: u32,
}

impl fmt::Debug for TxPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxPool")
            .field("live", &self.live())
            .field("chunk_bytes", &self.chunk_bytes)
            .field("tail_remaining", &self.tail_remaining())
            .field("chunk_size", &self.chunk_size())
            .finish()
    }
}

impl TxPool {
    fn with_source(source: TxSource) -> Self {
        Self {
            store: TxStore::with_source(source),
            tail: None,
            tail_remaining: 0,
            takes_over: false,
            preparing: false,
            chunk_bytes: 0,
            storage_bytes: 0,
            refusals: 0,
        }
    }

    pub(crate) fn new(source: Box<dyn TxChunkSource>) -> Self {
        Self::with_source(TxSource::Custom(source))
    }

    pub(crate) fn heap_default() -> Self {
        Self::with_source(TxSource::Heap(HeapChunkSource::default()))
    }

    #[cfg(test)]
    pub(crate) fn heap(chunk_size: usize) -> Self {
        Self::with_source(TxSource::Heap(HeapChunkSource::new(chunk_size)))
    }

    #[inline(always)]
    pub(crate) fn store(&self) -> &TxStore { &self.store }
    #[inline(always)]
    pub(crate) fn store_mut(&mut self) -> &mut TxStore { &mut self.store }
    #[inline]
    pub(crate) fn arena(&self) -> &ChunkArena { &self.store.arena }
    #[inline]
    pub(crate) fn chunk_size(&self) -> usize { self.store.source.chunk_size() }
    #[inline]
    pub(crate) fn live(&self) -> usize { self.store.arena.live() }
    #[cfg(test)]
    pub(crate) fn chunk_bytes(&self) -> usize { self.chunk_bytes }

    #[inline]
    pub(crate) fn storage_bytes(&self) -> usize {
        debug_assert_eq!(self.storage_bytes, self.store.arena.storage_bytes() + self.chunk_bytes);
        self.storage_bytes
    }

    #[inline]
    pub(crate) fn tail_remaining(&self) -> usize {
        debug_assert_eq!(
            self.tail_remaining as usize,
            self.tail.as_ref().map_or(0, |h| self.store.arena.get(h).remaining())
        );
        self.tail_remaining as usize
    }

    #[inline]
    pub(crate) fn tail_continues(&self, handle: &ChunkRef, end: u32) -> bool {
        self.tail.as_ref().is_some_and(|t| {
            self.store.arena.same_chunk(handle, t) && self.store.arena.get(t).len() as u32 == end
        })
    }

    #[inline]
    pub(crate) fn same_chunk(&self, a: &ChunkRef, b: &ChunkRef) -> bool {
        self.store.arena.same_chunk(a, b)
    }

    #[inline]
    pub(crate) fn has_idle_tail(&self) -> bool {
        self.tail.as_ref().is_some_and(|h| self.store.arena.references(h) == 1)
    }

    #[inline]
    pub(crate) fn has_multiple_arena_pages(&self) -> bool {
        self.store.arena.page_count() > 1
    }

    #[inline]
    pub(crate) fn has_excess_arena_pages(&self) -> bool {
        self.store.arena.capacity() > ARENA_PAGE_SLOTS
            && (self.store.arena.live() == 0 || (self.store.arena.live() == 1 && self.has_idle_tail()))
    }

    pub(crate) fn growth_bytes(&self, copy_bytes: usize) -> usize {
        let extra = copy_bytes.saturating_sub(self.tail_remaining());
        if extra == 0 {
            return 0;
        }
        let chunk_size = self.chunk_size();
        if chunk_size == 0 {
            return usize::MAX;
        }
        let new_chunks = extra.div_ceil(chunk_size);
        let Some(chunk_cost) = new_chunks.checked_mul(chunk_size) else {
            return usize::MAX;
        };
        let free_slots = self.store.arena.capacity().saturating_sub(self.store.arena.live());
        let deficit = new_chunks.saturating_sub(free_slots);
        let arena_cost = if deficit == 0 {
            0
        } else if free_slots == 0 && deficit <= ARENA_PAGE_SLOTS {
            self.store.arena.growth_bytes()
        } else {
            let pages = deficit.div_ceil(ARENA_PAGE_SLOTS);
            let single = ChunkArena::new().growth_bytes();
            let first = if free_slots == 0 { self.store.arena.growth_bytes() } else { single };
            let rest = pages.saturating_sub(1).saturating_mul(single);
            let total_pages = self.store.arena.page_count().saturating_add(pages);
            let table = if total_pages > 4 {
                total_pages.checked_next_power_of_two().map_or(usize::MAX, |c| c.saturating_mul(32))
            } else {
                0
            };
            first.saturating_add(rest).saturating_add(table)
        };
        chunk_cost.saturating_add(arena_cost)
    }

    #[inline]
    pub(crate) fn append_to_tail_and_dup(&mut self, bytes: &[u8]) -> (ChunkRef, u32) {
        debug_assert!(!bytes.is_empty() && bytes.len() <= self.tail_remaining as usize);
        let tail = self.tail.as_ref().expect("tail chunk present");
        debug_assert!(self.store.arena.is_counted(tail), "{FOREIGN}");
        let (offset, taken, full, dup) = self.store.arena.append_and_dup(tail, bytes);
        self.tail_remaining -= taken as u32;
        if full {
            debug_assert_eq!(self.tail_remaining, 0);
            let tail = self.tail.take().unwrap();
            self.release(tail);
        }
        debug_assert_eq!(taken, bytes.len());
        (dup, offset)
    }

    #[inline]
    pub(crate) fn append_to_tail_no_dup(&mut self, bytes: &[u8]) -> (u32, usize) {
        debug_assert!(!bytes.is_empty() && bytes.len() <= self.tail_remaining as usize);
        let tail = self.tail.as_ref().expect("tail chunk present");
        debug_assert!(self.store.arena.is_counted(tail), "{FOREIGN}");
        let chunk = self.store.arena.get_mut(tail);
        let offset = chunk.len() as u32;
        let taken = chunk.append(bytes);
        let full = chunk.is_full();
        self.tail_remaining -= taken as u32;
        if full {
            debug_assert_eq!(self.tail_remaining, 0);
            let tail = self.tail.take().unwrap();
            self.release(tail);
        }
        (offset, taken)
    }

    /// Whether what is appended from now on was accepted before and is handed over by the fast path.
    /// Such data goes to the heap if the source has no chunk: the fast path may hold the device's last
    /// ones, for this very data, and lets go of them only once it is here. The backend copies it when
    /// it is sent.
    #[inline]
    pub(crate) fn set_takes_over(&mut self, takes_over: bool) { self.takes_over = takes_over; }

    #[cold]
    #[inline(never)]
    fn chunk_to_take_over(&self) -> Option<ntcp_buffer::TxChunk> {
        if self.takes_over { ntcp_buffer::TxChunk::try_heap(self.chunk_size()) } else { None }
    }

    pub(crate) fn append_into(
        &mut self,
        mut bytes: &[u8],
        mut emit: impl FnMut(&mut ChunkArena, &ChunkRef, u32, u32),
    ) -> usize {
        let mut total = 0;
        while !bytes.is_empty() {
            let mut private = false;
            if self.tail.is_none() {
                let chunk = self.store.source.allocate_for_write(bytes.len()).or_else(|| {
                    self.refusals = self.refusals.saturating_add(1);
                    self.chunk_to_take_over()
                });
                let Some(chunk) = chunk else { break };
                let rem = chunk.remaining() as u32;
                if rem == 0 {
                    break;
                }
                let cap = chunk.capacity();
                private = cap > self.store.source.chunk_size();
                let Ok(handle) = self.store.arena.try_insert(chunk) else { break };
                self.chunk_bytes += cap;
                self.storage_bytes = self.store.arena.storage_bytes() + self.chunk_bytes;
                self.tail_remaining = rem;
                self.tail = Some(handle);
            }
            let tail = self.tail.take().unwrap();
            debug_assert!(self.store.arena.is_counted(&tail), "{FOREIGN}");
            let chunk = self.store.arena.get_mut(&tail);
            let offset = chunk.len() as u32;
            let taken = chunk.append(bytes);
            let full = chunk.is_full();
            debug_assert!(taken > 0);
            self.tail_remaining -= taken as u32;
            emit(&mut self.store.arena, &tail, offset, taken as u32);
            if full || private {
                self.tail_remaining = 0;
                self.release(tail);
            } else {
                self.tail = Some(tail);
            }
            bytes = &bytes[taken..];
            total += taken;
        }
        total
    }

    #[inline]
    pub(crate) fn dup(&mut self, handle: &ChunkRef) -> ChunkRef {
        debug_assert!(self.store.arena.is_counted(handle), "{FOREIGN}");
        self.store.arena.dup(handle)
    }

    #[inline]
    pub(crate) fn release(&mut self, handle: ChunkRef) {
        debug_assert!(self.store.arena.is_counted(&handle), "{FOREIGN}");
        let freed = self.store.arena.release_drop(handle);
        if freed != 0 {
            self.finish_release(freed);
        }
    }

    #[cold]
    #[inline(never)]
    fn finish_release(&mut self, freed: usize) {
        self.chunk_bytes -= freed;
        self.storage_bytes = self.store.arena.storage_bytes() + self.chunk_bytes;
    }

    pub(crate) fn release_idle_tail(&mut self) -> bool {
        if self.has_idle_tail() {
            let tail = self.tail.take().unwrap();
            self.tail_remaining = 0;
            self.release(tail);
            return true;
        }
        false
    }

    /// Charge only the block for one segment and any arena growth.
    pub(crate) fn open_exact(&mut self, bytes: usize) -> bool {
        let Some(chunk) = ntcp_buffer::TxChunk::try_heap(bytes) else { return false };
        let Ok(handle) = self.store.arena.try_insert(chunk) else { return false };
        self.chunk_bytes += bytes;
        self.storage_bytes = self.store.arena.storage_bytes() + self.chunk_bytes;
        self.tail_remaining = bytes as u32;
        self.tail = Some(handle);
        true
    }

    pub(crate) fn ensure_tail_for(&mut self, min_bytes: usize) -> bool {
        let needed = min_bytes.min(self.chunk_size());
        if needed == 0 || self.tail_remaining() >= needed {
            return true;
        }
        let Some(chunk) = self.store.source.allocate() else {
            self.refusals = self.refusals.saturating_add(1);
            return false;
        };
        let rem = chunk.remaining();
        if rem < needed {
            return false;
        }
        let cap = chunk.capacity();
        let Ok(handle) = self.store.arena.try_insert(chunk) else { return false };
        self.chunk_bytes += cap;
        self.tail_remaining = rem as u32;
        if let Some(old) = self.tail.replace(handle) {
            self.release(old);
        }
        self.storage_bytes = self.store.arena.storage_bytes() + self.chunk_bytes;
        true
    }

    pub(crate) fn shrink(&mut self) -> usize {
        let before = self.storage_bytes();
        self.release_idle_tail();
        if self.store.arena.live() == 0 {
            self.store.arena.clear_counted();
        } else {
            self.store.arena.shrink();
        }
        self.storage_bytes = self.store.arena.storage_bytes() + self.chunk_bytes;
        before.saturating_sub(self.storage_bytes())
    }

    pub(crate) fn release_tail(&mut self) {
        if let Some(tail) = self.tail.take() {
            self.tail_remaining = 0;
            self.release(tail);
        }
    }
}

impl Drop for TxPool {
    fn drop(&mut self) {
        self.release_tail();
        #[cfg(test)]
        {
            extern crate std;
            if !std::thread::panicking() {
                debug_assert_eq!((self.store.arena.live(), self.store.arena.live_uncounted()), (0, 0), "TxPool dropped with live ChunkRefs");
            }
        }
        #[cfg(not(test))]
        debug_assert_eq!(self.store.arena.live(), 0, "TxPool dropped with live ChunkRefs");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use ntcp_buffer::TxChunk;

    struct LimitedSource(usize, usize);
    impl TxChunkSource for LimitedSource {
        fn chunk_size(&self) -> usize { self.0 }
        fn allocate(&mut self) -> Option<TxChunk> {
            self.1 = self.1.checked_sub(1)?;
            TxChunk::try_heap(self.0)
        }
    }

    fn append_collect(pool: &mut TxPool, data: &[u8], merge: bool) -> (usize, Vec<(ChunkRef, u32, u32)>) {
        let mut segs: Vec<(ChunkRef, u32, u32)> = Vec::new();
        let n = append_into_vec(pool, &mut segs, data, merge);
        (n, segs)
    }

    fn append_into_vec(pool: &mut TxPool, segs: &mut Vec<(ChunkRef, u32, u32)>, data: &[u8], merge: bool) -> usize {
        pool.append_into(data, |arena, tail, off, len| {
            if merge
                && let Some((lr, lo, ll)) = segs.last_mut()
                && core::ptr::eq(arena.get(lr), arena.get(tail))
                && *lo + *ll == off
            {
                *ll += len;
            } else {
                segs.push((arena.dup(tail), off, len));
            }
        })
    }

    #[test]
    fn shared_tail_multi_page_and_multi_unit_writes() {
        let mut pool = TxPool::heap(16);
        assert_eq!((pool.storage_bytes(), pool.tail_remaining(), pool.live()), (0, 0, 0));
        let mut segs = Vec::new();

        let (est, before) = (pool.growth_bytes(6), pool.storage_bytes());
        assert_eq!(append_into_vec(&mut pool, &mut segs, b"abcdef", true), 6);
        assert_eq!((pool.storage_bytes() - before, segs.len(), pool.live(), pool.tail_remaining()), (est, 1, 1, 10));
        assert!(pool.tail_continues(&segs[0].0, 6) && !pool.has_idle_tail());

        assert_eq!((pool.growth_bytes(4), append_into_vec(&mut pool, &mut segs, b"ghij", true)), (0, 4));
        assert_eq!((segs.len(), segs[0].2, pool.tail_remaining()), (1, 10, 6));

        let (est2, before2) = (pool.growth_bytes(11), pool.storage_bytes());
        assert_eq!(append_into_vec(&mut pool, &mut segs, b"klmnopqrstu", true), 11);
        assert_eq!((pool.storage_bytes() - before2, segs.len(), segs[0].2, segs[1].2, pool.live(), pool.tail_remaining()), (est2, 2, 16, 5, 2, 11));

        let out: Vec<u8> = segs.iter().flat_map(|(h, o, l)| pool.arena().get(h).bytes(*o as usize..(*o + *l) as usize)).copied().collect();
        assert_eq!(&out, b"abcdefghijklmnopqrstu");
        for (h, _, _) in segs.drain(..) { pool.release(h); }
        assert!(pool.live() == 1 && pool.has_idle_tail());
        assert!(pool.shrink() >= 16);
        assert_eq!((pool.live(), pool.chunk_bytes(), pool.tail_remaining()), (0, 0, 0));

        // Multi-page growth_bytes upper bound (> 256 chunks).
        let bytes = alloc::vec![3u8; 300 * 16];
        let (est, before) = (pool.growth_bytes(bytes.len()), pool.storage_bytes());
        let (n, refs) = append_collect(&mut pool, &bytes, false);
        assert_eq!(n, bytes.len());
        assert!(est >= pool.storage_bytes() - before);
        for (h, _, _) in refs { pool.release(h); }
        assert_eq!(pool.live(), 0);

        // Multi-unit heap write is contiguous and not retained as shared tail.
        let mut pool = TxPool::heap(16 * 1024);
        let payload = alloc::vec![0x5au8; 40 * 1024];
        let (est, before) = (pool.growth_bytes(payload.len()), pool.storage_bytes());
        let (n, large) = append_collect(&mut pool, &payload, false);
        assert_eq!((n, large.len(), large[0].1, large[0].2 as usize), (payload.len(), 1, 0, payload.len()));
        assert_eq!((pool.arena().get(&large[0].0).capacity(), pool.live(), pool.tail_remaining()), (48 * 1024, 1, 0));
        assert!(!pool.has_idle_tail() && est >= pool.storage_bytes() - before);
        let (m, small) = append_collect(&mut pool, b"tiny", false);
        assert_eq!((m, small.len(), pool.arena().get(&small[0].0).capacity(), pool.tail_remaining()), (4, 1, 16 * 1024, 16 * 1024 - 4));
        assert!(!pool.same_chunk(&large[0].0, &small[0].0));
        for (h, _, _) in large { pool.release(h); }
        assert_eq!((pool.live(), pool.chunk_bytes()), (1, 16 * 1024));
        for (h, _, _) in small { pool.release(h); }
        pool.shrink();
        assert_eq!(pool.live(), 0);
    }

    fn insert_uncounted(pool: &mut TxPool, bytes: &[u8]) -> ChunkRef {
        let mut chunk = pool.store_mut().allocate().unwrap();
        chunk.append(bytes);
        pool.store_mut().arena_mut().try_insert_uncounted(chunk).ok().unwrap()
    }

    /// With and without chunks of the fast path beside them, the stack's cost the same, and a `shrink` leaves the others.
    #[test]
    fn chunks_of_the_fast_path_change_no_charge() {
        let (mut alone, mut shared) = (TxPool::heap(16), TxPool::heap(16));
        let (mut refs, mut foreign) = ((Vec::new(), Vec::new()), Vec::new());
        for round in 0..200u8 {
            for _ in 0..3 { foreign.push((round, insert_uncounted(&mut shared, &[round; 16]))); }
            let data = [round; 23];
            assert_eq!(alone.growth_bytes(data.len()), shared.growth_bytes(data.len()));
            assert_eq!(append_into_vec(&mut alone, &mut refs.0, &data, false), data.len());
            assert_eq!(append_into_vec(&mut shared, &mut refs.1, &data, false), data.len());
            assert_eq!((alone.storage_bytes(), alone.live(), alone.tail_remaining()), (shared.storage_bytes(), shared.live(), shared.tail_remaining()));
        }
        for (h, _, _) in refs.0 { alone.release(h); }
        for (h, _, _) in refs.1 { shared.release(h); }
        assert!(shared.has_excess_arena_pages() && alone.has_excess_arena_pages());
        assert_eq!(alone.shrink(), shared.shrink());
        assert_eq!((alone.storage_bytes(), shared.storage_bytes(), shared.live()), (0, 0, 0));
        assert_eq!(shared.arena().live_uncounted(), foreign.len());
        for (round, h) in foreign {
            assert_eq!(shared.arena().get(&h).bytes(0..16), [round; 16]);
            shared.store_mut().arena_mut().release_drop(h);
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "a chunk of the fast path in the stack")]
    fn a_reference_to_a_chunk_of_the_fast_path_is_refused() {
        let mut pool = TxPool::heap(16);
        let foreign = insert_uncounted(&mut pool, b"abc");
        let _ = pool.dup(&foreign);
    }

    #[test]
    fn dry_source_oom_and_tx_parts_buf() {
        let mut pool = TxPool::new(Box::new(LimitedSource(8, 2)));
        let (n, mut refs) = append_collect(&mut pool, &[7u8; 25], false);
        assert_eq!((n, refs.len(), pool.tail_remaining()), (16, 2, 0));
        assert_eq!(append_into_vec(&mut pool, &mut refs, b"more", false), 0);
        for (h, _, _) in refs { pool.release(h); }
        assert_eq!(pool.live(), 0);

        let mut oom_pool = TxPool::heap(64);
        let (taken, oom_refs) = crate::allocation_tests::fail_after(0, || append_collect(&mut oom_pool, &[1u8; 32], false));
        assert_eq!((taken, oom_refs.len(), oom_pool.live()), (0, 0, 0));

        let (mut c1, mut c2) = (TxChunk::heap(16), TxChunk::heap(8));
        c1.append(b"0123456789abcdef");
        c2.append(b"ABCDEFGH");
        let mut buf: TxPartsBuf<'_, 2> = TxPartsBuf::new();
        assert!(buf.is_empty() && buf.as_slice().is_empty());
        for (c, r) in [(&c1, 0..4), (&c1, 4..8), (&c1, 10..12), (&c2, 0..3), (&c2, 3..6)] {
            buf.push_merged(TxPart::Chunk(ChunkSlice::new(c, r).unwrap()));
        }
        let got: Vec<&[u8]> = buf.as_slice().iter().map(|p| p.bytes()).collect();
        assert_eq!(got, [&b"01234567"[..], b"ab", b"ABCDEF"]);
        buf.clear();
        assert!(buf.is_empty());
        buf.push(TxPart::Chunk(ChunkSlice::new(&c1, 0..1).unwrap()));
        assert_eq!((buf.len(), buf.as_slice()[0].bytes()), (1, &b"0"[..]));
    }
}
