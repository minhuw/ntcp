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

    fn take_returned(&mut self) -> usize {
        match self { Self::Heap(s) => s.take_returned(), Self::Custom(s) => s.take_returned() }
    }

    fn kept_bytes(&self) -> usize {
        match self { Self::Heap(s) => s.kept_bytes(), Self::Custom(s) => s.kept_bytes() }
    }
}

struct TxStore {
    arena: ChunkArena,
    source: TxSource,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum PrepareState {
    #[default]
    Idle,
    Preparing,
    Promised,
}

// Filled prefix `0..chunk.len()` is frozen forever (DMA may still reference it); writes only append.
pub struct TxPool {
    store: TxStore,
    tail: Option<ChunkRef>,
    tail_remaining: u32,
    pub(crate) prepare: PrepareState,
    pub(crate) refusals: u32,
    /// Requests by the fast path that found no chunk, neither after reclaim nor on the heap.
    pub fast_path_refusals: u32,
}

impl fmt::Debug for TxPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxPool")
            .field("live", &self.live())
            .field("chunk_bytes", &self.store.arena.chunk_bytes())
            .field("tail_remaining", &self.tail_remaining())
            .field("chunk_size", &self.chunk_size())
            .finish()
    }
}

impl TxPool {
    fn with_source(source: TxSource) -> Self {
        Self {
            store: TxStore { arena: ChunkArena::new(), source },
            tail: None,
            tail_remaining: 0,
            prepare: PrepareState::Idle,
            refusals: 0,
            fast_path_refusals: 0,
        }
    }

    pub fn new(source: Box<dyn TxChunkSource>) -> Self {
        Self::with_source(TxSource::Custom(source))
    }

    // A bare endpoint has no fixed stores, even with a limit smaller than one chunk.
    pub(crate) fn heap_default() -> Self {
        Self::with_source(TxSource::Heap(HeapChunkSource::uncached(HeapChunkSource::DEFAULT_CHUNK_SIZE)))
    }

    #[cfg(test)]
    pub(crate) fn heap(chunk_size: usize) -> Self {
        Self::with_source(TxSource::Heap(HeapChunkSource::new(chunk_size)))
    }

    #[inline]
    pub fn arena(&self) -> &ChunkArena { &self.store.arena }
    #[inline]
    pub fn arena_mut(&mut self) -> &mut ChunkArena { &mut self.store.arena }
    #[inline]
    pub fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> { self.store.source.allocate() }

    /// A chunk for what is written while the device has none, as peers may hold all of its chunks for as
    /// long as they like. The driver copies it when it is sent. None if the source is the heap already.
    #[cold]
    pub(crate) fn heap_chunk(&self) -> Option<ntcp_buffer::TxChunk> {
        match &self.store.source {
            TxSource::Custom(s) => ntcp_buffer::TxChunk::try_heap(s.chunk_size()),
            TxSource::Heap(_) => None,
        }
    }

    #[inline]
    pub fn chunk_size(&self) -> usize { self.store.source.chunk_size() }
    /// [`TxChunkSource::kept_bytes`] of the pool's source, which `storage_bytes` doesn't have.
    pub fn kept_bytes(&self) -> usize { self.store.source.kept_bytes() }
    #[inline]
    pub(crate) fn live(&self) -> usize { self.store.arena.live() }

    /// Takes the chunks out of the count that the device has given back by now.
    pub(crate) fn collect_returned(&mut self) {
        let bytes = self.store.source.take_returned();
        self.store.arena.give_back(bytes);
    }
    /// At teardown, free the source's cache before its charge goes back. If the device still
    /// holds chunks, hand the source and their charge to whoever waits for them instead.
    pub(crate) fn take_held(&mut self) -> Option<(Box<dyn TxChunkSource>, usize)> {
        let held = self.store.arena.held();
        let heap = TxSource::Heap(HeapChunkSource::uncached(HeapChunkSource::DEFAULT_CHUNK_SIZE));
        let source = core::mem::replace(&mut self.store.source, heap);
        if held == 0 { return None; }
        self.store.arena.give_back(held);
        match source {
            TxSource::Custom(source) => Some((source, held)),
            TxSource::Heap(_) => unreachable!("no device holds chunks from the heap"),
        }
    }
    #[cfg(test)]
    pub(crate) fn chunk_bytes(&self) -> usize { self.store.arena.chunk_bytes() }

    #[inline]
    pub(crate) fn storage_bytes(&self) -> usize {
        self.store.arena.storage_bytes() + self.store.arena.chunk_bytes()
    }

    #[inline]
    pub fn tail_remaining(&self) -> usize {
        debug_assert_eq!(
            self.tail_remaining as usize,
            self.tail.as_ref().map_or(0, |h| self.store.arena.get(h).remaining())
        );
        self.tail_remaining as usize
    }

    #[inline]
    pub fn tail_continues(&self, handle: &ChunkRef, end: u32) -> bool {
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
            self.store
                .arena
                .growth_bytes()
                .saturating_add(self.store.arena.next_table_doubling_reserve_delta())
        } else {
            let pages = deficit.div_ceil(ARENA_PAGE_SLOTS);
            let single = ChunkArena::new().growth_bytes();
            let first = if free_slots == 0 { self.store.arena.growth_bytes() } else { single };
            let rest = pages.saturating_sub(1).saturating_mul(single);
            let total_pages = self.store.arena.page_count().saturating_add(pages);
            let table = if total_pages > 4 {
                total_pages.checked_next_power_of_two().map_or(usize::MAX, |c| c.saturating_mul(64))
            } else {
                0
            };
            first.saturating_add(rest).saturating_add(table)
        };
        chunk_cost.saturating_add(arena_cost)
    }

    #[inline]
    pub fn append_to_tail_and_dup(&mut self, bytes: &[u8]) -> (ChunkRef, u32) {
        debug_assert!(!bytes.is_empty() && bytes.len() <= self.tail_remaining as usize);
        let tail = self.tail.as_ref().expect("tail chunk present");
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

    /// Appends `parts` one after the other. Together they must fit.
    #[inline]
    pub fn append_to_tail_no_dup<'a>(&mut self, parts: impl IntoIterator<Item = &'a [u8]>) -> (u32, usize) {
        let tail = self.tail.as_ref().expect("tail chunk present");
        let chunk = self.store.arena.get_mut(tail);
        let offset = chunk.len() as u32;
        let mut taken = 0;
        for bytes in parts {
            debug_assert!(bytes.len() <= chunk.remaining());
            taken += chunk.append(bytes);
        }
        let full = chunk.is_full();
        self.tail_remaining -= taken as u32;
        if full {
            debug_assert_eq!(self.tail_remaining, 0);
            let tail = self.tail.take().unwrap();
            self.release(tail);
        }
        (offset, taken)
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
                let chunk = self.store.source.allocate_for_write(bytes.len()).or_else(|| self.heap_chunk());
                let Some(chunk) = chunk else {
                    self.refusals = self.refusals.saturating_add(1);
                    break;
                };
                let rem = chunk.remaining() as u32;
                if rem == 0 {
                    break;
                }
                let cap = chunk.capacity();
                private = cap > self.store.source.chunk_size();
                let Ok(handle) = self.store.arena.try_insert(chunk) else { break };
                self.tail_remaining = rem;
                self.tail = Some(handle);
            }
            let tail = self.tail.take().unwrap();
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
        self.store.arena.dup(handle)
    }

    #[inline]
    pub(crate) fn release(&mut self, handle: ChunkRef) {
        self.store.arena.release_drop(handle);
    }

    pub fn release_idle_tail(&mut self) -> bool {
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
        self.tail_remaining = bytes as u32;
        self.tail = Some(handle);
        true
    }

    pub(crate) fn ensure_tail_for(&mut self, min_bytes: usize) -> bool {
        let needed = min_bytes.min(self.chunk_size());
        if needed == 0 || self.tail_remaining() >= needed {
            return true;
        }
        let Some(chunk) = self.allocate().or_else(|| self.heap_chunk()) else {
            self.refusals = self.refusals.saturating_add(1);
            return false;
        };
        let rem = chunk.remaining();
        if rem < needed {
            return false;
        }
        self.open_tail(chunk)
    }

    pub fn open_tail(&mut self, chunk: ntcp_buffer::TxChunk) -> bool {
        let rem = chunk.remaining();
        let Ok(handle) = self.store.arena.try_insert(chunk) else { return false };
        self.tail_remaining = rem as u32;
        if let Some(old) = self.tail.replace(handle) {
            self.release(old);
        }
        true
    }

    pub(crate) fn shrink(&mut self) -> usize {
        let before = self.storage_bytes();
        self.release_idle_tail();
        if self.store.arena.live() == 0 && self.store.arena.held() == 0 {
            self.store.arena = ChunkArena::new();
        } else {
            self.store.arena.shrink();
        }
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
                debug_assert_eq!(self.store.arena.live(), 0, "TxPool dropped with live ChunkRefs");
            }
        }
        #[cfg(not(test))]
        debug_assert_eq!(self.store.arena.live(), 0, "TxPool dropped with live ChunkRefs");
    }
}

/// Fast-path access to an endpoint's existing chunks. Report releases with
/// [`crate::Endpoint::fast_path_tx_released`].
/// Only [`crate::Endpoint::enable_tx_chunk_source`] can replace the installed source.
#[repr(transparent)]
pub struct TxStoreMut<'a>(pub(crate) &'a mut TxPool);

impl core::ops::Deref for TxStoreMut<'_> {
    type Target = TxPool;
    #[inline]
    fn deref(&self) -> &TxPool { self.0 }
}

impl TxStoreMut<'_> {
    /// Lend the view to a helper and keep using it afterwards.
    #[inline]
    pub fn reborrow(&mut self) -> TxStoreMut<'_> { TxStoreMut(self.0) }
    #[inline]
    pub fn release_idle_tail(&mut self) -> bool { self.0.release_idle_tail() }
    #[inline]
    pub fn append_to_tail_and_dup(&mut self, bytes: &[u8]) -> (ChunkRef, u32) {
        self.0.append_to_tail_and_dup(bytes)
    }
    #[inline]
    pub fn append_to_tail_no_dup<'a>(&mut self, parts: impl IntoIterator<Item = &'a [u8]>) -> (u32, usize) {
        self.0.append_to_tail_no_dup(parts)
    }
    #[inline]
    pub fn dup(&mut self, handle: &ChunkRef) -> ChunkRef { self.0.dup(handle) }
    #[inline]
    pub fn release_drop(&mut self, handle: ChunkRef) -> usize { self.0.arena_mut().release_drop(handle) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocation_tests::fail_after;
    use alloc::vec::Vec;
    use ntcp_buffer::TxChunk;

    struct LimitedSource(usize, usize);
    impl TxChunkSource for LimitedSource {
        fn chunk_size(&self) -> usize { self.0 }
        fn take_returned(&mut self) -> usize { 0 }
        fn detach_returns(&mut self) -> Option<ntcp_buffer::TxChunkReturns> { None }
        fn kept_bytes(&self) -> usize { 0 }
        fn allocate(&mut self) -> Option<TxChunk> {
            self.1 = self.1.checked_sub(1)?;
            TxChunk::try_heap(self.0)
        }
    }

    fn member(owners: usize, high: usize) -> (crate::Endpoint, crate::SharedBufferMemory) {
        let config = crate::EndpointConfig { max_buffer_bytes: high, ..Default::default() };
        let group = crate::SharedBufferMemory::new(owners, config.buffer_memory(), 0).unwrap();
        let mut ep = crate::Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
        ep.share_buffer_memory(&group, 0).unwrap();
        (ep, group)
    }

    #[test]
    fn installed_store_charges_the_page_and_reuses_only_paid_space() {
        const SIZE: usize = 4096;
        let high = ChunkArena::new().growth_bytes() + SIZE;
        for owners in [1, 2] {
            let (mut ep, group) = member(owners, high);
            // Only one chunk. A refused request must not even ask the source for it.
            ep.enable_tx_chunk_source(Box::new(LimitedSource(SIZE, 1))).unwrap();
            let one = ep.take(1).unwrap();
            let opened = ep.fast_path_open_tx_tail::<()>(|| unreachable!());
            assert!(matches!(opened, Err(crate::TxChunkError::OutOfMemory)));
            assert!(ep.fast_path_copy_tx_chunk(&[0; SIZE]).is_none());
            assert_eq!((ep.fast_path_tx_charged(), ep.tx_store().arena().live()), (0, 0));
            ep.settle(one, 0, 0);
            ep.fast_path_open_tx_tail::<()>(|| unreachable!()).unwrap();
            assert_eq!((ep.buffer_bytes(), ep.fast_path_tx_charged(), group.buffer_bytes()), (high, high, high));
            let (span, _) = ep.tx_store_mut().append_to_tail_and_dup(&[1; SIZE]);
            assert!(ep.take(1).is_none() && ep.fast_path_copy_tx_chunk(b"x").is_none());
            assert_eq!(ep.tx_store_mut().release_drop(span), SIZE);
            assert_eq!(ep.buffer_room(), SIZE);
            let copied = ep.fast_path_copy_tx_chunk(&[2; SIZE]).unwrap();
            assert_eq!(ep.tx_store().arena().get(&copied).bytes(0..SIZE), &[2; SIZE]);
            assert_eq!((ep.buffer_room(), ep.fast_path_tx_charged()), (0, high));
            ep.assert_charge_balanced(0, false);
            assert_eq!(ep.tx_store_mut().release_drop(copied), SIZE);
            ep.fast_path_tx_released();
            // The source is now dry. The same limit still buys one full heap chunk and its page.
            ep.fast_path_open_tx_tail::<()>(|| Ok(0)).unwrap();
            assert_eq!((ep.tx_store().tail_remaining(), ep.tx_store().fast_path_refusals), (SIZE, 0));
            assert_eq!((ep.buffer_bytes(), ep.fast_path_tx_charged(), group.buffer_bytes()), (high, high, high));
            ep.assert_charge_balanced(0, false);
            drop(ep);
            assert_eq!(group.buffer_bytes(), 0);
        }
    }

    #[test]
    fn installed_store_keeps_its_tail_and_charge_on_reclaim_error_or_unwind() {
        extern crate std;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let (mut ep, group) = member(2, 65536);
        ep.enable_tx_chunk_source(Box::new(LimitedSource(4096, 1))).unwrap();
        ep.fast_path_open_tx_tail::<()>(|| unreachable!()).unwrap();
        let before = ep.fast_path_tx_charged();
        for attempt in 0..3 {
            let mut open = || catch_unwind(AssertUnwindSafe(|| ep.fast_path_open_tx_tail(|| {
                assert_eq!(group.buffer_bytes(), before + 4096);
                match attempt {
                    0 => Err(42),
                    1 => Ok(0),
                    _ => panic!("reclaim unwound"),
                }
            })));
            let result = if attempt == 1 { fail_after(0, open) } else { open() };
            match attempt {
                0 => assert!(matches!(result, Ok(Err(crate::TxChunkError::Io(42))))),
                1 => assert!(matches!(result, Ok(Err(crate::TxChunkError::Exhausted)))),
                _ => assert!(result.is_err()),
            }
            assert_eq!((ep.buffer_bytes(), ep.fast_path_tx_charged(), group.buffer_bytes()), (before, before, before));
            assert_eq!(ep.tx_store().tail_remaining(), 4096);
            ep.assert_charge_balanced(0, false);
        }
        assert_eq!(ep.tx_store().fast_path_refusals, 1);
        drop(ep);
        assert_eq!(group.buffer_bytes(), 0);
    }

    #[test]
    fn a_failed_chunk_returns_only_its_own_claim_for_the_next_table() {
        extern crate std;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let (mut ep, group) = member(2, 65_536);
        let mut peer = crate::Endpoint::new(Default::default(), [2; 32], 0, |_| true).unwrap();
        peer.share_buffer_memory(&group, 1).unwrap();
        ep.enable_tx_chunk_source(Box::new(LimitedSource(4096, 0))).unwrap();
        let mut held = Vec::new();
        while ep.tx_store().arena().next_table_doubling_reserve_delta() == 0 {
            held.push(ep.fast_path_copy_tx_chunk(b"x").unwrap());
        }
        // Leave exactly the next chunk and page paid in advance. Only the extra reserve for
        // doubling the table needs a claim on the group.
        let arena = ep.tx_store().arena();
        let peak = ep.tx_store().chunk_size() + arena.growth_bytes();
        let reserve = arena.next_table_doubling_reserve_delta();
        ep.tx_store_mut().release_drop(held.pop().unwrap());
        let large = ep.fast_path_copy_tx_chunk(&alloc::vec![0; peak + 1]).unwrap();
        ep.tx_store_mut().release_drop(large);
        ep.fast_path_tx_released();
        held.push(ep.fast_path_copy_tx_chunk(b"x").unwrap());
        let (live, paid) = (ep.buffer_bytes(), ep.fast_path_tx_charged());
        assert_eq!(paid, live + peak);

        peer.budget.set_waiting(true);
        // A burst promise and a claim for bringing flights back must survive a dry source.
        assert!(ep.fast_path_promise(1));
        let checks = [0, reserve / 2, 2 * reserve].map(|prior| {
            ep.want(peak + prior);
            let refused = fail_after(0, || ep.fast_path_open_tx_tail::<()>(|| Ok(0)));
            let after = group.buffer_bytes();
            let unwound = catch_unwind(AssertUnwindSafe(|| ep.fast_path_open_tx_tail::<()>(|| panic!("reclaim"))));
            let failed = matches!(refused, Err(crate::TxChunkError::Exhausted)) && unwound.is_err();
            (prior, failed, after, group.buffer_bytes(), peer.poll_shared_memory())
        });
        for chunk in held { ep.tx_store_mut().release_drop(chunk); }
        for (prior, failed, after, back, woke) in checks {
            assert!(failed && !woke);
            assert_eq!((after, back), (paid + 1 + prior, paid + 1 + prior));
        }
        assert_eq!((ep.fast_path_tx_charged(), ep.fast_path_promised()), (paid, 1));
        ep.fast_path_end_burst(0, 0);
        assert!(ep.take_memory_returned() && peer.poll_shared_memory() && !peer.poll_shared_memory());
    }

    #[test]
    fn dry_chunk_retries_above_the_pressure_threshold_do_not_announce_room() {
        for owners in [1, 2] {
            let (mut ep, group) = member(owners, 8192);
            let mut peer = crate::Endpoint::new(Default::default(), [2; 32], 0, |_| true).unwrap();
            if owners == 2 { peer.share_buffer_memory(&group, 1).unwrap(); }
            ep.enable_tx_chunk_source(Box::new(LimitedSource(4096, 0))).unwrap();
            let peak = ep.tx_store().chunk_size() + ep.tx_store().arena().growth_bytes();
            assert!(peak > group.buffer_memory().pressure);

            // A dry retry can end pressure from an earlier refusal. The next has nothing to report.
            for refused in [false, false, true, false] {
                if refused { assert!(ep.fast_path_copy_tx_chunk(&[0; 8192]).is_none()); }
                let dry = fail_after(0, || ep.fast_path_open_tx_tail::<()>(|| {
                    // A sole owner publishes only settled charges. A share covers the whole take.
                    assert_eq!(group.buffer_bytes(), if owners == 2 { peak } else { 0 });
                    assert_eq!(group.memory_pressure(), refused);
                    Ok(0)
                }));
                assert!(matches!(dry, Err(crate::TxChunkError::Exhausted)));
                assert_eq!((ep.buffer_bytes(), ep.fast_path_tx_charged(), group.buffer_bytes()), (0, 0, 0));
                assert!(!group.memory_pressure());
                assert_eq!(ep.take_memory_returned(), refused);
                assert_eq!(peer.poll_shared_memory(), refused && owners == 2);
            }
            assert_eq!(ep.memory_counters().memory_pressures, 1);

            let chunk = ep.fast_path_copy_tx_chunk(&[0; 4096]).unwrap();
            assert_eq!(group.buffer_bytes(), peak);
            assert!(group.memory_pressure());
            ep.tx_store_mut().release_drop(chunk);
            ep.fast_path_tx_released();
            assert!(ep.take_memory_returned() && !group.memory_pressure());
            assert_eq!(peer.poll_shared_memory(), owners == 2);
        }
    }

    #[test]
    fn dry_chunk_retries_neither_wake_a_waiter_nor_hide_a_release() {
        let config = crate::EndpointConfig { max_buffer_bytes: 65_536, ..Default::default() };
        let batch = 1024;
        let group = crate::SharedBufferMemory::new(2, config.buffer_memory(), batch).unwrap();
        let mut ep = crate::Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
        let mut peer = crate::Endpoint::new(Default::default(), [2; 32], 0, |_| true).unwrap();
        ep.share_buffer_memory(&group, 0).unwrap();
        peer.share_buffer_memory(&group, 1).unwrap();
        ep.enable_tx_chunk_source(Box::new(LimitedSource(4096, 0))).unwrap();
        let dry = |ep: &mut crate::Endpoint| {
            let opened = fail_after(0, || ep.fast_path_open_tx_tail::<()>(|| Ok(0)));
            assert!(matches!(opened, Err(crate::TxChunkError::Exhausted)));
        };
        // Without waiters the ordinary advance applies. A waiter gets it back without a wake.
        dry(&mut ep);
        assert_eq!(group.buffer_bytes(), batch / 2);
        peer.budget.set_waiting(true);
        assert!(!ep.take_memory_returned() && !peer.poll_shared_memory());
        assert_eq!(group.buffer_bytes(), 0);
        for freed in [false, true, false] {
            peer.budget.set_waiting(true);
            if freed {
                ep.set_embedding_charge(1);
                ep.set_embedding_charge(0);
            }
            let before = group.buffer_bytes();
            dry(&mut ep);
            assert_eq!(group.buffer_bytes(), before);
            assert!(!peer.poll_shared_memory());
            assert_eq!(ep.take_memory_returned(), freed);
            assert_eq!(peer.poll_shared_memory(), freed);
            assert!(!peer.poll_shared_memory());
            assert_eq!(group.buffer_bytes(), 0);
        }
    }

    #[test]
    fn installed_store_drops_a_refused_chunk_and_retries_a_dry_source_once() {
        use crate::allocation_tests::counting;
        let (mut ep, group) = member(2, 65536);
        for heap in [false, true] {
            // The chunk succeeds. The first page of the arena fails.
            let mut live = 0;
            counting(&mut live, || fail_after(1, || {
                if heap {
                    assert!(ep.fast_path_copy_tx_chunk(b"copy").is_none());
                } else {
                    let opened = ep.fast_path_open_tx_tail::<()>(|| unreachable!());
                    assert!(matches!(opened, Err(crate::TxChunkError::OutOfMemory)));
                }
            }));
            assert_eq!((live, ep.fast_path_tx_charged(), group.buffer_bytes()), (0, 0, 0));
            ep.assert_charge_balanced(0, false);
        }
        let cost = ep.tx_store().chunk_size() + ep.tx_store().arena().growth_bytes();
        let mut reclaimed = false;
        fail_after(0, || ep.fast_path_open_tx_tail::<()>(|| {
            assert_eq!(group.buffer_bytes(), cost);
            reclaimed = true;
            Ok(1)
        })).unwrap();
        assert!(reclaimed);
        assert_eq!((ep.buffer_bytes(), group.buffer_bytes()), (cost, cost));
    }

    #[test]
    fn standalone_store_can_still_allocate_open_and_insert() {
        let mut store = crate::TxStore::new(Box::new(LimitedSource(64, 1)));
        let chunk = store.allocate().unwrap();
        assert!(store.open_tail(chunk));
        assert!(store.release_idle_tail());
        let held = store.arena_mut().try_insert(TxChunk::heap(23)).ok().unwrap();
        assert_eq!(store.arena_mut().release_drop(held), 23);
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

    #[test]
    fn either_writer_can_release_the_last_reference() {
        for adapter_first in [false, true] {
            let mut pool = TxPool::heap(16);
            let mut refs = Vec::new();
            for round in 0..200u8 {
                if adapter_first {
                    let block = pool.allocate().unwrap();
                    assert!(pool.open_tail(block));
                }
                let charge = pool.storage_bytes();
                let growth = pool.growth_bytes(16);
                let (_, mut stack) = append_collect(&mut pool, &[round; 9], false);
                let (fast, offset) = pool.append_to_tail_and_dup(&[round; 7]);
                let (handle, _, _) = stack.pop().unwrap();
                assert_eq!(offset, 9);
                assert!(pool.same_chunk(&handle, &fast));
                assert_eq!(pool.chunk_bytes(), (usize::from(round) + 1) * 16);
                assert!(pool.storage_bytes() <= charge + growth);
                if adapter_first {
                    assert_eq!(pool.arena_mut().release_drop(fast), 0);
                    refs.push(handle);
                } else {
                    pool.release(handle);
                    refs.push(fast);
                }
            }
            assert_eq!((pool.live(), pool.chunk_bytes()), (200, 3200));
            pool.shrink();
            for (round, h) in refs.into_iter().enumerate() {
                assert_eq!(pool.arena().get(&h).bytes(0..16), [round as u8; 16]);
                if adapter_first { pool.release(h); } else { assert_eq!(pool.arena_mut().release_drop(h), 16); }
                assert_eq!(pool.chunk_bytes(), (199 - round) * 16);
            }
            assert!(pool.has_excess_arena_pages());
            pool.shrink();
            assert_eq!((pool.storage_bytes(), pool.live()), (0, 0));
        }
    }

    #[test]
    fn dry_source_oom_and_tx_parts_buf() {
        let mut pool = TxPool::new(Box::new(LimitedSource(8, 2)));
        let (n, mut refs) = append_collect(&mut pool, &[7u8; 25], false);
        // Device chunks come first; the admitted write uses the heap once they are gone.
        assert_eq!((n, refs.len(), pool.tail_remaining(), pool.chunk_bytes()), (25, 4, 7, 32));
        assert!(pool.allocate().is_none() && pool.ensure_tail_for(8));
        assert_eq!((pool.tail_remaining(), pool.chunk_bytes(), pool.refusals), (8, 40, 0));
        // With neither source available, the open tail is all that fits.
        refs.reserve(1);
        let taken = fail_after(0, || append_into_vec(&mut pool, &mut refs, &[7u8; 25], false));
        assert_eq!((taken, pool.refusals), (8, 1));
        assert!(!fail_after(0, || pool.ensure_tail_for(8)));
        assert_eq!(pool.refusals, 2);
        for (h, _, _) in refs { pool.release(h); }
        assert_eq!(pool.live(), 0);

        let mut oom_pool = TxPool::heap(64);
        let (taken, oom_refs) = fail_after(0, || append_collect(&mut oom_pool, &[1u8; 32], false));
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
