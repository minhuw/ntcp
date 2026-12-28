use alloc::{
    alloc::{Layout, alloc, dealloc},
    boxed::Box,
    vec::Vec,
};
use core::{
    cell::UnsafeCell,
    fmt,
    mem::ManuallyDrop,
    ops::Range,
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence},
};

/// How a backend takes a transmit chunk's memory back.
#[derive(Debug)]
pub struct TxChunkVtable {
    /// Runs exactly once, when the chunk's owner drops it, with the context
    /// and token the chunk was built with. A backend that gave the device
    /// references into the chunk keeps the memory until the device lets go
    /// of them as well (the chunk's device reference count, separate from
    /// its holders' `ChunkRef` count): release gives up only the owner's
    /// share. It may run on any thread (`TxChunk` is `Send`) and after the
    /// source that allocated the chunk is gone; it must be bounded,
    /// nonblocking and nonpanicking.
    ///
    /// True if the device still holds the memory. Then the backend adds the
    /// chunk's capacity once to what the source's `take_returned` gives, after
    /// the device has let go of its last reference and the memory is back.
    pub release: unsafe fn(context: *mut (), token: usize) -> bool,
}

/// A fixed-size block of transmit memory that copying writes fill and
/// queue entries reference by range (`ChunkSlice`), as Linux's sockets fill
/// a page fragment (`sk_page_frag`).
///
/// Invariant: the bytes below `len()` (the filled prefix) are never written
/// again; the bytes from `len()` to `capacity()` are written only by
/// `append`, which takes `&mut self`, and are never covered by a slice.
/// Slices form references only over the range they cover, never over the
/// whole block, so a device may read a filled range while the owner appends
/// past it. That is why a chunk is not a `Payload`, whose `as_slice` borrows
/// its whole storage.
pub struct TxChunk {
    data: NonNull<u8>,
    capacity: u32,
    filled: u32,
    vtable: &'static TxChunkVtable,
    context: *mut (),
    token: usize,
}

// SAFETY: the chunk owns its memory alone, its filled bytes are immutable,
// and `from_raw_parts` requires its release to be callable from any thread.
unsafe impl Send for TxChunk {}

static HEAP: TxChunkVtable = TxChunkVtable {
    release: release_heap,
};

// SAFETY (caller): context and token are a `Vec<u8>`'s pointer and
// capacity, given up by `TxChunk::try_heap`.
unsafe fn release_heap(context: *mut (), token: usize) -> bool {
    drop(unsafe { Vec::from_raw_parts(context.cast::<u8>(), 0, token) });
    false
}

impl TxChunk {
    /// An empty chunk over memory a backend owns.
    ///
    /// # Safety
    /// - `data..data + capacity` is valid for reads and writes, may be
    ///   uninitialized, and nothing else reads or writes it until the chunk
    ///   hands out ranges of it (and the device reads only those ranges).
    /// - `vtable.release(context, token)` gives up the owner's share of the
    ///   memory and is sound when called once from any thread at any later
    ///   time, including after the source and backend are gone.
    pub unsafe fn from_raw_parts(
        data: NonNull<u8>,
        capacity: u32,
        vtable: &'static TxChunkVtable,
        context: *mut (),
        token: usize,
    ) -> Self {
        Self {
            data,
            capacity,
            filled: 0,
            vtable,
            context,
            token,
        }
    }

    /// Fallible version of [`Self::heap`]: returns `None` when `capacity`
    /// exceeds `u32::MAX` or the allocation fails.
    pub fn try_heap(capacity: usize) -> Option<Self> {
        let capacity = u32::try_from(capacity).ok()?;
        let mut memory = Vec::<u8>::new();
        memory.try_reserve_exact(capacity as usize).ok()?;
        let mut memory = ManuallyDrop::new(memory);
        let data = memory.as_mut_ptr();
        // SAFETY: a Vec's pointer is never null and its capacity is at least
        // `capacity` and writable; the chunk now owns the allocation, which
        // only release_heap frees using `memory.capacity()`.
        unsafe {
            Some(Self::from_raw_parts(
                NonNull::new_unchecked(data),
                capacity,
                &HEAP,
                data.cast(),
                memory.capacity(),
            ))
        }
    }

    /// An empty heap chunk of `capacity` bytes, left uninitialized: only
    /// `append` writes it.
    pub fn heap(capacity: usize) -> Self {
        assert!(u32::try_from(capacity).is_ok(), "a chunk is below 4 GiB");
        Self::try_heap(capacity).expect("heap chunk allocation failed")
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity as usize
    }

    /// Bytes filled so far: the frozen prefix.
    #[inline]
    pub fn len(&self) -> usize {
        self.filled as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.filled == 0
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.filled == self.capacity
    }

    /// Room left past the filled prefix.
    #[inline]
    pub fn remaining(&self) -> usize {
        (self.capacity - self.filled) as usize
    }

    /// Copies as much of `bytes` as fits past the filled prefix and freezes
    /// it; returns how many bytes it took.
    #[inline]
    pub fn append(&mut self, bytes: &[u8]) -> usize {
        let count = bytes.len().min(self.remaining());
        // SAFETY: filled + count <= capacity, and those bytes are past the
        // filled prefix, which no slice covers. A raw copy forms no
        // reference over the block, so a device reading the prefix is not
        // aliased.
        unsafe {
            self.data
                .as_ptr()
                .add(self.filled as usize)
                .copy_from_nonoverlapping(bytes.as_ptr(), count);
        }
        self.filled += count as u32;
        count
    }

    /// The filled bytes in `range`.
    ///
    /// # Panics
    /// If `range` is not inside the filled prefix.
    #[inline]
    pub fn bytes(&self, range: Range<usize>) -> &[u8] {
        assert!(
            range.start <= range.end && range.end <= self.len(),
            "chunk range outside the filled prefix"
        );
        // SAFETY: inside the filled prefix, initialized and never written
        // again.
        unsafe {
            slice::from_raw_parts(self.data.as_ptr().add(range.start), range.end - range.start)
        }
    }

    /// The start of the chunk's memory, for its backend (a device address
    /// lookup); reading through it is sound only below `len()`.
    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.data.as_ptr()
    }

    /// The release this chunk was built with: a backend compares it to its
    /// own (`core::ptr::eq`) before it reads `context` and `token` as its
    /// own memory's.
    pub fn vtable(&self) -> &'static TxChunkVtable {
        self.vtable
    }

    pub fn context(&self) -> *mut () {
        self.context
    }

    pub fn token(&self) -> usize {
        self.token
    }

    /// Drops the chunk. True if the device still holds its memory.
    pub fn release(self) -> bool {
        let chunk = ManuallyDrop::new(self);
        // SAFETY: from_raw_parts' contract; `chunk` isn't dropped.
        unsafe { (chunk.vtable.release)(chunk.context, chunk.token) }
    }
}

impl Drop for TxChunk {
    fn drop(&mut self) {
        // SAFETY: from_raw_parts' contract; Drop runs once.
        unsafe { (self.vtable.release)(self.context, self.token) };
    }
}

impl fmt::Debug for TxChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxChunk")
            .field("len", &self.filled)
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

/// A filled range of one chunk, as a packet references it: what a backend
/// copies, or takes a device reference on.
#[derive(Clone, Copy)]
pub struct ChunkSlice<'a> {
    chunk: &'a TxChunk,
    offset: u32,
    len: u32,
}

impl<'a> ChunkSlice<'a> {
    /// `range` of `chunk`'s filled prefix; None outside it.
    #[inline]
    pub fn new(chunk: &'a TxChunk, range: Range<usize>) -> Option<Self> {
        (range.start <= range.end && range.end <= chunk.len()).then(|| Self {
            chunk,
            offset: range.start as u32,
            len: (range.end - range.start) as u32,
        })
    }

    #[inline]
    pub fn chunk(&self) -> &'a TxChunk {
        self.chunk
    }

    /// Where the range starts in its chunk.
    #[inline]
    pub fn offset(&self) -> usize {
        self.offset as usize
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn bytes(&self) -> &'a [u8] {
        debug_assert!(self.offset as usize + self.len as usize <= self.chunk.len());
        // SAFETY: `ChunkSlice::new` validated `offset + len <= chunk.len()`,
        // and a chunk's filled prefix is immutable and only ever grows.
        unsafe {
            slice::from_raw_parts(
                self.chunk.as_ptr().add(self.offset as usize),
                self.len as usize,
            )
        }
    }
}

impl fmt::Debug for ChunkSlice<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkSlice")
            .field("offset", &self.offset)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// A departed source's counter of device returns. The group owns this handle,
/// so the counter and its backing storage must not own the group, even indirectly.
pub struct TxChunkReturns(Box<dyn AsRef<AtomicUsize> + Send>);

impl TxChunkReturns {
    /// Keep the source's existing counter alive, for example with an `Arc<AtomicUsize>`.
    /// Publish returned octets with release ordering once their memory is back.
    pub fn new(counter: impl AsRef<AtomicUsize> + Send + 'static) -> Self {
        Self(Box::new(counter))
    }

    /// Octets returned since the last call here or on the source.
    pub fn take_returned(&mut self) -> usize {
        (*self.0).as_ref().swap(0, Ordering::Acquire)
    }
}

/// Where an owner gets transmit chunks: memory its backend can hand to the
/// device by reference (EAL memory, UMEM frames), or the heap for a backend
/// that copies.
pub trait TxChunkSource: Send {
    /// Capacity of every chunk `allocate` returns.
    fn chunk_size(&self) -> usize;
    /// An empty chunk, or None when the source has none free now (a device
    /// pool ran dry); nothing was taken.
    fn allocate(&mut self) -> Option<TxChunk>;
    /// An empty chunk for an admitted copying write of `bytes` bytes. A
    /// source may combine ordinary allocation units into a contiguous
    /// extent. Its capacity in units must fit the rounded-up write, so
    /// the caller's fixed-unit storage bound still covers it.
    fn allocate_for_write(&mut self, _bytes: usize) -> Option<TxChunk> {
        self.allocate()
    }
    /// Octets of this source's chunks that the device has given back since the
    /// last call, of those it still held when their owner released them. A
    /// source around another one passes on what that one gives.
    fn take_returned(&mut self) -> usize;
    /// At teardown with chunks still on the device, hand off the counter behind
    /// [`Self::take_returned`], including any returns racing with this call. The
    /// caller drops the source before polling the counter. Wrappers forward this
    /// call to the inner source so their caches and group handles can drop.
    /// Only sources whose chunks never stay on the device may return `None`.
    fn detach_returns(&mut self) -> Option<TxChunkReturns>;
    /// Maximum octets kept in empty chunks for reuse, constant for the life of
    /// the source. An owner counts them against its limit for as long as it has the
    /// source, because no `TxChunk` stands for them. 0 if a chunk's memory goes
    /// back at once, or if it is a place in a store that the driver has anyway.
    /// After detaching, the allowance stays charged until the last return and
    /// the destruction of the counter handle.
    fn kept_bytes(&self) -> usize;
}

/// Bounded per-source LIFO capacity for recycled heap transmit chunks.
const HEAP_RECYCLER_CAP: usize = 64;

struct HeapRecycler {
    chunk_size: usize,
    closed: AtomicBool,
    busy: AtomicBool,
    refs: AtomicUsize,
    // Inline fixed-capacity LIFO stack so recycler construction is a single
    // fallible allocation and `release` never allocates. Every entry in
    // `free[..len]` is an exclusively owned `Vec<u8>` buffer pointer with
    // length 0 and exact capacity `self.chunk_size`.
    len: UnsafeCell<usize>,
    free: UnsafeCell<[*mut u8; HEAP_RECYCLER_CAP]>,
}

// SAFETY: `len` and `free` are accessed exclusively while `busy` is held via
// Acquire/Release, or exclusively in `release_ref` after `refs` reaches 0
// with an Acquire fence. Every stored `*mut u8` is an exclusively owned
// `Vec<u8>` buffer of length 0 and exact capacity `self.chunk_size`.
unsafe impl Send for HeapRecycler {}
unsafe impl Sync for HeapRecycler {}

impl HeapRecycler {
    fn try_new(chunk_size: usize) -> Option<NonNull<Self>> {
        let layout = Layout::new::<Self>();
        // SAFETY: `Self` is non-zero-sized and `alloc` returns either null or
        // an aligned allocation valid for `ptr::write`.
        let raw = unsafe { alloc(layout).cast::<Self>() };
        let ptr = NonNull::new(raw)?;
        unsafe {
            ptr.as_ptr().write(Self {
                chunk_size,
                closed: AtomicBool::new(false),
                busy: AtomicBool::new(false),
                refs: AtomicUsize::new(1),
                len: UnsafeCell::new(0),
                free: UnsafeCell::new([ptr::null_mut(); HEAP_RECYCLER_CAP]),
            });
        }
        Some(ptr)
    }

    #[inline]
    fn retain(ptr: NonNull<Self>) {
        // SAFETY: caller holds a live reference to `ptr`.
        let prev = unsafe { ptr.as_ref().refs.fetch_add(1, Ordering::Relaxed) };
        debug_assert!(prev > 0 && prev < usize::MAX / 2);
    }

    #[inline]
    unsafe fn release_ref(ptr: NonNull<Self>) {
        // SAFETY: caller gives up one owned reference; Release pairs with the
        // Acquire fence below before tearing down the final reference.
        if unsafe { ptr.as_ref().refs.fetch_sub(1, Ordering::Release) } == 1 {
            fence(Ordering::Acquire);
            unsafe {
                let recycler = ptr.as_ptr();
                let count = *(*recycler).len.get();
                let slots = &*(*recycler).free.get();
                let chunk_size = (*recycler).chunk_size;
                for &buf in &slots[..count] {
                    if !buf.is_null() {
                        drop(Vec::from_raw_parts(buf, 0, chunk_size));
                    }
                }
                ptr::drop_in_place(recycler);
                dealloc(recycler.cast::<u8>(), Layout::new::<Self>());
            }
        }
    }

    #[inline]
    fn try_pop(&self) -> Option<*mut u8> {
        if self.busy.swap(true, Ordering::Acquire) {
            return None;
        }
        // SAFETY: `busy` transitioned `false -> true` with Acquire, granting
        // exclusive access to `self.len` and `self.free`.
        let ptr = unsafe {
            let len = &mut *self.len.get();
            if *len == 0 {
                None
            } else {
                *len -= 1;
                let slots = &mut *self.free.get();
                let buf = slots[*len];
                slots[*len] = ptr::null_mut();
                Some(buf)
            }
        };
        self.busy.store(false, Ordering::Release);
        ptr
    }

    #[inline]
    fn try_push(&self, ptr: *mut u8) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        if self.busy.swap(true, Ordering::Acquire) {
            return false;
        }
        // SAFETY: `busy` transitioned `false -> true` with Acquire, granting
        // exclusive access to `self.len` and `self.free`. Inline array storage
        // never allocates or panics.
        let pushed = unsafe {
            let len = &mut *self.len.get();
            if !self.closed.load(Ordering::Relaxed) && *len < HEAP_RECYCLER_CAP {
                (*self.free.get())[*len] = ptr;
                *len += 1;
                true
            } else {
                false
            }
        };
        self.busy.store(false, Ordering::Release);
        if pushed && self.closed.load(Ordering::Acquire) {
            self.drain_free();
        }
        pushed
    }

    fn drain_free(&self) {
        while let Some(ptr) = self.try_pop() {
            // SAFETY: every pointer in `self.free` came from a `Vec<u8>` with
            // length 0 and exact capacity `self.chunk_size`.
            unsafe { drop(Vec::from_raw_parts(ptr, 0, self.chunk_size)) };
        }
    }
}

static RECYCLED_HEAP: TxChunkVtable = TxChunkVtable {
    release: release_recycled_heap,
};

// SAFETY (caller): `context` is a `NonNull<HeapRecycler>` pointer carrying one
// retained reference, and `token` is a `Vec<u8>` buffer pointer with exact
// capacity `recycler.chunk_size` (0 initialized length).
unsafe fn release_recycled_heap(context: *mut (), token: usize) -> bool {
    let recycler = unsafe { NonNull::new_unchecked(context.cast::<HeapRecycler>()) };
    let ptr = token as *mut u8;
    // SAFETY: `recycler` is valid until `release_ref` below.
    let pushed = unsafe { recycler.as_ref().try_push(ptr) };
    if !pushed {
        let chunk_size = unsafe { recycler.as_ref().chunk_size };
        unsafe { drop(Vec::from_raw_parts(ptr, 0, chunk_size)) };
    }
    unsafe { HeapRecycler::release_ref(recycler) };
    false
}

/// Heap chunks: the source for every backend that copies on transmit.
pub struct HeapChunkSource {
    chunk_size: usize,
    recycle: bool,
    recycler: Option<NonNull<HeapRecycler>>,
}

// SAFETY: `HeapChunkSource` owns its `NonNull<HeapRecycler>` reference alone
// and `HeapRecycler` is `Send + Sync`.
unsafe impl Send for HeapChunkSource {}

impl HeapChunkSource {
    /// 16 KiB, a few full-size segments and room for many small writes.
    pub const DEFAULT_CHUNK_SIZE: usize = 16 * 1024;

    pub fn new(chunk_size: usize) -> Self {
        Self { chunk_size, recycle: chunk_size != 0, recycler: None }
    }

    /// Returns each chunk directly to the heap when its last user lets go.
    pub fn uncached(chunk_size: usize) -> Self {
        Self { chunk_size, recycle: false, recycler: None }
    }
}

impl Clone for HeapChunkSource {
    fn clone(&self) -> Self {
        Self { recycler: None, ..*self }
    }
}

impl PartialEq for HeapChunkSource {
    fn eq(&self, other: &Self) -> bool {
        self.chunk_size == other.chunk_size && self.recycle == other.recycle
    }
}

impl Eq for HeapChunkSource {}

impl fmt::Debug for HeapChunkSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeapChunkSource")
            .field("chunk_size", &self.chunk_size)
            .finish_non_exhaustive()
    }
}

impl Drop for HeapChunkSource {
    fn drop(&mut self) {
        if let Some(recycler) = self.recycler.take() {
            // SAFETY: `self` owns one reference to `recycler`.
            unsafe {
                recycler.as_ref().closed.store(true, Ordering::Release);
                recycler.as_ref().drain_free();
                HeapRecycler::release_ref(recycler);
            }
        }
    }
}

impl Default for HeapChunkSource {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CHUNK_SIZE)
    }
}

impl TxChunkSource for HeapChunkSource {
    fn chunk_size(&self) -> usize {
        self.chunk_size
    }
    fn take_returned(&mut self) -> usize { 0 }
    fn detach_returns(&mut self) -> Option<TxChunkReturns> { None }
    fn kept_bytes(&self) -> usize {
        if self.recycle { HEAP_RECYCLER_CAP.saturating_mul(self.chunk_size) } else { 0 }
    }
    fn allocate(&mut self) -> Option<TxChunk> {
        if !self.recycle {
            return TxChunk::try_heap(self.chunk_size);
        }
        let capacity = u32::try_from(self.chunk_size).ok()?;
        let recycler = match self.recycler {
            Some(recycler) => recycler,
            None => {
                let recycler = HeapRecycler::try_new(self.chunk_size)?;
                self.recycler = Some(recycler);
                recycler
            }
        };
        // SAFETY: `self` owns a live reference to `recycler`.
        if let Some(ptr) = unsafe { recycler.as_ref().try_pop() } {
            HeapRecycler::retain(recycler);
            // SAFETY: `ptr` came from a `Vec<u8>` of exact capacity
            // `self.chunk_size` (= `capacity`) previously released into
            // `recycler`; this chunk now owns the allocation and holds one
            // retained reference until `release_recycled_heap` runs once.
            return unsafe {
                Some(TxChunk::from_raw_parts(
                    NonNull::new_unchecked(ptr),
                    capacity,
                    &RECYCLED_HEAP,
                    recycler.as_ptr().cast(),
                    ptr as usize,
                ))
            };
        }
        let mut memory = Vec::<u8>::new();
        memory.try_reserve_exact(self.chunk_size).ok()?;
        let mut memory = ManuallyDrop::new(memory);
        let data = memory.as_mut_ptr();
        let alloc_cap = memory.capacity();
        if alloc_cap == self.chunk_size {
            HeapRecycler::retain(recycler);
            // SAFETY: `data` is non-null with exact `Vec<u8>` capacity
            // `self.chunk_size` (= `capacity`); this chunk owns the allocation
            // and holds one retained reference until `release_recycled_heap`
            // runs once.
            unsafe {
                Some(TxChunk::from_raw_parts(
                    NonNull::new_unchecked(data),
                    capacity,
                    &RECYCLED_HEAP,
                    recycler.as_ptr().cast(),
                    data as usize,
                ))
            }
        } else {
            // SAFETY: allocator over-allocated beyond `self.chunk_size`; hand
            // to `HEAP` with the exact `alloc_cap` so `Vec::from_raw_parts`
            // always receives the matching capacity.
            unsafe {
                Some(TxChunk::from_raw_parts(
                    NonNull::new_unchecked(data),
                    capacity,
                    &HEAP,
                    data.cast(),
                    alloc_cap,
                ))
            }
        }
    }

    fn allocate_for_write(&mut self, bytes: usize) -> Option<TxChunk> {
        // An admitted write can share whole units in one allocation, up to
        // one IP packet's worth of retained payload after a partial ACK.
        if bytes > self.chunk_size && self.chunk_size != 0 {
            let units = bytes
                .div_ceil(self.chunk_size)
                .min((1 << 16) / self.chunk_size);
            if units > 1
                && let Some(chunk) = TxChunk::try_heap(units * self.chunk_size)
            {
                return Some(chunk);
            }
        }
        self.allocate()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn append_freezes_a_prefix_and_slices_stay_inside_it() {
        let mut chunk = TxChunk::heap(8);
        assert_eq!(
            (chunk.len(), chunk.capacity(), chunk.remaining()),
            (0, 8, 8)
        );
        assert!(chunk.is_empty());
        assert!(!chunk.is_full());
        assert_eq!(chunk.append(&[1, 2, 3]), 3);
        assert!(!chunk.is_full());
        let base = chunk.as_ptr();
        assert_eq!(chunk.bytes(0..3), &[1, 2, 3]);
        assert_eq!(chunk.append(&[4, 5, 6, 7, 8, 9, 10]), 5);
        assert!(chunk.is_full());
        assert_eq!(chunk.append(&[11]), 0);
        assert_eq!(chunk.remaining(), 0);
        assert_eq!(chunk.as_ptr(), base, "a chunk never moves");
        assert_eq!(chunk.bytes(2..8), &[3, 4, 5, 6, 7, 8]);
        let slice = ChunkSlice::new(&chunk, 1..4).unwrap();
        assert_eq!((slice.offset(), slice.len()), (1, 3));
        assert_eq!(slice.bytes(), &[2, 3, 4]);
        assert_eq!(slice.bytes().as_ptr(), base.wrapping_add(1));
        assert!(core::ptr::eq(slice.chunk(), &chunk));
        assert!(ChunkSlice::new(&chunk, 4..4).unwrap().is_empty());
        assert!(ChunkSlice::new(&chunk, 7..9).is_none());
        #[allow(clippy::reversed_empty_ranges)]
        let reversed = ChunkSlice::new(&chunk, 3..2);
        assert!(reversed.is_none());
        assert!(core::ptr::eq(TxChunk::heap(1).vtable(), chunk.vtable()));
        std::thread::spawn(move || drop(chunk)).join().unwrap();
    }

    #[test]
    #[should_panic(expected = "chunk range outside the filled prefix")]
    fn bytes_past_the_filled_prefix_panic() {
        let mut chunk = TxChunk::heap(16);
        chunk.append(&[1, 2]);
        let _ = chunk.bytes(0..3);
    }

    #[test]
    fn heap_source_allocates_empty_chunks_of_its_size() {
        let mut source = HeapChunkSource::default();
        assert_eq!(source.chunk_size(), 16 * 1024);
        let chunk = source.allocate().unwrap();
        assert_eq!((chunk.len(), chunk.capacity()), (0, 16 * 1024));
        let mut small = HeapChunkSource::new(4);
        assert_eq!(small.allocate().unwrap().capacity(), 4);
        let boxed: alloc::boxed::Box<dyn TxChunkSource> = alloc::boxed::Box::new(small);
        assert_eq!(boxed.chunk_size(), 4);
    }

    #[test]
    fn try_heap_allocates_and_rejects_oversized_capacity() {
        let mut chunk = TxChunk::try_heap(8).unwrap();
        assert_eq!(chunk.capacity(), 8);
        assert_eq!(chunk.append(&[1, 2, 3]), 3);
        assert_eq!(chunk.bytes(0..3), &[1, 2, 3]);

        let zero = TxChunk::try_heap(0).unwrap();
        assert_eq!((zero.len(), zero.capacity()), (0, 0));
        assert!(zero.is_full());

        assert!(TxChunk::try_heap(usize::MAX).is_none());
        assert!(HeapChunkSource::new(usize::MAX).allocate().is_none());
    }

    #[test]
    fn heap_source_allocate_for_write_combines_units_up_to_64kib() {
        let mut source = HeapChunkSource::default();
        assert_eq!(source.chunk_size(), 16 * 1024);

        // <= chunk_size returns a single unit.
        assert_eq!(source.allocate_for_write(0).unwrap().capacity(), 16 * 1024);
        assert_eq!(
            source.allocate_for_write(16 * 1024).unwrap().capacity(),
            16 * 1024
        );

        // 16..64 KiB returns a contiguous multi-unit extent rounded up to whole units.
        assert_eq!(
            source.allocate_for_write(16 * 1024 + 1).unwrap().capacity(),
            32 * 1024
        );
        assert_eq!(
            source.allocate_for_write(40 * 1024).unwrap().capacity(),
            48 * 1024
        );
        assert_eq!(
            source.allocate_for_write(64 * 1024).unwrap().capacity(),
            64 * 1024
        );

        // > 64 KiB caps at 64 KiB.
        assert_eq!(
            source.allocate_for_write(128 * 1024).unwrap().capacity(),
            64 * 1024
        );

        // Zero chunk_size falls back cleanly to single zero-byte chunk.
        let mut zero = HeapChunkSource::new(0);
        assert_eq!(zero.allocate_for_write(4096).unwrap().capacity(), 0);
    }

    #[test]
    fn heap_source_recycles_chunks_lifo_per_source_and_bounds_cache() {
        // Lazy init: construction does not allocate a recycler.
        let mut source_a = HeapChunkSource::default();
        assert!(source_a.recycler.is_none());

        // Strict LIFO order: drop c1 then c2; next allocate returns c2 then c1,
        // both reset to len=0 and capacity=16384.
        let mut c1 = source_a.allocate().unwrap();
        let mut c2 = source_a.allocate().unwrap();
        assert_eq!(c1.append(b"chunk-one"), 9);
        assert_eq!(c2.append(b"chunk-two"), 9);
        let p1 = c1.as_ptr();
        let p2 = c2.as_ptr();
        assert_ne!(p1, p2);
        drop(c1);
        drop(c2);

        let r1 = source_a.allocate().unwrap();
        let r2 = source_a.allocate().unwrap();
        assert_eq!(r1.as_ptr(), p2);
        assert_eq!((r1.len(), r1.capacity()), (0, 16 * 1024));
        assert_eq!(r2.as_ptr(), p1);
        assert_eq!((r2.len(), r2.capacity()), (0, 16 * 1024));
        drop(r1);
        drop(r2);

        // Per-source isolation (including cross-thread drop):
        // Cloning gives a fresh source with its own isolated recycler.
        let mut source_b = source_a.clone();
        assert_eq!(source_a, source_b);
        assert!(source_b.recycler.is_none());

        let ca = source_a.allocate().unwrap();
        let pa = ca.as_ptr();
        std::thread::spawn(move || drop(ca)).join().unwrap();

        // `pa` sits inside `source_a`'s recycler so `source_b` cannot get it,
        // while `source_a` gets the exact recycled pointer back.
        let cb = source_b.allocate().unwrap();
        assert_ne!(cb.as_ptr(), pa);
        let ca_reused = source_a.allocate().unwrap();
        assert_eq!(ca_reused.as_ptr(), pa);
        drop(cb);
        drop(ca_reused);

        // Bounded capacity: allocate 80 chunks, drop all 80 -> recycler holds
        // at most HEAP_RECYCLER_CAP (64) and frees excess 16 cleanly.
        let mut source_c = HeapChunkSource::default();
        let mut batch = Vec::with_capacity(80);
        let mut ptrs = Vec::with_capacity(80);
        for _ in 0..80 {
            let chunk = source_c.allocate().unwrap();
            ptrs.push(chunk.as_ptr());
            batch.push(chunk);
        }
        drop(batch);

        let cached_len = {
            let recycler = source_c.recycler.unwrap();
            // SAFETY: exclusive test access after all chunks dropped.
            unsafe {
                assert!(!recycler.as_ref().busy.load(Ordering::Acquire));
                *recycler.as_ref().len.get()
            }
        };
        assert_eq!(cached_len, HEAP_RECYCLER_CAP);
        assert_eq!(cached_len * source_c.chunk_size(), source_c.kept_bytes());

        let mut popped = Vec::with_capacity(HEAP_RECYCLER_CAP);
        for expected in ptrs[..HEAP_RECYCLER_CAP].iter().rev() {
            let chunk = source_c.allocate().unwrap();
            assert_eq!(chunk.as_ptr(), *expected);
            assert_eq!((chunk.len(), chunk.capacity()), (0, 16 * 1024));
            popped.push(chunk);
        }
        // Cache is now empty; 65th allocation is fresh (distinct from all 64 live).
        let extra = source_c.allocate().unwrap();
        assert!(popped.iter().all(|c| c.as_ptr() != extra.as_ptr()));
        drop(extra);
        drop(popped);

        // Oversized `allocate_for_write` (3 * 16 KiB = 48 KiB) does NOT enter
        // the 16 KiB recycler.
        let mut source_d = HeapChunkSource::default();
        let big = source_d.allocate_for_write(3 * 16 * 1024).unwrap();
        assert_eq!(big.capacity(), 48 * 1024);
        assert!(source_d.recycler.is_none());
        drop(big);
        assert!(source_d.recycler.is_none());

        let pinned = source_d.allocate().unwrap();
        let big2 = source_d.allocate_for_write(3 * 16 * 1024).unwrap();
        assert_eq!(big2.capacity(), 48 * 1024);
        drop(big2);
        let cached_after_big = {
            let recycler = source_d.recycler.unwrap();
            // SAFETY: exclusive test access.
            unsafe { *recycler.as_ref().len.get() }
        };
        assert_eq!(cached_after_big, 0);
        let next_unit = source_d.allocate().unwrap();
        assert_eq!(next_unit.capacity(), 16 * 1024);
        drop(next_unit);
        drop(pinned);

        // Live chunk outlives source (and drops on another thread): zero panic,
        // zero leak, zero UB.
        let mut source_e = HeapChunkSource::default();
        let mut live = source_e.allocate().unwrap();
        let cached = source_e.allocate().unwrap();
        drop(cached);
        drop(source_e);
        assert_eq!(live.append(b"still-valid-after-source-drop"), 29);
        assert_eq!(live.bytes(0..29), b"still-valid-after-source-drop");
        std::thread::spawn(move || drop(live)).join().unwrap();
    }
}
