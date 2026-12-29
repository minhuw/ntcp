//! Generic lock-free DMA/MR slab pools shared by native NIC drivers (`iavf`, `mlx5`).
//!
//! Three slab shapes share one [`SlabCore<M>`] backing layout:
//! - [`FixedRxSlab<M>`]: fixed-slot RX buffer slab promoting completed DMA slots
//!   directly into zero-copy [`RxFrame`]s with lock-free cross-thread return.
//! - [`TxChunkSlab<M>`]: pre-registered TX chunk slab backing [`TxChunkSource`],
//!   per-chunk DMA reference pinning ([`TxChunkDmaRef<M>`]), and contiguous copy-in.
//! - [`TxBounceSlab<M>`]: fixed-slot TX bounce slab supporting raw slot indices
//!   and RAII leases ([`TxBounceLease<M>`]).

use crate::{FreeIndexRing, RxFrame, RxFrameVtable, TxChunk, TxChunkReturns, TxChunkSource, TxChunkVtable};
use std::{
    fmt, io,
    marker::PhantomData,
    ptr::{self, NonNull},
    slice,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
};

/// Backing DMA/MR memory region owned by a lock-free slab pool.
pub trait SlabMemory: Send + Sync + 'static {
    fn as_mut_ptr(&self) -> *mut u8;
    fn len(&self) -> usize;

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Base DMA address of byte offset `0` (defaults to virtual address for MRs;
    /// VFIO IOVA regions override to return their programmed IOVA).
    #[inline]
    fn dma_base(&self) -> u64 {
        self.as_mut_ptr() as usize as u64
    }
}

#[cfg(target_os = "linux")]
impl SlabMemory for crate::mem::AlignedRegion {
    #[inline]
    fn as_mut_ptr(&self) -> *mut u8 {
        Self::as_mut_ptr(self)
    }

    #[inline]
    fn len(&self) -> usize {
        Self::len(self)
    }
}

/// Shared fixed-slot backing storage for all three slab pool types.
struct SlabCore<M: SlabMemory> {
    memory: M,
    slot_size: usize,
    slot_count: u32,
    free_slots: FreeIndexRing,
}

impl<M: SlabMemory> SlabCore<M> {
    fn required_bytes(slot_count: u32, slot_size: usize, label: &str) -> io::Result<usize> {
        if slot_count == 0
            || slot_size < 64
            || !slot_size.is_multiple_of(64)
            || u32::try_from(slot_size).is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{label} requires count > 0 and 64-byte-aligned size in 64..=u32::MAX"
                ),
            ));
        }
        (slot_count as usize)
            .checked_mul(slot_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{label} overflow")))
    }

    fn new(memory: M, slot_count: u32, slot_size: usize, label: &str) -> io::Result<Self> {
        let required = Self::required_bytes(slot_count, slot_size, label)?;
        if memory.len() < required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} memory too small: len={} < required={required}", memory.len()),
            ));
        }
        if memory.dma_base().checked_add(required as u64).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} DMA address range overflow"),
            ));
        }
        let free_slots = FreeIndexRing::new(slot_count as usize);
        free_slots.populate_range(slot_count);
        Ok(Self {
            memory,
            slot_size,
            slot_count,
            free_slots,
        })
    }

    #[inline]
    fn slot_mut_ptr(&self, idx: u32) -> *mut u8 {
        debug_assert!(idx < self.slot_count);
        // SAFETY: `idx * slot_size < memory.len()` validated in `Self::new`.
        unsafe { self.memory.as_mut_ptr().add((idx as usize) * self.slot_size) }
    }

    #[inline]
    fn slot_dma_addr(&self, idx: u32) -> u64 {
        debug_assert!(idx < self.slot_count);
        self.memory.dma_base() + (idx as u64) * (self.slot_size as u64)
    }

    #[inline]
    fn dma_addr_at(&self, idx: u32, offset: usize) -> Option<u64> {
        if idx >= self.slot_count || offset >= self.slot_size {
            return None;
        }
        let byte_off = (idx as u64)
            .checked_mul(self.slot_size as u64)?
            .checked_add(offset as u64)?;
        self.memory.dma_base().checked_add(byte_off)
    }

    #[inline]
    fn release(&self, idx: u32, label: &str) {
        debug_assert!(idx < self.slot_count);
        let ok = self.free_slots.try_push(idx);
        debug_assert!(ok, "{label} double-release or overflow of slot {idx}");
    }

    #[inline]
    unsafe fn slot_bytes(&self, idx: u32, len: usize) -> &[u8] {
        debug_assert!(len <= self.slot_size);
        unsafe { slice::from_raw_parts(self.slot_mut_ptr(idx).cast_const(), len) }
    }

    #[inline]
    #[allow(clippy::mut_from_ref)]
    unsafe fn slot_bytes_mut(&self, idx: u32, len: usize) -> &mut [u8] {
        debug_assert!(len <= self.slot_size);
        unsafe { slice::from_raw_parts_mut(self.slot_mut_ptr(idx), len) }
    }
}

// ============================================================================
// 1. Fixed-Slot RX Slab (`FixedRxSlab<M>`)
// ============================================================================

struct FixedRxSlabInner<M: SlabMemory> {
    core: SlabCore<M>,
    outstanding_frames: AtomicUsize,
    vtable: &'static RxFrameVtable,
}

// SAFETY: `context` is an `Arc::into_raw` pointer to `FixedRxSlabInner<M>`.
unsafe fn release_fixed_rx_frame<M: SlabMemory>(context: *mut (), token: usize) {
    let inner = unsafe { Arc::from_raw(context.cast::<FixedRxSlabInner<M>>()) };
    inner.core.release(token as u32, "FixedRxSlab");
    inner.outstanding_frames.fetch_sub(1, Ordering::Relaxed);
}

/// Type-safe static [`RxFrameVtable`] for a [`FixedRxSlab<M>`].
pub struct RxSlabVtable<M: SlabMemory> {
    raw: RxFrameVtable,
    _marker: PhantomData<fn() -> M>,
}

impl<M: SlabMemory> RxSlabVtable<M> {
    pub const fn new() -> Self {
        Self {
            raw: RxFrameVtable {
                release: release_fixed_rx_frame::<M>,
            },
            _marker: PhantomData,
        }
    }
}

impl<M: SlabMemory> Default for RxSlabVtable<M> {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-slot DMA/MR RX buffer slab with lock-free cross-thread [`RxFrame`] return.
pub struct FixedRxSlab<M: SlabMemory> {
    inner: Arc<FixedRxSlabInner<M>>,
}

impl<M: SlabMemory> Clone for FixedRxSlab<M> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<M: SlabMemory> fmt::Debug for FixedRxSlab<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedRxSlab")
            .field("dma_base", &format_args!("{:#x}", self.inner.core.memory.dma_base()))
            .field("num_slots", &self.num_slots())
            .field("slot_size", &self.slot_size())
            .field("free", &self.free_count())
            .field("outstanding_frames", &self.outstanding_frames())
            .finish()
    }
}

impl<M: SlabMemory> FixedRxSlab<M> {
    pub fn required_bytes(num_slots: u32, slot_size: u32) -> io::Result<usize> {
        SlabCore::<M>::required_bytes(num_slots, slot_size as usize, "FixedRxSlab")
    }

    pub fn from_memory(
        memory: M,
        num_slots: u32,
        slot_size: u32,
        vtable: &'static RxSlabVtable<M>,
    ) -> io::Result<Self> {
        let core = SlabCore::new(memory, num_slots, slot_size as usize, "FixedRxSlab")?;
        Ok(Self {
            inner: Arc::new(FixedRxSlabInner {
                core,
                outstanding_frames: AtomicUsize::new(0),
                vtable: &vtable.raw,
            }),
        })
    }

    #[inline] pub fn memory(&self) -> &M { &self.inner.core.memory }
    #[inline] pub fn slot_size(&self) -> u32 { self.inner.core.slot_size as u32 }
    #[inline] pub fn num_slots(&self) -> u32 { self.inner.core.slot_count }
    #[inline] pub fn free_count(&self) -> usize { self.inner.core.free_slots.approx_len() }
    #[inline] pub fn outstanding_frames(&self) -> usize { self.inner.outstanding_frames.load(Ordering::Relaxed) }
    #[inline] pub fn try_alloc_slot(&self) -> Option<u32> { self.inner.core.free_slots.try_pop() }
    #[inline] pub fn release_slot(&self, slot_idx: u32) { self.inner.core.release(slot_idx, "FixedRxSlab"); }
    #[inline] pub fn slot_dma_addr(&self, slot_idx: u32) -> u64 { self.inner.core.slot_dma_addr(slot_idx) }
    #[inline] pub fn slot_ptr(&self, slot_idx: u32) -> *const u8 { self.inner.core.slot_mut_ptr(slot_idx).cast_const() }
    #[inline] pub fn slot_mut_ptr(&self, slot_idx: u32) -> *mut u8 { self.inner.core.slot_mut_ptr(slot_idx) }

    /// # Safety
    /// Caller must exclusively own `slot_idx` with `len` initialized bytes.
    #[inline]
    pub unsafe fn slot_bytes(&self, slot_idx: u32, len: usize) -> &[u8] {
        unsafe { self.inner.core.slot_bytes(slot_idx, len) }
    }

    /// # Safety
    /// Caller must guarantee exclusive mutable access to `slot_idx`.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn slot_bytes_mut(&self, slot_idx: u32, len: usize) -> &mut [u8] {
        unsafe { self.inner.core.slot_bytes_mut(slot_idx, len) }
    }

    /// Promote a completed DMA slot into an owned zero-copy [`RxFrame`].
    ///
    /// # Safety
    /// Hardware must have finished writing `len` bytes into `slot_idx`, and
    /// caller transfers exclusive ownership of `slot_idx` to the returned frame.
    pub unsafe fn into_rx_frame(&self, slot_idx: u32, len: u32) -> RxFrame {
        debug_assert!(slot_idx < self.inner.core.slot_count && len <= self.slot_size());
        self.inner.outstanding_frames.fetch_add(1, Ordering::Relaxed);
        let data = NonNull::new(self.slot_mut_ptr(slot_idx)).expect("non-null RX slab slot");
        let ctx = Arc::into_raw(Arc::clone(&self.inner)).cast_mut().cast();
        unsafe {
            RxFrame::from_raw_parts(
                data,
                len,
                self.slot_size(),
                self.inner.vtable,
                ctx,
                slot_idx as usize,
            )
        }
    }
}

// ============================================================================
// 2. Pre-Registered TX Chunk Slab (`TxChunkSlab<M>`)
// ============================================================================

struct TxChunkState {
    refs: AtomicU32,
    // The number of the source that gave the chunk out, or 0 for a copy of the driver's own, which nobody counts.
    source: AtomicU32,
}

struct TxChunkSlabInner<M: SlabMemory> {
    core: SlabCore<M>,
    chunks: Box<[TxChunkState]>,
    // Octets for `TxChunkSource::take_returned`, one number per source, in the order they were made. The numbers of
    // earlier sources stay, as the device can still hold their chunks.
    returned: Mutex<Vec<Arc<AtomicUsize>>>,
    vtable: &'static TxChunkVtable,
}

impl<M: SlabMemory> TxChunkSlabInner<M> {
    /// Takes a free chunk for the source with this number, with one reference.
    #[inline]
    fn take_chunk(&self, source: u32) -> Option<u32> {
        let chunk_idx = self.core.free_slots.try_pop()?;
        let chunk = &self.chunks[chunk_idx as usize];
        chunk.source.store(source, Ordering::Relaxed);
        let prev = chunk.refs.swap(1, Ordering::Release);
        debug_assert_eq!(prev, 0, "popped TxChunk {chunk_idx} had nonzero refs");
        Some(chunk_idx)
    }

    /// The number of the chunk's source if this was the last reference, and the chunk is free now.
    #[inline]
    fn release_chunk_ref(&self, chunk_idx: u32) -> Option<u32> {
        let chunk = &self.chunks[chunk_idx as usize];
        let prev = chunk.refs.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev >= 1, "TxChunkSlab chunk {chunk_idx} ref underflow");
        if prev != 1 {
            return None;
        }
        let source = chunk.source.load(Ordering::Relaxed);
        self.core.release(chunk_idx, "TxChunkSlab");
        Some(source)
    }

    /// The device had a chunk last whose source still counts it.
    #[cold]
    fn tell(&self, source: u32) {
        let returned = self.returned.lock().unwrap_or_else(PoisonError::into_inner);
        returned[source as usize - 1].fetch_add(self.core.slot_size, Ordering::Release);
    }
}

// SAFETY: `context` is a live `Arc<TxChunkSlabInner<M>>` raw pointer.
unsafe fn release_tx_chunk<M: SlabMemory>(context: *mut (), token: usize) -> bool {
    let inner = unsafe { Arc::from_raw(context.cast::<TxChunkSlabInner<M>>()) };
    inner.release_chunk_ref(token as u32).is_none()
}

/// Type-safe static [`TxChunkVtable`] for a [`TxChunkSlab<M>`].
pub struct TxChunkSlabVtable<M: SlabMemory> {
    raw: TxChunkVtable,
    _marker: PhantomData<fn() -> M>,
}

impl<M: SlabMemory> TxChunkSlabVtable<M> {
    pub const fn new() -> Self {
        Self {
            raw: TxChunkVtable {
                release: release_tx_chunk::<M>,
            },
            _marker: PhantomData,
        }
    }
}

impl<M: SlabMemory> Default for TxChunkSlabVtable<M> {
    fn default() -> Self {
        Self::new()
    }
}

/// In-flight DMA reference pinning one chunk in [`TxChunkSlab<M>`].
pub struct TxChunkDmaRef<M: SlabMemory> {
    inner: Arc<TxChunkSlabInner<M>>,
    chunk_idx: u32,
}

impl<M: SlabMemory> fmt::Debug for TxChunkDmaRef<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxChunkDmaRef")
            .field("chunk_idx", &self.chunk_idx)
            .finish()
    }
}

impl<M: SlabMemory> Drop for TxChunkDmaRef<M> {
    fn drop(&mut self) {
        // The last one of a `TxChunk`: its owner went before, and still counts it. Told only after the chunk is free.
        if let Some(source) = self.inner.release_chunk_ref(self.chunk_idx) && source != 0 {
            self.inner.tell(source);
        }
    }
}

/// How many frames a driver collects before it rings the doorbell. The card sends none of them earlier.
pub const TX_STAGE_LEN: usize = 32;

/// Shared handle to a pre-registered DMA/MR TX chunk slab.
pub struct TxChunkSlab<M: SlabMemory> {
    inner: Arc<TxChunkSlabInner<M>>,
}

impl<M: SlabMemory> Clone for TxChunkSlab<M> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<M: SlabMemory> fmt::Debug for TxChunkSlab<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxChunkSlab")
            .field("dma_base", &format_args!("{:#x}", self.inner.core.memory.dma_base()))
            .field("chunk_count", &self.chunk_count())
            .field("chunk_size", &self.chunk_size())
            .field("free", &self.free_count())
            .finish()
    }
}

impl<M: SlabMemory> TxChunkSlab<M> {
    pub fn required_bytes(chunk_count: u32, chunk_size: usize) -> io::Result<usize> {
        SlabCore::<M>::required_bytes(chunk_count, chunk_size, "TxChunkSlab")
    }

    pub fn from_memory(
        memory: M,
        chunk_count: u32,
        chunk_size: usize,
        vtable: &'static TxChunkSlabVtable<M>,
    ) -> io::Result<Self> {
        let core = SlabCore::new(memory, chunk_count, chunk_size, "TxChunkSlab")?;
        let chunks = (0..chunk_count).map(|_| TxChunkState { refs: AtomicU32::new(0), source: AtomicU32::new(0) }).collect();
        Ok(Self {
            inner: Arc::new(TxChunkSlabInner {
                core,
                chunks,
                returned: Mutex::default(),
                vtable: &vtable.raw,
            }),
        })
    }

    #[inline] pub fn memory(&self) -> &M { &self.inner.core.memory }
    #[inline] pub fn chunk_size(&self) -> usize { self.inner.core.slot_size }
    #[inline] pub fn chunk_count(&self) -> u32 { self.inner.core.slot_count }
    #[inline] pub fn free_count(&self) -> usize { self.inner.core.free_slots.approx_len() }
    #[inline] pub fn chunk_refcnt(&self, id: u32) -> u32 { self.inner.chunks[id as usize].refs.load(Ordering::Acquire) }
    #[inline] pub fn dma_addr_for_chunk(&self, id: u32, offset: usize) -> Option<u64> { self.inner.core.dma_addr_at(id, offset) }
    /// A source for one owner. It reports only its own chunks whose last reference the device released.
    /// With one allocator per queue, sources leave [`Self::kept_for_copies`] for the driver.
    /// Concurrent allocators can observe the same free count, so the reserve is advisory then.
    pub fn source(&self) -> TxChunkSlabSource<M> {
        let returned = Arc::new(AtomicUsize::new(0));
        let mut all = self.inner.returned.lock().unwrap_or_else(PoisonError::into_inner);
        all.push(Arc::clone(&returned));
        let number = u32::try_from(all.len()).expect("fewer than 2^32 sources");
        drop(all);
        TxChunkSlabSource { slab: self.clone(), number, returned }
    }

    /// Keep one chunk per frame of a doorbell batch, since none can come back before the doorbell.
    /// Leave most for writers by limiting this to a quarter of the slab, with a minimum of one.
    /// A copy holds its chunk until completion, a write until a peer acknowledges it, possibly never.
    /// Without a chunk, a copied aggregate can fall back to individual frames. A frame too large
    /// for a bounce buffer must wait for a chunk.
    #[inline]
    pub fn kept_for_copies(&self) -> usize { (self.chunk_count() as usize / 4).clamp(1, TX_STAGE_LEN) }

    /// A chunk for a copy of the driver's own, which no source counts.
    #[inline]
    pub fn allocate(&self) -> Option<TxChunk> { self.allocate_for(0) }

    fn allocate_for(&self, source: u32) -> Option<TxChunk> {
        let inner = &self.inner;
        let chunk_idx = inner.take_chunk(source)?;
        let Some(data) = NonNull::new(inner.core.slot_mut_ptr(chunk_idx)) else {
            inner.release_chunk_ref(chunk_idx);
            return None;
        };
        let ctx = Arc::into_raw(Arc::clone(inner)).cast_mut().cast();
        Some(unsafe {
            TxChunk::from_raw_parts(
                data,
                inner.core.slot_size as u32,
                inner.vtable,
                ctx,
                chunk_idx as usize,
            )
        })
    }

    #[inline]
    pub fn validate_chunk_slice(&self, chunk: &TxChunk, offset: usize, len: usize) -> Option<(u32, u64)> {
        if !ptr::eq(chunk.vtable(), self.inner.vtable) {
            return None;
        }
        let chunk_inner = chunk.context().cast::<TxChunkSlabInner<M>>();
        if !ptr::eq(chunk_inner, Arc::as_ptr(&self.inner)) {
            return None;
        }
        if len == 0 || offset.checked_add(len)? > chunk.len() {
            return None;
        }
        let chunk_idx = u32::try_from(chunk.token()).ok()?;
        let dma_addr = self.inner.core.dma_addr_at(chunk_idx, offset)?;
        Some((chunk_idx, dma_addr))
    }

    #[inline]
    pub fn retain_chunk_slice(
        &self,
        chunk: &TxChunk,
        offset: usize,
        len: usize,
    ) -> Option<(u64, TxChunkDmaRef<M>)> {
        let (chunk_idx, dma_addr) = self.validate_chunk_slice(chunk, offset, len)?;
        self.inner.chunks[chunk_idx as usize]
            .refs
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                debug_assert!(cur >= 1, "live TxChunk must have refcnt >= 1");
                (cur != 0).then(|| cur.checked_add(1)).flatten()
            })
            .ok()?;
        Some((dma_addr, TxChunkDmaRef { inner: Arc::clone(&self.inner), chunk_idx }))
    }

    #[inline]
    pub fn copy_slices_in(&self, slices: &[&[u8]]) -> Option<(u64, usize, TxChunkDmaRef<M>)> {
        self.copy_slices_in_with_prep(slices, |_| true)
    }

    pub fn copy_slices_in_with_prep(
        &self,
        slices: &[&[u8]],
        prep: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<(u64, usize, TxChunkDmaRef<M>)> {
        let total = slices.iter().try_fold(0usize, |acc, s| acc.checked_add(s.len()))?;
        if total == 0 || total > self.inner.core.slot_size {
            return None;
        }
        let chunk_idx = self.inner.take_chunk(0)?;
        let Some(dma_addr) = self.inner.core.dma_addr_at(chunk_idx, 0) else {
            self.inner.release_chunk_ref(chunk_idx);
            return None;
        };
        let base = self.inner.core.slot_mut_ptr(chunk_idx);
        let mut off = 0usize;
        for s in slices {
            if !s.is_empty() {
                // SAFETY: `chunk_idx` is uniquely owned and `off + s.len() <= slot_size`.
                unsafe { ptr::copy_nonoverlapping(s.as_ptr(), base.add(off), s.len()) };
                off += s.len();
            }
        }
        // SAFETY: `base..base + total` is uniquely owned and initialized above.
        if !prep(unsafe { slice::from_raw_parts_mut(base, total) }) {
            self.inner.release_chunk_ref(chunk_idx);
            return None;
        }
        Some((dma_addr, total, TxChunkDmaRef { inner: Arc::clone(&self.inner), chunk_idx }))
    }
}

/// [`TxChunkSource`] backed by a [`TxChunkSlab<M>`].
pub struct TxChunkSlabSource<M: SlabMemory> {
    slab: TxChunkSlab<M>,
    number: u32,
    returned: Arc<AtomicUsize>,
}

impl<M: SlabMemory> TxChunkSource for TxChunkSlabSource<M> {
    fn chunk_size(&self) -> usize {
        self.slab.chunk_size()
    }

    fn take_returned(&mut self) -> usize {
        self.returned.swap(0, Ordering::Acquire)
    }

    fn detach_returns(&mut self) -> Option<TxChunkReturns> {
        Some(TxChunkReturns::new(self.returned.clone()))
    }

    /// The slab is the driver's, whether its places are empty or not.
    fn kept_bytes(&self) -> usize { 0 }

    fn allocate(&mut self) -> Option<TxChunk> {
        if self.slab.free_count() <= self.slab.kept_for_copies() {
            return None;
        }
        self.slab.allocate_for(self.number)
    }
}

// ============================================================================
// 3. Pre-Registered TX Bounce Slab (`TxBounceSlab<M>`)
// ============================================================================

/// RAII lease on one slot in a [`TxBounceSlab<M>`], recycled on drop.
pub struct TxBounceLease<M: SlabMemory> {
    core: Arc<SlabCore<M>>,
    slot_idx: u32,
}

impl<M: SlabMemory> fmt::Debug for TxBounceLease<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxBounceLease").field("slot_idx", &self.slot_idx).finish()
    }
}

impl<M: SlabMemory> Drop for TxBounceLease<M> {
    fn drop(&mut self) {
        self.core.release(self.slot_idx, "TxBounceSlab");
    }
}

/// Fixed-slot DMA/MR TX bounce slab supporting raw slot indices and RAII leases.
pub struct TxBounceSlab<M: SlabMemory> {
    core: Arc<SlabCore<M>>,
}

impl<M: SlabMemory> Clone for TxBounceSlab<M> {
    fn clone(&self) -> Self {
        Self { core: Arc::clone(&self.core) }
    }
}

impl<M: SlabMemory> fmt::Debug for TxBounceSlab<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxBounceSlab")
            .field("dma_base", &format_args!("{:#x}", self.core.memory.dma_base()))
            .field("buf_count", &self.buf_count())
            .field("buf_size", &self.buf_size())
            .field("free", &self.free_count())
            .finish()
    }
}

impl<M: SlabMemory> TxBounceSlab<M> {
    pub fn required_bytes(buf_count: u32, buf_size: usize) -> io::Result<usize> {
        SlabCore::<M>::required_bytes(buf_count, buf_size, "TxBounceSlab")
    }

    pub fn from_memory(memory: M, buf_count: u32, buf_size: usize) -> io::Result<Self> {
        Ok(Self {
            core: Arc::new(SlabCore::new(memory, buf_count, buf_size, "TxBounceSlab")?),
        })
    }

    #[inline] pub fn memory(&self) -> &M { &self.core.memory }
    #[inline] pub fn buf_size(&self) -> usize { self.core.slot_size }
    #[inline] pub fn buf_count(&self) -> u32 { self.core.slot_count }
    #[inline] pub fn free_count(&self) -> usize { self.core.free_slots.approx_len() }
    #[inline] pub fn same_slab(&self, other: &Self) -> bool { Arc::ptr_eq(&self.core, &other.core) }
    #[inline] pub fn try_alloc_slot(&self) -> Option<u32> { self.core.free_slots.try_pop() }
    #[inline] pub fn release_slot(&self, slot_idx: u32) { self.core.release(slot_idx, "TxBounceSlab"); }
    #[inline] pub fn slot_dma_addr(&self, slot_idx: u32) -> u64 { self.core.slot_dma_addr(slot_idx) }
    #[inline] pub fn slot_ptr(&self, slot_idx: u32) -> *const u8 { self.core.slot_mut_ptr(slot_idx).cast_const() }
    #[inline] pub fn slot_mut_ptr(&self, slot_idx: u32) -> *mut u8 { self.core.slot_mut_ptr(slot_idx) }

    /// # Safety
    /// Caller must ensure no concurrent writer mutates `slot_idx`.
    #[inline]
    pub unsafe fn slot_bytes(&self, slot_idx: u32, len: usize) -> &[u8] {
        unsafe { self.core.slot_bytes(slot_idx, len) }
    }

    /// # Safety
    /// Caller must hold exclusive ownership of `slot_idx`.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn slot_bytes_mut(&self, slot_idx: u32, len: usize) -> &mut [u8] {
        unsafe { self.core.slot_bytes_mut(slot_idx, len) }
    }

    #[inline]
    pub fn copy_in_slot(&self, bytes: &[u8]) -> Option<u32> {
        if bytes.is_empty() || bytes.len() > self.core.slot_size {
            return None;
        }
        let slot_idx = self.try_alloc_slot()?;
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), self.slot_mut_ptr(slot_idx), bytes.len()) };
        Some(slot_idx)
    }

    #[inline]
    pub fn copy_in_lease(&self, bytes: &[u8]) -> Option<(u64, usize, TxBounceLease<M>)> {
        if bytes.len() > self.core.slot_size {
            return None;
        }
        let slot_idx = self.try_alloc_slot()?;
        if !bytes.is_empty() {
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), self.slot_mut_ptr(slot_idx), bytes.len()) };
        }
        Some((
            self.slot_dma_addr(slot_idx),
            bytes.len(),
            TxBounceLease { core: Arc::clone(&self.core), slot_idx },
        ))
    }

    #[inline]
    pub fn copy_slices_in(&self, slices: &[&[u8]]) -> Option<(u64, usize, TxBounceLease<M>)> {
        let total = slices.iter().try_fold(0usize, |acc, s| acc.checked_add(s.len()))?;
        if total == 0 || total > self.core.slot_size {
            return None;
        }
        let slot_idx = self.try_alloc_slot()?;
        let base = self.slot_mut_ptr(slot_idx);
        let mut off = 0usize;
        for s in slices {
            if !s.is_empty() {
                // SAFETY: `slot_idx` is uniquely owned and `off + s.len() <= slot_size`.
                unsafe { ptr::copy_nonoverlapping(s.as_ptr(), base.add(off), s.len()) };
                off += s.len();
            }
        }
        Some((
            self.slot_dma_addr(slot_idx),
            total,
            TxBounceLease { core: Arc::clone(&self.core), slot_idx },
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::mem::{AlignedRegion, HugepagePolicy};

    static TEST_RX_VTABLE: RxSlabVtable<AlignedRegion> = RxSlabVtable::new();
    static TEST_CHUNK_VTABLE: TxChunkSlabVtable<AlignedRegion> = TxChunkSlabVtable::new();

    #[test]
    fn fixed_rx_slab_zero_copy_cross_thread_return() {
        let mem = AlignedRegion::allocate(4 * 256, HugepagePolicy::RegularOnly).unwrap();
        let slab = FixedRxSlab::from_memory(mem, 4, 256, &TEST_RX_VTABLE).unwrap();
        let slot = slab.try_alloc_slot().unwrap();
        unsafe { slab.slot_bytes_mut(slot, 4).copy_from_slice(b"ntcp") };
        let frame = unsafe { slab.into_rx_frame(slot, 4) };
        assert_eq!(frame.as_slice(), b"ntcp");
        assert_eq!(slab.outstanding_frames(), 1);
        let slab_drop = slab.clone();
        drop(slab);
        std::thread::spawn(move || drop(frame)).join().unwrap();
        assert_eq!(slab_drop.outstanding_frames(), 0);
        assert_eq!(slab_drop.free_count(), 4);
    }

    #[test]
    fn tx_chunk_slab_refcount_identity_and_copy_in() {
        let mem_a = AlignedRegion::allocate(2 * 1024, HugepagePolicy::RegularOnly).unwrap();
        let mem_b = AlignedRegion::allocate(2 * 1024, HugepagePolicy::RegularOnly).unwrap();
        let slab_a = TxChunkSlab::from_memory(mem_a, 2, 1024, &TEST_CHUNK_VTABLE).unwrap();
        let slab_b = TxChunkSlab::from_memory(mem_b, 2, 1024, &TEST_CHUNK_VTABLE).unwrap();

        let mut src_a = slab_a.source();
        let mut chunk = src_a.allocate().unwrap();
        chunk.append(&[0xAB; 128]);
        assert!(slab_b.retain_chunk_slice(&chunk, 0, 64).is_none());
        let mut heap = TxChunk::heap(128);
        heap.append(&[1u8; 32]);
        assert!(slab_a.retain_chunk_slice(&heap, 0, 16).is_none());

        let id = chunk.token() as u32;
        let (addr, dma_ref) = slab_a.retain_chunk_slice(&chunk, 16, 64).unwrap();
        assert_eq!(addr, slab_a.dma_addr_for_chunk(id, 16).unwrap());
        assert_eq!(slab_a.chunk_refcnt(id), 2);
        drop(chunk);
        assert_eq!(slab_a.chunk_refcnt(id), 1);
        drop(dma_ref);
        assert_eq!(slab_a.chunk_refcnt(id), 0);
        assert_eq!(slab_a.free_count(), 2);

        assert!(slab_a.copy_slices_in_with_prep(&[b"abc"], |_| false).is_none());
        let (_, len, lease) = slab_a.copy_slices_in(&[b"ab", b"cd"]).unwrap();
        assert_eq!(len, 4);
        drop(lease);
        assert_eq!(slab_a.free_count(), 2);

        // Refcount overflow guard: `retain_chunk_slice` must reject `u32::MAX` without wrapping.
        let mut chunk = src_a.allocate().unwrap();
        chunk.append(&[0x55; 32]);
        let id = chunk.token() as u32;
        slab_a.inner.chunks[id as usize].refs.store(u32::MAX, Ordering::Relaxed);
        assert!(slab_a.retain_chunk_slice(&chunk, 0, 16).is_none());
        assert_eq!(slab_a.chunk_refcnt(id), u32::MAX);
        slab_a.inner.chunks[id as usize].refs.store(1, Ordering::Relaxed);
        drop(chunk);
        assert_eq!(slab_a.free_count(), 2);
    }

    /// A chunk that the device had last is told to its source once, after it is free. One that the owner had last isn't,
    /// nor is a copy, which no owner ever had.
    #[test]
    fn a_chunk_comes_back_once_if_the_device_had_it_last() {
        let mem = AlignedRegion::allocate(3 * 1024, HugepagePolicy::RegularOnly).unwrap();
        let slab = TxChunkSlab::from_memory(mem, 3, 1024, &TEST_CHUNK_VTABLE).unwrap();
        let mut source = slab.source();
        let mut filled = || {
            let mut chunk = source.allocate().unwrap();
            chunk.append(&[7; 128]);
            chunk
        };
        let (held, sent) = (filled(), filled());
        let refs = [0, 64].map(|at| slab.retain_chunk_slice(&held, at, 64).unwrap().1);
        let early = slab.retain_chunk_slice(&sent, 0, 64).unwrap().1;
        drop(early);
        assert!(!sent.release() && held.release());
        assert_eq!((source.take_returned(), slab.free_count()), (0, 2));
        let [first, last] = refs;
        drop(first);
        assert_eq!((source.take_returned(), slab.free_count()), (0, 2));
        std::thread::spawn(move || drop(last)).join().unwrap();
        assert_eq!((slab.free_count(), source.take_returned(), source.take_returned()), (3, 1024, 0));

        drop(slab.copy_slices_in(&[b"copy"]).unwrap());
        assert_eq!((slab.free_count(), source.take_returned()), (3, 0));
    }

    /// Two sources of one slab, the first one with a chunk in the device: whether it is still there or gone, the second
    /// one gets nothing of that, and each gets its own.
    #[test]
    fn a_chunk_comes_back_to_the_source_that_gave_it() {
        for gone in [false, true] {
            let mem = AlignedRegion::allocate(4 * 1024, HugepagePolicy::RegularOnly).unwrap();
            let slab = TxChunkSlab::from_memory(mem, 4, 1024, &TEST_CHUNK_VTABLE).unwrap();
            let in_device = |source: &mut dyn TxChunkSource| {
                let mut chunk = source.allocate().unwrap();
                chunk.append(&[7; 64]);
                let reference = slab.retain_chunk_slice(&chunk, 0, 64).unwrap().1;
                assert!(chunk.release());
                reference
            };
            let mut first = Some(slab.source());
            let of_first = in_device(first.as_mut().unwrap());
            if gone { first = None; }
            let mut second = slab.source();
            let of_second = in_device(&mut second);
            drop(of_first);
            assert_eq!((second.take_returned(), first.as_mut().map_or(1024, |f| f.take_returned())), (0, 1024));
            drop(of_second);
            assert_eq!((second.take_returned(), first.as_mut().map_or(0, |f| f.take_returned())), (1024, 0));
            // The chunk goes from one source to the other, and to a copy.
            let again = in_device(&mut second);
            drop(again);
            assert_eq!((slab.free_count(), second.take_returned()), (4, 1024));
            for _ in 0..4 { drop(slab.copy_slices_in(&[b"copy"]).unwrap()); drop(slab.allocate().unwrap()); }
            assert_eq!(second.take_returned(), 0);
        }
    }

    /// What connections hold may never come back. So some chunks are only for copies, a quarter but at
    /// most 32, and those are back as soon as the frame is sent.
    #[test]
    fn a_tx_chunk_slab_keeps_some_for_copies() {
        for (count, kept) in [(1, 1), (2, 1), (7, 1), (8, 2), (64, 16), (256, 32)] {
            let mem = AlignedRegion::allocate(count * 1024, HugepagePolicy::RegularOnly).unwrap();
            let slab = TxChunkSlab::from_memory(mem, count as u32, 1024, &TEST_CHUNK_VTABLE).unwrap();
            let mut source = slab.source();
            let mut held: Vec<_> = core::iter::from_fn(|| source.allocate()).collect();
            assert_eq!((held.len(), slab.free_count()), (count - kept, kept));

            // The driver gets the last ones, whichever way it copies.
            let own = slab.allocate();
            let mut copies: Vec<_> = core::iter::from_fn(|| slab.copy_slices_in(&[b"frame"])).collect();
            assert!(own.is_some() && copies.len() == kept - 1 && slab.allocate().is_none());
            // They come back to it and not to the connections, whose own ones do.
            drop((own, copies.pop()));
            assert!(source.allocate().is_none() && slab.allocate().is_some());
            copies.clear();
            let came_back = held.pop().is_some();
            assert_eq!((came_back, source.allocate().is_some()), (count > kept, count > kept));
        }
    }

    #[test]
    fn tx_bounce_slab_slot_and_lease_lifecycle() {
        let mem = AlignedRegion::allocate(2 * 256, HugepagePolicy::RegularOnly).unwrap();
        let slab = TxBounceSlab::from_memory(mem, 2, 256).unwrap();
        let slot = slab.copy_in_slot(b"hello").unwrap();
        assert_eq!(unsafe { slab.slot_bytes(slot, 5) }, b"hello");
        let (addr, len, lease) = slab.copy_in_lease(b"world").unwrap();
        assert_eq!(len, 5);
        assert_ne!(addr, slab.slot_dma_addr(slot));
        assert!(slab.copy_in_slot(b"x").is_none());
        slab.release_slot(slot);
        drop(lease);
        assert_eq!(slab.free_count(), 2);

        // Multi-slice bounce copy without intermediate allocation.
        assert!(slab.copy_slices_in(&[]).is_none());
        assert!(slab.copy_slices_in(&[&[], &[]]).is_none());
        assert!(slab.copy_slices_in(&[&[0u8; 200], &[1u8; 57]]).is_none());
        assert_eq!(slab.free_count(), 2);
        let (s_addr, s_len, s_lease) = slab.copy_slices_in(&[b"foo", &[], b"bar!"]).unwrap();
        assert_eq!(s_len, 7);
        assert_eq!(s_addr, slab.slot_dma_addr(s_lease.slot_idx));
        assert_eq!(unsafe { slab.slot_bytes(s_lease.slot_idx, 7) }, b"foobar!");
        drop(s_lease);
        assert_eq!(slab.free_count(), 2);
    }
}
