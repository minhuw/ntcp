use ntcp_io::{TxChunk, TxChunkReturns, TxChunkSource, TxChunkVtable};
use std::{
    cell::UnsafeCell,
    ffi::{c_int, c_void},
    ptr::{self, NonNull},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence},
};

#[cfg(all(test, feature = "test-pmd"))]
static LIVE_DPDK_CHUNKS: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(test, feature = "test-pmd"))]
pub(crate) fn live_dpdk_chunks() -> usize {
    LIVE_DPDK_CHUNKS.load(Ordering::SeqCst)
}

unsafe fn free_dpdk_chunk(raw: *mut c_void) {
    #[cfg(all(test, feature = "test-pmd"))]
    LIVE_DPDK_CHUNKS.fetch_sub(1, Ordering::SeqCst);
    // SAFETY: caller guarantees exclusive ownership (refcnt == 0).
    unsafe { ntcp_dpdk_chunk_free(raw) };
}

/// 64 KiB DMA-backed chunk size: holds a full 64 KiB TSO aggregate in one
/// contiguous IOVA span (1 header mbuf + 1 extbuf mbuf instead of 4–5).
pub(crate) const DEFAULT_DPDK_CHUNK_SIZE: usize = 64 * 1024;
/// Bounded power-of-two capacity of the lock-free chunk recycler ring.
pub(crate) const CHUNK_RECYCLER_CAP: usize = 64;
const RECYCLER_MASK: usize = CHUNK_RECYCLER_CAP - 1;

const _: () = {
    assert!(CHUNK_RECYCLER_CAP.is_power_of_two());
};

type ChunkFreeFn = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int);

unsafe extern "C" {
    fn ntcp_dpdk_chunk_alloc(
        capacity: usize,
        recycler: *mut c_void,
        recycle_cb: ChunkFreeFn,
        data_out: *mut *mut u8,
    ) -> *mut c_void;
    fn ntcp_dpdk_chunk_reset(chunk: *mut c_void, recycler: *mut c_void, data_out: *mut *mut u8);
    fn ntcp_dpdk_chunk_release(chunk: *mut c_void) -> c_int;
    fn ntcp_dpdk_chunk_free(chunk: *mut c_void);
    #[cfg(all(test, feature = "test-pmd"))]
    fn ntcp_dpdk_chunk_refcnt(chunk: *const c_void) -> u16;
}

/// Vtable identifying DMA-backed DPDK chunks allocated by [`DpdkChunkSource`].
/// `context` is the `struct ntcp_dpdk_chunk *` pointer; `token` is capacity.
pub(crate) static DPDK_CHUNK_VTABLE: TxChunkVtable = TxChunkVtable {
    release: release_dpdk_chunk,
};

// SAFETY (caller): `context` is a live `struct ntcp_dpdk_chunk *` built by
// `DpdkChunkSource::allocate`, whose owner reference is given up once here.
unsafe fn release_dpdk_chunk(context: *mut (), _token: usize) -> bool {
    // SAFETY: decrements the chunk's embedded extbuf refcnt; if no NIC mbuf
    // still references it, invokes `chunk_recycle_cb` on this thread.
    unsafe { ntcp_dpdk_chunk_release(context.cast()) != 0 }
}

struct RecyclerSlot {
    seq: AtomicUsize,
    ptr: UnsafeCell<*mut c_void>,
}

/// Lock-free bounded Vyukov MPMC ring recycler for DMA-backed transmit chunks.
/// Zero mutexes, zero syscalls, and zero heap allocations on steady-state
/// allocate/recycle while remaining safe when live chunks outlive the source or
/// drop on another thread.
struct ChunkRecycler {
    chunk_size: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
    closed: AtomicBool,
    refs: AtomicUsize,
    // Octets for `TxChunkSource::take_returned`. Each source has a recycler of its own.
    returned: AtomicUsize,
    slots: Box<[RecyclerSlot; CHUNK_RECYCLER_CAP]>,
}

// SAFETY: `slots` entries are synchronized by Vyukov per-slot `seq` Acquire/Release
// handoffs and exclusively owned `struct ntcp_dpdk_chunk *` pointers (refcnt 0).
unsafe impl Send for ChunkRecycler {}
unsafe impl Sync for ChunkRecycler {}

impl ChunkRecycler {
    fn new(chunk_size: usize) -> NonNull<Self> {
        let slots: Box<[RecyclerSlot; CHUNK_RECYCLER_CAP]> = (0..CHUNK_RECYCLER_CAP)
            .map(|i| RecyclerSlot {
                seq: AtomicUsize::new(i),
                ptr: UnsafeCell::new(ptr::null_mut()),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice()
            .try_into()
            .ok()
            .expect("exact recycler capacity");
        let boxed = Box::new(Self {
            chunk_size,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            refs: AtomicUsize::new(1),
            returned: AtomicUsize::new(0),
            slots,
        });
        NonNull::from(Box::leak(boxed))
    }

    #[inline]
    fn try_push(&self, chunk: *mut c_void) -> bool {
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & RECYCLER_MASK];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as isize;
            if diff == 0 {
                match self.tail.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: we exclusively claimed this slot (`seq == pos`).
                        unsafe { *slot.ptr.get() = chunk };
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return true;
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return false;
            } else {
                pos = self.tail.load(Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn try_pop(&self) -> Option<*mut c_void> {
        let mut pos = self.head.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & RECYCLER_MASK];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos.wrapping_add(1)) as isize;
            if diff == 0 {
                match self.head.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // SAFETY: we exclusively claimed this slot (`seq == pos + 1`).
                        let chunk = unsafe { *slot.ptr.get() };
                        slot.seq
                            .store(pos.wrapping_add(CHUNK_RECYCLER_CAP), Ordering::Release);
                        return Some(chunk);
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return None;
            } else {
                pos = self.head.load(Ordering::Relaxed);
            }
        }
    }

    fn drain_free(&self) {
        while let Some(raw) = self.try_pop() {
            if !raw.is_null() {
                // SAFETY: popped exclusively from the ring with refcnt 0.
                unsafe { free_dpdk_chunk(raw) };
            }
        }
    }

    #[inline]
    unsafe fn release_ref(recycler: *const Self) {
        // SAFETY: caller transfers one reference counted in `refs`.
        if unsafe { (*recycler).refs.fetch_sub(1, Ordering::Release) } == 1 {
            fence(Ordering::Acquire);
            // SAFETY: final reference dropped; reconstruct Box and free.
            let boxed = unsafe { Box::from_raw(recycler.cast_mut()) };
            boxed.drain_free();
            drop(boxed);
        }
    }
}

// Invoked from C on any thread (either `DPDK_CHUNK_VTABLE::release` or
// `rte_pktmbuf_free` during NIC TX reclaim) once `chunk->shared.refcnt` hits 0.
// `by_device`: the last reference was an mbuf's, so its owner still counts the chunk.
// Must never unwind across C FFI.
unsafe extern "C" fn chunk_recycle_cb(chunk: *mut c_void, recycler_raw: *mut c_void, by_device: c_int) {
    let recycler_ptr = recycler_raw.cast::<ChunkRecycler>();
    // SAFETY: each live chunk owns one reference in `recycler.refs` minted in
    // `DpdkChunkSource::allocate`, keeping `recycler` live until `release_ref`.
    let recycler = unsafe { &*recycler_ptr };
    if !chunk.is_null() {
        let mut recycled = false;
        if !recycler.closed.load(Ordering::Acquire) && recycler.try_push(chunk) {
            recycled = true;
            // Dekker fence pairing with `DpdkChunkSource::drop`: guarantees any
            // chunk pushed concurrently with close is drained by at least one side.
            fence(Ordering::SeqCst);
            if recycler.closed.load(Ordering::Relaxed) {
                recycler.drain_free();
            }
        }
        if !recycled {
            // SAFETY: refcnt reached 0 and the chunk was not placed in the ring.
            unsafe { free_dpdk_chunk(chunk) };
        }
        // Only now, so that the count doesn't fall before the memory is back.
        if by_device != 0 {
            recycler.returned.fetch_add(recycler.chunk_size, Ordering::Release);
        }
    }
    // SAFETY: transfers this chunk's single reference to `recycler`.
    unsafe { ChunkRecycler::release_ref(recycler_ptr) };
}

/// Queue-local, lock-free DMA-backed EAL transmit chunk source (64 KiB chunks).
pub(crate) struct DpdkChunkSource {
    recycler: NonNull<ChunkRecycler>,
}

// SAFETY: `ChunkRecycler` is thread-safe (`Send + Sync`) and `DpdkChunkSource`
// holds a dedicated reference in `recycler.refs`.
unsafe impl Send for DpdkChunkSource {}

impl DpdkChunkSource {
    pub(crate) fn new(chunk_size: usize) -> Self {
        Self {
            recycler: ChunkRecycler::new(chunk_size),
        }
    }

    #[cfg(all(test, feature = "test-pmd"))]
    pub(crate) fn cached_count(&self) -> usize {
        // SAFETY: `self.recycler` is live while `self` holds its reference.
        let r = unsafe { self.recycler.as_ref() };
        let head = r.head.load(Ordering::Acquire);
        let tail = r.tail.load(Ordering::Acquire);
        tail.wrapping_sub(head).min(CHUNK_RECYCLER_CAP)
    }
}

impl Drop for DpdkChunkSource {
    fn drop(&mut self) {
        // SAFETY: `self.recycler` is live while `self` holds its reference.
        let recycler = unsafe { self.recycler.as_ref() };
        recycler.closed.store(true, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        recycler.drain_free();
        // SAFETY: release `DpdkChunkSource`'s own reference.
        unsafe { ChunkRecycler::release_ref(self.recycler.as_ptr()) };
    }
}

// One reference keeps the inline counter alive after the source closes the recycler.
struct DpdkReturns(NonNull<ChunkRecycler>);

// SAFETY: the recycler is thread-safe and this handle owns one reference.
unsafe impl Send for DpdkReturns {}

impl AsRef<AtomicUsize> for DpdkReturns {
    fn as_ref(&self) -> &AtomicUsize {
        // SAFETY: this reference to the recycler lives as long as the handle.
        &unsafe { self.0.as_ref() }.returned
    }
}

impl Drop for DpdkReturns {
    fn drop(&mut self) {
        // SAFETY: give back the reference taken by detach_returns.
        unsafe { ChunkRecycler::release_ref(self.0.as_ptr()) };
    }
}

impl TxChunkSource for DpdkChunkSource {
    fn chunk_size(&self) -> usize {
        // SAFETY: `self.recycler` is live while `self` exists.
        unsafe { self.recycler.as_ref().chunk_size }
    }

    fn take_returned(&mut self) -> usize {
        // SAFETY: `self.recycler` is live while `self` exists.
        unsafe { self.recycler.as_ref() }.returned.swap(0, Ordering::Acquire)
    }

    fn detach_returns(&mut self) -> Option<TxChunkReturns> {
        // SAFETY: the source's reference is still live while we take another.
        unsafe { self.recycler.as_ref() }.refs.fetch_add(1, Ordering::Relaxed);
        Some(TxChunkReturns::new(DpdkReturns(self.recycler)))
    }

    fn kept_bytes(&self) -> usize { CHUNK_RECYCLER_CAP * self.chunk_size() }

    fn allocate(&mut self) -> Option<TxChunk> {
        // SAFETY: `self.recycler` is live while `self` exists.
        let recycler = unsafe { self.recycler.as_ref() };
        let capacity = u32::try_from(recycler.chunk_size).ok()?;
        if capacity == 0 {
            return None;
        }
        recycler.refs.fetch_add(1, Ordering::Relaxed);
        let recycler_raw = self.recycler.as_ptr().cast::<c_void>();
        let mut data: *mut u8 = ptr::null_mut();
        let chunk_ptr = if let Some(raw) = recycler.try_pop() {
            // SAFETY: popped exclusively from the lock-free ring (refcnt 0);
            // `ntcp_dpdk_chunk_reset` sets `refcnt = 1` and installs `recycler_raw`.
            unsafe { ntcp_dpdk_chunk_reset(raw, recycler_raw, &mut data) };
            raw
        } else {
            // SAFETY: EAL is initialized while any `Dpdk` or `DpdkChunkSource`
            // created from it is in use; `ntcp_dpdk_chunk_alloc` validates a
            // contiguous IOVA span and initializes `refcnt = 1`.
            let ptr = unsafe {
                ntcp_dpdk_chunk_alloc(
                    capacity as usize,
                    recycler_raw,
                    chunk_recycle_cb,
                    &mut data,
                )
            };
            if ptr.is_null() {
                // SAFETY: allocation failed; release the reference we minted.
                unsafe { ChunkRecycler::release_ref(self.recycler.as_ptr()) };
                return None;
            }
            #[cfg(all(test, feature = "test-pmd"))]
            LIVE_DPDK_CHUNKS.fetch_add(1, Ordering::SeqCst);
            ptr
        };
        let data = NonNull::new(data)?;
        // SAFETY: `data..data + capacity` is a valid, 64-byte-aligned,
        // contiguous-IOVA EAL buffer owned exclusively by this chunk until
        // filled prefixes are handed to extbuf mbufs; `DPDK_CHUNK_VTABLE`
        // releases the owner reference once from any thread.
        Some(unsafe {
            TxChunk::from_raw_parts(
                data,
                capacity,
                &DPDK_CHUNK_VTABLE,
                chunk_ptr.cast(),
                capacity as usize,
            )
        })
    }
}

#[cfg(all(test, feature = "test-pmd"))]
pub(crate) fn chunk_refcnt(chunk: &TxChunk) -> u16 {
    assert!(core::ptr::eq(chunk.vtable(), &DPDK_CHUNK_VTABLE));
    // SAFETY: `chunk` is live and backed by `struct ntcp_dpdk_chunk`.
    unsafe { ntcp_dpdk_chunk_refcnt(chunk.context().cast()) }
}
