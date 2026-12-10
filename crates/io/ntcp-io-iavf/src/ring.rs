//! Pure-Rust Intel IAVF RX/TX descriptor rings, lock-free borrowed [`RxFrame`]
//! buffer pools, multi-segment `EOF=0` scatter reassembly, and pre-mapped DMA
//! TX bounce and zero-copy chunk slabs.
//!
//! Every ring engine runs identically over VFIO-IOMMU [`DmaRegion`] + hardware
//! [`crate::regs::MmioBar`] and over unmapped [`DmaRegion`] + [`crate::regs::MockBar`]
//! for deterministic offline unit and loopback testing.

use crate::{
    MAX_PACKET_LEN, MAX_RING_DESC, MAX_RX_BUF_SIZE, MIN_RING_DESC, MIN_RX_BUF_SIZE,
    RING_BASE_ALIGN, RX_BUF_ALIGN, RxQueueStats, TX_STAGE_LEN, TxQueueStats,
    desc::{
        IAVF_TX_MAX_DATA_SEGS, IAVF_TX_MAX_MSS, IAVF_TX_MAX_TSO_LEN, IAVF_TX_MIN_MSS,
        IAVF_TX_MIN_PKT_LEN, IAVF_TX_SPLIT_STRIDE, RX_DESC_QW1_DD, RX_DESC_SIZE, RxCompletionMeta,
        RxDesc, RxDescProfile, TX_DESC_CMD_EOP, TX_DESC_CMD_ICRC, TX_DESC_CMD_IIPT_IPV4_CSUM,
        TX_DESC_CMD_IL2TAG1, TX_DESC_CMD_L4T_TCP, TX_DESC_CMD_RS, TX_DESC_CMD_SHIFT,
        TX_DESC_DTYPE_DONE, TX_DESC_DTYPE_MASK, TX_DESC_SIZE, TsoParams, TxDesc, TxOffload,
        parse_ipv4_tcp_headers, prepare_ipv4_tcp_tso_header,
    },
    mem::{DmaRegion, HugepagePolicy, IovaAllocator, align_up},
    regs::{self, BarAccess},
};
use ntcp_io::{
    Payload, RX_BURST_MAX, RxChecksum, RxFrame, RxFrameVtable, TxChunk, TxChunkSource,
    TxChunkVtable, TxPart,
};
use std::{
    cell::UnsafeCell,
    collections::VecDeque,
    fmt, io,
    ptr::{self, NonNull},
    slice,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering, fence},
    },
};

/// Default RX refill batch threshold (descriptors) for batched `QRX_TAIL`
/// doorbells on the steady-state receive path.
pub const DEFAULT_RX_REFILL_THRESH: u16 = 16;

/// Default TX Report-Status (`RS`) batch interval (descriptors).
pub const DEFAULT_TX_RS_THRESH: u16 = 32;

/// Minimum recommended TX bounce buffer size (bytes) for 1500 B MTU.
pub const MIN_TX_BOUNCE_BUF_SIZE: usize = 2048;

// ============================================================================
// Lock-Free Bounded Vyukov MPMC Index Ring
// ============================================================================

struct IndexSlot {
    seq: AtomicUsize,
    val: UnsafeCell<u32>,
}

/// Lock-free bounded Vyukov MPMC ring storing `u32` buffer/chunk indices.
pub(crate) struct FreeIndexRing {
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
    slots: Box<[IndexSlot]>,
}

// SAFETY: slot payloads are synchronized by Vyukov per-slot Acquire/Release
// sequence transitions.
unsafe impl Send for FreeIndexRing {}
unsafe impl Sync for FreeIndexRing {}

impl FreeIndexRing {
    pub(crate) fn new(min_capacity: usize) -> Self {
        let cap = min_capacity.max(2).next_power_of_two();
        let slots: Box<[IndexSlot]> = (0..cap)
            .map(|i| IndexSlot {
                seq: AtomicUsize::new(i),
                val: UnsafeCell::new(0),
            })
            .collect();
        Self {
            mask: cap - 1,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            slots,
        }
    }

    pub(crate) fn populate_range(&self, count: u32) {
        for idx in 0..count {
            let ok = self.try_push(idx);
            debug_assert!(ok, "FreeIndexRing capacity too small for initial populate");
        }
    }

    #[inline]
    pub(crate) fn try_push(&self, value: u32) -> bool {
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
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
                        unsafe { *slot.val.get() = value };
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
    pub(crate) fn try_pop(&self) -> Option<u32> {
        let mut pos = self.head.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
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
                        let value = unsafe { *slot.val.get() };
                        slot.seq
                            .store(pos.wrapping_add(self.mask + 1), Ordering::Release);
                        return Some(value);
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

    #[inline]
    pub(crate) fn approx_len(&self) -> usize {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head).min(self.mask + 1)
    }
}

// ============================================================================
// 1. Pre-Registered DMA RX Buffer Pool (`RxBufPool`) + `RxFrameVtable`
// ============================================================================

struct RxBufPoolInner {
    dma: DmaRegion,
    slot_size: u16,
    num_slots: u32,
    free_slots: FreeIndexRing,
    outstanding_frames: AtomicUsize,
}

impl RxBufPoolInner {
    #[inline]
    fn slot_mut_ptr(&self, slot_idx: u32) -> *mut u8 {
        debug_assert!(slot_idx < self.num_slots);
        // SAFETY: `slot_idx * slot_size < dma.len()` validated at construction.
        unsafe {
            self.dma
                .as_mut_ptr()
                .add((slot_idx as usize) * usize::from(self.slot_size))
        }
    }

    #[inline]
    fn slot_iova(&self, slot_idx: u32) -> u64 {
        debug_assert!(slot_idx < self.num_slots);
        self.dma.iova() + (slot_idx as u64) * u64::from(self.slot_size)
    }
}

/// Vtable used by zero-copy [`RxFrame`]s borrowed from an [`RxBufPool`].
///
/// `context` is an `Arc::into_raw` pointer to `RxBufPoolInner`; `token` is
/// `slot_idx as usize`. Dropping the `RxFrame` on any thread returns the exact
/// slot lock-free and drops the `Arc` reference so the backing [`DmaRegion`]
/// stays mapped until the final borrowed frame is released.
pub static IAVF_RX_FRAME_VTABLE: RxFrameVtable = RxFrameVtable {
    release: release_iavf_rx_frame,
};

// SAFETY (caller): `context` is a live `Arc<RxBufPoolInner>` raw pointer minted
// by `RxBufPool::into_rx_frame`, and `token` is its exclusively owned slot.
unsafe fn release_iavf_rx_frame(context: *mut (), token: usize) {
    // SAFETY: reconstructs the exact `Arc` reference passed into `RxFrame`.
    let inner = unsafe { Arc::from_raw(context.cast::<RxBufPoolInner>()) };
    let pushed = inner.free_slots.try_push(token as u32);
    debug_assert!(pushed, "RxBufPool free ring overflow on RxFrame release");
    inner.outstanding_frames.fetch_sub(1, Ordering::Relaxed);
}

/// Fixed-slot pre-registered DMA RX buffer pool with lock-free cross-thread
/// [`RxFrame`] return.
#[derive(Clone)]
pub struct RxBufPool {
    inner: Arc<RxBufPoolInner>,
}

impl fmt::Debug for RxBufPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RxBufPool")
            .field("iova", &format_args!("{:#x}", self.inner.dma.iova()))
            .field("num_slots", &self.inner.num_slots)
            .field("slot_size", &self.inner.slot_size)
            .field("free", &self.free_count())
            .field("outstanding_frames", &self.outstanding_frames())
            .finish()
    }
}

impl RxBufPool {
    /// Compute the minimum byte size required for `num_slots` slots of
    /// `slot_size` bytes (`slot_size` 128 B-aligned in `1024..=16_256`).
    pub fn required_bytes(num_slots: u32, slot_size: u16) -> io::Result<usize> {
        if num_slots == 0
            || !(MIN_RX_BUF_SIZE..=MAX_RX_BUF_SIZE).contains(&slot_size)
            || !slot_size.is_multiple_of(RX_BUF_ALIGN)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RxBufPool requires num_slots > 0 and 128-byte-aligned slot_size in 1024..=16256",
            ));
        }
        (num_slots as usize)
            .checked_mul(usize::from(slot_size))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "RxBufPool size overflow"))
    }

    /// Wrap a pre-mapped [`DmaRegion`] as a fixed-slot RX buffer pool.
    pub fn from_dma_region(dma: DmaRegion, num_slots: u32, slot_size: u16) -> io::Result<Self> {
        let required = Self::required_bytes(num_slots, slot_size)?;
        if dma.len() < required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "RxBufPool DmaRegion too small: len={} < required={required}",
                    dma.len()
                ),
            ));
        }
        if dma.iova().checked_add(required as u64).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RxBufPool IOVA range overflow",
            ));
        }
        let free_slots = FreeIndexRing::new(num_slots as usize);
        free_slots.populate_range(num_slots);
        Ok(Self {
            inner: Arc::new(RxBufPoolInner {
                dma,
                slot_size,
                num_slots,
                free_slots,
                outstanding_frames: AtomicUsize::new(0),
            }),
        })
    }

    /// Allocate an unmapped [`DmaRegion`] RX buffer pool for offline tests.
    pub fn allocate_unmapped(
        num_slots: u32,
        slot_size: u16,
        policy: HugepagePolicy,
        allocator: &IovaAllocator,
    ) -> io::Result<Self> {
        let bytes = Self::required_bytes(num_slots, slot_size)?;
        let dma = DmaRegion::allocate_unmapped(bytes, policy, allocator)?;
        Self::from_dma_region(dma, num_slots, slot_size)
    }

    #[inline]
    pub fn dma(&self) -> &DmaRegion {
        &self.inner.dma
    }

    #[inline]
    pub fn slot_size(&self) -> u16 {
        self.inner.slot_size
    }

    #[inline]
    pub fn num_slots(&self) -> u32 {
        self.inner.num_slots
    }

    #[inline]
    pub fn free_count(&self) -> usize {
        self.inner.free_slots.approx_len()
    }

    #[inline]
    pub fn outstanding_frames(&self) -> usize {
        self.inner.outstanding_frames.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn try_alloc_slot(&self) -> Option<u32> {
        self.inner.free_slots.try_pop()
    }

    #[inline]
    pub fn release_slot(&self, slot_idx: u32) {
        debug_assert!(slot_idx < self.inner.num_slots);
        let ok = self.inner.free_slots.try_push(slot_idx);
        debug_assert!(ok, "RxBufPool double-release of slot {slot_idx}");
    }

    #[inline]
    pub fn slot_iova(&self, slot_idx: u32) -> u64 {
        self.inner.slot_iova(slot_idx)
    }

    #[inline]
    pub fn slot_ptr(&self, slot_idx: u32) -> *const u8 {
        self.inner.slot_mut_ptr(slot_idx).cast_const()
    }

    #[inline]
    pub fn slot_mut_ptr(&self, slot_idx: u32) -> *mut u8 {
        self.inner.slot_mut_ptr(slot_idx)
    }

    /// Immutable byte slice covering `len` bytes of a completed RX slot.
    ///
    /// # Safety
    /// Caller must exclusively own `slot_idx` (DMA write completed and slot not
    /// yet returned to the free ring).
    #[inline]
    pub unsafe fn slot_bytes(&self, slot_idx: u32, len: usize) -> &[u8] {
        debug_assert!(len <= usize::from(self.inner.slot_size));
        // SAFETY: caller guarantees exclusive read access to initialized DMA bytes.
        unsafe { slice::from_raw_parts(self.slot_ptr(slot_idx), len) }
    }

    /// Mutable byte slice covering `len` bytes of an RX slot (for offline
    /// hardware simulation tests).
    ///
    /// # Safety
    /// Caller must guarantee exclusive access to `slot_idx`. Backing memory is
    /// accessed via `DmaRegion`'s raw `NonNull<u8>` `mmap` pointer across
    /// disjoint lock-free slots.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn slot_bytes_mut(&self, slot_idx: u32, len: usize) -> &mut [u8] {
        debug_assert!(len <= usize::from(self.inner.slot_size));
        // SAFETY: caller guarantees exclusive mutable access to `slot_idx`.
        unsafe { slice::from_raw_parts_mut(self.slot_mut_ptr(slot_idx), len) }
    }

    /// Promote a completed DMA slot into an owned zero-copy [`RxFrame`].
    ///
    /// # Safety
    /// Hardware must have finished writing `len` bytes into `slot_idx`, and
    /// caller transfers exclusive ownership of `slot_idx` to the returned frame.
    pub unsafe fn into_rx_frame(&self, slot_idx: u32, len: u32) -> RxFrame {
        debug_assert!(slot_idx < self.inner.num_slots);
        debug_assert!(len <= u32::from(self.inner.slot_size));
        self.inner
            .outstanding_frames
            .fetch_add(1, Ordering::Relaxed);
        let data = NonNull::new(self.slot_mut_ptr(slot_idx)).expect("non-null RX slab slot");
        let ctx = Arc::into_raw(Arc::clone(&self.inner)).cast_mut().cast();
        // SAFETY: `data..data + len` is initialized by NIC DMA and remains
        // immutable until `IAVF_RX_FRAME_VTABLE::release` returns `slot_idx`.
        unsafe {
            RxFrame::from_raw_parts(
                data,
                len,
                u32::from(self.inner.slot_size),
                &IAVF_RX_FRAME_VTABLE,
                ctx,
                slot_idx as usize,
            )
        }
    }
}

// ============================================================================
// 2. 32-Byte RX Descriptor Ring (`RxRing`) + Multi-Segment Scatter Reassembly
// ============================================================================

/// Completed packet popped from [`RxRing::poll_one`].
#[derive(Debug, Eq, PartialEq)]
pub enum CompletedRx {
    /// Fast zero-copy single-slot completion (`EOF == 1` with no active scatter
    /// chain). Caller owns `slot_idx` and must either promote it via
    /// [`RxRing::promote_to_rx_frame`] / [`RxRing::promote_slot_to_rx_frame`]
    /// or recycle it via [`RxRing::release_completion`] / [`RxRing::release_slot`].
    Single {
        slot_idx: u32,
        len: u16,
        meta: RxCompletionMeta,
    },
    /// Slow multi-segment reassembled packet (`EOF == 0` descriptor chain). All
    /// DMA descriptor slots were recycled back to [`RxBufPool`] immediately
    /// during reassembly; `data` owns the contiguous packet bytes (`<= 65_535`).
    Scattered {
        data: Vec<u8>,
        meta: RxCompletionMeta,
    },
}

impl CompletedRx {
    /// Total byte length of the completed packet.
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Single { len, .. } => usize::from(*len),
            Self::Scattered { data, .. } => data.len(),
        }
    }

    /// Returns `true` if the completed packet has zero bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Decoded hardware completion metadata.
    #[inline]
    pub fn meta(&self) -> &RxCompletionMeta {
        match self {
            Self::Single { meta, .. } | Self::Scattered { meta, .. } => meta,
        }
    }
}

#[derive(Default)]
struct ScatterAccum {
    active: bool,
    failed: bool,
    buf: Vec<u8>,
}

/// 32-byte Intel IAVF RX descriptor ring with single-slot zero-copy fast path
/// and multi-segment `EOF == 0` scatter fallback.
pub struct RxRing {
    desc_ring: DmaRegion,
    ring_size: u16,
    mask: u16,
    next_to_clean: u16,
    next_to_use: u16,
    posted: u16,
    rx_profile: RxDescProfile,
    sw_slots: Box<[u32]>,
    buf_pool: Arc<RxBufPool>,
    scatter: ScatterAccum,
    pub stats: RxQueueStats,
}

// SAFETY: `RxRing` is owned exclusively by one RX queue thread; its DMA ring
// and shared `Arc<RxBufPool>` are `Send`.
unsafe impl Send for RxRing {}

impl RxRing {
    /// Required byte length for an `RxRing` of `ring_size` 32-byte descriptors.
    pub fn required_ring_bytes(ring_size: u16) -> io::Result<usize> {
        if !ring_size.is_power_of_two() || !(MIN_RING_DESC..=MAX_RING_DESC).contains(&ring_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RxRing size must be a power of two in 64..=4096",
            ));
        }
        Ok(usize::from(ring_size) * RX_DESC_SIZE)
    }

    /// Construct a new [`RxRing`] over a pre-mapped 128-byte-aligned [`DmaRegion`].
    pub fn new(
        desc_ring: DmaRegion,
        ring_size: u16,
        rx_profile: RxDescProfile,
        buf_pool: Arc<RxBufPool>,
    ) -> io::Result<Self> {
        let required = Self::required_ring_bytes(ring_size)?;
        if desc_ring.len() < required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "RxRing DmaRegion too small: len={} < required={required}",
                    desc_ring.len()
                ),
            ));
        }
        if !desc_ring.iova().is_multiple_of(RING_BASE_ALIGN as u64)
            || !(desc_ring.as_ptr() as usize).is_multiple_of(RING_BASE_ALIGN)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RxRing base address and IOVA must be 128-byte aligned",
            ));
        }
        // Zero all descriptors so every DD bit starts clear.
        // SAFETY: `desc_ring` is exclusively owned and has at least `required` bytes.
        unsafe {
            ptr::write_bytes(desc_ring.as_mut_ptr(), 0, required);
        }
        let sw_slots = vec![u32::MAX; usize::from(ring_size)].into_boxed_slice();
        Ok(Self {
            desc_ring,
            ring_size,
            mask: ring_size - 1,
            next_to_clean: 0,
            next_to_use: 0,
            posted: 0,
            rx_profile,
            sw_slots,
            buf_pool,
            scatter: ScatterAccum::default(),
            stats: RxQueueStats::default(),
        })
    }

    #[inline]
    fn desc_ptr(&self, idx: u16) -> *mut RxDesc {
        debug_assert!(idx < self.ring_size);
        // SAFETY: `desc_ring` is 128-byte aligned and covers `ring_size * 32` bytes.
        unsafe {
            self.desc_ring
                .as_mut_ptr()
                .cast::<RxDesc>()
                .add(usize::from(idx))
        }
    }

    #[inline]
    pub fn desc_ring(&self) -> &DmaRegion {
        &self.desc_ring
    }

    #[inline]
    pub fn desc_ring_iova(&self) -> u64 {
        self.desc_ring.iova()
    }

    #[inline]
    pub fn ring_size(&self) -> u16 {
        self.ring_size
    }

    /// Maximum descriptors simultaneously posted to hardware (`ring_size - 1`,
    /// keeping 1 sentinel descriptor free so `HEAD != TAIL` when full).
    #[inline]
    pub fn max_posted(&self) -> u16 {
        self.ring_size - 1
    }

    #[inline]
    pub fn next_to_clean(&self) -> u16 {
        self.next_to_clean
    }

    #[inline]
    pub fn next_to_use(&self) -> u16 {
        self.next_to_use
    }

    #[inline]
    pub fn posted_count(&self) -> u16 {
        self.posted
    }

    #[inline]
    pub fn free_descs(&self) -> u16 {
        self.max_posted() - self.posted
    }

    #[inline]
    pub fn rx_profile(&self) -> RxDescProfile {
        self.rx_profile
    }

    #[inline]
    pub fn buf_pool(&self) -> &Arc<RxBufPool> {
        &self.buf_pool
    }

    #[inline]
    pub fn slot_ptr(&self, slot_idx: u32) -> *const u8 {
        self.buf_pool.slot_ptr(slot_idx)
    }

    #[inline]
    pub fn rx_frame_truesize(&self) -> u32 {
        u32::from(self.buf_pool.slot_size())
    }

    #[inline]
    pub fn rx_frame_budget(&self) -> usize {
        (self.buf_pool.num_slots() as usize)
            .saturating_sub(usize::from(self.ring_size))
            .saturating_sub(RX_BURST_MAX)
    }

    #[inline]
    pub fn rx_frames_outstanding(&self) -> usize {
        self.buf_pool.outstanding_frames()
    }

    /// Direct pointer to the completed packet's bytes (for `receive_rx_burst`).
    #[inline]
    pub fn completion_ptr(&self, comp: &CompletedRx) -> *const u8 {
        match comp {
            CompletedRx::Single { slot_idx, .. } => self.buf_pool.slot_ptr(*slot_idx),
            CompletedRx::Scattered { data, .. } => data.as_ptr(),
        }
    }

    /// Borrow the completed packet's bytes as a slice.
    ///
    /// # Safety
    /// For [`CompletedRx::Single`], `slot_idx` must still be exclusively owned
    /// (neither promoted nor released).
    #[inline]
    pub unsafe fn completion_slice<'a>(&'a self, comp: &'a CompletedRx) -> &'a [u8] {
        match comp {
            CompletedRx::Single { slot_idx, len, .. } => {
                // SAFETY: caller owns `slot_idx` until promotion or release.
                unsafe { self.buf_pool.slot_bytes(*slot_idx, usize::from(*len)) }
            }
            CompletedRx::Scattered { data, .. } => data.as_slice(),
        }
    }

    /// Refill up to `max` free RX descriptor slots from [`RxBufPool`], zeroing
    /// `hdr_addr` (`DD = 0`) on every entry. Returns the count of newly posted
    /// descriptors (caller is responsible for ringing `QRX_TAIL` after a
    /// `Release` fence).
    fn refill_inner(&mut self, max: usize) -> usize {
        let target = usize::from(self.free_descs()).min(max);
        if target == 0 {
            return 0;
        }
        let mut posted_now = 0usize;
        while posted_now < target {
            let Some(slot_idx) = self.buf_pool.try_alloc_slot() else {
                self.stats.rx_nombuf += 1;
                break;
            };
            let idx = self.next_to_use;
            let entry = RxDesc::read_entry(self.buf_pool.slot_iova(slot_idx));
            let ptr = self.desc_ptr(idx);
            // SAFETY: `idx < ring_size` is currently software-owned (unposted).
            unsafe {
                ptr::write_volatile(ptr, entry);
            }
            self.sw_slots[usize::from(idx)] = slot_idx;
            self.next_to_use = idx.wrapping_add(1) & self.mask;
            self.posted += 1;
            posted_now += 1;
        }
        if posted_now > 0 {
            self.stats.reposted_descs += posted_now as u64;
        }
        debug_assert_eq!(
            self.next_to_use.wrapping_sub(self.next_to_clean) & self.mask,
            self.posted
        );
        posted_now
    }

    /// Pop free slots from [`RxBufPool`], populate RX Read descriptors (with
    /// `hdr_addr = 0` so `DD` is cleared), issue `fence(Release)`, and write
    /// `QRX_TAIL(queue_id)` if at least one descriptor was posted.
    ///
    /// Always leaves 1 sentinel descriptor free (`max_posted = ring_size - 1`).
    pub fn refill_and_ring_doorbell<B: BarAccess>(&mut self, bar: &B, queue_id: u16) -> usize {
        self.refill_max_and_ring_doorbell(bar, queue_id, usize::from(self.ring_size))
    }

    /// Bounded variant of [`Self::refill_and_ring_doorbell`] posting at most
    /// `max` descriptors.
    pub fn refill_max_and_ring_doorbell<B: BarAccess>(
        &mut self,
        bar: &B,
        queue_id: u16,
        max: usize,
    ) -> usize {
        let posted = self.refill_inner(max);
        if posted > 0 {
            fence(Ordering::Release);
            bar.write32(regs::qrx_tail(queue_id), u32::from(self.next_to_use));
        }
        posted
    }

    /// Batched hot-path refill: only refills and rings `QRX_TAIL(queue_id)` when
    /// at least `batch_thresh` descriptors are free or fewer than `batch_thresh`
    /// descriptors remain posted to hardware.
    #[inline]
    pub fn maybe_refill_and_ring_doorbell<B: BarAccess>(
        &mut self,
        bar: &B,
        queue_id: u16,
        batch_thresh: u16,
    ) -> usize {
        if self.free_descs() >= batch_thresh || self.posted < batch_thresh {
            self.refill_and_ring_doorbell(bar, queue_id)
        } else {
            0
        }
    }

    /// Hot-path refill ringing a pre-validated raw `QRX_TAIL(q)` MMIO pointer
    /// (from [`crate::regs::MmioBar::reg_ptr`]) with zero trait indirection.
    ///
    /// # Safety
    /// `tail_reg` must point to a live, 4-byte-aligned `QRX_TAIL` MMIO register.
    #[inline]
    pub unsafe fn refill_and_ring_ptr(&mut self, tail_reg: NonNull<u32>) -> usize {
        let posted = self.refill_inner(usize::from(self.ring_size));
        if posted > 0 {
            fence(Ordering::Release);
            // SAFETY: caller guarantees `tail_reg` is a valid MMIO doorbell register.
            unsafe {
                ptr::write_volatile(tail_reg.as_ptr(), u32::from(self.next_to_use).to_le());
            }
        }
        posted
    }

    /// Batched hot-path refill using a pre-validated raw `QRX_TAIL(q)` pointer.
    ///
    /// # Safety
    /// `tail_reg` must point to a live, 4-byte-aligned `QRX_TAIL` MMIO register.
    #[inline]
    pub unsafe fn maybe_refill_and_ring_ptr(
        &mut self,
        tail_reg: NonNull<u32>,
        batch_thresh: u16,
    ) -> usize {
        if self.free_descs() >= batch_thresh || self.posted < batch_thresh {
            // SAFETY: forwarded to `refill_and_ring_ptr`.
            unsafe { self.refill_and_ring_ptr(tail_reg) }
        } else {
            0
        }
    }

    /// Poll one completed packet from the RX descriptor ring.
    ///
    /// - **Fast path (`EOF == 1`, no active scatter chain)**: zero-copy
    ///   [`CompletedRx::Single`].
    /// - **Slow path (`EOF == 0` chain)**: accumulates segments up to
    ///   [`MAX_PACKET_LEN`], immediately recycles every DMA slot to
    ///   [`RxBufPool`], drops malformed/oversize/error chains cleanly without
    ///   leaking slots, and emits [`CompletedRx::Scattered`] on final `EOF == 1`.
    #[inline]
    pub fn poll_one(&mut self) -> Option<CompletedRx> {
        let slot_cap = usize::from(self.buf_pool.slot_size());

        while self.posted > 0 {
            let idx = self.next_to_clean;
            let ptr = self.desc_ptr(idx);
            // SAFETY: `idx < ring_size` is currently posted to hardware.
            let qw1 = unsafe { ptr::read_volatile(&raw const (*ptr).qw[1]) };
            if (u64::from_le(qw1) & RX_DESC_QW1_DD) == 0 {
                return None;
            }
            // Acquire fence ensures QW0/QW2/QW3 and DMA payload reads observe
            // everything hardware wrote before setting `DD = 1`.
            fence(Ordering::Acquire);

            // SAFETY: hardware has handed ownership of descriptor `idx` back.
            let desc = unsafe {
                RxDesc {
                    qw: [
                        ptr::read_volatile(&raw const (*ptr).qw[0]),
                        qw1,
                        ptr::read_volatile(&raw const (*ptr).qw[2]),
                        ptr::read_volatile(&raw const (*ptr).qw[3]),
                    ],
                }
            };

            let slot_idx = self.sw_slots[usize::from(idx)];
            debug_assert_ne!(slot_idx, u32::MAX, "cleaning unposted RX descriptor {idx}");
            self.sw_slots[usize::from(idx)] = u32::MAX;
            self.next_to_clean = idx.wrapping_add(1) & self.mask;
            self.posted -= 1;

            let mut meta = desc.decode(self.rx_profile);

            // Fast single-slot zero-copy path.
            if !self.scatter.active && meta.eof {
                let pkt_len = usize::from(meta.pkt_len);
                if meta.rx_err || pkt_len == 0 || pkt_len > slot_cap {
                    self.stats.error_descs += 1;
                    self.buf_pool.release_slot(slot_idx);
                    continue;
                }
                self.stats.packets += 1;
                self.stats.bytes += pkt_len as u64;
                if meta.l3_ok {
                    self.stats.csum_l3_good += 1;
                }
                if meta.l4_checksum == RxChecksum::Good {
                    self.stats.csum_l4_good += 1;
                }
                return Some(CompletedRx::Single {
                    slot_idx,
                    len: meta.pkt_len,
                    meta,
                });
            }

            // Slow multi-segment scatter chain (`EOF == 0` or continuing chain).
            let seg_len = usize::from(meta.pkt_len);
            if !self.scatter.active {
                self.scatter.active = true;
                self.scatter.failed = false;
                self.scatter.buf.clear();
            }
            if meta.rx_err || seg_len > slot_cap {
                self.scatter.failed = true;
            } else if !self.scatter.failed {
                if self.scatter.buf.len().saturating_add(seg_len) > MAX_PACKET_LEN {
                    self.scatter.failed = true;
                } else if seg_len > 0 {
                    // SAFETY: hardware completed DMA write into `slot_idx` and
                    // we release it immediately after copying.
                    let seg = unsafe { self.buf_pool.slot_bytes(slot_idx, seg_len) };
                    self.scatter.buf.extend_from_slice(seg);
                }
            }
            // Recycle EVERY scatter DMA slot immediately so no chain can pin or leak slots.
            self.buf_pool.release_slot(slot_idx);

            if meta.eof {
                let failed = self.scatter.failed || self.scatter.buf.is_empty();
                self.scatter.active = false;
                self.scatter.failed = false;
                if failed {
                    self.scatter.buf.clear();
                    self.stats.error_descs += 1;
                    continue;
                }
                let data = std::mem::take(&mut self.scatter.buf);
                meta.pkt_len = data.len() as u16;
                self.stats.packets += 1;
                self.stats.multiseg_packets += 1;
                self.stats.bytes += data.len() as u64;
                if meta.l3_ok {
                    self.stats.csum_l3_good += 1;
                }
                if meta.l4_checksum == RxChecksum::Good {
                    self.stats.csum_l4_good += 1;
                }
                return Some(CompletedRx::Scattered { data, meta });
            }
        }
        None
    }

    /// Promote a single completed DMA slot directly into an owned zero-copy
    /// [`RxFrame`] backed by [`IAVF_RX_FRAME_VTABLE`].
    ///
    /// # Safety
    /// Caller must exclusively own `slot_idx` from a [`CompletedRx::Single`]
    /// completion and must not release or promote it again.
    #[inline]
    pub unsafe fn promote_slot_to_rx_frame(&self, slot_idx: u32, len: u16) -> RxFrame {
        // SAFETY: caller transfers exclusive ownership of `slot_idx`.
        unsafe { self.buf_pool.into_rx_frame(slot_idx, u32::from(len)) }
    }

    /// Promote a [`CompletedRx`] into an owned [`RxFrame`]:
    /// - [`CompletedRx::Single`] -> zero-copy [`RxFrame`] via [`IAVF_RX_FRAME_VTABLE`];
    /// - [`CompletedRx::Scattered`] -> zero-copy [`RxFrame::from_vec`] over reassembled bytes.
    ///
    /// # Safety
    /// `comp` must come directly from [`Self::poll_one`] and not have been
    /// released or promoted previously.
    #[inline]
    pub unsafe fn promote_to_rx_frame(&self, comp: CompletedRx) -> RxFrame {
        match comp {
            CompletedRx::Single { slot_idx, len, .. } => {
                // SAFETY: caller transfers exclusive ownership of `slot_idx`.
                unsafe { self.buf_pool.into_rx_frame(slot_idx, u32::from(len)) }
            }
            CompletedRx::Scattered { data, .. } => RxFrame::from_vec(data),
        }
    }

    /// Return a single DMA slot directly to [`RxBufPool`].
    #[inline]
    pub fn release_slot(&self, slot_idx: u32) {
        self.buf_pool.release_slot(slot_idx);
    }

    /// Release a synchronously consumed [`CompletedRx`] without creating an
    /// [`RxFrame`].
    #[inline]
    pub fn release_completion(&self, comp: CompletedRx) {
        if let CompletedRx::Single { slot_idx, .. } = comp {
            self.buf_pool.release_slot(slot_idx);
        }
    }

    /// Inspect posted `(slot_idx, RxDesc)` at ring index `idx` (for offline
    /// tests and software-loopback harnesses).
    pub fn posted_desc_at(&self, idx: u16) -> (u32, RxDesc) {
        let idx = idx & self.mask;
        // SAFETY: `idx < ring_size`.
        let desc = unsafe { ptr::read_volatile(self.desc_ptr(idx)) };
        (self.sw_slots[usize::from(idx)], desc)
    }

    /// Write a simulated hardware RX writeback descriptor at ring index `idx`
    /// with a `Release` fence (for offline tests and software-loopback harnesses).
    pub fn write_simulated_wb(&self, idx: u16, wb: RxDesc) {
        let idx = idx & self.mask;
        let ptr = self.desc_ptr(idx);
        // Write QW0, QW2, QW3 before QW1 (which contains DD bit 0) just as HW does.
        // SAFETY: `idx < ring_size`.
        unsafe {
            ptr::write_volatile(&raw mut (*ptr).qw[0], wb.qw[0]);
            ptr::write_volatile(&raw mut (*ptr).qw[2], wb.qw[2]);
            ptr::write_volatile(&raw mut (*ptr).qw[3], wb.qw[3]);
            fence(Ordering::Release);
            ptr::write_volatile(&raw mut (*ptr).qw[1], wb.qw[1]);
        }
    }
}

impl Drop for RxRing {
    fn drop(&mut self) {
        // Recycle all still-posted DMA slots back to `RxBufPool` so dropping a
        // ring never leaks buffers.
        while self.posted > 0 {
            let idx = self.next_to_clean;
            let slot_idx = self.sw_slots[usize::from(idx)];
            if slot_idx != u32::MAX {
                self.sw_slots[usize::from(idx)] = u32::MAX;
                self.buf_pool.release_slot(slot_idx);
            }
            self.next_to_clean = idx.wrapping_add(1) & self.mask;
            self.posted -= 1;
        }
    }
}

// ============================================================================
// 3. Pre-Registered DMA TX Chunk Slab (`IavfChunkPool` / `IavfChunkSource`)
// ============================================================================

static NEXT_CHUNK_SLAB_ID: AtomicU64 = AtomicU64::new(1);

struct IavfChunkPoolInner {
    slab_id: u64,
    dma: DmaRegion,
    chunk_size: usize,
    chunk_count: u32,
    chunk_refs: Box<[AtomicU32]>,
    free_chunks: FreeIndexRing,
}

impl IavfChunkPoolInner {
    #[inline]
    fn chunk_mut_ptr(&self, chunk_idx: u32) -> *mut u8 {
        debug_assert!(chunk_idx < self.chunk_count);
        // SAFETY: `chunk_idx * chunk_size < dma.len()` validated at construction.
        unsafe {
            self.dma
                .as_mut_ptr()
                .add((chunk_idx as usize) * self.chunk_size)
        }
    }

    #[inline]
    fn iova_for_chunk(&self, chunk_idx: u32, offset: usize) -> Option<u64> {
        if chunk_idx >= self.chunk_count || offset >= self.chunk_size {
            return None;
        }
        let byte_off = (chunk_idx as u64)
            .checked_mul(self.chunk_size as u64)?
            .checked_add(offset as u64)?;
        self.dma.iova().checked_add(byte_off)
    }

    #[inline]
    fn release_chunk_ref(&self, chunk_idx: u32) {
        let prev = self.chunk_refs[chunk_idx as usize].fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev >= 1, "IavfChunkPool chunk {chunk_idx} ref underflow");
        if prev == 1 {
            let ok = self.free_chunks.try_push(chunk_idx);
            debug_assert!(ok, "IavfChunkPool free_chunks overflow");
        }
    }
}

/// Vtable identifying DMA-mapped transmit chunks allocated from [`IavfChunkSource`].
///
/// `context` is an `Arc::into_raw` pointer to `IavfChunkPoolInner`; `token` is
/// `chunk_idx as usize`.
pub static IAVF_TX_CHUNK_VTABLE: TxChunkVtable = TxChunkVtable {
    release: release_iavf_tx_chunk,
};

// SAFETY (caller): `context` is a live `Arc<IavfChunkPoolInner>` raw pointer
// minted by `IavfChunkSource::allocate`, and `token` is the chunk index.
unsafe fn release_iavf_tx_chunk(context: *mut (), token: usize) {
    // SAFETY: reconstructs the `TxChunk` owner's `Arc` reference.
    let inner = unsafe { Arc::from_raw(context.cast::<IavfChunkPoolInner>()) };
    inner.release_chunk_ref(token as u32);
}

/// In-flight DMA reference pinning one chunk in [`IavfChunkPool`] until
/// hardware reports `TX_DESC_DTYPE_DONE` (`0xF`) on the corresponding `RS`
/// descriptor.
pub struct IavfChunkDmaRef {
    inner: Arc<IavfChunkPoolInner>,
    chunk_idx: u32,
}

impl fmt::Debug for IavfChunkDmaRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IavfChunkDmaRef")
            .field("slab_id", &self.inner.slab_id)
            .field("chunk_idx", &self.chunk_idx)
            .finish()
    }
}

impl Drop for IavfChunkDmaRef {
    fn drop(&mut self) {
        self.inner.release_chunk_ref(self.chunk_idx);
    }
}

/// Shared handle to a pre-registered VFIO DMA transmit chunk slab (default
/// 64 KiB chunks × 256 = 16 MiB/queue).
#[derive(Clone)]
pub struct IavfChunkPool {
    inner: Arc<IavfChunkPoolInner>,
}

impl fmt::Debug for IavfChunkPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IavfChunkPool")
            .field("slab_id", &self.inner.slab_id)
            .field("iova", &format_args!("{:#x}", self.inner.dma.iova()))
            .field("chunk_count", &self.inner.chunk_count)
            .field("chunk_size", &self.inner.chunk_size)
            .field("free", &self.free_count())
            .finish()
    }
}

impl IavfChunkPool {
    /// Compute required byte length for `chunk_count` chunks of `chunk_size` B.
    pub fn required_bytes(chunk_count: u32, chunk_size: usize) -> io::Result<usize> {
        if chunk_count == 0
            || chunk_size == 0
            || !chunk_size.is_multiple_of(64)
            || u32::try_from(chunk_size).is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IavfChunkPool requires chunk_count > 0 and 64-byte-aligned chunk_size <= u32::MAX",
            ));
        }
        (chunk_count as usize)
            .checked_mul(chunk_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TX chunk slab overflow"))
    }

    /// Wrap a pre-mapped [`DmaRegion`] as a transmit chunk pool.
    pub fn from_dma_region(
        dma: DmaRegion,
        chunk_count: u32,
        chunk_size: usize,
    ) -> io::Result<Self> {
        let required = Self::required_bytes(chunk_count, chunk_size)?;
        if dma.len() < required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "IavfChunkPool DmaRegion too small: len={} < required={required}",
                    dma.len()
                ),
            ));
        }
        if dma.iova().checked_add(required as u64).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IavfChunkPool IOVA range overflow",
            ));
        }
        let free_chunks = FreeIndexRing::new(chunk_count as usize);
        free_chunks.populate_range(chunk_count);
        let chunk_refs = (0..chunk_count).map(|_| AtomicU32::new(0)).collect();
        Ok(Self {
            inner: Arc::new(IavfChunkPoolInner {
                slab_id: NEXT_CHUNK_SLAB_ID.fetch_add(1, Ordering::Relaxed),
                dma,
                chunk_size,
                chunk_count,
                chunk_refs,
                free_chunks,
            }),
        })
    }

    /// Allocate an unmapped [`DmaRegion`] TX chunk pool for offline tests.
    pub fn allocate_unmapped(
        chunk_count: u32,
        chunk_size: usize,
        policy: HugepagePolicy,
        allocator: &IovaAllocator,
    ) -> io::Result<Self> {
        let bytes = Self::required_bytes(chunk_count, chunk_size)?;
        let dma = DmaRegion::allocate_unmapped(bytes, policy, allocator)?;
        Self::from_dma_region(dma, chunk_count, chunk_size)
    }

    #[inline]
    pub fn dma(&self) -> &DmaRegion {
        &self.inner.dma
    }

    #[inline]
    pub fn chunk_size(&self) -> usize {
        self.inner.chunk_size
    }

    #[inline]
    pub fn chunk_count(&self) -> u32 {
        self.inner.chunk_count
    }

    #[inline]
    pub fn free_count(&self) -> usize {
        self.inner.free_chunks.approx_len()
    }

    #[inline]
    pub fn chunk_refcnt(&self, chunk_id: u32) -> u32 {
        self.inner.chunk_refs[chunk_id as usize].load(Ordering::Acquire)
    }

    /// Look up the DMA IOVA for `chunk_id` at byte `offset` (`< chunk_size`).
    #[inline]
    pub fn iova_for_chunk(&self, chunk_id: u32, offset: usize) -> Option<u64> {
        self.inner.iova_for_chunk(chunk_id, offset)
    }

    /// Create an [`IavfChunkSource`] implementing [`ntcp_io::TxChunkSource`].
    pub fn source(&self) -> IavfChunkSource {
        IavfChunkSource { pool: self.clone() }
    }

    /// Validate that `chunk` belongs to this slab and `offset..offset + len`
    /// lies within its filled prefix, returning `(chunk_id, iova)` without
    /// incrementing the chunk refcount.
    #[inline]
    pub fn validate_chunk_slice(
        &self,
        chunk: &TxChunk,
        offset: usize,
        len: usize,
    ) -> Option<(u32, u64)> {
        if !ptr::eq(chunk.vtable(), &IAVF_TX_CHUNK_VTABLE) {
            return None;
        }
        let chunk_inner = chunk.context().cast::<IavfChunkPoolInner>();
        let my_ptr = Arc::as_ptr(&self.inner);
        if !ptr::eq(chunk_inner, my_ptr) {
            // SAFETY: `chunk` has `IAVF_TX_CHUNK_VTABLE`, so `chunk_inner` is a
            // live `IavfChunkPoolInner`.
            let other_id = unsafe { (*chunk_inner).slab_id };
            if other_id != self.inner.slab_id {
                return None;
            }
        }
        if len == 0 || offset.checked_add(len)? > chunk.len() {
            return None;
        }
        let chunk_id = u32::try_from(chunk.token()).ok()?;
        let iova = self.inner.iova_for_chunk(chunk_id, offset)?;
        Some((chunk_id, iova))
    }

    /// If `chunk` belongs to this slab and `offset..offset + len` is a valid
    /// non-empty filled range, pin the chunk for DMA and return
    /// `(iova, dma_ref)`.
    #[inline]
    pub fn retain_chunk_slice(
        &self,
        chunk: &TxChunk,
        offset: usize,
        len: usize,
    ) -> Option<(u64, IavfChunkDmaRef)> {
        let (chunk_idx, iova) = self.validate_chunk_slice(chunk, offset, len)?;
        let prev = self.inner.chunk_refs[chunk_idx as usize].fetch_add(1, Ordering::Relaxed);
        debug_assert!(prev >= 1, "live TxChunk must have refcnt >= 1");
        Some((
            iova,
            IavfChunkDmaRef {
                inner: Arc::clone(&self.inner),
                chunk_idx,
            },
        ))
    }

    /// Allocate a free chunk, copy `slices` contiguously into it, and return
    /// `(iova, total_len, dma_ref)` (plus mutable header access via
    /// [`Self::copy_slices_in_with_prep`]).
    pub fn copy_slices_in(&self, slices: &[&[u8]]) -> Option<(u64, usize, IavfChunkDmaRef)> {
        self.copy_slices_in_with_prep(slices, |_| true)
    }

    /// Allocate a free chunk, copy `slices` contiguously into it, invoke
    /// `prep(&mut chunk_bytes[..total])` (for in-place TSO/CSUM header prep),
    /// and return `(iova, total_len, dma_ref)` if `prep` returns `true`.
    pub fn copy_slices_in_with_prep(
        &self,
        slices: &[&[u8]],
        prep: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<(u64, usize, IavfChunkDmaRef)> {
        let total = slices
            .iter()
            .try_fold(0usize, |acc, s| acc.checked_add(s.len()))?;
        if total == 0 || total > self.inner.chunk_size {
            return None;
        }
        let chunk_idx = self.inner.free_chunks.try_pop()?;
        let prev = self.inner.chunk_refs[chunk_idx as usize].swap(1, Ordering::Release);
        debug_assert_eq!(prev, 0, "popped IavfChunk {chunk_idx} had nonzero refs");
        let base = self.inner.chunk_mut_ptr(chunk_idx);
        let mut off = 0usize;
        for s in slices {
            if !s.is_empty() {
                // SAFETY: `chunk_idx` is exclusively owned and `off + s.len() <= chunk_size`.
                unsafe { ptr::copy_nonoverlapping(s.as_ptr(), base.add(off), s.len()) };
                off += s.len();
            }
        }
        // SAFETY: `base..base + total` is uniquely owned and initialized above.
        let ok = prep(unsafe { slice::from_raw_parts_mut(base, total) });
        if !ok {
            self.inner.release_chunk_ref(chunk_idx);
            return None;
        }
        let iova = self.inner.iova_for_chunk(chunk_idx, 0)?;
        Some((
            iova,
            total,
            IavfChunkDmaRef {
                inner: Arc::clone(&self.inner),
                chunk_idx,
            },
        ))
    }
}

/// [`ntcp_io::TxChunkSource`] backed by a pre-registered VFIO DMA chunk slab.
pub struct IavfChunkSource {
    pool: IavfChunkPool,
}

impl TxChunkSource for IavfChunkSource {
    fn chunk_size(&self) -> usize {
        self.pool.chunk_size()
    }

    fn allocate(&mut self) -> Option<TxChunk> {
        let inner = &self.pool.inner;
        let chunk_idx = inner.free_chunks.try_pop()?;
        let prev = inner.chunk_refs[chunk_idx as usize].swap(1, Ordering::Release);
        debug_assert_eq!(prev, 0, "popped IavfChunk {chunk_idx} had nonzero refs");
        let data = NonNull::new(inner.chunk_mut_ptr(chunk_idx))?;
        let ctx = Arc::into_raw(Arc::clone(inner)).cast_mut().cast();
        // SAFETY: `data..data + chunk_size` is uniquely owned by this `TxChunk`
        // until filled ranges are submitted for DMA; `IAVF_TX_CHUNK_VTABLE`
        // releases the owner's share once from any thread.
        Some(unsafe {
            TxChunk::from_raw_parts(
                data,
                inner.chunk_size as u32,
                &IAVF_TX_CHUNK_VTABLE,
                ctx,
                chunk_idx as usize,
            )
        })
    }
}

// ============================================================================
// 4. Pre-Registered DMA TX Bounce Pool (`TxBouncePool` & `InPlaceBounceSlot`)
// ============================================================================

struct TxBouncePoolInner {
    dma: DmaRegion,
    buf_size: usize,
    buf_count: u32,
    free_slots: FreeIndexRing,
}

impl TxBouncePoolInner {
    #[inline]
    fn slot_mut_ptr(&self, slot_idx: u32) -> *mut u8 {
        debug_assert!(slot_idx < self.buf_count);
        // SAFETY: `slot_idx * buf_size < dma.len()` validated at construction.
        unsafe {
            self.dma
                .as_mut_ptr()
                .add((slot_idx as usize) * self.buf_size)
        }
    }

    #[inline]
    fn slot_iova(&self, slot_idx: u32) -> u64 {
        debug_assert!(slot_idx < self.buf_count);
        self.dma.iova() + (slot_idx as u64) * (self.buf_size as u64)
    }
}

/// Pre-registered DMA bounce pool for caller `&[u8]` copies, zero-copy TX
/// headers, and single-pass in-place fast-path TX construction.
#[derive(Clone)]
pub struct TxBouncePool {
    inner: Arc<TxBouncePoolInner>,
}

impl fmt::Debug for TxBouncePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxBouncePool")
            .field("iova", &format_args!("{:#x}", self.inner.dma.iova()))
            .field("buf_count", &self.inner.buf_count)
            .field("buf_size", &self.inner.buf_size)
            .field("free", &self.free_count())
            .finish()
    }
}

impl TxBouncePool {
    /// Recommended bounce slot size for `mtu`: `max(2048, align_up(mtu + 64, 64))`.
    #[inline]
    pub const fn recommended_buf_size(mtu: u16) -> usize {
        let aligned = match align_up((mtu as usize) + 64, 64) {
            Some(v) => v,
            None => MIN_TX_BOUNCE_BUF_SIZE,
        };
        if aligned < MIN_TX_BOUNCE_BUF_SIZE {
            MIN_TX_BOUNCE_BUF_SIZE
        } else {
            aligned
        }
    }

    /// Required byte size for `buf_count` bounce slots of `buf_size` bytes.
    pub fn required_bytes(buf_count: u32, buf_size: usize) -> io::Result<usize> {
        if buf_count == 0 || buf_size < 64 || !buf_size.is_multiple_of(64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TxBouncePool requires buf_count > 0 and 64-byte-aligned buf_size >= 64",
            ));
        }
        (buf_count as usize)
            .checked_mul(buf_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TxBouncePool overflow"))
    }

    /// Wrap a pre-mapped [`DmaRegion`] as a fixed-slot TX bounce pool.
    pub fn from_dma_region(dma: DmaRegion, buf_count: u32, buf_size: usize) -> io::Result<Self> {
        let required = Self::required_bytes(buf_count, buf_size)?;
        if dma.len() < required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "TxBouncePool DmaRegion too small: len={} < required={required}",
                    dma.len()
                ),
            ));
        }
        if dma.iova().checked_add(required as u64).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TxBouncePool IOVA range overflow",
            ));
        }
        let free_slots = FreeIndexRing::new(buf_count as usize);
        free_slots.populate_range(buf_count);
        Ok(Self {
            inner: Arc::new(TxBouncePoolInner {
                dma,
                buf_size,
                buf_count,
                free_slots,
            }),
        })
    }

    /// Allocate an unmapped [`DmaRegion`] TX bounce pool for offline tests.
    pub fn allocate_unmapped(
        buf_count: u32,
        buf_size: usize,
        policy: HugepagePolicy,
        allocator: &IovaAllocator,
    ) -> io::Result<Self> {
        let bytes = Self::required_bytes(buf_count, buf_size)?;
        let dma = DmaRegion::allocate_unmapped(bytes, policy, allocator)?;
        Self::from_dma_region(dma, buf_count, buf_size)
    }

    #[inline]
    pub fn dma(&self) -> &DmaRegion {
        &self.inner.dma
    }

    #[inline]
    pub fn buf_size(&self) -> usize {
        self.inner.buf_size
    }

    #[inline]
    pub fn buf_count(&self) -> u32 {
        self.inner.buf_count
    }

    #[inline]
    pub fn free_count(&self) -> usize {
        self.inner.free_slots.approx_len()
    }

    #[inline]
    pub fn same_pool(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    #[inline]
    pub fn try_alloc_slot(&self) -> Option<u32> {
        self.inner.free_slots.try_pop()
    }

    #[inline]
    pub fn release_slot(&self, slot_idx: u32) {
        debug_assert!(slot_idx < self.inner.buf_count);
        let ok = self.inner.free_slots.try_push(slot_idx);
        debug_assert!(ok, "TxBouncePool double-release of slot {slot_idx}");
    }

    #[inline]
    pub fn slot_iova(&self, slot_idx: u32) -> u64 {
        self.inner.slot_iova(slot_idx)
    }

    #[inline]
    pub fn slot_ptr(&self, slot_idx: u32) -> *const u8 {
        self.inner.slot_mut_ptr(slot_idx).cast_const()
    }

    #[inline]
    pub fn slot_mut_ptr(&self, slot_idx: u32) -> *mut u8 {
        self.inner.slot_mut_ptr(slot_idx)
    }

    /// Acquire a pre-mapped DMA bounce slot for single-pass in-place TX writing
    /// (`transmit_fast_path_in_place_staged`) or header construction.
    ///
    /// Dropping the returned [`InPlaceBounceSlot`] without transferring it to
    /// [`TxRing`] automatically returns the slot to this pool.
    #[inline]
    pub fn acquire_in_place_slot(&self) -> Option<InPlaceBounceSlot<'_>> {
        let slot_idx = self.try_alloc_slot()?;
        Some(InPlaceBounceSlot {
            pool: self,
            slot_idx,
            consumed: false,
        })
    }

    /// Copy `bytes` into a freshly allocated bounce slot and return `slot_idx`.
    #[inline]
    pub fn copy_in(&self, bytes: &[u8]) -> Option<u32> {
        if bytes.is_empty() || bytes.len() > self.inner.buf_size {
            return None;
        }
        let slot_idx = self.try_alloc_slot()?;
        let dst = self.slot_mut_ptr(slot_idx);
        // SAFETY: `slot_idx` is exclusively owned and `bytes.len() <= buf_size`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        }
        Some(slot_idx)
    }

    /// Read immutable bytes from a bounce slot (for offline tests / loopback).
    ///
    /// # Safety
    /// Caller must ensure no concurrent writer mutates `slot_idx`.
    #[inline]
    pub unsafe fn slot_bytes(&self, slot_idx: u32, len: usize) -> &[u8] {
        debug_assert!(len <= self.inner.buf_size);
        // SAFETY: caller guarantees valid initialized range.
        unsafe { slice::from_raw_parts(self.slot_ptr(slot_idx), len) }
    }

    /// Mutable view of an exclusively owned bounce slot.
    ///
    /// # Safety
    /// Caller must hold exclusive ownership of `slot_idx` (not posted to DMA).
    /// Backing memory is accessed via `DmaRegion`'s raw `NonNull<u8>` `mmap`
    /// pointer across disjoint lock-free slots.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn slot_bytes_mut(&self, slot_idx: u32, len: usize) -> &mut [u8] {
        debug_assert!(len <= self.inner.buf_size);
        // SAFETY: caller guarantees exclusive access to `slot_idx`.
        unsafe { slice::from_raw_parts_mut(self.slot_mut_ptr(slot_idx), len) }
    }
}

/// RAII handle to an exclusively acquired pre-mapped DMA bounce slot.
///
/// Write packet bytes directly via [`Self::as_mut_slice`], then transfer to
/// [`TxRing::submit_in_place_scalar`] or [`Self::into_slot_idx`]. If dropped
/// unconsumed (e.g., on ring-full backpressure), the slot is returned to
/// [`TxBouncePool`] automatically.
pub struct InPlaceBounceSlot<'a> {
    pool: &'a TxBouncePool,
    slot_idx: u32,
    consumed: bool,
}

impl<'a> InPlaceBounceSlot<'a> {
    #[inline]
    pub fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    #[inline]
    pub fn iova(&self) -> u64 {
        self.pool.slot_iova(self.slot_idx)
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.pool.buf_size()
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self` exclusively owns `self.slot_idx`.
        unsafe {
            self.pool
                .slot_bytes_mut(self.slot_idx, self.pool.buf_size())
        }
    }

    #[inline]
    pub fn as_mut_slice_len(&mut self, len: usize) -> &mut [u8] {
        assert!(
            len <= self.pool.buf_size(),
            "in-place slice exceeds slot capacity"
        );
        // SAFETY: `self` exclusively owns `self.slot_idx`.
        unsafe { self.pool.slot_bytes_mut(self.slot_idx, len) }
    }

    /// Transfer raw ownership of `slot_idx` to the caller (disabling automatic
    /// drop release).
    #[inline]
    pub fn into_slot_idx(mut self) -> u32 {
        self.consumed = true;
        self.slot_idx
    }
}

impl Drop for InPlaceBounceSlot<'_> {
    fn drop(&mut self) {
        if !self.consumed {
            self.pool.release_slot(self.slot_idx);
        }
    }
}

// ============================================================================
// 5. 16-Byte TX Descriptor Ring (`TxRing`)
// ============================================================================

/// Error returned by [`TxRing`] submission methods (certifies nothing was
/// submitted into the hardware ring).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxSubmitError {
    /// TX descriptor ring or bounce/chunk pool lacks room right now (`WouldBlock`).
    RingFull,
    /// Packet requires more than [`IAVF_TX_MAX_DATA_SEGS`] (8) data descriptors
    /// after splitting slices to `<= IAVF_TX_SPLIT_STRIDE` (`16_320` B).
    TooManySegments,
    /// Invalid length, foreign/unregistered chunk, unsupported `TxPart::Shared`,
    /// or out-of-range TSO parameters.
    InvalidInput,
}

impl fmt::Display for TxSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RingFull => f.write_str("TX ring or DMA pool full (WouldBlock)"),
            Self::TooManySegments => {
                f.write_str("TX packet exceeds hardware 8-data-descriptor limit")
            }
            Self::InvalidInput => f.write_str("invalid TX packet or offload parameters"),
        }
    }
}

impl std::error::Error for TxSubmitError {}

/// Per-descriptor ownership retention released in FIFO order when hardware
/// writes `TX_DESC_DTYPE_DONE` (`0xF`) on the next `RS` descriptor.
#[derive(Debug, Default)]
pub enum TxHold {
    /// No buffer owned by this descriptor (e.g., TSO Context or non-final split desc).
    #[default]
    None,
    /// Pre-mapped TX bounce slot index to return to [`TxBouncePool`].
    Bounce(u32),
    /// DMA refcount pin on a slice of a chunk in [`IavfChunkPool`].
    ChunkRef(IavfChunkDmaRef),
    /// Owned [`TxChunk`] held until hardware completes transmission.
    Chunk(TxChunk),
    /// Owned [`Payload`] lease held until hardware completes transmission.
    Payload(Payload),
}

#[derive(Default)]
struct TxSlotMeta {
    hold: TxHold,
    is_eop: bool,
}

#[derive(Clone, Copy, Debug)]
struct RsSentinel {
    desc_idx: u16,
    desc_count: u16,
    confirmed_done: bool,
}

#[inline]
const fn data_descs_for_len(len: usize) -> usize {
    debug_assert!(len > 0);
    len.div_ceil(IAVF_TX_SPLIT_STRIDE)
}

/// 16-byte Intel IAVF TX descriptor ring with automatic `<= 16_320 B` chunk
/// splitting, hardware CSUM/TSO submission, batched `RS` signaling, and
/// `DESC_DONE (0xF)` FIFO reclamation (`TxCompletion::Counter`).
pub struct TxRing {
    desc_ring: DmaRegion,
    ring_size: u16,
    mask: u16,
    next_to_use: u16,
    next_to_clean: u16,
    in_flight_descs: u16,
    rs_thresh: u16,
    rs_pending: u16,
    last_eop_idx: Option<u16>,
    pending_packets: usize,
    submissions_posted: u64,
    submissions_completed: u64,
    sw_ring: Box<[TxSlotMeta]>,
    rs_sentinels: VecDeque<RsSentinel>,
    bounce_pool: Arc<TxBouncePool>,
    chunk_pool: Arc<IavfChunkPool>,
    pub stats: TxQueueStats,
}

// SAFETY: `TxRing` is owned exclusively by one TX queue thread; all owned
// resources (`DmaRegion`, `Arc<TxBouncePool>`, `Arc<IavfChunkPool>`, `TxHold`)
// are `Send`.
unsafe impl Send for TxRing {}

impl TxRing {
    /// Required byte length for a `TxRing` of `ring_size` 16-byte descriptors.
    pub fn required_ring_bytes(ring_size: u16) -> io::Result<usize> {
        if !ring_size.is_power_of_two() || !(MIN_RING_DESC..=MAX_RING_DESC).contains(&ring_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TxRing size must be a power of two in 64..=4096",
            ));
        }
        Ok(usize::from(ring_size) * TX_DESC_SIZE)
    }

    /// Construct a new [`TxRing`] with default `rs_thresh = 32`.
    pub fn new(
        desc_ring: DmaRegion,
        ring_size: u16,
        bounce_pool: Arc<TxBouncePool>,
        chunk_pool: Arc<IavfChunkPool>,
    ) -> io::Result<Self> {
        Self::with_rs_thresh(
            desc_ring,
            ring_size,
            DEFAULT_TX_RS_THRESH,
            bounce_pool,
            chunk_pool,
        )
    }

    /// Construct a new [`TxRing`] with an explicit `rs_thresh` (clamped into
    /// `1..=ring_size / 2`).
    pub fn with_rs_thresh(
        desc_ring: DmaRegion,
        ring_size: u16,
        rs_thresh: u16,
        bounce_pool: Arc<TxBouncePool>,
        chunk_pool: Arc<IavfChunkPool>,
    ) -> io::Result<Self> {
        let required = Self::required_ring_bytes(ring_size)?;
        if desc_ring.len() < required {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "TxRing DmaRegion too small: len={} < required={required}",
                    desc_ring.len()
                ),
            ));
        }
        if !desc_ring.iova().is_multiple_of(RING_BASE_ALIGN as u64)
            || !(desc_ring.as_ptr() as usize).is_multiple_of(RING_BASE_ALIGN)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TxRing base address and IOVA must be 128-byte aligned",
            ));
        }
        // SAFETY: `desc_ring` is exclusively owned and has at least `required` bytes.
        unsafe {
            ptr::write_bytes(desc_ring.as_mut_ptr(), 0, required);
        }
        let rs_thresh = rs_thresh.clamp(1, (ring_size / 2).max(1));
        let sw_ring = (0..usize::from(ring_size))
            .map(|_| TxSlotMeta::default())
            .collect();
        Ok(Self {
            desc_ring,
            ring_size,
            mask: ring_size - 1,
            next_to_use: 0,
            next_to_clean: 0,
            in_flight_descs: 0,
            rs_thresh,
            rs_pending: 0,
            last_eop_idx: None,
            pending_packets: 0,
            submissions_posted: 0,
            submissions_completed: 0,
            sw_ring,
            rs_sentinels: VecDeque::with_capacity(usize::from(ring_size)),
            bounce_pool,
            chunk_pool,
            stats: TxQueueStats::default(),
        })
    }

    #[inline]
    fn desc_ptr(&self, idx: u16) -> *mut TxDesc {
        debug_assert!(idx < self.ring_size);
        // SAFETY: `desc_ring` is 128-byte aligned and covers `ring_size * 16` bytes.
        unsafe {
            self.desc_ring
                .as_mut_ptr()
                .cast::<TxDesc>()
                .add(usize::from(idx))
        }
    }

    #[inline]
    pub fn desc_ring(&self) -> &DmaRegion {
        &self.desc_ring
    }

    #[inline]
    pub fn desc_ring_iova(&self) -> u64 {
        self.desc_ring.iova()
    }

    #[inline]
    pub fn ring_size(&self) -> u16 {
        self.ring_size
    }

    /// Maximum simultaneously in-flight descriptors (`ring_size - 1`, leaving
    /// 1 sentinel descriptor so `HEAD != TAIL` when full).
    #[inline]
    pub fn max_in_flight(&self) -> u16 {
        self.ring_size - 1
    }

    #[inline]
    pub fn next_to_use(&self) -> u16 {
        self.next_to_use
    }

    #[inline]
    pub fn next_to_clean(&self) -> u16 {
        self.next_to_clean
    }

    #[inline]
    pub fn in_flight_descs(&self) -> u16 {
        self.in_flight_descs
    }

    #[inline]
    pub fn free_descs(&self) -> usize {
        usize::from(self.max_in_flight() - self.in_flight_descs)
    }

    #[inline]
    pub fn rs_thresh(&self) -> u16 {
        self.rs_thresh
    }

    #[inline]
    pub fn rs_pending(&self) -> u16 {
        self.rs_pending
    }

    #[inline]
    pub fn pending_packets(&self) -> usize {
        self.pending_packets
    }

    #[inline]
    pub fn submissions_posted(&self) -> u64 {
        self.submissions_posted
    }

    #[inline]
    pub fn submissions_completed(&self) -> u64 {
        self.submissions_completed
    }

    #[inline]
    pub fn in_flight_submissions(&self) -> u64 {
        self.submissions_posted - self.submissions_completed
    }

    #[inline]
    pub fn bounce_pool(&self) -> &Arc<TxBouncePool> {
        &self.bounce_pool
    }

    #[inline]
    pub fn chunk_pool(&self) -> &Arc<IavfChunkPool> {
        &self.chunk_pool
    }

    /// Push one raw descriptor and its retention metadata at `next_to_use`.
    #[inline]
    fn push_desc(&mut self, desc: TxDesc, hold: TxHold, is_eop: bool) -> u16 {
        let idx = self.next_to_use;
        let ptr = self.desc_ptr(idx);
        // SAFETY: caller verified `free_descs()` before pushing.
        unsafe {
            ptr::write_volatile(ptr, desc);
        }
        let slot = &mut self.sw_ring[usize::from(idx)];
        debug_assert!(matches!(slot.hold, TxHold::None) && !slot.is_eop);
        slot.hold = hold;
        slot.is_eop = is_eop;
        self.next_to_use = idx.wrapping_add(1) & self.mask;
        self.in_flight_descs += 1;
        idx
    }

    /// Account for a completed packet submission spanning `descs_used`
    /// descriptors ending at `eop_idx`, recording an `RsSentinel` when
    /// `set_rs` was set on the EOP descriptor.
    #[inline]
    fn finish_packet_submission(&mut self, eop_idx: u16, descs_used: u16, set_rs: bool) {
        self.rs_pending += descs_used;
        if set_rs {
            self.rs_sentinels.push_back(RsSentinel {
                desc_idx: eop_idx,
                desc_count: self.rs_pending,
                confirmed_done: false,
            });
            self.rs_pending = 0;
            self.last_eop_idx = None;
        } else {
            self.last_eop_idx = Some(eop_idx);
        }
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        debug_assert_eq!(
            self.next_to_use.wrapping_sub(self.next_to_clean) & self.mask,
            self.in_flight_descs
        );
    }

    /// Write a DMA buffer range `(base_iova, len)` auto-split into `<= 16_320 B`
    /// Data descriptors. Attaches `hold` to the last descriptor of this range;
    /// if `eop_fields` is `Some((cmd, offset_bits, l2_tag1))`, applies them to
    /// that last descriptor and marks `is_eop = true`. Returns the index of the
    /// final descriptor written.
    fn push_split_range(
        &mut self,
        base_iova: u64,
        len: usize,
        hold: TxHold,
        eop_fields: Option<(u64, u64, u16)>,
    ) -> u16 {
        let mut off = 0usize;
        let mut hold = Some(hold);
        loop {
            let rem = len - off;
            let seg = rem.min(IAVF_TX_SPLIT_STRIDE);
            let is_last = off + seg == len;
            let iova = base_iova + off as u64;
            let desc = if is_last {
                if let Some((cmd, offset_bits, l2_tag1)) = eop_fields {
                    TxDesc::data(iova, seg as u16, cmd, offset_bits, l2_tag1)
                } else {
                    TxDesc::data_segment(iova, seg as u16)
                }
            } else {
                TxDesc::data_segment(iova, seg as u16)
            };
            let desc_hold = if is_last {
                hold.take().unwrap_or(TxHold::None)
            } else {
                TxHold::None
            };
            let idx = self.push_desc(desc, desc_hold, is_last && eop_fields.is_some());
            off += seg;
            if is_last {
                return idx;
            }
        }
    }

    /// Submit a scalar packet already stored in `bounce_slot` (`len` bytes).
    ///
    /// Automatically zero-pads packets shorter than [`IAVF_TX_MIN_PKT_LEN`]
    /// (`17` B) in place inside the bounce slot.
    ///
    /// Ownership: on `Ok(())`, ownership of `bounce_slot` transfers to
    /// [`TxRing`] until reclaimed; on `Err(_)`, ownership remains with the
    /// caller and nothing was submitted.
    pub fn submit_bounce_scalar(
        &mut self,
        bounce_slot: u32,
        len: usize,
        offload: TxOffload,
    ) -> Result<(), TxSubmitError> {
        let buf_cap = self.bounce_pool.buf_size();
        if bounce_slot >= self.bounce_pool.buf_count() || len == 0 || len > buf_cap {
            return Err(TxSubmitError::InvalidInput);
        }
        let wire_len = len.max(IAVF_TX_MIN_PKT_LEN);
        if wire_len > buf_cap {
            return Err(TxSubmitError::InvalidInput);
        }
        let descs_needed = data_descs_for_len(wire_len);
        if descs_needed > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        if descs_needed > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }
        if len < IAVF_TX_MIN_PKT_LEN {
            // SAFETY: caller transferred exclusive ownership of `bounce_slot`
            // and `IAVF_TX_MIN_PKT_LEN <= buf_cap`.
            let pad = unsafe {
                slice::from_raw_parts_mut(
                    self.bounce_pool.slot_mut_ptr(bounce_slot).add(len),
                    IAVF_TX_MIN_PKT_LEN - len,
                )
            };
            pad.fill(0);
        }

        let set_rs = (usize::from(self.rs_pending) + descs_needed) >= usize::from(self.rs_thresh);
        let mut cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | offload.cmd_bits();
        if set_rs {
            cmd |= TX_DESC_CMD_RS;
        }
        let base_iova = self.bounce_pool.slot_iova(bounce_slot);
        let eop_idx = self.push_split_range(
            base_iova,
            wire_len,
            TxHold::Bounce(bounce_slot),
            Some((cmd, offload.offset_bits(), offload.l2_tag1)),
        );
        self.finish_packet_submission(eop_idx, descs_needed as u16, set_rs);
        self.stats.bounce_packets += 1;
        Ok(())
    }

    /// Submit an [`InPlaceBounceSlot`] acquired from this ring's
    /// [`TxBouncePool`]. On error, the slot is automatically released on drop.
    pub fn submit_in_place_scalar(
        &mut self,
        slot: InPlaceBounceSlot<'_>,
        len: usize,
        offload: TxOffload,
    ) -> Result<(), TxSubmitError> {
        debug_assert!(
            slot.pool.same_pool(&self.bounce_pool),
            "InPlaceBounceSlot belongs to a different TxBouncePool"
        );
        let slot_idx = slot.slot_idx();
        self.submit_bounce_scalar(slot_idx, len, offload)?;
        let _ = slot.into_slot_idx();
        Ok(())
    }

    /// Single-pass fast-path in-place TX (`transmit_fast_path_in_place_staged`):
    /// validates ring & bounce-pool capacity BEFORE invoking `write`, exposes a
    /// direct DMA `&mut [u8]` slice of exact length `len` to `write` (which
    /// returns the packet's [`TxOffload`]), zero-pads `< 17 B` if needed, and
    /// submits the descriptor(s).
    ///
    /// On `Err(_)`, `write` is **never** invoked and nothing is submitted.
    pub fn submit_in_place_with<F>(&mut self, len: usize, write: F) -> Result<(), TxSubmitError>
    where
        F: FnOnce(&mut [u8]) -> Result<TxOffload, TxSubmitError>,
    {
        let buf_cap = self.bounce_pool.buf_size();
        if len == 0 || len > buf_cap {
            return Err(TxSubmitError::InvalidInput);
        }
        let wire_len = len.max(IAVF_TX_MIN_PKT_LEN);
        if wire_len > buf_cap {
            return Err(TxSubmitError::InvalidInput);
        }
        let descs_needed = data_descs_for_len(wire_len);
        if descs_needed > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        if descs_needed > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }
        let Some(slot_idx) = self.bounce_pool.try_alloc_slot() else {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        };

        // SAFETY: `slot_idx` is exclusively owned by this call.
        let slice = unsafe { self.bounce_pool.slot_bytes_mut(slot_idx, len) };
        let offload = match write(slice) {
            Ok(offload) => offload,
            Err(err) => {
                self.bounce_pool.release_slot(slot_idx);
                return Err(err);
            }
        };
        if len < IAVF_TX_MIN_PKT_LEN {
            // SAFETY: `slot_idx` is exclusively owned and `IAVF_TX_MIN_PKT_LEN <= buf_cap`.
            let pad = unsafe {
                slice::from_raw_parts_mut(
                    self.bounce_pool.slot_mut_ptr(slot_idx).add(len),
                    IAVF_TX_MIN_PKT_LEN - len,
                )
            };
            pad.fill(0);
        }

        let set_rs = (usize::from(self.rs_pending) + descs_needed) >= usize::from(self.rs_thresh);
        let mut cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | offload.cmd_bits();
        if set_rs {
            cmd |= TX_DESC_CMD_RS;
        }
        let base_iova = self.bounce_pool.slot_iova(slot_idx);
        let eop_idx = self.push_split_range(
            base_iova,
            wire_len,
            TxHold::Bounce(slot_idx),
            Some((cmd, offload.offset_bits(), offload.l2_tag1)),
        );
        self.finish_packet_submission(eop_idx, descs_needed as u16, set_rs);
        self.stats.bounce_packets += 1;
        Ok(())
    }

    /// Copy caller `&[u8]` bytes into a bounce slot (zero-padding `< 17 B`) and
    /// submit a scalar TX packet.
    pub fn submit_copy_scalar(
        &mut self,
        bytes: &[u8],
        offload: TxOffload,
    ) -> Result<(), TxSubmitError> {
        self.submit_in_place_with(bytes.len(), |dst| {
            dst.copy_from_slice(bytes);
            Ok(offload)
        })
    }

    /// Submit a zero-copy scalar packet: header in `header_bounce_slot`
    /// (`header_len` B) followed by zero-copy `TxPart::Chunk` payload slices
    /// from [`IavfChunkPool`], auto-splitting any slice `> 16_320 B`.
    ///
    /// On `Ok(())`, ownership of `header_bounce_slot` transfers to [`TxRing`]
    /// until reclaimed; on `Err(_)`, nothing is submitted and ownership of
    /// `header_bounce_slot` remains with the caller.
    pub fn submit_zero_copy_scalar(
        &mut self,
        header_bounce_slot: u32,
        header_len: usize,
        chunk_parts: &[TxPart<'_>],
        offload: TxOffload,
    ) -> Result<(), TxSubmitError> {
        let buf_cap = self.bounce_pool.buf_size();
        if header_bounce_slot >= self.bounce_pool.buf_count()
            || header_len == 0
            || header_len > buf_cap
        {
            return Err(TxSubmitError::InvalidInput);
        }

        // First pass: validate all parts and count total data descriptors
        // without mutating any state or refcounts.
        let mut total_data_descs = data_descs_for_len(header_len);
        let mut total_payload_len = 0usize;
        let mut non_empty_parts = 0usize;

        for part in chunk_parts {
            if part.is_empty() {
                continue;
            }
            match part {
                TxPart::Chunk(cs) => {
                    self.chunk_pool
                        .validate_chunk_slice(cs.chunk(), cs.offset(), cs.len())
                        .ok_or(TxSubmitError::InvalidInput)?;
                    total_data_descs += data_descs_for_len(cs.len());
                    total_payload_len = total_payload_len
                        .checked_add(cs.len())
                        .ok_or(TxSubmitError::InvalidInput)?;
                    non_empty_parts += 1;
                }
                TxPart::Shared(_) => return Err(TxSubmitError::InvalidInput),
            }
        }

        if non_empty_parts == 0 {
            return self.submit_bounce_scalar(header_bounce_slot, header_len, offload);
        }
        let total_len = header_len
            .checked_add(total_payload_len)
            .ok_or(TxSubmitError::InvalidInput)?;
        if !(IAVF_TX_MIN_PKT_LEN..=MAX_PACKET_LEN).contains(&total_len) {
            return Err(TxSubmitError::InvalidInput);
        }
        if total_data_descs > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        if total_data_descs > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }

        let set_rs =
            (usize::from(self.rs_pending) + total_data_descs) >= usize::from(self.rs_thresh);
        let mut eop_cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | offload.cmd_bits();
        if set_rs {
            eop_cmd |= TX_DESC_CMD_RS;
        }
        let eop_fields = (eop_cmd, offload.offset_bits(), offload.l2_tag1);

        // Header data descriptor(s) (non-EOP since `non_empty_parts > 0`).
        let hdr_iova = self.bounce_pool.slot_iova(header_bounce_slot);
        let _ = self.push_split_range(
            hdr_iova,
            header_len,
            TxHold::Bounce(header_bounce_slot),
            None,
        );

        // Zero-copy chunk payload descriptors.
        let mut seen = 0usize;
        let mut eop_idx = 0u16;
        for part in chunk_parts {
            if part.is_empty() {
                continue;
            }
            seen += 1;
            let is_final_part = seen == non_empty_parts;
            let TxPart::Chunk(cs) = part else {
                unreachable!("validated above")
            };
            let (base_iova, dma_ref) = self
                .chunk_pool
                .retain_chunk_slice(cs.chunk(), cs.offset(), cs.len())
                .expect("pre-validated chunk slice");
            eop_idx = self.push_split_range(
                base_iova,
                cs.len(),
                TxHold::ChunkRef(dma_ref),
                is_final_part.then_some(eop_fields),
            );
        }

        self.finish_packet_submission(eop_idx, total_data_descs as u16, set_rs);
        self.stats.sge_packets += 1;
        Ok(())
    }

    /// Submit a zero-copy hardware TSO aggregate:
    /// 1 TSO Context descriptor (`DTYPE=0x1`) + header bounce descriptor(s) +
    /// auto-split (`<= 16_320 B`) `TxPart::Chunk` payload descriptors, with
    /// `IIPT_IPV4_CSUM | L4T_TCP | EOP | ICRC` (+ `RS` when signaled) on the
    /// final descriptor.
    ///
    /// Caller must have already prepared the header in `header_bounce_slot` via
    /// [`crate::desc::prepare_ipv4_tcp_tso_header`] (IPv4 csum zeroed, TCP csum
    /// set to non-inverted pseudo-header sum with `tcp_len = 0`).
    ///
    /// On `Ok(())`, ownership of `header_bounce_slot` transfers to [`TxRing`]
    /// until reclaimed; on `Err(_)`, nothing is submitted and ownership remains
    /// with the caller.
    pub fn submit_zero_copy_tso(
        &mut self,
        header_bounce_slot: u32,
        header_len: usize,
        chunk_parts: &[TxPart<'_>],
        tso_params: TsoParams,
    ) -> Result<(), TxSubmitError> {
        let buf_cap = self.bounce_pool.buf_size();
        if header_bounce_slot >= self.bounce_pool.buf_count()
            || header_len == 0
            || header_len > buf_cap
            || !tso_params.is_valid()
        {
            return Err(TxSubmitError::InvalidInput);
        }

        let mut total_data_descs = data_descs_for_len(header_len);
        let mut total_payload_len = 0usize;
        let mut non_empty_parts = 0usize;

        for part in chunk_parts {
            if part.is_empty() {
                continue;
            }
            match part {
                TxPart::Chunk(cs) => {
                    self.chunk_pool
                        .validate_chunk_slice(cs.chunk(), cs.offset(), cs.len())
                        .ok_or(TxSubmitError::InvalidInput)?;
                    total_data_descs += data_descs_for_len(cs.len());
                    total_payload_len = total_payload_len
                        .checked_add(cs.len())
                        .ok_or(TxSubmitError::InvalidInput)?;
                    non_empty_parts += 1;
                }
                TxPart::Shared(_) => return Err(TxSubmitError::InvalidInput),
            }
        }

        let total_pkt_len = header_len
            .checked_add(total_payload_len)
            .ok_or(TxSubmitError::InvalidInput)?;
        let proto_hdr_len = tso_params.header_len();
        if total_pkt_len <= proto_hdr_len
            || (total_pkt_len - proto_hdr_len) != tso_params.tlen as usize
        {
            return Err(TxSubmitError::InvalidInput);
        }
        if total_data_descs > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        let total_ring_descs = 1 + total_data_descs; // 1 TSO Context + N Data
        if total_ring_descs > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }

        let set_rs =
            (usize::from(self.rs_pending) + total_ring_descs) >= usize::from(self.rs_thresh);
        let mut eop_cmd =
            TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | TX_DESC_CMD_IIPT_IPV4_CSUM | TX_DESC_CMD_L4T_TCP;
        if tso_params.l2_tag1 != 0 {
            eop_cmd |= TX_DESC_CMD_IL2TAG1;
        }
        if set_rs {
            eop_cmd |= TX_DESC_CMD_RS;
        }
        let eop_fields = (eop_cmd, tso_params.offset_bits(), tso_params.l2_tag1);

        // 1. TSO Context descriptor (`DTYPE = 0x1`).
        self.push_desc(TxDesc::tso_context(tso_params), TxHold::None, false);

        // 2. Header data descriptor(s) (EOP only if all payload sat inside header bounce slot).
        let hdr_iova = self.bounce_pool.slot_iova(header_bounce_slot);
        let mut eop_idx = self.push_split_range(
            hdr_iova,
            header_len,
            TxHold::Bounce(header_bounce_slot),
            (non_empty_parts == 0).then_some(eop_fields),
        );

        // 3. Zero-copy chunk payload data descriptors.
        let mut seen = 0usize;
        for part in chunk_parts {
            if part.is_empty() {
                continue;
            }
            seen += 1;
            let is_final_part = seen == non_empty_parts;
            let TxPart::Chunk(cs) = part else {
                unreachable!("validated above")
            };
            let (base_iova, dma_ref) = self
                .chunk_pool
                .retain_chunk_slice(cs.chunk(), cs.offset(), cs.len())
                .expect("pre-validated chunk slice");
            eop_idx = self.push_split_range(
                base_iova,
                cs.len(),
                TxHold::ChunkRef(dma_ref),
                is_final_part.then_some(eop_fields),
            );
        }

        self.finish_packet_submission(eop_idx, total_ring_descs as u16, set_rs);
        self.stats.tso_packets += 1;
        if non_empty_parts > 0 {
            self.stats.sge_packets += 1;
        } else {
            self.stats.bounce_packets += 1;
        }
        Ok(())
    }

    /// Submit a single contiguous pre-mapped DMA chunk (`base_iova`, `total_len`)
    /// as a hardware TSO aggregate (auto-splitting `total_len` into `<= 16_320 B`
    /// descriptors + 1 TSO Context descriptor).
    pub fn submit_chunk_tso(
        &mut self,
        base_iova: u64,
        total_len: usize,
        chunk_ref: IavfChunkDmaRef,
        tso_params: TsoParams,
    ) -> Result<(), TxSubmitError> {
        if total_len == 0 || !tso_params.is_valid() {
            return Err(TxSubmitError::InvalidInput);
        }
        let proto_hdr_len = tso_params.header_len();
        if total_len <= proto_hdr_len || (total_len - proto_hdr_len) != tso_params.tlen as usize {
            return Err(TxSubmitError::InvalidInput);
        }
        let data_descs = data_descs_for_len(total_len);
        if data_descs > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        let total_ring_descs = 1 + data_descs;
        if total_ring_descs > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }

        let set_rs =
            (usize::from(self.rs_pending) + total_ring_descs) >= usize::from(self.rs_thresh);
        let mut eop_cmd =
            TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | TX_DESC_CMD_IIPT_IPV4_CSUM | TX_DESC_CMD_L4T_TCP;
        if tso_params.l2_tag1 != 0 {
            eop_cmd |= TX_DESC_CMD_IL2TAG1;
        }
        if set_rs {
            eop_cmd |= TX_DESC_CMD_RS;
        }
        let eop_fields = (eop_cmd, tso_params.offset_bits(), tso_params.l2_tag1);

        self.push_desc(TxDesc::tso_context(tso_params), TxHold::None, false);
        let eop_idx = self.push_split_range(
            base_iova,
            total_len,
            TxHold::ChunkRef(chunk_ref),
            Some(eop_fields),
        );
        self.finish_packet_submission(eop_idx, total_ring_descs as u16, set_rs);
        self.stats.tso_packets += 1;
        self.stats.sge_packets += 1;
        Ok(())
    }

    /// Copy a contiguous TSO aggregate `&[u8]` (up to `chunk_pool.chunk_size()`)
    /// into a free DMA chunk, prepare its IPv4/TCP TSO headers in place, and
    /// submit it as 1 TSO Context + auto-split Data descriptors.
    pub fn submit_copy_tso(&mut self, packet: &[u8], mss: u16) -> Result<(), TxSubmitError> {
        if packet.is_empty()
            || packet.len() > self.chunk_pool.chunk_size()
            || !(IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS).contains(&mss)
        {
            return Err(TxSubmitError::InvalidInput);
        }
        let info = parse_ipv4_tcp_headers(packet).ok_or(TxSubmitError::InvalidInput)?;
        let hdr_len = info.total_header_len();
        if packet.len() <= hdr_len || (packet.len() - hdr_len) > IAVF_TX_MAX_TSO_LEN as usize {
            return Err(TxSubmitError::InvalidInput);
        }
        let data_descs = data_descs_for_len(packet.len());
        if data_descs > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        if 1 + data_descs > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }
        let mut parsed: Option<TsoParams> = None;
        let copied = self.chunk_pool.copy_slices_in_with_prep(&[packet], |buf| {
            parsed = prepare_ipv4_tcp_tso_header(buf, buf.len(), mss);
            parsed.is_some()
        });
        let Some((base_iova, total_len, chunk_ref)) = copied else {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        };
        let tso_params = parsed.expect("pre-validated IPv4/TCP TSO header");
        self.submit_chunk_tso(base_iova, total_len, chunk_ref, tso_params)
    }

    /// Submit an owned [`TxChunk`] (allocated from this ring's [`IavfChunkPool`])
    /// directly as a scalar packet (`offset..offset + len`), holding the owned
    /// `TxChunk` in [`TxHold::Chunk`] until hardware reports `DESC_DONE`.
    pub fn submit_owned_chunk_scalar(
        &mut self,
        chunk: TxChunk,
        offset: usize,
        len: usize,
        offload: TxOffload,
    ) -> Result<(), TxSubmitError> {
        let (_, base_iova) = self
            .chunk_pool
            .validate_chunk_slice(&chunk, offset, len)
            .ok_or(TxSubmitError::InvalidInput)?;
        if !(IAVF_TX_MIN_PKT_LEN..=MAX_PACKET_LEN).contains(&len) {
            return Err(TxSubmitError::InvalidInput);
        }
        let descs_needed = data_descs_for_len(len);
        if descs_needed > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        if descs_needed > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }
        let set_rs = (usize::from(self.rs_pending) + descs_needed) >= usize::from(self.rs_thresh);
        let mut cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | offload.cmd_bits();
        if set_rs {
            cmd |= TX_DESC_CMD_RS;
        }
        let eop_idx = self.push_split_range(
            base_iova,
            len,
            TxHold::Chunk(chunk),
            Some((cmd, offload.offset_bits(), offload.l2_tag1)),
        );
        self.finish_packet_submission(eop_idx, descs_needed as u16, set_rs);
        self.stats.sge_packets += 1;
        Ok(())
    }

    /// Ensure any un-signaled staged descriptors carry `RS` on the final EOP
    /// descriptor before ringing `QTX_TAIL`, so even small bursts or idle queues
    /// always receive a `DESC_DONE (0xF)` completion writeback.
    #[inline]
    fn arm_pending_rs_before_doorbell(&mut self) {
        if let Some(eop_idx) = self.last_eop_idx.take() {
            debug_assert!(self.rs_pending > 0);
            let ptr = self.desc_ptr(eop_idx);
            // SAFETY: `eop_idx` has NOT been exposed to hardware via `QTX_TAIL` yet.
            unsafe {
                let qw1 = u64::from_le(ptr::read_volatile(&raw const (*ptr).qw[1]));
                let patched = qw1 | (TX_DESC_CMD_RS << TX_DESC_CMD_SHIFT);
                ptr::write_volatile(&raw mut (*ptr).qw[1], patched.to_le());
            }
            self.rs_sentinels.push_back(RsSentinel {
                desc_idx: eop_idx,
                desc_count: self.rs_pending,
                confirmed_done: false,
            });
            self.rs_pending = 0;
        }
    }

    /// Flush staged TX descriptors to hardware: patches `RS` onto the trailing
    /// un-signaled EOP descriptor (if any), executes `fence(Release)`, and
    /// writes `QTX_TAIL(queue_id)`. Returns the number of packets flushed.
    pub fn ring_doorbell<B: BarAccess>(&mut self, bar: &B, queue_id: u16) -> usize {
        if self.pending_packets == 0 {
            self.stats.empty_flushes += 1;
            return 0;
        }
        self.arm_pending_rs_before_doorbell();
        fence(Ordering::Release);
        bar.write32(regs::qtx_tail(queue_id), u32::from(self.next_to_use));

        let flushed = self.pending_packets;
        self.pending_packets = 0;
        self.stats.doorbells += 1;
        self.stats.nonempty_flushes += 1;
        let bin = flushed.min(TX_STAGE_LEN);
        self.stats.accepted_per_burst[bin] += 1;
        flushed
    }

    /// Hot-path doorbell flush writing directly to a pre-validated raw
    /// `QTX_TAIL(q)` MMIO pointer (from [`crate::regs::MmioBar::reg_ptr`]).
    ///
    /// # Safety
    /// `tail_reg` must point to a live, 4-byte-aligned `QTX_TAIL` MMIO register.
    #[inline]
    pub unsafe fn ring_doorbell_ptr(&mut self, tail_reg: NonNull<u32>) -> usize {
        if self.pending_packets == 0 {
            self.stats.empty_flushes += 1;
            return 0;
        }
        self.arm_pending_rs_before_doorbell();
        fence(Ordering::Release);
        // SAFETY: caller guarantees `tail_reg` is a valid MMIO doorbell register.
        unsafe {
            ptr::write_volatile(tail_reg.as_ptr(), u32::from(self.next_to_use).to_le());
        }

        let flushed = self.pending_packets;
        self.pending_packets = 0;
        self.stats.doorbells += 1;
        self.stats.nonempty_flushes += 1;
        let bin = flushed.min(TX_STAGE_LEN);
        self.stats.accepted_per_burst[bin] += 1;
        flushed
    }

    /// Poll `RS` sentinel descriptors for hardware `TX_DESC_DTYPE_DONE` (`0xF`),
    /// reclaiming at most `budget` completed packet submissions in strict FIFO
    /// order, releasing all held bounce slots and `TxChunk` / `IavfChunkDmaRef`
    /// handles, and advancing [`Self::submissions_completed`].
    pub fn reclaim_completed(&mut self, budget: usize) -> usize {
        self.stats.reclaim_polls += 1;
        if budget == 0 {
            return 0;
        }

        let mut reclaimed_packets = 0usize;
        let mut acquired_fence = false;

        while reclaimed_packets < budget {
            let Some(&sentinel) = self.rs_sentinels.front() else {
                break;
            };
            let mut remaining = sentinel.desc_count;
            if !sentinel.confirmed_done {
                let ptr = self.desc_ptr(sentinel.desc_idx);
                // SAFETY: `sentinel.desc_idx < ring_size`.
                let qw1 = unsafe { ptr::read_volatile(&raw const (*ptr).qw[1]) };
                if (u64::from_le(qw1) & TX_DESC_DTYPE_MASK) != TX_DESC_DTYPE_DONE {
                    break;
                }
                if !acquired_fence {
                    fence(Ordering::Acquire);
                    acquired_fence = true;
                }
                self.rs_sentinels.front_mut().unwrap().confirmed_done = true;
            }

            while remaining > 0 && reclaimed_packets < budget {
                let idx = self.next_to_clean;
                let slot = &mut self.sw_ring[usize::from(idx)];
                let hold = std::mem::take(&mut slot.hold);
                let is_eop = slot.is_eop;
                slot.is_eop = false;

                match hold {
                    TxHold::None => {}
                    TxHold::Bounce(slot_idx) => self.bounce_pool.release_slot(slot_idx),
                    TxHold::ChunkRef(dma_ref) => drop(dma_ref),
                    TxHold::Chunk(chunk) => drop(chunk),
                    TxHold::Payload(payload) => drop(payload),
                }

                self.next_to_clean = idx.wrapping_add(1) & self.mask;
                self.in_flight_descs -= 1;
                remaining -= 1;
                self.stats.tx_completions += 1;

                if is_eop {
                    self.submissions_completed += 1;
                    reclaimed_packets += 1;
                }
            }

            if remaining == 0 {
                self.rs_sentinels.pop_front();
            } else {
                self.rs_sentinels.front_mut().unwrap().desc_count = remaining;
            }
        }

        debug_assert_eq!(
            self.next_to_use.wrapping_sub(self.next_to_clean) & self.mask,
            self.in_flight_descs
        );
        reclaimed_packets
    }

    /// Inspect raw descriptor at ring index `idx` (for offline tests / loopback).
    pub fn desc_at(&self, idx: u16) -> TxDesc {
        let idx = idx & self.mask;
        // SAFETY: `idx < ring_size`.
        unsafe { ptr::read_volatile(self.desc_ptr(idx)) }
    }

    /// Simulate hardware writing `TX_DESC_DTYPE_DONE` (`0xF`) to descriptor
    /// `idx` (for offline tests and software-loopback harnesses).
    pub fn mark_simulated_done(&self, idx: u16) {
        let idx = idx & self.mask;
        let ptr = self.desc_ptr(idx);
        fence(Ordering::Release);
        // SAFETY: `idx < ring_size`.
        unsafe {
            ptr::write_volatile(&raw mut (*ptr).qw[1], TX_DESC_DTYPE_DONE.to_le());
        }
    }

    /// Simulate hardware completing every `RS`-marked descriptor currently
    /// queued in `rs_sentinels` (for offline tests and software-loopback harnesses).
    pub fn complete_all_simulated_rs(&self) -> usize {
        let mut count = 0usize;
        for sentinel in &self.rs_sentinels {
            if !sentinel.confirmed_done {
                self.mark_simulated_done(sentinel.desc_idx);
                count += 1;
            }
        }
        count
    }
}

impl Drop for TxRing {
    fn drop(&mut self) {
        while self.in_flight_descs > 0 {
            let idx = self.next_to_clean;
            let slot = &mut self.sw_ring[usize::from(idx)];
            let hold = std::mem::take(&mut slot.hold);
            slot.is_eop = false;
            match hold {
                TxHold::None => {}
                TxHold::Bounce(slot_idx) => self.bounce_pool.release_slot(slot_idx),
                TxHold::ChunkRef(dma_ref) => drop(dma_ref),
                TxHold::Chunk(chunk) => drop(chunk),
                TxHold::Payload(payload) => drop(payload),
            }
            self.next_to_clean = idx.wrapping_add(1) & self.mask;
            self.in_flight_descs -= 1;
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        desc::{
            FlexRxWriteback, RX_FLEX_STAT0_DD, RX_FLEX_STAT0_EOF, RX_FLEX_STAT0_L3L4P,
            RX_FLEX_STAT0_RSS_VALID, RX_FLEX_STAT0_RXE, RX_FLEX_TS_LOW_VALID, TX_CTX_CMD_TSO,
            TX_DESC_DTYPE_CTX, TX_DESC_DTYPE_DATA,
        },
        regs::MockBar,
    };
    use ntcp_io::ChunkSlice;

    fn make_ipv4_tcp_hdr(total_pkt_len: usize) -> Vec<u8> {
        let mut hdr = vec![0u8; 54];
        hdr[12] = 0x08;
        hdr[13] = 0x00;
        hdr[14] = 0x45; // IPv4, IHL=5 (20 B)
        let ip_len = (total_pkt_len - 14).min(u16::MAX as usize) as u16;
        hdr[16..18].copy_from_slice(&ip_len.to_be_bytes());
        hdr[23] = 6; // TCP
        hdr[26..30].copy_from_slice(&[10, 0, 0, 1]);
        hdr[30..34].copy_from_slice(&[10, 0, 0, 2]);
        hdr[34 + 12] = 5 << 4; // TCP header 20 B
        hdr
    }

    fn test_rx_ring(
        ring_size: u16,
        num_slots: u32,
        slot_size: u16,
        profile: RxDescProfile,
    ) -> (RxRing, Arc<RxBufPool>, MockBar) {
        let alloc = IovaAllocator::new();
        let pool = Arc::new(
            RxBufPool::allocate_unmapped(num_slots, slot_size, HugepagePolicy::RegularOnly, &alloc)
                .unwrap(),
        );
        let ring_dma = DmaRegion::allocate_ring_unmapped(
            RxRing::required_ring_bytes(ring_size).unwrap(),
            HugepagePolicy::RegularOnly,
            &alloc,
        )
        .unwrap();
        let ring = RxRing::new(ring_dma, ring_size, profile, Arc::clone(&pool)).unwrap();
        (ring, pool, MockBar::new_active())
    }

    fn test_tx_ring(
        ring_size: u16,
        bounce_count: u32,
        bounce_size: usize,
        chunk_count: u32,
        chunk_size: usize,
    ) -> (TxRing, Arc<TxBouncePool>, Arc<IavfChunkPool>, MockBar) {
        let alloc = IovaAllocator::new();
        let bounce = Arc::new(
            TxBouncePool::allocate_unmapped(
                bounce_count,
                bounce_size,
                HugepagePolicy::RegularOnly,
                &alloc,
            )
            .unwrap(),
        );
        let chunks = Arc::new(
            IavfChunkPool::allocate_unmapped(
                chunk_count,
                chunk_size,
                HugepagePolicy::RegularOnly,
                &alloc,
            )
            .unwrap(),
        );
        let ring_dma = DmaRegion::allocate_ring_unmapped(
            TxRing::required_ring_bytes(ring_size).unwrap(),
            HugepagePolicy::RegularOnly,
            &alloc,
        )
        .unwrap();
        let ring = TxRing::new(
            ring_dma,
            ring_size,
            Arc::clone(&bounce),
            Arc::clone(&chunks),
        )
        .unwrap();
        (ring, bounce, chunks, MockBar::new_active())
    }

    #[test]
    fn rx_ring_single_slot_2048b_and_9216b_zero_copy_cross_thread_drop() {
        for (slot_size, pkt_len) in [(2048u16, 1514u16), (9216u16, 9014u16)] {
            let (mut ring, pool, bar) =
                test_rx_ring(64, 128, slot_size, RxDescProfile::FlexCommsOvs1);
            assert_eq!(pool.free_count(), 128);
            assert_eq!(ring.max_posted(), 63);

            // Initial refill must leave 1 sentinel descriptor free (63 posted, tail = 63).
            let posted = ring.refill_and_ring_doorbell(&bar, 2);
            assert_eq!(posted, 63);
            assert_eq!(ring.posted_count(), 63);
            assert_eq!(ring.next_to_use(), 63);
            assert_eq!(bar.read32(regs::qrx_tail(2)), 63);
            assert_eq!(pool.free_count(), 128 - 63);

            // Verify descriptor 0 posted valid IOVA and cleared hdr_addr / DD bit.
            let (slot0, d0) = ring.posted_desc_at(0);
            assert_eq!(d0.read_pkt_addr(), pool.slot_iova(slot0));
            assert_eq!(d0.read_hdr_addr(), 0);
            assert!(!d0.is_dd());

            // Simulate NIC DMA writing `pkt_len` bytes into slot0 and writing back desc 0.
            let expected: Vec<u8> = (0..usize::from(pkt_len))
                .map(|i| ((i * 31 + 7) & 0xFF) as u8)
                .collect();
            unsafe {
                pool.slot_bytes_mut(slot0, expected.len())
                    .copy_from_slice(&expected);
            }
            ring.write_simulated_wb(
                0,
                RxDesc::from_flex_wb(FlexRxWriteback {
                    rxdid: crate::RXDID_COMMS_OVS_1,
                    ptype: 26,
                    pkt_len,
                    status_error0: RX_FLEX_STAT0_DD
                        | RX_FLEX_STAT0_EOF
                        | RX_FLEX_STAT0_L3L4P
                        | RX_FLEX_STAT0_RSS_VALID,
                    flex_meta0: 0x123, // flow_mark
                    ts_low: RX_FLEX_TS_LOW_VALID,
                    flex_meta1: 0xDEAD_BEEF, // rss_hash
                    ts_high: 0xCAFE_BABE,
                    ..Default::default()
                }),
            );

            let comp = ring.poll_one().expect("expected completed packet");
            let CompletedRx::Single {
                slot_idx,
                len,
                meta,
            } = &comp
            else {
                panic!("expected zero-copy Single completion");
            };
            assert_eq!(*slot_idx, slot0);
            assert_eq!(*len, pkt_len);
            assert_eq!(meta.rss_hash, Some(0xDEAD_BEEF));
            assert_eq!(meta.flow_mark, 0x123);
            assert_eq!(meta.ts_high, Some(0xCAFE_BABE));
            assert!(meta.l3_ok);
            assert_eq!(meta.l4_checksum, RxChecksum::Good);

            // Direct zero-copy pointer for `receive_rx_burst`.
            let direct_ptr = ring.slot_ptr(*slot_idx);
            assert_eq!(direct_ptr, pool.slot_ptr(slot0));

            // Promote to zero-copy RxFrame (must point directly into DMA slab, zero copy!).
            let frame = unsafe { ring.promote_to_rx_frame(comp) };
            assert_eq!(frame.as_ptr(), direct_ptr);
            assert_eq!(frame.as_slice(), expected.as_slice());
            assert_eq!(frame.truesize(), usize::from(slot_size));
            assert_eq!(pool.outstanding_frames(), 1);

            // Drop RxRing BEFORE dropping RxFrame on another thread (drop-after-ring-drop safety!).
            let free_after_ring_drop_target = 128 - 1;
            drop(ring);
            assert_eq!(pool.free_count(), free_after_ring_drop_target);

            // Drop borrowed RxFrame on a worker thread -> slot returns lock-free!
            std::thread::spawn(move || {
                assert_eq!(frame.len(), usize::from(pkt_len));
                drop(frame);
            })
            .join()
            .unwrap();

            assert_eq!(pool.outstanding_frames(), 0);
            assert_eq!(pool.free_count(), 128);
        }
    }

    #[test]
    fn rx_ring_multiseg_scatter_reassembly_and_error_chain_zero_slot_leaks() {
        let (mut ring, pool, bar) = test_rx_ring(64, 128, 2048, RxDescProfile::FlexCommsOvs1);
        assert_eq!(ring.refill_and_ring_doorbell(&bar, 0), 63);
        assert_eq!(pool.free_count(), 128 - 63);

        // 1. 9000-byte jumbo frame scattered across 5 x 2048 B slots (4x2048 + 808).
        let full_pkt: Vec<u8> = (0..9000).map(|i| ((i * 13 + 3) & 0xFF) as u8).collect();
        let seg_lens = [2048u16, 2048, 2048, 2048, 808];
        let mut off = 0usize;
        for (i, &seg_len) in seg_lens.iter().enumerate() {
            let (slot_idx, _) = ring.posted_desc_at(i as u16);
            unsafe {
                pool.slot_bytes_mut(slot_idx, usize::from(seg_len))
                    .copy_from_slice(&full_pkt[off..off + usize::from(seg_len)]);
            }
            off += usize::from(seg_len);
            let is_last = i + 1 == seg_lens.len();
            let stat0 = RX_FLEX_STAT0_DD
                | if is_last {
                    RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_RSS_VALID
                } else {
                    0
                };
            ring.write_simulated_wb(
                i as u16,
                RxDesc::from_flex_wb(FlexRxWriteback {
                    rxdid: crate::RXDID_COMMS_OVS_1,
                    pkt_len: seg_len,
                    status_error0: stat0,
                    flex_meta0: if is_last { 0x55 } else { 0xFFFF_FFFF },
                    flex_meta1: if is_last { 0xABCD_EF01 } else { 0 },
                    ..Default::default()
                }),
            );
        }

        let comp = ring.poll_one().expect("expected reassembled 9000B frame");
        let CompletedRx::Scattered { data, meta } = comp else {
            panic!("expected Scattered completion");
        };
        assert_eq!(data, full_pkt);
        assert_eq!(meta.pkt_len, 9000);
        assert!(meta.eof);
        assert!(meta.l3_ok);
        assert_eq!(meta.l4_checksum, RxChecksum::Good);
        assert_eq!(meta.rss_hash, Some(0xABCD_EF01));
        assert_eq!(meta.flow_mark, 0x55);
        assert_eq!(ring.stats.multiseg_packets, 1);
        assert_eq!(ring.stats.packets, 1);
        assert_eq!(ring.stats.bytes, 9000);
        // All 5 DMA slots were recycled immediately!
        assert_eq!(pool.free_count(), 128 - 63 + 5);

        // 2. Error chain (3 descriptors, middle segment has RXE) followed by a valid single packet.
        for (k, err) in [(5u16, false), (6u16, true), (7u16, false)] {
            let (slot_idx, _) = ring.posted_desc_at(k);
            unsafe { pool.slot_bytes_mut(slot_idx, 1024).fill(0xAA) };
            let mut stat0 = RX_FLEX_STAT0_DD;
            if k == 7 {
                stat0 |= RX_FLEX_STAT0_EOF;
            }
            if err {
                stat0 |= RX_FLEX_STAT0_RXE;
            }
            ring.write_simulated_wb(
                k,
                RxDesc::from_flex_wb(FlexRxWriteback {
                    pkt_len: 1024,
                    status_error0: stat0,
                    ..Default::default()
                }),
            );
        }
        // Valid packet at desc 8 immediately after broken chain.
        let (slot8, _) = ring.posted_desc_at(8);
        unsafe { pool.slot_bytes_mut(slot8, 64).fill(0x77) };
        ring.write_simulated_wb(
            8,
            RxDesc::from_flex_wb(FlexRxWriteback {
                pkt_len: 64,
                status_error0: RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P,
                flex_meta0: 0xFFFF_FFFF,
                ..Default::default()
            }),
        );

        let next = ring.poll_one().expect("valid packet after dropped chain");
        let CompletedRx::Single { slot_idx, len, .. } = next else {
            panic!("expected Single completion");
        };
        assert_eq!(slot_idx, slot8);
        assert_eq!(len, 64);
        assert_eq!(ring.stats.error_descs, 1);
        ring.release_completion(next);

        // Drop ring and verify ZERO leaked slots out of 128!
        drop(ring);
        assert_eq!(pool.free_count(), 128);
    }

    #[test]
    fn tx_ring_64k_single_chunk_tso_auto_splits_and_reclaims_rs_desc_done() {
        let (mut ring, bounce, chunks, bar) = test_tx_ring(64, 64, 2048, 16, 64 * 1024);
        let mut src = chunks.source();
        assert_eq!(src.chunk_size(), 64 * 1024);

        // Allocate a 64 KiB DMA chunk and fill 65_280 B (4 x 16_320 B exact split)
        // plus verify a full 65_536 B slice splits cleanly into 5 descriptors.
        let mut chunk = src.allocate().unwrap();
        let chunk_id = chunk.token() as u32;
        assert_eq!(chunks.free_count(), 15);
        assert_eq!(chunks.chunk_refcnt(chunk_id), 1);

        let payload_65280 = vec![0x5Au8; 4 * IAVF_TX_SPLIT_STRIDE]; // 65_280 B -> exactly 4 payload descs
        assert_eq!(chunk.append(&payload_65280), 65_280);
        assert_eq!(chunk.append(&[0xA5u8; 256]), 256); // total filled = 65_536 B (full 64 KiB)
        assert_eq!(chunk.len(), 65_536);

        // Case A: 65_280 B chunk slice -> 1 TSO Context + 1 header desc + 4 payload descs = 6 ring descs!
        let mut hdr_slot = bounce.acquire_in_place_slot().unwrap();
        let total_a = 54 + 65_280;
        let hdr_bytes = make_ipv4_tcp_hdr(total_a);
        hdr_slot.as_mut_slice_len(54).copy_from_slice(&hdr_bytes);
        let tso_a =
            prepare_ipv4_tcp_tso_header(hdr_slot.as_mut_slice_len(54), total_a, 1448).unwrap();
        let hdr_slot_idx = hdr_slot.into_slot_idx();
        let part_a = [TxPart::Chunk(ChunkSlice::new(&chunk, 0..65_280).unwrap())];

        ring.submit_zero_copy_tso(hdr_slot_idx, 54, &part_a, tso_a)
            .unwrap();
        assert_eq!(ring.in_flight_descs(), 6); // 1 CTX + 1 HDR + 4 payload (<= 8 data segs)
        assert_eq!(ring.submissions_posted(), 1);
        assert_eq!(chunks.chunk_refcnt(chunk_id), 2); // TxChunk owner + 1 TxRing DMA ref

        // Verify descriptor 0 is TSO Context (DTYPE=0x1, TSO=1, TLEN=65280, MSS=1448).
        let ctx_desc = ring.desc_at(0);
        assert_eq!(ctx_desc.dtype(), TX_DESC_DTYPE_CTX);
        assert_eq!(ctx_desc.ctx_cmd(), TX_CTX_CMD_TSO);
        assert_eq!(ctx_desc.ctx_tlen(), 65_280);
        assert_eq!(ctx_desc.ctx_mss(), 1448);

        // Verify descriptor 1 is header bounce descriptor.
        let hdr_desc = ring.desc_at(1);
        assert_eq!(hdr_desc.dtype(), TX_DESC_DTYPE_DATA);
        assert_eq!(hdr_desc.qw0(), bounce.slot_iova(hdr_slot_idx));
        assert_eq!(hdr_desc.data_buf_size(), 54);
        assert_eq!(hdr_desc.data_cmd(), 0);

        // Verify descriptors 2..=5 are 4 x 16_320 B consecutive chunk IOVAs; desc 5 has EOP|ICRC|IIPT_IPV4_CSUM|L4T_TCP!
        for seg in 0..4u16 {
            let d = ring.desc_at(2 + seg);
            assert_eq!(d.dtype(), TX_DESC_DTYPE_DATA);
            assert_eq!(
                d.qw0(),
                chunks
                    .iova_for_chunk(chunk_id, usize::from(seg) * IAVF_TX_SPLIT_STRIDE)
                    .unwrap()
            );
            assert_eq!(d.data_buf_size(), IAVF_TX_SPLIT_STRIDE as u16);
            if seg < 3 {
                assert_eq!(d.data_cmd(), 0);
            } else {
                assert_eq!(
                    d.data_cmd(),
                    TX_DESC_CMD_EOP
                        | TX_DESC_CMD_ICRC
                        | TX_DESC_CMD_IIPT_IPV4_CSUM
                        | TX_DESC_CMD_L4T_TCP
                );
                assert_eq!(d.data_offset_fields(), (7, 5, 5)); // 14>>1, 20>>2, 20>>2
            }
        }

        // Flush doorbell: must patch RS bit onto desc 5 and write QTX_TAIL = 6!
        assert_eq!(ring.ring_doorbell(&bar, 1), 1);
        assert_eq!(bar.read32(regs::qtx_tail(1)), 6);
        assert_ne!(ring.desc_at(5).data_cmd() & TX_DESC_CMD_RS, 0);

        // Case B: full 65_536 B chunk slice -> 1 CTX + 1 HDR + 5 payload (4x16_320 + 256) = 7 ring descs!
        let mut hdr_slot_b = bounce.acquire_in_place_slot().unwrap();
        let total_b = 54 + 65_536;
        let hdr_b_bytes = make_ipv4_tcp_hdr(total_b);
        hdr_slot_b
            .as_mut_slice_len(54)
            .copy_from_slice(&hdr_b_bytes);
        let tso_b =
            prepare_ipv4_tcp_tso_header(hdr_slot_b.as_mut_slice_len(54), total_b, 1448).unwrap();
        let hdr_slot_b_idx = hdr_slot_b.into_slot_idx();
        let part_b = [TxPart::Chunk(ChunkSlice::new(&chunk, 0..65_536).unwrap())];
        ring.submit_zero_copy_tso(hdr_slot_b_idx, 54, &part_b, tso_b)
            .unwrap();
        assert_eq!(ring.in_flight_descs(), 6 + 7);
        assert_eq!(ring.desc_at(6 + 6).data_buf_size(), 256);
        assert_eq!(ring.ring_doorbell(&bar, 1), 1);
        assert_eq!(bar.read32(regs::qtx_tail(1)), 13);
        assert_eq!(chunks.chunk_refcnt(chunk_id), 3);

        // Drop the owner's TxChunk while DMA is still in flight: chunk must stay pinned!
        drop(chunk);
        assert_eq!(chunks.chunk_refcnt(chunk_id), 2);
        assert_eq!(chunks.free_count(), 15);

        // Before HW writes DTYPE=0xF, reclaim returns 0.
        assert_eq!(ring.reclaim_completed(64), 0);
        assert_eq!(ring.submissions_completed(), 0);

        // HW marks first RS sentinel (desc 5) done -> reclaims packet 1 only.
        ring.mark_simulated_done(5);
        assert_eq!(ring.reclaim_completed(64), 1);
        assert_eq!(ring.submissions_completed(), 1);
        assert_eq!(ring.in_flight_descs(), 7);
        assert_eq!(chunks.chunk_refcnt(chunk_id), 1);
        assert_eq!(bounce.free_count(), 63); // hdr_slot returned, hdr_slot_b still in flight

        // HW marks second RS sentinel (desc 12) done -> reclaims packet 2 & recycles chunk!
        ring.mark_simulated_done(12);
        assert_eq!(ring.reclaim_completed(64), 1);
        assert_eq!(ring.submissions_completed(), 2);
        assert_eq!(ring.in_flight_descs(), 0);
        assert_eq!(chunks.chunk_refcnt(chunk_id), 0);
        assert_eq!(chunks.free_count(), 16);
        assert_eq!(bounce.free_count(), 64);
    }

    #[test]
    fn tx_ring_enforces_min_pkt_padding_max_8_segs_rs_batching_and_ring_full() {
        let (mut ring, bounce, chunks, bar) = test_tx_ring(64, 128, 2048, 16, 64 * 1024);

        // 1. Short packet (< 17 B) must be zero-padded to IAVF_TX_MIN_PKT_LEN (17 B).
        let mut slot = bounce.acquire_in_place_slot().unwrap();
        let slot_idx = slot.slot_idx();
        slot.as_mut_slice_len(64).fill(0xFF); // dirty bytes to verify zero-pad!
        slot.as_mut_slice_len(10)
            .copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        ring.submit_in_place_scalar(slot, 10, TxOffload::none())
            .unwrap();
        let d0 = ring.desc_at(0);
        assert_eq!(d0.data_buf_size(), IAVF_TX_MIN_PKT_LEN as u16);
        assert_ne!(d0.data_cmd() & TX_DESC_CMD_EOP, 0);
        assert_ne!(d0.data_cmd() & TX_DESC_CMD_ICRC, 0);
        let padded = unsafe { bounce.slot_bytes(slot_idx, IAVF_TX_MIN_PKT_LEN) };
        assert_eq!(&padded[..10], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(&padded[10..17], &[0u8; 7]);

        // 2. TooManySegments: 1 header + 8 chunk parts = 9 data descs (> 8 limit) rejected cleanly.
        let mut src = chunks.source();
        let mut chunk = src.allocate().unwrap();
        chunk.append(&[0x42u8; 512]);
        let eight_parts = [
            TxPart::Chunk(ChunkSlice::new(&chunk, 0..64).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 64..128).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 128..192).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 192..256).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 256..320).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 320..384).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 384..448).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 448..512).unwrap()),
        ];
        let hdr_idx = bounce.copy_in(&[0u8; 54]).unwrap();
        assert_eq!(
            ring.submit_zero_copy_scalar(hdr_idx, 54, &eight_parts, TxOffload::none()),
            Err(TxSubmitError::TooManySegments)
        );
        // Nothing submitted, chunk refcnt untouched, bounce slot still owned by caller!
        assert_eq!(chunks.chunk_refcnt(chunk.token() as u32), 1);
        bounce.release_slot(hdr_idx);

        // 3. Fill ring to capacity (63 descs total; 1 already in flight -> 62 more)
        //    verifying batched RS at desc 31 (rs_thresh = 32) and RingFull on 64th!
        for _ in 0..62 {
            ring.submit_in_place_with(64, |buf| {
                buf.fill(0x11);
                Ok(TxOffload::none())
            })
            .unwrap();
        }
        assert_eq!(ring.in_flight_descs(), 63);
        assert_eq!(ring.free_descs(), 0);
        // Desc 31 had RS set automatically on threshold!
        assert_ne!(ring.desc_at(31).data_cmd() & TX_DESC_CMD_RS, 0);
        // Desc 30 did NOT have RS set.
        assert_eq!(ring.desc_at(30).data_cmd() & TX_DESC_CMD_RS, 0);

        // 64th submit must return RingFull WITHOUT invoking `write`!
        let mut invoked = false;
        assert_eq!(
            ring.submit_in_place_with(64, |_| {
                invoked = true;
                Ok(TxOffload::none())
            }),
            Err(TxSubmitError::RingFull)
        );
        assert!(!invoked);
        assert_eq!(ring.stats.tx_nombuf, 1);

        // Flush doorbell: patches RS onto trailing desc 62 and writes QTX_TAIL = 63.
        assert_eq!(ring.ring_doorbell(&bar, 0), 63);
        assert_eq!(bar.read32(regs::qtx_tail(0)), 63);
        assert_ne!(ring.desc_at(62).data_cmd() & TX_DESC_CMD_RS, 0);

        // Mark all RS sentinels done and test budgeted reclaim (e.g. budget = 10, then rest).
        assert_eq!(ring.complete_all_simulated_rs(), 2);
        assert_eq!(ring.reclaim_completed(10), 10);
        assert_eq!(ring.submissions_completed(), 10);
        assert_eq!(ring.reclaim_completed(64), 53);
        assert_eq!(ring.submissions_completed(), 63);
        assert_eq!(ring.in_flight_descs(), 0);
        assert_eq!(bounce.free_count(), 128);

        // Verify wrap-around submission & reclaim across ring boundary (idx 63 -> 0..).
        for _ in 0..8 {
            ring.submit_copy_scalar(&[0x22u8; 128], TxOffload::none())
                .unwrap();
        }
        assert_eq!(ring.next_to_use(), 7);
        assert_eq!(ring.ring_doorbell(&bar, 0), 8);
        assert_eq!(bar.read32(regs::qtx_tail(0)), 7);
        assert_eq!(ring.complete_all_simulated_rs(), 1);
        assert_eq!(ring.reclaim_completed(64), 8);
        assert_eq!(ring.submissions_completed(), 71);
        assert_eq!(ring.in_flight_descs(), 0);
        assert_eq!(bounce.free_count(), 128);
    }

    #[test]
    fn tx_bounce_pool_recommended_size_and_in_place_drop_releases_slot() {
        assert_eq!(TxBouncePool::recommended_buf_size(1500), 2048);
        assert_eq!(TxBouncePool::recommended_buf_size(9000), 9088);
        assert_eq!(TxBouncePool::recommended_buf_size(9000) % 64, 0);

        let alloc = IovaAllocator::new();
        let pool =
            TxBouncePool::allocate_unmapped(4, 2048, HugepagePolicy::RegularOnly, &alloc).unwrap();
        assert_eq!(pool.free_count(), 4);
        {
            let mut slot = pool.acquire_in_place_slot().unwrap();
            assert_eq!(pool.free_count(), 3);
            slot.as_mut_slice_len(16).fill(0xAB);
            // Drop without submitting -> automatically returned!
        }
        assert_eq!(pool.free_count(), 4);
    }

    #[test]
    fn rx_ring_wraparound_batched_refill_oversize_scatter_and_legacy_profile() {
        use crate::desc::{
            LegacyRxWriteback, RX_LEGACY_FLTSTAT_RSS_HASH, RX_LEGACY_FLTSTAT_SHIFT,
            RX_LEGACY_PKT_LEN_SHIFT, RX_LEGACY_STAT_DD, RX_LEGACY_STAT_EOF, RX_LEGACY_STAT_FLM,
            RX_LEGACY_STAT_L3L4P,
        };

        // 1. Wrap-around across 200 packets on a 64-desc Legacy32B ring with batched refill.
        let (mut ring, pool, bar) = test_rx_ring(64, 128, 2048, RxDescProfile::Legacy32B);
        assert_eq!(ring.refill_and_ring_doorbell(&bar, 0), 63);
        let mut rx_idx = 0u16;
        for seq in 0..200u32 {
            let (slot_idx, desc) = ring.posted_desc_at(rx_idx);
            assert_eq!(desc.read_hdr_addr(), 0);
            let len = 64 + (seq % 128) as u16;
            unsafe {
                pool.slot_bytes_mut(slot_idx, usize::from(len))
                    .fill((seq & 0xFF) as u8);
            }
            let qw1 = RX_LEGACY_STAT_DD
                | RX_LEGACY_STAT_EOF
                | RX_LEGACY_STAT_L3L4P
                | RX_LEGACY_STAT_FLM
                | (RX_LEGACY_FLTSTAT_RSS_HASH << RX_LEGACY_FLTSTAT_SHIFT)
                | (u64::from(len) << RX_LEGACY_PKT_LEN_SHIFT);
            ring.write_simulated_wb(
                rx_idx,
                RxDesc::from_legacy_wb(LegacyRxWriteback {
                    rss_hash: 0x1000 + seq,
                    status_error_len: qw1,
                    fd_id: seq + 1,
                    ..Default::default()
                }),
            );
            let comp = ring.poll_one().expect("legacy packet");
            assert_eq!(comp.len(), usize::from(len));
            assert_eq!(comp.meta().rss_hash, Some(0x1000 + seq));
            assert_eq!(comp.meta().flow_mark, seq + 1);
            assert_eq!(comp.meta().l4_checksum, RxChecksum::Good);
            ring.release_completion(comp);
            let _ = ring.maybe_refill_and_ring_doorbell(&bar, 0, DEFAULT_RX_REFILL_THRESH);
            rx_idx = (rx_idx + 1) & 63;
        }
        assert_eq!(ring.stats.packets, 200);
        drop(ring);
        assert_eq!(pool.free_count(), 128);

        // 2. Oversize scatter chain (> 65_535 B: 5 x 16_256 = 81_280 B) across split polls drops cleanly with 0 leaks.
        let (mut ring, pool, bar) =
            test_rx_ring(64, 128, MAX_RX_BUF_SIZE, RxDescProfile::FlexCommsOvs1);
        assert_eq!(ring.refill_and_ring_doorbell(&bar, 0), 63);
        for i in 0..3u16 {
            ring.write_simulated_wb(
                i,
                RxDesc::from_flex_wb(FlexRxWriteback {
                    pkt_len: MAX_RX_BUF_SIZE,
                    status_error0: RX_FLEX_STAT0_DD, // EOF=0
                    ..Default::default()
                }),
            );
        }
        // First poll consumes first 3 segments, recycles their slots, waits for remaining segments.
        assert!(ring.poll_one().is_none());
        assert_eq!(pool.free_count(), 128 - 63 + 3);
        for i in 3..5u16 {
            let eof = if i == 4 { RX_FLEX_STAT0_EOF } else { 0 };
            ring.write_simulated_wb(
                i,
                RxDesc::from_flex_wb(FlexRxWriteback {
                    pkt_len: MAX_RX_BUF_SIZE,
                    status_error0: RX_FLEX_STAT0_DD | eof,
                    ..Default::default()
                }),
            );
        }
        assert!(ring.poll_one().is_none());
        assert_eq!(ring.stats.error_descs, 1);
        assert_eq!(ring.stats.packets, 0);
        assert_eq!(pool.free_count(), 128 - 63 + 5);
        drop(ring);
        assert_eq!(pool.free_count(), 128);
    }

    #[test]
    fn tx_ring_zero_copy_scalar_copy_tso_drop_cleanup_and_cross_thread_chunk_release() {
        use ntcp_io::{Payload, PayloadSlice};

        let (mut ring, bounce, chunks, bar) = test_tx_ring(64, 32, 2048, 8, 64 * 1024);
        let mut src = chunks.source();
        let mut chunk = src.allocate().unwrap();
        let chunk_id = chunk.token() as u32;
        chunk.append(&[0x33u8; 4096]);

        // 1. Zero-copy scalar with IPv4+TCP offload.
        let hdr_idx = bounce.copy_in(&make_ipv4_tcp_hdr(54 + 4096)).unwrap();
        let offload = TxOffload::ipv4_tcp(14, 20, 20, true, true);
        let parts = [TxPart::Chunk(ChunkSlice::new(&chunk, 0..4096).unwrap())];
        ring.submit_zero_copy_scalar(hdr_idx, 54, &parts, offload)
            .unwrap();
        assert_eq!(ring.in_flight_descs(), 2);
        assert_eq!(ring.desc_at(0).data_buf_size(), 54);
        assert_eq!(ring.desc_at(1).data_buf_size(), 4096);
        assert_eq!(
            ring.desc_at(1).data_cmd(),
            TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | TX_DESC_CMD_IIPT_IPV4_CSUM | TX_DESC_CMD_L4T_TCP
        );

        // 2. Reject foreign heap TxChunk and TxPart::Shared cleanly.
        let mut heap_chunk = TxChunk::heap(256);
        heap_chunk.append(&[0x99; 64]);
        let shared = Payload::from_vec(vec![0x77; 64]);
        let tmp_hdr = bounce.copy_in(&[0u8; 54]).unwrap();
        assert_eq!(
            ring.submit_zero_copy_scalar(
                tmp_hdr,
                54,
                &[TxPart::Chunk(ChunkSlice::new(&heap_chunk, 0..64).unwrap())],
                TxOffload::none()
            ),
            Err(TxSubmitError::InvalidInput)
        );
        assert_eq!(
            ring.submit_zero_copy_scalar(
                tmp_hdr,
                54,
                &[TxPart::Shared(PayloadSlice::new(&shared, 0..64).unwrap())],
                TxOffload::none()
            ),
            Err(TxSubmitError::InvalidInput)
        );
        bounce.release_slot(tmp_hdr);

        // 3. Contiguous 64 KiB TSO aggregate via `submit_copy_tso`: 1 CTX + 5 Data descs.
        let mut agg = make_ipv4_tcp_hdr(65_535);
        agg.resize(65_535, 0xCC);
        ring.submit_copy_tso(&agg, 1448).unwrap();
        assert_eq!(ring.in_flight_descs(), 2 + 1 + 5);
        assert_eq!(ring.stats.tso_packets, 1);
        // Invalid MSS rejected before touching chunk pool.
        let free_before = chunks.free_count();
        assert_eq!(
            ring.submit_copy_tso(&agg, 100),
            Err(TxSubmitError::InvalidInput)
        );
        assert_eq!(chunks.free_count(), free_before);

        // 4. Owned chunk submission (`TxHold::Chunk`).
        let mut owned = src.allocate().unwrap();
        owned.append(&[0xABu8; 1024]);
        ring.submit_owned_chunk_scalar(owned, 0, 1024, TxOffload::none())
            .unwrap();
        assert_eq!(ring.ring_doorbell(&bar, 0), 3);

        // 5. Drop TxRing while all 3 packets are still in flight -> all bounce & chunk refs released!
        drop(ring);
        assert_eq!(bounce.free_count(), 32);
        assert_eq!(chunks.chunk_refcnt(chunk_id), 1); // only `chunk` remains alive
        assert_eq!(chunks.free_count(), 7);

        // 6. Drop `chunks` pool handle BEFORE dropping `chunk` on another thread (drop-after-pool-drop safety!).
        let pool_check = Arc::clone(&chunks);
        drop(chunks);
        std::thread::spawn(move || {
            assert_eq!(chunk.len(), 4096);
            drop(chunk);
        })
        .join()
        .unwrap();
        assert_eq!(pool_check.free_count(), 8);
    }
}
