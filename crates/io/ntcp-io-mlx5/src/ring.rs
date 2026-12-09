//! Pure-Rust, hardware-faithful ConnectX data-plane ring state machines:
//!
//! - [`CqRing`]: 64 B / 128 B Completion Queue poller with owner-bit phase
//!   tracking, error CQE reporting, and Basic CQE compression unpacking.
//! - [`RegularRxPool`] / [`RegularRqRing`]: fixed-slot Regular RQ with
//!   lock-free single-frame return (`RxFrameVtable`), zero HOL chunk pinning,
//!   and drop-after-queue-drop memory safety.
//! - [`MprqPool`] / [`MprqRing`]: Striding RQ (MPRQ) supporting contiguous
//!   multi-stride hardware LRO packets, filler CQEs, per-chunk atomic
//!   refcounting, and drop-after-queue-drop safety.
//! - [`Mlx5ChunkPool`] / [`Mlx5ChunkSource`]: pre-registered MR slab
//!   implementing [`ntcp_io::TxChunkSource`] for zero-copy TX DMA SGEs, plus
//!   [`TxBouncePool`] for caller `&[u8]` frames exceeding `tx_inline_max`.
//! - [`SqRing`]: 64 B WQEBB circular Send Queue with wrap-around, inline
//!   packets, eMPW coalescing (including direct in-place writable inline
//!   slices), LSO/TSO, Wait-on-Time scheduled TX (fail-closed when
//!   unsupported), BlueFlame/UAR doorbells, and TX `wqe_counter` completion
//!   advancement (`TxCompletion::Counter`).

use crate::{
    RxQueueStats, TX_STAGE_LEN, TxQueueStats,
    cqe::{
        CqeDecompressor, ErrCqeInfo, MLX5_CQE_INIT_OP_OWN, RxCqeInfo, TxCqeInfo,
        apply_lro_header_fixup, cqe64_ptr_at,
    },
    mem::{AlignedRegion, HugepagePolicy},
    prm::{CqeSize, InlineMode, MiniCqeResFormat},
    wqe::{
        DS_SIZE, MAX_WQE_DS, MLX5_OPC_MOD_WAIT_TIME, MLX5_OPCODE_ENHANCED_MPSW, MLX5_OPCODE_LSO,
        MLX5_OPCODE_SEND, MLX5_OPCODE_WAIT, MLX5_WQE_CTRL_CQ_UPDATE, WQEBB_SIZE, WqeCtrlSeg,
        WqeDataSeg, WqeEthSeg, WqeInlineHeader, WqeWaitSeg, ds_to_wqebbs, eth_seg_ds_count,
        inline_seg_ds_count, ring_blueflame, write_circular, write_cq_dbr, write_rq_dbr,
        write_sq_dbr, zero_circular,
    },
};
use ntcp_io::{
    Payload, RX_BURST_MAX, RxFrame, RxFrameVtable, TcpSegmentationError, TransmitError, TxChunk,
    TxChunkSource, TxChunkVtable, TxOutcome,
};
use std::{
    cell::UnsafeCell,
    io,
    num::NonZeroU16,
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering, fence},
};

// ---------------------------------------------------------------------------
// Lock-Free Bounded Vyukov MPMC Index Ring
// ---------------------------------------------------------------------------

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

    /// Pre-populate indices `0..count`.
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

// ---------------------------------------------------------------------------
// 1. Completion Queue Ring (`CqRing`)
// ---------------------------------------------------------------------------

/// Pure-Rust ConnectX Completion Queue state machine supporting both 64 B and
/// 128 B CQEs, owner-bit phase flip across arbitrary wrap-arounds, error CQEs,
/// and Basic CQE compression unpacking.
pub struct CqRing {
    buf: *mut u8,
    dbr: *mut u32,
    log_cq_size: u8,
    cqe_size: CqeSize,
    mini_format: MiniCqeResFormat,
    ci: u32,
    decomp: CqeDecompressor,
}

// SAFETY: `CqRing` is owned exclusively by one queue thread; raw pointers
// reference DMA ring and doorbell memory kept alive by the queue owner.
unsafe impl Send for CqRing {}

impl CqRing {
    /// Initialize a CQ ring over caller-owned zeroed DMA memory, stamping every
    /// slot's `op_own` byte to `MLX5_CQE_INIT_OP_OWN` (`0xf1`, invalid + owner=1).
    ///
    /// # Safety
    /// - `buf` must point to at least `(1 << log_cq_size) * cqe_size.bytes()`
    ///   bytes of readable/writable memory aligned to `cqe_size.bytes()`.
    /// - `dbr` must point to a valid 4-byte-aligned CQ doorbell record (`>= 8` B).
    /// - Both pointers must remain valid for the lifetime of this [`CqRing`].
    pub unsafe fn new(
        buf: *mut u8,
        dbr: *mut u32,
        log_cq_size: u8,
        cqe_size: CqeSize,
        mini_format: MiniCqeResFormat,
    ) -> Self {
        assert!((1..=24).contains(&log_cq_size));
        let count = 1usize << log_cq_size;
        for slot in 0..count {
            // SAFETY: `slot < count` is within `buf`.
            unsafe {
                let cqe = cqe64_ptr_at(buf, slot, cqe_size);
                ptr::write_volatile(&mut (*cqe).op_own, MLX5_CQE_INIT_OP_OWN);
            }
        }
        Self {
            buf,
            dbr,
            log_cq_size,
            cqe_size,
            mini_format,
            ci: 0,
            decomp: CqeDecompressor::default(),
        }
    }

    #[inline]
    pub fn ci(&self) -> u32 {
        self.ci
    }

    #[inline]
    pub fn size(&self) -> usize {
        1usize << self.log_cq_size
    }

    #[inline]
    pub fn log_cq_size(&self) -> u8 {
        self.log_cq_size
    }

    #[inline]
    pub fn cqe_size(&self) -> CqeSize {
        self.cqe_size
    }

    /// Poll one RX completion (normal, compressed mini-CQE, or error CQE).
    #[inline]
    pub fn poll_rx(&mut self, is_mprq: bool) -> Option<Result<RxCqeInfo, ErrCqeInfo>> {
        if self.decomp.is_active() {
            // SAFETY: `self.buf` is valid for `1 << log_cq_size` slots.
            let info = unsafe {
                self.decomp.next_entry(
                    self.buf,
                    &mut self.ci,
                    self.log_cq_size,
                    self.cqe_size,
                    self.mini_format,
                    is_mprq,
                )
            };
            return Some(Ok(info));
        }

        let mask = (1usize << self.log_cq_size) - 1;
        let slot = (self.ci as usize) & mask;
        // SAFETY: `slot` is masked into CQ bounds.
        let cqe = unsafe { &*cqe64_ptr_at(self.buf, slot, self.cqe_size) };
        if !cqe.is_valid(self.ci, self.log_cq_size) {
            return None;
        }
        if cqe.is_error() {
            let err = cqe.decode_error();
            self.ci = self.ci.wrapping_add(1);
            return Some(Err(err));
        }
        if cqe.is_compressed() {
            // SAFETY: `self.buf` is valid for the CQ ring.
            let info = unsafe {
                self.decomp.start(
                    self.buf,
                    &mut self.ci,
                    self.log_cq_size,
                    self.cqe_size,
                    self.mini_format,
                    is_mprq,
                )
            };
            return Some(Ok(info));
        }

        let info = cqe.decode_rx(is_mprq);
        self.ci = self.ci.wrapping_add(1);
        Some(Ok(info))
    }

    /// Poll one TX completion (normal or error CQE).
    #[inline]
    pub fn poll_tx(&mut self) -> Option<Result<TxCqeInfo, ErrCqeInfo>> {
        let mask = (1usize << self.log_cq_size) - 1;
        let slot = (self.ci as usize) & mask;
        // SAFETY: `slot` is masked into CQ bounds.
        let cqe = unsafe { &*cqe64_ptr_at(self.buf, slot, self.cqe_size) };
        if !cqe.is_valid(self.ci, self.log_cq_size) {
            return None;
        }
        if cqe.is_error() {
            let err = cqe.decode_error();
            self.ci = self.ci.wrapping_add(1);
            return Some(Err(err));
        }
        let info = cqe.decode_tx();
        self.ci = self.ci.wrapping_add(1);
        Some(Ok(info))
    }

    /// Publish the current consumer index `ci` to the hardware CQ doorbell record.
    #[inline]
    pub fn commit_dbr(&self) {
        // SAFETY: `self.dbr` is a valid CQ doorbell record for the ring's lifetime.
        unsafe { write_cq_dbr(self.dbr, self.ci) };
    }
}

// ---------------------------------------------------------------------------
// 2. Regular RX Pool & Cyclic Regular RQ (`RegularRxPool`, `RegularRqRing`)
// ---------------------------------------------------------------------------

struct RegularRxPoolInner {
    region: AlignedRegion,
    lkey: AtomicU32,
    slot_size: u32,
    num_slots: u32,
    free_slots: FreeIndexRing,
    outstanding_frames: AtomicUsize,
    pool_refs: AtomicUsize,
}

impl RegularRxPoolInner {
    #[inline]
    fn slot_ptr(&self, slot_idx: u32) -> *mut u8 {
        debug_assert!(slot_idx < self.num_slots);
        // SAFETY: `slot_idx * slot_size < region.len()`.
        unsafe {
            self.region
                .as_mut_ptr()
                .add((slot_idx as usize) * (self.slot_size as usize))
        }
    }

    #[inline]
    unsafe fn release_ref(ptr: *mut Self) {
        // SAFETY: caller transfers one reference counted in `pool_refs`.
        if unsafe { (*ptr).pool_refs.fetch_sub(1, Ordering::Release) } == 1 {
            fence(Ordering::Acquire);
            // SAFETY: last reference dropped; reconstruct Box and unmap region.
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}

/// Vtable used by [`RxFrame`]s borrowed from a [`RegularRxPool`].
/// `context` is `*mut RegularRxPoolInner`; `token` is `slot_idx as usize`.
pub static REGULAR_RX_FRAME_VTABLE: RxFrameVtable = RxFrameVtable {
    release: release_regular_rx_frame,
};

// SAFETY (caller): `context` is a live `RegularRxPoolInner` reference minted
// by `RegularRxPool::into_rx_frame`, and `token` is its exclusively owned slot.
unsafe fn release_regular_rx_frame(context: *mut (), token: usize) {
    let inner_ptr = context.cast::<RegularRxPoolInner>();
    // SAFETY: `pool_refs >= 1` until `release_ref` below.
    let inner = unsafe { &*inner_ptr };
    let pushed = inner.free_slots.try_push(token as u32);
    debug_assert!(pushed, "RegularRxPool free ring overflow on frame release");
    inner.outstanding_frames.fetch_sub(1, Ordering::Relaxed);
    // SAFETY: releases this frame's reference on the backing slab.
    unsafe { RegularRxPoolInner::release_ref(inner_ptr) };
}

/// Fixed-slot RX buffer slab with lock-free single-frame exact return.
///
/// Dropping a borrowed [`RxFrame`] immediately returns its exact slot to the
/// lock-free free stack from any thread, even after the [`RegularRqRing`] and
/// [`RegularRxPool`] handle have been dropped.
pub struct RegularRxPool {
    inner: NonNull<RegularRxPoolInner>,
}

// SAFETY: `RegularRxPoolInner` is fully synchronized via atomics / lock-free ring.
unsafe impl Send for RegularRxPool {}
unsafe impl Sync for RegularRxPool {}

impl RegularRxPool {
    /// Allocate a fixed-slot RX buffer slab (`num_slots * slot_size` bytes).
    pub fn new(
        num_slots: u32,
        slot_size: u32,
        lkey: u32,
        policy: HugepagePolicy,
    ) -> io::Result<Self> {
        if num_slots == 0 || slot_size < 64 || !slot_size.is_multiple_of(64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid RegularRxPool geometry",
            ));
        }
        let total_bytes = (num_slots as usize)
            .checked_mul(slot_size as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "RX slab overflow"))?;
        let region = AlignedRegion::allocate(total_bytes, policy)?;
        let free_slots = FreeIndexRing::new(num_slots as usize);
        free_slots.populate_range(num_slots);
        let boxed = Box::new(RegularRxPoolInner {
            region,
            lkey: AtomicU32::new(lkey),
            slot_size,
            num_slots,
            free_slots,
            outstanding_frames: AtomicUsize::new(0),
            pool_refs: AtomicUsize::new(1),
        });
        Ok(Self {
            inner: NonNull::from(Box::leak(boxed)),
        })
    }

    /// Update the MR `lkey` after `ibv_reg_mr` registers [`Self::region`].
    pub fn set_lkey(&self, lkey: u32) {
        // SAFETY: `self` holds a live `pool_refs` reference; `lkey` is atomic.
        unsafe {
            self.inner.as_ref().lkey.store(lkey, Ordering::Release);
        }
    }

    #[inline]
    pub fn region(&self) -> &AlignedRegion {
        // SAFETY: `self` holds a live `pool_refs` reference.
        unsafe { &self.inner.as_ref().region }
    }

    #[inline]
    pub fn lkey(&self) -> u32 {
        unsafe { self.inner.as_ref().lkey.load(Ordering::Acquire) }
    }

    #[inline]
    pub fn slot_size(&self) -> u32 {
        unsafe { self.inner.as_ref().slot_size }
    }

    #[inline]
    pub fn num_slots(&self) -> u32 {
        unsafe { self.inner.as_ref().num_slots }
    }

    #[inline]
    pub fn outstanding_frames(&self) -> usize {
        unsafe {
            self.inner
                .as_ref()
                .outstanding_frames
                .load(Ordering::Relaxed)
        }
    }

    #[inline]
    pub fn free_count(&self) -> usize {
        unsafe { self.inner.as_ref().free_slots.approx_len() }
    }

    #[inline]
    pub fn try_alloc_slot(&self) -> Option<u32> {
        unsafe { self.inner.as_ref().free_slots.try_pop() }
    }

    #[inline]
    pub fn release_slot(&self, slot_idx: u32) {
        let inner = unsafe { self.inner.as_ref() };
        let ok = inner.free_slots.try_push(slot_idx);
        debug_assert!(ok, "RegularRxPool double-release of slot {slot_idx}");
    }

    #[inline]
    pub fn slot_addr(&self, slot_idx: u32) -> u64 {
        let inner = unsafe { self.inner.as_ref() };
        inner.slot_ptr(slot_idx) as usize as u64
    }

    /// Immutable byte slice covering `len` bytes of a completed slot.
    ///
    /// # Safety
    /// Caller must own `slot_idx` exclusively (hardware has completed DMA write
    /// and slot has not been released back to `free_slots`).
    #[inline]
    pub unsafe fn slot_bytes(&self, slot_idx: u32, len: usize) -> &[u8] {
        let inner = unsafe { self.inner.as_ref() };
        debug_assert!(len <= inner.slot_size as usize);
        unsafe { slice::from_raw_parts(inner.slot_ptr(slot_idx), len) }
    }

    /// Mutable byte slice for offline test hardware simulation.
    ///
    /// # Safety
    /// Caller must guarantee exclusive access to `slot_idx`.
    #[inline]
    pub unsafe fn slot_bytes_mut(&mut self, slot_idx: u32, len: usize) -> &mut [u8] {
        let inner = unsafe { self.inner.as_ref() };
        debug_assert!(len <= inner.slot_size as usize);
        unsafe { slice::from_raw_parts_mut(inner.slot_ptr(slot_idx), len) }
    }

    /// Promote a completed slot into an owned [`RxFrame`] backed directly by
    /// this pool's DMA memory (zero copy).
    ///
    /// # Safety
    /// Hardware must have finished writing `len` bytes to `slot_idx`, and
    /// caller transfers exclusive ownership of `slot_idx` to the returned frame.
    pub unsafe fn into_rx_frame(&self, slot_idx: u32, len: u32) -> RxFrame {
        let inner = unsafe { self.inner.as_ref() };
        debug_assert!(len <= inner.slot_size);
        inner.pool_refs.fetch_add(1, Ordering::Relaxed);
        inner.outstanding_frames.fetch_add(1, Ordering::Relaxed);
        let data = NonNull::new(inner.slot_ptr(slot_idx)).expect("non-null mmap slot");
        // SAFETY: `data..data + len` is initialized by NIC DMA and remains
        // immutable until `REGULAR_RX_FRAME_VTABLE::release` returns `slot_idx`.
        unsafe {
            RxFrame::from_raw_parts(
                data,
                len,
                inner.slot_size,
                &REGULAR_RX_FRAME_VTABLE,
                self.inner.as_ptr().cast(),
                slot_idx as usize,
            )
        }
    }
}

impl Drop for RegularRxPool {
    fn drop(&mut self) {
        // SAFETY: releases the pool handle's own reference; backing memory stays
        // alive until all borrowed `RxFrame`s drop.
        unsafe { RegularRxPoolInner::release_ref(self.inner.as_ptr()) };
    }
}

/// Completed packet slot popped from [`RegularRqRing`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegularRxCompletion {
    pub slot_idx: u32,
    pub len: u32,
    pub cqe: RxCqeInfo,
}

/// Cyclic Regular Receive Queue (16-byte `WqeDataSeg` entries).
pub struct RegularRqRing {
    rq_buf: *mut u8,
    dbr: *mut u32,
    rq_size: u16,
    pi: u16,
    ci: u16,
    sw_slots: Box<[u32]>,
    pool: RegularRxPool,
    pub stats: RxQueueStats,
}

// SAFETY: owned exclusively by one RX queue thread; backing buffers are owned
// by `pool` or kept alive by the parent queue owner.
unsafe impl Send for RegularRqRing {}

impl RegularRqRing {
    /// Construct a new cyclic Regular RQ ring over `rq_buf` (`rq_size * 16` B).
    ///
    /// # Safety
    /// `rq_buf` must be valid for `rq_size as usize * 16` bytes and `dbr` valid
    /// for 8 bytes for the lifetime of this ring.
    pub unsafe fn new(rq_buf: *mut u8, dbr: *mut u32, rq_size: u16, pool: RegularRxPool) -> Self {
        assert!(rq_size >= 2 && rq_size.is_power_of_two());
        let sw_slots = vec![u32::MAX; usize::from(rq_size)].into_boxed_slice();
        // SAFETY: `dbr` is valid for 8 bytes; reset RQ doorbell counter cleanly.
        unsafe { write_rq_dbr(dbr, 0) };
        Self {
            rq_buf,
            dbr,
            rq_size,
            pi: 0,
            ci: 0,
            sw_slots,
            pool,
            stats: RxQueueStats::default(),
        }
    }

    #[inline]
    pub fn pool(&self) -> &RegularRxPool {
        &self.pool
    }

    #[inline]
    pub fn pool_mut(&mut self) -> &mut RegularRxPool {
        &mut self.pool
    }

    #[inline]
    pub fn pi(&self) -> u16 {
        self.pi
    }

    #[inline]
    pub fn ci(&self) -> u16 {
        self.ci
    }

    #[inline]
    pub fn posted_count(&self) -> usize {
        usize::from(self.pi.wrapping_sub(self.ci))
    }

    #[inline]
    pub fn rq_size(&self) -> u16 {
        self.rq_size
    }

    #[inline]
    pub fn rx_frame_truesize(&self) -> u32 {
        self.pool.slot_size()
    }

    #[inline]
    pub fn completion_ptr(&self, comp: RegularRxCompletion) -> *const u8 {
        self.pool.slot_addr(comp.slot_idx) as usize as *const u8
    }

    #[inline]
    pub fn rx_frame_budget(&self) -> usize {
        (self.pool.num_slots() as usize)
            .saturating_sub(usize::from(self.rq_size))
            .saturating_sub(RX_BURST_MAX)
    }

    #[inline]
    pub fn rx_frames_outstanding(&self) -> usize {
        self.pool.outstanding_frames()
    }

    /// Post up to `max` free slots from [`RegularRxPool`] to the hardware RQ
    /// ring and ring the RQ doorbell record.
    pub fn refill(&mut self, max: usize) -> usize {
        let free_wqes = usize::from(self.rq_size).saturating_sub(self.posted_count());
        let target = free_wqes.min(max);
        if target == 0 {
            return 0;
        }
        let mask = usize::from(self.rq_size) - 1;
        let lkey = self.pool.lkey();
        let slot_size = self.pool.slot_size();
        let mut posted = 0usize;

        while posted < target {
            let Some(slot_idx) = self.pool.try_alloc_slot() else {
                self.stats.rx_nombuf += 1;
                break;
            };
            let wqe_idx = usize::from(self.pi) & mask;
            let dseg = WqeDataSeg::new(slot_size, lkey, self.pool.slot_addr(slot_idx));
            // SAFETY: `wqe_idx < rq_size`, each cyclic Regular RQ WQE is 16 bytes.
            unsafe {
                ptr::write(
                    self.rq_buf.add(wqe_idx * DS_SIZE).cast::<WqeDataSeg>(),
                    dseg,
                );
            }
            self.sw_slots[wqe_idx] = slot_idx;
            self.pi = self.pi.wrapping_add(1);
            posted += 1;
        }

        if posted > 0 {
            self.stats.reposted_wqes += posted as u64;
            // SAFETY: `self.dbr` is valid for the lifetime of this ring.
            unsafe { write_rq_dbr(self.dbr, self.pi) };
        }
        posted
    }

    /// Consume one decoded RX CQE from the Regular RQ.
    pub fn complete(&mut self, cqe: RxCqeInfo) -> RegularRxCompletion {
        let mask = usize::from(self.rq_size) - 1;
        let wqe_idx = usize::from(cqe.wqe_counter) & mask;
        let slot_idx = self.sw_slots[wqe_idx];
        debug_assert_ne!(slot_idx, u32::MAX, "completing unposted RQ slot {wqe_idx}");
        self.sw_slots[wqe_idx] = u32::MAX;
        self.ci = self.ci.wrapping_add(1);

        let len = cqe.byte_cnt.min(self.pool.slot_size());
        self.stats.packets += 1;
        self.stats.bytes += u64::from(len);
        if cqe.from_compressed {
            self.stats.compressed_cqes += 1;
        }
        if cqe.l3_ok {
            self.stats.csum_l3_good += 1;
        }
        if cqe.l4_ok {
            self.stats.csum_l4_good += 1;
        }
        RegularRxCompletion { slot_idx, len, cqe }
    }

    /// Promote a completed slot to an owned [`RxFrame`].
    ///
    /// # Safety
    /// `comp` must come from [`Self::complete`] and not have been released or
    /// promoted already.
    #[inline]
    pub unsafe fn promote_to_frame(&self, comp: RegularRxCompletion) -> RxFrame {
        // SAFETY: caller transfers exclusive ownership of `comp.slot_idx`.
        unsafe { self.pool.into_rx_frame(comp.slot_idx, comp.len) }
    }

    /// Synchronously return a completed slot back to the pool (zero allocation).
    #[inline]
    pub fn release_completion(&self, comp: RegularRxCompletion) {
        self.pool.release_slot(comp.slot_idx);
    }

    /// Inspect the WQE posted at `wqe_idx` (for offline hardware simulation).
    pub fn posted_wqe_at(&self, wqe_idx: u16) -> (u32, WqeDataSeg) {
        let idx = usize::from(wqe_idx) & (usize::from(self.rq_size) - 1);
        // SAFETY: `idx < rq_size`.
        let dseg = unsafe { ptr::read(self.rq_buf.add(idx * DS_SIZE).cast::<WqeDataSeg>()) };
        (self.sw_slots[idx], dseg)
    }
}

impl Drop for RegularRqRing {
    fn drop(&mut self) {
        // Return all still-posted RQ slots to the pool cleanly.
        let mask = usize::from(self.rq_size) - 1;
        while self.ci != self.pi {
            let idx = usize::from(self.ci) & mask;
            let slot_idx = self.sw_slots[idx];
            if slot_idx != u32::MAX {
                self.sw_slots[idx] = u32::MAX;
                self.pool.release_slot(slot_idx);
            }
            self.ci = self.ci.wrapping_add(1);
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Striding RQ (MPRQ) Pool & Ring (`MprqPool`, `MprqRing`)
// ---------------------------------------------------------------------------

struct MprqPoolInner {
    region: AlignedRegion,
    lkey: AtomicU32,
    stride_bytes: u32,
    strides_per_wqe: u32,
    chunk_bytes: usize,
    num_chunks: u32,
    chunk_refs: Box<[AtomicU32]>,
    free_chunks: FreeIndexRing,
    outstanding_frames: AtomicUsize,
    pool_refs: AtomicUsize,
}

impl MprqPoolInner {
    #[inline]
    fn chunk_ptr(&self, chunk_idx: u32) -> *mut u8 {
        debug_assert!(chunk_idx < self.num_chunks);
        // SAFETY: `chunk_idx * chunk_bytes < region.len()`.
        unsafe {
            self.region
                .as_mut_ptr()
                .add((chunk_idx as usize) * self.chunk_bytes)
        }
    }

    #[inline]
    fn release_chunk_ref(&self, chunk_idx: u32) {
        let prev = self.chunk_refs[chunk_idx as usize].fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev >= 1, "MprqPool chunk {chunk_idx} refcount underflow");
        if prev == 1 {
            let ok = self.free_chunks.try_push(chunk_idx);
            debug_assert!(ok, "MprqPool free_chunks overflow");
        }
    }

    #[inline]
    unsafe fn release_pool_ref(ptr: *mut Self) {
        // SAFETY: caller transfers one reference counted in `pool_refs`.
        if unsafe { (*ptr).pool_refs.fetch_sub(1, Ordering::Release) } == 1 {
            fence(Ordering::Acquire);
            // SAFETY: last reference dropped; reconstruct Box and unmap slab.
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}

/// Vtable used by [`RxFrame`]s borrowed from a Striding RQ [`MprqPool`].
/// `context` is `*mut MprqPoolInner`; `token` is `chunk_idx as usize`.
pub static MPRQ_RX_FRAME_VTABLE: RxFrameVtable = RxFrameVtable {
    release: release_mprq_rx_frame,
};

// SAFETY (caller): `context` is a live `MprqPoolInner` reference minted by
// `MprqPool::into_rx_frame`, and `token` is the chunk holding this frame.
unsafe fn release_mprq_rx_frame(context: *mut (), token: usize) {
    let inner_ptr = context.cast::<MprqPoolInner>();
    // SAFETY: `pool_refs >= 1` until `release_pool_ref` below.
    let inner = unsafe { &*inner_ptr };
    inner.release_chunk_ref(token as u32);
    inner.outstanding_frames.fetch_sub(1, Ordering::Relaxed);
    // SAFETY: releases this frame's reference on the backing slab.
    unsafe { MprqPoolInner::release_pool_ref(inner_ptr) };
}

/// Contiguous multi-stride MPRQ buffer pool with per-chunk atomic refcounting.
///
/// Each chunk holds `2^log_num_strides` contiguous strides of
/// `2^log_stride_bytes` bytes so multi-stride hardware TCP LRO frames occupy
/// one contiguous virtual memory range. A chunk is returned to `free_chunks`
/// for RQ reposting as soon as the RQ finishes consuming its strides AND all
/// borrowed [`RxFrame`]s referencing it have dropped.
pub struct MprqPool {
    inner: NonNull<MprqPoolInner>,
}

// SAFETY: `MprqPoolInner` is synchronized via atomics and lock-free `FreeIndexRing`.
unsafe impl Send for MprqPool {}
unsafe impl Sync for MprqPool {}

impl MprqPool {
    pub fn new(
        num_chunks: u32,
        log_stride_bytes: u8,
        log_num_strides: u8,
        lkey: u32,
        policy: HugepagePolicy,
    ) -> io::Result<Self> {
        if num_chunks == 0
            || !(6..=13).contains(&log_stride_bytes)
            || !(3..=16).contains(&log_num_strides)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid MprqPool geometry",
            ));
        }
        let stride_bytes = 1u32 << log_stride_bytes;
        let strides_per_wqe = 1u32 << log_num_strides;
        let chunk_bytes = (stride_bytes as usize)
            .checked_mul(strides_per_wqe as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "MPRQ chunk overflow"))?;
        let total_bytes = (num_chunks as usize)
            .checked_mul(chunk_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "MPRQ slab overflow"))?;
        let region = AlignedRegion::allocate(total_bytes, policy)?;
        let free_chunks = FreeIndexRing::new(num_chunks as usize);
        free_chunks.populate_range(num_chunks);
        let chunk_refs = (0..num_chunks).map(|_| AtomicU32::new(0)).collect();
        let boxed = Box::new(MprqPoolInner {
            region,
            lkey: AtomicU32::new(lkey),
            stride_bytes,
            strides_per_wqe,
            chunk_bytes,
            num_chunks,
            chunk_refs,
            free_chunks,
            outstanding_frames: AtomicUsize::new(0),
            pool_refs: AtomicUsize::new(1),
        });
        Ok(Self {
            inner: NonNull::from(Box::leak(boxed)),
        })
    }

    pub fn set_lkey(&self, lkey: u32) {
        unsafe { self.inner.as_ref().lkey.store(lkey, Ordering::Release) };
    }

    #[inline]
    pub fn region(&self) -> &AlignedRegion {
        unsafe { &self.inner.as_ref().region }
    }

    #[inline]
    pub fn lkey(&self) -> u32 {
        unsafe { self.inner.as_ref().lkey.load(Ordering::Acquire) }
    }

    #[inline]
    pub fn stride_bytes(&self) -> u32 {
        unsafe { self.inner.as_ref().stride_bytes }
    }

    #[inline]
    pub fn strides_per_wqe(&self) -> u32 {
        unsafe { self.inner.as_ref().strides_per_wqe }
    }

    #[inline]
    pub fn chunk_bytes(&self) -> usize {
        unsafe { self.inner.as_ref().chunk_bytes }
    }

    #[inline]
    pub fn num_chunks(&self) -> u32 {
        unsafe { self.inner.as_ref().num_chunks }
    }

    #[inline]
    pub fn free_chunk_count(&self) -> usize {
        unsafe { self.inner.as_ref().free_chunks.approx_len() }
    }

    #[inline]
    pub fn outstanding_frames(&self) -> usize {
        unsafe {
            self.inner
                .as_ref()
                .outstanding_frames
                .load(Ordering::Relaxed)
        }
    }

    #[inline]
    pub fn chunk_refcnt(&self, chunk_idx: u32) -> u32 {
        unsafe { self.inner.as_ref().chunk_refs[chunk_idx as usize].load(Ordering::Acquire) }
    }

    #[inline]
    pub fn chunk_addr(&self, chunk_idx: u32) -> u64 {
        let inner = unsafe { self.inner.as_ref() };
        inner.chunk_ptr(chunk_idx) as usize as u64
    }

    /// Mutable access into a chunk at `byte_offset..byte_offset + len` (for
    /// hardware LRO header fixup or offline software-ring simulation).
    ///
    /// # Safety
    /// Caller must ensure exclusive write access to this byte range (no
    /// immutable `RxFrame` or concurrent reader covers `byte_offset..+len`).
    #[inline]
    pub unsafe fn chunk_slice_mut(
        &mut self,
        chunk_idx: u32,
        byte_offset: usize,
        len: usize,
    ) -> &mut [u8] {
        let inner = unsafe { self.inner.as_ref() };
        debug_assert!(byte_offset + len <= inner.chunk_bytes);
        unsafe { slice::from_raw_parts_mut(inner.chunk_ptr(chunk_idx).add(byte_offset), len) }
    }

    /// Immutable slice covering `byte_offset..byte_offset + len` inside a chunk.
    ///
    /// # Safety
    /// Caller must hold a live reference to `chunk_idx` and DMA write must be complete.
    #[inline]
    pub unsafe fn chunk_slice(&self, chunk_idx: u32, byte_offset: usize, len: usize) -> &[u8] {
        let inner = unsafe { self.inner.as_ref() };
        debug_assert!(byte_offset + len <= inner.chunk_bytes);
        unsafe { slice::from_raw_parts(inner.chunk_ptr(chunk_idx).add(byte_offset), len) }
    }

    /// Borrow a contiguous multi-stride packet inside `chunk_idx` as an owned
    /// [`RxFrame`], incrementing both `chunk_refs[chunk_idx]` and `pool_refs`.
    ///
    /// # Safety
    /// `chunk_idx` must have `chunk_refs >= 1`, and `byte_offset..byte_offset + len`
    /// must hold completed immutable packet bytes.
    pub unsafe fn into_rx_frame(
        &self,
        chunk_idx: u32,
        byte_offset: usize,
        len: u32,
        consumed_strides: u16,
    ) -> RxFrame {
        let inner = unsafe { self.inner.as_ref() };
        debug_assert!(byte_offset + (len as usize) <= inner.chunk_bytes);
        let prev = inner.chunk_refs[chunk_idx as usize].fetch_add(1, Ordering::Relaxed);
        debug_assert!(prev >= 1, "cannot borrow from unreferenced MPRQ chunk");
        inner.pool_refs.fetch_add(1, Ordering::Relaxed);
        inner.outstanding_frames.fetch_add(1, Ordering::Relaxed);
        let truesize = (u32::from(consumed_strides).max(1) * inner.stride_bytes).max(len);
        // SAFETY: `byte_offset < inner.chunk_bytes`.
        let data = NonNull::new(unsafe { inner.chunk_ptr(chunk_idx).add(byte_offset) })
            .expect("non-null MPRQ frame pointer");
        // SAFETY: bytes remain valid and immutable until `MPRQ_RX_FRAME_VTABLE::release`
        // drops this frame's chunk ref and pool ref.
        unsafe {
            RxFrame::from_raw_parts(
                data,
                len,
                truesize,
                &MPRQ_RX_FRAME_VTABLE,
                self.inner.as_ptr().cast(),
                chunk_idx as usize,
            )
        }
    }
}

impl Drop for MprqPool {
    fn drop(&mut self) {
        // SAFETY: releases the pool handle's reference; backing memory outlives
        // `MprqPool` until all borrowed `RxFrame`s drop.
        unsafe { MprqPoolInner::release_pool_ref(self.inner.as_ptr()) };
    }
}

/// Completed packet returned by [`MprqRing::complete`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MprqCompletion {
    pub chunk_idx: u32,
    pub byte_offset: usize,
    pub len: u32,
    pub consumed_strides: u16,
    /// True if this packet finished the chunk and holds the RQ's last ref until
    /// `promote_to_frame` or `release_completion` runs.
    chunk_exhausted: bool,
    pub tcp_segment_size: Option<NonZeroU16>,
    pub cqe: RxCqeInfo,
}

/// Cyclic Striding RQ (MPRQ) state machine (16-byte `WqeDataSeg` entries,
/// `MLX5_WQ_TYPE_CYCLIC_STRIDING_RQ`).
/// Size of one Striding MPRQ WQE (`struct mlx5_wqe_mprq`): 16-byte
/// `mlx5_wqe_srq_next_seg` followed by 16-byte `mlx5_wqe_data_seg`
/// (`log_wq_stride = 5`, verified against ConnectX-5 firmware syndrome 0x183317).
pub const MPRQ_WQE_SIZE: usize = 32;

/// Software state for a Striding / Multi-Packet RQ (`MLX5_WQ_TYPE_LINKED_LIST_STRIDING_RQ`).
pub struct MprqRing {
    rq_buf: *mut u8,
    dbr: *mut u32,
    rq_size: u16,
    pi: u16,
    ci: u16,
    sw_chunks: Box<[u32]>,
    sw_consumed_strides: Box<[u32]>,
    two_byte_shift: bool,
    pool: MprqPool,
    pub stats: RxQueueStats,
}

// SAFETY: owned exclusively by one RX queue thread.
unsafe impl Send for MprqRing {}

impl MprqRing {
    /// Construct a new Striding MPRQ ring (`MLX5_WQ_TYPE_LINKED_LIST_STRIDING_RQ`,
    /// `log_wq_stride = 5`, 32-byte `mlx5_wqe_mprq` entries).
    ///
    /// Pre-populates each WQE's 16-byte `mlx5_wqe_srq_next_seg` with
    /// `next_wqe_index = ((i + 1) & (rq_size - 1)).to_be()` once up front so the
    /// hot-path refill only writes the 16-byte `WqeDataSeg` at offset +16.
    ///
    /// # Safety
    /// `rq_buf` must be valid for `rq_size as usize * MPRQ_WQE_SIZE` (32 B per WQE)
    /// bytes and `dbr` valid for 8 bytes for the lifetime of this ring.
    pub unsafe fn new(
        rq_buf: *mut u8,
        dbr: *mut u32,
        rq_size: u16,
        two_byte_shift: bool,
        pool: MprqPool,
    ) -> Self {
        assert!(rq_size >= 2 && rq_size.is_power_of_two());
        let n = usize::from(rq_size);
        let mask = rq_size - 1;
        // Initialize every 32-byte `mlx5_wqe_mprq` entry's 16-byte
        // `mlx5_wqe_srq_next_seg` (`bytes 0..16`, `next_wqe_index` at bytes 2..4).
        for i in 0..n {
            let next_idx = ((i as u16).wrapping_add(1)) & mask;
            let mut next_seg = [0u8; DS_SIZE];
            next_seg[2..4].copy_from_slice(&next_idx.to_be_bytes());
            // SAFETY: `rq_buf` has `n * MPRQ_WQE_SIZE` bytes per caller contract.
            unsafe {
                ptr::copy_nonoverlapping(next_seg.as_ptr(), rq_buf.add(i * MPRQ_WQE_SIZE), DS_SIZE);
            }
        }
        // SAFETY: `dbr` is valid for 8 bytes; reset RQ doorbell counter cleanly.
        unsafe { write_rq_dbr(dbr, 0) };
        Self {
            rq_buf,
            dbr,
            rq_size,
            pi: 0,
            ci: 0,
            sw_chunks: vec![u32::MAX; n].into_boxed_slice(),
            sw_consumed_strides: vec![0; n].into_boxed_slice(),
            two_byte_shift,
            pool,
            stats: RxQueueStats::default(),
        }
    }

    #[inline]
    pub fn pool(&self) -> &MprqPool {
        &self.pool
    }

    #[inline]
    pub fn pool_mut(&mut self) -> &mut MprqPool {
        &mut self.pool
    }

    #[inline]
    pub fn posted_count(&self) -> usize {
        usize::from(self.pi.wrapping_sub(self.ci))
    }

    #[inline]
    pub fn rq_size(&self) -> u16 {
        self.rq_size
    }

    #[inline]
    pub fn two_byte_shift(&self) -> bool {
        self.two_byte_shift
    }

    #[inline]
    pub fn rx_frame_truesize(&self) -> u32 {
        self.pool.stride_bytes()
    }

    #[inline]
    pub fn rx_frame_budget(&self) -> usize {
        let spare_chunks =
            (self.pool.num_chunks() as usize).saturating_sub(usize::from(self.rq_size));
        let frames_per_chunk = (self.pool.strides_per_wqe() as usize / 8).max(1);
        spare_chunks.saturating_mul(frames_per_chunk)
    }

    #[inline]
    pub fn rx_frames_outstanding(&self) -> usize {
        self.pool.outstanding_frames()
    }

    #[inline]
    pub fn completion_ptr(&self, comp: MprqCompletion) -> *const u8 {
        ((self.pool.chunk_addr(comp.chunk_idx) as usize) + comp.byte_offset) as *const u8
    }

    /// Post up to `max` free stride chunks to the hardware MPRQ and ring DBR.
    pub fn refill(&mut self, max: usize) -> usize {
        let free_wqes = usize::from(self.rq_size).saturating_sub(self.posted_count());
        let target = free_wqes.min(max);
        if target == 0 {
            return 0;
        }
        let mask = usize::from(self.rq_size) - 1;
        let inner = unsafe { self.pool.inner.as_ref() };
        let lkey = inner.lkey.load(Ordering::Acquire);
        let chunk_bytes = inner.chunk_bytes as u32;
        let mut posted = 0usize;

        while posted < target {
            let Some(chunk_idx) = inner.free_chunks.try_pop() else {
                self.stats.rx_nombuf += 1;
                break;
            };
            // Initialize chunk refcount to 1 (RQ's active ownership reference).
            let prev = inner.chunk_refs[chunk_idx as usize].swap(1, Ordering::Release);
            debug_assert_eq!(prev, 0, "popped MPRQ chunk {chunk_idx} had nonzero refs");

            let wqe_idx = usize::from(self.pi) & mask;
            let dseg = WqeDataSeg::new(chunk_bytes, lkey, self.pool.chunk_addr(chunk_idx));
            // SAFETY: `wqe_idx < rq_size`; `dseg` sits at offset +16 inside the
            // 32-byte `mlx5_wqe_mprq` (after the pre-linked 16-byte `next_seg`).
            unsafe {
                ptr::write(
                    self.rq_buf
                        .add(wqe_idx * MPRQ_WQE_SIZE + DS_SIZE)
                        .cast::<WqeDataSeg>(),
                    dseg,
                );
            }
            self.sw_chunks[wqe_idx] = chunk_idx;
            self.sw_consumed_strides[wqe_idx] = 0;
            self.pi = self.pi.wrapping_add(1);
            posted += 1;
        }

        if posted > 0 {
            self.stats.reposted_wqes += posted as u64;
            // SAFETY: `self.dbr` is valid for this ring's lifetime.
            unsafe { write_rq_dbr(self.dbr, self.pi) };
        }
        posted
    }

    /// Process one MPRQ RX CQE.
    ///
    /// Returns `None` for filler CQEs (after advancing consumed strides and
    /// releasing an exhausted chunk). For real packets, applies hardware LRO
    /// header fixup in place when `cqe.is_lro()` and returns [`MprqCompletion`].
    pub fn complete(&mut self, cqe: RxCqeInfo) -> Option<MprqCompletion> {
        let mask = usize::from(self.rq_size) - 1;
        let wqe_idx = usize::from(cqe.wqe_id) & mask;
        let chunk_idx = self.sw_chunks[wqe_idx];
        debug_assert_ne!(
            chunk_idx,
            u32::MAX,
            "completing unposted MPRQ WQE {wqe_idx}"
        );

        let strides_per_wqe = self.pool.strides_per_wqe();
        let consumed = u32::from(cqe.mprq_consumed_strides);
        self.sw_consumed_strides[wqe_idx] =
            self.sw_consumed_strides[wqe_idx].saturating_add(consumed);
        let chunk_exhausted = self.sw_consumed_strides[wqe_idx] >= strides_per_wqe;
        if chunk_exhausted {
            self.sw_chunks[wqe_idx] = u32::MAX;
            self.sw_consumed_strides[wqe_idx] = 0;
            self.ci = self.ci.wrapping_add(1);
        }

        if cqe.mprq_is_filler {
            self.stats.filler_cqes += 1;
            if chunk_exhausted {
                // Release the RQ's own ownership reference immediately.
                unsafe { self.pool.inner.as_ref().release_chunk_ref(chunk_idx) };
            }
            return None;
        }

        let shift = if self.two_byte_shift { 2usize } else { 0usize };
        let byte_offset =
            usize::from(cqe.wqe_counter) * (self.pool.stride_bytes() as usize) + shift;
        let max_avail = self.pool.chunk_bytes().saturating_sub(byte_offset);
        // With `two_byte_shift_en = 1`, ConnectX prepends 2 zero padding bytes
        // at the start of the stride and includes them in `cqe.byte_cnt`.
        let raw_len = (cqe.byte_cnt as usize).saturating_sub(shift);
        let len = raw_len.min(max_avail) as u32;

        // Apply ConnectX hardware LRO header fixups in place before handing out
        // any immutable view or `RxFrame`.
        let tcp_segment_size = if cqe.is_lro() {
            self.stats.lro_packets += 1;
            // SAFETY: this stride range was just written by NIC DMA and no
            // immutable reference exists yet.
            let pkt_mut = unsafe {
                self.pool
                    .chunk_slice_mut(chunk_idx, byte_offset, len as usize)
            };
            apply_lro_header_fixup(pkt_mut, &cqe)
        } else {
            None
        };

        self.stats.packets += 1;
        self.stats.bytes += u64::from(len);
        if cqe.from_compressed {
            self.stats.compressed_cqes += 1;
        }
        if cqe.l3_ok {
            self.stats.csum_l3_good += 1;
        }
        if cqe.l4_ok {
            self.stats.csum_l4_good += 1;
        }

        Some(MprqCompletion {
            chunk_idx,
            byte_offset,
            len,
            consumed_strides: cqe.mprq_consumed_strides,
            chunk_exhausted,
            tcp_segment_size,
            cqe,
        })
    }

    /// Promote a completed MPRQ packet into an owned [`RxFrame`].
    ///
    /// # Safety
    /// `comp` must come from [`Self::complete`] and be consumed once.
    pub unsafe fn promote_to_frame(&self, comp: MprqCompletion) -> RxFrame {
        // SAFETY: `comp.chunk_idx` still has `chunk_refs >= 1` because if
        // `comp.chunk_exhausted` was true, we deferred releasing the RQ's ref
        // until after `into_rx_frame` increments it!
        let frame = unsafe {
            self.pool.into_rx_frame(
                comp.chunk_idx,
                comp.byte_offset,
                comp.len,
                comp.consumed_strides,
            )
        };
        if comp.chunk_exhausted {
            unsafe { self.pool.inner.as_ref().release_chunk_ref(comp.chunk_idx) };
        }
        frame
    }

    /// Release a synchronously consumed MPRQ completion without creating an
    /// [`RxFrame`]. If this packet exhausted the chunk and no prior `RxFrame`s
    /// still borrow it, the chunk is recycled immediately.
    pub fn release_completion(&self, comp: MprqCompletion) {
        if comp.chunk_exhausted {
            unsafe { self.pool.inner.as_ref().release_chunk_ref(comp.chunk_idx) };
        }
    }

    /// Inspect posted WQE (for offline software-ring tests).
    pub fn posted_wqe_at(&self, wqe_idx: u16) -> (u32, WqeDataSeg) {
        let idx = usize::from(wqe_idx) & (usize::from(self.rq_size) - 1);
        let dseg = unsafe {
            ptr::read(
                self.rq_buf
                    .add(idx * MPRQ_WQE_SIZE + DS_SIZE)
                    .cast::<WqeDataSeg>(),
            )
        };
        (self.sw_chunks[idx], dseg)
    }
}

impl Drop for MprqRing {
    fn drop(&mut self) {
        let mask = usize::from(self.rq_size) - 1;
        while self.ci != self.pi {
            let idx = usize::from(self.ci) & mask;
            let chunk_idx = self.sw_chunks[idx];
            if chunk_idx != u32::MAX {
                self.sw_chunks[idx] = u32::MAX;
                unsafe { self.pool.inner.as_ref().release_chunk_ref(chunk_idx) };
            }
            self.ci = self.ci.wrapping_add(1);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Pre-Registered MR `Mlx5ChunkSource` & `TxBouncePool`
// ---------------------------------------------------------------------------

static NEXT_SLAB_ID: AtomicU64 = AtomicU64::new(1);

struct Mlx5ChunkPoolInner {
    slab_id: u64,
    region: AlignedRegion,
    lkey: AtomicU32,
    chunk_size: usize,
    chunk_count: u32,
    chunk_refs: Box<[AtomicU32]>,
    free_chunks: FreeIndexRing,
    pool_refs: AtomicUsize,
}

impl Mlx5ChunkPoolInner {
    #[inline]
    fn chunk_ptr(&self, chunk_idx: u32) -> *mut u8 {
        debug_assert!(chunk_idx < self.chunk_count);
        // SAFETY: `chunk_idx * chunk_size < region.len()`.
        unsafe {
            self.region
                .as_mut_ptr()
                .add((chunk_idx as usize) * self.chunk_size)
        }
    }

    #[inline]
    fn release_chunk_ref(&self, chunk_idx: u32) {
        let prev = self.chunk_refs[chunk_idx as usize].fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev >= 1, "Mlx5ChunkPool chunk {chunk_idx} ref underflow");
        if prev == 1 {
            let ok = self.free_chunks.try_push(chunk_idx);
            debug_assert!(ok, "Mlx5ChunkPool free_chunks overflow");
        }
    }

    #[inline]
    unsafe fn release_pool_ref(ptr: *mut Self) {
        // SAFETY: caller transfers one reference counted in `pool_refs`.
        if unsafe { (*ptr).pool_refs.fetch_sub(1, Ordering::Release) } == 1 {
            fence(Ordering::Acquire);
            // SAFETY: last reference dropped; reconstruct Box and unmap slab.
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}

/// Vtable identifying DMA-registered transmit chunks allocated from
/// [`Mlx5ChunkSource`]. `context` is `*mut Mlx5ChunkPoolInner`; `token` is
/// `chunk_idx as usize`.
pub static MLX5_TX_CHUNK_VTABLE: TxChunkVtable = TxChunkVtable {
    release: release_mlx5_tx_chunk,
};

// SAFETY (caller): `context` is a live `Mlx5ChunkPoolInner` reference minted by
// `Mlx5ChunkSource::allocate`, and `token` is the chunk index.
unsafe fn release_mlx5_tx_chunk(context: *mut (), token: usize) {
    let inner_ptr = context.cast::<Mlx5ChunkPoolInner>();
    // SAFETY: `pool_refs >= 1` until `release_pool_ref` below.
    let inner = unsafe { &*inner_ptr };
    inner.release_chunk_ref(token as u32);
    // SAFETY: releases the `TxChunk` owner's reference on the slab.
    unsafe { Mlx5ChunkPoolInner::release_pool_ref(inner_ptr) };
}

/// In-flight DMA reference to one [`Mlx5ChunkPool`] chunk, held in the SQ
/// shadow ring until TX CQ `wqe_counter` confirms hardware finished reading it.
pub struct Mlx5ChunkDmaRef {
    inner: NonNull<Mlx5ChunkPoolInner>,
    chunk_idx: u32,
}

// SAFETY: `Mlx5ChunkPoolInner` is synchronized by atomics.
unsafe impl Send for Mlx5ChunkDmaRef {}

impl Drop for Mlx5ChunkDmaRef {
    fn drop(&mut self) {
        // SAFETY: this ref holds both a `chunk_refs[chunk_idx]` count and a
        // `pool_refs` count minted in `Mlx5ChunkPool::retain_chunk_slice`.
        unsafe {
            self.inner.as_ref().release_chunk_ref(self.chunk_idx);
            Mlx5ChunkPoolInner::release_pool_ref(self.inner.as_ptr());
        }
    }
}

/// Shared handle to a pre-registered MR TX chunk slab.
pub struct Mlx5ChunkPool {
    inner: NonNull<Mlx5ChunkPoolInner>,
}

// SAFETY: `Mlx5ChunkPoolInner` is thread-safe (`Send + Sync`).
unsafe impl Send for Mlx5ChunkPool {}
unsafe impl Sync for Mlx5ChunkPool {}

impl Clone for Mlx5ChunkPool {
    fn clone(&self) -> Self {
        unsafe {
            self.inner
                .as_ref()
                .pool_refs
                .fetch_add(1, Ordering::Relaxed)
        };
        Self { inner: self.inner }
    }
}

impl Drop for Mlx5ChunkPool {
    fn drop(&mut self) {
        unsafe { Mlx5ChunkPoolInner::release_pool_ref(self.inner.as_ptr()) };
    }
}

impl Mlx5ChunkPool {
    /// Allocate a pre-registered MR TX chunk slab (`chunk_count * chunk_size`).
    pub fn new(
        chunk_count: u32,
        chunk_size: usize,
        lkey: u32,
        policy: HugepagePolicy,
    ) -> io::Result<Self> {
        if chunk_count == 0
            || chunk_size == 0
            || !chunk_size.is_multiple_of(64)
            || u32::try_from(chunk_size).is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Mlx5ChunkPool geometry",
            ));
        }
        let total_bytes = (chunk_count as usize)
            .checked_mul(chunk_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "TX chunk slab overflow"))?;
        let region = AlignedRegion::allocate(total_bytes, policy)?;
        let free_chunks = FreeIndexRing::new(chunk_count as usize);
        free_chunks.populate_range(chunk_count);
        let chunk_refs = (0..chunk_count).map(|_| AtomicU32::new(0)).collect();
        let boxed = Box::new(Mlx5ChunkPoolInner {
            slab_id: NEXT_SLAB_ID.fetch_add(1, Ordering::Relaxed),
            region,
            lkey: AtomicU32::new(lkey),
            chunk_size,
            chunk_count,
            chunk_refs,
            free_chunks,
            pool_refs: AtomicUsize::new(1),
        });
        Ok(Self {
            inner: NonNull::from(Box::leak(boxed)),
        })
    }

    pub fn set_lkey(&self, lkey: u32) {
        unsafe { self.inner.as_ref().lkey.store(lkey, Ordering::Release) };
    }

    #[inline]
    pub fn region(&self) -> &AlignedRegion {
        unsafe { &self.inner.as_ref().region }
    }

    #[inline]
    pub fn lkey(&self) -> u32 {
        unsafe { self.inner.as_ref().lkey.load(Ordering::Acquire) }
    }

    #[inline]
    pub fn chunk_size(&self) -> usize {
        unsafe { self.inner.as_ref().chunk_size }
    }

    #[inline]
    pub fn free_count(&self) -> usize {
        unsafe { self.inner.as_ref().free_chunks.approx_len() }
    }

    #[inline]
    pub fn chunk_refcnt(&self, chunk_idx: u32) -> u32 {
        unsafe { self.inner.as_ref().chunk_refs[chunk_idx as usize].load(Ordering::Acquire) }
    }

    /// Create a [`TxChunkSource`] backed by this MR slab.
    pub fn source(&self) -> Mlx5ChunkSource {
        Mlx5ChunkSource { pool: self.clone() }
    }

    /// Copy one or more slices into a free pre-registered MR chunk (for large
    /// bounce or unregistered TSO aggregates up to [`Self::chunk_size`]) and
    /// return `(dma_addr, lkey, total_len, dma_ref)`.
    pub fn copy_slices_in(&self, slices: &[&[u8]]) -> Option<(u64, u32, u32, Mlx5ChunkDmaRef)> {
        let total = slices
            .iter()
            .try_fold(0usize, |acc, s| acc.checked_add(s.len()))?;
        let inner = unsafe { self.inner.as_ref() };
        if total == 0 || total > inner.chunk_size {
            return None;
        }
        let chunk_idx = inner.free_chunks.try_pop()?;
        let prev = inner.chunk_refs[chunk_idx as usize].swap(1, Ordering::Release);
        debug_assert_eq!(prev, 0, "popped Mlx5Chunk {chunk_idx} had nonzero refs");
        inner.pool_refs.fetch_add(1, Ordering::Relaxed);
        let base = inner.chunk_ptr(chunk_idx);
        let mut off = 0usize;
        for s in slices {
            if !s.is_empty() {
                // SAFETY: `off + s.len() <= total <= inner.chunk_size`, uniquely owned.
                unsafe { ptr::copy_nonoverlapping(s.as_ptr(), base.add(off), s.len()) };
                off += s.len();
            }
        }
        Some((
            base as usize as u64,
            inner.lkey.load(Ordering::Acquire),
            total as u32,
            Mlx5ChunkDmaRef {
                inner: self.inner,
                chunk_idx,
            },
        ))
    }

    /// If `chunk` belongs to this slab, pin it for DMA and return
    /// `(dma_addr, lkey, dma_ref)` for the slice `offset..offset + len`.
    pub fn retain_chunk_slice(
        &self,
        chunk: &TxChunk,
        offset: usize,
        len: usize,
    ) -> Option<(u64, u32, Mlx5ChunkDmaRef)> {
        if !ptr::eq(chunk.vtable(), &MLX5_TX_CHUNK_VTABLE) {
            return None;
        }
        let chunk_inner = chunk.context().cast::<Mlx5ChunkPoolInner>();
        let my_inner = unsafe { self.inner.as_ref() };
        if !ptr::eq(chunk_inner, self.inner.as_ptr()) {
            // Confirm slab identity mismatch cleanly.
            let other_id = unsafe { (*chunk_inner).slab_id };
            if other_id != my_inner.slab_id {
                return None;
            }
        }
        if offset.checked_add(len)? > chunk.len() {
            return None;
        }
        let chunk_idx = chunk.token() as u32;
        let prev = my_inner.chunk_refs[chunk_idx as usize].fetch_add(1, Ordering::Relaxed);
        debug_assert!(prev >= 1, "live TxChunk must have refcnt >= 1");
        my_inner.pool_refs.fetch_add(1, Ordering::Relaxed);
        let addr = (chunk.as_ptr() as usize + offset) as u64;
        Some((
            addr,
            my_inner.lkey.load(Ordering::Acquire),
            Mlx5ChunkDmaRef {
                inner: self.inner,
                chunk_idx,
            },
        ))
    }
}

/// [`ntcp_io::TxChunkSource`] backed by a pre-registered ConnectX MR slab.
pub struct Mlx5ChunkSource {
    pool: Mlx5ChunkPool,
}

impl TxChunkSource for Mlx5ChunkSource {
    fn chunk_size(&self) -> usize {
        self.pool.chunk_size()
    }

    fn allocate(&mut self) -> Option<TxChunk> {
        let inner = unsafe { self.pool.inner.as_ref() };
        let chunk_idx = inner.free_chunks.try_pop()?;
        let prev = inner.chunk_refs[chunk_idx as usize].swap(1, Ordering::Release);
        debug_assert_eq!(prev, 0, "popped Mlx5Chunk {chunk_idx} had nonzero refs");
        inner.pool_refs.fetch_add(1, Ordering::Relaxed);
        let data = NonNull::new(inner.chunk_ptr(chunk_idx))?;
        // SAFETY: `data..data + chunk_size` is uniquely owned by this chunk
        // until filled ranges are handed to SQ SGEs; `MLX5_TX_CHUNK_VTABLE`
        // releases the owner's share once from any thread.
        Some(unsafe {
            TxChunk::from_raw_parts(
                data,
                inner.chunk_size as u32,
                &MLX5_TX_CHUNK_VTABLE,
                self.pool.inner.as_ptr().cast(),
                chunk_idx as usize,
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Pre-Registered TX Bounce Slab (`TxBouncePool`)
// ---------------------------------------------------------------------------

struct TxBouncePoolInner {
    region: AlignedRegion,
    lkey: AtomicU32,
    buf_size: usize,
    buf_count: u32,
    free_bufs: FreeIndexRing,
    pool_refs: AtomicUsize,
}

impl TxBouncePoolInner {
    #[inline]
    fn buf_ptr(&self, idx: u32) -> *mut u8 {
        debug_assert!(idx < self.buf_count);
        unsafe { self.region.as_mut_ptr().add((idx as usize) * self.buf_size) }
    }

    #[inline]
    unsafe fn release_pool_ref(ptr: *mut Self) {
        if unsafe { (*ptr).pool_refs.fetch_sub(1, Ordering::Release) } == 1 {
            fence(Ordering::Acquire);
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}

/// Owned reference to one allocated TX bounce buffer, automatically recycled
/// when dropped on TX CQ completion.
pub struct TxBounceLease {
    inner: NonNull<TxBouncePoolInner>,
    buf_idx: u32,
}

// SAFETY: `TxBouncePoolInner` is thread-safe.
unsafe impl Send for TxBounceLease {}

impl Drop for TxBounceLease {
    fn drop(&mut self) {
        unsafe {
            let ok = self.inner.as_ref().free_bufs.try_push(self.buf_idx);
            debug_assert!(ok, "TxBouncePool overflow on release");
            TxBouncePoolInner::release_pool_ref(self.inner.as_ptr());
        }
    }
}

/// Pre-registered MR bounce slab for caller `&[u8]` frames exceeding
/// `tx_inline_max` (or unregistered payload fallback).
pub struct TxBouncePool {
    inner: NonNull<TxBouncePoolInner>,
}

// SAFETY: `TxBouncePoolInner` is synchronized via lock-free `FreeIndexRing` and atomics.
unsafe impl Send for TxBouncePool {}
unsafe impl Sync for TxBouncePool {}

impl Clone for TxBouncePool {
    fn clone(&self) -> Self {
        unsafe {
            self.inner
                .as_ref()
                .pool_refs
                .fetch_add(1, Ordering::Relaxed)
        };
        Self { inner: self.inner }
    }
}

impl Drop for TxBouncePool {
    fn drop(&mut self) {
        unsafe { TxBouncePoolInner::release_pool_ref(self.inner.as_ptr()) };
    }
}

impl TxBouncePool {
    pub fn new(
        buf_count: u32,
        buf_size: usize,
        lkey: u32,
        policy: HugepagePolicy,
    ) -> io::Result<Self> {
        if buf_count == 0 || buf_size < 64 || !buf_size.is_multiple_of(64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TxBouncePool geometry",
            ));
        }
        let total = (buf_count as usize).checked_mul(buf_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "TX bounce slab overflow")
        })?;
        let region = AlignedRegion::allocate(total, policy)?;
        let free_bufs = FreeIndexRing::new(buf_count as usize);
        free_bufs.populate_range(buf_count);
        let boxed = Box::new(TxBouncePoolInner {
            region,
            lkey: AtomicU32::new(lkey),
            buf_size,
            buf_count,
            free_bufs,
            pool_refs: AtomicUsize::new(1),
        });
        Ok(Self {
            inner: NonNull::from(Box::leak(boxed)),
        })
    }

    pub fn set_lkey(&self, lkey: u32) {
        unsafe { self.inner.as_ref().lkey.store(lkey, Ordering::Release) };
    }

    #[inline]
    pub fn region(&self) -> &AlignedRegion {
        unsafe { &self.inner.as_ref().region }
    }

    #[inline]
    pub fn lkey(&self) -> u32 {
        unsafe { self.inner.as_ref().lkey.load(Ordering::Acquire) }
    }

    #[inline]
    pub fn buf_size(&self) -> usize {
        unsafe { self.inner.as_ref().buf_size }
    }

    #[inline]
    pub fn free_count(&self) -> usize {
        unsafe { self.inner.as_ref().free_bufs.approx_len() }
    }

    /// Copy `bytes` into a free bounce buffer and return `(dma_addr, lkey, len, lease)`.
    pub fn copy_in(&self, bytes: &[u8]) -> Option<(u64, u32, u32, TxBounceLease)> {
        let inner = unsafe { self.inner.as_ref() };
        if bytes.len() > inner.buf_size {
            return None;
        }
        let buf_idx = inner.free_bufs.try_pop()?;
        inner.pool_refs.fetch_add(1, Ordering::Relaxed);
        let ptr = inner.buf_ptr(buf_idx);
        // SAFETY: `buf_idx` is exclusively owned by this lease and `bytes.len() <= buf_size`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        }
        Some((
            ptr as usize as u64,
            inner.lkey.load(Ordering::Acquire),
            bytes.len() as u32,
            TxBounceLease {
                inner: self.inner,
                buf_idx,
            },
        ))
    }
}

// ---------------------------------------------------------------------------
// 5. Send Queue Ring (`SqRing`) — 64 B WQEBB Circular Ring
// ---------------------------------------------------------------------------

/// One resource pinned in the SQ shadow ring until TX CQ completion.
pub enum TxRetention {
    Bounce(TxBounceLease),
    Chunk(Mlx5ChunkDmaRef),
    Payload(Payload),
}

/// Compact inline storage for up to 4 TX retentions without heap allocation.
#[derive(Default)]
pub struct TxRetentions {
    inline: [Option<TxRetention>; 4],
    inline_len: usize,
    extra: Vec<TxRetention>,
}

impl TxRetentions {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn push(&mut self, item: TxRetention) {
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = Some(item);
            self.inline_len += 1;
        } else {
            self.extra.push(item);
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        for slot in &mut self.inline[..self.inline_len] {
            *slot = None;
        }
        self.inline_len = 0;
        self.extra.clear();
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inline_len == 0 && self.extra.is_empty()
    }
}

/// Configuration parameters for constructing a [`SqRing`].
#[derive(Clone, Copy, Debug)]
pub struct SqConfig {
    pub sqn: u32,
    /// Power-of-two number of 64-byte WQEBBs in the SQ ring.
    pub sq_wqebbs: u16,
    /// Maximum single WQE size in 16-byte DS units (`<= MAX_WQE_DS`).
    pub max_wqe_ds: usize,
    /// Minimum header bytes required inline in `WqeEthSeg`.
    pub min_inline_mode: InlineMode,
    /// Maximum total packet length to inline directly into SQ WQEs.
    pub tx_inline_max: usize,
    /// Enable eMPW coalescing (`MLX5_OPCODE_ENHANCED_MPSW`).
    pub empw_enabled: bool,
    /// Enable Wait-on-Time scheduled TX (`HcaCapabilities::wait_on_time`).
    pub wait_on_time_enabled: bool,
    /// Use real-time `(sec << 32) | nsec` timestamp format in `WqeWaitSeg`.
    pub rt_timestamp: bool,
    /// Bitmask for `WqeWaitSeg::mask` (default `u64::MAX`).
    pub rt_timemask: u64,
    /// BlueFlame register size in bytes (`64` or `256` for WC BlueFlame, `0`
    /// for 8-byte UAR doorbell only).
    pub bf_size: usize,
    /// Request a TX CQE every `tx_cqe_interval` posted WQEBBs (default 32).
    pub tx_cqe_interval: u16,
}

impl Default for SqConfig {
    fn default() -> Self {
        Self {
            sqn: 1,
            sq_wqebbs: 1024,
            max_wqe_ds: MAX_WQE_DS,
            min_inline_mode: InlineMode::L2,
            tx_inline_max: 256,
            empw_enabled: true,
            wait_on_time_enabled: false,
            rt_timestamp: false,
            rt_timemask: u64::MAX,
            bf_size: 64,
            tx_cqe_interval: 32,
        }
    }
}

struct OpenEmpw {
    start_bb: u16,
    ds_used: usize,
    cs_flags: u8,
    pkt_count: u32,
}

#[derive(Default)]
struct SqWqeMeta {
    active: bool,
    bb_count: u8,
    submissions: u32,
    retentions: TxRetentions,
}

/// Reason [`SqRing::try_reserve_empw_inline_mut`] declined an in-place reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmpwReserveError {
    /// eMPW disabled, length exceeds `tx_inline_max` / `max_wqe_ds`, or the
    /// inline slice would straddle the circular SQ ring boundary. Callers may
    /// fall back to copy-staged / bounce TX.
    Unsupported,
    /// SQ lacks free WQEBBs right now (`tx_nombuf` incremented).
    WouldBlock,
}

/// Direct in-place writable inline slice reserved inside an open eMPW WQE.
///
/// The caller writes Ethernet+IP+TCP headers and payload straight into the SQ
/// DMA ring with zero intermediate copy, then calls [`Self::commit`].
pub struct EmpwInlineReservation<'a> {
    sq: &'a mut SqRing,
    data_offset: usize,
    len: usize,
    ds_needed: usize,
    committed: bool,
}

impl<'a> EmpwInlineReservation<'a> {
    /// Mutable slice inside the SQ WQE ring where the caller writes packet bytes.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `reserve_empw_inline_mut` verified `data_offset + len <= ring_bytes`
        // without wrap, and we hold `&mut SqRing` exclusively.
        unsafe { slice::from_raw_parts_mut(self.sq.sq_buf.add(self.data_offset), self.len) }
    }

    /// Finalize this in-place inline packet inside the open eMPW WQE.
    #[inline]
    pub fn commit(mut self) {
        self.committed = true;
        let empw = self
            .sq
            .empw
            .as_mut()
            .expect("open eMPW must exist for reservation");
        empw.ds_used += self.ds_needed;
        empw.pkt_count += 1;
        self.sq.submissions_posted += 1;
        self.sq.pending_packets += 1;
        self.sq.stats.packets += 1;
        self.sq.stats.empw_packets += 1;
        self.sq.stats.inline_packets += 1;
    }
}

impl Drop for EmpwInlineReservation<'_> {
    fn drop(&mut self) {
        // If dropped uncommitted, the reservation was not added to `empw.ds_used`,
        // so the SQ remains cleanly unmodified!
        if !self.committed {
            // If we opened a fresh empty eMPW solely for this reservation, drop it.
            if let Some(empw) = &self.sq.empw
                && empw.pkt_count == 0
            {
                self.sq.empw = None;
            }
        }
    }
}

/// Pure-Rust 64-byte WQEBB Send Queue state machine.
pub struct SqRing {
    sq_buf: *mut u8,
    dbr: *mut u32,
    uar_bf_reg: *mut u8,
    bf_offset: usize,
    cfg: SqConfig,
    ring_bytes: usize,
    pi: u16,
    ci: u16,
    uncompleted_signaled: u16,
    pending_packets: usize,
    last_wqe_start_bb: u16,
    last_wqe_bb_count: usize,
    empw: Option<OpenEmpw>,
    sw_wqes: Box<[SqWqeMeta]>,
    submissions_posted: u64,
    submissions_completed: u64,
    pub stats: TxQueueStats,
}

// SAFETY: owned exclusively by one TX queue thread; backing buffers are owned
// by the queue owner for the lifetime of `SqRing`.
unsafe impl Send for SqRing {}

impl SqRing {
    /// Construct a new 64 B WQEBB SQ ring.
    ///
    /// # Safety
    /// - `sq_buf` must point to `cfg.sq_wqebbs as usize * 64` writable bytes.
    /// - `dbr` must point to a valid 8-byte doorbell record (`dbr[0..2]`).
    /// - `uar_bf_reg` must point to at least `max(8, 2 * cfg.bf_size)` bytes of
    ///   mapped UAR / BlueFlame register space (or test buffer).
    pub unsafe fn new(
        sq_buf: *mut u8,
        dbr: *mut u32,
        uar_bf_reg: *mut u8,
        mut cfg: SqConfig,
    ) -> Self {
        assert!(cfg.sq_wqebbs >= 4 && cfg.sq_wqebbs.is_power_of_two());
        assert!(cfg.max_wqe_ds >= 4 && cfg.max_wqe_ds <= MAX_WQE_DS);
        // Ensure a small SQ always signals at least once per half-ring so it
        // cannot fill 100% with unsignaled WQEs.
        cfg.tx_cqe_interval = cfg.tx_cqe_interval.clamp(1, cfg.sq_wqebbs / 2);
        let ring_bytes = usize::from(cfg.sq_wqebbs) * WQEBB_SIZE;
        let sw_wqes = (0..usize::from(cfg.sq_wqebbs))
            .map(|_| SqWqeMeta::default())
            .collect();
        Self {
            sq_buf,
            dbr,
            uar_bf_reg,
            bf_offset: 0,
            cfg,
            ring_bytes,
            pi: 0,
            ci: 0,
            uncompleted_signaled: 0,
            pending_packets: 0,
            last_wqe_start_bb: 0,
            last_wqe_bb_count: 0,
            empw: None,
            sw_wqes,
            submissions_posted: 0,
            submissions_completed: 0,
            stats: TxQueueStats::default(),
        }
    }

    #[inline]
    pub fn pi(&self) -> u16 {
        self.pi
    }

    #[inline]
    pub fn ci(&self) -> u16 {
        self.ci
    }

    #[inline]
    pub fn sqn(&self) -> u32 {
        self.cfg.sqn
    }

    #[inline]
    pub fn ring_bytes(&self) -> usize {
        self.ring_bytes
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
    pub fn wait_on_time_enabled(&self) -> bool {
        self.cfg.wait_on_time_enabled
    }

    #[inline]
    pub fn has_open_empw(&self) -> bool {
        self.empw.is_some()
    }

    #[inline]
    pub fn empw_enabled(&self) -> bool {
        self.cfg.empw_enabled
    }

    #[inline]
    pub fn tx_inline_max(&self) -> usize {
        self.cfg.tx_inline_max
    }

    #[inline]
    pub fn max_wqe_ds(&self) -> usize {
        self.cfg.max_wqe_ds
    }

    #[inline]
    pub fn min_inline_mode(&self) -> InlineMode {
        self.cfg.min_inline_mode
    }

    #[inline]
    pub fn sq_wqebbs(&self) -> u16 {
        self.cfg.sq_wqebbs
    }

    #[inline]
    pub fn pending_packets(&self) -> usize {
        self.pending_packets
    }

    #[inline]
    pub fn last_wqe_start_bb(&self) -> u16 {
        self.last_wqe_start_bb
    }

    /// Number of 64-byte WQEBBs currently free in the SQ (accounting for any
    /// still-open eMPW WQE).
    #[inline]
    pub fn free_wqebbs(&self) -> usize {
        let used_closed = usize::from(self.pi.wrapping_sub(self.ci));
        let used_open = self.empw.as_ref().map_or(0, |e| ds_to_wqebbs(e.ds_used));
        usize::from(self.cfg.sq_wqebbs).saturating_sub(used_closed + used_open)
    }

    #[inline]
    fn ring_slice_mut(&mut self) -> &mut [u8] {
        // SAFETY: `sq_buf` covers `ring_bytes` exclusively owned by `&mut self`.
        unsafe { slice::from_raw_parts_mut(self.sq_buf, self.ring_bytes) }
    }

    #[inline]
    fn ring_slice(&self) -> &[u8] {
        // SAFETY: `sq_buf` covers `ring_bytes`.
        unsafe { slice::from_raw_parts(self.sq_buf, self.ring_bytes) }
    }

    #[inline]
    fn bb_byte_offset(&self, bb: u16) -> usize {
        (usize::from(bb) & (usize::from(self.cfg.sq_wqebbs) - 1)) * WQEBB_SIZE
    }

    #[inline]
    fn should_signal(&self, bb_count: u16, force: bool) -> bool {
        force || self.uncompleted_signaled.saturating_add(bb_count) >= self.cfg.tx_cqe_interval
    }

    /// Close and finalize any open eMPW WQE so subsequent WQEs or doorbell
    /// flushes see a complete, valid `MLX5_OPCODE_ENHANCED_MPSW` WQE.
    pub fn close_empw(&mut self, force_cqe: bool) {
        let Some(empw) = self.empw.take() else {
            return;
        };
        if empw.pkt_count == 0 {
            return;
        }
        let bb_count = ds_to_wqebbs(empw.ds_used) as u16;
        let signal = self.should_signal(bb_count, force_cqe);
        let fm_ce_se = if signal { MLX5_WQE_CTRL_CQ_UPDATE } else { 0 };
        let ctrl = WqeCtrlSeg::new(
            0,
            empw.start_bb,
            MLX5_OPCODE_ENHANCED_MPSW,
            self.cfg.sqn,
            empw.ds_used as u8,
            fm_ce_se,
            0,
        );
        let start_off = self.bb_byte_offset(empw.start_bb);
        write_circular(self.ring_slice_mut(), start_off, &ctrl.to_bytes());

        // Zero trailing padding DSes inside the last WQEBB for clean wire bytes.
        let used_bytes = empw.ds_used * DS_SIZE;
        let total_bytes = usize::from(bb_count) * WQEBB_SIZE;
        if total_bytes > used_bytes {
            zero_circular(
                self.ring_slice_mut(),
                start_off + used_bytes,
                total_bytes - used_bytes,
            );
        }

        self.commit_wqe_meta(
            empw.start_bb,
            bb_count,
            empw.pkt_count,
            TxRetentions::new(),
            signal,
        );
        self.stats.empw_wqes += 1;
    }

    fn commit_wqe_meta(
        &mut self,
        start_bb: u16,
        bb_count: u16,
        submissions: u32,
        retentions: TxRetentions,
        signaled: bool,
    ) {
        let idx = usize::from(start_bb) & (usize::from(self.cfg.sq_wqebbs) - 1);
        debug_assert!(!self.sw_wqes[idx].active, "SQ overwrite of live WQE {idx}");
        self.sw_wqes[idx] = SqWqeMeta {
            active: true,
            bb_count: bb_count as u8,
            submissions,
            retentions,
        };
        self.pi = start_bb.wrapping_add(bb_count);
        self.last_wqe_start_bb = start_bb;
        self.last_wqe_bb_count = usize::from(bb_count);
        if signaled {
            self.uncompleted_signaled = 0;
        } else {
            self.uncompleted_signaled = self.uncompleted_signaled.saturating_add(bb_count);
        }
    }

    /// Reserve a contiguous, directly writable inline slice inside an open eMPW
    /// WQE, distinguishing SQ backpressure ([`EmpwReserveError::WouldBlock`])
    /// from structural in-place fallbacks ([`EmpwReserveError::Unsupported`]).
    pub fn try_reserve_empw_inline_mut(
        &mut self,
        len: usize,
        cs_flags: u8,
    ) -> Result<EmpwInlineReservation<'_>, EmpwReserveError> {
        if !self.cfg.empw_enabled || len == 0 || len > self.cfg.tx_inline_max {
            return Err(EmpwReserveError::Unsupported);
        }
        let ds_needed = inline_seg_ds_count(len);
        if 2 + ds_needed > self.cfg.max_wqe_ds {
            return Err(EmpwReserveError::Unsupported);
        }

        // Compute target placement BEFORE closing any open eMPW so a wrap
        // boundary or WouldBlock never unnecessarily splits an open eMPW.
        let need_new = match &self.empw {
            Some(e) => e.cs_flags != cs_flags || e.ds_used + ds_needed > self.cfg.max_wqe_ds,
            None => true,
        };
        let (start_bb, cur_ds, old_bbs) = if need_new {
            let next_pi = match &self.empw {
                Some(e) if e.pkt_count > 0 => {
                    e.start_bb.wrapping_add(ds_to_wqebbs(e.ds_used) as u16)
                }
                _ => self.pi,
            };
            (next_pi, 2, 0)
        } else {
            let e = self.empw.as_ref().unwrap();
            (e.start_bb, e.ds_used, ds_to_wqebbs(e.ds_used))
        };

        let new_bbs = ds_to_wqebbs(cur_ds + ds_needed);
        let extra_bbs = new_bbs - old_bbs;
        if extra_bbs > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return Err(EmpwReserveError::WouldBlock);
        }

        // Check whether the 4-byte inline header + `len` bytes + DS padding fit
        // contiguously before the end of the SQ ring.
        let seg_off = (self.bb_byte_offset(start_bb) + cur_ds * DS_SIZE) & (self.ring_bytes - 1);
        let seg_bytes = ds_needed * DS_SIZE;
        if seg_off + seg_bytes > self.ring_bytes {
            return Err(EmpwReserveError::Unsupported);
        }

        if need_new {
            self.close_empw(false);
        }

        // Open fresh eMPW header (CtrlSeg placeholder + EthSeg) if needed.
        if self.empw.is_none() {
            let start_off = self.bb_byte_offset(start_bb);
            let eth = WqeEthSeg::new(cs_flags, 0, &[]);
            write_circular(self.ring_slice_mut(), start_off + DS_SIZE, &eth.to_bytes());
            self.empw = Some(OpenEmpw {
                start_bb,
                ds_used: 2,
                cs_flags,
                pkt_count: 0,
            });
        }

        // Write 4-byte WqeInlineHeader and zero tail padding inside the DS.
        let hdr = WqeInlineHeader::new(len as u32);
        let ring = self.ring_slice_mut();
        ring[seg_off..seg_off + 4].copy_from_slice(&hdr.to_bytes());
        let pad_start = seg_off + 4 + len;
        let pad_end = seg_off + seg_bytes;
        if pad_end > pad_start {
            ring[pad_start..pad_end].fill(0);
        }

        Ok(EmpwInlineReservation {
            sq: self,
            data_offset: seg_off + 4,
            len,
            ds_needed,
            committed: false,
        })
    }

    /// Reserve a contiguous, directly writable inline slice inside an open eMPW
    /// WQE so fast-path callers can construct packet headers+payload directly in
    /// the SQ WQE ring with zero extra copy.
    ///
    /// Returns `None` if eMPW is disabled, `len` exceeds `tx_inline_max`, the
    /// SQ lacks free WQEBBs, or the inline data would straddle the circular ring
    /// end (in which case callers fall back to [`Self::post_empw_inline`]).
    pub fn reserve_empw_inline_mut(
        &mut self,
        len: usize,
        cs_flags: u8,
    ) -> Option<EmpwInlineReservation<'_>> {
        self.try_reserve_empw_inline_mut(len, cs_flags).ok()
    }

    /// Coalesce one small packet (`header` + `payload`) into an Enhanced
    /// Multi-Packet WQE (`MLX5_OPCODE_ENHANCED_MPSW`), handling circular SQ
    /// wrap-around cleanly.
    ///
    /// Falls back to [`Self::post_inline`] if eMPW is disabled.
    pub fn post_empw_inline(&mut self, header: &[u8], payload: &[u8], cs_flags: u8) -> TxOutcome {
        let total = header.len() + payload.len();
        if !self.cfg.empw_enabled {
            return self.post_inline(header, payload, cs_flags);
        }
        if total == 0 || total > self.cfg.tx_inline_max {
            return TxOutcome::Rejected;
        }
        let ds_needed = inline_seg_ds_count(total);
        if 2 + ds_needed > self.cfg.max_wqe_ds {
            return TxOutcome::Rejected;
        }

        let need_new = match &self.empw {
            Some(e) => e.cs_flags != cs_flags || e.ds_used + ds_needed > self.cfg.max_wqe_ds,
            None => true,
        };
        if need_new {
            self.close_empw(false);
        }

        let (start_bb, cur_ds) = match &self.empw {
            Some(e) => (e.start_bb, e.ds_used),
            None => (self.pi, 2),
        };
        let new_bbs = ds_to_wqebbs(cur_ds + ds_needed);
        let old_bbs = self.empw.as_ref().map_or(0, |e| ds_to_wqebbs(e.ds_used));
        if new_bbs - old_bbs > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        }

        let start_off = self.bb_byte_offset(start_bb);
        if self.empw.is_none() {
            let eth = WqeEthSeg::new(cs_flags, 0, &[]);
            write_circular(self.ring_slice_mut(), start_off + DS_SIZE, &eth.to_bytes());
            self.empw = Some(OpenEmpw {
                start_bb,
                ds_used: 2,
                cs_flags,
                pkt_count: 0,
            });
        }

        let seg_off = start_off + cur_ds * DS_SIZE;
        let hdr = WqeInlineHeader::new(total as u32);
        let ring = self.ring_slice_mut();
        write_circular(ring, seg_off, &hdr.to_bytes());
        write_circular(ring, seg_off + 4, header);
        write_circular(ring, seg_off + 4 + header.len(), payload);
        let seg_bytes = ds_needed * DS_SIZE;
        let pad_len = seg_bytes - (4 + total);
        if pad_len > 0 {
            zero_circular(ring, seg_off + 4 + total, pad_len);
        }

        let empw = self.empw.as_mut().unwrap();
        empw.ds_used += ds_needed;
        empw.pkt_count += 1;
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.empw_packets += 1;
        self.stats.inline_packets += 1;
        TxOutcome::Submitted
    }

    /// Post a standalone inline SEND WQE (`MLX5_OPCODE_SEND`):
    /// `CtrlSeg` + `EthSeg` (inlining up to `min_inline_bytes` of header) +
    /// `WqeInlineHeader` + remaining bytes.
    pub fn post_inline(&mut self, header: &[u8], payload: &[u8], cs_flags: u8) -> TxOutcome {
        self.post_inline_signaled(header, payload, cs_flags, false)
    }

    /// Like [`Self::post_inline`], optionally forcing a TX CQE on this WQE
    /// (used for hardware TX timestamps).
    pub fn post_inline_signaled(
        &mut self,
        header: &[u8],
        payload: &[u8],
        cs_flags: u8,
        force_cqe: bool,
    ) -> TxOutcome {
        self.close_empw(false);
        let total = header.len() + payload.len();
        if total == 0 || total > self.cfg.tx_inline_max {
            return TxOutcome::Rejected;
        }
        let eth_inl_len = self
            .cfg
            .min_inline_mode
            .min_inline_bytes()
            .min(header.len());
        let eth_ds = eth_seg_ds_count(eth_inl_len);
        let rem_len = total - eth_inl_len;
        let inl_ds = if rem_len > 0 {
            inline_seg_ds_count(rem_len)
        } else {
            0
        };
        let total_ds = 1 + eth_ds + inl_ds;
        if total_ds > self.cfg.max_wqe_ds {
            return TxOutcome::Rejected;
        }
        let bb_count = ds_to_wqebbs(total_ds) as u16;
        if usize::from(bb_count) > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        }

        let start_bb = self.pi;
        let signal = self.should_signal(bb_count, force_cqe);
        self.write_send_inline_at(
            start_bb,
            total_ds,
            eth_inl_len,
            eth_ds,
            header,
            payload,
            cs_flags,
            signal,
        );
        self.commit_wqe_meta(start_bb, bb_count, 1, TxRetentions::new(), signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.inline_packets += 1;
        TxOutcome::Submitted
    }

    #[allow(clippy::too_many_arguments)]
    fn write_send_inline_at(
        &mut self,
        start_bb: u16,
        total_ds: usize,
        eth_inl_len: usize,
        eth_ds: usize,
        header: &[u8],
        payload: &[u8],
        cs_flags: u8,
        signal: bool,
    ) {
        let start_off = self.bb_byte_offset(start_bb);
        let fm_ce_se = if signal { MLX5_WQE_CTRL_CQ_UPDATE } else { 0 };
        let ctrl = WqeCtrlSeg::new(
            0,
            start_bb,
            MLX5_OPCODE_SEND,
            self.cfg.sqn,
            total_ds as u8,
            fm_ce_se,
            0,
        );
        let eth = WqeEthSeg::new(cs_flags, 0, &header[..eth_inl_len]);
        let ring = self.ring_slice_mut();
        write_circular(ring, start_off, &ctrl.to_bytes());
        write_circular(ring, start_off + DS_SIZE, &eth.to_bytes());
        if eth_inl_len > 2 {
            write_circular(ring, start_off + 2 * DS_SIZE, &header[2..eth_inl_len]);
            let eth_bytes = eth_ds * DS_SIZE;
            let eth_pad = eth_bytes - (14 + eth_inl_len);
            if eth_pad > 0 {
                zero_circular(ring, start_off + DS_SIZE + 14 + eth_inl_len, eth_pad);
            }
        }

        let rem_hdr = &header[eth_inl_len..];
        let rem_len = rem_hdr.len() + payload.len();
        if rem_len > 0 {
            let inl_off = start_off + (1 + eth_ds) * DS_SIZE;
            let inl_hdr = WqeInlineHeader::new(rem_len as u32);
            write_circular(ring, inl_off, &inl_hdr.to_bytes());
            write_circular(ring, inl_off + 4, rem_hdr);
            write_circular(ring, inl_off + 4 + rem_hdr.len(), payload);
            let inl_bytes = inline_seg_ds_count(rem_len) * DS_SIZE;
            let inl_pad = inl_bytes - (4 + rem_len);
            if inl_pad > 0 {
                zero_circular(ring, inl_off + 4 + rem_len, inl_pad);
            }
        }

        let bb_bytes = ds_to_wqebbs(total_ds) * WQEBB_SIZE;
        let used_bytes = total_ds * DS_SIZE;
        if bb_bytes > used_bytes {
            zero_circular(ring, start_off + used_bytes, bb_bytes - used_bytes);
        }
    }

    /// Post a zero-copy SGE SEND WQE (`MLX5_OPCODE_SEND`):
    /// `CtrlSeg` + `EthSeg` (inlining `header`) + 1..N `WqeDataSeg`s `(addr, lkey, len)`.
    pub fn post_sge(
        &mut self,
        header: &[u8],
        sges: &[(u64, u32, u32)],
        retentions: TxRetentions,
        cs_flags: u8,
    ) -> TxOutcome {
        self.post_sge_signaled(header, sges, retentions, cs_flags, false)
    }

    /// Like [`Self::post_sge`], optionally forcing a TX CQE on this WQE.
    pub fn post_sge_signaled(
        &mut self,
        header: &[u8],
        sges: &[(u64, u32, u32)],
        retentions: TxRetentions,
        cs_flags: u8,
        force_cqe: bool,
    ) -> TxOutcome {
        self.close_empw(false);
        if header.is_empty() && sges.is_empty() {
            return TxOutcome::Rejected;
        }
        let eth_ds = eth_seg_ds_count(header.len());
        let total_ds = 1 + eth_ds + sges.len();
        if total_ds > self.cfg.max_wqe_ds {
            return TxOutcome::Rejected;
        }
        let bb_count = ds_to_wqebbs(total_ds) as u16;
        if usize::from(bb_count) > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        }

        let start_bb = self.pi;
        let signal = self.should_signal(bb_count, force_cqe);
        self.write_sge_wqe_at(
            start_bb,
            MLX5_OPCODE_SEND,
            0,
            total_ds,
            eth_ds,
            header,
            sges,
            cs_flags,
            signal,
        );
        self.commit_wqe_meta(start_bb, bb_count, 1, retentions, signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.sge_packets += 1;
        TxOutcome::Submitted
    }

    /// Post a packet via the pre-registered [`TxBouncePool`] (used when a
    /// caller `&[u8]` exceeds `tx_inline_max` and is not MR-registered).
    pub fn post_bounce(
        &mut self,
        header: &[u8],
        payload: &[u8],
        bounce: &TxBouncePool,
        cs_flags: u8,
    ) -> TxOutcome {
        self.post_bounce_signaled(header, payload, bounce, cs_flags, false)
    }

    /// Like [`Self::post_bounce`], optionally forcing a TX CQE on this WQE.
    pub fn post_bounce_signaled(
        &mut self,
        header: &[u8],
        payload: &[u8],
        bounce: &TxBouncePool,
        cs_flags: u8,
        force_cqe: bool,
    ) -> TxOutcome {
        self.close_empw(false);
        let eth_ds = eth_seg_ds_count(header.len());
        let total_ds = 1 + eth_ds + usize::from(!payload.is_empty());
        if total_ds > self.cfg.max_wqe_ds {
            return TxOutcome::Rejected;
        }
        let bb_count = ds_to_wqebbs(total_ds) as u16;
        if usize::from(bb_count) > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        }
        if payload.is_empty() {
            return self.post_sge_signaled(header, &[], TxRetentions::new(), cs_flags, force_cqe);
        }
        let Some((addr, lkey, len, lease)) = bounce.copy_in(payload) else {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        };
        let mut ret = TxRetentions::new();
        ret.push(TxRetention::Bounce(lease));
        let start_bb = self.pi;
        let signal = self.should_signal(bb_count, force_cqe);
        self.write_sge_wqe_at(
            start_bb,
            MLX5_OPCODE_SEND,
            0,
            total_ds,
            eth_ds,
            header,
            &[(addr, lkey, len)],
            cs_flags,
            signal,
        );
        self.commit_wqe_meta(start_bb, bb_count, 1, ret, signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.bounce_packets += 1;
        TxOutcome::Submitted
    }

    /// Post a hardware TCP LSO / TSO aggregate WQE (`MLX5_OPCODE_LSO`).
    ///
    /// `header` must hold the complete L2+L3+L4(+TCP options) headers (`>= 54` B),
    /// `mss` is the per-segment TCP payload size, and `sges` lists the zero-copy
    /// MR payload segments (or bounce buffer SGE).
    pub fn post_lso(
        &mut self,
        header: &[u8],
        mss: u16,
        sges: &[(u64, u32, u32)],
        retentions: TxRetentions,
        cs_flags: u8,
    ) -> Result<TxOutcome, TcpSegmentationError> {
        if header.len() < 54 || mss == 0 || sges.is_empty() {
            return Err(TcpSegmentationError::InvalidInput);
        }
        let total_payload: usize = sges.iter().map(|s| s.2 as usize).sum();
        if total_payload == 0 {
            return Err(TcpSegmentationError::InvalidInput);
        }
        let eth_ds = eth_seg_ds_count(header.len());
        let total_ds = 1 + eth_ds + sges.len();
        if total_ds > self.cfg.max_wqe_ds {
            return Err(TcpSegmentationError::InvalidInput);
        }

        self.close_empw(false);
        let bb_count = ds_to_wqebbs(total_ds) as u16;
        if usize::from(bb_count) > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return Ok(TxOutcome::WouldBlock);
        }

        let start_bb = self.pi;
        let signal = self.should_signal(bb_count, false);
        self.write_sge_wqe_at(
            start_bb,
            MLX5_OPCODE_LSO,
            mss,
            total_ds,
            eth_ds,
            header,
            sges,
            cs_flags,
            signal,
        );
        self.commit_wqe_meta(start_bb, bb_count, 1, retentions, signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.lso_wqes += 1;
        self.stats.sge_packets += 1;
        Ok(TxOutcome::Submitted)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_sge_wqe_at(
        &mut self,
        start_bb: u16,
        opcode: u8,
        mss: u16,
        total_ds: usize,
        eth_ds: usize,
        header: &[u8],
        sges: &[(u64, u32, u32)],
        cs_flags: u8,
        signal: bool,
    ) {
        let start_off = self.bb_byte_offset(start_bb);
        let fm_ce_se = if signal { MLX5_WQE_CTRL_CQ_UPDATE } else { 0 };
        let ctrl = WqeCtrlSeg::new(
            0,
            start_bb,
            opcode,
            self.cfg.sqn,
            total_ds as u8,
            fm_ce_se,
            0,
        );
        let eth = WqeEthSeg::new(cs_flags, mss, header);
        let ring = self.ring_slice_mut();
        write_circular(ring, start_off, &ctrl.to_bytes());
        write_circular(ring, start_off + DS_SIZE, &eth.to_bytes());
        if header.len() > 2 {
            write_circular(ring, start_off + 2 * DS_SIZE, &header[2..]);
            let eth_bytes = eth_ds * DS_SIZE;
            let eth_pad = eth_bytes - (14 + header.len());
            if eth_pad > 0 {
                zero_circular(ring, start_off + DS_SIZE + 14 + header.len(), eth_pad);
            }
        }
        let sge_base = start_off + (1 + eth_ds) * DS_SIZE;
        for (i, &(addr, lkey, byte_count)) in sges.iter().enumerate() {
            let dseg = WqeDataSeg::new(byte_count, lkey, addr);
            write_circular(ring, sge_base + i * DS_SIZE, &dseg.to_bytes());
        }
        let bb_bytes = ds_to_wqebbs(total_ds) * WQEBB_SIZE;
        let used_bytes = total_ds * DS_SIZE;
        if bb_bytes > used_bytes {
            zero_circular(ring, start_off + used_bytes, bb_bytes - used_bytes);
        }
    }

    /// Post a hardware-scheduled inline packet using ConnectX Wait-on-Time
    /// (`MLX5_OPCODE_WAIT` + `MLX5_OPC_MOD_WAIT_TIME`) followed immediately by
    /// the packet's SEND WQE.
    ///
    /// Fails closed with [`TransmitError::Unsupported`] when
    /// `HcaCapabilities::wait_on_time` is false, certifying nothing was submitted.
    pub fn post_scheduled_inline(
        &mut self,
        timestamp: u64,
        header: &[u8],
        payload: &[u8],
        cs_flags: u8,
    ) -> Result<TxOutcome, TransmitError> {
        self.post_scheduled_inline_signaled(timestamp, header, payload, cs_flags, false)
    }

    /// Like [`Self::post_scheduled_inline`], optionally forcing a TX CQE on the
    /// packet WQE.
    pub fn post_scheduled_inline_signaled(
        &mut self,
        timestamp: u64,
        header: &[u8],
        payload: &[u8],
        cs_flags: u8,
        force_cqe: bool,
    ) -> Result<TxOutcome, TransmitError> {
        if !self.cfg.wait_on_time_enabled {
            return Err(TransmitError::Unsupported);
        }
        let total = header.len() + payload.len();
        if total == 0 || total > self.cfg.tx_inline_max {
            return Err(TransmitError::InvalidInput);
        }
        let eth_inl_len = self
            .cfg
            .min_inline_mode
            .min_inline_bytes()
            .min(header.len());
        let eth_ds = eth_seg_ds_count(eth_inl_len);
        let rem_len = total - eth_inl_len;
        let inl_ds = if rem_len > 0 {
            inline_seg_ds_count(rem_len)
        } else {
            0
        };
        let pkt_ds = 1 + eth_ds + inl_ds;
        if pkt_ds > self.cfg.max_wqe_ds {
            return Err(TransmitError::InvalidInput);
        }
        let pkt_bbs = ds_to_wqebbs(pkt_ds) as u16;
        // Need 1 WQEBB for WAIT WQE + `pkt_bbs` for packet SEND WQE atomically.
        self.close_empw(false);
        if 1 + usize::from(pkt_bbs) > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return Ok(TxOutcome::WouldBlock);
        }

        let wait_bb = self.pi;
        self.write_wait_wqe_at(wait_bb, timestamp);
        self.commit_wqe_meta(wait_bb, 1, 0, TxRetentions::new(), false);
        self.stats.wait_wqes += 1;

        let pkt_bb = self.pi;
        let signal = self.should_signal(pkt_bbs, force_cqe);
        self.write_send_inline_at(
            pkt_bb,
            pkt_ds,
            eth_inl_len,
            eth_ds,
            header,
            payload,
            cs_flags,
            signal,
        );
        self.commit_wqe_meta(pkt_bb, pkt_bbs, 1, TxRetentions::new(), signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.inline_packets += 1;
        Ok(TxOutcome::Submitted)
    }

    /// Post a hardware-scheduled SGE packet using Wait-on-Time (`MLX5_OPCODE_WAIT`).
    /// Fails closed with [`TransmitError::Unsupported`] when `wait_on_time` is
    /// not supported by the HCA.
    pub fn post_scheduled_sge(
        &mut self,
        timestamp: u64,
        header: &[u8],
        sges: &[(u64, u32, u32)],
        retentions: TxRetentions,
        cs_flags: u8,
    ) -> Result<TxOutcome, TransmitError> {
        self.post_scheduled_sge_signaled(timestamp, header, sges, retentions, cs_flags, false)
    }

    /// Like [`Self::post_scheduled_sge`], optionally forcing a TX CQE on the
    /// packet WQE.
    pub fn post_scheduled_sge_signaled(
        &mut self,
        timestamp: u64,
        header: &[u8],
        sges: &[(u64, u32, u32)],
        retentions: TxRetentions,
        cs_flags: u8,
        force_cqe: bool,
    ) -> Result<TxOutcome, TransmitError> {
        if !self.cfg.wait_on_time_enabled {
            return Err(TransmitError::Unsupported);
        }
        if header.is_empty() && sges.is_empty() {
            return Err(TransmitError::InvalidInput);
        }
        let eth_ds = eth_seg_ds_count(header.len());
        let pkt_ds = 1 + eth_ds + sges.len();
        if pkt_ds > self.cfg.max_wqe_ds {
            return Err(TransmitError::InvalidInput);
        }
        let pkt_bbs = ds_to_wqebbs(pkt_ds) as u16;

        self.close_empw(false);
        if 1 + usize::from(pkt_bbs) > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return Ok(TxOutcome::WouldBlock);
        }

        let wait_bb = self.pi;
        self.write_wait_wqe_at(wait_bb, timestamp);
        self.commit_wqe_meta(wait_bb, 1, 0, TxRetentions::new(), false);
        self.stats.wait_wqes += 1;

        let pkt_bb = self.pi;
        let signal = self.should_signal(pkt_bbs, force_cqe);
        self.write_sge_wqe_at(
            pkt_bb,
            MLX5_OPCODE_SEND,
            0,
            pkt_ds,
            eth_ds,
            header,
            sges,
            cs_flags,
            signal,
        );
        self.commit_wqe_meta(pkt_bb, pkt_bbs, 1, retentions, signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.sge_packets += 1;
        Ok(TxOutcome::Submitted)
    }

    fn write_wait_wqe_at(&mut self, wait_bb: u16, timestamp: u64) {
        let start_off = self.bb_byte_offset(wait_bb);
        // CtrlSeg (1 DS) + WqeWaitSeg (2 DS) = 3 DS = 48 bytes (1 WQEBB).
        let ctrl = WqeCtrlSeg::new(
            MLX5_OPC_MOD_WAIT_TIME,
            wait_bb,
            MLX5_OPCODE_WAIT,
            self.cfg.sqn,
            3,
            0,
            0,
        );
        let wseg = WqeWaitSeg::wait_on_time(timestamp, self.cfg.rt_timemask, self.cfg.rt_timestamp);
        let ring = self.ring_slice_mut();
        write_circular(ring, start_off, &ctrl.to_bytes());
        write_circular(ring, start_off + DS_SIZE, &wseg.to_bytes());
        zero_circular(ring, start_off + 3 * DS_SIZE, DS_SIZE);
    }

    /// Finalize any open eMPW WQE, update the SQ doorbell record, and ring the
    /// BlueFlame / UAR doorbell register. Returns the number of newly flushed
    /// packets.
    pub fn flush_doorbell(&mut self) -> usize {
        self.flush_doorbell_ex(false)
    }

    /// Like [`Self::flush_doorbell`], optionally forcing a TX CQE request on
    /// the last WQE (ensuring prompt completion advancement for idle queues).
    pub fn flush_doorbell_ex(&mut self, force_cqe: bool) -> usize {
        self.close_empw(force_cqe);
        let flushed = self.pending_packets;
        if flushed == 0 {
            self.stats.empty_flushes += 1;
            return 0;
        }
        self.pending_packets = 0;

        // If `force_cqe` was requested and the last closed WQE wasn't already
        // signaled, upgrade its `fm_ce_se` BEFORE ringing the doorbell.
        let last_off = self.bb_byte_offset(self.last_wqe_start_bb);
        if force_cqe && self.uncompleted_signaled > 0 {
            let mut ctrl_bytes = [0u8; 16];
            crate::wqe::read_circular(self.ring_slice(), last_off, &mut ctrl_bytes);
            let mut ctrl = WqeCtrlSeg::from_bytes(&ctrl_bytes);
            ctrl.set_fm_ce_se(ctrl.fm_ce_se | MLX5_WQE_CTRL_CQ_UPDATE);
            write_circular(self.ring_slice_mut(), last_off, &ctrl.to_bytes());
            self.uncompleted_signaled = 0;
        }

        // 1. Update SQ Doorbell Record (`dbr[MLX5_SND_DBR] = be32(sq_pi)`).
        // SAFETY: `self.dbr` is a valid SQ doorbell record.
        unsafe { write_sq_dbr(self.dbr, self.pi) };

        // 2. Ring BlueFlame (if 1-WQEBB contiguous and `bf_size >= 64`) or 8B UAR DB.
        let last_bytes = self.last_wqe_bb_count * WQEBB_SIZE;
        let bf_size = self.cfg.bf_size;
        if bf_size >= WQEBB_SIZE
            && last_bytes <= bf_size
            && last_off + last_bytes <= self.ring_bytes
        {
            // SAFETY: `last_off + last_bytes <= ring_bytes` and `uar_bf_reg` is valid.
            unsafe {
                let wqe_slice = slice::from_raw_parts(self.sq_buf.add(last_off), last_bytes);
                ring_blueflame(self.uar_bf_reg, &mut self.bf_offset, bf_size, wqe_slice);
            }
        } else {
            let mut ctrl_head = [0u8; 8];
            crate::wqe::read_circular(self.ring_slice(), last_off, &mut ctrl_head);
            // SAFETY: `uar_bf_reg` is valid for an 8-byte doorbell write (at
            // `uar_bf_reg + bf_offset` with WC flush+toggle when `bf_size >= 64`).
            unsafe {
                ring_blueflame(self.uar_bf_reg, &mut self.bf_offset, bf_size, &ctrl_head);
            }
        }

        self.stats.doorbells += 1;
        self.stats.nonempty_flushes += 1;
        let bin = flushed.min(TX_STAGE_LEN);
        self.stats.accepted_per_burst[bin] += 1;
        flushed
    }

    /// Poll `tx_cq` for TX completions, advance `sq.ci` via modular
    /// `wqe_counter` wrap-around, release all pinned TX retentions (chunks,
    /// bounce buffers, shared payloads), and update `submissions_completed`.
    ///
    /// Returns the number of submissions completed during this poll.
    pub fn poll_completions(&mut self, tx_cq: &mut CqRing) -> Result<usize, ErrCqeInfo> {
        self.poll_completions_with(tx_cq, usize::MAX, |_, _| {})
    }

    /// Bounded variant of [`Self::poll_completions`] invoking `on_wqe(wqe_bb, cqe)`
    /// for each retired WQE so callers can match hardware TX completion timestamps.
    pub fn poll_completions_with<F>(
        &mut self,
        tx_cq: &mut CqRing,
        budget: usize,
        mut on_wqe: F,
    ) -> Result<usize, ErrCqeInfo>
    where
        F: FnMut(u16, TxCqeInfo),
    {
        if budget == 0 {
            return Ok(0);
        }
        self.stats.reclaim_polls += 1;
        let mut completed_subs = 0usize;
        let mut cqes_seen = 0u64;
        let mask = usize::from(self.cfg.sq_wqebbs) - 1;

        while completed_subs < budget {
            let Some(res) = tx_cq.poll_tx() else {
                break;
            };
            cqes_seen += 1;
            let info = match res {
                Ok(info) => info,
                Err(err) => {
                    self.stats.tx_completions += cqes_seen;
                    tx_cq.commit_dbr();
                    return Err(err);
                }
            };
            let target_bb = info.wqe_counter;
            // Advance `self.ci` through every WQE from `self.ci` up to and
            // including the WQE starting at `target_bb`.
            loop {
                if self.ci == self.pi {
                    break;
                }
                let cur_bb = self.ci;
                let idx = usize::from(cur_bb) & mask;
                let meta = &mut self.sw_wqes[idx];
                if !meta.active {
                    // Defensive guard against corrupted/duplicate wqe_counter.
                    break;
                }
                let bb_cnt = u16::from(meta.bb_count);
                let subs = meta.submissions;
                meta.retentions.clear();
                meta.active = false;
                meta.bb_count = 0;
                meta.submissions = 0;

                self.ci = cur_bb.wrapping_add(bb_cnt);
                self.submissions_completed += u64::from(subs);
                completed_subs += subs as usize;

                on_wqe(cur_bb, info);

                if cur_bb == target_bb {
                    break;
                }
            }
        }

        if cqes_seen > 0 {
            self.stats.tx_completions += cqes_seen;
            tx_cq.commit_dbr();
        }
        Ok(completed_subs)
    }

    /// Read `len` raw bytes from the SQ ring starting at `bb` (wrapping cleanly)
    /// for offline software-ring verification tests.
    pub fn inspect_wqe_bytes(&self, start_bb: u16, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let off = self.bb_byte_offset(start_bb);
        crate::wqe::read_circular(self.ring_slice(), off, &mut out);
        out
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Offline Software-Ring Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cqe::{
            Cqe64, MLX5_CQE_FORMAT_COMPRESSED, MLX5_CQE_L2_OK, MLX5_CQE_L3_OK, MLX5_CQE_L4_OK,
            MLX5_CQE_REQ_ERR, MLX5_CQE_RESP_SEND, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, MiniCqe8,
            build_err_cqe, build_rx_cqe, build_tx_cqe,
        },
        wqe::{
            MLX5_ETH_WQE_L3_CSUM, MLX5_ETH_WQE_L4_CSUM, MLX5_WAIT_COND_CYCLIC_BIGGER, WqeWaitSeg,
        },
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering as AOrd},
    };

    /// Helper owning software-simulated CQ/RQ/SQ/DBR/BF backing memory.
    struct SimRingMem {
        buf: AlignedRegion,
        dbr: AlignedRegion,
        bf: AlignedRegion,
    }

    impl SimRingMem {
        fn new(buf_bytes: usize) -> Self {
            Self {
                buf: AlignedRegion::allocate_ring(buf_bytes.max(4096), HugepagePolicy::RegularOnly)
                    .unwrap(),
                dbr: AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap(),
                bf: AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap(),
            }
        }

        fn dbr_ptr(&self) -> *mut u32 {
            self.dbr.as_mut_ptr().cast()
        }

        fn read_dbr(&self, idx: usize) -> u32 {
            unsafe { u32::from_be(ptr::read_volatile(self.dbr_ptr().add(idx))) }
        }
    }

    fn write_hw_cqe(
        cq_mem: &SimRingMem,
        cq_pi: u32,
        log_cq_size: u8,
        cqe_size: CqeSize,
        cqe: Cqe64,
    ) {
        let mask = (1usize << log_cq_size) - 1;
        let slot = (cq_pi as usize) & mask;
        unsafe {
            ptr::write_volatile(cqe64_ptr_at(cq_mem.buf.as_mut_ptr(), slot, cqe_size), cqe);
        }
    }

    #[test]
    fn sq_wrap_around_inline_empw_and_in_place_writable_slice() {
        // Small 16-WQEBB (1024 B) SQ forces frequent ring wrap-around.
        let sq_mem = SimRingMem::new(16 * WQEBB_SIZE);
        let cq_mem = SimRingMem::new(64 * 64);
        let mut tx_cq = unsafe {
            CqRing::new(
                cq_mem.buf.as_mut_ptr(),
                cq_mem.dbr_ptr(),
                6,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let mut sq = unsafe {
            SqRing::new(
                sq_mem.buf.as_mut_ptr(),
                sq_mem.dbr_ptr(),
                sq_mem.bf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x42,
                    sq_wqebbs: 16,
                    max_wqe_ds: 32,
                    min_inline_mode: InlineMode::L2,
                    tx_inline_max: 256,
                    empw_enabled: true,
                    wait_on_time_enabled: false,
                    bf_size: 64,
                    tx_cqe_interval: 4,
                    ..Default::default()
                },
            )
        };

        let cs = MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM;
        let mut cq_pi = 0u32;

        // 1. Coalesce 3 packets into ONE eMPW WQE: 2 via direct in-place writable
        //    inline slice + 1 via `post_empw_inline`.
        {
            let mut r1 = sq.reserve_empw_inline_mut(60, cs).unwrap();
            r1.as_mut_slice().fill(0x11);
            r1.commit();

            let mut r2 = sq.reserve_empw_inline_mut(64, cs).unwrap();
            r2.as_mut_slice().fill(0x22);
            r2.commit();

            assert_eq!(
                sq.post_empw_inline(&[0x33; 40], &[0x44; 20], cs),
                TxOutcome::Submitted
            );
        }
        assert!(sq.has_open_empw());
        let flushed = sq.flush_doorbell_ex(true);
        assert_eq!(flushed, 3);
        assert_eq!(sq.stats.empw_wqes, 1);
        assert_eq!(sq.stats.empw_packets, 3);
        assert_eq!(sq.submissions_posted(), 3);

        // Verify exact wire encoding of the eMPW WQE at WQEBB 0:
        // DS 0: CtrlSeg (opcode=0x29, ds=2 + 4 + 5 + 4 = 15 DS)
        // DS 1: EthSeg (cs_flags=cs)
        // DS 2..6: inline pkt 1 (len=60, 4 DS)
        // DS 6..11: inline pkt 2 (len=64, 5 DS)
        // DS 11..15: inline pkt 3 (len=60, 4 DS)
        let raw = sq.inspect_wqe_bytes(0, 15 * DS_SIZE);
        let ctrl = WqeCtrlSeg::from_bytes(raw[0..16].try_into().unwrap());
        assert_eq!(ctrl.opcode(), MLX5_OPCODE_ENHANCED_MPSW);
        assert_eq!(ctrl.sqn(), 0x42);
        assert_eq!(ctrl.ds_count(), 15);
        assert_ne!(ctrl.fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE, 0);
        let eth = WqeEthSeg::from_bytes(raw[16..32].try_into().unwrap());
        assert_eq!(eth.cs_flags, cs);
        let h1 = WqeInlineHeader::from_bytes(raw[32..36].try_into().unwrap());
        assert!(h1.is_inline());
        assert_eq!(h1.len(), 60);
        assert_eq!(&raw[36..96], &[0x11; 60]);
        let h2 = WqeInlineHeader::from_bytes(raw[96..100].try_into().unwrap());
        assert_eq!(h2.len(), 64);
        assert_eq!(&raw[100..164], &[0x22; 64]);
        let h3 = WqeInlineHeader::from_bytes(raw[176..180].try_into().unwrap());
        assert_eq!(h3.len(), 60);
        assert_eq!(&raw[180..220], &[0x33; 40]);
        assert_eq!(&raw[220..240], &[0x44; 20]);

        // Verify DBR updated to `sq.pi()` (= 4 WQEBBs).
        assert_eq!(sq.pi(), 4);
        assert_eq!(sq_mem.read_dbr(crate::wqe::MLX5_SND_DBR), 4);

        // Complete the eMPW WQE via TX CQ.
        let owner = ((cq_pi >> 6) & 1) as u8;
        write_hw_cqe(
            &cq_mem,
            cq_pi,
            6,
            CqeSize::Bytes64,
            build_tx_cqe(owner, 0, 0x42, 100),
        );
        cq_pi += 1;
        assert_eq!(sq.poll_completions(&mut tx_cq).unwrap(), 3);
        assert_eq!(sq.submissions_completed(), 3);
        assert_eq!(sq.free_wqebbs(), 16);

        // 2. Drive 150 packets through the 16-WQEBB SQ across >30 circular wraps,
        //    mixing cs_flags changes (forcing eMPW breaks) and standalone inline.
        for i in 0u32..150 {
            let flags = if i % 5 == 0 { 0 } else { cs };
            let pkt_len = 54 + ((i as usize * 13) % 120);
            let hdr = vec![(i & 0xff) as u8; 54];
            let pay = vec![((i + 1) & 0xff) as u8; pkt_len - 54];
            let wqe_start_before = sq.pi();
            let res = if i % 7 == 0 {
                sq.post_inline(&hdr, &pay, flags)
            } else {
                sq.post_empw_inline(&hdr, &pay, flags)
            };
            assert_eq!(res, TxOutcome::Submitted);
            // Periodically flush and simulate hardware TX CQ completion.
            if i % 3 == 2 || sq.free_wqebbs() < 6 {
                let flushed_now = sq.flush_doorbell_ex(true);
                assert!(flushed_now > 0);
                let last_bb = sq.last_wqe_start_bb;
                let owner = ((cq_pi >> 6) & 1) as u8;
                write_hw_cqe(
                    &cq_mem,
                    cq_pi,
                    6,
                    CqeSize::Bytes64,
                    build_tx_cqe(owner, last_bb, 0x42, u64::from(i)),
                );
                cq_pi += 1;
                let done = sq.poll_completions(&mut tx_cq).unwrap();
                assert!(done >= flushed_now || wqe_start_before != last_bb);
            }
        }
        // Final drain.
        if sq.pending_packets > 0 || sq.has_open_empw() {
            sq.flush_doorbell_ex(true);
        }
        if sq.in_flight_submissions() > 0 {
            let owner = ((cq_pi >> 6) & 1) as u8;
            write_hw_cqe(
                &cq_mem,
                cq_pi,
                6,
                CqeSize::Bytes64,
                build_tx_cqe(owner, sq.last_wqe_start_bb, 0x42, 999),
            );
            sq.poll_completions(&mut tx_cq).unwrap();
        }
        assert_eq!(sq.submissions_posted(), 153);
        assert_eq!(sq.submissions_completed(), 153);
        assert_eq!(sq.free_wqebbs(), 16);
    }

    #[test]
    fn lso_tso_with_zero_copy_mr_chunks_and_drop_after_source_drop() {
        let sq_mem = SimRingMem::new(32 * WQEBB_SIZE);
        let cq_mem = SimRingMem::new(32 * 64);
        let mut tx_cq = unsafe {
            CqRing::new(
                cq_mem.buf.as_mut_ptr(),
                cq_mem.dbr_ptr(),
                5,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let mut sq = unsafe {
            SqRing::new(
                sq_mem.buf.as_mut_ptr(),
                sq_mem.dbr_ptr(),
                sq_mem.bf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x99,
                    sq_wqebbs: 32,
                    ..Default::default()
                },
            )
        };

        let chunk_pool =
            Mlx5ChunkPool::new(8, 64 * 1024, 0x55aa_0001, HugepagePolicy::RegularOnly).unwrap();
        let mut source = chunk_pool.source();
        assert_eq!(source.chunk_size(), 64 * 1024);

        let mut chunk = source.allocate().unwrap();
        let chunk_idx = chunk.token() as u32;
        assert_eq!(chunk_pool.chunk_refcnt(chunk_idx), 1);
        let payload_bytes = vec![0x7au8; 32 * 1024];
        assert_eq!(chunk.append(&payload_bytes), 32 * 1024);

        let (addr1, lkey1, ref1) = chunk_pool.retain_chunk_slice(&chunk, 0, 16 * 1024).unwrap();
        let (addr2, lkey2, ref2) = chunk_pool
            .retain_chunk_slice(&chunk, 16 * 1024, 16 * 1024)
            .unwrap();
        assert_eq!(lkey1, 0x55aa_0001);
        assert_eq!(lkey2, 0x55aa_0001);
        assert_eq!(addr2, addr1 + 16 * 1024);
        assert_eq!(chunk_pool.chunk_refcnt(chunk_idx), 3); // owner + 2 SGEs

        let mut ret = TxRetentions::new();
        ret.push(TxRetention::Chunk(ref1));
        ret.push(TxRetention::Chunk(ref2));

        // 66-byte Eth(14) + IPv4(20) + TCP+TS(32) header.
        let hdr: Vec<u8> = (0..66u8).collect();
        let cs = MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM;
        assert_eq!(
            sq.post_lso(
                &hdr,
                1448,
                &[(addr1, lkey1, 16384), (addr2, lkey2, 16384)],
                ret,
                cs
            )
            .unwrap(),
            TxOutcome::Submitted
        );
        assert_eq!(sq.stats.lso_wqes, 1);

        // Verify wire encoding of LSO WQE:
        // DS 0: CtrlSeg (MLX5_OPCODE_LSO, ds = 1 + 5 + 2 = 8 DS = 2 WQEBBs)
        // DS 1..6: EthSeg (mss=1448, inline_hdr_sz=66)
        // DS 6..8: 2 WqeDataSegs
        let raw = sq.inspect_wqe_bytes(0, 8 * DS_SIZE);
        let ctrl = WqeCtrlSeg::from_bytes(raw[0..16].try_into().unwrap());
        assert_eq!(ctrl.opcode(), MLX5_OPCODE_LSO);
        assert_eq!(ctrl.ds_count(), 8);
        let eth = WqeEthSeg::from_bytes(raw[16..32].try_into().unwrap());
        assert_eq!(eth.mss(), 1448);
        assert_eq!(eth.inline_hdr_sz(), 66);
        assert_eq!(eth.inline_hdr_start, [0, 1]);
        assert_eq!(&raw[32..32 + 64], &hdr[2..66]);
        let d1 = WqeDataSeg::from_bytes(raw[6 * DS_SIZE..7 * DS_SIZE].try_into().unwrap());
        let d2 = WqeDataSeg::from_bytes(raw[7 * DS_SIZE..8 * DS_SIZE].try_into().unwrap());
        assert_eq!(
            (d1.addr(), d1.lkey(), d1.byte_count()),
            (addr1, 0x55aa_0001, 16384)
        );
        assert_eq!(
            (d2.addr(), d2.lkey(), d2.byte_count()),
            (addr2, 0x55aa_0001, 16384)
        );

        // Drop the owner's `TxChunk` AND `Mlx5ChunkSource` while WQE is still in flight!
        drop(chunk);
        drop(source);
        // Chunk must NOT be recycled yet (2 DMA refs remain in SQ).
        assert_eq!(chunk_pool.chunk_refcnt(chunk_idx), 2);
        assert_eq!(chunk_pool.free_count(), 7);

        // Complete the LSO WQE via TX CQ -> both DMA refs drop -> chunk recycles!
        sq.flush_doorbell_ex(true);
        write_hw_cqe(
            &cq_mem,
            0,
            5,
            CqeSize::Bytes64,
            build_tx_cqe(0, 0, 0x99, 555),
        );
        assert_eq!(sq.poll_completions(&mut tx_cq).unwrap(), 1);
        assert_eq!(chunk_pool.chunk_refcnt(chunk_idx), 0);
        assert_eq!(chunk_pool.free_count(), 8);

        // Also test TX bounce slab + Payload lease retention & release.
        let bounce = TxBouncePool::new(4, 2048, 0xbeef_0001, HugepagePolicy::RegularOnly).unwrap();
        assert_eq!(bounce.free_count(), 4);
        assert_eq!(
            sq.post_bounce(&[0xaa; 54], &[0xbb; 500], &bounce, cs),
            TxOutcome::Submitted
        );
        assert_eq!(bounce.free_count(), 3);
        let bounce_bb = sq.last_wqe_start_bb;

        let released = Arc::new(AtomicUsize::new(0));
        let rel_clone = released.clone();
        let lease = Payload::from_vec(vec![0xcc; 1024]).with_release(move || {
            rel_clone.fetch_add(1, AOrd::SeqCst);
        });
        let p_addr = lease.as_slice().as_ptr() as usize as u64;
        let mut p_ret = TxRetentions::new();
        p_ret.push(TxRetention::Payload(lease));
        assert_eq!(
            sq.post_sge(&[0xdd; 54], &[(p_addr, 0x7777, 1024)], p_ret, cs),
            TxOutcome::Submitted
        );
        let payload_bb = sq.last_wqe_start_bb;
        assert_eq!(released.load(AOrd::SeqCst), 0);
        sq.flush_doorbell_ex(true);
        write_hw_cqe(
            &cq_mem,
            1,
            5,
            CqeSize::Bytes64,
            build_tx_cqe(0, payload_bb, 0x99, 777),
        );
        assert_eq!(sq.poll_completions(&mut tx_cq).unwrap(), 2);
        assert_ne!(bounce_bb, payload_bb);
        assert_eq!(bounce.free_count(), 4);
        assert_eq!(released.load(AOrd::SeqCst), 1);
    }

    #[test]
    fn wait_on_time_scheduled_tx_fail_closed_and_encoding() {
        let sq_mem = SimRingMem::new(4 * WQEBB_SIZE); // tiny 4-WQEBB ring

        // 1. Fail-closed when `wait_on_time_enabled == false`.
        let mut sq_unsupported = unsafe {
            SqRing::new(
                sq_mem.buf.as_mut_ptr(),
                sq_mem.dbr_ptr(),
                sq_mem.bf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x11,
                    sq_wqebbs: 4,
                    wait_on_time_enabled: false,
                    ..Default::default()
                },
            )
        };
        assert!(matches!(
            sq_unsupported.post_scheduled_inline(12345, &[0u8; 54], &[1u8; 10], 0),
            Err(TransmitError::Unsupported)
        ));
        assert_eq!(sq_unsupported.pi(), 0);
        assert_eq!(sq_unsupported.submissions_posted(), 0);

        // 2. Enabled on CX-6 Dx / CX-7 with real-time timestamp encoding.
        let mut sq = unsafe {
            SqRing::new(
                sq_mem.buf.as_mut_ptr(),
                sq_mem.dbr_ptr(),
                sq_mem.bf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x22,
                    sq_wqebbs: 4,
                    wait_on_time_enabled: true,
                    rt_timestamp: true,
                    rt_timemask: u64::MAX,
                    ..Default::default()
                },
            )
        };

        let target_ns = 2_000_000_000u64 + 500_000; // 2s + 500us
        // 54B header + 10B payload -> Ctrl(1) + Eth(2) + Inline(4+46=50 -> 4 DS) = 7 DS = 2 WQEBBs.
        // Plus 1 WQEBB WAIT WQE = 3 WQEBBs total.
        assert_eq!(
            sq.post_scheduled_inline(target_ns, &[0xaa; 54], &[0xbb; 10], 0)
                .unwrap(),
            TxOutcome::Submitted
        );
        assert_eq!(sq.stats.wait_wqes, 1);
        assert_eq!(sq.pi(), 3);
        assert_eq!(sq.free_wqebbs(), 1);

        // Inspect WAIT WQE at BB 0.
        let wait_raw = sq.inspect_wqe_bytes(0, WQEBB_SIZE);
        let wctrl = WqeCtrlSeg::from_bytes(wait_raw[0..16].try_into().unwrap());
        assert_eq!(wctrl.opcode(), MLX5_OPCODE_WAIT);
        assert_eq!(wctrl.opmod(), MLX5_OPC_MOD_WAIT_TIME);
        assert_eq!(wctrl.ds_count(), 3);
        assert_eq!(wctrl.sqn(), 0x22);
        let wseg = WqeWaitSeg::from_bytes(wait_raw[16..48].try_into().unwrap());
        assert_eq!(wseg.operation(), MLX5_WAIT_COND_CYCLIC_BIGGER);
        assert_eq!(wseg.value(), (2u64 << 32) | 500_000);
        assert_eq!(wseg.mask(), u64::MAX);

        // Inspect SEND WQE at BB 1.
        let send_raw = sq.inspect_wqe_bytes(1, 16);
        let sctrl = WqeCtrlSeg::from_bytes(send_raw[0..16].try_into().unwrap());
        assert_eq!(sctrl.opcode(), MLX5_OPCODE_SEND);
        assert_eq!(sctrl.wqe_index(), 1);

        // Atomic WouldBlock check: only 1 WQEBB left, so a scheduled send (needs >= 2)
        // must return WouldBlock WITHOUT emitting an orphan WAIT WQE!
        assert_eq!(
            sq.post_scheduled_inline(target_ns + 1000, &[0xaa; 54], &[], 0)
                .unwrap(),
            TxOutcome::WouldBlock
        );
        assert_eq!(sq.pi(), 3);
        assert_eq!(sq.stats.wait_wqes, 1);
    }

    #[test]
    fn cqe_64b_and_128b_phase_flip_compression_and_error_syndrome() {
        for cqe_size in [CqeSize::Bytes64, CqeSize::Bytes128] {
            let log_cq_size = 4u8; // 16 slots -> wraps frequently!
            let cq_slots = 1usize << log_cq_size;
            let cq_mem = SimRingMem::new(cq_slots * cqe_size.bytes());
            let mut cq = unsafe {
                CqRing::new(
                    cq_mem.buf.as_mut_ptr(),
                    cq_mem.dbr_ptr(),
                    log_cq_size,
                    cqe_size,
                    MiniCqeResFormat::Hash,
                )
            };

            // Initially empty.
            assert!(cq.poll_rx(false).is_none());

            // 1. Write 20 uncompressed CQEs spanning revolution 0 (owner=0) ->
            //    revolution 1 (owner=1).
            let mut hw_pi = 0u32;
            for i in 0u32..20 {
                let owner = ((hw_pi >> log_cq_size) & 1) as u8;
                let cqe = build_rx_cqe(
                    owner,
                    i as u16,
                    100 + i,
                    true,
                    true,
                    0x1000 + i,
                    0x0001_0000 + i,
                    10_000 + u64::from(i),
                );
                write_hw_cqe(&cq_mem, hw_pi, log_cq_size, cqe_size, cqe);
                hw_pi += 1;
                let got = cq.poll_rx(false).unwrap().unwrap();
                assert_eq!(got.wqe_counter, i as u16);
                assert_eq!(got.byte_cnt, 100 + i);
                assert_eq!(got.rss_hash_opt(), Some(0x1000 + i));
                assert_eq!(got.flow_mark(), 0x0001_0000 + i);
                assert!(!got.from_compressed);
            }
            assert!(cq.poll_rx(false).is_none());

            // 2. Write a 12-packet Basic Compressed CQE session starting at
            //    `hw_pi = 20` (slot 4, revolution 1 -> wraps past slot 15 to slot 0
            //    in revolution 2!).
            //    - Slot `hw_pi` (20 -> 4): Title CQE (`byte_cnt = 12`, `format = COMPRESSED`)
            //    - Slot `hw_pi + 1` (21 -> 5): Mini-CQEs 0..7
            //    - Slot `hw_pi + 8` (28 -> 12): Mini-CQEs 8..11
            let session_start = hw_pi;
            let title_owner = ((session_start >> log_cq_size) & 1) as u8;
            let mut title = build_rx_cqe(
                title_owner,
                200, // starting wqe_counter
                12,  // total mini-CQEs
                true,
                true,
                0,
                0x0055_0001,
                8888,
            );
            title.rss_hash_type = (1 << 2) | (1 << 6);
            title.op_own =
                (MLX5_CQE_RESP_SEND << 4) | (MLX5_CQE_FORMAT_COMPRESSED << 2) | title_owner;
            write_hw_cqe(&cq_mem, session_start, log_cq_size, cqe_size, title);

            // Populate Mini-CQE array #0 at `session_start + 1` (8 entries).
            let arr0_slot = ((session_start + 1) as usize) & (cq_slots - 1);
            unsafe {
                let dst =
                    cqe64_ptr_at(cq_mem.buf.as_mut_ptr(), arr0_slot, cqe_size).cast::<MiniCqe8>();
                for k in 0u32..8 {
                    ptr::write_volatile(
                        dst.add(k as usize),
                        MiniCqe8::with_hash(0xaa00 + k, 200 + k),
                    );
                }
            }
            // Populate Mini-CQE array #1 at `session_start + 8` (4 entries).
            let arr1_slot = ((session_start + 8) as usize) & (cq_slots - 1);
            unsafe {
                let dst =
                    cqe64_ptr_at(cq_mem.buf.as_mut_ptr(), arr1_slot, cqe_size).cast::<MiniCqe8>();
                for k in 0u32..4 {
                    ptr::write_volatile(
                        dst.add(k as usize),
                        MiniCqe8::with_hash(0xaa00 + 8 + k, 200 + 8 + k),
                    );
                }
            }
            hw_pi += 12;

            // Drain 5 entries, check partial-budget resumption, then drain remaining 7.
            for k in 0u32..5 {
                let got = cq.poll_rx(false).unwrap().unwrap();
                assert!(got.from_compressed);
                assert_eq!(got.wqe_counter, (200 + k) as u16);
                assert_eq!(got.byte_cnt, 200 + k);
                assert_eq!(got.rss_hash, 0xaa00 + k);
                assert_eq!(got.flow_mark(), 0x0055_0001);
            }
            for k in 5u32..12 {
                let got = cq.poll_rx(false).unwrap().unwrap();
                assert!(got.from_compressed);
                assert_eq!(got.wqe_counter, (200 + k) as u16);
                assert_eq!(got.byte_cnt, 200 + k);
                assert_eq!(got.rss_hash, 0xaa00 + k);
            }
            assert_eq!(cq.ci(), hw_pi);
            // Critical wrap-around check: skipped slots inside the compressed
            // session had their owner bits updated, so polling the next empty
            // slot (and a full subsequent revolution) MUST return None!
            assert!(cq.poll_rx(false).is_none());

            // 3. Emit an error CQE at `hw_pi` and verify syndrome decode.
            let err_owner = ((hw_pi >> log_cq_size) & 1) as u8;
            write_hw_cqe(
                &cq_mem,
                hw_pi,
                log_cq_size,
                cqe_size,
                build_err_cqe(
                    err_owner,
                    MLX5_CQE_REQ_ERR,
                    MLX5_CQE_SYNDROME_LOCAL_PROT_ERR,
                    0x9a,
                    0x123,
                    55,
                ),
            );
            let err = cq.poll_rx(false).unwrap().unwrap_err();
            assert_eq!(err.syndrome, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR);
            assert_eq!(err.vendor_err_synd, 0x9a);
            assert_eq!(err.qpn, 0x123);
            assert_eq!(err.wqe_counter, 55);
            cq.commit_dbr();
            assert_eq!(cq_mem.read_dbr(0), cq.ci());
        }
    }

    #[test]
    fn regular_rq_zero_hol_pinning_and_drop_after_queue_drop() {
        let rq_mem = SimRingMem::new(16 * DS_SIZE);
        let pool = RegularRxPool::new(32, 2048, 0x1111_2222, HugepagePolicy::RegularOnly).unwrap();
        let mut rq =
            unsafe { RegularRqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 16, pool) };

        assert_eq!(rq.refill(16), 16);
        assert_eq!(rq.posted_count(), 16);
        assert_eq!(rq.pool().free_count(), 16);
        assert_eq!(rq_mem.read_dbr(crate::wqe::MLX5_RCV_DBR), 16);

        // Simulate receiving packet 0 and holding its `RxFrame` long-term.
        let (slot0, dseg0) = rq.posted_wqe_at(0);
        assert_eq!(dseg0.lkey(), 0x1111_2222);
        assert_eq!(dseg0.byte_count(), 2048);
        unsafe {
            rq.pool_mut().slot_bytes_mut(slot0, 64).fill(0xab);
        }
        let c0 = rq.complete(build_rx_cqe(0, 0, 64, true, true, 1, 0, 0).decode_rx(false));
        let held_frame = unsafe { rq.promote_to_frame(c0) };
        assert_eq!(held_frame.as_slice(), &[0xab; 64]);
        assert_eq!(held_frame.truesize(), 2048);
        assert_eq!(rq.rx_frames_outstanding(), 1);

        // Receive & immediately release 200 subsequent packets while `held_frame`
        // remains pinned -> proves zero HOL chunk pinning!
        for seq in 1u16..=200 {
            let (slot, _) = rq.posted_wqe_at(seq);
            unsafe {
                rq.pool_mut()
                    .slot_bytes_mut(slot, 128)
                    .fill((seq & 0xff) as u8);
            }
            let comp = rq.complete(build_rx_cqe(0, seq, 128, true, true, 2, 0, 0).decode_rx(false));
            if seq % 2 == 0 {
                let frame = unsafe { rq.promote_to_frame(comp) };
                assert_eq!(frame.as_slice(), &[(seq & 0xff) as u8; 128]);
                drop(frame);
            } else {
                rq.release_completion(comp);
            }
            assert_eq!(rq.refill(1), 1);
        }
        assert_eq!(rq.rx_frames_outstanding(), 1);

        // Keep one more frame, then DROP THE ENTIRE RQ RING while both frames live!
        let (slot_last, _) = rq.posted_wqe_at(201);
        unsafe {
            rq.pool_mut().slot_bytes_mut(slot_last, 96).fill(0xef);
        }
        let c_last = rq.complete(build_rx_cqe(0, 201, 96, true, true, 3, 0, 0).decode_rx(false));
        let second_frame = unsafe { rq.promote_to_frame(c_last) };
        drop(rq);

        // Backing mmap must stay valid and readable even after `RegularRqRing` dropped!
        assert_eq!(held_frame.as_slice(), &[0xab; 64]);
        assert_eq!(second_frame.as_slice(), &[0xef; 96]);

        // Drop across another thread to verify `Send` + cross-thread final unmap.
        std::thread::spawn(move || {
            assert_eq!(held_frame.as_slice(), &[0xab; 64]);
            drop(held_frame);
            assert_eq!(second_frame.as_slice(), &[0xef; 96]);
            drop(second_frame);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn striding_mprq_lro_refcount_filler_and_drop_after_queue_drop() {
        let rq_mem = SimRingMem::new(4 * MPRQ_WQE_SIZE);
        // 4 chunks, each 16 strides * 256 B = 4096 B (contiguous multi-stride LRO).
        let pool = MprqPool::new(4, 8, 4, 0x3333_4444, HugepagePolicy::RegularOnly).unwrap();
        let mut mprq =
            unsafe { MprqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 4, false, pool) };
        // Verify pre-linked `mlx5_wqe_srq_next_seg.next_wqe_index` for all 4 WQEs.
        for i in 0..4usize {
            let next_be = unsafe {
                u16::from_be_bytes([
                    *rq_mem.buf.as_ptr().add(i * MPRQ_WQE_SIZE + 2),
                    *rq_mem.buf.as_ptr().add(i * MPRQ_WQE_SIZE + 3),
                ])
            };
            assert_eq!(next_be, ((i + 1) & 3) as u16);
        }

        assert_eq!(mprq.refill(4), 4);
        assert_eq!(mprq.pool().free_chunk_count(), 0);
        let (chunk0, dseg0) = mprq.posted_wqe_at(0);
        assert_eq!(dseg0.byte_count(), 4096);
        assert_eq!(dseg0.lkey(), 0x3333_4444);
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 1); // RQ ref

        // 1. Write a contiguous 10-stride (2560 B -> 2054 B) 2-segment TCP LRO
        //    packet at stride 0 of chunk 0.
        let lro_len = 14 + 20 + 20 + 2000; // 2054 B -> 2 * 1000 B segments -> 9 strides
        unsafe {
            let pkt = mprq.pool_mut().chunk_slice_mut(chunk0, 0, lro_len);
            pkt.fill(0);
            pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            pkt[14] = 0x45;
            pkt[22] = 64;
            pkt[23] = 6;
            pkt[34 + 12] = 5 << 4;
            pkt[34 + 13] = 0x10;
            pkt[54..].fill(0x5c);
        }
        let cqe_lro = Cqe64 {
            wqe_id: 0u16.to_be(),
            wqe_counter: 0u16.to_be(), // starting stride 0
            byte_cnt: ((9u32 << 16) | (lro_len as u32)).to_be(), // 9 strides consumed
            srqn_lro_num_seg: (2u32 << 24).to_be(), // 2 LRO segments
            lro_tcppsh_abort_dupack: 1 << 6, // PSH
            lro_min_ttl: 55,
            lro_tcp_win: 32_768u16.to_be(),
            lro_ack_seq_num: 0xdead_beefu32.to_be(),
            hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK,
            l4_l3_hdr_type: (2 << 2) | (4 << 4),
            op_own: MLX5_CQE_RESP_SEND << 4,
            ..Default::default()
        };

        let comp1 = mprq.complete(cqe_lro.decode_rx(true)).unwrap();
        assert_eq!(comp1.tcp_segment_size.unwrap().get(), 1000);
        assert_eq!(mprq.stats.lro_packets, 1);
        let frame1 = unsafe { mprq.promote_to_frame(comp1) };
        assert_eq!(frame1.len(), lro_len);
        assert_eq!(frame1[22], 55); // updated TTL
        assert_eq!(frame1[47], 0x18); // ACK | PSH
        assert_eq!(&frame1[54..], &[0x5c; 2000]);
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 2); // RQ + frame1

        // 2. Receive a second packet in chunk 0 at stride 9 (consuming 3 strides).
        unsafe {
            mprq.pool_mut()
                .chunk_slice_mut(chunk0, 9 * 256, 600)
                .fill(0x3a);
        }
        let cqe2 = Cqe64 {
            wqe_id: 0u16.to_be(),
            wqe_counter: 9u16.to_be(),
            byte_cnt: ((3u32 << 16) | 600u32).to_be(),
            op_own: MLX5_CQE_RESP_SEND << 4,
            ..Default::default()
        };
        let comp2 = mprq.complete(cqe2.decode_rx(true)).unwrap();
        let frame2 = unsafe { mprq.promote_to_frame(comp2) };
        assert_eq!(frame2.as_slice(), &[0x3a; 600]);
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 3); // RQ + frame1 + frame2

        // 3. Hardware emits a filler CQE consuming the remaining 4 strides (9+3+4 = 16).
        let filler = Cqe64 {
            wqe_id: 0u16.to_be(),
            wqe_counter: 12u16.to_be(),
            byte_cnt: ((0x8000u32 | 4u32) << 16).to_be(), // filler bit + 4 strides
            op_own: MLX5_CQE_RESP_SEND << 4,
            ..Default::default()
        };
        assert!(mprq.complete(filler.decode_rx(true)).is_none());
        assert_eq!(mprq.stats.filler_cqes, 1);
        // RQ released its ref, but chunk0 is NOT free yet while frame1 & frame2 live!
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 2);
        assert_eq!(mprq.pool().free_chunk_count(), 0);

        // Drop frame1 -> still 1 ref -> still not free.
        drop(frame1);
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 1);
        assert_eq!(mprq.pool().free_chunk_count(), 0);

        // Drop frame2 -> ref hits 0 -> chunk0 immediately recycled & repostable!
        drop(frame2);
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 0);
        assert_eq!(mprq.pool().free_chunk_count(), 1);
        assert_eq!(mprq.refill(1), 1);
        assert_eq!(mprq.pool().free_chunk_count(), 0);

        // 4. Verify drop-after-queue-drop safety on chunk 1.
        let (chunk1, _) = mprq.posted_wqe_at(1);
        unsafe {
            mprq.pool_mut().chunk_slice_mut(chunk1, 0, 128).fill(0x77);
        }
        let cqe_c1 = Cqe64 {
            wqe_id: 1u16.to_be(),
            wqe_counter: 0u16.to_be(),
            byte_cnt: ((16u32 << 16) | 128u32).to_be(), // exhausts chunk1
            op_own: MLX5_CQE_RESP_SEND << 4,
            ..Default::default()
        };
        let comp_c1 = mprq.complete(cqe_c1.decode_rx(true)).unwrap();
        let orphan_frame = unsafe { mprq.promote_to_frame(comp_c1) };
        drop(mprq);

        // Still readable and safely drops on another thread after `MprqRing` is gone!
        std::thread::spawn(move || {
            assert_eq!(orphan_frame.as_slice(), &[0x77; 128]);
            drop(orphan_frame);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn mprq_compressed_csum_stridx_with_filler_and_cq_wrap() {
        let log_cq = 4u8; // 16 slots
        let cq_mem = SimRingMem::new(16 * 64);
        let rq_mem = SimRingMem::new(4 * MPRQ_WQE_SIZE);
        let mut cq = unsafe {
            CqRing::new(
                cq_mem.buf.as_mut_ptr(),
                cq_mem.dbr_ptr(),
                log_cq,
                CqeSize::Bytes64,
                MiniCqeResFormat::CsumStridx,
            )
        };
        let pool = MprqPool::new(4, 8, 4, 0xaaaa_bbbb, HugepagePolicy::RegularOnly).unwrap();
        let mut mprq =
            unsafe { MprqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 4, false, pool) };
        assert_eq!(mprq.refill(4), 4);
        let (chunk0, _) = mprq.posted_wqe_at(0);
        unsafe {
            mprq.pool_mut().chunk_slice_mut(chunk0, 0, 200).fill(0x11);
            mprq.pool_mut()
                .chunk_slice_mut(chunk0, 2 * 256, 300)
                .fill(0x22);
            mprq.pool_mut()
                .chunk_slice_mut(chunk0, 5 * 256, 150)
                .fill(0x33);
        }

        // Write a 4-entry CsumStridx compressed session at slot 0:
        // 3 packets (stridx 0/2/5 consuming 2/3/1 strides) + 1 filler (10 strides -> total 16).
        let title = Cqe64 {
            wqe_id: 0u16.to_be(),
            wqe_counter: 0u16.to_be(),
            byte_cnt: 4u32.to_be(),
            hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK,
            l4_l3_hdr_type: (2 << 2) | (4 << 4),
            op_own: (MLX5_CQE_RESP_SEND << 4) | (MLX5_CQE_FORMAT_COMPRESSED << 2),
            ..Default::default()
        };
        write_hw_cqe(&cq_mem, 0, log_cq, CqeSize::Bytes64, title);
        unsafe {
            let dst = cqe64_ptr_at(cq_mem.buf.as_mut_ptr(), 1, CqeSize::Bytes64).cast::<MiniCqe8>();
            ptr::write_volatile(
                dst.add(0),
                MiniCqe8::with_csum_stridx(0xffff, 0, (2 << 16) | 200),
            );
            ptr::write_volatile(
                dst.add(1),
                MiniCqe8::with_csum_stridx(0xffff, 2, (3 << 16) | 300),
            );
            ptr::write_volatile(
                dst.add(2),
                MiniCqe8::with_csum_stridx(0xffff, 5, (1 << 16) | 150),
            );
            ptr::write_volatile(
                dst.add(3),
                MiniCqe8::with_csum_stridx(0, 6, (0x8000 | 10) << 16),
            );
        }

        let mut frames = Vec::new();
        while let Some(Ok(cqe)) = cq.poll_rx(true) {
            if let Some(comp) = mprq.complete(cqe) {
                frames.push(unsafe { mprq.promote_to_frame(comp) });
            }
        }
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].as_slice(), &[0x11; 200]);
        assert_eq!(frames[1].as_slice(), &[0x22; 300]);
        assert_eq!(frames[2].as_slice(), &[0x33; 150]);
        assert_eq!(mprq.stats.compressed_cqes, 3);
        assert_eq!(mprq.stats.filler_cqes, 1);
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 3);
        drop(frames);
        assert_eq!(mprq.pool().chunk_refcnt(chunk0), 0);
        assert_eq!(mprq.pool().free_chunk_count(), 1);
    }

    #[test]
    fn sq_u16_counter_wrap_empw_wrap_fallback_and_tx_err_cqe() {
        let sq_mem = SimRingMem::new(8 * WQEBB_SIZE);
        let cq_mem = SimRingMem::new(16 * 64);
        let mut tx_cq = unsafe {
            CqRing::new(
                cq_mem.buf.as_mut_ptr(),
                cq_mem.dbr_ptr(),
                4,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let mut sq = unsafe {
            SqRing::new(
                sq_mem.buf.as_mut_ptr(),
                sq_mem.dbr_ptr(),
                sq_mem.bf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x77,
                    sq_wqebbs: 8,
                    max_wqe_ds: 16,
                    ..Default::default()
                },
            )
        };
        // Position `pi`/`ci` near `u16::MAX` to test 16-bit counter wrap cleanly.
        sq.pi = 65_534;
        sq.ci = 65_534;

        // Dropping an uncommitted reservation leaves SQ untouched.
        {
            let mut uncommitted = sq.reserve_empw_inline_mut(60, 0).unwrap();
            uncommitted.as_mut_slice().fill(0xee);
            // drop without commit!
        }
        assert!(!sq.has_open_empw());
        assert_eq!(sq.submissions_posted(), 0);

        // Post packets crossing `u16::MAX -> 0` (BB 65534, 65535, 0, 1...).
        assert_eq!(
            sq.post_empw_inline(&[0xaa; 54], &[0xbb; 10], 0),
            TxOutcome::Submitted
        );
        // Next contiguous inline at wrap boundary (BB 7 -> BB 0) returns None from
        // `reserve_empw_inline_mut` and succeeds via wrap-aware `post_empw_inline`.
        let _ = sq.reserve_empw_inline_mut(120, 0);
        assert_eq!(
            sq.post_empw_inline(&[0xcc; 54], &[0xdd; 66], 0),
            TxOutcome::Submitted
        );
        sq.flush_doorbell_ex(true);
        assert!(sq.pi() < 8, "pi must have wrapped across u16::MAX -> 0");

        write_hw_cqe(
            &cq_mem,
            0,
            4,
            CqeSize::Bytes64,
            build_tx_cqe(0, sq.last_wqe_start_bb, 0x77, 42),
        );
        assert_eq!(sq.poll_completions(&mut tx_cq).unwrap(), 2);
        assert_eq!(sq.ci(), sq.pi());
        assert_eq!(sq.free_wqebbs(), 8);

        // TX error CQE surfaces cleanly.
        write_hw_cqe(
            &cq_mem,
            1,
            4,
            CqeSize::Bytes64,
            build_err_cqe(
                0,
                MLX5_CQE_REQ_ERR,
                MLX5_CQE_SYNDROME_LOCAL_PROT_ERR,
                0x11,
                0x77,
                sq.pi(),
            ),
        );
        let err = sq.poll_completions(&mut tx_cq).unwrap_err();
        assert_eq!(err.syndrome, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR);
    }

    #[test]
    fn mlx5_chunk_pool_rejects_foreign_and_heap_chunks() {
        let pool_a = Mlx5ChunkPool::new(2, 4096, 0x1001, HugepagePolicy::RegularOnly).unwrap();
        let pool_b = Mlx5ChunkPool::new(2, 4096, 0x2002, HugepagePolicy::RegularOnly).unwrap();
        let mut src_b = pool_b.source();
        let mut chunk_b = src_b.allocate().unwrap();
        chunk_b.append(&[1, 2, 3, 4]);
        let mut heap_chunk = TxChunk::heap(4096);
        heap_chunk.append(&[5, 6, 7, 8]);

        assert!(pool_a.retain_chunk_slice(&heap_chunk, 0, 4).is_none());
        assert!(pool_a.retain_chunk_slice(&chunk_b, 0, 4).is_none());
        assert!(pool_b.retain_chunk_slice(&chunk_b, 0, 4).is_some());
        // Updating `lkey` via `&self` while clones/chunks exist is atomic and visible.
        pool_b.set_lkey(0x9999);
        assert_eq!(pool_b.lkey(), 0x9999);
        let (_, lkey, _) = pool_b.retain_chunk_slice(&chunk_b, 0, 4).unwrap();
        assert_eq!(lkey, 0x9999);
    }

    #[test]
    fn empw_splits_before_63_ds_and_small_sq_clamps_cqe_interval_and_commits_err_dbr() {
        // 1. Default `max_wqe_ds == 63`: 15 * 60B pkts (4 DS each) + 2 header DS = 62 DS,
        //    so the 16th packet MUST split into a second eMPW WQE (never wrapping 6-bit ds_cnt).
        let sq_mem = SimRingMem::new(64 * WQEBB_SIZE);
        let mut sq = unsafe {
            SqRing::new(
                sq_mem.buf.as_mut_ptr(),
                sq_mem.dbr_ptr(),
                sq_mem.bf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x33,
                    sq_wqebbs: 64,
                    bf_size: 64,
                    ..Default::default()
                },
            )
        };
        let hdr = [0x11u8; 54];
        let payload = [0x22u8; 6]; // 60 B -> 4 DS per inline segment
        for _ in 0..16 {
            assert_eq!(sq.post_empw_inline(&hdr, &payload, 0), TxOutcome::Submitted);
        }
        // First 15 packets closed automatically when the 16th packet opened WQE #2.
        assert_eq!(sq.stats.empw_wqes, 1);
        let raw0 = sq.inspect_wqe_bytes(0, 16);
        let ctrl0 = WqeCtrlSeg::from_bytes(raw0[0..16].try_into().unwrap());
        assert_eq!(ctrl0.opcode(), MLX5_OPCODE_ENHANCED_MPSW);
        assert_eq!(ctrl0.ds_count(), 62);

        // Flush WQE #2 (16th pkt -> 2 + 4 = 6 DS = 2 WQEBBs = 128B > bf_size=64).
        // Verify WC 8B fallback toggles `bf_offset` from 0 to 64 and writes ctrl_head at 0..8.
        assert_eq!(sq.bf_offset, 0);
        sq.flush_doorbell_ex(true);
        assert_eq!(sq.stats.empw_wqes, 2);
        assert_eq!(sq.bf_offset, 64);
        let raw1 = sq.inspect_wqe_bytes(16, 16);
        let ctrl1 = WqeCtrlSeg::from_bytes(raw1[0..16].try_into().unwrap());
        assert_eq!(ctrl1.ds_count(), 6);
        let bf_slice = unsafe { slice::from_raw_parts(sq_mem.bf.as_ptr(), 128) };
        assert_eq!(&bf_slice[0..8], &raw1[0..8]);

        // 2. Small SQ (`sq_wqebbs = 8`) with default `tx_cqe_interval = 32` must clamp to 4,
        //    so posting 4 WQEBBs automatically sets `MLX5_WQE_CTRL_CQ_UPDATE`.
        let small_sq_mem = SimRingMem::new(8 * WQEBB_SIZE);
        let cq_mem = SimRingMem::new(16 * 64);
        let mut tx_cq = unsafe {
            CqRing::new(
                cq_mem.buf.as_mut_ptr(),
                cq_mem.dbr_ptr(),
                4,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let mut small_sq = unsafe {
            SqRing::new(
                small_sq_mem.buf.as_mut_ptr(),
                small_sq_mem.dbr_ptr(),
                small_sq_mem.bf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x44,
                    sq_wqebbs: 8,
                    empw_enabled: false,
                    ..Default::default()
                },
            )
        };
        assert_eq!(small_sq.cfg.tx_cqe_interval, 4);
        // Each 60B inline SEND uses 2 WQEBBs -> 2nd packet hits 4 WQEBBs and auto-signals.
        assert_eq!(
            small_sq.post_inline(&hdr, &payload, 0),
            TxOutcome::Submitted
        );
        assert_eq!(
            small_sq.post_inline(&hdr, &payload, 0),
            TxOutcome::Submitted
        );
        let ctrl_first =
            WqeCtrlSeg::from_bytes(small_sq.inspect_wqe_bytes(0, 16)[0..16].try_into().unwrap());
        let ctrl_second =
            WqeCtrlSeg::from_bytes(small_sq.inspect_wqe_bytes(2, 16)[0..16].try_into().unwrap());
        assert_eq!(ctrl_first.fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE, 0);
        assert_ne!(ctrl_second.fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE, 0);

        // 3. `poll_completions` encountering a good CQE then an error CQE commits CQ DBR
        //    and updates `stats.tx_completions` for both before returning `Err`.
        write_hw_cqe(&cq_mem, 0, 4, CqeSize::Bytes64, build_tx_cqe(0, 0, 0x44, 1));
        write_hw_cqe(
            &cq_mem,
            1,
            4,
            CqeSize::Bytes64,
            build_err_cqe(
                0,
                MLX5_CQE_REQ_ERR,
                MLX5_CQE_SYNDROME_LOCAL_PROT_ERR,
                0x22,
                0x44,
                2,
            ),
        );
        let err = small_sq.poll_completions(&mut tx_cq).unwrap_err();
        assert_eq!(err.syndrome, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR);
        assert_eq!(small_sq.submissions_completed(), 1);
        assert_eq!(small_sq.stats.tx_completions, 2);
        assert_eq!(tx_cq.ci(), 2);
        assert_eq!(cq_mem.read_dbr(0), 2);
    }

    #[test]
    fn mprq_two_byte_shift_subtracts_pad_from_byte_cnt_and_lro() {
        let rq_mem = SimRingMem::new(4 * MPRQ_WQE_SIZE);
        let pool = MprqPool::new(2, 10, 4, 0x5555, HugepagePolicy::RegularOnly).unwrap();
        let mut mprq =
            unsafe { MprqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 4, true, pool) };
        assert_eq!(mprq.refill(2), 2);
        let (chunk0, _) = mprq.posted_wqe_at(0);

        // Build a 2-segment LRO Ethernet+IPv4+TCP frame (54B hdr + 2896B payload = 2950B)
        // placed at `stride 0 + 2B shift` (with 2 zero pad bytes before the Ethernet header).
        // Hardware reports `byte_cnt = 2950 + 2 = 2952`.
        let frame_len = 54 + 2896;
        let mut frame = vec![0xabu8; frame_len];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[14 + 9] = 6; // TCP
        frame[34 + 12] = 0x50; // 20B TCP hdr
        unsafe {
            let dst = mprq.pool_mut().chunk_slice_mut(chunk0, 0, 2 + frame_len);
            dst[0] = 0;
            dst[1] = 0;
            dst[2..].copy_from_slice(&frame);
        }

        let cqe = Cqe64 {
            wqe_id: 0u16.to_be(),
            wqe_counter: 0u16.to_be(),
            byte_cnt: ((3u32 << 16) | ((frame_len + 2) as u32)).to_be(),
            srqn_lro_num_seg: (2u32 << 24).to_be(),
            lro_min_ttl: 64,
            lro_tcp_win: 32_768u16.to_be(),
            hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK,
            l4_l3_hdr_type: (2 << 2) | (4 << 4),
            op_own: MLX5_CQE_RESP_SEND << 4,
            ..Default::default()
        };
        let rx_info = cqe.decode_rx(true);

        let comp = mprq.complete(rx_info).unwrap();
        assert_eq!(comp.byte_offset, 2);
        assert_eq!(comp.len, frame_len as u32);
        assert_eq!(comp.tcp_segment_size, NonZeroU16::new(1448));

        let rx_frame = unsafe { mprq.promote_to_frame(comp) };
        assert_eq!(rx_frame.len(), frame_len);
        // IPv4 total_len must equal `frame_len - 14` (excluding the 2-byte HW pad).
        let ip_tot_len = u16::from_be_bytes([rx_frame.as_slice()[16], rx_frame.as_slice()[17]]);
        assert_eq!(usize::from(ip_tot_len), frame_len - 14);
        assert_eq!(&rx_frame.as_slice()[54..], &[0xabu8; 2896]);
    }
}
