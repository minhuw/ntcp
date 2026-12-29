//! Pure-Rust ConnectX data-plane ring state machines: [`CqRing`], [`RegularRxPool`]/[`RegularRqRing`],
//! [`MprqPool`]/[`MprqRing`], [`Mlx5ChunkPool`], [`TxBouncePool`], and [`SqRing`].

#[cfg(any(feature = "native", test))]
use crate::cqe::MLX5_CQE_INIT_OP_OWN;
use crate::{
    RxQueueStats, TX_STAGE_LEN, TxQueueStats,
    cqe::{
        Cqe64, CqeDecompressor, ErrCqeInfo, RxCqeInfo, TxCqeInfo, apply_lro_header_fixup,
        cqe64_ptr_at,
    },
    prm::{CqeSize, InlineMode, MiniCqeResFormat},
    wqe::{
        DS_SIZE, MAX_WQE_DS, MLX5_OPC_MOD_WAIT_TIME, MLX5_OPCODE_ENHANCED_MPSW, MLX5_OPCODE_LSO,
        MLX5_OPCODE_SEND, MLX5_OPCODE_WAIT, MLX5_WQE_CTRL_CQ_UPDATE, WQEBB_SIZE, WqeCtrlSeg,
        WqeDataSeg, WqeEthSeg, WqeInlineHeader, WqeWaitSeg, ds_to_wqebbs, eth_seg_ds_count,
        inline_seg_ds_count, read_circular, ring_blueflame, write_circular, write_cq_dbr,
        write_rq_dbr, write_sq_dbr, zero_circular,
    },
};
#[cfg(any(feature = "native", test))]
use ntcp_io::{
    mem::HugepagePolicy,
    slab::{RxSlabVtable, TxChunkSlabVtable},
};
use ntcp_io::{
    FreeIndexRing, RX_BURST_MAX, RxFrame, RxFrameVtable, TcpSegmentationError, TransmitError,
    TxChunk, TxOutcome,
    mem::AlignedRegion,
    slab::{FixedRxSlab, SlabMemory, TxBounceSlab, TxChunkDmaRef, TxChunkSlab},
};
#[cfg(any(feature = "native", test))]
use std::io;
use std::{
    num::NonZeroU16,
    ops::Deref,
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering, fence},
};

#[inline]
fn record_rx_cqe_stats(stats: &mut RxQueueStats, len: u32, cqe: &RxCqeInfo) {
    stats.packets += 1;
    stats.bytes += u64::from(len);
    stats.compressed_cqes += u64::from(cqe.from_compressed);
    stats.csum_l3_good += u64::from(cqe.l3_ok);
    stats.csum_l4_good += u64::from(cqe.l4_ok);
}

// ---------------------------------------------------------------------------
// 1. Completion Queue Ring (`CqRing`)
// ---------------------------------------------------------------------------

pub struct CqRing {
    buf: *mut u8,
    dbr: *mut u32,
    log_cq_size: u8,
    cqe_size: CqeSize,
    mini_format: MiniCqeResFormat,
    ci: u32,
    decomp: CqeDecompressor,
}

// SAFETY: owned exclusively by one queue thread; backing DMA memory outlives `CqRing`.
unsafe impl Send for CqRing {}

impl CqRing {
    /// # Safety
    /// `buf` must hold `(1 << log_cq_size) * cqe_size.bytes()` aligned bytes and `dbr` >= 8 bytes.
    #[cfg(any(feature = "native", test))]
    pub unsafe fn new(
        buf: *mut u8,
        dbr: *mut u32,
        log_cq_size: u8,
        cqe_size: CqeSize,
        mini_format: MiniCqeResFormat,
    ) -> Self {
        assert!((1..=24).contains(&log_cq_size));
        for slot in 0..(1usize << log_cq_size) {
            unsafe { ptr::write_volatile(&mut (*cqe64_ptr_at(buf, slot, cqe_size)).op_own, MLX5_CQE_INIT_OP_OWN) };
        }
        Self { buf, dbr, log_cq_size, cqe_size, mini_format, ci: 0, decomp: CqeDecompressor::default() }
    }

    #[cfg(test)] #[inline] pub fn ci(&self) -> u32 { self.ci }

    #[inline(always)]
    fn peek_valid_cqe(&self) -> Option<&Cqe64> {
        let slot = (self.ci as usize) & ((1usize << self.log_cq_size) - 1);
        // SAFETY: `slot` is masked to CQ bounds.
        let cqe = unsafe { &*cqe64_ptr_at(self.buf, slot, self.cqe_size) };
        cqe.is_valid(self.ci, self.log_cq_size).then_some(cqe)
    }

    #[inline]
    pub fn poll_rx(&mut self, is_mprq: bool) -> Option<Result<RxCqeInfo, ErrCqeInfo>> {
        if self.decomp.is_active() {
            let info = unsafe {
                self.decomp.next_entry(self.buf, &mut self.ci, self.log_cq_size, self.cqe_size, self.mini_format, is_mprq)
            };
            return Some(Ok(info));
        }
        let cqe = self.peek_valid_cqe()?;
        if cqe.is_error() {
            let err = cqe.decode_error();
            self.ci = self.ci.wrapping_add(1);
            return Some(Err(err));
        }
        if cqe.is_compressed() {
            let info = unsafe {
                self.decomp.start(self.buf, &mut self.ci, self.log_cq_size, self.cqe_size, self.mini_format, is_mprq)
            };
            return Some(Ok(info));
        }
        let info = cqe.decode_rx(is_mprq);
        self.ci = self.ci.wrapping_add(1);
        Some(Ok(info))
    }

    #[inline]
    pub fn poll_tx(&mut self) -> Option<Result<TxCqeInfo, ErrCqeInfo>> {
        let cqe = self.peek_valid_cqe()?;
        let res = if cqe.is_error() { Err(cqe.decode_error()) } else { Ok(cqe.decode_tx()) };
        self.ci = self.ci.wrapping_add(1);
        Some(res)
    }

    #[inline]
    pub fn commit_dbr(&self) {
        unsafe { write_cq_dbr(self.dbr, self.ci) };
    }
}

// ---------------------------------------------------------------------------
// 2. MR-Backed Slab Memory & Regular RQ (`MrRegion`, `RegularRxPool`, `RegularRqRing`)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct MrRegion {
    region: AlignedRegion,
    lkey: AtomicU32,
}

impl MrRegion {
    #[cfg(any(feature = "native", test))]
    pub fn allocate(bytes: usize, lkey: u32, policy: HugepagePolicy) -> io::Result<Self> {
        Ok(Self { region: AlignedRegion::allocate(bytes, policy)?, lkey: AtomicU32::new(lkey) })
    }
    #[cfg(feature = "native")] #[inline] pub fn region(&self) -> &AlignedRegion { &self.region }
    #[inline] pub fn lkey(&self) -> u32 { self.lkey.load(Ordering::Acquire) }
    #[cfg(any(feature = "native", test))] #[inline] pub fn set_lkey(&self, lkey: u32) { self.lkey.store(lkey, Ordering::Release); }
}

impl SlabMemory for MrRegion {
    #[inline] fn as_mut_ptr(&self) -> *mut u8 { self.region.as_mut_ptr() }
    #[inline] fn len(&self) -> usize { self.region.len() }
}

macro_rules! impl_mr_pool {
    ($wrapper:ident, $slab:ty, $set_cfg:meta) => {
        impl Deref for $wrapper {
            type Target = $slab;
            #[inline] fn deref(&self) -> &Self::Target { &self.0 }
        }
        impl $wrapper {
            #[$set_cfg] pub fn set_lkey(&self, lkey: u32) { self.0.memory().set_lkey(lkey); }
            #[cfg(feature = "native")] #[inline] pub fn region(&self) -> &AlignedRegion { self.0.memory().region() }
        }
    };
}

#[cfg(any(feature = "native", test))]
pub static REGULAR_RX_FRAME_VTABLE: RxSlabVtable<MrRegion> = RxSlabVtable::new();

#[derive(Clone, Debug)]
pub struct RegularRxPool(FixedRxSlab<MrRegion>);
impl_mr_pool!(RegularRxPool, FixedRxSlab<MrRegion>, cfg(feature = "native"));

impl RegularRxPool {
    #[cfg(any(feature = "native", test))]
    pub fn new(num_slots: u32, slot_size: u32, lkey: u32, policy: HugepagePolicy) -> io::Result<Self> {
        let total = FixedRxSlab::<MrRegion>::required_bytes(num_slots, slot_size)?;
        let mr = MrRegion::allocate(total, lkey, policy)?;
        Ok(Self(FixedRxSlab::from_memory(mr, num_slots, slot_size, &REGULAR_RX_FRAME_VTABLE)?))
    }

    #[inline] pub fn lkey(&self) -> u32 { self.0.memory().lkey() }
    #[inline] pub fn slot_addr(&self, slot_idx: u32) -> u64 { self.0.slot_dma_addr(slot_idx) }
}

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

// SAFETY: owned exclusively by one RX queue thread.
unsafe impl Send for RegularRqRing {}

impl RegularRqRing {
    /// # Safety
    /// `rq_buf` must hold `rq_size * 16` bytes and `dbr` 8 bytes for this ring's lifetime.
    #[cfg(any(feature = "native", test))]
    pub unsafe fn new(rq_buf: *mut u8, dbr: *mut u32, rq_size: u16, pool: RegularRxPool) -> Self {
        assert!(rq_size >= 2 && rq_size.is_power_of_two());
        unsafe { write_rq_dbr(dbr, 0) };
        Self {
            rq_buf, dbr, rq_size, pi: 0, ci: 0,
            sw_slots: vec![u32::MAX; usize::from(rq_size)].into_boxed_slice(),
            pool, stats: RxQueueStats::default(),
        }
    }

    #[cfg(test)] #[inline] pub fn pool(&self) -> &RegularRxPool { &self.pool }
    #[cfg(test)] #[inline] pub fn pool_mut(&mut self) -> &mut RegularRxPool { &mut self.pool }
    #[inline] pub fn posted_count(&self) -> usize { usize::from(self.pi.wrapping_sub(self.ci)) }
    #[inline] pub fn rq_size(&self) -> u16 { self.rq_size }
    #[inline] pub fn rx_frame_truesize(&self) -> u32 { self.pool.slot_size() }
    #[inline] pub fn completion_ptr(&self, comp: RegularRxCompletion) -> *const u8 { self.pool.slot_addr(comp.slot_idx) as usize as *const u8 }
    #[inline] pub fn rx_frames_outstanding(&self) -> usize { self.pool.outstanding_frames() }
    #[inline] pub fn rx_frame_budget(&self) -> usize {
        (self.pool.num_slots() as usize).saturating_sub(usize::from(self.rq_size)).saturating_sub(RX_BURST_MAX)
    }

    pub fn refill(&mut self, max: usize) -> usize {
        let target = usize::from(self.rq_size).saturating_sub(self.posted_count()).min(max);
        if target == 0 { return 0; }
        let (mask, lkey, slot_size) = (usize::from(self.rq_size) - 1, self.pool.lkey(), self.pool.slot_size());
        let mut posted = 0usize;
        while posted < target {
            let Some(slot_idx) = self.pool.try_alloc_slot() else {
                self.stats.rx_nombuf += 1;
                break;
            };
            let wqe_idx = usize::from(self.pi) & mask;
            let dseg = WqeDataSeg::new(slot_size, lkey, self.pool.slot_addr(slot_idx));
            unsafe { ptr::write(self.rq_buf.add(wqe_idx * DS_SIZE).cast::<WqeDataSeg>(), dseg) };
            self.sw_slots[wqe_idx] = slot_idx;
            self.pi = self.pi.wrapping_add(1);
            posted += 1;
        }
        if posted > 0 {
            self.stats.reposted_wqes += posted as u64;
            unsafe { write_rq_dbr(self.dbr, self.pi) };
        }
        posted
    }

    pub fn complete(&mut self, cqe: RxCqeInfo) -> RegularRxCompletion {
        let wqe_idx = usize::from(cqe.wqe_counter) & (usize::from(self.rq_size) - 1);
        let slot_idx = self.sw_slots[wqe_idx];
        debug_assert_ne!(slot_idx, u32::MAX, "completing unposted RQ slot {wqe_idx}");
        self.sw_slots[wqe_idx] = u32::MAX;
        self.ci = self.ci.wrapping_add(1);
        let len = cqe.byte_cnt.min(self.pool.slot_size());
        record_rx_cqe_stats(&mut self.stats, len, &cqe);
        RegularRxCompletion { slot_idx, len, cqe }
    }

    /// # Safety
    /// `comp` must come from [`Self::complete`] and not have been released or promoted.
    #[inline]
    pub unsafe fn promote_to_frame(&self, comp: RegularRxCompletion) -> RxFrame {
        unsafe { self.pool.into_rx_frame(comp.slot_idx, comp.len) }
    }

    #[inline]
    pub fn release_completion(&self, comp: RegularRxCompletion) { self.pool.release_slot(comp.slot_idx); }

    #[cfg(test)]
    pub fn posted_wqe_at(&self, wqe_idx: u16) -> (u32, WqeDataSeg) {
        let idx = usize::from(wqe_idx) & (usize::from(self.rq_size) - 1);
        (self.sw_slots[idx], unsafe { ptr::read(self.rq_buf.add(idx * DS_SIZE).cast::<WqeDataSeg>()) })
    }
}

impl Drop for RegularRqRing {
    fn drop(&mut self) {
        let mask = usize::from(self.rq_size) - 1;
        while self.ci != self.pi {
            let idx = usize::from(self.ci) & mask;
            if self.sw_slots[idx] != u32::MAX {
                let slot = std::mem::replace(&mut self.sw_slots[idx], u32::MAX);
                self.pool.release_slot(slot);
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
        unsafe { self.region.as_mut_ptr().add((chunk_idx as usize) * self.chunk_bytes) }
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
        if unsafe { (*ptr).pool_refs.fetch_sub(1, Ordering::Release) } == 1 {
            fence(Ordering::Acquire);
            drop(unsafe { Box::from_raw(ptr) });
        }
    }
}

pub static MPRQ_RX_FRAME_VTABLE: RxFrameVtable = RxFrameVtable { release: release_mprq_rx_frame };

unsafe fn release_mprq_rx_frame(context: *mut (), token: usize) {
    let inner_ptr = context.cast::<MprqPoolInner>();
    let inner = unsafe { &*inner_ptr };
    inner.release_chunk_ref(token as u32);
    inner.outstanding_frames.fetch_sub(1, Ordering::Relaxed);
    unsafe { MprqPoolInner::release_pool_ref(inner_ptr) };
}

/// Contiguous multi-stride MPRQ buffer pool with per-chunk atomic refcounting.
pub struct MprqPool { inner: NonNull<MprqPoolInner> }

// SAFETY: `MprqPoolInner` is synchronized via atomics and lock-free `FreeIndexRing`.
unsafe impl Send for MprqPool {}
unsafe impl Sync for MprqPool {}

impl MprqPool {
    #[cfg(any(feature = "native", test))]
    pub fn new(
        num_chunks: u32,
        log_stride_bytes: u8,
        log_num_strides: u8,
        lkey: u32,
        policy: HugepagePolicy,
    ) -> io::Result<Self> {
        if num_chunks == 0 || !(6..=13).contains(&log_stride_bytes) || !(3..=16).contains(&log_num_strides) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid MprqPool geometry"));
        }
        let (stride_bytes, strides_per_wqe) = (1u32 << log_stride_bytes, 1u32 << log_num_strides);
        let chunk_bytes = (stride_bytes as usize).checked_mul(strides_per_wqe as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "MPRQ chunk overflow"))?;
        let total_bytes = (num_chunks as usize).checked_mul(chunk_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "MPRQ slab overflow"))?;
        let region = AlignedRegion::allocate(total_bytes, policy)?;
        let free_chunks = FreeIndexRing::new(num_chunks as usize);
        free_chunks.populate_range(num_chunks);
        let boxed = Box::new(MprqPoolInner {
            region, lkey: AtomicU32::new(lkey), stride_bytes, strides_per_wqe, chunk_bytes, num_chunks,
            chunk_refs: (0..num_chunks).map(|_| AtomicU32::new(0)).collect(),
            free_chunks, outstanding_frames: AtomicUsize::new(0), pool_refs: AtomicUsize::new(1),
        });
        Ok(Self { inner: NonNull::from(Box::leak(boxed)) })
    }

    #[inline(always)] fn inner(&self) -> &MprqPoolInner { unsafe { self.inner.as_ref() } }
    #[cfg(feature = "native")] pub fn set_lkey(&self, lkey: u32) { self.inner().lkey.store(lkey, Ordering::Release); }
    #[cfg(feature = "native")] #[inline] pub fn region(&self) -> &AlignedRegion { &self.inner().region }
    #[inline] pub fn stride_bytes(&self) -> u32 { self.inner().stride_bytes }
    #[inline] pub fn strides_per_wqe(&self) -> u32 { self.inner().strides_per_wqe }
    #[inline] pub fn chunk_bytes(&self) -> usize { self.inner().chunk_bytes }
    #[inline] pub fn num_chunks(&self) -> u32 { self.inner().num_chunks }
    #[cfg(test)] #[inline] pub fn free_chunk_count(&self) -> usize { self.inner().free_chunks.approx_len() }
    #[inline] pub fn outstanding_frames(&self) -> usize { self.inner().outstanding_frames.load(Ordering::Relaxed) }
    #[cfg(test)] #[inline] pub fn chunk_refcnt(&self, idx: u32) -> u32 { self.inner().chunk_refs[idx as usize].load(Ordering::Acquire) }
    #[inline] pub fn chunk_addr(&self, idx: u32) -> u64 { self.inner().chunk_ptr(idx) as usize as u64 }

    /// # Safety
    /// Caller must ensure exclusive write access to `byte_offset..byte_offset + len`.
    #[inline]
    pub unsafe fn chunk_slice_mut(&mut self, chunk_idx: u32, byte_offset: usize, len: usize) -> &mut [u8] {
        let inner = self.inner();
        debug_assert!(byte_offset + len <= inner.chunk_bytes);
        unsafe { slice::from_raw_parts_mut(inner.chunk_ptr(chunk_idx).add(byte_offset), len) }
    }

    /// # Safety
    /// `chunk_idx` must have `chunk_refs >= 1` and hold completed immutable packet bytes.
    pub unsafe fn into_rx_frame(&self, chunk_idx: u32, byte_offset: usize, len: u32, consumed_strides: u16) -> RxFrame {
        let inner = self.inner();
        debug_assert!(byte_offset + (len as usize) <= inner.chunk_bytes);
        let prev = inner.chunk_refs[chunk_idx as usize].fetch_add(1, Ordering::Relaxed);
        debug_assert!(prev >= 1, "cannot borrow from unreferenced MPRQ chunk");
        inner.pool_refs.fetch_add(1, Ordering::Relaxed);
        inner.outstanding_frames.fetch_add(1, Ordering::Relaxed);
        let truesize = (u32::from(consumed_strides).max(1) * inner.stride_bytes).max(len);
        let data = NonNull::new(unsafe { inner.chunk_ptr(chunk_idx).add(byte_offset) }).expect("non-null MPRQ frame pointer");
        unsafe { RxFrame::from_raw_parts(data, len, truesize, &MPRQ_RX_FRAME_VTABLE, self.inner.as_ptr().cast(), chunk_idx as usize) }
    }
}

impl Drop for MprqPool {
    fn drop(&mut self) { unsafe { MprqPoolInner::release_pool_ref(self.inner.as_ptr()) }; }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MprqCompletion {
    pub chunk_idx: u32,
    pub byte_offset: usize,
    pub len: u32,
    pub consumed_strides: u16,
    chunk_exhausted: bool,
    pub tcp_segment_size: Option<NonZeroU16>,
    pub cqe: RxCqeInfo,
}

/// Size of one Striding MPRQ WQE (`mlx5_wqe_srq_next_seg` + `mlx5_wqe_data_seg`).
pub const MPRQ_WQE_SIZE: usize = 32;

/// Software state for a Linked-List Striding MPRQ (`log_wq_stride = 5`).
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
    /// # Safety
    /// `rq_buf` must hold `rq_size * MPRQ_WQE_SIZE` bytes and `dbr` 8 bytes.
    #[cfg(any(feature = "native", test))]
    pub unsafe fn new(rq_buf: *mut u8, dbr: *mut u32, rq_size: u16, two_byte_shift: bool, pool: MprqPool) -> Self {
        assert!(rq_size >= 2 && rq_size.is_power_of_two());
        let (n, mask) = (usize::from(rq_size), rq_size - 1);
        for i in 0..n {
            let mut next_seg = [0u8; DS_SIZE];
            next_seg[2..4].copy_from_slice(&(((i as u16).wrapping_add(1)) & mask).to_be_bytes());
            unsafe { ptr::copy_nonoverlapping(next_seg.as_ptr(), rq_buf.add(i * MPRQ_WQE_SIZE), DS_SIZE) };
        }
        unsafe { write_rq_dbr(dbr, 0) };
        Self {
            rq_buf, dbr, rq_size, pi: 0, ci: 0,
            sw_chunks: vec![u32::MAX; n].into_boxed_slice(),
            sw_consumed_strides: vec![0; n].into_boxed_slice(),
            two_byte_shift, pool, stats: RxQueueStats::default(),
        }
    }

    #[inline] pub fn pool(&self) -> &MprqPool { &self.pool }
    #[cfg(test)] #[inline] pub fn pool_mut(&mut self) -> &mut MprqPool { &mut self.pool }
    #[inline] pub fn posted_count(&self) -> usize { usize::from(self.pi.wrapping_sub(self.ci)) }
    #[inline] pub fn rq_size(&self) -> u16 { self.rq_size }
    #[inline] pub fn rx_frame_truesize(&self) -> u32 { self.pool.stride_bytes() }
    #[inline] pub fn rx_frames_outstanding(&self) -> usize { self.pool.outstanding_frames() }
    #[inline] pub fn completion_ptr(&self, comp: MprqCompletion) -> *const u8 {
        ((self.pool.chunk_addr(comp.chunk_idx) as usize) + comp.byte_offset) as *const u8
    }
    #[inline] pub fn rx_frame_budget(&self) -> usize {
        let spare = (self.pool.num_chunks() as usize).saturating_sub(usize::from(self.rq_size));
        spare.saturating_mul((self.pool.strides_per_wqe() as usize / 8).max(1))
    }

    pub fn refill(&mut self, max: usize) -> usize {
        let target = usize::from(self.rq_size).saturating_sub(self.posted_count()).min(max);
        if target == 0 { return 0; }
        let mask = usize::from(self.rq_size) - 1;
        let inner = self.pool.inner();
        let (lkey, chunk_bytes) = (inner.lkey.load(Ordering::Acquire), inner.chunk_bytes as u32);
        let mut posted = 0usize;
        while posted < target {
            let Some(chunk_idx) = inner.free_chunks.try_pop() else {
                self.stats.rx_nombuf += 1;
                break;
            };
            let prev = inner.chunk_refs[chunk_idx as usize].swap(1, Ordering::Release);
            debug_assert_eq!(prev, 0, "popped MPRQ chunk {chunk_idx} had nonzero refs");
            let wqe_idx = usize::from(self.pi) & mask;
            let dseg = WqeDataSeg::new(chunk_bytes, lkey, self.pool.chunk_addr(chunk_idx));
            unsafe { ptr::write(self.rq_buf.add(wqe_idx * MPRQ_WQE_SIZE + DS_SIZE).cast::<WqeDataSeg>(), dseg) };
            self.sw_chunks[wqe_idx] = chunk_idx;
            self.sw_consumed_strides[wqe_idx] = 0;
            self.pi = self.pi.wrapping_add(1);
            posted += 1;
        }
        if posted > 0 {
            self.stats.reposted_wqes += posted as u64;
            unsafe { write_rq_dbr(self.dbr, self.pi) };
        }
        posted
    }

    pub fn complete(&mut self, cqe: RxCqeInfo) -> Option<MprqCompletion> {
        let wqe_idx = usize::from(cqe.wqe_id) & (usize::from(self.rq_size) - 1);
        let chunk_idx = self.sw_chunks[wqe_idx];
        debug_assert_ne!(chunk_idx, u32::MAX, "completing unposted MPRQ WQE {wqe_idx}");
        self.sw_consumed_strides[wqe_idx] = self.sw_consumed_strides[wqe_idx].saturating_add(u32::from(cqe.mprq_consumed_strides));
        let chunk_exhausted = self.sw_consumed_strides[wqe_idx] >= self.pool.strides_per_wqe();
        if chunk_exhausted {
            self.sw_chunks[wqe_idx] = u32::MAX;
            self.sw_consumed_strides[wqe_idx] = 0;
            self.ci = self.ci.wrapping_add(1);
        }
        if cqe.mprq_is_filler {
            self.stats.filler_cqes += 1;
            if chunk_exhausted { self.pool.inner().release_chunk_ref(chunk_idx); }
            return None;
        }

        let shift = if self.two_byte_shift { 2usize } else { 0 };
        let byte_offset = usize::from(cqe.wqe_counter) * (self.pool.stride_bytes() as usize) + shift;
        let len = (cqe.byte_cnt as usize).saturating_sub(shift).min(self.pool.chunk_bytes().saturating_sub(byte_offset)) as u32;
        let tcp_segment_size = if cqe.is_lro() {
            self.stats.lro_packets += 1;
            apply_lro_header_fixup(unsafe { self.pool.chunk_slice_mut(chunk_idx, byte_offset, len as usize) }, &cqe)
        } else {
            None
        };
        record_rx_cqe_stats(&mut self.stats, len, &cqe);
        Some(MprqCompletion { chunk_idx, byte_offset, len, consumed_strides: cqe.mprq_consumed_strides, chunk_exhausted, tcp_segment_size, cqe })
    }

    /// # Safety
    /// `comp` must come from [`Self::complete`] and be consumed once.
    pub unsafe fn promote_to_frame(&self, comp: MprqCompletion) -> RxFrame {
        let frame = unsafe { self.pool.into_rx_frame(comp.chunk_idx, comp.byte_offset, comp.len, comp.consumed_strides) };
        if comp.chunk_exhausted { self.pool.inner().release_chunk_ref(comp.chunk_idx); }
        frame
    }

    pub fn release_completion(&self, comp: MprqCompletion) {
        if comp.chunk_exhausted { self.pool.inner().release_chunk_ref(comp.chunk_idx); }
    }

    #[cfg(test)]
    pub fn posted_wqe_at(&self, wqe_idx: u16) -> (u32, WqeDataSeg) {
        let idx = usize::from(wqe_idx) & (usize::from(self.rq_size) - 1);
        (self.sw_chunks[idx], unsafe { ptr::read(self.rq_buf.add(idx * MPRQ_WQE_SIZE + DS_SIZE).cast::<WqeDataSeg>()) })
    }
}

impl Drop for MprqRing {
    fn drop(&mut self) {
        let mask = usize::from(self.rq_size) - 1;
        while self.ci != self.pi {
            let idx = usize::from(self.ci) & mask;
            if self.sw_chunks[idx] != u32::MAX {
                let chunk = std::mem::replace(&mut self.sw_chunks[idx], u32::MAX);
                self.pool.inner().release_chunk_ref(chunk);
            }
            self.ci = self.ci.wrapping_add(1);
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Pre-Registered MR `Mlx5ChunkPool` & `TxBouncePool`
// ---------------------------------------------------------------------------

#[cfg(any(feature = "native", test))]
pub static MLX5_TX_CHUNK_VTABLE: TxChunkSlabVtable<MrRegion> = TxChunkSlabVtable::new();

pub type Mlx5ChunkDmaRef = TxChunkDmaRef<MrRegion>;

#[derive(Clone, Debug)]
pub struct Mlx5ChunkPool(TxChunkSlab<MrRegion>);
impl_mr_pool!(Mlx5ChunkPool, TxChunkSlab<MrRegion>, cfg(any(feature = "native", test)));

impl Mlx5ChunkPool {
    #[cfg(any(feature = "native", test))]
    pub fn new(chunk_count: u32, chunk_size: usize, lkey: u32, policy: HugepagePolicy) -> io::Result<Self> {
        let total = TxChunkSlab::<MrRegion>::required_bytes(chunk_count, chunk_size)?;
        let mr = MrRegion::allocate(total, lkey, policy)?;
        Ok(Self(TxChunkSlab::from_memory(mr, chunk_count, chunk_size, &MLX5_TX_CHUNK_VTABLE)?))
    }

    #[cfg(test)] #[inline] pub fn lkey(&self) -> u32 { self.0.memory().lkey() }

    pub fn copy_slices_in(&self, slices: &[&[u8]]) -> Option<(u64, u32, u32, Mlx5ChunkDmaRef)> {
        let (addr, total, dma_ref) = self.0.copy_slices_in(slices)?;
        Some((addr, self.0.memory().lkey(), total as u32, dma_ref))
    }

    pub fn retain_chunk_slice(&self, chunk: &TxChunk, offset: usize, len: usize) -> Option<(u64, u32, Mlx5ChunkDmaRef)> {
        let (addr, dma_ref) = self.0.retain_chunk_slice(chunk, offset, len)?;
        Some((addr, self.0.memory().lkey(), dma_ref))
    }
}

pub type TxBounceLease = ntcp_io::slab::TxBounceLease<MrRegion>;

#[derive(Clone, Debug)]
pub struct TxBouncePool(TxBounceSlab<MrRegion>);
impl_mr_pool!(TxBouncePool, TxBounceSlab<MrRegion>, cfg(feature = "native"));

impl TxBouncePool {
    #[cfg(any(feature = "native", test))]
    pub fn new(buf_count: u32, buf_size: usize, lkey: u32, policy: HugepagePolicy) -> io::Result<Self> {
        let total = TxBounceSlab::<MrRegion>::required_bytes(buf_count, buf_size)?;
        let mr = MrRegion::allocate(total, lkey, policy)?;
        Ok(Self(TxBounceSlab::from_memory(mr, buf_count, buf_size)?))
    }

    pub fn copy_in(&self, bytes: &[u8]) -> Option<(u64, u32, u32, TxBounceLease)> {
        let (addr, len, lease) = self.0.copy_in_lease(bytes)?;
        Some((addr, self.0.memory().lkey(), len as u32, lease))
    }

    pub fn copy_slices_in(&self, slices: &[&[u8]]) -> Option<(u64, u32, u32, TxBounceLease)> {
        let (addr, len, lease) = self.0.copy_slices_in(slices)?;
        Some((addr, self.0.memory().lkey(), len as u32, lease))
    }
}

// ---------------------------------------------------------------------------
// 5. Send Queue Ring (`SqRing`) — 64 B WQEBB Circular Ring
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub enum TxRetention {
    Bounce(TxBounceLease),
    Chunk(Mlx5ChunkDmaRef),
}

#[derive(Default)]
pub struct TxRetentions {
    inline: [Option<TxRetention>; 4],
    inline_len: usize,
    extra: Vec<TxRetention>,
}

impl TxRetentions {
    #[inline] pub fn new() -> Self { Self::default() }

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
        for slot in &mut self.inline[..self.inline_len] { *slot = None; }
        self.inline_len = 0;
        self.extra.clear();
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SqConfig {
    pub sqn: u32,
    pub sq_wqebbs: u16,
    pub max_wqe_ds: usize,
    pub min_inline_mode: InlineMode,
    pub tx_inline_max: usize,
    pub empw_enabled: bool,
    pub wait_on_time_enabled: bool,
    pub rt_timestamp: bool,
    pub rt_timemask: u64,
    pub bf_size: usize,
    pub tx_cqe_interval: u16,
}

impl Default for SqConfig {
    fn default() -> Self {
        Self {
            sqn: 1, sq_wqebbs: 1024, max_wqe_ds: MAX_WQE_DS, min_inline_mode: InlineMode::L2,
            tx_inline_max: 256, empw_enabled: true, wait_on_time_enabled: false,
            rt_timestamp: false, rt_timemask: u64::MAX, bf_size: 64, tx_cqe_interval: 32,
        }
    }
}

struct OpenEmpw { start_bb: u16, ds_used: usize, cs_flags: u8, pkt_count: u32 }

#[derive(Default)]
struct SqWqeMeta { active: bool, bb_count: u8, submissions: u32, retentions: TxRetentions }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmpwReserveError { Unsupported, WouldBlock }

/// Direct in-place writable inline slice reserved inside an open eMPW WQE.
pub struct EmpwInlineReservation<'a> {
    sq: &'a mut SqRing,
    data_offset: usize,
    len: usize,
    ds_needed: usize,
    committed: bool,
}

impl EmpwInlineReservation<'_> {
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.sq.sq_buf.add(self.data_offset), self.len) }
    }

    #[inline]
    pub fn commit(mut self) {
        self.committed = true;
        self.sq.account_empw_pkt(self.ds_needed);
    }
}

impl Drop for EmpwInlineReservation<'_> {
    fn drop(&mut self) {
        if !self.committed && self.sq.empw.as_ref().is_some_and(|e| e.pkt_count == 0) {
            self.sq.empw = None;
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
    empw_inline_max: usize,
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

// SAFETY: owned exclusively by one TX queue thread.
unsafe impl Send for SqRing {}

#[inline]
fn inline_send_ds(eth_ds: usize, rem_len: usize) -> usize {
    1 + eth_ds + if rem_len > 0 { inline_seg_ds_count(rem_len) } else { 0 }
}

impl SqRing {
    /// # Safety
    /// `sq_buf` must hold `cfg.sq_wqebbs * 64` bytes, `dbr` 8 bytes, and `uar_bf_reg` `max(8, 2 * cfg.bf_size)` bytes.
    #[cfg(any(feature = "native", test))]
    pub unsafe fn new(sq_buf: *mut u8, dbr: *mut u32, uar_bf_reg: *mut u8, mut cfg: SqConfig) -> Self {
        assert!(cfg.sq_wqebbs >= 4 && cfg.sq_wqebbs.is_power_of_two());
        assert!((4..=MAX_WQE_DS).contains(&cfg.max_wqe_ds));
        cfg.tx_cqe_interval = cfg.tx_cqe_interval.clamp(1, cfg.sq_wqebbs / 2);
        let ring_bytes = usize::from(cfg.sq_wqebbs) * WQEBB_SIZE;
        // A WQE (including any eMPW appends) has to fit the empty ring. WAIT takes a block of its own.
        cfg.max_wqe_ds = cfg.max_wqe_ds.min(ring_bytes / DS_SIZE);
        // eMPW has two fixed segments followed by an inline header and the whole frame.
        let empw_inline_max = if cfg.empw_enabled {
            cfg.tx_inline_max.min((cfg.max_wqe_ds - 2) * DS_SIZE - size_of::<WqeInlineHeader>())
        } else { 0 };
        Self {
            sq_buf, dbr, uar_bf_reg, bf_offset: 0, cfg, empw_inline_max, ring_bytes,
            pi: 0, ci: 0, uncompleted_signaled: 0, pending_packets: 0,
            last_wqe_start_bb: 0, last_wqe_bb_count: 0, empw: None,
            sw_wqes: (0..usize::from(cfg.sq_wqebbs)).map(|_| SqWqeMeta::default()).collect(),
            submissions_posted: 0, submissions_completed: 0, stats: TxQueueStats::default(),
        }
    }

    #[cfg(test)] #[inline] pub fn pi(&self) -> u16 { self.pi }
    #[cfg(test)] #[inline] pub fn ci(&self) -> u16 { self.ci }
    #[cfg(test)] #[inline] pub fn submissions_posted(&self) -> u64 { self.submissions_posted }
    #[inline] pub fn submissions_completed(&self) -> u64 { self.submissions_completed }
    #[cfg(test)] #[inline] pub fn in_flight_submissions(&self) -> u64 { self.submissions_posted - self.submissions_completed }
    #[cfg(any(feature = "native", test))] #[inline] pub fn wait_on_time_enabled(&self) -> bool { self.cfg.wait_on_time_enabled }
    #[cfg(test)] #[inline] pub fn has_open_empw(&self) -> bool { self.empw.is_some() }
    #[inline] pub fn empw_enabled(&self) -> bool { self.cfg.empw_enabled }
    #[inline] pub fn empw_inline_max(&self) -> usize { self.empw_inline_max }

    #[inline]
    pub fn max_wqe_ds(&self, scheduled: bool) -> usize {
        if scheduled { self.cfg.max_wqe_ds.min((self.ring_bytes - WQEBB_SIZE) / DS_SIZE) } else { self.cfg.max_wqe_ds }
    }

    #[inline]
    pub fn can_inline(&self, total: usize, header_len: usize, scheduled: bool, force_cqe: bool) -> bool {
        if !scheduled && !force_cqe {
            if total <= self.empw_inline_max { return true; }
            if self.cfg.empw_enabled { return false; }
        }
        // SEND can leave padding after a short header in the Ethernet segment.
        let hdr = header_len.min(self.cfg.min_inline_mode.min_inline_bytes());
        total <= self.cfg.tx_inline_max && inline_send_ds(eth_seg_ds_count(hdr), total - hdr) <= self.max_wqe_ds(scheduled)
    }

    #[inline]
    pub fn copy_header_len(&self, header_len: usize, total: usize, scheduled: bool) -> usize {
        // After the control segment, reserve an SGE only if there is a tail to copy.
        let max = (self.max_wqe_ds(scheduled) - 1) * DS_SIZE - std::mem::offset_of!(WqeEthSeg, inline_hdr_start);
        if header_len == total && total <= max { return total; }
        header_len.min((max - DS_SIZE).max(self.cfg.min_inline_mode.min_inline_bytes()))
    }

    #[inline] pub fn min_inline_mode(&self) -> InlineMode { self.cfg.min_inline_mode }
    #[inline] pub fn pending_packets(&self) -> usize { self.pending_packets }
    #[inline] pub fn last_wqe_start_bb(&self) -> u16 { self.last_wqe_start_bb }

    #[inline]
    pub fn free_wqebbs(&self) -> usize {
        let used_closed = usize::from(self.pi.wrapping_sub(self.ci));
        let used_open = self.empw.as_ref().map_or(0, |e| ds_to_wqebbs(e.ds_used));
        usize::from(self.cfg.sq_wqebbs).saturating_sub(used_closed + used_open)
    }

    /// Whether there is room for a packet with `inline_header` octets inline and the rest in one data
    /// segment, sent at a given time if `scheduled`. For a caller that has to copy that rest first: in a
    /// full ring the copy would be for nothing, and again with every try.
    #[inline]
    pub fn has_room_to_copy(&mut self, inline_header: usize, scheduled: bool) -> bool {
        let room = usize::from(scheduled) + ds_to_wqebbs(2 + eth_seg_ds_count(inline_header)) <= self.free_wqebbs();
        self.stats.tx_nombuf += u64::from(!room);
        room
    }

    #[inline] fn ring_slice_mut(&mut self) -> &mut [u8] { unsafe { slice::from_raw_parts_mut(self.sq_buf, self.ring_bytes) } }
    #[inline] fn ring_slice(&self) -> &[u8] { unsafe { slice::from_raw_parts(self.sq_buf, self.ring_bytes) } }
    #[inline] fn bb_byte_offset(&self, bb: u16) -> usize { (usize::from(bb) & (usize::from(self.cfg.sq_wqebbs) - 1)) * WQEBB_SIZE }
    #[inline] fn should_signal(&self, bb_count: u16, force: bool) -> bool {
        force || self.uncompleted_signaled.saturating_add(bb_count) >= self.cfg.tx_cqe_interval
    }

    #[inline]
    fn open_empw_if_none(&mut self, start_bb: u16, cs_flags: u8) {
        if self.empw.is_none() {
            let off = self.bb_byte_offset(start_bb) + DS_SIZE;
            write_circular(self.ring_slice_mut(), off, &WqeEthSeg::new(cs_flags, 0, &[]).to_bytes());
            self.empw = Some(OpenEmpw { start_bb, ds_used: 2, cs_flags, pkt_count: 0 });
        }
    }

    #[inline]
    fn account_empw_pkt(&mut self, ds_needed: usize) {
        let empw = self.empw.as_mut().expect("open eMPW must exist");
        empw.ds_used += ds_needed;
        empw.pkt_count += 1;
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.empw_packets += 1;
        self.stats.inline_packets += 1;
    }

    pub fn close_empw(&mut self, force_cqe: bool) {
        let Some(empw) = self.empw.take() else { return; };
        if empw.pkt_count == 0 { return; }
        let bb_count = ds_to_wqebbs(empw.ds_used) as u16;
        let signal = self.should_signal(bb_count, force_cqe);
        let ctrl = WqeCtrlSeg::new(0, empw.start_bb, MLX5_OPCODE_ENHANCED_MPSW, self.cfg.sqn, empw.ds_used as u8, if signal { MLX5_WQE_CTRL_CQ_UPDATE } else { 0 }, 0);
        let start_off = self.bb_byte_offset(empw.start_bb);
        write_circular(self.ring_slice_mut(), start_off, &ctrl.to_bytes());
        self.zero_wqe_tail(start_off, empw.ds_used);
        self.commit_wqe_meta(empw.start_bb, bb_count, empw.pkt_count, TxRetentions::new(), signal);
        self.stats.empw_wqes += 1;
    }

    #[inline]
    fn zero_wqe_tail(&mut self, start_off: usize, total_ds: usize) {
        let used = total_ds * DS_SIZE;
        let total = ds_to_wqebbs(total_ds) * WQEBB_SIZE;
        if total > used { zero_circular(self.ring_slice_mut(), start_off + used, total - used); }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn write_ctrl_eth(&mut self, start_bb: u16, opcode: u8, mss: u16, total_ds: usize, eth_ds: usize, eth_hdr: &[u8], cs_flags: u8, signal: bool) -> usize {
        let start_off = self.bb_byte_offset(start_bb);
        let ctrl = WqeCtrlSeg::new(0, start_bb, opcode, self.cfg.sqn, total_ds as u8, if signal { MLX5_WQE_CTRL_CQ_UPDATE } else { 0 }, 0);
        let eth = WqeEthSeg::new(cs_flags, mss, eth_hdr);
        let ring = self.ring_slice_mut();
        write_circular(ring, start_off, &ctrl.to_bytes());
        write_circular(ring, start_off + DS_SIZE, &eth.to_bytes());
        if eth_hdr.len() > 2 {
            write_circular(ring, start_off + 2 * DS_SIZE, &eth_hdr[2..]);
            let eth_pad = eth_ds * DS_SIZE - (14 + eth_hdr.len());
            if eth_pad > 0 { zero_circular(ring, start_off + DS_SIZE + 14 + eth_hdr.len(), eth_pad); }
        }
        start_off
    }

    fn post_wait_prefix(&mut self, timestamp: u64) {
        let wait_bb = self.pi;
        let start_off = self.bb_byte_offset(wait_bb);
        let ctrl = WqeCtrlSeg::new(MLX5_OPC_MOD_WAIT_TIME, wait_bb, MLX5_OPCODE_WAIT, self.cfg.sqn, 3, 0, 0);
        let wseg = WqeWaitSeg::wait_on_time(timestamp, self.cfg.rt_timemask, self.cfg.rt_timestamp);
        let ring = self.ring_slice_mut();
        write_circular(ring, start_off, &ctrl.to_bytes());
        write_circular(ring, start_off + DS_SIZE, &wseg.to_bytes());
        zero_circular(ring, start_off + 3 * DS_SIZE, DS_SIZE);
        self.commit_wqe_meta(wait_bb, 1, 0, TxRetentions::new(), false);
        self.stats.wait_wqes += 1;
    }

    fn commit_wqe_meta(&mut self, start_bb: u16, bb_count: u16, submissions: u32, retentions: TxRetentions, signaled: bool) {
        let idx = usize::from(start_bb) & (usize::from(self.cfg.sq_wqebbs) - 1);
        debug_assert!(!self.sw_wqes[idx].active, "SQ overwrite of live WQE {idx}");
        self.sw_wqes[idx] = SqWqeMeta { active: true, bb_count: bb_count as u8, submissions, retentions };
        self.pi = start_bb.wrapping_add(bb_count);
        self.last_wqe_start_bb = start_bb;
        self.last_wqe_bb_count = usize::from(bb_count);
        self.uncompleted_signaled = if signaled { 0 } else { self.uncompleted_signaled.saturating_add(bb_count) };
    }

    pub fn try_reserve_empw_inline_mut(&mut self, len: usize, cs_flags: u8) -> Result<EmpwInlineReservation<'_>, EmpwReserveError> {
        if len == 0 || len > self.empw_inline_max {
            return Err(EmpwReserveError::Unsupported);
        }
        let ds_needed = inline_seg_ds_count(len);
        let need_new = self.empw.as_ref().is_none_or(|e| e.cs_flags != cs_flags || e.ds_used + ds_needed > self.cfg.max_wqe_ds);
        let (start_bb, cur_ds, old_bbs) = if need_new {
            let next_pi = match &self.empw {
                Some(e) if e.pkt_count > 0 => e.start_bb.wrapping_add(ds_to_wqebbs(e.ds_used) as u16),
                _ => self.pi,
            };
            (next_pi, 2, 0)
        } else {
            let e = self.empw.as_ref().unwrap();
            (e.start_bb, e.ds_used, ds_to_wqebbs(e.ds_used))
        };
        if ds_to_wqebbs(cur_ds + ds_needed) - old_bbs > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return Err(EmpwReserveError::WouldBlock);
        }
        let seg_off = (self.bb_byte_offset(start_bb) + cur_ds * DS_SIZE) & (self.ring_bytes - 1);
        let seg_bytes = ds_needed * DS_SIZE;
        if seg_off + seg_bytes > self.ring_bytes {
            return Err(EmpwReserveError::Unsupported);
        }
        if need_new { self.close_empw(false); }
        self.open_empw_if_none(start_bb, cs_flags);

        let ring = self.ring_slice_mut();
        ring[seg_off..seg_off + 4].copy_from_slice(&WqeInlineHeader::new(len as u32).to_bytes());
        if seg_off + seg_bytes > seg_off + 4 + len {
            ring[seg_off + 4 + len..seg_off + seg_bytes].fill(0);
        }
        Ok(EmpwInlineReservation { sq: self, data_offset: seg_off + 4, len, ds_needed, committed: false })
    }

    #[cfg(test)]
    pub fn reserve_empw_inline_mut(&mut self, len: usize, cs_flags: u8) -> Option<EmpwInlineReservation<'_>> {
        self.try_reserve_empw_inline_mut(len, cs_flags).ok()
    }

    pub fn post_empw_inline(&mut self, header: &[u8], payload: &[u8], cs_flags: u8) -> TxOutcome {
        if !self.cfg.empw_enabled {
            return self.post_inline(header, payload, cs_flags);
        }
        let total = header.len() + payload.len();
        let ds_needed = inline_seg_ds_count(total);
        if total == 0 || total > self.empw_inline_max {
            return TxOutcome::Rejected;
        }
        if self.empw.as_ref().is_none_or(|e| e.cs_flags != cs_flags || e.ds_used + ds_needed > self.cfg.max_wqe_ds) {
            self.close_empw(false);
        }
        let (start_bb, cur_ds, old_bbs) = match &self.empw {
            Some(e) => (e.start_bb, e.ds_used, ds_to_wqebbs(e.ds_used)),
            None => (self.pi, 2, 0),
        };
        if ds_to_wqebbs(cur_ds + ds_needed) - old_bbs > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        }
        self.open_empw_if_none(start_bb, cs_flags);

        let seg_off = self.bb_byte_offset(start_bb) + cur_ds * DS_SIZE;
        let ring = self.ring_slice_mut();
        write_circular(ring, seg_off, &WqeInlineHeader::new(total as u32).to_bytes());
        write_circular(ring, seg_off + 4, header);
        write_circular(ring, seg_off + 4 + header.len(), payload);
        let pad = ds_needed * DS_SIZE - (4 + total);
        if pad > 0 { zero_circular(ring, seg_off + 4 + total, pad); }
        self.account_empw_pkt(ds_needed);
        TxOutcome::Submitted
    }

    #[inline]
    fn post_inline_inner(&mut self, when: Option<u64>, header: &[u8], payload: &[u8], cs_flags: u8, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        if when.is_some() && !self.cfg.wait_on_time_enabled {
            return Err(TransmitError::Unsupported);
        }
        let total = header.len() + payload.len();
        if total == 0 || total > self.cfg.tx_inline_max {
            return Err(TransmitError::InvalidInput);
        }
        let eth_inl_len = self.cfg.min_inline_mode.min_inline_bytes().min(header.len());
        let eth_ds = eth_seg_ds_count(eth_inl_len);
        let rem_len = total - eth_inl_len;
        let total_ds = inline_send_ds(eth_ds, rem_len);
        if total_ds > self.max_wqe_ds(when.is_some()) {
            return Err(TransmitError::InvalidInput);
        }
        let pkt_bbs = ds_to_wqebbs(total_ds) as u16;
        let needed_bbs = usize::from(when.is_some()) + usize::from(pkt_bbs);
        self.close_empw(false);
        if needed_bbs > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return Ok(TxOutcome::WouldBlock);
        }
        if let Some(ts) = when { self.post_wait_prefix(ts); }
        let start_bb = self.pi;
        let signal = self.should_signal(pkt_bbs, force_cqe);
        let start_off = self.write_ctrl_eth(start_bb, MLX5_OPCODE_SEND, 0, total_ds, eth_ds, &header[..eth_inl_len], cs_flags, signal);
        let rem_hdr = &header[eth_inl_len..];
        if rem_len > 0 {
            let inl_off = start_off + (1 + eth_ds) * DS_SIZE;
            let ring = self.ring_slice_mut();
            write_circular(ring, inl_off, &WqeInlineHeader::new(rem_len as u32).to_bytes());
            write_circular(ring, inl_off + 4, rem_hdr);
            write_circular(ring, inl_off + 4 + rem_hdr.len(), payload);
            let pad = inline_seg_ds_count(rem_len) * DS_SIZE - (4 + rem_len);
            if pad > 0 { zero_circular(ring, inl_off + 4 + rem_len, pad); }
        }
        self.zero_wqe_tail(start_off, total_ds);
        self.commit_wqe_meta(start_bb, pkt_bbs, 1, TxRetentions::new(), signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        self.stats.inline_packets += 1;
        Ok(TxOutcome::Submitted)
    }

    pub fn post_inline(&mut self, header: &[u8], payload: &[u8], cs_flags: u8) -> TxOutcome {
        self.post_inline_signaled(header, payload, cs_flags, false)
    }

    pub fn post_inline_signaled(&mut self, header: &[u8], payload: &[u8], cs_flags: u8, force_cqe: bool) -> TxOutcome {
        self.post_inline_inner(None, header, payload, cs_flags, force_cqe).unwrap_or(TxOutcome::Rejected)
    }

    #[cfg(test)]
    pub fn post_scheduled_inline(&mut self, ts: u64, header: &[u8], payload: &[u8], cs_flags: u8) -> Result<TxOutcome, TransmitError> {
        self.post_scheduled_inline_signaled(ts, header, payload, cs_flags, false)
    }

    pub fn post_scheduled_inline_signaled(&mut self, ts: u64, header: &[u8], payload: &[u8], cs_flags: u8, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        self.post_inline_inner(Some(ts), header, payload, cs_flags, force_cqe)
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn post_sge_inner(
        &mut self,
        opcode: u8,
        mss: u16,
        when: Option<u64>,
        header: &[u8],
        sges: &[(u64, u32, u32)],
        retentions: TxRetentions,
        cs_flags: u8,
        force_cqe: bool,
    ) -> Result<TxOutcome, TransmitError> {
        if when.is_some() && !self.cfg.wait_on_time_enabled {
            return Err(TransmitError::Unsupported);
        }
        if header.is_empty() && sges.is_empty() {
            return Err(TransmitError::InvalidInput);
        }
        let eth_ds = eth_seg_ds_count(header.len());
        let total_ds = 1 + eth_ds + sges.len();
        if total_ds > self.max_wqe_ds(when.is_some()) {
            return Err(TransmitError::InvalidInput);
        }
        let pkt_bbs = ds_to_wqebbs(total_ds) as u16;
        let needed_bbs = usize::from(when.is_some()) + usize::from(pkt_bbs);
        self.close_empw(false);
        if needed_bbs > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return Ok(TxOutcome::WouldBlock);
        }
        if let Some(ts) = when { self.post_wait_prefix(ts); }
        let start_bb = self.pi;
        let signal = self.should_signal(pkt_bbs, force_cqe);
        let start_off = self.write_ctrl_eth(start_bb, opcode, mss, total_ds, eth_ds, header, cs_flags, signal);
        let sge_base = start_off + (1 + eth_ds) * DS_SIZE;
        let ring = self.ring_slice_mut();
        for (i, &(addr, lkey, byte_count)) in sges.iter().enumerate() {
            write_circular(ring, sge_base + i * DS_SIZE, &WqeDataSeg::new(byte_count, lkey, addr).to_bytes());
        }
        self.zero_wqe_tail(start_off, total_ds);
        self.commit_wqe_meta(start_bb, pkt_bbs, 1, retentions, signal);
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        Ok(TxOutcome::Submitted)
    }

    pub fn post_sge(&mut self, header: &[u8], sges: &[(u64, u32, u32)], ret: TxRetentions, cs_flags: u8) -> TxOutcome {
        self.post_sge_signaled(header, sges, ret, cs_flags, false)
    }

    pub fn post_sge_signaled(&mut self, header: &[u8], sges: &[(u64, u32, u32)], ret: TxRetentions, cs_flags: u8, force_cqe: bool) -> TxOutcome {
        let out = self.post_sge_inner(MLX5_OPCODE_SEND, 0, None, header, sges, ret, cs_flags, force_cqe).unwrap_or(TxOutcome::Rejected);
        if out == TxOutcome::Submitted { self.stats.sge_packets += 1; }
        out
    }

    pub fn post_scheduled_sge_signaled(&mut self, ts: u64, header: &[u8], sges: &[(u64, u32, u32)], ret: TxRetentions, cs_flags: u8, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        let out = self.post_sge_inner(MLX5_OPCODE_SEND, 0, Some(ts), header, sges, ret, cs_flags, force_cqe)?;
        if out == TxOutcome::Submitted { self.stats.sge_packets += 1; }
        Ok(out)
    }

    pub fn post_bounce(&mut self, header: &[u8], payload: &[u8], bounce: &TxBouncePool, cs_flags: u8) -> TxOutcome {
        self.post_bounce_signaled(header, payload, bounce, cs_flags, false)
    }

    pub fn post_bounce_signaled(&mut self, header: &[u8], payload: &[u8], bounce: &TxBouncePool, cs_flags: u8, force_cqe: bool) -> TxOutcome {
        self.post_bounce_slices_signaled(header, &[payload], bounce, cs_flags, force_cqe)
    }

    pub fn post_bounce_slices(&mut self, header: &[u8], slices: &[&[u8]], bounce: &TxBouncePool, cs_flags: u8) -> TxOutcome {
        self.post_bounce_slices_signaled(header, slices, bounce, cs_flags, false)
    }

    pub fn post_bounce_slices_signaled(&mut self, header: &[u8], slices: &[&[u8]], bounce: &TxBouncePool, cs_flags: u8, force_cqe: bool) -> TxOutcome {
        let Some(payload_len) = slices.iter().try_fold(0usize, |acc, s| acc.checked_add(s.len())) else {
            return TxOutcome::Rejected;
        };
        if payload_len == 0 {
            return self.post_sge_signaled(header, &[], TxRetentions::new(), cs_flags, force_cqe);
        }
        if payload_len > bounce.buf_size() {
            return TxOutcome::Rejected;
        }
        let total_ds = 1 + eth_seg_ds_count(header.len()) + 1;
        if total_ds > self.cfg.max_wqe_ds { return TxOutcome::Rejected; }
        self.close_empw(false);
        if ds_to_wqebbs(total_ds) > self.free_wqebbs() {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        }
        let Some((addr, lkey, len, lease)) = bounce.copy_slices_in(slices) else {
            self.stats.tx_nombuf += 1;
            return TxOutcome::WouldBlock;
        };
        let mut ret = TxRetentions::new();
        ret.push(TxRetention::Bounce(lease));
        let out = self.post_sge_inner(MLX5_OPCODE_SEND, 0, None, header, &[(addr, lkey, len)], ret, cs_flags, force_cqe).unwrap_or(TxOutcome::Rejected);
        if out == TxOutcome::Submitted { self.stats.bounce_packets += 1; }
        out
    }

    pub fn post_lso(&mut self, header: &[u8], mss: u16, sges: &[(u64, u32, u32)], ret: TxRetentions, cs_flags: u8) -> Result<TxOutcome, TcpSegmentationError> {
        if header.len() < 54 || mss == 0 || sges.is_empty() || sges.iter().map(|s| s.2 as usize).sum::<usize>() == 0 {
            return Err(TcpSegmentationError::InvalidInput);
        }
        let out = self.post_sge_inner(MLX5_OPCODE_LSO, mss, None, header, sges, ret, cs_flags, false)
            .map_err(|_| TcpSegmentationError::InvalidInput)?;
        if out == TxOutcome::Submitted {
            self.stats.lso_wqes += 1;
            self.stats.sge_packets += 1;
        }
        Ok(out)
    }

    pub fn flush_doorbell_ex(&mut self, force_cqe: bool) -> usize {
        self.close_empw(force_cqe);
        let flushed = self.pending_packets;
        if flushed == 0 {
            self.stats.empty_flushes += 1;
            return 0;
        }
        self.pending_packets = 0;

        let last_off = self.bb_byte_offset(self.last_wqe_start_bb);
        if force_cqe && self.uncompleted_signaled > 0 {
            let mut ctrl_bytes = [0u8; 16];
            read_circular(self.ring_slice(), last_off, &mut ctrl_bytes);
            let mut ctrl = WqeCtrlSeg::from_bytes(&ctrl_bytes);
            ctrl.set_fm_ce_se(ctrl.fm_ce_se | MLX5_WQE_CTRL_CQ_UPDATE);
            write_circular(self.ring_slice_mut(), last_off, &ctrl.to_bytes());
            self.uncompleted_signaled = 0;
        }

        unsafe { write_sq_dbr(self.dbr, self.pi) };

        let (last_bytes, bf_size) = (self.last_wqe_bb_count * WQEBB_SIZE, self.cfg.bf_size);
        if bf_size >= WQEBB_SIZE && last_bytes <= bf_size && last_off + last_bytes <= self.ring_bytes {
            unsafe {
                let wqe_slice = slice::from_raw_parts(self.sq_buf.add(last_off), last_bytes);
                ring_blueflame(self.uar_bf_reg, &mut self.bf_offset, bf_size, wqe_slice);
            }
        } else {
            let mut ctrl_head = [0u8; 8];
            read_circular(self.ring_slice(), last_off, &mut ctrl_head);
            unsafe { ring_blueflame(self.uar_bf_reg, &mut self.bf_offset, bf_size, &ctrl_head) };
        }

        self.stats.doorbells += 1;
        self.stats.nonempty_flushes += 1;
        self.stats.accepted_per_burst[flushed.min(TX_STAGE_LEN)] += 1;
        flushed
    }

    #[cfg(test)]
    pub fn poll_completions(&mut self, tx_cq: &mut CqRing) -> Result<usize, ErrCqeInfo> {
        self.poll_completions_with(tx_cq, usize::MAX, |_, _| {})
    }

    pub fn poll_completions_with<F>(&mut self, tx_cq: &mut CqRing, budget: usize, mut on_wqe: F) -> Result<usize, ErrCqeInfo>
    where
        F: FnMut(u16, TxCqeInfo),
    {
        if budget == 0 { return Ok(0); }
        self.stats.reclaim_polls += 1;
        let (mut completed_subs, mut cqes_seen, mask) = (0usize, 0u64, usize::from(self.cfg.sq_wqebbs) - 1);
        while completed_subs < budget {
            let Some(res) = tx_cq.poll_tx() else { break; };
            cqes_seen += 1;
            let info = match res {
                Ok(info) => info,
                Err(err) => {
                    self.stats.tx_completions += cqes_seen;
                    tx_cq.commit_dbr();
                    return Err(err);
                }
            };
            while self.ci != self.pi {
                let cur_bb = self.ci;
                let meta = &mut self.sw_wqes[usize::from(cur_bb) & mask];
                if !meta.active { break; }
                let (bb_cnt, subs) = (u16::from(meta.bb_count), meta.submissions);
                meta.retentions.clear();
                (meta.active, meta.bb_count, meta.submissions) = (false, 0, 0);
                self.ci = cur_bb.wrapping_add(bb_cnt);
                self.submissions_completed += u64::from(subs);
                completed_subs += subs as usize;
                on_wqe(cur_bb, info);
                if cur_bb == info.wqe_counter { break; }
            }
        }
        if cqes_seen > 0 {
            self.stats.tx_completions += cqes_seen;
            tx_cq.commit_dbr();
        }
        Ok(completed_subs)
    }

    #[cfg(test)]
    pub fn inspect_wqe_bytes(&self, start_bb: u16, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        read_circular(self.ring_slice(), self.bb_byte_offset(start_bb), &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cqe::{
            MLX5_CQE_FORMAT_COMPRESSED, MLX5_CQE_L2_OK, MLX5_CQE_L3_OK, MLX5_CQE_L4_OK,
            MLX5_CQE_REQ_ERR, MLX5_CQE_RESP_SEND, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, MiniCqe8,
            build_err_cqe, build_rx_cqe, build_tx_cqe,
        },
        wqe::{MLX5_ETH_WQE_L3_CSUM, MLX5_ETH_WQE_L4_CSUM, MLX5_WAIT_COND_CYCLIC_BIGGER},
    };
    use ntcp_io::TxChunkSource;

    struct SimRingMem { buf: AlignedRegion, dbr: AlignedRegion, bf: AlignedRegion }

    impl SimRingMem {
        fn new(buf_bytes: usize) -> Self {
            Self {
                buf: AlignedRegion::allocate_ring(buf_bytes.max(4096), HugepagePolicy::RegularOnly).unwrap(),
                dbr: AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap(),
                bf: AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap(),
            }
        }
        fn dbr_ptr(&self) -> *mut u32 { self.dbr.as_mut_ptr().cast() }
        fn read_dbr(&self, idx: usize) -> u32 { unsafe { u32::from_be(ptr::read_volatile(self.dbr_ptr().add(idx))) } }
        fn cq(&self, log_sz: u8, cqe_sz: CqeSize, fmt: MiniCqeResFormat) -> CqRing { unsafe { CqRing::new(self.buf.as_mut_ptr(), self.dbr_ptr(), log_sz, cqe_sz, fmt) } }
        fn sq(&self, cfg: SqConfig) -> SqRing { unsafe { SqRing::new(self.buf.as_mut_ptr(), self.dbr_ptr(), self.bf.as_mut_ptr(), cfg) } }
        fn write_cqe(&self, pi: u32, log_sz: u8, cqe_sz: CqeSize, cqe: Cqe64) {
            unsafe { ptr::write_volatile(cqe64_ptr_at(self.buf.as_mut_ptr(), (pi as usize) & ((1 << log_sz) - 1), cqe_sz), cqe) }
        }
        fn write_minis(&self, slot: usize, cqe_sz: CqeSize, minis: &[MiniCqe8]) {
            unsafe {
                let dst = cqe64_ptr_at(self.buf.as_mut_ptr(), slot, cqe_sz).cast::<MiniCqe8>();
                for (k, &m) in minis.iter().enumerate() { ptr::write_volatile(dst.add(k), m); }
            }
        }
    }

    fn mprq_cqe(wqe_id: u16, stride: u16, consumed: u32, len: u32) -> Cqe64 {
        Cqe64 { wqe_id: wqe_id.to_be(), wqe_counter: stride.to_be(), byte_cnt: ((consumed << 16) | len).to_be(), op_own: MLX5_CQE_RESP_SEND << 4, ..Default::default() }
    }

    #[test]
    fn sq_wrap_around_inline_empw_and_in_place_writable_slice() {
        let (sq_mem, cq_mem) = (SimRingMem::new(16 * WQEBB_SIZE), SimRingMem::new(64 * 64));
        let mut tx_cq = cq_mem.cq(6, CqeSize::Bytes64, MiniCqeResFormat::Hash);
        let mut sq = sq_mem.sq(SqConfig { sqn: 0x42, sq_wqebbs: 16, max_wqe_ds: 32, tx_cqe_interval: 4, ..Default::default() });
        let (cs, mut cq_pi) = (MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM, 0u32);

        let mut r1 = sq.reserve_empw_inline_mut(60, cs).unwrap();
        r1.as_mut_slice().fill(0x11);
        r1.commit();
        let mut r2 = sq.reserve_empw_inline_mut(64, cs).unwrap();
        r2.as_mut_slice().fill(0x22);
        r2.commit();
        assert_eq!(sq.post_empw_inline(&[0x33; 40], &[0x44; 20], cs), TxOutcome::Submitted);
        assert!(sq.has_open_empw() && sq.flush_doorbell_ex(true) == 3);
        assert_eq!((sq.stats.empw_wqes, sq.stats.empw_packets, sq.submissions_posted()), (1, 3, 3));

        let raw = sq.inspect_wqe_bytes(0, 15 * DS_SIZE);
        let ctrl = WqeCtrlSeg::from_bytes(raw[0..16].try_into().unwrap());
        assert_eq!((ctrl.opcode(), ctrl.sqn(), ctrl.ds_count(), ctrl.fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE != 0), (MLX5_OPCODE_ENHANCED_MPSW, 0x42, 15, true));
        assert_eq!(WqeEthSeg::from_bytes(raw[16..32].try_into().unwrap()).cs_flags, cs);
        let (h1, h2, h3) = (WqeInlineHeader::from_bytes(raw[32..36].try_into().unwrap()), WqeInlineHeader::from_bytes(raw[96..100].try_into().unwrap()), WqeInlineHeader::from_bytes(raw[176..180].try_into().unwrap()));
        assert!(h1.is_inline() && h1.len() == 60 && &raw[36..96] == &[0x11; 60] && h2.len() == 64 && &raw[100..164] == &[0x22; 64] && h3.len() == 60 && &raw[180..220] == &[0x33; 40] && &raw[220..240] == &[0x44; 20]);
        assert_eq!((sq.pi(), sq_mem.read_dbr(crate::wqe::MLX5_SND_DBR)), (4, 4));

        cq_mem.write_cqe(cq_pi, 6, CqeSize::Bytes64, build_tx_cqe(0, 0, 0x42, 100));
        cq_pi += 1;
        assert_eq!((sq.poll_completions(&mut tx_cq).unwrap(), sq.submissions_completed(), sq.free_wqebbs()), (3, 3, 16));

        for i in 0u32..150 {
            let flags = if i % 5 == 0 { 0 } else { cs };
            let (hdr, pay) = (vec![(i & 0xff) as u8; 54], vec![((i + 1) & 0xff) as u8; (i as usize * 13) % 120]);
            let before = sq.pi();
            let res = if i % 7 == 0 { sq.post_inline(&hdr, &pay, flags) } else { sq.post_empw_inline(&hdr, &pay, flags) };
            assert_eq!(res, TxOutcome::Submitted);
            if i % 3 == 2 || sq.free_wqebbs() < 6 {
                let flushed = sq.flush_doorbell_ex(true);
                let last_bb = sq.last_wqe_start_bb;
                cq_mem.write_cqe(cq_pi, 6, CqeSize::Bytes64, build_tx_cqe(((cq_pi >> 6) & 1) as u8, last_bb, 0x42, u64::from(i)));
                cq_pi += 1;
                assert!(flushed > 0 && (sq.poll_completions(&mut tx_cq).unwrap() >= flushed || before != last_bb));
            }
        }
        if sq.pending_packets > 0 || sq.has_open_empw() { sq.flush_doorbell_ex(true); }
        if sq.in_flight_submissions() > 0 {
            cq_mem.write_cqe(cq_pi, 6, CqeSize::Bytes64, build_tx_cqe(((cq_pi >> 6) & 1) as u8, sq.last_wqe_start_bb, 0x42, 999));
            sq.poll_completions(&mut tx_cq).unwrap();
        }
        assert_eq!((sq.submissions_posted(), sq.submissions_completed(), sq.free_wqebbs()), (153, 153, 16));
    }

    #[test]
    fn lso_tso_with_zero_copy_mr_chunks_and_drop_after_source_drop() {
        let (sq_mem, cq_mem) = (SimRingMem::new(32 * WQEBB_SIZE), SimRingMem::new(32 * 64));
        let mut tx_cq = cq_mem.cq(5, CqeSize::Bytes64, MiniCqeResFormat::Hash);
        let mut sq = sq_mem.sq(SqConfig { sqn: 0x99, sq_wqebbs: 32, ..Default::default() });
        let chunk_pool = Mlx5ChunkPool::new(8, 64 * 1024, 0x55aa_0001, HugepagePolicy::RegularOnly).unwrap();
        let mut source = chunk_pool.source();
        let mut chunk = source.allocate().unwrap();
        let chunk_idx = chunk.token() as u32;
        assert_eq!((source.chunk_size(), chunk_pool.chunk_refcnt(chunk_idx), chunk.append(&vec![0x7au8; 32 * 1024])), (64 * 1024, 1, 32 * 1024));
        chunk_pool.set_lkey(0x55aa_0002);
        assert_eq!(chunk_pool.lkey(), 0x55aa_0002);
        chunk_pool.set_lkey(0x55aa_0001);

        let (a1, l1, r1) = chunk_pool.retain_chunk_slice(&chunk, 0, 16 * 1024).unwrap();
        let (a2, l2, r2) = chunk_pool.retain_chunk_slice(&chunk, 16 * 1024, 16 * 1024).unwrap();
        assert_eq!((l1, l2, a2, chunk_pool.chunk_refcnt(chunk_idx)), (0x55aa_0001, 0x55aa_0001, a1 + 16 * 1024, 3));
        let mut ret = TxRetentions::new();
        ret.push(TxRetention::Chunk(r1));
        ret.push(TxRetention::Chunk(r2));

        let (hdr, cs): (Vec<u8>, u8) = ((0..66u8).collect(), MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM);
        assert_eq!(sq.post_lso(&hdr, 1448, &[(a1, l1, 16384), (a2, l2, 16384)], ret, cs).unwrap(), TxOutcome::Submitted);
        let raw = sq.inspect_wqe_bytes(0, 8 * DS_SIZE);
        let (ctrl, eth) = (WqeCtrlSeg::from_bytes(raw[0..16].try_into().unwrap()), WqeEthSeg::from_bytes(raw[16..32].try_into().unwrap()));
        assert_eq!((sq.stats.lso_wqes, ctrl.opcode(), ctrl.ds_count(), eth.mss(), eth.inline_hdr_sz(), eth.inline_hdr_start), (1, MLX5_OPCODE_LSO, 8, 1448, 66, [0, 1]));
        assert_eq!(&raw[32..96], &hdr[2..66]);
        let (d1, d2) = (WqeDataSeg::from_bytes(raw[96..112].try_into().unwrap()), WqeDataSeg::from_bytes(raw[112..128].try_into().unwrap()));
        assert_eq!((d1.addr(), d1.lkey(), d1.byte_count(), d2.addr(), d2.byte_count()), (a1, 0x55aa_0001, 16384, a2, 16384));

        drop((chunk, source));
        assert_eq!((chunk_pool.chunk_refcnt(chunk_idx), chunk_pool.free_count()), (2, 7));
        sq.flush_doorbell_ex(true);
        cq_mem.write_cqe(0, 5, CqeSize::Bytes64, build_tx_cqe(0, 0, 0x99, 555));
        assert_eq!((sq.poll_completions(&mut tx_cq).unwrap(), chunk_pool.chunk_refcnt(chunk_idx), chunk_pool.free_count()), (1, 0, 8));

        let bounce = TxBouncePool::new(4, 2048, 0xbeef_0001, HugepagePolicy::RegularOnly).unwrap();
        assert_eq!((sq.post_bounce(&[0xaa; 54], &[0xbb; 500], &bounce, cs), bounce.free_count()), (TxOutcome::Submitted, 3));
        let bbb = sq.last_wqe_start_bb;
        sq.flush_doorbell_ex(true);
        cq_mem.write_cqe(1, 5, CqeSize::Bytes64, build_tx_cqe(0, bbb, 0x99, 777));
        assert_eq!((sq.poll_completions(&mut tx_cq).unwrap(), bounce.free_count()), (1, 4));
    }

    #[test]
    fn wait_on_time_scheduled_tx_fail_closed_and_encoding() {
        let sq_mem = SimRingMem::new(4 * WQEBB_SIZE);
        let mut sq_no = sq_mem.sq(SqConfig { sqn: 0x11, sq_wqebbs: 4, wait_on_time_enabled: false, ..Default::default() });
        assert!(matches!(sq_no.post_scheduled_inline(12345, &[0; 54], &[1; 10], 0), Err(TransmitError::Unsupported)));
        assert_eq!((sq_no.pi(), sq_no.submissions_posted()), (0, 0));

        let mut sq = sq_mem.sq(SqConfig { sqn: 0x22, sq_wqebbs: 4, wait_on_time_enabled: true, rt_timestamp: true, ..Default::default() });
        let target_ns = 2_000_500_000u64;
        assert_eq!(sq.post_scheduled_inline(target_ns, &[0xaa; 54], &[0xbb; 10], 0).unwrap(), TxOutcome::Submitted);
        assert_eq!((sq.stats.wait_wqes, sq.pi(), sq.free_wqebbs()), (1, 3, 1));
        let raw = sq.inspect_wqe_bytes(0, WQEBB_SIZE);
        let (wc, ws) = (WqeCtrlSeg::from_bytes(raw[0..16].try_into().unwrap()), WqeWaitSeg::from_bytes(raw[16..48].try_into().unwrap()));
        assert_eq!((wc.opcode(), wc.opmod(), wc.ds_count(), wc.sqn()), (MLX5_OPCODE_WAIT, MLX5_OPC_MOD_WAIT_TIME, 3, 0x22));
        assert_eq!((ws.operation(), ws.value(), ws.mask()), (MLX5_WAIT_COND_CYCLIC_BIGGER, (2u64 << 32) | 500_000, u64::MAX));
        let sc = WqeCtrlSeg::from_bytes(sq.inspect_wqe_bytes(1, 16)[0..16].try_into().unwrap());
        assert_eq!((sc.opcode(), sc.wqe_index()), (MLX5_OPCODE_SEND, 1));
        // Atomic WouldBlock: 1 WQEBB free -> no orphan WAIT WQE emitted.
        assert_eq!(sq.post_scheduled_inline(target_ns + 1000, &[0xaa; 54], &[], 0).unwrap(), TxOutcome::WouldBlock);
        assert_eq!((sq.pi(), sq.stats.wait_wqes), (3, 1));
    }

    #[test]
    fn cqe_64b_and_128b_phase_flip_compression_and_error_syndrome() {
        for cqe_sz in [CqeSize::Bytes64, CqeSize::Bytes128] {
            let (log_cq, cq_slots) = (4u8, 16usize);
            let cq_mem = SimRingMem::new(cq_slots * cqe_sz.bytes());
            let mut cq = cq_mem.cq(log_cq, cqe_sz, MiniCqeResFormat::Hash);
            assert!(cq.poll_rx(false).is_none());

            let mut hw_pi = 0u32;
            for i in 0u32..20 {
                cq_mem.write_cqe(hw_pi, log_cq, cqe_sz, build_rx_cqe(((hw_pi >> log_cq) & 1) as u8, i as u16, 100 + i, true, true, 0x1000 + i, 0x0001_0000 + i, 10_000 + u64::from(i)));
                hw_pi += 1;
                let g = cq.poll_rx(false).unwrap().unwrap();
                assert_eq!((g.wqe_counter, g.byte_cnt, g.rss_hash_opt(), g.flow_mark(), g.from_compressed), (i as u16, 100 + i, Some(0x1000 + i), 0x0001_0000 + i, false));
            }
            assert!(cq.poll_rx(false).is_none());

            let start = hw_pi;
            let owner = ((start >> log_cq) & 1) as u8;
            let mut title = build_rx_cqe(owner, 200, 12, true, true, 0, 0x0055_0001, 8888);
            (title.rss_hash_type, title.op_own) = ((1 << 2) | (1 << 6), (MLX5_CQE_RESP_SEND << 4) | (MLX5_CQE_FORMAT_COMPRESSED << 2) | owner);
            cq_mem.write_cqe(start, log_cq, cqe_sz, title);
            let arr0: Vec<_> = (0..8u32).map(|k| MiniCqe8::with_hash(0xaa00 + k, 200 + k)).collect();
            let arr1: Vec<_> = (8..12u32).map(|k| MiniCqe8::with_hash(0xaa00 + k, 200 + k)).collect();
            cq_mem.write_minis(((start + 1) as usize) & (cq_slots - 1), cqe_sz, &arr0);
            cq_mem.write_minis(((start + 8) as usize) & (cq_slots - 1), cqe_sz, &arr1);
            hw_pi += 12;

            for k in 0..12u32 {
                let g = cq.poll_rx(false).unwrap().unwrap();
                assert!(g.from_compressed && (g.wqe_counter, g.byte_cnt, g.rss_hash, g.flow_mark()) == ((200 + k) as u16, 200 + k, 0xaa00 + k, 0x0055_0001));
            }
            assert!(cq.ci() == hw_pi && cq.poll_rx(false).is_none());

            cq_mem.write_cqe(hw_pi, log_cq, cqe_sz, build_err_cqe(((hw_pi >> log_cq) & 1) as u8, MLX5_CQE_REQ_ERR, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, 0x9a, 0x123, 55));
            let err = cq.poll_rx(false).unwrap().unwrap_err();
            assert_eq!((err.syndrome, err.vendor_err_synd, err.qpn, err.wqe_counter), (MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, 0x9a, 0x123, 55));
            cq.commit_dbr();
            assert_eq!(cq_mem.read_dbr(0), cq.ci());
        }
    }

    #[test]
    fn regular_rq_zero_hol_pinning_and_drop_after_queue_drop() {
        let rq_mem = SimRingMem::new(16 * DS_SIZE);
        let pool = RegularRxPool::new(32, 2048, 0x1111_2222, HugepagePolicy::RegularOnly).unwrap();
        let mut rq = unsafe { RegularRqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 16, pool) };
        assert_eq!((rq.refill(16), rq.posted_count(), rq.pool().free_count(), rq_mem.read_dbr(crate::wqe::MLX5_RCV_DBR)), (16, 16, 16, 16));

        let (slot0, dseg0) = rq.posted_wqe_at(0);
        assert_eq!((dseg0.lkey(), dseg0.byte_count()), (0x1111_2222, 2048));
        unsafe { rq.pool_mut().slot_bytes_mut(slot0, 64).fill(0xab) };
        let c0 = rq.complete(build_rx_cqe(0, 0, 64, true, true, 1, 0, 0).decode_rx(false));
        let held = unsafe { rq.promote_to_frame(c0) };
        assert_eq!((held.as_slice(), held.truesize(), rq.rx_frames_outstanding()), (&[0xab; 64][..], 2048, 1));

        for seq in 1..=200u16 {
            let (slot, _) = rq.posted_wqe_at(seq);
            unsafe { rq.pool_mut().slot_bytes_mut(slot, 128).fill((seq & 0xff) as u8) };
            let comp = rq.complete(build_rx_cqe(0, seq, 128, true, true, 2, 0, 0).decode_rx(false));
            if seq % 2 == 0 {
                assert_eq!(unsafe { rq.promote_to_frame(comp) }.as_slice(), &[(seq & 0xff) as u8; 128]);
            } else {
                rq.release_completion(comp);
            }
            assert_eq!(rq.refill(1), 1);
        }
        let (slast, _) = rq.posted_wqe_at(201);
        unsafe { rq.pool_mut().slot_bytes_mut(slast, 96).fill(0xef) };
        let c_last = rq.complete(build_rx_cqe(0, 201, 96, true, true, 3, 0, 0).decode_rx(false));
        let second = unsafe { rq.promote_to_frame(c_last) };
        drop(rq);
        std::thread::spawn(move || assert_eq!((held.as_slice(), second.as_slice()), (&[0xab; 64][..], &[0xef; 96][..]))).join().unwrap();
    }

    #[test]
    fn striding_mprq_lro_refcount_filler_two_byte_shift_and_drop_after_queue_drop() {
        let rq_mem = SimRingMem::new(4 * MPRQ_WQE_SIZE);
        let pool = MprqPool::new(4, 8, 4, 0x3333_4444, HugepagePolicy::RegularOnly).unwrap();
        let mut mprq = unsafe { MprqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 4, false, pool) };
        for i in 0..4usize {
            let next_be = unsafe { u16::from_be_bytes([*rq_mem.buf.as_ptr().add(i * MPRQ_WQE_SIZE + 2), *rq_mem.buf.as_ptr().add(i * MPRQ_WQE_SIZE + 3)]) };
            assert_eq!(next_be, ((i + 1) & 3) as u16);
        }
        assert_eq!((mprq.refill(4), mprq.pool().free_chunk_count()), (4, 0));
        let (chunk0, dseg0) = mprq.posted_wqe_at(0);
        assert_eq!((dseg0.byte_count(), dseg0.lkey(), mprq.pool().chunk_refcnt(chunk0)), (4096, 0x3333_4444, 1));

        let lro_len = 54 + 2000;
        unsafe {
            let pkt = mprq.pool_mut().chunk_slice_mut(chunk0, 0, lro_len);
            pkt.fill(0);
            pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            (pkt[14], pkt[22], pkt[23], pkt[46], pkt[47]) = (0x45, 64, 6, 5 << 4, 0x10);
            pkt[54..].fill(0x5c);
        }
        let cqe_lro = Cqe64 {
            srqn_lro_num_seg: (2u32 << 24).to_be(), lro_tcppsh_abort_dupack: 1 << 6, lro_min_ttl: 55,
            lro_tcp_win: 32_768u16.to_be(), lro_ack_seq_num: 0xdead_beefu32.to_be(),
            hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK, l4_l3_hdr_type: (2 << 2) | (4 << 4),
            ..mprq_cqe(0, 0, 9, lro_len as u32)
        };
        let c1 = mprq.complete(cqe_lro.decode_rx(true)).unwrap();
        assert_eq!((c1.tcp_segment_size.unwrap().get(), mprq.stats.lro_packets), (1000, 1));
        let f1 = unsafe { mprq.promote_to_frame(c1) };
        assert_eq!((f1.len(), f1[22], f1[47], mprq.pool().chunk_refcnt(chunk0), &f1[54..]), (lro_len, 55, 0x18, 2, &[0x5c; 2000][..]));

        unsafe { mprq.pool_mut().chunk_slice_mut(chunk0, 9 * 256, 600).fill(0x3a) };
        let c2 = mprq.complete(mprq_cqe(0, 9, 3, 600).decode_rx(true)).unwrap();
        let f2 = unsafe { mprq.promote_to_frame(c2) };
        assert_eq!((f2.as_slice(), mprq.pool().chunk_refcnt(chunk0)), (&[0x3a; 600][..], 3));
        assert!(mprq.complete(mprq_cqe(0, 12, 0x8000 | 4, 0).decode_rx(true)).is_none());
        assert_eq!((mprq.stats.filler_cqes, mprq.pool().chunk_refcnt(chunk0), mprq.pool().free_chunk_count()), (1, 2, 0));
        drop(f1);
        assert_eq!((mprq.pool().chunk_refcnt(chunk0), mprq.pool().free_chunk_count()), (1, 0));
        drop(f2);
        assert_eq!((mprq.pool().chunk_refcnt(chunk0), mprq.pool().free_chunk_count(), mprq.refill(1)), (0, 1, 1));

        let (chunk1, _) = mprq.posted_wqe_at(1);
        unsafe { mprq.pool_mut().chunk_slice_mut(chunk1, 0, 128).fill(0x77) };
        let co = mprq.complete(mprq_cqe(1, 0, 16, 128).decode_rx(true)).unwrap();
        let orphan = unsafe { mprq.promote_to_frame(co) };
        drop(mprq);
        std::thread::spawn(move || assert_eq!(orphan.as_slice(), &[0x77; 128])).join().unwrap();

        // two_byte_shift_en subtracts 2B pad from byte_cnt and LRO fixup.
        let s_mem = SimRingMem::new(4 * MPRQ_WQE_SIZE);
        let mut s_rq = unsafe { MprqRing::new(s_mem.buf.as_mut_ptr(), s_mem.dbr_ptr(), 4, true, MprqPool::new(2, 10, 4, 0x5555, HugepagePolicy::RegularOnly).unwrap()) };
        assert_eq!(s_rq.refill(2), 2);
        let (sc0, _) = s_rq.posted_wqe_at(0);
        let flen = 54 + 2896;
        let mut frame = vec![0xabu8; flen];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        (frame[14], frame[23], frame[46]) = (0x45, 6, 0x50);
        unsafe { let d = s_rq.pool_mut().chunk_slice_mut(sc0, 0, 2 + flen); (d[0], d[1]) = (0, 0); d[2..].copy_from_slice(&frame); }
        let scqe = Cqe64 {
            srqn_lro_num_seg: (2u32 << 24).to_be(), lro_min_ttl: 64, lro_tcp_win: 32_768u16.to_be(),
            hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK, l4_l3_hdr_type: (2 << 2) | (4 << 4),
            ..mprq_cqe(0, 0, 3, (flen + 2) as u32)
        };
        let scomp = s_rq.complete(scqe.decode_rx(true)).unwrap();
        assert_eq!((scomp.byte_offset, scomp.len, scomp.tcp_segment_size), (2, flen as u32, NonZeroU16::new(1448)));
        let sframe = unsafe { s_rq.promote_to_frame(scomp) };
        assert_eq!((sframe.len(), usize::from(u16::from_be_bytes([sframe[16], sframe[17]])), &sframe[54..]), (flen, flen - 14, &[0xabu8; 2896][..]));
    }

    #[test]
    fn mprq_compressed_csum_stridx_and_sq_edge_cases() {
        // 1. MPRQ compressed CsumStridx + filler
        let (cq_mem, rq_mem) = (SimRingMem::new(16 * 64), SimRingMem::new(4 * MPRQ_WQE_SIZE));
        let mut cq = cq_mem.cq(4, CqeSize::Bytes64, MiniCqeResFormat::CsumStridx);
        let mut mprq = unsafe { MprqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 4, false, MprqPool::new(4, 8, 4, 0xaaaa_bbbb, HugepagePolicy::RegularOnly).unwrap()) };
        assert_eq!(mprq.refill(4), 4);
        let (c0, _) = mprq.posted_wqe_at(0);
        unsafe {
            mprq.pool_mut().chunk_slice_mut(c0, 0, 200).fill(0x11);
            mprq.pool_mut().chunk_slice_mut(c0, 2 * 256, 300).fill(0x22);
            mprq.pool_mut().chunk_slice_mut(c0, 5 * 256, 150).fill(0x33);
        }
        cq_mem.write_cqe(0, 4, CqeSize::Bytes64, Cqe64 {
            byte_cnt: 4u32.to_be(), hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK,
            l4_l3_hdr_type: (2 << 2) | (4 << 4), op_own: (MLX5_CQE_RESP_SEND << 4) | (MLX5_CQE_FORMAT_COMPRESSED << 2),
            ..Default::default()
        });
        cq_mem.write_minis(1, CqeSize::Bytes64, &[
            MiniCqe8::with_csum_stridx(0xffff, 0, (2 << 16) | 200),
            MiniCqe8::with_csum_stridx(0xffff, 2, (3 << 16) | 300),
            MiniCqe8::with_csum_stridx(0xffff, 5, (1 << 16) | 150),
            MiniCqe8::with_csum_stridx(0, 6, (0x8000 | 10) << 16),
        ]);
        let mut frames = Vec::new();
        while let Some(Ok(cqe)) = cq.poll_rx(true) {
            if let Some(comp) = mprq.complete(cqe) { frames.push(unsafe { mprq.promote_to_frame(comp) }); }
        }
        assert_eq!((frames.len(), mprq.stats.compressed_cqes, mprq.stats.filler_cqes, mprq.pool().chunk_refcnt(c0)), (3, 3, 1, 3));
        assert_eq!((frames[0].as_slice(), frames[1].as_slice(), frames[2].as_slice()), (&[0x11; 200][..], &[0x22; 300][..], &[0x33; 150][..]));
        drop(frames);
        assert_eq!((mprq.pool().chunk_refcnt(c0), mprq.pool().free_chunk_count()), (0, 1));

        // 2. SQ u16 wrap, uncommitted reservation rollback, eMPW 63-DS split, small SQ clamp & ERR DBR commit.
        let (sq_mem, tcq_mem) = (SimRingMem::new(8 * WQEBB_SIZE), SimRingMem::new(16 * 64));
        let mut tx_cq = tcq_mem.cq(4, CqeSize::Bytes64, MiniCqeResFormat::Hash);
        let mut sq = sq_mem.sq(SqConfig { sqn: 0x77, sq_wqebbs: 8, max_wqe_ds: 16, ..Default::default() });
        (sq.pi, sq.ci) = (65_534, 65_534);
        sq.reserve_empw_inline_mut(60, 0).unwrap().as_mut_slice().fill(0xee);
        assert!(!sq.has_open_empw() && sq.submissions_posted() == 0);
        assert_eq!(sq.post_empw_inline(&[0xaa; 54], &[0xbb; 10], 0), TxOutcome::Submitted);
        let _ = sq.reserve_empw_inline_mut(120, 0);
        assert_eq!(sq.post_empw_inline(&[0xcc; 54], &[0xdd; 66], 0), TxOutcome::Submitted);
        sq.flush_doorbell_ex(true);
        assert!(sq.pi() < 8);
        tcq_mem.write_cqe(0, 4, CqeSize::Bytes64, build_tx_cqe(0, sq.last_wqe_start_bb, 0x77, 42));
        assert_eq!((sq.poll_completions(&mut tx_cq).unwrap(), sq.ci(), sq.free_wqebbs()), (2, sq.pi(), 8));
        tcq_mem.write_cqe(1, 4, CqeSize::Bytes64, build_err_cqe(0, MLX5_CQE_REQ_ERR, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, 0x11, 0x77, sq.pi()));
        assert_eq!(sq.poll_completions(&mut tx_cq).unwrap_err().syndrome, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR);

        let big_mem = SimRingMem::new(64 * WQEBB_SIZE);
        let mut big = big_mem.sq(SqConfig { sqn: 0x33, sq_wqebbs: 64, bf_size: 64, ..Default::default() });
        let (hdr, pay) = ([0x11u8; 54], [0x22u8; 6]);
        for _ in 0..16 { assert_eq!(big.post_empw_inline(&hdr, &pay, 0), TxOutcome::Submitted); }
        let ctrl0 = WqeCtrlSeg::from_bytes(big.inspect_wqe_bytes(0, 16)[0..16].try_into().unwrap());
        assert_eq!((big.stats.empw_wqes, ctrl0.opcode(), ctrl0.ds_count(), big.bf_offset), (1, MLX5_OPCODE_ENHANCED_MPSW, 62, 0));
        big.flush_doorbell_ex(true);
        let raw1 = big.inspect_wqe_bytes(16, 16);
        assert_eq!((big.stats.empw_wqes, big.bf_offset, WqeCtrlSeg::from_bytes(raw1[0..16].try_into().unwrap()).ds_count()), (2, 64, 6));
        assert_eq!(&unsafe { slice::from_raw_parts(big_mem.bf.as_ptr(), 128) }[0..8], &raw1[0..8]);

        let (sm_mem, scq_mem) = (SimRingMem::new(8 * WQEBB_SIZE), SimRingMem::new(16 * 64));
        let mut stx_cq = scq_mem.cq(4, CqeSize::Bytes64, MiniCqeResFormat::Hash);
        let mut small = sm_mem.sq(SqConfig { sqn: 0x44, sq_wqebbs: 8, empw_enabled: false, ..Default::default() });
        assert_eq!((small.cfg.tx_cqe_interval, small.post_inline(&hdr, &pay, 0), small.post_inline(&hdr, &pay, 0)), (4, TxOutcome::Submitted, TxOutcome::Submitted));
        assert_eq!(WqeCtrlSeg::from_bytes(small.inspect_wqe_bytes(0, 16)[0..16].try_into().unwrap()).fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE, 0);
        assert_ne!(WqeCtrlSeg::from_bytes(small.inspect_wqe_bytes(2, 16)[0..16].try_into().unwrap()).fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE, 0);
        scq_mem.write_cqe(0, 4, CqeSize::Bytes64, build_tx_cqe(0, 0, 0x44, 1));
        scq_mem.write_cqe(1, 4, CqeSize::Bytes64, build_err_cqe(0, MLX5_CQE_REQ_ERR, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, 0x22, 0x44, 2));
        assert_eq!(small.poll_completions(&mut stx_cq).unwrap_err().syndrome, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR);
        assert_eq!((small.submissions_completed(), small.stats.tx_completions, stx_cq.ci(), scq_mem.read_dbr(0)), (1, 2, 2, 2));

        // 3. `post_bounce_signaled` rejects payload > bounce.buf_size() without inflating tx_nombuf.
        let bounce = TxBouncePool::new(2, 256, 0xbeef_0002, HugepagePolicy::RegularOnly).unwrap();
        let nombuf_before = big.stats.tx_nombuf;
        assert_eq!(big.post_bounce_signaled(&hdr, &[0x99u8; 257], &bounce, 0, false), TxOutcome::Rejected);
        assert_eq!(big.post_bounce_slices(&hdr, &[&[0x11u8; 150], &[0x22u8; 107]], &bounce, 0), TxOutcome::Rejected);
        assert_eq!((big.stats.tx_nombuf, bounce.free_count()), (nombuf_before, 2));
        assert_eq!(big.post_bounce_slices(&hdr, &[&[0x11u8; 128], &[0x22u8; 128]], &bounce, 0), TxOutcome::Submitted);
        assert_eq!(bounce.free_count(), 1);
    }

    #[test]
    fn mprq_full_chunk_recycle_across_generations() {
        // Exercises full MPRQ chunk release -> free_chunks.try_push -> refill loop across
        // many generations (critical in `--release` where `debug_assert!` is stripped).
        let rq_mem = SimRingMem::new(4 * MPRQ_WQE_SIZE);
        let pool = MprqPool::new(4, 8, 4, 0x4444_5555, HugepagePolicy::RegularOnly).unwrap();
        let mut mprq = unsafe { MprqRing::new(rq_mem.buf.as_mut_ptr(), rq_mem.dbr_ptr(), 4, false, pool) };
        assert_eq!((mprq.refill(4), mprq.pool().free_chunk_count()), (4, 0));

        for round in 0u16..24 {
            let (chunk_idx, _) = mprq.posted_wqe_at(round);
            unsafe { mprq.pool_mut().chunk_slice_mut(chunk_idx, 0, 128).fill((round & 0xff) as u8) };
            let comp = mprq.complete(mprq_cqe(round, 0, 16, 128).decode_rx(true)).unwrap();
            if round % 2 == 0 {
                let frame = unsafe { mprq.promote_to_frame(comp) };
                assert_eq!(frame.as_slice(), &[(round & 0xff) as u8; 128]);
                assert_eq!(mprq.pool().free_chunk_count(), 0);
                drop(frame);
            } else {
                mprq.release_completion(comp);
            }
            assert_eq!((mprq.pool().chunk_refcnt(chunk_idx), mprq.pool().free_chunk_count()), (0, 1));
            assert_eq!(mprq.refill(1), 1);
            assert_eq!(mprq.pool().free_chunk_count(), 0);
        }
        assert_eq!(mprq.stats.rx_nombuf, 0);
    }
}
