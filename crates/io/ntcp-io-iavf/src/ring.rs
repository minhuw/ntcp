//! Intel IAVF RX/TX descriptor rings, lock-free [`RxFrame`] buffer pools,
//! multi-segment `EOF=0` scatter reassembly, and pre-mapped DMA TX bounce and zero-copy chunk slabs.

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
    mem::{DmaRegion, align_up},
    regs::{self, BarAccess},
};
#[cfg(test)]
use crate::mem::{HugepagePolicy, IovaAllocator};
use ntcp_io::{
    RX_BURST_MAX, RxChecksum, RxFrame, TxChunk, TxPart,
    slab::{FixedRxSlab, RxSlabVtable, TxBounceSlab, TxChunkDmaRef, TxChunkSlab, TxChunkSlabVtable},
};
use std::{
    collections::VecDeque,
    fmt, io,
    ops::Deref,
    ptr::{self, NonNull},
    slice,
    sync::{Arc, atomic::{Ordering, fence}},
};

pub const DEFAULT_RX_REFILL_THRESH: u16 = 16;
pub const DEFAULT_TX_RS_THRESH: u16 = 32;
pub const MIN_TX_BOUNCE_BUF_SIZE: usize = 2048;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn ring_required_bytes(name: &str, ring_size: u16, desc_size: usize) -> io::Result<usize> {
    if !ring_size.is_power_of_two() || !(MIN_RING_DESC..=MAX_RING_DESC).contains(&ring_size) {
        return Err(invalid(format!("{name} size must be a power of two in 64..=4096")));
    }
    Ok(usize::from(ring_size) * desc_size)
}

fn validate_and_zero_ring_dma(name: &str, desc_ring: &DmaRegion, required: usize) -> io::Result<()> {
    if desc_ring.len() < required {
        return Err(invalid(format!("{name} DmaRegion too small: len={} < required={required}", desc_ring.len())));
    }
    if !desc_ring.iova().is_multiple_of(RING_BASE_ALIGN as u64)
        || !(desc_ring.as_ptr() as usize).is_multiple_of(RING_BASE_ALIGN)
    {
        return Err(invalid(format!("{name} base address and IOVA must be 128-byte aligned")));
    }
    // SAFETY: `desc_ring` is exclusively owned and has at least `required` bytes.
    unsafe { ptr::write_bytes(desc_ring.as_mut_ptr(), 0, required) };
    Ok(())
}

// --- 1. Pre-Registered DMA RX Buffer Pool (`RxBufPool`) ---

pub static IAVF_RX_FRAME_VTABLE: RxSlabVtable<DmaRegion> = RxSlabVtable::new();

#[derive(Clone, Debug)]
pub struct RxBufPool(FixedRxSlab<DmaRegion>);

impl Deref for RxBufPool {
    type Target = FixedRxSlab<DmaRegion>;
    #[inline]
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl RxBufPool {
    pub fn required_bytes(num_slots: u32, slot_size: u16) -> io::Result<usize> {
        if num_slots == 0
            || !(MIN_RX_BUF_SIZE..=MAX_RX_BUF_SIZE).contains(&slot_size)
            || !slot_size.is_multiple_of(RX_BUF_ALIGN)
        {
            return Err(invalid("RxBufPool requires num_slots > 0 and 128-byte-aligned slot_size in 1024..=16256"));
        }
        FixedRxSlab::<DmaRegion>::required_bytes(num_slots, u32::from(slot_size))
    }

    pub fn from_dma_region(dma: DmaRegion, num_slots: u32, slot_size: u16) -> io::Result<Self> {
        let _ = Self::required_bytes(num_slots, slot_size)?;
        Ok(Self(FixedRxSlab::from_memory(dma, num_slots, u32::from(slot_size), &IAVF_RX_FRAME_VTABLE)?))
    }

    #[cfg(test)]
    pub fn allocate_unmapped(num_slots: u32, slot_size: u16, policy: HugepagePolicy, alloc: &IovaAllocator) -> io::Result<Self> {
        let dma = DmaRegion::allocate_unmapped(Self::required_bytes(num_slots, slot_size)?, policy, alloc)?;
        Self::from_dma_region(dma, num_slots, slot_size)
    }

    #[inline] pub fn slot_size(&self) -> u16 { self.0.slot_size() as u16 }
    #[inline] pub fn slot_iova(&self, slot_idx: u32) -> u64 { self.0.slot_dma_addr(slot_idx) }
}

// --- 2. 32-Byte RX Descriptor Ring (`RxRing`) + Multi-Segment Scatter Reassembly ---

#[derive(Debug, Eq, PartialEq)]
pub enum CompletedRx {
    Single { slot_idx: u32, len: u16, meta: RxCompletionMeta },
    Scattered { data: Vec<u8>, meta: RxCompletionMeta },
}

impl CompletedRx {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Single { len, .. } => usize::from(*len),
            Self::Scattered { data, .. } => data.len(),
        }
    }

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

// SAFETY: `RxRing` is owned by one RX queue thread; its DMA ring and `Arc<RxBufPool>` are `Send`.
unsafe impl Send for RxRing {}

impl RxRing {
    pub fn required_ring_bytes(ring_size: u16) -> io::Result<usize> {
        ring_required_bytes("RxRing", ring_size, RX_DESC_SIZE)
    }

    pub fn new(desc_ring: DmaRegion, ring_size: u16, rx_profile: RxDescProfile, buf_pool: Arc<RxBufPool>) -> io::Result<Self> {
        let required = Self::required_ring_bytes(ring_size)?;
        validate_and_zero_ring_dma("RxRing", &desc_ring, required)?;
        Ok(Self {
            desc_ring, ring_size, mask: ring_size - 1, next_to_clean: 0, next_to_use: 0, posted: 0,
            rx_profile, sw_slots: vec![u32::MAX; usize::from(ring_size)].into_boxed_slice(),
            buf_pool, scatter: ScatterAccum::default(), stats: RxQueueStats::default(),
        })
    }

    #[inline]
    fn desc_ptr(&self, idx: u16) -> *mut RxDesc {
        debug_assert!(idx < self.ring_size);
        // SAFETY: `desc_ring` is 128-byte aligned and covers `ring_size * 32` bytes.
        unsafe { self.desc_ring.as_mut_ptr().cast::<RxDesc>().add(usize::from(idx)) }
    }

    #[inline] pub fn desc_ring_iova(&self) -> u64 { self.desc_ring.iova() }
    #[cfg(test)] #[inline] pub fn ring_size(&self) -> u16 { self.ring_size }
    #[inline] pub fn max_posted(&self) -> u16 { self.ring_size - 1 }
    #[cfg(test)] #[inline] pub fn next_to_use(&self) -> u16 { self.next_to_use }
    #[cfg(test)] #[inline] pub fn posted_count(&self) -> u16 { self.posted }
    #[inline] pub fn free_descs(&self) -> u16 { self.max_posted() - self.posted }
    #[inline] pub fn rx_profile(&self) -> RxDescProfile { self.rx_profile }
    #[cfg(test)] #[inline] pub fn buf_pool(&self) -> &Arc<RxBufPool> { &self.buf_pool }
    #[inline] pub fn slot_ptr(&self, slot_idx: u32) -> *const u8 { self.buf_pool.slot_ptr(slot_idx) }
    #[inline] pub fn rx_frame_truesize(&self) -> u32 { u32::from(self.buf_pool.slot_size()) }
    #[inline] pub fn rx_frames_outstanding(&self) -> usize { self.buf_pool.outstanding_frames() }

    #[inline]
    pub fn rx_frame_budget(&self) -> usize {
        (self.buf_pool.num_slots() as usize)
            .saturating_sub(usize::from(self.ring_size))
            .saturating_sub(RX_BURST_MAX)
    }

    /// # Safety
    /// For [`CompletedRx::Single`], `slot_idx` must remain exclusively owned.
    #[inline]
    pub unsafe fn completion_slice<'a>(&'a self, comp: &'a CompletedRx) -> &'a [u8] {
        match comp {
            CompletedRx::Single { slot_idx, len, .. } => unsafe { self.buf_pool.slot_bytes(*slot_idx, usize::from(*len)) },
            CompletedRx::Scattered { data, .. } => data.as_slice(),
        }
    }

    fn refill_inner(&mut self, max: usize) -> usize {
        let target = usize::from(self.free_descs()).min(max);
        let mut posted_now = 0usize;
        while posted_now < target {
            let Some(slot_idx) = self.buf_pool.try_alloc_slot() else {
                self.stats.rx_nombuf += 1;
                break;
            };
            let idx = self.next_to_use;
            let entry = RxDesc::read_entry(self.buf_pool.slot_iova(slot_idx));
            // SAFETY: `idx < ring_size` is currently software-owned (unposted).
            unsafe { ptr::write_volatile(self.desc_ptr(idx), entry) };
            self.sw_slots[usize::from(idx)] = slot_idx;
            self.next_to_use = idx.wrapping_add(1) & self.mask;
            self.posted += 1;
            posted_now += 1;
        }
        if posted_now > 0 {
            self.stats.reposted_descs += posted_now as u64;
        }
        debug_assert_eq!(self.next_to_use.wrapping_sub(self.next_to_clean) & self.mask, self.posted);
        posted_now
    }

    #[inline(always)]
    fn refill_and_ring_with(&mut self, max: usize, write_tail: impl FnOnce(u32)) -> usize {
        let posted = self.refill_inner(max);
        if posted > 0 {
            fence(Ordering::Release);
            write_tail(u32::from(self.next_to_use));
        }
        posted
    }

    pub fn refill_and_ring_doorbell<B: BarAccess>(&mut self, bar: &B, queue_id: u16) -> usize {
        self.refill_max_and_ring_doorbell(bar, queue_id, usize::from(self.ring_size))
    }

    pub fn refill_max_and_ring_doorbell<B: BarAccess>(&mut self, bar: &B, queue_id: u16, max: usize) -> usize {
        self.refill_and_ring_with(max, |tail| bar.write32(regs::qrx_tail(queue_id), tail))
    }

    #[inline]
    pub fn maybe_refill_and_ring_doorbell<B: BarAccess>(&mut self, bar: &B, queue_id: u16, batch_thresh: u16) -> usize {
        if self.free_descs() >= batch_thresh || self.posted < batch_thresh {
            self.refill_and_ring_doorbell(bar, queue_id)
        } else {
            0
        }
    }

    /// # Safety
    /// `tail_reg` must point to a live, 4-byte-aligned `QRX_TAIL` MMIO register.
    #[inline]
    pub unsafe fn refill_and_ring_ptr(&mut self, tail_reg: NonNull<u32>) -> usize {
        self.refill_and_ring_with(usize::from(self.ring_size), |tail| {
            // SAFETY: caller guarantees `tail_reg` is a valid MMIO doorbell register.
            unsafe { ptr::write_volatile(tail_reg.as_ptr(), tail.to_le()) };
        })
    }

    /// # Safety
    /// `tail_reg` must point to a live, 4-byte-aligned `QRX_TAIL` MMIO register.
    #[inline]
    pub unsafe fn maybe_refill_and_ring_ptr(&mut self, tail_reg: NonNull<u32>, batch_thresh: u16) -> usize {
        if self.free_descs() >= batch_thresh || self.posted < batch_thresh {
            unsafe { self.refill_and_ring_ptr(tail_reg) }
        } else {
            0
        }
    }

    #[inline]
    fn record_good_rx(&mut self, pkt_len: usize, meta: &RxCompletionMeta) {
        self.stats.packets += 1;
        self.stats.bytes += pkt_len as u64;
        if meta.l3_ok { self.stats.csum_l3_good += 1; }
        if meta.l4_checksum == RxChecksum::Good { self.stats.csum_l4_good += 1; }
    }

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
                self.record_good_rx(pkt_len, &meta);
                return Some(CompletedRx::Single { slot_idx, len: meta.pkt_len, meta });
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
                    // SAFETY: hardware completed DMA write into `slot_idx`; released right after.
                    let seg = unsafe { self.buf_pool.slot_bytes(slot_idx, seg_len) };
                    self.scatter.buf.extend_from_slice(seg);
                }
            }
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
                self.stats.multiseg_packets += 1;
                self.record_good_rx(data.len(), &meta);
                return Some(CompletedRx::Scattered { data, meta });
            }
        }
        None
    }

    /// # Safety
    /// `comp` must come from [`Self::poll_one`] and not have been released or promoted.
    #[inline]
    pub unsafe fn promote_to_rx_frame(&self, comp: CompletedRx) -> RxFrame {
        match comp {
            CompletedRx::Single { slot_idx, len, .. } => unsafe { self.buf_pool.into_rx_frame(slot_idx, u32::from(len)) },
            CompletedRx::Scattered { data, .. } => RxFrame::from_vec(data),
        }
    }

    #[inline]
    pub fn release_completion(&self, comp: CompletedRx) {
        if let CompletedRx::Single { slot_idx, .. } = comp {
            self.buf_pool.release_slot(slot_idx);
        }
    }

    #[cfg(test)]
    pub fn posted_desc_at(&self, idx: u16) -> (u32, RxDesc) {
        let idx = idx & self.mask;
        let desc = unsafe { ptr::read_volatile(self.desc_ptr(idx)) };
        (self.sw_slots[usize::from(idx)], desc)
    }

    #[cfg(test)]
    pub fn write_simulated_wb(&self, idx: u16, wb: RxDesc) {
        let ptr = self.desc_ptr(idx & self.mask);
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

// --- 3. Pre-Registered DMA TX Chunk Slab (`IavfChunkPool`) ---

pub static IAVF_TX_CHUNK_VTABLE: TxChunkSlabVtable<DmaRegion> = TxChunkSlabVtable::new();
pub type IavfChunkDmaRef = TxChunkDmaRef<DmaRegion>;

#[derive(Clone, Debug)]
pub struct IavfChunkPool(TxChunkSlab<DmaRegion>);

impl Deref for IavfChunkPool {
    type Target = TxChunkSlab<DmaRegion>;
    #[inline]
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl IavfChunkPool {
    pub fn required_bytes(chunk_count: u32, chunk_size: usize) -> io::Result<usize> {
        TxChunkSlab::<DmaRegion>::required_bytes(chunk_count, chunk_size)
    }

    pub fn from_dma_region(dma: DmaRegion, chunk_count: u32, chunk_size: usize) -> io::Result<Self> {
        Ok(Self(TxChunkSlab::from_memory(dma, chunk_count, chunk_size, &IAVF_TX_CHUNK_VTABLE)?))
    }

    #[cfg(test)]
    pub fn allocate_unmapped(chunk_count: u32, chunk_size: usize, policy: HugepagePolicy, alloc: &IovaAllocator) -> io::Result<Self> {
        let dma = DmaRegion::allocate_unmapped(Self::required_bytes(chunk_count, chunk_size)?, policy, alloc)?;
        Self::from_dma_region(dma, chunk_count, chunk_size)
    }

    #[cfg(test)] #[inline] pub fn dma(&self) -> &DmaRegion { self.0.memory() }
    #[cfg(test)] #[inline] pub fn iova_for_chunk(&self, chunk_id: u32, offset: usize) -> Option<u64> { self.0.dma_addr_for_chunk(chunk_id, offset) }
}

// --- 4. Pre-Registered DMA TX Bounce Pool (`TxBouncePool` & `InPlaceBounceSlot`) ---

#[derive(Clone, Debug)]
pub struct TxBouncePool(TxBounceSlab<DmaRegion>);

impl Deref for TxBouncePool {
    type Target = TxBounceSlab<DmaRegion>;
    #[inline]
    fn deref(&self) -> &Self::Target { &self.0 }
}

impl TxBouncePool {
    /// Recommended bounce slot size for `mtu`: `max(2048, align_up(mtu + 64, 64))`.
    #[inline]
    pub const fn recommended_buf_size(mtu: u16) -> usize {
        let aligned = match align_up((mtu as usize) + 64, 64) {
            Some(v) => v,
            None => MIN_TX_BOUNCE_BUF_SIZE,
        };
        if aligned < MIN_TX_BOUNCE_BUF_SIZE { MIN_TX_BOUNCE_BUF_SIZE } else { aligned }
    }

    pub fn required_bytes(buf_count: u32, buf_size: usize) -> io::Result<usize> {
        TxBounceSlab::<DmaRegion>::required_bytes(buf_count, buf_size)
    }

    pub fn from_dma_region(dma: DmaRegion, buf_count: u32, buf_size: usize) -> io::Result<Self> {
        Ok(Self(TxBounceSlab::from_memory(dma, buf_count, buf_size)?))
    }

    #[cfg(test)]
    pub fn allocate_unmapped(buf_count: u32, buf_size: usize, policy: HugepagePolicy, alloc: &IovaAllocator) -> io::Result<Self> {
        let dma = DmaRegion::allocate_unmapped(Self::required_bytes(buf_count, buf_size)?, policy, alloc)?;
        Self::from_dma_region(dma, buf_count, buf_size)
    }

    #[cfg(test)] #[inline] pub fn dma(&self) -> &DmaRegion { self.0.memory() }
    #[cfg(test)] #[inline] pub fn same_pool(&self, other: &Self) -> bool { self.0.same_slab(&other.0) }
    #[inline] pub fn slot_iova(&self, slot_idx: u32) -> u64 { self.0.slot_dma_addr(slot_idx) }
    #[inline] pub fn copy_in(&self, bytes: &[u8]) -> Option<u32> { self.0.copy_in_slot(bytes) }

    #[cfg(test)]
    #[inline]
    pub fn acquire_in_place_slot(&self) -> Option<InPlaceBounceSlot<'_>> {
        Some(InPlaceBounceSlot { pool: self, slot_idx: self.try_alloc_slot()?, consumed: false })
    }
}

#[cfg(test)]
pub struct InPlaceBounceSlot<'a> {
    pool: &'a TxBouncePool,
    slot_idx: u32,
    consumed: bool,
}

#[cfg(test)]
impl<'a> InPlaceBounceSlot<'a> {
    #[inline] pub fn slot_idx(&self) -> u32 { self.slot_idx }

    #[inline]
    pub fn as_mut_slice_len(&mut self, len: usize) -> &mut [u8] {
        assert!(len <= self.pool.buf_size(), "in-place slice exceeds slot capacity");
        unsafe { self.pool.slot_bytes_mut(self.slot_idx, len) }
    }

    #[inline]
    pub fn into_slot_idx(mut self) -> u32 {
        self.consumed = true;
        self.slot_idx
    }
}

#[cfg(test)]
impl Drop for InPlaceBounceSlot<'_> {
    fn drop(&mut self) {
        if !self.consumed { self.pool.release_slot(self.slot_idx); }
    }
}

// --- 5. 16-Byte TX Descriptor Ring (`TxRing`) ---

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxSubmitError {
    RingFull,
    TooManySegments,
    InvalidInput,
}

impl fmt::Display for TxSubmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RingFull => "TX ring or DMA pool full (WouldBlock)",
            Self::TooManySegments => "TX packet exceeds hardware 8-data-descriptor limit",
            Self::InvalidInput => "invalid TX packet or offload parameters",
        })
    }
}

impl std::error::Error for TxSubmitError {}

#[derive(Debug, Default)]
pub enum TxHold {
    #[default]
    None,
    Bounce(u32),
    ChunkRef(IavfChunkDmaRef),
    Chunk(TxChunk),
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

// SAFETY: `TxRing` is owned by one TX queue thread; all owned fields are `Send`.
unsafe impl Send for TxRing {}

impl TxRing {
    pub fn required_ring_bytes(ring_size: u16) -> io::Result<usize> {
        ring_required_bytes("TxRing", ring_size, TX_DESC_SIZE)
    }

    pub fn new(desc_ring: DmaRegion, ring_size: u16, bounce_pool: Arc<TxBouncePool>, chunk_pool: Arc<IavfChunkPool>) -> io::Result<Self> {
        Self::with_rs_thresh(desc_ring, ring_size, DEFAULT_TX_RS_THRESH, bounce_pool, chunk_pool)
    }

    pub fn with_rs_thresh(
        desc_ring: DmaRegion, ring_size: u16, rs_thresh: u16,
        bounce_pool: Arc<TxBouncePool>, chunk_pool: Arc<IavfChunkPool>,
    ) -> io::Result<Self> {
        let required = Self::required_ring_bytes(ring_size)?;
        validate_and_zero_ring_dma("TxRing", &desc_ring, required)?;
        let sw_ring = (0..usize::from(ring_size)).map(|_| TxSlotMeta::default()).collect();
        Ok(Self {
            desc_ring, ring_size, mask: ring_size - 1, next_to_use: 0, next_to_clean: 0,
            in_flight_descs: 0, rs_thresh: rs_thresh.clamp(1, (ring_size / 2).max(1)),
            rs_pending: 0, last_eop_idx: None, pending_packets: 0, submissions_posted: 0,
            submissions_completed: 0, sw_ring, rs_sentinels: VecDeque::with_capacity(usize::from(ring_size)),
            bounce_pool, chunk_pool, stats: TxQueueStats::default(),
        })
    }

    #[inline]
    fn desc_ptr(&self, idx: u16) -> *mut TxDesc {
        debug_assert!(idx < self.ring_size);
        // SAFETY: `desc_ring` is 128-byte aligned and covers `ring_size * 16` bytes.
        unsafe { self.desc_ring.as_mut_ptr().cast::<TxDesc>().add(usize::from(idx)) }
    }

    #[inline] pub fn desc_ring_iova(&self) -> u64 { self.desc_ring.iova() }
    #[cfg(test)] #[inline] pub fn ring_size(&self) -> u16 { self.ring_size }
    #[inline] pub fn max_in_flight(&self) -> u16 { self.ring_size - 1 }
    #[cfg(test)] #[inline] pub fn next_to_use(&self) -> u16 { self.next_to_use }
    #[cfg(test)] #[inline] pub fn in_flight_descs(&self) -> u16 { self.in_flight_descs }
    #[inline] pub fn free_descs(&self) -> usize { usize::from(self.max_in_flight() - self.in_flight_descs) }
    #[inline] pub fn pending_packets(&self) -> usize { self.pending_packets }
    #[cfg(test)] #[inline] pub fn submissions_posted(&self) -> u64 { self.submissions_posted }
    #[inline] pub fn submissions_completed(&self) -> u64 { self.submissions_completed }
    #[cfg(test)] #[inline] pub fn in_flight_submissions(&self) -> u64 { self.submissions_posted - self.submissions_completed }
    #[inline] pub fn bounce_pool(&self) -> &Arc<TxBouncePool> { &self.bounce_pool }
    #[inline] pub fn chunk_pool(&self) -> &Arc<IavfChunkPool> { &self.chunk_pool }

    #[inline]
    fn push_desc(&mut self, desc: TxDesc, hold: TxHold, is_eop: bool) -> u16 {
        let idx = self.next_to_use;
        // SAFETY: caller verified `free_descs()` before pushing.
        unsafe { ptr::write_volatile(self.desc_ptr(idx), desc) };
        let slot = &mut self.sw_ring[usize::from(idx)];
        debug_assert!(matches!(slot.hold, TxHold::None) && !slot.is_eop);
        slot.hold = hold;
        slot.is_eop = is_eop;
        self.next_to_use = idx.wrapping_add(1) & self.mask;
        self.in_flight_descs += 1;
        idx
    }

    #[inline]
    fn finish_packet_submission(&mut self, eop_idx: u16, descs_used: u16, set_rs: bool) {
        self.rs_pending += descs_used;
        if set_rs {
            self.rs_sentinels.push_back(RsSentinel { desc_idx: eop_idx, desc_count: self.rs_pending, confirmed_done: false });
            self.rs_pending = 0;
            self.last_eop_idx = None;
        } else {
            self.last_eop_idx = Some(eop_idx);
        }
        self.submissions_posted += 1;
        self.pending_packets += 1;
        self.stats.packets += 1;
        debug_assert_eq!(self.next_to_use.wrapping_sub(self.next_to_clean) & self.mask, self.in_flight_descs);
    }

    #[inline]
    fn scalar_eop(&self, descs_used: usize, offload: TxOffload) -> (bool, (u64, u64, u16)) {
        let set_rs = (usize::from(self.rs_pending) + descs_used) >= usize::from(self.rs_thresh);
        let cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | offload.cmd_bits() | if set_rs { TX_DESC_CMD_RS } else { 0 };
        (set_rs, (cmd, offload.offset_bits(), offload.l2_tag1))
    }

    #[inline]
    fn tso_eop(&self, descs_used: usize, tso: TsoParams) -> (bool, (u64, u64, u16)) {
        let set_rs = (usize::from(self.rs_pending) + descs_used) >= usize::from(self.rs_thresh);
        let cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | TX_DESC_CMD_IIPT_IPV4_CSUM | TX_DESC_CMD_L4T_TCP
            | if tso.l2_tag1 != 0 { TX_DESC_CMD_IL2TAG1 } else { 0 }
            | if set_rs { TX_DESC_CMD_RS } else { 0 };
        (set_rs, (cmd, tso.offset_bits(), tso.l2_tag1))
    }

    #[inline]
    fn check_desc_budget(&mut self, data_descs: usize, total_ring_descs: usize) -> Result<(), TxSubmitError> {
        if data_descs > IAVF_TX_MAX_DATA_SEGS {
            return Err(TxSubmitError::TooManySegments);
        }
        if total_ring_descs > self.free_descs() {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        }
        Ok(())
    }

    /// Whether there is room for `len` octets from one chunk, behind `context_descs` descriptors without
    /// data. For a caller that has to copy them into that chunk first: in a full ring the copy would be
    /// for nothing, and again with every try.
    #[inline]
    pub fn check_room_to_copy(&mut self, len: usize, context_descs: usize) -> Result<(), TxSubmitError> {
        let data_descs = data_descs_for_len(len);
        self.check_desc_budget(data_descs, context_descs + data_descs)
    }

    #[inline]
    fn check_bounce_len(&mut self, len: usize) -> Result<(usize, usize), TxSubmitError> {
        let buf_cap = self.bounce_pool.buf_size();
        let wire_len = len.max(IAVF_TX_MIN_PKT_LEN);
        if len == 0 || wire_len > buf_cap {
            return Err(TxSubmitError::InvalidInput);
        }
        let descs = data_descs_for_len(wire_len);
        self.check_desc_budget(descs, descs)?;
        Ok((wire_len, descs))
    }

    #[inline]
    fn commit_bounce_slot(&mut self, slot_idx: u32, len: usize, wire_len: usize, descs: usize, offload: TxOffload) {
        if len < IAVF_TX_MIN_PKT_LEN {
            // SAFETY: caller transferred exclusive ownership of `slot_idx` and `IAVF_TX_MIN_PKT_LEN <= buf_cap`.
            unsafe { slice::from_raw_parts_mut(self.bounce_pool.slot_mut_ptr(slot_idx).add(len), IAVF_TX_MIN_PKT_LEN - len) }
                .fill(0);
        }
        let (set_rs, eop_fields) = self.scalar_eop(descs, offload);
        let eop_idx = self.push_split_range(self.bounce_pool.slot_iova(slot_idx), wire_len, TxHold::Bounce(slot_idx), Some(eop_fields));
        self.finish_packet_submission(eop_idx, descs as u16, set_rs);
        self.stats.bounce_packets += 1;
    }

    fn validate_chunk_parts(&self, header_len: usize, chunk_parts: &[TxPart<'_>]) -> Result<(usize, usize, usize), TxSubmitError> {
        let (mut data_descs, mut payload_len, mut non_empty) = (data_descs_for_len(header_len), 0usize, 0usize);
        for part in chunk_parts {
            if part.is_empty() { continue; }
            let TxPart::Chunk(cs) = part else { return Err(TxSubmitError::InvalidInput); };
            self.chunk_pool.validate_chunk_slice(cs.chunk(), cs.offset(), cs.len()).ok_or(TxSubmitError::InvalidInput)?;
            data_descs += data_descs_for_len(cs.len());
            payload_len = payload_len.checked_add(cs.len()).ok_or(TxSubmitError::InvalidInput)?;
            non_empty += 1;
        }
        Ok((data_descs, payload_len, non_empty))
    }

    fn push_chunk_parts(&mut self, chunk_parts: &[TxPart<'_>], non_empty: usize, eop_fields: (u64, u64, u16)) -> u16 {
        let (mut seen, mut eop_idx) = (0usize, 0u16);
        for part in chunk_parts {
            if part.is_empty() { continue; }
            seen += 1;
            let TxPart::Chunk(cs) = part else { unreachable!("validated above") };
            let (base_iova, dma_ref) = self.chunk_pool.retain_chunk_slice(cs.chunk(), cs.offset(), cs.len()).expect("pre-validated chunk slice");
            eop_idx = self.push_split_range(base_iova, cs.len(), TxHold::ChunkRef(dma_ref), (seen == non_empty).then_some(eop_fields));
        }
        eop_idx
    }

    /// Write `(base_iova, len)` auto-split into `<= 16_320 B` Data descriptors.
    fn push_split_range(&mut self, base_iova: u64, len: usize, hold: TxHold, eop_fields: Option<(u64, u64, u16)>) -> u16 {
        let mut off = 0usize;
        let mut hold = Some(hold);
        loop {
            let seg = (len - off).min(IAVF_TX_SPLIT_STRIDE);
            let is_last = off + seg == len;
            let iova = base_iova + off as u64;
            let desc = match (is_last, eop_fields) {
                (true, Some((cmd, offset_bits, l2_tag1))) => TxDesc::data(iova, seg as u16, cmd, offset_bits, l2_tag1),
                _ => TxDesc::data_segment(iova, seg as u16),
            };
            let desc_hold = if is_last { hold.take().unwrap_or(TxHold::None) } else { TxHold::None };
            let idx = self.push_desc(desc, desc_hold, is_last && eop_fields.is_some());
            off += seg;
            if is_last { return idx; }
        }
    }

    pub fn submit_bounce_scalar(&mut self, bounce_slot: u32, len: usize, offload: TxOffload) -> Result<(), TxSubmitError> {
        if bounce_slot >= self.bounce_pool.buf_count() {
            return Err(TxSubmitError::InvalidInput);
        }
        let (wire_len, descs) = self.check_bounce_len(len)?;
        self.commit_bounce_slot(bounce_slot, len, wire_len, descs, offload);
        Ok(())
    }

    #[cfg(test)]
    pub fn submit_in_place_scalar(&mut self, slot: InPlaceBounceSlot<'_>, len: usize, offload: TxOffload) -> Result<(), TxSubmitError> {
        debug_assert!(slot.pool.same_pool(&self.bounce_pool), "InPlaceBounceSlot belongs to a different TxBouncePool");
        self.submit_bounce_scalar(slot.slot_idx(), len, offload)?;
        let _ = slot.into_slot_idx();
        Ok(())
    }

    /// Single-pass in-place TX: validates capacity before invoking `write`; on `Err`, `write` never ran.
    pub fn submit_in_place_with<F>(&mut self, len: usize, write: F) -> Result<(), TxSubmitError>
    where
        F: FnOnce(&mut [u8]) -> Result<TxOffload, TxSubmitError>,
    {
        let (wire_len, descs) = self.check_bounce_len(len)?;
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
        self.commit_bounce_slot(slot_idx, len, wire_len, descs, offload);
        Ok(())
    }

    pub fn submit_copy_scalar(&mut self, bytes: &[u8], offload: TxOffload) -> Result<(), TxSubmitError> {
        self.submit_in_place_with(bytes.len(), |dst| {
            dst.copy_from_slice(bytes);
            Ok(offload)
        })
    }

    pub fn submit_zero_copy_scalar(
        &mut self, header_bounce_slot: u32, header_len: usize, chunk_parts: &[TxPart<'_>], offload: TxOffload,
    ) -> Result<(), TxSubmitError> {
        if header_bounce_slot >= self.bounce_pool.buf_count() || header_len == 0 || header_len > self.bounce_pool.buf_size() {
            return Err(TxSubmitError::InvalidInput);
        }
        let (total_data_descs, payload_len, non_empty) = self.validate_chunk_parts(header_len, chunk_parts)?;
        if non_empty == 0 {
            return self.submit_bounce_scalar(header_bounce_slot, header_len, offload);
        }
        let total_len = header_len.checked_add(payload_len).ok_or(TxSubmitError::InvalidInput)?;
        if !(IAVF_TX_MIN_PKT_LEN..=MAX_PACKET_LEN).contains(&total_len) {
            return Err(TxSubmitError::InvalidInput);
        }
        self.check_desc_budget(total_data_descs, total_data_descs)?;

        let (set_rs, eop_fields) = self.scalar_eop(total_data_descs, offload);
        let _ = self.push_split_range(self.bounce_pool.slot_iova(header_bounce_slot), header_len, TxHold::Bounce(header_bounce_slot), None);
        let eop_idx = self.push_chunk_parts(chunk_parts, non_empty, eop_fields);
        self.finish_packet_submission(eop_idx, total_data_descs as u16, set_rs);
        self.stats.sge_packets += 1;
        Ok(())
    }

    pub fn submit_zero_copy_tso(
        &mut self, header_bounce_slot: u32, header_len: usize, chunk_parts: &[TxPart<'_>], tso_params: TsoParams,
    ) -> Result<(), TxSubmitError> {
        if header_bounce_slot >= self.bounce_pool.buf_count()
            || header_len == 0
            || header_len > self.bounce_pool.buf_size()
            || !tso_params.is_valid()
        {
            return Err(TxSubmitError::InvalidInput);
        }
        let (total_data_descs, payload_len, non_empty) = self.validate_chunk_parts(header_len, chunk_parts)?;
        let total_pkt_len = header_len.checked_add(payload_len).ok_or(TxSubmitError::InvalidInput)?;
        let proto_hdr_len = tso_params.header_len();
        if total_pkt_len <= proto_hdr_len || (total_pkt_len - proto_hdr_len) != tso_params.tlen as usize {
            return Err(TxSubmitError::InvalidInput);
        }
        let total_ring_descs = 1 + total_data_descs;
        self.check_desc_budget(total_data_descs, total_ring_descs)?;

        let (set_rs, eop_fields) = self.tso_eop(total_ring_descs, tso_params);
        self.push_desc(TxDesc::tso_context(tso_params), TxHold::None, false);
        let mut eop_idx = self.push_split_range(
            self.bounce_pool.slot_iova(header_bounce_slot), header_len,
            TxHold::Bounce(header_bounce_slot), (non_empty == 0).then_some(eop_fields),
        );
        if non_empty > 0 {
            eop_idx = self.push_chunk_parts(chunk_parts, non_empty, eop_fields);
        }
        self.finish_packet_submission(eop_idx, total_ring_descs as u16, set_rs);
        self.stats.tso_packets += 1;
        if non_empty > 0 { self.stats.sge_packets += 1; } else { self.stats.bounce_packets += 1; }
        Ok(())
    }

    pub fn submit_chunk_tso(&mut self, base_iova: u64, total_len: usize, chunk_ref: IavfChunkDmaRef, tso_params: TsoParams) -> Result<(), TxSubmitError> {
        let proto_hdr_len = tso_params.header_len();
        if total_len == 0 || !tso_params.is_valid() || total_len <= proto_hdr_len || (total_len - proto_hdr_len) != tso_params.tlen as usize {
            return Err(TxSubmitError::InvalidInput);
        }
        let data_descs = data_descs_for_len(total_len);
        let total_ring_descs = 1 + data_descs;
        self.check_desc_budget(data_descs, total_ring_descs)?;

        let (set_rs, eop_fields) = self.tso_eop(total_ring_descs, tso_params);
        self.push_desc(TxDesc::tso_context(tso_params), TxHold::None, false);
        let eop_idx = self.push_split_range(base_iova, total_len, TxHold::ChunkRef(chunk_ref), Some(eop_fields));
        self.finish_packet_submission(eop_idx, total_ring_descs as u16, set_rs);
        self.stats.tso_packets += 1;
        self.stats.sge_packets += 1;
        Ok(())
    }

    pub fn submit_copy_tso(&mut self, packet: &[u8], mss: u16) -> Result<(), TxSubmitError> {
        if packet.is_empty() || packet.len() > self.chunk_pool.chunk_size() || !(IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS).contains(&mss) {
            return Err(TxSubmitError::InvalidInput);
        }
        let info = parse_ipv4_tcp_headers(packet).ok_or(TxSubmitError::InvalidInput)?;
        let hdr_len = info.total_header_len();
        if packet.len() <= hdr_len || (packet.len() - hdr_len) > IAVF_TX_MAX_TSO_LEN as usize {
            return Err(TxSubmitError::InvalidInput);
        }
        let data_descs = data_descs_for_len(packet.len());
        self.check_desc_budget(data_descs, 1 + data_descs)?;
        let mut parsed = None;
        let Some((base_iova, total_len, chunk_ref)) = self.chunk_pool.copy_slices_in_with_prep(&[packet], |buf| {
            parsed = prepare_ipv4_tcp_tso_header(buf, buf.len(), mss);
            parsed.is_some()
        }) else {
            self.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        };
        self.submit_chunk_tso(base_iova, total_len, chunk_ref, parsed.expect("pre-validated IPv4/TCP TSO header"))
    }

    pub fn submit_owned_chunk_scalar(&mut self, chunk: TxChunk, offset: usize, len: usize, offload: TxOffload) -> Result<(), TxSubmitError> {
        let (_, base_iova) = self.chunk_pool.validate_chunk_slice(&chunk, offset, len).ok_or(TxSubmitError::InvalidInput)?;
        if !(IAVF_TX_MIN_PKT_LEN..=MAX_PACKET_LEN).contains(&len) {
            return Err(TxSubmitError::InvalidInput);
        }
        let descs = data_descs_for_len(len);
        self.check_desc_budget(descs, descs)?;
        let (set_rs, eop_fields) = self.scalar_eop(descs, offload);
        let eop_idx = self.push_split_range(base_iova, len, TxHold::Chunk(chunk), Some(eop_fields));
        self.finish_packet_submission(eop_idx, descs as u16, set_rs);
        self.stats.sge_packets += 1;
        Ok(())
    }

    #[inline]
    fn arm_pending_rs_before_doorbell(&mut self) {
        if let Some(eop_idx) = self.last_eop_idx.take() {
            debug_assert!(self.rs_pending > 0);
            let ptr = self.desc_ptr(eop_idx);
            // SAFETY: `eop_idx` has not been exposed to hardware via `QTX_TAIL` yet.
            unsafe {
                let qw1 = u64::from_le(ptr::read_volatile(&raw const (*ptr).qw[1]));
                ptr::write_volatile(&raw mut (*ptr).qw[1], (qw1 | (TX_DESC_CMD_RS << TX_DESC_CMD_SHIFT)).to_le());
            }
            self.rs_sentinels.push_back(RsSentinel { desc_idx: eop_idx, desc_count: self.rs_pending, confirmed_done: false });
            self.rs_pending = 0;
        }
    }

    #[inline(always)]
    fn ring_doorbell_with(&mut self, write_tail: impl FnOnce(u32)) -> usize {
        if self.pending_packets == 0 {
            self.stats.empty_flushes += 1;
            return 0;
        }
        self.arm_pending_rs_before_doorbell();
        fence(Ordering::Release);
        write_tail(u32::from(self.next_to_use));

        let flushed = self.pending_packets;
        self.pending_packets = 0;
        self.stats.doorbells += 1;
        self.stats.nonempty_flushes += 1;
        self.stats.accepted_per_burst[flushed.min(TX_STAGE_LEN)] += 1;
        flushed
    }

    pub fn ring_doorbell<B: BarAccess>(&mut self, bar: &B, queue_id: u16) -> usize {
        self.ring_doorbell_with(|tail| bar.write32(regs::qtx_tail(queue_id), tail))
    }

    /// # Safety
    /// `tail_reg` must point to a live, 4-byte-aligned `QTX_TAIL` MMIO register.
    #[inline]
    pub unsafe fn ring_doorbell_ptr(&mut self, tail_reg: NonNull<u32>) -> usize {
        self.ring_doorbell_with(|tail| {
            // SAFETY: caller guarantees `tail_reg` is a valid MMIO doorbell register.
            unsafe { ptr::write_volatile(tail_reg.as_ptr(), tail.to_le()) };
        })
    }

    #[inline]
    fn release_hold(&self, hold: TxHold) {
        match hold {
            TxHold::None => {}
            TxHold::Bounce(slot_idx) => self.bounce_pool.release_slot(slot_idx),
            TxHold::ChunkRef(dma_ref) => drop(dma_ref),
            TxHold::Chunk(chunk) => drop(chunk),
        }
    }

    pub fn reclaim_completed(&mut self, budget: usize) -> usize {
        self.stats.reclaim_polls += 1;
        if budget == 0 {
            return 0;
        }
        let (mut reclaimed_packets, mut acquired_fence) = (0usize, false);
        while reclaimed_packets < budget {
            let Some(&sentinel) = self.rs_sentinels.front() else { break; };
            let mut remaining = sentinel.desc_count;
            if !sentinel.confirmed_done {
                // SAFETY: `sentinel.desc_idx < ring_size`.
                let qw1 = unsafe { ptr::read_volatile(&raw const (*self.desc_ptr(sentinel.desc_idx)).qw[1]) };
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
                let (hold, is_eop) = (std::mem::take(&mut slot.hold), std::mem::replace(&mut slot.is_eop, false));
                self.release_hold(hold);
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
        debug_assert_eq!(self.next_to_use.wrapping_sub(self.next_to_clean) & self.mask, self.in_flight_descs);
        reclaimed_packets
    }

    #[cfg(test)]
    pub fn desc_at(&self, idx: u16) -> TxDesc {
        unsafe { ptr::read_volatile(self.desc_ptr(idx & self.mask)) }
    }

    #[cfg(test)]
    pub fn mark_simulated_done(&self, idx: u16) {
        let ptr = self.desc_ptr(idx & self.mask);
        fence(Ordering::Release);
        unsafe { ptr::write_volatile(&raw mut (*ptr).qw[1], TX_DESC_DTYPE_DONE.to_le()) };
    }

    #[cfg(test)]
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
            self.release_hold(hold);
            self.next_to_clean = idx.wrapping_add(1) & self.mask;
            self.in_flight_descs -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        desc::{
            FlexRxWriteback, LegacyRxWriteback, RX_FLEX_STAT0_DD, RX_FLEX_STAT0_EOF,
            RX_FLEX_STAT0_L3L4P, RX_FLEX_STAT0_RSS_VALID, RX_FLEX_STAT0_RXE, RX_FLEX_TS_LOW_VALID,
            RX_LEGACY_FLTSTAT_RSS_HASH, RX_LEGACY_FLTSTAT_SHIFT, RX_LEGACY_PKT_LEN_SHIFT,
            RX_LEGACY_STAT_DD, RX_LEGACY_STAT_EOF, RX_LEGACY_STAT_FLM, RX_LEGACY_STAT_L3L4P,
            TX_CTX_CMD_TSO, TX_DESC_DTYPE_CTX, TX_DESC_DTYPE_DATA,
        },
        regs::MockBar,
    };
    use ntcp_io::{ChunkSlice, Payload, PayloadSlice, TxChunkSource};

    fn make_ipv4_tcp_hdr(total_pkt_len: usize) -> Vec<u8> {
        let mut hdr = vec![0u8; 54];
        hdr[12..15].copy_from_slice(&[0x08, 0x00, 0x45]);
        hdr[16..18].copy_from_slice(&((total_pkt_len - 14).min(u16::MAX as usize) as u16).to_be_bytes());
        hdr[23] = 6;
        hdr[26..34].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        hdr[46] = 5 << 4;
        hdr
    }

    fn flex_wb(pkt_len: u16, status_error0: u16, flex_meta0: u32, flex_meta1: u32) -> RxDesc {
        RxDesc::from_flex_wb(FlexRxWriteback {
            rxdid: crate::RXDID_COMMS_OVS_1, pkt_len, status_error0, flex_meta0, flex_meta1, ..Default::default()
        })
    }

    fn test_rx_ring(ring_size: u16, num_slots: u32, slot_size: u16, profile: RxDescProfile) -> (RxRing, Arc<RxBufPool>, MockBar) {
        let alloc = IovaAllocator::new();
        let pool = Arc::new(RxBufPool::allocate_unmapped(num_slots, slot_size, HugepagePolicy::RegularOnly, &alloc).unwrap());
        let dma = DmaRegion::allocate_ring_unmapped(RxRing::required_ring_bytes(ring_size).unwrap(), HugepagePolicy::RegularOnly, &alloc).unwrap();
        (RxRing::new(dma, ring_size, profile, Arc::clone(&pool)).unwrap(), pool, MockBar::new_active())
    }

    fn test_tx_ring(ring_size: u16, bounce_n: u32, bounce_sz: usize, chunk_n: u32, chunk_sz: usize) -> (TxRing, Arc<TxBouncePool>, Arc<IavfChunkPool>, MockBar) {
        let alloc = IovaAllocator::new();
        let bounce = Arc::new(TxBouncePool::allocate_unmapped(bounce_n, bounce_sz, HugepagePolicy::RegularOnly, &alloc).unwrap());
        let chunks = Arc::new(IavfChunkPool::allocate_unmapped(chunk_n, chunk_sz, HugepagePolicy::RegularOnly, &alloc).unwrap());
        let dma = DmaRegion::allocate_ring_unmapped(TxRing::required_ring_bytes(ring_size).unwrap(), HugepagePolicy::RegularOnly, &alloc).unwrap();
        (TxRing::new(dma, ring_size, Arc::clone(&bounce), Arc::clone(&chunks)).unwrap(), bounce, chunks, MockBar::new_active())
    }

    #[test]
    fn rx_ring_single_slot_2048b_and_9216b_zero_copy_cross_thread_drop() {
        for (slot_size, pkt_len) in [(2048u16, 1514u16), (9216u16, 9014u16)] {
            let (mut ring, pool, bar) = test_rx_ring(64, 128, slot_size, RxDescProfile::FlexCommsOvs1);
            assert_eq!((pool.free_count(), ring.max_posted(), ring.refill_and_ring_doorbell(&bar, 2)), (128, 63, 63));
            assert_eq!((ring.posted_count(), ring.next_to_use(), bar.read32(regs::qrx_tail(2)), pool.free_count()), (63, 63, 63, 65));

            let (slot0, d0) = ring.posted_desc_at(0);
            assert_eq!((d0.read_pkt_addr(), d0.read_hdr_addr(), d0.is_dd()), (pool.slot_iova(slot0), 0, false));

            let expected: Vec<u8> = (0..usize::from(pkt_len)).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
            unsafe { pool.slot_bytes_mut(slot0, expected.len()).copy_from_slice(&expected) };
            ring.write_simulated_wb(0, RxDesc::from_flex_wb(FlexRxWriteback {
                rxdid: crate::RXDID_COMMS_OVS_1, ptype: 26, pkt_len,
                status_error0: RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_RSS_VALID,
                flex_meta0: 0x123, ts_low: RX_FLEX_TS_LOW_VALID, flex_meta1: 0xDEAD_BEEF, ts_high: 0xCAFE_BABE,
                ..Default::default()
            }));

            let comp = ring.poll_one().expect("expected completed packet");
            let CompletedRx::Single { slot_idx, len, meta } = &comp else { panic!("expected Single") };
            assert_eq!((*slot_idx, *len, meta.rss_hash, meta.flow_mark, meta.ts_high, meta.l3_ok, meta.l4_checksum), (slot0, pkt_len, Some(0xDEAD_BEEF), 0x123, Some(0xCAFE_BABE), true, RxChecksum::Good));

            let direct_ptr = ring.slot_ptr(*slot_idx);
            assert_eq!(direct_ptr, pool.slot_ptr(slot0));
            let frame = unsafe { ring.promote_to_rx_frame(comp) };
            assert_eq!((frame.as_ptr(), frame.as_slice(), frame.truesize(), pool.outstanding_frames()), (direct_ptr, expected.as_slice(), usize::from(slot_size), 1));

            drop(ring);
            assert_eq!(pool.free_count(), 127);
            std::thread::spawn(move || assert_eq!(frame.len(), usize::from(pkt_len))).join().unwrap();
            assert_eq!((pool.outstanding_frames(), pool.free_count()), (0, 128));
        }
    }

    #[test]
    fn rx_ring_multiseg_scatter_reassembly_and_error_chain_zero_slot_leaks() {
        let (mut ring, pool, bar) = test_rx_ring(64, 128, 2048, RxDescProfile::FlexCommsOvs1);
        assert_eq!(ring.refill_and_ring_doorbell(&bar, 0), 63);

        let full_pkt: Vec<u8> = (0..9000).map(|i| ((i * 13 + 3) & 0xFF) as u8).collect();
        let seg_lens = [2048u16, 2048, 2048, 2048, 808];
        let mut off = 0usize;
        for (i, &seg_len) in seg_lens.iter().enumerate() {
            let (slot_idx, _) = ring.posted_desc_at(i as u16);
            unsafe { pool.slot_bytes_mut(slot_idx, usize::from(seg_len)).copy_from_slice(&full_pkt[off..off + usize::from(seg_len)]) };
            off += usize::from(seg_len);
            let last = i + 1 == seg_lens.len();
            let stat0 = RX_FLEX_STAT0_DD | if last { RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P | RX_FLEX_STAT0_RSS_VALID } else { 0 };
            ring.write_simulated_wb(i as u16, flex_wb(seg_len, stat0, if last { 0x55 } else { u32::MAX }, if last { 0xABCD_EF01 } else { 0 }));
        }

        let CompletedRx::Scattered { data, meta } = ring.poll_one().expect("reassembled 9000B") else { panic!("expected Scattered") };
        assert_eq!(data, full_pkt);
        assert_eq!((meta.pkt_len, meta.eof, meta.l3_ok, meta.l4_checksum, meta.rss_hash, meta.flow_mark), (9000, true, true, RxChecksum::Good, Some(0xABCD_EF01), 0x55));
        assert_eq!((ring.stats.multiseg_packets, ring.stats.packets, ring.stats.bytes, pool.free_count()), (1, 1, 9000, 128 - 63 + 5));

        for (k, err) in [(5u16, false), (6u16, true), (7u16, false)] {
            let (slot_idx, _) = ring.posted_desc_at(k);
            unsafe { pool.slot_bytes_mut(slot_idx, 1024).fill(0xAA) };
            let stat0 = RX_FLEX_STAT0_DD | if k == 7 { RX_FLEX_STAT0_EOF } else { 0 } | if err { RX_FLEX_STAT0_RXE } else { 0 };
            ring.write_simulated_wb(k, flex_wb(1024, stat0, 0, 0));
        }
        let (slot8, _) = ring.posted_desc_at(8);
        unsafe { pool.slot_bytes_mut(slot8, 64).fill(0x77) };
        ring.write_simulated_wb(8, flex_wb(64, RX_FLEX_STAT0_DD | RX_FLEX_STAT0_EOF | RX_FLEX_STAT0_L3L4P, u32::MAX, 0));

        let next = ring.poll_one().expect("valid packet after dropped chain");
        let CompletedRx::Single { slot_idx, len, .. } = next else { panic!("expected Single") };
        assert_eq!((slot_idx, len, ring.stats.error_descs), (slot8, 64, 1));
        ring.release_completion(next);
        drop(ring);
        assert_eq!(pool.free_count(), 128);
    }

    #[test]
    fn tx_ring_64k_single_chunk_tso_auto_splits_and_reclaims_rs_desc_done() {
        let (mut ring, bounce, chunks, bar) = test_tx_ring(64, 64, 2048, 16, 64 * 1024);
        let mut src = chunks.source();
        assert_eq!(src.chunk_size(), 64 * 1024);

        let mut chunk = src.allocate().unwrap();
        let chunk_id = chunk.token() as u32;
        assert_eq!((chunks.free_count(), chunks.chunk_refcnt(chunk_id)), (15, 1));
        assert_eq!((chunk.append(&vec![0x5Au8; 4 * IAVF_TX_SPLIT_STRIDE]), chunk.append(&[0xA5u8; 256]), chunk.len()), (65_280, 256, 65_536));

        let prep_hdr = |pay_len: usize| {
            let mut slot = bounce.acquire_in_place_slot().unwrap();
            slot.as_mut_slice_len(54).copy_from_slice(&make_ipv4_tcp_hdr(54 + pay_len));
            let tso = prepare_ipv4_tcp_tso_header(slot.as_mut_slice_len(54), 54 + pay_len, 1448).unwrap();
            (slot.into_slot_idx(), tso)
        };

        let (hdr_a, tso_a) = prep_hdr(65_280);
        ring.submit_zero_copy_tso(hdr_a, 54, &[TxPart::Chunk(ChunkSlice::new(&chunk, 0..65_280).unwrap())], tso_a).unwrap();
        assert_eq!((ring.in_flight_descs(), ring.submissions_posted(), chunks.chunk_refcnt(chunk_id)), (6, 1, 2));

        let ctx = ring.desc_at(0);
        assert_eq!((ctx.dtype(), ctx.ctx_cmd(), ctx.ctx_tlen(), ctx.ctx_mss()), (TX_DESC_DTYPE_CTX, TX_CTX_CMD_TSO, 65_280, 1448));
        let hdr_d = ring.desc_at(1);
        assert_eq!((hdr_d.dtype(), hdr_d.qw0(), hdr_d.data_buf_size(), hdr_d.data_cmd()), (TX_DESC_DTYPE_DATA, bounce.slot_iova(hdr_a), 54, 0));
        for seg in 0..4u16 {
            let d = ring.desc_at(2 + seg);
            assert_eq!((d.dtype(), d.qw0(), d.data_buf_size()), (TX_DESC_DTYPE_DATA, chunks.iova_for_chunk(chunk_id, usize::from(seg) * IAVF_TX_SPLIT_STRIDE).unwrap(), IAVF_TX_SPLIT_STRIDE as u16));
            if seg < 3 {
                assert_eq!(d.data_cmd(), 0);
            } else {
                assert_eq!(d.data_cmd(), TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | TX_DESC_CMD_IIPT_IPV4_CSUM | TX_DESC_CMD_L4T_TCP);
                assert_eq!(d.data_offset_fields(), (7, 5, 5));
            }
        }
        assert_eq!((ring.ring_doorbell(&bar, 1), bar.read32(regs::qtx_tail(1))), (1, 6));
        assert_ne!(ring.desc_at(5).data_cmd() & TX_DESC_CMD_RS, 0);

        let (hdr_b, tso_b) = prep_hdr(65_536);
        ring.submit_zero_copy_tso(hdr_b, 54, &[TxPart::Chunk(ChunkSlice::new(&chunk, 0..65_536).unwrap())], tso_b).unwrap();
        assert_eq!((ring.in_flight_descs(), ring.desc_at(12).data_buf_size(), ring.ring_doorbell(&bar, 1), bar.read32(regs::qtx_tail(1)), chunks.chunk_refcnt(chunk_id)), (13, 256, 1, 13, 3));

        drop(chunk);
        assert_eq!((chunks.chunk_refcnt(chunk_id), chunks.free_count(), ring.reclaim_completed(64)), (2, 15, 0));
        ring.mark_simulated_done(5);
        assert_eq!((ring.reclaim_completed(64), ring.submissions_completed(), ring.in_flight_descs(), chunks.chunk_refcnt(chunk_id), bounce.free_count()), (1, 1, 7, 1, 63));
        ring.mark_simulated_done(12);
        assert_eq!((ring.reclaim_completed(64), ring.submissions_completed(), ring.in_flight_descs(), chunks.chunk_refcnt(chunk_id), chunks.free_count(), bounce.free_count()), (1, 2, 0, 0, 16, 64));
    }

    #[test]
    fn tx_ring_enforces_min_pkt_padding_max_8_segs_rs_batching_and_ring_full() {
        let (mut ring, bounce, chunks, bar) = test_tx_ring(64, 128, 2048, 16, 64 * 1024);

        let mut slot = bounce.acquire_in_place_slot().unwrap();
        let slot_idx = slot.slot_idx();
        slot.as_mut_slice_len(64).fill(0xFF);
        slot.as_mut_slice_len(10).copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        ring.submit_in_place_scalar(slot, 10, TxOffload::none()).unwrap();
        let d0 = ring.desc_at(0);
        assert_eq!((d0.data_buf_size(), d0.data_cmd() & (TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC)), (IAVF_TX_MIN_PKT_LEN as u16, TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC));
        let padded = unsafe { bounce.slot_bytes(slot_idx, IAVF_TX_MIN_PKT_LEN) };
        assert_eq!((&padded[..10], &padded[10..17]), (&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10][..], &[0u8; 7][..]));

        let mut chunk = chunks.source().allocate().unwrap();
        chunk.append(&[0x42u8; 512]);
        let eight_parts: Vec<_> = (0..8).map(|i| TxPart::Chunk(ChunkSlice::new(&chunk, i * 64..(i + 1) * 64).unwrap())).collect();
        let hdr_idx = bounce.copy_in(&[0u8; 54]).unwrap();
        assert_eq!(ring.submit_zero_copy_scalar(hdr_idx, 54, &eight_parts, TxOffload::none()), Err(TxSubmitError::TooManySegments));
        assert_eq!(chunks.chunk_refcnt(chunk.token() as u32), 1);
        bounce.release_slot(hdr_idx);

        for _ in 0..62 {
            ring.submit_in_place_with(64, |buf| { buf.fill(0x11); Ok(TxOffload::none()) }).unwrap();
        }
        assert_eq!((ring.in_flight_descs(), ring.free_descs(), ring.desc_at(30).data_cmd() & TX_DESC_CMD_RS), (63, 0, 0));
        assert_ne!(ring.desc_at(31).data_cmd() & TX_DESC_CMD_RS, 0);

        let mut invoked = false;
        assert_eq!(ring.submit_in_place_with(64, |_| { invoked = true; Ok(TxOffload::none()) }), Err(TxSubmitError::RingFull));
        assert!(!invoked && ring.stats.tx_nombuf == 1);

        assert_eq!((ring.ring_doorbell(&bar, 0), bar.read32(regs::qtx_tail(0))), (63, 63));
        assert_ne!(ring.desc_at(62).data_cmd() & TX_DESC_CMD_RS, 0);
        assert_eq!((ring.complete_all_simulated_rs(), ring.reclaim_completed(10), ring.submissions_completed()), (2, 10, 10));
        assert_eq!((ring.reclaim_completed(64), ring.submissions_completed(), ring.in_flight_descs(), bounce.free_count()), (53, 63, 0, 128));

        for _ in 0..8 {
            ring.submit_copy_scalar(&[0x22u8; 128], TxOffload::none()).unwrap();
        }
        assert_eq!((ring.next_to_use(), ring.ring_doorbell(&bar, 0), bar.read32(regs::qtx_tail(0))), (7, 8, 7));
        assert_eq!((ring.complete_all_simulated_rs(), ring.reclaim_completed(64), ring.submissions_completed(), bounce.free_count()), (1, 8, 71, 128));
    }

    #[test]
    fn tx_bounce_pool_recommended_size_and_in_place_drop_releases_slot() {
        assert_eq!((TxBouncePool::recommended_buf_size(1500), TxBouncePool::recommended_buf_size(9000), TxBouncePool::recommended_buf_size(9000) % 64), (2048, 9088, 0));
        let alloc = IovaAllocator::new();
        let pool = TxBouncePool::allocate_unmapped(4, 2048, HugepagePolicy::RegularOnly, &alloc).unwrap();
        let mut slot = pool.acquire_in_place_slot().unwrap();
        assert_eq!(pool.free_count(), 3);
        slot.as_mut_slice_len(16).fill(0xAB);
        drop(slot);
        assert_eq!(pool.free_count(), 4);
    }

    #[test]
    fn rx_ring_wraparound_batched_refill_oversize_scatter_and_legacy_profile() {
        let (mut ring, pool, bar) = test_rx_ring(64, 128, 2048, RxDescProfile::Legacy32B);
        assert_eq!(ring.refill_and_ring_doorbell(&bar, 0), 63);
        for seq in 0..200u32 {
            let rx_idx = (seq & 63) as u16;
            let (slot_idx, desc) = ring.posted_desc_at(rx_idx);
            assert_eq!(desc.read_hdr_addr(), 0);
            let len = 64 + (seq % 128) as u16;
            unsafe { pool.slot_bytes_mut(slot_idx, usize::from(len)).fill((seq & 0xFF) as u8) };
            let qw1 = RX_LEGACY_STAT_DD | RX_LEGACY_STAT_EOF | RX_LEGACY_STAT_L3L4P | RX_LEGACY_STAT_FLM
                | (RX_LEGACY_FLTSTAT_RSS_HASH << RX_LEGACY_FLTSTAT_SHIFT) | (u64::from(len) << RX_LEGACY_PKT_LEN_SHIFT);
            ring.write_simulated_wb(rx_idx, RxDesc::from_legacy_wb(LegacyRxWriteback { rss_hash: 0x1000 + seq, status_error_len: qw1, fd_id: seq + 1, ..Default::default() }));
            let comp = ring.poll_one().expect("legacy packet");
            assert_eq!((comp.len(), comp.meta().rss_hash, comp.meta().flow_mark, comp.meta().l4_checksum), (usize::from(len), Some(0x1000 + seq), seq + 1, RxChecksum::Good));
            ring.release_completion(comp);
            let _ = ring.maybe_refill_and_ring_doorbell(&bar, 0, DEFAULT_RX_REFILL_THRESH);
        }
        assert_eq!(ring.stats.packets, 200);
        drop(ring);
        assert_eq!(pool.free_count(), 128);

        let (mut ring, pool, bar) = test_rx_ring(64, 128, MAX_RX_BUF_SIZE, RxDescProfile::FlexCommsOvs1);
        assert_eq!(ring.refill_and_ring_doorbell(&bar, 0), 63);
        for i in 0..3u16 {
            ring.write_simulated_wb(i, flex_wb(MAX_RX_BUF_SIZE, RX_FLEX_STAT0_DD, 0, 0));
        }
        assert!(ring.poll_one().is_none() && pool.free_count() == 128 - 63 + 3);
        for i in 3..5u16 {
            ring.write_simulated_wb(i, flex_wb(MAX_RX_BUF_SIZE, RX_FLEX_STAT0_DD | if i == 4 { RX_FLEX_STAT0_EOF } else { 0 }, 0, 0));
        }
        assert!(ring.poll_one().is_none());
        assert_eq!((ring.stats.error_descs, ring.stats.packets, pool.free_count()), (1, 0, 128 - 63 + 5));
        drop(ring);
        assert_eq!(pool.free_count(), 128);
    }

    #[test]
    fn tx_ring_zero_copy_scalar_copy_tso_drop_cleanup_and_cross_thread_chunk_release() {
        let (mut ring, bounce, chunks, bar) = test_tx_ring(64, 32, 2048, 8, 64 * 1024);
        let mut src = chunks.source();
        let mut chunk = src.allocate().unwrap();
        let chunk_id = chunk.token() as u32;
        chunk.append(&[0x33u8; 4096]);

        let hdr_idx = bounce.copy_in(&make_ipv4_tcp_hdr(54 + 4096)).unwrap();
        ring.submit_zero_copy_scalar(hdr_idx, 54, &[TxPart::Chunk(ChunkSlice::new(&chunk, 0..4096).unwrap())], TxOffload::ipv4_tcp(14, 20, 20, true, true)).unwrap();
        assert_eq!((ring.in_flight_descs(), ring.desc_at(0).data_buf_size(), ring.desc_at(1).data_buf_size()), (2, 54, 4096));
        assert_eq!(ring.desc_at(1).data_cmd(), TX_DESC_CMD_EOP | TX_DESC_CMD_ICRC | TX_DESC_CMD_IIPT_IPV4_CSUM | TX_DESC_CMD_L4T_TCP);

        let mut heap_chunk = TxChunk::heap(256);
        heap_chunk.append(&[0x99; 64]);
        let shared = Payload::from_vec(vec![0x77; 64]);
        let tmp_hdr = bounce.copy_in(&[0u8; 54]).unwrap();
        assert_eq!(ring.submit_zero_copy_scalar(tmp_hdr, 54, &[TxPart::Chunk(ChunkSlice::new(&heap_chunk, 0..64).unwrap())], TxOffload::none()), Err(TxSubmitError::InvalidInput));
        assert_eq!(ring.submit_zero_copy_scalar(tmp_hdr, 54, &[TxPart::Shared(PayloadSlice::new(&shared, 0..64).unwrap())], TxOffload::none()), Err(TxSubmitError::InvalidInput));
        bounce.release_slot(tmp_hdr);

        let mut agg = make_ipv4_tcp_hdr(65_535);
        agg.resize(65_535, 0xCC);
        ring.submit_copy_tso(&agg, 1448).unwrap();
        assert_eq!((ring.in_flight_descs(), ring.stats.tso_packets), (8, 1));
        let free_before = chunks.free_count();
        assert_eq!(ring.submit_copy_tso(&agg, 100), Err(TxSubmitError::InvalidInput));
        assert_eq!(chunks.free_count(), free_before);

        let mut owned = src.allocate().unwrap();
        owned.append(&[0xABu8; 1024]);
        ring.submit_owned_chunk_scalar(owned, 0, 1024, TxOffload::none()).unwrap();
        assert_eq!(ring.ring_doorbell(&bar, 0), 3);

        drop(ring);
        assert_eq!((bounce.free_count(), chunks.chunk_refcnt(chunk_id), chunks.free_count()), (32, 1, 7));

        let pool_check = Arc::clone(&chunks);
        drop(chunks);
        std::thread::spawn(move || assert_eq!(chunk.len(), 4096)).join().unwrap();
        assert_eq!(pool_check.free_count(), 8);
    }
}
