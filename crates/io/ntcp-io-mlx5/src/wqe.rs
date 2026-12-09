//! Pure-Rust ConnectX-5 / 6 Dx / 7 Work Queue Element (WQE) encoders and
//! BlueFlame / UAR doorbell write helpers (zero C FFI).
//!
//! All wire structures match `infiniband/mlx5dv.h`, Linux 6.12
//! `include/linux/mlx5/qp.h`, and DPDK 26.03 `drivers/common/mlx5/mlx5_prm.h`,
//! with compile-time size and field-offset assertions.

use std::{
    mem::{offset_of, size_of},
    ptr,
    sync::atomic::{Ordering, fence},
};

// ---------------------------------------------------------------------------
// Hardware Geometry & WQE Constants
// ---------------------------------------------------------------------------

/// One Send Queue Work Queue Element Building Block (64 bytes).
pub const WQEBB_SIZE: usize = 64;
pub const WQEBB_SHIFT: u32 = 6;

/// One WQE Data Segment / octoword unit (16 bytes).
pub const DS_SIZE: usize = 16;
pub const DS_PER_WQEBB: usize = WQEBB_SIZE / DS_SIZE;

/// Maximum size of a single SQ WQE (16 WQEBBs = 1024 bytes; 63 DS max because
/// `WqeCtrlSeg::qpn_ds[5:0]` is a 6-bit field where `0` is invalid).
pub const MAX_WQE_WQEBBS: usize = 16;
pub const MAX_WQE_SIZE: usize = MAX_WQE_WQEBBS * WQEBB_SIZE;
pub const MAX_WQE_DS: usize = 63;

/// Sentinel `lkey` terminating a multi-SGE RQ scatter list.
pub const MLX5_INVALID_LKEY: u32 = 0x100;

/// Bit 31 in `WqeInlineHeader::byte_count` marking an inline data segment.
pub const MLX5_INLINE_SEG_FLAG: u32 = 0x8000_0000;

/// Doorbell record indices (`dbr[0]` = RQ/CQ, `dbr[1]` = SQ).
pub const MLX5_RCV_DBR: usize = 0;
pub const MLX5_SND_DBR: usize = 1;

// SQ WQE Opcodes
pub const MLX5_OPCODE_NOP: u8 = 0x00;
pub const MLX5_OPCODE_SEND: u8 = 0x0a;
pub const MLX5_OPCODE_LSO: u8 = 0x0e;
pub const MLX5_OPCODE_WAIT: u8 = 0x0f;
pub const MLX5_OPCODE_ENHANCED_MPSW: u8 = 0x29;

// Wait-on-Time opmod and comparison operation (DPDK `mlx5_prm.h`).
pub const MLX5_OPC_MOD_WAIT_TIME: u8 = 0x02;
pub const MLX5_WAIT_COND_CYCLIC_BIGGER: u32 = 0x04;

// Control Segment `fm_ce_se` flags
pub const MLX5_WQE_CTRL_SOLICITED: u8 = 1 << 1;
pub const MLX5_WQE_CTRL_CQ_UPDATE: u8 = 2 << 2;
pub const MLX5_WQE_CTRL_CQ_UPDATE_AND_EQE: u8 = 3 << 2;
pub const MLX5_WQE_CTRL_INITIATOR_SMALL_FENCE: u8 = 1 << 5;
pub const MLX5_WQE_CTRL_FENCE: u8 = 2 << 5;

// Ethernet Segment `cs_flags`
pub const MLX5_ETH_WQE_L3_INNER_CSUM: u8 = 1 << 4;
pub const MLX5_ETH_WQE_L4_INNER_CSUM: u8 = 1 << 5;
pub const MLX5_ETH_WQE_L3_CSUM: u8 = 1 << 6;
pub const MLX5_ETH_WQE_L4_CSUM: u8 = 1 << 7;

/// Nanoseconds per second for ConnectX real-time timestamp encoding.
const NS_PER_SEC: u64 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Wire-Exact WQE Segments
// ---------------------------------------------------------------------------

/// 16-byte SQ WQE Control Segment (`struct mlx5_wqe_ctrl_seg`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeCtrlSeg {
    pub opmod_idx_opcode: u32,
    pub qpn_ds: u32,
    pub signature: u8,
    pub rsvd: [u8; 2],
    pub fm_ce_se: u8,
    pub general_id: u32,
}

const _: () = {
    assert!(size_of::<WqeCtrlSeg>() == 16);
    assert!(offset_of!(WqeCtrlSeg, opmod_idx_opcode) == 0);
    assert!(offset_of!(WqeCtrlSeg, qpn_ds) == 4);
    assert!(offset_of!(WqeCtrlSeg, signature) == 8);
    assert!(offset_of!(WqeCtrlSeg, fm_ce_se) == 11);
    assert!(offset_of!(WqeCtrlSeg, general_id) == 12);
};

impl WqeCtrlSeg {
    /// Construct a big-endian wire-encoded control segment.
    #[inline]
    pub fn new(
        opmod: u8,
        wqe_idx: u16,
        opcode: u8,
        sqn: u32,
        ds_cnt: u8,
        fm_ce_se: u8,
        general_id: u32,
    ) -> Self {
        assert!(
            (1..=MAX_WQE_DS as u8).contains(&ds_cnt),
            "SQ WQE ds_cnt {ds_cnt} must be in 1..={MAX_WQE_DS}"
        );
        let opmod_idx_opcode =
            ((u32::from(opmod) << 24) | (u32::from(wqe_idx) << 8) | u32::from(opcode)).to_be();
        let qpn_ds = ((sqn << 8) | u32::from(ds_cnt & 0x3f)).to_be();
        Self {
            opmod_idx_opcode,
            qpn_ds,
            signature: 0,
            rsvd: [0; 2],
            fm_ce_se,
            general_id: general_id.to_be(),
        }
    }

    #[inline]
    pub fn opmod(&self) -> u8 {
        (u32::from_be(self.opmod_idx_opcode) >> 24) as u8
    }

    #[inline]
    pub fn wqe_index(&self) -> u16 {
        ((u32::from_be(self.opmod_idx_opcode) >> 8) & 0xffff) as u16
    }

    #[inline]
    pub fn opcode(&self) -> u8 {
        (u32::from_be(self.opmod_idx_opcode) & 0xff) as u8
    }

    #[inline]
    pub fn sqn(&self) -> u32 {
        u32::from_be(self.qpn_ds) >> 8
    }

    #[inline]
    pub fn ds_count(&self) -> u8 {
        (u32::from_be(self.qpn_ds) & 0x3f) as u8
    }

    #[inline]
    pub fn set_ds_count(&mut self, ds_cnt: u8) {
        assert!(
            (1..=MAX_WQE_DS as u8).contains(&ds_cnt),
            "SQ WQE ds_cnt {ds_cnt} must be in 1..={MAX_WQE_DS}"
        );
        let cur = u32::from_be(self.qpn_ds) & !0x3f;
        self.qpn_ds = (cur | u32::from(ds_cnt & 0x3f)).to_be();
    }

    #[inline]
    pub fn set_fm_ce_se(&mut self, fm_ce_se: u8) {
        self.fm_ce_se = fm_ce_se;
    }

    /// Return the first 8 bytes of this control segment in memory byte order
    /// as a native `u64` ready for a 64-bit UAR doorbell write (`mlx5_write64`).
    #[inline]
    pub fn doorbell_be64(&self) -> u64 {
        let lo = self.opmod_idx_opcode.to_ne_bytes();
        let hi = self.qpn_ds.to_ne_bytes();
        u64::from_ne_bytes([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]])
    }

    /// Serialize this control segment to 16 wire bytes.
    #[inline]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.opmod_idx_opcode.to_ne_bytes());
        out[4..8].copy_from_slice(&self.qpn_ds.to_ne_bytes());
        out[8] = self.signature;
        out[9..11].copy_from_slice(&self.rsvd);
        out[11] = self.fm_ce_se;
        out[12..16].copy_from_slice(&self.general_id.to_ne_bytes());
        out
    }

    /// Parse a control segment from 16 wire bytes.
    #[inline]
    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        Self {
            opmod_idx_opcode: u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            qpn_ds: u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            signature: bytes[8],
            rsvd: [bytes[9], bytes[10]],
            fm_ce_se: bytes[11],
            general_id: u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        }
    }
}

/// 16-byte base Ethernet Segment (`struct mlx5_wqe_eth_seg`).
///
/// Bytes `14..16` hold the first 2 bytes of `inline_hdr` (`inline_hdr_start`).
/// When `inline_hdr_sz > 2`, the remaining `inline_hdr_sz - 2` bytes follow
/// immediately in the WQE buffer and are padded to a 16-byte DS boundary.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeEthSeg {
    pub swp_outer_l4_offset: u8,
    pub swp_outer_l3_offset: u8,
    pub swp_inner_l4_offset: u8,
    pub swp_inner_l3_offset: u8,
    pub cs_flags: u8,
    pub swp_flags: u8,
    pub mss: u16,
    pub flow_table_metadata: u32,
    pub inline_hdr_sz: u16,
    pub inline_hdr_start: [u8; 2],
}

const _: () = {
    assert!(size_of::<WqeEthSeg>() == 16);
    assert!(offset_of!(WqeEthSeg, cs_flags) == 4);
    assert!(offset_of!(WqeEthSeg, mss) == 6);
    assert!(offset_of!(WqeEthSeg, flow_table_metadata) == 8);
    assert!(offset_of!(WqeEthSeg, inline_hdr_sz) == 12);
    assert!(offset_of!(WqeEthSeg, inline_hdr_start) == 14);
};

impl WqeEthSeg {
    /// Construct an Ethernet segment with checksum flags, optional TSO `mss`,
    /// and optional inline header length (`inline_hdr_start` copied from the
    /// first up-to-2 bytes of `inline_hdr`).
    #[inline]
    pub fn new(cs_flags: u8, mss: u16, inline_hdr: &[u8]) -> Self {
        let mut start = [0u8; 2];
        let copy_len = inline_hdr.len().min(2);
        start[..copy_len].copy_from_slice(&inline_hdr[..copy_len]);
        Self {
            swp_outer_l4_offset: 0,
            swp_outer_l3_offset: 0,
            swp_inner_l4_offset: 0,
            swp_inner_l3_offset: 0,
            cs_flags,
            swp_flags: 0,
            mss: mss.to_be(),
            flow_table_metadata: 0,
            inline_hdr_sz: (inline_hdr.len() as u16).to_be(),
            inline_hdr_start: start,
        }
    }

    #[inline]
    pub fn mss(&self) -> u16 {
        u16::from_be(self.mss)
    }

    #[inline]
    pub fn inline_hdr_sz(&self) -> u16 {
        u16::from_be(self.inline_hdr_sz)
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = self.swp_outer_l4_offset;
        out[1] = self.swp_outer_l3_offset;
        out[2] = self.swp_inner_l4_offset;
        out[3] = self.swp_inner_l3_offset;
        out[4] = self.cs_flags;
        out[5] = self.swp_flags;
        out[6..8].copy_from_slice(&self.mss.to_ne_bytes());
        out[8..12].copy_from_slice(&self.flow_table_metadata.to_ne_bytes());
        out[12..14].copy_from_slice(&self.inline_hdr_sz.to_ne_bytes());
        out[14..16].copy_from_slice(&self.inline_hdr_start);
        out
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        Self {
            swp_outer_l4_offset: bytes[0],
            swp_outer_l3_offset: bytes[1],
            swp_inner_l4_offset: bytes[2],
            swp_inner_l3_offset: bytes[3],
            cs_flags: bytes[4],
            swp_flags: bytes[5],
            mss: u16::from_ne_bytes([bytes[6], bytes[7]]),
            flow_table_metadata: u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            inline_hdr_sz: u16::from_ne_bytes([bytes[12], bytes[13]]),
            inline_hdr_start: [bytes[14], bytes[15]],
        }
    }
}

/// Number of 16-byte DS units occupied by a `WqeEthSeg` carrying
/// `inline_hdr_sz` bytes of inline headers.
#[inline]
pub const fn eth_seg_ds_count(inline_hdr_sz: usize) -> usize {
    if inline_hdr_sz <= 2 {
        1
    } else {
        (14 + inline_hdr_sz).div_ceil(DS_SIZE)
    }
}

/// Number of 16-byte DS units occupied by an inline data segment
/// (`4-byte WqeInlineHeader + len` bytes, padded to 16 bytes).
#[inline]
pub const fn inline_seg_ds_count(len: usize) -> usize {
    (4 + len).div_ceil(DS_SIZE)
}

/// Convert a WQE's 16-byte DS count into the number of 64-byte WQEBBs it spans.
#[inline]
pub const fn ds_to_wqebbs(ds_cnt: usize) -> usize {
    ds_cnt.div_ceil(DS_PER_WQEBB)
}

/// 16-byte Scatter/Gather Data Segment (`struct mlx5_wqe_data_seg`).
/// Used in SQ WQEs, cyclic Regular RQ WQEs, and cyclic Striding MPRQ WQEs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeDataSeg {
    pub byte_count: u32,
    pub lkey: u32,
    pub addr: u64,
}

const _: () = {
    assert!(size_of::<WqeDataSeg>() == 16);
    assert!(offset_of!(WqeDataSeg, byte_count) == 0);
    assert!(offset_of!(WqeDataSeg, lkey) == 4);
    assert!(offset_of!(WqeDataSeg, addr) == 8);
};

impl WqeDataSeg {
    #[inline]
    pub fn new(byte_count: u32, lkey: u32, addr: u64) -> Self {
        Self {
            byte_count: byte_count.to_be(),
            lkey: lkey.to_be(),
            addr: addr.to_be(),
        }
    }

    /// Sentinel terminating entry for multi-SGE receive WQEs.
    #[inline]
    pub fn terminator() -> Self {
        Self::new(0, MLX5_INVALID_LKEY, 0)
    }

    #[inline]
    pub fn byte_count(&self) -> u32 {
        u32::from_be(self.byte_count)
    }

    #[inline]
    pub fn lkey(&self) -> u32 {
        u32::from_be(self.lkey)
    }

    #[inline]
    pub fn addr(&self) -> u64 {
        u64::from_be(self.addr)
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.byte_count.to_ne_bytes());
        out[4..8].copy_from_slice(&self.lkey.to_ne_bytes());
        out[8..16].copy_from_slice(&self.addr.to_ne_bytes());
        out
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        Self {
            byte_count: u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            lkey: u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            addr: u64::from_ne_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
        }
    }
}

/// 4-byte Inline Data Segment header (`struct mlx5_wqe_inline_seg`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeInlineHeader {
    pub byte_count: u32,
}

const _: () = {
    assert!(size_of::<WqeInlineHeader>() == 4);
};

impl WqeInlineHeader {
    #[inline]
    pub fn new(len: u32) -> Self {
        debug_assert!(len < MLX5_INLINE_SEG_FLAG);
        Self {
            byte_count: (MLX5_INLINE_SEG_FLAG | len).to_be(),
        }
    }

    #[inline]
    pub fn is_inline(&self) -> bool {
        (u32::from_be(self.byte_count) & MLX5_INLINE_SEG_FLAG) != 0
    }

    #[inline]
    pub fn len(&self) -> u32 {
        u32::from_be(self.byte_count) & !MLX5_INLINE_SEG_FLAG
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 4] {
        self.byte_count.to_ne_bytes()
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8; 4]) -> Self {
        Self {
            byte_count: u32::from_ne_bytes(*bytes),
        }
    }
}

/// 32-byte Wait-on-Time Segment (`struct mlx5_wqe_wseg`, 2 DS).
///
/// Placed immediately after a `WqeCtrlSeg` with `opcode = MLX5_OPCODE_WAIT`
/// (`0x0f`), `opmod = MLX5_OPC_MOD_WAIT_TIME` (`0x02`), `ds = 3` (1 WQEBB).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeWaitSeg {
    pub operation: u32,
    pub lkey: u32,
    pub va_high: u32,
    pub va_low: u32,
    pub value: u64,
    pub mask: u64,
}

const _: () = {
    assert!(size_of::<WqeWaitSeg>() == 32);
    assert!(offset_of!(WqeWaitSeg, operation) == 0);
    assert!(offset_of!(WqeWaitSeg, lkey) == 4);
    assert!(offset_of!(WqeWaitSeg, va_high) == 8);
    assert!(offset_of!(WqeWaitSeg, va_low) == 12);
    assert!(offset_of!(WqeWaitSeg, value) == 16);
    assert!(offset_of!(WqeWaitSeg, mask) == 24);
};

impl WqeWaitSeg {
    /// Build a Wait-on-Time segment waiting until the HCA clock reaches
    /// `timestamp` under cyclic comparison (`MLX5_WAIT_COND_CYCLIC_BIGGER`).
    ///
    /// When `rt_timestamp` is `true`, `timestamp` (nanoseconds) is encoded in
    /// ConnectX real-time clock format `((sec << 32) | nsec)`.
    #[inline]
    pub fn wait_on_time(timestamp: u64, mask: u64, rt_timestamp: bool) -> Self {
        let encoded_ts = if rt_timestamp {
            ((timestamp / NS_PER_SEC) << 32) | (timestamp % NS_PER_SEC)
        } else {
            timestamp
        };
        Self {
            operation: MLX5_WAIT_COND_CYCLIC_BIGGER.to_be(),
            lkey: 0,
            va_high: 0,
            va_low: 0,
            value: encoded_ts.to_be(),
            mask: mask.to_be(),
        }
    }

    #[inline]
    pub fn operation(&self) -> u32 {
        u32::from_be(self.operation)
    }

    #[inline]
    pub fn value(&self) -> u64 {
        u64::from_be(self.value)
    }

    #[inline]
    pub fn mask(&self) -> u64 {
        u64::from_be(self.mask)
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&self.operation.to_ne_bytes());
        out[4..8].copy_from_slice(&self.lkey.to_ne_bytes());
        out[8..12].copy_from_slice(&self.va_high.to_ne_bytes());
        out[12..16].copy_from_slice(&self.va_low.to_ne_bytes());
        out[16..24].copy_from_slice(&self.value.to_ne_bytes());
        out[24..32].copy_from_slice(&self.mask.to_ne_bytes());
        out
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            operation: u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            lkey: u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            va_high: u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            va_low: u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            value: u64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
            mask: u64::from_ne_bytes(bytes[24..32].try_into().unwrap()),
        }
    }
}

/// 16-byte linked-list next segment (`struct mlx5_wqe_srq_next_seg`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeSrqNextSeg {
    pub rsvd0: [u8; 2],
    pub next_wqe_index: u16,
    pub signature: u8,
    pub rsvd1: [u8; 11],
}

const _: () = {
    assert!(size_of::<WqeSrqNextSeg>() == 16);
    assert!(offset_of!(WqeSrqNextSeg, next_wqe_index) == 2);
};

impl WqeSrqNextSeg {
    #[inline]
    pub fn new(next_wqe_index: u16) -> Self {
        Self {
            rsvd0: [0; 2],
            next_wqe_index: next_wqe_index.to_be(),
            signature: 0,
            rsvd1: [0; 11],
        }
    }

    #[inline]
    pub fn next_wqe_index(&self) -> u16 {
        u16::from_be(self.next_wqe_index)
    }
}

/// 32-byte Linked-List Striding MPRQ WQE (`struct mlx5_mprq_wqe`).
/// (For Cyclic Striding RQ, each WQE is a single 16-byte [`WqeDataSeg`].)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MprqLinkedWqe {
    pub nseg: WqeSrqNextSeg,
    pub dseg: WqeDataSeg,
}

const _: () = {
    assert!(size_of::<MprqLinkedWqe>() == 32);
};

// ---------------------------------------------------------------------------
// Circular SQ Ring Buffer Helpers (Wrap-Safe + Contiguous Fast Path)
// ---------------------------------------------------------------------------

/// Write `src` into circular buffer `ring` (whose length must be a power of
/// two) starting at `offset % ring.len()`, wrapping seamlessly at the end.
#[inline]
pub fn write_circular(ring: &mut [u8], offset: usize, src: &[u8]) {
    let ring_len = ring.len();
    debug_assert!(ring_len.is_power_of_two());
    debug_assert!(src.len() <= ring_len);
    let mask = ring_len - 1;
    let start = offset & mask;
    let first = (ring_len - start).min(src.len());
    ring[start..start + first].copy_from_slice(&src[..first]);
    if first < src.len() {
        ring[..src.len() - first].copy_from_slice(&src[first..]);
    }
}

/// Zero `len` bytes in circular buffer `ring` starting at `offset % ring.len()`.
#[inline]
pub fn zero_circular(ring: &mut [u8], offset: usize, len: usize) {
    let ring_len = ring.len();
    debug_assert!(ring_len.is_power_of_two());
    debug_assert!(len <= ring_len);
    let mask = ring_len - 1;
    let start = offset & mask;
    let first = (ring_len - start).min(len);
    ring[start..start + first].fill(0);
    if first < len {
        ring[..len - first].fill(0);
    }
}

/// Read `dst.len()` bytes from circular buffer `ring` starting at
/// `offset % ring.len()`.
#[inline]
pub fn read_circular(ring: &[u8], offset: usize, dst: &mut [u8]) {
    let ring_len = ring.len();
    debug_assert!(ring_len.is_power_of_two());
    debug_assert!(dst.len() <= ring_len);
    let mask = ring_len - 1;
    let start = offset & mask;
    let dst_len = dst.len();
    let first = (ring_len - start).min(dst_len);
    dst[..first].copy_from_slice(&ring[start..start + first]);
    if first < dst_len {
        dst[first..].copy_from_slice(&ring[..dst_len - first]);
    }
}

// ---------------------------------------------------------------------------
// BlueFlame & UAR Doorbell Helpers
// ---------------------------------------------------------------------------

/// Write the 16-bit RQ producer index to the RQ doorbell record (`dbr[0]`).
///
/// # Safety
/// `dbr` must point to a valid, 4-byte-aligned 2-dword doorbell record.
#[inline]
pub unsafe fn write_rq_dbr(dbr: *mut u32, rq_pi: u16) {
    fence(Ordering::Release);
    // SAFETY: caller guarantees `dbr` points to a valid doorbell record.
    unsafe {
        ptr::write_volatile(dbr.add(MLX5_RCV_DBR), u32::from(rq_pi).to_be());
    }
}

/// Write the 16-bit SQ producer index to the SQ doorbell record (`dbr[1]`).
///
/// # Safety
/// `dbr` must point to a valid, 4-byte-aligned 2-dword doorbell record.
#[inline]
pub unsafe fn write_sq_dbr(dbr: *mut u32, sq_pi: u16) {
    fence(Ordering::Release);
    // SAFETY: caller guarantees `dbr` points to a valid doorbell record.
    unsafe {
        ptr::write_volatile(dbr.add(MLX5_SND_DBR), u32::from(sq_pi).to_be());
    }
}

/// Write the 24-bit CQ consumer index to the CQ doorbell record (`dbr[0]`).
///
/// # Safety
/// `dbr` must point to a valid, 4-byte-aligned CQ doorbell record.
#[inline]
pub unsafe fn write_cq_dbr(dbr: *mut u32, cq_ci: u32) {
    fence(Ordering::Release);
    // SAFETY: caller guarantees `dbr` points to a valid doorbell record.
    unsafe {
        ptr::write_volatile(dbr, (cq_ci & 0x00ff_ffff).to_be());
    }
}

/// Ring the 8-byte UAR doorbell register with the first 8 bytes of the last
/// posted WQE's [`WqeCtrlSeg`].
///
/// Caller MUST have already written `sq_pi` to the SQ doorbell record via
/// [`write_sq_dbr`] before ringing the UAR register.
///
/// # Safety
/// `uar_bf_reg` must point to a valid 8-byte-aligned mapped UAR doorbell /
/// BlueFlame register (or software-ring test register).
#[inline]
pub unsafe fn ring_uar_doorbell(uar_bf_reg: *mut u64, ctrl_be64: u64) {
    // Ensure SQ WQE writes and DBR store are globally visible before PCIe MMIO.
    #[cfg(target_arch = "x86_64")]
    // SAFETY: SSE2 `sfence` is guaranteed on x86_64.
    unsafe {
        core::arch::x86_64::_mm_sfence();
    }
    #[cfg(not(target_arch = "x86_64"))]
    fence(Ordering::SeqCst);
    // SAFETY: caller guarantees `uar_bf_reg` is valid for an 8-byte volatile write.
    unsafe {
        ptr::write_volatile(uar_bf_reg, ctrl_be64);
    }
}

/// Post a small WQE (<= `bf_size` bytes, 8-byte multiple) via BlueFlame
/// write-combining MMIO, toggling `bf_offset` between `0` and `bf_size`.
///
/// When `bf_size >= 64` (WC BlueFlame UAR) and `wqe_bytes` exceeds `bf_size`
/// (or is an 8-byte fallback doorbell), writes the 8-byte control segment
/// doorbell to `bf_base + *bf_offset`, flushes the WC buffer with a trailing
/// `sfence`, and toggles `*bf_offset ^= bf_size` (matching DPDK `mlx5_tx_dbrec`
/// / `mlx5_doorbell_ring`). When `bf_size < 64` (non-WC 8-byte UAR doorbell),
/// writes directly to `bf_base` via [`ring_uar_doorbell`].
///
/// # Safety
/// `bf_base` must point to a valid mapped BlueFlame register pair of size
/// `2 * bf_size` (or at least 8 bytes when `bf_size < 64`).
#[inline]
pub unsafe fn ring_blueflame(
    bf_base: *mut u8,
    bf_offset: &mut usize,
    bf_size: usize,
    wqe_bytes: &[u8],
) {
    debug_assert!(wqe_bytes.len() >= 8);
    if bf_size >= WQEBB_SIZE {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: SSE2 `sfence` is guaranteed on x86_64.
        unsafe {
            core::arch::x86_64::_mm_sfence();
        }
        #[cfg(not(target_arch = "x86_64"))]
        fence(Ordering::SeqCst);

        // SAFETY: `bf_offset` is either `0` or `bf_size`, within `2 * bf_size`.
        let dst = unsafe { bf_base.add(*bf_offset).cast::<u64>() };
        if wqe_bytes.len() <= bf_size && wqe_bytes.len().is_multiple_of(8) {
            for (i, chunk) in wqe_bytes.as_chunks::<8>().0.iter().enumerate() {
                let word = u64::from_ne_bytes(*chunk);
                // SAFETY: `i * 8 < wqe_bytes.len() <= bf_size`.
                unsafe { ptr::write_volatile(dst.add(i), word) };
            }
        } else {
            let ctrl_be64 = u64::from_ne_bytes(wqe_bytes[0..8].try_into().unwrap());
            // SAFETY: `dst` is 8-byte aligned within the active WC BlueFlame slot.
            unsafe { ptr::write_volatile(dst, ctrl_be64) };
        }

        #[cfg(target_arch = "x86_64")]
        // SAFETY: flush write-combining buffer to PCIe.
        unsafe {
            core::arch::x86_64::_mm_sfence();
        }
        #[cfg(not(target_arch = "x86_64"))]
        fence(Ordering::SeqCst);

        *bf_offset ^= bf_size;
    } else {
        let ctrl_be64 = u64::from_ne_bytes(wqe_bytes[0..8].try_into().unwrap());
        // SAFETY: caller guarantees `bf_base` is valid for an 8-byte doorbell write.
        unsafe { ring_uar_doorbell(bf_base.cast::<u64>(), ctrl_be64) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_eth_data_wait_segments_wire_encoding() {
        let ctrl = WqeCtrlSeg::new(
            MLX5_OPC_MOD_WAIT_TIME,
            0x1234,
            MLX5_OPCODE_WAIT,
            0x00ab_cdef,
            3,
            MLX5_WQE_CTRL_CQ_UPDATE,
            0x55aa_1122,
        );
        assert_eq!(ctrl.opmod(), MLX5_OPC_MOD_WAIT_TIME);
        assert_eq!(ctrl.wqe_index(), 0x1234);
        assert_eq!(ctrl.opcode(), MLX5_OPCODE_WAIT);
        assert_eq!(ctrl.sqn(), 0x00ab_cdef);
        assert_eq!(ctrl.ds_count(), 3);
        let raw = ctrl.to_bytes();
        assert_eq!(raw[0], 0x02);
        assert_eq!(raw[1], 0x12);
        assert_eq!(raw[2], 0x34);
        assert_eq!(raw[3], 0x0f);
        assert_eq!(raw[4], 0xab);
        assert_eq!(raw[5], 0xcd);
        assert_eq!(raw[6], 0xef);
        assert_eq!(raw[7], 0x03);
        assert_eq!(WqeCtrlSeg::from_bytes(&raw), ctrl);

        let hdr = [0xaa, 0xbb, 0xcc, 0xdd];
        let eth = WqeEthSeg::new(MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM, 1448, &hdr);
        assert_eq!(eth.mss(), 1448);
        assert_eq!(eth.inline_hdr_sz(), 4);
        assert_eq!(eth.inline_hdr_start, [0xaa, 0xbb]);
        assert_eq!(WqeEthSeg::from_bytes(&eth.to_bytes()), eth);

        assert_eq!(eth_seg_ds_count(0), 1);
        assert_eq!(eth_seg_ds_count(2), 1);
        assert_eq!(eth_seg_ds_count(18), 2);
        assert_eq!(eth_seg_ds_count(54), 5);
        assert_eq!(eth_seg_ds_count(66), 5);

        let dseg = WqeDataSeg::new(1514, 0x1122_3344, 0x0000_7fff_1234_5678);
        assert_eq!(dseg.byte_count(), 1514);
        assert_eq!(dseg.lkey(), 0x1122_3344);
        assert_eq!(dseg.addr(), 0x0000_7fff_1234_5678);
        assert_eq!(WqeDataSeg::from_bytes(&dseg.to_bytes()), dseg);

        // Wait-on-Time RT timestamp splits nanoseconds into (sec << 32) | nsec.
        let ts_ns = 1_700_000_005 * NS_PER_SEC + 123_456_789;
        let wseg = WqeWaitSeg::wait_on_time(ts_ns, u64::MAX, true);
        assert_eq!(wseg.operation(), MLX5_WAIT_COND_CYCLIC_BIGGER);
        assert_eq!(wseg.value(), (1_700_000_005u64 << 32) | 123_456_789);
        assert_eq!(wseg.mask(), u64::MAX);
        assert_eq!(WqeWaitSeg::from_bytes(&wseg.to_bytes()), wseg);

        // Free-running ticks pass through unchanged.
        let wseg_raw =
            WqeWaitSeg::wait_on_time(0x0001_2345_6789_abcd, 0x00ff_ffff_ffff_ffff, false);
        assert_eq!(wseg_raw.value(), 0x0001_2345_6789_abcd);
        assert_eq!(wseg_raw.mask(), 0x00ff_ffff_ffff_ffff);
    }

    #[test]
    fn circular_write_read_and_blueflame_toggle() {
        let mut ring = [0u8; 128];
        let pattern: Vec<u8> = (1..=48u8).collect();
        write_circular(&mut ring, 112, &pattern);
        let mut readback = [0u8; 48];
        read_circular(&ring, 112, &mut readback);
        assert_eq!(&readback[..], &pattern[..]);
        assert_eq!(&ring[112..128], &pattern[0..16]);
        assert_eq!(&ring[0..32], &pattern[16..48]);

        let mut bf = [0u8; 128];
        let mut bf_off = 0usize;
        let wqe = [0x42u8; 64];
        // SAFETY: `bf` is 2 * 64 bytes.
        unsafe {
            ring_blueflame(bf.as_mut_ptr(), &mut bf_off, 64, &wqe);
        }
        assert_eq!(bf_off, 64);
        assert_eq!(&bf[0..64], &wqe);
        assert_eq!(&bf[64..128], &[0u8; 64]);
        // Second call writes to the alternating 64B half.
        let wqe2 = [0x99u8; 64];
        unsafe {
            ring_blueflame(bf.as_mut_ptr(), &mut bf_off, 64, &wqe2);
        }
        assert_eq!(bf_off, 0);
        assert_eq!(&bf[64..128], &wqe2);

        // Oversized (> bf_size) WC fallback writes only 8B at current `bf_off`
        // and toggles `bf_off` so the next WC write lands on the opposite half.
        let mut oversized = [0x77u8; 128];
        oversized[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        unsafe {
            ring_blueflame(bf.as_mut_ptr(), &mut bf_off, 64, &oversized);
        }
        assert_eq!(bf_off, 64);
        assert_eq!(&bf[0..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&bf[8..64], &[0x42u8; 56]);

        // 8-byte fallback on WC BlueFlame writes to `bf_off = 64` and toggles back to 0.
        let ctrl8 = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
        unsafe {
            ring_blueflame(bf.as_mut_ptr(), &mut bf_off, 64, &ctrl8);
        }
        assert_eq!(bf_off, 0);
        assert_eq!(&bf[64..72], &ctrl8);
        assert_eq!(&bf[72..128], &[0x99u8; 56]);
    }

    #[test]
    #[should_panic(expected = "SQ WQE ds_cnt 64 must be in 1..=63")]
    fn ctrl_seg_rejects_64_ds_overflow() {
        let _ = WqeCtrlSeg::new(0, 0, MLX5_OPCODE_SEND, 1, 64, 0, 0);
    }

    #[test]
    #[should_panic(expected = "SQ WQE ds_cnt 0 must be in 1..=63")]
    fn ctrl_seg_rejects_zero_ds() {
        let mut ctrl = WqeCtrlSeg::new(0, 0, MLX5_OPCODE_SEND, 1, 3, 0, 0);
        ctrl.set_ds_count(0);
    }
}
