//! Pure-Rust ConnectX-5 / 6 Dx / 7 WQE segment encoders and BlueFlame / UAR doorbell helpers.
//! Wire layouts match `infiniband/mlx5dv.h`, Linux `mlx5/qp.h`, and DPDK `mlx5_prm.h`.

use std::{
    mem::{self, offset_of, size_of},
    ptr,
    sync::atomic::{Ordering, fence},
};

pub const WQEBB_SIZE: usize = 64;
pub const DS_SIZE: usize = 16;
pub const DS_PER_WQEBB: usize = WQEBB_SIZE / DS_SIZE;
pub const MAX_WQE_DS: usize = 63;
pub const MLX5_INLINE_SEG_FLAG: u32 = 0x8000_0000;
pub const MLX5_RCV_DBR: usize = 0;
pub const MLX5_SND_DBR: usize = 1;

// SQ WQE Opcodes, Wait-on-Time opmod, control & Ethernet checksum flags
pub const MLX5_OPCODE_SEND: u8 = 0x0a;
pub const MLX5_OPCODE_LSO: u8 = 0x0e;
pub const MLX5_OPCODE_WAIT: u8 = 0x0f;
pub const MLX5_OPCODE_ENHANCED_MPSW: u8 = 0x29;
pub const MLX5_OPC_MOD_WAIT_TIME: u8 = 0x02;
pub const MLX5_WAIT_COND_CYCLIC_BIGGER: u32 = 0x04;
pub const MLX5_WQE_CTRL_CQ_UPDATE: u8 = 2 << 2;
pub const MLX5_ETH_WQE_L3_CSUM: u8 = 1 << 6;
pub const MLX5_ETH_WQE_L4_CSUM: u8 = 1 << 7;
const NS_PER_SEC: u64 = 1_000_000_000;

macro_rules! assert_layout {
    ($ty:ty, $sz:expr $(, $field:ident == $off:expr)* $(,)?) => {
        const _: () = {
            assert!(size_of::<$ty>() == $sz);
            $( assert!(offset_of!($ty, $field) == $off); )*
        };
    };
}

macro_rules! impl_pod_bytes {
    ($ty:ty, $sz:expr $(, $from_attr:meta)?) => {
        impl $ty {
            #[inline]
            pub fn to_bytes(&self) -> [u8; $sz] {
                // SAFETY: `$ty` is `#[repr(C)]`, `Copy`, exact size `$sz`, and has zero implicit padding.
                unsafe { mem::transmute::<Self, [u8; $sz]>(*self) }
            }
            $(#[$from_attr])?
            #[inline]
            pub fn from_bytes(bytes: &[u8; $sz]) -> Self {
                // SAFETY: all bit patterns of `$ty`'s integer fields are valid.
                unsafe { mem::transmute::<[u8; $sz], Self>(*bytes) }
            }
        }
    };
}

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
assert_layout!(WqeCtrlSeg, 16, opmod_idx_opcode == 0, qpn_ds == 4, signature == 8, fm_ce_se == 11, general_id == 12);
impl_pod_bytes!(WqeCtrlSeg, 16);

impl WqeCtrlSeg {
    #[inline]
    pub fn new(opmod: u8, wqe_idx: u16, opcode: u8, sqn: u32, ds_cnt: u8, fm_ce_se: u8, general_id: u32) -> Self {
        assert!((1..=MAX_WQE_DS as u8).contains(&ds_cnt), "SQ WQE ds_cnt {ds_cnt} must be in 1..={MAX_WQE_DS}");
        Self {
            opmod_idx_opcode: ((u32::from(opmod) << 24) | (u32::from(wqe_idx) << 8) | u32::from(opcode)).to_be(),
            qpn_ds: ((sqn << 8) | u32::from(ds_cnt & 0x3f)).to_be(),
            signature: 0,
            rsvd: [0; 2],
            fm_ce_se,
            general_id: general_id.to_be(),
        }
    }

    #[cfg(test)] #[inline] pub fn opmod(&self) -> u8 { (u32::from_be(self.opmod_idx_opcode) >> 24) as u8 }
    #[cfg(test)] #[inline] pub fn wqe_index(&self) -> u16 { ((u32::from_be(self.opmod_idx_opcode) >> 8) & 0xffff) as u16 }
    #[cfg(test)] #[inline] pub fn opcode(&self) -> u8 { (u32::from_be(self.opmod_idx_opcode) & 0xff) as u8 }
    #[cfg(test)] #[inline] pub fn sqn(&self) -> u32 { u32::from_be(self.qpn_ds) >> 8 }
    #[cfg(test)] #[inline] pub fn ds_count(&self) -> u8 { (u32::from_be(self.qpn_ds) & 0x3f) as u8 }

    #[cfg(test)]
    #[inline]
    pub fn set_ds_count(&mut self, ds_cnt: u8) {
        assert!((1..=MAX_WQE_DS as u8).contains(&ds_cnt), "SQ WQE ds_cnt {ds_cnt} must be in 1..={MAX_WQE_DS}");
        self.qpn_ds = ((u32::from_be(self.qpn_ds) & !0x3f) | u32::from(ds_cnt & 0x3f)).to_be();
    }

    #[inline]
    pub fn set_fm_ce_se(&mut self, fm_ce_se: u8) { self.fm_ce_se = fm_ce_se; }
}

/// 16-byte base Ethernet Segment (`struct mlx5_wqe_eth_seg`).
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
assert_layout!(WqeEthSeg, 16, cs_flags == 4, mss == 6, flow_table_metadata == 8, inline_hdr_sz == 12, inline_hdr_start == 14);
impl_pod_bytes!(WqeEthSeg, 16, cfg(test));

impl WqeEthSeg {
    #[inline]
    pub fn new(cs_flags: u8, mss: u16, inline_hdr: &[u8]) -> Self {
        let mut start = [0u8; 2];
        let copy_len = inline_hdr.len().min(2);
        start[..copy_len].copy_from_slice(&inline_hdr[..copy_len]);
        Self {
            cs_flags,
            mss: mss.to_be(),
            inline_hdr_sz: (inline_hdr.len() as u16).to_be(),
            inline_hdr_start: start,
            ..Default::default()
        }
    }

    #[cfg(test)] #[inline] pub fn mss(&self) -> u16 { u16::from_be(self.mss) }
    #[cfg(test)] #[inline] pub fn inline_hdr_sz(&self) -> u16 { u16::from_be(self.inline_hdr_sz) }
}

#[inline] pub const fn eth_seg_ds_count(inline_hdr_sz: usize) -> usize {
    if inline_hdr_sz <= 2 { 1 } else { (14 + inline_hdr_sz).div_ceil(DS_SIZE) }
}
#[inline] pub const fn inline_seg_ds_count(len: usize) -> usize { (4 + len).div_ceil(DS_SIZE) }
#[inline] pub const fn ds_to_wqebbs(ds_cnt: usize) -> usize { ds_cnt.div_ceil(DS_PER_WQEBB) }

/// 16-byte Scatter/Gather Data Segment (`struct mlx5_wqe_data_seg`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeDataSeg {
    pub byte_count: u32,
    pub lkey: u32,
    pub addr: u64,
}
assert_layout!(WqeDataSeg, 16, byte_count == 0, lkey == 4, addr == 8);
impl_pod_bytes!(WqeDataSeg, 16, cfg(test));

impl WqeDataSeg {
    #[inline]
    pub fn new(byte_count: u32, lkey: u32, addr: u64) -> Self {
        Self { byte_count: byte_count.to_be(), lkey: lkey.to_be(), addr: addr.to_be() }
    }

    #[cfg(test)] #[inline] pub fn byte_count(&self) -> u32 { u32::from_be(self.byte_count) }
    #[cfg(test)] #[inline] pub fn lkey(&self) -> u32 { u32::from_be(self.lkey) }
    #[cfg(test)] #[inline] pub fn addr(&self) -> u64 { u64::from_be(self.addr) }
}

/// 4-byte Inline Data Segment header (`struct mlx5_wqe_inline_seg`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WqeInlineHeader {
    pub byte_count: u32,
}
assert_layout!(WqeInlineHeader, 4);
impl_pod_bytes!(WqeInlineHeader, 4, cfg(test));

impl WqeInlineHeader {
    #[inline]
    pub fn new(len: u32) -> Self {
        debug_assert!(len < MLX5_INLINE_SEG_FLAG);
        Self { byte_count: (MLX5_INLINE_SEG_FLAG | len).to_be() }
    }

    #[cfg(test)] #[inline] pub fn is_inline(&self) -> bool { (u32::from_be(self.byte_count) & MLX5_INLINE_SEG_FLAG) != 0 }
    #[cfg(test)] #[inline] pub fn len(&self) -> u32 { u32::from_be(self.byte_count) & !MLX5_INLINE_SEG_FLAG }
}

/// 32-byte Wait-on-Time Segment (`struct mlx5_wqe_wseg`, 2 DS).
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
assert_layout!(WqeWaitSeg, 32, operation == 0, lkey == 4, va_high == 8, va_low == 12, value == 16, mask == 24);
impl_pod_bytes!(WqeWaitSeg, 32, cfg(test));

impl WqeWaitSeg {
    #[inline]
    pub fn wait_on_time(timestamp: u64, mask: u64, rt_timestamp: bool) -> Self {
        let encoded_ts = if rt_timestamp {
            ((timestamp / NS_PER_SEC) << 32) | (timestamp % NS_PER_SEC)
        } else {
            timestamp
        };
        Self {
            operation: MLX5_WAIT_COND_CYCLIC_BIGGER.to_be(),
            value: encoded_ts.to_be(),
            mask: mask.to_be(),
            ..Default::default()
        }
    }

    #[cfg(test)] #[inline] pub fn operation(&self) -> u32 { u32::from_be(self.operation) }
    #[cfg(test)] #[inline] pub fn value(&self) -> u64 { u64::from_be(self.value) }
    #[cfg(test)] #[inline] pub fn mask(&self) -> u64 { u64::from_be(self.mask) }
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
assert_layout!(WqeSrqNextSeg, 16, next_wqe_index == 2);

/// 32-byte Linked-List Striding MPRQ WQE (`struct mlx5_mprq_wqe`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MprqLinkedWqe {
    pub nseg: WqeSrqNextSeg,
    pub dseg: WqeDataSeg,
}
assert_layout!(MprqLinkedWqe, 32);

// Circular SQ Ring Buffer Helpers (power-of-two ring length)

#[inline]
pub fn write_circular(ring: &mut [u8], offset: usize, src: &[u8]) {
    let n = ring.len();
    debug_assert!(n.is_power_of_two() && src.len() <= n);
    let start = offset & (n - 1);
    let first = (n - start).min(src.len());
    ring[start..start + first].copy_from_slice(&src[..first]);
    if first < src.len() {
        ring[..src.len() - first].copy_from_slice(&src[first..]);
    }
}

#[inline]
pub fn zero_circular(ring: &mut [u8], offset: usize, len: usize) {
    let n = ring.len();
    debug_assert!(n.is_power_of_two() && len <= n);
    let start = offset & (n - 1);
    let first = (n - start).min(len);
    ring[start..start + first].fill(0);
    if first < len {
        ring[..len - first].fill(0);
    }
}

#[inline]
pub fn read_circular(ring: &[u8], offset: usize, dst: &mut [u8]) {
    let n = ring.len();
    let len = dst.len();
    debug_assert!(n.is_power_of_two() && len <= n);
    let start = offset & (n - 1);
    let first = (n - start).min(len);
    dst[..first].copy_from_slice(&ring[start..start + first]);
    if first < len {
        dst[first..].copy_from_slice(&ring[..len - first]);
    }
}

// BlueFlame & UAR Doorbell Helpers

#[inline(always)]
fn sfence() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: SSE2 `sfence` is guaranteed on x86_64.
    unsafe { core::arch::x86_64::_mm_sfence(); }
    #[cfg(not(target_arch = "x86_64"))]
    fence(Ordering::SeqCst);
}

#[inline]
unsafe fn write_dbr(dbr: *mut u32, idx: usize, val: u32) {
    fence(Ordering::Release);
    unsafe { ptr::write_volatile(dbr.add(idx), val.to_be()); }
}

/// # Safety
/// `dbr` must point to a valid 4-byte-aligned 2-dword doorbell record.
#[inline]
pub unsafe fn write_rq_dbr(dbr: *mut u32, rq_pi: u16) {
    unsafe { write_dbr(dbr, MLX5_RCV_DBR, u32::from(rq_pi)); }
}

/// # Safety
/// `dbr` must point to a valid 4-byte-aligned 2-dword doorbell record.
#[inline]
pub unsafe fn write_sq_dbr(dbr: *mut u32, sq_pi: u16) {
    unsafe { write_dbr(dbr, MLX5_SND_DBR, u32::from(sq_pi)); }
}

/// # Safety
/// `dbr` must point to a valid 4-byte-aligned CQ doorbell record.
#[inline]
pub unsafe fn write_cq_dbr(dbr: *mut u32, cq_ci: u32) {
    unsafe { write_dbr(dbr, 0, cq_ci & 0x00ff_ffff); }
}

/// Ring the 8-byte UAR doorbell register with the first 8 bytes of the last WQE's control segment.
/// # Safety
/// `uar_bf_reg` must point to a valid 8-byte-aligned UAR doorbell register.
#[inline]
pub unsafe fn ring_uar_doorbell(uar_bf_reg: *mut u64, ctrl_be64: u64) {
    sfence();
    unsafe { ptr::write_volatile(uar_bf_reg, ctrl_be64); }
}

/// Post a small WQE via BlueFlame WC MMIO (toggling `*bf_offset ^= bf_size`) or 8B UAR fallback.
/// # Safety
/// `bf_base` must cover `2 * bf_size` bytes (or `>= 8` bytes when `bf_size < 64`).
#[inline]
pub unsafe fn ring_blueflame(bf_base: *mut u8, bf_offset: &mut usize, bf_size: usize, wqe_bytes: &[u8]) {
    debug_assert!(wqe_bytes.len() >= 8);
    if bf_size >= WQEBB_SIZE {
        sfence();
        let dst = unsafe { bf_base.add(*bf_offset).cast::<u64>() };
        if wqe_bytes.len() <= bf_size && wqe_bytes.len().is_multiple_of(8) {
            for (i, chunk) in wqe_bytes.as_chunks::<8>().0.iter().enumerate() {
                unsafe { ptr::write_volatile(dst.add(i), u64::from_ne_bytes(*chunk)) };
            }
        } else {
            let ctrl = u64::from_ne_bytes(wqe_bytes[0..8].try_into().unwrap());
            unsafe { ptr::write_volatile(dst, ctrl) };
        }
        sfence();
        *bf_offset ^= bf_size;
    } else {
        let ctrl = u64::from_ne_bytes(wqe_bytes[0..8].try_into().unwrap());
        unsafe { ring_uar_doorbell(bf_base.cast::<u64>(), ctrl) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_eth_data_wait_segments_wire_encoding() {
        let ctrl = WqeCtrlSeg::new(MLX5_OPC_MOD_WAIT_TIME, 0x1234, MLX5_OPCODE_WAIT, 0x00ab_cdef, 3, MLX5_WQE_CTRL_CQ_UPDATE, 0x55aa_1122);
        assert_eq!((ctrl.opmod(), ctrl.wqe_index(), ctrl.opcode(), ctrl.sqn(), ctrl.ds_count()), (MLX5_OPC_MOD_WAIT_TIME, 0x1234, MLX5_OPCODE_WAIT, 0x00ab_cdef, 3));
        let raw = ctrl.to_bytes();
        assert_eq!(&raw[0..8], &[0x02, 0x12, 0x34, 0x0f, 0xab, 0xcd, 0xef, 0x03]);
        assert_eq!(WqeCtrlSeg::from_bytes(&raw), ctrl);

        let eth = WqeEthSeg::new(MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM, 1448, &[0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!((eth.mss(), eth.inline_hdr_sz(), eth.inline_hdr_start), (1448, 4, [0xaa, 0xbb]));
        assert_eq!(WqeEthSeg::from_bytes(&eth.to_bytes()), eth);
        for (sz, ds) in [(0, 1), (2, 1), (18, 2), (54, 5), (66, 5)] {
            assert_eq!(eth_seg_ds_count(sz), ds);
        }

        let dseg = WqeDataSeg::new(1514, 0x1122_3344, 0x0000_7fff_1234_5678);
        assert_eq!((dseg.byte_count(), dseg.lkey(), dseg.addr()), (1514, 0x1122_3344, 0x0000_7fff_1234_5678));
        assert_eq!(WqeDataSeg::from_bytes(&dseg.to_bytes()), dseg);

        let wseg = WqeWaitSeg::wait_on_time(1_700_000_005 * NS_PER_SEC + 123_456_789, u64::MAX, true);
        assert_eq!((wseg.operation(), wseg.value(), wseg.mask()), (MLX5_WAIT_COND_CYCLIC_BIGGER, (1_700_000_005u64 << 32) | 123_456_789, u64::MAX));
        assert_eq!(WqeWaitSeg::from_bytes(&wseg.to_bytes()), wseg);
        let wraw = WqeWaitSeg::wait_on_time(0x0001_2345_6789_abcd, 0x00ff_ffff_ffff_ffff, false);
        assert_eq!((wraw.value(), wraw.mask()), (0x0001_2345_6789_abcd, 0x00ff_ffff_ffff_ffff));
    }

    #[test]
    fn circular_write_read_and_blueflame_toggle() {
        let mut ring = [0u8; 128];
        let pattern: Vec<u8> = (1..=48u8).collect();
        write_circular(&mut ring, 112, &pattern);
        let mut rb = [0u8; 48];
        read_circular(&ring, 112, &mut rb);
        assert_eq!((&rb[..], &ring[112..128], &ring[0..32]), (&pattern[..], &pattern[0..16], &pattern[16..48]));

        let (mut bf, mut off) = ([0u8; 128], 0usize);
        let (w1, w2) = ([0x42u8; 64], [0x99u8; 64]);
        unsafe { ring_blueflame(bf.as_mut_ptr(), &mut off, 64, &w1); }
        assert_eq!((off, &bf[0..64], &bf[64..128]), (64, &w1[..], &[0u8; 64][..]));
        unsafe { ring_blueflame(bf.as_mut_ptr(), &mut off, 64, &w2); }
        assert_eq!((off, &bf[64..128]), (0, &w2[..]));

        let mut big = [0x77u8; 128];
        big[0..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        unsafe { ring_blueflame(bf.as_mut_ptr(), &mut off, 64, &big); }
        assert_eq!((off, &bf[0..8], &bf[8..64]), (64, &[1, 2, 3, 4, 5, 6, 7, 8][..], &[0x42u8; 56][..]));

        let ctrl8 = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
        unsafe { ring_blueflame(bf.as_mut_ptr(), &mut off, 64, &ctrl8); }
        assert_eq!((off, &bf[64..72], &bf[72..128]), (0, &ctrl8[..], &[0x99u8; 56][..]));
    }

    #[test]
    #[should_panic(expected = "SQ WQE ds_cnt 64 must be in 1..=63")]
    fn ctrl_seg_rejects_64_ds_overflow() {
        let _ = WqeCtrlSeg::new(0, 0, MLX5_OPCODE_SEND, 1, 64, 0, 0);
    }

    #[test]
    #[should_panic(expected = "SQ WQE ds_cnt 0 must be in 1..=63")]
    fn ctrl_seg_rejects_zero_ds() {
        WqeCtrlSeg::new(0, 0, MLX5_OPCODE_SEND, 1, 3, 0, 0).set_ds_count(0);
    }
}
