//! Pure-Rust ConnectX-5 / 6 Dx / 7 64-byte and 128-byte CQE & compressed mini-CQE decoder.
//! Wire layouts match `infiniband/mlx5dv.h` and Linux `include/linux/mlx5/device.h`.

use crate::prm::{CqeSize, MiniCqeResFormat};
use ntcp_io::RxChecksum;
use std::{
    mem::{self, offset_of, size_of},
    num::NonZeroU16,
    ptr,
    sync::atomic::{Ordering, fence},
};

pub const MLX5_CQE_OWNER_MASK: u8 = 0x01;
#[cfg(test)]
pub const MLX5_CQE_REQ: u8 = 0x0;
pub const MLX5_CQE_RESP_SEND: u8 = 0x2;
pub const MLX5_CQE_SIG_ERR: u8 = 0x0c;
pub const MLX5_CQE_REQ_ERR: u8 = 0x0d;
pub const MLX5_CQE_RESP_ERR: u8 = 0x0e;
pub const MLX5_CQE_INVALID: u8 = 0x0f;
pub const MLX5_CQE_FORMAT_COMPRESSED: u8 = 0x3;
#[cfg(test)]
pub const MLX5_CQE_SYNDROME_LOCAL_PROT_ERR: u8 = 0x04;

// `hds_ip_ext` (byte 28) & `l4_l3_hdr_type` (byte 29) flags
pub const MLX5_CQE_L2_OK: u8 = 1 << 0;
pub const MLX5_CQE_L3_OK: u8 = 1 << 1;
pub const MLX5_CQE_L4_OK: u8 = 1 << 2;
pub const MLX5_CQE_IP_EXT_OPTS: u8 = 1 << 3;
pub const MLX5_CQE_VLAN_PRESENT: u8 = 1 << 0;
pub const MLX5_CQE_IP_FRAG: u8 = 1 << 1;

pub const MLX5_MINI_CQE_ARRAY_SIZE: usize = 8;
pub const MLX5_FLOW_TAG_NONE: u32 = 0x00ff_ffff;
/// Initial `op_own` (`opcode = INVALID`, `owner = 1`) so revolution 0 sees empty slots.
pub const MLX5_CQE_INIT_OP_OWN: u8 = (MLX5_CQE_INVALID << 4) | 1;

macro_rules! assert_layout {
    ($ty:ty, $sz:expr $(, $field:ident == $off:expr)* $(,)?) => {
        const _: () = {
            assert!(size_of::<$ty>() == $sz);
            $( assert!(offset_of!($ty, $field) == $off); )*
        };
    };
}

/// 64-byte ConnectX Completion Queue Entry (`struct mlx5_cqe64`).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct Cqe64 {
    pub tls_outer_l3_tunneled: u8,
    pub rsvd0: u8,
    pub wqe_id: u16,
    pub lro_tcppsh_abort_dupack: u8,
    pub lro_min_ttl: u8,
    pub lro_tcp_win: u16,
    pub lro_ack_seq_num: u32,
    pub rss_hash_result: u32,
    pub rss_hash_type: u8,
    pub ml_path: u8,
    pub rsvd20: [u8; 2],
    pub check_sum: u16,
    pub slid: u16,
    pub flags_rqpn: u32,
    pub hds_ip_ext: u8,
    pub l4_l3_hdr_type: u8,
    pub vlan_info: u16,
    pub srqn_lro_num_seg: u32,
    pub imm_inval_pkey: u32,
    pub rsvd40: [u8; 4],
    pub byte_cnt: u32,
    pub timestamp_h: u32,
    pub timestamp_l: u32,
    pub sop_drop_qpn: u32,
    pub wqe_counter: u16,
    pub signature: u8,
    pub op_own: u8,
}

assert_layout!(
    Cqe64, 64,
    wqe_id == 2, lro_tcppsh_abort_dupack == 4, lro_min_ttl == 5, lro_tcp_win == 6,
    lro_ack_seq_num == 8, rss_hash_result == 12, rss_hash_type == 16, check_sum == 20,
    hds_ip_ext == 28, l4_l3_hdr_type == 29, vlan_info == 30, srqn_lro_num_seg == 32,
    byte_cnt == 44, timestamp_h == 48, timestamp_l == 52, sop_drop_qpn == 56,
    wqe_counter == 60, signature == 62, op_own == 63
);

impl Default for Cqe64 {
    fn default() -> Self {
        // SAFETY: `Cqe64` is a `#[repr(C)]` POD struct of primitive integer fields.
        let mut cqe: Self = unsafe { mem::zeroed() };
        cqe.op_own = MLX5_CQE_INIT_OP_OWN;
        cqe
    }
}

/// 128-byte ConnectX CQE (`struct mlx5_cqe128`): 64 B inline/padding + 64 B `Cqe64`.
#[repr(C, align(128))]
#[derive(Clone, Copy, Debug)]
pub struct Cqe128 {
    pub inl_pad: [u8; 64],
    pub cqe64: Cqe64,
}
assert_layout!(Cqe128, 128, cqe64 == 64);

/// 64-byte Error CQE (`struct mlx5_err_cqe`).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct ErrCqe64 {
    pub rsvd0: [u8; 32],
    pub srqn: u32,
    pub rsvd1: [u8; 18],
    pub vendor_err_synd: u8,
    pub syndrome: u8,
    pub s_wqe_opcode_qpn: u32,
    pub wqe_counter: u16,
    pub signature: u8,
    pub op_own: u8,
}
assert_layout!(
    ErrCqe64, 64,
    srqn == 32, vendor_err_synd == 54, syndrome == 55,
    s_wqe_opcode_qpn == 56, wqe_counter == 60, op_own == 63
);

/// 8-byte Compressed Mini-CQE (`struct mlx5_mini_cqe8`).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MiniCqe8 {
    pub word0: u32,
    pub byte_cnt: u32,
}
assert_layout!(MiniCqe8, 8, word0 == 0, byte_cnt == 4);

impl MiniCqe8 {
    #[cfg(test)]
    #[inline]
    pub fn with_hash(rss_hash: u32, byte_cnt: u32) -> Self {
        Self { word0: rss_hash.to_be(), byte_cnt: byte_cnt.to_be() }
    }

    #[cfg(test)]
    #[inline]
    pub fn with_csum_stridx(checksum: u16, stridx: u16, byte_cnt: u32) -> Self {
        Self { word0: ((u32::from(checksum) << 16) | u32::from(stridx)).to_be(), byte_cnt: byte_cnt.to_be() }
    }

    #[inline] pub fn rss_hash(&self) -> u32 { u32::from_be(self.word0) }
    #[inline] pub fn stridx(&self) -> u16 { (u32::from_be(self.word0) & 0xffff) as u16 }
    #[inline] pub fn raw_byte_cnt(&self) -> u32 { u32::from_be(self.byte_cnt) }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L3HdrType { #[default] None, Ipv6, Ipv4 }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L4HdrType { #[default] None, TcpNoAck, Udp, TcpAckNoData, TcpAckAndData }

impl L4HdrType {
    #[inline]
    pub const fn is_tcp_or_udp(self) -> bool { !matches!(self, Self::None) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrCqeInfo {
    pub opcode: u8,
    pub syndrome: u8,
    pub vendor_err_synd: u8,
    pub qpn: u32,
    pub s_wqe_opcode: u8,
    pub wqe_counter: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxCqeInfo {
    pub wqe_counter: u16,
    pub sqn: u32,
    pub timestamp: u64,
}

/// Decoded RX completion metadata (regular 64B/128B CQEs & decompressed mini-CQEs).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxCqeInfo {
    pub byte_cnt: u32,
    pub wqe_counter: u16,
    pub wqe_id: u16,
    pub mprq_consumed_strides: u16,
    pub mprq_is_filler: bool,
    pub l3_hdr_type: L3HdrType,
    pub l4_hdr_type: L4HdrType,
    pub l2_ok: bool,
    pub l3_ok: bool,
    pub l4_ok: bool,
    pub ip_frag: bool,
    pub ip_ext_opts: bool,
    pub has_vlan: bool,
    pub vlan_tci: u16,
    pub rss_hash: u32,
    pub rss_hash_type: u8,
    pub flow_tag: u32,
    pub lro_num_seg: u8,
    pub lro_tcp_psh: bool,
    pub lro_min_ttl: u8,
    pub lro_tcp_win: u16,
    pub lro_ack_seq_num: u32,
    pub timestamp: u64,
    pub from_compressed: bool,
}

impl RxCqeInfo {
    #[cfg(test)]
    #[inline]
    pub fn l3_checksum(&self) -> RxChecksum {
        match (self.l3_hdr_type, self.l3_ok) {
            (L3HdrType::Ipv4, true) => RxChecksum::Good,
            (L3HdrType::Ipv4, false) => RxChecksum::Bad,
            _ => RxChecksum::Unknown,
        }
    }

    #[inline]
    pub fn l4_checksum(&self) -> RxChecksum {
        if self.ip_frag || !self.l4_hdr_type.is_tcp_or_udp() {
            RxChecksum::Unknown
        } else if self.l4_ok {
            RxChecksum::Good
        } else {
            RxChecksum::Bad
        }
    }

    #[inline] pub fn rss_hash_opt(&self) -> Option<u32> { (self.rss_hash_type != 0).then_some(self.rss_hash) }
    #[inline] pub fn flow_mark(&self) -> u32 { if self.flow_tag == MLX5_FLOW_TAG_NONE { 0 } else { self.flow_tag } }
    #[inline] pub fn is_lro(&self) -> bool { self.lro_num_seg > 1 }
}

#[inline]
fn decode_byte_cnt(raw_bc: u32, is_mprq: bool) -> (u32, u16, bool) {
    if is_mprq {
        let hi = (raw_bc >> 16) as u16;
        (raw_bc & 0xffff, hi & 0x7fff, (hi & 0x8000) != 0)
    } else {
        (raw_bc & 0x7fff_ffff, 0, false)
    }
}

#[inline]
fn decode_ts(hi: u32, lo: u32) -> u64 {
    (u64::from(u32::from_be(hi)) << 32) | u64::from(u32::from_be(lo))
}

impl Cqe64 {
    #[inline] pub fn opcode(&self) -> u8 { self.op_own >> 4 }
    #[inline] pub fn format(&self) -> u8 { (self.op_own >> 2) & 0x3 }
    #[inline] pub fn is_error(&self) -> bool { matches!(self.opcode(), MLX5_CQE_REQ_ERR | MLX5_CQE_RESP_ERR | MLX5_CQE_SIG_ERR) }
    #[inline] pub fn is_compressed(&self) -> bool { self.format() == MLX5_CQE_FORMAT_COMPRESSED }

    #[inline]
    pub fn is_valid(&self, cq_ci: u32, log_cq_size: u8) -> bool {
        // SAFETY: `&self.op_own` is a valid aligned `u8` reference.
        let op_own = unsafe { ptr::read_volatile(&self.op_own) };
        let expected_owner = ((cq_ci >> log_cq_size) & 1) as u8;
        if (op_own >> 4) == MLX5_CQE_INVALID || (op_own & MLX5_CQE_OWNER_MASK) != expected_owner {
            return false;
        }
        fence(Ordering::Acquire);
        true
    }

    #[inline]
    pub fn decode_error(&self) -> ErrCqeInfo {
        // SAFETY: `ErrCqe64` and `Cqe64` are both 64-byte `#[repr(C, align(64))]` wire layouts.
        let err = unsafe { &*(self as *const Cqe64).cast::<ErrCqe64>() };
        let s_op_qpn = u32::from_be(err.s_wqe_opcode_qpn);
        ErrCqeInfo {
            opcode: self.opcode(),
            syndrome: err.syndrome,
            vendor_err_synd: err.vendor_err_synd,
            qpn: s_op_qpn & 0x00ff_ffff,
            s_wqe_opcode: (s_op_qpn >> 24) as u8,
            wqe_counter: u16::from_be(err.wqe_counter),
        }
    }

    #[inline]
    pub fn decode_tx(&self) -> TxCqeInfo {
        TxCqeInfo {
            wqe_counter: u16::from_be(self.wqe_counter),
            sqn: u32::from_be(self.sop_drop_qpn) & 0x00ff_ffff,
            timestamp: decode_ts(self.timestamp_h, self.timestamp_l),
        }
    }

    #[inline]
    pub fn decode_rx(&self, is_mprq: bool) -> RxCqeInfo {
        let (byte_cnt, mprq_consumed_strides, mprq_is_filler) =
            decode_byte_cnt(u32::from_be(self.byte_cnt), is_mprq);
        let l3_hdr_type = match (self.l4_l3_hdr_type >> 2) & 0x3 {
            1 => L3HdrType::Ipv6,
            2 => L3HdrType::Ipv4,
            _ => L3HdrType::None,
        };
        let l4_hdr_type = match (self.l4_l3_hdr_type >> 4) & 0x7 {
            1 => L4HdrType::TcpNoAck,
            2 => L4HdrType::Udp,
            3 => L4HdrType::TcpAckNoData,
            4 => L4HdrType::TcpAckAndData,
            _ => L4HdrType::None,
        };
        RxCqeInfo {
            byte_cnt,
            wqe_counter: u16::from_be(self.wqe_counter),
            wqe_id: u16::from_be(self.wqe_id),
            mprq_consumed_strides,
            mprq_is_filler,
            l3_hdr_type,
            l4_hdr_type,
            l2_ok: (self.hds_ip_ext & MLX5_CQE_L2_OK) != 0,
            l3_ok: (self.hds_ip_ext & MLX5_CQE_L3_OK) != 0,
            l4_ok: (self.hds_ip_ext & MLX5_CQE_L4_OK) != 0,
            ip_frag: (self.l4_l3_hdr_type & MLX5_CQE_IP_FRAG) != 0,
            ip_ext_opts: (self.hds_ip_ext & MLX5_CQE_IP_EXT_OPTS) != 0,
            has_vlan: (self.l4_l3_hdr_type & MLX5_CQE_VLAN_PRESENT) != 0,
            vlan_tci: u16::from_be(self.vlan_info),
            rss_hash: u32::from_be(self.rss_hash_result),
            rss_hash_type: self.rss_hash_type,
            flow_tag: u32::from_be(self.sop_drop_qpn) & 0x00ff_ffff,
            lro_num_seg: (u32::from_be(self.srqn_lro_num_seg) >> 24) as u8,
            lro_tcp_psh: ((self.lro_tcppsh_abort_dupack >> 6) & 1) != 0,
            lro_min_ttl: self.lro_min_ttl,
            lro_tcp_win: u16::from_be(self.lro_tcp_win),
            lro_ack_seq_num: u32::from_be(self.lro_ack_seq_num),
            timestamp: decode_ts(self.timestamp_h, self.timestamp_l),
            from_compressed: false,
        }
    }
}

/// Raw pointer to the [`Cqe64`] inside CQ slot `slot_idx` (64B or 128B CQE).
/// # Safety
/// `cq_buf` must have at least `(slot_idx + 1) * cqe_size.bytes()` valid bytes.
#[inline]
pub unsafe fn cqe64_ptr_at(cq_buf: *mut u8, slot_idx: usize, cqe_size: CqeSize) -> *mut Cqe64 {
    let offset = slot_idx * cqe_size.bytes() + usize::from(cqe_size == CqeSize::Bytes128) * 64;
    unsafe { cq_buf.add(offset).cast::<Cqe64>() }
}

/// Stateful Basic CQE Compression (`cqe_compression_layout = 0`) unpacker.
#[derive(Clone, Debug, Default)]
pub struct CqeDecompressor {
    title: RxCqeInfo,
    mini_arr: [MiniCqe8; MLX5_MINI_CQE_ARRAY_SIZE],
    mini_idx: usize,
    left: u32,
    next_wqe_counter: u16,
}

impl CqeDecompressor {
    #[inline]
    pub fn is_active(&self) -> bool { self.left > 0 }

    /// Start compressed session from Title CQE at `*cq_ci`, returning entry 0 and advancing `*cq_ci`.
    /// # Safety
    /// `cq_buf` must point to `(1 << log_cq_size)` slots of `cqe_size`.
    pub unsafe fn start(
        &mut self,
        cq_buf: *mut u8,
        cq_ci: &mut u32,
        log_cq_size: u8,
        cqe_size: CqeSize,
        format: MiniCqeResFormat,
        is_mprq: bool,
    ) -> RxCqeInfo {
        let cq_mask = (1usize << log_cq_size) - 1;
        let title_cqe = unsafe { &*cqe64_ptr_at(cq_buf, (*cq_ci as usize) & cq_mask, cqe_size) };
        let total = u32::from_be(title_cqe.byte_cnt).max(1);
        self.title = RxCqeInfo { from_compressed: true, ..title_cqe.decode_rx(is_mprq) };
        self.next_wqe_counter = self.title.wqe_counter;
        self.left = total;
        unsafe {
            self.load_mini_arr(cq_buf, (cq_ci.wrapping_add(1) as usize) & cq_mask, cqe_size);
            self.next_entry(cq_buf, cq_ci, log_cq_size, cqe_size, format, is_mprq)
        }
    }

    /// Expand next mini-CQE, stamping the current revolution owner bit onto `*cq_ci` and advancing.
    /// # Safety
    /// Caller must ensure `self.is_active()` and `cq_buf` is valid.
    pub unsafe fn next_entry(
        &mut self,
        cq_buf: *mut u8,
        cq_ci: &mut u32,
        log_cq_size: u8,
        cqe_size: CqeSize,
        format: MiniCqeResFormat,
        is_mprq: bool,
    ) -> RxCqeInfo {
        debug_assert!(self.left > 0);
        let cq_mask = (1usize << log_cq_size) - 1;
        let cur_ci = *cq_ci;
        let cur_slot = (cur_ci as usize) & cq_mask;
        if self.mini_idx == MLX5_MINI_CQE_ARRAY_SIZE {
            unsafe { self.load_mini_arr(cq_buf, cur_slot, cqe_size) };
        }
        let mini = self.mini_arr[self.mini_idx];
        self.mini_idx += 1;
        self.left -= 1;

        let cur_owner = ((cur_ci >> log_cq_size) & 1) as u8;
        unsafe {
            ptr::write_volatile(&mut (*cqe64_ptr_at(cq_buf, cur_slot, cqe_size)).op_own, (MLX5_CQE_RESP_SEND << 4) | cur_owner);
        }
        *cq_ci = cur_ci.wrapping_add(1);

        let mut info = self.title;
        (info.byte_cnt, info.mprq_consumed_strides, info.mprq_is_filler) =
            decode_byte_cnt(mini.raw_byte_cnt(), is_mprq);
        match format {
            MiniCqeResFormat::Hash => {
                info.rss_hash = mini.rss_hash();
                info.wqe_counter = self.next_wqe_counter;
                self.next_wqe_counter = self.next_wqe_counter.wrapping_add(1);
            }
            MiniCqeResFormat::CsumStridx => {
                info.wqe_counter = mini.stridx();
                self.next_wqe_counter = info.wqe_counter.wrapping_add(info.mprq_consumed_strides);
            }
        }
        info
    }

    #[inline]
    unsafe fn load_mini_arr(&mut self, cq_buf: *mut u8, slot_idx: usize, cqe_size: CqeSize) {
        let src = unsafe { cqe64_ptr_at(cq_buf, slot_idx, cqe_size).cast::<MiniCqe8>() };
        for i in 0..MLX5_MINI_CQE_ARRAY_SIZE {
            self.mini_arr[i] = unsafe { ptr::read_volatile(src.add(i)) };
        }
        self.mini_idx = 0;
    }
}

/// RFC 1071 16-bit one's complement checksum over `header`.
#[inline]
fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header.as_chunks::<2>().0.iter().map(|p| u32::from(u16::from_be_bytes(*p))).sum();
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Apply ConnectX hardware LRO header updates in place and return inferred `tcp_segment_size`.
pub fn apply_lro_header_fixup(packet: &mut [u8], cqe: &RxCqeInfo) -> Option<NonZeroU16> {
    if cqe.lro_num_seg <= 1 || packet.len() < 54 {
        return None;
    }
    let (mut l2_len, mut ethertype) = (14usize, u16::from_be_bytes([packet[12], packet[13]]));
    if ethertype == 0x8100 && packet.len() >= 58 {
        l2_len = 18;
        ethertype = u16::from_be_bytes([packet[16], packet[17]]);
    }
    let l3_len = match ethertype {
        0x0800 => {
            if packet.len() < l2_len + 20 { return None; }
            let ihl = usize::from(packet[l2_len] & 0x0f) * 4;
            if ihl < 20 || packet.len() < l2_len + ihl + 20 || packet[l2_len + 9] != 6 {
                return None;
            }
            let ip_len = u16::try_from(packet.len() - l2_len).ok()?;
            packet[l2_len + 2..l2_len + 4].copy_from_slice(&ip_len.to_be_bytes());
            if cqe.lro_min_ttl != 0 { packet[l2_len + 8] = cqe.lro_min_ttl; }
            (packet[l2_len + 10], packet[l2_len + 11]) = (0, 0);
            let csum = ipv4_header_checksum(&packet[l2_len..l2_len + ihl]);
            packet[l2_len + 10..l2_len + 12].copy_from_slice(&csum.to_be_bytes());
            ihl
        }
        0x86dd => {
            if packet.len() < l2_len + 60 || packet[l2_len + 6] != 6 { return None; }
            let payload_len = u16::try_from(packet.len() - l2_len - 40).ok()?;
            packet[l2_len + 4..l2_len + 6].copy_from_slice(&payload_len.to_be_bytes());
            if cqe.lro_min_ttl != 0 { packet[l2_len + 7] = cqe.lro_min_ttl; }
            40
        }
        _ => return None,
    };
    let tcp_off = l2_len + l3_len;
    let l4_len = usize::from(packet[tcp_off + 12] >> 4) * 4;
    if l4_len < 20 || packet.len() <= tcp_off + l4_len {
        return None;
    }
    packet[tcp_off + 8..tcp_off + 12].copy_from_slice(&cqe.lro_ack_seq_num.to_be_bytes());
    packet[tcp_off + 14..tcp_off + 16].copy_from_slice(&cqe.lro_tcp_win.to_be_bytes());
    if cqe.lro_tcp_psh { packet[tcp_off + 13] |= 0x08; }
    let seg_sz = (packet.len() - tcp_off - l4_len)
        .div_ceil(usize::from(cqe.lro_num_seg))
        .min(u16::MAX as usize) as u16;
    NonZeroU16::new(seg_sz)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn build_rx_cqe(
    owner: u8,
    wqe_counter: u16,
    byte_cnt: u32,
    l3_ok: bool,
    l4_ok: bool,
    rss_hash: u32,
    flow_tag: u32,
    timestamp: u64,
) -> Cqe64 {
    Cqe64 {
        wqe_counter: wqe_counter.to_be(),
        byte_cnt: byte_cnt.to_be(),
        hds_ip_ext: MLX5_CQE_L2_OK | if l3_ok { MLX5_CQE_L3_OK } else { 0 } | if l4_ok { MLX5_CQE_L4_OK } else { 0 },
        l4_l3_hdr_type: (2 << 2) | (4 << 4),
        rss_hash_result: rss_hash.to_be(),
        rss_hash_type: if rss_hash != 0 { (1 << 2) | (1 << 6) } else { 0 },
        sop_drop_qpn: (flow_tag & 0x00ff_ffff).to_be(),
        timestamp_h: ((timestamp >> 32) as u32).to_be(),
        timestamp_l: (timestamp as u32).to_be(),
        op_own: (MLX5_CQE_RESP_SEND << 4) | (owner & 1),
        ..Default::default()
    }
}

#[cfg(test)]
pub fn build_tx_cqe(owner: u8, wqe_counter: u16, sqn: u32, timestamp: u64) -> Cqe64 {
    Cqe64 {
        wqe_counter: wqe_counter.to_be(),
        sop_drop_qpn: (sqn & 0x00ff_ffff).to_be(),
        timestamp_h: ((timestamp >> 32) as u32).to_be(),
        timestamp_l: (timestamp as u32).to_be(),
        op_own: (MLX5_CQE_REQ << 4) | (owner & 1),
        ..Default::default()
    }
}

#[cfg(test)]
pub fn build_err_cqe(
    owner: u8,
    opcode: u8,
    syndrome: u8,
    vendor_err_synd: u8,
    qpn: u32,
    wqe_counter: u16,
) -> Cqe64 {
    let err = ErrCqe64 {
        rsvd0: [0; 32], srqn: 0, rsvd1: [0; 18], vendor_err_synd, syndrome,
        s_wqe_opcode_qpn: (qpn & 0x00ff_ffff).to_be(),
        wqe_counter: wqe_counter.to_be(), signature: 0, op_own: (opcode << 4) | (owner & 1),
    };
    // SAFETY: `ErrCqe64` and `Cqe64` are both 64-byte POD wire layouts.
    unsafe { ptr::read((&err as *const ErrCqe64).cast::<Cqe64>()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rx_tx_err_cqe_decode_and_owner_phase_flip() {
        let mut cqe = build_rx_cqe(0, 42, 1514, true, true, 0xdead_beef, 0x0012_3456, 0x0001_0002_0003_0004);
        assert!(cqe.is_valid(0, 4) && !cqe.is_valid(16, 4));
        let info = cqe.decode_rx(false);
        assert_eq!(
            (info.wqe_counter, info.byte_cnt, info.l3_checksum(), info.l4_checksum(), info.rss_hash_opt(), info.flow_mark(), info.timestamp),
            (42, 1514, RxChecksum::Good, RxChecksum::Good, Some(0xdead_beef), 0x0012_3456, 0x0001_0002_0003_0004)
        );
        cqe.sop_drop_qpn = MLX5_FLOW_TAG_NONE.to_be();
        assert_eq!(cqe.decode_rx(false).flow_mark(), 0);

        let err = build_err_cqe(1, MLX5_CQE_REQ_ERR, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, 0x55, 0x1234, 77);
        assert!(err.is_valid(16, 4) && err.is_error());
        let e = err.decode_error();
        assert_eq!((e.opcode, e.syndrome, e.vendor_err_synd, e.qpn, e.wqe_counter), (MLX5_CQE_REQ_ERR, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR, 0x55, 0x1234, 77));

        let t = build_tx_cqe(0, 1020, 0x777, 9_876_543_210).decode_tx();
        assert_eq!((t.wqe_counter, t.sqn, t.timestamp), (1020, 0x777, 9_876_543_210));
    }

    #[test]
    fn lro_header_fixup_updates_ip_tcp_headers_and_checksum() {
        let mut pkt = vec![0u8; 14 + 20 + 20 + 4344];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        (pkt[14], pkt[22], pkt[23], pkt[46], pkt[47]) = (0x45, 64, 6, 5 << 4, 0x10);
        let cqe = RxCqeInfo {
            byte_cnt: pkt.len() as u32, lro_num_seg: 3, lro_tcp_psh: true,
            lro_min_ttl: 52, lro_tcp_win: 65_000, lro_ack_seq_num: 0x1122_3344, ..Default::default()
        };
        assert_eq!(apply_lro_header_fixup(&mut pkt, &cqe).unwrap().get(), 1448);
        assert_eq!((u16::from_be_bytes([pkt[16], pkt[17]]) as usize, pkt[22], ipv4_header_checksum(&pkt[14..34])), (4384, 52, 0));
        assert_eq!((u32::from_be_bytes(pkt[42..46].try_into().unwrap()), u16::from_be_bytes([pkt[48], pkt[49]]), pkt[47]), (0x1122_3344, 65_000, 0x18));
    }
}
