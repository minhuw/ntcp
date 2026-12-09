//! Pure-Rust ConnectX-5 / 6 Dx / 7 64-byte and 128-byte CQE & compressed
//! mini-CQE decoder (zero C FFI).
//!
//! Wire layouts match `infiniband/mlx5dv.h` and Linux 6.12
//! `include/linux/mlx5/device.h`, verified by compile-time `size_of` and
//! `offset_of!` assertions.

use crate::prm::{CqeSize, MiniCqeResFormat};
use ntcp_io::RxChecksum;
use std::{
    mem::{offset_of, size_of},
    num::NonZeroU16,
    ptr,
    sync::atomic::{Ordering, fence},
};

// ---------------------------------------------------------------------------
// CQE Constants
// ---------------------------------------------------------------------------

pub const MLX5_CQE_OWNER_MASK: u8 = 0x01;

// CQE Opcodes (`op_own >> 4`)
pub const MLX5_CQE_REQ: u8 = 0x0;
pub const MLX5_CQE_RESP_WR_IMM: u8 = 0x1;
pub const MLX5_CQE_RESP_SEND: u8 = 0x2;
pub const MLX5_CQE_RESP_SEND_IMM: u8 = 0x3;
pub const MLX5_CQE_RESP_SEND_INV: u8 = 0x4;
pub const MLX5_CQE_RESIZE_CQ: u8 = 0x5;
pub const MLX5_CQE_NO_PACKET: u8 = 0x6;
pub const MLX5_CQE_SIG_ERR: u8 = 0x0c;
pub const MLX5_CQE_REQ_ERR: u8 = 0x0d;
pub const MLX5_CQE_RESP_ERR: u8 = 0x0e;
pub const MLX5_CQE_INVALID: u8 = 0x0f;

// CQE Formats (`(op_own >> 2) & 0x3`)
pub const MLX5_CQE_FORMAT_NO_INLINE: u8 = 0x0;
pub const MLX5_CQE_FORMAT_INLINE_32: u8 = 0x1;
pub const MLX5_CQE_FORMAT_INLINE_64: u8 = 0x2;
pub const MLX5_CQE_FORMAT_COMPRESSED: u8 = 0x3;

// Error CQE Syndromes
pub const MLX5_CQE_SYNDROME_LOCAL_LENGTH_ERR: u8 = 0x01;
pub const MLX5_CQE_SYNDROME_LOCAL_QP_OP_ERR: u8 = 0x02;
pub const MLX5_CQE_SYNDROME_LOCAL_PROT_ERR: u8 = 0x04;
pub const MLX5_CQE_SYNDROME_WR_FLUSH_ERR: u8 = 0x05;
pub const MLX5_CQE_SYNDROME_LOCAL_ACCESS_ERR: u8 = 0x11;

// `hds_ip_ext` flags (byte 28)
pub const MLX5_CQE_L2_OK: u8 = 1 << 0;
pub const MLX5_CQE_L3_OK: u8 = 1 << 1;
pub const MLX5_CQE_L4_OK: u8 = 1 << 2;
pub const MLX5_CQE_IP_EXT_OPTS: u8 = 1 << 3;

// `l4_l3_hdr_type` flags (byte 29)
pub const MLX5_CQE_VLAN_PRESENT: u8 = 1 << 0;
pub const MLX5_CQE_IP_FRAG: u8 = 1 << 1;

/// Number of 8-byte mini-CQEs packed into one 64-byte CQE slot.
pub const MLX5_MINI_CQE_ARRAY_SIZE: usize = 8;

/// Sentinel 24-bit flow tag meaning "no hardware steering tag matched".
pub const MLX5_FLOW_TAG_NONE: u32 = 0x00ff_ffff;

/// Initial `op_own` value written to every slot of a fresh CQ
/// (`opcode = INVALID (0xf)`, `owner = 1`), so revolution 0 (`expected_owner = 0`)
/// observes all slots as empty.
pub const MLX5_CQE_INIT_OP_OWN: u8 = (MLX5_CQE_INVALID << 4) | 1;

// ---------------------------------------------------------------------------
// Wire-Exact CQE Structures
// ---------------------------------------------------------------------------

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

const _: () = {
    assert!(size_of::<Cqe64>() == 64);
    assert!(offset_of!(Cqe64, wqe_id) == 2);
    assert!(offset_of!(Cqe64, lro_tcppsh_abort_dupack) == 4);
    assert!(offset_of!(Cqe64, lro_min_ttl) == 5);
    assert!(offset_of!(Cqe64, lro_tcp_win) == 6);
    assert!(offset_of!(Cqe64, lro_ack_seq_num) == 8);
    assert!(offset_of!(Cqe64, rss_hash_result) == 12);
    assert!(offset_of!(Cqe64, rss_hash_type) == 16);
    assert!(offset_of!(Cqe64, check_sum) == 20);
    assert!(offset_of!(Cqe64, hds_ip_ext) == 28);
    assert!(offset_of!(Cqe64, l4_l3_hdr_type) == 29);
    assert!(offset_of!(Cqe64, vlan_info) == 30);
    assert!(offset_of!(Cqe64, srqn_lro_num_seg) == 32);
    assert!(offset_of!(Cqe64, byte_cnt) == 44);
    assert!(offset_of!(Cqe64, timestamp_h) == 48);
    assert!(offset_of!(Cqe64, timestamp_l) == 52);
    assert!(offset_of!(Cqe64, sop_drop_qpn) == 56);
    assert!(offset_of!(Cqe64, wqe_counter) == 60);
    assert!(offset_of!(Cqe64, signature) == 62);
    assert!(offset_of!(Cqe64, op_own) == 63);
};

impl Default for Cqe64 {
    fn default() -> Self {
        Self {
            tls_outer_l3_tunneled: 0,
            rsvd0: 0,
            wqe_id: 0,
            lro_tcppsh_abort_dupack: 0,
            lro_min_ttl: 0,
            lro_tcp_win: 0,
            lro_ack_seq_num: 0,
            rss_hash_result: 0,
            rss_hash_type: 0,
            ml_path: 0,
            rsvd20: [0; 2],
            check_sum: 0,
            slid: 0,
            flags_rqpn: 0,
            hds_ip_ext: 0,
            l4_l3_hdr_type: 0,
            vlan_info: 0,
            srqn_lro_num_seg: 0,
            imm_inval_pkey: 0,
            rsvd40: [0; 4],
            byte_cnt: 0,
            timestamp_h: 0,
            timestamp_l: 0,
            sop_drop_qpn: 0,
            wqe_counter: 0,
            signature: 0,
            op_own: MLX5_CQE_INIT_OP_OWN,
        }
    }
}

/// 128-byte ConnectX CQE (`struct mlx5_cqe128`): 64-byte inline/padding prefix
/// followed by the 64-byte [`Cqe64`] at bytes `64..128`.
#[repr(C, align(128))]
#[derive(Clone, Copy, Debug)]
pub struct Cqe128 {
    pub inl_pad: [u8; 64],
    pub cqe64: Cqe64,
}

const _: () = {
    assert!(size_of::<Cqe128>() == 128);
    assert!(offset_of!(Cqe128, cqe64) == 64);
};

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

const _: () = {
    assert!(size_of::<ErrCqe64>() == 64);
    assert!(offset_of!(ErrCqe64, srqn) == 32);
    assert!(offset_of!(ErrCqe64, vendor_err_synd) == 54);
    assert!(offset_of!(ErrCqe64, syndrome) == 55);
    assert!(offset_of!(ErrCqe64, s_wqe_opcode_qpn) == 56);
    assert!(offset_of!(ErrCqe64, wqe_counter) == 60);
    assert!(offset_of!(ErrCqe64, op_own) == 63);
};

/// 8-byte Compressed Mini-CQE (`struct mlx5_mini_cqe8`).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MiniCqe8 {
    pub word0: u32,
    pub byte_cnt: u32,
}

const _: () = {
    assert!(size_of::<MiniCqe8>() == 8);
    assert!(offset_of!(MiniCqe8, word0) == 0);
    assert!(offset_of!(MiniCqe8, byte_cnt) == 4);
};

impl MiniCqe8 {
    /// Construct a mini-CQE in [`MiniCqeResFormat::Hash`] format.
    #[inline]
    pub fn with_hash(rss_hash: u32, byte_cnt: u32) -> Self {
        Self {
            word0: rss_hash.to_be(),
            byte_cnt: byte_cnt.to_be(),
        }
    }

    /// Construct a mini-CQE in [`MiniCqeResFormat::Csum`] or
    /// [`MiniCqeResFormat::CsumStridx`] format.
    #[inline]
    pub fn with_csum_stridx(checksum: u16, stridx: u16, byte_cnt: u32) -> Self {
        let packed = (u32::from(checksum) << 16) | u32::from(stridx);
        Self {
            word0: packed.to_be(),
            byte_cnt: byte_cnt.to_be(),
        }
    }

    #[inline]
    pub fn rss_hash(&self) -> u32 {
        u32::from_be(self.word0)
    }

    #[inline]
    pub fn checksum(&self) -> u16 {
        (u32::from_be(self.word0) >> 16) as u16
    }

    #[inline]
    pub fn stridx(&self) -> u16 {
        (u32::from_be(self.word0) & 0xffff) as u16
    }

    #[inline]
    pub fn raw_byte_cnt(&self) -> u32 {
        u32::from_be(self.byte_cnt)
    }
}

// ---------------------------------------------------------------------------
// Decoded Metadata Types
// ---------------------------------------------------------------------------

/// Hardware-parsed L3 header type (`cqe.l4_l3_hdr_type[3:2]`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L3HdrType {
    #[default]
    None,
    Ipv6,
    Ipv4,
}

/// Hardware-parsed L4 header type (`cqe.l4_l3_hdr_type[6:4]`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L4HdrType {
    #[default]
    None,
    TcpNoAck,
    Udp,
    TcpAckNoData,
    TcpAckAndData,
}

impl L4HdrType {
    #[inline]
    pub const fn is_tcp(self) -> bool {
        matches!(
            self,
            Self::TcpNoAck | Self::TcpAckNoData | Self::TcpAckAndData
        )
    }

    #[inline]
    pub const fn is_tcp_or_udp(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Decoded error CQE details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrCqeInfo {
    pub opcode: u8,
    pub syndrome: u8,
    pub vendor_err_synd: u8,
    pub qpn: u32,
    pub s_wqe_opcode: u8,
    pub wqe_counter: u16,
}

/// Decoded TX completion metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxCqeInfo {
    pub wqe_counter: u16,
    pub sqn: u32,
    pub timestamp: u64,
}

/// Decoded RX completion metadata (unified for regular 64B/128B CQEs and
/// decompressed mini-CQEs, for both Regular RQ and Striding MPRQ).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxCqeInfo {
    /// Received packet length in bytes.
    pub byte_cnt: u32,
    /// Regular RQ WQE index, or Striding MPRQ starting stride index.
    pub wqe_counter: u16,
    /// Striding MPRQ WQE index (`cqe.wqe_id`).
    pub wqe_id: u16,
    /// Striding MPRQ consumed strides (`cqe.byte_cnt[30:16]`).
    pub mprq_consumed_strides: u16,
    /// Striding MPRQ filler CQE flag (`cqe.byte_cnt[31]`).
    pub mprq_is_filler: bool,
    /// Hardware-parsed L3 header type.
    pub l3_hdr_type: L3HdrType,
    /// Hardware-parsed L4 header type.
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
    /// Raw 24-bit `FLOW_TAG` from `sop_drop_qpn[23:0]` (`0` or `0x00ff_ffff` = none).
    pub flow_tag: u32,
    /// Number of coalesced TCP segments (`0` or `1` = non-LRO, `>= 2` = LRO).
    pub lro_num_seg: u8,
    pub lro_tcp_psh: bool,
    pub lro_min_ttl: u8,
    pub lro_tcp_win: u16,
    pub lro_ack_seq_num: u32,
    /// Hardware RX timestamp (`timestamp_h << 32 | timestamp_l`).
    pub timestamp: u64,
    /// True if this entry was expanded from a hardware-compressed mini-CQE.
    pub from_compressed: bool,
}

impl RxCqeInfo {
    /// Hardware IPv4 header checksum verdict.
    #[inline]
    pub fn l3_checksum(&self) -> RxChecksum {
        if self.l3_hdr_type == L3HdrType::Ipv4 {
            if self.l3_ok {
                RxChecksum::Good
            } else {
                RxChecksum::Bad
            }
        } else {
            RxChecksum::Unknown
        }
    }

    /// Hardware transport (TCP/UDP) checksum verdict matching `ntcp-io`
    /// semantics (`Unknown` on fragments or non-TCP/UDP).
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

    /// Hardware RSS hash when computed by the NIC (`rss_hash_type != 0`).
    #[inline]
    pub fn rss_hash_opt(&self) -> Option<u32> {
        (self.rss_hash_type != 0).then_some(self.rss_hash)
    }

    /// Normalized 24-bit `FLOW_TAG` mark (`0` when unmarked / `0x00ff_ffff`).
    #[inline]
    pub fn flow_mark(&self) -> u32 {
        if self.flow_tag == MLX5_FLOW_TAG_NONE {
            0
        } else {
            self.flow_tag
        }
    }

    /// True if hardware TCP LRO coalesced 2 or more TCP segments.
    #[inline]
    pub fn is_lro(&self) -> bool {
        self.lro_num_seg > 1
    }
}

// ---------------------------------------------------------------------------
// CQE64 Low-Level Inspection & Decoding
// ---------------------------------------------------------------------------

impl Cqe64 {
    /// Extract the 4-bit CQE opcode (`op_own >> 4`).
    #[inline]
    pub fn opcode(&self) -> u8 {
        self.op_own >> 4
    }

    /// Extract the 2-bit CQE format (`(op_own >> 2) & 0x3`).
    #[inline]
    pub fn format(&self) -> u8 {
        (self.op_own >> 2) & 0x3
    }

    /// Extract the 1-bit owner bit (`op_own & 1`).
    #[inline]
    pub fn owner(&self) -> u8 {
        self.op_own & MLX5_CQE_OWNER_MASK
    }

    /// Return `true` if hardware has finished writing this CQE for consumer
    /// index `cq_ci` on a CQ of size `1 << log_cq_size`.
    #[inline]
    pub fn is_valid(&self, cq_ci: u32, log_cq_size: u8) -> bool {
        // Volatile read of `op_own` (byte 63) ensures we observe hardware DMA
        // completion before reading any earlier CQE fields.
        // SAFETY: `&self.op_own` is a valid aligned `u8` reference.
        let op_own = unsafe { ptr::read_volatile(&self.op_own) };
        let expected_owner = ((cq_ci >> log_cq_size) & 1) as u8;
        let opcode = op_own >> 4;
        if opcode == MLX5_CQE_INVALID || (op_own & MLX5_CQE_OWNER_MASK) != expected_owner {
            return false;
        }
        // Acquire fence pairs with hardware DMA write ordering so subsequent
        // field loads observe the full CQE payload.
        fence(Ordering::Acquire);
        true
    }

    /// True if this CQE is an error completion (`REQ_ERR`, `RESP_ERR`, `SIG_ERR`).
    #[inline]
    pub fn is_error(&self) -> bool {
        matches!(
            self.opcode(),
            MLX5_CQE_REQ_ERR | MLX5_CQE_RESP_ERR | MLX5_CQE_SIG_ERR
        )
    }

    /// True if this CQE is a compressed title CQE (`format == MLX5_CQE_FORMAT_COMPRESSED`).
    #[inline]
    pub fn is_compressed(&self) -> bool {
        self.format() == MLX5_CQE_FORMAT_COMPRESSED
    }

    /// Decode an error CQE (`REQ_ERR` / `RESP_ERR` / `SIG_ERR`).
    #[inline]
    pub fn decode_error(&self) -> ErrCqeInfo {
        // SAFETY: `ErrCqe64` and `Cqe64` are both 64-byte `#[repr(C, align(64))]`
        // layouts over the same hardware CQE slot.
        let err: &ErrCqe64 = unsafe { &*(self as *const Cqe64).cast::<ErrCqe64>() };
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

    /// Decode a normal TX completion CQE.
    #[inline]
    pub fn decode_tx(&self) -> TxCqeInfo {
        let ts_hi = u64::from(u32::from_be(self.timestamp_h));
        let ts_lo = u64::from(u32::from_be(self.timestamp_l));
        TxCqeInfo {
            wqe_counter: u16::from_be(self.wqe_counter),
            sqn: u32::from_be(self.sop_drop_qpn) & 0x00ff_ffff,
            timestamp: (ts_hi << 32) | ts_lo,
        }
    }

    /// Decode a normal (uncompressed) RX completion CQE.
    #[inline]
    pub fn decode_rx(&self, is_mprq: bool) -> RxCqeInfo {
        let raw_bc = u32::from_be(self.byte_cnt);
        let (byte_cnt, mprq_consumed_strides, mprq_is_filler) = if is_mprq {
            let hi = (raw_bc >> 16) as u16;
            let lo = (raw_bc & 0xffff) as u16;
            (u32::from(lo), hi & 0x7fff, (hi & 0x8000) != 0)
        } else {
            (raw_bc & 0x7fff_ffff, 0, false)
        };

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

        let srqn_lro = u32::from_be(self.srqn_lro_num_seg);
        let lro_num_seg = (srqn_lro >> 24) as u8;
        let ts_hi = u64::from(u32::from_be(self.timestamp_h));
        let ts_lo = u64::from(u32::from_be(self.timestamp_l));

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
            lro_num_seg,
            lro_tcp_psh: ((self.lro_tcppsh_abort_dupack >> 6) & 1) != 0,
            lro_min_ttl: self.lro_min_ttl,
            lro_tcp_win: u16::from_be(self.lro_tcp_win),
            lro_ack_seq_num: u32::from_be(self.lro_ack_seq_num),
            timestamp: (ts_hi << 32) | ts_lo,
            from_compressed: false,
        }
    }
}

/// Obtain a raw pointer to the [`Cqe64`] inside CQ slot `slot_idx` for either
/// 64-byte or 128-byte CQEs.
///
/// # Safety
/// `cq_buf` must point to a CQ ring with at least `(slot_idx + 1) * cqe_size.bytes()`
/// bytes of readable/writable memory.
#[inline]
pub unsafe fn cqe64_ptr_at(cq_buf: *mut u8, slot_idx: usize, cqe_size: CqeSize) -> *mut Cqe64 {
    let stride = cqe_size.bytes();
    let offset = match cqe_size {
        CqeSize::Bytes64 => slot_idx * stride,
        CqeSize::Bytes128 => slot_idx * stride + 64,
    };
    // SAFETY: caller guarantees `slot_idx` is in bounds of the CQ buffer.
    unsafe { cq_buf.add(offset).cast::<Cqe64>() }
}

// ---------------------------------------------------------------------------
// Basic CQE Compression Decompressor
// ---------------------------------------------------------------------------

/// Stateful Basic CQE Compression (`cqe_compression_layout = 0`) unpacker.
///
/// Matches ConnectX hardware and Linux `mlx5e_decompress_cqes_{start,cont}`:
/// - Slot `cq_ci` carries the 64-byte Title CQE (`format == COMPRESSED`,
///   `byte_cnt == total_mini_cqes`).
/// - Mini-CQEs `0..7` reside in slot `(cq_ci + 1) & mask`; mini-CQEs
///   `8*m .. 8*m + 7` (`m >= 1`) reside in slot `(cq_ci + 8*m) & mask`.
/// - For every slot traversed during decompression, the decompressor updates
///   `op_own` to the current CQ revolution's owner bit so the next CQ wrap
///   never misreads untouched slots as valid completions.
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
    pub fn is_active(&self) -> bool {
        self.left > 0
    }

    #[inline]
    pub fn remaining(&self) -> u32 {
        self.left
    }

    /// Start a new compressed CQE session from the Title CQE at `*cq_ci`,
    /// returning the first expanded [`RxCqeInfo`] and advancing `*cq_ci` by 1.
    ///
    /// # Safety
    /// `cq_buf` must point to a valid CQ buffer of `(1 << log_cq_size)` slots
    /// of size `cqe_size`.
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
        let title_slot = (*cq_ci as usize) & cq_mask;
        // SAFETY: `title_slot` is masked to CQ ring size.
        let title_cqe = unsafe { &*cqe64_ptr_at(cq_buf, title_slot, cqe_size) };
        let total = u32::from_be(title_cqe.byte_cnt).max(1);
        let mut title = title_cqe.decode_rx(is_mprq);
        title.from_compressed = true;
        self.title = title;
        self.next_wqe_counter = title.wqe_counter;
        self.left = total;

        // First mini-CQE array (entries 0..7) always sits at `(cq_ci + 1) & mask`.
        let arr0_slot = (cq_ci.wrapping_add(1) as usize) & cq_mask;
        // SAFETY: `arr0_slot` is masked to CQ ring size.
        unsafe { self.load_mini_arr(cq_buf, arr0_slot, cqe_size) };

        // SAFETY: `cq_buf` and indices are valid.
        unsafe { self.next_entry(cq_buf, cq_ci, log_cq_size, cqe_size, format, is_mprq) }
    }

    /// Continue expanding the active compressed CQE session by one packet and
    /// advance `*cq_ci` by 1.
    ///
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
            // Subsequent mini-CQE arrays (8..15, 16..23, ...) sit at `cur_slot`
            // (which equals `title_ci + 8*m`).
            // SAFETY: `cur_slot` is masked to CQ ring size.
            unsafe { self.load_mini_arr(cq_buf, cur_slot, cqe_size) };
        }

        let mini = self.mini_arr[self.mini_idx];
        self.mini_idx += 1;
        self.left -= 1;

        // Stamp current revolution's owner bit onto `cur_slot` so that when
        // the CQ wraps around on the next revolution, skipped slots never hold
        // stale owner bits matching the new phase.
        let cur_owner = ((cur_ci >> log_cq_size) & 1) as u8;
        // SAFETY: `cur_slot` is masked to CQ ring size and owned exclusively by
        // the CQ consumer.
        unsafe {
            let slot_ptr = cqe64_ptr_at(cq_buf, cur_slot, cqe_size);
            ptr::write_volatile(
                &mut (*slot_ptr).op_own,
                (MLX5_CQE_RESP_SEND << 4) | cur_owner,
            );
        }

        *cq_ci = cur_ci.wrapping_add(1);

        let mut info = self.title;
        info.from_compressed = true;

        let raw_bc = mini.raw_byte_cnt();
        if is_mprq {
            let hi = (raw_bc >> 16) as u16;
            let lo = (raw_bc & 0xffff) as u16;
            info.byte_cnt = u32::from(lo);
            info.mprq_consumed_strides = hi & 0x7fff;
            info.mprq_is_filler = (hi & 0x8000) != 0;
        } else {
            info.byte_cnt = raw_bc & 0x7fff_ffff;
        }

        match format {
            MiniCqeResFormat::Hash => {
                info.rss_hash = mini.rss_hash();
                info.wqe_counter = self.next_wqe_counter;
                self.next_wqe_counter = self.next_wqe_counter.wrapping_add(1);
            }
            MiniCqeResFormat::Csum => {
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
        // SAFETY: `slot_idx` is within CQ bounds; one 64-byte Cqe64 slot holds
        // exactly 8 `MiniCqe8` entries.
        let src = unsafe { cqe64_ptr_at(cq_buf, slot_idx, cqe_size).cast::<MiniCqe8>() };
        for i in 0..MLX5_MINI_CQE_ARRAY_SIZE {
            self.mini_arr[i] = unsafe { ptr::read_volatile(src.add(i)) };
        }
        self.mini_idx = 0;
    }
}

// ---------------------------------------------------------------------------
// Hardware LRO Header Fixup (mirrors Linux `mlx5e_lro_update_hdr`)
// ---------------------------------------------------------------------------

/// Compute RFC 1071 16-bit one's complement checksum over `header`.
#[inline]
fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, _) = header.as_chunks::<2>();
    for pair in chunks {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Apply ConnectX hardware LRO header updates (`ip.tot_len`, `ip.ttl`,
/// `ip.check`, `tcp.ack_seq`, `tcp.window`, `tcp.psh`) in place on a coalesced
/// LRO packet (`cqe.lro_num_seg > 1`) and return the inferred per-segment TCP
/// payload size (`ReceivedPacket::tcp_segment_size`).
///
/// Returns `None` if `cqe.lro_num_seg <= 1` or the packet headers are
/// truncated/unrecognized.
pub fn apply_lro_header_fixup(packet: &mut [u8], cqe: &RxCqeInfo) -> Option<NonZeroU16> {
    if cqe.lro_num_seg <= 1 || packet.len() < 54 {
        return None;
    }

    let mut l2_len = 14usize;
    let mut ethertype = u16::from_be_bytes([packet[12], packet[13]]);
    if ethertype == 0x8100 && packet.len() >= 58 {
        l2_len = 18;
        ethertype = u16::from_be_bytes([packet[16], packet[17]]);
    }

    let l3_len = match ethertype {
        0x0800 => {
            if packet.len() < l2_len + 20 {
                return None;
            }
            let ihl = usize::from(packet[l2_len] & 0x0f) * 4;
            if ihl < 20 || packet.len() < l2_len + ihl + 20 || packet[l2_len + 9] != 6 {
                return None;
            }
            let ip_len = u16::try_from(packet.len() - l2_len).ok()?;
            packet[l2_len + 2..l2_len + 4].copy_from_slice(&ip_len.to_be_bytes());
            if cqe.lro_min_ttl != 0 {
                packet[l2_len + 8] = cqe.lro_min_ttl;
            }
            packet[l2_len + 10] = 0;
            packet[l2_len + 11] = 0;
            let csum = ipv4_header_checksum(&packet[l2_len..l2_len + ihl]);
            packet[l2_len + 10..l2_len + 12].copy_from_slice(&csum.to_be_bytes());
            ihl
        }
        0x86dd => {
            if packet.len() < l2_len + 40 + 20 || packet[l2_len + 6] != 6 {
                return None;
            }
            let payload_len = u16::try_from(packet.len() - l2_len - 40).ok()?;
            packet[l2_len + 4..l2_len + 6].copy_from_slice(&payload_len.to_be_bytes());
            if cqe.lro_min_ttl != 0 {
                packet[l2_len + 7] = cqe.lro_min_ttl;
            }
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
    if cqe.lro_tcp_psh {
        packet[tcp_off + 13] |= 0x08;
    }

    let tcp_payload_len = packet.len() - (tcp_off + l4_len);
    let seg_sz = tcp_payload_len
        .div_ceil(usize::from(cqe.lro_num_seg))
        .min(u16::MAX as usize) as u16;
    NonZeroU16::new(seg_sz)
}

// ---------------------------------------------------------------------------
// Hardware-Faithful Test CQE Builders (for Offline Software-Ring Tests)
// ---------------------------------------------------------------------------

/// Build a wire-exact RX [`Cqe64`] matching ConnectX hardware output.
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
        hds_ip_ext: MLX5_CQE_L2_OK
            | if l3_ok { MLX5_CQE_L3_OK } else { 0 }
            | if l4_ok { MLX5_CQE_L4_OK } else { 0 },
        // IPv4 (2 << 2) | TCP_ACK_AND_DATA (4 << 4)
        l4_l3_hdr_type: (2 << 2) | (4 << 4),
        rss_hash_result: rss_hash.to_be(),
        rss_hash_type: if rss_hash != 0 {
            (1 << 2) | (1 << 6)
        } else {
            0
        },
        sop_drop_qpn: (flow_tag & 0x00ff_ffff).to_be(),
        timestamp_h: ((timestamp >> 32) as u32).to_be(),
        timestamp_l: (timestamp as u32).to_be(),
        op_own: (MLX5_CQE_RESP_SEND << 4) | (owner & 1),
        ..Default::default()
    }
}

/// Build a wire-exact TX [`Cqe64`] matching ConnectX hardware output.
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

/// Build a wire-exact error [`Cqe64`] (`REQ_ERR` or `RESP_ERR`).
pub fn build_err_cqe(
    owner: u8,
    opcode: u8,
    syndrome: u8,
    vendor_err_synd: u8,
    qpn: u32,
    wqe_counter: u16,
) -> Cqe64 {
    let err = ErrCqe64 {
        rsvd0: [0; 32],
        srqn: 0,
        rsvd1: [0; 18],
        vendor_err_synd,
        syndrome,
        s_wqe_opcode_qpn: (qpn & 0x00ff_ffff).to_be(),
        wqe_counter: wqe_counter.to_be(),
        signature: 0,
        op_own: (opcode << 4) | (owner & 1),
    };
    // SAFETY: `ErrCqe64` and `Cqe64` are both 64-byte POD wire layouts.
    unsafe { ptr::read((&err as *const ErrCqe64).cast::<Cqe64>()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rx_tx_err_cqe_decode_and_owner_phase_flip() {
        let mut cqe = build_rx_cqe(
            0,
            42,
            1514,
            true,
            true,
            0xdead_beef,
            0x0012_3456,
            0x0001_0002_0003_0004,
        );
        // Revolution 0 (`ci = 0`, `log_cq_size = 4` -> expected owner 0): valid.
        assert!(cqe.is_valid(0, 4));
        // Revolution 1 (`ci = 16` -> expected owner 1): not valid.
        assert!(!cqe.is_valid(16, 4));

        let info = cqe.decode_rx(false);
        assert_eq!(info.wqe_counter, 42);
        assert_eq!(info.byte_cnt, 1514);
        assert_eq!(info.l3_checksum(), RxChecksum::Good);
        assert_eq!(info.l4_checksum(), RxChecksum::Good);
        assert_eq!(info.rss_hash_opt(), Some(0xdead_beef));
        assert_eq!(info.flow_mark(), 0x0012_3456);
        assert_eq!(info.timestamp, 0x0001_0002_0003_0004);

        // Sentinel 0x00ff_ffff flow_tag normalizes to 0 (unmarked).
        cqe.sop_drop_qpn = MLX5_FLOW_TAG_NONE.to_be();
        assert_eq!(cqe.decode_rx(false).flow_mark(), 0);

        // Error CQE decode.
        let err = build_err_cqe(
            1,
            MLX5_CQE_REQ_ERR,
            MLX5_CQE_SYNDROME_LOCAL_PROT_ERR,
            0x55,
            0x0000_1234,
            77,
        );
        assert!(err.is_valid(16, 4));
        assert!(err.is_error());
        let einfo = err.decode_error();
        assert_eq!(einfo.opcode, MLX5_CQE_REQ_ERR);
        assert_eq!(einfo.syndrome, MLX5_CQE_SYNDROME_LOCAL_PROT_ERR);
        assert_eq!(einfo.vendor_err_synd, 0x55);
        assert_eq!(einfo.qpn, 0x1234);
        assert_eq!(einfo.wqe_counter, 77);

        // TX CQE decode.
        let tx = build_tx_cqe(0, 1020, 0x777, 9_876_543_210);
        let tinfo = tx.decode_tx();
        assert_eq!(tinfo.wqe_counter, 1020);
        assert_eq!(tinfo.sqn, 0x777);
        assert_eq!(tinfo.timestamp, 9_876_543_210);
    }

    #[test]
    fn lro_header_fixup_updates_ip_tcp_headers_and_checksum() {
        let mut pkt = vec![0u8; 14 + 20 + 20 + 4344]; // 3 * 1448 B segments
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt[14] = 0x45;
        pkt[22] = 64; // initial ttl
        pkt[23] = 6; // TCP
        pkt[34 + 12] = 5 << 4; // TCP header 20 B
        pkt[34 + 13] = 0x10; // ACK

        let cqe = RxCqeInfo {
            byte_cnt: pkt.len() as u32,
            lro_num_seg: 3,
            lro_tcp_psh: true,
            lro_min_ttl: 52,
            lro_tcp_win: 65_000,
            lro_ack_seq_num: 0x1122_3344,
            ..Default::default()
        };
        let seg_sz = apply_lro_header_fixup(&mut pkt, &cqe).unwrap();
        assert_eq!(seg_sz.get(), 1448);
        assert_eq!(
            u16::from_be_bytes([pkt[16], pkt[17]]) as usize,
            20 + 20 + 4344
        );
        assert_eq!(pkt[22], 52);
        // Verify recomputed IPv4 header checksum sums to 0xffff (complement 0).
        assert_eq!(ipv4_header_checksum(&pkt[14..34]), 0);
        assert_eq!(
            u32::from_be_bytes([pkt[42], pkt[43], pkt[44], pkt[45]]),
            0x1122_3344
        );
        assert_eq!(u16::from_be_bytes([pkt[48], pkt[49]]), 65_000);
        assert_eq!(pkt[47], 0x18); // ACK | PSH
    }
}
