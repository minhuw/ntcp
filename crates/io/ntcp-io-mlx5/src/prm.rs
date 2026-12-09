//! Pure-Rust NVIDIA ConnectX PRM big-endian bitfield codecs and DevX mailbox
//! builders/parsers (zero C FFI, zero unsafe).
//!
//! Bit numbering follows the ConnectX Programmer's Reference Manual (`DEVX_SET` /
//! `MLX5_SET`): bit 0 is the most-significant bit of byte 0 in a big-endian
//! stream of 32-bit dwords. Every field offset and size in this module matches
//! Linux 6.12 `mlx5_ifc.h` and DPDK 26.03 `common/mlx5`.

use std::{fmt, io};

// ---------------------------------------------------------------------------
// PRM Command Opcodes
// ---------------------------------------------------------------------------

pub const MLX5_CMD_OP_QUERY_HCA_CAP: u16 = 0x0100;
pub const MLX5_CMD_OP_CREATE_CQ: u16 = 0x0400;
pub const MLX5_CMD_OP_DESTROY_CQ: u16 = 0x0401;
pub const MLX5_CMD_OP_MODIFY_CQ: u16 = 0x0403;
pub const MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT: u16 = 0x0754;
pub const MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN: u16 = 0x0816;
pub const MLX5_CMD_OP_DEALLOC_TRANSPORT_DOMAIN: u16 = 0x0817;
pub const MLX5_CMD_OP_CREATE_TIR: u16 = 0x0900;
pub const MLX5_CMD_OP_MODIFY_TIR: u16 = 0x0901;
pub const MLX5_CMD_OP_DESTROY_TIR: u16 = 0x0902;
pub const MLX5_CMD_OP_CREATE_SQ: u16 = 0x0904;
pub const MLX5_CMD_OP_MODIFY_SQ: u16 = 0x0905;
pub const MLX5_CMD_OP_DESTROY_SQ: u16 = 0x0906;
pub const MLX5_CMD_OP_CREATE_RQ: u16 = 0x0908;
pub const MLX5_CMD_OP_MODIFY_RQ: u16 = 0x0909;
pub const MLX5_CMD_OP_DESTROY_RQ: u16 = 0x090a;
pub const MLX5_CMD_OP_CREATE_TIS: u16 = 0x0912;
pub const MLX5_CMD_OP_MODIFY_TIS: u16 = 0x0913;
pub const MLX5_CMD_OP_DESTROY_TIS: u16 = 0x0914;
pub const MLX5_CMD_OP_CREATE_RQT: u16 = 0x0916;
pub const MLX5_CMD_OP_MODIFY_RQT: u16 = 0x0917;
pub const MLX5_CMD_OP_DESTROY_RQT: u16 = 0x0918;

// ---------------------------------------------------------------------------
// Mailbox Byte Sizes
// ---------------------------------------------------------------------------

pub const CMD_OUT_MIN_LEN: usize = 16;
pub const QUERY_HCA_CAP_IN_LEN: usize = 16;
pub const QUERY_HCA_CAP_OUT_LEN: usize = 4112;
pub const QUERY_NIC_VPORT_CONTEXT_IN_LEN: usize = 16;
pub const QUERY_NIC_VPORT_CONTEXT_OUT_LEN: usize = 272;
pub const ALLOC_TD_IN_LEN: usize = 16;
pub const ALLOC_TD_OUT_LEN: usize = 16;
pub const DEALLOC_TD_IN_LEN: usize = 16;
pub const CREATE_CQ_IN_LEN: usize = 272;
pub const MODIFY_CQ_IN_LEN: usize = 272;
pub const CREATE_RQ_IN_LEN: usize = 272;
pub const MODIFY_RQ_IN_LEN: usize = 272;
pub const CREATE_SQ_IN_LEN: usize = 272;
pub const MODIFY_SQ_IN_LEN: usize = 272;
pub const CREATE_RQT_HEADER_LEN: usize = 272;
pub const CREATE_TIR_IN_LEN: usize = 272;
pub const MODIFY_TIR_IN_LEN: usize = 272;
pub const CREATE_TIS_IN_LEN: usize = 192;
pub const MODIFY_TIS_IN_LEN: usize = 192;
pub const DESTROY_OBJ_IN_LEN: usize = 16;

// Striding RQ PRM encoding bases (Linux `device.h`).
pub const MLX5_MPWQE_LOG_STRIDE_SZ_BASE: u8 = 6;
pub const MLX5_MPWQE_LOG_NUM_STRIDES_BASE: u8 = 9;
pub const MLX5_MPWQE_LOG_NUM_STRIDES_EXT_BASE: u8 = 3;

// ---------------------------------------------------------------------------
// PRM Error Type
// ---------------------------------------------------------------------------

/// Error returned when parsing a PRM command output mailbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrmError {
    /// Output buffer was shorter than required for the PRM layout.
    BufferTooShort { expected: usize, actual: usize },
    /// Firmware returned a nonzero command status and syndrome.
    FirmwareStatus {
        opcode: u16,
        status: u8,
        syndrome: u32,
    },
}

impl fmt::Display for PrmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort { expected, actual } => {
                write!(
                    f,
                    "PRM mailbox too short: expected >= {expected} bytes, got {actual}"
                )
            }
            Self::FirmwareStatus {
                opcode,
                status,
                syndrome,
            } => write!(
                f,
                "PRM command {opcode:#06x} failed: status={status:#04x}, syndrome={syndrome:#010x}"
            ),
        }
    }
}

impl std::error::Error for PrmError {}

impl From<PrmError> for io::Error {
    fn from(err: PrmError) -> Self {
        let kind = match err {
            PrmError::BufferTooShort { .. } => io::ErrorKind::InvalidData,
            PrmError::FirmwareStatus { status, .. } => match status {
                0x03 => io::ErrorKind::InvalidInput, // BAD_PARAM
                0x04 => io::ErrorKind::Unsupported,  // BAD_SYS_STATE / unsupported
                0x05 => io::ErrorKind::OutOfMemory,  // BAD_RESOURCE
                _ => io::ErrorKind::Other,
            },
        };
        io::Error::new(kind, err)
    }
}

// ---------------------------------------------------------------------------
// Big-Endian Bitfield Primitives (PRM / DEVX_SET / DEVX_GET)
// ---------------------------------------------------------------------------

/// Read `bit_sz` bits (1..=32) starting at big-endian bit offset `bit_off`.
///
/// Works for fields contained within one 32-bit dword as well as fields
/// spanning a 32-bit dword boundary.
#[inline]
pub fn get_bits(buf: &[u8], bit_off: usize, bit_sz: usize) -> u32 {
    assert!((1..=32).contains(&bit_sz), "bit_sz must be in 1..=32");
    let end_bit = bit_off + bit_sz;
    assert!(
        end_bit <= buf.len() * 8,
        "PRM get_bits out of bounds: bit {bit_off}..{end_bit} > {} bits",
        buf.len() * 8
    );

    let dw_idx = bit_off / 32;
    let in_dw = bit_off & 31;
    let mask = if bit_sz == 32 {
        u32::MAX
    } else {
        (1u32 << bit_sz) - 1
    };

    if in_dw + bit_sz <= 32 {
        let byte_off = dw_idx * 4;
        let dw = u32::from_be_bytes([
            buf[byte_off],
            buf[byte_off + 1],
            buf[byte_off + 2],
            buf[byte_off + 3],
        ]);
        let shift = 32 - bit_sz - in_dw;
        (dw >> shift) & mask
    } else {
        let first_bits = 32 - in_dw;
        let second_bits = bit_sz - first_bits;
        let hi = get_bits(buf, bit_off, first_bits);
        let lo = get_bits(buf, bit_off + first_bits, second_bits);
        (hi << second_bits) | lo
    }
}

/// Write `bit_sz` bits (1..=32) of `value` starting at big-endian bit offset
/// `bit_off`.
#[inline]
pub fn set_bits(buf: &mut [u8], bit_off: usize, bit_sz: usize, value: u32) {
    assert!((1..=32).contains(&bit_sz), "bit_sz must be in 1..=32");
    let end_bit = bit_off + bit_sz;
    assert!(
        end_bit <= buf.len() * 8,
        "PRM set_bits out of bounds: bit {bit_off}..{end_bit} > {} bits",
        buf.len() * 8
    );

    let dw_idx = bit_off / 32;
    let in_dw = bit_off & 31;
    let mask = if bit_sz == 32 {
        u32::MAX
    } else {
        (1u32 << bit_sz) - 1
    };

    if in_dw + bit_sz <= 32 {
        let byte_off = dw_idx * 4;
        let mut dw = u32::from_be_bytes([
            buf[byte_off],
            buf[byte_off + 1],
            buf[byte_off + 2],
            buf[byte_off + 3],
        ]);
        let shift = 32 - bit_sz - in_dw;
        dw = (dw & !(mask << shift)) | ((value & mask) << shift);
        buf[byte_off..byte_off + 4].copy_from_slice(&dw.to_be_bytes());
    } else {
        let first_bits = 32 - in_dw;
        let second_bits = bit_sz - first_bits;
        let hi = (value >> second_bits) & ((1u32 << first_bits) - 1);
        let lo = value & ((1u32 << second_bits) - 1);
        set_bits(buf, bit_off, first_bits, hi);
        set_bits(buf, bit_off + first_bits, second_bits, lo);
    }
}

/// Read a 64-bit big-endian integer at byte-aligned `bit_off`.
#[inline]
pub fn get_u64(buf: &[u8], bit_off: usize) -> u64 {
    assert!(bit_off.is_multiple_of(8), "get_u64 requires byte alignment");
    let byte_off = bit_off / 8;
    u64::from_be_bytes(buf[byte_off..byte_off + 8].try_into().unwrap())
}

/// Write a 64-bit big-endian integer at byte-aligned `bit_off`.
#[inline]
pub fn set_u64(buf: &mut [u8], bit_off: usize, value: u64) {
    assert!(bit_off.is_multiple_of(8), "set_u64 requires byte alignment");
    let byte_off = bit_off / 8;
    buf[byte_off..byte_off + 8].copy_from_slice(&value.to_be_bytes());
}

/// Validate standard PRM output mailbox header (`status` at bit 0..8,
/// `syndrome` at bit 32..64) and minimum length.
#[inline]
pub fn check_cmd_out(opcode: u16, out: &[u8], min_len: usize) -> Result<(), PrmError> {
    let required = min_len.max(CMD_OUT_MIN_LEN);
    if out.len() < required {
        return Err(PrmError::BufferTooShort {
            expected: required,
            actual: out.len(),
        });
    }
    let status = get_bits(out, 0, 8) as u8;
    if status != 0 {
        let syndrome = get_bits(out, 32, 32);
        return Err(PrmError::FirmwareStatus {
            opcode,
            status,
            syndrome,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PRM Enums & Typed Parameters
// ---------------------------------------------------------------------------

/// `QUERY_HCA_CAP` capability group (`enum mlx5_cap_type`).
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapType {
    General = 0x00,
    EthernetOffloads = 0x01,
    Qos = 0x0c,
    General2 = 0x20,
}

/// `QUERY_HCA_CAP` query mode (`HCA_CAP_OPMOD_GET_*`).
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapMode {
    Max = 0,
    Current = 1,
}

/// Work queue layout type (`wq.wq_type`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WqType {
    LinkedList = 0,
    Cyclic = 1,
    LinkedListStridingRq = 2,
    CyclicStridingRq = 3,
}

/// Work queue end padding mode (`wq.end_padding_mode`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WqEndPadMode {
    None = 0,
    Align = 1,
}

/// SQ lifecycle state (`sqc.state` / `modify_sq_in.sq_state`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqState {
    Rst = 0,
    Rdy = 1,
    Err = 3,
}

/// RQ lifecycle state (`rqc.state` / `modify_rq_in.rq_state`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RqState {
    Rst = 0,
    Rdy = 1,
    Err = 3,
}

/// CQE size selector (`cqc.cqe_sz`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CqeSize {
    Bytes64 = 0,
    Bytes128 = 1,
}

impl CqeSize {
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Bytes64 => 64,
            Self::Bytes128 => 128,
        }
    }
}

/// Compressed mini-CQE format (`cqc.mini_cqe_res_format`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MiniCqeResFormat {
    /// Each 8-byte mini-CQE carries `(rx_hash_result: be32, byte_cnt: be32)`.
    #[default]
    Hash = 0,
    /// Each 8-byte mini-CQE carries `(checksum: be16, rsvd: be16, byte_cnt: be32)`.
    Csum = 1,
    /// Striding RQ format: `(checksum: be16, stridx: be16, byte_cnt: be32)`.
    CsumStridx = 3,
}

/// CQE compression layout (`cqc.cqe_compression_layout`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CqeCompLayout {
    #[default]
    Basic = 0,
    Enhanced = 1,
}

/// Minimum WQE inline header mode (`sqc.min_wqe_inline_mode` /
/// `nic_vport_context.min_wqe_inline_mode`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InlineMode {
    #[default]
    None = 0,
    L2 = 1,
    Ip = 2,
    TcpUdp = 3,
}

impl InlineMode {
    pub fn from_raw(v: u32) -> Self {
        match v {
            1 => Self::L2,
            2 => Self::Ip,
            3 => Self::TcpUdp,
            _ => Self::None,
        }
    }

    /// Minimum inline header bytes required in `WqeEthSeg::inline_hdr`.
    pub const fn min_inline_bytes(self) -> usize {
        match self {
            Self::None => 0,
            Self::L2 => 18,
            Self::Ip => 38,
            Self::TcpUdp => 58,
        }
    }
}

/// Hardware timestamp format (`sqc.ts_format` / `rqc.ts_format`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TsFormat {
    #[default]
    FreeRunning = 0,
    Default = 1,
    RealTime = 2,
}

/// TIR dispatch mode (`tirc.disp_type`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TirDispType {
    Direct = 0,
    Indirect = 1,
}

/// TIR RSS hash function (`tirc.rx_hash_fn`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RxHashFn {
    #[default]
    None = 0,
    InvertedXor8 = 1,
    Toeplitz = 2,
}

/// L3 protocol selector for `rx_hash_field_select`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L3ProtType {
    #[default]
    Ipv4 = 0,
    Ipv6 = 1,
}

/// L4 protocol selector for `rx_hash_field_select`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L4ProtType {
    #[default]
    Tcp = 0,
    Udp = 1,
}

/// Hash input field bitmask (`MLX5_HASH_FIELD_SEL_*`).
pub const HASH_FIELD_SEL_SRC_IP: u32 = 1 << 0;
pub const HASH_FIELD_SEL_DST_IP: u32 = 1 << 1;
pub const HASH_FIELD_SEL_L4_SPORT: u32 = 1 << 2;
pub const HASH_FIELD_SEL_L4_DPORT: u32 = 1 << 3;
pub const HASH_FIELD_SEL_IPSEC_SPI: u32 = 1 << 4;

/// 4-tuple hash selector for TCP/UDP flows.
pub const HASH_FIELD_SEL_4TUPLE: u32 = HASH_FIELD_SEL_SRC_IP
    | HASH_FIELD_SEL_DST_IP
    | HASH_FIELD_SEL_L4_SPORT
    | HASH_FIELD_SEL_L4_DPORT;

/// TIR LRO packet merge mask bits (`MLX5_TIRC_PACKET_MERGE_MASK_*`).
pub const TIRC_PACKET_MERGE_IPV4_LRO: u32 = 1 << 0;
pub const TIRC_PACKET_MERGE_IPV6_LRO: u32 = 1 << 1;

/// TIR self-loopback block flags (`MLX5_TIRC_SELF_LB_BLOCK_*`).
pub const TIRC_SELF_LB_BLOCK_UC: u32 = 1 << 0;
pub const TIRC_SELF_LB_BLOCK_MC: u32 = 1 << 1;

// ---------------------------------------------------------------------------
// 1. QUERY_HCA_CAP & HcaCapabilities
// ---------------------------------------------------------------------------

/// Aggregated capabilities queried from `QUERY_HCA_CAP` (general,
/// ethernet offloads, and QoS capability pages).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HcaCapabilities {
    // --- General (`cmd_hca_cap`) ---
    pub hca_cap_2: bool,
    pub port_type: u8,
    pub cqe_version: u8,
    pub striding_rq: bool,
    pub ext_stride_num_range: bool,
    pub log_min_stride_sz_rq: u8,
    pub log_max_stride_sz_rq: u8,
    pub log_max_cq_sz: u8,
    pub log_max_cq: u8,
    pub log_max_wq_sz: u8,
    pub log_max_rq: u8,
    pub log_max_sq: u8,
    pub log_max_tir: u8,
    pub log_max_tis: u8,
    pub log_max_rqt: u8,
    pub log_max_rqt_size: u8,
    pub max_wqe_sz_sq: u16,
    pub max_wqe_sz_rq: u16,
    pub bf: bool,
    pub log_bf_reg_size: u8,
    pub uar_4k: bool,
    pub log_uar_page_sz: u16,
    pub num_of_uars_per_page: u32,
    pub sq_ts_format: u8,
    pub rq_ts_format: u8,
    pub device_frequency_mhz: u32,
    pub device_frequency_khz: u32,
    pub cqe_compression: bool,
    pub cqe_compression_128: bool,
    pub cqe_128_always: bool,
    pub enhanced_cqe_compression: bool,
    pub mini_cqe_resp_stride_index: bool,
    pub cqe_compression_max_num: u16,
    pub eth_net_offloads: bool,
    pub qos: bool,
    pub nic_flow_table: bool,
    pub sw_owner_id: bool,
    /// Native Wait-on-Time (`MLX5_OPCODE_WAIT` / `MLX5_OPC_MOD_WAIT_TIME`)
    /// capability bit (`cmd_hca_cap` bit `0x68c`, ConnectX-6 Dx / ConnectX-7).
    pub wait_on_time: bool,

    // --- Ethernet Offloads (`per_protocol_networking_offload_caps`) ---
    pub csum_cap: bool,
    pub vlan_cap: bool,
    pub lro_cap: bool,
    pub lro_psh_flag: bool,
    pub lro_time_stamp: bool,
    pub lro_min_mss_size: u16,
    pub lro_timer_supported_periods: [u32; 4],
    pub max_lso_cap: u8,
    pub multi_pkt_send_wqe: u8,
    pub enhanced_multi_pkt_send_wqe: bool,
    pub wqe_inline_mode: u8,
    pub rss_ind_tbl_cap: u8,
    pub cqe_checksum_full: bool,
    pub swp: bool,
    pub swp_csum: bool,
    pub swp_lso: bool,
    pub scatter_fcs: bool,
    pub self_lb_en_modifiable: bool,

    // --- QoS (`qos_cap`) ---
    pub packet_pacing: bool,
    pub nic_sq_scheduling: bool,
    pub packet_pacing_max_rate: u32,
    pub packet_pacing_min_rate: u32,
    pub packet_pacing_rate_table_size: u16,
}

impl HcaCapabilities {
    /// Whether Enhanced Multi-Packet WQE (`MLX5_OPCODE_ENHANCED_MPSW`) is supported.
    pub fn supports_empw(&self) -> bool {
        self.enhanced_multi_pkt_send_wqe
    }

    /// Whether hardware TCP LSO/TSO is supported.
    pub fn supports_tso(&self) -> bool {
        self.max_lso_cap > 0
    }

    /// Maximum LSO payload size in bytes (`1 << max_lso_cap`, or 0 if unsupported).
    pub fn max_lso_bytes(&self) -> usize {
        if self.max_lso_cap == 0 {
            0
        } else {
            1usize.checked_shl(u32::from(self.max_lso_cap)).unwrap_or(0)
        }
    }

    /// Whether hardware TCP LRO is supported.
    pub fn supports_lro(&self) -> bool {
        self.lro_cap
    }

    /// Whether Striding RQ (MPRQ) is supported.
    pub fn supports_striding_rq(&self) -> bool {
        self.striding_rq
    }

    /// Whether native Wait-on-Time (`MLX5_OPCODE_WAIT`) scheduled TX is supported.
    pub fn supports_wait_on_time(&self) -> bool {
        self.wait_on_time
    }

    /// Maximum RQT indirection table entries (`1 << log_max_rqt_size`).
    pub fn max_rqt_size(&self) -> usize {
        if self.log_max_rqt_size == 0 {
            0
        } else {
            1usize << self.log_max_rqt_size
        }
    }

    /// Maximum SQ WQE size in 16-byte DS units.
    pub fn max_sq_wqe_ds(&self) -> usize {
        if self.max_wqe_sz_sq == 0 {
            crate::wqe::MAX_WQE_DS
        } else {
            (usize::from(self.max_wqe_sz_sq) / crate::wqe::DS_SIZE).min(crate::wqe::MAX_WQE_DS)
        }
    }

    /// Whether real-time (nanosecond-domain) timestamps are supported on SQs.
    pub fn supports_sq_rt_timestamp(&self) -> bool {
        self.sq_ts_format == 1 || self.sq_ts_format == 2
    }

    /// Whether real-time timestamps are supported on RQs.
    pub fn supports_rq_rt_timestamp(&self) -> bool {
        self.rq_ts_format == 1 || self.rq_ts_format == 2
    }

    /// Preferred CQE size for this HCA (`Bytes128` if `cqe_128_always`, else `Bytes64`).
    pub fn default_cqe_size(&self) -> CqeSize {
        if self.cqe_128_always {
            CqeSize::Bytes128
        } else {
            CqeSize::Bytes64
        }
    }
}

/// Encode `QUERY_HCA_CAP` input mailbox.
pub fn encode_query_hca_cap_in(cap_type: CapType, mode: CapMode) -> [u8; QUERY_HCA_CAP_IN_LEN] {
    let mut buf = [0u8; QUERY_HCA_CAP_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_QUERY_HCA_CAP));
    let op_mod = ((cap_type as u16) << 1) | (mode as u16);
    set_bits(&mut buf, 48, 16, u32::from(op_mod));
    buf
}

/// Parse `QUERY_HCA_CAP` output for [`CapType::General`] into `caps`.
pub fn parse_hca_cap_general(out: &[u8], caps: &mut HcaCapabilities) -> Result<(), PrmError> {
    check_cmd_out(MLX5_CMD_OP_QUERY_HCA_CAP, out, 16 + 256)?;
    let cap = &out[16..];
    caps.hca_cap_2 = get_bits(cap, 32, 1) != 0;
    caps.log_max_cq_sz = get_bits(cap, 200, 8) as u8;
    caps.log_max_cq = get_bits(cap, 219, 5) as u8;
    caps.nic_flow_table = get_bits(cap, 422, 1) != 0;
    caps.port_type = get_bits(cap, 438, 2) as u8;
    caps.cqe_version = get_bits(cap, 508, 4) as u8;
    caps.striding_rq = get_bits(cap, 513, 1) != 0;
    caps.qos = get_bits(cap, 539, 1) != 0;
    caps.eth_net_offloads = get_bits(cap, 540, 1) != 0;
    caps.uar_4k = get_bits(cap, 576, 1) != 0;
    caps.bf = get_bits(cap, 608, 1) != 0;
    caps.log_bf_reg_size = get_bits(cap, 619, 5) as u8;
    caps.max_wqe_sz_sq = get_bits(cap, 656, 16) as u16;
    caps.max_wqe_sz_rq = get_bits(cap, 688, 16) as u16;
    caps.log_max_rq = get_bits(cap, 867, 5) as u8;
    caps.log_max_sq = get_bits(cap, 875, 5) as u8;
    caps.log_max_tir = get_bits(cap, 883, 5) as u8;
    caps.log_max_tis = get_bits(cap, 891, 5) as u8;
    caps.log_max_rqt = get_bits(cap, 907, 5) as u8;
    caps.log_max_rqt_size = get_bits(cap, 915, 5) as u8;
    caps.ext_stride_num_range = get_bits(cap, 928, 1) != 0;
    caps.log_max_stride_sz_rq = get_bits(cap, 931, 5) as u8;
    caps.log_min_stride_sz_rq = get_bits(cap, 939, 5) as u8;
    caps.log_max_wq_sz = get_bits(cap, 987, 5) as u8;
    caps.sq_ts_format = get_bits(cap, 1088, 2) as u8;
    caps.rq_ts_format = get_bits(cap, 1090, 2) as u8;
    caps.log_uar_page_sz = get_bits(cap, 1168, 16) as u16;
    caps.device_frequency_mhz = get_bits(cap, 1216, 32);
    caps.device_frequency_khz = get_bits(cap, 1248, 32);
    caps.num_of_uars_per_page = get_bits(cap, 1312, 32);
    caps.enhanced_cqe_compression = get_bits(cap, 1456, 1) != 0;
    caps.mini_cqe_resp_stride_index = get_bits(cap, 1468, 1) != 0;
    caps.cqe_128_always = get_bits(cap, 1469, 1) != 0;
    caps.cqe_compression_128 = get_bits(cap, 1470, 1) != 0;
    caps.cqe_compression = get_bits(cap, 1471, 1) != 0;
    caps.cqe_compression_max_num = get_bits(cap, 1488, 16) as u16;
    caps.sw_owner_id = get_bits(cap, 1566, 1) != 0;
    // Bit 0x68c (1676), verified against DPDK 26.03 `mlx5_devx_cmd_query_hca_attr`.
    caps.wait_on_time = get_bits(cap, 0x68c, 1) != 0;
    Ok(())
}

/// Parse `QUERY_HCA_CAP` output for [`CapType::EthernetOffloads`] into `caps`.
pub fn parse_hca_cap_eth_offloads(out: &[u8], caps: &mut HcaCapabilities) -> Result<(), PrmError> {
    check_cmd_out(MLX5_CMD_OP_QUERY_HCA_CAP, out, 16 + 256)?;
    let cap = &out[16..];
    caps.csum_cap = get_bits(cap, 0, 1) != 0;
    caps.vlan_cap = get_bits(cap, 1, 1) != 0;
    caps.lro_cap = get_bits(cap, 2, 1) != 0;
    caps.lro_psh_flag = get_bits(cap, 3, 1) != 0;
    caps.lro_time_stamp = get_bits(cap, 4, 1) != 0;
    caps.self_lb_en_modifiable = get_bits(cap, 8, 1) != 0;
    caps.max_lso_cap = get_bits(cap, 11, 5) as u8;
    caps.multi_pkt_send_wqe = get_bits(cap, 16, 2) as u8;
    caps.wqe_inline_mode = get_bits(cap, 18, 2) as u8;
    caps.rss_ind_tbl_cap = get_bits(cap, 20, 4) as u8;
    caps.scatter_fcs = get_bits(cap, 25, 1) != 0;
    caps.enhanced_multi_pkt_send_wqe = get_bits(cap, 26, 1) != 0;
    caps.swp = get_bits(cap, 32, 1) != 0;
    caps.swp_csum = get_bits(cap, 33, 1) != 0;
    caps.swp_lso = get_bits(cap, 34, 1) != 0;
    caps.cqe_checksum_full = get_bits(cap, 35, 1) != 0;
    caps.lro_min_mss_size = get_bits(cap, 80, 16) as u16;
    for (i, slot) in caps.lro_timer_supported_periods.iter_mut().enumerate() {
        *slot = get_bits(cap, 384 + i * 32, 32);
    }
    Ok(())
}

/// Parse `QUERY_HCA_CAP` output for [`CapType::Qos`] into `caps`.
pub fn parse_hca_cap_qos(out: &[u8], caps: &mut HcaCapabilities) -> Result<(), PrmError> {
    check_cmd_out(MLX5_CMD_OP_QUERY_HCA_CAP, out, 16 + 256)?;
    let cap = &out[16..];
    caps.packet_pacing = get_bits(cap, 0, 1) != 0;
    caps.nic_sq_scheduling = get_bits(cap, 8, 1) != 0;
    caps.packet_pacing_max_rate = get_bits(cap, 64, 32);
    caps.packet_pacing_min_rate = get_bits(cap, 96, 32);
    caps.packet_pacing_rate_table_size = get_bits(cap, 144, 16) as u16;
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. ALLOC / DEALLOC TRANSPORT DOMAIN
// ---------------------------------------------------------------------------

pub fn encode_alloc_transport_domain_in() -> [u8; ALLOC_TD_IN_LEN] {
    let mut buf = [0u8; ALLOC_TD_IN_LEN];
    set_bits(
        &mut buf,
        0,
        16,
        u32::from(MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN),
    );
    buf
}

pub fn decode_alloc_transport_domain_out(out: &[u8]) -> Result<u32, PrmError> {
    check_cmd_out(MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN, out, ALLOC_TD_OUT_LEN)?;
    Ok(get_bits(out, 72, 24))
}

pub fn encode_dealloc_transport_domain_in(tdn: u32) -> [u8; DEALLOC_TD_IN_LEN] {
    let mut buf = [0u8; DEALLOC_TD_IN_LEN];
    set_bits(
        &mut buf,
        0,
        16,
        u32::from(MLX5_CMD_OP_DEALLOC_TRANSPORT_DOMAIN),
    );
    set_bits(&mut buf, 72, 24, tdn);
    buf
}

// ---------------------------------------------------------------------------
// 3. QUERY_NIC_VPORT_CONTEXT
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NicVportContext {
    pub min_wqe_inline_mode: InlineMode,
    pub disable_mc_local_lb: bool,
    pub disable_uc_local_lb: bool,
    pub mtu: u16,
    pub permanent_mac: [u8; 6],
    pub promisc_uc: bool,
    pub promisc_mc: bool,
    pub promisc_all: bool,
}

pub fn encode_query_nic_vport_context_in(
    vport_number: u16,
    other_vport: bool,
) -> [u8; QUERY_NIC_VPORT_CONTEXT_IN_LEN] {
    let mut buf = [0u8; QUERY_NIC_VPORT_CONTEXT_IN_LEN];
    set_bits(
        &mut buf,
        0,
        16,
        u32::from(MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT),
    );
    set_bits(&mut buf, 64, 1, u32::from(other_vport));
    set_bits(&mut buf, 80, 16, u32::from(vport_number));
    buf
}

pub fn decode_query_nic_vport_context_out(out: &[u8]) -> Result<NicVportContext, PrmError> {
    check_cmd_out(
        MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT,
        out,
        QUERY_NIC_VPORT_CONTEXT_OUT_LEN,
    )?;
    let ctx = &out[16..];
    let mac_hi = get_bits(ctx, 1952 + 16, 16) as u16;
    let mac_lo = get_bits(ctx, 1952 + 32, 32);
    let hi_bytes = mac_hi.to_be_bytes();
    let lo_bytes = mac_lo.to_be_bytes();
    Ok(NicVportContext {
        min_wqe_inline_mode: InlineMode::from_raw(get_bits(ctx, 5, 3)),
        disable_mc_local_lb: get_bits(ctx, 29, 1) != 0,
        disable_uc_local_lb: get_bits(ctx, 30, 1) != 0,
        mtu: get_bits(ctx, 304, 16) as u16,
        permanent_mac: [
            hi_bytes[0],
            hi_bytes[1],
            lo_bytes[0],
            lo_bytes[1],
            lo_bytes[2],
            lo_bytes[3],
        ],
        promisc_uc: get_bits(ctx, 1920, 1) != 0,
        promisc_mc: get_bits(ctx, 1921, 1) != 0,
        promisc_all: get_bits(ctx, 1922, 1) != 0,
    })
}

// ---------------------------------------------------------------------------
// 4. CREATE / MODIFY / DESTROY CQ
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateCqParams {
    pub cqe_size: CqeSize,
    pub log_cq_size: u8,
    pub uar_page: u32,
    pub eqn: u32,
    pub cq_umem_id: u32,
    pub cq_umem_offset: u64,
    pub dbr_umem_id: u32,
    pub dbr_umem_offset: u64,
    pub cqe_comp_en: bool,
    pub mini_cqe_res_format: MiniCqeResFormat,
    pub cqe_compression_layout: CqeCompLayout,
    pub collapsed: bool,
    pub overrun_ignore: bool,
    pub cq_period: u16,
    pub cq_max_count: u16,
}

impl Default for CreateCqParams {
    fn default() -> Self {
        Self {
            cqe_size: CqeSize::Bytes64,
            log_cq_size: 10,
            uar_page: 0,
            eqn: 0,
            cq_umem_id: 0,
            cq_umem_offset: 0,
            dbr_umem_id: 0,
            dbr_umem_offset: 0,
            cqe_comp_en: false,
            mini_cqe_res_format: MiniCqeResFormat::Hash,
            cqe_compression_layout: CqeCompLayout::Basic,
            collapsed: false,
            overrun_ignore: false,
            cq_period: 0,
            cq_max_count: 0,
        }
    }
}

fn encode_cqc(cqc: &mut [u8], p: &CreateCqParams) {
    set_bits(cqc, 6, 1, 1); // dbr_umem_valid = 1
    set_bits(cqc, 8, 3, p.cqe_size as u32);
    set_bits(cqc, 11, 1, u32::from(p.collapsed));
    set_bits(cqc, 14, 1, u32::from(p.overrun_ignore));
    set_bits(cqc, 17, 1, u32::from(p.cqe_comp_en));
    set_bits(cqc, 18, 2, p.mini_cqe_res_format as u32);
    set_bits(cqc, 30, 2, p.cqe_compression_layout as u32);
    // dbr_umem_id at bit 32 (DW 1 of cqc), verified against DPDK 26.03.
    set_bits(cqc, 32, 32, p.dbr_umem_id);
    set_bits(cqc, 99, 5, u32::from(p.log_cq_size));
    set_bits(cqc, 104, 24, p.uar_page);
    set_bits(cqc, 132, 12, u32::from(p.cq_period));
    set_bits(cqc, 144, 16, u32::from(p.cq_max_count));
    set_bits(cqc, 160, 32, p.eqn);
    set_u64(cqc, 448, p.dbr_umem_offset);
}

pub fn encode_create_cq_in(p: &CreateCqParams) -> [u8; CREATE_CQ_IN_LEN] {
    let mut buf = [0u8; CREATE_CQ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_CQ));
    encode_cqc(&mut buf[16..80], p);
    // Verified against DPDK 26.03 `mlx5_devx_cmd_create_cq`:
    // bit 640 (byte 80): cq_umem_offset (64b)
    // bit 704 (byte 88): cq_umem_id (32b)
    // bit 736 (byte 92): cq_umem_valid (1b)
    set_u64(&mut buf, 640, p.cq_umem_offset);
    set_bits(&mut buf, 704, 32, p.cq_umem_id);
    set_bits(&mut buf, 736, 1, 1);
    buf
}

pub fn decode_create_cq_out(out: &[u8]) -> Result<u32, PrmError> {
    check_cmd_out(MLX5_CMD_OP_CREATE_CQ, out, CMD_OUT_MIN_LEN)?;
    Ok(get_bits(out, 72, 24))
}

pub const MLX5_CQ_MODIFY_PERIOD: u32 = 1 << 0;
pub const MLX5_CQ_MODIFY_COUNT: u32 = 1 << 1;
pub const MLX5_CQ_MODIFY_OVERRUN: u32 = 1 << 2;
pub const MLX5_CQ_MODIFY_PERIOD_MODE: u32 = 1 << 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModifyCqModerationParams {
    pub cqn: u32,
    pub cq_period: u16,
    pub cq_max_count: u16,
    pub cq_period_mode: u8,
}

/// Encode `MODIFY_CQ` input mailbox (`op_mod = 0` moderation update; `op_mod = 1`
/// is reserved for CQ resize per Linux `include/linux/mlx5/cq.h`).
pub fn encode_modify_cq_moderation_in(p: &ModifyCqModerationParams) -> [u8; MODIFY_CQ_IN_LEN] {
    let mut buf = [0u8; MODIFY_CQ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_MODIFY_CQ));
    set_bits(&mut buf, 48, 16, 0x0000); // moderation modify (op_mod 1 = RESIZE)
    set_bits(&mut buf, 72, 24, p.cqn);
    // modify_field_select sits at bits 96..128 (bytes 12..16).
    let mask = MLX5_CQ_MODIFY_PERIOD | MLX5_CQ_MODIFY_COUNT | MLX5_CQ_MODIFY_PERIOD_MODE;
    set_bits(&mut buf, 96, 32, mask);
    // modify_cq_in embeds cq_context (`cqc`) at bytes 16..80 (bits 128..640).
    let cqc = &mut buf[16..80];
    set_bits(cqc, 15, 2, u32::from(p.cq_period_mode));
    set_bits(cqc, 132, 12, u32::from(p.cq_period));
    set_bits(cqc, 144, 16, u32::from(p.cq_max_count));
    buf
}

pub fn encode_destroy_cq_in(cqn: u32) -> [u8; DESTROY_OBJ_IN_LEN] {
    let mut buf = [0u8; DESTROY_OBJ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_DESTROY_CQ));
    set_bits(&mut buf, 72, 24, cqn);
    buf
}

// ---------------------------------------------------------------------------
// Shared `wq` Sub-Context Encoder (embedded in `rqc` and `sqc`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WqParams {
    pub wq_type: WqType,
    pub end_padding_mode: WqEndPadMode,
    pub pdn: u32,
    pub uar_page: u32,
    pub log_wq_stride: u8,
    pub log_wq_sz: u8,
    pub log_wq_pg_sz: u8,
    pub wq_umem_id: u32,
    pub wq_umem_offset: u64,
    pub dbr_umem_id: u32,
    pub dbr_umem_offset: u64,
    pub striding: Option<StridingRqParams>,
}

/// Striding RQ (MPRQ) parameters encoded into `wq`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StridingRqParams {
    /// Base-2 log of one stride size in bytes (e.g., 8 => 256 B).
    pub log_stride_bytes: u8,
    /// Base-2 log of strides per WQE (e.g., 9 => 512 strides).
    pub log_num_strides: u8,
    /// Whether HCA reports `ext_stride_num_range` (base 3 instead of 9).
    pub ext_stride_num_range: bool,
    /// Pad 2 bytes of zero before Ethernet header for 4-byte IP alignment.
    pub two_byte_shift_en: bool,
}

fn encode_wq(wq: &mut [u8], p: &WqParams) {
    set_bits(wq, 0, 4, p.wq_type as u32);
    set_bits(wq, 5, 2, p.end_padding_mode as u32);
    set_bits(wq, 72, 24, p.pdn);
    set_bits(wq, 104, 24, p.uar_page);
    set_u64(wq, 128, p.dbr_umem_offset);
    set_bits(wq, 268, 4, u32::from(p.log_wq_stride));
    set_bits(wq, 275, 5, u32::from(p.log_wq_pg_sz));
    set_bits(wq, 283, 5, u32::from(p.log_wq_sz));
    set_bits(wq, 288, 1, 1); // dbr_umem_valid = 1
    set_bits(wq, 289, 1, 1); // wq_umem_valid = 1
    if let Some(s) = p.striding {
        let num_base = if s.ext_stride_num_range {
            MLX5_MPWQE_LOG_NUM_STRIDES_EXT_BASE
        } else {
            MLX5_MPWQE_LOG_NUM_STRIDES_BASE
        };
        let encoded_num = s
            .log_num_strides
            .checked_sub(num_base)
            .expect("log_num_strides below PRM base");
        let encoded_sz = s
            .log_stride_bytes
            .checked_sub(MLX5_MPWQE_LOG_STRIDE_SZ_BASE)
            .expect("log_stride_bytes below PRM base 6");
        set_bits(wq, 308, 4, u32::from(encoded_num));
        set_bits(wq, 312, 1, u32::from(s.two_byte_shift_en));
        set_bits(wq, 317, 3, u32::from(encoded_sz));
    }
    set_bits(wq, 320, 32, p.dbr_umem_id);
    set_bits(wq, 352, 32, p.wq_umem_id);
    set_u64(wq, 384, p.wq_umem_offset);
}

// ---------------------------------------------------------------------------
// 5. CREATE / MODIFY / DESTROY RQ
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateRqParams {
    pub cqn: u32,
    pub user_index: u32,
    pub counter_set_id: u8,
    pub ts_format: TsFormat,
    pub scatter_fcs: bool,
    pub vlan_strip_disable: bool,
    pub flush_in_error_en: bool,
    pub wq: WqParams,
}

pub fn encode_create_rq_in(p: &CreateRqParams) -> [u8; CREATE_RQ_IN_LEN] {
    let mut buf = [0u8; CREATE_RQ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_RQ));
    let rqc = &mut buf[32..272];
    set_bits(rqc, 2, 1, u32::from(p.scatter_fcs));
    set_bits(rqc, 3, 1, u32::from(p.vlan_strip_disable));
    set_bits(rqc, 4, 4, 0); // MLX5_RQC_MEM_RQ_TYPE_MEMORY_RQ_INLINE
    set_bits(rqc, 8, 4, RqState::Rst as u32);
    set_bits(rqc, 13, 1, u32::from(p.flush_in_error_en));
    set_bits(rqc, 26, 2, p.ts_format as u32);
    set_bits(rqc, 40, 24, p.user_index);
    set_bits(rqc, 72, 24, p.cqn);
    set_bits(rqc, 96, 8, u32::from(p.counter_set_id));
    encode_wq(&mut rqc[48..240], &p.wq);
    buf
}

pub fn decode_create_rq_out(out: &[u8]) -> Result<u32, PrmError> {
    check_cmd_out(MLX5_CMD_OP_CREATE_RQ, out, CMD_OUT_MIN_LEN)?;
    Ok(get_bits(out, 72, 24))
}

pub fn encode_modify_rq_state_in(
    rqn: u32,
    current_state: RqState,
    next_state: RqState,
) -> [u8; MODIFY_RQ_IN_LEN] {
    let mut buf = [0u8; MODIFY_RQ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_MODIFY_RQ));
    set_bits(&mut buf, 64, 4, current_state as u32);
    set_bits(&mut buf, 72, 24, rqn);
    // rqc.state inside ctx (at byte 32, bit 8..12)
    set_bits(&mut buf[32..272], 8, 4, next_state as u32);
    buf
}

pub fn encode_destroy_rq_in(rqn: u32) -> [u8; DESTROY_OBJ_IN_LEN] {
    let mut buf = [0u8; DESTROY_OBJ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_DESTROY_RQ));
    set_bits(&mut buf, 72, 24, rqn);
    buf
}

// ---------------------------------------------------------------------------
// 6. CREATE / MODIFY / DESTROY SQ
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateSqParams {
    pub cqn: u32,
    pub tisn: u32,
    pub user_index: u32,
    pub min_wqe_inline_mode: InlineMode,
    pub allow_multi_pkt_send_wqe: bool,
    pub allow_swp: bool,
    pub flush_in_error_en: bool,
    pub ts_format: TsFormat,
    pub packet_pacing_rate_limit_index: u16,
    pub wq: WqParams,
}

pub fn encode_create_sq_in(p: &CreateSqParams) -> [u8; CREATE_SQ_IN_LEN] {
    let mut buf = [0u8; CREATE_SQ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_SQ));
    let sqc = &mut buf[32..272];
    set_bits(sqc, 3, 1, u32::from(p.flush_in_error_en));
    set_bits(sqc, 4, 1, u32::from(p.allow_multi_pkt_send_wqe));
    set_bits(sqc, 5, 3, p.min_wqe_inline_mode as u32);
    set_bits(sqc, 8, 4, SqState::Rst as u32);
    set_bits(sqc, 13, 1, u32::from(p.allow_swp));
    set_bits(sqc, 26, 2, p.ts_format as u32);
    set_bits(sqc, 40, 24, p.user_index);
    set_bits(sqc, 72, 24, p.cqn);
    set_bits(sqc, 240, 16, u32::from(p.packet_pacing_rate_limit_index));
    set_bits(sqc, 256, 16, 1); // tis_lst_sz = 1
    set_bits(sqc, 360, 24, p.tisn); // tis_num_0
    encode_wq(&mut sqc[48..240], &p.wq);
    buf
}

pub fn decode_create_sq_out(out: &[u8]) -> Result<u32, PrmError> {
    check_cmd_out(MLX5_CMD_OP_CREATE_SQ, out, CMD_OUT_MIN_LEN)?;
    Ok(get_bits(out, 72, 24))
}

pub fn encode_modify_sq_state_in(
    sqn: u32,
    current_state: SqState,
    next_state: SqState,
) -> [u8; MODIFY_SQ_IN_LEN] {
    let mut buf = [0u8; MODIFY_SQ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_MODIFY_SQ));
    set_bits(&mut buf, 64, 4, current_state as u32);
    set_bits(&mut buf, 72, 24, sqn);
    set_bits(&mut buf[32..272], 8, 4, next_state as u32);
    buf
}

pub fn encode_destroy_sq_in(sqn: u32) -> [u8; DESTROY_OBJ_IN_LEN] {
    let mut buf = [0u8; DESTROY_OBJ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_DESTROY_SQ));
    set_bits(&mut buf, 72, 24, sqn);
    buf
}

// ---------------------------------------------------------------------------
// 7. CREATE / MODIFY / DESTROY RQT
// ---------------------------------------------------------------------------

pub fn encode_create_rqt_in(rqt_max_size: u16, rqns: &[u32]) -> Vec<u8> {
    assert!(
        rqt_max_size.is_power_of_two(),
        "rqt_max_size must be a power of two"
    );
    assert!(
        rqns.len() <= usize::from(rqt_max_size),
        "rqns.len() must not exceed rqt_max_size"
    );
    let mut buf = vec![0u8; CREATE_RQT_HEADER_LEN + rqns.len() * 4];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_RQT));
    let rqtc = &mut buf[32..];
    set_bits(rqtc, 176, 16, u32::from(rqt_max_size));
    set_bits(rqtc, 208, 16, rqns.len() as u32);
    for (i, &rqn) in rqns.iter().enumerate() {
        set_bits(rqtc, 1920 + i * 32 + 8, 24, rqn);
    }
    buf
}

pub fn decode_create_rqt_out(out: &[u8]) -> Result<u32, PrmError> {
    check_cmd_out(MLX5_CMD_OP_CREATE_RQT, out, CMD_OUT_MIN_LEN)?;
    Ok(get_bits(out, 72, 24))
}

pub fn encode_modify_rqt_in(rqtn: u32, rqns: &[u32]) -> Vec<u8> {
    let mut buf = vec![0u8; CREATE_RQT_HEADER_LEN + rqns.len() * 4];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_MODIFY_RQT));
    set_bits(&mut buf, 72, 24, rqtn);
    // rqt_bitmask.rqn_list is bit 63 of the 64-bit bitmask starting at bit 128.
    set_bits(&mut buf, 128 + 63, 1, 1);
    let rqtc = &mut buf[32..];
    set_bits(rqtc, 208, 16, rqns.len() as u32);
    for (i, &rqn) in rqns.iter().enumerate() {
        set_bits(rqtc, 1920 + i * 32 + 8, 24, rqn);
    }
    buf
}

pub fn encode_destroy_rqt_in(rqtn: u32) -> [u8; DESTROY_OBJ_IN_LEN] {
    let mut buf = [0u8; DESTROY_OBJ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_DESTROY_RQT));
    set_bits(&mut buf, 72, 24, rqtn);
    buf
}

// ---------------------------------------------------------------------------
// 8. CREATE / MODIFY / DESTROY TIR
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxHashFieldSelect {
    pub l3_prot_type: L3ProtType,
    pub l4_prot_type: L4ProtType,
    pub selected_fields: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TirDispatch {
    Direct {
        rqn: u32,
    },
    Indirect {
        rqtn: u32,
        rx_hash_fn: RxHashFn,
        rx_hash_symmetric: bool,
        toeplitz_key: [u8; 40],
        outer_hash_fields: RxHashFieldSelect,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TirLroParams {
    pub timeout_period_usecs: u16,
    /// Maximum LRO IP payload size in units of 256 bytes (e.g., 255 => 65280 B).
    pub max_ip_payload_size_units: u8,
    /// Bitmask of `TIRC_PACKET_MERGE_IPV4_LRO` / `TIRC_PACKET_MERGE_IPV6_LRO`.
    pub packet_merge_mask: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateTirParams {
    pub transport_domain: u32,
    pub dispatch: TirDispatch,
    pub lro: Option<TirLroParams>,
    pub self_lb_block: u8,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ModifyTirBitmask {
    pub self_lb_en: bool,
    pub hash: bool,
    pub packet_merge: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateTirOut {
    pub tirn: u32,
    pub icm_address: u64,
}

fn encode_tirc(tirc: &mut [u8], p: &CreateTirParams) {
    set_bits(tirc, 294, 2, u32::from(p.self_lb_block));
    set_bits(tirc, 296, 24, p.transport_domain);

    if let Some(lro) = p.lro {
        set_bits(tirc, 132, 16, u32::from(lro.timeout_period_usecs));
        set_bits(tirc, 148, 4, u32::from(lro.packet_merge_mask));
        set_bits(tirc, 152, 8, u32::from(lro.max_ip_payload_size_units));
    }

    match p.dispatch {
        TirDispatch::Direct { rqn } => {
            set_bits(tirc, 32, 4, TirDispType::Direct as u32);
            set_bits(tirc, 232, 24, rqn);
        }
        TirDispatch::Indirect {
            rqtn,
            rx_hash_fn,
            rx_hash_symmetric,
            toeplitz_key,
            outer_hash_fields,
        } => {
            set_bits(tirc, 32, 4, TirDispType::Indirect as u32);
            set_bits(tirc, 256, 1, u32::from(rx_hash_symmetric));
            set_bits(tirc, 264, 24, rqtn);
            set_bits(tirc, 288, 4, rx_hash_fn as u32);
            // rx_hash_toeplitz_key starts at bit 320 (byte 40), length 40 bytes.
            tirc[40..80].copy_from_slice(&toeplitz_key);
            // rx_hash_field_selector_outer starts at bit 640 (byte 80).
            set_bits(tirc, 640, 1, outer_hash_fields.l3_prot_type as u32);
            set_bits(tirc, 641, 1, outer_hash_fields.l4_prot_type as u32);
            set_bits(tirc, 642, 30, outer_hash_fields.selected_fields);
        }
    }
}

pub fn encode_create_tir_in(p: &CreateTirParams) -> [u8; CREATE_TIR_IN_LEN] {
    let mut buf = [0u8; CREATE_TIR_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_TIR));
    encode_tirc(&mut buf[32..272], p);
    buf
}

pub fn decode_create_tir_out(out: &[u8]) -> Result<CreateTirOut, PrmError> {
    check_cmd_out(MLX5_CMD_OP_CREATE_TIR, out, CMD_OUT_MIN_LEN)?;
    let icm_63_40 = u64::from(get_bits(out, 8, 24));
    let icm_39_32 = u64::from(get_bits(out, 64, 8));
    let tirn = get_bits(out, 72, 24);
    let icm_31_0 = u64::from(get_bits(out, 96, 32));
    let icm_address = (icm_63_40 << 40) | (icm_39_32 << 32) | icm_31_0;
    Ok(CreateTirOut { tirn, icm_address })
}

pub fn encode_modify_tir_in(
    tirn: u32,
    bitmask: ModifyTirBitmask,
    p: &CreateTirParams,
) -> [u8; MODIFY_TIR_IN_LEN] {
    let mut buf = [0u8; MODIFY_TIR_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_MODIFY_TIR));
    set_bits(&mut buf, 72, 24, tirn);
    set_bits(&mut buf, 128 + 59, 1, u32::from(bitmask.self_lb_en));
    set_bits(&mut buf, 128 + 61, 1, u32::from(bitmask.hash));
    set_bits(&mut buf, 128 + 63, 1, u32::from(bitmask.packet_merge));
    encode_tirc(&mut buf[32..272], p);
    buf
}

pub fn encode_destroy_tir_in(tirn: u32) -> [u8; DESTROY_OBJ_IN_LEN] {
    let mut buf = [0u8; DESTROY_OBJ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_DESTROY_TIR));
    set_bits(&mut buf, 72, 24, tirn);
    buf
}

// ---------------------------------------------------------------------------
// 9. CREATE / MODIFY / DESTROY TIS
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CreateTisParams {
    pub transport_domain: u32,
    pub prio: u8,
    pub pdn: u32,
    pub lag_tx_port_affinity: u8,
    pub strict_lag_tx_port_affinity: bool,
}

pub fn encode_create_tis_in(p: &CreateTisParams) -> [u8; CREATE_TIS_IN_LEN] {
    let mut buf = [0u8; CREATE_TIS_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_TIS));
    let tisc = &mut buf[32..192];
    set_bits(tisc, 0, 1, u32::from(p.strict_lag_tx_port_affinity));
    set_bits(tisc, 4, 4, u32::from(p.lag_tx_port_affinity));
    set_bits(tisc, 12, 4, u32::from(p.prio));
    set_bits(tisc, 296, 24, p.transport_domain);
    set_bits(tisc, 360, 24, p.pdn);
    buf
}

pub fn decode_create_tis_out(out: &[u8]) -> Result<u32, PrmError> {
    check_cmd_out(MLX5_CMD_OP_CREATE_TIS, out, CMD_OUT_MIN_LEN)?;
    Ok(get_bits(out, 72, 24))
}

pub fn encode_modify_tis_prio_in(tisn: u32, prio: u8) -> [u8; MODIFY_TIS_IN_LEN] {
    let mut buf = [0u8; MODIFY_TIS_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_MODIFY_TIS));
    set_bits(&mut buf, 72, 24, tisn);
    // modify_tis_bitmask.prio is bit 63 of the 64-bit bitmask at bit 128.
    set_bits(&mut buf, 128 + 63, 1, 1);
    set_bits(&mut buf[32..192], 12, 4, u32::from(prio));
    buf
}

pub fn encode_destroy_tis_in(tisn: u32) -> [u8; DESTROY_OBJ_IN_LEN] {
    let mut buf = [0u8; DESTROY_OBJ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_DESTROY_TIS));
    set_bits(&mut buf, 72, 24, tisn);
    buf
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitfield_roundtrip_aligned_and_cross_dword() {
        let mut buf = [0u8; 16];
        set_bits(&mut buf, 0, 16, 0x0904);
        assert_eq!(buf[0], 0x09);
        assert_eq!(buf[1], 0x04);
        assert_eq!(get_bits(&buf, 0, 16), 0x0904);

        // Cross-DW boundary: 12 bits starting at bit 26 (spans DW 0 and DW 1).
        set_bits(&mut buf, 26, 12, 0xabc);
        assert_eq!(get_bits(&buf, 26, 12), 0xabc);
        assert_eq!(get_bits(&buf, 0, 16), 0x0904);

        // 64-bit big-endian roundtrip.
        set_u64(&mut buf, 64, 0x0123_4567_89ab_cdef);
        assert_eq!(get_u64(&buf, 64), 0x0123_4567_89ab_cdef);
        assert_eq!(
            &buf[8..16],
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
    }

    #[test]
    fn query_hca_cap_encode_and_parse_all_groups() {
        let in_gen = encode_query_hca_cap_in(CapType::General, CapMode::Current);
        assert_eq!(
            get_bits(&in_gen, 0, 16),
            u32::from(MLX5_CMD_OP_QUERY_HCA_CAP)
        );
        assert_eq!(get_bits(&in_gen, 48, 16), 0x0001);

        let in_eth = encode_query_hca_cap_in(CapType::EthernetOffloads, CapMode::Current);
        assert_eq!(get_bits(&in_eth, 48, 16), 0x0003);

        let in_qos = encode_query_hca_cap_in(CapType::Qos, CapMode::Current);
        assert_eq!(get_bits(&in_qos, 48, 16), (0x0c << 1) | 1);

        // Build synthetic General HCA cap output.
        let mut out = vec![0u8; QUERY_HCA_CAP_OUT_LEN];
        {
            let cap = &mut out[16..];
            set_bits(cap, 200, 8, 22); // log_max_cq_sz
            set_bits(cap, 438, 2, 1); // Ethernet
            set_bits(cap, 508, 4, 1); // cqe_version = 1
            set_bits(cap, 513, 1, 1); // striding_rq
            set_bits(cap, 539, 1, 1); // qos
            set_bits(cap, 540, 1, 1); // eth_net_offloads
            set_bits(cap, 608, 1, 1); // bf
            set_bits(cap, 656, 16, 1024); // max_wqe_sz_sq
            set_bits(cap, 915, 5, 9); // log_max_rqt_size = 9 (512)
            set_bits(cap, 928, 1, 1); // ext_stride_num_range
            set_bits(cap, 1088, 2, 2); // sq_ts_format = free+rt
            set_bits(cap, 1216, 32, 1000); // 1000 MHz
            set_bits(cap, 1471, 1, 1); // cqe_compression
            set_bits(cap, 1488, 16, 128); // cqe_compression_max_num
            set_bits(cap, 0x68c, 1, 1); // wait_on_time
        }
        let mut caps = HcaCapabilities::default();
        parse_hca_cap_general(&out, &mut caps).unwrap();
        assert!(caps.striding_rq);
        assert!(caps.ext_stride_num_range);
        assert!(caps.wait_on_time);
        assert!(caps.supports_wait_on_time());
        assert_eq!(caps.max_rqt_size(), 512);
        assert_eq!(caps.max_sq_wqe_ds(), 63);
        assert!(caps.cqe_compression);
        assert_eq!(caps.cqe_compression_max_num, 128);
        assert_eq!(caps.device_frequency_mhz, 1000);

        // Synthetic Eth offloads output.
        out.fill(0);
        {
            let cap = &mut out[16..];
            set_bits(cap, 0, 1, 1); // csum_cap
            set_bits(cap, 2, 1, 1); // lro_cap
            set_bits(cap, 3, 1, 1); // lro_psh_flag
            set_bits(cap, 11, 5, 16); // max_lso_cap = 16 -> 64 KiB
            set_bits(cap, 26, 1, 1); // enhanced_multi_pkt_send_wqe
            set_bits(cap, 80, 16, 256); // lro_min_mss_size
            set_bits(cap, 384, 32, 16);
            set_bits(cap, 384 + 32, 32, 32);
        }
        parse_hca_cap_eth_offloads(&out, &mut caps).unwrap();
        assert!(caps.csum_cap);
        assert!(caps.supports_lro());
        assert!(caps.supports_tso());
        assert_eq!(caps.max_lso_bytes(), 65_536);
        assert!(caps.supports_empw());
        assert_eq!(caps.lro_min_mss_size, 256);
        assert_eq!(caps.lro_timer_supported_periods[0], 16);
        assert_eq!(caps.lro_timer_supported_periods[1], 32);

        // Synthetic QoS output.
        out.fill(0);
        {
            let cap = &mut out[16..];
            set_bits(cap, 0, 1, 1);
            set_bits(cap, 8, 1, 1);
            set_bits(cap, 64, 32, 100_000);
            set_bits(cap, 96, 32, 10);
            set_bits(cap, 144, 16, 120);
        }
        parse_hca_cap_qos(&out, &mut caps).unwrap();
        assert!(caps.packet_pacing);
        assert!(caps.nic_sq_scheduling);
        assert_eq!(caps.packet_pacing_max_rate, 100_000);
        assert_eq!(caps.packet_pacing_rate_table_size, 120);
    }

    #[test]
    fn firmware_status_error_is_surfaced_cleanly() {
        let mut out = [0u8; 16];
        set_bits(&mut out, 0, 8, 0x03); // BAD_PARAM
        set_bits(&mut out, 32, 32, 0xdead_beef);
        let err = decode_create_cq_out(&out).unwrap_err();
        assert_eq!(
            err,
            PrmError::FirmwareStatus {
                opcode: MLX5_CMD_OP_CREATE_CQ,
                status: 0x03,
                syndrome: 0xdead_beef,
            }
        );
        let io_err: io::Error = err.into();
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn create_cq_encodes_verified_umem_and_dbr_offsets() {
        let params = CreateCqParams {
            cqe_size: CqeSize::Bytes64,
            log_cq_size: 11,
            uar_page: 0x12_3456,
            eqn: 7,
            cq_umem_id: 0xaa_bbcc,
            cq_umem_offset: 0x1000,
            dbr_umem_id: 0xdd_eeff,
            dbr_umem_offset: 0x40,
            cqe_comp_en: true,
            mini_cqe_res_format: MiniCqeResFormat::CsumStridx,
            cqe_compression_layout: CqeCompLayout::Basic,
            collapsed: false,
            overrun_ignore: false,
            cq_period: 10,
            cq_max_count: 64,
        };
        let buf = encode_create_cq_in(&params);
        assert_eq!(get_bits(&buf, 0, 16), u32::from(MLX5_CMD_OP_CREATE_CQ));
        let cqc = &buf[16..80];
        assert_eq!(get_bits(cqc, 6, 1), 1); // dbr_umem_valid
        assert_eq!(get_bits(cqc, 8, 3), 0); // 64B CQE
        assert_eq!(get_bits(cqc, 17, 1), 1); // cqe_comp_en
        assert_eq!(get_bits(cqc, 18, 2), 3); // CsumStridx
        assert_eq!(get_bits(cqc, 32, 32), 0xdd_eeff); // dbr_umem_id (DW 1 of cqc)
        assert_eq!(get_bits(cqc, 99, 5), 11);
        assert_eq!(get_bits(cqc, 104, 24), 0x12_3456);
        assert_eq!(get_bits(cqc, 160, 32), 7);
        assert_eq!(get_u64(cqc, 448), 0x40);
        // Outside cqc: cq_umem_offset @ byte 80, cq_umem_id @ byte 88, valid @ byte 92
        assert_eq!(get_u64(&buf, 640), 0x1000);
        assert_eq!(get_bits(&buf, 704, 32), 0xaa_bbcc);
        assert_eq!(get_bits(&buf, 736, 1), 1);

        // Verify MODIFY_CQ moderation layout (272 B, op_mod = 0, field_select @ byte 12, cqc @ byte 16).
        let mod_buf = encode_modify_cq_moderation_in(&ModifyCqModerationParams {
            cqn: 0x05_4321,
            cq_period: 25,
            cq_max_count: 128,
            cq_period_mode: 1,
        });
        assert_eq!(mod_buf.len(), 272);
        assert_eq!(get_bits(&mod_buf, 0, 16), u32::from(MLX5_CMD_OP_MODIFY_CQ));
        assert_eq!(get_bits(&mod_buf, 48, 16), 0);
        assert_eq!(get_bits(&mod_buf, 72, 24), 0x05_4321);
        assert_eq!(
            get_bits(&mod_buf, 96, 32),
            MLX5_CQ_MODIFY_PERIOD | MLX5_CQ_MODIFY_COUNT | MLX5_CQ_MODIFY_PERIOD_MODE
        );
        let mod_cqc = &mod_buf[16..80];
        assert_eq!(get_bits(mod_cqc, 15, 2), 1);
        assert_eq!(get_bits(mod_cqc, 132, 12), 25);
        assert_eq!(get_bits(mod_cqc, 144, 16), 128);
    }

    #[test]
    fn create_rq_sq_rqt_tir_tis_roundtrip() {
        let wq = WqParams {
            wq_type: WqType::LinkedListStridingRq,
            end_padding_mode: WqEndPadMode::None,
            pdn: 0x05_4321,
            uar_page: 0x00_0042,
            log_wq_stride: 5, // 32 B (`mlx5_wqe_mprq`: 16 B next_seg + 16 B dseg)
            log_wq_sz: 8,     // 256 WQEs
            log_wq_pg_sz: 0,  // 4 KiB
            wq_umem_id: 101,
            wq_umem_offset: 0x2000,
            dbr_umem_id: 102,
            dbr_umem_offset: 0x80,
            striding: Some(StridingRqParams {
                log_stride_bytes: 8, // 256 B -> enc 2
                log_num_strides: 9,  // 512 -> enc 0
                ext_stride_num_range: false,
                two_byte_shift_en: true,
            }),
        };
        let rq_in = encode_create_rq_in(&CreateRqParams {
            cqn: 0x111,
            user_index: 5,
            counter_set_id: 2,
            ts_format: TsFormat::FreeRunning,
            scatter_fcs: false,
            vlan_strip_disable: true,
            flush_in_error_en: true,
            wq,
        });
        assert_eq!(get_bits(&rq_in, 0, 16), u32::from(MLX5_CMD_OP_CREATE_RQ));
        let rqc = &rq_in[32..272];
        assert_eq!(get_bits(rqc, 3, 1), 1); // vsd
        assert_eq!(get_bits(rqc, 13, 1), 1); // flush_in_error_en
        assert_eq!(get_bits(rqc, 72, 24), 0x111);
        let wq_slice = &rqc[48..240];
        assert_eq!(get_bits(wq_slice, 0, 4), WqType::LinkedListStridingRq as u32);
        assert_eq!(get_bits(wq_slice, 72, 24), 0x05_4321);
        assert_eq!(get_bits(wq_slice, 268, 4), 5); // log_wq_stride = 5 (32 B)
        assert_eq!(get_bits(wq_slice, 288, 1), 1);
        assert_eq!(get_bits(wq_slice, 289, 1), 1);
        assert_eq!(get_bits(wq_slice, 308, 4), 0); // 9 - 9
        assert_eq!(get_bits(wq_slice, 312, 1), 1); // two_byte_shift_en
        assert_eq!(get_bits(wq_slice, 317, 3), 2); // 8 - 6
        assert_eq!(get_bits(wq_slice, 320, 32), 102);
        assert_eq!(get_bits(wq_slice, 352, 32), 101);
        assert_eq!(get_u64(wq_slice, 384), 0x2000);

        let sq_in = encode_create_sq_in(&CreateSqParams {
            cqn: 0x222,
            tisn: 0x333,
            user_index: 1,
            min_wqe_inline_mode: InlineMode::L2,
            allow_multi_pkt_send_wqe: true,
            allow_swp: false,
            flush_in_error_en: true,
            ts_format: TsFormat::FreeRunning,
            packet_pacing_rate_limit_index: 0,
            wq: WqParams {
                wq_type: WqType::Cyclic,
                striding: None,
                log_wq_stride: 6, // 64 B WQEBB
                ..wq
            },
        });
        let sqc = &sq_in[32..272];
        assert_eq!(get_bits(sqc, 4, 1), 1); // allow_multi_pkt_send_wqe
        assert_eq!(get_bits(sqc, 5, 3), InlineMode::L2 as u32);
        assert_eq!(get_bits(sqc, 72, 24), 0x222);
        assert_eq!(get_bits(sqc, 256, 16), 1); // tis_lst_sz
        assert_eq!(get_bits(sqc, 360, 24), 0x333);

        let rqt_in = encode_create_rqt_in(4, &[0x10, 0x11, 0x12, 0x13]);
        assert_eq!(rqt_in.len(), CREATE_RQT_HEADER_LEN + 16);
        assert_eq!(get_bits(&rqt_in[32..], 176, 16), 4);
        assert_eq!(get_bits(&rqt_in[32..], 208, 16), 4);
        assert_eq!(get_bits(&rqt_in[32..], 1920 + 2 * 32 + 8, 24), 0x12);

        let tir_in = encode_create_tir_in(&CreateTirParams {
            transport_domain: 0x77,
            dispatch: TirDispatch::Indirect {
                rqtn: 0x88,
                rx_hash_fn: RxHashFn::Toeplitz,
                rx_hash_symmetric: false,
                toeplitz_key: crate::DEFAULT_RSS_KEY,
                outer_hash_fields: RxHashFieldSelect {
                    l3_prot_type: L3ProtType::Ipv4,
                    l4_prot_type: L4ProtType::Tcp,
                    selected_fields: HASH_FIELD_SEL_4TUPLE,
                },
            },
            lro: Some(TirLroParams {
                timeout_period_usecs: 32,
                max_ip_payload_size_units: 255,
                packet_merge_mask: TIRC_PACKET_MERGE_IPV4_LRO as u8,
            }),
            self_lb_block: TIRC_SELF_LB_BLOCK_UC as u8,
        });
        let tirc = &tir_in[32..272];
        assert_eq!(get_bits(tirc, 32, 4), TirDispType::Indirect as u32);
        assert_eq!(get_bits(tirc, 132, 16), 32);
        assert_eq!(get_bits(tirc, 148, 4), 1);
        assert_eq!(get_bits(tirc, 152, 8), 255);
        assert_eq!(get_bits(tirc, 264, 24), 0x88);
        assert_eq!(get_bits(tirc, 288, 4), RxHashFn::Toeplitz as u32);
        assert_eq!(get_bits(tirc, 296, 24), 0x77);
        assert_eq!(&tirc[40..80], &crate::DEFAULT_RSS_KEY);
        assert_eq!(get_bits(tirc, 642, 30), HASH_FIELD_SEL_4TUPLE);

        // Verify TIR ICM address decoding across its 3 split bitfields.
        let mut tir_out = [0u8; 16];
        set_bits(&mut tir_out, 8, 24, 0x12_3456);
        set_bits(&mut tir_out, 64, 8, 0x78);
        set_bits(&mut tir_out, 72, 24, 0xab_cdef);
        set_bits(&mut tir_out, 96, 32, 0x90ab_cdef);
        let decoded = decode_create_tir_out(&tir_out).unwrap();
        assert_eq!(decoded.tirn, 0xab_cdef);
        assert_eq!(decoded.icm_address, 0x1234_5678_90ab_cdef);

        // Verify NIC vport permanent MAC & inline mode decoding.
        let mut vport_out = vec![0u8; QUERY_NIC_VPORT_CONTEXT_OUT_LEN];
        set_bits(&mut vport_out[16..], 5, 3, InlineMode::L2 as u32);
        set_bits(&mut vport_out[16..], 304, 16, 1500);
        set_bits(&mut vport_out[16..], 1952 + 16, 16, 0x0c42);
        set_bits(&mut vport_out[16..], 1952 + 32, 32, 0xa1b2_c3d4);
        let vctx = decode_query_nic_vport_context_out(&vport_out).unwrap();
        assert_eq!(vctx.min_wqe_inline_mode, InlineMode::L2);
        assert_eq!(vctx.mtu, 1500);
        assert_eq!(vctx.permanent_mac, [0x0c, 0x42, 0xa1, 0xb2, 0xc3, 0xd4]);
    }
}
