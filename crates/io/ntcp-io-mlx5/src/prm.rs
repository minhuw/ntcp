//! Pure-Rust ConnectX PRM big-endian bitfield codecs and DevX mailbox builders/parsers.
//! Bit 0 is MSB of byte 0 in a big-endian 32-bit dword stream (`mlx5_ifc.h` / DPDK `common/mlx5`).

use std::{fmt, io};

// PRM Command Opcodes
pub const MLX5_CMD_OP_QUERY_HCA_CAP: u16 = 0x0100;
pub const MLX5_CMD_OP_CREATE_CQ: u16 = 0x0400;
pub const MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT: u16 = 0x0754;
pub const MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN: u16 = 0x0816;
pub const MLX5_CMD_OP_CREATE_TIR: u16 = 0x0900;
pub const MLX5_CMD_OP_CREATE_SQ: u16 = 0x0904;
pub const MLX5_CMD_OP_MODIFY_SQ: u16 = 0x0905;
pub const MLX5_CMD_OP_CREATE_RQ: u16 = 0x0908;
pub const MLX5_CMD_OP_MODIFY_RQ: u16 = 0x0909;
pub const MLX5_CMD_OP_CREATE_TIS: u16 = 0x0912;
pub const MLX5_CMD_OP_CREATE_RQT: u16 = 0x0916;
pub const MLX5_CMD_OP_MODIFY_RQT: u16 = 0x0917;

// Mailbox Byte Sizes
pub const CMD_OUT_MIN_LEN: usize = 16;
pub const QUERY_HCA_CAP_IN_LEN: usize = 16;
pub const QUERY_HCA_CAP_OUT_LEN: usize = 4112;
pub const QUERY_NIC_VPORT_CONTEXT_IN_LEN: usize = 16;
pub const QUERY_NIC_VPORT_CONTEXT_OUT_LEN: usize = 272;
pub const ALLOC_TD_IN_LEN: usize = 16;
pub const ALLOC_TD_OUT_LEN: usize = 16;
pub const CREATE_CQ_IN_LEN: usize = 272;
pub const CREATE_RQ_IN_LEN: usize = 272;
pub const MODIFY_RQ_IN_LEN: usize = 272;
pub const CREATE_SQ_IN_LEN: usize = 272;
pub const MODIFY_SQ_IN_LEN: usize = 272;
pub const CREATE_RQT_HEADER_LEN: usize = 272;
pub const CREATE_TIR_IN_LEN: usize = 272;
pub const CREATE_TIS_IN_LEN: usize = 192;

// Striding RQ PRM encoding bases (Linux `device.h`).
pub const MLX5_MPWQE_LOG_STRIDE_SZ_BASE: u8 = 6;
pub const MLX5_MPWQE_LOG_NUM_STRIDES_BASE: u8 = 9;
pub const MLX5_MPWQE_LOG_NUM_STRIDES_EXT_BASE: u8 = 3;

/// Error returned when parsing a PRM command output mailbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrmError {
    BufferTooShort { expected: usize, actual: usize },
    FirmwareStatus { opcode: u16, status: u8, syndrome: u32 },
}

impl fmt::Display for PrmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort { expected, actual } => {
                write!(f, "PRM mailbox too short: expected >= {expected} bytes, got {actual}")
            }
            Self::FirmwareStatus { opcode, status, syndrome } => write!(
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
                0x03 => io::ErrorKind::InvalidInput,
                0x04 => io::ErrorKind::Unsupported,
                0x05 => io::ErrorKind::OutOfMemory,
                _ => io::ErrorKind::Other,
            },
        };
        io::Error::new(kind, err)
    }
}

/// Read `bit_sz` bits (1..=32) at big-endian bit offset `bit_off` (may span a 32-bit dword).
#[inline]
pub fn get_bits(buf: &[u8], bit_off: usize, bit_sz: usize) -> u32 {
    assert!((1..=32).contains(&bit_sz), "bit_sz must be in 1..=32");
    assert!(
        bit_off + bit_sz <= buf.len() * 8,
        "PRM get_bits out of bounds: bit {bit_off}..{} > {} bits",
        bit_off + bit_sz,
        buf.len() * 8
    );
    let (dw_idx, in_dw) = (bit_off / 32, bit_off & 31);
    let mask = if bit_sz == 32 { u32::MAX } else { (1u32 << bit_sz) - 1 };
    if in_dw + bit_sz <= 32 {
        let b = dw_idx * 4;
        let dw = u32::from_be_bytes([buf[b], buf[b + 1], buf[b + 2], buf[b + 3]]);
        (dw >> (32 - bit_sz - in_dw)) & mask
    } else {
        let first = 32 - in_dw;
        let second = bit_sz - first;
        (get_bits(buf, bit_off, first) << second) | get_bits(buf, bit_off + first, second)
    }
}

/// Write `bit_sz` bits (1..=32) of `value` at big-endian bit offset `bit_off`.
#[inline]
pub fn set_bits(buf: &mut [u8], bit_off: usize, bit_sz: usize, value: u32) {
    assert!((1..=32).contains(&bit_sz), "bit_sz must be in 1..=32");
    assert!(
        bit_off + bit_sz <= buf.len() * 8,
        "PRM set_bits out of bounds: bit {bit_off}..{} > {} bits",
        bit_off + bit_sz,
        buf.len() * 8
    );
    let (dw_idx, in_dw) = (bit_off / 32, bit_off & 31);
    let mask = if bit_sz == 32 { u32::MAX } else { (1u32 << bit_sz) - 1 };
    if in_dw + bit_sz <= 32 {
        let b = dw_idx * 4;
        let mut dw = u32::from_be_bytes([buf[b], buf[b + 1], buf[b + 2], buf[b + 3]]);
        let shift = 32 - bit_sz - in_dw;
        dw = (dw & !(mask << shift)) | ((value & mask) << shift);
        buf[b..b + 4].copy_from_slice(&dw.to_be_bytes());
    } else {
        let first = 32 - in_dw;
        let second = bit_sz - first;
        set_bits(buf, bit_off, first, (value >> second) & ((1u32 << first) - 1));
        set_bits(buf, bit_off + first, second, value & ((1u32 << second) - 1));
    }
}

#[cfg(test)]
#[inline]
pub fn get_u64(buf: &[u8], bit_off: usize) -> u64 {
    assert!(bit_off.is_multiple_of(8), "get_u64 requires byte alignment");
    let b = bit_off / 8;
    u64::from_be_bytes(buf[b..b + 8].try_into().unwrap())
}

#[inline]
pub fn set_u64(buf: &mut [u8], bit_off: usize, value: u64) {
    assert!(bit_off.is_multiple_of(8), "set_u64 requires byte alignment");
    let b = bit_off / 8;
    buf[b..b + 8].copy_from_slice(&value.to_be_bytes());
}

macro_rules! prm_set {
    ($buf:expr, $( ($off:expr, $sz:expr, $val:expr) ),* $(,)?) => {
        $( set_bits($buf, $off, $sz, $val); )*
    };
}

macro_rules! prm_read {
    ($buf:expr, $dst:expr, $( $field:ident : $ty:tt @ ($off:expr, $sz:expr) ),* $(,)?) => {
        $( $dst.$field = prm_read!(@conv $buf, $off, $sz, $ty); )*
    };
    (@conv $buf:expr, $off:expr, $sz:expr, bool) => { get_bits($buf, $off, $sz) != 0 };
    (@conv $buf:expr, $off:expr, $sz:expr, u8) => { get_bits($buf, $off, $sz) as u8 };
    (@conv $buf:expr, $off:expr, $sz:expr, u16) => { get_bits($buf, $off, $sz) as u16 };
    (@conv $buf:expr, $off:expr, $sz:expr, u32) => { get_bits($buf, $off, $sz) };
}

/// Validate PRM output header (`status` at 0..8, `syndrome` at 32..64) and minimum length.
#[inline]
pub fn check_cmd_out(opcode: u16, out: &[u8], min_len: usize) -> Result<(), PrmError> {
    let required = min_len.max(CMD_OUT_MIN_LEN);
    if out.len() < required {
        return Err(PrmError::BufferTooShort { expected: required, actual: out.len() });
    }
    let status = get_bits(out, 0, 8) as u8;
    if status != 0 {
        return Err(PrmError::FirmwareStatus { opcode, status, syndrome: get_bits(out, 32, 32) });
    }
    Ok(())
}

#[inline]
fn decode_obj_id(opcode: u16, out: &[u8], min_len: usize) -> Result<u32, PrmError> {
    check_cmd_out(opcode, out, min_len)?;
    Ok(get_bits(out, 72, 24))
}

// PRM Enums & Constants

#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapType { General = 0x00, EthernetOffloads = 0x01, Qos = 0x0c }

#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapMode { Current = 1 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WqType { Cyclic = 1, LinkedListStridingRq = 2 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WqEndPadMode { None = 0 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqState { Rst = 0, Rdy = 1, Err = 3 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RqState { Rst = 0, Rdy = 1, Err = 3 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CqeSize { #[default] Bytes64 = 0, Bytes128 = 1 }

impl CqeSize {
    #[inline]
    pub const fn bytes(self) -> usize {
        match self { Self::Bytes64 => 64, Self::Bytes128 => 128 }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MiniCqeResFormat { #[default] Hash = 0, CsumStridx = 3 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CqeCompLayout { #[default] Basic = 0 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InlineMode { #[default] None = 0, L2 = 1, Ip = 2, TcpUdp = 3 }

impl InlineMode {
    pub fn from_raw(v: u32) -> Self {
        match v { 1 => Self::L2, 2 => Self::Ip, 3 => Self::TcpUdp, _ => Self::None }
    }

    pub const fn min_inline_bytes(self) -> usize {
        match self { Self::None => 0, Self::L2 => 18, Self::Ip => 38, Self::TcpUdp => 58 }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TsFormat { #[default] FreeRunning = 0 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TirDispType { Direct = 0, Indirect = 1 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RxHashFn { #[default] None = 0, Toeplitz = 2 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L3ProtType { #[default] Ipv4 = 0 }

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum L4ProtType { #[default] Tcp = 0 }

pub const HASH_FIELD_SEL_SRC_IP: u32 = 1 << 0;
pub const HASH_FIELD_SEL_DST_IP: u32 = 1 << 1;
pub const HASH_FIELD_SEL_L4_SPORT: u32 = 1 << 2;
pub const HASH_FIELD_SEL_L4_DPORT: u32 = 1 << 3;
pub const HASH_FIELD_SEL_4TUPLE: u32 = HASH_FIELD_SEL_SRC_IP
    | HASH_FIELD_SEL_DST_IP
    | HASH_FIELD_SEL_L4_SPORT
    | HASH_FIELD_SEL_L4_DPORT;
pub const TIRC_PACKET_MERGE_IPV4_LRO: u32 = 1 << 0;

// 1. QUERY_HCA_CAP & HcaCapabilities

/// Aggregated capabilities queried from `QUERY_HCA_CAP` (general, eth offloads, QoS).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HcaCapabilities {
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
    pub wait_on_time: bool,
    // Ethernet Offloads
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
    // QoS
    pub packet_pacing: bool,
    pub nic_sq_scheduling: bool,
    pub packet_pacing_max_rate: u32,
    pub packet_pacing_min_rate: u32,
    pub packet_pacing_rate_table_size: u16,
}

impl HcaCapabilities {
    pub fn supports_empw(&self) -> bool { self.enhanced_multi_pkt_send_wqe }
    pub fn supports_tso(&self) -> bool { self.max_lso_cap > 0 }
    pub fn supports_lro(&self) -> bool { self.lro_cap }
    pub fn supports_striding_rq(&self) -> bool { self.striding_rq }
    pub fn supports_wait_on_time(&self) -> bool { self.wait_on_time }
    pub fn supports_sq_rt_timestamp(&self) -> bool { matches!(self.sq_ts_format, 1 | 2) }
    pub fn supports_rq_rt_timestamp(&self) -> bool { matches!(self.rq_ts_format, 1 | 2) }

    pub fn max_lso_bytes(&self) -> usize {
        if self.max_lso_cap == 0 { 0 } else { 1usize.checked_shl(u32::from(self.max_lso_cap)).unwrap_or(0) }
    }

    pub fn max_rqt_size(&self) -> usize {
        if self.log_max_rqt_size == 0 { 0 } else { 1usize << self.log_max_rqt_size }
    }

    pub fn max_sq_wqe_ds(&self) -> usize {
        if self.max_wqe_sz_sq == 0 {
            crate::wqe::MAX_WQE_DS
        } else {
            (usize::from(self.max_wqe_sz_sq) / crate::wqe::DS_SIZE).min(crate::wqe::MAX_WQE_DS)
        }
    }

    pub fn default_cqe_size(&self) -> CqeSize {
        if self.cqe_128_always { CqeSize::Bytes128 } else { CqeSize::Bytes64 }
    }
}

pub fn encode_query_hca_cap_in(cap_type: CapType, mode: CapMode) -> [u8; QUERY_HCA_CAP_IN_LEN] {
    let mut buf = [0u8; QUERY_HCA_CAP_IN_LEN];
    let op_mod = ((cap_type as u16) << 1) | (mode as u16);
    prm_set!(&mut buf, (0, 16, u32::from(MLX5_CMD_OP_QUERY_HCA_CAP)), (48, 16, u32::from(op_mod)));
    buf
}

pub fn parse_hca_cap_general(out: &[u8], caps: &mut HcaCapabilities) -> Result<(), PrmError> {
    check_cmd_out(MLX5_CMD_OP_QUERY_HCA_CAP, out, 16 + 256)?;
    prm_read!(&out[16..], caps,
        hca_cap_2: bool @ (32, 1),
        log_max_cq_sz: u8 @ (200, 8),
        log_max_cq: u8 @ (219, 5),
        nic_flow_table: bool @ (422, 1),
        port_type: u8 @ (438, 2),
        cqe_version: u8 @ (508, 4),
        striding_rq: bool @ (513, 1),
        qos: bool @ (539, 1),
        eth_net_offloads: bool @ (540, 1),
        uar_4k: bool @ (576, 1),
        bf: bool @ (608, 1),
        log_bf_reg_size: u8 @ (619, 5),
        max_wqe_sz_sq: u16 @ (656, 16),
        max_wqe_sz_rq: u16 @ (688, 16),
        log_max_rq: u8 @ (867, 5),
        log_max_sq: u8 @ (875, 5),
        log_max_tir: u8 @ (883, 5),
        log_max_tis: u8 @ (891, 5),
        log_max_rqt: u8 @ (907, 5),
        log_max_rqt_size: u8 @ (915, 5),
        ext_stride_num_range: bool @ (928, 1),
        log_max_stride_sz_rq: u8 @ (931, 5),
        log_min_stride_sz_rq: u8 @ (939, 5),
        log_max_wq_sz: u8 @ (987, 5),
        sq_ts_format: u8 @ (1088, 2),
        rq_ts_format: u8 @ (1090, 2),
        log_uar_page_sz: u16 @ (1168, 16),
        device_frequency_mhz: u32 @ (1216, 32),
        device_frequency_khz: u32 @ (1248, 32),
        num_of_uars_per_page: u32 @ (1312, 32),
        enhanced_cqe_compression: bool @ (1456, 1),
        mini_cqe_resp_stride_index: bool @ (1468, 1),
        cqe_128_always: bool @ (1469, 1),
        cqe_compression_128: bool @ (1470, 1),
        cqe_compression: bool @ (1471, 1),
        cqe_compression_max_num: u16 @ (1488, 16),
        sw_owner_id: bool @ (1566, 1),
        wait_on_time: bool @ (0x68c, 1),
    );
    Ok(())
}

pub fn parse_hca_cap_eth_offloads(out: &[u8], caps: &mut HcaCapabilities) -> Result<(), PrmError> {
    check_cmd_out(MLX5_CMD_OP_QUERY_HCA_CAP, out, 16 + 256)?;
    let cap = &out[16..];
    prm_read!(cap, caps,
        csum_cap: bool @ (0, 1),
        vlan_cap: bool @ (1, 1),
        lro_cap: bool @ (2, 1),
        lro_psh_flag: bool @ (3, 1),
        lro_time_stamp: bool @ (4, 1),
        self_lb_en_modifiable: bool @ (8, 1),
        max_lso_cap: u8 @ (11, 5),
        multi_pkt_send_wqe: u8 @ (16, 2),
        wqe_inline_mode: u8 @ (18, 2),
        rss_ind_tbl_cap: u8 @ (20, 4),
        scatter_fcs: bool @ (25, 1),
        enhanced_multi_pkt_send_wqe: bool @ (26, 1),
        swp: bool @ (32, 1),
        swp_csum: bool @ (33, 1),
        swp_lso: bool @ (34, 1),
        cqe_checksum_full: bool @ (35, 1),
        lro_min_mss_size: u16 @ (80, 16),
    );
    for (i, slot) in caps.lro_timer_supported_periods.iter_mut().enumerate() {
        *slot = get_bits(cap, 384 + i * 32, 32);
    }
    Ok(())
}

pub fn parse_hca_cap_qos(out: &[u8], caps: &mut HcaCapabilities) -> Result<(), PrmError> {
    check_cmd_out(MLX5_CMD_OP_QUERY_HCA_CAP, out, 16 + 256)?;
    prm_read!(&out[16..], caps,
        packet_pacing: bool @ (0, 1),
        nic_sq_scheduling: bool @ (8, 1),
        packet_pacing_max_rate: u32 @ (64, 32),
        packet_pacing_min_rate: u32 @ (96, 32),
        packet_pacing_rate_table_size: u16 @ (144, 16),
    );
    Ok(())
}

// 2. ALLOC TRANSPORT DOMAIN

pub fn encode_alloc_transport_domain_in() -> [u8; ALLOC_TD_IN_LEN] {
    let mut buf = [0u8; ALLOC_TD_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN));
    buf
}

pub fn decode_alloc_transport_domain_out(out: &[u8]) -> Result<u32, PrmError> {
    decode_obj_id(MLX5_CMD_OP_ALLOC_TRANSPORT_DOMAIN, out, ALLOC_TD_OUT_LEN)
}

// 3. QUERY_NIC_VPORT_CONTEXT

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
    prm_set!(&mut buf,
        (0, 16, u32::from(MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT)),
        (64, 1, u32::from(other_vport)),
        (80, 16, u32::from(vport_number)),
    );
    buf
}

pub fn decode_query_nic_vport_context_out(out: &[u8]) -> Result<NicVportContext, PrmError> {
    check_cmd_out(MLX5_CMD_OP_QUERY_NIC_VPORT_CONTEXT, out, QUERY_NIC_VPORT_CONTEXT_OUT_LEN)?;
    let ctx = &out[16..];
    let hi = (get_bits(ctx, 1952 + 16, 16) as u16).to_be_bytes();
    let lo = get_bits(ctx, 1952 + 32, 32).to_be_bytes();
    Ok(NicVportContext {
        min_wqe_inline_mode: InlineMode::from_raw(get_bits(ctx, 5, 3)),
        disable_mc_local_lb: get_bits(ctx, 29, 1) != 0,
        disable_uc_local_lb: get_bits(ctx, 30, 1) != 0,
        mtu: get_bits(ctx, 304, 16) as u16,
        permanent_mac: [hi[0], hi[1], lo[0], lo[1], lo[2], lo[3]],
        promisc_uc: get_bits(ctx, 1920, 1) != 0,
        promisc_mc: get_bits(ctx, 1921, 1) != 0,
        promisc_all: get_bits(ctx, 1922, 1) != 0,
    })
}

// 4. CREATE CQ

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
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

pub fn encode_create_cq_in(p: &CreateCqParams) -> [u8; CREATE_CQ_IN_LEN] {
    let mut buf = [0u8; CREATE_CQ_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_CQ));
    let cqc = &mut buf[16..80];
    prm_set!(cqc,
        (6, 1, 1), // dbr_umem_valid
        (8, 3, p.cqe_size as u32),
        (11, 1, u32::from(p.collapsed)),
        (14, 1, u32::from(p.overrun_ignore)),
        (17, 1, u32::from(p.cqe_comp_en)),
        (18, 2, p.mini_cqe_res_format as u32),
        (30, 2, p.cqe_compression_layout as u32),
        (32, 32, p.dbr_umem_id),
        (99, 5, u32::from(p.log_cq_size)),
        (104, 24, p.uar_page),
        (132, 12, u32::from(p.cq_period)),
        (144, 16, u32::from(p.cq_max_count)),
        (160, 32, p.eqn),
    );
    set_u64(cqc, 448, p.dbr_umem_offset);
    set_u64(&mut buf, 640, p.cq_umem_offset);
    prm_set!(&mut buf, (704, 32, p.cq_umem_id), (736, 1, 1));
    buf
}

pub fn decode_create_cq_out(out: &[u8]) -> Result<u32, PrmError> {
    decode_obj_id(MLX5_CMD_OP_CREATE_CQ, out, CMD_OUT_MIN_LEN)
}

// Shared `wq` sub-context (embedded in `rqc` and `sqc`)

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StridingRqParams {
    pub log_stride_bytes: u8,
    pub log_num_strides: u8,
    pub ext_stride_num_range: bool,
    pub two_byte_shift_en: bool,
}

fn encode_wq(wq: &mut [u8], p: &WqParams) {
    prm_set!(wq,
        (0, 4, p.wq_type as u32),
        (5, 2, p.end_padding_mode as u32),
        (72, 24, p.pdn),
        (104, 24, p.uar_page),
        (268, 4, u32::from(p.log_wq_stride)),
        (275, 5, u32::from(p.log_wq_pg_sz)),
        (283, 5, u32::from(p.log_wq_sz)),
        (288, 1, 1), // dbr_umem_valid
        (289, 1, 1), // wq_umem_valid
        (320, 32, p.dbr_umem_id),
        (352, 32, p.wq_umem_id),
    );
    set_u64(wq, 128, p.dbr_umem_offset);
    set_u64(wq, 384, p.wq_umem_offset);
    if let Some(s) = p.striding {
        let num_base = if s.ext_stride_num_range {
            MLX5_MPWQE_LOG_NUM_STRIDES_EXT_BASE
        } else {
            MLX5_MPWQE_LOG_NUM_STRIDES_BASE
        };
        let encoded_num = s.log_num_strides.checked_sub(num_base).expect("log_num_strides below PRM base");
        let encoded_sz = s.log_stride_bytes.checked_sub(MLX5_MPWQE_LOG_STRIDE_SZ_BASE).expect("log_stride_bytes below PRM base 6");
        prm_set!(wq, (308, 4, u32::from(encoded_num)), (312, 1, u32::from(s.two_byte_shift_en)), (317, 3, u32::from(encoded_sz)));
    }
}

fn encode_modify_wq_state_in<const N: usize>(opcode: u16, qn: u32, cur: u32, next: u32) -> [u8; N] {
    let mut buf = [0u8; N];
    prm_set!(&mut buf, (0, 16, u32::from(opcode)), (64, 4, cur), (72, 24, qn));
    set_bits(&mut buf[32..], 8, 4, next);
    buf
}

// 5. CREATE / MODIFY RQ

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
    prm_set!(rqc,
        (2, 1, u32::from(p.scatter_fcs)),
        (3, 1, u32::from(p.vlan_strip_disable)),
        (4, 4, 0), // MEMORY_RQ_INLINE
        (8, 4, RqState::Rst as u32),
        (13, 1, u32::from(p.flush_in_error_en)),
        (26, 2, p.ts_format as u32),
        (40, 24, p.user_index),
        (72, 24, p.cqn),
        (96, 8, u32::from(p.counter_set_id)),
    );
    encode_wq(&mut rqc[48..240], &p.wq);
    buf
}

pub fn decode_create_rq_out(out: &[u8]) -> Result<u32, PrmError> {
    decode_obj_id(MLX5_CMD_OP_CREATE_RQ, out, CMD_OUT_MIN_LEN)
}

pub fn encode_modify_rq_state_in(rqn: u32, cur: RqState, next: RqState) -> [u8; MODIFY_RQ_IN_LEN] {
    encode_modify_wq_state_in(MLX5_CMD_OP_MODIFY_RQ, rqn, cur as u32, next as u32)
}

// 6. CREATE / MODIFY SQ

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
    prm_set!(sqc,
        (3, 1, u32::from(p.flush_in_error_en)),
        (4, 1, u32::from(p.allow_multi_pkt_send_wqe)),
        (5, 3, p.min_wqe_inline_mode as u32),
        (8, 4, SqState::Rst as u32),
        (13, 1, u32::from(p.allow_swp)),
        (26, 2, p.ts_format as u32),
        (40, 24, p.user_index),
        (72, 24, p.cqn),
        (240, 16, u32::from(p.packet_pacing_rate_limit_index)),
        (256, 16, 1), // tis_lst_sz
        (360, 24, p.tisn),
    );
    encode_wq(&mut sqc[48..240], &p.wq);
    buf
}

pub fn decode_create_sq_out(out: &[u8]) -> Result<u32, PrmError> {
    decode_obj_id(MLX5_CMD_OP_CREATE_SQ, out, CMD_OUT_MIN_LEN)
}

pub fn encode_modify_sq_state_in(sqn: u32, cur: SqState, next: SqState) -> [u8; MODIFY_SQ_IN_LEN] {
    encode_modify_wq_state_in(MLX5_CMD_OP_MODIFY_SQ, sqn, cur as u32, next as u32)
}

// 7. CREATE / MODIFY RQT

fn write_rqt_rqns(rqtc: &mut [u8], rqns: &[u32]) {
    set_bits(rqtc, 208, 16, rqns.len() as u32);
    for (i, &rqn) in rqns.iter().enumerate() {
        set_bits(rqtc, 1920 + i * 32 + 8, 24, rqn);
    }
}

pub fn encode_create_rqt_in(rqt_max_size: u16, rqns: &[u32]) -> Vec<u8> {
    assert!(rqt_max_size.is_power_of_two(), "rqt_max_size must be a power of two");
    assert!(rqns.len() <= usize::from(rqt_max_size), "rqns.len() must not exceed rqt_max_size");
    let mut buf = vec![0u8; CREATE_RQT_HEADER_LEN + rqns.len() * 4];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_RQT));
    let rqtc = &mut buf[32..];
    set_bits(rqtc, 176, 16, u32::from(rqt_max_size));
    write_rqt_rqns(rqtc, rqns);
    buf
}

pub fn decode_create_rqt_out(out: &[u8]) -> Result<u32, PrmError> {
    decode_obj_id(MLX5_CMD_OP_CREATE_RQT, out, CMD_OUT_MIN_LEN)
}

pub fn encode_modify_rqt_in(rqtn: u32, rqns: &[u32]) -> Vec<u8> {
    let mut buf = vec![0u8; CREATE_RQT_HEADER_LEN + rqns.len() * 4];
    prm_set!(&mut buf, (0, 16, u32::from(MLX5_CMD_OP_MODIFY_RQT)), (72, 24, rqtn), (128 + 63, 1, 1));
    write_rqt_rqns(&mut buf[32..], rqns);
    buf
}

// 8. CREATE TIR

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxHashFieldSelect {
    pub l3_prot_type: L3ProtType,
    pub l4_prot_type: L4ProtType,
    pub selected_fields: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TirDispatch {
    Direct { rqn: u32 },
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
    pub max_ip_payload_size_units: u8,
    pub packet_merge_mask: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateTirParams {
    pub transport_domain: u32,
    pub dispatch: TirDispatch,
    pub lro: Option<TirLroParams>,
    pub self_lb_block: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreateTirOut {
    pub tirn: u32,
    pub icm_address: u64,
}

pub fn encode_create_tir_in(p: &CreateTirParams) -> [u8; CREATE_TIR_IN_LEN] {
    let mut buf = [0u8; CREATE_TIR_IN_LEN];
    set_bits(&mut buf, 0, 16, u32::from(MLX5_CMD_OP_CREATE_TIR));
    let tirc = &mut buf[32..272];
    prm_set!(tirc, (294, 2, u32::from(p.self_lb_block)), (296, 24, p.transport_domain));
    if let Some(lro) = p.lro {
        prm_set!(tirc,
            (132, 16, u32::from(lro.timeout_period_usecs)),
            (148, 4, u32::from(lro.packet_merge_mask)),
            (152, 8, u32::from(lro.max_ip_payload_size_units)),
        );
    }
    match p.dispatch {
        TirDispatch::Direct { rqn } => {
            prm_set!(tirc, (32, 4, TirDispType::Direct as u32), (232, 24, rqn));
        }
        TirDispatch::Indirect { rqtn, rx_hash_fn, rx_hash_symmetric, toeplitz_key, outer_hash_fields } => {
            prm_set!(tirc,
                (32, 4, TirDispType::Indirect as u32),
                (256, 1, u32::from(rx_hash_symmetric)),
                (264, 24, rqtn),
                (288, 4, rx_hash_fn as u32),
                (640, 1, outer_hash_fields.l3_prot_type as u32),
                (641, 1, outer_hash_fields.l4_prot_type as u32),
                (642, 30, outer_hash_fields.selected_fields),
            );
            tirc[40..80].copy_from_slice(&toeplitz_key);
        }
    }
    buf
}

pub fn decode_create_tir_out(out: &[u8]) -> Result<CreateTirOut, PrmError> {
    check_cmd_out(MLX5_CMD_OP_CREATE_TIR, out, CMD_OUT_MIN_LEN)?;
    let icm_address = (u64::from(get_bits(out, 8, 24)) << 40)
        | (u64::from(get_bits(out, 64, 8)) << 32)
        | u64::from(get_bits(out, 96, 32));
    Ok(CreateTirOut { tirn: get_bits(out, 72, 24), icm_address })
}

// 9. CREATE TIS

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
    prm_set!(&mut buf[32..192],
        (0, 1, u32::from(p.strict_lag_tx_port_affinity)),
        (4, 4, u32::from(p.lag_tx_port_affinity)),
        (12, 4, u32::from(p.prio)),
        (296, 24, p.transport_domain),
        (360, 24, p.pdn),
    );
    buf
}

pub fn decode_create_tis_out(out: &[u8]) -> Result<u32, PrmError> {
    decode_obj_id(MLX5_CMD_OP_CREATE_TIS, out, CMD_OUT_MIN_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_bits(buf: &[u8], expected: &[(usize, usize, u32)]) {
        for &(off, sz, val) in expected {
            assert_eq!(get_bits(buf, off, sz), val, "mismatch at bit {off} (sz={sz})");
        }
    }

    #[test]
    fn bitfield_roundtrip_aligned_and_cross_dword() {
        let mut buf = [0u8; 16];
        prm_set!(&mut buf, (0, 16, 0x0904), (26, 12, 0xabc));
        assert_eq!(&buf[0..2], &[0x09, 0x04]);
        assert_bits(&buf, &[(0, 16, 0x0904), (26, 12, 0xabc)]);
        set_u64(&mut buf, 64, 0x0123_4567_89ab_cdef);
        assert_eq!(get_u64(&buf, 64), 0x0123_4567_89ab_cdef);
        assert_eq!(&buf[8..16], &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    }

    #[test]
    fn query_hca_cap_encode_and_parse_all_groups() {
        for (ty, op_mod) in [
            (CapType::General, 0x0001u32),
            (CapType::EthernetOffloads, 0x0003),
            (CapType::Qos, (0x0c << 1) | 1),
        ] {
            let cmd = encode_query_hca_cap_in(ty, CapMode::Current);
            assert_bits(&cmd, &[(0, 16, u32::from(MLX5_CMD_OP_QUERY_HCA_CAP)), (48, 16, op_mod)]);
        }

        let mut out = vec![0u8; QUERY_HCA_CAP_OUT_LEN];
        let mut caps = HcaCapabilities::default();
        prm_set!(&mut out[16..],
            (200, 8, 22), (438, 2, 1), (508, 4, 1), (513, 1, 1), (539, 1, 1), (540, 1, 1),
            (608, 1, 1), (656, 16, 1024), (915, 5, 9), (928, 1, 1), (1088, 2, 2),
            (1216, 32, 1000), (1471, 1, 1), (1488, 16, 128), (0x68c, 1, 1),
        );
        parse_hca_cap_general(&out, &mut caps).unwrap();
        assert!(caps.striding_rq && caps.ext_stride_num_range && caps.wait_on_time && caps.supports_wait_on_time() && caps.cqe_compression);
        assert_eq!((caps.max_rqt_size(), caps.max_sq_wqe_ds(), caps.cqe_compression_max_num, caps.device_frequency_mhz), (512, 63, 128, 1000));

        out.fill(0);
        prm_set!(&mut out[16..], (0, 1, 1), (2, 1, 1), (3, 1, 1), (11, 5, 16), (26, 1, 1), (80, 16, 256), (384, 32, 16), (416, 32, 32));
        parse_hca_cap_eth_offloads(&out, &mut caps).unwrap();
        assert!(caps.csum_cap && caps.supports_lro() && caps.supports_tso() && caps.supports_empw());
        assert_eq!((caps.max_lso_bytes(), caps.lro_min_mss_size, caps.lro_timer_supported_periods[0], caps.lro_timer_supported_periods[1]), (65_536, 256, 16, 32));

        out.fill(0);
        prm_set!(&mut out[16..], (0, 1, 1), (8, 1, 1), (64, 32, 100_000), (96, 32, 10), (144, 16, 120));
        parse_hca_cap_qos(&out, &mut caps).unwrap();
        assert!(caps.packet_pacing && caps.nic_sq_scheduling);
        assert_eq!((caps.packet_pacing_max_rate, caps.packet_pacing_rate_table_size), (100_000, 120));
    }

    #[test]
    fn firmware_status_error_is_surfaced_cleanly() {
        let mut out = [0u8; 16];
        prm_set!(&mut out, (0, 8, 0x03), (32, 32, 0xdead_beef));
        let err = decode_create_cq_out(&out).unwrap_err();
        assert_eq!(err, PrmError::FirmwareStatus { opcode: MLX5_CMD_OP_CREATE_CQ, status: 0x03, syndrome: 0xdead_beef });
        assert_eq!(io::Error::from(err).kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn create_cq_encodes_verified_umem_and_dbr_offsets() {
        let buf = encode_create_cq_in(&CreateCqParams {
            log_cq_size: 11, uar_page: 0x12_3456, eqn: 7, cq_umem_id: 0xaa_bbcc, cq_umem_offset: 0x1000,
            dbr_umem_id: 0xdd_eeff, dbr_umem_offset: 0x40, cqe_comp_en: true,
            mini_cqe_res_format: MiniCqeResFormat::CsumStridx, cq_period: 10, cq_max_count: 64,
            ..Default::default()
        });
        assert_bits(&buf, &[(0, 16, u32::from(MLX5_CMD_OP_CREATE_CQ)), (704, 32, 0xaa_bbcc), (736, 1, 1)]);
        assert_eq!(get_u64(&buf, 640), 0x1000);
        let cqc = &buf[16..80];
        assert_bits(cqc, &[(6, 1, 1), (8, 3, 0), (17, 1, 1), (18, 2, 3), (32, 32, 0xdd_eeff), (99, 5, 11), (104, 24, 0x12_3456), (160, 32, 7)]);
        assert_eq!(get_u64(cqc, 448), 0x40);
    }

    #[test]
    fn create_rq_sq_rqt_tir_tis_roundtrip() {
        let wq = WqParams {
            wq_type: WqType::LinkedListStridingRq, end_padding_mode: WqEndPadMode::None, pdn: 0x05_4321,
            uar_page: 0x42, log_wq_stride: 5, log_wq_sz: 8, log_wq_pg_sz: 0, wq_umem_id: 101,
            wq_umem_offset: 0x2000, dbr_umem_id: 102, dbr_umem_offset: 0x80,
            striding: Some(StridingRqParams { log_stride_bytes: 8, log_num_strides: 9, ext_stride_num_range: false, two_byte_shift_en: true }),
        };
        let rq_in = encode_create_rq_in(&CreateRqParams {
            cqn: 0x111, user_index: 5, counter_set_id: 2, ts_format: TsFormat::FreeRunning,
            scatter_fcs: false, vlan_strip_disable: true, flush_in_error_en: true, wq,
        });
        assert_eq!(get_bits(&rq_in, 0, 16), u32::from(MLX5_CMD_OP_CREATE_RQ));
        let rqc = &rq_in[32..272];
        assert_bits(rqc, &[(3, 1, 1), (13, 1, 1), (72, 24, 0x111)]);
        let wq_s = &rqc[48..240];
        assert_bits(wq_s, &[
            (0, 4, WqType::LinkedListStridingRq as u32), (72, 24, 0x05_4321), (268, 4, 5),
            (288, 1, 1), (289, 1, 1), (308, 4, 0), (312, 1, 1), (317, 3, 2), (320, 32, 102), (352, 32, 101),
        ]);
        assert_eq!(get_u64(wq_s, 384), 0x2000);

        let sq_in = encode_create_sq_in(&CreateSqParams {
            cqn: 0x222, tisn: 0x333, user_index: 1, min_wqe_inline_mode: InlineMode::L2,
            allow_multi_pkt_send_wqe: true, allow_swp: false, flush_in_error_en: true,
            ts_format: TsFormat::FreeRunning, packet_pacing_rate_limit_index: 0,
            wq: WqParams { wq_type: WqType::Cyclic, striding: None, log_wq_stride: 6, ..wq },
        });
        assert_bits(&sq_in[32..272], &[(4, 1, 1), (5, 3, InlineMode::L2 as u32), (72, 24, 0x222), (256, 16, 1), (360, 24, 0x333)]);

        let rqt_in = encode_create_rqt_in(4, &[0x10, 0x11, 0x12, 0x13]);
        assert_eq!(rqt_in.len(), CREATE_RQT_HEADER_LEN + 16);
        assert_bits(&rqt_in[32..], &[(176, 16, 4), (208, 16, 4), (1920 + 2 * 32 + 8, 24, 0x12)]);

        let tir_in = encode_create_tir_in(&CreateTirParams {
            transport_domain: 0x77, self_lb_block: 1,
            dispatch: TirDispatch::Indirect {
                rqtn: 0x88, rx_hash_fn: RxHashFn::Toeplitz, rx_hash_symmetric: false,
                toeplitz_key: crate::DEFAULT_RSS_KEY,
                outer_hash_fields: RxHashFieldSelect { l3_prot_type: L3ProtType::Ipv4, l4_prot_type: L4ProtType::Tcp, selected_fields: HASH_FIELD_SEL_4TUPLE },
            },
            lro: Some(TirLroParams { timeout_period_usecs: 32, max_ip_payload_size_units: 255, packet_merge_mask: TIRC_PACKET_MERGE_IPV4_LRO as u8 }),
        });
        let tirc = &tir_in[32..272];
        assert_bits(tirc, &[
            (32, 4, TirDispType::Indirect as u32), (132, 16, 32), (148, 4, 1), (152, 8, 255),
            (264, 24, 0x88), (288, 4, RxHashFn::Toeplitz as u32), (296, 24, 0x77), (642, 30, HASH_FIELD_SEL_4TUPLE),
        ]);
        assert_eq!(&tirc[40..80], &crate::DEFAULT_RSS_KEY);

        let mut tir_out = [0u8; 16];
        prm_set!(&mut tir_out, (8, 24, 0x12_3456), (64, 8, 0x78), (72, 24, 0xab_cdef), (96, 32, 0x90ab_cdef));
        let dec = decode_create_tir_out(&tir_out).unwrap();
        assert_eq!((dec.tirn, dec.icm_address), (0xab_cdef, 0x1234_5678_90ab_cdef));

        let mut vport_out = vec![0u8; QUERY_NIC_VPORT_CONTEXT_OUT_LEN];
        prm_set!(&mut vport_out[16..], (5, 3, InlineMode::L2 as u32), (304, 16, 1500), (1952 + 16, 16, 0x0c42), (1952 + 32, 32, 0xa1b2_c3d4));
        let vctx = decode_query_nic_vport_context_out(&vport_out).unwrap();
        assert_eq!((vctx.min_wqe_inline_mode, vctx.mtu, vctx.permanent_mac), (InlineMode::L2, 1500, [0x0c, 0x42, 0xa1, 0xb2, 0xc3, 0xd4]));
    }
}
