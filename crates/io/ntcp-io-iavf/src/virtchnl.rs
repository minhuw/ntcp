//! Pure-Rust Intel E810 / X710 `virtchnl` v1 + E810 FDIR + E810 PTP wire
//! codecs and high-level [`VirtchnlClient`] session manager over [`AdminQueue`].
//!
//! Every opcode, status code, capability flag, struct size, and variable-length
//! framing rule matches Intel's `virtchnl.h` (verified against DPDK 26.03
//! `drivers/net/intel/iavf/base/virtchnl.h` and `iavf_vchnl.c`).
//!
//! All wire codecs perform explicit little-endian byte encoding/decoding on
//! byte slices (zero unaligned pointer casts, zero host-endian assumptions).

use crate::{
    DEFAULT_RSS_KEY_LEN, IavfCapabilities, RXDID_LEGACY_32B, RssAlgorithm,
    aq::AdminQueue,
    regs::{
        BarAccess, VFINT_DYN_CTL_INTERVAL_SHIFT, VFINT_DYN_CTL_ITR_INDX_SHIFT,
        VFINT_DYN_CTL_WB_ON_ITR, VFINT_DYN_CTL0, VFINT_ICR0_ENA1, VFQF_HKEY_MAX_INDEX,
        VFQF_HLUT_MAX_INDEX, vfint_dyn_ctln, vfqf_hena, vfqf_hkey, vfqf_hlut,
    },
    sysfs::DeviceGeneration,
};
use std::{
    collections::VecDeque,
    fmt, io,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

/// Default timeout waiting for a PF `virtchnl` reply over ARQ (matches DPDK
/// `MAX_TRY_TIMES * ASQ_DELAY_MS = 2000 ms`).
pub const DEFAULT_VIRTCHNL_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum queue pairs configured per `VIRTCHNL_OP_CONFIG_VSI_QUEUES` message
/// (matches DPDK `IAVF_CFG_Q_NUM_PER_BUF = 32`, well within the 4096 B AQ buffer).
pub const MAX_QUEUE_PAIRS_PER_MSG: usize = 32;

/// Hardware RSS LUT length programmed via legacy `VFQF_HLUT(0..=15)` registers.
pub const LEGACY_RSS_LUT_LEN: usize = 64;

// ============================================================================
// `virtchnl` v1 Version, Opcodes, Status Codes, and Capability Flags
// ============================================================================

pub const VIRTCHNL_VERSION_MAJOR: u32 = 1;
pub const VIRTCHNL_VERSION_MINOR: u32 = 1;

// `enum virtchnl_ops`
pub const OP_VERSION: u32 = 1;
pub const OP_GET_VF_RESOURCES: u32 = 3;
pub const OP_CONFIG_VSI_QUEUES: u32 = 6;
pub const OP_CONFIG_IRQ_MAP: u32 = 7;
pub const OP_ENABLE_QUEUES: u32 = 8;
pub const OP_DISABLE_QUEUES: u32 = 9;
pub const OP_ADD_ETH_ADDR: u32 = 10;
pub const OP_CONFIG_PROMISCUOUS_MODE: u32 = 14;
pub const OP_GET_STATS: u32 = 15;
pub const OP_EVENT: u32 = 17;
pub const OP_CONFIG_RSS_HFUNC: u32 = 18;
pub const OP_CONFIG_RSS_KEY: u32 = 23;
pub const OP_CONFIG_RSS_LUT: u32 = 24;
pub const OP_GET_RSS_HENA_CAPS: u32 = 25;
pub const OP_SET_RSS_HENA: u32 = 26;
pub const OP_REQUEST_QUEUES: u32 = 29;
pub const OP_GET_SUPPORTED_RXDIDS: u32 = 44;
pub const OP_ADD_FDIR_FILTER: u32 = 47;
pub const OP_DEL_FDIR_FILTER: u32 = 48;
pub const OP_1588_PTP_GET_CAPS: u32 = 60;
pub const OP_1588_PTP_GET_TIME: u32 = 61;
pub const OP_ENABLE_QUEUES_V2: u32 = 107;
pub const OP_DISABLE_QUEUES_V2: u32 = 108;

// `enum virtchnl_status_code`
pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_ERR_PARAM: i32 = -5;
pub const STATUS_ERR_NO_MEMORY: i32 = -18;
pub const STATUS_ERR_OPCODE_MISMATCH: i32 = -38;
pub const STATUS_ERR_CQP_COMPL_ERROR: i32 = -39;
pub const STATUS_ERR_INVALID_VF_ID: i32 = -40;
pub const STATUS_ERR_ADMIN_QUEUE_ERROR: i32 = -53;
pub const STATUS_ERR_NOT_SUPPORTED: i32 = -64;

// `vf_cap_flags` (`VIRTCHNL_VF_OFFLOAD_*` / `VIRTCHNL_VF_CAP_*`)
pub const VF_OFFLOAD_L2: u32 = 1 << 0;
pub const VF_OFFLOAD_RSS_AQ: u32 = 1 << 3;
pub const VF_OFFLOAD_RSS_REG: u32 = 1 << 4;
pub const VF_OFFLOAD_WB_ON_ITR: u32 = 1 << 5;
pub const VF_OFFLOAD_REQ_QUEUES: u32 = 1 << 6;
pub const VF_CAP_ADV_LINK_SPEED: u32 = 1 << 7;
pub const VF_LARGE_NUM_QPAIRS: u32 = 1 << 9;
pub const VF_OFFLOAD_CRC: u32 = 1 << 10;
pub const VF_OFFLOAD_RX_POLLING: u32 = 1 << 17;
pub const VF_OFFLOAD_RSS_PF: u32 = 1 << 19;
pub const VF_OFFLOAD_RX_FLEX_DESC: u32 = 1 << 26;
pub const VF_OFFLOAD_ADV_RSS_PF: u32 = 1 << 27;
pub const VF_OFFLOAD_FDIR_PF: u32 = 1 << 28;
pub const VF_CAP_PTP: u32 = 1 << 31;

/// Full default offload capability mask requested during `GET_VF_RESOURCES`.
pub const DEFAULT_REQUESTED_VF_CAPS: u32 = VF_OFFLOAD_L2
    | VF_OFFLOAD_RSS_AQ
    | VF_OFFLOAD_RSS_REG
    | VF_OFFLOAD_RSS_PF
    | VF_OFFLOAD_RX_FLEX_DESC
    | VF_OFFLOAD_FDIR_PF
    | VF_CAP_PTP
    | VF_CAP_ADV_LINK_SPEED
    | VF_OFFLOAD_WB_ON_ITR
    | VF_OFFLOAD_REQ_QUEUES
    | VF_OFFLOAD_RX_POLLING
    | VF_OFFLOAD_CRC;

// `enum virtchnl_vsi_type`
pub const VSI_TYPE_SRIOV: i32 = 6;

// `enum virtchnl_rxq_info_flags`
pub const RXQ_FLAG_PTP_RX_TSTAMP: u8 = 1 << 0;

// `virtchnl_ether_addr::type`
pub const ETHER_ADDR_PRIMARY: u8 = 1;

// `virtchnl_promisc_info::flags`
pub const FLAG_VF_UNICAST_PROMISC: u16 = 0x0001;
pub const FLAG_VF_MULTICAST_PROMISC: u16 = 0x0002;

// `enum virtchnl_rss_algorithm`
pub const RSS_ALG_TOEPLITZ_ASYMMETRIC: u16 = 0;
pub const RSS_ALG_XOR_ASYMMETRIC: u16 = 1;
pub const RSS_ALG_TOEPLITZ_SYMMETRIC: u16 = 2;
pub const RSS_ALG_XOR_SYMMETRIC: u16 = 3;

// `enum iavf_filter_pctype` bit positions for `SET_RSS_HENA` / `VFQF_HENA`
pub const HENA_NONF_UNICAST_IPV4_UDP: u64 = 1u64 << 29;
pub const HENA_NONF_MULTICAST_IPV4_UDP: u64 = 1u64 << 30;
pub const HENA_NONF_IPV4_UDP: u64 = 1u64 << 31;
pub const HENA_NONF_IPV4_TCP_SYN_NO_ACK: u64 = 1u64 << 32;
pub const HENA_NONF_IPV4_TCP: u64 = 1u64 << 33;
pub const HENA_NONF_IPV4_SCTP: u64 = 1u64 << 34;
pub const HENA_NONF_IPV4_OTHER: u64 = 1u64 << 35;
pub const HENA_FRAG_IPV4: u64 = 1u64 << 36;

// `enum virtchnl_queue_type` (V2 queue ops)
pub const QUEUE_TYPE_TX: i32 = 0;
pub const QUEUE_TYPE_RX: i32 = 1;

// `enum virtchnl_itr_idx`
pub const ITR_IDX_0: u16 = 0;
pub const ITR_IDX_NO_ITR: u16 = 3;

// `enum virtchnl_event_codes`
pub const EVENT_LINK_CHANGE: i32 = 1;
pub const EVENT_RESET_IMPENDING: i32 = 2;
pub const EVENT_PF_DRIVER_CLOSE: i32 = 3;

// `PF_EVENT_SEVERITY_*`
#[cfg(test)]
pub const PF_EVENT_SEVERITY_INFO: i32 = 0;
#[cfg(test)]
pub const PF_EVENT_SEVERITY_CERTAIN_DOOM: i32 = 255;

// `enum virtchnl_link_speed` (legacy bitmask when ADV_LINK_SPEED is absent)
#[cfg(test)]
pub const LINK_SPEED_UNKNOWN: u32 = 0;
pub const LINK_SPEED_2_5GB: u32 = 1 << 0;
pub const LINK_SPEED_100MB: u32 = 1 << 1;
pub const LINK_SPEED_1GB: u32 = 1 << 2;
pub const LINK_SPEED_10GB: u32 = 1 << 3;
pub const LINK_SPEED_40GB: u32 = 1 << 4;
pub const LINK_SPEED_20GB: u32 = 1 << 5;
pub const LINK_SPEED_25GB: u32 = 1 << 6;
pub const LINK_SPEED_5GB: u32 = 1 << 7;

// FDIR protocol header types (`enum virtchnl_proto_hdr_type`)
pub const PROTO_HDR_ETH: i32 = 1;
pub const PROTO_HDR_IPV4: i32 = 4;
pub const PROTO_HDR_TCP: i32 = 6;

// FDIR `field_selector` bitmasks (`BIT(field & 31)` per `virtchnl.h`)
pub const PROTO_HDR_IPV4_FIELD_SRC: u32 = 1 << 0;
pub const PROTO_HDR_IPV4_FIELD_DST: u32 = 1 << 1;
pub const PROTO_HDR_IPV4_FIELD_PROT: u32 = 1 << 4;

pub const PROTO_HDR_TCP_FIELD_SRC_PORT: u32 = 1 << 0;
pub const PROTO_HDR_TCP_FIELD_DST_PORT: u32 = 1 << 1;

// FDIR action types (`enum virtchnl_action`)
pub const ACTION_QUEUE: i32 = 3;
pub const ACTION_MARK: i32 = 5;

// E810 PTP capabilities (`VIRTCHNL_1588_PTP_CAP_*`)
pub const PTP_CAP_RX_TSTAMP: u32 = 1 << 1;
pub const PTP_CAP_READ_PHC: u32 = 1 << 2;
pub const PTP_CAP_PHC_REGS: u32 = 1 << 4;

// ============================================================================
// High-Level Decoded Wire Types & Explicit Little-Endian Codecs
// ============================================================================

/// Negotiated `virtchnl` protocol version (`virtchnl_version_info`, 8 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VersionInfo {
    pub major: u32,
    pub minor: u32,
}

impl VersionInfo {
    pub const V1_1: Self = Self {
        major: VIRTCHNL_VERSION_MAJOR,
        minor: VIRTCHNL_VERSION_MINOR,
    };

    pub fn encode(&self) -> [u8; 8] {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&self.major.to_le_bytes());
        buf[4..8].copy_from_slice(&self.minor.to_le_bytes());
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_version_info", bytes, 8)?;
        Ok(Self {
            major: read_u32_le(bytes, 0),
            minor: read_u32_le(bytes, 4),
        })
    }

    #[inline]
    pub const fn is_v1_1(self) -> bool {
        self.major == 1 && self.minor == 1
    }
}

/// Decoded `virtchnl_vsi_resource` (16 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VsiResource {
    pub vsi_id: u16,
    pub num_queue_pairs: u16,
    pub vsi_type: i32,
    pub qset_handle: u16,
    pub default_mac_addr: [u8; 6],
}

impl VsiResource {
    #[cfg(test)]
    pub fn encode(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&self.vsi_id.to_le_bytes());
        buf[2..4].copy_from_slice(&self.num_queue_pairs.to_le_bytes());
        buf[4..8].copy_from_slice(&self.vsi_type.to_le_bytes());
        buf[8..10].copy_from_slice(&self.qset_handle.to_le_bytes());
        buf[10..16].copy_from_slice(&self.default_mac_addr);
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_vsi_resource", bytes, 16)?;
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&bytes[10..16]);
        Ok(Self {
            vsi_id: read_u16_le(bytes, 0),
            num_queue_pairs: read_u16_le(bytes, 2),
            vsi_type: read_i32_le(bytes, 4),
            qset_handle: read_u16_le(bytes, 8),
            default_mac_addr: mac,
        })
    }
}

/// Decoded `virtchnl_vf_resource` + primary `VIRTCHNL_VSI_SRIOV` VSI and
/// populated [`IavfCapabilities`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfResources {
    pub num_vsis: u16,
    pub num_queue_pairs: u16,
    pub max_vectors: u16,
    pub max_mtu: u16,
    pub vf_cap_flags: u32,
    pub rss_key_size: u32,
    pub rss_lut_size: u32,
    pub vsis: Vec<VsiResource>,
    /// Primary SR-IOV LAN VSI (`vsi_type == VSI_TYPE_SRIOV`).
    pub primary_vsi: VsiResource,
    /// Capabilities populated from `vf_cap_flags`, resource limits, and
    /// PCI device generation.
    pub capabilities: IavfCapabilities,
}

impl VfResources {
    pub fn decode(bytes: &[u8], generation: DeviceGeneration) -> io::Result<Self> {
        check_min_len("virtchnl_vf_resource", bytes, 36)?;
        let num_vsis = read_u16_le(bytes, 0);
        let num_queue_pairs = read_u16_le(bytes, 2);
        let max_vectors = read_u16_le(bytes, 4);
        let max_mtu = read_u16_le(bytes, 6);
        let vf_cap_flags = read_u32_le(bytes, 8);
        let rss_key_size = read_u32_le(bytes, 12);
        let rss_lut_size = read_u32_le(bytes, 16);

        if num_vsis == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PF returned virtchnl_vf_resource with num_vsis == 0",
            ));
        }

        let needed = 20usize
            .checked_add(usize::from(num_vsis) * 16)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "num_vsis overflow"))?;
        check_min_len("virtchnl_vf_resource.vsi_res", bytes, needed)?;

        let mut vsis = Vec::with_capacity(usize::from(num_vsis));
        for i in 0..usize::from(num_vsis) {
            let off = 20 + i * 16;
            vsis.push(VsiResource::decode(&bytes[off..off + 16])?);
        }

        let primary_vsi = vsis
            .iter()
            .copied()
            .find(|v| v.vsi_type == VSI_TYPE_SRIOV)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PF virtchnl_vf_resource did not contain a VIRTCHNL_VSI_SRIOV VSI",
                )
            })?;

        let capabilities = IavfCapabilities {
            generation,
            vf_cap_flags,
            max_vsis: num_vsis,
            max_queue_pairs: num_queue_pairs.max(primary_vsi.num_queue_pairs),
            max_vectors,
            rss_key_size: u16::try_from(rss_key_size).unwrap_or(DEFAULT_RSS_KEY_LEN as u16),
            rss_lut_size: u16::try_from(rss_lut_size).unwrap_or(64),
            max_mtu: if max_mtu == 0 { 1500 } else { max_mtu },
            supported_rxdids: 0,
            active_rxdid: RXDID_LEGACY_32B,
            rx_flex_desc: (vf_cap_flags & VF_OFFLOAD_RX_FLEX_DESC) != 0,
            rss_pf: (vf_cap_flags & VF_OFFLOAD_RSS_PF) != 0,
            adv_rss_pf: (vf_cap_flags & VF_OFFLOAD_ADV_RSS_PF) != 0,
            rss_aq: (vf_cap_flags & VF_OFFLOAD_RSS_AQ) != 0,
            rss_reg: (vf_cap_flags & VF_OFFLOAD_RSS_REG) != 0,
            fdir_pf: (vf_cap_flags & VF_OFFLOAD_FDIR_PF) != 0,
            wb_on_itr: (vf_cap_flags & VF_OFFLOAD_WB_ON_ITR) != 0,
            req_queues: (vf_cap_flags & VF_OFFLOAD_REQ_QUEUES) != 0,
            crc_strip: (vf_cap_flags & VF_OFFLOAD_CRC) != 0,
            ptp_rx_timestamps: false,
            ptp_read_phc: false,
            ptp_phc_regs: false,
        };

        Ok(Self {
            num_vsis,
            num_queue_pairs,
            max_vectors,
            max_mtu,
            vf_cap_flags,
            rss_key_size,
            rss_lut_size,
            vsis,
            primary_vsi,
            capabilities,
        })
    }

    /// Encode a `virtchnl_vf_resource` payload (software PF simulators / tests).
    #[cfg(test)]
    pub fn encode_wire(
        num_queue_pairs: u16,
        max_vectors: u16,
        max_mtu: u16,
        vf_cap_flags: u32,
        rss_key_size: u32,
        rss_lut_size: u32,
        vsis: &[VsiResource],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + vsis.len() * 16);
        put_u16_le(&mut out, vsis.len() as u16);
        put_u16_le(&mut out, num_queue_pairs);
        put_u16_le(&mut out, max_vectors);
        put_u16_le(&mut out, max_mtu);
        put_u32_le(&mut out, vf_cap_flags);
        put_u32_le(&mut out, rss_key_size);
        put_u32_le(&mut out, rss_lut_size);
        for vsi in vsis {
            out.extend_from_slice(&vsi.encode());
        }
        out
    }
}

/// TX queue parameters for `virtchnl_txq_info` (24 B).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxQueueConfig {
    pub vsi_id: u16,
    pub queue_id: u16,
    pub ring_len: u16,
    pub dma_ring_addr: u64,
}

impl TxQueueConfig {
    pub fn encode(&self) -> [u8; 24] {
        let mut buf = [0u8; 24];
        buf[0..2].copy_from_slice(&self.vsi_id.to_le_bytes());
        buf[2..4].copy_from_slice(&self.queue_id.to_le_bytes());
        buf[4..6].copy_from_slice(&self.ring_len.to_le_bytes());
        // `headwb_enabled` (6..8) and `dma_headwb_addr` (16..24) are deprecated in AVF 1.0 -> 0.
        buf[8..16].copy_from_slice(&self.dma_ring_addr.to_le_bytes());
        buf
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_txq_info", bytes, 24)?;
        Ok(Self {
            vsi_id: read_u16_le(bytes, 0),
            queue_id: read_u16_le(bytes, 2),
            ring_len: read_u16_le(bytes, 4),
            dma_ring_addr: read_u64_le(bytes, 8),
        })
    }
}

/// RX queue parameters for `virtchnl_rxq_info` (40 B).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxQueueConfig {
    pub vsi_id: u16,
    pub queue_id: u16,
    pub ring_len: u32,
    pub databuffer_size: u32,
    pub max_pkt_size: u32,
    /// Set `true` to disable hardware CRC stripping (`crc_disable = 1`;
    /// normally `false` so hardware strips Ethernet FCS).
    pub crc_disable: bool,
    /// Selected 32-byte RX descriptor ID (`RXDID_COMMS_OVS_1 = 22`, `16`, `2`,
    /// or `RXDID_LEGACY_32B = 1`).
    pub rxdid: u8,
    /// Set `true` to request `VIRTCHNL_PTP_RX_TSTAMP` (bit 0 of `flags`).
    pub rx_timestamp: bool,
    pub dma_ring_addr: u64,
}

impl RxQueueConfig {
    pub fn encode(&self) -> [u8; 40] {
        let mut buf = [0u8; 40];
        buf[0..2].copy_from_slice(&self.vsi_id.to_le_bytes());
        buf[2..4].copy_from_slice(&self.queue_id.to_le_bytes());
        buf[4..8].copy_from_slice(&self.ring_len.to_le_bytes());
        // `hdr_size` (8..10) and `splithdr_enabled` (10..12) = 0.
        buf[12..16].copy_from_slice(&self.databuffer_size.to_le_bytes());
        buf[16..20].copy_from_slice(&self.max_pkt_size.to_le_bytes());
        buf[20] = u8::from(self.crc_disable);
        buf[21] = self.rxdid;
        buf[22] = if self.rx_timestamp {
            RXQ_FLAG_PTP_RX_TSTAMP
        } else {
            0
        };
        buf[23] = 0; // pad1
        buf[24..32].copy_from_slice(&self.dma_ring_addr.to_le_bytes());
        // `rx_split_pos` (32..36) and `pad2` (36..40) = 0.
        buf
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_rxq_info", bytes, 40)?;
        Ok(Self {
            vsi_id: read_u16_le(bytes, 0),
            queue_id: read_u16_le(bytes, 2),
            ring_len: read_u32_le(bytes, 4),
            databuffer_size: read_u32_le(bytes, 12),
            max_pkt_size: read_u32_le(bytes, 16),
            crc_disable: bytes[20] != 0,
            rxdid: bytes[21],
            rx_timestamp: (bytes[22] & RXQ_FLAG_PTP_RX_TSTAMP) != 0,
            dma_ring_addr: read_u64_le(bytes, 24),
        })
    }
}

/// Paired TX + RX queue configuration (`virtchnl_queue_pair_info`, 64 B).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QueuePairConfig {
    pub txq: TxQueueConfig,
    pub rxq: RxQueueConfig,
}

impl QueuePairConfig {
    pub fn encode(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..24].copy_from_slice(&self.txq.encode());
        buf[24..64].copy_from_slice(&self.rxq.encode());
        buf
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_queue_pair_info", bytes, 64)?;
        Ok(Self {
            txq: TxQueueConfig::decode(&bytes[0..24])?,
            rxq: RxQueueConfig::decode(&bytes[24..64])?,
        })
    }
}

/// Encode `VIRTCHNL_OP_CONFIG_VSI_QUEUES` payload (`72 + N * 64` bytes,
/// matching Intel PF `virtchnl_vc_validate_vf_msg`).
pub fn encode_config_vsi_queues(vsi_id: u16, pairs: &[QueuePairConfig]) -> io::Result<Vec<u8>> {
    if pairs.is_empty() || pairs.len() > MAX_QUEUE_PAIRS_PER_MSG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "CONFIG_VSI_QUEUES pair count {} must be in 1..={MAX_QUEUE_PAIRS_PER_MSG}",
                pairs.len()
            ),
        ));
    }
    let total = 72 + pairs.len() * 64;
    let mut out = Vec::with_capacity(total);
    put_u16_le(&mut out, vsi_id);
    put_u16_le(&mut out, pairs.len() as u16);
    put_u32_le(&mut out, 0);
    for pair in pairs {
        out.extend_from_slice(&pair.encode());
    }
    // Intel PF `virtchnl_vc_validate_vf_msg` expects `72 + N * 64` bytes.
    out.resize(total, 0);
    Ok(out)
}

/// Interrupt vector mapping entry (`virtchnl_vector_map`, 12 B).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VectorMap {
    pub vsi_id: u16,
    pub vector_id: u16,
    pub rxq_map: u16,
    pub txq_map: u16,
    pub rxitr_idx: u16,
    pub txitr_idx: u16,
}

impl VectorMap {
    pub fn encode(&self) -> [u8; 12] {
        let mut buf = [0u8; 12];
        buf[0..2].copy_from_slice(&self.vsi_id.to_le_bytes());
        buf[2..4].copy_from_slice(&self.vector_id.to_le_bytes());
        buf[4..6].copy_from_slice(&self.rxq_map.to_le_bytes());
        buf[6..8].copy_from_slice(&self.txq_map.to_le_bytes());
        buf[8..10].copy_from_slice(&self.rxitr_idx.to_le_bytes());
        buf[10..12].copy_from_slice(&self.txitr_idx.to_le_bytes());
        buf
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_vector_map", bytes, 12)?;
        Ok(Self {
            vsi_id: read_u16_le(bytes, 0),
            vector_id: read_u16_le(bytes, 2),
            rxq_map: read_u16_le(bytes, 4),
            txq_map: read_u16_le(bytes, 6),
            rxitr_idx: read_u16_le(bytes, 8),
            txitr_idx: read_u16_le(bytes, 10),
        })
    }
}

/// Encode `VIRTCHNL_OP_CONFIG_IRQ_MAP` payload (`14 + N * 12` bytes, matching
/// Intel PF `virtchnl_vc_validate_vf_msg`).
pub fn encode_config_irq_map(vectors: &[VectorMap]) -> io::Result<Vec<u8>> {
    if vectors.is_empty() || vectors.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "CONFIG_IRQ_MAP vector count {} must be in 1..=256",
                vectors.len()
            ),
        ));
    }
    let total = 14 + vectors.len() * 12;
    let mut out = Vec::with_capacity(total);
    put_u16_le(&mut out, vectors.len() as u16);
    for v in vectors {
        out.extend_from_slice(&v.encode());
    }
    // Intel PF `virtchnl_vc_validate_vf_msg` expects `14 + N * 12` bytes.
    out.resize(total, 0);
    Ok(out)
}

/// Encode `virtchnl_queue_select` (12 B), used by `ENABLE_QUEUES`,
/// `DISABLE_QUEUES`, and `GET_STATS`.
pub fn encode_queue_select(vsi_id: u16, rx_queues: u32, tx_queues: u32) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..2].copy_from_slice(&vsi_id.to_le_bytes());
    buf[2..4].copy_from_slice(&0u16.to_le_bytes());
    buf[4..8].copy_from_slice(&rx_queues.to_le_bytes());
    buf[8..12].copy_from_slice(&tx_queues.to_le_bytes());
    buf
}

/// Contiguous queue chunk for `ENABLE_QUEUES_V2` / `DISABLE_QUEUES_V2`
/// (`virtchnl_queue_chunk`, 8 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueChunk {
    /// [`QUEUE_TYPE_TX`] (`0`) or [`QUEUE_TYPE_RX`] (`1`).
    pub queue_type: i32,
    pub start_queue_id: u16,
    pub num_queues: u16,
}

impl QueueChunk {
    #[inline]
    pub const fn tx(start_queue_id: u16, num_queues: u16) -> Self {
        Self {
            queue_type: QUEUE_TYPE_TX,
            start_queue_id,
            num_queues,
        }
    }

    #[inline]
    pub const fn rx(start_queue_id: u16, num_queues: u16) -> Self {
        Self {
            queue_type: QUEUE_TYPE_RX,
            start_queue_id,
            num_queues,
        }
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&self.queue_type.to_le_bytes());
        buf[4..6].copy_from_slice(&self.start_queue_id.to_le_bytes());
        buf[6..8].copy_from_slice(&self.num_queues.to_le_bytes());
        buf
    }
}

/// Encode `VIRTCHNL_OP_ENABLE_QUEUES_V2` / `VIRTCHNL_OP_DISABLE_QUEUES_V2`
/// payload (`16 + (N - 1) * 8` bytes).
pub fn encode_del_ena_dis_queues(vport_id: u16, chunks: &[QueueChunk]) -> io::Result<Vec<u8>> {
    if chunks.is_empty() || chunks.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "ENABLE/DISABLE_QUEUES_V2 chunk count {} must be in 1..=256",
                chunks.len()
            ),
        ));
    }
    let total = 16 + (chunks.len() - 1) * 8;
    let mut out = Vec::with_capacity(total);
    put_u16_le(&mut out, vport_id);
    put_u16_le(&mut out, 0); // pad
    put_u16_le(&mut out, chunks.len() as u16);
    put_u16_le(&mut out, 0); // rsvd
    for chunk in chunks {
        out.extend_from_slice(&chunk.encode());
    }
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// Ethernet MAC filter entry (`virtchnl_ether_addr`, 8 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthAddrEntry {
    pub addr: [u8; 6],
    /// [`ETHER_ADDR_PRIMARY`] (`1`), [`ETHER_ADDR_EXTRA`] (`2`), or
    /// [`ETHER_ADDR_LEGACY`] (`0`).
    pub addr_type: u8,
}

impl EthAddrEntry {
    #[inline]
    pub const fn primary(addr: [u8; 6]) -> Self {
        Self {
            addr,
            addr_type: ETHER_ADDR_PRIMARY,
        }
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut buf = [0u8; 8];
        buf[0..6].copy_from_slice(&self.addr);
        buf[6] = self.addr_type;
        buf[7] = 0;
        buf
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_ether_addr", bytes, 8)?;
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&bytes[0..6]);
        Ok(Self {
            addr,
            addr_type: bytes[6],
        })
    }
}

/// Encode `VIRTCHNL_OP_ADD_ETH_ADDR` / `VIRTCHNL_OP_DEL_ETH_ADDR` payload
/// (`12 + N * 8` bytes, matching Intel PF `virtchnl_vc_validate_vf_msg`).
pub fn encode_eth_addr_list(vsi_id: u16, addrs: &[EthAddrEntry]) -> io::Result<Vec<u8>> {
    if addrs.is_empty() || addrs.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "ADD/DEL_ETH_ADDR element count {} must be in 1..=256",
                addrs.len()
            ),
        ));
    }
    let total = 12 + addrs.len() * 8;
    let mut out = Vec::with_capacity(total);
    put_u16_le(&mut out, vsi_id);
    put_u16_le(&mut out, addrs.len() as u16);
    for entry in addrs {
        out.extend_from_slice(&entry.encode());
    }
    // Intel PF `virtchnl_vc_validate_vf_msg` expects `12 + N * 8` bytes.
    out.resize(total, 0);
    Ok(out)
}

/// Encode `VIRTCHNL_OP_CONFIG_PROMISCUOUS_MODE` payload (`virtchnl_promisc_info`, 4 B).
pub fn encode_promisc_info(vsi_id: u16, unicast: bool, multicast: bool) -> [u8; 4] {
    let mut flags = 0u16;
    if unicast {
        flags |= FLAG_VF_UNICAST_PROMISC;
    }
    if multicast {
        flags |= FLAG_VF_MULTICAST_PROMISC;
    }
    let mut buf = [0u8; 4];
    buf[0..2].copy_from_slice(&vsi_id.to_le_bytes());
    buf[2..4].copy_from_slice(&flags.to_le_bytes());
    buf
}

/// Decoded hardware VSI statistics (`virtchnl_eth_stats`, 96 B = 12 × `u64`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VirtchnlEthStats {
    pub rx_bytes: u64,
    pub rx_unicast: u64,
    pub rx_multicast: u64,
    pub rx_broadcast: u64,
    pub rx_discards: u64,
    pub rx_unknown_protocol: u64,
    pub tx_bytes: u64,
    pub tx_unicast: u64,
    pub tx_multicast: u64,
    pub tx_broadcast: u64,
    pub tx_discards: u64,
    pub tx_errors: u64,
}

impl VirtchnlEthStats {
    #[cfg(test)]
    pub fn encode(&self) -> [u8; 96] {
        let mut buf = [0u8; 96];
        let fields = [
            self.rx_bytes,
            self.rx_unicast,
            self.rx_multicast,
            self.rx_broadcast,
            self.rx_discards,
            self.rx_unknown_protocol,
            self.tx_bytes,
            self.tx_unicast,
            self.tx_multicast,
            self.tx_broadcast,
            self.tx_discards,
            self.tx_errors,
        ];
        for (idx, val) in fields.into_iter().enumerate() {
            buf[idx * 8..(idx + 1) * 8].copy_from_slice(&val.to_le_bytes());
        }
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_eth_stats", bytes, 96)?;
        Ok(Self {
            rx_bytes: read_u64_le(bytes, 0),
            rx_unicast: read_u64_le(bytes, 8),
            rx_multicast: read_u64_le(bytes, 16),
            rx_broadcast: read_u64_le(bytes, 24),
            rx_discards: read_u64_le(bytes, 32),
            rx_unknown_protocol: read_u64_le(bytes, 40),
            tx_bytes: read_u64_le(bytes, 48),
            tx_unicast: read_u64_le(bytes, 56),
            tx_multicast: read_u64_le(bytes, 64),
            tx_broadcast: read_u64_le(bytes, 72),
            tx_discards: read_u64_le(bytes, 80),
            tx_errors: read_u64_le(bytes, 88),
        })
    }
}

// ============================================================================
// RSS Wire Codecs & Legacy `VFQF_*` BAR0 Register Fallback
// ============================================================================

/// Encode `VIRTCHNL_OP_CONFIG_RSS_KEY` (`6 + key.len() - 1` bytes for non-empty
/// keys, matching Intel PF `virtchnl_vc_validate_vf_msg`).
pub fn encode_rss_key(vsi_id: u16, key: &[u8]) -> io::Result<Vec<u8>> {
    if key.is_empty() || key.len() > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("RSS key length {} must be in 1..=256", key.len()),
        ));
    }
    let total = 6 + key.len() - 1;
    let mut out = Vec::with_capacity(total);
    put_u16_le(&mut out, vsi_id);
    put_u16_le(&mut out, key.len() as u16);
    out.extend_from_slice(key);
    // Struct tail padding byte so total equals `sizeof(virtchnl_rss_key) + key_len - 1`.
    out.resize(total, 0);
    Ok(out)
}

/// Encode `VIRTCHNL_OP_CONFIG_RSS_LUT` (`6 + lut.len() - 1` bytes for non-empty
/// LUTs, matching Intel PF `virtchnl_vc_validate_vf_msg`).
pub fn encode_rss_lut(vsi_id: u16, lut: &[u8]) -> io::Result<Vec<u8>> {
    if lut.is_empty() || lut.len() > 2048 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("RSS LUT entry count {} must be in 1..=2048", lut.len()),
        ));
    }
    let total = 6 + lut.len() - 1;
    let mut out = Vec::with_capacity(total);
    put_u16_le(&mut out, vsi_id);
    put_u16_le(&mut out, lut.len() as u16);
    out.extend_from_slice(lut);
    // Struct tail padding byte so total equals `sizeof(virtchnl_rss_lut) + lut_entries - 1`.
    out.resize(total, 0);
    Ok(out)
}

/// Map [`RssAlgorithm`] into `enum virtchnl_rss_algorithm`.
pub fn rss_algorithm_to_wire(alg: RssAlgorithm) -> io::Result<u16> {
    match alg {
        RssAlgorithm::Default | RssAlgorithm::Toeplitz => Ok(RSS_ALG_TOEPLITZ_ASYMMETRIC),
        RssAlgorithm::SimpleXor => Ok(RSS_ALG_XOR_ASYMMETRIC),
        RssAlgorithm::SymmetricToeplitz => Ok(RSS_ALG_TOEPLITZ_SYMMETRIC),
        RssAlgorithm::Other(3) => Ok(RSS_ALG_XOR_SYMMETRIC),
        RssAlgorithm::SymmetricToeplitzSort => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported IAVF virtchnl RSS algorithm SymmetricToeplitzSort",
        )),
        RssAlgorithm::Other(code) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported IAVF virtchnl RSS algorithm code {code}"),
        )),
    }
}

/// Encode `VIRTCHNL_OP_CONFIG_RSS_HFUNC` (`virtchnl_rss_hfunc`, 8 B).
pub fn encode_rss_hfunc(vsi_id: u16, algorithm: RssAlgorithm) -> io::Result<[u8; 8]> {
    let alg_wire = rss_algorithm_to_wire(algorithm)?;
    let mut buf = [0u8; 8];
    buf[0..2].copy_from_slice(&vsi_id.to_le_bytes());
    buf[2..4].copy_from_slice(&alg_wire.to_le_bytes());
    buf[4..8].copy_from_slice(&0u32.to_le_bytes());
    Ok(buf)
}

/// Build an IPv4 RSS HENA bitmask from standard [`crate::Rss`] flags.
#[inline]
pub const fn hena_mask_for_ipv4(ipv4_tcp: bool, ipv4: bool, ipv4_fragments: bool) -> u64 {
    let mut mask = 0u64;
    if ipv4_tcp {
        mask |= HENA_NONF_IPV4_TCP | HENA_NONF_IPV4_TCP_SYN_NO_ACK;
    }
    if ipv4 {
        mask |= HENA_NONF_IPV4_OTHER
            | HENA_NONF_IPV4_UDP
            | HENA_NONF_UNICAST_IPV4_UDP
            | HENA_NONF_MULTICAST_IPV4_UDP
            | HENA_NONF_IPV4_SCTP;
    }
    if ipv4_fragments {
        mask |= HENA_FRAG_IPV4;
    }
    mask
}

/// Program legacy register-based RSS (`VFQF_HENA`, `VFQF_HKEY`, `VFQF_HLUT`)
/// directly on BAR0 for PFs advertising `VF_OFFLOAD_RSS_REG` without
/// `VF_OFFLOAD_RSS_AQ` / `VF_OFFLOAD_RSS_PF`.
pub fn write_legacy_rss_regs(
    bar: &impl BarAccess,
    key: &[u8],
    lut: &[u8],
    hena: u64,
) -> io::Result<()> {
    if key.len() != DEFAULT_RSS_KEY_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "legacy VFQF_HKEY requires exactly {DEFAULT_RSS_KEY_LEN} bytes (got {})",
                key.len()
            ),
        ));
    }
    if lut.len() != LEGACY_RSS_LUT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "legacy VFQF_HLUT requires exactly {LEGACY_RSS_LUT_LEN} bytes (got {})",
                lut.len()
            ),
        ));
    }
    let min_bar = vfqf_hlut(VFQF_HLUT_MAX_INDEX) + 4;
    if bar.len() < min_bar {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "BAR0 length {:#x} does not cover VFQF_* RSS registers",
                bar.len()
            ),
        ));
    }

    for i in 0..=VFQF_HKEY_MAX_INDEX {
        let off = usize::from(i) * 4;
        let word = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
        bar.write32(vfqf_hkey(i), word);
    }
    for i in 0..=VFQF_HLUT_MAX_INDEX {
        let off = usize::from(i) * 4;
        let word = u32::from_le_bytes([lut[off], lut[off + 1], lut[off + 2], lut[off + 3]]);
        bar.write32(vfqf_hlut(i), word);
    }
    bar.write32(vfqf_hena(0), hena as u32);
    bar.write32(vfqf_hena(1), (hena >> 32) as u32);
    bar.flush();
    Ok(())
}

// ============================================================================
// E810 Flow Director (FDIR) Wire Codecs & Rule Builder
// ============================================================================

/// Programming status returned inside `virtchnl_fdir_add::status` and
/// `virtchnl_fdir_del::status` (`enum virtchnl_fdir_prgm_status`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdirProgramStatus {
    Success,
    NoResource,
    Exist,
    Conflict,
    NonExist,
    Invalid,
    Timeout,
    QueryInvalid,
    Unknown(i32),
}

impl FdirProgramStatus {
    pub const fn from_raw(raw: i32) -> Self {
        match raw {
            0 => Self::Success,
            1 => Self::NoResource,
            2 => Self::Exist,
            3 => Self::Conflict,
            4 => Self::NonExist,
            5 => Self::Invalid,
            6 => Self::Timeout,
            7 => Self::QueryInvalid,
            other => Self::Unknown(other),
        }
    }

    #[cfg(test)]
    pub const fn to_raw(self) -> i32 {
        match self {
            Self::Success => 0,
            Self::NoResource => 1,
            Self::Exist => 2,
            Self::Conflict => 3,
            Self::NonExist => 4,
            Self::Invalid => 5,
            Self::Timeout => 6,
            Self::QueryInvalid => 7,
            Self::Unknown(v) => v,
        }
    }

    pub fn into_io_error(self, op_name: &str) -> io::Error {
        let (kind, detail) = match self {
            Self::Success => (io::ErrorKind::Other, "unexpected success status"),
            Self::NoResource => (io::ErrorKind::OutOfMemory, "no FDIR hardware resources"),
            Self::Exist => (io::ErrorKind::AlreadyExists, "FDIR rule already exists"),
            Self::Conflict => (
                io::ErrorKind::AlreadyExists,
                "FDIR rule conflicts with existing rule",
            ),
            Self::NonExist => (io::ErrorKind::NotFound, "FDIR rule does not exist"),
            Self::Invalid => (
                io::ErrorKind::Unsupported,
                "FDIR rule invalid or unsupported by PF/hardware",
            ),
            Self::Timeout => (io::ErrorKind::TimedOut, "FDIR rule programming timed out"),
            Self::QueryInvalid => (io::ErrorKind::InvalidInput, "invalid FDIR query"),
            Self::Unknown(_) => (io::ErrorKind::Other, "unknown FDIR programming status"),
        };
        io::Error::new(kind, format!("{op_name} failed: {detail} ({self:?})"))
    }
}

/// Supported E810 FDIR match patterns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdirPattern {
    /// Match IPv4 destination IP + IPv4 L4 protocol byte (e.g. `6` for TCP,
    /// `17` for UDP).
    Ipv4DstProto { dst_ip: [u8; 4], proto: u8 },
    /// Match IPv4 destination IP + TCP destination port.
    Ipv4TcpDst { dst_ip: [u8; 4], dst_port: u16 },
    /// Match exact IPv4 + TCP 4-tuple `(src_ip, dst_ip, src_port, dst_port)`.
    Ipv4Tcp4Tuple {
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
    },
}

/// Destination action for an E810 FDIR rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdirDestAction {
    /// Steer matching packets to a single RX queue (`VIRTCHNL_ACTION_QUEUE`).
    Queue { index: u16 },
}

/// Complete E810 FDIR rule specification for `VIRTCHNL_OP_ADD_FDIR_FILTER`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdirRuleSpec {
    pub pattern: FdirPattern,
    pub dest: FdirDestAction,
    /// Optional 32-bit FDIR flow mark returned in Flex RX writeback `flow_id`
    /// (`VIRTCHNL_ACTION_MARK`).
    pub mark_id: Option<u32>,
    /// When `true`, ask PF to validate the rule without programming hardware.
    pub validate_only: bool,
}

impl FdirRuleSpec {
    /// Build an IPv4 dst + L4 proto -> `QUEUE(queue_id)` (+ optional `MARK`) rule.
    #[inline]
    pub const fn ipv4_dst_proto(
        dst_ip: [u8; 4],
        proto: u8,
        queue_id: u16,
        mark_id: Option<u32>,
    ) -> Self {
        Self {
            pattern: FdirPattern::Ipv4DstProto { dst_ip, proto },
            dest: FdirDestAction::Queue { index: queue_id },
            mark_id,
            validate_only: false,
        }
    }

    /// Build an IPv4 + TCP `(dst_ip, dst_port)` -> `QUEUE(queue_id)` (+ optional `MARK`) rule.
    #[inline]
    pub const fn ipv4_tcp_dst(
        dst_ip: [u8; 4],
        dst_port: u16,
        queue_id: u16,
        mark_id: Option<u32>,
    ) -> Self {
        Self {
            pattern: FdirPattern::Ipv4TcpDst { dst_ip, dst_port },
            dest: FdirDestAction::Queue { index: queue_id },
            mark_id,
            validate_only: false,
        }
    }

    /// Build an IPv4 + TCP exact 4-tuple -> `QUEUE(queue_id)` (+ optional `MARK`) rule.
    #[inline]
    pub const fn ipv4_tcp_4tuple(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        queue_id: u16,
        mark_id: Option<u32>,
    ) -> Self {
        Self {
            pattern: FdirPattern::Ipv4Tcp4Tuple {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
            },
            dest: FdirDestAction::Queue { index: queue_id },
            mark_id,
            validate_only: false,
        }
    }

    /// Encode this rule into the exact 2616-byte `virtchnl_fdir_add` wire layout.
    pub fn encode_add(&self, vsi_id: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 2616];

        // Header: vsi_id (0..2), validate_only (2..4), flow_id (4..8) = 0
        buf[0..2].copy_from_slice(&vsi_id.to_le_bytes());
        buf[2..4].copy_from_slice(&u16::from(self.validate_only).to_le_bytes());

        // `rule_cfg.proto_hdrs` starts at offset 8 (size 2312: tunnel_level@8, pad@9..12, count@12..16, proto_hdr[0..32]@16..2320)
        const PROTO_HDRS_OFF: usize = 8;
        const PROTO_HDR_ARRAY_OFF: usize = PROTO_HDRS_OFF + 8;
        const PROTO_HDR_SIZE: usize = 72;

        // Layer 0: ETH header (always present as outer layer in DPDK `iavf_fdir.c`)
        write_proto_hdr(
            &mut buf[PROTO_HDR_ARRAY_OFF..PROTO_HDR_ARRAY_OFF + PROTO_HDR_SIZE],
            PROTO_HDR_ETH,
            0,
            &[],
        );

        let layer_count: i32 = match self.pattern {
            FdirPattern::Ipv4DstProto { dst_ip, proto } => {
                let mut ipv4_hdr = [0u8; 20];
                ipv4_hdr[9] = proto;
                ipv4_hdr[16..20].copy_from_slice(&dst_ip);
                let l1 = PROTO_HDR_ARRAY_OFF + PROTO_HDR_SIZE;
                write_proto_hdr(
                    &mut buf[l1..l1 + PROTO_HDR_SIZE],
                    PROTO_HDR_IPV4,
                    PROTO_HDR_IPV4_FIELD_DST | PROTO_HDR_IPV4_FIELD_PROT,
                    &ipv4_hdr,
                );
                2
            }
            FdirPattern::Ipv4TcpDst { dst_ip, dst_port } => {
                let mut ipv4_hdr = [0u8; 20];
                ipv4_hdr[16..20].copy_from_slice(&dst_ip);
                let l1 = PROTO_HDR_ARRAY_OFF + PROTO_HDR_SIZE;
                write_proto_hdr(
                    &mut buf[l1..l1 + PROTO_HDR_SIZE],
                    PROTO_HDR_IPV4,
                    PROTO_HDR_IPV4_FIELD_DST,
                    &ipv4_hdr,
                );

                let mut tcp_hdr = [0u8; 20];
                tcp_hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
                let l2 = PROTO_HDR_ARRAY_OFF + 2 * PROTO_HDR_SIZE;
                write_proto_hdr(
                    &mut buf[l2..l2 + PROTO_HDR_SIZE],
                    PROTO_HDR_TCP,
                    PROTO_HDR_TCP_FIELD_DST_PORT,
                    &tcp_hdr,
                );
                3
            }
            FdirPattern::Ipv4Tcp4Tuple {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
            } => {
                let mut ipv4_hdr = [0u8; 20];
                ipv4_hdr[12..16].copy_from_slice(&src_ip);
                ipv4_hdr[16..20].copy_from_slice(&dst_ip);
                let l1 = PROTO_HDR_ARRAY_OFF + PROTO_HDR_SIZE;
                write_proto_hdr(
                    &mut buf[l1..l1 + PROTO_HDR_SIZE],
                    PROTO_HDR_IPV4,
                    PROTO_HDR_IPV4_FIELD_SRC | PROTO_HDR_IPV4_FIELD_DST,
                    &ipv4_hdr,
                );

                let mut tcp_hdr = [0u8; 20];
                tcp_hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
                tcp_hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
                let l2 = PROTO_HDR_ARRAY_OFF + 2 * PROTO_HDR_SIZE;
                write_proto_hdr(
                    &mut buf[l2..l2 + PROTO_HDR_SIZE],
                    PROTO_HDR_TCP,
                    PROTO_HDR_TCP_FIELD_SRC_PORT | PROTO_HDR_TCP_FIELD_DST_PORT,
                    &tcp_hdr,
                );
                3
            }
        };

        buf[PROTO_HDRS_OFF] = 0; // tunnel_level = 0 (outer)
        buf[PROTO_HDRS_OFF + 4..PROTO_HDRS_OFF + 8].copy_from_slice(&layer_count.to_le_bytes());

        // `rule_cfg.action_set` starts at offset 8 + 2312 = 2320 (size 292: count@2320..2324, actions[0..8]@2324..2612)
        const ACTION_SET_OFF: usize = PROTO_HDRS_OFF + 2312;
        const ACTIONS_ARRAY_OFF: usize = ACTION_SET_OFF + 4;
        const ACTION_SIZE: usize = 36;

        let mut action_count: i32 = 0;

        // Destination action at slot 0
        {
            let slot = &mut buf[ACTIONS_ARRAY_OFF..ACTIONS_ARRAY_OFF + ACTION_SIZE];
            match self.dest {
                FdirDestAction::Queue { index } => {
                    slot[0..4].copy_from_slice(&ACTION_QUEUE.to_le_bytes());
                    slot[4..6].copy_from_slice(&index.to_le_bytes());
                    slot[6] = 0;
                }
            }
            action_count += 1;
        }

        // Optional MARK action at slot 1
        if let Some(mark_id) = self.mark_id {
            let off = ACTIONS_ARRAY_OFF + ACTION_SIZE;
            let slot = &mut buf[off..off + ACTION_SIZE];
            slot[0..4].copy_from_slice(&ACTION_MARK.to_le_bytes());
            slot[4..8].copy_from_slice(&mark_id.to_le_bytes());
            action_count += 1;
        }

        buf[ACTION_SET_OFF..ACTION_SET_OFF + 4].copy_from_slice(&action_count.to_le_bytes());
        // `status` (2612..2616) remains 0 in request.
        buf
    }
}

fn write_proto_hdr(slot: &mut [u8], hdr_type: i32, field_selector: u32, hdr_bytes: &[u8]) {
    debug_assert_eq!(slot.len(), 72);
    debug_assert!(hdr_bytes.len() <= 64);
    slot[0..4].copy_from_slice(&hdr_type.to_le_bytes());
    slot[4..8].copy_from_slice(&field_selector.to_le_bytes());
    slot[8..8 + hdr_bytes.len()].copy_from_slice(hdr_bytes);
}

/// Decoded response from `VIRTCHNL_OP_ADD_FDIR_FILTER` (`virtchnl_fdir_add`, 2616 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdirAddResponse {
    pub vsi_id: u16,
    pub validate_only: bool,
    pub flow_id: u32,
    pub status: FdirProgramStatus,
}

impl FdirAddResponse {
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_fdir_add", bytes, 2616)?;
        Ok(Self {
            vsi_id: read_u16_le(bytes, 0),
            validate_only: read_u16_le(bytes, 2) != 0,
            flow_id: read_u32_le(bytes, 4),
            status: FdirProgramStatus::from_raw(read_i32_le(bytes, 2612)),
        })
    }
}

/// Encode `VIRTCHNL_OP_DEL_FDIR_FILTER` request (`virtchnl_fdir_del`, 12 B).
pub fn encode_fdir_del(vsi_id: u16, flow_id: u32) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..2].copy_from_slice(&vsi_id.to_le_bytes());
    buf[2..4].copy_from_slice(&0u16.to_le_bytes());
    buf[4..8].copy_from_slice(&flow_id.to_le_bytes());
    buf[8..12].copy_from_slice(&0i32.to_le_bytes());
    buf
}

/// Decoded response from `VIRTCHNL_OP_DEL_FDIR_FILTER` (`virtchnl_fdir_del`, 12 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdirDelResponse {
    pub vsi_id: u16,
    pub flow_id: u32,
    pub status: FdirProgramStatus,
}

impl FdirDelResponse {
    #[cfg(test)]
    pub fn encode(&self) -> [u8; 12] {
        let mut buf = [0u8; 12];
        buf[0..2].copy_from_slice(&self.vsi_id.to_le_bytes());
        buf[4..8].copy_from_slice(&self.flow_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.status.to_raw().to_le_bytes());
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_fdir_del", bytes, 12)?;
        Ok(Self {
            vsi_id: read_u16_le(bytes, 0),
            flow_id: read_u32_le(bytes, 4),
            status: FdirProgramStatus::from_raw(read_i32_le(bytes, 8)),
        })
    }
}

// ============================================================================
// E810 PTP Wire Codecs & 32-to-64 Timestamp Extension
// ============================================================================

/// Direct BAR0 PHC register coordinates (`virtchnl_phc_regs`, 24 B).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PhcRegs {
    pub clock_hi: u32,
    pub clock_lo: u32,
    pub pcie_region: u8,
}

/// Decoded E810 PTP capabilities (`virtchnl_ptp_caps`, 48 B).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PtpCaps {
    pub phc_regs: PhcRegs,
    /// Bitmask of `PTP_CAP_*` flags.
    pub caps: u32,
    pub max_adj: i32,
    pub tx_tstamp_idx: u8,
    pub n_ext_ts: u8,
    pub n_per_out: u8,
    pub n_pins: u8,
    pub tx_tstamp_format: u8,
}

impl PtpCaps {
    #[cfg(test)]
    pub fn encode(&self) -> [u8; 48] {
        let mut buf = [0u8; 48];
        buf[0..4].copy_from_slice(&self.phc_regs.clock_hi.to_le_bytes());
        buf[4..8].copy_from_slice(&self.phc_regs.clock_lo.to_le_bytes());
        buf[8] = self.phc_regs.pcie_region;
        // 9..24: rsvd[15]
        buf[24..28].copy_from_slice(&self.caps.to_le_bytes());
        buf[28..32].copy_from_slice(&self.max_adj.to_le_bytes());
        buf[32] = self.tx_tstamp_idx;
        buf[33] = self.n_ext_ts;
        buf[34] = self.n_per_out;
        buf[35] = self.n_pins;
        buf[36] = self.tx_tstamp_format;
        // 37..48: rsvd[11]
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_ptp_caps", bytes, 48)?;
        Ok(Self {
            phc_regs: PhcRegs {
                clock_hi: read_u32_le(bytes, 0),
                clock_lo: read_u32_le(bytes, 4),
                pcie_region: bytes[8],
            },
            caps: read_u32_le(bytes, 24),
            max_adj: read_i32_le(bytes, 28),
            tx_tstamp_idx: bytes[32],
            n_ext_ts: bytes[33],
            n_per_out: bytes[34],
            n_pins: bytes[35],
            tx_tstamp_format: bytes[36],
        })
    }

    #[inline]
    pub const fn supports_rx_tstamp(self) -> bool {
        (self.caps & PTP_CAP_RX_TSTAMP) != 0
    }

    #[inline]
    pub const fn supports_read_phc(self) -> bool {
        (self.caps & PTP_CAP_READ_PHC) != 0
    }

    #[inline]
    pub const fn supports_phc_regs(self) -> bool {
        (self.caps & PTP_CAP_PHC_REGS) != 0
    }

    /// Populate PTP fields on [`IavfCapabilities`].
    pub fn apply_to_capabilities(self, caps: &mut IavfCapabilities) {
        caps.ptp_rx_timestamps = self.supports_rx_tstamp();
        caps.ptp_read_phc = self.supports_read_phc();
        caps.ptp_phc_regs = self.supports_phc_regs();
    }
}

/// Encode `virtchnl_phc_time` (16 B).
pub fn encode_phc_time(time_ns: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..8].copy_from_slice(&time_ns.to_le_bytes());
    buf
}

/// Decode `virtchnl_phc_time` (16 B) into 64-bit PHC nanoseconds.
pub fn decode_phc_time(bytes: &[u8]) -> io::Result<u64> {
    check_min_len("virtchnl_phc_time", bytes, 16)?;
    Ok(read_u64_le(bytes, 0))
}

// ============================================================================
// Asynchronous PF Events (`VIRTCHNL_OP_EVENT`)
// ============================================================================

/// Convert legacy `enum virtchnl_link_speed` bitmask into Mbps.
#[inline]
pub const fn legacy_link_speed_to_mbps(speed: u32) -> u32 {
    match speed {
        LINK_SPEED_100MB => 100,
        LINK_SPEED_1GB => 1_000,
        LINK_SPEED_2_5GB => 2_500,
        LINK_SPEED_5GB => 5_000,
        LINK_SPEED_10GB => 10_000,
        LINK_SPEED_20GB => 20_000,
        LINK_SPEED_25GB => 25_000,
        LINK_SPEED_40GB => 40_000,
        _ => 0,
    }
}

/// Decoded asynchronous PF event (`virtchnl_pf_event`, 16 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PfEvent {
    /// `VIRTCHNL_EVENT_LINK_CHANGE` (`1`).
    LinkChange {
        link_up: bool,
        link_speed_mbps: u32,
        severity: i32,
    },
    /// `VIRTCHNL_EVENT_RESET_IMPENDING` (`2`): PF is resetting this VF.
    ResetImpending { severity: i32 },
    /// `VIRTCHNL_EVENT_PF_DRIVER_CLOSE` (`3`): PF driver is shutting down.
    PfDriverClose { severity: i32 },
    /// Unrecognized event code preserved for diagnostics.
    Unknown { code: i32, severity: i32 },
}

impl PfEvent {
    pub fn decode(bytes: &[u8], adv_link_speed: bool) -> io::Result<Self> {
        check_min_len("virtchnl_pf_event", bytes, 16)?;
        let code = read_i32_le(bytes, 0);
        let word0 = read_u32_le(bytes, 4);
        let link_status = bytes[8] != 0;
        let severity = read_i32_le(bytes, 12);

        Ok(match code {
            EVENT_LINK_CHANGE => {
                let link_speed_mbps = if adv_link_speed {
                    word0
                } else {
                    legacy_link_speed_to_mbps(word0)
                };
                Self::LinkChange {
                    link_up: link_status,
                    link_speed_mbps,
                    severity,
                }
            }
            EVENT_RESET_IMPENDING => Self::ResetImpending { severity },
            EVENT_PF_DRIVER_CLOSE => Self::PfDriverClose { severity },
            other => Self::Unknown {
                code: other,
                severity,
            },
        })
    }

    #[cfg(test)]
    pub fn encode(&self, adv_link_speed: bool) -> [u8; 16] {
        let mut buf = [0u8; 16];
        match *self {
            Self::LinkChange {
                link_up,
                link_speed_mbps,
                severity,
            } => {
                buf[0..4].copy_from_slice(&EVENT_LINK_CHANGE.to_le_bytes());
                let raw_speed = if adv_link_speed {
                    link_speed_mbps
                } else {
                    mbps_to_legacy_link_speed(link_speed_mbps)
                };
                buf[4..8].copy_from_slice(&raw_speed.to_le_bytes());
                buf[8] = u8::from(link_up);
                buf[12..16].copy_from_slice(&severity.to_le_bytes());
            }
            Self::ResetImpending { severity } => {
                buf[0..4].copy_from_slice(&EVENT_RESET_IMPENDING.to_le_bytes());
                buf[12..16].copy_from_slice(&severity.to_le_bytes());
            }
            Self::PfDriverClose { severity } => {
                buf[0..4].copy_from_slice(&EVENT_PF_DRIVER_CLOSE.to_le_bytes());
                buf[12..16].copy_from_slice(&severity.to_le_bytes());
            }
            Self::Unknown { code, severity } => {
                buf[0..4].copy_from_slice(&code.to_le_bytes());
                buf[12..16].copy_from_slice(&severity.to_le_bytes());
            }
        }
        buf
    }
}

#[cfg(test)]
const fn mbps_to_legacy_link_speed(mbps: u32) -> u32 {
    match mbps {
        100 => LINK_SPEED_100MB,
        1_000 => LINK_SPEED_1GB,
        2_500 => LINK_SPEED_2_5GB,
        5_000 => LINK_SPEED_5GB,
        10_000 => LINK_SPEED_10GB,
        20_000 => LINK_SPEED_20GB,
        25_000 => LINK_SPEED_25GB,
        40_000 => LINK_SPEED_40GB,
        _ => LINK_SPEED_UNKNOWN,
    }
}

/// Outcome of `VIRTCHNL_OP_REQUEST_QUEUES`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestQueuesOutcome {
    /// PF accepted the request and initiated a VF reset (`RESET_IMPENDING` or
    /// `VFGEN_RSTAT` transition) to instantiate the new queue count.
    ResetInitiated,
    /// PF could not grant the requested queue count and reported the maximum
    /// currently available queue pairs.
    Limited { available_queue_pairs: u16 },
}

// ============================================================================
// High-Level `VirtchnlClient<B: BarAccess>` Session Manager
// ============================================================================

/// High-level Intel IAVF `virtchnl` v1 control-plane client over [`AdminQueue`].
///
/// Key guarantees:
/// - **Zero command/event desynchronization**: any async `VIRTCHNL_OP_EVENT`
///   (`LINK_CHANGE`, `RESET_IMPENDING`, `PF_DRIVER_CLOSE`) arriving while
///   waiting for a synchronous command reply is buffered into an internal FIFO
///   queue (drained via [`Self::poll_events`]) while continuing to await the
///   matching command response.
/// - **Fail-fast VF reset detection**: latches `reset_detected` on
///   `RESET_IMPENDING`, `PF_DRIVER_CLOSE`, or hardware `VFGEN_RSTAT` /
///   `ATQLEN` / `ARQLEN` reset/error transitions.
pub struct VirtchnlClient<B: BarAccess> {
    aq: AdminQueue<B>,
    timeout: Duration,
    negotiated_version: Option<VersionInfo>,
    vf_cap_flags: u32,
    max_vectors: u16,
    adv_link_speed: bool,
    link_up: bool,
    link_speed_mbps: u32,
    pending_events: VecDeque<PfEvent>,
    reset_detected: AtomicBool,
}

impl<B: BarAccess> fmt::Debug for VirtchnlClient<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtchnlClient")
            .field("aq", &self.aq)
            .field("timeout", &self.timeout)
            .field("negotiated_version", &self.negotiated_version)
            .field("vf_cap_flags", &format_args!("{:#x}", self.vf_cap_flags))
            .field("max_vectors", &self.max_vectors)
            .field("link_up", &self.link_up)
            .field("link_speed_mbps", &self.link_speed_mbps)
            .field("pending_events", &self.pending_events.len())
            .field("reset_detected", &self.reset_detected())
            .finish()
    }
}

impl<B: BarAccess> VirtchnlClient<B> {
    /// Wrap an initialized [`AdminQueue`] with the default 2 s command timeout.
    pub fn new(aq: AdminQueue<B>) -> Self {
        Self {
            aq,
            timeout: DEFAULT_VIRTCHNL_TIMEOUT,
            negotiated_version: None,
            vf_cap_flags: 0,
            max_vectors: 0,
            adv_link_speed: false,
            link_up: false,
            link_speed_mbps: 0,
            pending_events: VecDeque::new(),
            reset_detected: AtomicBool::new(false),
        }
    }

    /// Override the synchronous command reply timeout.
    #[cfg(test)]
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Returns `true` if a PF reset (`RESET_IMPENDING`, `PF_DRIVER_CLOSE`, or
    /// hardware `VFGEN_RSTAT`/`ATQLEN`/`ARQLEN` fault) has been latched.
    #[inline]
    pub fn reset_detected(&self) -> bool {
        self.reset_detected.load(Ordering::Acquire)
    }

    /// Negotiated `virtchnl` version if [`Self::negotiate_version`] or
    /// [`Self::handshake_and_get_resources`] has completed.
    #[cfg(test)]
    #[inline]
    pub const fn negotiated_version(&self) -> Option<VersionInfo> {
        self.negotiated_version
    }

    /// Mutably borrow the underlying [`AdminQueue`].
    #[inline]
    pub fn aq_mut(&mut self) -> &mut AdminQueue<B> {
        &mut self.aq
    }

    /// Drain any pending async [`PfEvent`]s buffered during prior commands or
    /// currently sitting in the ARQ.
    pub fn poll_events(&mut self) -> io::Result<Vec<PfEvent>> {
        if self.aq.is_enabled() {
            loop {
                match self.aq.poll_arq_msg() {
                    Ok(Some(msg)) if msg.v_opcode == OP_EVENT => {
                        let ev = PfEvent::decode(&msg.payload, self.adv_link_speed)?;
                        self.record_event(ev);
                    }
                    Ok(Some(_other)) => {
                        // Unsolicited non-event reply while idle; ignore to keep ring drained.
                    }
                    Ok(None) => break,
                    Err(err) => {
                        if err.kind() == io::ErrorKind::ConnectionReset {
                            self.reset_detected.store(true, Ordering::Release);
                        }
                        // Still deliver any already-buffered events before surfacing reset?
                        // Surface reset immediately when no events are queued; otherwise drain.
                        if self.pending_events.is_empty() {
                            return Err(err);
                        }
                        break;
                    }
                }
            }
        }
        Ok(self.pending_events.drain(..).collect())
    }

    fn record_event(&mut self, event: PfEvent) {
        match event {
            PfEvent::LinkChange {
                link_up,
                link_speed_mbps,
                ..
            } => {
                self.link_up = link_up;
                self.link_speed_mbps = link_speed_mbps;
            }
            PfEvent::ResetImpending { .. } | PfEvent::PfDriverClose { .. } => {
                self.link_up = false;
                self.reset_detected.store(true, Ordering::Release);
            }
            PfEvent::Unknown { .. } => {}
        }
        self.pending_events.push_back(event);
    }

    /// Send one synchronous `virtchnl` command and wait for its matching ARQ
    /// reply, buffering any interleaved `VIRTCHNL_OP_EVENT` notifications
    /// without desynchronizing the command/response stream.
    fn execute_cmd(&mut self, v_opcode: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
        if self.reset_detected() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("refusing virtchnl opcode {v_opcode}: VF reset already detected"),
            ));
        }

        if let Err(err) = self.aq.send_msg_to_pf(v_opcode, payload, self.timeout) {
            if err.kind() == io::ErrorKind::ConnectionReset {
                self.reset_detected.store(true, Ordering::Release);
            }
            return Err(err);
        }

        let deadline = Instant::now() + self.timeout;
        let mut spins: u32 = 0;
        loop {
            match self.aq.poll_arq_msg() {
                Ok(Some(msg)) => {
                    if msg.v_opcode == OP_EVENT {
                        let ev = PfEvent::decode(&msg.payload, self.adv_link_speed)?;
                        self.record_event(ev);
                        // Keep polling until the matching reply for `v_opcode` arrives so the
                        // ARQ stream never desynchronizes.
                        continue;
                    }
                    if msg.v_opcode != v_opcode {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "virtchnl reply opcode mismatch: expected {v_opcode}, got {}",
                                msg.v_opcode
                            ),
                        ));
                    }
                    if msg.v_retval != STATUS_SUCCESS {
                        return Err(virtchnl_status_to_io_error(v_opcode, msg.v_retval));
                    }
                    return Ok(msg.payload);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "timed out waiting for PF reply to virtchnl opcode {v_opcode} after {:?}",
                                self.timeout
                            ),
                        ));
                    }
                    spins = spins.saturating_add(1);
                    if spins < 64 {
                        std::hint::spin_loop();
                    } else {
                        thread::sleep(Duration::from_micros(50));
                    }
                }
                Err(err) => {
                    if err.kind() == io::ErrorKind::ConnectionReset {
                        self.reset_detected.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // Boot Handshake & Discovery
    // ------------------------------------------------------------------------

    /// Execute `VIRTCHNL_OP_VERSION` (requesting v1.1) and verify major version 1.
    pub fn negotiate_version(&mut self) -> io::Result<VersionInfo> {
        let req = VersionInfo::V1_1.encode();
        let resp = self.execute_cmd(OP_VERSION, &req)?;
        let peer = VersionInfo::decode(&resp)?;
        if peer.major != VIRTCHNL_VERSION_MAJOR {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "incompatible PF virtchnl major version {}.{} (expected {}.x)",
                    peer.major, peer.minor, VIRTCHNL_VERSION_MAJOR
                ),
            ));
        }
        self.negotiated_version = Some(peer);
        Ok(peer)
    }

    /// Execute `VIRTCHNL_OP_GET_VF_RESOURCES` requesting `requested_caps` (for
    /// v1.1) and decode the PF resource block + [`IavfCapabilities`].
    pub fn get_vf_resources(
        &mut self,
        requested_caps: u32,
        generation: DeviceGeneration,
    ) -> io::Result<VfResources> {
        let send_caps = self.negotiated_version.is_none_or(VersionInfo::is_v1_1);
        let caps_bytes = requested_caps.to_le_bytes();
        let payload: &[u8] = if send_caps { &caps_bytes } else { &[] };
        let resp = self.execute_cmd(OP_GET_VF_RESOURCES, payload)?;
        let res = VfResources::decode(&resp, generation)?;
        self.vf_cap_flags = res.vf_cap_flags;
        self.max_vectors = res.max_vectors;
        self.adv_link_speed = (res.vf_cap_flags & VF_CAP_ADV_LINK_SPEED) != 0;
        Ok(res)
    }

    /// Perform full `VERSION` (1.1) -> `GET_VF_RESOURCES` handshake using
    /// [`DEFAULT_REQUESTED_VF_CAPS`].
    pub fn handshake_and_get_resources(
        &mut self,
        generation: DeviceGeneration,
    ) -> io::Result<VfResources> {
        self.handshake_and_get_resources_with_caps(DEFAULT_REQUESTED_VF_CAPS, generation)
    }

    /// Perform full `VERSION` (1.1) -> `GET_VF_RESOURCES` handshake with a
    /// custom capability bitmask.
    pub fn handshake_and_get_resources_with_caps(
        &mut self,
        requested_caps: u32,
        generation: DeviceGeneration,
    ) -> io::Result<VfResources> {
        let _ = self.negotiate_version()?;
        self.get_vf_resources(requested_caps, generation)
    }

    /// Execute `VIRTCHNL_OP_GET_SUPPORTED_RXDIDS` and return the 64-bit
    /// `BIT(rxdid)` mask advertised by the PF.
    pub fn get_supported_rxdids(&mut self) -> io::Result<u64> {
        let resp = self.execute_cmd(OP_GET_SUPPORTED_RXDIDS, &[])?;
        check_min_len("virtchnl_supported_rxdids", &resp, 8)?;
        Ok(read_u64_le(&resp, 0))
    }

    /// Execute `VIRTCHNL_OP_REQUEST_QUEUES` to request `num_queue_pairs`.
    ///
    /// Per the Intel `virtchnl` protocol:
    /// - If the PF grants the request, it initiates a VF reset (`RESET_IMPENDING`
    ///   event or `VFGEN_RSTAT` reset transition) without sending a reply ->
    ///   returns `Ok(RequestQueuesOutcome::ResetInitiated)`.
    /// - If the PF cannot grant the requested count, it replies with the
    ///   maximum available queue pairs -> returns
    ///   `Ok(RequestQueuesOutcome::Limited { available_queue_pairs })`.
    pub fn request_queues(&mut self, num_queue_pairs: u16) -> io::Result<RequestQueuesOutcome> {
        if num_queue_pairs == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "REQUEST_QUEUES num_queue_pairs must be nonzero",
            ));
        }
        if self.reset_detected() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "refusing REQUEST_QUEUES: VF reset already detected",
            ));
        }

        let req = num_queue_pairs.to_le_bytes();
        if let Err(err) = self
            .aq
            .send_msg_to_pf(OP_REQUEST_QUEUES, &req, self.timeout)
        {
            if err.kind() == io::ErrorKind::ConnectionReset {
                self.reset_detected.store(true, Ordering::Release);
                return Ok(RequestQueuesOutcome::ResetInitiated);
            }
            return Err(err);
        }

        let deadline = Instant::now() + self.timeout;
        let mut spins: u32 = 0;
        loop {
            match self.aq.poll_arq_msg() {
                Ok(Some(msg)) if msg.v_opcode == OP_EVENT => {
                    let ev = PfEvent::decode(&msg.payload, self.adv_link_speed)?;
                    let is_reset = matches!(ev, PfEvent::ResetImpending { .. });
                    self.record_event(ev);
                    if is_reset {
                        return Ok(RequestQueuesOutcome::ResetInitiated);
                    }
                }
                Ok(Some(msg)) if msg.v_opcode == OP_REQUEST_QUEUES => {
                    if msg.v_retval != STATUS_SUCCESS {
                        return Err(virtchnl_status_to_io_error(OP_REQUEST_QUEUES, msg.v_retval));
                    }
                    check_min_len("virtchnl_vf_res_request", &msg.payload, 2)?;
                    let avail = read_u16_le(&msg.payload, 0);
                    return Ok(RequestQueuesOutcome::Limited {
                        available_queue_pairs: avail,
                    });
                }
                Ok(Some(msg)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unexpected virtchnl opcode {} while awaiting REQUEST_QUEUES",
                            msg.v_opcode
                        ),
                    ));
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for REQUEST_QUEUES outcome",
                        ));
                    }
                    spins = spins.saturating_add(1);
                    if spins < 64 {
                        std::hint::spin_loop();
                    } else {
                        thread::sleep(Duration::from_micros(50));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {
                    self.reset_detected.store(true, Ordering::Release);
                    return Ok(RequestQueuesOutcome::ResetInitiated);
                }
                Err(err) => return Err(err),
            }
        }
    }

    // ------------------------------------------------------------------------
    // Queue, IRQ Map, MAC Filter, Promiscuous, and Stats Configuration
    // ------------------------------------------------------------------------

    /// Execute `VIRTCHNL_OP_CONFIG_VSI_QUEUES`, automatically chunking large
    /// queue sets into batches of [`MAX_QUEUE_PAIRS_PER_MSG`] pairs so every
    /// AQ message fits cleanly within the 4 KiB Admin Queue buffer.
    pub fn config_vsi_queues(&mut self, vsi_id: u16, pairs: &[QueuePairConfig]) -> io::Result<()> {
        if pairs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "config_vsi_queues requires at least one queue pair",
            ));
        }
        for chunk in pairs.chunks(MAX_QUEUE_PAIRS_PER_MSG) {
            let payload = encode_config_vsi_queues(vsi_id, chunk)?;
            let _ = self.execute_cmd(OP_CONFIG_VSI_QUEUES, &payload)?;
        }
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_CONFIG_IRQ_MAP` with explicit vector mappings.
    pub fn config_irq_map(&mut self, vectors: &[VectorMap]) -> io::Result<()> {
        let payload = encode_config_irq_map(vectors)?;
        let _ = self.execute_cmd(OP_CONFIG_IRQ_MAP, &payload)?;
        Ok(())
    }

    /// Configure a valid DPDK-compatible polling-mode IRQ/writeback mapping
    /// for `num_rx_queues` / `num_tx_queues` (`1..=16`).
    ///
    /// Intel IAVF hardware requires active queues to be mapped to an ITR vector
    /// even in pure polling mode so descriptor writebacks fire cleanly. When
    /// the PF advertises `VF_OFFLOAD_WB_ON_ITR` and `max_vectors > 1`, enables
    /// `WB_ON_ITR` on vector 1 (`VFINT_DYN_CTLN1(0)`) with a 2 us interval;
    /// otherwise keeps vector 0 interrupts disabled (`VFINT_ICR0_ENA1 = 0`,
    /// `VFINT_DYN_CTL0 = ITR_IDX_NO_ITR << ITR_INDX_SHIFT`, `INTENA = 0`) and
    /// maps queues to vector 0 with `ITR_IDX_NO_ITR` so no unhandled MSI-X/INTx
    /// interrupts are asserted in pure polling mode.
    pub fn config_polling_irq_map(
        &mut self,
        vsi_id: u16,
        num_rx_queues: u16,
        num_tx_queues: u16,
    ) -> io::Result<()> {
        if num_rx_queues > 16 || num_tx_queues > 16 || (num_rx_queues == 0 && num_tx_queues == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "config_polling_irq_map queue counts ({num_rx_queues} rx, {num_tx_queues} tx) must be in 0..=16 and nonzero total"
                ),
            ));
        }
        let rxq_map = queue_mask_u16(num_rx_queues);
        let txq_map = queue_mask_u16(num_tx_queues);

        let wb_on_itr = (self.vf_cap_flags & VF_OFFLOAD_WB_ON_ITR) != 0 && self.max_vectors > 1;
        let (vector_id, itr_idx) = if wb_on_itr {
            let reg_val = (u32::from(ITR_IDX_0) << VFINT_DYN_CTL_ITR_INDX_SHIFT)
                | VFINT_DYN_CTL_WB_ON_ITR
                | (2u32 << VFINT_DYN_CTL_INTERVAL_SHIFT);
            self.aq.bar().write32(vfint_dyn_ctln(0), reg_val);
            self.aq.bar().flush();
            (1u16, ITR_IDX_0)
        } else {
            // Pure polling without WB_ON_ITR: match DPDK `iavf_disable_irq0`
            // so hardware never raises unhandled interrupts on vector 0.
            self.aq.bar().write32(VFINT_ICR0_ENA1, 0);
            self.aq.bar().write32(
                VFINT_DYN_CTL0,
                u32::from(ITR_IDX_NO_ITR) << VFINT_DYN_CTL_ITR_INDX_SHIFT,
            );
            self.aq.bar().flush();
            (0u16, ITR_IDX_NO_ITR)
        };

        self.config_irq_map(&[VectorMap {
            vsi_id,
            vector_id,
            rxq_map,
            txq_map,
            rxitr_idx: itr_idx,
            txitr_idx: itr_idx,
        }])
    }

    /// Execute `VIRTCHNL_OP_ENABLE_QUEUES` for the given RX/TX queue bitmasks.
    pub fn enable_queues(
        &mut self,
        vsi_id: u16,
        rx_queue_mask: u32,
        tx_queue_mask: u32,
    ) -> io::Result<()> {
        let req = encode_queue_select(vsi_id, rx_queue_mask, tx_queue_mask);
        let _ = self.execute_cmd(OP_ENABLE_QUEUES, &req)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_DISABLE_QUEUES` for the given RX/TX queue bitmasks.
    pub fn disable_queues(
        &mut self,
        vsi_id: u16,
        rx_queue_mask: u32,
        tx_queue_mask: u32,
    ) -> io::Result<()> {
        let req = encode_queue_select(vsi_id, rx_queue_mask, tx_queue_mask);
        let _ = self.execute_cmd(OP_DISABLE_QUEUES, &req)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_ENABLE_QUEUES_V2` (`VF_LARGE_NUM_QPAIRS`).
    pub fn enable_queues_v2(&mut self, vport_id: u16, chunks: &[QueueChunk]) -> io::Result<()> {
        let payload = encode_del_ena_dis_queues(vport_id, chunks)?;
        let _ = self.execute_cmd(OP_ENABLE_QUEUES_V2, &payload)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_DISABLE_QUEUES_V2` (`VF_LARGE_NUM_QPAIRS`).
    pub fn disable_queues_v2(&mut self, vport_id: u16, chunks: &[QueueChunk]) -> io::Result<()> {
        let payload = encode_del_ena_dis_queues(vport_id, chunks)?;
        let _ = self.execute_cmd(OP_DISABLE_QUEUES_V2, &payload)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_ADD_ETH_ADDR`.
    pub fn add_eth_addr(&mut self, vsi_id: u16, addrs: &[EthAddrEntry]) -> io::Result<()> {
        let payload = encode_eth_addr_list(vsi_id, addrs)?;
        let _ = self.execute_cmd(OP_ADD_ETH_ADDR, &payload)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_CONFIG_PROMISCUOUS_MODE`.
    pub fn config_promiscuous(
        &mut self,
        vsi_id: u16,
        unicast: bool,
        multicast: bool,
    ) -> io::Result<()> {
        let req = encode_promisc_info(vsi_id, unicast, multicast);
        let _ = self.execute_cmd(OP_CONFIG_PROMISCUOUS_MODE, &req)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_GET_STATS` and decode the 96-byte [`VirtchnlEthStats`].
    pub fn get_stats(&mut self, vsi_id: u16) -> io::Result<VirtchnlEthStats> {
        let req = encode_queue_select(vsi_id, 0, 0);
        let resp = self.execute_cmd(OP_GET_STATS, &req)?;
        VirtchnlEthStats::decode(&resp)
    }

    // ------------------------------------------------------------------------
    // RSS Configuration
    // ------------------------------------------------------------------------

    /// Execute `VIRTCHNL_OP_CONFIG_RSS_KEY`.
    pub fn config_rss_key(&mut self, vsi_id: u16, key: &[u8]) -> io::Result<()> {
        let payload = encode_rss_key(vsi_id, key)?;
        let _ = self.execute_cmd(OP_CONFIG_RSS_KEY, &payload)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_CONFIG_RSS_LUT`.
    pub fn config_rss_lut(&mut self, vsi_id: u16, lut: &[u8]) -> io::Result<()> {
        let payload = encode_rss_lut(vsi_id, lut)?;
        let _ = self.execute_cmd(OP_CONFIG_RSS_LUT, &payload)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_GET_RSS_HENA_CAPS` and return the 64-bit capability mask.
    pub fn get_rss_hena_caps(&mut self) -> io::Result<u64> {
        let resp = self.execute_cmd(OP_GET_RSS_HENA_CAPS, &[])?;
        check_min_len("virtchnl_rss_hena", &resp, 8)?;
        Ok(read_u64_le(&resp, 0))
    }

    /// Execute `VIRTCHNL_OP_SET_RSS_HENA`.
    pub fn set_rss_hena(&mut self, hena: u64) -> io::Result<()> {
        let req = hena.to_le_bytes();
        let _ = self.execute_cmd(OP_SET_RSS_HENA, &req)?;
        Ok(())
    }

    /// Execute `VIRTCHNL_OP_CONFIG_RSS_HFUNC`.
    pub fn config_rss_hfunc(&mut self, vsi_id: u16, algorithm: RssAlgorithm) -> io::Result<()> {
        let req = encode_rss_hfunc(vsi_id, algorithm)?;
        let _ = self.execute_cmd(OP_CONFIG_RSS_HFUNC, &req)?;
        Ok(())
    }

    /// Program legacy BAR0 `VFQF_*` RSS registers directly when the PF
    /// advertises `VF_OFFLOAD_RSS_REG` without `VF_OFFLOAD_RSS_AQ` / `RSS_PF`.
    pub fn configure_legacy_rss_regs(&self, key: &[u8], lut: &[u8], hena: u64) -> io::Result<()> {
        write_legacy_rss_regs(self.aq.bar(), key, lut, hena)
    }

    // ------------------------------------------------------------------------
    // E810 Flow Director (FDIR)
    // ------------------------------------------------------------------------

    /// Execute `VIRTCHNL_OP_ADD_FDIR_FILTER` (2616 B) and return the
    /// PF-assigned `flow_id`.
    ///
    /// Maps PF `STATUS_ERR_NOT_SUPPORTED` (`-64`) and `FdirProgramStatus::Invalid`
    /// to [`io::ErrorKind::Unsupported`] so callers degrade cleanly when the PF
    /// lacks `trust on` or on X710 devices without `FDIR_PF`.
    pub fn add_fdir_filter(&mut self, vsi_id: u16, spec: &FdirRuleSpec) -> io::Result<u32> {
        let req = spec.encode_add(vsi_id);
        let resp = self.execute_cmd(OP_ADD_FDIR_FILTER, &req)?;
        let decoded = FdirAddResponse::decode(&resp)?;
        if decoded.status != FdirProgramStatus::Success {
            return Err(decoded.status.into_io_error("VIRTCHNL_OP_ADD_FDIR_FILTER"));
        }
        Ok(decoded.flow_id)
    }

    /// Execute `VIRTCHNL_OP_DEL_FDIR_FILTER` (12 B) for `flow_id`.
    pub fn del_fdir_filter(&mut self, vsi_id: u16, flow_id: u32) -> io::Result<()> {
        let req = encode_fdir_del(vsi_id, flow_id);
        let resp = self.execute_cmd(OP_DEL_FDIR_FILTER, &req)?;
        let decoded = FdirDelResponse::decode(&resp)?;
        if decoded.status != FdirProgramStatus::Success {
            return Err(decoded.status.into_io_error("VIRTCHNL_OP_DEL_FDIR_FILTER"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // E810 PTP Hardware Clock & RX Timestamps
    // ------------------------------------------------------------------------

    /// Execute `VIRTCHNL_OP_1588_PTP_GET_CAPS` (48 B) requesting
    /// `PTP_CAP_RX_TSTAMP | PTP_CAP_READ_PHC | PTP_CAP_PHC_REGS`.
    pub fn get_ptp_caps(&mut self) -> io::Result<PtpCaps> {
        self.get_ptp_caps_with_mask(PTP_CAP_RX_TSTAMP | PTP_CAP_READ_PHC | PTP_CAP_PHC_REGS)
    }

    /// Execute `VIRTCHNL_OP_1588_PTP_GET_CAPS` (48 B) with a custom requested
    /// capability bitmask.
    pub fn get_ptp_caps_with_mask(&mut self, requested_caps: u32) -> io::Result<PtpCaps> {
        let mut req = [0u8; 48];
        req[24..28].copy_from_slice(&requested_caps.to_le_bytes());
        let resp = self.execute_cmd(OP_1588_PTP_GET_CAPS, &req)?;
        PtpCaps::decode(&resp)
    }

    /// Execute `VIRTCHNL_OP_1588_PTP_GET_TIME` (16 B) and return current
    /// 64-bit PHC time in nanoseconds.
    pub fn get_phc_time(&mut self) -> io::Result<u64> {
        let req = encode_phc_time(0);
        let resp = self.execute_cmd(OP_1588_PTP_GET_TIME, &req)?;
        decode_phc_time(&resp)
    }
}

// ============================================================================
// Internal Byte Codec & Status Mapping Helpers
// ============================================================================

#[inline]
fn queue_mask_u16(num_queues: u16) -> u16 {
    if num_queues >= 16 {
        u16::MAX
    } else {
        (1u16 << num_queues) - 1
    }
}

fn check_min_len(struct_name: &str, bytes: &[u8], min_len: usize) -> io::Result<()> {
    if bytes.len() < min_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "truncated {struct_name}: got {} bytes, need at least {min_len}",
                bytes.len()
            ),
        ));
    }
    Ok(())
}

/// Map a non-zero `enum virtchnl_status_code` into a descriptive [`io::Error`].
pub fn virtchnl_status_to_io_error(v_opcode: u32, v_retval: i32) -> io::Error {
    let (kind, label) = match v_retval {
        STATUS_ERR_NOT_SUPPORTED => (
            io::ErrorKind::Unsupported,
            "VIRTCHNL_STATUS_ERR_NOT_SUPPORTED",
        ),
        STATUS_ERR_PARAM => (io::ErrorKind::InvalidInput, "VIRTCHNL_STATUS_ERR_PARAM"),
        STATUS_ERR_NO_MEMORY => (io::ErrorKind::OutOfMemory, "VIRTCHNL_STATUS_ERR_NO_MEMORY"),
        STATUS_ERR_OPCODE_MISMATCH => (
            io::ErrorKind::InvalidInput,
            "VIRTCHNL_STATUS_ERR_OPCODE_MISMATCH",
        ),
        STATUS_ERR_INVALID_VF_ID => (
            io::ErrorKind::InvalidInput,
            "VIRTCHNL_STATUS_ERR_INVALID_VF_ID",
        ),
        STATUS_ERR_CQP_COMPL_ERROR => (io::ErrorKind::Other, "VIRTCHNL_STATUS_ERR_CQP_COMPL_ERROR"),
        STATUS_ERR_ADMIN_QUEUE_ERROR => (
            io::ErrorKind::Other,
            "VIRTCHNL_STATUS_ERR_ADMIN_QUEUE_ERROR",
        ),
        _ => (io::ErrorKind::Other, "VIRTCHNL_STATUS_ERR_UNKNOWN"),
    };
    io::Error::new(
        kind,
        format!("PF rejected virtchnl opcode {v_opcode} with {label} ({v_retval})"),
    )
}

#[inline]
fn put_u16_le(dst: &mut Vec<u8>, v: u16) {
    dst.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u32_le(dst: &mut Vec<u8>, v: u32) {
    dst.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn read_u16_le(src: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([src[off], src[off + 1]])
}

#[inline]
fn read_u32_le(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn read_i32_le(src: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
fn read_u64_le(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        src[off],
        src[off + 1],
        src[off + 2],
        src[off + 3],
        src[off + 4],
        src[off + 5],
        src[off + 6],
        src[off + 7],
    ])
}

// ============================================================================
// Comprehensive Unit Tests & Software MockPF Simulator
// ============================================================================

#[cfg(test)]
pub(crate) mod mock_pf {
    use super::*;
    use crate::{
        DeviceGeneration, RXDID_COMMS_GENERIC, RXDID_COMMS_OVS_1, RXDID_FLEX_NIC,
        aq::{
            AQ_DESC_SIZE, AQ_FLAG_BUF, AQ_FLAG_CMP, AQ_FLAG_DD, AQ_FLAG_LB, AQ_OPC_SEND_MSG_TO_PF,
            AQ_OPC_SEND_MSG_TO_VF, AqDesc,
        },
        mem::DmaRegion,
        regs::{
            BarAccess, MockBar, VF_ARQBAH, VF_ARQBAL, VF_ARQH, VF_ARQLEN, VF_ATQBAH, VF_ATQBAL,
            VF_ATQH, VF_ATQLEN, VF_ATQLEN_ENABLE, VF_ATQT, VFGEN_RSTAT, VfrState, qtx_tail,
        },
    };
    use std::{
        collections::VecDeque,
        ptr,
        sync::{Arc, Mutex, MutexGuard, atomic},
    };

    #[derive(Clone, Debug)]
    pub(crate) struct MockPfConfig {
        pub generation: DeviceGeneration,
        pub vf_cap_flags: u32,
        pub max_queue_pairs: u16,
        pub max_vectors: u16,
        pub max_mtu: u16,
        pub supported_rxdids: u64,
        pub vsi_id: u16,
        pub mac: [u8; 6],
        pub fdir_supported: bool,
        pub fdir_invalid_status: bool,
        pub ptp_caps: PtpCaps,
        pub phc_time_ns: u64,
        pub phc_step: u64,
        pub stats: VirtchnlEthStats,
        pub hena_caps: u64,
        pub request_queues_grant_limit: u16,
    }

    impl MockPfConfig {
        pub fn e810() -> Self {
            Self {
                generation: DeviceGeneration::E810,
                vf_cap_flags: DEFAULT_REQUESTED_VF_CAPS
                    | VF_OFFLOAD_CRC
                    | VF_LARGE_NUM_QPAIRS
                    | VF_OFFLOAD_ADV_RSS_PF,
                max_queue_pairs: 16,
                max_vectors: 17,
                max_mtu: 9702,
                supported_rxdids: (1u64 << RXDID_LEGACY_32B)
                    | (1u64 << RXDID_FLEX_NIC)
                    | (1u64 << RXDID_COMMS_GENERIC)
                    | (1u64 << RXDID_COMMS_OVS_1),
                vsi_id: 7,
                mac: [0x02, 0x00, 0x00, 0xE8, 0x10, 0x01],
                fdir_supported: true,
                fdir_invalid_status: false,
                ptp_caps: PtpCaps {
                    phc_regs: PhcRegs {
                        clock_hi: 0x0008_8004,
                        clock_lo: 0x0008_8000,
                        pcie_region: 0,
                    },
                    caps: PTP_CAP_RX_TSTAMP | PTP_CAP_READ_PHC | PTP_CAP_PHC_REGS,
                    max_adj: 100_000_000,
                    tx_tstamp_idx: 0,
                    n_ext_ts: 0,
                    n_per_out: 0,
                    n_pins: 0,
                    tx_tstamp_format: 1,
                },
                phc_time_ns: 0x0000_0005_FFFF_FF00,
                phc_step: 0,
                stats: VirtchnlEthStats {
                    rx_bytes: 123_456_789,
                    rx_unicast: 10_000,
                    rx_multicast: 42,
                    rx_broadcast: 7,
                    rx_discards: 3,
                    rx_unknown_protocol: 1,
                    tx_bytes: 987_654_321,
                    tx_unicast: 20_000,
                    tx_multicast: 5,
                    tx_broadcast: 2,
                    tx_discards: 0,
                    tx_errors: 0,
                },
                hena_caps: HENA_NONF_IPV4_TCP
                    | HENA_NONF_IPV4_TCP_SYN_NO_ACK
                    | HENA_NONF_IPV4_UDP
                    | HENA_NONF_IPV4_OTHER
                    | HENA_FRAG_IPV4,
                request_queues_grant_limit: 16,
            }
        }

        pub fn x710() -> Self {
            let caps = (DEFAULT_REQUESTED_VF_CAPS
                & !(VF_OFFLOAD_RX_FLEX_DESC
                    | VF_OFFLOAD_FDIR_PF
                    | VF_CAP_PTP
                    | VF_OFFLOAD_RSS_PF
                    | VF_OFFLOAD_RSS_AQ))
                | VF_OFFLOAD_RSS_REG;
            Self {
                generation: DeviceGeneration::X710,
                vf_cap_flags: caps,
                max_queue_pairs: 4,
                max_vectors: 5,
                max_mtu: 9706,
                supported_rxdids: 0,
                vsi_id: 3,
                fdir_supported: false,
                phc_time_ns: 0,
                request_queues_grant_limit: 4,
                stats: VirtchnlEthStats::default(),
                ..Self::e810()
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct FdirRule {
        pub flow_id: u32,
        pub queue: u16,
        src_ip: Option<[u8; 4]>,
        dst_ip: Option<[u8; 4]>,
        proto: Option<u8>,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        pub mark: Option<u32>,
    }

    impl FdirRule {
        pub fn matches(&self, f: &[u8]) -> bool {
            if f.len() < 34 || f[12..14] != [0x08, 0x00] {
                return false;
            }
            let tcp = 14 + usize::from(f[14] & 0x0f) * 4;
            let be16 = |o: usize| u16::from_be_bytes([f[o], f[o + 1]]);
            self.src_ip.is_none_or(|ip| f[26..30] == ip)
                && self.dst_ip.is_none_or(|ip| f[30..34] == ip)
                && self.proto.is_none_or(|p| f[23] == p)
                && self.src_port.is_none_or(|p| f[23] == 6 && f.len() >= tcp + 4 && be16(tcp) == p)
                && self.dst_port.is_none_or(|p| f[23] == 6 && f.len() >= tcp + 4 && be16(tcp + 2) == p)
        }

        fn decode(req: &[u8], flow_id: u32) -> Self {
            let mut r = Self {
                flow_id,
                queue: 0,
                src_ip: None,
                dst_ip: None,
                proto: None,
                src_port: None,
                dst_port: None,
                mark: None,
            };
            for layer in 0..read_i32_le(req, 12) as usize {
                let base = 16 + layer * 72;
                let (hdr, fields, buf) =
                    (read_i32_le(req, base), read_u32_le(req, base + 4), &req[base + 8..base + 72]);
                match hdr {
                    PROTO_HDR_IPV4 => {
                        if fields & PROTO_HDR_IPV4_FIELD_SRC != 0 { r.src_ip = Some(buf[12..16].try_into().unwrap()); }
                        if fields & PROTO_HDR_IPV4_FIELD_DST != 0 { r.dst_ip = Some(buf[16..20].try_into().unwrap()); }
                        if fields & PROTO_HDR_IPV4_FIELD_PROT != 0 { r.proto = Some(buf[9]); }
                    }
                    PROTO_HDR_TCP => {
                        r.proto = Some(6);
                        if fields & PROTO_HDR_TCP_FIELD_SRC_PORT != 0 { r.src_port = Some(u16::from_be_bytes([buf[0], buf[1]])); }
                        if fields & PROTO_HDR_TCP_FIELD_DST_PORT != 0 { r.dst_port = Some(u16::from_be_bytes([buf[2], buf[3]])); }
                    }
                    _ => {}
                }
            }
            for a in 0..read_i32_le(req, 2320) as usize {
                let base = 2324 + a * 36;
                match read_i32_le(req, base) {
                    ACTION_QUEUE => r.queue = read_u16_le(req, base + 4),
                    ACTION_MARK => r.mark = Some(read_u32_le(req, base + 4)),
                    _ => {}
                }
            }
            r
        }
    }

    struct DmaMapping {
        iova: u64,
        addr: usize,
        len: usize,
    }

    pub(crate) struct MockPfState {
        pub cfg: MockPfConfig,
        dma_maps: Vec<DmaMapping>,
        pre_reply_events: VecDeque<PfEvent>,
        pub received_ops: Vec<(u32, Vec<u8>)>,
        next_flow_id: u32,
        pub fdir: Vec<FdirRule>,
        pub configured_rxqs: Vec<RxQueueConfig>,
        pub configured_txqs: Vec<TxQueueConfig>,
        pub last_rss_key: Vec<u8>,
        pub last_rss_lut: Vec<u8>,
        pub last_hena: u64,
        pub last_hfunc: Option<u16>,
        pub enabled_rx_mask: u32,
        pub enabled_tx_mask: u32,
        pub tx_tails_at_enable: Vec<u32>,
        pub disable_masks: Vec<u32>,
        pub promisc_flags: u16,
        pub mac_filters: Vec<EthAddrEntry>,
        pub reset_countdown: u32,
    }

    /// Unified BAR0 + Admin Queue + virtchnl PF simulator shared by unit & loopback tests.
    pub(crate) struct MockPf {
        pub regs: MockBar,
        state: Mutex<MockPfState>,
    }

    impl MockPf {
        pub fn new(cfg: MockPfConfig) -> Arc<Self> {
            Arc::new(Self {
                regs: MockBar::new_active(),
                state: Mutex::new(MockPfState {
                    cfg,
                    dma_maps: Vec::new(),
                    pre_reply_events: VecDeque::new(),
                    received_ops: Vec::new(),
                    next_flow_id: 100,
                    fdir: Vec::new(),
                    configured_rxqs: Vec::new(),
                    configured_txqs: Vec::new(),
                    last_rss_key: Vec::new(),
                    last_rss_lut: Vec::new(),
                    last_hena: 0,
                    last_hfunc: None,
                    enabled_rx_mask: 0,
                    enabled_tx_mask: 0,
                    tx_tails_at_enable: Vec::new(),
                    disable_masks: Vec::new(),
                    promisc_flags: 0,
                    mac_filters: Vec::new(),
                    reset_countdown: 0,
                }),
            })
        }

        pub fn st(&self) -> MutexGuard<'_, MockPfState> {
            self.state.lock().unwrap()
        }

        pub fn register_dma(&self, reg: &DmaRegion) {
            self.st().dma_maps.push(DmaMapping {
                iova: reg.iova(),
                addr: reg.as_ptr() as usize,
                len: reg.mapped_len(),
            });
        }

        pub fn enqueue_pre_reply_event(&self, ev: PfEvent) {
            self.st().pre_reply_events.push_back(ev);
        }

        pub fn inject_event(&self, ev: PfEvent) {
            let st = self.st();
            let adv_link = (st.cfg.vf_cap_flags & VF_CAP_ADV_LINK_SPEED) != 0;
            self.push_arq(&st.dma_maps, OP_EVENT, STATUS_SUCCESS, &ev.encode(adv_link));
        }

        pub fn phc_now(&self) -> u64 {
            self.st().cfg.phc_time_ns
        }

        pub fn fdir_lookup(&self, f: &[u8]) -> Option<(u16, u32)> {
            self.st()
                .fdir
                .iter()
                .find(|r| r.matches(f))
                .map(|r| (r.queue, r.mark.unwrap_or(0)))
        }

        fn translate(maps: &[DmaMapping], iova: u64, len: usize) -> *mut u8 {
            for m in maps.iter().rev() {
                if iova >= m.iova {
                    let off = (iova - m.iova) as usize;
                    if off.checked_add(len).is_some_and(|end| end <= m.len) {
                        return (m.addr + off) as *mut u8;
                    }
                }
            }
            panic!("MockPf unmapped DMA iova={iova:#x} len={len}");
        }

        fn push_arq(&self, maps: &[DmaMapping], v_opcode: u32, v_retval: i32, payload: &[u8]) {
            let base = (u64::from(self.regs.read32(VF_ARQBAH)) << 32)
                | u64::from(self.regs.read32(VF_ARQBAL));
            let len = (self.regs.read32(VF_ARQLEN) & 0x3FF) as usize;
            let head = (self.regs.read32(VF_ARQH) & 0x3FF) as usize;
            let desc_ptr =
                Self::translate(maps, base + (head * AQ_DESC_SIZE) as u64, AQ_DESC_SIZE)
                    .cast::<AqDesc>();
            let mut desc = unsafe { ptr::read_volatile(desc_ptr) };
            assert_ne!(desc.flags_host() & AQ_FLAG_BUF, 0);
            assert_eq!(desc.flags_host() & AQ_FLAG_DD, 0, "ARQ overrun");
            if !payload.is_empty() {
                let buf = Self::translate(maps, desc.dma_addr(), payload.len());
                unsafe { ptr::copy_nonoverlapping(payload.as_ptr(), buf, payload.len()) };
            }
            desc.opcode = AQ_OPC_SEND_MSG_TO_VF.to_le();
            desc.datalen = (payload.len() as u16).to_le();
            desc.retval = 0;
            desc.cookie_high = v_opcode.to_le();
            desc.cookie_low = (v_retval as u32).to_le();
            desc.flags = (desc.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le();
            atomic::fence(Ordering::Release);
            unsafe { ptr::write_volatile(desc_ptr, desc) };
            self.regs.write32(VF_ARQH, ((head + 1) % len) as u32);
        }

        fn handle_virtchnl(&self, st: &mut MockPfState, op: u32, req: &[u8]) {
            st.received_ops.push((op, req.to_vec()));
            let adv_link = (st.cfg.vf_cap_flags & VF_CAP_ADV_LINK_SPEED) != 0;
            while let Some(ev) = st.pre_reply_events.pop_front() {
                self.push_arq(&st.dma_maps, OP_EVENT, STATUS_SUCCESS, &ev.encode(adv_link));
            }
            let ok = |payload: &[u8]| self.push_arq(&st.dma_maps, op, STATUS_SUCCESS, payload);
            match op {
                OP_VERSION => {
                    assert_eq!(req.len(), 8);
                    assert_eq!(VersionInfo::decode(req).unwrap(), VersionInfo::V1_1);
                    ok(&VersionInfo::V1_1.encode());
                }
                OP_GET_VF_RESOURCES => {
                    assert_eq!(req.len(), 4);
                    let granted = read_u32_le(req, 0) & st.cfg.vf_cap_flags;
                    let (rss_key_size, rss_lut_size) = if (granted & VF_OFFLOAD_RSS_PF) != 0 {
                        (DEFAULT_RSS_KEY_LEN as u32, 64)
                    } else {
                        (0, 0)
                    };
                    let vsi = VsiResource {
                        vsi_id: st.cfg.vsi_id,
                        num_queue_pairs: st.cfg.max_queue_pairs,
                        vsi_type: VSI_TYPE_SRIOV,
                        qset_handle: 1,
                        default_mac_addr: st.cfg.mac,
                    };
                    ok(&VfResources::encode_wire(
                        st.cfg.max_queue_pairs,
                        st.cfg.max_vectors,
                        st.cfg.max_mtu,
                        granted,
                        rss_key_size,
                        rss_lut_size,
                        &[vsi],
                    ));
                }
                OP_GET_SUPPORTED_RXDIDS => {
                    assert!(req.is_empty());
                    ok(&st.cfg.supported_rxdids.to_le_bytes());
                }
                OP_REQUEST_QUEUES => {
                    assert_eq!(req.len(), 2);
                    let want = read_u16_le(req, 0);
                    if want <= st.cfg.request_queues_grant_limit {
                        st.cfg.max_queue_pairs = want;
                        let ev = PfEvent::ResetImpending {
                            severity: PF_EVENT_SEVERITY_CERTAIN_DOOM,
                        };
                        self.push_arq(&st.dma_maps, OP_EVENT, STATUS_SUCCESS, &ev.encode(adv_link));
                        self.regs.write32(VFGEN_RSTAT, VfrState::InProgress as u32);
                        st.reset_countdown = 3;
                    } else {
                        ok(&st.cfg.request_queues_grant_limit.to_le_bytes());
                    }
                }
                OP_CONFIG_VSI_QUEUES => {
                    assert!(req.len() >= 72);
                    let n = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 72 + n * 64);
                    for i in 0..n {
                        let qp = QueuePairConfig::decode(&req[8 + i * 64..72 + i * 64]).unwrap();
                        st.configured_txqs.push(qp.txq);
                        st.configured_rxqs.push(qp.rxq);
                    }
                    ok(&[]);
                }
                OP_CONFIG_IRQ_MAP => {
                    assert!(req.len() >= 14);
                    let n = usize::from(read_u16_le(req, 0));
                    assert_eq!(req.len(), 14 + n * 12);
                    ok(&[]);
                }
                OP_ENABLE_QUEUES => {
                    assert_eq!(req.len(), 12);
                    let rx_mask = read_u32_le(req, 4);
                    st.enabled_rx_mask |= rx_mask;
                    st.enabled_tx_mask |= read_u32_le(req, 8);
                    for q in 0..st.cfg.max_queue_pairs {
                        if (rx_mask & (1u32 << q)) != 0 {
                            st.tx_tails_at_enable.push(self.regs.read32(qtx_tail(q)));
                        }
                    }
                    ok(&[]);
                }
                OP_DISABLE_QUEUES => {
                    assert_eq!(req.len(), 12);
                    let rx_mask = read_u32_le(req, 4);
                    st.enabled_rx_mask &= !rx_mask;
                    st.enabled_tx_mask &= !read_u32_le(req, 8);
                    st.disable_masks.push(rx_mask);
                    ok(&[]);
                }
                OP_ENABLE_QUEUES_V2 | OP_DISABLE_QUEUES_V2 => {
                    assert!(req.len() >= 16);
                    let n = usize::from(read_u16_le(req, 4));
                    assert_eq!(req.len(), 16 + (n - 1) * 8);
                    ok(&[]);
                }
                OP_ADD_ETH_ADDR => {
                    assert!(req.len() >= 12);
                    let n = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 12 + n * 8);
                    for i in 0..n {
                        st.mac_filters.push(EthAddrEntry::decode(&req[4 + i * 8..12 + i * 8]).unwrap());
                    }
                    ok(&[]);
                }
                OP_CONFIG_PROMISCUOUS_MODE => {
                    assert_eq!(req.len(), 4);
                    st.promisc_flags = read_u16_le(req, 2);
                    ok(&[]);
                }
                OP_GET_STATS => {
                    assert_eq!(req.len(), 12);
                    ok(&st.cfg.stats.encode());
                }
                OP_CONFIG_RSS_KEY => {
                    assert!(req.len() >= 6);
                    let n = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 6 + n - 1);
                    st.last_rss_key = req[4..4 + n].to_vec();
                    ok(&[]);
                }
                OP_CONFIG_RSS_LUT => {
                    assert!(req.len() >= 6);
                    let n = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 6 + n - 1);
                    st.last_rss_lut = req[4..4 + n].to_vec();
                    ok(&[]);
                }
                OP_GET_RSS_HENA_CAPS => {
                    assert!(req.is_empty());
                    ok(&st.cfg.hena_caps.to_le_bytes());
                }
                OP_SET_RSS_HENA => {
                    assert_eq!(req.len(), 8);
                    st.last_hena = read_u64_le(req, 0);
                    ok(&[]);
                }
                OP_CONFIG_RSS_HFUNC => {
                    assert_eq!(req.len(), 8);
                    st.last_hfunc = Some(read_u16_le(req, 2));
                    ok(&[]);
                }
                OP_ADD_FDIR_FILTER => {
                    assert_eq!(req.len(), 2616);
                    if !st.cfg.fdir_supported {
                        self.push_arq(&st.dma_maps, op, STATUS_ERR_NOT_SUPPORTED, &[]);
                        return;
                    }
                    let mut reply = req.to_vec();
                    if st.cfg.fdir_invalid_status {
                        reply[2612..2616].copy_from_slice(&FdirProgramStatus::Invalid.to_raw().to_le_bytes());
                    } else {
                        let flow_id = st.next_flow_id;
                        st.next_flow_id += 1;
                        st.fdir.push(FdirRule::decode(req, flow_id));
                        reply[4..8].copy_from_slice(&flow_id.to_le_bytes());
                        reply[2612..2616].copy_from_slice(&FdirProgramStatus::Success.to_raw().to_le_bytes());
                    }
                    ok(&reply);
                }
                OP_DEL_FDIR_FILTER => {
                    assert_eq!(req.len(), 12);
                    if !st.cfg.fdir_supported {
                        self.push_arq(&st.dma_maps, op, STATUS_ERR_NOT_SUPPORTED, &[]);
                        return;
                    }
                    let (vsi_id, flow_id) = (read_u16_le(req, 0), read_u32_le(req, 4));
                    let before = st.fdir.len();
                    st.fdir.retain(|r| r.flow_id != flow_id);
                    let status = if st.fdir.len() < before {
                        FdirProgramStatus::Success
                    } else {
                        FdirProgramStatus::NonExist
                    };
                    ok(&FdirDelResponse { vsi_id, flow_id, status }.encode());
                }
                OP_1588_PTP_GET_CAPS if (st.cfg.vf_cap_flags & VF_CAP_PTP) != 0 => {
                    assert_eq!(req.len(), 48);
                    let mut resp = st.cfg.ptp_caps;
                    resp.caps &= PtpCaps::decode(req).unwrap().caps;
                    ok(&resp.encode());
                }
                OP_1588_PTP_GET_TIME => {
                    assert_eq!(req.len(), 16);
                    let now = st.cfg.phc_time_ns;
                    st.cfg.phc_time_ns += st.cfg.phc_step;
                    ok(&encode_phc_time(now));
                }
                other => self.push_arq(&st.dma_maps, other, STATUS_ERR_NOT_SUPPORTED, &[]),
            }
        }
    }

    impl BarAccess for MockPf {
        fn len(&self) -> usize {
            self.regs.len()
        }

        fn read32(&self, offset: usize) -> u32 {
            if offset == VFGEN_RSTAT {
                let mut st = self.st();
                if st.reset_countdown > 0 {
                    st.reset_countdown -= 1;
                    if st.reset_countdown == 0 {
                        self.regs.write32(VFGEN_RSTAT, VfrState::VfActive as u32);
                    }
                }
            }
            self.regs.read32(offset)
        }

        fn write32(&self, offset: usize, value: u32) {
            self.regs.write32(offset, value);
            if offset != VF_ATQT || (self.regs.read32(VF_ATQLEN) & VF_ATQLEN_ENABLE) == 0 {
                return;
            }
            let mut st = self.st();
            let ring_len = (self.regs.read32(VF_ATQLEN) & 0x3FF) as usize;
            let atq_base = (u64::from(self.regs.read32(VF_ATQBAH)) << 32)
                | u64::from(self.regs.read32(VF_ATQBAL));
            let mut atqh = (self.regs.read32(VF_ATQH) & 0x3FF) as usize;
            let atqt = (value & 0x3FF) as usize;
            while atqh != atqt {
                let desc_ptr =
                    Self::translate(&st.dma_maps, atq_base + (atqh * AQ_DESC_SIZE) as u64, AQ_DESC_SIZE)
                        .cast::<AqDesc>();
                let mut desc = unsafe { ptr::read_volatile(desc_ptr) };
                assert_eq!(desc.opcode_host(), AQ_OPC_SEND_MSG_TO_PF);
                let dlen = usize::from(desc.datalen_host());
                if dlen > 512 {
                    assert_ne!(desc.flags_host() & AQ_FLAG_LB, 0, "AQ_FLAG_LB required for >512B");
                }
                let payload = if dlen > 0 {
                    let buf = Self::translate(&st.dma_maps, desc.dma_addr(), dlen);
                    unsafe { std::slice::from_raw_parts(buf, dlen).to_vec() }
                } else {
                    Vec::new()
                };
                let op = desc.cookie_high_host();
                desc.flags = (desc.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le();
                desc.retval = 0;
                unsafe { ptr::write_volatile(desc_ptr, desc) };
                atqh = (atqh + 1) % ring_len;
                self.regs.write32(VF_ATQH, atqh as u32);
                self.handle_virtchnl(&mut st, op, &payload);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock_pf::{MockPf, MockPfConfig};
    use super::*;
    use crate::{
        DEFAULT_RSS_KEY, RXDID_COMMS_OVS_1, RxDescriptorFormat,
        aq::DEFAULT_AQ_RING_LEN,
        mem::{DmaRegion, HugepagePolicy, IovaAllocator},
    };
    use std::sync::Arc;

    fn make_client(pf: Arc<MockPf>) -> VirtchnlClient<Arc<MockPf>> {
        let alloc = IovaAllocator::new();
        let aq = AdminQueue::new(pf.clone(), DEFAULT_AQ_RING_LEN, |len| {
            let reg = DmaRegion::allocate_ring_unmapped(len, HugepagePolicy::RegularOnly, &alloc)?;
            pf.register_dma(&reg);
            Ok(reg)
        })
        .unwrap();
        let mut client = VirtchnlClient::new(aq);
        client.set_timeout(Duration::from_millis(250));
        client
    }

    #[test]
    fn full_vf_boot_handshake_rss_queues_stats_and_v2_ops() {
        let pf = MockPf::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());

        let mut vf_res = client
            .handshake_and_get_resources(DeviceGeneration::E810)
            .unwrap();
        assert_eq!(client.negotiated_version(), Some(VersionInfo::V1_1));
        assert_eq!(vf_res.primary_vsi.vsi_id, 7);
        assert_eq!(vf_res.primary_vsi.default_mac_addr, [0x02, 0x00, 0x00, 0xE8, 0x10, 0x01]);
        assert!(vf_res.capabilities.rx_flex_desc && vf_res.capabilities.fdir_pf);
        assert!(vf_res.capabilities.rss_pf && vf_res.capabilities.wb_on_itr);
        assert_eq!(vf_res.capabilities.max_mtu, 9702);

        let rxdid_mask = client.get_supported_rxdids().unwrap();
        let active_rxdid = RxDescriptorFormat::Auto
            .select_rxdid(vf_res.capabilities.rx_flex_desc, rxdid_mask)
            .unwrap();
        assert_eq!(active_rxdid, RXDID_COMMS_OVS_1);
        vf_res.capabilities.supported_rxdids = rxdid_mask;
        vf_res.capabilities.active_rxdid = active_rxdid;

        let ptp_caps = client.get_ptp_caps().unwrap();
        assert!(ptp_caps.supports_rx_tstamp() && ptp_caps.supports_read_phc() && ptp_caps.supports_phc_regs());
        ptp_caps.apply_to_capabilities(&mut vf_res.capabilities);
        assert!(vf_res.capabilities.supports_rx_timestamps());

        let pairs: Vec<QueuePairConfig> = (0..2u16)
            .map(|q| QueuePairConfig {
                txq: TxQueueConfig {
                    vsi_id: 7,
                    queue_id: q,
                    ring_len: 1024,
                    dma_ring_addr: 0x1000_0000 + u64::from(q) * 0x20_0000,
                },
                rxq: RxQueueConfig {
                    vsi_id: 7,
                    queue_id: q,
                    ring_len: 1024,
                    databuffer_size: 2048,
                    max_pkt_size: 1526,
                    crc_disable: false,
                    rxdid: active_rxdid,
                    rx_timestamp: true,
                    dma_ring_addr: 0x2000_0000 + u64::from(q) * 0x20_0000,
                },
            })
            .collect();
        client.config_vsi_queues(7, &pairs).unwrap();
        {
            let st = pf.st();
            assert_eq!(st.configured_rxqs.len(), 2);
            assert_eq!(st.configured_rxqs[0].rxdid, RXDID_COMMS_OVS_1);
            assert!(st.configured_rxqs[0].rx_timestamp);
            assert_eq!(st.configured_rxqs[0].databuffer_size, 2048);
            assert_eq!(st.configured_txqs[1].dma_ring_addr, 0x1020_0000);
        }

        client.config_polling_irq_map(7, 2, 2).unwrap();
        assert_ne!(pf.read32(vfint_dyn_ctln(0)) & VFINT_DYN_CTL_WB_ON_ITR, 0);

        client.config_rss_key(7, &DEFAULT_RSS_KEY).unwrap();
        let lut: Vec<u8> = (0..64u8).map(|i| i % 2).collect();
        client.config_rss_lut(7, &lut).unwrap();
        let hena = client.get_rss_hena_caps().unwrap() & hena_mask_for_ipv4(true, true, true);
        client.set_rss_hena(hena).unwrap();
        client.config_rss_hfunc(7, RssAlgorithm::Toeplitz).unwrap();
        {
            let st = pf.st();
            assert_eq!(st.last_rss_key, DEFAULT_RSS_KEY);
            assert_eq!(st.last_rss_lut, lut);
            assert_eq!(st.last_hena, hena);
            assert_eq!(st.last_hfunc, Some(RSS_ALG_TOEPLITZ_ASYMMETRIC));
        }

        client.add_eth_addr(7, &[EthAddrEntry::primary([0x02, 0x00, 0x00, 0xE8, 0x10, 0x01])]).unwrap();
        client.config_promiscuous(7, true, false).unwrap();
        assert_eq!(pf.st().promisc_flags, FLAG_VF_UNICAST_PROMISC);

        client.enable_queues(7, 0b11, 0b11).unwrap();
        assert_eq!(pf.st().enabled_rx_mask, 0b11);
        let stats = client.get_stats(7).unwrap();
        assert_eq!((stats.rx_bytes, stats.tx_bytes, stats.rx_discards), (123_456_789, 987_654_321, 3));

        client.disable_queues(7, 0b11, 0b11).unwrap();
        assert_eq!(pf.st().enabled_rx_mask, 0);
        client.enable_queues_v2(7, &[QueueChunk::tx(0, 2), QueueChunk::rx(0, 2)]).unwrap();
        client.disable_queues_v2(7, &[QueueChunk::tx(0, 2), QueueChunk::rx(0, 2)]).unwrap();
    }

    #[test]
    fn fdir_all_three_patterns_with_mark_and_unsupported_degradation() {
        let pf = MockPf::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());
        client.handshake_and_get_resources(DeviceGeneration::E810).unwrap();

        let rule1 = FdirRuleSpec::ipv4_dst_proto([10, 0, 1, 5], 6, 2, Some(0xCAFE));
        let wire1 = rule1.encode_add(7);
        assert_eq!(wire1.len(), 2616);
        assert_eq!((read_i32_le(&wire1, 12), read_i32_le(&wire1, 16), read_i32_le(&wire1, 88)), (2, PROTO_HDR_ETH, PROTO_HDR_IPV4));
        assert_eq!(read_u32_le(&wire1, 92), PROTO_HDR_IPV4_FIELD_DST | PROTO_HDR_IPV4_FIELD_PROT);
        assert_eq!(wire1[105], 6);
        assert_eq!(&wire1[112..116], &[10, 0, 1, 5]);
        assert_eq!((read_i32_le(&wire1, 2320), read_i32_le(&wire1, 2324), read_u16_le(&wire1, 2328)), (2, ACTION_QUEUE, 2));
        assert_eq!((read_i32_le(&wire1, 2360), read_u32_le(&wire1, 2364)), (ACTION_MARK, 0xCAFE));
        let id1 = client.add_fdir_filter(7, &rule1).unwrap();

        let rule2 = FdirRuleSpec::ipv4_tcp_dst([192, 168, 10, 20], 443, 1, None);
        let wire2 = rule2.encode_add(7);
        assert_eq!((read_i32_le(&wire2, 12), read_i32_le(&wire2, 160), read_u32_le(&wire2, 164)), (3, PROTO_HDR_TCP, PROTO_HDR_TCP_FIELD_DST_PORT));
        assert_eq!(&wire2[170..172], &443u16.to_be_bytes());
        assert_eq!(read_i32_le(&wire2, 2320), 1);
        let id2 = client.add_fdir_filter(7, &rule2).unwrap();

        let rule3 = FdirRuleSpec::ipv4_tcp_4tuple([10, 1, 2, 3], [10, 4, 5, 6], 54321, 8080, 3, Some(42));
        let wire3 = rule3.encode_add(7);
        assert_eq!(read_u32_le(&wire3, 92), PROTO_HDR_IPV4_FIELD_SRC | PROTO_HDR_IPV4_FIELD_DST);
        assert_eq!(read_u32_le(&wire3, 164), PROTO_HDR_TCP_FIELD_SRC_PORT | PROTO_HDR_TCP_FIELD_DST_PORT);
        assert_eq!((&wire3[168..170], &wire3[170..172]), (&54321u16.to_be_bytes()[..], &8080u16.to_be_bytes()[..]));
        let id3 = client.add_fdir_filter(7, &rule3).unwrap();
        assert!(id1 != id2 && id2 != id3);

        client.del_fdir_filter(7, id1).unwrap();
        assert_eq!(client.del_fdir_filter(7, id1).unwrap_err().kind(), io::ErrorKind::NotFound);
        client.del_fdir_filter(7, id2).unwrap();
        client.del_fdir_filter(7, id3).unwrap();

        pf.st().cfg.fdir_invalid_status = true;
        assert_eq!(client.add_fdir_filter(7, &rule1).unwrap_err().kind(), io::ErrorKind::Unsupported);
        pf.st().cfg.fdir_supported = false;
        assert_eq!(client.add_fdir_filter(7, &rule1).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(client.del_fdir_filter(7, id1).unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn ptp_get_caps_phc_time_and_32_to_64_wraparound() {
        let pf = MockPf::new(MockPfConfig::e810());
        let mut client = make_client(pf);
        client.handshake_and_get_resources(DeviceGeneration::E810).unwrap();

        let caps = client.get_ptp_caps().unwrap();
        assert_eq!((caps.phc_regs.clock_lo, caps.phc_regs.clock_hi, caps.max_adj), (0x0008_8000, 0x0008_8004, 100_000_000));
        let phc = client.get_phc_time().unwrap();
        assert_eq!(phc, 0x0000_0005_FFFF_FF00);
        assert_eq!(crate::desc::extend_rx_timestamp(0x0000_0080, phc), 0x0000_0006_0000_0080);
        assert_eq!(crate::desc::extend_rx_timestamp(0xFFFF_FE00, phc), 0x0000_0005_FFFF_FE00);
        assert_eq!(crate::desc::extend_rx_timestamp(0xFFFF_FF00, 0x0000_0006_0000_0080), 0x0000_0005_FFFF_FF00);
        let base = 0x0000_0010_0000_0000u64;
        assert_eq!(crate::desc::extend_rx_timestamp(0x7FFF_FFFF, base), base + 0x7FFF_FFFF);
        assert_eq!(crate::desc::extend_rx_timestamp(0x8000_0000, base), base - 0x8000_0000);
    }

    #[test]
    fn async_events_mid_command_buffer_without_desync_and_latch_reset() {
        let pf = MockPf::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());
        client.handshake_and_get_resources(DeviceGeneration::E810).unwrap();

        let link_ev = PfEvent::LinkChange { link_up: true, link_speed_mbps: 100_000, severity: PF_EVENT_SEVERITY_INFO };
        let reset_ev = PfEvent::ResetImpending { severity: PF_EVENT_SEVERITY_CERTAIN_DOOM };
        pf.enqueue_pre_reply_event(link_ev);
        pf.enqueue_pre_reply_event(reset_ev);

        let stats = client.get_stats(7).unwrap();
        assert_eq!((stats.rx_unicast, stats.tx_unicast), (10_000, 20_000));
        assert!(client.reset_detected());
        assert_eq!(client.poll_events().unwrap(), vec![link_ev, reset_ev]);
        assert!(client.poll_events().unwrap().is_empty());
        assert_eq!(client.get_stats(7).unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn request_queues_reset_vf_and_legacy_rss_regs() {
        let pf = MockPf::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());
        client.handshake_and_get_resources(DeviceGeneration::E810).unwrap();

        assert_eq!(client.request_queues(32).unwrap(), RequestQueuesOutcome::Limited { available_queue_pairs: 16 });
        assert!(!client.reset_detected());

        let lut: Vec<u8> = (0..64u8).map(|i| i & 3).collect();
        let hena = hena_mask_for_ipv4(true, true, false);
        client.configure_legacy_rss_regs(&DEFAULT_RSS_KEY, &lut, hena).unwrap();
        assert_eq!((pf.read32(vfqf_hena(0)), pf.read32(vfqf_hena(1))), (hena as u32, (hena >> 32) as u32));
        assert_eq!(pf.read32(vfqf_hkey(0)), u32::from_le_bytes(DEFAULT_RSS_KEY[0..4].try_into().unwrap()));
        assert_eq!(pf.read32(vfqf_hlut(0)), u32::from_le_bytes([0, 1, 2, 3]));

        let legacy_ev = PfEvent::LinkChange { link_up: true, link_speed_mbps: 25_000, severity: PF_EVENT_SEVERITY_INFO };
        let enc = legacy_ev.encode(false);
        assert_eq!(read_u32_le(&enc, 4), LINK_SPEED_25GB);
        assert_eq!(PfEvent::decode(&enc, false).unwrap(), legacy_ev);

        assert_eq!(client.request_queues(8).unwrap(), RequestQueuesOutcome::ResetInitiated);
        assert!(client.reset_detected());
    }

    #[test]
    fn x710_legacy_mode_polling_vector0_and_chunked_vsi_queues() {
        let mut cfg = MockPfConfig::e810();
        cfg.vf_cap_flags = VF_OFFLOAD_L2 | VF_OFFLOAD_RSS_PF | VF_OFFLOAD_RSS_REG;
        cfg.max_vectors = 1;
        cfg.max_queue_pairs = 40;
        cfg.fdir_supported = false;
        let pf = MockPf::new(cfg);
        let mut client = make_client(pf.clone());

        let vf_res = client.handshake_and_get_resources(DeviceGeneration::X710).unwrap();
        assert_eq!(vf_res.capabilities.generation, DeviceGeneration::X710);
        assert!(!vf_res.capabilities.supports_flex_rx() && !vf_res.capabilities.supports_fdir());
        assert!(vf_res.capabilities.rss_reg && !vf_res.capabilities.wb_on_itr);
        assert_eq!(RxDescriptorFormat::Auto.select_rxdid(vf_res.capabilities.rx_flex_desc, 0).unwrap(), RXDID_LEGACY_32B);

        pf.write32(VFINT_ICR0_ENA1, crate::regs::VFINT_ICR0_ENA1_ADMINQ);
        pf.write32(VFINT_DYN_CTL0, crate::regs::VFINT_DYN_CTL_INTENA);
        client.config_polling_irq_map(7, 4, 4).unwrap();
        assert_eq!(pf.read32(VFINT_ICR0_ENA1), 0);
        assert_eq!(pf.read32(VFINT_DYN_CTL0), u32::from(ITR_IDX_NO_ITR) << VFINT_DYN_CTL_ITR_INDX_SHIFT);
        {
            let st = pf.st();
            let irq = st.received_ops.iter().rev().find(|(op, _)| *op == OP_CONFIG_IRQ_MAP).unwrap();
            assert_eq!(read_u16_le(&irq.1, 0), 1);
            assert_eq!(
                VectorMap::decode(&irq.1[2..14]).unwrap(),
                VectorMap { vsi_id: 7, vector_id: 0, rxq_map: 0b1111, txq_map: 0b1111, rxitr_idx: ITR_IDX_NO_ITR, txitr_idx: ITR_IDX_NO_ITR }
            );
        }

        let pairs: Vec<QueuePairConfig> = (0..40u16)
            .map(|q| QueuePairConfig {
                txq: TxQueueConfig { vsi_id: 7, queue_id: q, ring_len: 512, dma_ring_addr: 0x3000_0000 + u64::from(q) * 0x10_0000 },
                rxq: RxQueueConfig { vsi_id: 7, queue_id: q, ring_len: 512, databuffer_size: 2048, max_pkt_size: 1526, crc_disable: false, rxdid: RXDID_LEGACY_32B, rx_timestamp: false, dma_ring_addr: 0x4000_0000 + u64::from(q) * 0x10_0000 },
            })
            .collect();
        client.config_vsi_queues(7, &pairs).unwrap();
        let st = pf.st();
        assert_eq!(st.configured_rxqs.len(), 40);
        assert_eq!(st.received_ops.iter().filter(|(op, _)| *op == OP_CONFIG_VSI_QUEUES).count(), 2);
    }
}
