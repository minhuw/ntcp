//! Pure-Rust Intel E810 / X710 `virtchnl` v1 + E810 FDIR + E810 PTP wire
//! codecs and high-level [`VirtchnlClient`] session manager over [`AdminQueue`].
//!
//! Every opcode, status code, capability flag, struct size, and variable-length
//! framing rule matches Intel's `virtchnl.h` (verified against DPDK 26.03
//! `drivers/net/intel/iavf/base/virtchnl.h` and `iavf_vchnl.c`).
//!
//! All wire codecs perform explicit little-endian byte encoding/decoding on
//! byte slices (zero unaligned pointer casts, zero host-endian assumptions),
//! while `#[repr(C)]` ABI mirror structs in [`abi`] enforce compile-time
//! `VIRTCHNL_CHECK_STRUCT_LEN` size and field-offset invariants.

use crate::{
    DEFAULT_RSS_KEY_LEN, IavfCapabilities, RXDID_LEGACY_32B, RssAlgorithm,
    aq::{AdminQueue, VfResetReason},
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
    mem::size_of,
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

/// Maximum protocol header layers in `virtchnl_proto_hdrs`.
pub const VIRTCHNL_MAX_NUM_PROTO_HDRS: usize = 32;

/// Maximum actions in `virtchnl_filter_action_set`.
pub const VIRTCHNL_MAX_NUM_ACTIONS: usize = 8;

/// Hardware RSS LUT length programmed via legacy `VFQF_HLUT(0..=15)` registers.
pub const LEGACY_RSS_LUT_LEN: usize = 64;

// ============================================================================
// `virtchnl` v1 Version, Opcodes, Status Codes, and Capability Flags
// ============================================================================

pub const VIRTCHNL_VERSION_MAJOR: u32 = 1;
pub const VIRTCHNL_VERSION_MINOR: u32 = 1;
pub const VIRTCHNL_VERSION_MINOR_NO_VF_CAPS: u32 = 0;

// `enum virtchnl_ops`
pub const OP_UNKNOWN: u32 = 0;
pub const OP_VERSION: u32 = 1;
pub const OP_RESET_VF: u32 = 2;
pub const OP_GET_VF_RESOURCES: u32 = 3;
pub const OP_CONFIG_TX_QUEUE: u32 = 4;
pub const OP_CONFIG_RX_QUEUE: u32 = 5;
pub const OP_CONFIG_VSI_QUEUES: u32 = 6;
pub const OP_CONFIG_IRQ_MAP: u32 = 7;
pub const OP_ENABLE_QUEUES: u32 = 8;
pub const OP_DISABLE_QUEUES: u32 = 9;
pub const OP_ADD_ETH_ADDR: u32 = 10;
pub const OP_DEL_ETH_ADDR: u32 = 11;
pub const OP_ADD_VLAN: u32 = 12;
pub const OP_DEL_VLAN: u32 = 13;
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
pub const OP_ADD_RSS_CFG: u32 = 45;
pub const OP_DEL_RSS_CFG: u32 = 46;
pub const OP_ADD_FDIR_FILTER: u32 = 47;
pub const OP_DEL_FDIR_FILTER: u32 = 48;
pub const OP_GET_MAX_RSS_QREGION: u32 = 50;
pub const OP_1588_PTP_GET_CAPS: u32 = 60;
pub const OP_1588_PTP_GET_TIME: u32 = 61;
pub const OP_ENABLE_QUEUES_V2: u32 = 107;
pub const OP_DISABLE_QUEUES_V2: u32 = 108;
pub const OP_MAP_QUEUE_VECTOR: u32 = 111;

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
pub const VF_OFFLOAD_VLAN_V2: u32 = 1 << 15;
pub const VF_OFFLOAD_VLAN: u32 = 1 << 16;
pub const VF_OFFLOAD_RX_POLLING: u32 = 1 << 17;
pub const VF_OFFLOAD_RSS_PCTYPE_V2: u32 = 1 << 18;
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
pub const VSI_TYPE_INVALID: i32 = 0;
pub const VSI_TYPE_SRIOV: i32 = 6;

// `enum virtchnl_rxq_info_flags`
pub const RXQ_FLAG_PTP_RX_TSTAMP: u8 = 1 << 0;

// `virtchnl_ether_addr::type`
pub const ETHER_ADDR_LEGACY: u8 = 0;
pub const ETHER_ADDR_PRIMARY: u8 = 1;
pub const ETHER_ADDR_EXTRA: u8 = 2;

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
pub const HENA_NONF_IPV6_UDP: u64 = 1u64 << 41;
pub const HENA_NONF_IPV6_TCP: u64 = 1u64 << 43;
pub const HENA_NONF_IPV6_SCTP: u64 = 1u64 << 44;
pub const HENA_NONF_IPV6_OTHER: u64 = 1u64 << 45;
pub const HENA_FRAG_IPV6: u64 = 1u64 << 46;

// `enum virtchnl_queue_type` (V2 queue ops)
pub const QUEUE_TYPE_TX: i32 = 0;
pub const QUEUE_TYPE_RX: i32 = 1;

// `enum virtchnl_itr_idx`
pub const ITR_IDX_0: u16 = 0;
pub const ITR_IDX_1: u16 = 1;
pub const ITR_IDX_NO_ITR: u16 = 3;

// `enum virtchnl_event_codes`
pub const EVENT_UNKNOWN: i32 = 0;
pub const EVENT_LINK_CHANGE: i32 = 1;
pub const EVENT_RESET_IMPENDING: i32 = 2;
pub const EVENT_PF_DRIVER_CLOSE: i32 = 3;
pub const EVENT_DCF_VSI_MAP_UPDATE: i32 = 4;

// `PF_EVENT_SEVERITY_*`
pub const PF_EVENT_SEVERITY_INFO: i32 = 0;
pub const PF_EVENT_SEVERITY_ATTENTION: i32 = 1;
pub const PF_EVENT_SEVERITY_ACTION_REQUIRED: i32 = 2;
pub const PF_EVENT_SEVERITY_CERTAIN_DOOM: i32 = 255;

// `enum virtchnl_link_speed` (legacy bitmask when ADV_LINK_SPEED is absent)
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
pub const PROTO_HDR_NONE: i32 = 0;
pub const PROTO_HDR_ETH: i32 = 1;
pub const PROTO_HDR_S_VLAN: i32 = 2;
pub const PROTO_HDR_C_VLAN: i32 = 3;
pub const PROTO_HDR_IPV4: i32 = 4;
pub const PROTO_HDR_IPV6: i32 = 5;
pub const PROTO_HDR_TCP: i32 = 6;
pub const PROTO_HDR_UDP: i32 = 7;
pub const PROTO_HDR_SCTP: i32 = 8;

// FDIR `field_selector` bitmasks (`BIT(field & 31)` per `virtchnl.h`)
pub const PROTO_HDR_ETH_FIELD_SRC: u32 = 1 << 0;
pub const PROTO_HDR_ETH_FIELD_DST: u32 = 1 << 1;
pub const PROTO_HDR_ETH_FIELD_ETHERTYPE: u32 = 1 << 2;

pub const PROTO_HDR_IPV4_FIELD_SRC: u32 = 1 << 0;
pub const PROTO_HDR_IPV4_FIELD_DST: u32 = 1 << 1;
pub const PROTO_HDR_IPV4_FIELD_DSCP: u32 = 1 << 2;
pub const PROTO_HDR_IPV4_FIELD_TTL: u32 = 1 << 3;
pub const PROTO_HDR_IPV4_FIELD_PROT: u32 = 1 << 4;
pub const PROTO_HDR_IPV4_FIELD_CHKSUM: u32 = 1 << 5;

pub const PROTO_HDR_TCP_FIELD_SRC_PORT: u32 = 1 << 0;
pub const PROTO_HDR_TCP_FIELD_DST_PORT: u32 = 1 << 1;
pub const PROTO_HDR_TCP_FIELD_CHKSUM: u32 = 1 << 2;

pub const PROTO_HDR_UDP_FIELD_SRC_PORT: u32 = 1 << 0;
pub const PROTO_HDR_UDP_FIELD_DST_PORT: u32 = 1 << 1;
pub const PROTO_HDR_UDP_FIELD_CHKSUM: u32 = 1 << 2;

// FDIR action types (`enum virtchnl_action`)
pub const ACTION_DROP: i32 = 0;
pub const ACTION_TC_REDIRECT: i32 = 1;
pub const ACTION_PASSTHRU: i32 = 2;
pub const ACTION_QUEUE: i32 = 3;
pub const ACTION_Q_REGION: i32 = 4;
pub const ACTION_MARK: i32 = 5;
pub const ACTION_COUNT: i32 = 6;

// E810 PTP capabilities (`VIRTCHNL_1588_PTP_CAP_*`)
pub const PTP_CAP_TX_TSTAMP: u32 = 1 << 0;
pub const PTP_CAP_RX_TSTAMP: u32 = 1 << 1;
pub const PTP_CAP_READ_PHC: u32 = 1 << 2;
pub const PTP_CAP_WRITE_PHC: u32 = 1 << 3;
pub const PTP_CAP_PHC_REGS: u32 = 1 << 4;

// ============================================================================
// Compile-Time ABI Layout Verification (`VIRTCHNL_CHECK_STRUCT_LEN`)
// ============================================================================

/// Exact `#[repr(C)]` ABI mirror definitions matching every
/// `VIRTCHNL_CHECK_STRUCT_LEN` assertion in DPDK 26.03 `virtchnl.h`.
///
/// Actual serialization/deserialization uses explicit little-endian byte
/// codecs rather than raw pointer casts; these structs anchor compile-time
/// size and offset guarantees.
pub mod abi {
    use super::{VIRTCHNL_MAX_NUM_ACTIONS, VIRTCHNL_MAX_NUM_PROTO_HDRS};
    use std::mem::{offset_of, size_of};

    #[repr(C)]
    pub struct VersionInfo {
        pub major: u32,
        pub minor: u32,
    }

    #[repr(C)]
    pub struct VsiResource {
        pub vsi_id: u16,
        pub num_queue_pairs: u16,
        pub vsi_type: i32,
        pub qset_handle: u16,
        pub default_mac_addr: [u8; 6],
    }

    #[repr(C)]
    pub struct VfResource {
        pub num_vsis: u16,
        pub num_queue_pairs: u16,
        pub max_vectors: u16,
        pub max_mtu: u16,
        pub vf_cap_flags: u32,
        pub rss_key_size: u32,
        pub rss_lut_size: u32,
        pub vsi_res: [VsiResource; 1],
    }

    #[repr(C)]
    pub struct TxqInfo {
        pub vsi_id: u16,
        pub queue_id: u16,
        pub ring_len: u16,
        pub headwb_enabled: u16,
        pub dma_ring_addr: u64,
        pub dma_headwb_addr: u64,
    }

    #[repr(C)]
    pub struct RxqInfo {
        pub vsi_id: u16,
        pub queue_id: u16,
        pub ring_len: u32,
        pub hdr_size: u16,
        pub splithdr_enabled: u16,
        pub databuffer_size: u32,
        pub max_pkt_size: u32,
        pub crc_disable: u8,
        pub rxdid: u8,
        pub flags: u8,
        pub pad1: u8,
        pub dma_ring_addr: u64,
        pub rx_split_pos: i32,
        pub pad2: u32,
    }

    #[repr(C)]
    pub struct QueuePairInfo {
        pub txq: TxqInfo,
        pub rxq: RxqInfo,
    }

    #[repr(C)]
    pub struct VsiQueueConfigInfo {
        pub vsi_id: u16,
        pub num_queue_pairs: u16,
        pub pad: u32,
        pub qpair: [QueuePairInfo; 1],
    }

    #[repr(C)]
    pub struct VfResRequest {
        pub num_queue_pairs: u16,
    }

    #[repr(C)]
    pub struct VectorMap {
        pub vsi_id: u16,
        pub vector_id: u16,
        pub rxq_map: u16,
        pub txq_map: u16,
        pub rxitr_idx: u16,
        pub txitr_idx: u16,
    }

    #[repr(C)]
    pub struct IrqMapInfo {
        pub num_vectors: u16,
        pub vecmap: [VectorMap; 1],
    }

    #[repr(C)]
    pub struct QueueSelect {
        pub vsi_id: u16,
        pub pad: u16,
        pub rx_queues: u32,
        pub tx_queues: u32,
    }

    #[repr(C)]
    pub struct MaxRssQregion {
        pub vport_id: u16,
        pub qregion_width: u16,
        pub pad: [u8; 4],
    }

    #[repr(C)]
    pub struct EtherAddr {
        pub addr: [u8; 6],
        pub addr_type: u8,
        pub pad: u8,
    }

    #[repr(C)]
    pub struct EtherAddrList {
        pub vsi_id: u16,
        pub num_elements: u16,
        pub list: [EtherAddr; 1],
    }

    #[repr(C)]
    pub struct PromiscInfo {
        pub vsi_id: u16,
        pub flags: u16,
    }

    #[repr(C)]
    pub struct EthStats {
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

    #[repr(C)]
    pub struct RssKey {
        pub vsi_id: u16,
        pub key_len: u16,
        pub key: [u8; 1],
    }

    #[repr(C)]
    pub struct RssLut {
        pub vsi_id: u16,
        pub lut_entries: u16,
        pub lut: [u8; 1],
    }

    #[repr(C)]
    pub struct RssHena {
        pub hena: u64,
    }

    #[repr(C)]
    pub struct RssHfunc {
        pub vsi_id: u16,
        pub rss_algorithm: u16,
        pub reserved: u32,
    }

    #[repr(C)]
    pub struct SupportedRxdids {
        pub supported_rxdids: u64,
    }

    #[repr(C)]
    pub struct PfEvent {
        pub event: i32,
        pub data_word0: u32,
        pub data_word1: u32,
        pub severity: i32,
    }

    #[repr(C)]
    pub struct QueueChunk {
        pub queue_type: i32,
        pub start_queue_id: u16,
        pub num_queues: u16,
    }

    #[repr(C)]
    pub struct QueueChunks {
        pub num_chunks: u16,
        pub rsvd: u16,
        pub chunks: [QueueChunk; 1],
    }

    #[repr(C)]
    pub struct DelEnaDisQueues {
        pub vport_id: u16,
        pub pad: u16,
        pub chunks: QueueChunks,
    }

    #[repr(C)]
    pub struct QueueVector {
        pub queue_id: u16,
        pub vector_id: u16,
        pub pad: [u8; 4],
        pub itr_idx: i32,
        pub queue_type: i32,
    }

    #[repr(C)]
    pub struct QueueVectorMaps {
        pub vport_id: u16,
        pub num_qv_maps: u16,
        pub pad: [u8; 4],
        pub qv_maps: [QueueVector; 1],
    }

    #[repr(C)]
    pub struct ProtoHdr {
        pub hdr_type: i32,
        pub field_selector: u32,
        pub buffer: [u8; 64],
    }

    #[repr(C)]
    pub struct ProtoHdrs {
        pub tunnel_level: u8,
        pub pad: [u8; 3],
        pub count: i32,
        pub proto_hdr: [ProtoHdr; VIRTCHNL_MAX_NUM_PROTO_HDRS],
    }

    #[repr(C)]
    pub struct FilterAction {
        pub action_type: i32,
        pub act_conf: [u8; 32],
    }

    #[repr(C)]
    pub struct FilterActionSet {
        pub count: i32,
        pub actions: [FilterAction; VIRTCHNL_MAX_NUM_ACTIONS],
    }

    #[repr(C)]
    pub struct FdirRule {
        pub proto_hdrs: ProtoHdrs,
        pub action_set: FilterActionSet,
    }

    #[repr(C)]
    pub struct FdirAdd {
        pub vsi_id: u16,
        pub validate_only: u16,
        pub flow_id: u32,
        pub rule_cfg: FdirRule,
        pub status: i32,
    }

    #[repr(C)]
    pub struct FdirDel {
        pub vsi_id: u16,
        pub pad: u16,
        pub flow_id: u32,
        pub status: i32,
    }

    #[repr(C)]
    pub struct PhcRegs {
        pub clock_hi: u32,
        pub clock_lo: u32,
        pub pcie_region: u8,
        pub rsvd: [u8; 15],
    }

    #[repr(C)]
    pub struct PtpCaps {
        pub phc_regs: PhcRegs,
        pub caps: u32,
        pub max_adj: i32,
        pub tx_tstamp_idx: u8,
        pub n_ext_ts: u8,
        pub n_per_out: u8,
        pub n_pins: u8,
        pub tx_tstamp_format: u8,
        pub rsvd: [u8; 11],
    }

    #[repr(C)]
    pub struct PhcTime {
        pub time: u64,
        pub rsvd: [u8; 8],
    }

    const _: () = {
        assert!(size_of::<VersionInfo>() == 8);
        assert!(size_of::<VsiResource>() == 16);
        assert!(size_of::<VfResource>() == 36);
        assert!(size_of::<TxqInfo>() == 24);
        assert!(size_of::<RxqInfo>() == 40);
        assert!(offset_of!(RxqInfo, hdr_size) == 8);
        assert!(offset_of!(RxqInfo, databuffer_size) == 12);
        assert!(offset_of!(RxqInfo, max_pkt_size) == 16);
        assert!(offset_of!(RxqInfo, crc_disable) == 20);
        assert!(offset_of!(RxqInfo, rxdid) == 21);
        assert!(offset_of!(RxqInfo, flags) == 22);
        assert!(offset_of!(RxqInfo, dma_ring_addr) == 24);
        assert!(offset_of!(RxqInfo, rx_split_pos) == 32);
        assert!(offset_of!(RxqInfo, pad2) == 36);
        assert!(size_of::<QueuePairInfo>() == 64);
        assert!(size_of::<VsiQueueConfigInfo>() == 72);
        assert!(size_of::<VfResRequest>() == 2);
        assert!(size_of::<VectorMap>() == 12);
        assert!(size_of::<IrqMapInfo>() == 14);
        assert!(size_of::<QueueSelect>() == 12);
        assert!(size_of::<MaxRssQregion>() == 8);
        assert!(size_of::<EtherAddr>() == 8);
        assert!(size_of::<EtherAddrList>() == 12);
        assert!(size_of::<PromiscInfo>() == 4);
        assert!(size_of::<EthStats>() == 96);
        assert!(size_of::<RssKey>() == 6);
        assert!(size_of::<RssLut>() == 6);
        assert!(size_of::<RssHena>() == 8);
        assert!(size_of::<RssHfunc>() == 8);
        assert!(size_of::<SupportedRxdids>() == 8);
        assert!(size_of::<PfEvent>() == 16);
        assert!(size_of::<QueueChunk>() == 8);
        assert!(size_of::<QueueChunks>() == 12);
        assert!(size_of::<DelEnaDisQueues>() == 16);
        assert!(size_of::<QueueVector>() == 16);
        assert!(size_of::<QueueVectorMaps>() == 24);
        assert!(size_of::<ProtoHdr>() == 72);
        assert!(size_of::<ProtoHdrs>() == 2312);
        assert!(offset_of!(ProtoHdrs, tunnel_level) == 0);
        assert!(offset_of!(ProtoHdrs, count) == 4);
        assert!(offset_of!(ProtoHdrs, proto_hdr) == 8);
        assert!(size_of::<FilterAction>() == 36);
        assert!(offset_of!(FilterAction, action_type) == 0);
        assert!(offset_of!(FilterAction, act_conf) == 4);
        assert!(size_of::<FilterActionSet>() == 292);
        assert!(offset_of!(FilterActionSet, count) == 0);
        assert!(offset_of!(FilterActionSet, actions) == 4);
        assert!(size_of::<FdirRule>() == 2604);
        assert!(offset_of!(FdirRule, proto_hdrs) == 0);
        assert!(offset_of!(FdirRule, action_set) == 2312);
        assert!(size_of::<FdirAdd>() == 2616);
        assert!(offset_of!(FdirAdd, vsi_id) == 0);
        assert!(offset_of!(FdirAdd, validate_only) == 2);
        assert!(offset_of!(FdirAdd, flow_id) == 4);
        assert!(offset_of!(FdirAdd, rule_cfg) == 8);
        assert!(offset_of!(FdirAdd, status) == 2612);
        assert!(size_of::<FdirDel>() == 12);
        assert!(offset_of!(FdirDel, vsi_id) == 0);
        assert!(offset_of!(FdirDel, flow_id) == 4);
        assert!(offset_of!(FdirDel, status) == 8);
        assert!(size_of::<PhcRegs>() == 24);
        assert!(size_of::<PtpCaps>() == 48);
        assert!(offset_of!(PtpCaps, phc_regs) == 0);
        assert!(offset_of!(PtpCaps, caps) == 24);
        assert!(offset_of!(PtpCaps, max_adj) == 28);
        assert!(offset_of!(PtpCaps, tx_tstamp_format) == 36);
        assert!(size_of::<PhcTime>() == 16);
    };
}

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
        check_min_len("virtchnl_vf_resource", bytes, size_of::<abi::VfResource>())?;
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

    /// Encode a `virtchnl_vf_resource` payload (primarily useful for software
    /// PF simulators and round-trip codec verification).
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
    let total =
        size_of::<abi::VsiQueueConfigInfo>() + pairs.len() * size_of::<abi::QueuePairInfo>();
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
    let total = size_of::<abi::IrqMapInfo>() + vectors.len() * size_of::<abi::VectorMap>();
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

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_queue_chunk", bytes, 8)?;
        Ok(Self {
            queue_type: read_i32_le(bytes, 0),
            start_queue_id: read_u16_le(bytes, 4),
            num_queues: read_u16_le(bytes, 6),
        })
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
    let total =
        size_of::<abi::DelEnaDisQueues>() + (chunks.len() - 1) * size_of::<abi::QueueChunk>();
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

    #[inline]
    pub const fn extra(addr: [u8; 6]) -> Self {
        Self {
            addr,
            addr_type: ETHER_ADDR_EXTRA,
        }
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut buf = [0u8; 8];
        buf[0..6].copy_from_slice(&self.addr);
        buf[6] = self.addr_type;
        buf[7] = 0;
        buf
    }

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
    let total = size_of::<abi::EtherAddrList>() + addrs.len() * size_of::<abi::EtherAddr>();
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
    let total = size_of::<abi::RssKey>() + key.len() - 1;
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
    let total = size_of::<abi::RssLut>() + lut.len() - 1;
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

/// Decoded `VIRTCHNL_OP_GET_MAX_RSS_QREGION` response (8 B).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaxRssQregion {
    pub vport_id: u16,
    pub qregion_width: u16,
}

impl MaxRssQregion {
    pub fn encode(&self) -> [u8; 8] {
        let mut buf = [0u8; 8];
        buf[0..2].copy_from_slice(&self.vport_id.to_le_bytes());
        buf[2..4].copy_from_slice(&self.qregion_width.to_le_bytes());
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_max_rss_qregion", bytes, 8)?;
        Ok(Self {
            vport_id: read_u16_le(bytes, 0),
            qregion_width: read_u16_le(bytes, 2),
        })
    }

    /// Maximum queue count covered by a single RSS region (`2^qregion_width`).
    #[inline]
    pub const fn max_queues(self) -> u16 {
        if self.qregion_width >= 15 {
            1u16 << 15
        } else {
            1u16 << self.qregion_width
        }
    }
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
    /// Steer matching packets to a power-of-two RSS queue region
    /// (`VIRTCHNL_ACTION_Q_REGION`, `region = log2(count)`).
    QueueRegion { index: u16, region: u8 },
    /// Drop matching packets (`VIRTCHNL_ACTION_DROP`).
    Drop,
    /// Continue normal RSS/switch processing (`VIRTCHNL_ACTION_PASSTHRU`).
    Passthru,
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
        let mut buf = vec![0u8; size_of::<abi::FdirAdd>()];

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
                FdirDestAction::QueueRegion { index, region } => {
                    slot[0..4].copy_from_slice(&ACTION_Q_REGION.to_le_bytes());
                    slot[4..6].copy_from_slice(&index.to_le_bytes());
                    slot[6] = region;
                }
                FdirDestAction::Drop => {
                    slot[0..4].copy_from_slice(&ACTION_DROP.to_le_bytes());
                }
                FdirDestAction::Passthru => {
                    slot[0..4].copy_from_slice(&ACTION_PASSTHRU.to_le_bytes());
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
        check_min_len("virtchnl_fdir_add", bytes, size_of::<abi::FdirAdd>())?;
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

/// Extend a 32-bit E810 Flex RX descriptor timestamp (`ts_high`, lower 32 bits
/// of 64-bit PHC nanoseconds) using a recent 64-bit PHC reading `phc_ns`.
///
/// Uses the exact signed half-range wraparound formula from DPDK 26.03
/// `iavf_tstamp_convert_32b_64b`:
/// - `delta = ts_high.wrapping_sub(phc_ns as u32)`
/// - If `delta > 0x7FFF_FFFF`: timestamp is behind `phc_ns` ->
///   `phc_ns - ((phc_ns as u32).wrapping_sub(ts_high) as u64)`
/// - Else: timestamp is at or ahead of `phc_ns` ->
///   `phc_ns + (delta as u64)`
#[inline]
pub const fn extend_rx_timestamp_32_to_64(phc_ns: u64, ts_high: u32) -> u64 {
    let phc_lo = phc_ns as u32;
    let delta = ts_high.wrapping_sub(phc_lo);
    if delta > (u32::MAX / 2) {
        let back = phc_lo.wrapping_sub(ts_high);
        phc_ns.wrapping_sub(back as u64)
    } else {
        phc_ns.wrapping_add(delta as u64)
    }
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
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Returns `true` if a PF reset (`RESET_IMPENDING`, `PF_DRIVER_CLOSE`, or
    /// hardware `VFGEN_RSTAT`/`ATQLEN`/`ARQLEN` fault) has been latched.
    #[inline]
    pub fn reset_detected(&self) -> bool {
        self.reset_detected.load(Ordering::Acquire)
    }

    /// Clear the latched `reset_detected` flag (only after re-initializing the
    /// Admin Queue post-reset).
    #[inline]
    pub fn clear_reset_detected(&self) {
        self.reset_detected.store(false, Ordering::Release);
    }

    /// Latest link state observed via `VIRTCHNL_EVENT_LINK_CHANGE` as
    /// `(link_up, link_speed_mbps)`.
    #[inline]
    pub const fn link_state(&self) -> (bool, u32) {
        (self.link_up, self.link_speed_mbps)
    }

    /// Negotiated `virtchnl` version if [`Self::negotiate_version`] or
    /// [`Self::handshake_and_get_resources`] has completed.
    #[inline]
    pub const fn negotiated_version(&self) -> Option<VersionInfo> {
        self.negotiated_version
    }

    /// Non-destructive check of hardware `VFGEN_RSTAT` / `ATQLEN` / `ARQLEN`.
    #[inline]
    pub fn check_reset_or_error(&self) -> Option<VfResetReason> {
        self.aq.check_reset_or_error()
    }

    /// Borrow the underlying [`AdminQueue`].
    #[inline]
    pub fn aq(&self) -> &AdminQueue<B> {
        &self.aq
    }

    /// Mutably borrow the underlying [`AdminQueue`].
    #[inline]
    pub fn aq_mut(&mut self) -> &mut AdminQueue<B> {
        &mut self.aq
    }

    /// Unwrap the underlying [`AdminQueue`].
    #[inline]
    pub fn into_aq(self) -> AdminQueue<B> {
        self.aq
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

    /// Execute `VIRTCHNL_OP_DEL_ETH_ADDR`.
    pub fn del_eth_addr(&mut self, vsi_id: u16, addrs: &[EthAddrEntry]) -> io::Result<()> {
        let payload = encode_eth_addr_list(vsi_id, addrs)?;
        let _ = self.execute_cmd(OP_DEL_ETH_ADDR, &payload)?;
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

    /// Execute `VIRTCHNL_OP_GET_MAX_RSS_QREGION`.
    pub fn get_max_rss_qregion(&mut self) -> io::Result<MaxRssQregion> {
        let resp = self.execute_cmd(OP_GET_MAX_RSS_QREGION, &[])?;
        MaxRssQregion::decode(&resp)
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
        let req = PtpCaps {
            caps: requested_caps,
            ..Default::default()
        }
        .encode();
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

    // ------------------------------------------------------------------------
    // VF Reset
    // ------------------------------------------------------------------------

    /// Send `VIRTCHNL_OP_RESET_VF` (no reply expected from PF) and immediately
    /// disable the Admin Queue.
    ///
    /// Callers must wait for `VFGEN_RSTAT` to return to `Completed`/`VfActive`
    /// and construct a fresh [`AdminQueue`] + [`VirtchnlClient`] after reset.
    pub fn reset_vf(&mut self) -> io::Result<()> {
        let send_res = self.aq.send_msg_to_pf(OP_RESET_VF, &[], self.timeout);
        self.aq.disable();
        self.reset_detected.store(true, Ordering::Release);
        match send_res {
            Ok(()) => Ok(()),
            // PF may begin resetting hardware before ATQ writeback completes.
            Err(err) if err.kind() == io::ErrorKind::ConnectionReset => Ok(()),
            Err(err) => Err(err),
        }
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
mod tests {
    use super::*;
    use crate::{
        DEFAULT_RSS_KEY, RXDID_COMMS_GENERIC, RXDID_COMMS_OVS_1, RXDID_FLEX_NIC,
        RxDescriptorFormat,
        aq::{
            AQ_DESC_SIZE, AQ_FLAG_BUF, AQ_FLAG_CMP, AQ_FLAG_DD, AQ_FLAG_LB, AQ_OPC_SEND_MSG_TO_PF,
            AQ_OPC_SEND_MSG_TO_VF, AqDesc, DEFAULT_AQ_RING_LEN,
        },
        mem::{DmaRegion, HugepagePolicy, IovaAllocator},
        regs::{
            MockBar, VF_ARQBAH, VF_ARQBAL, VF_ARQH, VF_ARQLEN, VF_ATQBAH, VF_ATQBAL, VF_ATQH,
            VF_ATQLEN, VF_ATQLEN_ENABLE, VF_ATQT, VfrState,
        },
    };
    use std::{
        ptr,
        sync::{Arc, Mutex, atomic},
    };

    struct DmaMapping {
        iova: u64,
        ptr: *mut u8,
        len: usize,
    }

    // SAFETY: test-only mock DMA map behind Mutex; backing `DmaRegion`s are
    // owned by `AdminQueue` and remain live for every simulated PF access.
    unsafe impl Send for DmaMapping {}

    struct MockPfConfig {
        vf_cap_flags: u32,
        max_queue_pairs: u16,
        max_vectors: u16,
        max_mtu: u16,
        supported_rxdids: u64,
        vsi_id: u16,
        mac: [u8; 6],
        fdir_supported: bool,
        fdir_invalid_status: bool,
        ptp_caps: PtpCaps,
        phc_time_ns: u64,
        stats: VirtchnlEthStats,
        hena_caps: u64,
        max_rss_qregion_width: u16,
        request_queues_grant_limit: u16,
    }

    impl MockPfConfig {
        fn e810() -> Self {
            Self {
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
                max_rss_qregion_width: 4, // 16 queues
                request_queues_grant_limit: 16,
            }
        }
    }

    struct MockPfState {
        cfg: MockPfConfig,
        dma_maps: Vec<DmaMapping>,
        pre_reply_events: VecDeque<PfEvent>,
        received_ops: Vec<(u32, Vec<u8>)>,
        next_flow_id: u32,
        active_flows: Vec<u32>,
        configured_rxqs: Vec<RxQueueConfig>,
        configured_txqs: Vec<TxQueueConfig>,
        last_rss_key: Vec<u8>,
        last_rss_lut: Vec<u8>,
        last_hena: u64,
        last_hfunc: Option<u16>,
        enabled_rx_mask: u32,
        enabled_tx_mask: u32,
        promisc_flags: u16,
        mac_filters: Vec<EthAddrEntry>,
        reset_vf_received: bool,
    }

    struct MockPfBar {
        inner: MockBar,
        state: Mutex<MockPfState>,
    }

    impl MockPfBar {
        fn new(cfg: MockPfConfig) -> Arc<Self> {
            Arc::new(Self {
                inner: MockBar::new_active(),
                state: Mutex::new(MockPfState {
                    cfg,
                    dma_maps: Vec::new(),
                    pre_reply_events: VecDeque::new(),
                    received_ops: Vec::new(),
                    next_flow_id: 100,
                    active_flows: Vec::new(),
                    configured_rxqs: Vec::new(),
                    configured_txqs: Vec::new(),
                    last_rss_key: Vec::new(),
                    last_rss_lut: Vec::new(),
                    last_hena: 0,
                    last_hfunc: None,
                    enabled_rx_mask: 0,
                    enabled_tx_mask: 0,
                    promisc_flags: 0,
                    mac_filters: Vec::new(),
                    reset_vf_received: false,
                }),
            })
        }

        fn register_dma(&self, reg: &DmaRegion) {
            self.state.lock().unwrap().dma_maps.push(DmaMapping {
                iova: reg.iova(),
                ptr: reg.as_ptr().cast_mut(),
                len: reg.mapped_len(),
            });
        }

        fn enqueue_pre_reply_event(&self, ev: PfEvent) {
            self.state.lock().unwrap().pre_reply_events.push_back(ev);
        }

        fn translate_locked(maps: &[DmaMapping], iova: u64, len: usize) -> *mut u8 {
            for m in maps {
                if iova >= m.iova {
                    let off = (iova - m.iova) as usize;
                    if off.checked_add(len).is_some_and(|end| end <= m.len) {
                        // SAFETY: validated within registered test DMA region.
                        return unsafe { m.ptr.add(off) };
                    }
                }
            }
            panic!("MockPfBar unmapped DMA iova={iova:#x} len={len}");
        }

        fn push_arq_locked(
            &self,
            maps: &[DmaMapping],
            v_opcode: u32,
            v_retval: i32,
            payload: &[u8],
        ) {
            let arq_base = (u64::from(self.inner.read32(VF_ARQBAH)) << 32)
                | u64::from(self.inner.read32(VF_ARQBAL));
            let arq_len = (self.inner.read32(VF_ARQLEN) & 0x3FF) as usize;
            let arqh = (self.inner.read32(VF_ARQH) & 0x3FF) as usize;
            let desc_ptr =
                Self::translate_locked(maps, arq_base + (arqh * AQ_DESC_SIZE) as u64, AQ_DESC_SIZE)
                    .cast::<AqDesc>();

            // SAFETY: `desc_ptr` lies within registered `arq_ring`.
            let mut desc = unsafe { ptr::read_volatile(desc_ptr) };
            assert_ne!(desc.flags_host() & AQ_FLAG_BUF, 0);
            assert_eq!(desc.flags_host() & AQ_FLAG_DD, 0);

            if !payload.is_empty() {
                let buf_ptr = Self::translate_locked(maps, desc.dma_addr(), payload.len());
                // SAFETY: `buf_ptr` lies within registered `arq_bufs`.
                unsafe {
                    ptr::copy_nonoverlapping(payload.as_ptr(), buf_ptr, payload.len());
                }
            }

            desc.opcode = AQ_OPC_SEND_MSG_TO_VF.to_le();
            desc.datalen = (payload.len() as u16).to_le();
            desc.retval = 0;
            desc.cookie_high = v_opcode.to_le();
            desc.cookie_low = (v_retval as u32).to_le();
            desc.flags = (desc.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le();

            atomic::fence(Ordering::Release);
            // SAFETY: writing simulated PF ARQ completion.
            unsafe {
                ptr::write_volatile(desc_ptr, desc);
            }
            self.inner.write32(VF_ARQH, ((arqh + 1) % arq_len) as u32);
        }

        fn handle_virtchnl(&self, st: &mut MockPfState, v_opcode: u32, req: &[u8]) {
            st.received_ops.push((v_opcode, req.to_vec()));
            let adv_link = (st.cfg.vf_cap_flags & VF_CAP_ADV_LINK_SPEED) != 0;

            // Flush any test-scheduled async events BEFORE the command reply.
            while let Some(ev) = st.pre_reply_events.pop_front() {
                let ev_bytes = ev.encode(adv_link);
                self.push_arq_locked(&st.dma_maps, OP_EVENT, STATUS_SUCCESS, &ev_bytes);
            }

            match v_opcode {
                OP_VERSION => {
                    assert_eq!(req.len(), 8);
                    let ver = VersionInfo::decode(req).unwrap();
                    assert_eq!(ver, VersionInfo::V1_1);
                    let reply = VersionInfo::V1_1.encode();
                    self.push_arq_locked(&st.dma_maps, OP_VERSION, STATUS_SUCCESS, &reply);
                }
                OP_RESET_VF => {
                    assert!(req.is_empty());
                    st.reset_vf_received = true;
                    // Per spec: PF sends NO reply to RESET_VF.
                }
                OP_GET_VF_RESOURCES => {
                    assert_eq!(req.len(), 4);
                    let req_caps = read_u32_le(req, 0);
                    let granted = req_caps & st.cfg.vf_cap_flags;
                    let vsi = VsiResource {
                        vsi_id: st.cfg.vsi_id,
                        num_queue_pairs: st.cfg.max_queue_pairs,
                        vsi_type: VSI_TYPE_SRIOV,
                        qset_handle: 1,
                        default_mac_addr: st.cfg.mac,
                    };
                    let reply = VfResources::encode_wire(
                        st.cfg.max_queue_pairs,
                        st.cfg.max_vectors,
                        st.cfg.max_mtu,
                        granted,
                        DEFAULT_RSS_KEY_LEN as u32,
                        64,
                        &[vsi],
                    );
                    self.push_arq_locked(&st.dma_maps, OP_GET_VF_RESOURCES, STATUS_SUCCESS, &reply);
                }
                OP_GET_SUPPORTED_RXDIDS => {
                    assert!(req.is_empty());
                    let reply = st.cfg.supported_rxdids.to_le_bytes();
                    self.push_arq_locked(
                        &st.dma_maps,
                        OP_GET_SUPPORTED_RXDIDS,
                        STATUS_SUCCESS,
                        &reply,
                    );
                }
                OP_REQUEST_QUEUES => {
                    assert_eq!(req.len(), 2);
                    let want = read_u16_le(req, 0);
                    if want <= st.cfg.request_queues_grant_limit {
                        let ev = PfEvent::ResetImpending {
                            severity: PF_EVENT_SEVERITY_CERTAIN_DOOM,
                        };
                        self.push_arq_locked(
                            &st.dma_maps,
                            OP_EVENT,
                            STATUS_SUCCESS,
                            &ev.encode(adv_link),
                        );
                    } else {
                        let reply = st.cfg.request_queues_grant_limit.to_le_bytes();
                        self.push_arq_locked(
                            &st.dma_maps,
                            OP_REQUEST_QUEUES,
                            STATUS_SUCCESS,
                            &reply,
                        );
                    }
                }
                OP_CONFIG_VSI_QUEUES => {
                    // Exact `virtchnl_vc_validate_vf_msg` length check: `72 + N * 64`!
                    assert!(req.len() >= 72);
                    let num_qp = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 72 + num_qp * 64);
                    for i in 0..num_qp {
                        let off = 8 + i * 64;
                        let qp = QueuePairConfig::decode(&req[off..off + 64]).unwrap();
                        st.configured_txqs.push(qp.txq);
                        st.configured_rxqs.push(qp.rxq);
                    }
                    self.push_arq_locked(&st.dma_maps, OP_CONFIG_VSI_QUEUES, STATUS_SUCCESS, &[]);
                }
                OP_CONFIG_IRQ_MAP => {
                    // Exact `virtchnl_vc_validate_vf_msg` length check: `14 + N * 12`!
                    assert!(req.len() >= 14);
                    let num_vec = usize::from(read_u16_le(req, 0));
                    assert_eq!(req.len(), 14 + num_vec * 12);
                    self.push_arq_locked(&st.dma_maps, OP_CONFIG_IRQ_MAP, STATUS_SUCCESS, &[]);
                }
                OP_ENABLE_QUEUES => {
                    assert_eq!(req.len(), 12);
                    st.enabled_rx_mask |= read_u32_le(req, 4);
                    st.enabled_tx_mask |= read_u32_le(req, 8);
                    self.push_arq_locked(&st.dma_maps, OP_ENABLE_QUEUES, STATUS_SUCCESS, &[]);
                }
                OP_DISABLE_QUEUES => {
                    assert_eq!(req.len(), 12);
                    st.enabled_rx_mask &= !read_u32_le(req, 4);
                    st.enabled_tx_mask &= !read_u32_le(req, 8);
                    self.push_arq_locked(&st.dma_maps, OP_DISABLE_QUEUES, STATUS_SUCCESS, &[]);
                }
                OP_ENABLE_QUEUES_V2 | OP_DISABLE_QUEUES_V2 => {
                    assert!(req.len() >= 16);
                    let num_chunks = usize::from(read_u16_le(req, 4));
                    assert_eq!(req.len(), 16 + (num_chunks - 1) * 8);
                    self.push_arq_locked(&st.dma_maps, v_opcode, STATUS_SUCCESS, &[]);
                }
                OP_ADD_ETH_ADDR => {
                    assert!(req.len() >= 12);
                    let n = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 12 + n * 8);
                    for i in 0..n {
                        let off = 4 + i * 8;
                        st.mac_filters
                            .push(EthAddrEntry::decode(&req[off..off + 8]).unwrap());
                    }
                    self.push_arq_locked(&st.dma_maps, OP_ADD_ETH_ADDR, STATUS_SUCCESS, &[]);
                }
                OP_DEL_ETH_ADDR => {
                    assert!(req.len() >= 12);
                    let n = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 12 + n * 8);
                    self.push_arq_locked(&st.dma_maps, OP_DEL_ETH_ADDR, STATUS_SUCCESS, &[]);
                }
                OP_CONFIG_PROMISCUOUS_MODE => {
                    assert_eq!(req.len(), 4);
                    st.promisc_flags = read_u16_le(req, 2);
                    self.push_arq_locked(
                        &st.dma_maps,
                        OP_CONFIG_PROMISCUOUS_MODE,
                        STATUS_SUCCESS,
                        &[],
                    );
                }
                OP_GET_STATS => {
                    assert_eq!(req.len(), 12);
                    let reply = st.cfg.stats.encode();
                    self.push_arq_locked(&st.dma_maps, OP_GET_STATS, STATUS_SUCCESS, &reply);
                }
                OP_CONFIG_RSS_KEY => {
                    // Exact `virtchnl_vc_validate_vf_msg` length check: `6 + key_len - 1`!
                    assert!(req.len() >= 6);
                    let key_len = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 6 + key_len - 1);
                    st.last_rss_key = req[4..4 + key_len].to_vec();
                    self.push_arq_locked(&st.dma_maps, OP_CONFIG_RSS_KEY, STATUS_SUCCESS, &[]);
                }
                OP_CONFIG_RSS_LUT => {
                    // Exact `virtchnl_vc_validate_vf_msg` length check: `6 + lut_entries - 1`!
                    assert!(req.len() >= 6);
                    let lut_entries = usize::from(read_u16_le(req, 2));
                    assert_eq!(req.len(), 6 + lut_entries - 1);
                    st.last_rss_lut = req[4..4 + lut_entries].to_vec();
                    self.push_arq_locked(&st.dma_maps, OP_CONFIG_RSS_LUT, STATUS_SUCCESS, &[]);
                }
                OP_GET_RSS_HENA_CAPS => {
                    assert!(req.is_empty());
                    let reply = st.cfg.hena_caps.to_le_bytes();
                    self.push_arq_locked(
                        &st.dma_maps,
                        OP_GET_RSS_HENA_CAPS,
                        STATUS_SUCCESS,
                        &reply,
                    );
                }
                OP_SET_RSS_HENA => {
                    assert_eq!(req.len(), 8);
                    st.last_hena = read_u64_le(req, 0);
                    self.push_arq_locked(&st.dma_maps, OP_SET_RSS_HENA, STATUS_SUCCESS, &[]);
                }
                OP_CONFIG_RSS_HFUNC => {
                    assert_eq!(req.len(), 8);
                    st.last_hfunc = Some(read_u16_le(req, 2));
                    self.push_arq_locked(&st.dma_maps, OP_CONFIG_RSS_HFUNC, STATUS_SUCCESS, &[]);
                }
                OP_GET_MAX_RSS_QREGION => {
                    assert!(req.is_empty());
                    let reply = MaxRssQregion {
                        vport_id: st.cfg.vsi_id,
                        qregion_width: st.cfg.max_rss_qregion_width,
                    }
                    .encode();
                    self.push_arq_locked(
                        &st.dma_maps,
                        OP_GET_MAX_RSS_QREGION,
                        STATUS_SUCCESS,
                        &reply,
                    );
                }
                OP_ADD_FDIR_FILTER => {
                    assert_eq!(req.len(), 2616);
                    if !st.cfg.fdir_supported {
                        self.push_arq_locked(
                            &st.dma_maps,
                            OP_ADD_FDIR_FILTER,
                            STATUS_ERR_NOT_SUPPORTED,
                            &[],
                        );
                        return;
                    }
                    let mut reply = req.to_vec();
                    if st.cfg.fdir_invalid_status {
                        reply[2612..2616]
                            .copy_from_slice(&FdirProgramStatus::Invalid.to_raw().to_le_bytes());
                    } else {
                        let flow_id = st.next_flow_id;
                        st.next_flow_id += 1;
                        st.active_flows.push(flow_id);
                        reply[4..8].copy_from_slice(&flow_id.to_le_bytes());
                        reply[2612..2616]
                            .copy_from_slice(&FdirProgramStatus::Success.to_raw().to_le_bytes());
                    }
                    self.push_arq_locked(&st.dma_maps, OP_ADD_FDIR_FILTER, STATUS_SUCCESS, &reply);
                }
                OP_DEL_FDIR_FILTER => {
                    assert_eq!(req.len(), 12);
                    if !st.cfg.fdir_supported {
                        self.push_arq_locked(
                            &st.dma_maps,
                            OP_DEL_FDIR_FILTER,
                            STATUS_ERR_NOT_SUPPORTED,
                            &[],
                        );
                        return;
                    }
                    let vsi_id = read_u16_le(req, 0);
                    let flow_id = read_u32_le(req, 4);
                    let status =
                        if let Some(pos) = st.active_flows.iter().position(|&id| id == flow_id) {
                            st.active_flows.remove(pos);
                            FdirProgramStatus::Success
                        } else {
                            FdirProgramStatus::NonExist
                        };
                    let reply = FdirDelResponse {
                        vsi_id,
                        flow_id,
                        status,
                    }
                    .encode();
                    self.push_arq_locked(&st.dma_maps, OP_DEL_FDIR_FILTER, STATUS_SUCCESS, &reply);
                }
                OP_1588_PTP_GET_CAPS => {
                    assert_eq!(req.len(), 48);
                    let req_caps = PtpCaps::decode(req).unwrap();
                    let mut resp_caps = st.cfg.ptp_caps;
                    resp_caps.caps &= req_caps.caps;
                    let reply = resp_caps.encode();
                    self.push_arq_locked(
                        &st.dma_maps,
                        OP_1588_PTP_GET_CAPS,
                        STATUS_SUCCESS,
                        &reply,
                    );
                }
                OP_1588_PTP_GET_TIME => {
                    assert_eq!(req.len(), 16);
                    let reply = encode_phc_time(st.cfg.phc_time_ns);
                    self.push_arq_locked(
                        &st.dma_maps,
                        OP_1588_PTP_GET_TIME,
                        STATUS_SUCCESS,
                        &reply,
                    );
                }
                other => {
                    self.push_arq_locked(&st.dma_maps, other, STATUS_ERR_NOT_SUPPORTED, &[]);
                }
            }
        }
    }

    impl BarAccess for MockPfBar {
        fn len(&self) -> usize {
            self.inner.len()
        }

        fn read32(&self, offset: usize) -> u32 {
            self.inner.read32(offset)
        }

        fn write32(&self, offset: usize, value: u32) {
            self.inner.write32(offset, value);
            if offset != VF_ATQT {
                return;
            }
            let mut st = self.state.lock().unwrap();
            let atqlen = self.inner.read32(VF_ATQLEN);
            if (atqlen & VF_ATQLEN_ENABLE) == 0 {
                return;
            }
            let ring_len = (atqlen & 0x3FF) as usize;
            let atq_base = (u64::from(self.inner.read32(VF_ATQBAH)) << 32)
                | u64::from(self.inner.read32(VF_ATQBAL));
            let mut atqh = (self.inner.read32(VF_ATQH) & 0x3FF) as usize;
            let atqt = (value & 0x3FF) as usize;

            while atqh != atqt {
                let desc_ptr = Self::translate_locked(
                    &st.dma_maps,
                    atq_base + (atqh * AQ_DESC_SIZE) as u64,
                    AQ_DESC_SIZE,
                )
                .cast::<AqDesc>();
                // SAFETY: `desc_ptr` lies within registered `atq_ring`.
                let mut desc = unsafe { ptr::read_volatile(desc_ptr) };
                assert_eq!(desc.opcode_host(), AQ_OPC_SEND_MSG_TO_PF);

                let dlen = usize::from(desc.datalen_host());
                if dlen > 512 {
                    assert_ne!(
                        desc.flags_host() & AQ_FLAG_LB,
                        0,
                        "AQ_FLAG_LB must be set for payload > 512 B (got {dlen})"
                    );
                }
                let payload = if dlen > 0 {
                    let buf_ptr = Self::translate_locked(&st.dma_maps, desc.dma_addr(), dlen);
                    // SAFETY: `buf_ptr` lies within registered `atq_bufs`.
                    unsafe { std::slice::from_raw_parts(buf_ptr, dlen).to_vec() }
                } else {
                    Vec::new()
                };
                let v_opcode = desc.cookie_high_host();

                // Complete ATQ descriptor first, then dispatch virtchnl handler.
                desc.flags = (desc.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le();
                desc.retval = 0;
                // SAFETY: writing ATQ writeback.
                unsafe {
                    ptr::write_volatile(desc_ptr, desc);
                }
                atqh = (atqh + 1) % ring_len;
                self.inner.write32(VF_ATQH, atqh as u32);

                self.handle_virtchnl(&mut st, v_opcode, &payload);
            }
        }
    }

    fn make_client(pf: Arc<MockPfBar>) -> VirtchnlClient<Arc<MockPfBar>> {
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
    fn wire_struct_sizes_match_dpdk_virtchnl_check_struct_len() {
        assert_eq!(size_of::<abi::VersionInfo>(), 8);
        assert_eq!(size_of::<abi::VsiResource>(), 16);
        assert_eq!(size_of::<abi::VfResource>(), 36);
        assert_eq!(size_of::<abi::TxqInfo>(), 24);
        assert_eq!(size_of::<abi::RxqInfo>(), 40);
        assert_eq!(size_of::<abi::QueuePairInfo>(), 64);
        assert_eq!(size_of::<abi::VsiQueueConfigInfo>(), 72);
        assert_eq!(size_of::<abi::VectorMap>(), 12);
        assert_eq!(size_of::<abi::IrqMapInfo>(), 14);
        assert_eq!(size_of::<abi::QueueSelect>(), 12);
        assert_eq!(size_of::<abi::EtherAddr>(), 8);
        assert_eq!(size_of::<abi::EtherAddrList>(), 12);
        assert_eq!(size_of::<abi::PromiscInfo>(), 4);
        assert_eq!(size_of::<abi::EthStats>(), 96);
        assert_eq!(size_of::<abi::RssKey>(), 6);
        assert_eq!(size_of::<abi::RssLut>(), 6);
        assert_eq!(size_of::<abi::RssHena>(), 8);
        assert_eq!(size_of::<abi::RssHfunc>(), 8);
        assert_eq!(size_of::<abi::SupportedRxdids>(), 8);
        assert_eq!(size_of::<abi::PfEvent>(), 16);
        assert_eq!(size_of::<abi::MaxRssQregion>(), 8);
        assert_eq!(size_of::<abi::QueueChunk>(), 8);
        assert_eq!(size_of::<abi::QueueChunks>(), 12);
        assert_eq!(size_of::<abi::DelEnaDisQueues>(), 16);
        assert_eq!(size_of::<abi::ProtoHdr>(), 72);
        assert_eq!(size_of::<abi::ProtoHdrs>(), 2312);
        assert_eq!(size_of::<abi::FilterAction>(), 36);
        assert_eq!(size_of::<abi::FilterActionSet>(), 292);
        assert_eq!(size_of::<abi::FdirRule>(), 2604);
        assert_eq!(size_of::<abi::FdirAdd>(), 2616);
        assert_eq!(size_of::<abi::FdirDel>(), 12);
        assert_eq!(size_of::<abi::PhcRegs>(), 24);
        assert_eq!(size_of::<abi::PtpCaps>(), 48);
        assert_eq!(size_of::<abi::PhcTime>(), 16);
    }

    #[test]
    fn full_vf_boot_handshake_rss_queues_stats_and_v2_ops() {
        let pf = MockPfBar::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());

        // 1. VERSION -> GET_VF_RESOURCES
        let mut vf_res = client
            .handshake_and_get_resources(DeviceGeneration::E810)
            .unwrap();
        assert_eq!(client.negotiated_version(), Some(VersionInfo::V1_1));
        assert_eq!(vf_res.primary_vsi.vsi_id, 7);
        assert_eq!(
            vf_res.primary_vsi.default_mac_addr,
            [0x02, 0x00, 0x00, 0xE8, 0x10, 0x01]
        );
        assert!(vf_res.capabilities.rx_flex_desc);
        assert!(vf_res.capabilities.fdir_pf);
        assert!(vf_res.capabilities.rss_pf);
        assert!(vf_res.capabilities.wb_on_itr);
        assert_eq!(vf_res.capabilities.max_mtu, 9702);

        // 2. GET_SUPPORTED_RXDIDS -> select RXDID=22 (COMMS_OVS_1)
        let rxdid_mask = client.get_supported_rxdids().unwrap();
        let active_rxdid = RxDescriptorFormat::Auto
            .select_rxdid(vf_res.capabilities.rx_flex_desc, rxdid_mask)
            .unwrap();
        assert_eq!(active_rxdid, RXDID_COMMS_OVS_1);
        vf_res.capabilities.supported_rxdids = rxdid_mask;
        vf_res.capabilities.active_rxdid = active_rxdid;

        // 3. PTP caps -> populate capabilities
        let ptp_caps = client.get_ptp_caps().unwrap();
        assert!(ptp_caps.supports_rx_tstamp());
        assert!(ptp_caps.supports_read_phc());
        assert!(ptp_caps.supports_phc_regs());
        ptp_caps.apply_to_capabilities(&mut vf_res.capabilities);
        assert!(vf_res.capabilities.supports_rx_timestamps());

        // 4. CONFIG_VSI_QUEUES (2 queue pairs with Flex RXDID=22 + PTP RX timestamp)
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
            let st = pf.state.lock().unwrap();
            assert_eq!(st.configured_rxqs.len(), 2);
            assert_eq!(st.configured_rxqs[0].rxdid, RXDID_COMMS_OVS_1);
            assert!(st.configured_rxqs[0].rx_timestamp);
            assert_eq!(st.configured_rxqs[0].databuffer_size, 2048);
            assert_eq!(st.configured_txqs[1].dma_ring_addr, 0x1020_0000);
        }

        // 5. CONFIG_IRQ_MAP (polling WB_ON_ITR)
        client.config_polling_irq_map(7, 2, 2).unwrap();
        assert_ne!(
            pf.read32(vfint_dyn_ctln(0)) & VFINT_DYN_CTL_WB_ON_ITR,
            0,
            "WB_ON_ITR should be enabled on vector 1 when advertised"
        );

        // 6. RSS configuration: KEY, LUT, HENA, HFUNC, MAX_RSS_QREGION
        client.config_rss_key(7, &DEFAULT_RSS_KEY).unwrap();
        let lut: Vec<u8> = (0..64u8).map(|i| i % 2).collect();
        client.config_rss_lut(7, &lut).unwrap();
        let hena_caps = client.get_rss_hena_caps().unwrap();
        let hena = hena_caps & hena_mask_for_ipv4(true, true, true);
        client.set_rss_hena(hena).unwrap();
        client.config_rss_hfunc(7, RssAlgorithm::Toeplitz).unwrap();
        let qreg = client.get_max_rss_qregion().unwrap();
        assert_eq!(qreg.max_queues(), 16);

        {
            let st = pf.state.lock().unwrap();
            assert_eq!(st.last_rss_key, DEFAULT_RSS_KEY);
            assert_eq!(st.last_rss_lut, lut);
            assert_eq!(st.last_hena, hena);
            assert_eq!(st.last_hfunc, Some(RSS_ALG_TOEPLITZ_ASYMMETRIC));
        }

        // 7. ETH addr & promiscuous
        client
            .add_eth_addr(
                7,
                &[
                    EthAddrEntry::primary([0x02, 0x00, 0x00, 0xE8, 0x10, 0x01]),
                    EthAddrEntry::extra([0x02, 0x00, 0x00, 0xE8, 0x10, 0x02]),
                ],
            )
            .unwrap();
        client
            .del_eth_addr(
                7,
                &[EthAddrEntry::extra([0x02, 0x00, 0x00, 0xE8, 0x10, 0x02])],
            )
            .unwrap();
        client.config_promiscuous(7, true, false).unwrap();
        assert_eq!(
            pf.state.lock().unwrap().promisc_flags,
            FLAG_VF_UNICAST_PROMISC
        );

        // 8. ENABLE_QUEUES, GET_STATS, DISABLE_QUEUES, and V2 chunk helpers
        client.enable_queues(7, 0b11, 0b11).unwrap();
        assert_eq!(pf.state.lock().unwrap().enabled_rx_mask, 0b11);
        let stats = client.get_stats(7).unwrap();
        assert_eq!(stats.rx_bytes, 123_456_789);
        assert_eq!(stats.tx_bytes, 987_654_321);
        assert_eq!(stats.rx_discards, 3);

        client.disable_queues(7, 0b11, 0b11).unwrap();
        assert_eq!(pf.state.lock().unwrap().enabled_rx_mask, 0);

        client
            .enable_queues_v2(7, &[QueueChunk::tx(0, 2), QueueChunk::rx(0, 2)])
            .unwrap();
        client
            .disable_queues_v2(7, &[QueueChunk::tx(0, 2), QueueChunk::rx(0, 2)])
            .unwrap();
    }

    #[test]
    fn fdir_all_three_patterns_with_mark_and_unsupported_degradation() {
        let pf = MockPfBar::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());
        let _ = client
            .handshake_and_get_resources(DeviceGeneration::E810)
            .unwrap();

        // 1. IPv4 dst + L4 proto -> QUEUE(2) + MARK(0xCAFE)
        let rule1 = FdirRuleSpec::ipv4_dst_proto([10, 0, 1, 5], 6, 2, Some(0xCAFE));
        let wire1 = rule1.encode_add(7);
        assert_eq!(wire1.len(), 2616);
        assert_eq!(read_i32_le(&wire1, 12), 2); // ETH + IPV4
        assert_eq!(read_i32_le(&wire1, 16), PROTO_HDR_ETH);
        assert_eq!(read_i32_le(&wire1, 16 + 72), PROTO_HDR_IPV4);
        assert_eq!(
            read_u32_le(&wire1, 16 + 72 + 4),
            PROTO_HDR_IPV4_FIELD_DST | PROTO_HDR_IPV4_FIELD_PROT
        );
        assert_eq!(wire1[16 + 72 + 8 + 9], 6); // IPv4 protocol
        assert_eq!(&wire1[16 + 72 + 8 + 16..16 + 72 + 8 + 20], &[10, 0, 1, 5]);
        assert_eq!(read_i32_le(&wire1, 2320), 2); // QUEUE + MARK
        assert_eq!(read_i32_le(&wire1, 2324), ACTION_QUEUE);
        assert_eq!(read_u16_le(&wire1, 2328), 2);
        assert_eq!(read_i32_le(&wire1, 2324 + 36), ACTION_MARK);
        assert_eq!(read_u32_le(&wire1, 2324 + 40), 0xCAFE);

        let id1 = client.add_fdir_filter(7, &rule1).unwrap();

        // 2. IPv4 + TCP (dst_ip, dst_port) -> QUEUE(1) without MARK
        let rule2 = FdirRuleSpec::ipv4_tcp_dst([192, 168, 10, 20], 443, 1, None);
        let wire2 = rule2.encode_add(7);
        assert_eq!(read_i32_le(&wire2, 12), 3); // ETH + IPV4 + TCP
        assert_eq!(read_u32_le(&wire2, 16 + 72 + 4), PROTO_HDR_IPV4_FIELD_DST);
        assert_eq!(read_i32_le(&wire2, 16 + 144), PROTO_HDR_TCP);
        assert_eq!(
            read_u32_le(&wire2, 16 + 144 + 4),
            PROTO_HDR_TCP_FIELD_DST_PORT
        );
        assert_eq!(
            &wire2[16 + 144 + 8 + 2..16 + 144 + 8 + 4],
            &443u16.to_be_bytes()
        );
        assert_eq!(read_i32_le(&wire2, 2320), 1); // QUEUE only
        let id2 = client.add_fdir_filter(7, &rule2).unwrap();

        // 3. IPv4 + TCP exact 4-tuple -> QUEUE(3) + MARK(42)
        let rule3 =
            FdirRuleSpec::ipv4_tcp_4tuple([10, 1, 2, 3], [10, 4, 5, 6], 54321, 8080, 3, Some(42));
        let wire3 = rule3.encode_add(7);
        assert_eq!(
            read_u32_le(&wire3, 16 + 72 + 4),
            PROTO_HDR_IPV4_FIELD_SRC | PROTO_HDR_IPV4_FIELD_DST
        );
        assert_eq!(&wire3[16 + 72 + 8 + 12..16 + 72 + 8 + 16], &[10, 1, 2, 3]);
        assert_eq!(&wire3[16 + 72 + 8 + 16..16 + 72 + 8 + 20], &[10, 4, 5, 6]);
        assert_eq!(
            read_u32_le(&wire3, 16 + 144 + 4),
            PROTO_HDR_TCP_FIELD_SRC_PORT | PROTO_HDR_TCP_FIELD_DST_PORT
        );
        assert_eq!(&wire3[16 + 144 + 8..16 + 144 + 10], &54321u16.to_be_bytes());
        assert_eq!(&wire3[16 + 144 + 10..16 + 144 + 12], &8080u16.to_be_bytes());
        let id3 = client.add_fdir_filter(7, &rule3).unwrap();
        assert_ne!(id1, id2);
        assert_ne!(id2, id3);

        // Delete succeeds once, then returns NotFound on second delete.
        client.del_fdir_filter(7, id1).unwrap();
        assert_eq!(
            client.del_fdir_filter(7, id1).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        client.del_fdir_filter(7, id2).unwrap();
        client.del_fdir_filter(7, id3).unwrap();

        // PF returning VIRTCHNL_FDIR_FAILURE_RULE_INVALID maps to Unsupported.
        pf.state.lock().unwrap().cfg.fdir_invalid_status = true;
        assert_eq!(
            client.add_fdir_filter(7, &rule1).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );

        // PF returning VIRTCHNL_STATUS_ERR_NOT_SUPPORTED (no `trust on` / X710) maps to Unsupported.
        pf.state.lock().unwrap().cfg.fdir_supported = false;
        assert_eq!(
            client.add_fdir_filter(7, &rule1).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            client.del_fdir_filter(7, id1).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn ptp_get_caps_phc_time_and_32_to_64_wraparound() {
        let pf = MockPfBar::new(MockPfConfig::e810());
        let mut client = make_client(pf);
        let _ = client
            .handshake_and_get_resources(DeviceGeneration::E810)
            .unwrap();

        let caps = client.get_ptp_caps().unwrap();
        assert_eq!(caps.phc_regs.clock_lo, 0x0008_8000);
        assert_eq!(caps.phc_regs.clock_hi, 0x0008_8004);
        assert_eq!(caps.max_adj, 100_000_000);

        let phc = client.get_phc_time().unwrap();
        assert_eq!(phc, 0x0000_0005_FFFF_FF00);

        // Forward wraparound: 0xFFFF_FF00 -> 0x0000_0080 crosses into epoch 6!
        assert_eq!(
            extend_rx_timestamp_32_to_64(phc, 0x0000_0080),
            0x0000_0006_0000_0080
        );
        // Slightly earlier packet before PHC read (no wrap)
        assert_eq!(
            extend_rx_timestamp_32_to_64(phc, 0xFFFF_FE00),
            0x0000_0005_FFFF_FE00
        );
        // Backward wraparound: PHC already wrapped to 0x0000_0080, packet arrived at 0xFFFF_FF00!
        assert_eq!(
            extend_rx_timestamp_32_to_64(0x0000_0006_0000_0080, 0xFFFF_FF00),
            0x0000_0005_FFFF_FF00
        );
        // Exact half-range boundary (`0x7FFF_FFFF` forward vs `0x8000_0000` backward)
        let base = 0x0000_0010_0000_0000u64;
        assert_eq!(
            extend_rx_timestamp_32_to_64(base, 0x7FFF_FFFF),
            base + 0x7FFF_FFFF
        );
        assert_eq!(
            extend_rx_timestamp_32_to_64(base, 0x8000_0000),
            base - 0x8000_0000
        );
    }

    #[test]
    fn async_events_mid_command_buffer_without_desync_and_latch_reset() {
        let pf = MockPfBar::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());
        let _ = client
            .handshake_and_get_resources(DeviceGeneration::E810)
            .unwrap();

        // Schedule LINK_CHANGE + RESET_IMPENDING to arrive right BEFORE the GET_STATS reply.
        let link_ev = PfEvent::LinkChange {
            link_up: true,
            link_speed_mbps: 100_000,
            severity: PF_EVENT_SEVERITY_INFO,
        };
        let reset_ev = PfEvent::ResetImpending {
            severity: PF_EVENT_SEVERITY_CERTAIN_DOOM,
        };
        pf.enqueue_pre_reply_event(link_ev);
        pf.enqueue_pre_reply_event(reset_ev);

        // Synchronous GET_STATS still receives its exact reply without desynchronizing!
        let stats = client.get_stats(7).unwrap();
        assert_eq!(stats.rx_unicast, 10_000);
        assert_eq!(stats.tx_unicast, 20_000);

        // Reset latch is set, link was cleared on ResetImpending, and both events are drained in FIFO order.
        assert!(client.reset_detected());
        let events = client.poll_events().unwrap();
        assert_eq!(events, vec![link_ev, reset_ev]);
        assert!(client.poll_events().unwrap().is_empty());

        // Subsequent commands fail fast while reset is latched.
        assert_eq!(
            client.get_stats(7).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn request_queues_reset_vf_and_legacy_rss_regs() {
        let pf = MockPfBar::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());
        let _ = client
            .handshake_and_get_resources(DeviceGeneration::E810)
            .unwrap();

        // Request more queues than PF can grant -> Limited(16)
        assert_eq!(
            client.request_queues(32).unwrap(),
            RequestQueuesOutcome::Limited {
                available_queue_pairs: 16
            }
        );
        assert!(!client.reset_detected());

        // Legacy VFQF_* BAR0 RSS register fallback writes all 13 HKEY, 16 HLUT, and 2 HENA regs.
        let lut: Vec<u8> = (0..64u8).map(|i| i & 3).collect();
        let hena = hena_mask_for_ipv4(true, true, false);
        client
            .configure_legacy_rss_regs(&DEFAULT_RSS_KEY, &lut, hena)
            .unwrap();
        assert_eq!(pf.read32(vfqf_hena(0)), hena as u32);
        assert_eq!(pf.read32(vfqf_hena(1)), (hena >> 32) as u32);
        assert_eq!(
            pf.read32(vfqf_hkey(0)),
            u32::from_le_bytes(DEFAULT_RSS_KEY[0..4].try_into().unwrap())
        );
        assert_eq!(pf.read32(vfqf_hlut(0)), u32::from_le_bytes([0, 1, 2, 3]));

        // Legacy link speed event decoding (when ADV_LINK_SPEED is absent)
        let legacy_ev = PfEvent::LinkChange {
            link_up: true,
            link_speed_mbps: 25_000,
            severity: PF_EVENT_SEVERITY_INFO,
        };
        let encoded_legacy = legacy_ev.encode(false);
        assert_eq!(read_u32_le(&encoded_legacy, 4), LINK_SPEED_25GB);
        assert_eq!(PfEvent::decode(&encoded_legacy, false).unwrap(), legacy_ev);

        // Request <= limit -> ResetInitiated via RESET_IMPENDING
        assert_eq!(
            client.request_queues(8).unwrap(),
            RequestQueuesOutcome::ResetInitiated
        );
        assert!(client.reset_detected());

        // Fresh client testing explicit RESET_VF (no PF reply, AQ disabled)
        let pf2 = MockPfBar::new(MockPfConfig::e810());
        let mut client2 = make_client(pf2.clone());
        client2.reset_vf().unwrap();
        assert!(pf2.state.lock().unwrap().reset_vf_received);
        assert!(!client2.aq().is_enabled());
        assert!(client2.reset_detected());
        assert_eq!(pf2.read_vfr_state(), VfrState::VfActive);
    }

    #[test]
    fn x710_legacy_mode_polling_vector0_and_chunked_vsi_queues() {
        let mut x710_cfg = MockPfConfig::e810();
        x710_cfg.vf_cap_flags = VF_OFFLOAD_L2 | VF_OFFLOAD_RSS_PF | VF_OFFLOAD_RSS_REG;
        x710_cfg.max_vectors = 1;
        x710_cfg.max_queue_pairs = 40;
        x710_cfg.fdir_supported = false;
        let pf = MockPfBar::new(x710_cfg);
        let mut client = make_client(pf.clone());

        let vf_res = client
            .handshake_and_get_resources(DeviceGeneration::X710)
            .unwrap();
        assert_eq!(vf_res.capabilities.generation, DeviceGeneration::X710);
        assert!(!vf_res.capabilities.supports_flex_rx());
        assert!(!vf_res.capabilities.supports_fdir());
        assert!(vf_res.capabilities.rss_reg);
        assert!(!vf_res.capabilities.wb_on_itr);
        assert_eq!(
            RxDescriptorFormat::Auto
                .select_rxdid(vf_res.capabilities.rx_flex_desc, 0)
                .unwrap(),
            RXDID_LEGACY_32B
        );

        // Polling IRQ map without WB_ON_ITR keeps vector 0 interrupts disabled
        // (`VFINT_ICR0_ENA1 = 0`, `INTENA = 0`, `ITR_IDX_NO_ITR`).
        pf.write32(VFINT_ICR0_ENA1, crate::regs::VFINT_ICR0_ENA1_ADMINQ);
        pf.write32(VFINT_DYN_CTL0, crate::regs::VFINT_DYN_CTL_INTENA);
        client.config_polling_irq_map(7, 4, 4).unwrap();
        assert_eq!(pf.read32(VFINT_ICR0_ENA1), 0);
        assert_eq!(
            pf.read32(VFINT_DYN_CTL0),
            u32::from(ITR_IDX_NO_ITR) << VFINT_DYN_CTL_ITR_INDX_SHIFT
        );
        assert_eq!(
            pf.read32(VFINT_DYN_CTL0) & crate::regs::VFINT_DYN_CTL_INTENA,
            0
        );
        {
            let st = pf.state.lock().unwrap();
            let irq_payload = st
                .received_ops
                .iter()
                .rev()
                .find(|(op, _)| *op == OP_CONFIG_IRQ_MAP)
                .map(|(_, bytes)| bytes)
                .expect("OP_CONFIG_IRQ_MAP must have been sent");
            assert_eq!(read_u16_le(irq_payload, 0), 1);
            let mapped = VectorMap::decode(&irq_payload[2..14]).unwrap();
            assert_eq!(
                mapped,
                VectorMap {
                    vsi_id: 7,
                    vector_id: 0,
                    rxq_map: 0b1111,
                    txq_map: 0b1111,
                    rxitr_idx: ITR_IDX_NO_ITR,
                    txitr_idx: ITR_IDX_NO_ITR,
                }
            );
        }

        // Configure 40 queue pairs -> automatically split into 32 + 8 CONFIG_VSI_QUEUES messages.
        let pairs: Vec<QueuePairConfig> = (0..40u16)
            .map(|q| QueuePairConfig {
                txq: TxQueueConfig {
                    vsi_id: 7,
                    queue_id: q,
                    ring_len: 512,
                    dma_ring_addr: 0x3000_0000 + u64::from(q) * 0x10_0000,
                },
                rxq: RxQueueConfig {
                    vsi_id: 7,
                    queue_id: q,
                    ring_len: 512,
                    databuffer_size: 2048,
                    max_pkt_size: 1526,
                    crc_disable: false,
                    rxdid: RXDID_LEGACY_32B,
                    rx_timestamp: false,
                    dma_ring_addr: 0x4000_0000 + u64::from(q) * 0x10_0000,
                },
            })
            .collect();
        client.config_vsi_queues(7, &pairs).unwrap();

        let st = pf.state.lock().unwrap();
        assert_eq!(st.configured_rxqs.len(), 40);
        let cfg_msgs = st
            .received_ops
            .iter()
            .filter(|(op, _)| *op == OP_CONFIG_VSI_QUEUES)
            .count();
        assert_eq!(cfg_msgs, 2);
    }
}
