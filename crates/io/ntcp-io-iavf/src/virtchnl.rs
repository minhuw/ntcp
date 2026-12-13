//! Pure-Rust Intel E810 / X710 `virtchnl` v1 + E810 FDIR + E810 PTP wire codecs
//! and [`VirtchnlClient`] session manager over [`AdminQueue`] (DPDK 26.03 ABI).

use crate::{
    DEFAULT_RSS_KEY_LEN, IavfCapabilities, RXDID_LEGACY_32B, RssAlgorithm,
    aq::{AdminQueue, ArqMessage},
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

pub const DEFAULT_VIRTCHNL_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_QUEUE_PAIRS_PER_MSG: usize = 32;
pub const LEGACY_RSS_LUT_LEN: usize = 64;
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

pub const DEFAULT_REQUESTED_VF_CAPS: u32 = VF_OFFLOAD_L2
    | VF_OFFLOAD_RSS_AQ | VF_OFFLOAD_RSS_REG | VF_OFFLOAD_RSS_PF
    | VF_OFFLOAD_RX_FLEX_DESC | VF_OFFLOAD_FDIR_PF | VF_CAP_PTP
    | VF_CAP_ADV_LINK_SPEED | VF_OFFLOAD_WB_ON_ITR | VF_OFFLOAD_REQ_QUEUES
    | VF_OFFLOAD_RX_POLLING | VF_OFFLOAD_CRC;

pub const VSI_TYPE_SRIOV: i32 = 6;
pub const RXQ_FLAG_PTP_RX_TSTAMP: u8 = 1 << 0;
pub const ETHER_ADDR_PRIMARY: u8 = 1;
pub const FLAG_VF_UNICAST_PROMISC: u16 = 0x0001;
pub const FLAG_VF_MULTICAST_PROMISC: u16 = 0x0002;
pub const RSS_ALG_TOEPLITZ_ASYMMETRIC: u16 = 0;
pub const RSS_ALG_XOR_ASYMMETRIC: u16 = 1;
pub const RSS_ALG_TOEPLITZ_SYMMETRIC: u16 = 2;
pub const RSS_ALG_XOR_SYMMETRIC: u16 = 3;

pub const HENA_NONF_UNICAST_IPV4_UDP: u64 = 1 << 29;
pub const HENA_NONF_MULTICAST_IPV4_UDP: u64 = 1 << 30;
pub const HENA_NONF_IPV4_UDP: u64 = 1 << 31;
pub const HENA_NONF_IPV4_TCP_SYN_NO_ACK: u64 = 1 << 32;
pub const HENA_NONF_IPV4_TCP: u64 = 1 << 33;
pub const HENA_NONF_IPV4_SCTP: u64 = 1 << 34;
pub const HENA_NONF_IPV4_OTHER: u64 = 1 << 35;
pub const HENA_FRAG_IPV4: u64 = 1 << 36;

pub const QUEUE_TYPE_TX: i32 = 0;
pub const QUEUE_TYPE_RX: i32 = 1;
pub const ITR_IDX_0: u16 = 0;
pub const ITR_IDX_NO_ITR: u16 = 3;

pub const EVENT_LINK_CHANGE: i32 = 1;
pub const EVENT_RESET_IMPENDING: i32 = 2;
pub const EVENT_PF_DRIVER_CLOSE: i32 = 3;
#[cfg(test)] pub const PF_EVENT_SEVERITY_INFO: i32 = 0;
#[cfg(test)] pub const PF_EVENT_SEVERITY_CERTAIN_DOOM: i32 = 255;

const LEGACY_LINK_SPEEDS: &[(u32, u32)] = &[
    (1 << 0, 2_500), (1 << 1, 100), (1 << 2, 1_000), (1 << 3, 10_000),
    (1 << 4, 40_000), (1 << 5, 20_000), (1 << 6, 25_000), (1 << 7, 5_000),
];
#[cfg(test)] pub const LINK_SPEED_25GB: u32 = 1 << 6;

pub const PROTO_HDR_ETH: i32 = 1;
pub const PROTO_HDR_IPV4: i32 = 4;
pub const PROTO_HDR_TCP: i32 = 6;
pub const PROTO_HDR_IPV4_FIELD_SRC: u32 = 1 << 0;
pub const PROTO_HDR_IPV4_FIELD_DST: u32 = 1 << 1;
pub const PROTO_HDR_IPV4_FIELD_PROT: u32 = 1 << 4;
pub const PROTO_HDR_TCP_FIELD_SRC_PORT: u32 = 1 << 0;
pub const PROTO_HDR_TCP_FIELD_DST_PORT: u32 = 1 << 1;
pub const ACTION_QUEUE: i32 = 3;
pub const ACTION_MARK: i32 = 5;

pub const PTP_CAP_RX_TSTAMP: u32 = 1 << 1;
pub const PTP_CAP_READ_PHC: u32 = 1 << 2;
pub const PTP_CAP_PHC_REGS: u32 = 1 << 4;

// --- Little-endian wire primitives & fixed-layout struct codec macro ---

trait LeWire: Sized {
    fn rd(b: &[u8], o: usize) -> Self;
    fn wr(self, b: &mut [u8], o: usize);
}

macro_rules! impl_le_wire {
    ($($t:ty => $n:expr),* $(,)?) => {$(
        impl LeWire for $t {
            #[inline] fn rd(b: &[u8], o: usize) -> Self { Self::from_le_bytes(b[o..o + $n].try_into().unwrap()) }
            #[inline] fn wr(self, b: &mut [u8], o: usize) { b[o..o + $n].copy_from_slice(&self.to_le_bytes()); }
        }
    )*};
}
impl_le_wire!(u8 => 1, u16 => 2, u32 => 4, i32 => 4, u64 => 8);

impl LeWire for [u8; 6] {
    #[inline] fn rd(b: &[u8], o: usize) -> Self { b[o..o + 6].try_into().unwrap() }
    #[inline] fn wr(self, b: &mut [u8], o: usize) { b[o..o + 6].copy_from_slice(&self); }
}

#[inline] fn rd<T: LeWire>(b: &[u8], o: usize) -> T { T::rd(b, o) }
#[inline] fn wr<T: LeWire>(b: &mut [u8], o: usize, v: T) { v.wr(b, o); }
#[inline] fn err_data(msg: impl Into<String>) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg.into()) }
#[inline] fn err_input(msg: impl Into<String>) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, msg.into()) }

fn check_min_len(name: &str, bytes: &[u8], min: usize) -> io::Result<()> {
    (bytes.len() >= min).then_some(()).ok_or_else(|| err_data(format!("truncated {name}: {} < {min}", bytes.len())))
}

fn check_count(label: &str, len: usize, max: usize) -> io::Result<()> {
    (len > 0 && len <= max).then_some(()).ok_or_else(|| err_input(format!("{label} count {len} not in 1..={max}")))
}

fn encode_list<T>(
    label: &str,
    max: usize,
    items: &[T],
    total: usize,
    elem_off: usize,
    elem_sz: usize,
    write_hdr: impl FnOnce(&mut [u8]),
    mut write_elem: impl FnMut(&T, &mut [u8]),
) -> io::Result<Vec<u8>> {
    check_count(label, items.len(), max)?;
    let mut out = vec![0u8; total];
    write_hdr(&mut out);
    for (i, item) in items.iter().enumerate() {
        let start = elem_off + i * elem_sz;
        write_elem(item, &mut out[start..start + elem_sz]);
    }
    Ok(out)
}

macro_rules! wire_codec {
    ($ty:ty, $size:expr, enc_only, { $($field:ident @ $off:expr),* $(,)? }) => {
        impl $ty {
            pub fn encode(&self) -> [u8; $size] {
                let mut buf = [0u8; $size];
                $(wr(&mut buf, $off, self.$field);)*
                buf
            }
        }
    };
    (
        $ty:ty, $wire_name:literal, $size:expr,
        enc: $(#[$enc_meta:meta])*, dec: $(#[$dec_meta:meta])*,
        { $($field:ident @ $off:expr),* $(,)? }
    ) => {
        impl $ty {
            $(#[$enc_meta])*
            pub fn encode(&self) -> [u8; $size] {
                let mut buf = [0u8; $size];
                $(wr(&mut buf, $off, self.$field);)*
                buf
            }
            $(#[$dec_meta])*
            pub fn decode(bytes: &[u8]) -> io::Result<Self> {
                check_min_len($wire_name, bytes, $size)?;
                Ok(Self { $($field: rd(bytes, $off),)* })
            }
        }
    };
}

// --- Core Wire Types ---

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VersionInfo { pub major: u32, pub minor: u32 }
wire_codec!(VersionInfo, "virtchnl_version_info", 8, enc:, dec:, { major @ 0, minor @ 4 });
impl VersionInfo {
    pub const V1_1: Self = Self { major: VIRTCHNL_VERSION_MAJOR, minor: VIRTCHNL_VERSION_MINOR };
    #[inline] pub const fn is_v1_1(self) -> bool { self.major == 1 && self.minor == 1 }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VsiResource {
    pub vsi_id: u16,
    pub num_queue_pairs: u16,
    pub vsi_type: i32,
    pub qset_handle: u16,
    pub default_mac_addr: [u8; 6],
}
wire_codec!(
    VsiResource, "virtchnl_vsi_resource", 16, enc: #[cfg(test)], dec:,
    { vsi_id @ 0, num_queue_pairs @ 2, vsi_type @ 4, qset_handle @ 8, default_mac_addr @ 10 }
);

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
    pub primary_vsi: VsiResource,
    pub capabilities: IavfCapabilities,
}

impl VfResources {
    pub fn decode(bytes: &[u8], generation: DeviceGeneration) -> io::Result<Self> {
        check_min_len("virtchnl_vf_resource", bytes, 36)?;
        let (num_vsis, num_queue_pairs, max_vectors, max_mtu) =
            (rd::<u16>(bytes, 0), rd::<u16>(bytes, 2), rd::<u16>(bytes, 4), rd::<u16>(bytes, 6));
        let (vf_cap_flags, rss_key_size, rss_lut_size) =
            (rd::<u32>(bytes, 8), rd::<u32>(bytes, 12), rd::<u32>(bytes, 16));
        if num_vsis == 0 {
            return Err(err_data("PF returned virtchnl_vf_resource with num_vsis == 0"));
        }
        let needed = 20usize.checked_add(usize::from(num_vsis) * 16).ok_or_else(|| err_data("num_vsis overflow"))?;
        check_min_len("virtchnl_vf_resource.vsi_res", bytes, needed)?;

        let vsis: Vec<VsiResource> = (0..usize::from(num_vsis))
            .map(|i| VsiResource::decode(&bytes[20 + i * 16..36 + i * 16]))
            .collect::<io::Result<_>>()?;
        let primary_vsi = vsis.iter().copied().find(|v| v.vsi_type == VSI_TYPE_SRIOV)
            .ok_or_else(|| err_data("PF virtchnl_vf_resource lacked VIRTCHNL_VSI_SRIOV"))?;

        let cap = |bit: u32| (vf_cap_flags & bit) != 0;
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
            rx_flex_desc: cap(VF_OFFLOAD_RX_FLEX_DESC),
            rss_pf: cap(VF_OFFLOAD_RSS_PF),
            adv_rss_pf: cap(VF_OFFLOAD_ADV_RSS_PF),
            rss_aq: cap(VF_OFFLOAD_RSS_AQ),
            rss_reg: cap(VF_OFFLOAD_RSS_REG),
            fdir_pf: cap(VF_OFFLOAD_FDIR_PF),
            wb_on_itr: cap(VF_OFFLOAD_WB_ON_ITR),
            req_queues: cap(VF_OFFLOAD_REQ_QUEUES),
            crc_strip: cap(VF_OFFLOAD_CRC),
            ..IavfCapabilities::default()
        };
        Ok(Self { num_vsis, num_queue_pairs, max_vectors, max_mtu, vf_cap_flags, rss_key_size, rss_lut_size, vsis, primary_vsi, capabilities })
    }

    #[cfg(test)]
    pub fn encode_wire(
        num_queue_pairs: u16, max_vectors: u16, max_mtu: u16, vf_cap_flags: u32,
        rss_key_size: u32, rss_lut_size: u32, vsis: &[VsiResource],
    ) -> Vec<u8> {
        let mut out = vec![0u8; 20 + vsis.len() * 16];
        wr(&mut out, 0, vsis.len() as u16);
        wr(&mut out, 2, num_queue_pairs);
        wr(&mut out, 4, max_vectors);
        wr(&mut out, 6, max_mtu);
        wr(&mut out, 8, vf_cap_flags);
        wr(&mut out, 12, rss_key_size);
        wr(&mut out, 16, rss_lut_size);
        for (i, vsi) in vsis.iter().enumerate() {
            out[20 + i * 16..36 + i * 16].copy_from_slice(&vsi.encode());
        }
        out
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxQueueConfig { pub vsi_id: u16, pub queue_id: u16, pub ring_len: u16, pub dma_ring_addr: u64 }
wire_codec!(TxQueueConfig, "virtchnl_txq_info", 24, enc:, dec: #[cfg(test)], { vsi_id @ 0, queue_id @ 2, ring_len @ 4, dma_ring_addr @ 8 });

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxQueueConfig {
    pub vsi_id: u16,
    pub queue_id: u16,
    pub ring_len: u32,
    pub databuffer_size: u32,
    pub max_pkt_size: u32,
    pub crc_disable: bool,
    pub rxdid: u8,
    pub rx_timestamp: bool,
    pub dma_ring_addr: u64,
}

impl RxQueueConfig {
    pub fn encode(&self) -> [u8; 40] {
        let mut buf = [0u8; 40];
        wr(&mut buf, 0, self.vsi_id);
        wr(&mut buf, 2, self.queue_id);
        wr(&mut buf, 4, self.ring_len);
        wr(&mut buf, 12, self.databuffer_size);
        wr(&mut buf, 16, self.max_pkt_size);
        (buf[20], buf[21], buf[22]) = (u8::from(self.crc_disable), self.rxdid, if self.rx_timestamp { RXQ_FLAG_PTP_RX_TSTAMP } else { 0 });
        wr(&mut buf, 24, self.dma_ring_addr);
        buf
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_rxq_info", bytes, 40)?;
        Ok(Self {
            vsi_id: rd(bytes, 0), queue_id: rd(bytes, 2), ring_len: rd(bytes, 4),
            databuffer_size: rd(bytes, 12), max_pkt_size: rd(bytes, 16),
            crc_disable: bytes[20] != 0, rxdid: bytes[21],
            rx_timestamp: (bytes[22] & RXQ_FLAG_PTP_RX_TSTAMP) != 0, dma_ring_addr: rd(bytes, 24),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QueuePairConfig { pub txq: TxQueueConfig, pub rxq: RxQueueConfig }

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
        Ok(Self { txq: TxQueueConfig::decode(&bytes[0..24])?, rxq: RxQueueConfig::decode(&bytes[24..64])? })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VectorMap {
    pub vsi_id: u16, pub vector_id: u16, pub rxq_map: u16,
    pub txq_map: u16, pub rxitr_idx: u16, pub txitr_idx: u16,
}
wire_codec!(VectorMap, "virtchnl_vector_map", 12, enc:, dec: #[cfg(test)], { vsi_id @ 0, vector_id @ 2, rxq_map @ 4, txq_map @ 6, rxitr_idx @ 8, txitr_idx @ 10 });

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueChunk { pub queue_type: i32, pub start_queue_id: u16, pub num_queues: u16 }
wire_codec!(QueueChunk, 8, enc_only, { queue_type @ 0, start_queue_id @ 4, num_queues @ 6 });
impl QueueChunk {
    #[inline] pub const fn tx(start_queue_id: u16, num_queues: u16) -> Self { Self { queue_type: QUEUE_TYPE_TX, start_queue_id, num_queues } }
    #[inline] pub const fn rx(start_queue_id: u16, num_queues: u16) -> Self { Self { queue_type: QUEUE_TYPE_RX, start_queue_id, num_queues } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthAddrEntry { pub addr: [u8; 6], pub addr_type: u8 }
wire_codec!(EthAddrEntry, "virtchnl_ether_addr", 8, enc:, dec: #[cfg(test)], { addr @ 0, addr_type @ 6 });
impl EthAddrEntry {
    #[inline] pub const fn primary(addr: [u8; 6]) -> Self { Self { addr, addr_type: ETHER_ADDR_PRIMARY } }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VirtchnlEthStats {
    pub rx_bytes: u64, pub rx_unicast: u64, pub rx_multicast: u64, pub rx_broadcast: u64,
    pub rx_discards: u64, pub rx_unknown_protocol: u64, pub tx_bytes: u64, pub tx_unicast: u64,
    pub tx_multicast: u64, pub tx_broadcast: u64, pub tx_discards: u64, pub tx_errors: u64,
}
wire_codec!(
    VirtchnlEthStats, "virtchnl_eth_stats", 96, enc: #[cfg(test)], dec:,
    {
        rx_bytes @ 0, rx_unicast @ 8, rx_multicast @ 16, rx_broadcast @ 24,
        rx_discards @ 32, rx_unknown_protocol @ 40, tx_bytes @ 48, tx_unicast @ 56,
        tx_multicast @ 64, tx_broadcast @ 72, tx_discards @ 80, tx_errors @ 88,
    }
);

fn encode_queue_select(vsi_id: u16, rx_queues: u32, tx_queues: u32) -> [u8; 12] {
    let mut buf = [0u8; 12];
    wr(&mut buf, 0, vsi_id);
    wr(&mut buf, 4, rx_queues);
    wr(&mut buf, 8, tx_queues);
    buf
}

fn encode_vsi_u8_list(label: &str, vsi_id: u16, data: &[u8], max: usize) -> io::Result<Vec<u8>> {
    check_count(label, data.len(), max)?;
    let mut out = vec![0u8; 5 + data.len()]; // sizeof(hdr=6) + len - 1
    wr(&mut out, 0, vsi_id);
    wr(&mut out, 2, data.len() as u16);
    out[4..4 + data.len()].copy_from_slice(data);
    Ok(out)
}

fn rss_algorithm_to_wire(alg: RssAlgorithm) -> io::Result<u16> {
    match alg {
        RssAlgorithm::Default | RssAlgorithm::Toeplitz => Ok(RSS_ALG_TOEPLITZ_ASYMMETRIC),
        RssAlgorithm::SimpleXor => Ok(RSS_ALG_XOR_ASYMMETRIC),
        RssAlgorithm::SymmetricToeplitz => Ok(RSS_ALG_TOEPLITZ_SYMMETRIC),
        RssAlgorithm::Other(3) => Ok(RSS_ALG_XOR_SYMMETRIC),
        other => Err(err_input(format!("unsupported IAVF virtchnl RSS algorithm {other:?}"))),
    }
}

#[inline]
pub const fn hena_mask_for_ipv4(ipv4_tcp: bool, ipv4: bool, ipv4_fragments: bool) -> u64 {
    (if ipv4_tcp { HENA_NONF_IPV4_TCP | HENA_NONF_IPV4_TCP_SYN_NO_ACK } else { 0 })
        | (if ipv4 { HENA_NONF_IPV4_OTHER | HENA_NONF_IPV4_UDP | HENA_NONF_UNICAST_IPV4_UDP | HENA_NONF_MULTICAST_IPV4_UDP | HENA_NONF_IPV4_SCTP } else { 0 })
        | (if ipv4_fragments { HENA_FRAG_IPV4 } else { 0 })
}

fn write_legacy_rss_regs(bar: &impl BarAccess, key: &[u8], lut: &[u8], hena: u64) -> io::Result<()> {
    if key.len() != DEFAULT_RSS_KEY_LEN || lut.len() != LEGACY_RSS_LUT_LEN {
        return Err(err_input(format!("legacy VFQF RSS requires {DEFAULT_RSS_KEY_LEN}B key and {LEGACY_RSS_LUT_LEN}B LUT")));
    }
    if bar.len() < vfqf_hlut(VFQF_HLUT_MAX_INDEX) + 4 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, format!("BAR0 len {:#x} too small for VFQF_*", bar.len())));
    }
    for i in 0..=VFQF_HKEY_MAX_INDEX { bar.write32(vfqf_hkey(i), rd(key, usize::from(i) * 4)); }
    for i in 0..=VFQF_HLUT_MAX_INDEX { bar.write32(vfqf_hlut(i), rd(lut, usize::from(i) * 4)); }
    bar.write32(vfqf_hena(0), hena as u32);
    bar.write32(vfqf_hena(1), (hena >> 32) as u32);
    bar.flush();
    Ok(())
}

// --- E810 Flow Director (FDIR) ---

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdirProgramStatus {
    Success, NoResource, Exist, Conflict, NonExist, Invalid, Timeout, QueryInvalid, Unknown(i32),
}

const FDIR_STATUS_TABLE: &[(i32, FdirProgramStatus)] = &[
    (0, FdirProgramStatus::Success), (1, FdirProgramStatus::NoResource),
    (2, FdirProgramStatus::Exist), (3, FdirProgramStatus::Conflict),
    (4, FdirProgramStatus::NonExist), (5, FdirProgramStatus::Invalid),
    (6, FdirProgramStatus::Timeout), (7, FdirProgramStatus::QueryInvalid),
];

impl FdirProgramStatus {
    pub fn from_raw(raw: i32) -> Self {
        FDIR_STATUS_TABLE.iter().find_map(|&(c, s)| (c == raw).then_some(s)).unwrap_or(Self::Unknown(raw))
    }

    #[cfg(test)]
    pub fn to_raw(self) -> i32 {
        match self {
            Self::Unknown(v) => v,
            other => FDIR_STATUS_TABLE.iter().find_map(|&(c, s)| (s == other).then_some(c)).unwrap(),
        }
    }

    pub fn into_io_error(self, op_name: &str) -> io::Error {
        let kind = match self {
            Self::NoResource => io::ErrorKind::OutOfMemory,
            Self::Exist | Self::Conflict => io::ErrorKind::AlreadyExists,
            Self::NonExist => io::ErrorKind::NotFound,
            Self::Invalid => io::ErrorKind::Unsupported,
            Self::Timeout => io::ErrorKind::TimedOut,
            Self::QueryInvalid => io::ErrorKind::InvalidInput,
            Self::Success | Self::Unknown(_) => io::ErrorKind::Other,
        };
        io::Error::new(kind, format!("{op_name} failed: {self:?}"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FdirPattern {
    Ipv4DstProto { dst_ip: [u8; 4], proto: u8 },
    Ipv4TcpDst { dst_ip: [u8; 4], dst_port: u16 },
    Ipv4Tcp4Tuple { src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FdirRuleSpec {
    pub pattern: FdirPattern,
    pub queue_id: u16,
    pub mark_id: Option<u32>,
    pub validate_only: bool,
}

impl FdirRuleSpec {
    #[inline]
    const fn new(pattern: FdirPattern, queue_id: u16, mark_id: Option<u32>) -> Self {
        Self { pattern, queue_id, mark_id, validate_only: false }
    }
    #[inline]
    pub const fn ipv4_dst_proto(dst_ip: [u8; 4], proto: u8, queue_id: u16, mark_id: Option<u32>) -> Self {
        Self::new(FdirPattern::Ipv4DstProto { dst_ip, proto }, queue_id, mark_id)
    }
    #[inline]
    pub const fn ipv4_tcp_dst(dst_ip: [u8; 4], dst_port: u16, queue_id: u16, mark_id: Option<u32>) -> Self {
        Self::new(FdirPattern::Ipv4TcpDst { dst_ip, dst_port }, queue_id, mark_id)
    }
    #[inline]
    pub const fn ipv4_tcp_4tuple(
        src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, queue_id: u16, mark_id: Option<u32>,
    ) -> Self {
        Self::new(FdirPattern::Ipv4Tcp4Tuple { src_ip, dst_ip, src_port, dst_port }, queue_id, mark_id)
    }

    /// Encode exact 2616-byte `virtchnl_fdir_add` wire layout.
    pub fn encode_add(&self, vsi_id: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 2616];
        wr(&mut buf, 0, vsi_id);
        wr(&mut buf, 2, u16::from(self.validate_only));
        let put_layer = |buf: &mut [u8], idx: usize, hdr_type: i32, sel: u32, hdr: &[u8]| {
            let base = 16 + idx * 72;
            wr(buf, base, hdr_type);
            wr(buf, base + 4, sel);
            buf[base + 8..base + 8 + hdr.len()].copy_from_slice(hdr);
        };
        put_layer(&mut buf, 0, PROTO_HDR_ETH, 0, &[]);

        let (mut ip, mut tcp) = ([0u8; 20], [0u8; 20]);
        let layers: i32 = match self.pattern {
            FdirPattern::Ipv4DstProto { dst_ip, proto } => {
                ip[9] = proto;
                ip[16..20].copy_from_slice(&dst_ip);
                put_layer(&mut buf, 1, PROTO_HDR_IPV4, PROTO_HDR_IPV4_FIELD_DST | PROTO_HDR_IPV4_FIELD_PROT, &ip);
                2
            }
            FdirPattern::Ipv4TcpDst { dst_ip, dst_port } => {
                ip[16..20].copy_from_slice(&dst_ip);
                tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
                put_layer(&mut buf, 1, PROTO_HDR_IPV4, PROTO_HDR_IPV4_FIELD_DST, &ip);
                put_layer(&mut buf, 2, PROTO_HDR_TCP, PROTO_HDR_TCP_FIELD_DST_PORT, &tcp);
                3
            }
            FdirPattern::Ipv4Tcp4Tuple { src_ip, dst_ip, src_port, dst_port } => {
                ip[12..16].copy_from_slice(&src_ip);
                ip[16..20].copy_from_slice(&dst_ip);
                tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
                tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
                put_layer(&mut buf, 1, PROTO_HDR_IPV4, PROTO_HDR_IPV4_FIELD_SRC | PROTO_HDR_IPV4_FIELD_DST, &ip);
                put_layer(&mut buf, 2, PROTO_HDR_TCP, PROTO_HDR_TCP_FIELD_SRC_PORT | PROTO_HDR_TCP_FIELD_DST_PORT, &tcp);
                3
            }
        };
        wr(&mut buf, 12, layers);
        wr(&mut buf, 2324, ACTION_QUEUE);
        wr(&mut buf, 2328, self.queue_id);
        let mut actions: i32 = 1;
        if let Some(mark_id) = self.mark_id {
            wr(&mut buf, 2360, ACTION_MARK);
            wr(&mut buf, 2364, mark_id);
            actions += 1;
        }
        wr(&mut buf, 2320, actions);
        buf
    }
}

// --- E810 PTP & Asynchronous PF Events ---

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PhcRegs { pub clock_hi: u32, pub clock_lo: u32, pub pcie_region: u8 }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PtpCaps {
    pub phc_regs: PhcRegs,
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
        wr(&mut buf, 0, self.phc_regs.clock_hi);
        wr(&mut buf, 4, self.phc_regs.clock_lo);
        buf[8] = self.phc_regs.pcie_region;
        wr(&mut buf, 24, self.caps);
        wr(&mut buf, 28, self.max_adj);
        buf[32..37].copy_from_slice(&[self.tx_tstamp_idx, self.n_ext_ts, self.n_per_out, self.n_pins, self.tx_tstamp_format]);
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        check_min_len("virtchnl_ptp_caps", bytes, 48)?;
        Ok(Self {
            phc_regs: PhcRegs { clock_hi: rd(bytes, 0), clock_lo: rd(bytes, 4), pcie_region: bytes[8] },
            caps: rd(bytes, 24), max_adj: rd(bytes, 28),
            tx_tstamp_idx: bytes[32], n_ext_ts: bytes[33], n_per_out: bytes[34], n_pins: bytes[35], tx_tstamp_format: bytes[36],
        })
    }

    #[inline] pub const fn supports_rx_tstamp(self) -> bool { (self.caps & PTP_CAP_RX_TSTAMP) != 0 }
    #[inline] pub const fn supports_read_phc(self) -> bool { (self.caps & PTP_CAP_READ_PHC) != 0 }
    #[inline] pub const fn supports_phc_regs(self) -> bool { (self.caps & PTP_CAP_PHC_REGS) != 0 }

    pub fn apply_to_capabilities(self, caps: &mut IavfCapabilities) {
        (caps.ptp_rx_timestamps, caps.ptp_read_phc, caps.ptp_phc_regs) =
            (self.supports_rx_tstamp(), self.supports_read_phc(), self.supports_phc_regs());
    }
}

fn encode_phc_time(time_ns: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    wr(&mut buf, 0, time_ns);
    buf
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PfEvent {
    LinkChange { link_up: bool, link_speed_mbps: u32, severity: i32 },
    ResetImpending { severity: i32 },
    PfDriverClose { severity: i32 },
    Unknown { code: i32, severity: i32 },
}

impl PfEvent {
    pub fn decode(bytes: &[u8], adv_link_speed: bool) -> io::Result<Self> {
        check_min_len("virtchnl_pf_event", bytes, 16)?;
        let (code, word0, link_up, severity) = (rd::<i32>(bytes, 0), rd::<u32>(bytes, 4), bytes[8] != 0, rd::<i32>(bytes, 12));
        Ok(match code {
            EVENT_LINK_CHANGE => {
                let speed = if adv_link_speed {
                    word0
                } else {
                    LEGACY_LINK_SPEEDS.iter().find_map(|&(b, m)| (b == word0).then_some(m)).unwrap_or(0)
                };
                Self::LinkChange { link_up, link_speed_mbps: speed, severity }
            }
            EVENT_RESET_IMPENDING => Self::ResetImpending { severity },
            EVENT_PF_DRIVER_CLOSE => Self::PfDriverClose { severity },
            other => Self::Unknown { code: other, severity },
        })
    }

    #[cfg(test)]
    pub fn encode(&self, adv_link_speed: bool) -> [u8; 16] {
        let mut buf = [0u8; 16];
        let (code, severity) = match *self {
            Self::LinkChange { link_up, link_speed_mbps, severity } => {
                let raw = if adv_link_speed {
                    link_speed_mbps
                } else {
                    LEGACY_LINK_SPEEDS.iter().find_map(|&(b, m)| (m == link_speed_mbps).then_some(b)).unwrap_or(0)
                };
                wr(&mut buf, 4, raw);
                buf[8] = u8::from(link_up);
                (EVENT_LINK_CHANGE, severity)
            }
            Self::ResetImpending { severity } => (EVENT_RESET_IMPENDING, severity),
            Self::PfDriverClose { severity } => (EVENT_PF_DRIVER_CLOSE, severity),
            Self::Unknown { code, severity } => (code, severity),
        };
        wr(&mut buf, 0, code);
        wr(&mut buf, 12, severity);
        buf
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestQueuesOutcome { ResetInitiated, Limited { available_queue_pairs: u16 } }

// --- High-Level `VirtchnlClient<B: BarAccess>` ---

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
            .field("vf_cap_flags", &format_args!("{:#x}", self.vf_cap_flags))
            .field("pending_events", &self.pending_events.len())
            .field("reset_detected", &self.reset_detected())
            .finish()
    }
}

impl<B: BarAccess> VirtchnlClient<B> {
    pub fn new(aq: AdminQueue<B>) -> Self {
        Self {
            aq, timeout: DEFAULT_VIRTCHNL_TIMEOUT, negotiated_version: None,
            vf_cap_flags: 0, max_vectors: 0, adv_link_speed: false, link_up: false,
            link_speed_mbps: 0, pending_events: VecDeque::new(), reset_detected: AtomicBool::new(false),
        }
    }

    #[cfg(test)] pub fn set_timeout(&mut self, timeout: Duration) { self.timeout = timeout; }
    #[inline] pub fn reset_detected(&self) -> bool { self.reset_detected.load(Ordering::Acquire) }
    #[cfg(test)] #[inline] pub const fn negotiated_version(&self) -> Option<VersionInfo> { self.negotiated_version }
    #[inline] pub fn aq_mut(&mut self) -> &mut AdminQueue<B> { &mut self.aq }

    pub fn poll_events(&mut self) -> io::Result<Vec<PfEvent>> {
        if self.aq.is_enabled() {
            loop {
                match self.aq.poll_arq_msg() {
                    Ok(Some(msg)) if msg.v_opcode == OP_EVENT => {
                        let ev = PfEvent::decode(&msg.payload, self.adv_link_speed)?;
                        self.record_event(ev);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(err) => {
                        self.latch_if_reset(&err);
                        if self.pending_events.is_empty() { return Err(err); }
                        break;
                    }
                }
            }
        }
        Ok(self.pending_events.drain(..).collect())
    }

    #[inline]
    fn latch_if_reset(&self, err: &io::Error) {
        if err.kind() == io::ErrorKind::ConnectionReset {
            self.reset_detected.store(true, Ordering::Release);
        }
    }

    fn record_event(&mut self, event: PfEvent) {
        match event {
            PfEvent::LinkChange { link_up, link_speed_mbps, .. } => {
                (self.link_up, self.link_speed_mbps) = (link_up, link_speed_mbps);
            }
            PfEvent::ResetImpending { .. } | PfEvent::PfDriverClose { .. } => {
                self.link_up = false;
                self.reset_detected.store(true, Ordering::Release);
            }
            PfEvent::Unknown { .. } => {}
        }
        self.pending_events.push_back(event);
    }

    fn send_pf(&mut self, v_opcode: u32, payload: &[u8]) -> io::Result<()> {
        if self.reset_detected() {
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, format!("refusing virtchnl opcode {v_opcode}: VF reset detected")));
        }
        self.aq.send_msg_to_pf(v_opcode, payload, self.timeout).inspect_err(|e| self.latch_if_reset(e))
    }

    fn poll_arq_until<T>(&mut self, op: u32, mut on_msg: impl FnMut(&mut Self, ArqMessage) -> io::Result<Option<T>>) -> io::Result<T> {
        let deadline = Instant::now() + self.timeout;
        let mut spins: u32 = 0;
        loop {
            match self.aq.poll_arq_msg() {
                Ok(Some(msg)) => if let Some(done) = on_msg(self, msg)? { return Ok(done); },
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, format!("timed out waiting for PF reply to opcode {op} after {:?}", self.timeout)));
                    }
                    spins = spins.saturating_add(1);
                    if spins < 64 { std::hint::spin_loop(); } else { thread::sleep(Duration::from_micros(50)); }
                }
                Err(err) => { self.latch_if_reset(&err); return Err(err); }
            }
        }
    }

    fn execute_cmd(&mut self, v_opcode: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.send_pf(v_opcode, payload)?;
        self.poll_arq_until(v_opcode, |this, msg| {
            if msg.v_opcode == OP_EVENT {
                let ev = PfEvent::decode(&msg.payload, this.adv_link_speed)?;
                this.record_event(ev);
                return Ok(None);
            }
            if msg.v_opcode != v_opcode {
                return Err(err_data(format!("virtchnl opcode mismatch: expected {v_opcode}, got {}", msg.v_opcode)));
            }
            if msg.v_retval != STATUS_SUCCESS {
                return Err(virtchnl_status_to_io_error(v_opcode, msg.v_retval));
            }
            Ok(Some(msg.payload))
        })
    }

    fn exec_ok(&mut self, op: u32, req: &[u8]) -> io::Result<()> { self.execute_cmd(op, req).map(|_| ()) }

    pub fn handshake_and_get_resources(&mut self, generation: DeviceGeneration) -> io::Result<VfResources> {
        let peer = VersionInfo::decode(&self.execute_cmd(OP_VERSION, &VersionInfo::V1_1.encode())?)?;
        if peer.major != VIRTCHNL_VERSION_MAJOR {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("incompatible PF virtchnl version {}.{}", peer.major, peer.minor)));
        }
        self.negotiated_version = Some(peer);
        let caps_bytes = DEFAULT_REQUESTED_VF_CAPS.to_le_bytes();
        let req: &[u8] = if peer.is_v1_1() { &caps_bytes } else { &[] };
        let res = VfResources::decode(&self.execute_cmd(OP_GET_VF_RESOURCES, req)?, generation)?;
        (self.vf_cap_flags, self.max_vectors, self.adv_link_speed) =
            (res.vf_cap_flags, res.max_vectors, (res.vf_cap_flags & VF_CAP_ADV_LINK_SPEED) != 0);
        Ok(res)
    }

    pub fn get_supported_rxdids(&mut self) -> io::Result<u64> {
        let resp = self.execute_cmd(OP_GET_SUPPORTED_RXDIDS, &[])?;
        check_min_len("virtchnl_supported_rxdids", &resp, 8)?;
        Ok(rd(&resp, 0))
    }

    pub fn request_queues(&mut self, num_queue_pairs: u16) -> io::Result<RequestQueuesOutcome> {
        if num_queue_pairs == 0 { return Err(err_input("REQUEST_QUEUES num_queue_pairs must be nonzero")); }
        match self.send_pf(OP_REQUEST_QUEUES, &num_queue_pairs.to_le_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(RequestQueuesOutcome::ResetInitiated),
            Err(e) => return Err(e),
        }
        match self.poll_arq_until(OP_REQUEST_QUEUES, |this, msg| match msg.v_opcode {
            OP_EVENT => {
                let ev = PfEvent::decode(&msg.payload, this.adv_link_speed)?;
                let reset = matches!(ev, PfEvent::ResetImpending { .. });
                this.record_event(ev);
                Ok(reset.then_some(RequestQueuesOutcome::ResetInitiated))
            }
            OP_REQUEST_QUEUES => {
                if msg.v_retval != STATUS_SUCCESS { return Err(virtchnl_status_to_io_error(OP_REQUEST_QUEUES, msg.v_retval)); }
                check_min_len("virtchnl_vf_res_request", &msg.payload, 2)?;
                Ok(Some(RequestQueuesOutcome::Limited { available_queue_pairs: rd(&msg.payload, 0) }))
            }
            other => Err(err_data(format!("unexpected opcode {other} awaiting REQUEST_QUEUES"))),
        }) {
            Ok(outcome) => Ok(outcome),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(RequestQueuesOutcome::ResetInitiated),
            Err(e) => Err(e),
        }
    }

    pub fn config_vsi_queues(&mut self, vsi_id: u16, pairs: &[QueuePairConfig]) -> io::Result<()> {
        if pairs.is_empty() { return Err(err_input("config_vsi_queues requires at least one queue pair")); }
        for chunk in pairs.chunks(MAX_QUEUE_PAIRS_PER_MSG) {
            let payload = encode_list(
                "CONFIG_VSI_QUEUES pair", MAX_QUEUE_PAIRS_PER_MSG, chunk, 72 + chunk.len() * 64, 8, 64,
                |b| { wr(b, 0, vsi_id); wr(b, 2, chunk.len() as u16); },
                |p, dst| dst.copy_from_slice(&p.encode()),
            )?;
            self.exec_ok(OP_CONFIG_VSI_QUEUES, &payload)?;
        }
        Ok(())
    }

    pub fn config_irq_map(&mut self, vectors: &[VectorMap]) -> io::Result<()> {
        let payload = encode_list(
            "CONFIG_IRQ_MAP vector", 256, vectors, 14 + vectors.len() * 12, 2, 12,
            |b| wr(b, 0, vectors.len() as u16),
            |v, dst| dst.copy_from_slice(&v.encode()),
        )?;
        self.exec_ok(OP_CONFIG_IRQ_MAP, &payload)
    }

    pub fn config_polling_irq_map(&mut self, vsi_id: u16, num_rx: u16, num_tx: u16) -> io::Result<()> {
        if num_rx > 16 || num_tx > 16 || (num_rx == 0 && num_tx == 0) {
            return Err(err_input("polling IRQ queue counts must be in 0..=16 and nonzero total"));
        }
        let (vector_id, itr_idx) = if (self.vf_cap_flags & VF_OFFLOAD_WB_ON_ITR) != 0 && self.max_vectors > 1 {
            let val = (u32::from(ITR_IDX_0) << VFINT_DYN_CTL_ITR_INDX_SHIFT)
                | VFINT_DYN_CTL_WB_ON_ITR | (2u32 << VFINT_DYN_CTL_INTERVAL_SHIFT);
            self.aq.bar().write32(vfint_dyn_ctln(0), val);
            (1u16, ITR_IDX_0)
        } else {
            self.aq.bar().write32(VFINT_ICR0_ENA1, 0);
            self.aq.bar().write32(VFINT_DYN_CTL0, u32::from(ITR_IDX_NO_ITR) << VFINT_DYN_CTL_ITR_INDX_SHIFT);
            (0u16, ITR_IDX_NO_ITR)
        };
        self.aq.bar().flush();
        self.config_irq_map(&[VectorMap {
            vsi_id, vector_id, rxq_map: queue_mask_u16(num_rx), txq_map: queue_mask_u16(num_tx),
            rxitr_idx: itr_idx, txitr_idx: itr_idx,
        }])
    }

    fn queues_v2(&mut self, op: u32, vport_id: u16, chunks: &[QueueChunk]) -> io::Result<()> {
        let payload = encode_list(
            "ENABLE/DISABLE_QUEUES_V2 chunk", 256, chunks, 16 + chunks.len().saturating_sub(1) * 8, 8, 8,
            |b| { wr(b, 0, vport_id); wr(b, 4, chunks.len() as u16); },
            |c, dst| dst.copy_from_slice(&c.encode()),
        )?;
        self.exec_ok(op, &payload)
    }

    pub fn enable_queues(&mut self, vsi: u16, rx: u32, tx: u32) -> io::Result<()> { self.exec_ok(OP_ENABLE_QUEUES, &encode_queue_select(vsi, rx, tx)) }
    pub fn disable_queues(&mut self, vsi: u16, rx: u32, tx: u32) -> io::Result<()> { self.exec_ok(OP_DISABLE_QUEUES, &encode_queue_select(vsi, rx, tx)) }
    pub fn enable_queues_v2(&mut self, vport: u16, chunks: &[QueueChunk]) -> io::Result<()> { self.queues_v2(OP_ENABLE_QUEUES_V2, vport, chunks) }
    pub fn disable_queues_v2(&mut self, vport: u16, chunks: &[QueueChunk]) -> io::Result<()> { self.queues_v2(OP_DISABLE_QUEUES_V2, vport, chunks) }

    pub fn add_eth_addr(&mut self, vsi_id: u16, addrs: &[EthAddrEntry]) -> io::Result<()> {
        let payload = encode_list(
            "ADD/DEL_ETH_ADDR element", 256, addrs, 12 + addrs.len() * 8, 4, 8,
            |b| { wr(b, 0, vsi_id); wr(b, 2, addrs.len() as u16); },
            |e, dst| dst.copy_from_slice(&e.encode()),
        )?;
        self.exec_ok(OP_ADD_ETH_ADDR, &payload)
    }

    pub fn config_promiscuous(&mut self, vsi_id: u16, unicast: bool, multicast: bool) -> io::Result<()> {
        let mut req = [0u8; 4];
        wr(&mut req, 0, vsi_id);
        wr(&mut req, 2, if unicast { FLAG_VF_UNICAST_PROMISC } else { 0 } | if multicast { FLAG_VF_MULTICAST_PROMISC } else { 0 });
        self.exec_ok(OP_CONFIG_PROMISCUOUS_MODE, &req)
    }

    pub fn get_stats(&mut self, vsi_id: u16) -> io::Result<VirtchnlEthStats> {
        VirtchnlEthStats::decode(&self.execute_cmd(OP_GET_STATS, &encode_queue_select(vsi_id, 0, 0))?)
    }

    pub fn config_rss_key(&mut self, vsi: u16, key: &[u8]) -> io::Result<()> {
        let payload = encode_vsi_u8_list("RSS key length", vsi, key, 256)?;
        self.exec_ok(OP_CONFIG_RSS_KEY, &payload)
    }

    pub fn config_rss_lut(&mut self, vsi: u16, lut: &[u8]) -> io::Result<()> {
        let payload = encode_vsi_u8_list("RSS LUT entry", vsi, lut, 2048)?;
        self.exec_ok(OP_CONFIG_RSS_LUT, &payload)
    }

    pub fn get_rss_hena_caps(&mut self) -> io::Result<u64> {
        let resp = self.execute_cmd(OP_GET_RSS_HENA_CAPS, &[])?;
        check_min_len("virtchnl_rss_hena", &resp, 8)?;
        Ok(rd(&resp, 0))
    }

    pub fn set_rss_hena(&mut self, hena: u64) -> io::Result<()> { self.exec_ok(OP_SET_RSS_HENA, &hena.to_le_bytes()) }

    pub fn config_rss_hfunc(&mut self, vsi_id: u16, algorithm: RssAlgorithm) -> io::Result<()> {
        let mut req = [0u8; 8];
        wr(&mut req, 0, vsi_id);
        wr(&mut req, 2, rss_algorithm_to_wire(algorithm)?);
        self.exec_ok(OP_CONFIG_RSS_HFUNC, &req)
    }

    pub fn configure_legacy_rss_regs(&self, key: &[u8], lut: &[u8], hena: u64) -> io::Result<()> {
        write_legacy_rss_regs(self.aq.bar(), key, lut, hena)
    }

    pub fn add_fdir_filter(&mut self, vsi_id: u16, spec: &FdirRuleSpec) -> io::Result<u32> {
        let resp = self.execute_cmd(OP_ADD_FDIR_FILTER, &spec.encode_add(vsi_id))?;
        check_min_len("virtchnl_fdir_add", &resp, 2616)?;
        let status = FdirProgramStatus::from_raw(rd(&resp, 2612));
        if status != FdirProgramStatus::Success { return Err(status.into_io_error("VIRTCHNL_OP_ADD_FDIR_FILTER")); }
        Ok(rd(&resp, 4))
    }

    pub fn del_fdir_filter(&mut self, vsi_id: u16, flow_id: u32) -> io::Result<()> {
        let mut req = [0u8; 12];
        wr(&mut req, 0, vsi_id);
        wr(&mut req, 4, flow_id);
        let resp = self.execute_cmd(OP_DEL_FDIR_FILTER, &req)?;
        check_min_len("virtchnl_fdir_del", &resp, 12)?;
        let status = FdirProgramStatus::from_raw(rd(&resp, 8));
        if status != FdirProgramStatus::Success { return Err(status.into_io_error("VIRTCHNL_OP_DEL_FDIR_FILTER")); }
        Ok(())
    }

    pub fn get_ptp_caps(&mut self) -> io::Result<PtpCaps> {
        let mut req = [0u8; 48];
        wr(&mut req, 24, PTP_CAP_RX_TSTAMP | PTP_CAP_READ_PHC | PTP_CAP_PHC_REGS);
        PtpCaps::decode(&self.execute_cmd(OP_1588_PTP_GET_CAPS, &req)?)
    }

    pub fn get_phc_time(&mut self) -> io::Result<u64> {
        let resp = self.execute_cmd(OP_1588_PTP_GET_TIME, &encode_phc_time(0))?;
        check_min_len("virtchnl_phc_time", &resp, 16)?;
        Ok(rd(&resp, 0))
    }
}

#[inline]
fn queue_mask_u16(n: u16) -> u16 { if n >= 16 { u16::MAX } else { (1u16 << n) - 1 } }

pub fn virtchnl_status_to_io_error(v_opcode: u32, v_retval: i32) -> io::Error {
    let (kind, label) = match v_retval {
        STATUS_ERR_NOT_SUPPORTED => (io::ErrorKind::Unsupported, "NOT_SUPPORTED"),
        STATUS_ERR_PARAM => (io::ErrorKind::InvalidInput, "PARAM"),
        STATUS_ERR_NO_MEMORY => (io::ErrorKind::OutOfMemory, "NO_MEMORY"),
        STATUS_ERR_OPCODE_MISMATCH => (io::ErrorKind::InvalidInput, "OPCODE_MISMATCH"),
        STATUS_ERR_INVALID_VF_ID => (io::ErrorKind::InvalidInput, "INVALID_VF_ID"),
        STATUS_ERR_CQP_COMPL_ERROR => (io::ErrorKind::Other, "CQP_COMPL_ERROR"),
        STATUS_ERR_ADMIN_QUEUE_ERROR => (io::ErrorKind::Other, "ADMIN_QUEUE_ERROR"),
        _ => (io::ErrorKind::Other, "UNKNOWN"),
    };
    io::Error::new(kind, format!("PF rejected opcode {v_opcode} with VIRTCHNL_STATUS_ERR_{label} ({v_retval})"))
}

// --- Software MockPF Simulator & Unit Tests ---

#[cfg(test)]
pub(crate) mod mock_pf {
    use super::*;
    use crate::{
        DeviceGeneration, RXDID_COMMS_GENERIC, RXDID_COMMS_OVS_1, RXDID_FLEX_NIC,
        aq::{AQ_DESC_SIZE, AQ_FLAG_BUF, AQ_FLAG_CMP, AQ_FLAG_DD, AQ_FLAG_LB, AQ_OPC_SEND_MSG_TO_PF, AQ_OPC_SEND_MSG_TO_VF, AqDesc},
        mem::DmaRegion,
        regs::{BarAccess, MockBar, VF_ARQBAH, VF_ARQBAL, VF_ARQH, VF_ARQLEN, VF_ATQBAH, VF_ATQBAL, VF_ATQH, VF_ATQLEN, VF_ATQLEN_ENABLE, VF_ATQT, VFGEN_RSTAT, VfrState, qtx_tail},
    };
    use std::{collections::VecDeque, ptr, sync::{Arc, Mutex, MutexGuard, atomic}};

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
        pub stats_error: Option<i32>,
        pub hena_caps: u64,
        pub request_queues_grant_limit: u16,
    }

    impl MockPfConfig {
        pub fn e810() -> Self {
            Self {
                generation: DeviceGeneration::E810,
                vf_cap_flags: DEFAULT_REQUESTED_VF_CAPS | VF_OFFLOAD_CRC | VF_LARGE_NUM_QPAIRS | VF_OFFLOAD_ADV_RSS_PF,
                max_queue_pairs: 16, max_vectors: 17, max_mtu: 9702, vsi_id: 7,
                supported_rxdids: (1u64 << RXDID_LEGACY_32B) | (1u64 << RXDID_FLEX_NIC) | (1u64 << RXDID_COMMS_GENERIC) | (1u64 << RXDID_COMMS_OVS_1),
                mac: [0x02, 0x00, 0x00, 0xE8, 0x10, 0x01],
                fdir_supported: true, fdir_invalid_status: false,
                ptp_caps: PtpCaps {
                    phc_regs: PhcRegs { clock_hi: 0x0008_8004, clock_lo: 0x0008_8000, pcie_region: 0 },
                    caps: PTP_CAP_RX_TSTAMP | PTP_CAP_READ_PHC | PTP_CAP_PHC_REGS, max_adj: 100_000_000, tx_tstamp_format: 1,
                    ..PtpCaps::default()
                },
                phc_time_ns: 0x0000_0005_FFFF_FF00, phc_step: 0,
                stats: VirtchnlEthStats {
                    rx_bytes: 123_456_789, rx_unicast: 10_000, rx_multicast: 42, rx_broadcast: 7,
                    rx_discards: 3, rx_unknown_protocol: 1, tx_bytes: 987_654_321, tx_unicast: 20_000,
                    tx_multicast: 5, tx_broadcast: 2, tx_discards: 0, tx_errors: 0,
                },
                stats_error: None,
                hena_caps: HENA_NONF_IPV4_TCP | HENA_NONF_IPV4_TCP_SYN_NO_ACK | HENA_NONF_IPV4_UDP | HENA_NONF_IPV4_OTHER | HENA_FRAG_IPV4,
                request_queues_grant_limit: 16,
            }
        }

        pub fn x710() -> Self {
            Self {
                generation: DeviceGeneration::X710,
                vf_cap_flags: (DEFAULT_REQUESTED_VF_CAPS & !(VF_OFFLOAD_RX_FLEX_DESC | VF_OFFLOAD_FDIR_PF | VF_CAP_PTP | VF_OFFLOAD_RSS_PF | VF_OFFLOAD_RSS_AQ)) | VF_OFFLOAD_RSS_REG,
                max_queue_pairs: 4, max_vectors: 5, max_mtu: 9706, supported_rxdids: 0, vsi_id: 3,
                fdir_supported: false, phc_time_ns: 0, request_queues_grant_limit: 4, stats: VirtchnlEthStats::default(),
                ..Self::e810()
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct FdirRule {
        pub flow_id: u32, pub queue: u16, src_ip: Option<[u8; 4]>, dst_ip: Option<[u8; 4]>,
        proto: Option<u8>, src_port: Option<u16>, dst_port: Option<u16>, pub mark: Option<u32>,
    }

    impl FdirRule {
        pub fn matches(&self, f: &[u8]) -> bool {
            if f.len() < 34 || f[12..14] != [0x08, 0x00] { return false; }
            let tcp = 14 + usize::from(f[14] & 0x0f) * 4;
            let be16 = |o: usize| u16::from_be_bytes([f[o], f[o + 1]]);
            self.src_ip.is_none_or(|ip| f[26..30] == ip) && self.dst_ip.is_none_or(|ip| f[30..34] == ip)
                && self.proto.is_none_or(|p| f[23] == p)
                && self.src_port.is_none_or(|p| f[23] == 6 && f.len() >= tcp + 4 && be16(tcp) == p)
                && self.dst_port.is_none_or(|p| f[23] == 6 && f.len() >= tcp + 4 && be16(tcp + 2) == p)
        }

        fn decode(req: &[u8], flow_id: u32) -> Self {
            let mut r = Self { flow_id, ..Self::default() };
            for layer in 0..rd::<i32>(req, 12) as usize {
                let (base, fields, buf) = (16 + layer * 72, rd::<u32>(req, 20 + layer * 72), &req[24 + layer * 72..88 + layer * 72]);
                match rd::<i32>(req, base) {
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
            for a in 0..rd::<i32>(req, 2320) as usize {
                let base = 2324 + a * 36;
                match rd::<i32>(req, base) {
                    ACTION_QUEUE => r.queue = rd(req, base + 4),
                    ACTION_MARK => r.mark = Some(rd(req, base + 4)),
                    _ => {}
                }
            }
            r
        }
    }

    pub(crate) struct MockPfState {
        pub cfg: MockPfConfig,
        dma_maps: Vec<(u64, usize, usize)>,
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

    pub(crate) struct MockPf { pub regs: MockBar, state: Mutex<MockPfState> }

    impl MockPf {
        pub fn new(cfg: MockPfConfig) -> Arc<Self> {
            Arc::new(Self {
                regs: MockBar::new_active(),
                state: Mutex::new(MockPfState {
                    cfg, dma_maps: Vec::new(), pre_reply_events: VecDeque::new(), received_ops: Vec::new(),
                    next_flow_id: 100, fdir: Vec::new(), configured_rxqs: Vec::new(), configured_txqs: Vec::new(),
                    last_rss_key: Vec::new(), last_rss_lut: Vec::new(), last_hena: 0, last_hfunc: None,
                    enabled_rx_mask: 0, enabled_tx_mask: 0, tx_tails_at_enable: Vec::new(),
                    disable_masks: Vec::new(), promisc_flags: 0, mac_filters: Vec::new(), reset_countdown: 0,
                }),
            })
        }

        pub fn st(&self) -> MutexGuard<'_, MockPfState> { self.state.lock().unwrap() }
        pub fn register_dma(&self, r: &DmaRegion) { self.st().dma_maps.push((r.iova(), r.as_ptr() as usize, r.mapped_len())); }
        pub fn enqueue_pre_reply_event(&self, ev: PfEvent) { self.st().pre_reply_events.push_back(ev); }
        pub fn phc_now(&self) -> u64 { self.st().cfg.phc_time_ns }
        pub fn fdir_lookup(&self, f: &[u8]) -> Option<(u16, u32)> { self.st().fdir.iter().find(|r| r.matches(f)).map(|r| (r.queue, r.mark.unwrap_or(0))) }

        pub fn inject_event(&self, ev: PfEvent) {
            let st = self.st();
            let adv = (st.cfg.vf_cap_flags & VF_CAP_ADV_LINK_SPEED) != 0;
            self.push_arq(&st.dma_maps, OP_EVENT, STATUS_SUCCESS, &ev.encode(adv));
        }

        fn translate(maps: &[(u64, usize, usize)], iova: u64, len: usize) -> *mut u8 {
            for &(base, addr, mlen) in maps.iter().rev() {
                if iova >= base && ((iova - base) as usize).checked_add(len).is_some_and(|e| e <= mlen) {
                    return (addr + (iova - base) as usize) as *mut u8;
                }
            }
            panic!("MockPf unmapped DMA iova={iova:#x} len={len}");
        }

        fn push_arq(&self, maps: &[(u64, usize, usize)], v_opcode: u32, v_retval: i32, payload: &[u8]) {
            let base = (u64::from(self.regs.read32(VF_ARQBAH)) << 32) | u64::from(self.regs.read32(VF_ARQBAL));
            let (len, head) = ((self.regs.read32(VF_ARQLEN) & 0x3FF) as usize, (self.regs.read32(VF_ARQH) & 0x3FF) as usize);
            let dp = Self::translate(maps, base + (head * AQ_DESC_SIZE) as u64, AQ_DESC_SIZE).cast::<AqDesc>();
            let mut d = unsafe { ptr::read_volatile(dp) };
            assert!(d.flags_host() & AQ_FLAG_BUF != 0 && d.flags_host() & AQ_FLAG_DD == 0, "ARQ state");
            if !payload.is_empty() {
                unsafe { ptr::copy_nonoverlapping(payload.as_ptr(), Self::translate(maps, d.dma_addr(), payload.len()), payload.len()) };
            }
            (d.opcode, d.datalen, d.retval, d.cookie_high, d.cookie_low) = (AQ_OPC_SEND_MSG_TO_VF.to_le(), (payload.len() as u16).to_le(), 0, v_opcode.to_le(), (v_retval as u32).to_le());
            d.flags = (d.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le();
            atomic::fence(Ordering::Release);
            unsafe { ptr::write_volatile(dp, d) };
            self.regs.write32(VF_ARQH, ((head + 1) % len) as u32);
        }

        fn handle_virtchnl(&self, st: &mut MockPfState, op: u32, req: &[u8]) {
            st.received_ops.push((op, req.to_vec()));
            let adv = (st.cfg.vf_cap_flags & VF_CAP_ADV_LINK_SPEED) != 0;
            while let Some(ev) = st.pre_reply_events.pop_front() { self.push_arq(&st.dma_maps, OP_EVENT, STATUS_SUCCESS, &ev.encode(adv)); }
            let ok = |p: &[u8]| self.push_arq(&st.dma_maps, op, STATUS_SUCCESS, p);
            match op {
                OP_VERSION => { assert_eq!((req.len(), VersionInfo::decode(req).unwrap()), (8, VersionInfo::V1_1)); ok(&VersionInfo::V1_1.encode()); }
                OP_GET_VF_RESOURCES => {
                    assert_eq!(req.len(), 4);
                    let granted = rd::<u32>(req, 0) & st.cfg.vf_cap_flags;
                    let (rk, rl) = if (granted & VF_OFFLOAD_RSS_PF) != 0 { (DEFAULT_RSS_KEY_LEN as u32, 64) } else { (0, 0) };
                    let vsi = VsiResource { vsi_id: st.cfg.vsi_id, num_queue_pairs: st.cfg.max_queue_pairs, vsi_type: VSI_TYPE_SRIOV, qset_handle: 1, default_mac_addr: st.cfg.mac };
                    ok(&VfResources::encode_wire(st.cfg.max_queue_pairs, st.cfg.max_vectors, st.cfg.max_mtu, granted, rk, rl, &[vsi]));
                }
                OP_GET_SUPPORTED_RXDIDS => { assert!(req.is_empty()); ok(&st.cfg.supported_rxdids.to_le_bytes()); }
                OP_REQUEST_QUEUES => {
                    assert_eq!(req.len(), 2);
                    let want: u16 = rd(req, 0);
                    if want <= st.cfg.request_queues_grant_limit {
                        st.cfg.max_queue_pairs = want;
                        let ev = PfEvent::ResetImpending { severity: PF_EVENT_SEVERITY_CERTAIN_DOOM };
                        self.push_arq(&st.dma_maps, OP_EVENT, STATUS_SUCCESS, &ev.encode(adv));
                        self.regs.write32(VFGEN_RSTAT, VfrState::InProgress as u32);
                        st.reset_countdown = 3;
                    } else {
                        ok(&st.cfg.request_queues_grant_limit.to_le_bytes());
                    }
                }
                OP_CONFIG_VSI_QUEUES => {
                    let n = usize::from(rd::<u16>(req, 2));
                    assert_eq!(req.len(), 72 + n * 64);
                    for i in 0..n {
                        let qp = QueuePairConfig::decode(&req[8 + i * 64..72 + i * 64]).unwrap();
                        st.configured_txqs.push(qp.txq);
                        st.configured_rxqs.push(qp.rxq);
                    }
                    ok(&[]);
                }
                OP_CONFIG_IRQ_MAP => { assert_eq!(req.len(), 14 + usize::from(rd::<u16>(req, 0)) * 12); ok(&[]); }
                OP_ENABLE_QUEUES => {
                    assert_eq!(req.len(), 12);
                    let rx_mask: u32 = rd(req, 4);
                    st.enabled_rx_mask |= rx_mask;
                    st.enabled_tx_mask |= rd::<u32>(req, 8);
                    for q in 0..st.cfg.max_queue_pairs { if (rx_mask & (1u32 << q)) != 0 { st.tx_tails_at_enable.push(self.regs.read32(qtx_tail(q))); } }
                    ok(&[]);
                }
                OP_DISABLE_QUEUES => {
                    assert_eq!(req.len(), 12);
                    let rx_mask: u32 = rd(req, 4);
                    st.enabled_rx_mask &= !rx_mask;
                    st.enabled_tx_mask &= !rd::<u32>(req, 8);
                    st.disable_masks.push(rx_mask);
                    ok(&[]);
                }
                OP_ENABLE_QUEUES_V2 | OP_DISABLE_QUEUES_V2 => { assert_eq!(req.len(), 16 + (usize::from(rd::<u16>(req, 4)) - 1) * 8); ok(&[]); }
                OP_ADD_ETH_ADDR => {
                    let n = usize::from(rd::<u16>(req, 2));
                    assert_eq!(req.len(), 12 + n * 8);
                    for i in 0..n { st.mac_filters.push(EthAddrEntry::decode(&req[4 + i * 8..12 + i * 8]).unwrap()); }
                    ok(&[]);
                }
                OP_CONFIG_PROMISCUOUS_MODE => { assert_eq!(req.len(), 4); st.promisc_flags = rd(req, 2); ok(&[]); }
                OP_GET_STATS => {
                    assert_eq!(req.len(), 12);
                    if let Some(status) = st.cfg.stats_error {
                        self.push_arq(&st.dma_maps, op, status, &[]);
                        return;
                    }
                    ok(&st.cfg.stats.encode());
                }
                OP_CONFIG_RSS_KEY => { let n = usize::from(rd::<u16>(req, 2)); assert_eq!(req.len(), 5 + n); st.last_rss_key = req[4..4 + n].to_vec(); ok(&[]); }
                OP_CONFIG_RSS_LUT => { let n = usize::from(rd::<u16>(req, 2)); assert_eq!(req.len(), 5 + n); st.last_rss_lut = req[4..4 + n].to_vec(); ok(&[]); }
                OP_GET_RSS_HENA_CAPS => { assert!(req.is_empty()); ok(&st.cfg.hena_caps.to_le_bytes()); }
                OP_SET_RSS_HENA => { assert_eq!(req.len(), 8); st.last_hena = rd(req, 0); ok(&[]); }
                OP_CONFIG_RSS_HFUNC => { assert_eq!(req.len(), 8); st.last_hfunc = Some(rd(req, 2)); ok(&[]); }
                OP_ADD_FDIR_FILTER => {
                    assert_eq!(req.len(), 2616);
                    if !st.cfg.fdir_supported { self.push_arq(&st.dma_maps, op, STATUS_ERR_NOT_SUPPORTED, &[]); return; }
                    let mut reply = req.to_vec();
                    if st.cfg.fdir_invalid_status {
                        wr(&mut reply, 2612, FdirProgramStatus::Invalid.to_raw());
                    } else {
                        let flow_id = st.next_flow_id;
                        st.next_flow_id += 1;
                        st.fdir.push(FdirRule::decode(req, flow_id));
                        wr(&mut reply, 4, flow_id);
                        wr(&mut reply, 2612, FdirProgramStatus::Success.to_raw());
                    }
                    ok(&reply);
                }
                OP_DEL_FDIR_FILTER => {
                    assert_eq!(req.len(), 12);
                    if !st.cfg.fdir_supported { self.push_arq(&st.dma_maps, op, STATUS_ERR_NOT_SUPPORTED, &[]); return; }
                    let (vsi_id, flow_id) = (rd::<u16>(req, 0), rd::<u32>(req, 4));
                    let before = st.fdir.len();
                    st.fdir.retain(|r| r.flow_id != flow_id);
                    let status = if st.fdir.len() < before { FdirProgramStatus::Success } else { FdirProgramStatus::NonExist };
                    let mut reply = [0u8; 12];
                    wr(&mut reply, 0, vsi_id);
                    wr(&mut reply, 4, flow_id);
                    wr(&mut reply, 8, status.to_raw());
                    ok(&reply);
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
        fn len(&self) -> usize { self.regs.len() }
        fn read32(&self, offset: usize) -> u32 {
            if offset == VFGEN_RSTAT {
                let mut st = self.st();
                if st.reset_countdown > 0 {
                    st.reset_countdown -= 1;
                    if st.reset_countdown == 0 { self.regs.write32(VFGEN_RSTAT, VfrState::VfActive as u32); }
                }
            }
            self.regs.read32(offset)
        }
        fn write32(&self, offset: usize, value: u32) {
            self.regs.write32(offset, value);
            if offset != VF_ATQT || (self.regs.read32(VF_ATQLEN) & VF_ATQLEN_ENABLE) == 0 { return; }
            let mut st = self.st();
            let ring_len = (self.regs.read32(VF_ATQLEN) & 0x3FF) as usize;
            let atq_base = (u64::from(self.regs.read32(VF_ATQBAH)) << 32) | u64::from(self.regs.read32(VF_ATQBAL));
            let (mut atqh, atqt) = ((self.regs.read32(VF_ATQH) & 0x3FF) as usize, (value & 0x3FF) as usize);
            while atqh != atqt {
                let dp = Self::translate(&st.dma_maps, atq_base + (atqh * AQ_DESC_SIZE) as u64, AQ_DESC_SIZE).cast::<AqDesc>();
                let mut d = unsafe { ptr::read_volatile(dp) };
                assert_eq!(d.opcode_host(), AQ_OPC_SEND_MSG_TO_PF);
                let dlen = usize::from(d.datalen_host());
                if dlen > 512 { assert_ne!(d.flags_host() & AQ_FLAG_LB, 0, "AQ_FLAG_LB required for >512B"); }
                let payload = if dlen > 0 { unsafe { std::slice::from_raw_parts(Self::translate(&st.dma_maps, d.dma_addr(), dlen), dlen).to_vec() } } else { Vec::new() };
                let op = d.cookie_high_host();
                (d.flags, d.retval) = ((d.flags_host() | AQ_FLAG_DD | AQ_FLAG_CMP).to_le(), 0);
                unsafe { ptr::write_volatile(dp, d) };
                atqh = (atqh + 1) % ring_len;
                self.regs.write32(VF_ATQH, atqh as u32);
                self.handle_virtchnl(&mut st, op, &payload);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{mock_pf::{MockPf, MockPfConfig}, *};
    use crate::{
        DEFAULT_RSS_KEY, RXDID_COMMS_OVS_1, RxDescriptorFormat, aq::DEFAULT_AQ_RING_LEN,
        mem::{DmaRegion, HugepagePolicy, IovaAllocator},
    };
    use std::sync::Arc;

    fn make_client(pf: Arc<MockPf>) -> VirtchnlClient<Arc<MockPf>> {
        let alloc = IovaAllocator::new();
        let aq = AdminQueue::new(pf.clone(), DEFAULT_AQ_RING_LEN, |len| {
            let reg = DmaRegion::allocate_ring_unmapped(len, HugepagePolicy::RegularOnly, &alloc)?;
            pf.register_dma(&reg);
            Ok(reg)
        }).unwrap();
        let mut client = VirtchnlClient::new(aq);
        client.set_timeout(Duration::from_millis(250));
        client
    }

    fn qp_list(count: u16, ring_len: u16, rxdid: u8, rx_ts: bool, base: u64) -> Vec<QueuePairConfig> {
        (0..count).map(|q| QueuePairConfig {
            txq: TxQueueConfig { vsi_id: 7, queue_id: q, ring_len, dma_ring_addr: base + u64::from(q) * 0x20_0000 },
            rxq: RxQueueConfig {
                vsi_id: 7, queue_id: q, ring_len: u32::from(ring_len), databuffer_size: 2048,
                max_pkt_size: 1526, crc_disable: false, rxdid, rx_timestamp: rx_ts,
                dma_ring_addr: base + 0x1000_0000 + u64::from(q) * 0x20_0000,
            },
        }).collect()
    }

    #[test]
    fn full_vf_boot_handshake_rss_queues_stats_and_v2_ops() {
        let pf = MockPf::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());

        let mut vf_res = client.handshake_and_get_resources(DeviceGeneration::E810).unwrap();
        assert_eq!((client.negotiated_version(), vf_res.primary_vsi.vsi_id, vf_res.capabilities.max_mtu), (Some(VersionInfo::V1_1), 7, 9702));
        assert_eq!(vf_res.primary_vsi.default_mac_addr, [0x02, 0x00, 0x00, 0xE8, 0x10, 0x01]);
        assert!(vf_res.capabilities.rx_flex_desc && vf_res.capabilities.fdir_pf && vf_res.capabilities.rss_pf && vf_res.capabilities.wb_on_itr);

        let rxdid_mask = client.get_supported_rxdids().unwrap();
        let active_rxdid = RxDescriptorFormat::Auto.select_rxdid(vf_res.capabilities.rx_flex_desc, rxdid_mask).unwrap();
        assert_eq!(active_rxdid, RXDID_COMMS_OVS_1);
        (vf_res.capabilities.supported_rxdids, vf_res.capabilities.active_rxdid) = (rxdid_mask, active_rxdid);

        let ptp_caps = client.get_ptp_caps().unwrap();
        assert!(ptp_caps.supports_rx_tstamp() && ptp_caps.supports_read_phc() && ptp_caps.supports_phc_regs());
        ptp_caps.apply_to_capabilities(&mut vf_res.capabilities);
        assert!(vf_res.capabilities.supports_rx_timestamps());

        client.config_vsi_queues(7, &qp_list(2, 1024, active_rxdid, true, 0x1000_0000)).unwrap();
        {
            let st = pf.st();
            assert_eq!((st.configured_rxqs.len(), st.configured_rxqs[0].rxdid, st.configured_rxqs[0].rx_timestamp, st.configured_rxqs[0].databuffer_size, st.configured_txqs[1].dma_ring_addr), (2, RXDID_COMMS_OVS_1, true, 2048, 0x1020_0000));
        }
        client.config_polling_irq_map(7, 2, 2).unwrap();
        assert_ne!(pf.read32(vfint_dyn_ctln(0)) & VFINT_DYN_CTL_WB_ON_ITR, 0);

        let lut: Vec<u8> = (0..64u8).map(|i| i % 2).collect();
        let hena = client.get_rss_hena_caps().unwrap() & hena_mask_for_ipv4(true, true, true);
        client.config_rss_key(7, &DEFAULT_RSS_KEY).unwrap();
        client.config_rss_lut(7, &lut).unwrap();
        client.set_rss_hena(hena).unwrap();
        client.config_rss_hfunc(7, RssAlgorithm::Toeplitz).unwrap();
        {
            let st = pf.st();
            assert_eq!((&st.last_rss_key[..], &st.last_rss_lut[..], st.last_hena, st.last_hfunc), (&DEFAULT_RSS_KEY[..], &lut[..], hena, Some(RSS_ALG_TOEPLITZ_ASYMMETRIC)));
        }
        client.add_eth_addr(7, &[EthAddrEntry::primary([0x02, 0x00, 0x00, 0xE8, 0x10, 0x01])]).unwrap();
        client.config_promiscuous(7, true, false).unwrap();
        client.enable_queues(7, 0b11, 0b11).unwrap();
        {
            let st = pf.st();
            assert_eq!((st.promisc_flags, st.enabled_rx_mask), (FLAG_VF_UNICAST_PROMISC, 0b11));
        }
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

        let r1 = FdirRuleSpec::ipv4_dst_proto([10, 0, 1, 5], 6, 2, Some(0xCAFE));
        let w1 = r1.encode_add(7);
        assert_eq!((w1.len(), rd::<i32>(&w1, 12), rd::<i32>(&w1, 16), rd::<i32>(&w1, 88), rd::<u32>(&w1, 92), w1[105]), (2616, 2, PROTO_HDR_ETH, PROTO_HDR_IPV4, PROTO_HDR_IPV4_FIELD_DST | PROTO_HDR_IPV4_FIELD_PROT, 6));
        assert_eq!((&w1[112..116], rd::<i32>(&w1, 2320), rd::<i32>(&w1, 2324), rd::<u16>(&w1, 2328), rd::<i32>(&w1, 2360), rd::<u32>(&w1, 2364)), (&[10, 0, 1, 5][..], 2, ACTION_QUEUE, 2, ACTION_MARK, 0xCAFE));

        let r2 = FdirRuleSpec::ipv4_tcp_dst([192, 168, 10, 20], 443, 1, None);
        let w2 = r2.encode_add(7);
        assert_eq!((rd::<i32>(&w2, 12), rd::<i32>(&w2, 160), rd::<u32>(&w2, 164), &w2[170..172], rd::<i32>(&w2, 2320)), (3, PROTO_HDR_TCP, PROTO_HDR_TCP_FIELD_DST_PORT, &443u16.to_be_bytes()[..], 1));

        let r3 = FdirRuleSpec::ipv4_tcp_4tuple([10, 1, 2, 3], [10, 4, 5, 6], 54321, 8080, 3, Some(42));
        let w3 = r3.encode_add(7);
        assert_eq!((rd::<u32>(&w3, 92), rd::<u32>(&w3, 164), &w3[168..170], &w3[170..172]), (PROTO_HDR_IPV4_FIELD_SRC | PROTO_HDR_IPV4_FIELD_DST, PROTO_HDR_TCP_FIELD_SRC_PORT | PROTO_HDR_TCP_FIELD_DST_PORT, &54321u16.to_be_bytes()[..], &8080u16.to_be_bytes()[..]));

        let ids: Vec<u32> = [r1, r2, r3].iter().map(|r| client.add_fdir_filter(7, r).unwrap()).collect();
        assert!(ids[0] != ids[1] && ids[1] != ids[2]);
        client.del_fdir_filter(7, ids[0]).unwrap();
        assert_eq!(client.del_fdir_filter(7, ids[0]).unwrap_err().kind(), io::ErrorKind::NotFound);
        for &id in &ids[1..] { client.del_fdir_filter(7, id).unwrap(); }

        pf.st().cfg.fdir_invalid_status = true;
        assert_eq!(client.add_fdir_filter(7, &r1).unwrap_err().kind(), io::ErrorKind::Unsupported);
        pf.st().cfg.fdir_supported = false;
        assert_eq!(client.add_fdir_filter(7, &r1).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(client.del_fdir_filter(7, ids[0]).unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn ptp_events_request_queues_legacy_rss_and_x710_chunking() {
        let pf = MockPf::new(MockPfConfig::e810());
        let mut client = make_client(pf.clone());
        client.handshake_and_get_resources(DeviceGeneration::E810).unwrap();

        let caps = client.get_ptp_caps().unwrap();
        assert_eq!((caps.phc_regs.clock_lo, caps.phc_regs.clock_hi, caps.max_adj), (0x0008_8000, 0x0008_8004, 100_000_000));
        let phc = client.get_phc_time().unwrap();
        assert_eq!(phc, 0x0000_0005_FFFF_FF00);
        for (ts32, base, expect) in [
            (0x0000_0080u32, phc, 0x0000_0006_0000_0080u64),
            (0xFFFF_FE00, phc, 0x0000_0005_FFFF_FE00),
            (0xFFFF_FF00, 0x0000_0006_0000_0080, 0x0000_0005_FFFF_FF00),
            (0x7FFF_FFFF, 0x0000_0010_0000_0000, 0x0000_0010_7FFF_FFFF),
            (0x8000_0000, 0x0000_0010_0000_0000, 0x0000_000F_8000_0000),
        ] {
            assert_eq!(crate::desc::extend_rx_timestamp(ts32, base), expect);
        }

        assert_eq!(client.request_queues(32).unwrap(), RequestQueuesOutcome::Limited { available_queue_pairs: 16 });
        let lut: Vec<u8> = (0..64u8).map(|i| i & 3).collect();
        let hena = hena_mask_for_ipv4(true, true, false);
        client.configure_legacy_rss_regs(&DEFAULT_RSS_KEY, &lut, hena).unwrap();
        assert_eq!((pf.read32(vfqf_hena(0)), pf.read32(vfqf_hena(1)), pf.read32(vfqf_hkey(0)), pf.read32(vfqf_hlut(0))), (hena as u32, (hena >> 32) as u32, rd(&DEFAULT_RSS_KEY, 0), u32::from_le_bytes([0, 1, 2, 3])));
        let leg_ev = PfEvent::LinkChange { link_up: true, link_speed_mbps: 25_000, severity: PF_EVENT_SEVERITY_INFO };
        let enc = leg_ev.encode(false);
        assert_eq!((rd::<u32>(&enc, 4), PfEvent::decode(&enc, false).unwrap()), (LINK_SPEED_25GB, leg_ev));

        let link_ev = PfEvent::LinkChange { link_up: true, link_speed_mbps: 100_000, severity: PF_EVENT_SEVERITY_INFO };
        let reset_ev = PfEvent::ResetImpending { severity: PF_EVENT_SEVERITY_CERTAIN_DOOM };
        pf.enqueue_pre_reply_event(link_ev);
        pf.enqueue_pre_reply_event(reset_ev);
        let stats = client.get_stats(7).unwrap();
        assert_eq!((stats.rx_unicast, stats.tx_unicast, client.reset_detected()), (10_000, 20_000, true));
        assert_eq!(client.poll_events().unwrap(), vec![link_ev, reset_ev]);
        assert!(client.poll_events().unwrap().is_empty());
        assert_eq!(client.get_stats(7).unwrap_err().kind(), io::ErrorKind::ConnectionReset);

        let pf2 = MockPf::new(MockPfConfig::e810());
        let mut c2 = make_client(pf2);
        c2.handshake_and_get_resources(DeviceGeneration::E810).unwrap();
        assert_eq!(c2.request_queues(8).unwrap(), RequestQueuesOutcome::ResetInitiated);
        assert!(c2.reset_detected());

        let mut xcfg = MockPfConfig::e810();
        (xcfg.vf_cap_flags, xcfg.max_vectors, xcfg.max_queue_pairs, xcfg.fdir_supported) =
            (VF_OFFLOAD_L2 | VF_OFFLOAD_RSS_PF | VF_OFFLOAD_RSS_REG, 1, 40, false);
        let xpf = MockPf::new(xcfg);
        let mut xc = make_client(xpf.clone());
        let xres = xc.handshake_and_get_resources(DeviceGeneration::X710).unwrap();
        assert!(xres.capabilities.generation == DeviceGeneration::X710 && !xres.capabilities.supports_flex_rx() && !xres.capabilities.supports_fdir() && xres.capabilities.rss_reg && !xres.capabilities.wb_on_itr);
        assert_eq!(RxDescriptorFormat::Auto.select_rxdid(xres.capabilities.rx_flex_desc, 0).unwrap(), RXDID_LEGACY_32B);

        xpf.write32(VFINT_ICR0_ENA1, crate::regs::VFINT_ICR0_ENA1_ADMINQ);
        xpf.write32(VFINT_DYN_CTL0, crate::regs::VFINT_DYN_CTL_INTENA);
        xc.config_polling_irq_map(7, 4, 4).unwrap();
        assert_eq!((xpf.read32(VFINT_ICR0_ENA1), xpf.read32(VFINT_DYN_CTL0)), (0, u32::from(ITR_IDX_NO_ITR) << VFINT_DYN_CTL_ITR_INDX_SHIFT));
        {
            let st = xpf.st();
            let irq = st.received_ops.iter().rev().find(|(op, _)| *op == OP_CONFIG_IRQ_MAP).unwrap();
            assert_eq!(rd::<u16>(&irq.1, 0), 1);
            assert_eq!(VectorMap::decode(&irq.1[2..14]).unwrap(), VectorMap { vsi_id: 7, vector_id: 0, rxq_map: 0b1111, txq_map: 0b1111, rxitr_idx: ITR_IDX_NO_ITR, txitr_idx: ITR_IDX_NO_ITR });
        }
        xc.config_vsi_queues(7, &qp_list(40, 512, RXDID_LEGACY_32B, false, 0x3000_0000)).unwrap();
        let st = xpf.st();
        assert_eq!((st.configured_rxqs.len(), st.received_ops.iter().filter(|(op, _)| *op == OP_CONFIG_VSI_QUEUES).count()), (40, 2));
    }
}
