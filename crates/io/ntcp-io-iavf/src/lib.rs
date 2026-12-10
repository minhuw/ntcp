//! Pure-Rust Intel E810 / X710 SR-IOV Adaptive Virtual Function (`iavf`) direct
//! VFIO-PCI packet I/O backend for `ntcp` (zero C code, zero external C
//! libraries).
//!
//! Architecture:
//! - [`mem`]: elastic 2 MiB hugepage / THP / page-aligned [`AlignedRegion`],
//!   monotonic 2 MiB-strided [`IovaAllocator`], and RAII [`DmaRegion`].
//! - [`regs`]: exact Intel IAVF BAR0 MMIO register offsets (`VFGEN_RSTAT`,
//!   `VF_ATQ*`, `VF_ARQ*`, `QTX_TAIL`, `QRX_TAIL`, `VFINT_DYN_CTL*`,
//!   `VFQF_*`), [`MmioBar`], [`BarAccess`], and software [`regs::MockBar`].
//! - [`sysfs`]: PCI BDF normalization, Intel IAVF PCI device ID classification
//!   (`E810` `0x1889`, `X710`/`X722` `0x154C`/`0x1571`/`0x37CD`/`0x374D`),
//!   `vfio-pci` binding checks, and IOMMU / `noiommu` group resolution.
//! - [`vfio`]: pure-Rust Linux VFIO-PCI ioctl wrapper (`VFIO_TYPE1v2_IOMMU`
//!   default + opt-in `allow_noiommu`), PCI Bus Master + Memory Space setup,
//!   BAR0 `mmap` ([`VfioBar0`]), DMA mapping, and ordered RAII teardown.
//! - [`aq`], [`virtchnl`], [`desc`], [`ring`]: Admin Queue, `virtchnl` v1
//!   protocol, 32 B Flex/Legacy RX & 16 B TX descriptors, and zero-copy rings.
//! - [`native`]: [`Iavf`] pure-Rust `PacketIo` engine (fast-path burst RX,
//!   in-place TX, checksum offload, TSO, E810 Flex RX PTP timestamps).
//! - [`host`]: EAL-free [`Port`], [`QueueHandle`], [`HostedQueue`], and [`Flow`].

pub mod aq;
pub mod desc;
pub mod host;
pub mod mem;
pub mod native;
pub mod regs;
pub mod ring;
pub mod sysfs;
pub mod vfio;
pub mod virtchnl;

#[cfg(feature = "native")]
pub use host::{Flow, HostedQueue, Port, QueueHandle};
pub use host::{IavfDevice, VfioPortDevice};
pub use native::{Iavf, IavfConfig, RX_BURST_LEN};

pub use mem::{
    AlignedRegion, DmaRegion, HUGEPAGE_SIZE_2M, HugepagePolicy, IOVA_ALLOC_BASE, IOVA_ALLOC_STRIDE,
    IovaAllocator, PAGE_SIZE_4K, PageBacking,
};
pub use ntcp_io::{
    CalibrationError, ClockCalibration, ClockFit, MAX_CALIBRATION_WINDOW, bracketed_reading,
};
pub use regs::{BarAccess, MmioBar, MockBar, VfrState};
pub use sysfs::{DeviceGeneration, IommuGroup, ResolvedVfDevice, resolve_vf_device};
pub use vfio::{VfioBar0, VfioDevice, VfioIommuMode};

use std::io;

/// Maximum complete Ethernet frame length accepted by the backend.
pub const MAX_PACKET_LEN: usize = 65_535;

/// Intel E810 / X710 Toeplitz RSS hash key length (`13 * 4` bytes).
pub const DEFAULT_RSS_KEY_LEN: usize = 52;

/// Default 52-byte Intel Toeplitz RSS hash key for E810 / X710 (`VFQF_HKEY` /
/// `VIRTCHNL_OP_CONFIG_RSS_KEY`).
///
/// The leading 40 bytes match the standard Microsoft NDIS Toeplitz key used by
/// `ntcp-io-mlx5`, extended by 12 bytes to fill Intel's 52-byte hardware key
/// width.
pub const DEFAULT_RSS_KEY: [u8; DEFAULT_RSS_KEY_LEN] = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa, 0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
    0x41, 0x67, 0x25, 0x3d,
];

/// Number of packet bins tracked in [`TxQueueStats::accepted_per_burst`].
pub const TX_STAGE_LEN: usize = 32;

/// Default payload-length copybreak threshold (bytes) matching `ntcp-io-dpdk`
/// and `ntcp-io-mlx5`.
pub const DEFAULT_TX_COPYBREAK: usize = 512;

/// Hardware RX data buffer alignment step in bytes (`DBUFF` is encoded in 128 B
/// units).
pub const RX_BUF_ALIGN: u16 = 128;

/// Minimum hardware-supported RX data buffer size (`IAVF_BUF_SIZE_MIN`).
pub const MIN_RX_BUF_SIZE: u16 = 1024;

/// Minimum auto-selected RX data buffer size for standard 1500 B MTU frames.
pub const DEFAULT_AUTO_RX_BUF_MIN: u16 = 2048;

/// Maximum hardware-supported RX data buffer size (`IAVF_RX_MAX_DATA_BUF_SIZE`
/// = `127 * 128 = 16_256`; RX `DBUFF` is a 7-bit field so `16_384` overflows
/// to 0).
pub const MAX_RX_BUF_SIZE: u16 = 16_256;

/// Worst-case Ethernet L2 framing overhead (`14 B Eth + 4 B FCS + 8 B QinQ`,
/// matching DPDK `IAVF_ETH_OVERHEAD`).
pub const ETH_OVERHEAD: u16 = 26;

/// Hardware descriptor ring count granularity (`IAVF_ALIGN_RING_DESC`).
pub const RING_DESC_ALIGN: u16 = 32;

/// Minimum supported RX/TX ring descriptor count (`IAVF_MIN_RING_DESC`).
pub const MIN_RING_DESC: u16 = 64;

/// Maximum supported RX/TX ring descriptor count (`IAVF_MAX_RING_DESC`).
pub const MAX_RING_DESC: u16 = 4096;

/// Minimum DMA base alignment for descriptor rings (`IAVF_RING_BASE_ALIGN`).
pub const RING_BASE_ALIGN: usize = 128;

// Verified Intel IAVF RXDID identifiers (`virtchnl.h`, DPDK 26.03).
/// Legacy 32-byte RX descriptor (`VIRTCHNL_RXDID_1_32B_BASE`, X710 & fallback).
pub const RXDID_LEGACY_32B: u8 = 1;
/// Basic 32-byte Flex NIC descriptor (`VIRTCHNL_RXDID_2_FLEX_SQ_NIC`).
pub const RXDID_FLEX_NIC: u8 = 2;
/// 32-byte Flex NIC 2 descriptor (`VIRTCHNL_RXDID_6_FLEX_SQ_NIC_2`).
pub const RXDID_FLEX_NIC_2: u8 = 6;
/// 32-byte Flex Comms Generic descriptor (`VIRTCHNL_RXDID_16_COMMS_GENERIC`:
/// `rss_hash` in QW1, `flow_id` in QW3).
pub const RXDID_COMMS_GENERIC: u8 = 16;
/// 32-byte Flex Comms OVS 1 descriptor (`VIRTCHNL_RXDID_22_COMMS_OVS_1`, DPDK
/// E810 default: `flow_id` in QW1, `rss_hash` in QW3, flex PTP timestamp).
pub const RXDID_COMMS_OVS_1: u8 = 22;

/// Intel IAVF 32-byte RX descriptor format (RXDID) selection policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RxDescriptorFormat {
    /// Auto-negotiate the best supported 32-byte RXDID advertised by the PF:
    /// prefers `RXDID=22` (`COMMS_OVS_1`), then `RXDID=16` (`COMMS_GENERIC`),
    /// then `RXDID=2` (`FLEX_SQ_NIC`), falling back to `RXDID=1` (32B Legacy)
    /// on X710 or when the PF does not advertise `VIRTCHNL_VF_OFFLOAD_RX_FLEX_DESC`.
    #[default]
    Auto,
    /// Require E810 Flex descriptor `RXDID=22` (`COMMS_OVS_1`).
    FlexCommsOvs1,
    /// Require E810 Flex descriptor `RXDID=16` (`COMMS_GENERIC`).
    FlexCommsGeneric,
    /// Require E810 Flex descriptor `RXDID=2` (`FLEX_SQ_NIC`).
    FlexNic,
    /// Force 32-byte Legacy descriptor `RXDID=1` (`32B_BASE`).
    Legacy,
}

impl RxDescriptorFormat {
    /// Returns `true` if `rxdid` uses a 32-byte Flex writeback layout (as
    /// opposed to 32-byte Legacy `RXDID=1`).
    #[inline]
    pub const fn is_flex_rxdid(rxdid: u8) -> bool {
        rxdid != RXDID_LEGACY_32B
    }

    /// Select the concrete `rxdid` given PF capability `flex_supported` and
    /// `supported_rxdids_mask` from `VIRTCHNL_OP_GET_SUPPORTED_RXDIDS`.
    pub fn select_rxdid(self, flex_supported: bool, supported_rxdids_mask: u64) -> io::Result<u8> {
        let has_rxdid = |id: u8| (supported_rxdids_mask & (1u64 << id)) != 0;
        match self {
            Self::Auto => {
                if flex_supported {
                    for candidate in [RXDID_COMMS_OVS_1, RXDID_COMMS_GENERIC, RXDID_FLEX_NIC] {
                        if has_rxdid(candidate) {
                            return Ok(candidate);
                        }
                    }
                }
                Ok(RXDID_LEGACY_32B)
            }
            Self::FlexCommsOvs1 => {
                if flex_supported && has_rxdid(RXDID_COMMS_OVS_1) {
                    Ok(RXDID_COMMS_OVS_1)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "PF does not support E810 Flex RXDID=22 (COMMS_OVS_1)",
                    ))
                }
            }
            Self::FlexCommsGeneric => {
                if flex_supported && has_rxdid(RXDID_COMMS_GENERIC) {
                    Ok(RXDID_COMMS_GENERIC)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "PF does not support E810 Flex RXDID=16 (COMMS_GENERIC)",
                    ))
                }
            }
            Self::FlexNic => {
                if flex_supported && has_rxdid(RXDID_FLEX_NIC) {
                    Ok(RXDID_FLEX_NIC)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "PF does not support E810 Flex RXDID=2 (FLEX_SQ_NIC)",
                    ))
                }
            }
            Self::Legacy => Ok(RXDID_LEGACY_32B),
        }
    }
}

/// Port configuration for an Intel IAVF VFIO-PCI port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortConfig {
    /// PCI BDF address of the pre-bound `vfio-pci` SR-IOV VF (e.g.
    /// `"0000:af:01.0"` or `"af:01.0"`).
    pub device: String,
    /// Number of RX/TX queue pairs.
    pub queues: u16,
    /// RX ring descriptor count (power of two in `64..=4096`).
    pub rx_desc: u16,
    /// TX ring descriptor count (power of two in `64..=4096`).
    pub tx_desc: u16,
    /// Target IP MTU (bytes).
    pub mtu: u16,
    /// Optional explicit RX data buffer size (128-byte aligned in
    /// `1024..=16_256`). When `None`, [`Self::effective_rx_buf_size`]
    /// auto-aligns `(mtu + ETH_OVERHEAD)` up to 128 B, floored at `2048` and
    /// capped at [`MAX_RX_BUF_SIZE`] (`16_256`).
    pub rx_buf_size: Option<u16>,
    /// Total fixed-size RX buffers allocated per queue (must exceed `rx_desc`
    /// so borrowed `RxFrame`s do not starve the RX ring).
    pub rx_buffers_per_queue: u32,
    /// 32-byte RX descriptor format policy (`Auto`, `FlexCommsOvs1`,
    /// `FlexCommsGeneric`, `FlexNic`, or `Legacy`).
    pub rx_descriptor_format: RxDescriptorFormat,
    /// Explicit opt-in for `VFIO_NOIOMMU_IOMMU` (default `false`; standard
    /// `VFIO_TYPE1v2_IOMMU` is required otherwise).
    pub allow_noiommu: bool,
    /// Strict hugepage mode: fail closed if 2 MiB `MAP_HUGETLB` is unavailable.
    /// When `false` (default), uses elastic hugepages with THP fallback.
    pub require_hugepages: bool,
    /// Enable Receive Side Scaling across multiple queues.
    pub rss: bool,
    /// Optional 52-byte Toeplitz RSS hash key. `None` uses [`DEFAULT_RSS_KEY`].
    pub rss_key: Option<Vec<u8>>,
    /// Enable IPv4 and TCP/UDP checksum offload on RX and TX.
    pub checksum_offload: bool,
    /// Enable hardware TCP Segmentation Offload (TSO Context + Data descriptors).
    pub tcp_segmentation: bool,
    /// Enable E810 hardware RX PTP timestamps (`VIRTCHNL_VF_CAP_PTP`).
    pub rx_timestamps: bool,
    /// Request unicast/multicast promiscuous mode (requires PF `trust on`).
    pub promiscuous: bool,
    /// Size in bytes of each pre-mapped DMA TX chunk handed out by
    /// `IavfChunkSource` (default 64 KiB for zero-copy TSO aggregates).
    pub tx_chunk_size: usize,
    /// Number of pre-mapped DMA TX chunks per queue.
    pub tx_chunks_per_queue: usize,
    /// Number of pre-mapped TX bounce buffers per queue for caller `&[u8]`
    /// transmits.
    pub tx_bounce_buffers_per_queue: usize,
    /// Size in bytes of each TX bounce buffer (default 2048 B).
    pub tx_bounce_buf_size: usize,
}

impl PortConfig {
    /// Construct a default `PortConfig` targeting the pre-bound SR-IOV VF at `bdf`.
    pub fn new(bdf: impl Into<String>) -> Self {
        Self {
            device: bdf.into(),
            queues: 1,
            rx_desc: 1024,
            tx_desc: 1024,
            mtu: 1500,
            rx_buf_size: None,
            rx_buffers_per_queue: 16_384,
            rx_descriptor_format: RxDescriptorFormat::Auto,
            allow_noiommu: false,
            require_hugepages: false,
            rss: false,
            rss_key: None,
            checksum_offload: true,
            tcp_segmentation: false,
            rx_timestamps: false,
            promiscuous: false,
            tx_chunk_size: 64 * 1024,
            tx_chunks_per_queue: 256,
            tx_bounce_buffers_per_queue: 256,
            tx_bounce_buf_size: 2048,
        }
    }

    /// Return the effective [`HugepagePolicy`] selected by this config.
    #[inline]
    pub const fn hugepage_policy(&self) -> HugepagePolicy {
        if self.require_hugepages {
            HugepagePolicy::RequireHugepages
        } else {
            HugepagePolicy::Elastic
        }
    }

    /// Compute the auto-aligned 128-byte-step RX data buffer size for `mtu`.
    ///
    /// Adds [`ETH_OVERHEAD`] (26 B: 14 B Ethernet + 4 B FCS + 8 B QinQ), rounds
    /// up to a multiple of [`RX_BUF_ALIGN`] (128 B), and clamps into
    /// `DEFAULT_AUTO_RX_BUF_MIN..=MAX_RX_BUF_SIZE` (`2048..=16_256`).
    ///
    /// Examples:
    /// - `mtu = 1500` -> `2048`
    /// - `mtu = 9000` -> `9088` (single-slot zero-copy for 9000 MTU jumbo frames)
    /// - `mtu >= 16230` -> `16_256` (capped at `IAVF_RX_MAX_DATA_BUF_SIZE`)
    #[inline]
    pub const fn auto_rx_buf_size(mtu: u16) -> u16 {
        let needed = (mtu as u32) + (ETH_OVERHEAD as u32);
        let align = RX_BUF_ALIGN as u32;
        let aligned = (needed + align - 1) & !(align - 1);
        if aligned < DEFAULT_AUTO_RX_BUF_MIN as u32 {
            DEFAULT_AUTO_RX_BUF_MIN
        } else if aligned > MAX_RX_BUF_SIZE as u32 {
            MAX_RX_BUF_SIZE
        } else {
            aligned as u16
        }
    }

    /// Return the effective RX buffer size (bytes) for an active IP `mtu`.
    ///
    /// Uses [`Self::rx_buf_size`] when explicitly configured; otherwise
    /// auto-aligns via [`Self::auto_rx_buf_size`].
    #[inline]
    pub const fn effective_rx_buf_size(&self, mtu: u16) -> u16 {
        match self.rx_buf_size {
            Some(sz) => sz,
            None => Self::auto_rx_buf_size(mtu),
        }
    }

    /// Validate structural configuration invariants before touching sysfs or
    /// VFIO hardware.
    pub fn validate(&self) -> io::Result<()> {
        let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned());
        if sysfs::normalize_pci_addr(&self.device).is_none() {
            return Err(invalid(
                "device must be a valid PCI BDF address (DDDD:BB:DD.F or BB:DD.F)",
            ));
        }
        if self.queues == 0 {
            return Err(invalid("queues must be nonzero"));
        }
        if !self.rx_desc.is_power_of_two()
            || !(MIN_RING_DESC..=MAX_RING_DESC).contains(&self.rx_desc)
        {
            return Err(invalid(
                "rx_desc must be a power of two in 64..=4096 (32-desc aligned)",
            ));
        }
        if !self.tx_desc.is_power_of_two()
            || !(MIN_RING_DESC..=MAX_RING_DESC).contains(&self.tx_desc)
        {
            return Err(invalid(
                "tx_desc must be a power of two in 64..=4096 (32-desc aligned)",
            ));
        }
        if self.mtu < 68 {
            return Err(invalid("mtu must be at least 68 bytes (RFC 791 minimum)"));
        }
        if let Some(sz) = self.rx_buf_size
            && (!(MIN_RX_BUF_SIZE..=MAX_RX_BUF_SIZE).contains(&sz)
                || !sz.is_multiple_of(RX_BUF_ALIGN))
        {
            return Err(invalid(
                "rx_buf_size must be 128-byte aligned and in 1024..=16256",
            ));
        }
        if self.rx_buffers_per_queue <= u32::from(self.rx_desc) {
            return Err(invalid("rx_buffers_per_queue must exceed rx_desc"));
        }
        if let Some(key) = &self.rss_key {
            if !self.rss {
                return Err(invalid("rss_key requires rss"));
            }
            if key.len() != DEFAULT_RSS_KEY_LEN {
                return Err(invalid("IAVF Toeplitz rss_key must be exactly 52 bytes"));
            }
        }
        if self.tx_chunk_size == 0 || !self.tx_chunk_size.is_multiple_of(64) {
            return Err(invalid("tx_chunk_size must be nonzero and 64-byte aligned"));
        }
        if self.tx_bounce_buf_size < 64 || !self.tx_bounce_buf_size.is_multiple_of(64) {
            return Err(invalid(
                "tx_bounce_buf_size must be >= 64 and 64-byte aligned",
            ));
        }
        Ok(())
    }
}

/// Negotiated Intel IAVF VF/PF capabilities populated from `virtchnl` v1
/// discovery.
///
/// Explicitly documents hardware boundaries: Intel IAVF provides no hardware
/// TCP LRO, no hardware TX timestamps, and no hardware LaunchTime pacing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IavfCapabilities {
    /// PCI-classified VF generation (`E810` vs `X710`).
    pub generation: DeviceGeneration,
    /// Raw `virtchnl_vf_resource::vf_cap_flags` bitmask returned by the PF.
    pub vf_cap_flags: u32,
    /// Maximum VSIs advertised by the PF.
    pub max_vsis: u16,
    /// Maximum RX/TX queue pairs advertised by the PF.
    pub max_queue_pairs: u16,
    /// Maximum interrupt vectors advertised by the PF.
    pub max_vectors: u16,
    /// Hardware RSS Toeplitz key length in bytes (typically 52).
    pub rss_key_size: u16,
    /// Hardware RSS LUT (RETA) entry count (typically 64 on IAVF).
    pub rss_lut_size: u16,
    /// Maximum IP MTU supported by the PF/VSI.
    pub max_mtu: u16,
    /// Bitmask returned by `VIRTCHNL_OP_GET_SUPPORTED_RXDIDS` (`BIT(rxdid)`).
    pub supported_rxdids: u64,
    /// Active selected RXDID (`22`, `16`, `2`, or `1`).
    pub active_rxdid: u8,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_RX_FLEX_DESC`.
    pub rx_flex_desc: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_RSS_PF`.
    pub rss_pf: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_ADV_RSS_PF`.
    pub adv_rss_pf: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_RSS_AQ`.
    pub rss_aq: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_RSS_REG`.
    pub rss_reg: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_FDIR_PF` (E810 flow steering).
    pub fdir_pf: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_WB_ON_ITR`.
    pub wb_on_itr: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_REQ_QUEUES`.
    pub req_queues: bool,
    /// PF advertises `VIRTCHNL_VF_OFFLOAD_CRC` (CRC strip control).
    pub crc_strip: bool,
    /// PF advertises `VIRTCHNL_VF_CAP_PTP` with `VIRTCHNL_1588_PTP_CAP_RX_TSTAMP`.
    pub ptp_rx_timestamps: bool,
    /// PF advertises `VIRTCHNL_1588_PTP_CAP_READ_PHC`.
    pub ptp_read_phc: bool,
    /// PF advertises `VIRTCHNL_1588_PTP_CAP_PHC_REGS` (direct BAR0 PHC regs).
    pub ptp_phc_regs: bool,
}

impl Default for IavfCapabilities {
    fn default() -> Self {
        Self {
            generation: DeviceGeneration::Unknown(0),
            vf_cap_flags: 0,
            max_vsis: 0,
            max_queue_pairs: 0,
            max_vectors: 0,
            rss_key_size: DEFAULT_RSS_KEY_LEN as u16,
            rss_lut_size: 64,
            max_mtu: 1500,
            supported_rxdids: 0,
            active_rxdid: RXDID_LEGACY_32B,
            rx_flex_desc: false,
            rss_pf: false,
            adv_rss_pf: false,
            rss_aq: false,
            rss_reg: false,
            fdir_pf: false,
            wb_on_itr: false,
            req_queues: false,
            crc_strip: false,
            ptp_rx_timestamps: false,
            ptp_read_phc: false,
            ptp_phc_regs: false,
        }
    }
}

impl IavfCapabilities {
    /// IAVF does not support hardware TCP Large Receive Offload (LRO).
    #[inline]
    pub const fn supports_hw_lro(&self) -> bool {
        false
    }

    /// IAVF does not support hardware TX completion timestamps.
    #[inline]
    pub const fn supports_tx_timestamps(&self) -> bool {
        false
    }

    /// IAVF does not support hardware LaunchTime / scheduled TX pacing.
    #[inline]
    pub const fn supports_launch_time(&self) -> bool {
        false
    }

    /// Whether hardware RX PTP timestamps are supported (`E810` + `VIRTCHNL_VF_CAP_PTP`).
    #[inline]
    pub const fn supports_rx_timestamps(&self) -> bool {
        self.ptp_rx_timestamps
    }

    /// Whether hardware Flow Director (`fdir_mark` + queue steering) is supported.
    #[inline]
    pub const fn supports_fdir(&self) -> bool {
        self.fdir_pf
    }

    /// Whether hardware RSS configuration is supported by the PF.
    #[inline]
    pub const fn supports_rss(&self) -> bool {
        self.rss_pf || self.rss_aq || self.rss_reg
    }

    /// Whether 32-byte Flex RX descriptors are supported by the PF.
    #[inline]
    pub const fn supports_flex_rx(&self) -> bool {
        self.rx_flex_desc
    }
}

/// RSS state of a port, matching `ntcp-io-mlx5` and `ntcp-io-dpdk`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rss {
    /// 52-byte Toeplitz hash key.
    pub key: Vec<u8>,
    /// Active hardware hash function.
    pub algorithm: RssAlgorithm,
    /// Unfragmented IPv4 TCP hashes over 4-tuple (src/dst IP + src/dst port).
    pub ipv4_tcp: bool,
    /// Other IPv4 hashes over src/dst IP.
    pub ipv4: bool,
    /// IPv4 fragments hash over src/dst IP.
    pub ipv4_fragments: bool,
    /// Redirection table mapping low hash bits to RX queue indices.
    pub reta: Vec<u16>,
}

/// RSS hash function, matching `ntcp-io-mlx5` and `ntcp-io-dpdk`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RssAlgorithm {
    Default,
    Toeplitz,
    SimpleXor,
    SymmetricToeplitz,
    Other(u32),
}

/// Cumulative counters for one TX queue.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxQueueStats {
    /// Total `QTX_TAIL` MMIO doorbells rung.
    pub doorbells: u64,
    /// Total packets submitted (including each TSO aggregate as one packet).
    pub packets: u64,
    /// Total TSO aggregates submitted via Context + Data descriptors.
    pub tso_packets: u64,
    /// Packets referencing zero-copy DMA chunks (`IavfChunkSource` / registered `Payload`).
    pub sge_packets: u64,
    /// Packets copied into the pre-mapped TX bounce slab.
    pub bounce_packets: u64,
    /// Explicit `flush_transmit` calls with at least one un-rung packet.
    pub nonempty_flushes: u64,
    /// Explicit `flush_transmit` calls with zero un-rung packets.
    pub empty_flushes: u64,
    /// TX descriptor completions (`DESC_DONE`) processed.
    pub tx_completions: u64,
    /// Calls to TX completion polling / reclaim.
    pub reclaim_polls: u64,
    /// TX bounce/ring shortages returning `WouldBlock`.
    pub tx_nombuf: u64,
    /// Histogram of packets flushed per doorbell (capped at [`TX_STAGE_LEN`]).
    pub accepted_per_burst: [u64; TX_STAGE_LEN + 1],
}

impl Default for TxQueueStats {
    fn default() -> Self {
        Self {
            doorbells: 0,
            packets: 0,
            tso_packets: 0,
            sge_packets: 0,
            bounce_packets: 0,
            nonempty_flushes: 0,
            empty_flushes: 0,
            tx_completions: 0,
            reclaim_polls: 0,
            tx_nombuf: 0,
            accepted_per_burst: [0; TX_STAGE_LEN + 1],
        }
    }
}

/// Cumulative counters for one RX queue.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxQueueStats {
    /// Total valid packets received.
    pub packets: u64,
    /// Total packet bytes received.
    pub bytes: u64,
    /// Packets reassembled from multi-segment `EOP=0` scatter descriptors.
    pub multiseg_packets: u64,
    /// Packets with hardware-verified good IPv4 header checksum.
    pub csum_l3_good: u64,
    /// Packets with hardware-verified good L4 (TCP/UDP) checksum.
    pub csum_l4_good: u64,
    /// Hardware RX error descriptors observed.
    pub error_descs: u64,
    /// Refill attempts that found the RX buffer pool empty.
    pub rx_nombuf: u64,
    /// RX descriptors reposted to hardware.
    pub reposted_descs: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_hardware_limits() {
        assert_eq!(MAX_PACKET_LEN, 65_535);
        assert_eq!(DEFAULT_RSS_KEY.len(), 52);
        assert_eq!(TX_STAGE_LEN, 32);
        assert_eq!(DEFAULT_TX_COPYBREAK, 512);
        assert_eq!(RX_BUF_ALIGN, 128);
        assert_eq!(MAX_RX_BUF_SIZE, 16_256);
        assert_eq!(MAX_RX_BUF_SIZE / RX_BUF_ALIGN, 127);
        assert_eq!(RXDID_LEGACY_32B, 1);
        assert_eq!(RXDID_FLEX_NIC, 2);
        assert_eq!(RXDID_FLEX_NIC_2, 6);
        assert_eq!(RXDID_COMMS_GENERIC, 16);
        assert_eq!(RXDID_COMMS_OVS_1, 22);
    }

    #[test]
    fn effective_rx_buf_size_auto_aligns_1500_9000_and_16384_mtu() {
        let cfg = PortConfig::new("0000:af:01.0");
        assert_eq!(cfg.effective_rx_buf_size(1500), 2048);
        assert_eq!(cfg.effective_rx_buf_size(9000), 9088);
        assert!(cfg.effective_rx_buf_size(9000) >= 9000 + ETH_OVERHEAD);
        assert_eq!(cfg.effective_rx_buf_size(9000) % RX_BUF_ALIGN, 0);
        // Capped at MAX_RX_BUF_SIZE (16_256 = 127 * 128, avoiding 7-bit DBUFF overflow)
        assert_eq!(cfg.effective_rx_buf_size(16_384), MAX_RX_BUF_SIZE);
        assert_eq!(cfg.effective_rx_buf_size(16_230), MAX_RX_BUF_SIZE);

        let mut explicit = PortConfig::new("0000:af:01.0");
        explicit.rx_buf_size = Some(9216);
        assert_eq!(explicit.effective_rx_buf_size(1500), 9216);
        explicit.validate().unwrap();
    }

    #[test]
    fn port_config_defaults_and_validation() {
        let cfg = PortConfig::new("0000:af:01.0");
        assert!(!cfg.allow_noiommu, "noiommu must default to false");
        assert!(!cfg.require_hugepages);
        assert_eq!(cfg.hugepage_policy(), HugepagePolicy::Elastic);
        assert_eq!(cfg.rx_descriptor_format, RxDescriptorFormat::Auto);
        assert!(cfg.checksum_offload);
        cfg.validate().unwrap();

        // Short BDF accepted
        PortConfig::new("af:01.0").validate().unwrap();

        // Invalid BDF rejected
        assert_eq!(
            PortConfig::new("eth0").validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // Non-power-of-two or out-of-range descriptor counts rejected
        let mut bad = PortConfig::new("0000:af:01.0");
        bad.rx_desc = 1000;
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        bad.rx_desc = 32;
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        bad.rx_desc = 8192;
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // Unaligned or overflowing rx_buf_size rejected (including 16_384!)
        bad = PortConfig::new("0000:af:01.0");
        bad.rx_buf_size = Some(16_384);
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        bad.rx_buf_size = Some(2000);
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        bad.rx_buf_size = Some(512);
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        bad.rx_buf_size = Some(MAX_RX_BUF_SIZE);
        bad.validate().unwrap();

        // RSS key validation
        bad = PortConfig::new("0000:af:01.0");
        bad.rss_key = Some(DEFAULT_RSS_KEY.to_vec());
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        bad.rss = true;
        bad.validate().unwrap();
        bad.rss_key = Some(vec![0u8; 40]);
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn rxdid_selection_prefers_22_16_2_then_legacy_1() {
        let mask_all = (1u64 << RXDID_COMMS_OVS_1)
            | (1u64 << RXDID_COMMS_GENERIC)
            | (1u64 << RXDID_FLEX_NIC)
            | (1u64 << RXDID_LEGACY_32B);
        assert_eq!(
            RxDescriptorFormat::Auto
                .select_rxdid(true, mask_all)
                .unwrap(),
            RXDID_COMMS_OVS_1
        );
        assert_eq!(
            RxDescriptorFormat::Auto
                .select_rxdid(
                    true,
                    (1u64 << RXDID_COMMS_GENERIC) | (1u64 << RXDID_FLEX_NIC)
                )
                .unwrap(),
            RXDID_COMMS_GENERIC
        );
        assert_eq!(
            RxDescriptorFormat::Auto
                .select_rxdid(true, 1u64 << RXDID_FLEX_NIC)
                .unwrap(),
            RXDID_FLEX_NIC
        );
        // X710 fallback when flex unsupported
        assert_eq!(
            RxDescriptorFormat::Auto.select_rxdid(false, 0).unwrap(),
            RXDID_LEGACY_32B
        );
        // Explicit Flex format fails closed on X710
        assert_eq!(
            RxDescriptorFormat::FlexCommsOvs1
                .select_rxdid(false, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            RxDescriptorFormat::Legacy
                .select_rxdid(true, mask_all)
                .unwrap(),
            RXDID_LEGACY_32B
        );
        assert!(RxDescriptorFormat::is_flex_rxdid(RXDID_COMMS_OVS_1));
        assert!(!RxDescriptorFormat::is_flex_rxdid(RXDID_LEGACY_32B));
    }

    #[test]
    fn capabilities_explicitly_report_unsupported_offloads() {
        let caps = IavfCapabilities::default();
        assert!(!caps.supports_hw_lro());
        assert!(!caps.supports_tx_timestamps());
        assert!(!caps.supports_launch_time());
        assert!(!caps.supports_rx_timestamps());
        assert!(!caps.supports_fdir());
        assert!(!caps.supports_rss());
    }
}
