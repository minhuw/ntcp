//! Pure-Rust Intel E810 / X710 SR-IOV Adaptive Virtual Function (`iavf`) direct
//! VFIO-PCI packet I/O backend for `ntcp` (zero C code, zero external C libraries).
//!
//! Transmit chunks: a queue has a fixed number of them ([`PortConfig::tx_chunks_per_queue`], of
//! [`PortConfig::tx_chunk_size`] octets each), and all its connections share them. What is
//! written stays in them until the peer acknowledges it. Don't use this backend as it is where
//! peers may stop reading, or vanish without closing: they keep their chunks for as long as the
//! connection lasts, and once they hold all of a queue's, nobody else on it can write more than a
//! segment at a time. `try_write_shared` still can, as it leaves the data in the caller's memory.
//!
//! Busy senders that share too few chunks with replies longer than a segment hold those up as well:
//! a write that finds no chunk waits, and the busy ones may take each chunk that comes back. Such
//! replies can come late or not at all.
//!
//! Raise the number of chunks first and their size second, as one octet keeps a chunk of any size.
//! Together a queue's should hold at least rate times round trip, and on top what peers that stop
//! can keep. Their send buffers don't bound that: a peer that gets many short writes beside busy
//! senders can keep a chunk for each. If writes are very short, no practical setting is sure to be
//! enough.

pub(crate) mod aq;
pub(crate) mod desc;
pub(crate) mod host;
pub(crate) mod mem;
pub(crate) mod native;
pub(crate) mod regs;
pub(crate) mod ring;
pub(crate) mod sysfs;
pub(crate) mod vfio;
pub(crate) mod virtchnl;

#[cfg(test)]
mod offline_loopback_tests;

#[cfg(feature = "native")]
pub use host::{Flow, HostedQueue, Port, QueueHandle};
pub use host::{IavfDevice, VfioPortDevice};
pub use mem::{
    AlignedRegion, DmaRegion, HUGEPAGE_SIZE_2M, HugepagePolicy, IOVA_ALLOC_BASE, IOVA_ALLOC_STRIDE,
    IovaAllocator, PAGE_SIZE_4K, PageBacking,
};
pub use native::{Iavf, IavfConfig, RX_BURST_LEN};
pub use ntcp_io::{
    CalibrationError, ClockCalibration, ClockFit, MAX_CALIBRATION_WINDOW, Rss, RssAlgorithm,
    bracketed_reading,
};
pub use regs::{BarAccess, MmioBar, VfrState};
pub use sysfs::{DeviceGeneration, IommuGroup, ResolvedVfDevice, resolve_vf_device};
pub use vfio::{VfioBar0, VfioDevice, VfioIommuMode};
pub use virtchnl::PfEvent;

use std::io;

pub const MAX_PACKET_LEN: usize = 65_535;
pub const DEFAULT_RSS_KEY_LEN: usize = 52;
pub const DEFAULT_RSS_KEY: [u8; DEFAULT_RSS_KEY_LEN] = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa, 0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
    0x41, 0x67, 0x25, 0x3d,
];
pub const TX_STAGE_LEN: usize = 32;
pub const DEFAULT_TX_COPYBREAK: usize = 512;
pub const RX_BUF_ALIGN: u16 = 128;
pub const MIN_RX_BUF_SIZE: u16 = 1024;
pub const DEFAULT_AUTO_RX_BUF_MIN: u16 = 2048;
/// `IAVF_RX_MAX_DATA_BUF_SIZE` = `127 * 128` (7-bit hardware `DBUFF` limit).
pub const MAX_RX_BUF_SIZE: u16 = 16_256;
pub const ETH_OVERHEAD: u16 = 26;
pub const RING_DESC_ALIGN: u16 = 32;
pub const MIN_RING_DESC: u16 = 64;
pub const MAX_RING_DESC: u16 = 4096;
pub const RING_BASE_ALIGN: usize = 128;

// Verified Intel IAVF RXDID identifiers (`virtchnl.h`, DPDK 26.03).
pub const RXDID_LEGACY_32B: u8 = 1;
pub const RXDID_FLEX_NIC: u8 = 2;
pub const RXDID_FLEX_NIC_2: u8 = 6;
pub const RXDID_COMMS_GENERIC: u8 = 16;
pub const RXDID_COMMS_OVS_1: u8 = 22;

/// Intel IAVF 32-byte RX descriptor format (RXDID) selection policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RxDescriptorFormat {
    #[default]
    Auto,
    FlexCommsOvs1,
    FlexCommsGeneric,
    FlexNic,
    Legacy,
}

impl RxDescriptorFormat {
    #[inline]
    pub const fn is_flex_rxdid(rxdid: u8) -> bool {
        rxdid != RXDID_LEGACY_32B
    }

    pub fn select_rxdid(self, flex_supported: bool, supported_rxdids_mask: u64) -> io::Result<u8> {
        let has = |id: u8| (supported_rxdids_mask & (1u64 << id)) != 0;
        match self {
            Self::Auto => Ok(if flex_supported {
                [RXDID_COMMS_OVS_1, RXDID_COMMS_GENERIC, RXDID_FLEX_NIC]
                    .into_iter()
                    .find(|&id| has(id))
                    .unwrap_or(RXDID_LEGACY_32B)
            } else {
                RXDID_LEGACY_32B
            }),
            Self::Legacy => Ok(RXDID_LEGACY_32B),
            Self::FlexCommsOvs1 | Self::FlexCommsGeneric | Self::FlexNic => {
                let (id, label) = match self {
                    Self::FlexCommsOvs1 => (RXDID_COMMS_OVS_1, "RXDID=22 (COMMS_OVS_1)"),
                    Self::FlexCommsGeneric => (RXDID_COMMS_GENERIC, "RXDID=16 (COMMS_GENERIC)"),
                    Self::FlexNic => (RXDID_FLEX_NIC, "RXDID=2 (FLEX_SQ_NIC)"),
                    _ => unreachable!(),
                };
                if flex_supported && has(id) {
                    Ok(id)
                } else {
                    Err(io::Error::new(io::ErrorKind::Unsupported, format!("PF does not support E810 Flex {label}")))
                }
            }
        }
    }
}

/// Port configuration for an Intel IAVF VFIO-PCI port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortConfig {
    pub device: String,
    pub queues: u16,
    pub rx_desc: u16,
    pub tx_desc: u16,
    pub mtu: u16,
    pub rx_buf_size: Option<u16>,
    pub rx_buffers_per_queue: u32,
    pub rx_descriptor_format: RxDescriptorFormat,
    pub allow_noiommu: bool,
    pub require_hugepages: bool,
    pub rss: bool,
    pub rss_key: Option<Vec<u8>>,
    pub checksum_offload: bool,
    pub tcp_segmentation: bool,
    pub rx_timestamps: bool,
    pub promiscuous: bool,
    pub tx_chunk_size: usize,
    /// What is written lies in these chunks until the peer acknowledges it, sent or not. All of them
    /// together should hold at least rate times round trip. A peer that stops reading keeps its chunks:
    /// once such peers hold all of a queue's, nobody else on it can write more than a segment at a
    /// time, except with `try_write_shared`. The top of the crate says what helps.
    pub tx_chunks_per_queue: usize,
    pub tx_bounce_buffers_per_queue: usize,
    pub tx_bounce_buf_size: usize,
}

impl PortConfig {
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

    #[inline]
    pub const fn hugepage_policy(&self) -> HugepagePolicy {
        if self.require_hugepages { HugepagePolicy::RequireHugepages } else { HugepagePolicy::Elastic }
    }

    /// Auto-align `(mtu + ETH_OVERHEAD)` up to 128 B, clamped to `2048..=16_256`.
    #[inline]
    pub const fn auto_rx_buf_size(mtu: u16) -> u16 {
        let align = RX_BUF_ALIGN as u32;
        let aligned = ((mtu as u32) + (ETH_OVERHEAD as u32) + align - 1) & !(align - 1);
        if aligned < DEFAULT_AUTO_RX_BUF_MIN as u32 {
            DEFAULT_AUTO_RX_BUF_MIN
        } else if aligned > MAX_RX_BUF_SIZE as u32 {
            MAX_RX_BUF_SIZE
        } else {
            aligned as u16
        }
    }

    #[inline]
    pub const fn effective_rx_buf_size(&self, mtu: u16) -> u16 {
        match self.rx_buf_size { Some(sz) => sz, None => Self::auto_rx_buf_size(mtu) }
    }

    pub fn validate(&self) -> io::Result<()> {
        let check = |ok: bool, msg: &str| {
            ok.then_some(()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, msg))
        };
        let valid_ring = |n: u16| n.is_power_of_two() && (MIN_RING_DESC..=MAX_RING_DESC).contains(&n);
        check(sysfs::normalize_pci_addr(&self.device).is_some(), "device must be a valid PCI BDF address")?;
        check(self.queues > 0, "queues must be nonzero")?;
        check(valid_ring(self.rx_desc), "rx_desc must be a power of two in 64..=4096")?;
        check(valid_ring(self.tx_desc), "tx_desc must be a power of two in 64..=4096")?;
        check(self.mtu >= 68, "mtu must be >= 68 bytes")?;
        if let Some(sz) = self.rx_buf_size {
            check((MIN_RX_BUF_SIZE..=MAX_RX_BUF_SIZE).contains(&sz) && sz.is_multiple_of(RX_BUF_ALIGN), "rx_buf_size must be 128B-aligned in 1024..=16256")?;
        }
        check(self.rx_buffers_per_queue > u32::from(self.rx_desc), "rx_buffers_per_queue must exceed rx_desc")?;
        if let Some(key) = &self.rss_key {
            check(self.rss, "rss_key requires rss")?;
            check(key.len() == DEFAULT_RSS_KEY_LEN, "IAVF Toeplitz rss_key must be 52 bytes")?;
        }
        check(self.tx_chunk_size > 0 && self.tx_chunk_size.is_multiple_of(64), "tx_chunk_size must be nonzero and 64B-aligned")?;
        check(self.tx_bounce_buf_size >= 64 && self.tx_bounce_buf_size.is_multiple_of(64), "tx_bounce_buf_size must be >= 64 and 64B-aligned")
    }
}

/// Negotiated Intel IAVF VF/PF capabilities (no HW LRO, TX timestamps, or LaunchTime).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IavfCapabilities {
    pub generation: DeviceGeneration,
    pub vf_cap_flags: u32,
    pub max_vsis: u16,
    pub max_queue_pairs: u16,
    pub max_vectors: u16,
    pub rss_key_size: u16,
    pub rss_lut_size: u16,
    pub max_mtu: u16,
    pub supported_rxdids: u64,
    pub active_rxdid: u8,
    pub rx_flex_desc: bool,
    pub rss_pf: bool,
    pub adv_rss_pf: bool,
    pub rss_aq: bool,
    pub rss_reg: bool,
    pub fdir_pf: bool,
    pub wb_on_itr: bool,
    pub req_queues: bool,
    pub crc_strip: bool,
    pub ptp_rx_timestamps: bool,
    pub ptp_read_phc: bool,
    pub ptp_phc_regs: bool,
}

impl Default for IavfCapabilities {
    fn default() -> Self {
        Self {
            generation: DeviceGeneration::Unknown(0), vf_cap_flags: 0, max_vsis: 0, max_queue_pairs: 0,
            max_vectors: 0, rss_key_size: DEFAULT_RSS_KEY_LEN as u16, rss_lut_size: 64, max_mtu: 1500,
            supported_rxdids: 0, active_rxdid: RXDID_LEGACY_32B, rx_flex_desc: false, rss_pf: false,
            adv_rss_pf: false, rss_aq: false, rss_reg: false, fdir_pf: false, wb_on_itr: false,
            req_queues: false, crc_strip: false, ptp_rx_timestamps: false, ptp_read_phc: false, ptp_phc_regs: false,
        }
    }
}

impl IavfCapabilities {
    #[inline] pub const fn supports_hw_lro(&self) -> bool { false }
    #[inline] pub const fn supports_tx_timestamps(&self) -> bool { false }
    #[inline] pub const fn supports_launch_time(&self) -> bool { false }
    #[inline] pub const fn supports_rx_timestamps(&self) -> bool { self.ptp_rx_timestamps }
    #[inline] pub const fn supports_fdir(&self) -> bool { self.fdir_pf }
    #[inline] pub const fn supports_rss(&self) -> bool { self.rss_pf || self.rss_aq || self.rss_reg }
    #[inline] pub const fn supports_flex_rx(&self) -> bool { self.rx_flex_desc }
}

/// Cumulative counters for one TX queue.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxQueueStats {
    pub doorbells: u64,
    pub packets: u64,
    pub tso_packets: u64,
    pub sge_packets: u64,
    pub bounce_packets: u64,
    pub nonempty_flushes: u64,
    pub empty_flushes: u64,
    pub tx_completions: u64,
    pub reclaim_polls: u64,
    pub tx_nombuf: u64,
    pub accepted_per_burst: [u64; TX_STAGE_LEN + 1],
}

impl Default for TxQueueStats {
    fn default() -> Self {
        Self {
            doorbells: 0, packets: 0, tso_packets: 0, sge_packets: 0, bounce_packets: 0,
            nonempty_flushes: 0, empty_flushes: 0, tx_completions: 0, reclaim_polls: 0,
            tx_nombuf: 0, accepted_per_burst: [0; TX_STAGE_LEN + 1],
        }
    }
}

/// Cumulative counters for one RX queue.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxQueueStats {
    pub packets: u64,
    pub bytes: u64,
    pub multiseg_packets: u64,
    pub csum_l3_good: u64,
    pub csum_l4_good: u64,
    pub error_descs: u64,
    pub rx_nombuf: u64,
    pub reposted_descs: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_config_validation_rxdid_selection_and_capabilities() {
        assert_eq!((MAX_PACKET_LEN, DEFAULT_RSS_KEY.len(), TX_STAGE_LEN, DEFAULT_TX_COPYBREAK, RX_BUF_ALIGN, MAX_RX_BUF_SIZE, MAX_RX_BUF_SIZE / RX_BUF_ALIGN), (65_535, 52, 32, 512, 128, 16_256, 127));
        assert_eq!((RXDID_LEGACY_32B, RXDID_FLEX_NIC, RXDID_FLEX_NIC_2, RXDID_COMMS_GENERIC, RXDID_COMMS_OVS_1), (1, 2, 6, 16, 22));

        let cfg = PortConfig::new("0000:af:01.0");
        assert!(!cfg.allow_noiommu && !cfg.require_hugepages && cfg.checksum_offload && cfg.hugepage_policy() == HugepagePolicy::Elastic && cfg.rx_descriptor_format == RxDescriptorFormat::Auto);
        assert_eq!((cfg.effective_rx_buf_size(1500), cfg.effective_rx_buf_size(9000), cfg.effective_rx_buf_size(16_384), cfg.effective_rx_buf_size(16_230)), (2048, 9088, MAX_RX_BUF_SIZE, MAX_RX_BUF_SIZE));
        cfg.validate().unwrap();
        PortConfig::new("af:01.0").validate().unwrap();

        let mut explicit = PortConfig::new("0000:af:01.0");
        explicit.rx_buf_size = Some(9216);
        assert_eq!(explicit.effective_rx_buf_size(1500), 9216);
        explicit.validate().unwrap();
        explicit.rx_buf_size = Some(MAX_RX_BUF_SIZE);
        explicit.validate().unwrap();

        let bad_cases: &[fn(&mut PortConfig)] = &[
            |c| c.device = "eth0".into(),
            |c| c.rx_desc = 1000,
            |c| c.rx_desc = 32,
            |c| c.rx_desc = 8192,
            |c| c.rx_buf_size = Some(16_384),
            |c| c.rx_buf_size = Some(2000),
            |c| c.rx_buf_size = Some(512),
            |c| c.rss_key = Some(DEFAULT_RSS_KEY.to_vec()),
            |c| { c.rss = true; c.rss_key = Some(vec![0; 40]); },
        ];
        for mutate in bad_cases {
            let mut bad = PortConfig::new("0000:af:01.0");
            mutate(&mut bad);
            assert_eq!(bad.validate().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        let mut rss_ok = PortConfig::new("0000:af:01.0");
        (rss_ok.rss, rss_ok.rss_key) = (true, Some(DEFAULT_RSS_KEY.to_vec()));
        rss_ok.validate().unwrap();

        let mask_all = (1u64 << RXDID_COMMS_OVS_1) | (1u64 << RXDID_COMMS_GENERIC) | (1u64 << RXDID_FLEX_NIC) | (1u64 << RXDID_LEGACY_32B);
        for (fmt, flex, mask, expect) in [
            (RxDescriptorFormat::Auto, true, mask_all, RXDID_COMMS_OVS_1),
            (RxDescriptorFormat::Auto, true, (1u64 << RXDID_COMMS_GENERIC) | (1u64 << RXDID_FLEX_NIC), RXDID_COMMS_GENERIC),
            (RxDescriptorFormat::Auto, true, 1u64 << RXDID_FLEX_NIC, RXDID_FLEX_NIC),
            (RxDescriptorFormat::Auto, false, 0, RXDID_LEGACY_32B),
            (RxDescriptorFormat::Legacy, true, mask_all, RXDID_LEGACY_32B),
        ] {
            assert_eq!(fmt.select_rxdid(flex, mask).unwrap(), expect);
        }
        assert_eq!(RxDescriptorFormat::FlexCommsOvs1.select_rxdid(false, 0).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(RxDescriptorFormat::is_flex_rxdid(RXDID_COMMS_OVS_1) && !RxDescriptorFormat::is_flex_rxdid(RXDID_LEGACY_32B));

        let caps = IavfCapabilities::default();
        assert!(!caps.supports_hw_lro() && !caps.supports_tx_timestamps() && !caps.supports_launch_time() && !caps.supports_rx_timestamps() && !caps.supports_fdir() && !caps.supports_rss());
    }
}
