//! Pure-Rust ConnectX-5 / ConnectX-6 Dx / ConnectX-7 (`mlx5` DevX) packet I/O
//! backend for `ntcp`.
//!
//! Architecture:
//! - [`prm`]: big-endian ConnectX PRM bitfield codecs and DevX mailbox
//!   builders/parsers (`QUERY_HCA_CAP`, `CQ`/`RQ`/`SQ`/`RQT`/`TIR`/`TIS`,
//!   transport domains, NIC vport context).
//! - [`mem`]: elastic 2 MiB hugepage / THP / page-aligned DMA memory region
//!   allocator (`AlignedRegion`, `HugepagePolicy`).
//! - [`wqe`]: pure-Rust SQ/RQ/MPRQ WQE encoders (`CtrlSeg`, `EthSeg`,
//!   `DataSeg`, `WaitSeg`, inline, eMPW, LSO/TSO, BlueFlame & UAR doorbells).
//! - [`cqe`]: pure-Rust 64 B / 128 B CQE and compressed mini-CQE decoder
//!   (owner-bit phase flip, error syndromes, RX checksum verdicts, RSS hash,
//!   24-bit `FLOW_TAG` mark, HW LRO, HW timestamps, TX `wqe_counter`).
//! - [`ring`]: software-testable SQ, Regular RQ, Striding MPRQ, and CQ state
//!   machines, lock-free borrowed `RxFrame` pools, and pre-registered MR
//!   `TxChunkSource` slab.
//! - [`ffi`], [`dr`], [`sysfs`]: thin control-plane DevX / `mlx5dv_dr` steering
//!   wrappers, Linux sysfs device resolution, and non-owner `SIOCETHTOOL` stats.
//! - [`native`]: [`Mlx5`] pure-Rust `PacketIo` engine (dual-mode Regular/MPRQ
//!   RX, fast-path burst RX, in-place SQ eMPW TX, LSO/TSO, HW timestamps,
//!   Wait-on-Time pacing).
//! - [`host`]: EAL-free [`Port`], [`QueueHandle`], [`HostedQueue`], and [`Flow`].

pub mod cqe;
pub mod dr;
pub mod ffi;
pub mod host;
pub mod mem;
pub mod native;
pub mod prm;
pub mod ring;
pub mod sysfs;
pub mod wqe;

pub use mem::{AlignedRegion, HUGEPAGE_SIZE_2M, HugepagePolicy, PAGE_SIZE_4K, PageBacking};
pub use native::{Mlx5, Mlx5Config, RX_BURST_LEN, RxQueueKind, TX_TIMESTAMP_CAPACITY};
pub use ntcp_io::{
    CalibrationError, ClockCalibration, ClockFit, MAX_CALIBRATION_WINDOW, bracketed_reading,
};
pub use prm::{HcaCapabilities, PrmError};

#[cfg(feature = "native")]
pub use host::{Flow, HostedQueue, Port, QueueHandle};

use std::io;

pub(crate) fn unsupported_device_counters() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "mlx5 DevX RQ hardware drop counters (q_counter) are not wired yet",
    )
}

/// Maximum complete Ethernet frame length accepted by the backend.
pub const MAX_PACKET_LEN: usize = 65_535;

/// Default maximum total packet length (bytes) inlined directly into a SQ WQE
/// or eMPW WQE before switching to zero-copy SGEs or the TX bounce slab.
pub const DEFAULT_TX_INLINE_MAX: u16 = 256;

/// Default payload-length copybreak threshold (bytes) matching `ntcp-io-dpdk`.
pub const DEFAULT_TX_COPYBREAK: usize = 512;

/// Number of packet bins tracked in [`TxQueueStats::accepted_per_burst`].
pub const TX_STAGE_LEN: usize = 32;

/// Default 40-byte Toeplitz RSS hash key (symmetric-safe ConnectX standard key).
pub const DEFAULT_RSS_KEY: [u8; 40] = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
];

/// Receive queue memory layout mode.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RxMode {
    /// Fixed-size slot pool (default 2048 B slots) with per-frame exact
    /// lock-free return via `RxFrameVtable`. Eliminates head-of-line chunk
    /// pinning for out-of-order or long-lived application frames.
    #[default]
    Regular,
    /// Multi-Packet / Striding Receive Queue (MPRQ). Each RQ WQE posts a
    /// contiguous multi-stride buffer (`2^log_num_strides` strides of
    /// `2^log_stride_bytes` bytes), enabling contiguous multi-stride hardware
    /// TCP LRO frames with per-chunk atomic refcounting.
    StridingMprq {
        /// Base-2 log of one stride size in bytes (typically 7..=11, i.e., 128..=2048 B).
        log_stride_bytes: u8,
        /// Base-2 log of strides per WQE (typically 9..=11, i.e., 512..=2048 strides).
        log_num_strides: u8,
    },
}

impl RxMode {
    /// Default striding RQ geometry for LRO (`512 * 256 B = 128 KiB` per chunk,
    /// capable of holding full 64 KiB coalesced LRO packets contiguously).
    pub const DEFAULT_MPRQ: Self = Self::StridingMprq {
        log_stride_bytes: 8,
        log_num_strides: 9,
    };
}

/// Port configuration for a ConnectX DevX port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortConfig {
    /// Device selector: Linux netdev name (`data0`), PCI address
    /// (`0000:3b:00.0` or `3b:00.0`), or RDMA device name (`mlx5_0`).
    pub device: String,
    /// Number of RX/TX queue pairs.
    pub queues: u16,
    /// RX ring descriptor count (rounded up to a power of two).
    pub rx_desc: u16,
    /// TX ring WQEBB count (rounded up to a power of two).
    pub tx_desc: u16,
    /// IP MTU configured on the port.
    pub mtu: u16,
    /// Total fixed-size RX buffers allocated per queue in [`RxMode::Regular`].
    /// Must exceed `rx_desc` so borrowed `RxFrame`s can remain live without
    /// starving the RQ ring.
    pub rx_buffers_per_queue: u32,
    /// Byte capacity of each regular RX buffer (must be >= 64 and a multiple of 64).
    pub rx_buf_size: u16,
    /// Explicit receive queue mode. When [`Self::tcp_lro`] is `true` and this
    /// is [`RxMode::Regular`], [`Self::effective_rx_mode`] automatically
    /// promotes to [`RxMode::DEFAULT_MPRQ`] if the HCA supports striding RQ.
    pub rx_mode: RxMode,
    /// Number of stride chunks per queue in [`RxMode::StridingMprq`] (must
    /// exceed `rx_desc` so in-flight borrowed frames do not stall reposting).
    pub mprq_chunks_per_queue: u32,
    /// Isolated steering mode (default `true`): ONLY explicit `mlx5dv_dr`
    /// rules match our queues; all other traffic stays on Linux kernel `mlx5e`.
    pub isolate: bool,
    /// Enable hardware RX timestamps in CQEs.
    pub rx_timestamps: bool,
    /// Enable hardware TX completion timestamps.
    pub tx_timestamps: bool,
    /// Enable Wait-on-Time (`MLX5_OPCODE_WAIT`) scheduled TX when HCA supports
    /// `wait_on_time` (ConnectX-6 Dx / ConnectX-7).
    pub tx_scheduling: bool,
    /// Enable Receive Side Scaling (RQT + indirect TIR) across multiple queues.
    pub rss: bool,
    /// Optional 40-byte Toeplitz RSS hash key. `None` uses [`DEFAULT_RSS_KEY`].
    pub rss_key: Option<Vec<u8>>,
    /// Enable hardware TCP Segmentation Offload (`MLX5_OPCODE_LSO`).
    pub tcp_segmentation: bool,
    /// Enable IPv4 and TCP checksum offload on RX and TX.
    pub checksum_offload: bool,
    /// Enable hardware TCP Large Receive Offload (requires striding MPRQ).
    pub tcp_lro: bool,
    /// Enable RX CQE compression when supported by the HCA.
    pub cqe_compression: bool,
    /// Enable Enhanced Multi-Packet WQE (eMPW) coalescing for small TX frames.
    pub empw: bool,
    /// Maximum packet bytes to inline directly into SQ WQEs.
    pub tx_inline_max: u16,
    /// Strict hugepage mode: fail closed if 2 MiB `MAP_HUGETLB` is unavailable.
    /// When `false` (default), uses elastic hugepages (`MAP_HUGETLB` with
    /// transparent fallback to anonymous `mmap` + `MADV_HUGEPAGE`).
    pub require_hugepages: bool,
    /// Size in bytes of each pre-registered MR chunk handed out by
    /// `Mlx5ChunkSource` (default 64 KiB for zero-copy TSO aggregates).
    pub tx_chunk_size: usize,
    /// Number of pre-registered MR chunks per queue for `Mlx5ChunkSource`.
    pub tx_chunks_per_queue: usize,
    /// Number of pre-registered bounce buffers per queue for caller `&[u8]`
    /// transmits larger than `tx_inline_max`.
    pub tx_bounce_buffers_per_queue: usize,
    /// Size in bytes of each TX bounce buffer (default 2048 B; enlarged to
    /// hold jumbo/TSO aggregates when needed).
    pub tx_bounce_buf_size: usize,
}

impl PortConfig {
    /// Construct a default `PortConfig` targeting `device`.
    ///
    /// Defaults prioritize safety (`isolate: true`, elastic hugepages) and
    /// low-latency regular RX (`RxMode::Regular`, 2048 B slots, checksum
    /// offload, eMPW, CQE compression).
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            queues: 1,
            rx_desc: 1024,
            tx_desc: 1024,
            mtu: 1500,
            rx_buffers_per_queue: 16_384,
            rx_buf_size: 2048,
            rx_mode: RxMode::Regular,
            mprq_chunks_per_queue: 256,
            isolate: true,
            rx_timestamps: false,
            tx_timestamps: false,
            tx_scheduling: false,
            rss: false,
            rss_key: None,
            tcp_segmentation: false,
            checksum_offload: true,
            tcp_lro: false,
            cqe_compression: true,
            empw: true,
            tx_inline_max: DEFAULT_TX_INLINE_MAX,
            require_hugepages: false,
            tx_chunk_size: 64 * 1024,
            tx_chunks_per_queue: 256,
            tx_bounce_buffers_per_queue: 256,
            tx_bounce_buf_size: 2048,
        }
    }

    /// Return the effective [`HugepagePolicy`] selected by this config.
    pub fn hugepage_policy(&self) -> HugepagePolicy {
        if self.require_hugepages {
            HugepagePolicy::RequireHugepages
        } else {
            HugepagePolicy::Elastic
        }
    }

    /// Resolve the effective [`RxMode`] given queried HCA capabilities.
    ///
    /// If `tcp_lro` is requested and the HCA supports both LRO and striding RQ,
    /// promotes [`RxMode::Regular`] to [`RxMode::DEFAULT_MPRQ`].
    pub fn effective_rx_mode(&self, caps: &HcaCapabilities) -> RxMode {
        match self.rx_mode {
            RxMode::StridingMprq { .. } if caps.striding_rq => self.rx_mode,
            RxMode::Regular if self.tcp_lro && caps.supports_lro() && caps.striding_rq => {
                RxMode::DEFAULT_MPRQ
            }
            _ => RxMode::Regular,
        }
    }

    /// Validate structural configuration invariants before touching hardware.
    pub fn validate(&self) -> io::Result<()> {
        let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned());
        if self.device.is_empty() {
            return Err(invalid("device selector must not be empty"));
        }
        if self.queues == 0 || self.rx_desc == 0 || self.tx_desc == 0 {
            return Err(invalid("queues and descriptor counts must be nonzero"));
        }
        if !self.rx_desc.is_power_of_two() || !self.tx_desc.is_power_of_two() {
            return Err(invalid("rx_desc and tx_desc must be powers of two"));
        }
        if self.rx_buf_size < 64 || !self.rx_buf_size.is_multiple_of(64) {
            return Err(invalid("rx_buf_size must be >= 64 and 64-byte aligned"));
        }
        if let RxMode::Regular = self.rx_mode
            && self.rx_buffers_per_queue <= u32::from(self.rx_desc)
        {
            return Err(invalid(
                "rx_buffers_per_queue must exceed rx_desc in Regular mode",
            ));
        }
        if let RxMode::StridingMprq {
            log_stride_bytes,
            log_num_strides,
        } = self.rx_mode
        {
            if !(6..=13).contains(&log_stride_bytes) {
                return Err(invalid("MPRQ log_stride_bytes must be in 6..=13"));
            }
            if !(3..=16).contains(&log_num_strides) {
                return Err(invalid("MPRQ log_num_strides must be in 3..=16"));
            }
            if self.mprq_chunks_per_queue <= u32::from(self.rx_desc) {
                return Err(invalid(
                    "mprq_chunks_per_queue must exceed rx_desc in StridingMprq mode",
                ));
            }
        }
        if let Some(key) = &self.rss_key {
            if !self.rss {
                return Err(invalid("rss_key requires rss"));
            }
            if key.len() != 40 {
                return Err(invalid("mlx5 Toeplitz rss_key must be exactly 40 bytes"));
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

/// RSS state of a port, matching `ntcp-io-dpdk`'s `Rss` contract.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rss {
    /// 40-byte Toeplitz hash key.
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

/// RSS hash function, matching `ntcp-io-dpdk`'s `RssAlgorithm`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RssAlgorithm {
    Default,
    Toeplitz,
    SimpleXor,
    SymmetricToeplitz,
    Other(u32),
}

impl RssAlgorithm {
    /// Convert a PRM `rx_hash_fn` + `rx_hash_symmetric` pair to [`RssAlgorithm`].
    pub fn from_prm(rx_hash_fn: prm::RxHashFn, symmetric: bool) -> Self {
        match (rx_hash_fn, symmetric) {
            (prm::RxHashFn::Toeplitz, true) => Self::SymmetricToeplitz,
            (prm::RxHashFn::Toeplitz, false) => Self::Toeplitz,
            (prm::RxHashFn::InvertedXor8, _) => Self::SimpleXor,
            (prm::RxHashFn::None, _) => Self::Default,
        }
    }
}

/// Cumulative counters for one TX queue.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxQueueStats {
    /// Total UAR / BlueFlame doorbells rung.
    pub doorbells: u64,
    /// Total packets submitted (including each TSO aggregate as one packet).
    pub packets: u64,
    /// Total eMPW (`MLX5_OPCODE_ENHANCED_MPSW`) WQEs posted.
    pub empw_wqes: u64,
    /// Total packets coalesced inside eMPW WQEs.
    pub empw_packets: u64,
    /// Total LSO / TSO (`MLX5_OPCODE_LSO`) WQEs posted.
    pub lso_wqes: u64,
    /// Total Wait-on-Time (`MLX5_OPCODE_WAIT`) WQEs posted.
    pub wait_wqes: u64,
    /// Packets sent completely inline inside SQ WQEs (including eMPW inline).
    pub inline_packets: u64,
    /// Packets referencing zero-copy MR SGEs (`Mlx5ChunkSource` / registered `Payload`).
    pub sge_packets: u64,
    /// Packets copied into the pre-registered TX bounce slab.
    pub bounce_packets: u64,
    /// Explicit `flush_transmit` calls with at least one un-rung packet.
    pub nonempty_flushes: u64,
    /// Explicit `flush_transmit` calls with zero un-rung packets.
    pub empty_flushes: u64,
    /// TX CQ completion events processed.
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
            empw_wqes: 0,
            empw_packets: 0,
            lso_wqes: 0,
            wait_wqes: 0,
            inline_packets: 0,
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
    /// Packets unpacked from hardware-compressed mini-CQEs.
    pub compressed_cqes: u64,
    /// Hardware LRO coalesced packets (`lro_num_seg > 1`).
    pub lro_packets: u64,
    /// MPRQ filler CQEs skipped.
    pub filler_cqes: u64,
    /// Packets with hardware-verified good IPv4 header checksum.
    pub csum_l3_good: u64,
    /// Packets with hardware-verified good L4 (TCP/UDP) checksum.
    pub csum_l4_good: u64,
    /// Hardware RX error CQEs observed.
    pub error_cqes: u64,
    /// Refill attempts that found the RX buffer/chunk pool empty.
    pub rx_nombuf: u64,
    /// RQ WQEs reposted to hardware.
    pub reposted_wqes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_config_defaults_and_validation() {
        let cfg = PortConfig::new("mlx5_0");
        assert!(
            cfg.isolate,
            "isolated steering must be default-on for safety"
        );
        assert!(!cfg.require_hugepages);
        assert_eq!(cfg.hugepage_policy(), HugepagePolicy::Elastic);
        assert_eq!(cfg.rx_mode, RxMode::Regular);
        cfg.validate().unwrap();

        let mut bad = PortConfig::new("");
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        bad = PortConfig::new("data0");
        bad.rx_desc = 1000;
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        bad = PortConfig::new("data0");
        bad.rss_key = Some(vec![0u8; 40]);
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        bad.rss = true;
        bad.validate().unwrap();

        bad.rss_key = Some(vec![0u8; 16]);
        assert_eq!(
            bad.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut strict = PortConfig::new("0000:3b:00.0");
        strict.require_hugepages = true;
        assert_eq!(strict.hugepage_policy(), HugepagePolicy::RequireHugepages);
        strict.validate().unwrap();
    }

    #[test]
    fn effective_rx_mode_promotes_to_mprq_for_lro() {
        let mut cfg = PortConfig::new("mlx5_0");
        cfg.tcp_lro = true;
        let mut caps = HcaCapabilities::default();
        assert_eq!(cfg.effective_rx_mode(&caps), RxMode::Regular);
        caps.striding_rq = true;
        caps.lro_cap = true;
        assert_eq!(cfg.effective_rx_mode(&caps), RxMode::DEFAULT_MPRQ);
    }
}
