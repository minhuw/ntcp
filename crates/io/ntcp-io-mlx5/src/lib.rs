//! Pure-Rust ConnectX-5 / ConnectX-6 Dx / ConnectX-7 (`mlx5` DevX) packet I/O backend for `ntcp`.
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

pub(crate) mod cqe;
#[cfg(any(feature = "native", test))]
pub(crate) mod dr;
#[cfg(any(feature = "native", test))]
#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub(crate) mod ffi;
#[cfg(any(feature = "native", test))]
pub(crate) mod host;
pub(crate) mod native;
#[cfg_attr(not(feature = "native"), allow(dead_code))]
pub(crate) mod prm;
pub(crate) mod ring;
#[cfg(any(feature = "native", test))]
#[allow(dead_code)]
pub(crate) mod sysfs;
pub(crate) mod wqe;

#[cfg(test)]
mod offline_loopback_tests;

pub use native::{Mlx5, Mlx5Config, RX_BURST_LEN, TX_TIMESTAMP_CAPACITY};
pub use ntcp_io::mem::{
    self, AlignedRegion, HUGEPAGE_SIZE_2M, HugepagePolicy, PAGE_SIZE_4K, PageBacking,
};
pub use ntcp_io::{
    CalibrationError, ClockCalibration, ClockFit, MAX_CALIBRATION_WINDOW, Rss, RssAlgorithm,
    bracketed_reading,
};
pub use prm::{HcaCapabilities, PrmError};
#[cfg(any(feature = "native", test))]
pub use dr::DrTableKind;
#[cfg(feature = "native")]
pub use host::{Flow, HostedQueue, Port, QueueHandle};

use std::io;

pub(crate) fn unsupported_device_counters() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "mlx5 DevX RQ hardware drop counters (q_counter) are not wired yet",
    )
}

pub const MAX_PACKET_LEN: usize = 65_535;
pub const DEFAULT_TX_INLINE_MAX: u16 = 256;
pub const DEFAULT_TX_COPYBREAK: usize = 512;
pub const TX_STAGE_LEN: usize = 32;

/// Default 40-byte ConnectX Toeplitz RSS hash key.
pub const DEFAULT_RSS_KEY: [u8; 40] = [
    0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
    0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
    0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
];

/// Receive queue memory layout mode (`Regular` fixed slots or `StridingMprq` for HW LRO).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RxMode {
    #[default]
    Regular,
    StridingMprq {
        log_stride_bytes: u8,
        log_num_strides: u8,
    },
}

impl RxMode {
    /// Default striding RQ geometry (`512 * 256 B = 128 KiB` per chunk).
    pub const DEFAULT_MPRQ: Self = Self::StridingMprq { log_stride_bytes: 8, log_num_strides: 9 };
}

/// Port configuration for a ConnectX DevX port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortConfig {
    pub device: String,
    pub queues: u16,
    pub rx_desc: u16,
    pub tx_desc: u16,
    pub mtu: u16,
    pub rx_buffers_per_queue: u32,
    pub rx_buf_size: u16,
    pub rx_mode: RxMode,
    pub mprq_chunks_per_queue: u32,
    pub isolate: bool,
    pub rx_timestamps: bool,
    pub tx_timestamps: bool,
    pub tx_scheduling: bool,
    pub rss: bool,
    pub rss_key: Option<Vec<u8>>,
    pub tcp_segmentation: bool,
    pub checksum_offload: bool,
    pub tcp_lro: bool,
    pub cqe_compression: bool,
    pub empw: bool,
    pub tx_inline_max: u16,
    pub require_hugepages: bool,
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

    pub fn hugepage_policy(&self) -> HugepagePolicy {
        if self.require_hugepages { HugepagePolicy::RequireHugepages } else { HugepagePolicy::Elastic }
    }

    /// Resolve effective [`RxMode`], promoting `Regular` to `DEFAULT_MPRQ` for `tcp_lro`.
    pub fn effective_rx_mode(&self, caps: &HcaCapabilities) -> RxMode {
        match self.rx_mode {
            RxMode::StridingMprq { .. } if caps.striding_rq => self.rx_mode,
            RxMode::Regular if self.tcp_lro && caps.supports_lro() && caps.striding_rq => RxMode::DEFAULT_MPRQ,
            _ => RxMode::Regular,
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        let check = |cond: bool, msg: &str| {
            if cond { Ok(()) } else { Err(io::Error::new(io::ErrorKind::InvalidInput, msg)) }
        };
        check(!self.device.is_empty(), "device selector must not be empty")?;
        check(self.queues > 0, "queues must be nonzero")?;
        check(
            self.rx_desc >= 2 && self.rx_desc.is_power_of_two() && self.tx_desc >= 4 && self.tx_desc.is_power_of_two(),
            "rx_desc must be a power of two >= 2 and tx_desc must be a power of two >= 4",
        )?;
        check(self.rx_buf_size >= 64 && self.rx_buf_size.is_multiple_of(64), "rx_buf_size must be >= 64 and 64-byte aligned")?;
        match self.rx_mode {
            RxMode::Regular => check(self.rx_buffers_per_queue > u32::from(self.rx_desc), "rx_buffers_per_queue must exceed rx_desc in Regular mode")?,
            RxMode::StridingMprq { log_stride_bytes, log_num_strides } => {
                check((6..=13).contains(&log_stride_bytes), "MPRQ log_stride_bytes must be in 6..=13")?;
                check((3..=16).contains(&log_num_strides), "MPRQ log_num_strides must be in 3..=16")?;
                check(self.mprq_chunks_per_queue > u32::from(self.rx_desc), "mprq_chunks_per_queue must exceed rx_desc in StridingMprq mode")?;
            }
        }
        if let Some(key) = &self.rss_key {
            check(self.rss, "rss_key requires rss")?;
            check(key.len() == 40, "mlx5 Toeplitz rss_key must be exactly 40 bytes")?;
        }
        check(self.tx_chunk_size > 0 && self.tx_chunk_size.is_multiple_of(64), "tx_chunk_size must be nonzero and 64-byte aligned")?;
        check(self.tx_bounce_buf_size >= 64 && self.tx_bounce_buf_size.is_multiple_of(64), "tx_bounce_buf_size must be >= 64 and 64-byte aligned")
    }
}

/// Cumulative counters for one TX queue.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxQueueStats {
    pub doorbells: u64,
    pub packets: u64,
    pub empw_wqes: u64,
    pub empw_packets: u64,
    pub lso_wqes: u64,
    pub wait_wqes: u64,
    pub inline_packets: u64,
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
            doorbells: 0, packets: 0, empw_wqes: 0, empw_packets: 0, lso_wqes: 0, wait_wqes: 0,
            inline_packets: 0, sge_packets: 0, bounce_packets: 0, nonempty_flushes: 0,
            empty_flushes: 0, tx_completions: 0, reclaim_polls: 0, tx_nombuf: 0,
            accepted_per_burst: [0; TX_STAGE_LEN + 1],
        }
    }
}

/// Cumulative counters for one RX queue.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxQueueStats {
    pub packets: u64,
    pub bytes: u64,
    pub compressed_cqes: u64,
    pub lro_packets: u64,
    pub filler_cqes: u64,
    pub csum_l3_good: u64,
    pub csum_l4_good: u64,
    pub error_cqes: u64,
    pub rx_nombuf: u64,
    pub reposted_wqes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_config_defaults_validation_and_lro_promotion() {
        let cfg = PortConfig::new("mlx5_0");
        assert!(cfg.isolate && !cfg.require_hugepages);
        assert_eq!((cfg.hugepage_policy(), cfg.rx_mode), (HugepagePolicy::Elastic, RxMode::Regular));
        cfg.validate().unwrap();

        let bad_cases: &[fn(&mut PortConfig)] = &[
            |c| c.device.clear(),
            |c| c.queues = 0,
            |c| c.rx_desc = 0,
            |c| c.rx_desc = 1,
            |c| c.rx_desc = 1000,
            |c| c.tx_desc = 0,
            |c| c.tx_desc = 1,
            |c| c.tx_desc = 2,
            |c| c.tx_desc = 6,
            |c| c.rss_key = Some(vec![0u8; 40]),
            |c| { c.rss = true; c.rss_key = Some(vec![0u8; 16]); },
        ];
        for mutate in bad_cases {
            let mut c = PortConfig::new("data0");
            mutate(&mut c);
            assert_eq!(c.validate().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }

        let mut min_ok = PortConfig::new("data0");
        (min_ok.rx_desc, min_ok.tx_desc) = (2, 4);
        min_ok.validate().unwrap();

        let mut ok = PortConfig::new("0000:3b:00.0");
        (ok.rss, ok.rss_key, ok.require_hugepages) = (true, Some(vec![0u8; 40]), true);
        assert_eq!(ok.hugepage_policy(), HugepagePolicy::RequireHugepages);
        ok.validate().unwrap();

        let mut lro = PortConfig::new("mlx5_0");
        lro.tcp_lro = true;
        let mut caps = HcaCapabilities::default();
        assert_eq!(lro.effective_rx_mode(&caps), RxMode::Regular);
        (caps.striding_rq, caps.lro_cap) = (true, true);
        assert_eq!(lro.effective_rx_mode(&caps), RxMode::DEFAULT_MPRQ);
    }
}
