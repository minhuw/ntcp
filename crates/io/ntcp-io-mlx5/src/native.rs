//! Pure-Rust [`Mlx5`] `PacketIo` backend over ConnectX `CQ`/`RQ`/`MPRQ`/`SQ`
//! rings, pre-registered MR slabs, eMPW/in-place TX, hardware TSO/LRO,
//! hardware RX/TX timestamps, and Wait-on-Time scheduled TX.
//!
//! Zero C FFI lives in this module: [`Mlx5`] works identically over live DevX
//! rings (via [`crate::host::HostedQueue`]) and over software-loopbacked rings
//! in offline tests without `libmlx5`.

use crate::{
    DEFAULT_TX_COPYBREAK, MAX_PACKET_LEN, RxMode, RxQueueStats, TX_STAGE_LEN, TxQueueStats,
    cqe::{ErrCqeInfo, RxCqeInfo},
    ring::{
        CqRing, EmpwReserveError, Mlx5ChunkPool, MprqCompletion, MprqRing, RegularRqRing,
        RegularRxCompletion, SqRing, TxBouncePool, TxRetention, TxRetentions,
    },
    wqe::{MLX5_ETH_WQE_L3_CSUM, MLX5_ETH_WQE_L4_CSUM, eth_seg_ds_count},
};
use ntcp_io::{
    BorrowedFrame, ClockDescriptor, DeviceCounters, FastPathTxFlags, PacketIo, PacketLayer,
    PacketTimestamp, PacketTimestamps, RX_BURST_MAX, ReceivedPacket, RxBurstSlot, RxChecksum,
    RxFrame, TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampPoint, TimestampSource, TransmitError, TransmitRequest,
    TransmitTime, TxChunkSource, TxCompletion, TxOutcome, TxPacket, TxPart,
    TxSchedulingCapabilities, TxSchedulingError, TxTimestampCompletion, TxTimestampRequest,
};
use std::{
    collections::VecDeque,
    io,
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(feature = "rx-poll-window")]
use std::cell::Cell;

/// Maximum completions drained per internal RX prefetch refill.
pub const RX_BURST_LEN: usize = 32;

/// Bounded outstanding hardware TX timestamp completion capacity per queue.
pub const TX_TIMESTAMP_CAPACITY: usize = 64;

/// Maximum inline header bytes copied into `WqeEthSeg` for non-TSO SGE sends.
const MAX_SGE_ETH_INLINE_HDR: usize = 128;

/// Stack buffer size for coalescing multi-part small inline frames.
const INLINE_GATHER_STACK_MAX: usize = 512;

/// Maximum SGE entries assembled on the stack per TX WQE (bounded by ConnectX
/// 63-DS WQE limit).
const MAX_STACK_SGES: usize = 56;

/// Single registered TX SGE `(addr, lkey, byte_len)` paired with its DMA lease.
type RegisteredSgeLease = ((u64, u32, u32), TxRetentions);

/// Dual-mode RX queue state machine owned by [`Mlx5`].
pub enum RxQueueKind {
    /// Fixed-slot Regular RQ (`RxMode::Regular`, zero HOL chunk pinning).
    Regular(RegularRqRing),
    /// Multi-Packet / Striding RQ (`RxMode::StridingMprq`, required for HW LRO).
    Mprq(MprqRing),
}

impl RxQueueKind {
    #[inline]
    pub fn is_mprq(&self) -> bool {
        matches!(self, Self::Mprq(_))
    }

    #[inline]
    pub fn stats(&self) -> &RxQueueStats {
        match self {
            Self::Regular(rq) => &rq.stats,
            Self::Mprq(rq) => &rq.stats,
        }
    }

    #[inline]
    pub fn stats_mut(&mut self) -> &mut RxQueueStats {
        match self {
            Self::Regular(rq) => &mut rq.stats,
            Self::Mprq(rq) => &mut rq.stats,
        }
    }

    #[inline]
    pub fn rq_size(&self) -> u16 {
        match self {
            Self::Regular(rq) => rq.rq_size(),
            Self::Mprq(rq) => rq.rq_size(),
        }
    }

    #[inline]
    pub fn posted_count(&self) -> usize {
        match self {
            Self::Regular(rq) => rq.posted_count(),
            Self::Mprq(rq) => rq.posted_count(),
        }
    }

    #[inline]
    pub fn refill(&mut self, max: usize) -> usize {
        match self {
            Self::Regular(rq) => rq.refill(max),
            Self::Mprq(rq) => rq.refill(max),
        }
    }

    #[inline]
    pub fn rx_frame_budget(&self) -> usize {
        match self {
            Self::Regular(rq) => rq.rx_frame_budget(),
            Self::Mprq(rq) => rq.rx_frame_budget(),
        }
    }

    #[inline]
    pub fn rx_frames_outstanding(&self) -> usize {
        match self {
            Self::Regular(rq) => rq.rx_frames_outstanding(),
            Self::Mprq(rq) => rq.rx_frames_outstanding(),
        }
    }

    #[inline]
    pub fn rx_frame_truesize(&self) -> u32 {
        match self {
            Self::Regular(rq) => rq.rx_frame_truesize(),
            Self::Mprq(rq) => rq.rx_frame_truesize(),
        }
    }

    #[inline]
    pub fn rx_mode(&self) -> RxMode {
        match self {
            Self::Regular(_) => RxMode::Regular,
            Self::Mprq(rq) => RxMode::StridingMprq {
                log_stride_bytes: rq.pool().stride_bytes().trailing_zeros() as u8,
                log_num_strides: rq.pool().strides_per_wqe().trailing_zeros() as u8,
            },
        }
    }
}

#[derive(Clone, Copy)]
enum CompletedRx {
    Regular(RegularRxCompletion),
    Mprq(MprqCompletion),
}

impl CompletedRx {
    #[inline]
    fn len(&self) -> u32 {
        match self {
            Self::Regular(c) => c.len,
            Self::Mprq(c) => c.len,
        }
    }

    #[inline]
    fn cqe(&self) -> &RxCqeInfo {
        match self {
            Self::Regular(c) => &c.cqe,
            Self::Mprq(c) => &c.cqe,
        }
    }

    #[inline]
    fn tcp_segment_size(&self) -> Option<NonZeroU16> {
        match self {
            Self::Regular(_) => None,
            Self::Mprq(c) => c.tcp_segment_size,
        }
    }
}

/// Configuration knobs for constructing an [`Mlx5`] queue adapter.
#[derive(Clone, Debug)]
pub struct Mlx5Config {
    /// Interface IP MTU in bytes (excluding L2 header / FCS).
    pub local_ip_mtu: u32,
    /// Report hardware TCP/UDP RX checksum verdicts.
    pub rx_checksum: bool,
    /// Report hardware IPv4 header RX checksum verdicts.
    pub rx_ipv4_checksum: bool,
    /// Offload TCP checksum calculation on TX (`MLX5_ETH_WQE_L4_CSUM`).
    pub tx_checksum: bool,
    /// Offload IPv4 header checksum calculation on TX (`MLX5_ETH_WQE_L3_CSUM`).
    pub tx_ipv4_checksum: bool,
    /// Hardware TCP LRO is active on this RX queue.
    pub rx_lro: bool,
    /// Hardware TCP Segmentation Offload (`MLX5_OPCODE_LSO`) is enabled.
    pub tcp_segmentation: bool,
    /// Maximum TSO aggregate length in bytes (clamped to [`MAX_PACKET_LEN`]).
    pub max_lso_bytes: usize,
    /// Device clock descriptor for hardware RX timestamps (`None` if disabled).
    pub rx_timestamp_clock: Option<ClockDescriptor>,
    /// Device clock descriptor for hardware TX completion timestamps (`None` if disabled).
    pub tx_timestamp_clock: Option<ClockDescriptor>,
    /// Device clock descriptor for Wait-on-Time scheduled TX (`None` if disabled/unsupported).
    pub tx_scheduling_clock: Option<ClockDescriptor>,
    /// Active 40-byte NIC Toeplitz RSS hash key (when hardware RSS is enabled).
    pub rss_toeplitz_key: Option<Box<[u8]>>,
    /// Payload-length threshold below which small unregistered payloads copy inline/bounce.
    pub tx_copybreak: usize,
    /// Enable zero-copy in-place fast-path TX staging directly into SQ eMPW WQEBBs.
    pub in_place_tx: bool,
    /// Optional port-level atomic counter sink updated only on rare `rx_nombuf` events.
    pub rx_nombuf_sink: Option<Arc<AtomicU64>>,
}

impl Default for Mlx5Config {
    fn default() -> Self {
        Self {
            local_ip_mtu: 1500,
            rx_checksum: true,
            rx_ipv4_checksum: true,
            tx_checksum: true,
            tx_ipv4_checksum: true,
            rx_lro: false,
            tcp_segmentation: false,
            max_lso_bytes: MAX_PACKET_LEN,
            rx_timestamp_clock: None,
            tx_timestamp_clock: None,
            tx_scheduling_clock: None,
            rss_toeplitz_key: None,
            tx_copybreak: DEFAULT_TX_COPYBREAK,
            in_place_tx: true,
            rx_nombuf_sink: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingTxTimestamp {
    wqe_bb: u16,
    cookie: u64,
    cancelled: bool,
}

#[cfg(feature = "rx-poll-window")]
#[inline]
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable `timespec`.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64)
}

fn err_cqe_to_io_error(dir: &str, err: ErrCqeInfo) -> io::Error {
    io::Error::other(format!(
        "mlx5 {dir} error CQE: opcode={:#x}, syndrome={:#x}, vendor={:#x}, qpn={:#x}, wqe_counter={}",
        err.opcode, err.syndrome, err.vendor_err_synd, err.qpn, err.wqe_counter
    ))
}

/// Pure-Rust ConnectX (`mlx5`) per-queue [`PacketIo`] engine.
///
/// Owns no global state or C FFI handles directly: hardware DevX objects and
/// MR/UMEM lifetimes are managed either by [`crate::host::HostedQueue`] (native
/// mode) or by a software-ring test harness (offline mode).
pub struct Mlx5 {
    rx_cq: CqRing,
    tx_cq: CqRing,
    rx: RxQueueKind,
    sq: SqRing,
    tx_chunks: Mlx5ChunkPool,
    tx_bounce: TxBouncePool,

    // Prefetched completed RX packets awaiting single-packet or burst delivery.
    rx_prefetch: [Option<CompletedRx>; RX_BURST_MAX],
    rx_next: usize,
    rx_count: usize,
    pending_rx_err: Option<ErrCqeInfo>,

    // Active fast-path RX burst owned until `release_rx_burst` or `promote_rx_slot*`.
    fast_path_rx: [Option<CompletedRx>; RX_BURST_MAX],
    fast_path_rx_count: usize,

    // Hardware TX completion timestamps tracked in FIFO WQEBB order.
    pending_tx_timestamps: VecDeque<PendingTxTimestamp>,
    active_tx_timestamps: usize,
    ready_tx_timestamps: VecDeque<TxTimestampCompletion>,

    // Deferred scheduling error observations (Wait-on-Time).
    tx_scheduling_errors: VecDeque<TxSchedulingError>,

    // Capability & offload flags.
    local_ip_mtu: u32,
    rx_checksum: bool,
    rx_ipv4_checksum: bool,
    tx_checksum: bool,
    tx_ipv4_checksum: bool,
    rx_lro: bool,
    tcp_segmentation: bool,
    max_lso_bytes: usize,
    rx_timestamp_clock: Option<ClockDescriptor>,
    tx_timestamp_clock: Option<ClockDescriptor>,
    tx_scheduling_clock: Option<ClockDescriptor>,
    rss_toeplitz_key: Option<Box<[u8]>>,
    last_rx_rss_hash: Option<u32>,
    tx_copybreak: usize,
    in_place_tx: bool,
    rx_nombuf_sink: Option<Arc<AtomicU64>>,

    #[cfg(feature = "rx-poll-window")]
    poll_window: Cell<ntcp_io::RxPollWindow>,
    #[cfg(feature = "rx-poll-window")]
    previous_poll_ns: Cell<Option<u64>>,
}

impl Mlx5 {
    /// Construct an [`Mlx5`] packet I/O queue from initialized CQ, RX, SQ rings
    /// and pre-registered TX pools.
    pub fn new(
        rx_cq: CqRing,
        tx_cq: CqRing,
        rx: RxQueueKind,
        sq: SqRing,
        tx_chunks: Mlx5ChunkPool,
        tx_bounce: TxBouncePool,
        cfg: Mlx5Config,
    ) -> Self {
        let tx_scheduling_clock = if sq.wait_on_time_enabled() {
            cfg.tx_scheduling_clock
        } else {
            None
        };
        let rx_lro = cfg.rx_lro && rx.is_mprq();
        Self {
            rx_cq,
            tx_cq,
            rx,
            sq,
            tx_chunks,
            tx_bounce,
            rx_prefetch: [None; RX_BURST_MAX],
            rx_next: 0,
            rx_count: 0,
            pending_rx_err: None,
            fast_path_rx: [None; RX_BURST_MAX],
            fast_path_rx_count: 0,
            pending_tx_timestamps: VecDeque::new(),
            active_tx_timestamps: 0,
            ready_tx_timestamps: VecDeque::new(),
            tx_scheduling_errors: VecDeque::new(),
            local_ip_mtu: cfg.local_ip_mtu.max(68),
            rx_checksum: cfg.rx_checksum,
            rx_ipv4_checksum: cfg.rx_ipv4_checksum,
            tx_checksum: cfg.tx_checksum,
            tx_ipv4_checksum: cfg.tx_ipv4_checksum,
            rx_lro,
            tcp_segmentation: cfg.tcp_segmentation,
            max_lso_bytes: cfg.max_lso_bytes.min(MAX_PACKET_LEN),
            rx_timestamp_clock: cfg.rx_timestamp_clock,
            tx_timestamp_clock: cfg.tx_timestamp_clock,
            tx_scheduling_clock,
            rss_toeplitz_key: cfg.rss_toeplitz_key,
            last_rx_rss_hash: None,
            tx_copybreak: cfg.tx_copybreak,
            in_place_tx: cfg.in_place_tx,
            rx_nombuf_sink: cfg.rx_nombuf_sink,
            #[cfg(feature = "rx-poll-window")]
            poll_window: Cell::new(ntcp_io::RxPollWindow::default()),
            #[cfg(feature = "rx-poll-window")]
            previous_poll_ns: Cell::new(None),
        }
    }

    /// Queue-local TX ring/bounce shortages (pure in-memory load, no lock/syscall).
    #[inline]
    pub fn tx_nombuf(&self) -> u64 {
        self.sq.stats.tx_nombuf
    }

    /// Cumulative TX queue statistics (doorbells, eMPW, LSO, inline, SGE, bounce).
    #[inline]
    pub fn tx_queue_stats(&self) -> &TxQueueStats {
        &self.sq.stats
    }

    /// Cumulative RX queue statistics (packets, bytes, compressed CQEs, LRO, etc.).
    #[inline]
    pub fn rx_queue_stats(&self) -> &RxQueueStats {
        self.rx.stats()
    }

    #[inline]
    pub fn rx_cq(&self) -> &CqRing {
        &self.rx_cq
    }

    #[inline]
    pub fn rx_cq_mut(&mut self) -> &mut CqRing {
        &mut self.rx_cq
    }

    #[inline]
    pub fn tx_cq(&self) -> &CqRing {
        &self.tx_cq
    }

    #[inline]
    pub fn tx_cq_mut(&mut self) -> &mut CqRing {
        &mut self.tx_cq
    }

    #[inline]
    pub fn rx(&self) -> &RxQueueKind {
        &self.rx
    }

    #[inline]
    pub fn rx_mut(&mut self) -> &mut RxQueueKind {
        &mut self.rx
    }

    #[inline]
    pub fn sq(&self) -> &SqRing {
        &self.sq
    }

    #[inline]
    pub fn sq_mut(&mut self) -> &mut SqRing {
        &mut self.sq
    }

    #[inline]
    pub fn tx_chunks(&self) -> &Mlx5ChunkPool {
        &self.tx_chunks
    }

    #[inline]
    pub fn tx_bounce(&self) -> &TxBouncePool {
        &self.tx_bounce
    }

    #[inline]
    pub fn rx_mode(&self) -> RxMode {
        self.rx.rx_mode()
    }

    #[inline]
    pub fn rx_lro(&self) -> bool {
        self.rx_lro
    }

    #[inline]
    pub fn rx_checksum(&self) -> bool {
        self.rx_checksum
    }

    #[inline]
    pub fn rx_ipv4_checksum(&self) -> bool {
        self.rx_ipv4_checksum
    }

    #[inline]
    pub fn tx_checksum(&self) -> bool {
        self.tx_checksum
    }

    #[inline]
    pub fn tx_ipv4_checksum(&self) -> bool {
        self.tx_ipv4_checksum
    }

    #[inline]
    pub fn tcp_segmentation(&self) -> bool {
        self.tcp_segmentation
    }

    #[inline]
    pub fn in_place_tx(&self) -> bool {
        self.in_place_tx && self.sq.empw_enabled()
    }

    /// Enable or disable zero-copy in-place fast-path TX staging (useful for
    /// A/B benchmarking against copy-staged).
    #[inline]
    pub fn set_in_place_tx(&mut self, enabled: bool) {
        self.in_place_tx = enabled;
    }

    #[inline]
    pub fn tx_copybreak(&self) -> usize {
        self.tx_copybreak
    }

    #[inline]
    pub fn set_tx_copybreak(&mut self, bytes: usize) {
        self.tx_copybreak = bytes;
    }

    /// Refill posted RQ descriptors up to ring capacity.
    pub fn refill_rx(&mut self) -> usize {
        let missing = usize::from(self.rx.rq_size()).saturating_sub(self.rx.posted_count());
        if missing == 0 {
            return 0;
        }
        let prev_nombuf = self.rx.stats().rx_nombuf;
        let posted = self.rx.refill(missing);
        let new_nombuf = self.rx.stats().rx_nombuf;
        if new_nombuf > prev_nombuf
            && let Some(sink) = &self.rx_nombuf_sink
        {
            sink.fetch_add(new_nombuf - prev_nombuf, Ordering::Relaxed);
        }
        posted
    }

    /// Poll TX CQ completions, advance `tx_submissions_completed()`, release
    /// pinned TX buffers, and harvest hardware TX completion timestamps.
    pub fn poll_tx_completions(&mut self) -> io::Result<usize> {
        self.reclaim_tx_bounded(usize::MAX)
    }

    #[inline]
    fn maybe_refill_rx(&mut self, force_if_missing: bool) {
        let rq_size = usize::from(self.rx.rq_size());
        let missing = rq_size.saturating_sub(self.rx.posted_count());
        if missing == 0 {
            return;
        }
        let thresh = (rq_size / 4).clamp(1, RX_BURST_LEN);
        if force_if_missing || missing >= thresh {
            let _ = self.refill_rx();
        }
    }

    #[inline]
    fn completion_ptr(&self, comp: CompletedRx) -> *const u8 {
        match (&self.rx, comp) {
            (RxQueueKind::Regular(rq), CompletedRx::Regular(c)) => rq.completion_ptr(c),
            (RxQueueKind::Mprq(rq), CompletedRx::Mprq(c)) => rq.completion_ptr(c),
            _ => unreachable!("CompletedRx variant must match RxQueueKind"),
        }
    }

    /// # Safety
    /// `comp` must be an unpromoted, unreleased completion owned by `self`.
    #[inline]
    unsafe fn completion_bytes(&self, comp: CompletedRx) -> &[u8] {
        let ptr = self.completion_ptr(comp);
        let len = comp.len() as usize;
        // SAFETY: NIC DMA completed `len` bytes into this exclusively held slot/stride.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }

    #[inline]
    fn release_completion(&self, comp: CompletedRx) {
        release_rx_completion(&self.rx, comp);
    }

    /// # Safety
    /// `comp` must be an unpromoted, unreleased completion owned by `self`.
    #[inline]
    unsafe fn promote_completion(&self, comp: CompletedRx) -> RxFrame {
        match (&self.rx, comp) {
            // SAFETY: caller transfers exclusive ownership of `c`.
            (RxQueueKind::Regular(rq), CompletedRx::Regular(c)) => unsafe {
                rq.promote_to_frame(c)
            },
            // SAFETY: caller transfers exclusive ownership of `c`.
            (RxQueueKind::Mprq(rq), CompletedRx::Mprq(c)) => unsafe { rq.promote_to_frame(c) },
            _ => unreachable!("CompletedRx variant must match RxQueueKind"),
        }
    }

    #[inline]
    fn build_rx_metadata(&self, comp: CompletedRx) -> ReceivedPacket {
        let cqe = comp.cqe();
        let l4_checksum = if self.rx_checksum {
            cqe.l4_checksum()
        } else {
            RxChecksum::Unknown
        };
        let hardware = self.rx_timestamp_clock.map(|clock| PacketTimestamp {
            value: cqe.timestamp,
            source: TimestampSource::Hardware,
            point: TimestampPoint::DeviceReceive,
            clock,
        });
        let tcp_segment_size = if self.rx_lro {
            comp.tcp_segment_size()
        } else {
            None
        };
        ReceivedPacket {
            len: comp.len() as usize,
            timestamps: PacketTimestamps {
                software: None,
                hardware,
            },
            tcp_segment_size,
            l4_checksum,
        }
    }

    /// Poll RX CQ up to `limit` packets into `self.rx_prefetch`.
    fn refill_rx_prefetch(&mut self, limit: usize) -> io::Result<usize> {
        debug_assert_eq!(self.rx_next, self.rx_count);
        self.rx_next = 0;
        self.rx_count = 0;

        if let Some(err) = self.pending_rx_err.take() {
            return Err(err_cqe_to_io_error("rx", err));
        }

        let target = limit.min(RX_BURST_MAX);
        if target == 0 {
            return Ok(0);
        }

        #[cfg(feature = "rx-poll-window")]
        let poll_start_ns = monotonic_ns();

        let is_mprq = self.rx.is_mprq();
        let mut cqes_seen = 0usize;
        let mut count = 0usize;

        while count < target {
            let Some(res) = self.rx_cq.poll_rx(is_mprq) else {
                break;
            };
            cqes_seen += 1;
            match res {
                Ok(cqe_info) => match &mut self.rx {
                    RxQueueKind::Regular(rq) => {
                        let comp = rq.complete(cqe_info);
                        self.rx_prefetch[count] = Some(CompletedRx::Regular(comp));
                        count += 1;
                    }
                    RxQueueKind::Mprq(rq) => {
                        if let Some(comp) = rq.complete(cqe_info) {
                            self.rx_prefetch[count] = Some(CompletedRx::Mprq(comp));
                            count += 1;
                        }
                    }
                },
                Err(err) => {
                    self.rx.stats_mut().error_cqes += 1;
                    self.rx_cq.commit_dbr();
                    if count > 0 {
                        self.pending_rx_err = Some(err);
                        break;
                    }
                    return Err(err_cqe_to_io_error("rx", err));
                }
            }
        }

        #[cfg(feature = "rx-poll-window")]
        {
            let window = self.poll_window.get_mut();
            if let Some(previous) = self.previous_poll_ns.replace(Some(poll_start_ns)) {
                window.max_gap_ns = window
                    .max_gap_ns
                    .max(Some(poll_start_ns.saturating_sub(previous)));
            }
            window.full_bursts += u64::from(count == target);
        }

        if cqes_seen > 0 {
            self.rx_cq.commit_dbr();
        }
        // Replenish RQ WQEs promptly (and attempt recovery on empty polls if a
        // previous refill hit rx_nombuf and borrowed RxFrames have since returned).
        self.maybe_refill_rx(count == 0);
        self.rx_count = count;
        Ok(count)
    }

    #[inline]
    fn pop_prefetched(&mut self) -> io::Result<Option<CompletedRx>> {
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(RX_BURST_LEN)? == 0 {
            return Ok(None);
        }
        let comp = self.rx_prefetch[self.rx_next].take();
        self.rx_next += 1;
        Ok(comp)
    }

    fn reclaim_tx_bounded(&mut self, budget: usize) -> io::Result<usize> {
        let tx_ts_clock = self.tx_timestamp_clock;
        let pending = &mut self.pending_tx_timestamps;
        let active = &mut self.active_tx_timestamps;
        let ready = &mut self.ready_tx_timestamps;

        let res = self
            .sq
            .poll_completions_with(&mut self.tx_cq, budget, |wqe_bb, cqe| {
                while let Some(front) = pending.front() {
                    if front.wqe_bb != wqe_bb {
                        break;
                    }
                    let entry = pending.pop_front().unwrap();
                    if !entry.cancelled {
                        *active = active.saturating_sub(1);
                        if let Some(clock) = tx_ts_clock {
                            ready.push_back(TxTimestampCompletion {
                                cookie: entry.cookie,
                                timestamp: PacketTimestamp {
                                    value: cqe.timestamp,
                                    source: TimestampSource::Hardware,
                                    point: TimestampPoint::DeviceTransmit,
                                    clock,
                                },
                            });
                        }
                    }
                }
            });
        res.map_err(|err| err_cqe_to_io_error("tx", err))
    }

    #[inline]
    fn maybe_flush_stage_full(&mut self) {
        if self.sq.pending_packets() >= TX_STAGE_LEN {
            self.sq.flush_doorbell_ex(true);
        }
    }

    /// Flush staged TX WQEs and reclaim completed TX CQEs before retrying a
    /// `WouldBlock` submission, restoring `tx_nombuf` to `saved_nombuf` so
    /// recovered retries do not overcount and failed retries count once.
    ///
    /// Propagates any fatal hardware TX error CQE immediately instead of
    /// swallowing it.
    #[inline]
    fn flush_reclaim_for_tx_retry(&mut self, saved_nombuf: u64) -> Result<(), TransmitError> {
        self.sq.stats.tx_nombuf = saved_nombuf;
        if self.sq.pending_packets() > 0 {
            self.sq.flush_doorbell_ex(true);
        }
        self.reclaim_tx_bounded(usize::MAX)
            .map_err(TransmitError::Other)?;
        Ok(())
    }

    fn validate_tx_timestamp_request(
        &self,
        request: TxTimestampRequest,
    ) -> Result<(), TransmitError> {
        if !request.software && !request.hardware {
            return Err(TransmitError::InvalidInput);
        }
        if request.software || self.tx_timestamp_clock.is_none() {
            return Err(TransmitError::Unsupported);
        }
        Ok(())
    }

    fn ensure_tx_timestamp_capacity(&mut self) -> Result<bool, TransmitError> {
        if self.active_tx_timestamps + self.ready_tx_timestamps.len() < TX_TIMESTAMP_CAPACITY {
            return Ok(true);
        }
        self.reclaim_tx_bounded(TX_TIMESTAMP_CAPACITY)
            .map_err(TransmitError::Other)?;
        Ok(self.active_tx_timestamps + self.ready_tx_timestamps.len() < TX_TIMESTAMP_CAPACITY)
    }

    fn record_tx_timestamp(&mut self, cookie: u64) {
        self.pending_tx_timestamps.push_back(PendingTxTimestamp {
            wqe_bb: self.sq.last_wqe_start_bb(),
            cookie,
            cancelled: false,
        });
        self.active_tx_timestamps += 1;
    }

    /// Submit a contiguous frame using inline/eMPW when `<= tx_inline_max`,
    /// otherwise bouncing via `TxBouncePool` (or `Mlx5ChunkPool` for jumbo/large frames).
    fn submit_contiguous_bytes(
        &mut self,
        packet: &[u8],
        cs_flags: u8,
        when: Option<u64>,
        force_cqe: bool,
    ) -> Result<TxOutcome, TransmitError> {
        if packet.is_empty() || packet.len() > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }

        let saved_nombuf = self.sq.stats.tx_nombuf;
        for attempt in 0..2 {
            let outcome = if let Some(ts) = when {
                if packet.len() <= self.sq.tx_inline_max() {
                    self.sq
                        .post_scheduled_inline_signaled(ts, packet, &[], cs_flags, force_cqe)?
                } else {
                    self.post_large_contiguous(packet, cs_flags, Some(ts), force_cqe)?
                }
            } else if packet.len() <= self.sq.tx_inline_max() {
                if force_cqe {
                    self.sq.post_inline_signaled(packet, &[], cs_flags, true)
                } else {
                    self.sq.post_empw_inline(packet, &[], cs_flags)
                }
            } else {
                self.post_large_contiguous(packet, cs_flags, None, force_cqe)?
            };

            match outcome {
                TxOutcome::WouldBlock if attempt == 0 => {
                    self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                }
                other => {
                    if other == TxOutcome::Submitted {
                        self.maybe_flush_stage_full();
                    }
                    return Ok(other);
                }
            }
        }
        Ok(TxOutcome::WouldBlock)
    }

    /// Bounce a contiguous packet exceeding `tx_inline_max` into `TxBouncePool`
    /// or `Mlx5ChunkPool` (for packets larger than `tx_bounce.buf_size()`).
    fn post_large_contiguous(
        &mut self,
        packet: &[u8],
        cs_flags: u8,
        when: Option<u64>,
        force_cqe: bool,
    ) -> Result<TxOutcome, TransmitError> {
        let min_inl = self.sq.min_inline_mode().min_inline_bytes().max(18);
        let hdr_len = min_inl.min(packet.len()).min(MAX_SGE_ETH_INLINE_HDR);
        let header = &packet[..hdr_len];
        let payload = &packet[hdr_len..];

        if payload.len() <= self.tx_bounce.buf_size() {
            if let Some(ts) = when {
                if payload.is_empty() {
                    return self.sq.post_scheduled_sge_signaled(
                        ts,
                        header,
                        &[],
                        TxRetentions::new(),
                        cs_flags,
                        force_cqe,
                    );
                }
                let Some((addr, lkey, len, lease)) = self.tx_bounce.copy_in(payload) else {
                    self.sq.stats.tx_nombuf += 1;
                    return Ok(TxOutcome::WouldBlock);
                };
                let mut ret = TxRetentions::new();
                ret.push(TxRetention::Bounce(lease));
                return self.sq.post_scheduled_sge_signaled(
                    ts,
                    header,
                    &[(addr, lkey, len)],
                    ret,
                    cs_flags,
                    force_cqe,
                );
            }
            return Ok(self.sq.post_bounce_signaled(
                header,
                payload,
                &self.tx_bounce,
                cs_flags,
                force_cqe,
            ));
        }

        // Jumbo / oversized payload: copy into a pre-registered 64 KiB MR chunk.
        if payload.len() > self.tx_chunks.chunk_size() {
            return Err(TransmitError::InvalidInput);
        }
        let Some((addr, lkey, len, dma_ref)) = self.tx_chunks.copy_slices_in(&[payload]) else {
            self.sq.stats.tx_nombuf += 1;
            return Ok(TxOutcome::WouldBlock);
        };
        let mut ret = TxRetentions::new();
        ret.push(TxRetention::Chunk(dma_ref));
        if let Some(ts) = when {
            self.sq.post_scheduled_sge_signaled(
                ts,
                header,
                &[(addr, lkey, len)],
                ret,
                cs_flags,
                force_cqe,
            )
        } else {
            Ok(self
                .sq
                .post_sge_signaled(header, &[(addr, lkey, len)], ret, cs_flags, force_cqe))
        }
    }

    /// Build zero-copy SGEs from `TxPart::Chunk` slices owned by `self.tx_chunks`,
    /// coalescing contiguous slices from the same chunk into a single SGE.
    ///
    /// Returns `None` if any part is not backed by `self.tx_chunks` (e.g., a
    /// heap chunk or `TxPart::Shared`), or if the SGE count exceeds `max_sges`.
    fn try_build_zero_copy_sges(
        &self,
        parts: &[TxPart<'_>],
        max_sges: usize,
        out_sges: &mut [(u64, u32, u32); MAX_STACK_SGES],
    ) -> Option<(usize, TxRetentions)> {
        let cap = max_sges.min(MAX_STACK_SGES);
        let mut count = 0usize;
        let mut retentions = TxRetentions::new();

        for part in parts {
            if part.is_empty() {
                continue;
            }
            let TxPart::Chunk(slice) = part else {
                return None;
            };
            let offset = slice.offset();
            let len = slice.len();
            let (addr, lkey, dma_ref) = self
                .tx_chunks
                .retain_chunk_slice(slice.chunk(), offset, len)?;
            let byte_len = u32::try_from(len).ok()?;
            // Merge contiguous adjacent slices from the same chunk into 1 SGE.
            if count > 0 {
                let prev = &mut out_sges[count - 1];
                if prev.1 == lkey
                    && prev.0.checked_add(u64::from(prev.2)) == Some(addr)
                    && let Some(merged) = prev.2.checked_add(byte_len)
                {
                    prev.2 = merged;
                    // `prev` already retains a DMA ref on this chunk, so dropping
                    // the redundant `dma_ref` here is safe and saves a retention slot.
                    drop(dma_ref);
                    continue;
                }
            }
            if count >= cap {
                return None;
            }
            out_sges[count] = (addr, lkey, byte_len);
            count += 1;
            retentions.push(TxRetention::Chunk(dma_ref));
        }

        Some((count, retentions))
    }

    /// Copy `extra_hdr` + `parts` (skipping the first `skip_payload` bytes of
    /// `parts`) into either a `TxBouncePool` slot or an `Mlx5ChunkPool` slot,
    /// returning a single registered SGE + retention.
    fn copy_parts_to_registered_sge(
        &self,
        extra_hdr: &[u8],
        parts: &[TxPart<'_>],
        skip_payload: usize,
        payload_len: usize,
    ) -> Result<Option<RegisteredSgeLease>, TransmitError> {
        if payload_len == 0 {
            return Ok(None);
        }
        let mut slices_vec: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
        if !extra_hdr.is_empty() {
            slices_vec.push(extra_hdr);
        }
        let mut rem_skip = skip_payload;
        for part in parts {
            let b = part.bytes();
            if b.len() <= rem_skip {
                rem_skip -= b.len();
                continue;
            }
            let tail = &b[rem_skip..];
            rem_skip = 0;
            if !tail.is_empty() {
                slices_vec.push(tail);
            }
        }

        if payload_len <= self.tx_bounce.buf_size() {
            if slices_vec.len() == 1 {
                if let Some((addr, lkey, len, lease)) = self.tx_bounce.copy_in(slices_vec[0]) {
                    let mut ret = TxRetentions::new();
                    ret.push(TxRetention::Bounce(lease));
                    return Ok(Some(((addr, lkey, len), ret)));
                }
                return Ok(None);
            }
            let mut tmp = Vec::with_capacity(payload_len);
            for s in &slices_vec {
                tmp.extend_from_slice(s);
            }
            if let Some((addr, lkey, len, lease)) = self.tx_bounce.copy_in(&tmp) {
                let mut ret = TxRetentions::new();
                ret.push(TxRetention::Bounce(lease));
                return Ok(Some(((addr, lkey, len), ret)));
            }
            return Ok(None);
        }

        if payload_len > self.tx_chunks.chunk_size() {
            return Err(TransmitError::InvalidInput);
        }
        if let Some((addr, lkey, len, dma_ref)) = self.tx_chunks.copy_slices_in(&slices_vec) {
            let mut ret = TxRetentions::new();
            ret.push(TxRetention::Chunk(dma_ref));
            return Ok(Some(((addr, lkey, len), ret)));
        }
        Ok(None)
    }

    fn submit_lso_packet(
        &mut self,
        lso_hdr: &[u8],
        extra_hdr_payload: &[u8],
        parts: &[TxPart<'_>],
        payload_len: usize,
        mss: u16,
    ) -> Result<TxOutcome, TransmitError> {
        let cs_flags = MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM;
        let eth_ds = eth_seg_ds_count(lso_hdr.len());
        let max_sges = self.sq.max_wqe_ds().saturating_sub(1 + eth_ds);
        if max_sges == 0 {
            return Err(TransmitError::InvalidInput);
        }

        let saved_nombuf = self.sq.stats.tx_nombuf;
        for attempt in 0..2 {
            // Fast path: pure zero-copy MR SGEs directly from `Mlx5ChunkSource`!
            let mut sges = [(0u64, 0u32, 0u32); MAX_STACK_SGES];
            let outcome = if extra_hdr_payload.is_empty()
                && let Some((sge_cnt, retentions)) =
                    self.try_build_zero_copy_sges(parts, max_sges, &mut sges)
                && sge_cnt > 0
            {
                self.sq
                    .post_lso(lso_hdr, mss, &sges[..sge_cnt], retentions, cs_flags)?
            } else {
                // Bounce/copy aggregate payload into one pre-registered MR buffer.
                match self.copy_parts_to_registered_sge(extra_hdr_payload, parts, 0, payload_len)? {
                    Some((sge, retentions)) => {
                        self.sq.post_lso(lso_hdr, mss, &[sge], retentions, cs_flags)?
                    }
                    None => {
                        self.sq.stats.tx_nombuf += 1;
                        TxOutcome::WouldBlock
                    }
                }
            };

            match outcome {
                TxOutcome::WouldBlock if attempt == 0 => {
                    self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                }
                other => {
                    if other == TxOutcome::Submitted {
                        self.maybe_flush_stage_full();
                    }
                    return Ok(other);
                }
            }
        }
        Ok(TxOutcome::WouldBlock)
    }

    fn submit_non_lso_packet(
        &mut self,
        packet: &TxPacket<'_>,
        total_len: usize,
        cs_flags: u8,
        when: Option<u64>,
        force_cqe: bool,
    ) -> Result<TxOutcome, TransmitError> {
        // 1. Small packet fitting inline WQE limit -> eMPW / inline SEND!
        if total_len <= self.sq.tx_inline_max() {
            if packet.payload.is_empty() {
                return self.submit_contiguous_bytes(packet.header, cs_flags, when, force_cqe);
            }
            if packet.payload.len() == 1 {
                let pay = packet.payload[0].bytes();
                let saved_nombuf = self.sq.stats.tx_nombuf;
                for attempt in 0..2 {
                    let outcome = if let Some(ts) = when {
                        self.sq.post_scheduled_inline_signaled(
                            ts,
                            packet.header,
                            pay,
                            cs_flags,
                            force_cqe,
                        )?
                    } else if force_cqe {
                        self.sq.post_inline_signaled(packet.header, pay, cs_flags, true)
                    } else {
                        self.sq.post_empw_inline(packet.header, pay, cs_flags)
                    };
                    match outcome {
                        TxOutcome::WouldBlock if attempt == 0 => {
                            self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                        }
                        other => {
                            if other == TxOutcome::Submitted {
                                self.maybe_flush_stage_full();
                            }
                            return Ok(other);
                        }
                    }
                }
                return Ok(TxOutcome::WouldBlock);
            }
            // Multiple small parts fitting inline limit -> gather on stack (zero heap alloc).
            if total_len <= INLINE_GATHER_STACK_MAX {
                let mut stack_buf = [0u8; INLINE_GATHER_STACK_MAX];
                let mut off = packet.header.len();
                stack_buf[..off].copy_from_slice(packet.header);
                for part in packet.payload {
                    let b = part.bytes();
                    stack_buf[off..off + b.len()].copy_from_slice(b);
                    off += b.len();
                }
                return self.submit_contiguous_bytes(&stack_buf[..off], cs_flags, when, force_cqe);
            }
            let mut vec_buf = Vec::with_capacity(total_len);
            vec_buf.extend_from_slice(packet.header);
            for part in packet.payload {
                vec_buf.extend_from_slice(part.bytes());
            }
            return self.submit_contiguous_bytes(&vec_buf, cs_flags, when, force_cqe);
        }

        // 2. Larger packet: prefer zero-copy MR SGEs when payload parts come from
        //    `self.tx_chunks` and `packet.header` already satisfies `min_wqe_inline_mode`.
        let min_inl = self
            .sq
            .min_inline_mode()
            .min_inline_bytes()
            .max(18)
            .min(total_len);
        let payload_len = total_len - packet.header.len();
        if !packet.payload.is_empty()
            && packet.header.len() >= min_inl
            && packet.header.len() <= MAX_SGE_ETH_INLINE_HDR
        {
            let eth_ds = eth_seg_ds_count(packet.header.len());
            let max_sges = self.sq.max_wqe_ds().saturating_sub(1 + eth_ds);
            if max_sges > 0 {
                let mut sges = [(0u64, 0u32, 0u32); MAX_STACK_SGES];
                if let Some((sge_cnt, mut retentions)) =
                    self.try_build_zero_copy_sges(packet.payload, max_sges, &mut sges)
                    && sge_cnt > 0
                {
                    let saved_nombuf = self.sq.stats.tx_nombuf;
                    let mut sges_opt = Some((sge_cnt, std::mem::take(&mut retentions)));
                    for attempt in 0..2 {
                        let (cnt, rets) = sges_opt.take().unwrap();
                        let outcome = if let Some(ts) = when {
                            self.sq.post_scheduled_sge_signaled(
                                ts,
                                packet.header,
                                &sges[..cnt],
                                rets,
                                cs_flags,
                                force_cqe,
                            )?
                        } else {
                            self.sq.post_sge_signaled(
                                packet.header,
                                &sges[..cnt],
                                rets,
                                cs_flags,
                                force_cqe,
                            )
                        };
                        match outcome {
                            TxOutcome::WouldBlock if attempt == 0 => {
                                self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                                sges_opt = self.try_build_zero_copy_sges(
                                    packet.payload,
                                    max_sges,
                                    &mut sges,
                                );
                                if sges_opt.is_none() {
                                    self.sq.stats.tx_nombuf += 1;
                                    return Ok(TxOutcome::WouldBlock);
                                }
                            }
                            other => {
                                if other == TxOutcome::Submitted {
                                    self.maybe_flush_stage_full();
                                }
                                return Ok(other);
                            }
                        }
                    }
                    return Ok(TxOutcome::WouldBlock);
                }
            }
        }

        // 3. Fallback: ensure at least `min_inl` header bytes are inlined into
        //    `EthSeg` (gathering leading payload bytes if `packet.header` is
        //    shorter than `min_inl`) and bounce any remaining bytes via MR.
        let mut short_inl_buf = [0u8; 64];
        let (inline_hdr, extra_hdr, skip_payload): (&[u8], &[u8], usize) =
            if packet.header.len() < min_inl {
                let mut filled = packet.header.len();
                short_inl_buf[..filled].copy_from_slice(packet.header);
                for part in packet.payload {
                    if filled >= min_inl {
                        break;
                    }
                    let b = part.bytes();
                    let take = (min_inl - filled).min(b.len());
                    short_inl_buf[filled..filled + take].copy_from_slice(&b[..take]);
                    filled += take;
                }
                (&short_inl_buf[..filled], &[], filled - packet.header.len())
            } else {
                let inline_hdr_len = packet.header.len().min(MAX_SGE_ETH_INLINE_HDR);
                (
                    &packet.header[..inline_hdr_len],
                    &packet.header[inline_hdr_len..],
                    0,
                )
            };
        let sge_payload_len = extra_hdr.len() + (payload_len - skip_payload);

        let saved_nombuf = self.sq.stats.tx_nombuf;
        for attempt in 0..2 {
            let outcome = if sge_payload_len == 0 {
                if let Some(ts) = when {
                    self.sq.post_scheduled_sge_signaled(
                        ts,
                        inline_hdr,
                        &[],
                        TxRetentions::new(),
                        cs_flags,
                        force_cqe,
                    )?
                } else {
                    self.sq.post_sge_signaled(
                        inline_hdr,
                        &[],
                        TxRetentions::new(),
                        cs_flags,
                        force_cqe,
                    )
                }
            } else {
                match self.copy_parts_to_registered_sge(
                    extra_hdr,
                    packet.payload,
                    skip_payload,
                    sge_payload_len,
                )? {
                    Some((sge, rets)) => {
                        if let Some(ts) = when {
                            self.sq.post_scheduled_sge_signaled(
                                ts,
                                inline_hdr,
                                &[sge],
                                rets,
                                cs_flags,
                                force_cqe,
                            )?
                        } else {
                            self.sq.post_sge_signaled(
                                inline_hdr,
                                &[sge],
                                rets,
                                cs_flags,
                                force_cqe,
                            )
                        }
                    }
                    None => {
                        self.sq.stats.tx_nombuf += 1;
                        TxOutcome::WouldBlock
                    }
                }
            };

            match outcome {
                TxOutcome::WouldBlock if attempt == 0 => {
                    self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                }
                other => {
                    if other == TxOutcome::Submitted {
                        self.maybe_flush_stage_full();
                    }
                    return Ok(other);
                }
            }
        }
        Ok(TxOutcome::WouldBlock)
    }
}

impl Drop for Mlx5 {
    fn drop(&mut self) {
        // Release any unpromoted active burst slots cleanly.
        for slot in &mut self.fast_path_rx[..self.fast_path_rx_count] {
            if let Some(comp) = slot.take() {
                release_rx_completion(&self.rx, comp);
            }
        }
        self.fast_path_rx_count = 0;

        // Release any unconsumed prefetched RX completions cleanly.
        for slot in &mut self.rx_prefetch[self.rx_next..self.rx_count] {
            if let Some(comp) = slot.take() {
                release_rx_completion(&self.rx, comp);
            }
        }
        self.rx_next = 0;
        self.rx_count = 0;
    }
}

#[inline]
fn release_rx_completion(rx: &RxQueueKind, comp: CompletedRx) {
    match (rx, comp) {
        (RxQueueKind::Regular(rq), CompletedRx::Regular(c)) => rq.release_completion(c),
        (RxQueueKind::Mprq(rq), CompletedRx::Mprq(c)) => rq.release_completion(c),
        _ => unreachable!("CompletedRx variant must match RxQueueKind"),
    }
}

impl PacketIo for Mlx5 {
    #[inline]
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }

    #[inline]
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        Ok(Some(self.local_ip_mtu))
    }

    #[inline]
    fn max_packet_len(&self) -> Option<usize> {
        Some(MAX_PACKET_LEN)
    }

    #[inline]
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        // Raw `Mlx5` has no DevX `q_counter` for hardware `rx_missed` drops;
        // return `Unsupported` rather than fabricating `rx_missed: 0`.
        // Queue-local software counters remain available via `tx_nombuf()`,
        // `rx_queue_stats()`, and `tx_queue_stats()`.
        Err(crate::unsupported_device_counters())
    }

    #[cfg(feature = "rx-poll-window")]
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        self.previous_poll_ns.set(None);
        let window = self.poll_window.get();
        self.poll_window.set(ntcp_io::RxPollWindow {
            max_gap_ns: None,
            ..window
        });
        Some(window)
    }

    #[inline]
    fn tx_completion(&self) -> TxCompletion {
        TxCompletion::Counter
    }

    #[inline]
    fn tx_submissions_completed(&self) -> u64 {
        self.sq.submissions_completed()
    }

    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        self.reclaim_tx_bounded(budget)
    }

    fn flush_transmit(&mut self) -> io::Result<usize> {
        // Signal the last WQE of each flushed burst so idle queues promptly
        // advance `tx_submissions_completed()` and release pinned buffers.
        let _ = self.sq.flush_doorbell_ex(true);
        Ok(0)
    }

    #[inline]
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        Box::new(self.tx_chunks.source())
    }

    #[inline]
    fn tcp_checksum_offload(&self) -> bool {
        self.tx_checksum
    }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        if !self.tcp_segmentation {
            return None;
        }
        Some(TcpSegmentationCapabilities {
            max_aggregate_len: self.max_lso_bytes.min(MAX_PACKET_LEN),
            max_segments: 64,
            // 63 repeated headers of max Ethernet+IPv6+60B TCP = 114 bytes.
            max_wire_bytes: MAX_PACKET_LEN + 63 * 114,
            local_ip_mtu: self.local_ip_mtu,
            // ConnectX hardware keeps PSH and FIN only on the last emitted segment.
            allow_psh: true,
            allow_cwr: false,
        })
    }

    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        TimestampCapabilities {
            rx_software: false,
            rx_hardware: self.rx_timestamp_clock.is_some(),
            tx_software: false,
            tx_hardware: self.tx_timestamp_clock.is_some(),
            tx_completion_capacity: if self.tx_timestamp_clock.is_some() {
                TX_TIMESTAMP_CAPACITY
            } else {
                0
            },
        }
    }

    fn tx_scheduling_capabilities(&self) -> Option<TxSchedulingCapabilities> {
        self.tx_scheduling_clock.map(|clock| TxSchedulingCapabilities {
            clock,
            hardware: true,
        })
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.receive_with_metadata(out)
            .map(|opt| opt.map(|meta| meta.len))
    }

    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(comp) = self.pop_prefetched()? else {
            return Ok(None);
        };
        let len = comp.len() as usize;
        if out.len() < len {
            self.release_completion(comp);
            self.maybe_refill_rx(false);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive buffer shorter than packet",
            ));
        }
        // SAFETY: `comp` is exclusively owned by us until `release_completion`.
        let src = unsafe { self.completion_bytes(comp) };
        out[..len].copy_from_slice(src);
        self.last_rx_rss_hash = comp.cqe().rss_hash_opt();
        let meta = self.build_rx_metadata(comp);
        self.release_completion(comp);
        self.maybe_refill_rx(false);
        Ok(Some(meta))
    }

    fn receive_frame(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
    ) -> io::Result<Option<ReceivedPacket>> {
        let mut metadata = ReceivedPacket::default();
        self.receive_frame_into(scratch, frame, &mut metadata)
            .map(|received| received.then_some(metadata))
    }

    fn receive_frame_into(
        &mut self,
        _scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> io::Result<bool> {
        let Some(comp) = self.pop_prefetched()? else {
            return Ok(false);
        };
        self.last_rx_rss_hash = comp.cqe().rss_hash_opt();
        let meta = self.build_rx_metadata(comp);
        // SAFETY: `comp` is exclusively owned by us and transferred into `RxFrame`.
        let rx_frame = unsafe { self.promote_completion(comp) };
        self.maybe_refill_rx(false);
        *frame = Some(rx_frame);
        *metadata = meta;
        Ok(true)
    }

    fn consume_unannotated_frame(
        &mut self,
        consume: impl FnOnce(&[u8], RxChecksum) -> bool,
    ) -> BorrowedFrame {
        self.consume_unannotated_frame_with_rss(|bytes, checksum, _| consume(bytes, checksum))
    }

    fn consume_unannotated_frame_with_rss(
        &mut self,
        consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool,
    ) -> BorrowedFrame {
        if self.rx_timestamp_clock.is_some() {
            return BorrowedFrame::Deferred;
        }
        if self.rx_next == self.rx_count {
            match self.refill_rx_prefetch(RX_BURST_LEN) {
                Ok(0) => return BorrowedFrame::Empty,
                Ok(_) => {}
                Err(_) => return BorrowedFrame::Deferred,
            }
        }
        let Some(comp) = self.rx_prefetch[self.rx_next] else {
            return BorrowedFrame::Empty;
        };
        if self.rx_lro && comp.tcp_segment_size().is_some() {
            return BorrowedFrame::Deferred;
        }
        let cqe = comp.cqe();
        let checksum = if self.rx_checksum {
            match cqe.l4_checksum() {
                RxChecksum::Good => RxChecksum::Good,
                RxChecksum::Unknown => RxChecksum::Unknown,
                RxChecksum::Bad => return BorrowedFrame::Deferred,
            }
        } else {
            RxChecksum::Unknown
        };
        let rss_hash = cqe.rss_hash_opt();
        // SAFETY: `comp` is exclusively owned in `self.rx_prefetch[self.rx_next]`
        // and remains valid for the duration of `consume`.
        let bytes = unsafe { self.completion_bytes(comp) };
        if !consume(bytes, checksum, rss_hash) {
            return BorrowedFrame::Deferred;
        }
        let comp = self.rx_prefetch[self.rx_next].take().unwrap();
        self.rx_next += 1;
        self.last_rx_rss_hash = rss_hash;
        self.release_completion(comp);
        self.maybe_refill_rx(false);
        BorrowedFrame::Consumed
    }

    #[inline]
    fn last_rx_rss_hash(&self) -> Option<u32> {
        self.last_rx_rss_hash
    }

    #[inline]
    fn rx_rss_toeplitz_key(&self) -> Option<&[u8]> {
        self.rss_toeplitz_key.as_deref()
    }

    #[inline]
    fn rx_lro_enabled(&self) -> bool {
        self.rx_lro
    }

    #[inline]
    fn rx_frame_budget(&self) -> Option<usize> {
        Some(self.rx.rx_frame_budget())
    }

    #[inline]
    fn rx_frames_outstanding(&self) -> Option<usize> {
        Some(self.rx.rx_frames_outstanding())
    }

    #[inline]
    fn rx_frame_truesize(&self) -> Option<u32> {
        Some(self.rx.rx_frame_truesize())
    }

    #[inline]
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        if max < 2 || self.rx_timestamp_clock.is_some() {
            return Some(1);
        }
        if self.rx_next == self.rx_count {
            match self.refill_rx_prefetch(RX_BURST_LEN) {
                Ok(0) => return None,
                Ok(_) => {}
                Err(_) => return Some(1),
            }
        }
        let avail = (self.rx_count - self.rx_next).min(max);
        if avail < 2 {
            return Some(1);
        }
        let first = self.rx_prefetch[self.rx_next]?;
        let second = self.rx_prefetch[self.rx_next + 1]?;
        if !self.completions_same_tcp_flow(first, second) {
            return Some(1);
        }
        let mut run = 2usize;
        while run < avail {
            let Some(next) = self.rx_prefetch[self.rx_next + run] else {
                break;
            };
            if !self.completions_same_tcp_flow(first, next) {
                break;
            }
            run += 1;
        }
        Some(run)
    }

    #[inline]
    fn fast_path_burst_supported(&self) -> bool {
        self.rx_timestamp_clock.is_none()
    }

    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        if self.fast_path_rx_count != 0 {
            self.release_rx_burst(self.fast_path_rx_count);
        }
        if self.rx_timestamp_clock.is_some() {
            return Ok(0);
        }
        let cap = out.len().min(RX_BURST_MAX);
        if cap == 0 {
            return Ok(0);
        }
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(cap)? == 0 {
            return Ok(0);
        }
        let take = (self.rx_count - self.rx_next).min(cap);
        for (i, dst) in out.iter_mut().take(take).enumerate() {
            let comp = self.rx_prefetch[self.rx_next + i].take().unwrap();
            let is_lro = self.rx_lro && comp.tcp_segment_size().is_some();
            // Hardware LRO aggregates or >64 KiB frames must route directly to
            // `promote_rx_slot_with_metadata` in O(1) via a null-data sentinel
            // (matching `ntcp-io-dpdk`), avoiding SW L4 checksum scanning of
            // coalesced payloads and preserving `tcp_segment_size`.
            *dst = match (!is_lro)
                .then(|| u16::try_from(comp.len()).ok())
                .flatten()
            {
                Some(len) => {
                    let cqe = comp.cqe();
                    RxBurstSlot {
                        data: self.completion_ptr(comp),
                        len,
                        l3_good: self.rx_ipv4_checksum && cqe.l3_ok,
                        l4_good: self.rx_checksum && cqe.l4_checksum() == RxChecksum::Good,
                        slot_token: i as u32,
                        rss_hash: cqe.rss_hash_opt().unwrap_or(0),
                        fdir_mark: cqe.flow_mark(),
                    }
                }
                None => RxBurstSlot {
                    data: std::ptr::null(),
                    len: 0,
                    l3_good: false,
                    l4_good: false,
                    slot_token: i as u32,
                    rss_hash: 0,
                    fdir_mark: 0,
                },
            };
            self.fast_path_rx[i] = Some(comp);
        }
        self.rx_next += take;
        self.fast_path_rx_count = take;
        Ok(take)
    }

    fn release_rx_burst(&mut self, count: usize) {
        debug_assert!(count <= self.fast_path_rx_count);
        if self.fast_path_rx_count == 0 {
            return;
        }
        for slot in &mut self.fast_path_rx[..self.fast_path_rx_count] {
            if let Some(comp) = slot.take() {
                release_rx_completion(&self.rx, comp);
            }
        }
        self.fast_path_rx_count = 0;
        self.maybe_refill_rx(false);
    }

    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        Ok(self
            .promote_rx_slot_with_metadata(slot_token)?
            .map(|(frame, _)| frame))
    }

    fn promote_rx_slot_with_metadata(
        &mut self,
        slot_token: u32,
    ) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        let idx = slot_token as usize;
        if idx >= self.fast_path_rx_count {
            return Ok(None);
        }
        let Some(comp) = self.fast_path_rx[idx].take() else {
            return Ok(None);
        };
        self.last_rx_rss_hash = comp.cqe().rss_hash_opt();
        let meta = self.build_rx_metadata(comp);
        // SAFETY: `comp` was removed from `self.fast_path_rx[idx]` so ownership
        // transfers exclusively into the returned `RxFrame`.
        let frame = unsafe { self.promote_completion(comp) };
        Ok(Some((frame, meta)))
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.submit_contiguous_bytes(packet, 0, None, false)
            .map_err(transmit_error_to_io)
    }

    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if !self.tx_checksum {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mlx5 TX TCP checksum offload disabled",
            ));
        }
        let _ = tcp_frame_l3(packet, packet.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "not an Ethernet TCP frame")
        })?;
        self.submit_contiguous_bytes(packet, MLX5_ETH_WQE_L4_CSUM, None, false)
            .map_err(transmit_error_to_io)
    }

    fn transmit_segmented(
        &mut self,
        packet: &[u8],
        request: TcpSegmentationRequest,
    ) -> Result<TxOutcome, TcpSegmentationError> {
        let caps = self
            .tcp_segmentation_capabilities()
            .ok_or(TcpSegmentationError::Unsupported)?;
        let (l3, l4) = validate_tso_header(packet, packet.len(), request.segment_payload_len, caps)?;
        let hdr_len = 14 + usize::from(l3) + usize::from(l4);
        let payload = &packet[hdr_len..];
        let lso_hdr = &packet[..hdr_len];
        self.submit_lso_packet(
            lso_hdr,
            payload,
            &[],
            payload.len(),
            request.segment_payload_len as u16,
        )
        .map_err(transmit_error_to_seg)
    }

    fn transmit_packet(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
    ) -> Result<TxOutcome, TransmitError> {
        let total_len = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let TransmitRequest {
            ipv4_checksum_offload,
            tcp_checksum_offload,
            segmentation,
            timestamp,
            when,
        } = request;

        if segmentation.is_some()
            && (timestamp.is_some() || when.is_some() || ipv4_checksum_offload)
        {
            return Err(TransmitError::Unsupported);
        }
        if (tcp_checksum_offload || ipv4_checksum_offload)
            && (timestamp.is_some() || when.is_some())
        {
            return Err(TransmitError::Unsupported);
        }

        if let Some(ts_req) = timestamp {
            self.validate_tx_timestamp_request(ts_req)?;
        }

        let when_ts = if let Some(w) = when {
            let sched_clock = self.tx_scheduling_clock.ok_or(TransmitError::Unsupported)?;
            if w.clock != sched_clock {
                return Err(TransmitError::InvalidInput);
            }
            Some(w.value)
        } else {
            None
        };

        if let Some(seg) = segmentation {
            let caps = self
                .tcp_segmentation_capabilities()
                .ok_or(TransmitError::Unsupported)?;
            if total_len == 0 || total_len > MAX_PACKET_LEN {
                return Err(TransmitError::InvalidInput);
            }
            let (l3, l4) =
                validate_tso_header(packet.header, total_len, seg.segment_payload_len, caps)?;
            let hdr_len = 14 + usize::from(l3) + usize::from(l4);
            let lso_hdr = &packet.header[..hdr_len];
            let extra_hdr = &packet.header[hdr_len..];
            let payload_len = total_len - hdr_len;
            return self.submit_lso_packet(
                lso_hdr,
                extra_hdr,
                packet.payload,
                payload_len,
                seg.segment_payload_len as u16,
            );
        }

        let mut cs_flags = 0u8;
        if tcp_checksum_offload || ipv4_checksum_offload {
            if ipv4_checksum_offload && !self.tx_ipv4_checksum {
                return Err(TransmitError::Unsupported);
            }
            if tcp_checksum_offload && !self.tx_checksum {
                return Err(TransmitError::Unsupported);
            }
            if total_len == 0 || total_len > MAX_PACKET_LEN {
                return Err(TransmitError::InvalidInput);
            }
            if tcp_checksum_offload {
                let _ = tcp_frame_l3(packet.header, total_len)
                    .ok_or(TransmitError::InvalidInput)?;
                if ipv4_checksum_offload
                    && (u16::from_be_bytes([packet.header[12], packet.header[13]]) != 0x0800
                        || (packet.header[14] >> 4) != 4)
                {
                    return Err(TransmitError::InvalidInput);
                }
            } else {
                let _ = ipv4_frame_l3(packet.header, total_len)
                    .ok_or(TransmitError::InvalidInput)?;
            }
            if ipv4_checksum_offload {
                cs_flags |= MLX5_ETH_WQE_L3_CSUM;
            }
            if tcp_checksum_offload {
                cs_flags |= MLX5_ETH_WQE_L4_CSUM;
            }
        } else if total_len == 0 || total_len > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }

        if timestamp.is_some() && !self.ensure_tx_timestamp_capacity()? {
            return Ok(TxOutcome::WouldBlock);
        }

        let force_cqe = timestamp.is_some();
        let outcome =
            self.submit_non_lso_packet(packet, total_len, cs_flags, when_ts, force_cqe)?;
        if outcome == TxOutcome::Submitted
            && let Some(ts_req) = timestamp
        {
            self.record_tx_timestamp(ts_req.cookie);
        }
        Ok(outcome)
    }

    fn transmit_with_timestamp(
        &mut self,
        packet: &[u8],
        request: TxTimestampRequest,
    ) -> io::Result<TxOutcome> {
        self.validate_tx_timestamp_request(request)
            .map_err(transmit_error_to_io)?;
        if packet.is_empty() || packet.len() > MAX_PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid packet length",
            ));
        }
        if !self
            .ensure_tx_timestamp_capacity()
            .map_err(transmit_error_to_io)?
        {
            return Ok(TxOutcome::WouldBlock);
        }
        let outcome = self
            .submit_contiguous_bytes(packet, 0, None, true)
            .map_err(transmit_error_to_io)?;
        if outcome == TxOutcome::Submitted {
            self.record_tx_timestamp(request.cookie);
        }
        Ok(outcome)
    }

    fn cancel_tx_timestamp(&mut self, cookie: u64) -> io::Result<bool> {
        if self.tx_timestamp_clock.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TX timestamps unsupported",
            ));
        }
        if let Some(pos) = self
            .ready_tx_timestamps
            .iter()
            .position(|c| c.cookie == cookie)
        {
            self.ready_tx_timestamps.remove(pos);
            return Ok(true);
        }
        if let Some(entry) = self
            .pending_tx_timestamps
            .iter_mut()
            .find(|e| !e.cancelled && e.cookie == cookie)
        {
            entry.cancelled = true;
            self.active_tx_timestamps = self.active_tx_timestamps.saturating_sub(1);
            return Ok(true);
        }
        Ok(false)
    }

    fn poll_tx_timestamp(&mut self) -> io::Result<Option<TxTimestampCompletion>> {
        if self.tx_timestamp_clock.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TX timestamps unsupported",
            ));
        }
        if let Some(done) = self.ready_tx_timestamps.pop_front() {
            return Ok(Some(done));
        }
        let _ = self.reclaim_tx_bounded(TX_TIMESTAMP_CAPACITY)?;
        Ok(self.ready_tx_timestamps.pop_front())
    }

    fn transmit_at(
        &mut self,
        packet: &[u8],
        when: TransmitTime,
        timestamp: Option<TxTimestampRequest>,
    ) -> io::Result<TxOutcome> {
        if let Some(req) = timestamp {
            self.validate_tx_timestamp_request(req)
                .map_err(transmit_error_to_io)?;
        }
        let sched_clock = self.tx_scheduling_clock.ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "mlx5 scheduled TX unsupported")
        })?;
        if when.clock != sched_clock {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mlx5 TX scheduling clock mismatch",
            ));
        }
        if packet.is_empty() || packet.len() > MAX_PACKET_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid packet length",
            ));
        }
        if timestamp.is_some()
            && !self
                .ensure_tx_timestamp_capacity()
                .map_err(transmit_error_to_io)?
        {
            return Ok(TxOutcome::WouldBlock);
        }
        let force_cqe = timestamp.is_some();
        let outcome = self
            .submit_contiguous_bytes(packet, 0, Some(when.value), force_cqe)
            .map_err(transmit_error_to_io)?;
        if outcome == TxOutcome::Submitted
            && let Some(req) = timestamp
        {
            self.record_tx_timestamp(req.cookie);
        }
        Ok(outcome)
    }

    fn poll_tx_scheduling_error(&mut self) -> io::Result<Option<TxSchedulingError>> {
        if self.tx_scheduling_clock.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "mlx5 scheduled TX unsupported",
            ));
        }
        Ok(self.tx_scheduling_errors.pop_front())
    }

    #[inline]
    fn fast_path_in_place_tx_supported(&self) -> bool {
        self.in_place_tx && self.sq.empw_enabled()
    }

    #[inline]
    fn transmit_fast_path_in_place_staged(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        if flags.ipv4_checksum_offload && !self.tx_ipv4_checksum {
            return Err(TransmitError::Unsupported);
        }
        if flags.tcp_checksum_offload && !self.tx_checksum {
            return Err(TransmitError::Unsupported);
        }
        if len == 0 || len > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }
        if (flags.ipv4_checksum_offload || flags.tcp_checksum_offload) && len < 54 {
            return Err(TransmitError::InvalidInput);
        }
        if !self.in_place_tx || !self.sq.empw_enabled() || len > self.sq.tx_inline_max() {
            return Err(TransmitError::Unsupported);
        }

        let cs_flags = (if flags.ipv4_checksum_offload {
            MLX5_ETH_WQE_L3_CSUM
        } else {
            0
        }) | (if flags.tcp_checksum_offload {
            MLX5_ETH_WQE_L4_CSUM
        } else {
            0
        });

        let saved_nombuf = self.sq.stats.tx_nombuf;
        let mut write = Some(write);
        for attempt in 0..2 {
            let outcome = match self.sq.try_reserve_empw_inline_mut(len, cs_flags) {
                Ok(mut res) => {
                    if let Some(f) = write.take() {
                        f(res.as_mut_slice());
                    }
                    res.commit();
                    Ok(TxOutcome::Submitted)
                }
                Err(EmpwReserveError::Unsupported) => Err(TransmitError::Unsupported),
                Err(EmpwReserveError::WouldBlock) => Ok(TxOutcome::WouldBlock),
            };
            match outcome {
                Ok(TxOutcome::Submitted) => {
                    self.maybe_flush_stage_full();
                    return Ok(TxOutcome::Submitted);
                }
                Err(err) => return Err(err),
                Ok(TxOutcome::WouldBlock) if attempt == 0 => {
                    self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                }
                Ok(other) => return Ok(other),
            }
        }
        Ok(TxOutcome::WouldBlock)
    }

    #[inline]
    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> Result<TxOutcome, TransmitError> {
        if flags.ipv4_checksum_offload && !self.tx_ipv4_checksum {
            return Err(TransmitError::Unsupported);
        }
        if flags.tcp_checksum_offload && !self.tx_checksum {
            return Err(TransmitError::Unsupported);
        }
        let total = header
            .len()
            .checked_add(payload.len())
            .ok_or(TransmitError::InvalidInput)?;
        if total == 0 {
            return Err(TransmitError::InvalidInput);
        }
        if total > MAX_PACKET_LEN {
            return Err(TransmitError::Unsupported);
        }
        if (flags.ipv4_checksum_offload || flags.tcp_checksum_offload)
            && (header.len() < 54
                || header[12] != 0x08
                || header[13] != 0x00
                || header[14] != 0x45
                || header[23] != 6)
        {
            return Err(TransmitError::InvalidInput);
        }

        let cs_flags = (if flags.ipv4_checksum_offload {
            MLX5_ETH_WQE_L3_CSUM
        } else {
            0
        }) | (if flags.tcp_checksum_offload {
            MLX5_ETH_WQE_L4_CSUM
        } else {
            0
        });

        let saved_nombuf = self.sq.stats.tx_nombuf;
        if total <= self.sq.tx_inline_max() {
            for attempt in 0..2 {
                match self.sq.post_empw_inline(header, payload, cs_flags) {
                    TxOutcome::WouldBlock if attempt == 0 => {
                        self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                    }
                    other => {
                        if other == TxOutcome::Submitted {
                            self.maybe_flush_stage_full();
                        }
                        return Ok(other);
                    }
                }
            }
            return Ok(TxOutcome::WouldBlock);
        }

        let min_inl = self
            .sq
            .min_inline_mode()
            .min_inline_bytes()
            .max(18)
            .min(total);
        // Ensure `EthSeg` always carries at least `min_inl` header bytes even if
        // `header` is shorter than `min_inl` (e.g., 14 B Eth header with L2=18 B).
        let mut short_inl_buf = [0u8; 64];
        let (inl_hdr, rem_hdr, tail_payload): (&[u8], &[u8], &[u8]) = if header.len() < min_inl {
            let need = min_inl - header.len();
            short_inl_buf[..header.len()].copy_from_slice(header);
            short_inl_buf[header.len()..min_inl].copy_from_slice(&payload[..need]);
            (&short_inl_buf[..min_inl], &[], &payload[need..])
        } else {
            let inl_hdr_len = header.len().min(MAX_SGE_ETH_INLINE_HDR);
            (&header[..inl_hdr_len], &header[inl_hdr_len..], payload)
        };

        for attempt in 0..2 {
            let outcome = if rem_hdr.is_empty() && tail_payload.len() <= self.tx_bounce.buf_size() {
                self.sq
                    .post_bounce(inl_hdr, tail_payload, &self.tx_bounce, cs_flags)
            } else if rem_hdr.is_empty() && tail_payload.is_empty() {
                self.sq
                    .post_sge(inl_hdr, &[], TxRetentions::new(), cs_flags)
            } else if rem_hdr.len() + tail_payload.len() <= self.tx_bounce.buf_size() {
                let mut tmp = Vec::with_capacity(rem_hdr.len() + tail_payload.len());
                tmp.extend_from_slice(rem_hdr);
                tmp.extend_from_slice(tail_payload);
                self.sq
                    .post_bounce(inl_hdr, &tmp, &self.tx_bounce, cs_flags)
            } else if let Some((addr, lkey, len, dma_ref)) =
                self.tx_chunks.copy_slices_in(&[rem_hdr, tail_payload])
            {
                let mut ret = TxRetentions::new();
                ret.push(TxRetention::Chunk(dma_ref));
                self.sq
                    .post_sge(inl_hdr, &[(addr, lkey, len)], ret, cs_flags)
            } else {
                self.sq.stats.tx_nombuf += 1;
                TxOutcome::WouldBlock
            };

            match outcome {
                TxOutcome::WouldBlock if attempt == 0 => {
                    self.flush_reclaim_for_tx_retry(saved_nombuf)?;
                }
                other => {
                    if other == TxOutcome::Submitted {
                        self.maybe_flush_stage_full();
                    }
                    return Ok(other);
                }
            }
        }
        Ok(TxOutcome::WouldBlock)
    }

    #[inline]
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        let _ = self.sq.flush_doorbell_ex(true);
        Ok(0)
    }
}

impl Mlx5 {
    fn completions_same_tcp_flow(&self, a: CompletedRx, b: CompletedRx) -> bool {
        if self.rx_lro && (a.tcp_segment_size().is_some() || b.tcp_segment_size().is_some()) {
            return false;
        }
        let ca = a.cqe();
        let cb = b.cqe();
        // Fast rejection on hardware FLOW_TAG mark or RSS hash before touching packet bytes.
        let ma = ca.flow_mark();
        let mb = cb.flow_mark();
        if ma != 0 && mb != 0 && ma != mb {
            return false;
        }
        if let (Some(ha), Some(hb)) = (ca.rss_hash_opt(), cb.rss_hash_opt())
            && ha != hb
        {
            return false;
        }
        let la = a.len() as usize;
        let lb = b.len() as usize;
        if la < 54 || lb < 54 {
            return false;
        }
        // SAFETY: both `a` and `b` live in `self.rx_prefetch` and hold DMA-completed bytes.
        let (fa, fb) = unsafe { (self.completion_bytes(a), self.completion_bytes(b)) };
        let eth = [fa[12], fa[13]];
        if eth != [fb[12], fb[13]] {
            return false;
        }
        if eth == [0x08, 0x00] {
            fa[14] == 0x45
                && fb[14] == 0x45
                && fa[23] == 6
                && fb[23] == 6
                && fa[34..38] == fb[34..38]
                && fa[26..34] == fb[26..34]
        } else if eth == [0x86, 0xdd] {
            la >= 74
                && lb >= 74
                && fa[20] == 6
                && fb[20] == 6
                && fa[54..58] == fb[54..58]
                && fa[22..54] == fb[22..54]
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Header & TSO Validation Helpers (matching `ntcp-io-dpdk` contract)
// ---------------------------------------------------------------------------

fn ipv4_frame_l3(header: &[u8], total_len: usize) -> Option<u16> {
    let ip = header.get(14..)?;
    if u16::from_be_bytes([header[12], header[13]]) != 0x0800 || (*ip.first()? >> 4) != 4 {
        return None;
    }
    let l3 = u16::from(ip[0] & 0x0f) * 4;
    (l3 >= 20 && ip.len() >= usize::from(l3) && total_len >= 14 + usize::from(l3)).then_some(l3)
}

fn tcp_frame_l3(header: &[u8], total_len: usize) -> Option<u16> {
    let ip = header.get(14..)?;
    let l3 = match (
        u16::from_be_bytes([header[12], header[13]]),
        ip.first()? >> 4,
    ) {
        (0x0800, 4) if *ip.get(9)? == 6 => u16::from(ip[0] & 0x0f) * 4,
        (0x86dd, 6) if *ip.get(6)? == 6 => 40,
        _ => return None,
    };
    (l3 >= 20
        && ip.len() >= usize::from(l3) + 20
        && total_len >= 14 + usize::from(l3) + 20)
        .then_some(l3)
}

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

pub(crate) fn validate_tso_header(
    p: &[u8],
    total_len: usize,
    mss: usize,
    caps: TcpSegmentationCapabilities,
) -> Result<(u16, u16), TcpSegmentationError> {
    if total_len > caps.max_aggregate_len
        || total_len < 54
        || p.len() < 54
        || p.len() > total_len
        || mss == 0
        || mss > usize::from(u16::MAX)
    {
        return Err(TcpSegmentationError::InvalidInput);
    }
    let word = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]);
    let l3 = match word(12) {
        0x0800 => {
            if p[14] != 0x45 || p[23] != 6 || (word(20) & !0x4000) != 0 || (p[15] & 3) != 0 {
                return Err(TcpSegmentationError::Unsupported);
            }
            if usize::from(word(16)) != total_len - 14 || word(24) != 0 {
                return Err(TcpSegmentationError::InvalidInput);
            }
            20usize
        }
        0x86dd => {
            if total_len < 74 || p.len() < 74 {
                return Err(TcpSegmentationError::InvalidInput);
            }
            if (p[14] >> 4) != 6 || p[20] != 6 || (p[15] & 0x30) != 0 {
                return Err(TcpSegmentationError::Unsupported);
            }
            if usize::from(word(18)) != total_len - 54 {
                return Err(TcpSegmentationError::InvalidInput);
            }
            40usize
        }
        _ => return Err(TcpSegmentationError::Unsupported),
    };
    let tcp = 14 + l3;
    let l4 = usize::from(p[tcp + 12] >> 4) * 4;
    if l4 < 20 || tcp + l4 > p.len() || tcp + l4 >= total_len || word(tcp + 16) != 0 {
        return Err(TcpSegmentationError::InvalidInput);
    }
    let flags = p[tcp + 13];
    let allowed = TCP_ACK | if caps.allow_psh { TCP_PSH | TCP_FIN } else { 0 };
    if (p[tcp + 12] & 0x0f) != 0
        || (flags & TCP_ACK) == 0
        || (flags & !allowed) != 0
        || word(tcp + 18) != 0
    {
        return Err(TcpSegmentationError::Unsupported);
    }
    validate_tso_tcp_options(&p[tcp + 20..tcp + l4])?;
    let headers = tcp + l4;
    let payload = total_len - headers;
    let count = payload.div_ceil(mss);
    let wire = count.checked_sub(1).and_then(|full| {
        full.checked_mul((headers + mss).max(60))
            .and_then(|bytes| bytes.checked_add((headers + payload - full * mss).max(60)))
    });
    if payload == 0
        || count > caps.max_segments
        || wire.is_none_or(|w| w > caps.max_wire_bytes)
        || l3 + l4 + mss.min(payload) > caps.local_ip_mtu as usize
    {
        return Err(TcpSegmentationError::InvalidInput);
    }
    Ok((l3 as u16, l4 as u16))
}

fn validate_tso_tcp_options(mut o: &[u8]) -> Result<(), TcpSegmentationError> {
    while let [kind, rest @ ..] = o {
        o = match (kind, rest) {
            (0, _) => return Ok(()),
            (1, _) => rest,
            // TCP-MD5 (19) and TCP-AO (29) authenticate per-segment payloads.
            (19 | 29, _) => return Err(TcpSegmentationError::Unsupported),
            (_, [len, ..]) if (2..=o.len()).contains(&usize::from(*len)) => {
                &o[usize::from(*len)..]
            }
            _ => return Err(TcpSegmentationError::InvalidInput),
        };
    }
    Ok(())
}

fn transmit_error_to_io(err: TransmitError) -> io::Error {
    match err {
        TransmitError::Unsupported => {
            io::Error::new(io::ErrorKind::Unsupported, "mlx5 transmit unsupported")
        }
        TransmitError::InvalidInput => {
            io::Error::new(io::ErrorKind::InvalidInput, "mlx5 invalid transmit input")
        }
        TransmitError::Other(e) => e,
    }
}

fn transmit_error_to_seg(err: TransmitError) -> TcpSegmentationError {
    match err {
        TransmitError::Unsupported => TcpSegmentationError::Unsupported,
        TransmitError::InvalidInput => TcpSegmentationError::InvalidInput,
        TransmitError::Other(e) => TcpSegmentationError::Other(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cqe::{build_rx_cqe, build_tx_cqe, cqe64_ptr_at},
        mem::{AlignedRegion, HugepagePolicy},
        prm::{CqeSize, MiniCqeResFormat},
        ring::{RegularRxPool, SqConfig},
        wqe::{DS_SIZE, WQEBB_SIZE},
    };
    use ntcp_io::{ClockDomain, TimestampUnit};
    use std::ptr;

    struct TestRings {
        _rx_cq_buf: AlignedRegion,
        _rx_cq_dbr: AlignedRegion,
        _tx_cq_buf: AlignedRegion,
        _tx_cq_dbr: AlignedRegion,
        _rq_buf: AlignedRegion,
        _rq_dbr: AlignedRegion,
        _sq_buf: AlignedRegion,
        _sq_dbr: AlignedRegion,
        _bf_buf: AlignedRegion,
        rx_cq_ptr: *mut u8,
        tx_cq_ptr: *mut u8,
    }

    fn make_test_mlx5(cfg: Mlx5Config, wait_on_time: bool) -> (Mlx5, TestRings) {
        let rx_cq_buf = AlignedRegion::allocate_ring(64 * 64, HugepagePolicy::RegularOnly).unwrap();
        let rx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let tx_cq_buf = AlignedRegion::allocate_ring(64 * 64, HugepagePolicy::RegularOnly).unwrap();
        let tx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let rq_buf = AlignedRegion::allocate_ring(32 * DS_SIZE, HugepagePolicy::RegularOnly).unwrap();
        let rq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let sq_buf =
            AlignedRegion::allocate_ring(64 * WQEBB_SIZE, HugepagePolicy::RegularOnly).unwrap();
        let sq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let bf_buf = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();

        let rx_cq_ptr = rx_cq_buf.as_mut_ptr();
        let tx_cq_ptr = tx_cq_buf.as_mut_ptr();

        let rx_cq = unsafe {
            CqRing::new(
                rx_cq_buf.as_mut_ptr(),
                rx_cq_dbr.as_mut_ptr().cast(),
                6,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let tx_cq = unsafe {
            CqRing::new(
                tx_cq_buf.as_mut_ptr(),
                tx_cq_dbr.as_mut_ptr().cast(),
                6,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let rx_pool = RegularRxPool::new(128, 2048, 0x1111, HugepagePolicy::RegularOnly).unwrap();
        let mut rq = unsafe {
            RegularRqRing::new(
                rq_buf.as_mut_ptr(),
                rq_dbr.as_mut_ptr().cast(),
                32,
                rx_pool,
            )
        };
        rq.refill(32);

        let sq = unsafe {
            SqRing::new(
                sq_buf.as_mut_ptr(),
                sq_dbr.as_mut_ptr().cast(),
                bf_buf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x55,
                    sq_wqebbs: 64,
                    wait_on_time_enabled: wait_on_time,
                    ..Default::default()
                },
            )
        };
        let tx_chunks =
            Mlx5ChunkPool::new(8, 64 * 1024, 0x2222, HugepagePolicy::RegularOnly).unwrap();
        let tx_bounce = TxBouncePool::new(16, 2048, 0x3333, HugepagePolicy::RegularOnly).unwrap();

        let io = Mlx5::new(
            rx_cq,
            tx_cq,
            RxQueueKind::Regular(rq),
            sq,
            tx_chunks,
            tx_bounce,
            cfg,
        );
        let rings = TestRings {
            _rx_cq_buf: rx_cq_buf,
            _rx_cq_dbr: rx_cq_dbr,
            _tx_cq_buf: tx_cq_buf,
            _tx_cq_dbr: tx_cq_dbr,
            _rq_buf: rq_buf,
            _rq_dbr: rq_dbr,
            _sq_buf: sq_buf,
            _sq_dbr: sq_dbr,
            _bf_buf: bf_buf,
            rx_cq_ptr,
            tx_cq_ptr,
        };
        (io, rings)
    }

    #[test]
    fn mlx5_is_send_and_in_place_tx_declines_oversized_with_unsupported() {
        fn assert_send<T: Send>() {}
        assert_send::<Mlx5>();

        let (mut io, _rings) = make_test_mlx5(Mlx5Config::default(), false);
        assert!(io.fast_path_in_place_tx_supported());
        assert!(io.fast_path_burst_supported());
        assert_eq!(io.tx_completion(), TxCompletion::Counter);

        // Oversized (> tx_inline_max = 256) declines with Unsupported WITHOUT calling write!
        let err = io.transmit_fast_path_in_place_staged(
            512,
            FastPathTxFlags {
                ipv4_checksum_offload: true,
                tcp_checksum_offload: true,
            },
            |_| unreachable!("write must not run on Unsupported"),
        );
        assert!(matches!(err, Err(TransmitError::Unsupported)));
        assert_eq!(io.sq().submissions_posted(), 0);

        // In-bounds frame writes directly into SQ eMPW WQEBB!
        let mut called = false;
        let out = io
            .transmit_fast_path_in_place_staged(
                64,
                FastPathTxFlags {
                    ipv4_checksum_offload: true,
                    tcp_checksum_offload: true,
                },
                |dst| {
                    called = true;
                    assert_eq!(dst.len(), 64);
                    dst.fill(0x5a);
                },
            )
            .unwrap();
        assert_eq!(out, TxOutcome::Submitted);
        assert!(called);
        assert_eq!(io.tx_queue_stats().empw_packets, 1);
        assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
        assert_eq!(io.tx_queue_stats().doorbells, 1);
    }

    #[test]
    fn mlx5_tx_timestamps_cancel_and_wait_on_time_fail_closed() {
        let clock = ClockDescriptor {
            domain: ClockDomain::Device(1),
            unit: TimestampUnit::RawTicks { identity: 7 },
        };
        let cfg = Mlx5Config {
            rx_timestamp_clock: Some(clock),
            tx_timestamp_clock: Some(clock),
            tx_scheduling_clock: Some(clock),
            ..Default::default()
        };
        // ConnectX-5 (`wait_on_time = false`): scheduled TX must fail closed.
        let (mut io, rings) = make_test_mlx5(cfg, false);
        assert_eq!(io.tx_scheduling_capabilities(), None);
        assert_eq!(
            io.transmit_at(
                &[0u8; 64],
                TransmitTime { value: 1000, clock },
                None
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            io.poll_tx_scheduling_error().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );

        let ts_caps = io.timestamp_capabilities();
        assert!(ts_caps.rx_hardware);
        assert!(ts_caps.tx_hardware);
        assert_eq!(ts_caps.tx_completion_capacity, TX_TIMESTAMP_CAPACITY);

        // Submit two TX timestamped packets; cancel the first before completion.
        let req1 = TxTimestampRequest {
            cookie: 11,
            software: false,
            hardware: true,
        };
        let req2 = TxTimestampRequest {
            cookie: 22,
            software: false,
            hardware: true,
        };
        assert_eq!(
            io.transmit_with_timestamp(&[0xaa; 64], req1).unwrap(),
            TxOutcome::Submitted
        );
        let bb1 = io.sq().last_wqe_start_bb();
        assert_eq!(
            io.transmit_with_timestamp(&[0xbb; 64], req2).unwrap(),
            TxOutcome::Submitted
        );
        let bb2 = io.sq().last_wqe_start_bb();
        io.flush_transmit().unwrap();

        assert!(io.cancel_tx_timestamp(11).unwrap());
        assert!(!io.cancel_tx_timestamp(11).unwrap());

        // Hardware completes both WQEs with distinct timestamps.
        unsafe {
            ptr::write_volatile(
                cqe64_ptr_at(rings.tx_cq_ptr, 0, CqeSize::Bytes64),
                build_tx_cqe(0, bb1, 0x55, 1111),
            );
            ptr::write_volatile(
                cqe64_ptr_at(rings.tx_cq_ptr, 1, CqeSize::Bytes64),
                build_tx_cqe(0, bb2, 0x55, 2222),
            );
        }

        // First cookie was cancelled -> discarded; only cookie 22 surfaces!
        let done = io.poll_tx_timestamp().unwrap().unwrap();
        assert_eq!(done.cookie, 22);
        assert_eq!(done.timestamp.value, 2222);
        assert_eq!(done.timestamp.point, TimestampPoint::DeviceTransmit);
        assert_eq!(done.timestamp.clock, clock);
        assert_eq!(io.poll_tx_timestamp().unwrap(), None);
        assert_eq!(io.tx_submissions_completed(), 2);

        // With hardware RX timestamps enabled, fast-path burst mode is disabled
        // (matching `ntcp-io-dpdk`), and RX timestamps surface through `receive_with_metadata`.
        assert!(!io.fast_path_burst_supported());
        if let RxQueueKind::Regular(rq) = io.rx_mut() {
            let (slot, _) = rq.posted_wqe_at(0);
            unsafe { rq.pool_mut().slot_bytes_mut(slot, 64).fill(0xcc) };
        }
        unsafe {
            ptr::write_volatile(
                cqe64_ptr_at(rings.rx_cq_ptr, 0, CqeSize::Bytes64),
                build_rx_cqe(0, 0, 64, true, true, 0xdead_beef, 0x1234, 9999),
            );
        }
        let mut slots = [RxBurstSlot::default(); 4];
        assert_eq!(io.receive_rx_burst(&mut slots).unwrap(), 0);
        let mut out = [0u8; 128];
        let meta = io.receive_with_metadata(&mut out).unwrap().unwrap();
        assert_eq!(&out[..meta.len], &[0xcc; 64]);
        assert_eq!(meta.timestamps.hardware.unwrap().value, 9999);
        assert_eq!(meta.l4_checksum, RxChecksum::Good);
        assert_eq!(io.last_rx_rss_hash(), Some(0xdead_beef));
    }

    #[test]
    fn fast_path_burst_emits_null_sentinel_for_mprq_lro_and_populates_normal_slots() {
        use crate::{
            cqe::{Cqe64, MLX5_CQE_L2_OK, MLX5_CQE_L3_OK, MLX5_CQE_L4_OK, MLX5_CQE_RESP_SEND},
            ring::{MPRQ_WQE_SIZE, MprqPool},
        };

        let rx_cq_buf = AlignedRegion::allocate_ring(64 * 64, HugepagePolicy::RegularOnly).unwrap();
        let rx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let tx_cq_buf = AlignedRegion::allocate_ring(64 * 64, HugepagePolicy::RegularOnly).unwrap();
        let tx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let rq_buf =
            AlignedRegion::allocate_ring(8 * MPRQ_WQE_SIZE, HugepagePolicy::RegularOnly).unwrap();
        let rq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let sq_buf =
            AlignedRegion::allocate_ring(32 * WQEBB_SIZE, HugepagePolicy::RegularOnly).unwrap();
        let sq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let bf_buf = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();

        let rx_cq = unsafe {
            CqRing::new(
                rx_cq_buf.as_mut_ptr(),
                rx_cq_dbr.as_mut_ptr().cast(),
                6,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let tx_cq = unsafe {
            CqRing::new(
                tx_cq_buf.as_mut_ptr(),
                tx_cq_dbr.as_mut_ptr().cast(),
                6,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let pool = MprqPool::new(16, 8, 5, 0x1111, HugepagePolicy::RegularOnly).unwrap();
        let mut mprq =
            unsafe { MprqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), 8, false, pool) };
        assert_eq!(mprq.refill(8), 8);
        let sq = unsafe {
            SqRing::new(
                sq_buf.as_mut_ptr(),
                sq_dbr.as_mut_ptr().cast(),
                bf_buf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x20,
                    sq_wqebbs: 32,
                    ..Default::default()
                },
            )
        };
        let tx_chunks =
            Mlx5ChunkPool::new(4, 16 * 1024, 0x2222, HugepagePolicy::RegularOnly).unwrap();
        let tx_bounce = TxBouncePool::new(8, 2048, 0x3333, HugepagePolicy::RegularOnly).unwrap();
        let cfg = Mlx5Config {
            rx_lro: true,
            rx_timestamp_clock: None,
            ..Default::default()
        };
        let mut io = Mlx5::new(
            rx_cq,
            tx_cq,
            RxQueueKind::Mprq(mprq),
            sq,
            tx_chunks,
            tx_bounce,
            cfg,
        );
        assert!(io.fast_path_burst_supported());

        // Populate slot 0 (normal TCP frame) and slot 1 (2-segment HW LRO frame).
        let (chunk0, _) = match io.rx() {
            RxQueueKind::Mprq(rq) => rq.posted_wqe_at(0),
            _ => unreachable!(),
        };
        if let RxQueueKind::Mprq(rq) = io.rx_mut() {
            let p0 = unsafe { rq.pool_mut().chunk_slice_mut(chunk0, 0, 64) };
            p0.fill(0x55);
            let p1 = unsafe { rq.pool_mut().chunk_slice_mut(chunk0, 256, 54 + 2000) };
            p1.fill(0x77);
            p1[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            p1[14] = 0x45;
            p1[14 + 9] = 6;
            p1[34 + 12] = 0x50;
        }
        let normal_cqe = Cqe64 {
            wqe_id: 0u16.to_be(),
            wqe_counter: 0u16.to_be(),
            byte_cnt: ((1u32 << 16) | 64u32).to_be(),
            hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK,
            l4_l3_hdr_type: (2 << 2) | (4 << 4),
            rss_hash_result: 0xdead_beefu32.to_be(),
            rss_hash_type: 0x44,
            sop_drop_qpn: 0x1234u32.to_be(),
            op_own: MLX5_CQE_RESP_SEND << 4,
            ..Default::default()
        };
        let lro_cqe = Cqe64 {
            wqe_id: 0u16.to_be(),
            wqe_counter: 1u16.to_be(),
            byte_cnt: ((9u32 << 16) | (54 + 2000) as u32).to_be(),
            srqn_lro_num_seg: (2u32 << 24).to_be(),
            lro_min_ttl: 64,
            lro_tcp_win: 65535u16.to_be(),
            lro_ack_seq_num: 1000u32.to_be(),
            hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK,
            l4_l3_hdr_type: (2 << 2) | (4 << 4),
            rss_hash_result: 0x1111_2222u32.to_be(),
            rss_hash_type: 0x44,
            op_own: MLX5_CQE_RESP_SEND << 4,
            ..Default::default()
        };
        unsafe {
            ptr::write_volatile(cqe64_ptr_at(rx_cq_buf.as_mut_ptr(), 0, CqeSize::Bytes64), normal_cqe);
            ptr::write_volatile(cqe64_ptr_at(rx_cq_buf.as_mut_ptr(), 1, CqeSize::Bytes64), lro_cqe);
        }

        let mut slots = [RxBurstSlot::default(); 4];
        assert_eq!(io.receive_rx_burst(&mut slots).unwrap(), 2);
        // Slot 0: normal fast-path slot with valid pointer, rss_hash, fdir_mark, checksum flags.
        assert!(!slots[0].data.is_null());
        assert_eq!(slots[0].len, 64);
        assert!(slots[0].l3_good && slots[0].l4_good);
        assert_eq!(slots[0].rss_hash, 0xdead_beef);
        assert_eq!(slots[0].fdir_mark, 0x1234);

        // Slot 1: LRO sentinel -> null data, len 0, promotes with `tcp_segment_size` preserved!
        assert!(slots[1].data.is_null());
        assert_eq!(slots[1].len, 0);
        assert!(!slots[1].l3_good && !slots[1].l4_good);
        assert_eq!(slots[1].rss_hash, 0);
        assert_eq!(slots[1].fdir_mark, 0);
        let (lro_frame, lro_meta) = io
            .promote_rx_slot_with_metadata(slots[1].slot_token)
            .unwrap()
            .unwrap();
        assert_eq!(lro_frame.len(), 54 + 2000);
        assert_eq!(lro_meta.tcp_segment_size, std::num::NonZeroU16::new(1000));
        io.release_rx_burst(2);
    }

    #[test]
    fn short_header_satisfies_min_inline_mode_and_tx_retry_propagates_err_cqe_without_overcounting()
    {
        use crate::{
            cqe::{MLX5_CQE_REQ_ERR, build_err_cqe},
            prm::InlineMode,
            wqe::WqeEthSeg,
        };

        // 1. Short 14-byte Eth header with `InlineMode::Ip` (min_inl = 38 B) on both
        //    `transmit_packet` (chunk SGE) and `transmit_fast_path_copy_staged`.
        let rx_cq_buf = AlignedRegion::allocate_ring(64 * 64, HugepagePolicy::RegularOnly).unwrap();
        let rx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let tx_cq_buf = AlignedRegion::allocate_ring(64 * 64, HugepagePolicy::RegularOnly).unwrap();
        let tx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let rq_buf = AlignedRegion::allocate_ring(16 * DS_SIZE, HugepagePolicy::RegularOnly).unwrap();
        let rq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let sq_buf =
            AlignedRegion::allocate_ring(16 * WQEBB_SIZE, HugepagePolicy::RegularOnly).unwrap();
        let sq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let bf_buf = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();

        let rx_cq = unsafe {
            CqRing::new(
                rx_cq_buf.as_mut_ptr(),
                rx_cq_dbr.as_mut_ptr().cast(),
                6,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let tx_cq = unsafe {
            CqRing::new(
                tx_cq_buf.as_mut_ptr(),
                tx_cq_dbr.as_mut_ptr().cast(),
                6,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let rx_pool = RegularRxPool::new(32, 2048, 0x1111, HugepagePolicy::RegularOnly).unwrap();
        let mut rq =
            unsafe { RegularRqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), 16, rx_pool) };
        rq.refill(16);
        let sq = unsafe {
            SqRing::new(
                sq_buf.as_mut_ptr(),
                sq_dbr.as_mut_ptr().cast(),
                bf_buf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x30,
                    sq_wqebbs: 16,
                    min_inline_mode: InlineMode::Ip, // 38 B minimum!
                    tx_inline_max: 64,
                    empw_enabled: true,
                    tx_cqe_interval: 1,
                    ..Default::default()
                },
            )
        };
        let tx_chunks =
            Mlx5ChunkPool::new(4, 16 * 1024, 0x2222, HugepagePolicy::RegularOnly).unwrap();
        let tx_bounce = TxBouncePool::new(8, 2048, 0x3333, HugepagePolicy::RegularOnly).unwrap();
        let mut io = Mlx5::new(
            rx_cq,
            tx_cq,
            RxQueueKind::Regular(rq),
            sq,
            tx_chunks,
            tx_bounce,
            Mlx5Config::default(),
        );

        let short_hdr = [0x11u8; 14];
        let payload = vec![0x22u8; 200];
        let mut chunk_src = io.tx_chunk_source();
        let mut chunk = chunk_src.allocate().unwrap();
        chunk.append(&payload);
        let chunk_slice = ntcp_io::ChunkSlice::new(&chunk, 0..payload.len()).unwrap();
        let parts = [TxPart::Chunk(chunk_slice)];
        let pkt = TxPacket {
            header: &short_hdr,
            payload: &parts,
        };
        assert_eq!(
            io.transmit_packet(&pkt, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let bb0 = io.sq().last_wqe_start_bb();
        let mut eth_bytes = [0u8; 16];
        unsafe {
            ptr::copy_nonoverlapping(
                sq_buf.as_ptr().add((usize::from(bb0) & 15) * WQEBB_SIZE + 16),
                eth_bytes.as_mut_ptr(),
                16,
            );
        }
        assert!(
            WqeEthSeg::from_bytes(&eth_bytes).inline_hdr_sz() >= 38,
            "transmit_packet must gather >= min_inline_bytes (38 B) into EthSeg"
        );

        assert_eq!(
            io.transmit_fast_path_copy_staged(&short_hdr, &payload, FastPathTxFlags::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let bb1 = io.sq().last_wqe_start_bb();
        unsafe {
            ptr::copy_nonoverlapping(
                sq_buf.as_ptr().add((usize::from(bb1) & 15) * WQEBB_SIZE + 16),
                eth_bytes.as_mut_ptr(),
                16,
            );
        }
        assert!(
            WqeEthSeg::from_bytes(&eth_bytes).inline_hdr_sz() >= 38,
            "transmit_fast_path_copy_staged must gather >= min_inline_bytes (38 B) into EthSeg"
        );

        // 2. Fill the 16-WQEBB SQ ring until `WouldBlock`: failed retry counts +1 (not +2).
        let small = [0x33u8; 64];
        let mut last_bb = bb1;
        loop {
            match io.transmit(&small).unwrap() {
                TxOutcome::Submitted => last_bb = io.sq().last_wqe_start_bb(),
                TxOutcome::WouldBlock => break,
                TxOutcome::Rejected => panic!("unexpected Rejected"),
            }
        }
        assert_eq!(
            io.tx_nombuf(),
            1,
            "a single WouldBlock call must increment tx_nombuf exactly once"
        );

        // 3. Complete the SQ ring cleanly -> next transmit recovers via retry with ZERO tx_nombuf bump!
        unsafe {
            ptr::write_volatile(
                cqe64_ptr_at(tx_cq_buf.as_mut_ptr(), 0, CqeSize::Bytes64),
                build_tx_cqe(0, last_bb, 0x30, 5000),
            );
        }
        assert_eq!(io.transmit(&small).unwrap(), TxOutcome::Submitted);
        assert_eq!(
            io.tx_nombuf(),
            1,
            "recovered retry after reclaim must not increment tx_nombuf"
        );

        // 4. Fill SQ again, inject a hardware TX ERR CQE, and verify retry propagates Err!
        while io.transmit(&small).unwrap() == TxOutcome::Submitted {}
        unsafe {
            ptr::write_volatile(
                cqe64_ptr_at(tx_cq_buf.as_mut_ptr(), 1, CqeSize::Bytes64),
                build_err_cqe(0, MLX5_CQE_REQ_ERR, 0x05, 0x77, 0x30, 0),
            );
        }
        let err = io
            .transmit(&small)
            .expect_err("hardware TX error CQE during WouldBlock retry must propagate");
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn device_counters_returns_unsupported() {
        let (mut io, _rings) = make_test_mlx5(Mlx5Config::default(), false);
        assert_eq!(
            io.device_counters().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );

        // Even after a queue-local TX ring exhaustion (`tx_nombuf > 0`),
        // `device_counters()` must still return `Err(Unsupported)` rather than
        // fabricating `rx_missed: 0` without a wired DevX `q_counter`.
        let small = [0x44u8; 64];
        while io.transmit(&small).unwrap() == TxOutcome::Submitted {}
        assert_eq!(io.tx_nombuf(), 1);
        assert_eq!(
            io.device_counters().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
