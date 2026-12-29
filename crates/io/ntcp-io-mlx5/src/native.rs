//! Pure-Rust [`Mlx5`] `PacketIo` backend over ConnectX `CQ`/`RQ`/`MPRQ`/`SQ` rings,
//! pre-registered MR slabs, eMPW/in-place TX, hardware TSO/LRO, HW timestamps, and Wait-on-Time.

use crate::{
    DEFAULT_TX_COPYBREAK, MAX_PACKET_LEN, RxMode, RxQueueStats, TX_STAGE_LEN, TxQueueStats,
    cqe::{ErrCqeInfo, RxCqeInfo},
    ring::{
        CqRing, EmpwReserveError, Mlx5ChunkPool, MprqCompletion, MprqRing, RegularRqRing,
        RegularRxCompletion, SqRing, TxBouncePool, TxRetention, TxRetentions,
    },
    wqe::{MLX5_ETH_WQE_L3_CSUM, MLX5_ETH_WQE_L4_CSUM, eth_seg_ds_count},
};
#[cfg(feature = "rx-poll-window")]
use ntcp_io::monotonic_ns;
use ntcp_io::{
    BorrowedFrame, ClockDescriptor, DeviceCounters, FastPathTxFlags, PacketIo, PacketLayer,
    PacketTimestamp, PacketTimestamps, RX_BURST_MAX, ReceivedPacket, RxBurstSlot, RxChecksum,
    RxFrame, TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampPoint, TimestampSource, TransmitError, TransmitRequest,
    TransmitTime, TxChunkSource, TxCompletion, TxOutcome, TxPacket, TxPart,
    TxSchedulingCapabilities, TxSchedulingError, TxTimestampCompletion, TxTimestampRequest,
    frames_same_tcp_flow, ipv4_frame_l3, tcp_frame_l3, transmit_error_to_io, transmit_error_to_seg,
    validate_tso_header,
};
#[cfg(feature = "rx-poll-window")]
use std::cell::Cell;
use std::{
    collections::VecDeque,
    io,
    num::NonZeroU16,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

pub const RX_BURST_LEN: usize = 32;
pub const TX_TIMESTAMP_CAPACITY: usize = 64;
const MAX_SGE_ETH_INLINE_HDR: usize = 128;
const INLINE_GATHER_STACK_MAX: usize = 512;
const MAX_STACK_SGES: usize = 56;

type RegisteredSgeLease = ((u64, u32, u32), TxRetentions);

/// Dual-mode RX queue state machine owned by [`Mlx5`].
#[cfg_attr(not(any(feature = "native", test)), allow(dead_code))]
pub enum RxQueueKind {
    Regular(RegularRqRing),
    Mprq(MprqRing),
}

macro_rules! dispatch_rx {
    ($self:expr, $rq:ident => $expr:expr) => {
        match $self {
            Self::Regular($rq) => $expr,
            Self::Mprq($rq) => $expr,
        }
    };
}

impl RxQueueKind {
    #[inline] pub fn is_mprq(&self) -> bool { matches!(self, Self::Mprq(_)) }
    #[inline] pub fn stats(&self) -> &RxQueueStats { dispatch_rx!(self, rq => &rq.stats) }
    #[inline] pub fn stats_mut(&mut self) -> &mut RxQueueStats { dispatch_rx!(self, rq => &mut rq.stats) }
    #[inline] pub fn rq_size(&self) -> u16 { dispatch_rx!(self, rq => rq.rq_size()) }
    #[inline] pub fn posted_count(&self) -> usize { dispatch_rx!(self, rq => rq.posted_count()) }
    #[inline] pub fn refill(&mut self, max: usize) -> usize { dispatch_rx!(self, rq => rq.refill(max)) }
    #[inline] pub fn rx_frame_budget(&self) -> usize { dispatch_rx!(self, rq => rq.rx_frame_budget()) }
    #[inline] pub fn rx_frames_outstanding(&self) -> usize { dispatch_rx!(self, rq => rq.rx_frames_outstanding()) }
    #[inline] pub fn rx_frame_truesize(&self) -> u32 { dispatch_rx!(self, rq => rq.rx_frame_truesize()) }
    #[inline] pub fn rx_mode(&self) -> RxMode {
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
    #[inline] fn len(&self) -> u32 { match self { Self::Regular(c) => c.len, Self::Mprq(c) => c.len } }
    #[inline] fn cqe(&self) -> &RxCqeInfo { match self { Self::Regular(c) => &c.cqe, Self::Mprq(c) => &c.cqe } }
    #[inline] fn tcp_segment_size(&self) -> Option<NonZeroU16> { match self { Self::Regular(_) => None, Self::Mprq(c) => c.tcp_segment_size } }
}

/// Configuration knobs for constructing an [`Mlx5`] queue adapter.
#[derive(Clone, Debug)]
pub struct Mlx5Config {
    pub local_ip_mtu: u32,
    pub rx_checksum: bool,
    pub rx_ipv4_checksum: bool,
    pub tx_checksum: bool,
    pub tx_ipv4_checksum: bool,
    pub rx_lro: bool,
    pub tcp_segmentation: bool,
    pub max_lso_bytes: usize,
    pub rx_timestamp_clock: Option<ClockDescriptor>,
    pub tx_timestamp_clock: Option<ClockDescriptor>,
    pub tx_scheduling_clock: Option<ClockDescriptor>,
    pub rss_toeplitz_key: Option<Box<[u8]>>,
    pub tx_copybreak: usize,
    pub in_place_tx: bool,
    pub rx_nombuf_sink: Option<Arc<AtomicU64>>,
}

impl Default for Mlx5Config {
    fn default() -> Self {
        Self {
            local_ip_mtu: 1500, rx_checksum: true, rx_ipv4_checksum: true, tx_checksum: true,
            tx_ipv4_checksum: true, rx_lro: false, tcp_segmentation: false, max_lso_bytes: MAX_PACKET_LEN,
            rx_timestamp_clock: None, tx_timestamp_clock: None, tx_scheduling_clock: None,
            rss_toeplitz_key: None, tx_copybreak: DEFAULT_TX_COPYBREAK, in_place_tx: true, rx_nombuf_sink: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingTxTimestamp { wqe_bb: u16, cookie: u64, cancelled: bool }

fn err_cqe_to_io_error(dir: &str, e: ErrCqeInfo) -> io::Error {
    io::Error::other(format!("mlx5 {dir} error CQE: opcode={:#x}, syndrome={:#x}, vendor={:#x}, qpn={:#x}, wqe_counter={}", e.opcode, e.syndrome, e.vendor_err_synd, e.qpn, e.wqe_counter))
}

#[inline]
fn release_rx_completion(rx: &RxQueueKind, comp: CompletedRx) {
    match (rx, comp) {
        (RxQueueKind::Regular(rq), CompletedRx::Regular(c)) => rq.release_completion(c),
        (RxQueueKind::Mprq(rq), CompletedRx::Mprq(c)) => rq.release_completion(c),
        _ => unreachable!("CompletedRx variant must match RxQueueKind"),
    }
}

/// Pure-Rust ConnectX (`mlx5`) per-queue [`PacketIo`] engine.
pub struct Mlx5 {
    rx_cq: CqRing,
    tx_cq: CqRing,
    rx: RxQueueKind,
    sq: SqRing,
    tx_chunks: Mlx5ChunkPool,
    tx_bounce: TxBouncePool,

    rx_prefetch: [Option<CompletedRx>; RX_BURST_MAX],
    rx_next: usize,
    rx_count: usize,
    pending_rx_err: Option<ErrCqeInfo>,

    fast_path_rx: [Option<CompletedRx>; RX_BURST_MAX],
    fast_path_rx_count: usize,

    pending_tx_timestamps: VecDeque<PendingTxTimestamp>,
    active_tx_timestamps: usize,
    ready_tx_timestamps: VecDeque<TxTimestampCompletion>,
    tx_scheduling_errors: VecDeque<TxSchedulingError>,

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
    #[cfg(any(feature = "native", test))]
    pub(crate) fn new(
        rx_cq: CqRing,
        tx_cq: CqRing,
        rx: RxQueueKind,
        sq: SqRing,
        tx_chunks: Mlx5ChunkPool,
        tx_bounce: TxBouncePool,
        cfg: Mlx5Config,
    ) -> Self {
        let tx_scheduling_clock = sq.wait_on_time_enabled().then_some(cfg.tx_scheduling_clock).flatten();
        let rx_lro = cfg.rx_lro && rx.is_mprq();
        Self {
            rx_cq, tx_cq, rx, sq, tx_chunks, tx_bounce,
            rx_prefetch: [None; RX_BURST_MAX], rx_next: 0, rx_count: 0, pending_rx_err: None,
            fast_path_rx: [None; RX_BURST_MAX], fast_path_rx_count: 0,
            pending_tx_timestamps: VecDeque::new(), active_tx_timestamps: 0,
            ready_tx_timestamps: VecDeque::new(), tx_scheduling_errors: VecDeque::new(),
            local_ip_mtu: cfg.local_ip_mtu.max(68), rx_checksum: cfg.rx_checksum,
            rx_ipv4_checksum: cfg.rx_ipv4_checksum, tx_checksum: cfg.tx_checksum,
            tx_ipv4_checksum: cfg.tx_ipv4_checksum, rx_lro, tcp_segmentation: cfg.tcp_segmentation,
            max_lso_bytes: cfg.max_lso_bytes.min(MAX_PACKET_LEN),
            rx_timestamp_clock: cfg.rx_timestamp_clock, tx_timestamp_clock: cfg.tx_timestamp_clock,
            tx_scheduling_clock, rss_toeplitz_key: cfg.rss_toeplitz_key, last_rx_rss_hash: None,
            tx_copybreak: cfg.tx_copybreak, in_place_tx: cfg.in_place_tx, rx_nombuf_sink: cfg.rx_nombuf_sink,
            #[cfg(feature = "rx-poll-window")] poll_window: Cell::new(ntcp_io::RxPollWindow::default()),
            #[cfg(feature = "rx-poll-window")] previous_poll_ns: Cell::new(None),
        }
    }

    #[inline] pub fn tx_nombuf(&self) -> u64 { self.sq.stats.tx_nombuf }
    #[inline] pub fn tx_queue_stats(&self) -> &TxQueueStats { &self.sq.stats }
    #[inline] pub fn rx_queue_stats(&self) -> &RxQueueStats { self.rx.stats() }
    #[cfg(test)] #[inline] pub(crate) fn rx(&self) -> &RxQueueKind { &self.rx }
    #[cfg(test)] #[inline] pub(crate) fn rx_mut(&mut self) -> &mut RxQueueKind { &mut self.rx }
    #[cfg(test)] #[inline] pub(crate) fn sq(&self) -> &SqRing { &self.sq }
    #[inline] pub fn rx_mode(&self) -> RxMode { self.rx.rx_mode() }
    #[inline] pub fn rx_lro(&self) -> bool { self.rx_lro }
    #[inline] pub fn rx_checksum(&self) -> bool { self.rx_checksum }
    #[inline] pub fn rx_ipv4_checksum(&self) -> bool { self.rx_ipv4_checksum }
    #[inline] pub fn tx_checksum(&self) -> bool { self.tx_checksum }
    #[inline] pub fn tx_ipv4_checksum(&self) -> bool { self.tx_ipv4_checksum }
    #[inline] pub fn tcp_segmentation(&self) -> bool { self.tcp_segmentation }
    #[inline] pub fn in_place_tx(&self) -> bool { self.in_place_tx && self.sq.empw_enabled() }
    #[inline] pub fn set_in_place_tx(&mut self, enabled: bool) { self.in_place_tx = enabled; }
    #[inline] pub fn tx_copybreak(&self) -> usize { self.tx_copybreak }
    #[inline] pub fn set_tx_copybreak(&mut self, bytes: usize) { self.tx_copybreak = bytes; }
    pub fn poll_tx_completions(&mut self) -> io::Result<usize> { self.reclaim_tx_bounded(usize::MAX) }

    pub fn refill_rx(&mut self) -> usize {
        let missing = usize::from(self.rx.rq_size()).saturating_sub(self.rx.posted_count());
        if missing == 0 { return 0; }
        let prev = self.rx.stats().rx_nombuf;
        let posted = self.rx.refill(missing);
        let new = self.rx.stats().rx_nombuf;
        if new > prev && let Some(sink) = &self.rx_nombuf_sink {
            sink.fetch_add(new - prev, Ordering::Relaxed);
        }
        posted
    }

    #[inline]
    fn maybe_refill_rx(&mut self, force_if_missing: bool) {
        let rq_size = usize::from(self.rx.rq_size());
        let missing = rq_size.saturating_sub(self.rx.posted_count());
        if missing > 0 && (force_if_missing || missing >= (rq_size / 4).clamp(1, RX_BURST_LEN)) {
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

    #[inline]
    unsafe fn completion_bytes(&self, comp: CompletedRx) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.completion_ptr(comp), comp.len() as usize) }
    }

    #[inline]
    unsafe fn promote_completion(&self, comp: CompletedRx) -> RxFrame {
        match (&self.rx, comp) {
            (RxQueueKind::Regular(rq), CompletedRx::Regular(c)) => unsafe { rq.promote_to_frame(c) },
            (RxQueueKind::Mprq(rq), CompletedRx::Mprq(c)) => unsafe { rq.promote_to_frame(c) },
            _ => unreachable!("CompletedRx variant must match RxQueueKind"),
        }
    }

    #[inline]
    fn build_rx_metadata(&self, comp: CompletedRx) -> ReceivedPacket {
        let cqe = comp.cqe();
        ReceivedPacket {
            len: comp.len() as usize,
            timestamps: PacketTimestamps {
                software: None,
                hardware: self.rx_timestamp_clock.map(|clock| PacketTimestamp {
                    value: cqe.timestamp, source: TimestampSource::Hardware, point: TimestampPoint::DeviceReceive, clock,
                }),
            },
            tcp_segment_size: self.rx_lro.then(|| comp.tcp_segment_size()).flatten(),
            l4_checksum: if self.rx_checksum { cqe.l4_checksum() } else { RxChecksum::Unknown },
        }
    }

    fn refill_rx_prefetch_raw(&mut self, limit: usize) -> Result<usize, ErrCqeInfo> {
        debug_assert_eq!(self.rx_next, self.rx_count);
        (self.rx_next, self.rx_count) = (0, 0);
        if let Some(err) = self.pending_rx_err.take() { return Err(err); }
        let target = limit.min(RX_BURST_MAX);
        if target == 0 { return Ok(0); }

        #[cfg(feature = "rx-poll-window")]
        let poll_start_ns = monotonic_ns();

        let (is_mprq, mut cqes_seen, mut count) = (self.rx.is_mprq(), 0usize, 0usize);
        while count < target {
            let Some(res) = self.rx_cq.poll_rx(is_mprq) else { break; };
            cqes_seen += 1;
            match res {
                Ok(cqe) => match &mut self.rx {
                    RxQueueKind::Regular(rq) => {
                        self.rx_prefetch[count] = Some(CompletedRx::Regular(rq.complete(cqe)));
                        count += 1;
                    }
                    RxQueueKind::Mprq(rq) => if let Some(comp) = rq.complete(cqe) {
                        self.rx_prefetch[count] = Some(CompletedRx::Mprq(comp));
                        count += 1;
                    },
                },
                Err(err) => {
                    self.rx.stats_mut().error_cqes += 1;
                    self.rx_cq.commit_dbr();
                    if count > 0 { self.pending_rx_err = Some(err); break; }
                    return Err(err);
                }
            }
        }

        #[cfg(feature = "rx-poll-window")]
        {
            let w = self.poll_window.get_mut();
            if let Some(prev) = self.previous_poll_ns.replace(Some(poll_start_ns)) {
                w.max_gap_ns = w.max_gap_ns.max(Some(poll_start_ns.saturating_sub(prev)));
            }
            w.full_bursts += u64::from(count == target);
        }

        if cqes_seen > 0 { self.rx_cq.commit_dbr(); }
        self.maybe_refill_rx(count == 0);
        self.rx_count = count;
        Ok(count)
    }

    #[inline]
    fn refill_rx_prefetch(&mut self, limit: usize) -> io::Result<usize> {
        self.refill_rx_prefetch_raw(limit).map_err(|err| err_cqe_to_io_error("rx", err))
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
        let (tx_ts_clock, pending, active, ready) = (
            self.tx_timestamp_clock, &mut self.pending_tx_timestamps, &mut self.active_tx_timestamps, &mut self.ready_tx_timestamps,
        );
        self.sq.poll_completions_with(&mut self.tx_cq, budget, |wqe_bb, cqe| {
            while pending.front().is_some_and(|f| f.wqe_bb == wqe_bb) {
                let entry = pending.pop_front().unwrap();
                if !entry.cancelled {
                    *active = active.saturating_sub(1);
                    if let Some(clock) = tx_ts_clock {
                        ready.push_back(TxTimestampCompletion {
                            cookie: entry.cookie,
                            timestamp: PacketTimestamp { value: cqe.timestamp, source: TimestampSource::Hardware, point: TimestampPoint::DeviceTransmit, clock },
                        });
                    }
                }
            }
        }).map_err(|e| err_cqe_to_io_error("tx", e))
    }

    /// Submit a TX WQE with one flush+reclaim retry on `WouldBlock` without overcounting `tx_nombuf`.
    #[inline(always)]
    fn submit_with_retry<F>(&mut self, mut post: F) -> Result<TxOutcome, TransmitError>
    where
        F: FnMut(&mut Self) -> Result<TxOutcome, TransmitError>,
    {
        let saved_nombuf = self.sq.stats.tx_nombuf;
        for attempt in 0..2 {
            match post(self)? {
                TxOutcome::WouldBlock if attempt == 0 => {
                    self.sq.stats.tx_nombuf = saved_nombuf;
                    if self.sq.pending_packets() > 0 { self.sq.flush_doorbell_ex(true); }
                    self.reclaim_tx_bounded(usize::MAX).map_err(TransmitError::Other)?;
                }
                other => {
                    if other == TxOutcome::Submitted && self.sq.pending_packets() >= TX_STAGE_LEN {
                        self.sq.flush_doorbell_ex(true);
                    }
                    return Ok(other);
                }
            }
        }
        Ok(TxOutcome::WouldBlock)
    }

    #[inline]
    fn post_inline_opt(&mut self, when: Option<u64>, hdr: &[u8], pay: &[u8], cs_flags: u8, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        match when {
            Some(ts) => self.sq.post_scheduled_inline_signaled(ts, hdr, pay, cs_flags, force_cqe),
            None if force_cqe => Ok(self.sq.post_inline_signaled(hdr, pay, cs_flags, true)),
            None => Ok(self.sq.post_empw_inline(hdr, pay, cs_flags)),
        }
    }

    #[inline]
    fn post_sge_opt(&mut self, when: Option<u64>, hdr: &[u8], sges: &[(u64, u32, u32)], ret: TxRetentions, cs_flags: u8, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        match when {
            Some(ts) => self.sq.post_scheduled_sge_signaled(ts, hdr, sges, ret, cs_flags, force_cqe),
            None => Ok(self.sq.post_sge_signaled(hdr, sges, ret, cs_flags, force_cqe)),
        }
    }

    #[inline]
    fn fast_path_cs_flags(&self, flags: FastPathTxFlags) -> Result<u8, TransmitError> {
        if (flags.ipv4_checksum_offload && !self.tx_ipv4_checksum) || (flags.tcp_checksum_offload && !self.tx_checksum) {
            return Err(TransmitError::Unsupported);
        }
        Ok((if flags.ipv4_checksum_offload { MLX5_ETH_WQE_L3_CSUM } else { 0 })
            | (if flags.tcp_checksum_offload { MLX5_ETH_WQE_L4_CSUM } else { 0 }))
    }

    fn validate_tx_timestamp_request(&self, req: TxTimestampRequest) -> Result<(), TransmitError> {
        if !req.software && !req.hardware { return Err(TransmitError::InvalidInput); }
        if req.software || self.tx_timestamp_clock.is_none() { return Err(TransmitError::Unsupported); }
        Ok(())
    }

    fn ensure_tx_timestamp_capacity(&mut self) -> Result<bool, TransmitError> {
        if self.active_tx_timestamps + self.ready_tx_timestamps.len() < TX_TIMESTAMP_CAPACITY { return Ok(true); }
        self.reclaim_tx_bounded(TX_TIMESTAMP_CAPACITY).map_err(TransmitError::Other)?;
        Ok(self.active_tx_timestamps + self.ready_tx_timestamps.len() < TX_TIMESTAMP_CAPACITY)
    }

    fn record_tx_timestamp(&mut self, cookie: u64) {
        self.pending_tx_timestamps.push_back(PendingTxTimestamp { wqe_bb: self.sq.last_wqe_start_bb(), cookie, cancelled: false });
        self.active_tx_timestamps += 1;
    }

    fn submit_contiguous_bytes(&mut self, packet: &[u8], cs_flags: u8, when: Option<u64>, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        if packet.is_empty() || packet.len() > MAX_PACKET_LEN { return Err(TransmitError::InvalidInput); }
        self.submit_with_retry(|this| {
            if this.sq.can_inline(packet.len(), packet.len(), when.is_some(), force_cqe) {
                this.post_inline_opt(when, packet, &[], cs_flags, force_cqe)
            } else {
                this.post_large_contiguous(packet, cs_flags, when, force_cqe)
            }
        })
    }

    fn submit_contiguous_with_opts(
        &mut self,
        packet: &[u8],
        cs_flags: u8,
        when: Option<TransmitTime>,
        timestamp: Option<TxTimestampRequest>,
    ) -> Result<TxOutcome, TransmitError> {
        if let Some(req) = timestamp { self.validate_tx_timestamp_request(req)?; }
        let when_ts = match when {
            Some(w) => {
                let clock = self.tx_scheduling_clock.ok_or(TransmitError::Unsupported)?;
                if w.clock != clock { return Err(TransmitError::InvalidInput); }
                Some(w.value)
            }
            None => None,
        };
        if packet.is_empty() || packet.len() > MAX_PACKET_LEN { return Err(TransmitError::InvalidInput); }
        if timestamp.is_some() && !self.ensure_tx_timestamp_capacity()? { return Ok(TxOutcome::WouldBlock); }
        let out = self.submit_contiguous_bytes(packet, cs_flags, when_ts, timestamp.is_some())?;
        if out == TxOutcome::Submitted && let Some(req) = timestamp { self.record_tx_timestamp(req.cookie); }
        Ok(out)
    }

    fn post_large_contiguous(&mut self, packet: &[u8], cs_flags: u8, when: Option<u64>, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        let hdr_len = self.sq.min_inline_mode().min_inline_bytes().max(18).min(packet.len()).min(MAX_SGE_ETH_INLINE_HDR);
        let (header, payload) = (&packet[..hdr_len], &packet[hdr_len..]);
        if payload.len() <= self.tx_bounce.buf_size() {
            if let Some(ts) = when {
                if payload.is_empty() {
                    return self.sq.post_scheduled_sge_signaled(ts, header, &[], TxRetentions::new(), cs_flags, force_cqe);
                }
                if !self.sq.has_room_to_copy(hdr_len, true) { return Ok(TxOutcome::WouldBlock); }
                let Some((addr, lkey, len, lease)) = self.tx_bounce.copy_in(payload) else {
                    self.sq.stats.tx_nombuf += 1;
                    return Ok(TxOutcome::WouldBlock);
                };
                let mut ret = TxRetentions::new();
                ret.push(TxRetention::Bounce(lease));
                return self.sq.post_scheduled_sge_signaled(ts, header, &[(addr, lkey, len)], ret, cs_flags, force_cqe);
            }
            return Ok(self.sq.post_bounce_signaled(header, payload, &self.tx_bounce, cs_flags, force_cqe));
        }
        if payload.len() > self.tx_chunks.chunk_size() { return Err(TransmitError::InvalidInput); }
        if !self.sq.has_room_to_copy(hdr_len, when.is_some()) { return Ok(TxOutcome::WouldBlock); }
        let Some((addr, lkey, len, dma_ref)) = self.tx_chunks.copy_slices_in(&[payload]) else {
            self.sq.stats.tx_nombuf += 1;
            return Ok(TxOutcome::WouldBlock);
        };
        let mut ret = TxRetentions::new();
        ret.push(TxRetention::Chunk(dma_ref));
        self.post_sge_opt(when, header, &[(addr, lkey, len)], ret, cs_flags, force_cqe)
    }

    fn try_build_zero_copy_sges(&self, parts: &[TxPart<'_>], max_sges: usize, out_sges: &mut [(u64, u32, u32); MAX_STACK_SGES]) -> Option<(usize, TxRetentions)> {
        let (cap, mut count, mut retentions) = (max_sges.min(MAX_STACK_SGES), 0usize, TxRetentions::new());
        let mut held = None;
        for part in parts {
            if part.is_empty() { continue; }
            let TxPart::Chunk(slice) = part else { return None; };
            let (addr, lkey, dma_ref) = self.tx_chunks.retain_chunk_slice(slice.chunk(), slice.offset(), slice.len())?;
            let byte_len = u32::try_from(slice.len()).ok()?;
            let other_chunk = held.replace(slice.chunk().token()) != Some(slice.chunk().token());
            if count > 0 {
                let prev = &mut out_sges[count - 1];
                if prev.1 == lkey && prev.0.checked_add(u64::from(prev.2)) == Some(addr)
                    && let Some(merged) = prev.2.checked_add(byte_len)
                {
                    prev.2 = merged;
                    // The slab's next slot follows without a gap, but it's a chunk of its own.
                    if other_chunk { retentions.push(TxRetention::Chunk(dma_ref)); }
                    continue;
                }
            }
            if count >= cap { return None; }
            out_sges[count] = (addr, lkey, byte_len);
            count += 1;
            retentions.push(TxRetention::Chunk(dma_ref));
        }
        Some((count, retentions))
    }

    fn copy_parts_to_registered_sge(&self, extra_hdr: &[u8], parts: &[TxPart<'_>], skip_payload: usize, payload_len: usize) -> Result<Option<RegisteredSgeLease>, TransmitError> {
        if payload_len == 0 { return Ok(None); }
        let mut slices: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
        if !extra_hdr.is_empty() { slices.push(extra_hdr); }
        let mut rem_skip = skip_payload;
        for part in parts {
            let b = part.bytes();
            if b.len() <= rem_skip { rem_skip -= b.len(); continue; }
            let tail = &b[rem_skip..];
            rem_skip = 0;
            if !tail.is_empty() { slices.push(tail); }
        }
        if payload_len <= self.tx_bounce.buf_size() {
            let res = if slices.len() == 1 {
                self.tx_bounce.copy_in(slices[0])
            } else {
                self.tx_bounce.copy_slices_in(&slices)
            };
            return Ok(res.map(|(a, l, n, lease)| { let mut r = TxRetentions::new(); r.push(TxRetention::Bounce(lease)); ((a, l, n), r) }));
        }
        if payload_len > self.tx_chunks.chunk_size() { return Err(TransmitError::InvalidInput); }
        Ok(self.tx_chunks.copy_slices_in(&slices).map(|(a, l, n, d)| { let mut r = TxRetentions::new(); r.push(TxRetention::Chunk(d)); ((a, l, n), r) }))
    }

    fn submit_lso_packet(&mut self, lso_hdr: &[u8], extra_hdr_payload: &[u8], parts: &[TxPart<'_>], payload_len: usize, mss: u16) -> Result<TxOutcome, TransmitError> {
        let cs_flags = MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM;
        let max_sges = self.sq.max_wqe_ds(false).saturating_sub(1 + eth_seg_ds_count(lso_hdr.len()));
        if max_sges == 0 { return Err(TransmitError::InvalidInput); }
        let mut no_chunk = false;
        let outcome = self.submit_with_retry(|this| {
            let mut sges = [(0u64, 0u32, 0u32); MAX_STACK_SGES];
            if extra_hdr_payload.is_empty()
                && let Some((cnt, rets)) = this.try_build_zero_copy_sges(parts, max_sges, &mut sges)
                && cnt > 0
            {
                return Ok(this.sq.post_lso(lso_hdr, mss, &sges[..cnt], rets, cs_flags)?);
            }
            if !this.sq.has_room_to_copy(lso_hdr.len(), false) { return Ok(TxOutcome::WouldBlock); }
            let copied = this.copy_parts_to_registered_sge(extra_hdr_payload, parts, 0, payload_len)?;
            no_chunk = copied.is_none() && payload_len > this.tx_bounce.buf_size();
            match copied {
                Some((sge, rets)) => Ok(this.sq.post_lso(lso_hdr, mss, &[sge], rets, cs_flags)?),
                None => { this.sq.stats.tx_nombuf += 1; Ok(TxOutcome::WouldBlock) }
            }
        })?;
        // Connections may hold every chunk until their peers acknowledge what is in this aggregate, so
        // it can't wait for one. Its segments can go as frames, which the bounce buffers take.
        if no_chunk && outcome == TxOutcome::WouldBlock { return Err(TransmitError::Unsupported); }
        Ok(outcome)
    }

    fn submit_non_lso_packet(&mut self, packet: &TxPacket<'_>, total_len: usize, cs_flags: u8, when: Option<u64>, force_cqe: bool) -> Result<TxOutcome, TransmitError> {
        // 1. Small packet fitting inline WQE limit -> eMPW / inline SEND.
        // Only a single payload part is posted separately. Multiple parts are gathered first.
        let header_len = if packet.payload.len() == 1 { packet.header.len() } else { total_len };
        if self.sq.can_inline(total_len, header_len, when.is_some(), force_cqe) {
            return match packet.payload {
                [] => self.submit_contiguous_bytes(packet.header, cs_flags, when, force_cqe),
                [only] => {
                    let pay = only.bytes();
                    self.submit_with_retry(|this| this.post_inline_opt(when, packet.header, pay, cs_flags, force_cqe))
                }
                parts if total_len <= INLINE_GATHER_STACK_MAX => {
                    let mut buf = [0u8; INLINE_GATHER_STACK_MAX];
                    let mut off = packet.header.len();
                    buf[..off].copy_from_slice(packet.header);
                    for p in parts { let b = p.bytes(); buf[off..off + b.len()].copy_from_slice(b); off += b.len(); }
                    self.submit_contiguous_bytes(&buf[..off], cs_flags, when, force_cqe)
                }
                parts => {
                    let mut buf = Vec::with_capacity(total_len);
                    buf.extend_from_slice(packet.header);
                    for p in parts { buf.extend_from_slice(p.bytes()); }
                    self.submit_contiguous_bytes(&buf, cs_flags, when, force_cqe)
                }
            };
        }

        // 2. Zero-copy MR SGEs when payload parts come from `self.tx_chunks`.
        let min_inl = self.sq.min_inline_mode().min_inline_bytes().max(18).min(total_len);
        let payload_len = total_len - packet.header.len();
        if !packet.payload.is_empty() && (min_inl..=MAX_SGE_ETH_INLINE_HDR).contains(&packet.header.len()) {
            let max_sges = self.sq.max_wqe_ds(when.is_some()).saturating_sub(1 + eth_seg_ds_count(packet.header.len()));
            let mut sges = [(0u64, 0u32, 0u32); MAX_STACK_SGES];
            if max_sges > 0 && let Some(initial) = self.try_build_zero_copy_sges(packet.payload, max_sges, &mut sges) && initial.0 > 0 {
                let mut cached = Some(initial);
                return self.submit_with_retry(|this| {
                    let Some((cnt, rets)) = cached.take().or_else(|| this.try_build_zero_copy_sges(packet.payload, max_sges, &mut sges)) else {
                        this.sq.stats.tx_nombuf += 1;
                        return Ok(TxOutcome::WouldBlock);
                    };
                    this.post_sge_opt(when, packet.header, &sges[..cnt], rets, cs_flags, force_cqe)
                });
            }
        }

        // 3. Fallback: ensure `min_inl` header bytes in `EthSeg` and bounce remainder via MR.
        let mut short_inl_buf = [0u8; 64];
        let (inline_hdr, extra_hdr, skip_payload): (&[u8], &[u8], usize) = if packet.header.len() < min_inl {
            let mut filled = packet.header.len();
            short_inl_buf[..filled].copy_from_slice(packet.header);
            for p in packet.payload {
                if filled >= min_inl { break; }
                let b = p.bytes();
                let take = (min_inl - filled).min(b.len());
                short_inl_buf[filled..filled + take].copy_from_slice(&b[..take]);
                filled += take;
            }
            (&short_inl_buf[..filled], &[], filled - packet.header.len())
        } else {
            let n = self.sq.copy_header_len(packet.header.len().min(MAX_SGE_ETH_INLINE_HDR), total_len, when.is_some());
            (&packet.header[..n], &packet.header[n..], 0)
        };
        let sge_payload_len = extra_hdr.len() + (payload_len - skip_payload);
        self.submit_with_retry(|this| {
            if sge_payload_len == 0 {
                return this.post_sge_opt(when, inline_hdr, &[], TxRetentions::new(), cs_flags, force_cqe);
            }
            if !this.sq.has_room_to_copy(inline_hdr.len(), when.is_some()) { return Ok(TxOutcome::WouldBlock); }
            match this.copy_parts_to_registered_sge(extra_hdr, packet.payload, skip_payload, sge_payload_len)? {
                Some((sge, rets)) => this.post_sge_opt(when, inline_hdr, &[sge], rets, cs_flags, force_cqe),
                None => { this.sq.stats.tx_nombuf += 1; Ok(TxOutcome::WouldBlock) }
            }
        })
    }

    fn completions_same_tcp_flow(&self, a: CompletedRx, b: CompletedRx) -> bool {
        if self.rx_lro && (a.tcp_segment_size().is_some() || b.tcp_segment_size().is_some()) { return false; }
        let (ca, cb) = (a.cqe(), b.cqe());
        let (ma, mb) = (ca.flow_mark(), cb.flow_mark());
        if ma != 0 && mb != 0 && ma != mb { return false; }
        if let (Some(ha), Some(hb)) = (ca.rss_hash_opt(), cb.rss_hash_opt()) && ha != hb { return false; }
        frames_same_tcp_flow(unsafe { self.completion_bytes(a) }, unsafe { self.completion_bytes(b) }, true)
    }
}

impl Drop for Mlx5 {
    fn drop(&mut self) {
        for slot in &mut self.fast_path_rx[..self.fast_path_rx_count] {
            if let Some(comp) = slot.take() { release_rx_completion(&self.rx, comp); }
        }
        self.fast_path_rx_count = 0;
        for slot in &mut self.rx_prefetch[self.rx_next..self.rx_count] {
            if let Some(comp) = slot.take() { release_rx_completion(&self.rx, comp); }
        }
        (self.rx_next, self.rx_count) = (0, 0);
    }
}

impl PacketIo for Mlx5 {
    #[inline] fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    #[inline] fn local_ip_mtu(&self) -> io::Result<Option<u32>> { Ok(Some(self.local_ip_mtu)) }
    #[inline] fn max_packet_len(&self) -> Option<usize> { Some(MAX_PACKET_LEN) }
    #[inline] fn device_counters(&self) -> io::Result<DeviceCounters> { Err(crate::unsupported_device_counters()) }
    #[inline] fn tx_completion(&self) -> TxCompletion { TxCompletion::Counter }
    #[inline] fn tx_submissions_completed(&self) -> u64 { self.sq.submissions_completed() }
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> { self.reclaim_tx_bounded(budget) }
    fn flush_transmit(&mut self) -> io::Result<usize> { let _ = self.sq.flush_doorbell_ex(true); Ok(0) }
    #[inline] fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> { Box::new(self.tx_chunks.source()) }
    #[inline] fn tcp_checksum_offload(&self) -> bool { self.tx_checksum }
    #[inline] fn last_rx_rss_hash(&self) -> Option<u32> { self.last_rx_rss_hash }
    #[inline] fn rx_rss_toeplitz_key(&self) -> Option<&[u8]> { self.rss_toeplitz_key.as_deref() }
    #[inline] fn rx_lro_enabled(&self) -> bool { self.rx_lro }
    #[inline] fn rx_frame_budget(&self) -> Option<usize> { Some(self.rx.rx_frame_budget()) }
    #[inline] fn rx_frames_outstanding(&self) -> Option<usize> { Some(self.rx.rx_frames_outstanding()) }
    #[inline] fn rx_frame_truesize(&self) -> Option<u32> { Some(self.rx.rx_frame_truesize()) }
    #[inline] fn fast_path_burst_supported(&self) -> bool { self.rx_timestamp_clock.is_none() }
    #[inline] fn fast_path_in_place_tx_supported(&self) -> bool { self.in_place_tx && self.sq.empw_enabled() }
    #[inline] fn flush_fast_path_staged(&mut self) -> io::Result<usize> { let _ = self.sq.flush_doorbell_ex(true); Ok(0) }

    #[cfg(feature = "rx-poll-window")]
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        self.previous_poll_ns.set(None);
        let w = self.poll_window.get();
        self.poll_window.set(ntcp_io::RxPollWindow { max_gap_ns: None, ..w });
        Some(w)
    }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        self.tcp_segmentation.then_some(TcpSegmentationCapabilities {
            max_aggregate_len: self.max_lso_bytes.min(MAX_PACKET_LEN),
            max_segments: 64,
            max_wire_bytes: MAX_PACKET_LEN + 63 * 114,
            local_ip_mtu: self.local_ip_mtu,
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
            tx_completion_capacity: if self.tx_timestamp_clock.is_some() { TX_TIMESTAMP_CAPACITY } else { 0 },
        }
    }

    fn tx_scheduling_capabilities(&self) -> Option<TxSchedulingCapabilities> {
        self.tx_scheduling_clock.map(|clock| TxSchedulingCapabilities { clock, hardware: true })
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.receive_with_metadata(out).map(|opt| opt.map(|m| m.len))
    }

    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(comp) = self.pop_prefetched()? else { return Ok(None); };
        let len = comp.len() as usize;
        if out.len() < len {
            release_rx_completion(&self.rx, comp);
            self.maybe_refill_rx(false);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "receive buffer shorter than packet"));
        }
        out[..len].copy_from_slice(unsafe { self.completion_bytes(comp) });
        self.last_rx_rss_hash = comp.cqe().rss_hash_opt();
        let meta = self.build_rx_metadata(comp);
        release_rx_completion(&self.rx, comp);
        self.maybe_refill_rx(false);
        Ok(Some(meta))
    }

    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        let mut meta = ReceivedPacket::default();
        self.receive_frame_into(scratch, frame, &mut meta).map(|ok| ok.then_some(meta))
    }

    fn receive_frame_into(&mut self, _scratch: &mut [u8], frame: &mut Option<RxFrame>, metadata: &mut ReceivedPacket) -> io::Result<bool> {
        let Some(comp) = self.pop_prefetched()? else { return Ok(false); };
        self.last_rx_rss_hash = comp.cqe().rss_hash_opt();
        *metadata = self.build_rx_metadata(comp);
        *frame = Some(unsafe { self.promote_completion(comp) });
        self.maybe_refill_rx(false);
        Ok(true)
    }

    fn consume_unannotated_frame(&mut self, consume: impl FnOnce(&[u8], RxChecksum) -> bool) -> BorrowedFrame {
        self.consume_unannotated_frame_with_rss(|b, c, _| consume(b, c))
    }

    fn consume_unannotated_frame_with_rss(&mut self, consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool) -> BorrowedFrame {
        if self.rx_timestamp_clock.is_some() { return BorrowedFrame::Deferred; }
        if self.rx_next == self.rx_count {
            match self.refill_rx_prefetch_raw(RX_BURST_LEN) {
                Ok(0) => return BorrowedFrame::Empty,
                Ok(_) => {}
                Err(err) => {
                    self.pending_rx_err = Some(err);
                    return BorrowedFrame::Deferred;
                }
            }
        }
        let Some(comp) = self.rx_prefetch[self.rx_next] else { return BorrowedFrame::Empty; };
        if self.rx_lro && comp.tcp_segment_size().is_some() { return BorrowedFrame::Deferred; }
        let cqe = comp.cqe();
        let checksum = if self.rx_checksum {
            match cqe.l4_checksum() {
                RxChecksum::Bad => return BorrowedFrame::Deferred,
                other => other,
            }
        } else {
            RxChecksum::Unknown
        };
        let rss_hash = cqe.rss_hash_opt();
        if !consume(unsafe { self.completion_bytes(comp) }, checksum, rss_hash) {
            return BorrowedFrame::Deferred;
        }
        let comp = self.rx_prefetch[self.rx_next].take().unwrap();
        self.rx_next += 1;
        self.last_rx_rss_hash = rss_hash;
        release_rx_completion(&self.rx, comp);
        self.maybe_refill_rx(false);
        BorrowedFrame::Consumed
    }

    #[inline]
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        if max < 2 || self.rx_timestamp_clock.is_some() { return Some(1); }
        if self.rx_next == self.rx_count {
            match self.refill_rx_prefetch_raw(RX_BURST_LEN) {
                Ok(0) => return None,
                Ok(_) => {}
                Err(err) => {
                    self.pending_rx_err = Some(err);
                    return Some(1);
                }
            }
        }
        let avail = (self.rx_count - self.rx_next).min(max);
        if avail < 2 { return Some(1); }
        let (first, second) = (self.rx_prefetch[self.rx_next]?, self.rx_prefetch[self.rx_next + 1]?);
        if !self.completions_same_tcp_flow(first, second) { return Some(1); }
        let mut run = 2usize;
        while run < avail && self.rx_prefetch[self.rx_next + run].is_some_and(|n| self.completions_same_tcp_flow(first, n)) {
            run += 1;
        }
        Some(run)
    }

    // receive_rx_burst hands out a prefetch's leftovers before it polls again.
    #[inline]
    fn rx_burst_len(&self, cap: usize) -> usize {
        if self.rx_next < self.rx_count { (self.rx_count - self.rx_next).min(cap) } else { cap }
    }

    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        if self.fast_path_rx_count != 0 { self.release_rx_burst(self.fast_path_rx_count); }
        let cap = out.len().min(RX_BURST_MAX);
        if self.rx_timestamp_clock.is_some() || cap == 0 { return Ok(0); }
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(cap)? == 0 { return Ok(0); }
        let take = (self.rx_count - self.rx_next).min(cap);
        for (i, dst) in out.iter_mut().take(take).enumerate() {
            let comp = self.rx_prefetch[self.rx_next + i].take().unwrap();
            let is_lro = self.rx_lro && comp.tcp_segment_size().is_some();
            // LRO aggregates / >64 KiB frames emit a null sentinel so fast-path promotes them with `tcp_segment_size`.
            *dst = match (!is_lro).then(|| u16::try_from(comp.len()).ok()).flatten() {
                Some(len) => {
                    let cqe = comp.cqe();
                    RxBurstSlot {
                        data: self.completion_ptr(comp), len,
                        l3_good: self.rx_ipv4_checksum && cqe.l3_ok,
                        l4_good: self.rx_checksum && cqe.l4_checksum() == RxChecksum::Good,
                        slot_token: i as u32, rss_hash: cqe.rss_hash_opt().unwrap_or(0), fdir_mark: cqe.flow_mark(),
                    }
                }
                None => RxBurstSlot { slot_token: i as u32, ..RxBurstSlot::default() },
            };
            self.fast_path_rx[i] = Some(comp);
        }
        self.rx_next += take;
        self.fast_path_rx_count = take;
        Ok(take)
    }

    fn release_rx_burst(&mut self, count: usize) {
        debug_assert!(count <= self.fast_path_rx_count);
        if self.fast_path_rx_count == 0 { return; }
        for slot in &mut self.fast_path_rx[..self.fast_path_rx_count] {
            if let Some(comp) = slot.take() { release_rx_completion(&self.rx, comp); }
        }
        self.fast_path_rx_count = 0;
        self.maybe_refill_rx(false);
    }

    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        Ok(self.promote_rx_slot_with_metadata(slot_token)?.map(|(f, _)| f))
    }

    fn promote_rx_slot_with_metadata(&mut self, slot_token: u32) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        let idx = slot_token as usize;
        let Some(comp) = (idx < self.fast_path_rx_count).then(|| self.fast_path_rx[idx].take()).flatten() else {
            return Ok(None);
        };
        self.last_rx_rss_hash = comp.cqe().rss_hash_opt();
        let meta = self.build_rx_metadata(comp);
        Ok(Some((unsafe { self.promote_completion(comp) }, meta)))
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.submit_contiguous_bytes(packet, 0, None, false).map_err(transmit_error_to_io)
    }

    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if !self.tx_checksum {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "mlx5 TX TCP checksum offload disabled"));
        }
        let _ = tcp_frame_l3(packet, packet.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an Ethernet TCP frame"))?;
        self.submit_contiguous_bytes(packet, MLX5_ETH_WQE_L4_CSUM, None, false).map_err(transmit_error_to_io)
    }

    fn transmit_segmented(&mut self, packet: &[u8], request: TcpSegmentationRequest) -> Result<TxOutcome, TcpSegmentationError> {
        let caps = self.tcp_segmentation_capabilities().ok_or(TcpSegmentationError::Unsupported)?;
        let (l3, l4) = validate_tso_header(packet, packet.len(), request.segment_payload_len, caps, true)?;
        let hdr_len = 14 + usize::from(l3) + usize::from(l4);
        self.submit_lso_packet(&packet[..hdr_len], &packet[hdr_len..], &[], packet.len() - hdr_len, request.segment_payload_len as u16)
            .map_err(transmit_error_to_seg)
    }

    fn transmit_packet(&mut self, packet: &TxPacket<'_>, req: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        let total_len = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let TransmitRequest { ipv4_checksum_offload, tcp_checksum_offload, segmentation, timestamp, when } = req;
        if (segmentation.is_some() && (timestamp.is_some() || when.is_some() || ipv4_checksum_offload))
            || ((tcp_checksum_offload || ipv4_checksum_offload) && (timestamp.is_some() || when.is_some()))
        {
            return Err(TransmitError::Unsupported);
        }
        if let Some(ts_req) = timestamp { self.validate_tx_timestamp_request(ts_req)?; }
        let when_ts = match when {
            Some(w) => {
                let clock = self.tx_scheduling_clock.ok_or(TransmitError::Unsupported)?;
                if w.clock != clock { return Err(TransmitError::InvalidInput); }
                Some(w.value)
            }
            None => None,
        };
        if let Some(seg) = segmentation {
            let caps = self.tcp_segmentation_capabilities().ok_or(TransmitError::Unsupported)?;
            if total_len == 0 || total_len > MAX_PACKET_LEN { return Err(TransmitError::InvalidInput); }
            let (l3, l4) = validate_tso_header(packet.header, total_len, seg.segment_payload_len, caps, true)?;
            let hdr_len = 14 + usize::from(l3) + usize::from(l4);
            return self.submit_lso_packet(&packet.header[..hdr_len], &packet.header[hdr_len..], packet.payload, total_len - hdr_len, seg.segment_payload_len as u16);
        }

        let mut cs_flags = 0u8;
        if tcp_checksum_offload || ipv4_checksum_offload {
            if (ipv4_checksum_offload && !self.tx_ipv4_checksum) || (tcp_checksum_offload && !self.tx_checksum) {
                return Err(TransmitError::Unsupported);
            }
            if total_len == 0 || total_len > MAX_PACKET_LEN { return Err(TransmitError::InvalidInput); }
            if tcp_checksum_offload {
                let _ = tcp_frame_l3(packet.header, total_len).ok_or(TransmitError::InvalidInput)?;
                if ipv4_checksum_offload && (u16::from_be_bytes([packet.header[12], packet.header[13]]) != 0x0800 || (packet.header[14] >> 4) != 4) {
                    return Err(TransmitError::InvalidInput);
                }
            } else {
                let _ = ipv4_frame_l3(packet.header, total_len).ok_or(TransmitError::InvalidInput)?;
            }
            if ipv4_checksum_offload { cs_flags |= MLX5_ETH_WQE_L3_CSUM; }
            if tcp_checksum_offload { cs_flags |= MLX5_ETH_WQE_L4_CSUM; }
        } else if total_len == 0 || total_len > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }

        if timestamp.is_some() && !self.ensure_tx_timestamp_capacity()? { return Ok(TxOutcome::WouldBlock); }
        let out = self.submit_non_lso_packet(packet, total_len, cs_flags, when_ts, timestamp.is_some())?;
        if out == TxOutcome::Submitted && let Some(ts_req) = timestamp { self.record_tx_timestamp(ts_req.cookie); }
        Ok(out)
    }

    fn transmit_with_timestamp(&mut self, packet: &[u8], request: TxTimestampRequest) -> io::Result<TxOutcome> {
        self.submit_contiguous_with_opts(packet, 0, None, Some(request)).map_err(transmit_error_to_io)
    }

    fn cancel_tx_timestamp(&mut self, cookie: u64) -> io::Result<bool> {
        if self.tx_timestamp_clock.is_none() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "TX timestamps unsupported"));
        }
        if let Some(pos) = self.ready_tx_timestamps.iter().position(|c| c.cookie == cookie) {
            self.ready_tx_timestamps.remove(pos);
            return Ok(true);
        }
        if let Some(e) = self.pending_tx_timestamps.iter_mut().find(|e| !e.cancelled && e.cookie == cookie) {
            e.cancelled = true;
            self.active_tx_timestamps = self.active_tx_timestamps.saturating_sub(1);
            return Ok(true);
        }
        Ok(false)
    }

    fn poll_tx_timestamp(&mut self) -> io::Result<Option<TxTimestampCompletion>> {
        if self.tx_timestamp_clock.is_none() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "TX timestamps unsupported"));
        }
        if let Some(done) = self.ready_tx_timestamps.pop_front() { return Ok(Some(done)); }
        let _ = self.reclaim_tx_bounded(TX_TIMESTAMP_CAPACITY)?;
        Ok(self.ready_tx_timestamps.pop_front())
    }

    fn transmit_at(&mut self, packet: &[u8], when: TransmitTime, timestamp: Option<TxTimestampRequest>) -> io::Result<TxOutcome> {
        self.submit_contiguous_with_opts(packet, 0, Some(when), timestamp).map_err(transmit_error_to_io)
    }

    fn poll_tx_scheduling_error(&mut self) -> io::Result<Option<TxSchedulingError>> {
        if self.tx_scheduling_clock.is_none() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "mlx5 scheduled TX unsupported"));
        }
        Ok(self.tx_scheduling_errors.pop_front())
    }

    #[inline]
    fn transmit_fast_path_in_place_staged(&mut self, len: usize, flags: FastPathTxFlags, write: impl FnOnce(&mut [u8])) -> Result<TxOutcome, TransmitError> {
        let cs_flags = self.fast_path_cs_flags(flags)?;
        if len == 0 || len > MAX_PACKET_LEN || (cs_flags != 0 && len < 54) {
            return Err(TransmitError::InvalidInput);
        }
        if !self.in_place_tx || len > self.sq.empw_inline_max() {
            return Err(TransmitError::Unsupported);
        }
        let mut write = Some(write);
        self.submit_with_retry(|this| match this.sq.try_reserve_empw_inline_mut(len, cs_flags) {
            Ok(mut res) => {
                if let Some(f) = write.take() { f(res.as_mut_slice()); }
                res.commit();
                Ok(TxOutcome::Submitted)
            }
            Err(EmpwReserveError::Unsupported) => Err(TransmitError::Unsupported),
            Err(EmpwReserveError::WouldBlock) => Ok(TxOutcome::WouldBlock),
        })
    }

    #[inline]
    fn transmit_fast_path_copy_staged(&mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags) -> Result<TxOutcome, TransmitError> {
        let cs_flags = self.fast_path_cs_flags(flags)?;
        let total = header.len().checked_add(payload.len()).ok_or(TransmitError::InvalidInput)?;
        if total == 0 { return Err(TransmitError::InvalidInput); }
        if total > MAX_PACKET_LEN { return Err(TransmitError::Unsupported); }
        if cs_flags != 0 && (header.len() < 54 || header[12..15] != [0x08, 0x00, 0x45] || header[23] != 6) {
            return Err(TransmitError::InvalidInput);
        }
        if self.sq.can_inline(total, header.len(), false, false) {
            return self.submit_with_retry(|this| Ok(this.sq.post_empw_inline(header, payload, cs_flags)));
        }

        let min_inl = self.sq.min_inline_mode().min_inline_bytes().max(18).min(total);
        let mut short_inl_buf = [0u8; 64];
        let (inl_hdr, rem_hdr, tail_pay): (&[u8], &[u8], &[u8]) = if header.len() < min_inl {
            let need = min_inl - header.len();
            short_inl_buf[..header.len()].copy_from_slice(header);
            short_inl_buf[header.len()..min_inl].copy_from_slice(&payload[..need]);
            (&short_inl_buf[..min_inl], &[], &payload[need..])
        } else {
            let n = self.sq.copy_header_len(header.len().min(MAX_SGE_ETH_INLINE_HDR), total, false);
            (&header[..n], &header[n..], payload)
        };
        let rem_len = rem_hdr.len() + tail_pay.len();
        if rem_len > self.tx_bounce.buf_size() && rem_len > self.tx_chunks.chunk_size() {
            return Err(TransmitError::Unsupported);
        }
        self.submit_with_retry(|this| {
            let out = if rem_len <= this.tx_bounce.buf_size() {
                if rem_hdr.is_empty() {
                    this.sq.post_bounce(inl_hdr, tail_pay, &this.tx_bounce, cs_flags)
                } else {
                    this.sq.post_bounce_slices(inl_hdr, &[rem_hdr, tail_pay], &this.tx_bounce, cs_flags)
                }
            } else if !this.sq.has_room_to_copy(inl_hdr.len(), false) {
                TxOutcome::WouldBlock
            } else if let Some((a, l, n, d)) = this.tx_chunks.copy_slices_in(&[rem_hdr, tail_pay]) {
                let mut ret = TxRetentions::new();
                ret.push(TxRetention::Chunk(d));
                this.sq.post_sge(inl_hdr, &[(a, l, n)], ret, cs_flags)
            } else {
                this.sq.stats.tx_nombuf += 1;
                TxOutcome::WouldBlock
            };
            Ok(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cqe::{
            Cqe64, MLX5_CQE_L2_OK, MLX5_CQE_L3_OK, MLX5_CQE_L4_OK, MLX5_CQE_REQ_ERR,
            MLX5_CQE_RESP_SEND, build_err_cqe, build_rx_cqe, build_tx_cqe, cqe64_ptr_at,
        },
        mem::{AlignedRegion, HugepagePolicy},
        prm::{CqeSize, InlineMode, MiniCqeResFormat},
        ring::{MPRQ_WQE_SIZE, MprqPool, RegularRxPool, SqConfig},
        wqe::{DS_SIZE, WQEBB_SIZE, WqeEthSeg},
    };
    use ntcp_io::{ClockDomain, TimestampUnit};
    use std::ptr;

    struct TestRings { _bufs: Vec<AlignedRegion>, rx_cq_ptr: *mut u8, tx_cq_ptr: *mut u8, sq_ptr: *const u8, sq_mask: usize }

    impl TestRings {
        fn write_rx(&self, slot: usize, cqe: Cqe64) { unsafe { ptr::write_volatile(cqe64_ptr_at(self.rx_cq_ptr, slot, CqeSize::Bytes64), cqe) } }
        fn write_tx(&self, slot: usize, cqe: Cqe64) { unsafe { ptr::write_volatile(cqe64_ptr_at(self.tx_cq_ptr, slot, CqeSize::Bytes64), cqe) } }
        fn sq_eth_seg(&self, bb: u16) -> WqeEthSeg {
            let mut eth = [0u8; 16];
            unsafe { ptr::copy_nonoverlapping(self.sq_ptr.add((usize::from(bb) & self.sq_mask) * WQEBB_SIZE + 16), eth.as_mut_ptr(), 16) };
            WqeEthSeg::from_bytes(&eth)
        }
    }

    fn alloc_ring(bytes: usize) -> AlignedRegion {
        AlignedRegion::allocate_ring(bytes.max(4096), HugepagePolicy::RegularOnly).unwrap()
    }

    fn make_test_mlx5(cfg: Mlx5Config, sq_cfg: SqConfig, use_mprq: bool) -> (Mlx5, TestRings) {
        let (rx_cq_buf, rx_cq_dbr, tx_cq_buf, tx_cq_dbr) = (alloc_ring(4096), alloc_ring(4096), alloc_ring(4096), alloc_ring(4096));
        let rq_n = if use_mprq { 8u16 } else { 32u16 };
        let (rq_buf, rq_dbr) = (alloc_ring(usize::from(rq_n) * if use_mprq { MPRQ_WQE_SIZE } else { DS_SIZE }), alloc_ring(4096));
        let (sq_buf, sq_dbr, bf_buf) = (alloc_ring(usize::from(sq_cfg.sq_wqebbs) * WQEBB_SIZE), alloc_ring(4096), alloc_ring(4096));
        let (rx_cq_ptr, tx_cq_ptr, sq_ptr, sq_mask) = (rx_cq_buf.as_mut_ptr(), tx_cq_buf.as_mut_ptr(), sq_buf.as_ptr(), usize::from(sq_cfg.sq_wqebbs - 1));
        let rx_cq = unsafe { CqRing::new(rx_cq_ptr, rx_cq_dbr.as_mut_ptr().cast(), 6, CqeSize::Bytes64, MiniCqeResFormat::Hash) };
        let tx_cq = unsafe { CqRing::new(tx_cq_ptr, tx_cq_dbr.as_mut_ptr().cast(), 6, CqeSize::Bytes64, MiniCqeResFormat::Hash) };
        let rx = if use_mprq {
            let mut m = unsafe { MprqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), rq_n, false, MprqPool::new(16, 8, 5, 0x1111, HugepagePolicy::RegularOnly).unwrap()) };
            assert_eq!(m.refill(usize::from(rq_n)), usize::from(rq_n));
            RxQueueKind::Mprq(m)
        } else {
            let mut r = unsafe { RegularRqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), rq_n, RegularRxPool::new(128, 2048, 0x1111, HugepagePolicy::RegularOnly).unwrap()) };
            r.refill(usize::from(rq_n));
            RxQueueKind::Regular(r)
        };
        let sq = unsafe { SqRing::new(sq_buf.as_mut_ptr(), sq_dbr.as_mut_ptr().cast(), bf_buf.as_mut_ptr(), sq_cfg) };
        let io = Mlx5::new(rx_cq, tx_cq, rx, sq, Mlx5ChunkPool::new(8, 64 * 1024, 0x2222, HugepagePolicy::RegularOnly).unwrap(), TxBouncePool::new(16, 2048, 0x3333, HugepagePolicy::RegularOnly).unwrap(), cfg);
        (io, TestRings { _bufs: vec![rx_cq_buf, rx_cq_dbr, tx_cq_buf, tx_cq_dbr, rq_buf, rq_dbr, sq_buf, sq_dbr, bf_buf], rx_cq_ptr, tx_cq_ptr, sq_ptr, sq_mask })
    }

    #[test]
    fn mlx5_in_place_tx_timestamps_cancel_and_wait_on_time_fail_closed() {
        fn assert_send<T: Send>() {}
        assert_send::<Mlx5>();

        let (mut io, _rings) = make_test_mlx5(Mlx5Config::default(), SqConfig { sqn: 0x55, sq_wqebbs: 64, ..Default::default() }, false);
        assert!(io.fast_path_in_place_tx_supported() && io.fast_path_burst_supported() && io.tx_completion() == TxCompletion::Counter);
        let flags = FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true };
        assert!(matches!(io.transmit_fast_path_in_place_staged(512, flags, |_| unreachable!()), Err(TransmitError::Unsupported)));
        assert_eq!(io.sq().submissions_posted(), 0);
        let mut called = false;
        assert_eq!(io.transmit_fast_path_in_place_staged(64, flags, |d| { called = true; assert_eq!(d.len(), 64); d.fill(0x5a); }).unwrap(), TxOutcome::Submitted);
        assert!(called && io.tx_queue_stats().empw_packets == 1 && io.flush_fast_path_staged().unwrap() == 0 && io.tx_queue_stats().doorbells == 1);

        let clock = ClockDescriptor { domain: ClockDomain::Device(1), unit: TimestampUnit::RawTicks { identity: 7 } };
        let cfg = Mlx5Config { rx_timestamp_clock: Some(clock), tx_timestamp_clock: Some(clock), tx_scheduling_clock: Some(clock), ..Default::default() };
        let (mut io, rings) = make_test_mlx5(cfg, SqConfig { sqn: 0x55, sq_wqebbs: 64, ..Default::default() }, false);
        assert_eq!(io.tx_scheduling_capabilities(), None);
        assert_eq!(io.transmit_at(&[0; 64], TransmitTime { value: 1000, clock }, None).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(io.poll_tx_scheduling_error().unwrap_err().kind(), io::ErrorKind::Unsupported);
        let tc = io.timestamp_capabilities();
        assert!(tc.rx_hardware && tc.tx_hardware && tc.tx_completion_capacity == TX_TIMESTAMP_CAPACITY);

        let req = |cookie| TxTimestampRequest { cookie, software: false, hardware: true };
        assert_eq!(io.transmit_with_timestamp(&[0xaa; 64], req(11)).unwrap(), TxOutcome::Submitted);
        let bb1 = io.sq().last_wqe_start_bb();
        assert_eq!(io.transmit_with_timestamp(&[0xbb; 64], req(22)).unwrap(), TxOutcome::Submitted);
        let bb2 = io.sq().last_wqe_start_bb();
        io.flush_transmit().unwrap();
        assert!(io.cancel_tx_timestamp(11).unwrap() && !io.cancel_tx_timestamp(11).unwrap());
        rings.write_tx(0, build_tx_cqe(0, bb1, 0x55, 1111));
        rings.write_tx(1, build_tx_cqe(0, bb2, 0x55, 2222));
        let done = io.poll_tx_timestamp().unwrap().unwrap();
        assert_eq!((done.cookie, done.timestamp.value, done.timestamp.point, done.timestamp.clock), (22, 2222, TimestampPoint::DeviceTransmit, clock));
        assert_eq!((io.poll_tx_timestamp().unwrap(), io.tx_submissions_completed()), (None, 2));

        assert!(!io.fast_path_burst_supported());
        if let RxQueueKind::Regular(rq) = io.rx_mut() {
            let (slot, _) = rq.posted_wqe_at(0);
            unsafe { rq.pool_mut().slot_bytes_mut(slot, 64).fill(0xcc) };
        }
        rings.write_rx(0, build_rx_cqe(0, 0, 64, true, true, 0xdead_beef, 0x1234, 9999));
        let (mut slots, mut out) = ([RxBurstSlot::default(); 4], [0u8; 128]);
        assert_eq!(io.receive_rx_burst(&mut slots).unwrap(), 0);
        let meta = io.receive_with_metadata(&mut out).unwrap().unwrap();
        assert_eq!((&out[..meta.len], meta.timestamps.hardware.unwrap().value, meta.l4_checksum, io.last_rx_rss_hash()), (&[0xcc; 64][..], 9999, RxChecksum::Good, Some(0xdead_beef)));
    }

    #[test]
    fn fast_path_burst_mprq_lro_sentinel_and_short_header_retry_err_cqe() {
        let (mut io, rings) = make_test_mlx5(Mlx5Config { rx_lro: true, ..Default::default() }, SqConfig { sqn: 0x20, sq_wqebbs: 32, ..Default::default() }, true);
        let chunk0 = match io.rx() { RxQueueKind::Mprq(rq) => rq.posted_wqe_at(0).0, _ => unreachable!() };
        if let RxQueueKind::Mprq(rq) = io.rx_mut() {
            unsafe { rq.pool_mut().chunk_slice_mut(chunk0, 0, 64) }.fill(0x55);
            let p1 = unsafe { rq.pool_mut().chunk_slice_mut(chunk0, 256, 54 + 2000) };
            p1.fill(0x77);
            p1[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            (p1[14], p1[23], p1[46]) = (0x45, 6, 0x50);
        }
        let base = Cqe64 { hds_ip_ext: MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK, l4_l3_hdr_type: (2 << 2) | (4 << 4), rss_hash_type: 0x44, op_own: MLX5_CQE_RESP_SEND << 4, ..Default::default() };
        rings.write_rx(0, Cqe64 { byte_cnt: ((1u32 << 16) | 64).to_be(), rss_hash_result: 0xdead_beefu32.to_be(), sop_drop_qpn: 0x1234u32.to_be(), ..base });
        rings.write_rx(1, Cqe64 { wqe_counter: 1u16.to_be(), byte_cnt: ((9u32 << 16) | (54 + 2000) as u32).to_be(), srqn_lro_num_seg: (2u32 << 24).to_be(), lro_min_ttl: 64, lro_tcp_win: u16::MAX.to_be(), lro_ack_seq_num: 1000u32.to_be(), rss_hash_result: 0x1111_2222u32.to_be(), ..base });

        let mut slots = [RxBurstSlot::default(); 4];
        assert_eq!(io.receive_rx_burst(&mut slots).unwrap(), 2);
        assert!(!slots[0].data.is_null() && slots[0].l3_good && slots[0].l4_good && (slots[0].len, slots[0].rss_hash, slots[0].fdir_mark) == (64, 0xdead_beef, 0x1234));
        assert!(slots[1].data.is_null() && !slots[1].l3_good && !slots[1].l4_good && (slots[1].len, slots[1].rss_hash, slots[1].fdir_mark) == (0, 0, 0));
        let (f, m) = io.promote_rx_slot_with_metadata(slots[1].slot_token).unwrap().unwrap();
        assert_eq!((f.len(), m.tcp_segment_size), (54 + 2000, NonZeroU16::new(1000)));
        io.release_rx_burst(2);

        // Short header satisfies InlineMode::Ip (38 B) + TX retry counts once + propagates ERR CQE.
        let (mut io, rings) = make_test_mlx5(Mlx5Config::default(), SqConfig { sqn: 0x30, sq_wqebbs: 16, min_inline_mode: InlineMode::Ip, tx_inline_max: 64, tx_cqe_interval: 1, ..Default::default() }, false);
        let (short_hdr, payload) = ([0x11u8; 14], vec![0x22u8; 200]);
        let mut chunk = io.tx_chunk_source().allocate().unwrap();
        chunk.append(&payload);
        let parts = [TxPart::Chunk(ntcp_io::ChunkSlice::new(&chunk, 0..payload.len()).unwrap())];
        assert_eq!(io.transmit_packet(&TxPacket { header: &short_hdr, payload: &parts }, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        assert!(rings.sq_eth_seg(io.sq().last_wqe_start_bb()).inline_hdr_sz() >= 38);
        assert_eq!(io.transmit_fast_path_copy_staged(&short_hdr, &payload, FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted);
        let mut last_bb = io.sq().last_wqe_start_bb();
        assert!(rings.sq_eth_seg(last_bb).inline_hdr_sz() >= 38);

        let small = [0x33u8; 64];
        while io.transmit(&small).unwrap() == TxOutcome::Submitted { last_bb = io.sq().last_wqe_start_bb(); }
        assert_eq!(io.tx_nombuf(), 1);
        rings.write_tx(0, build_tx_cqe(0, last_bb, 0x30, 5000));
        assert_eq!((io.transmit(&small).unwrap(), io.tx_nombuf()), (TxOutcome::Submitted, 1));
        while io.transmit(&small).unwrap() == TxOutcome::Submitted {}
        rings.write_tx(1, build_err_cqe(0, MLX5_CQE_REQ_ERR, 0x05, 0x77, 0x30, 0));
        assert_eq!(io.transmit(&small).unwrap_err().kind(), io::ErrorKind::Other);
    }

    #[test]
    fn rx_error_cqe_preserved_across_fast_and_hint_poll_paths() {
        let (mut io, rings) = make_test_mlx5(Mlx5Config::default(), SqConfig { sqn: 0x40, sq_wqebbs: 32, ..Default::default() }, false);

        // 1. Error CQE at head of CQ must survive `rx_next_batch_hint` and `consume_unannotated_frame_with_rss`.
        rings.write_rx(0, build_err_cqe(0, MLX5_CQE_REQ_ERR, 0x11, 0xaa, 0x40, 0));
        assert_eq!(io.rx_next_batch_hint(4), Some(1));
        assert_eq!(io.consume_unannotated_frame_with_rss(|_, _, _| unreachable!()), BorrowedFrame::Deferred);
        let mut out = [0u8; 128];
        let err = io.receive_with_metadata(&mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("syndrome=0x11"));
        assert_eq!(io.rx_queue_stats().error_cqes, 1);

        // 2. Good CQE followed by error CQE: good frame consumed first, then error preserved across hint/consume.
        if let RxQueueKind::Regular(rq) = io.rx_mut() {
            let (slot, _) = rq.posted_wqe_at(0);
            unsafe { rq.pool_mut().slot_bytes_mut(slot, 64).fill(0xab) };
        }
        rings.write_rx(1, build_rx_cqe(0, 0, 64, true, true, 0x1234_5678, 0, 100));
        rings.write_rx(2, build_err_cqe(0, MLX5_CQE_REQ_ERR, 0x22, 0xbb, 0x40, 1));
        let mut saw_good = false;
        assert_eq!(io.consume_unannotated_frame_with_rss(|b, _, _| { saw_good = b == &[0xab; 64]; true }), BorrowedFrame::Consumed);
        assert!(saw_good);
        assert_eq!(io.rx_next_batch_hint(4), Some(1));
        assert_eq!(io.consume_unannotated_frame_with_rss(|_, _, _| unreachable!()), BorrowedFrame::Deferred);
        let mut frame = None;
        let err = io.receive_frame(&mut [], &mut frame).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("syndrome=0x22"));
        assert_eq!(io.rx_queue_stats().error_cqes, 2);
    }

    #[test]
    fn fast_path_copy_staged_multi_slice_bounce_and_chunk_size_rejection() {
        let (rx_cq_buf, rx_cq_dbr, tx_cq_buf, tx_cq_dbr) = (alloc_ring(4096), alloc_ring(4096), alloc_ring(4096), alloc_ring(4096));
        let (rq_buf, rq_dbr) = (alloc_ring(32 * DS_SIZE), alloc_ring(4096));
        let (sq_buf, sq_dbr, bf_buf) = (alloc_ring(32 * WQEBB_SIZE), alloc_ring(4096), alloc_ring(4096));
        let rx_cq = unsafe { CqRing::new(rx_cq_buf.as_mut_ptr(), rx_cq_dbr.as_mut_ptr().cast(), 6, CqeSize::Bytes64, MiniCqeResFormat::Hash) };
        let tx_cq = unsafe { CqRing::new(tx_cq_buf.as_mut_ptr(), tx_cq_dbr.as_mut_ptr().cast(), 6, CqeSize::Bytes64, MiniCqeResFormat::Hash) };
        let mut rq = unsafe { RegularRqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), 32, RegularRxPool::new(64, 2048, 0x1111, HugepagePolicy::RegularOnly).unwrap()) };
        rq.refill(32);
        let sq = unsafe { SqRing::new(sq_buf.as_mut_ptr(), sq_dbr.as_mut_ptr().cast(), bf_buf.as_mut_ptr(), SqConfig { sqn: 0x41, sq_wqebbs: 32, tx_inline_max: 64, ..Default::default() }) };
        let mut io = Mlx5::new(
            rx_cq, tx_cq, RxQueueKind::Regular(rq), sq,
            Mlx5ChunkPool::new(4, 4096, 0x2222, HugepagePolicy::RegularOnly).unwrap(),
            TxBouncePool::new(8, 2048, 0x3333, HugepagePolicy::RegularOnly).unwrap(),
            Mlx5Config::default(),
        );

        // 1. Header > MAX_SGE_ETH_INLINE_HDR (128) + payload fitting in bounce slab -> multi-slice bounce, no Vec alloc.
        let hdr = vec![0xaa; 160];
        let pay = vec![0xbb; 100];
        assert_eq!(io.transmit_fast_path_copy_staged(&hdr, &pay, FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted);
        assert_eq!((io.tx_queue_stats().bounce_packets, io.tx_nombuf()), (1, 0));

        // 2. Remainder exceeding chunk_size() (4096) rejected before retry with Unsupported and no tx_nombuf inflation.
        let huge_pay = vec![0xcc; 5000];
        assert!(matches!(
            io.transmit_fast_path_copy_staged(&[0xdd; 64], &huge_pay, FastPathTxFlags::default()),
            Err(TransmitError::Unsupported)
        ));
        assert_eq!(io.tx_nombuf(), 0);
        assert_eq!(io.device_counters().unwrap_err().kind(), io::ErrorKind::Unsupported);
        while io.transmit(&[0x44u8; 64]).unwrap() == TxOutcome::Submitted {}
        assert_eq!(io.tx_nombuf(), 1);
        assert_eq!(io.device_counters().unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}
