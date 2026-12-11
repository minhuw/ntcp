//! Pure-Rust [`Iavf`] `PacketIo` engine over Intel IAVF 32-byte RX and
//! 16-byte TX descriptor rings, pre-mapped DMA bounce/chunk slabs, hardware
//! checksum offload, TSO, and E810 Flex RX PTP timestamps.
//!
//! [`Iavf`] is generic over [`BarAccess`]: it runs identically over a live
//! VFIO BAR0 (via [`crate::host::HostedQueue`]) and over a software
//! [`crate::regs::MockBar`] driven by an offline NIC simulator.

use crate::{
    DEFAULT_TX_COPYBREAK, MAX_PACKET_LEN, RxQueueStats, TX_STAGE_LEN, TxQueueStats,
    desc::{
        IAVF_TX_MAX_MSS, IAVF_TX_MIN_MSS, RxCompletionMeta, TxOffload, extend_rx_timestamp,
        parse_ipv4_header, parse_ipv4_tcp_headers, prepare_ipv4_tcp_tso_header,
    },
    regs::BarAccess,
    ring::{CompletedRx, DEFAULT_RX_REFILL_THRESH, IavfChunkPool, RxRing, TxRing, TxSubmitError},
};
use ntcp_io::{
    BorrowedFrame, ClockDescriptor, DeviceCounters, FastPathTxFlags, PacketIo, PacketLayer,
    PacketTimestamp, PacketTimestamps, RX_BURST_MAX, ReceivedPacket, RxBurstSlot, RxChecksum,
    RxFrame, TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampPoint, TimestampSource, TransmitError, TransmitRequest,
    TxChunkSource, TxCompletion, TxOutcome, TxPacket, TxPart,
};
use std::{
    io,
    ptr::{self, NonNull},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(feature = "rx-poll-window")]
use std::cell::Cell;

/// Maximum completions drained per internal RX prefetch refill.
pub const RX_BURST_LEN: usize = 32;

/// Configuration knobs for constructing an [`Iavf`] queue engine.
#[derive(Clone, Debug)]
pub struct IavfConfig {
    /// Interface IP MTU in bytes (excluding L2 header / FCS).
    pub local_ip_mtu: u32,
    /// Report hardware TCP/UDP RX checksum verdicts.
    pub rx_checksum: bool,
    /// Report hardware IPv4 header RX checksum verdicts.
    pub rx_ipv4_checksum: bool,
    /// Offload TCP checksum completion on TX (`L4T_TCP`).
    pub tx_checksum: bool,
    /// Offload IPv4 header checksum on TX (`IIPT_IPV4_CSUM`).
    pub tx_ipv4_checksum: bool,
    /// Hardware TCP Segmentation Offload (TSO Context + Data descriptors).
    pub tcp_segmentation: bool,
    /// Maximum TSO aggregate length in bytes (clamped to [`MAX_PACKET_LEN`]).
    pub max_tso_bytes: usize,
    /// Device clock descriptor for E810 Flex RX timestamps (`None` disables).
    pub rx_timestamp_clock: Option<ClockDescriptor>,
    /// Shared 64-bit PHC nanosecond reading used to extend the 32-bit Flex
    /// `ts_high` field. Refreshed off the data path by
    /// [`crate::host::Port::read_clock`]. RX timestamps stay disabled unless
    /// both this and [`Self::rx_timestamp_clock`] are set.
    pub phc_ns: Option<Arc<AtomicU64>>,
    /// Active Toeplitz RSS key when the port hashes IPv4/TCP with it.
    pub rss_toeplitz_key: Option<Box<[u8]>>,
    /// Payload length below which registered chunk payloads are copied into
    /// one bounce buffer instead of spending extra TX descriptors.
    pub tx_copybreak: usize,
    /// Enable single-pass in-place fast-path TX into pre-mapped bounce slots.
    pub in_place_tx: bool,
    /// RX descriptors to batch before ringing `QRX_TAIL` on the hot path.
    pub rx_refill_thresh: u16,
    /// Optional port-level counter updated only on rare `rx_nombuf` events.
    pub rx_nombuf_sink: Option<Arc<AtomicU64>>,
}

impl Default for IavfConfig {
    fn default() -> Self {
        Self {
            local_ip_mtu: 1500,
            rx_checksum: true,
            rx_ipv4_checksum: true,
            tx_checksum: true,
            tx_ipv4_checksum: true,
            tcp_segmentation: false,
            max_tso_bytes: MAX_PACKET_LEN,
            rx_timestamp_clock: None,
            phc_ns: None,
            rss_toeplitz_key: None,
            tx_copybreak: DEFAULT_TX_COPYBREAK,
            in_place_tx: true,
            rx_refill_thresh: DEFAULT_RX_REFILL_THRESH,
            rx_nombuf_sink: None,
        }
    }
}

#[derive(Clone, Debug)]
struct RxTimestamping {
    clock: ClockDescriptor,
    phc_ns: Arc<AtomicU64>,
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

/// Outcome of one TX submission attempt sequence.
enum Submit {
    Done,
    WouldBlock,
}

/// Pure-Rust Intel IAVF per-queue [`PacketIo`] engine.
///
/// Owns one RX ring, one TX ring and its DMA pools. Hardware queue
/// enable/disable and VFIO/IOMMU lifetimes belong to
/// [`crate::host::HostedQueue`] (live mode) or a test harness (offline mode).
pub struct Iavf<B: BarAccess> {
    bar: B,
    queue_id: u16,
    rx: RxRing,
    tx: TxRing,
    tx_chunks: IavfChunkPool,
    // Optional pre-validated raw doorbell pointers (live BAR0 only).
    tx_tail_reg: Option<NonNull<u32>>,
    rx_tail_reg: Option<NonNull<u32>>,

    // Prefetched RX completions awaiting single-packet or burst delivery.
    rx_prefetch: [Option<CompletedRx>; RX_BURST_MAX],
    rx_next: usize,
    rx_count: usize,

    // Active fast-path RX burst owned until `release_rx_burst` / promotion.
    fast_path_rx: [Option<CompletedRx>; RX_BURST_MAX],
    fast_path_rx_count: usize,

    local_ip_mtu: u32,
    rx_checksum: bool,
    rx_ipv4_checksum: bool,
    tx_checksum: bool,
    tx_ipv4_checksum: bool,
    tcp_segmentation: bool,
    max_tso_bytes: usize,
    rx_ts: Option<RxTimestamping>,
    rss_toeplitz_key: Option<Box<[u8]>>,
    last_rx_rss_hash: Option<u32>,
    tx_copybreak: usize,
    in_place_tx: bool,
    rx_refill_thresh: u16,
    rx_nombuf_sink: Option<Arc<AtomicU64>>,

    #[cfg(feature = "rx-poll-window")]
    poll_window: Cell<ntcp_io::RxPollWindow>,
    #[cfg(feature = "rx-poll-window")]
    previous_poll_ns: Cell<Option<u64>>,
}

// SAFETY: the raw doorbell pointers address BAR0 registers owned by `bar`
// (kept alive by the owner for the queue's lifetime) and are only written
// by the single thread owning `&mut Iavf`; every other field is `Send`.
unsafe impl<B: BarAccess> Send for Iavf<B> {}

impl<B: BarAccess> Iavf<B> {
    /// Construct an [`Iavf`] queue engine from initialized RX/TX rings.
    ///
    /// `queue_id` selects the `QRX_TAIL` / `QTX_TAIL` doorbells written
    /// through `bar`. Call [`Self::prime_rx`] before enabling the hardware
    /// queue so every RX descriptor is posted.
    pub fn new(bar: B, queue_id: u16, rx: RxRing, tx: TxRing, cfg: IavfConfig) -> Self {
        let tx_chunks = tx.chunk_pool().as_ref().clone();
        let rx_ts = match (cfg.rx_timestamp_clock, cfg.phc_ns) {
            (Some(clock), Some(phc_ns)) if rx.rx_profile().is_flex() => {
                Some(RxTimestamping { clock, phc_ns })
            }
            _ => None,
        };
        let max_tso_bytes = cfg
            .max_tso_bytes
            .min(MAX_PACKET_LEN)
            .min(tx_chunks.chunk_size());
        Self {
            bar,
            queue_id,
            rx,
            tx,
            tx_chunks,
            tx_tail_reg: None,
            rx_tail_reg: None,
            rx_prefetch: std::array::from_fn(|_| None),
            rx_next: 0,
            rx_count: 0,
            fast_path_rx: std::array::from_fn(|_| None),
            fast_path_rx_count: 0,
            local_ip_mtu: cfg.local_ip_mtu.max(68),
            rx_checksum: cfg.rx_checksum,
            rx_ipv4_checksum: cfg.rx_ipv4_checksum,
            tx_checksum: cfg.tx_checksum,
            tx_ipv4_checksum: cfg.tx_ipv4_checksum,
            tcp_segmentation: cfg.tcp_segmentation,
            max_tso_bytes,
            rx_ts,
            rss_toeplitz_key: cfg.rss_toeplitz_key,
            last_rx_rss_hash: None,
            tx_copybreak: cfg.tx_copybreak,
            in_place_tx: cfg.in_place_tx,
            rx_refill_thresh: cfg.rx_refill_thresh.max(1),
            rx_nombuf_sink: cfg.rx_nombuf_sink,
            #[cfg(feature = "rx-poll-window")]
            poll_window: Cell::new(ntcp_io::RxPollWindow::default()),
            #[cfg(feature = "rx-poll-window")]
            previous_poll_ns: Cell::new(None),
        }
    }

    /// Use raw `QTX_TAIL` / `QRX_TAIL` MMIO pointers for doorbells instead of
    /// the bounds-checked [`BarAccess`] path.
    ///
    /// # Safety
    /// Both pointers must address this queue's live, 4-byte-aligned
    /// `QTX_TAIL(queue_id)` / `QRX_TAIL(queue_id)` registers and stay mapped
    /// for the lifetime of `self`.
    pub unsafe fn set_doorbell_regs(&mut self, tx_tail: NonNull<u32>, rx_tail: NonNull<u32>) {
        self.tx_tail_reg = Some(tx_tail);
        self.rx_tail_reg = Some(rx_tail);
    }

    #[inline]
    pub fn bar(&self) -> &B {
        &self.bar
    }

    #[inline]
    pub fn queue_id(&self) -> u16 {
        self.queue_id
    }

    #[inline]
    pub fn rx_ring(&self) -> &RxRing {
        &self.rx
    }

    #[inline]
    pub fn rx_ring_mut(&mut self) -> &mut RxRing {
        &mut self.rx
    }

    #[inline]
    pub fn tx_ring(&self) -> &TxRing {
        &self.tx
    }

    #[inline]
    pub fn tx_ring_mut(&mut self) -> &mut TxRing {
        &mut self.tx
    }

    #[inline]
    pub fn tx_chunks(&self) -> &IavfChunkPool {
        &self.tx_chunks
    }

    /// Cumulative TX queue statistics.
    #[inline]
    pub fn tx_queue_stats(&self) -> &TxQueueStats {
        &self.tx.stats
    }

    /// Cumulative RX queue statistics.
    #[inline]
    pub fn rx_queue_stats(&self) -> &RxQueueStats {
        &self.rx.stats
    }

    /// Queue-local TX ring/bounce shortages (pure in-memory load).
    #[inline]
    pub fn tx_nombuf(&self) -> u64 {
        self.tx.stats.tx_nombuf
    }

    #[inline]
    pub fn rx_checksum_offload(&self) -> bool {
        self.rx_checksum
    }

    #[inline]
    pub fn rx_ipv4_checksum_offload(&self) -> bool {
        self.rx_ipv4_checksum
    }

    #[inline]
    pub fn tx_checksum_offload(&self) -> bool {
        self.tx_checksum
    }

    #[inline]
    pub fn tx_ipv4_checksum_offload(&self) -> bool {
        self.tx_ipv4_checksum
    }

    #[inline]
    pub const fn rx_lro_offload(&self) -> bool {
        false
    }

    #[inline]
    pub fn tcp_segmentation(&self) -> bool {
        self.tcp_segmentation
    }

    /// Device clock descriptor for E810 Flex RX timestamps (`None` if disabled).
    #[inline]
    pub fn rx_clock(&self) -> Option<ClockDescriptor> {
        self.rx_ts.as_ref().map(|ts| ts.clock)
    }

    #[inline]
    pub fn rx_timestamps_enabled(&self) -> bool {
        self.rx_ts.is_some()
    }

    #[inline]
    pub fn in_place_tx(&self) -> bool {
        self.in_place_tx
    }

    /// Enable or disable in-place fast-path TX staging.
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

    /// Post every free RX descriptor and ring `QRX_TAIL`. Returns the number
    /// of descriptors posted.
    pub fn prime_rx(&mut self) -> usize {
        let prev = self.rx.stats.rx_nombuf;
        let posted = match self.rx_tail_reg {
            // SAFETY: `set_doorbell_regs` contract.
            Some(reg) => unsafe { self.rx.refill_and_ring_ptr(reg) },
            None => self.rx.refill_and_ring_doorbell(&self.bar, self.queue_id),
        };
        self.account_rx_nombuf(prev);
        posted
    }

    /// Reclaim every completed TX submission (`DESC_DONE`).
    pub fn poll_tx_completions(&mut self) -> usize {
        self.tx.reclaim_completed(usize::MAX)
    }

    // ------------------------------------------------------------------
    // RX internals
    // ------------------------------------------------------------------

    #[inline]
    fn account_rx_nombuf(&self, prev: u64) {
        let now = self.rx.stats.rx_nombuf;
        if now > prev
            && let Some(sink) = &self.rx_nombuf_sink
        {
            sink.fetch_add(now - prev, Ordering::Relaxed);
        }
    }

    #[inline]
    fn maybe_refill_rx(&mut self, force_if_missing: bool) {
        let thresh = if force_if_missing {
            1
        } else {
            self.rx_refill_thresh
        };
        let prev = self.rx.stats.rx_nombuf;
        let _ = match self.rx_tail_reg {
            // SAFETY: `set_doorbell_regs` contract.
            Some(reg) => unsafe { self.rx.maybe_refill_and_ring_ptr(reg, thresh) },
            None => self
                .rx
                .maybe_refill_and_ring_doorbell(&self.bar, self.queue_id, thresh),
        };
        self.account_rx_nombuf(prev);
    }

    /// Poll the RX ring for up to `limit` packets into `self.rx_prefetch`.
    fn refill_rx_prefetch(&mut self, limit: usize) -> usize {
        debug_assert_eq!(self.rx_next, self.rx_count);
        self.rx_next = 0;
        self.rx_count = 0;
        let target = limit.min(RX_BURST_MAX);
        if target == 0 {
            return 0;
        }

        #[cfg(feature = "rx-poll-window")]
        let poll_start_ns = monotonic_ns();

        let mut count = 0usize;
        while count < target {
            let Some(comp) = self.rx.poll_one() else {
                break;
            };
            self.rx_prefetch[count] = Some(comp);
            count += 1;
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

        // Replenish promptly; on empty polls retry even a partial refill so a
        // previous `rx_nombuf` recovers once borrowed frames have returned.
        self.maybe_refill_rx(count == 0);
        self.rx_count = count;
        count
    }

    #[inline]
    fn pop_prefetched(&mut self) -> Option<CompletedRx> {
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(RX_BURST_LEN) == 0 {
            return None;
        }
        let comp = self.rx_prefetch[self.rx_next].take();
        self.rx_next += 1;
        comp
    }

    #[inline]
    fn build_rx_metadata(&self, meta: &RxCompletionMeta, len: usize) -> ReceivedPacket {
        let l4_checksum = if self.rx_checksum {
            meta.l4_checksum
        } else {
            RxChecksum::Unknown
        };
        let hardware = match (&self.rx_ts, meta.ts_high) {
            (Some(ts), Some(ts_high)) => Some(PacketTimestamp {
                value: extend_rx_timestamp(ts_high, ts.phc_ns.load(Ordering::Relaxed)),
                source: TimestampSource::Hardware,
                point: TimestampPoint::DeviceReceive,
                clock: ts.clock,
            }),
            _ => None,
        };
        ReceivedPacket {
            len,
            timestamps: PacketTimestamps {
                software: None,
                hardware,
            },
            tcp_segment_size: None,
            l4_checksum,
        }
    }

    fn completions_same_tcp_flow(&self, a: &CompletedRx, b: &CompletedRx) -> bool {
        let (
            CompletedRx::Single {
                slot_idx: sa,
                len: la,
                meta: ma,
            },
            CompletedRx::Single {
                slot_idx: sb,
                len: lb,
                meta: mb,
            },
        ) = (a, b)
        else {
            return false;
        };
        // Fast rejection on hardware FDIR mark or RSS hash before touching bytes.
        if ma.flow_mark != 0 && mb.flow_mark != 0 && ma.flow_mark != mb.flow_mark {
            return false;
        }
        if let (Some(ha), Some(hb)) = (ma.rss_hash, mb.rss_hash)
            && ha != hb
        {
            return false;
        }
        let (la, lb) = (usize::from(*la), usize::from(*lb));
        if la < 54 || lb < 54 {
            return false;
        }
        // SAFETY: both slots are owned by `self.rx_prefetch` with DMA-completed bytes.
        let (fa, fb) = unsafe {
            (
                std::slice::from_raw_parts(self.rx.slot_ptr(*sa), la),
                std::slice::from_raw_parts(self.rx.slot_ptr(*sb), lb),
            )
        };
        fa[12..14] == [0x08, 0x00]
            && fb[12..14] == [0x08, 0x00]
            && fa[14] == 0x45
            && fb[14] == 0x45
            && fa[23] == 6
            && fb[23] == 6
            && fa[26..38] == fb[26..38]
    }

    // ------------------------------------------------------------------
    // TX internals
    // ------------------------------------------------------------------

    #[inline]
    fn ring_tx_doorbell(&mut self) -> usize {
        match self.tx_tail_reg {
            // SAFETY: `set_doorbell_regs` contract.
            Some(reg) => unsafe { self.tx.ring_doorbell_ptr(reg) },
            None => self.tx.ring_doorbell(&self.bar, self.queue_id),
        }
    }

    #[inline]
    fn maybe_flush_stage_full(&mut self) {
        if self.tx.pending_packets() >= TX_STAGE_LEN {
            self.ring_tx_doorbell();
        }
    }

    /// Flush staged descriptors and reclaim completions before retrying a
    /// `RingFull` submission, restoring `tx_nombuf` so a recovered retry does
    /// not count and a failed retry counts once.
    #[inline]
    fn flush_reclaim_for_retry(&mut self, saved_nombuf: u64) {
        self.tx.stats.tx_nombuf = saved_nombuf;
        if self.tx.pending_packets() > 0 {
            self.ring_tx_doorbell();
        }
        let _ = self.tx.reclaim_completed(usize::MAX);
    }

    /// Run `f` once, and once more after a flush + reclaim if the ring or a
    /// DMA pool was full.
    #[inline]
    fn submit_retry(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<(), TxSubmitError>,
    ) -> Result<Submit, TxSubmitError> {
        let saved_nombuf = self.tx.stats.tx_nombuf;
        match f(self) {
            Ok(()) => {}
            Err(TxSubmitError::RingFull) => {
                self.flush_reclaim_for_retry(saved_nombuf);
                match f(self) {
                    Ok(()) => {}
                    Err(TxSubmitError::RingFull) => return Ok(Submit::WouldBlock),
                    Err(err) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        }
        self.maybe_flush_stage_full();
        Ok(Submit::Done)
    }

    #[inline]
    fn outcome(res: Result<Submit, TxSubmitError>) -> Result<TxOutcome, TransmitError> {
        match res {
            Ok(Submit::Done) => Ok(TxOutcome::Submitted),
            Ok(Submit::WouldBlock) => Ok(TxOutcome::WouldBlock),
            Err(_) => Err(TransmitError::InvalidInput),
        }
    }

    /// Copy `slices` (`total` bytes) into one owned DMA chunk and submit it
    /// as a scalar packet (for frames larger than a bounce slot).
    fn submit_chunk_copy(
        &mut self,
        slices: &[&[u8]],
        total: usize,
        offload: TxOffload,
    ) -> Result<(), TxSubmitError> {
        if total > self.tx_chunks.chunk_size() {
            return Err(TxSubmitError::InvalidInput);
        }
        let Some(mut chunk) = self.tx_chunks.source().allocate() else {
            self.tx.stats.tx_nombuf += 1;
            return Err(TxSubmitError::RingFull);
        };
        for s in slices {
            let copied = chunk.append(s);
            debug_assert_eq!(copied, s.len());
        }
        self.tx.submit_owned_chunk_scalar(chunk, 0, total, offload)
    }

    /// Copy a contiguous frame into a bounce slot (or a DMA chunk when larger
    /// than a bounce slot) and submit it.
    fn submit_contiguous(
        &mut self,
        packet: &[u8],
        offload: TxOffload,
    ) -> Result<TxOutcome, TransmitError> {
        if packet.is_empty() || packet.len() > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }
        let res = if packet.len() <= self.tx.bounce_pool().buf_size() {
            self.submit_retry(|s| s.tx.submit_copy_scalar(packet, offload))
        } else {
            self.submit_retry(|s| s.submit_chunk_copy(&[packet], packet.len(), offload))
        };
        Self::outcome(res)
    }

    /// Gather `header` + `parts` into one bounce slot or DMA chunk.
    fn submit_gathered(
        &mut self,
        header: &[u8],
        parts: &[TxPart<'_>],
        total: usize,
        offload: TxOffload,
    ) -> Result<TxOutcome, TransmitError> {
        let res = if total <= self.tx.bounce_pool().buf_size() {
            self.submit_retry(|s| {
                s.tx.submit_in_place_with(total, |dst| {
                    gather_into(dst, header, parts);
                    Ok(offload)
                })
            })
        } else {
            let mut slices: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
            slices.push(header);
            slices.extend(parts.iter().map(TxPart::bytes).filter(|b| !b.is_empty()));
            self.submit_retry(|s| s.submit_chunk_copy(&slices, total, offload))
        };
        Self::outcome(res)
    }

    /// Copy `header` into a bounce slot and submit `parts` by reference.
    /// `Err(InvalidInput | TooManySegments)` certifies nothing was submitted
    /// (foreign chunk, `TxPart::Shared`, or too many descriptors).
    fn submit_zero_copy(
        &mut self,
        header: &[u8],
        parts: &[TxPart<'_>],
        offload: TxOffload,
    ) -> Result<Submit, TxSubmitError> {
        self.submit_retry(|s| {
            let Some(slot) = s.tx.bounce_pool().copy_in(header) else {
                s.tx.stats.tx_nombuf += 1;
                return Err(TxSubmitError::RingFull);
            };
            let res =
                s.tx.submit_zero_copy_scalar(slot, header.len(), parts, offload);
            if res.is_err() {
                s.tx.bounce_pool().release_slot(slot);
            }
            res
        })
    }

    /// Submit a TSO aggregate given as `header` + `parts` (`total` bytes).
    fn submit_tso(
        &mut self,
        header: &[u8],
        parts: &[TxPart<'_>],
        total: usize,
        mss: u16,
    ) -> Result<TxOutcome, TransmitError> {
        // Zero-copy: prepare the header in a bounce slot, payload by reference.
        if !parts.is_empty() && header.len() <= self.tx.bounce_pool().buf_size() {
            let res = self.submit_retry(|s| {
                let pool = Arc::clone(s.tx.bounce_pool());
                let Some(slot) = pool.copy_in(header) else {
                    s.tx.stats.tx_nombuf += 1;
                    return Err(TxSubmitError::RingFull);
                };
                // SAFETY: `slot` was just allocated and is exclusively ours.
                let buf = unsafe { pool.slot_bytes_mut(slot, header.len()) };
                let Some(params) = prepare_ipv4_tcp_tso_header(buf, total, mss) else {
                    pool.release_slot(slot);
                    return Err(TxSubmitError::InvalidInput);
                };
                let res = s.tx.submit_zero_copy_tso(slot, header.len(), parts, params);
                if res.is_err() {
                    pool.release_slot(slot);
                }
                res
            });
            match res {
                Ok(done) => return Self::outcome(Ok(done)),
                // Foreign chunks / shared payloads / descriptor overflow: copy.
                Err(TxSubmitError::InvalidInput | TxSubmitError::TooManySegments) => {}
                Err(TxSubmitError::RingFull) => unreachable!("handled by submit_retry"),
            }
        }

        if total > self.tx_chunks.chunk_size() {
            return Err(TransmitError::InvalidInput);
        }
        let mut slices: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
        slices.push(header);
        slices.extend(parts.iter().map(TxPart::bytes).filter(|b| !b.is_empty()));
        let res = self.submit_retry(|s| {
            let mut params = None;
            let mut prep_called = false;
            let copied = s.tx_chunks.copy_slices_in_with_prep(&slices, |buf| {
                prep_called = true;
                params = prepare_ipv4_tcp_tso_header(buf, buf.len(), mss);
                params.is_some()
            });
            let Some((iova, len, dma_ref)) = copied else {
                if prep_called {
                    return Err(TxSubmitError::InvalidInput);
                }
                // No free chunk.
                s.tx.stats.tx_nombuf += 1;
                return Err(TxSubmitError::RingFull);
            };
            let params = params.expect("prep succeeded");
            s.tx.submit_chunk_tso(iova, len, dma_ref, params)
        });
        Self::outcome(res)
    }

    /// Validate a TSO request and return `(header_len, mss)`.
    fn validate_segmentation(
        &self,
        header: &[u8],
        total_len: usize,
        segment_payload_len: usize,
    ) -> Result<(usize, u16), TcpSegmentationError> {
        let caps = self
            .tcp_segmentation_capabilities()
            .ok_or(TcpSegmentationError::Unsupported)?;
        let (l3, l4) = validate_tso_header(header, total_len, segment_payload_len, caps)?;
        let mss =
            u16::try_from(segment_payload_len).map_err(|_| TcpSegmentationError::InvalidInput)?;
        if !(IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS).contains(&mss) {
            return Err(TcpSegmentationError::InvalidInput);
        }
        Ok((14 + usize::from(l3) + usize::from(l4), mss))
    }

    /// Hardware offload settings for a frame starting with `header`.
    fn scalar_offload(
        &self,
        header: &[u8],
        total_len: usize,
        ipv4_csum: bool,
        tcp_csum: bool,
    ) -> Result<TxOffload, TransmitError> {
        if !ipv4_csum && !tcp_csum {
            return Ok(TxOffload::none());
        }
        if ipv4_csum && !self.tx_ipv4_checksum {
            return Err(TransmitError::Unsupported);
        }
        if tcp_csum && !self.tx_checksum {
            return Err(TransmitError::Unsupported);
        }
        if tcp_csum {
            // The TCP checksum field already holds the pseudo-header sum (the
            // `transmit_tcp_checksum_offload` contract), exactly the seed
            // Intel L4T_TCP offload completes; IPv6 is not offloaded here.
            let info = match parse_ipv4_tcp_headers(header) {
                Some(info) => info,
                None if is_ipv6_tcp(header) => return Err(TransmitError::Unsupported),
                None => return Err(TransmitError::InvalidInput),
            };
            if total_len < info.total_header_len() {
                return Err(TransmitError::InvalidInput);
            }
            Ok(TxOffload::ipv4_tcp(
                info.l2_len,
                info.l3_len,
                info.l4_len,
                ipv4_csum,
                true,
            ))
        } else {
            let info = parse_ipv4_header(header).ok_or(TransmitError::InvalidInput)?;
            if total_len < usize::from(info.l2_len) + usize::from(info.l3_len) {
                return Err(TransmitError::InvalidInput);
            }
            Ok(TxOffload {
                ipv4_csum: true,
                tcp_csum: false,
                udp_csum: false,
                l2_len: info.l2_len,
                l3_len: info.l3_len,
                l4_len: 0,
                l2_tag1: 0,
            })
        }
    }
}

/// Copy `header` followed by every part into `dst` (`dst.len()` == total).
#[inline]
fn gather_into(dst: &mut [u8], header: &[u8], parts: &[TxPart<'_>]) {
    dst[..header.len()].copy_from_slice(header);
    let mut off = header.len();
    for part in parts {
        let b = part.bytes();
        dst[off..off + b.len()].copy_from_slice(b);
        off += b.len();
    }
    debug_assert_eq!(off, dst.len());
}

#[inline]
fn is_ipv6_tcp(header: &[u8]) -> bool {
    header.len() >= 54 && header[12..14] == [0x86, 0xdd] && header[20] == 6
}

/// Offload settings for a fast-path frame written by `ntcp-native`
/// (Ethernet II + IPv4 + TCP, TCP checksum field holding the pseudo-header
/// seed and IPv4 checksum zeroed when the respective offload is requested).
#[inline]
fn fast_path_offload(frame: &[u8], flags: FastPathTxFlags) -> Result<TxOffload, TxSubmitError> {
    if !flags.ipv4_checksum_offload && !flags.tcp_checksum_offload {
        return Ok(TxOffload::none());
    }
    parse_ipv4_tcp_headers(frame)
        .map(|info| {
            TxOffload::ipv4_tcp(
                info.l2_len,
                info.l3_len,
                info.l4_len,
                flags.ipv4_checksum_offload,
                flags.tcp_checksum_offload,
            )
        })
        .ok_or(TxSubmitError::InvalidInput)
}

impl<B: BarAccess> Drop for Iavf<B> {
    fn drop(&mut self) {
        for slot in &mut self.fast_path_rx[..self.fast_path_rx_count] {
            if let Some(comp) = slot.take() {
                self.rx.release_completion(comp);
            }
        }
        self.fast_path_rx_count = 0;
        for slot in &mut self.rx_prefetch[self.rx_next..self.rx_count] {
            if let Some(comp) = slot.take() {
                self.rx.release_completion(comp);
            }
        }
        self.rx_next = 0;
        self.rx_count = 0;
    }
}

impl<B: BarAccess> PacketIo for Iavf<B> {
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
        // Queue-local in-memory counters only (no syscall, lock or AQ command).
        Ok(DeviceCounters {
            rx_nombuf: self.rx.stats.rx_nombuf,
            rx_missed: 0,
            tx_nombuf: self.tx.stats.tx_nombuf,
        })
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
        self.tx.submissions_completed()
    }

    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        Ok(self.tx.reclaim_completed(budget))
    }

    fn flush_transmit(&mut self) -> io::Result<usize> {
        // `ring_doorbell` arms RS on the trailing EOP so idle queues still
        // advance `tx_submissions_completed()`.
        let _ = self.ring_tx_doorbell();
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
            max_aggregate_len: self.max_tso_bytes,
            max_segments: 64,
            // 63 repeated headers of max Ethernet + IPv4 (60 B) + TCP (60 B).
            max_wire_bytes: MAX_PACKET_LEN + 63 * 134,
            local_ip_mtu: self.local_ip_mtu,
            // Intel's default TSO flag masks keep PSH/FIN on the last segment.
            allow_psh: true,
            allow_cwr: false,
        })
    }

    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        TimestampCapabilities {
            rx_software: false,
            rx_hardware: self.rx_ts.is_some(),
            tx_software: false,
            tx_hardware: false,
            tx_completion_capacity: 0,
        }
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.receive_with_metadata(out)
            .map(|opt| opt.map(|meta| meta.len))
    }

    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(comp) = self.pop_prefetched() else {
            return Ok(None);
        };
        let len = comp.len();
        if out.len() < len {
            self.rx.release_completion(comp);
            self.maybe_refill_rx(false);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive buffer shorter than packet",
            ));
        }
        // SAFETY: `comp` is exclusively owned until released below.
        let src = unsafe { self.rx.completion_slice(&comp) };
        out[..len].copy_from_slice(src);
        self.last_rx_rss_hash = comp.meta().rss_hash;
        let meta = self.build_rx_metadata(comp.meta(), len);
        self.rx.release_completion(comp);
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
        let Some(comp) = self.pop_prefetched() else {
            return Ok(false);
        };
        self.last_rx_rss_hash = comp.meta().rss_hash;
        *metadata = self.build_rx_metadata(comp.meta(), comp.len());
        // SAFETY: `comp` came from `poll_one` and transfers into the frame.
        *frame = Some(unsafe { self.rx.promote_to_rx_frame(comp) });
        self.maybe_refill_rx(false);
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
        if self.rx_ts.is_some() {
            return BorrowedFrame::Deferred;
        }
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(RX_BURST_LEN) == 0 {
            return BorrowedFrame::Empty;
        }
        let Some(comp) = self.rx_prefetch[self.rx_next].as_ref() else {
            return BorrowedFrame::Empty;
        };
        let meta = comp.meta();
        let checksum = if self.rx_checksum {
            match meta.l4_checksum {
                RxChecksum::Bad => return BorrowedFrame::Deferred,
                other => other,
            }
        } else {
            RxChecksum::Unknown
        };
        let rss_hash = meta.rss_hash;
        // SAFETY: `comp` stays owned by `self.rx_prefetch` during `consume`.
        let bytes = unsafe { self.rx.completion_slice(comp) };
        if !consume(bytes, checksum, rss_hash) {
            return BorrowedFrame::Deferred;
        }
        let comp = self.rx_prefetch[self.rx_next].take().unwrap();
        self.rx_next += 1;
        self.last_rx_rss_hash = rss_hash;
        self.rx.release_completion(comp);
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
        // Intel IAVF has no hardware LRO; ntcp's software GRO coalesces.
        false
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

    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        if max < 2 || self.rx_ts.is_some() {
            return Some(1);
        }
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(RX_BURST_LEN) == 0 {
            return None;
        }
        let avail = (self.rx_count - self.rx_next).min(max);
        if avail < 2 {
            return Some(1);
        }
        let first = self.rx_prefetch[self.rx_next].as_ref()?;
        let mut run = 1usize;
        while run < avail {
            let Some(next) = self.rx_prefetch[self.rx_next + run].as_ref() else {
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
        self.rx_ts.is_none()
    }

    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        if self.fast_path_rx_count != 0 {
            self.release_rx_burst(self.fast_path_rx_count);
        }
        if self.rx_ts.is_some() {
            return Ok(0);
        }
        let cap = out.len().min(RX_BURST_MAX);
        if cap == 0 {
            return Ok(0);
        }
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(cap) == 0 {
            return Ok(0);
        }
        let take = (self.rx_count - self.rx_next).min(cap);
        for (i, dst) in out.iter_mut().take(take).enumerate() {
            let comp = self.rx_prefetch[self.rx_next + i].take().unwrap();
            *dst = match &comp {
                CompletedRx::Single {
                    slot_idx,
                    len,
                    meta,
                } => RxBurstSlot {
                    data: self.rx.slot_ptr(*slot_idx),
                    len: *len,
                    l3_good: self.rx_ipv4_checksum && meta.l3_ok,
                    l4_good: self.rx_checksum && meta.l4_checksum == RxChecksum::Good,
                    slot_token: i as u32,
                    rss_hash: meta.rss_hash.unwrap_or(0),
                    fdir_mark: meta.flow_mark,
                },
                // Reassembled multi-descriptor frames route to
                // `promote_rx_slot_with_metadata` through a null-data sentinel.
                CompletedRx::Scattered { .. } => RxBurstSlot {
                    data: ptr::null(),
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
                self.rx.release_completion(comp);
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
        self.last_rx_rss_hash = comp.meta().rss_hash;
        let meta = self.build_rx_metadata(comp.meta(), comp.len());
        // SAFETY: `comp` was removed from the burst and transfers into the frame.
        let frame = unsafe { self.rx.promote_to_rx_frame(comp) };
        Ok(Some((frame, meta)))
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.submit_contiguous(packet, TxOffload::none())
            .map_err(transmit_error_to_io)
    }

    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if !self.tx_checksum {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "iavf TX TCP checksum offload disabled",
            ));
        }
        let offload = self
            .scalar_offload(packet, packet.len(), false, true)
            .map_err(transmit_error_to_io)?;
        self.submit_contiguous(packet, offload)
            .map_err(transmit_error_to_io)
    }

    fn transmit_segmented(
        &mut self,
        packet: &[u8],
        request: TcpSegmentationRequest,
    ) -> Result<TxOutcome, TcpSegmentationError> {
        let (_, mss) =
            self.validate_segmentation(packet, packet.len(), request.segment_payload_len)?;
        let res = self.submit_retry(|s| s.tx.submit_copy_tso(packet, mss));
        Self::outcome(res).map_err(transmit_error_to_seg)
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

        // No TX timestamps or LaunchTime on IAVF; TSO computes both checksums
        // itself, so an explicit IPv4 checksum request with TSO is refused
        // (matching the DPDK and mlx5 backend contract).
        if timestamp.is_some() || when.is_some() {
            return Err(TransmitError::Unsupported);
        }
        if segmentation.is_some() && ipv4_checksum_offload {
            return Err(TransmitError::Unsupported);
        }
        if total_len == 0 || total_len > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }

        if let Some(seg) = segmentation {
            let (_, mss) =
                self.validate_segmentation(packet.header, total_len, seg.segment_payload_len)?;
            return self.submit_tso(packet.header, packet.payload, total_len, mss);
        }

        let offload = self.scalar_offload(
            packet.header,
            total_len,
            ipv4_checksum_offload,
            tcp_checksum_offload,
        )?;
        if packet.payload.is_empty() {
            return self.submit_contiguous(packet.header, offload);
        }
        let payload_len = total_len - packet.header.len();
        if payload_len >= self.tx_copybreak
            && packet.header.len() <= self.tx.bounce_pool().buf_size()
        {
            match self.submit_zero_copy(packet.header, packet.payload, offload) {
                Ok(done) => return Self::outcome(Ok(done)),
                // Foreign/heap chunk, shared payload, or descriptor overflow:
                // nothing was submitted, so fall back to a copy.
                Err(TxSubmitError::InvalidInput | TxSubmitError::TooManySegments) => {}
                Err(TxSubmitError::RingFull) => unreachable!("handled by submit_retry"),
            }
        }
        self.submit_gathered(packet.header, packet.payload, total_len, offload)
    }

    #[inline]
    fn fast_path_in_place_tx_supported(&self) -> bool {
        self.in_place_tx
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
        if !self.in_place_tx || len > self.tx.bounce_pool().buf_size() {
            return Err(TransmitError::Unsupported);
        }
        let mut write = Some(write);
        // `submit_in_place_with` checks ring and pool capacity before calling
        // the closure, so `write` runs at most once and only on submission.
        let res = self.submit_retry(|s| {
            s.tx.submit_in_place_with(len, |buf| {
                if let Some(w) = write.take() {
                    w(buf);
                }
                fast_path_offload(buf, flags)
            })
        });
        Self::outcome(res)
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
        let offload = if flags.ipv4_checksum_offload || flags.tcp_checksum_offload {
            if header.len() < 54 {
                return Err(TransmitError::InvalidInput);
            }
            fast_path_offload(header, flags).map_err(|_| TransmitError::InvalidInput)?
        } else {
            TxOffload::none()
        };
        let res = if total <= self.tx.bounce_pool().buf_size() {
            self.submit_retry(|s| {
                s.tx.submit_in_place_with(total, |dst| {
                    dst[..header.len()].copy_from_slice(header);
                    dst[header.len()..].copy_from_slice(payload);
                    Ok(offload)
                })
            })
        } else {
            self.submit_retry(|s| s.submit_chunk_copy(&[header, payload], total, offload))
        };
        Self::outcome(res)
    }

    #[inline]
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        let _ = self.ring_tx_doorbell();
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// TSO validation (matching the `ntcp-io-dpdk` / `ntcp-io-mlx5` contract)
// ---------------------------------------------------------------------------

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

/// Validate an IPv4 TCP aggregate for hardware TSO and return `(l3, l4)`
/// header lengths. The aggregate carries zeroed IPv4 and TCP checksums.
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
    // IAVF TSO here is IPv4 only (Data descriptor IIPT_IPV4_CSUM).
    if word(12) != 0x0800 {
        return Err(TcpSegmentationError::Unsupported);
    }
    if p[14] != 0x45 || p[23] != 6 || (word(20) & !0x4000) != 0 || (p[15] & 3) != 0 {
        return Err(TcpSegmentationError::Unsupported);
    }
    if usize::from(word(16)) != total_len - 14 || word(24) != 0 {
        return Err(TcpSegmentationError::InvalidInput);
    }
    let l3 = 20usize;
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
            (_, [len, ..]) if (2..=o.len()).contains(&usize::from(*len)) => &o[usize::from(*len)..],
            _ => return Err(TcpSegmentationError::InvalidInput),
        };
    }
    Ok(())
}

fn transmit_error_to_io(err: TransmitError) -> io::Error {
    match err {
        TransmitError::Unsupported => {
            io::Error::new(io::ErrorKind::Unsupported, "iavf transmit unsupported")
        }
        TransmitError::InvalidInput => {
            io::Error::new(io::ErrorKind::InvalidInput, "iavf invalid transmit input")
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
