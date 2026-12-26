//! Pure-Rust [`Iavf`] `PacketIo` engine over Intel IAVF RX/TX descriptor rings,
//! pre-mapped DMA bounce/chunk slabs, hardware checksum offload, TSO, and Flex RX PTP timestamps.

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
    BorrowedFrame, ClockDescriptor, DeviceCounters, FastPathTxFlags, Measurement, PacketIo, PacketLayer,
    PacketTimestamp, PacketTimestamps, RX_BURST_MAX, ReceivedPacket, RxBurstSlot, RxChecksum,
    RxFrame, TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampPoint, TimestampSource, TransmitError, TransmitRequest,
    TxChunkSource, TxCompletion, TxOutcome, TxPacket, TxPart, frames_same_tcp_flow,
    transmit_error_to_io, transmit_error_to_seg, validate_tso_header,
};
#[cfg(feature = "rx-poll-window")]
use ntcp_io::monotonic_ns;
#[cfg(feature = "rx-poll-window")]
use std::cell::Cell;
use std::{
    borrow::Cow,
    io,
    ptr::{self, NonNull},
    sync::{Arc, atomic::{AtomicU64, Ordering}},
};

pub const RX_BURST_LEN: usize = 32;

/// Configuration knobs for constructing an [`Iavf`] queue engine.
#[derive(Clone, Debug)]
pub struct IavfConfig {
    pub local_ip_mtu: u32,
    pub rx_checksum: bool,
    pub rx_ipv4_checksum: bool,
    pub tx_checksum: bool,
    pub tx_ipv4_checksum: bool,
    pub tcp_segmentation: bool,
    pub max_tso_bytes: usize,
    pub rx_timestamp_clock: Option<ClockDescriptor>,
    /// Shared 64-bit PHC ns reading extending 32-bit Flex `ts_high` (refreshed off data path).
    pub phc_ns: Option<Arc<AtomicU64>>,
    pub rss_toeplitz_key: Option<Box<[u8]>>,
    pub tx_copybreak: usize,
    pub in_place_tx: bool,
    pub rx_refill_thresh: u16,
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

enum Submit {
    Done,
    WouldBlock,
}

/// Pure-Rust Intel IAVF per-queue [`PacketIo`] engine.
pub struct Iavf<B: BarAccess> {
    bar: B,
    queue_id: u16,
    rx: RxRing,
    tx: TxRing,
    tx_chunks: IavfChunkPool,
    tx_tail_reg: Option<NonNull<u32>>,
    rx_tail_reg: Option<NonNull<u32>>,
    rx_prefetch: [Option<CompletedRx>; RX_BURST_MAX],
    rx_next: usize,
    rx_count: usize,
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

// SAFETY: raw doorbell pointers address live BAR0 registers owned by `bar` and are
// written only by the thread owning `&mut Iavf`; every other field is `Send`.
unsafe impl<B: BarAccess> Send for Iavf<B> {}

#[inline]
fn release_rx_slots(rx: &RxRing, slots: &mut [Option<CompletedRx>]) {
    for slot in slots {
        if let Some(comp) = slot.take() {
            rx.release_completion(comp);
        }
    }
}

fn collect_slices<'a>(header: &'a [u8], parts: &[TxPart<'a>]) -> Vec<&'a [u8]> {
    let mut slices = Vec::with_capacity(parts.len() + 1);
    slices.push(header);
    slices.extend(parts.iter().map(TxPart::bytes).filter(|b| !b.is_empty()));
    slices
}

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
    header.len() >= 74 && header[12..14] == [0x86, 0xdd] && (header[14] >> 4) == 6 && header[20] == 6
}

#[inline]
fn fast_path_offload(frame: &[u8], flags: FastPathTxFlags) -> Result<TxOffload, TxSubmitError> {
    if !flags.ipv4_checksum_offload && !flags.tcp_checksum_offload {
        return Ok(TxOffload::none());
    }
    parse_ipv4_tcp_headers(frame)
        .map(|i| TxOffload::ipv4_tcp(i.l2_len, i.l3_len, i.l4_len, flags.ipv4_checksum_offload, flags.tcp_checksum_offload))
        .ok_or(TxSubmitError::InvalidInput)
}

impl<B: BarAccess> Iavf<B> {
    pub(crate) fn new(bar: B, queue_id: u16, rx: RxRing, tx: TxRing, cfg: IavfConfig) -> Self {
        let tx_chunks = tx.chunk_pool().as_ref().clone();
        let rx_ts = match (cfg.rx_timestamp_clock, cfg.phc_ns) {
            (Some(clock), Some(phc_ns)) if rx.rx_profile().is_flex() => Some(RxTimestamping { clock, phc_ns }),
            _ => None,
        };
        let max_tso_bytes = cfg.max_tso_bytes.min(MAX_PACKET_LEN).min(tx_chunks.chunk_size());
        Self {
            bar, queue_id, rx, tx, tx_chunks, tx_tail_reg: None, rx_tail_reg: None,
            rx_prefetch: std::array::from_fn(|_| None), rx_next: 0, rx_count: 0,
            fast_path_rx: std::array::from_fn(|_| None), fast_path_rx_count: 0,
            local_ip_mtu: cfg.local_ip_mtu.max(68), rx_checksum: cfg.rx_checksum,
            rx_ipv4_checksum: cfg.rx_ipv4_checksum, tx_checksum: cfg.tx_checksum,
            tx_ipv4_checksum: cfg.tx_ipv4_checksum, tcp_segmentation: cfg.tcp_segmentation,
            max_tso_bytes, rx_ts, rss_toeplitz_key: cfg.rss_toeplitz_key, last_rx_rss_hash: None,
            tx_copybreak: cfg.tx_copybreak, in_place_tx: cfg.in_place_tx,
            rx_refill_thresh: cfg.rx_refill_thresh.max(1), rx_nombuf_sink: cfg.rx_nombuf_sink,
            #[cfg(feature = "rx-poll-window")] poll_window: Cell::new(ntcp_io::RxPollWindow::default()),
            #[cfg(feature = "rx-poll-window")] previous_poll_ns: Cell::new(None),
        }
    }

    /// # Safety
    /// Both pointers must address live, 4-byte-aligned `QTX_TAIL`/`QRX_TAIL` registers for `self`'s lifetime.
    pub(crate) unsafe fn set_doorbell_regs(&mut self, tx_tail: NonNull<u32>, rx_tail: NonNull<u32>) {
        self.tx_tail_reg = Some(tx_tail);
        self.rx_tail_reg = Some(rx_tail);
    }

    #[cfg(test)] #[inline] pub(crate) fn bar(&self) -> &B { &self.bar }
    #[inline] pub fn queue_id(&self) -> u16 { self.queue_id }
    #[inline] pub(crate) fn rx_ring(&self) -> &RxRing { &self.rx }
    #[cfg(test)] #[inline] pub(crate) fn tx_ring(&self) -> &TxRing { &self.tx }
    #[cfg(test)] #[inline] pub(crate) fn tx_chunks(&self) -> &IavfChunkPool { &self.tx_chunks }
    #[inline] pub fn tx_queue_stats(&self) -> &TxQueueStats { &self.tx.stats }
    #[inline] pub fn rx_queue_stats(&self) -> &RxQueueStats { &self.rx.stats }
    #[inline] pub fn tx_nombuf(&self) -> u64 { self.tx.stats.tx_nombuf }
    #[inline] pub fn rx_checksum_offload(&self) -> bool { self.rx_checksum }
    #[inline] pub fn rx_ipv4_checksum_offload(&self) -> bool { self.rx_ipv4_checksum }
    #[inline] pub fn tx_checksum_offload(&self) -> bool { self.tx_checksum }
    #[inline] pub fn tx_ipv4_checksum_offload(&self) -> bool { self.tx_ipv4_checksum }
    #[inline] pub const fn rx_lro_offload(&self) -> bool { false }
    #[inline] pub fn tcp_segmentation(&self) -> bool { self.tcp_segmentation }
    #[inline] pub fn rx_clock(&self) -> Option<ClockDescriptor> { self.rx_ts.as_ref().map(|ts| ts.clock) }
    #[inline] pub fn rx_timestamps_enabled(&self) -> bool { self.rx_ts.is_some() }
    #[inline] pub fn in_place_tx(&self) -> bool { self.in_place_tx }
    #[inline] pub fn set_in_place_tx(&mut self, enabled: bool) { self.in_place_tx = enabled; }
    #[inline] pub fn tx_copybreak(&self) -> usize { self.tx_copybreak }
    #[inline] pub fn set_tx_copybreak(&mut self, bytes: usize) { self.tx_copybreak = bytes; }

    pub fn prime_rx(&mut self) -> usize {
        let prev = self.rx.stats.rx_nombuf;
        let posted = match self.rx_tail_reg {
            Some(reg) => unsafe { self.rx.refill_and_ring_ptr(reg) },
            None => self.rx.refill_and_ring_doorbell(&self.bar, self.queue_id),
        };
        self.account_rx_nombuf(prev);
        posted
    }

    pub fn poll_tx_completions(&mut self) -> usize {
        self.tx.reclaim_completed(usize::MAX)
    }

    // --- RX internals ---

    #[inline]
    fn account_rx_nombuf(&self, prev: u64) {
        let now = self.rx.stats.rx_nombuf;
        if now > prev && let Some(sink) = &self.rx_nombuf_sink {
            sink.fetch_add(now - prev, Ordering::Relaxed);
        }
    }

    #[inline]
    fn maybe_refill_rx(&mut self, force_if_missing: bool) {
        let thresh = if force_if_missing { 1 } else { self.rx_refill_thresh };
        let prev = self.rx.stats.rx_nombuf;
        let _ = match self.rx_tail_reg {
            Some(reg) => unsafe { self.rx.maybe_refill_and_ring_ptr(reg, thresh) },
            None => self.rx.maybe_refill_and_ring_doorbell(&self.bar, self.queue_id, thresh),
        };
        self.account_rx_nombuf(prev);
    }

    fn refill_rx_prefetch(&mut self, limit: usize) -> usize {
        debug_assert_eq!(self.rx_next, self.rx_count);
        self.rx_next = 0;
        self.rx_count = 0;
        let target = limit.min(RX_BURST_MAX);
        if target == 0 { return 0; }

        #[cfg(feature = "rx-poll-window")]
        let poll_start_ns = monotonic_ns();

        let mut count = 0usize;
        while count < target {
            let Some(comp) = self.rx.poll_one() else { break; };
            self.rx_prefetch[count] = Some(comp);
            count += 1;
        }

        #[cfg(feature = "rx-poll-window")]
        {
            let window = self.poll_window.get_mut();
            if let Some(previous) = self.previous_poll_ns.replace(Some(poll_start_ns)) {
                window.max_gap_ns = window.max_gap_ns.max(Some(poll_start_ns.saturating_sub(previous)));
            }
            window.full_bursts += u64::from(count == target);
        }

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
        let l4_checksum = if self.rx_checksum { meta.l4_checksum } else { RxChecksum::Unknown };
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
            timestamps: PacketTimestamps { software: None, hardware },
            tcp_segment_size: None,
            l4_checksum,
        }
    }

    fn completions_same_tcp_flow(&self, a: &CompletedRx, b: &CompletedRx) -> bool {
        let (CompletedRx::Single { slot_idx: sa, len: la, meta: ma }, CompletedRx::Single { slot_idx: sb, len: lb, meta: mb }) = (a, b) else {
            return false;
        };
        if ma.flow_mark != 0 && mb.flow_mark != 0 && ma.flow_mark != mb.flow_mark { return false; }
        if let (Some(ha), Some(hb)) = (ma.rss_hash, mb.rss_hash) && ha != hb { return false; }
        let (fa, fb) = unsafe {
            (std::slice::from_raw_parts(self.rx.slot_ptr(*sa), usize::from(*la)),
             std::slice::from_raw_parts(self.rx.slot_ptr(*sb), usize::from(*lb)))
        };
        frames_same_tcp_flow(fa, fb, false)
    }

    // --- TX internals ---

    #[inline]
    fn ring_tx_doorbell(&mut self) -> usize {
        match self.tx_tail_reg {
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

    #[inline]
    fn flush_reclaim_for_retry(&mut self, saved_nombuf: u64) {
        self.tx.stats.tx_nombuf = saved_nombuf;
        if self.tx.pending_packets() > 0 { self.ring_tx_doorbell(); }
        let _ = self.tx.reclaim_completed(usize::MAX);
    }

    #[inline]
    fn submit_retry(&mut self, mut f: impl FnMut(&mut Self) -> Result<(), TxSubmitError>) -> Result<Submit, TxSubmitError> {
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

    #[inline]
    fn check_fast_path_csum(&self, flags: FastPathTxFlags) -> Result<(), TransmitError> {
        if (flags.ipv4_checksum_offload && !self.tx_ipv4_checksum)
            || (flags.tcp_checksum_offload && !self.tx_checksum)
        {
            return Err(TransmitError::Unsupported);
        }
        Ok(())
    }

    fn submit_chunk_copy(&mut self, slices: &[&[u8]], total: usize, offload: TxOffload) -> Result<(), TxSubmitError> {
        if total > self.tx_chunks.chunk_size() {
            return Err(TxSubmitError::InvalidInput);
        }
        self.tx.check_room_to_copy(total, 0)?;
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

    fn submit_contiguous(&mut self, packet: &[u8], offload: TxOffload) -> Result<TxOutcome, TransmitError> {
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

    fn submit_gathered(&mut self, header: &[u8], parts: &[TxPart<'_>], total: usize, offload: TxOffload) -> Result<TxOutcome, TransmitError> {
        let res = if total <= self.tx.bounce_pool().buf_size() {
            self.submit_retry(|s| s.tx.submit_in_place_with(total, |dst| { gather_into(dst, header, parts); Ok(offload) }))
        } else {
            let slices = collect_slices(header, parts);
            self.submit_retry(|s| s.submit_chunk_copy(&slices, total, offload))
        };
        Self::outcome(res)
    }

    fn submit_zero_copy(&mut self, header: &[u8], parts: &[TxPart<'_>], offload: TxOffload) -> Result<Submit, TxSubmitError> {
        self.submit_retry(|s| {
            let Some(slot) = s.tx.bounce_pool().copy_in(header) else {
                s.tx.stats.tx_nombuf += 1;
                return Err(TxSubmitError::RingFull);
            };
            let res = s.tx.submit_zero_copy_scalar(slot, header.len(), parts, offload);
            if res.is_err() { s.tx.bounce_pool().release_slot(slot); }
            res
        })
    }

    fn submit_tso(&mut self, header: &[u8], parts: &[TxPart<'_>], total: usize, mss: u16) -> Result<TxOutcome, TransmitError> {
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
                if res.is_err() { pool.release_slot(slot); }
                res
            });
            match res {
                Ok(done) => return Self::outcome(Ok(done)),
                Err(TxSubmitError::InvalidInput | TxSubmitError::TooManySegments) => {}
                Err(TxSubmitError::RingFull) => unreachable!("handled by submit_retry"),
            }
        }
        if total > self.tx_chunks.chunk_size() {
            return Err(TransmitError::InvalidInput);
        }
        let slices = collect_slices(header, parts);
        let mut no_chunk = false;
        let res = self.submit_retry(|s| {
            s.tx.check_room_to_copy(total, 1)?;
            let (mut params, mut prep_called) = (None, false);
            let copied = s.tx_chunks.copy_slices_in_with_prep(&slices, |buf| {
                prep_called = true;
                params = prepare_ipv4_tcp_tso_header(buf, buf.len(), mss);
                params.is_some()
            });
            no_chunk = copied.is_none();
            let Some((iova, len, dma_ref)) = copied else {
                if prep_called { return Err(TxSubmitError::InvalidInput); }
                s.tx.stats.tx_nombuf += 1;
                return Err(TxSubmitError::RingFull);
            };
            s.tx.submit_chunk_tso(iova, len, dma_ref, params.expect("prep succeeded"))
        });
        // Connections may hold every chunk until their peers acknowledge what is in this aggregate, so
        // it can't wait for one. Its segments can go as frames, which the bounce buffers take.
        if no_chunk && matches!(res, Ok(Submit::WouldBlock)) { return Err(TransmitError::Unsupported); }
        Self::outcome(res)
    }

    fn validate_segmentation(&self, header: &[u8], total_len: usize, segment_payload_len: usize) -> Result<(usize, u16), TcpSegmentationError> {
        let caps = self.tcp_segmentation_capabilities().ok_or(TcpSegmentationError::Unsupported)?;
        let (l3, l4) = validate_tso_header(header, total_len, segment_payload_len, caps, false)?;
        let mss = u16::try_from(segment_payload_len).map_err(|_| TcpSegmentationError::InvalidInput)?;
        if !(IAVF_TX_MIN_MSS..=IAVF_TX_MAX_MSS).contains(&mss) {
            return Err(TcpSegmentationError::InvalidInput);
        }
        Ok((14 + usize::from(l3) + usize::from(l4), mss))
    }

    fn scalar_offload(&self, header: &[u8], total_len: usize, ipv4_csum: bool, tcp_csum: bool) -> Result<TxOffload, TransmitError> {
        if !ipv4_csum && !tcp_csum { return Ok(TxOffload::none()); }
        if (ipv4_csum && !self.tx_ipv4_checksum) || (tcp_csum && !self.tx_checksum) {
            return Err(TransmitError::Unsupported);
        }
        if tcp_csum {
            let info = match parse_ipv4_tcp_headers(header) {
                Some(info) => info,
                None if is_ipv6_tcp(header) => return Err(TransmitError::Unsupported),
                None => return Err(TransmitError::InvalidInput),
            };
            if total_len < info.total_header_len() { return Err(TransmitError::InvalidInput); }
            Ok(TxOffload::ipv4_tcp(info.l2_len, info.l3_len, info.l4_len, ipv4_csum, true))
        } else {
            let info = parse_ipv4_header(header).ok_or(TransmitError::InvalidInput)?;
            if total_len < usize::from(info.l2_len) + usize::from(info.l3_len) { return Err(TransmitError::InvalidInput); }
            Ok(TxOffload { ipv4_csum: true, tcp_csum: false, udp_csum: false, l2_len: info.l2_len, l3_len: info.l3_len, l4_len: 0, l2_tag1: 0 })
        }
    }
}

impl<B: BarAccess> Drop for Iavf<B> {
    fn drop(&mut self) {
        release_rx_slots(&self.rx, &mut self.fast_path_rx[..self.fast_path_rx_count]);
        self.fast_path_rx_count = 0;
        release_rx_slots(&self.rx, &mut self.rx_prefetch[self.rx_next..self.rx_count]);
        self.rx_next = 0;
        self.rx_count = 0;
    }
}

impl<B: BarAccess> PacketIo for Iavf<B> {
    #[inline] fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    #[inline] fn local_ip_mtu(&self) -> io::Result<Option<u32>> { Ok(Some(self.local_ip_mtu)) }
    #[inline] fn max_packet_len(&self) -> Option<usize> { Some(MAX_PACKET_LEN) }
    #[inline] fn tx_completion(&self) -> TxCompletion { TxCompletion::Counter }
    #[inline] fn tx_submissions_completed(&self) -> u64 { self.tx.submissions_completed() }
    #[inline] fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> { Box::new(self.tx_chunks.source()) }
    #[inline] fn tcp_checksum_offload(&self) -> bool { self.tx_checksum }
    #[inline] fn last_rx_rss_hash(&self) -> Option<u32> { self.last_rx_rss_hash }
    #[inline] fn rx_rss_toeplitz_key(&self) -> Option<&[u8]> { self.rss_toeplitz_key.as_deref() }
    #[inline] fn rx_lro_enabled(&self) -> bool { false }
    #[inline] fn rx_frame_budget(&self) -> Option<usize> { Some(self.rx.rx_frame_budget()) }
    #[inline] fn rx_frames_outstanding(&self) -> Option<usize> { Some(self.rx.rx_frames_outstanding()) }
    #[inline] fn rx_frame_truesize(&self) -> Option<u32> { Some(self.rx.rx_frame_truesize()) }
    #[inline] fn fast_path_burst_supported(&self) -> bool { self.rx_ts.is_none() }
    #[inline] fn fast_path_in_place_tx_supported(&self) -> bool { self.in_place_tx }

    #[inline]
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        Ok(DeviceCounters {
            rx_nombuf: self.rx.stats.rx_nombuf,
            rx_missed: Measurement::Unmeasured(Cow::Borrowed("an iavf queue does not read its VF's rx_discards; the iavf Port does")),
            tx_nombuf: self.tx.stats.tx_nombuf,
        })
    }

    #[cfg(feature = "rx-poll-window")]
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        self.previous_poll_ns.set(None);
        let window = self.poll_window.get();
        self.poll_window.set(ntcp_io::RxPollWindow { max_gap_ns: None, ..window });
        Some(window)
    }

    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        Ok(self.tx.reclaim_completed(budget))
    }

    fn flush_transmit(&mut self) -> io::Result<usize> {
        let _ = self.ring_tx_doorbell();
        Ok(0)
    }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        self.tcp_segmentation.then_some(TcpSegmentationCapabilities {
            max_aggregate_len: self.max_tso_bytes,
            max_segments: 64,
            max_wire_bytes: MAX_PACKET_LEN + 63 * 134,
            local_ip_mtu: self.local_ip_mtu,
            allow_psh: true,
            allow_cwr: false,
        })
    }

    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        TimestampCapabilities {
            rx_software: false, rx_hardware: self.rx_ts.is_some(),
            tx_software: false, tx_hardware: false, tx_completion_capacity: 0,
        }
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.receive_with_metadata(out).map(|opt| opt.map(|meta| meta.len))
    }

    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(comp) = self.pop_prefetched() else { return Ok(None); };
        let len = comp.len();
        if out.len() < len {
            self.rx.release_completion(comp);
            self.maybe_refill_rx(false);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "receive buffer shorter than packet"));
        }
        // SAFETY: `comp` is exclusively owned until released below.
        out[..len].copy_from_slice(unsafe { self.rx.completion_slice(&comp) });
        self.last_rx_rss_hash = comp.meta().rss_hash;
        let meta = self.build_rx_metadata(comp.meta(), len);
        self.rx.release_completion(comp);
        self.maybe_refill_rx(false);
        Ok(Some(meta))
    }

    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        let mut metadata = ReceivedPacket::default();
        self.receive_frame_into(scratch, frame, &mut metadata).map(|ok| ok.then_some(metadata))
    }

    fn receive_frame_into(&mut self, _scratch: &mut [u8], frame: &mut Option<RxFrame>, metadata: &mut ReceivedPacket) -> io::Result<bool> {
        let Some(comp) = self.pop_prefetched() else { return Ok(false); };
        self.last_rx_rss_hash = comp.meta().rss_hash;
        *metadata = self.build_rx_metadata(comp.meta(), comp.len());
        // SAFETY: `comp` came from `poll_one` and transfers into the frame.
        *frame = Some(unsafe { self.rx.promote_to_rx_frame(comp) });
        self.maybe_refill_rx(false);
        Ok(true)
    }

    fn consume_unannotated_frame(&mut self, consume: impl FnOnce(&[u8], RxChecksum) -> bool) -> BorrowedFrame {
        self.consume_unannotated_frame_with_rss(|bytes, checksum, _| consume(bytes, checksum))
    }

    fn consume_unannotated_frame_with_rss(&mut self, consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool) -> BorrowedFrame {
        if self.rx_ts.is_some() { return BorrowedFrame::Deferred; }
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(RX_BURST_LEN) == 0 { return BorrowedFrame::Empty; }
        let Some(comp) = self.rx_prefetch[self.rx_next].as_ref() else { return BorrowedFrame::Empty; };
        let meta = comp.meta();
        let checksum = if self.rx_checksum {
            if meta.l4_checksum == RxChecksum::Bad { return BorrowedFrame::Deferred; }
            meta.l4_checksum
        } else {
            RxChecksum::Unknown
        };
        let rss_hash = meta.rss_hash;
        // SAFETY: `comp` stays owned by `self.rx_prefetch` during `consume`.
        if !consume(unsafe { self.rx.completion_slice(comp) }, checksum, rss_hash) {
            return BorrowedFrame::Deferred;
        }
        let comp = self.rx_prefetch[self.rx_next].take().unwrap();
        self.rx_next += 1;
        self.last_rx_rss_hash = rss_hash;
        self.rx.release_completion(comp);
        self.maybe_refill_rx(false);
        BorrowedFrame::Consumed
    }

    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        if max < 2 || self.rx_ts.is_some() { return Some(1); }
        if self.rx_next == self.rx_count && self.refill_rx_prefetch(RX_BURST_LEN) == 0 { return None; }
        let avail = (self.rx_count - self.rx_next).min(max);
        if avail < 2 { return Some(1); }
        let first = self.rx_prefetch[self.rx_next].as_ref()?;
        let mut run = 1usize;
        while run < avail {
            let Some(next) = self.rx_prefetch[self.rx_next + run].as_ref() else { break; };
            if !self.completions_same_tcp_flow(first, next) { break; }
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
        if self.fast_path_rx_count != 0 {
            self.release_rx_burst(self.fast_path_rx_count);
        }
        if self.rx_ts.is_some() { return Ok(0); }
        let cap = out.len().min(RX_BURST_MAX);
        if cap == 0 || (self.rx_next == self.rx_count && self.refill_rx_prefetch(cap) == 0) {
            return Ok(0);
        }
        let take = (self.rx_count - self.rx_next).min(cap);
        for (i, dst) in out.iter_mut().take(take).enumerate() {
            let comp = self.rx_prefetch[self.rx_next + i].take().unwrap();
            *dst = match &comp {
                CompletedRx::Single { slot_idx, len, meta } => RxBurstSlot {
                    data: self.rx.slot_ptr(*slot_idx),
                    len: *len,
                    l3_good: self.rx_ipv4_checksum && meta.l3_ok,
                    l4_good: self.rx_checksum && meta.l4_checksum == RxChecksum::Good,
                    slot_token: i as u32,
                    rss_hash: meta.rss_hash.unwrap_or(0),
                    fdir_mark: meta.flow_mark,
                },
                CompletedRx::Scattered { .. } => RxBurstSlot {
                    data: ptr::null(), len: 0, l3_good: false, l4_good: false,
                    slot_token: i as u32, rss_hash: 0, fdir_mark: 0,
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
        if self.fast_path_rx_count == 0 { return; }
        release_rx_slots(&self.rx, &mut self.fast_path_rx[..self.fast_path_rx_count]);
        self.fast_path_rx_count = 0;
        self.maybe_refill_rx(false);
    }

    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        Ok(self.promote_rx_slot_with_metadata(slot_token)?.map(|(frame, _)| frame))
    }

    fn promote_rx_slot_with_metadata(&mut self, slot_token: u32) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        let idx = slot_token as usize;
        if idx >= self.fast_path_rx_count { return Ok(None); }
        let Some(comp) = self.fast_path_rx[idx].take() else { return Ok(None); };
        self.last_rx_rss_hash = comp.meta().rss_hash;
        let meta = self.build_rx_metadata(comp.meta(), comp.len());
        // SAFETY: `comp` was removed from the burst and transfers into the frame.
        Ok(Some((unsafe { self.rx.promote_to_rx_frame(comp) }, meta)))
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.submit_contiguous(packet, TxOffload::none()).map_err(transmit_error_to_io)
    }

    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if !self.tx_checksum {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "iavf TX TCP checksum offload disabled"));
        }
        let offload = self.scalar_offload(packet, packet.len(), false, true).map_err(transmit_error_to_io)?;
        self.submit_contiguous(packet, offload).map_err(transmit_error_to_io)
    }

    fn transmit_segmented(&mut self, packet: &[u8], request: TcpSegmentationRequest) -> Result<TxOutcome, TcpSegmentationError> {
        let (_, mss) = self.validate_segmentation(packet, packet.len(), request.segment_payload_len)?;
        Self::outcome(self.submit_retry(|s| s.tx.submit_copy_tso(packet, mss))).map_err(transmit_error_to_seg)
    }

    fn transmit_packet(&mut self, packet: &TxPacket<'_>, request: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        let total_len = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let TransmitRequest { ipv4_checksum_offload, tcp_checksum_offload, segmentation, timestamp, when } = request;
        if timestamp.is_some() || when.is_some() || (segmentation.is_some() && ipv4_checksum_offload) {
            return Err(TransmitError::Unsupported);
        }
        if total_len == 0 || total_len > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }
        if let Some(seg) = segmentation {
            let (_, mss) = self.validate_segmentation(packet.header, total_len, seg.segment_payload_len)?;
            return self.submit_tso(packet.header, packet.payload, total_len, mss);
        }
        let offload = self.scalar_offload(packet.header, total_len, ipv4_checksum_offload, tcp_checksum_offload)?;
        if packet.payload.is_empty() {
            return self.submit_contiguous(packet.header, offload);
        }
        let payload_len = total_len - packet.header.len();
        if !packet.header.is_empty()
            && payload_len >= self.tx_copybreak
            && packet.header.len() <= self.tx.bounce_pool().buf_size()
        {
            match self.submit_zero_copy(packet.header, packet.payload, offload) {
                Ok(done) => return Self::outcome(Ok(done)),
                Err(TxSubmitError::InvalidInput | TxSubmitError::TooManySegments) => {}
                Err(TxSubmitError::RingFull) => unreachable!("handled by submit_retry"),
            }
        }
        self.submit_gathered(packet.header, packet.payload, total_len, offload)
    }

    #[inline]
    fn transmit_fast_path_in_place_staged(&mut self, len: usize, flags: FastPathTxFlags, write: impl FnOnce(&mut [u8])) -> Result<TxOutcome, TransmitError> {
        self.check_fast_path_csum(flags)?;
        if len == 0 || len > MAX_PACKET_LEN || ((flags.ipv4_checksum_offload || flags.tcp_checksum_offload) && len < 54) {
            return Err(TransmitError::InvalidInput);
        }
        if !self.in_place_tx || len > self.tx.bounce_pool().buf_size() {
            return Err(TransmitError::Unsupported);
        }
        let mut write = Some(write);
        let res = self.submit_retry(|s| {
            s.tx.submit_in_place_with(len, |buf| {
                if let Some(w) = write.take() { w(buf); }
                fast_path_offload(buf, flags)
            })
        });
        Self::outcome(res)
    }

    #[inline]
    fn transmit_fast_path_copy_staged(&mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags) -> Result<TxOutcome, TransmitError> {
        self.check_fast_path_csum(flags)?;
        let total = header.len().checked_add(payload.len()).ok_or(TransmitError::InvalidInput)?;
        if total == 0 { return Err(TransmitError::InvalidInput); }
        if total > MAX_PACKET_LEN { return Err(TransmitError::Unsupported); }
        let offload = if flags.ipv4_checksum_offload || flags.tcp_checksum_offload {
            if header.len() < 54 { return Err(TransmitError::InvalidInput); }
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
