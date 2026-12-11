#![allow(dead_code)]

use ntcp_io::{
    ClockDescriptor, DeviceCounters, FastPathTxFlags, PacketIo, PacketLayer, PacketTimestamp,
    PacketTimestamps, RX_BURST_MAX, ReceivedPacket, RxBurstSlot, RxChecksum, RxFrame,
    RxFrameVtable, TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampPoint, TimestampSource, TransmitError, TransmitRequest,
    TxCompletion, TxOutcome, TxPacket,
};
use ntcp_native::*;
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::NonNull,
    sync::{Arc, Mutex, MutexGuard, mpsc},
    time::Duration,
};

pub const BUDGET: WorkBudget = WorkBudget::new(32, 32, 32, 32);
pub const BUDGET64: WorkBudget = WorkBudget::new(64, 64, 64, 64);
pub const FLUSH: WorkBudget = WorkBudget::new(0, 64, 0, 0);
pub const NO_RECEIVE: WorkBudget = WorkBudget::new(0, 32, 32, 32);
pub const MS: u64 = 1_000;
pub const SECOND: u64 = 1_000_000;
pub const PORT: u16 = 9000;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

pub const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 2];

pub const POOL_ELEMENT: usize = 2368;
const POOL_HEADROOM: usize = 128;

// ---------------------------------------------------------------------------
// Zero-copy DPDK-like receive frame pool
// ---------------------------------------------------------------------------

struct PoolElement(NonNull<u8>);
// SAFETY: each element is an owned heap allocation held by one owner at a time.
unsafe impl Send for PoolElement {}

struct PoolShared {
    free: Mutex<Vec<PoolElement>>,
    elements: usize,
}

impl Drop for PoolShared {
    fn drop(&mut self) {
        let free = self.free.get_mut().unwrap();
        assert_eq!(free.len(), self.elements, "every element is back");
        for element in free.drain(..) {
            // SAFETY: allocated by Pool::new as Box<[u8; POOL_ELEMENT]>, freed once.
            drop(unsafe { Box::from_raw(element.0.as_ptr().cast::<[u8; POOL_ELEMENT]>()) });
        }
    }
}

static POOL_FRAME: RxFrameVtable = RxFrameVtable { release: pool_release };
type PoolOut = (Arc<PoolShared>, PoolElement);

unsafe fn pool_release(context: *mut (), _token: usize) {
    let (shared, element) = *unsafe { Box::from_raw(context.cast::<PoolOut>()) };
    shared.free.lock().unwrap().push(element);
}

struct Pool {
    shared: Arc<PoolShared>,
    budget: usize,
    missed: u64,
}

impl Pool {
    fn new(elements: usize, budget: usize) -> Self {
        let free = (0..elements)
            .map(|_| {
                let ptr = Box::into_raw(Box::new([0u8; POOL_ELEMENT]));
                PoolElement(NonNull::new(ptr.cast::<u8>()).unwrap())
            })
            .collect();
        Self { shared: Arc::new(PoolShared { free: Mutex::new(free), elements }), budget, missed: 0 }
    }

    fn outstanding(&self) -> usize {
        self.shared.elements - self.shared.free.lock().unwrap().len()
    }

    fn receive_with(
        &mut self,
        mut receive: impl FnMut(&mut [u8]) -> io::Result<Option<ReceivedPacket>>,
        frame: &mut Option<RxFrame>,
    ) -> io::Result<Option<ReceivedPacket>> {
        loop {
            let Some(element) = self.shared.free.lock().unwrap().pop() else {
                if receive(&mut vec![0; 65536])?.is_none() {
                    return Ok(None);
                }
                self.missed += 1;
                continue;
            };
            let base = element.0.as_ptr();
            // SAFETY: element is exclusively owned until released.
            let room = unsafe { std::slice::from_raw_parts_mut(base.add(POOL_HEADROOM), POOL_ELEMENT - POOL_HEADROOM) };
            let Some(metadata) = receive(room)? else {
                self.shared.free.lock().unwrap().push(element);
                return Ok(None);
            };
            let data = NonNull::new(unsafe { base.add(POOL_HEADROOM) }).unwrap();
            let context = Box::into_raw(Box::new((self.shared.clone(), element))).cast();
            // SAFETY: initialized packet bytes remain immutable until pool_release.
            *frame = Some(unsafe {
                RxFrame::from_raw_parts(data, metadata.len as u32, POOL_ELEMENT as u32, &POOL_FRAME, context, 0)
            });
            return Ok(Some(metadata));
        }
    }
}

// ---------------------------------------------------------------------------
// Queue & Wire (universal Send PacketIo mock)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum RxItem {
    Packet(Vec<u8>, RxChecksum),
    Error(io::ErrorKind),
}

#[derive(Clone, Default)]
pub struct Queue(Arc<Mutex<VecDeque<RxItem>>>);

impl Queue {
    pub fn push(&self, packet: Vec<u8>) { self.push_item(RxItem::Packet(packet, RxChecksum::Unknown)); }
    pub fn push_with_csum(&self, packet: Vec<u8>, l4: RxChecksum) { self.push_item(RxItem::Packet(packet, l4)); }
    pub fn push_item(&self, item: RxItem) { self.0.lock().unwrap().push_back(item); }
    pub fn extend(&self, packets: impl IntoIterator<Item = Vec<u8>>) { self.extend_with_csum(packets, RxChecksum::Unknown); }
    pub fn extend_with_csum(&self, packets: impl IntoIterator<Item = Vec<u8>>, l4: RxChecksum) {
        let mut q = self.0.lock().unwrap();
        for p in packets { q.push_back(RxItem::Packet(p, l4)); }
    }
    fn pop_item(&self) -> Option<RxItem> { self.0.lock().unwrap().pop_front() }
    pub fn pop(&self) -> Option<Vec<u8>> {
        match self.pop_item()? { RxItem::Packet(p, _) => Some(p), RxItem::Error(_) => None }
    }
    pub fn drain(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().drain(..).filter_map(|i| match i { RxItem::Packet(p, _) => Some(p), _ => None }).collect()
    }
    pub fn packets(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().iter().filter_map(|i| match i { RxItem::Packet(p, _) => Some(p.clone()), _ => None }).collect()
    }
    pub fn remove(&self, idx: usize) -> Option<Vec<u8>> {
        match self.0.lock().unwrap().remove(idx)? { RxItem::Packet(p, _) => Some(p), RxItem::Error(_) => None }
    }
    pub fn clear(&self) { self.0.lock().unwrap().clear(); }
    pub fn truncate(&self, len: usize) { self.0.lock().unwrap().truncate(len); }
    pub fn len(&self) -> usize { self.0.lock().unwrap().len() }
    pub fn is_empty(&self) -> bool { self.0.lock().unwrap().is_empty() }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TxMode {
    #[default]
    Submit,
    Block,
    BlockTsoOnly,
    TsoUnsupported,
    TsoInvalidInput,
    Fail,
    FailAfterSubmit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SentKind {
    Scalar(usize, bool),
    Aggregate(usize, usize, bool),
}

#[derive(Clone, Debug)]
pub struct AggregateRecord {
    pub frame: Vec<u8>,
    pub segment_payload_len: usize,
    pub submitted: bool,
}

pub struct ArpGate {
    pub entered: mpsc::Sender<()>,
    pub release: mpsc::Receiver<()>,
}

#[derive(Default)]
pub struct WireState {
    pub tx_mode: TxMode,
    pub block_every: Option<usize>,
    pub tx_attempts: usize,
    pub fail_after: Option<usize>,
    pub lose_all: bool,
    pub drop_next_data: bool,
    pub prng_loss: u64,
    pub lose_cut_indices: Vec<usize>,
    pub strip_syn_mss: bool,
    pub record_sent: bool,
    pub sent: Vec<Vec<u8>>,
    pub record_tso: bool,
    pub tso_sent: Vec<SentKind>,
    pub data_segments: Vec<(usize, bool)>,
    pub record_aggregates: bool,
    pub aggregates: Vec<AggregateRecord>,
    pub record_seqs: bool,
    pub sent_seqs: Vec<u32>,
    pub tx_calls: usize,
    pub tx_frames: usize,
    pub cut_count: usize,
    pub aggregates_count: usize,
    pub offloaded_count: usize,
    pub tx_completion: TxCompletion,
    pub tx_completed: u64,
    pub rx_hw_clock: Option<ClockDescriptor>,
    pub rx_tick: u64,
    pub device_counters: DeviceCounters,
    pub device_counters_calls: usize,
    pub rx_frames_outstanding_override: Option<usize>,
}

#[derive(Clone, Default)]
pub struct WireControl(Arc<Mutex<WireState>>);

impl WireControl {
    pub fn lock(&self) -> MutexGuard<'_, WireState> { self.0.lock().unwrap() }
    pub fn set_blocked(&self, b: bool) { self.lock().tx_mode = if b { TxMode::Block } else { TxMode::Submit }; }
    pub fn set_tx_mode(&self, mode: TxMode) { self.lock().tx_mode = mode; }
    pub fn set_block_every(&self, period: Option<usize>) { self.lock().block_every = period; }
    pub fn set_fail_after(&self, left: Option<usize>) { self.lock().fail_after = left; }
    pub fn set_lose_all(&self, lose: bool) { self.lock().lose_all = lose; }
    pub fn set_drop_next_data(&self, drop: bool) { self.lock().drop_next_data = drop; }
    pub fn set_prng_loss(&self, seed: u64) { self.lock().prng_loss = seed; }
    pub fn lose_cut(&self, indices: impl IntoIterator<Item = usize>) { self.lock().lose_cut_indices.extend(indices); }
    pub fn set_tx_completed(&self, n: u64) { self.lock().tx_completed = n; }
    pub fn set_rx_hw_clock(&self, clock: Option<ClockDescriptor>) { self.lock().rx_hw_clock = clock; }
    pub fn set_device_counters(&self, c: DeviceCounters) { self.lock().device_counters = c; }
    pub fn device_counters_calls(&self) -> usize { self.lock().device_counters_calls }
    pub fn tx_calls(&self) -> usize { self.lock().tx_calls }
    pub fn tx_frames(&self) -> usize { self.lock().tx_frames }
    pub fn cut_count(&self) -> usize { self.lock().cut_count }
    pub fn aggregates_count(&self) -> usize { self.lock().aggregates_count }
    pub fn offloaded_count(&self) -> usize { self.lock().offloaded_count }
    pub fn take_sent(&self) -> Vec<Vec<u8>> { std::mem::take(&mut self.lock().sent) }
    pub fn sent_snapshot(&self) -> Vec<Vec<u8>> { self.lock().sent.clone() }
    pub fn sent_len(&self) -> usize { self.lock().sent.len() }
    pub fn clear_sent(&self) { self.lock().sent.clear(); }
    pub fn take_tso_sent(&self) -> Vec<SentKind> { std::mem::take(&mut self.lock().tso_sent) }
    pub fn data_segments(&self) -> Vec<(usize, bool)> { self.lock().data_segments.clone() }
    pub fn clear_tso_logs(&self) { let mut s = self.lock(); s.tso_sent.clear(); s.data_segments.clear(); }
    pub fn aggregates(&self) -> Vec<AggregateRecord> { self.lock().aggregates.clone() }
    pub fn sent_seqs_len(&self) -> usize { self.lock().sent_seqs.len() }
    pub fn sent_seqs_empty(&self) -> bool { self.lock().sent_seqs.is_empty() }
    pub fn retransmitted(&self) -> usize {
        let mut seqs = self.lock().sent_seqs.clone();
        let all = seqs.len();
        seqs.sort_unstable();
        seqs.dedup();
        all - seqs.len()
    }
}

pub struct Wire {
    layer: PacketLayer,
    max_packet_len: Option<usize>,
    incoming: Queue,
    outgoing: Queue,
    tso: Option<TcpSegmentationCapabilities>,
    tcp_checksum_offload: bool,
    pool: Option<Pool>,
    arp_gate: Option<ArpGate>,
    ctrl: WireControl,
}

impl Wire {
    pub fn new(layer: PacketLayer, incoming: Queue, outgoing: Queue) -> Self {
        let max_len = match layer { PacketLayer::Ip => 1500, PacketLayer::Ethernet => 1514 };
        Self {
            layer, max_packet_len: Some(max_len), incoming, outgoing,
            tso: None, tcp_checksum_offload: false, pool: None, arp_gate: None, ctrl: WireControl::default(),
        }
    }
    pub fn ip(incoming: Queue, outgoing: Queue) -> Self { Self::new(PacketLayer::Ip, incoming, outgoing) }
    pub fn ethernet(incoming: Queue, outgoing: Queue) -> Self { Self::new(PacketLayer::Ethernet, incoming, outgoing) }
    pub fn pair(layer: PacketLayer) -> (Self, Self) {
        let (a, b) = (Queue::default(), Queue::default());
        (Self::new(layer, a.clone(), b.clone()), Self::new(layer, b, a))
    }
    pub fn ip_pair() -> (Self, Self) { Self::pair(PacketLayer::Ip) }
    pub fn ctrl(&self) -> WireControl { self.ctrl.clone() }
    pub fn incoming(&self) -> Queue { self.incoming.clone() }
    pub fn outgoing(&self) -> Queue { self.outgoing.clone() }
    pub fn with_max_packet_len(mut self, len: usize) -> Self { self.max_packet_len = Some(len); self }
    pub fn with_tso(mut self, caps: Option<TcpSegmentationCapabilities>) -> Self {
        self.tso = caps;
        if caps.is_some() { self.max_packet_len = Some(65589); }
        self
    }
    pub fn with_tcp_checksum_offload(mut self, enabled: bool) -> Self { self.tcp_checksum_offload = enabled; self }
    pub fn with_tx_completion(self, c: TxCompletion) -> Self { self.ctrl.lock().tx_completion = c; self }
    pub fn with_frame_pool(mut self, elements: usize, budget: usize) -> Self { self.pool = Some(Pool::new(elements, budget)); self }
    pub fn with_record_sent(self) -> Self { self.ctrl.lock().record_sent = true; self }
    pub fn with_record_tso(self) -> Self { self.ctrl.lock().record_tso = true; self }
    pub fn with_record_aggregates(self) -> Self {
        { let mut s = self.ctrl.lock(); s.record_aggregates = true; s.record_seqs = true; }
        self
    }
    pub fn with_strip_syn_mss(self, strip: bool) -> Self { self.ctrl.lock().strip_syn_mss = strip; self }
    pub fn with_rx_frames_outstanding(self, count: usize) -> Self { self.ctrl.lock().rx_frames_outstanding_override = Some(count); self }
    pub fn with_arp_gate(mut self, gate: ArpGate) -> Self { self.arp_gate = Some(gate); self }

    fn receive_meta(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(item) = self.incoming.pop_item() else { return Ok(None) };
        match item {
            RxItem::Error(kind) => Err(kind.into()),
            RxItem::Packet(packet, l4_checksum) => {
                assert!(packet.len() <= out.len());
                out[..packet.len()].copy_from_slice(&packet);
                let mut s = self.ctrl.lock();
                let timestamps = s.rx_hw_clock.map_or_else(PacketTimestamps::default, |clock| {
                    s.rx_tick += 1;
                    PacketTimestamps {
                        software: None,
                        hardware: Some(PacketTimestamp {
                            value: s.rx_tick,
                            source: TimestampSource::Hardware,
                            point: TimestampPoint::DeviceReceive,
                            clock,
                        }),
                    }
                });
                Ok(Some(ReceivedPacket { len: packet.len(), timestamps, tcp_segment_size: None, l4_checksum }))
            }
        }
    }

    fn deliver_frame(&self, frame: Vec<u8>, s: &mut WireState, lost: bool) {
        if s.record_tso {
            let (_, tcp, payload) = tcp_layout(&frame, self.layer);
            if frame.len() > payload {
                s.data_segments.push((frame.len() - payload, frame[tcp + 13] & PSH != 0));
            }
        }
        if s.record_seqs {
            let (ip, tcp, payload) = tcp_layout(&frame, self.layer);
            if ip + ip_total_len(&frame[ip..]) > payload {
                s.sent_seqs.push(u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap()));
            }
        }
        if s.record_sent {
            s.sent.push(frame.clone());
        }
        if lost || s.lose_all {
            return;
        }
        if s.drop_next_data && frame_tcp_payload_len(&frame, self.layer) != 0 {
            s.drop_next_data = false;
            return;
        }
        if s.prng_loss != 0 && frame_tcp_payload_len(&frame, self.layer) != 0 {
            let mut x = s.prng_loss;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.prng_loss = x;
            if x.is_multiple_of(16) {
                return;
            }
        }
        s.tx_frames += 1;
        self.outgoing.push(frame);
    }
}

impl PacketIo for Wire {
    fn layer(&self) -> PacketLayer { self.layer }

    fn max_packet_len(&self) -> Option<usize> {
        if self.pool.is_some() {
            self.max_packet_len.map(|len| len.min(POOL_ELEMENT - POOL_HEADROOM))
        } else {
            self.max_packet_len
        }
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(self.receive_meta(out)?.map(|p| p.len))
    }

    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        self.receive_meta(out)
    }

    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        let Some(mut pool) = self.pool.take() else {
            let Some(meta) = self.receive_meta(scratch)? else { return Ok(None) };
            *frame = Some(RxFrame::copy_from_slice(&scratch[..meta.len]));
            return Ok(Some(meta));
        };
        let res = pool.receive_with(|out| self.receive_meta(out), frame);
        self.pool = Some(pool);
        res
    }

    fn rx_frame_budget(&self) -> Option<usize> { self.pool.as_ref().map(|p| p.budget) }

    fn rx_frames_outstanding(&self) -> Option<usize> {
        self.pool.as_ref().map(Pool::outstanding).or_else(|| self.ctrl.lock().rx_frames_outstanding_override)
    }

    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        TimestampCapabilities { rx_hardware: self.ctrl.lock().rx_hw_clock.is_some(), ..Default::default() }
    }

    fn device_counters(&self) -> DeviceCounters {
        let mut s = self.ctrl.lock();
        s.device_counters_calls += 1;
        let mut c = s.device_counters;
        if let Some(pool) = &self.pool {
            c.rx_missed = c.rx_missed.saturating_add(pool.missed);
        }
        c
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if self.layer == PacketLayer::Ethernet
            && packet.len() >= 14
            && ethertype(packet) == 0x0806
            && let Some(gate) = &self.arp_gate
        {
            gate.entered.send(()).unwrap();
            let _ = gate.release.recv_timeout(Duration::from_secs(10));
        }
        let mut s = self.ctrl.lock();
        s.tx_calls += 1;
        let attempt = s.tx_attempts;
        s.tx_attempts += 1;
        if let Some(period) = s.block_every
            && (period == 0 || attempt.is_multiple_of(period))
        {
            return Ok(TxOutcome::WouldBlock);
        }
        match s.tx_mode {
            TxMode::Block => return Ok(TxOutcome::WouldBlock),
            TxMode::Fail => return Err(io::Error::other("transmit failed")),
            _ => {}
        }
        if let Some(left) = s.fail_after {
            if left == 0 {
                return Err(io::Error::other("transmit failed"));
            }
            s.fail_after = Some(left - 1);
        }
        if s.record_aggregates {
            assert!(packet.len() <= 1500 + l2_len(self.layer));
        }
        let mut frame = packet.to_vec();
        if s.strip_syn_mss {
            strip_ipv4_syn_mss(&mut frame);
        }
        if s.record_tso {
            let (_, tcp, payload) = tcp_layout(&frame, self.layer);
            if frame.len() > payload {
                s.tso_sent.push(SentKind::Scalar(frame.len() - payload, frame[tcp + 13] & PSH != 0));
            }
        }
        self.deliver_frame(frame, &mut s, false);
        if s.tx_mode == TxMode::FailAfterSubmit {
            s.tx_mode = TxMode::Submit;
            return Err(io::Error::other("uncertain submission"));
        }
        Ok(TxOutcome::Submitted)
    }

    fn tcp_checksum_offload(&self) -> bool { self.tcp_checksum_offload }

    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        assert!(self.tcp_checksum_offload);
        let mut s = self.ctrl.lock();
        s.offloaded_count += 1;
        let mut frame = packet.to_vec();
        complete_tcp_checksum(&mut frame);
        self.deliver_frame(frame, &mut s, false);
        Ok(TxOutcome::Submitted)
    }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> { self.tso }

    fn transmit_segmented(
        &mut self,
        packet: &[u8],
        request: TcpSegmentationRequest,
    ) -> std::result::Result<TxOutcome, TcpSegmentationError> {
        let caps = self.tso.expect("only offered with TSO capabilities");
        let mut s = self.ctrl.lock();
        let mode = s.tx_mode;
        if s.record_aggregates {
            s.aggregates.push(AggregateRecord {
                frame: packet.to_vec(),
                segment_payload_len: request.segment_payload_len,
                submitted: mode == TxMode::Submit,
            });
        }
        match mode {
            TxMode::Submit | TxMode::FailAfterSubmit => {}
            TxMode::Block | TxMode::BlockTsoOnly => return Ok(TxOutcome::WouldBlock),
            TxMode::TsoUnsupported | TxMode::Fail => return Err(TcpSegmentationError::Unsupported),
            TxMode::TsoInvalidInput => return Err(TcpSegmentationError::InvalidInput),
        }
        assert!(packet.len() <= caps.max_aggregate_len);
        let (ip, tcp, payload) = tcp_layout(packet, self.layer);
        assert_eq!(packet[tcp + 16..tcp + 18], [0, 0]);
        if packet[ip] >> 4 == 4 {
            assert_eq!(packet[ip + 10..ip + 12], [0, 0]);
        }
        let segments = cut_tso(packet, self.layer, request.segment_payload_len);
        s.aggregates_count += 1;
        if s.record_tso {
            s.tso_sent.push(SentKind::Aggregate(segments.len(), packet.len() - payload, packet[tcp + 13] & PSH != 0));
        }
        for seg in segments {
            let n = s.cut_count;
            s.cut_count += 1;
            let lost = s.lose_cut_indices.contains(&n);
            self.deliver_frame(seg, &mut s, lost);
        }
        Ok(TxOutcome::Submitted)
    }

    fn tx_completion(&self) -> TxCompletion { self.ctrl.lock().tx_completion }
    fn tx_submissions_completed(&self) -> u64 { self.ctrl.lock().tx_completed }
}

// ---------------------------------------------------------------------------
// BurstWire (Ethernet fast-path burst backend)
// ---------------------------------------------------------------------------

pub struct BurstWire {
    incoming: Queue,
    outgoing: Queue,
    active_burst: Vec<Option<Box<[u8]>>>,
    fast_tx_stage: Vec<Vec<u8>>,
    pkt_tx_stage: Vec<Vec<u8>>,
    mtu: usize,
}

impl BurstWire {
    pub fn new(incoming: Queue, outgoing: Queue, mtu: usize) -> Self {
        Self {
            incoming, outgoing, mtu,
            active_burst: Vec::with_capacity(RX_BURST_MAX),
            fast_tx_stage: Vec::with_capacity(256),
            pkt_tx_stage: Vec::with_capacity(256),
        }
    }

    fn finish_frame(frame: &mut Vec<u8>, ipv4_csum_offload: bool) {
        if ipv4_csum_offload && frame.len() >= 34 && frame[12..14] == [0x08, 0x00] && frame[14] == 0x45 {
            frame[24..26].fill(0);
            let sum = checksum(&frame[14..34]);
            frame[24..26].copy_from_slice(&sum.to_be_bytes());
        }
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
    }
}

impl PacketIo for BurstWire {
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn max_packet_len(&self) -> Option<usize> { Some(self.mtu + 14) }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(pkt) = self.incoming.pop() else { return Ok(None) };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let mut frame = Vec::with_capacity(packet.len().max(60));
        frame.extend_from_slice(packet);
        Self::finish_frame(&mut frame, false);
        self.outgoing.push(frame);
        Ok(TxOutcome::Submitted)
    }
    fn transmit_packet(&mut self, packet: &TxPacket<'_>, req: TransmitRequest) -> std::result::Result<TxOutcome, TransmitError> {
        if req.segmentation.is_some() || req.ipv4_checksum_offload || req.tcp_checksum_offload {
            return Err(TransmitError::Unsupported);
        }
        let len = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let mut frame = Vec::with_capacity(len.max(60));
        frame.extend_from_slice(packet.header);
        for part in packet.payload { frame.extend_from_slice(part.bytes()); }
        Self::finish_frame(&mut frame, false);
        self.pkt_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }
    fn flush_transmit(&mut self) -> io::Result<usize> {
        self.outgoing.extend(self.pkt_tx_stage.drain(..));
        Ok(0)
    }
    fn fast_path_burst_supported(&self) -> bool { true }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.active_burst.clear();
        let (cap, mut n) = (out.len().min(RX_BURST_MAX), 0);
        while n < cap {
            let Some(pkt) = self.incoming.pop() else { break };
            let boxed = pkt.into_boxed_slice();
            out[n] = RxBurstSlot {
                data: boxed.as_ptr(), len: boxed.len() as u16, l3_good: true, l4_good: true,
                slot_token: n as u32, rss_hash: 0, fdir_mark: 0,
            };
            self.active_burst.push(Some(boxed));
            n += 1;
        }
        Ok(n)
    }
    fn release_rx_burst(&mut self, count: usize) {
        assert!(count <= self.active_burst.len());
        self.active_burst.clear();
    }
    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        Ok(self.active_burst.get_mut(slot_token as usize).and_then(Option::take).map(|b| RxFrame::copy_from_slice(&b)))
    }
    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> std::result::Result<TxOutcome, TransmitError> {
        if flags.tcp_checksum_offload { return Err(TransmitError::Unsupported); }
        let mut frame = Vec::with_capacity((header.len() + payload.len()).max(60));
        frame.extend_from_slice(header);
        frame.extend_from_slice(payload);
        Self::finish_frame(&mut frame, flags.ipv4_checksum_offload);
        self.fast_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        self.outgoing.extend(self.fast_tx_stage.drain(..));
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// TSO presets & segmentation simulator
// ---------------------------------------------------------------------------

pub fn tso_dpdk() -> TcpSegmentationCapabilities {
    TcpSegmentationCapabilities {
        max_aggregate_len: 65535, max_segments: 64, max_wire_bytes: 65535 + 63 * 114,
        local_ip_mtu: 1500, allow_psh: false, allow_cwr: false,
    }
}

pub fn tso_mlx5() -> TcpSegmentationCapabilities {
    TcpSegmentationCapabilities { allow_psh: true, ..tso_dpdk() }
}

fn l2_len(layer: PacketLayer) -> usize { usize::from(layer == PacketLayer::Ethernet) * 14 }

pub fn tcp_layout(frame: &[u8], layer: PacketLayer) -> (usize, usize, usize) {
    let ip = l2_len(layer);
    let tcp = ip + ip_header_len(&frame[ip..]);
    (ip, tcp, tcp + usize::from(frame[tcp + 12] >> 4) * 4)
}

fn cut_tso(frame: &[u8], layer: PacketLayer, mss: usize) -> Vec<Vec<u8>> {
    let (ip, tcp, payload) = tcp_layout(frame, layer);
    let data = &frame[payload..];
    let count = data.len().div_ceil(mss);
    let sequence = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap());
    let meta = ip_metadata(&frame[ip..]);
    (0..count)
        .map(|n| {
            let mut s = frame[..payload].to_vec();
            s.extend_from_slice(&data[n * mss..((n + 1) * mss).min(data.len())]);
            let tcp_len = s.len() - tcp;
            if s[ip] >> 4 == 4 {
                let ip_len = (s.len() - ip) as u16;
                s[ip + 2..ip + 4].copy_from_slice(&ip_len.to_be_bytes());
                s[ip + 10..ip + 12].fill(0);
                let sum = checksum(&s[ip..tcp]);
                s[ip + 10..ip + 12].copy_from_slice(&sum.to_be_bytes());
            } else {
                s[ip + 4..ip + 6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            }
            s[tcp + 4..tcp + 8].copy_from_slice(&sequence.wrapping_add((n * mss) as u32).to_be_bytes());
            if n + 1 != count { s[tcp + 13] &= !0x09; }
            if n != 0 { s[tcp + 13] &= !0x80; }
            s[tcp + 16..tcp + 18].fill(0);
            let sum = ntcp::wire::checksum(meta, &s[tcp..]).unwrap();
            s[tcp + 16..tcp + 18].copy_from_slice(&sum.to_be_bytes());
            if layer == PacketLayer::Ethernet && s.len() < 60 { s.resize(60, 0); }
            s
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Checksums, packet builders, and packet inspectors
// ---------------------------------------------------------------------------

pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> u16 {
    let mut p = Vec::with_capacity(12 + payload.len());
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend([0, proto]);
    p.extend((payload.len() as u16).to_be_bytes());
    p.extend(payload);
    checksum(&p)
}

pub fn checksum6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, payload: &[u8]) -> u16 {
    let mut p = Vec::with_capacity(40 + payload.len());
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend((payload.len() as u32).to_be_bytes());
    p.extend([0, 0, 0, proto]);
    p.extend(payload);
    checksum(&p)
}

fn complete_tcp_checksum(packet: &mut [u8]) {
    assert_eq!((packet[0] >> 4, packet[9]), (4, 6));
    let header = usize::from(packet[0] & 15) * 4;
    let mut pseudo = packet[12..20].to_vec();
    pseudo.extend([0, 6]);
    pseudo.extend(((packet.len() - header) as u16).to_be_bytes());
    let tcp = &mut packet[header..];
    assert_eq!(tcp[16..18], (!checksum(&pseudo)).to_be_bytes());
    let sum = checksum(tcp);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
}

fn strip_ipv4_syn_mss(frame: &mut [u8]) {
    if frame.len() < 40 || (frame[0] >> 4) != 4 || frame[9] != 6 { return; }
    let ihl = usize::from(frame[0] & 0x0f) * 4;
    if frame[ihl + 13] & SYN == 0 { return; }
    let (mut pos, end) = (ihl + 20, (ihl + usize::from(frame[ihl + 12] >> 4) * 4).min(frame.len()));
    let mut modified = false;
    while pos < end {
        match frame[pos] {
            0 => break,
            1 => pos += 1,
            2 if pos + 4 <= end && frame[pos + 1] == 4 => { frame[pos..pos + 4].fill(1); modified = true; pos += 4; }
            _ => pos += usize::from(frame.get(pos + 1).copied().unwrap_or(2)).max(2),
        }
    }
    if modified {
        frame[ihl + 16..ihl + 18].fill(0);
        let src = Ipv4Addr::from(<[u8; 4]>::try_from(&frame[12..16]).unwrap());
        let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&frame[16..20]).unwrap());
        let sum = checksum4(src, dst, 6, &frame[ihl..]);
        frame[ihl + 16..ihl + 18].copy_from_slice(&sum.to_be_bytes());
    }
}

pub fn ipv4_with(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, fragment: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 0, 0, 7, 0, 0, 64, proto, 0, 0];
    p[2..4].copy_from_slice(&(20 + payload.len() as u16).to_be_bytes());
    p[6..8].copy_from_slice(&fragment.to_be_bytes());
    p.extend(src.octets());
    p.extend(dst.octets());
    let sum = checksum(&p);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend(payload);
    p
}

pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    ipv4_with(src, dst, proto, 0x4000, payload)
}

pub fn ipv6_with(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, hop_limit: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0, 0, 0, proto, hop_limit];
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend(payload);
    p
}

pub fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    ipv6_with(src, dst, proto, 64, payload)
}

fn udp_segment(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut seg = Vec::with_capacity(8 + payload.len());
    seg.extend(sport.to_be_bytes());
    seg.extend(dport.to_be_bytes());
    seg.extend(((8 + payload.len()) as u16).to_be_bytes());
    seg.extend([0, 0]);
    seg.extend(payload);
    seg
}

pub fn udp4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut seg = udp_segment(sport, dport, payload);
    let sum = checksum4(src, dst, 17, &seg);
    seg[6..8].copy_from_slice(&sum.to_be_bytes());
    ipv4(src, dst, 17, &seg)
}

pub fn udp6(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut seg = udp_segment(sport, dport, payload);
    let sum = checksum6(src, dst, 17, &seg);
    seg[6..8].copy_from_slice(&sum.to_be_bytes());
    ipv6(src, dst, 17, &seg)
}

#[allow(clippy::too_many_arguments)]
pub fn tcp_packet(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut seg = vec![0; 20 + payload.len()];
    seg[0..2].copy_from_slice(&sport.to_be_bytes());
    seg[2..4].copy_from_slice(&dport.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = 5 << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&65535u16.to_be_bytes());
    seg[20..].copy_from_slice(payload);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let sum = checksum4(s, d, 6, &seg);
            seg[16..18].copy_from_slice(&sum.to_be_bytes());
            ipv4(s, d, 6, &seg)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let sum = checksum6(s, d, 6, &seg);
            seg[16..18].copy_from_slice(&sum.to_be_bytes());
            ipv6(s, d, 6, &seg)
        }
        _ => panic!("mismatched IP families"),
    }
}

pub fn icmp4_msg(kind: u8, code: u8, rest: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let mut msg = vec![kind, code, 0, 0];
    msg.extend(rest);
    msg.extend(quote);
    let sum = checksum(&msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    msg
}

pub fn icmp4_echo(id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut rest = [0; 4];
    rest[0..2].copy_from_slice(&id.to_be_bytes());
    rest[2..4].copy_from_slice(&seq.to_be_bytes());
    icmp4_msg(8, 0, rest, data)
}

pub fn icmp6_echo(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut msg = vec![128, 0, 0, 0];
    msg.extend(id.to_be_bytes());
    msg.extend(seq.to_be_bytes());
    msg.extend(data);
    let sum = checksum6(src, dst, 58, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    msg
}

pub fn eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity((14 + payload.len()).max(60));
    frame.extend(dst);
    frame.extend(src);
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame.resize(frame.len().max(60), 0);
    frame
}

pub fn ethertype(frame: &[u8]) -> u16 { u16::from_be_bytes([frame[12], frame[13]]) }

pub fn arp_request(sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> ntcp_arp::Arp {
    ntcp_arp::Arp { operation: ntcp_arp::Operation::Request, sender_mac, sender_ip, target_mac: [0; 6], target_ip }
}

pub fn arp_reply(sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_mac: [u8; 6], target_ip: Ipv4Addr) -> ntcp_arp::Arp {
    ntcp_arp::Arp { operation: ntcp_arp::Operation::Reply, sender_mac, sender_ip, target_mac, target_ip }
}

pub fn arp_frame(dst: [u8; 6], arp: &ntcp_arp::Arp) -> Vec<u8> {
    let mut out = vec![0; 60];
    let len = ntcp_arp::encode_frame(&mut out, arp.sender_mac, dst, arp).unwrap();
    out.truncate(len);
    out
}

pub fn arps(frames: &[Vec<u8>]) -> Vec<([u8; 6], ntcp_arp::Arp)> {
    frames.iter().filter_map(|f| ntcp_arp::parse_frame(f).ok()).map(|(d, _, a)| (d, a)).collect()
}

pub fn eth_ipv4(frames: &[Vec<u8>]) -> Vec<&Vec<u8>> {
    frames.iter().filter(|f| ethertype(f) == 0x0800).collect()
}

pub fn ip_header_len(ip: &[u8]) -> usize {
    if ip[0] >> 4 == 6 { 40 } else { usize::from(ip[0] & 0x0f) * 4 }
}

pub fn ip_total_len(ip: &[u8]) -> usize {
    if ip[0] >> 4 == 6 { 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]])) } else { usize::from(u16::from_be_bytes([ip[2], ip[3]])) }
}

fn ip_metadata(ip: &[u8]) -> ntcp::IpMetadata {
    if ip[0] >> 4 == 4 {
        ntcp::IpMetadata {
            source: IpAddr::from(<[u8; 4]>::try_from(&ip[12..16]).unwrap()),
            destination: IpAddr::from(<[u8; 4]>::try_from(&ip[16..20]).unwrap()),
        }
    } else {
        ntcp::IpMetadata {
            source: IpAddr::from(<[u8; 16]>::try_from(&ip[8..24]).unwrap()),
            destination: IpAddr::from(<[u8; 16]>::try_from(&ip[24..40]).unwrap()),
        }
    }
}

pub fn tcp_slice(ip: &[u8]) -> &[u8] { &ip[ip_header_len(ip)..] }
pub fn tcp_flags(ip: &[u8]) -> u8 { tcp_slice(ip)[13] }

pub fn tcp_payload_len(ip: &[u8]) -> usize {
    let proto = if ip[0] >> 4 == 6 { ip[6] } else { ip[9] };
    if proto != 6 { return 0; }
    let ihl = ip_header_len(ip);
    ip_total_len(ip).saturating_sub(ihl + usize::from(ip[ihl + 12] >> 4) * 4)
}

fn frame_tcp_payload_len(frame: &[u8], layer: PacketLayer) -> usize {
    let ip = l2_len(layer);
    if frame.len() < ip + 20 || (layer == PacketLayer::Ethernet && ethertype(frame) != 0x0800 && ethertype(frame) != 0x86dd) {
        return 0;
    }
    tcp_payload_len(&frame[ip..])
}

pub fn tcp_ports(ip: &[u8]) -> (u16, u16) {
    let tcp = tcp_slice(ip);
    (u16::from_be_bytes([tcp[0], tcp[1]]), u16::from_be_bytes([tcp[2], tcp[3]]))
}

pub fn tcp_option(ip: &[u8], wanted: u8) -> Option<&[u8]> {
    let tcp = tcp_slice(ip);
    let mut opts = &tcp[20..usize::from(tcp[12] >> 4) * 4];
    while let [kind, rest @ ..] = opts {
        match kind {
            0 => return None,
            1 => opts = rest,
            _ => {
                let len = usize::from(*rest.first()?).max(2).min(opts.len());
                if *kind == wanted { return Some(&opts[2..len]); }
                opts = &opts[len..];
            }
        }
    }
    None
}

pub fn window_scale(ip: &[u8]) -> Option<u8> { tcp_option(ip, 3)?.first().copied() }

pub fn window_field(ip: &[u8]) -> usize {
    let tcp = tcp_slice(ip);
    usize::from(u16::from_be_bytes([tcp[14], tcp[15]]))
}

pub fn fragment_piece(ip: &[u8], id: u32, start: usize, end: usize) -> Vec<u8> {
    let (header, data) = (ip_header_len(ip), &ip[ip_header_len(ip)..]);
    let more = end < data.len();
    let mut p = ip[..header].to_vec();
    if ip[0] >> 4 == 6 {
        p[4..6].copy_from_slice(&((8 + end - start) as u16).to_be_bytes());
        p[6] = 44;
        p.extend([ip[6], 0]);
        p.extend((start as u16 | u16::from(more)).to_be_bytes());
        p.extend(id.to_be_bytes());
    } else {
        p[2..4].copy_from_slice(&((header + end - start) as u16).to_be_bytes());
        p[4..6].copy_from_slice(&(id as u16).to_be_bytes());
        p[6..8].copy_from_slice(&(u16::from(more) << 13 | (start / 8) as u16).to_be_bytes());
        p[10..12].fill(0);
        let sum = checksum(&p);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    p.extend(&data[start..end]);
    p
}

pub fn fragment_ip(ip: &[u8], limit: usize, id: u32) -> Vec<Vec<u8>> {
    let header = ip_header_len(ip);
    let room = (limit - header - usize::from(ip[0] >> 4 == 6) * 8) & !7;
    let data = ip.len() - header;
    (0..data).step_by(room).map(|s| fragment_piece(ip, id, s, (s + room).min(data))).collect()
}

// ---------------------------------------------------------------------------
// Network / Station / Pair helpers
// ---------------------------------------------------------------------------

pub fn pattern(len: usize) -> Vec<u8> { (0..len).map(|i| (i * 7 % 251) as u8).collect() }

pub fn drain_events<P: PacketIo>(network: &mut Network<P>) -> Vec<Event> {
    let (mut result, mut out) = (Vec::new(), [Event::NetworkStopped; 16]);
    loop {
        let r = network.drain_events(&mut out);
        result.extend_from_slice(&out[..r.written]);
        if !r.more { return result; }
    }
}

pub fn drain_timestamps<P: PacketIo>(network: &mut Network<P>, conn: ConnId) -> Vec<TimestampEvent> {
    let placeholder = TimestampEvent {
        connection: conn,
        observation: TxTimestampEvent {
            cookie: 0, target: 0, stage: TxTimestampStage::Scheduled,
            source: TxTimestampSource::Software, outcome: TxTimestampOutcome::Cancelled,
        },
    };
    let (mut events, mut out) = (Vec::new(), [placeholder; 16]);
    loop {
        let r = network.drain_timestamps(&mut out);
        events.extend_from_slice(&out[..r.written]);
        if !r.more { return events; }
    }
}

pub fn read_all<P: PacketIo>(network: &mut Network<P>, id: ConnId) -> Vec<u8> {
    let (mut result, mut buf) = (Vec::new(), [0u8; 16384]);
    loop {
        match network.try_read(id, &mut buf) {
            Ok(ReadOutcome::Data { len, .. }) => result.extend_from_slice(&buf[..len]),
            Err(e) if e.is_would_block() => return result,
            Ok(ReadOutcome::Eof) => return result,
            other => panic!("read_all: {other:?}"),
        }
    }
}

pub fn write_all<P: PacketIo>(network: &mut Network<P>, id: ConnId, data: &[u8]) -> usize {
    match network.try_write(id, data, WriteOptions::default()) {
        Ok(r) => r.accepted,
        Err(e) if e.is_would_block() => 0,
        Err(e) => panic!("write_all: {e:?}"),
    }
}

pub fn base_config(addr: IpAddr) -> NetworkConfig {
    let mut c = NetworkConfig::new(addr, 1500);
    c.tcp.max_connections = 8;
    c.tcp.max_listeners = 2;
    c
}

pub fn eth_arp_config(local: Ipv4Addr, mac: [u8; 6], gateway: Option<Ipv4Addr>) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::V4(local), 1500);
    cfg.tcp.max_connections = 4;
    cfg.tcp.max_listeners = 1;
    cfg.tcp.connection.send_capacity = 4096;
    cfg.tcp.connection.receive_capacity = 4096;
    cfg.link = Link::Ethernet { local_mac: mac, next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway } };
    cfg
}

pub struct Station {
    pub network: Network<Wire>,
    pub incoming: Queue,
    pub outgoing: Queue,
    pub ctrl: WireControl,
    pub now: u64,
}

impl Station {
    pub fn build(layer: PacketLayer, make: impl FnOnce(Wire) -> Result<Network<Wire>>) -> Result<Self> {
        let (incoming, outgoing) = (Queue::default(), Queue::default());
        let wire = Wire::new(layer, incoming.clone(), outgoing.clone());
        let ctrl = wire.ctrl();
        Ok(Self { network: make(wire)?, incoming, outgoing, ctrl, now: 0 })
    }
    pub fn from_wire(wire: Wire, config: NetworkConfig, secret: [u8; 32]) -> Self {
        let (incoming, outgoing, ctrl) = (wire.incoming(), wire.outgoing(), wire.ctrl());
        Self { network: Network::new(config, wire, secret, 0).unwrap(), incoming, outgoing, ctrl, now: 0 }
    }
    pub fn drive(&mut self, now: u64) -> DriveReport { self.now = now; self.network.drive(now, BUDGET).unwrap() }
    pub fn sent(&self) -> Vec<Vec<u8>> { self.outgoing.drain() }
    pub fn deliver(&self, frames: &[Vec<u8>]) { self.incoming.extend(frames.iter().cloned()); }
}

pub struct Pair {
    pub client: Network<Wire>,
    pub server: Network<Wire>,
    pub listener: ListenerId,
    pub client_ctrl: WireControl,
    pub server_ctrl: WireControl,
    pub to_client: Queue,
    pub to_server: Queue,
    pub now: u64,
    pub step_us: u64,
    pub budget: WorkBudget,
    pub server_addr: SocketAddr,
}

impl Pair {
    pub fn new() -> Self { Self::build(false, false, |_| {}, |_| {}, |w| w, |w| w) }

    pub fn build(
        ipv6: bool,
        ethernet: bool,
        adjust_client: impl FnOnce(&mut NetworkConfig),
        adjust_server: impl FnOnce(&mut NetworkConfig),
        adjust_client_wire: impl FnOnce(Wire) -> Wire,
        adjust_server_wire: impl FnOnce(Wire) -> Wire,
    ) -> Self {
        let (ip_c, ip_s): (IpAddr, IpAddr) = if ipv6 {
            ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap())
        } else {
            (IpAddr::from([10, 75, 0, 1]), IpAddr::from([10, 75, 0, 2]))
        };
        let (wc, ws) = Wire::pair(if ethernet { PacketLayer::Ethernet } else { PacketLayer::Ip });
        let (wc, ws) = (adjust_client_wire(wc), adjust_server_wire(ws));
        let (to_client, to_server) = (wc.incoming(), ws.incoming());
        let (client_ctrl, server_ctrl) = (wc.ctrl(), ws.ctrl());
        let make_cfg = |ip: IpAddr, side: u8| {
            let mut c = base_config(ip);
            if ethernet {
                c.link = Link::Ethernet { local_mac: [2, 0, 0, 0, 0, side], next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 3 - side]) };
            }
            c
        };
        let (mut cc, mut cs) = (make_cfg(ip_c, 1), make_cfg(ip_s, 2));
        adjust_client(&mut cc);
        adjust_server(&mut cs);
        let backlog = cs.tcp.max_connections.min(8);
        let client = Network::new(cc, wc, [1; 32], 0).unwrap();
        let mut server = Network::new(cs, ws, [2; 32], 0).unwrap();
        let listener = server.listen(PORT, backlog).unwrap();
        Self {
            client, server, listener, client_ctrl, server_ctrl, to_client, to_server,
            now: 0, step_us: MS, budget: BUDGET, server_addr: SocketAddr::new(ip_s, PORT),
        }
    }

    pub fn step(&mut self) {
        self.now += self.step_us;
        self.client.drive(self.now, self.budget).unwrap();
        self.server.drive(self.now, self.budget).unwrap();
    }
    pub fn steps(&mut self, n: usize) { for _ in 0..n { self.step(); } }
    pub fn step_draining(&mut self) { self.step(); drain_events(&mut self.client); drain_events(&mut self.server); }
    pub fn accept(&mut self) -> ConnId { self.accept_from(self.listener) }
    pub fn accept_from(&mut self, listener: ListenerId) -> ConnId {
        for _ in 0..200 {
            self.step();
            if let Ok(id) = self.server.accept(listener) { return id; }
        }
        panic!("handshake did not finish");
    }
    pub fn connect(&mut self) -> (ConnId, ConnId) {
        let client = self.client.connect(self.server_addr).unwrap();
        let server = self.accept();
        self.steps(2);
        (client, server)
    }
    pub fn connect_drained(&mut self, nodelay: bool) -> (ConnId, ConnId) {
        let client = self.client.connect(self.server_addr).unwrap();
        let server = self.accept();
        self.client.set_nodelay(client, nodelay).unwrap();
        self.server.set_nodelay(server, nodelay).unwrap();
        self.steps(2);
        drain_events(&mut self.client);
        drain_events(&mut self.server);
        (client, server)
    }
    pub fn transfer(&mut self, client: ConnId, server: ConnId, data: &[u8]) -> Vec<u8> {
        let (mut sent, mut received, mut out) = (0, Vec::with_capacity(data.len()), vec![0u8; 65536]);
        for _ in 0..20_000 {
            if sent < data.len() { sent += write_all(&mut self.client, client, &data[sent..]); }
            self.step();
            while let Ok(ReadOutcome::Data { len, .. }) = self.server.try_read(server, &mut out) {
                received.extend_from_slice(&out[..len]);
            }
            if received.len() == data.len() { return received; }
        }
        panic!("transfer stalled: {} of {}", received.len(), data.len());
    }
}

#[cfg(target_os = "linux")]
pub mod wake_fd {
    use std::{fs::File, io::{self, Read, Write}, os::fd::{AsRawFd, FromRawFd, OwnedFd}};

    pub struct WakeFd(File);

    impl WakeFd {
        pub fn new() -> Self {
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            assert!(fd >= 0, "eventfd: {}", io::Error::last_os_error());
            Self(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
        }
        pub fn clone_fd(&self) -> OwnedFd {
            let dup = unsafe { libc::dup(self.0.as_raw_fd()) };
            assert!(dup >= 0, "dup: {}", io::Error::last_os_error());
            unsafe { OwnedFd::from_raw_fd(dup) }
        }
        pub fn try_clone(&self) -> Self { Self(self.0.try_clone().unwrap()) }
        pub fn poll_and_reset(&self, timeout_ms: i32) -> bool {
            let mut e = libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut e, 1, timeout_ms) } <= 0 { return false; }
            let _ = (&self.0).read(&mut [0; 8]);
            true
        }
        pub fn signal(&self) { let _ = (&self.0).write(&1u64.to_ne_bytes()); }
    }
}
