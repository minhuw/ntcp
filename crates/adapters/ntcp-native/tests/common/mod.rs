#![allow(dead_code)]

use ntcp_io::{
    ClockDescriptor, DeviceCounters, FastPathTxFlags, Measurement, PacketIo, PacketLayer, PacketTimestamp,
    PacketTimestamps, RX_BURST_MAX, ReceivedPacket, RxBurstSlot, RxChecksum, RxFrame,
    RxFrameVtable, TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampPoint, TimestampSource, TransmitError, TxCompletion, TxOutcome,
};
use ntcp_native::*;
use std::{
    collections::VecDeque, io,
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

// Zero-copy DPDK-like receive frame pool.
struct PoolElement(NonNull<u8>);
unsafe impl Send for PoolElement {}
struct PoolShared { free: Mutex<Vec<PoolElement>>, elements: usize }
impl Drop for PoolShared {
    fn drop(&mut self) {
        let free = self.free.get_mut().unwrap();
        assert_eq!(free.len(), self.elements, "every element is back");
        for el in free.drain(..) { drop(unsafe { Box::from_raw(el.0.as_ptr().cast::<[u8; POOL_ELEMENT]>()) }); }
    }
}
static POOL_FRAME: RxFrameVtable = RxFrameVtable { release: |ctx, _| {
    let (shared, el) = *unsafe { Box::from_raw(ctx.cast::<(Arc<PoolShared>, PoolElement)>()) };
    shared.free.lock().unwrap().push(el);
} };
struct Pool { shared: Arc<PoolShared>, budget: usize, missed: u64 }
impl Pool {
    fn new(elements: usize, budget: usize) -> Self {
        let free = (0..elements).map(|_| PoolElement(NonNull::new(Box::into_raw(Box::new([0u8; POOL_ELEMENT])).cast()).unwrap())).collect();
        Self { shared: Arc::new(PoolShared { free: Mutex::new(free), elements }), budget, missed: 0 }
    }
    fn outstanding(&self) -> usize { self.shared.elements - self.shared.free.lock().unwrap().len() }
    fn receive_with(&mut self, mut recv: impl FnMut(&mut [u8]) -> io::Result<Option<ReceivedPacket>>, frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        loop {
            let Some(el) = self.shared.free.lock().unwrap().pop() else {
                if recv(&mut vec![0; 65536])?.is_none() { return Ok(None); }
                self.missed += 1; continue;
            };
            let base = el.0.as_ptr();
            let room = unsafe { std::slice::from_raw_parts_mut(base.add(POOL_HEADROOM), POOL_ELEMENT - POOL_HEADROOM) };
            let Some(meta) = recv(room)? else { self.shared.free.lock().unwrap().push(el); return Ok(None); };
            let (data, ctx) = (NonNull::new(unsafe { base.add(POOL_HEADROOM) }).unwrap(), Box::into_raw(Box::new((self.shared.clone(), el))).cast());
            *frame = Some(unsafe { RxFrame::from_raw_parts(data, meta.len as u32, POOL_ELEMENT as u32, &POOL_FRAME, ctx, 0) });
            return Ok(Some(meta));
        }
    }
}

// Queue & Wire (universal Send PacketIo mock).
#[derive(Clone, Debug)]
pub enum RxItem { Packet(Vec<u8>, RxChecksum), Error(io::ErrorKind) }

#[derive(Clone, Default)]
pub struct Queue(Arc<Mutex<VecDeque<RxItem>>>);
impl Queue {
    pub fn push(&self, p: Vec<u8>) { self.push_item(RxItem::Packet(p, RxChecksum::Unknown)); }
    pub fn push_with_csum(&self, p: Vec<u8>, l4: RxChecksum) { self.push_item(RxItem::Packet(p, l4)); }
    pub fn push_item(&self, item: RxItem) { self.0.lock().unwrap().push_back(item); }
    pub fn extend(&self, pkts: impl IntoIterator<Item = Vec<u8>>) { self.extend_with_csum(pkts, RxChecksum::Unknown); }
    pub fn extend_with_csum(&self, pkts: impl IntoIterator<Item = Vec<u8>>, l4: RxChecksum) { self.0.lock().unwrap().extend(pkts.into_iter().map(|p| RxItem::Packet(p, l4))); }
    fn pop_item(&self) -> Option<RxItem> { self.0.lock().unwrap().pop_front() }
    pub fn pop(&self) -> Option<Vec<u8>> { match self.pop_item()? { RxItem::Packet(p, _) => Some(p), _ => None } }
    pub fn drain(&self) -> Vec<Vec<u8>> { self.0.lock().unwrap().drain(..).filter_map(|i| match i { RxItem::Packet(p, _) => Some(p), _ => None }).collect() }
    pub fn packets(&self) -> Vec<Vec<u8>> { self.0.lock().unwrap().iter().filter_map(|i| match i { RxItem::Packet(p, _) => Some(p.clone()), _ => None }).collect() }
    pub fn remove(&self, idx: usize) -> Option<Vec<u8>> { match self.0.lock().unwrap().remove(idx)? { RxItem::Packet(p, _) => Some(p), _ => None } }
    pub fn clear(&self) { self.0.lock().unwrap().clear(); }
    pub fn truncate(&self, len: usize) { self.0.lock().unwrap().truncate(len); }
    pub fn len(&self) -> usize { self.0.lock().unwrap().len() }
    pub fn is_empty(&self) -> bool { self.0.lock().unwrap().is_empty() }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
// `Down`: refused as by a link that is down (`PacketIo::tx_retry_later`), not by a full ring (`Block`).
pub enum TxMode { #[default] Submit, Block, Down, BlockTsoOnly, TsoUnsupported, TsoInvalidInput, Fail, FailAfterSubmit }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SentKind { Scalar(usize, bool), Aggregate(usize, usize, bool) }
#[derive(Clone, Debug)]
pub struct AggregateRecord { pub frame: Vec<u8>, pub segment_payload_len: usize, pub submitted: bool }
pub struct ArpGate { pub entered: mpsc::Sender<()>, pub release: mpsc::Receiver<()> }

#[derive(Default)]
pub struct WireState {
    pub tx_mode: TxMode, pub block_every: Option<usize>, pub tx_attempts: usize, pub fail_after: Option<usize>,
    pub lose_all: bool, pub drop_next_data: bool, pub prng_loss: u64, pub lose_cut_indices: Vec<usize>,
    pub strip_syn_mss: bool, pub record_sent: bool, pub sent: Vec<Vec<u8>>,
    pub record_tso: bool, pub tso_sent: Vec<SentKind>, pub data_segments: Vec<(usize, bool)>,
    pub record_aggregates: bool, pub aggregates: Vec<AggregateRecord>, pub record_seqs: bool, pub sent_seqs: Vec<u32>,
    pub tx_calls: usize, pub tx_frames: usize, pub cut_count: usize, pub aggregates_count: usize, pub offloaded_count: usize,
    pub tx_completion: TxCompletion, pub tx_completed: u64, pub rx_hw_clock: Option<ClockDescriptor>, pub rx_tick: u64,
    pub device_counters: DeviceCounters, pub device_counters_calls: usize, pub rx_frames_outstanding_override: Option<usize>,
    /// So many calls more report one buffer reclaimed each.
    pub reclaims: usize,
}

#[derive(Clone, Default)]
pub struct WireControl(Arc<Mutex<WireState>>);
impl WireControl {
    pub fn lock(&self) -> MutexGuard<'_, WireState> { self.0.lock().unwrap() }
    pub fn set_blocked(&self, b: bool) { self.lock().tx_mode = if b { TxMode::Block } else { TxMode::Submit }; }
    pub fn set_tx_mode(&self, m: TxMode) { self.lock().tx_mode = m; }
    pub fn take_sent(&self) -> Vec<Vec<u8>> { std::mem::take(&mut self.lock().sent) }
    pub fn sent_snapshot(&self) -> Vec<Vec<u8>> { self.lock().sent.clone() }
    pub fn retransmitted(&self) -> usize {
        let mut seqs = self.lock().sent_seqs.clone();
        let all = seqs.len();
        seqs.sort_unstable(); seqs.dedup();
        all - seqs.len()
    }
}

pub struct Wire {
    layer: PacketLayer, max_packet_len: Option<usize>, incoming: Queue, outgoing: Queue,
    tso: Option<TcpSegmentationCapabilities>, tcp_checksum_offload: bool, pool: Option<Pool>,
    arp_gate: Option<ArpGate>, ctrl: WireControl,
}
impl Wire {
    pub fn new(layer: PacketLayer, incoming: Queue, outgoing: Queue) -> Self {
        Self { layer, max_packet_len: Some(if layer == PacketLayer::Ethernet { 1514 } else { 1500 }), incoming, outgoing, tso: None, tcp_checksum_offload: false, pool: None, arp_gate: None, ctrl: WireControl::default() }
    }
    pub fn ip(inc: Queue, out: Queue) -> Self { Self::new(PacketLayer::Ip, inc, out) }
    pub fn ethernet(inc: Queue, out: Queue) -> Self { Self::new(PacketLayer::Ethernet, inc, out) }
    pub fn pair(layer: PacketLayer) -> (Self, Self) { let (a, b) = (Queue::default(), Queue::default()); (Self::new(layer, a.clone(), b.clone()), Self::new(layer, b, a)) }
    pub fn ip_pair() -> (Self, Self) { Self::pair(PacketLayer::Ip) }
    pub fn ctrl(&self) -> WireControl { self.ctrl.clone() }
    pub fn incoming(&self) -> Queue { self.incoming.clone() }
    pub fn outgoing(&self) -> Queue { self.outgoing.clone() }
    pub fn with_max_packet_len(mut self, len: usize) -> Self { self.max_packet_len = Some(len); self }
    pub fn with_tso(mut self, caps: Option<TcpSegmentationCapabilities>) -> Self { self.tso = caps; if caps.is_some() { self.max_packet_len = Some(65589); } self }
    pub fn with_tcp_checksum_offload(mut self, on: bool) -> Self { self.tcp_checksum_offload = on; self }
    pub fn with_tx_completion(self, c: TxCompletion) -> Self { self.ctrl.lock().tx_completion = c; self }
    pub fn with_frame_pool(mut self, elements: usize, budget: usize) -> Self { self.pool = Some(Pool::new(elements, budget)); self }
    pub fn with_record_sent(self) -> Self { self.ctrl.lock().record_sent = true; self }
    pub fn with_record_tso(self) -> Self { self.ctrl.lock().record_tso = true; self }
    pub fn with_record_aggregates(self) -> Self { { let mut s = self.ctrl.lock(); s.record_aggregates = true; s.record_seqs = true; } self }
    pub fn with_strip_syn_mss(self, strip: bool) -> Self { self.ctrl.lock().strip_syn_mss = strip; self }
    pub fn with_rx_frames_outstanding(self, count: usize) -> Self { self.ctrl.lock().rx_frames_outstanding_override = Some(count); self }
    pub fn with_arp_gate(mut self, gate: ArpGate) -> Self { self.arp_gate = Some(gate); self }

    fn receive_meta(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(item) = self.incoming.pop_item() else { return Ok(None) };
        match item {
            RxItem::Error(kind) => Err(kind.into()),
            RxItem::Packet(pkt, l4_checksum) => {
                assert!(pkt.len() <= out.len()); out[..pkt.len()].copy_from_slice(&pkt);
                let mut s = self.ctrl.lock();
                let timestamps = s.rx_hw_clock.map_or_else(PacketTimestamps::default, |clock| {
                    s.rx_tick += 1;
                    PacketTimestamps { software: None, hardware: Some(PacketTimestamp { value: s.rx_tick, source: TimestampSource::Hardware, point: TimestampPoint::DeviceReceive, clock }) }
                });
                Ok(Some(ReceivedPacket { len: pkt.len(), timestamps, tcp_segment_size: None, l4_checksum }))
            }
        }
    }
    fn deliver_frame(&self, frame: Vec<u8>, s: &mut WireState, lost: bool) {
        if s.record_tso { let (_, tcp, payload) = tcp_layout(&frame, self.layer); if frame.len() > payload { s.data_segments.push((frame.len() - payload, frame[tcp + 13] & PSH != 0)); } }
        if s.record_seqs { let (ip, tcp, payload) = tcp_layout(&frame, self.layer); if ip + ip_total_len(&frame[ip..]) > payload { s.sent_seqs.push(u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap())); } }
        if s.record_sent { s.sent.push(frame.clone()); }
        if lost || s.lose_all { return; }
        if s.drop_next_data && frame_tcp_payload_len(&frame, self.layer) != 0 { s.drop_next_data = false; return; }
        if s.prng_loss != 0 && frame_tcp_payload_len(&frame, self.layer) != 0 && xorshift(&mut s.prng_loss).is_multiple_of(16) { return; }
        s.tx_frames += 1; self.outgoing.push(frame);
    }
}

impl PacketIo for Wire {
    fn layer(&self) -> PacketLayer { self.layer }
    fn max_packet_len(&self) -> Option<usize> { self.max_packet_len.map(|l| if self.pool.is_some() { l.min(POOL_ELEMENT - POOL_HEADROOM) } else { l }) }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { Ok(self.receive_meta(out)?.map(|p| p.len)) }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> { self.receive_meta(out) }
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
    fn rx_frames_outstanding(&self) -> Option<usize> { self.pool.as_ref().map(Pool::outstanding).or_else(|| self.ctrl.lock().rx_frames_outstanding_override) }
    fn timestamp_capabilities(&self) -> TimestampCapabilities { TimestampCapabilities { rx_hardware: self.ctrl.lock().rx_hw_clock.is_some(), ..Default::default() } }
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        let mut s = self.ctrl.lock(); s.device_counters_calls += 1;
        let mut c = s.device_counters.clone();
        if let Some(pool) = &self.pool { c.rx_missed = Measurement::Measured(c.rx_missed.value().unwrap_or(0).saturating_add(pool.missed)); }
        Ok(c)
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if self.layer == PacketLayer::Ethernet && packet.len() >= 14 && ethertype(packet) == 0x0806 && let Some(g) = &self.arp_gate {
            g.entered.send(()).unwrap(); let _ = g.release.recv_timeout(Duration::from_secs(10));
        }
        let mut s = self.ctrl.lock(); s.tx_calls += 1;
        let attempt = s.tx_attempts; s.tx_attempts += 1;
        if let Some(p) = s.block_every && (p == 0 || attempt.is_multiple_of(p)) { return Ok(TxOutcome::WouldBlock); }
        match s.tx_mode { TxMode::Block | TxMode::Down => return Ok(TxOutcome::WouldBlock), TxMode::Fail => return Err(io::Error::other("transmit failed")), _ => {} }
        if let Some(left) = s.fail_after { if left == 0 { return Err(io::Error::other("transmit failed")); } s.fail_after = Some(left - 1); }
        if s.record_aggregates { assert!(packet.len() <= 1500 + l2_len(self.layer)); }
        let mut frame = packet.to_vec();
        if s.strip_syn_mss { strip_ipv4_syn_mss(&mut frame); }
        if s.record_tso { let (_, tcp, payload) = tcp_layout(&frame, self.layer); if frame.len() > payload { s.tso_sent.push(SentKind::Scalar(frame.len() - payload, frame[tcp + 13] & PSH != 0)); } }
        self.deliver_frame(frame, &mut s, false);
        if s.tx_mode == TxMode::FailAfterSubmit { s.tx_mode = TxMode::Submit; return Err(io::Error::other("uncertain submission")); }
        Ok(TxOutcome::Submitted)
    }
    fn tcp_checksum_offload(&self) -> bool { self.tcp_checksum_offload }
    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        assert!(self.tcp_checksum_offload);
        let mut s = self.ctrl.lock(); s.offloaded_count += 1;
        let mut frame = packet.to_vec(); complete_tcp_checksum(&mut frame);
        self.deliver_frame(frame, &mut s, false);
        Ok(TxOutcome::Submitted)
    }
    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> { self.tso }
    fn transmit_segmented(&mut self, packet: &[u8], req: TcpSegmentationRequest) -> std::result::Result<TxOutcome, TcpSegmentationError> {
        let caps = self.tso.expect("TSO capabilities");
        let mut s = self.ctrl.lock(); let mode = s.tx_mode;
        if s.record_aggregates { s.aggregates.push(AggregateRecord { frame: packet.to_vec(), segment_payload_len: req.segment_payload_len, submitted: mode == TxMode::Submit }); }
        match mode {
            TxMode::Submit | TxMode::FailAfterSubmit => {}
            TxMode::Block | TxMode::Down | TxMode::BlockTsoOnly => return Ok(TxOutcome::WouldBlock),
            TxMode::TsoUnsupported | TxMode::Fail => return Err(TcpSegmentationError::Unsupported),
            TxMode::TsoInvalidInput => return Err(TcpSegmentationError::InvalidInput),
        }
        assert!(packet.len() <= caps.max_aggregate_len);
        let (ip, tcp, payload) = tcp_layout(packet, self.layer);
        assert_eq!(packet[tcp + 16..tcp + 18], [0, 0]);
        if packet[ip] >> 4 == 4 { assert_eq!(packet[ip + 10..ip + 12], [0, 0]); }
        let segs = cut_tso(packet, self.layer, req.segment_payload_len);
        s.aggregates_count += 1;
        if s.record_tso { s.tso_sent.push(SentKind::Aggregate(segs.len(), packet.len() - payload, packet[tcp + 13] & PSH != 0)); }
        for seg in segs { let n = s.cut_count; s.cut_count += 1; let lost = s.lose_cut_indices.contains(&n); self.deliver_frame(seg, &mut s, lost); }
        Ok(TxOutcome::Submitted)
    }
    fn tx_completion(&self) -> TxCompletion { self.ctrl.lock().tx_completion }
    fn tx_submissions_completed(&self) -> u64 { self.ctrl.lock().tx_completed }
    fn tx_retry_later(&self) -> bool { self.ctrl.lock().tx_mode == TxMode::Down }
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> { let mut s = self.ctrl.lock(); let n = s.reclaims.min(budget).min(1); s.reclaims -= n; Ok(n) }
}

// Ethernet fast-path burst backend. With a frame pool, as DPDK with its mbufs, a burst slot takes a pool
// element (a packet finding none is dropped, as a NIC with an empty ring), promotion hands the element
// over by reference, and only promoted or received frames count as outstanding, not the live raw burst.
enum BurstSlot { Heap(Box<[u8]>), Pool(PoolElement, usize) }
pub struct BurstWire { incoming: Queue, outgoing: Queue, active_burst: Vec<Option<BurstSlot>>, fast_tx_stage: Vec<Vec<u8>>, mtu: usize, pool: Option<Pool>, ctrl: WireControl }
impl BurstWire {
    pub fn new(incoming: Queue, outgoing: Queue, mtu: usize) -> Self { Self { incoming, outgoing, mtu, active_burst: Vec::with_capacity(RX_BURST_MAX), fast_tx_stage: Vec::with_capacity(256), pool: None, ctrl: WireControl::default() } }
    pub fn ctrl(&self) -> WireControl { self.ctrl.clone() }
    fn down(&self) -> bool { self.ctrl.lock().tx_mode == TxMode::Down }
    pub fn with_frame_pool(mut self, elements: usize, budget: usize) -> Self { assert!(self.mtu + 14 <= POOL_ELEMENT - POOL_HEADROOM); self.pool = Some(Pool::new(elements, budget)); self }
    fn give_back_burst(&mut self) {
        for slot in self.active_burst.drain(..).flatten() {
            if let (BurstSlot::Pool(el, _), Some(pool)) = (slot, &self.pool) { pool.shared.free.lock().unwrap().push(el); }
        }
    }
    fn finish(frame: &mut Vec<u8>, ipv4_csum: bool) {
        if ipv4_csum && frame.len() >= 34 && frame[12..14] == [0x08, 0x00] && frame[14] == 0x45 { frame[24..26].fill(0); let sum = checksum(&frame[14..34]); set_be16(frame, 24, sum); }
        if frame.len() < 60 { frame.resize(60, 0); }
    }
}
impl Drop for BurstWire { fn drop(&mut self) { self.give_back_burst(); } }
impl PacketIo for BurstWire {
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn max_packet_len(&self) -> Option<usize> { Some(self.mtu + 14) }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { let Some(p) = self.incoming.pop() else { return Ok(None) }; out[..p.len()].copy_from_slice(&p); Ok(Some(p.len())) }
    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        let incoming = self.incoming.clone();
        let recv = |out: &mut [u8]| -> io::Result<Option<ReceivedPacket>> { Ok(incoming.pop().map(|p| { out[..p.len()].copy_from_slice(&p); ReceivedPacket { len: p.len(), ..Default::default() } })) };
        let Some(pool) = &mut self.pool else {
            let Some(meta) = recv(scratch)? else { return Ok(None) };
            *frame = Some(RxFrame::copy_from_slice(&scratch[..meta.len]));
            return Ok(Some(meta));
        };
        pool.receive_with(recv, frame)
    }
    fn rx_frame_budget(&self) -> Option<usize> { self.pool.as_ref().map(|p| p.budget) }
    fn rx_frames_outstanding(&self) -> Option<usize> {
        let burst = self.active_burst.iter().filter(|s| matches!(s, Some(BurstSlot::Pool(..)))).count();
        self.pool.as_ref().map(|p| p.outstanding() - burst)
    }
    fn rx_frame_truesize(&self) -> Option<u32> { self.pool.as_ref().map(|_| POOL_ELEMENT as u32) }
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        let pool = self.pool.as_ref().ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
        Ok(DeviceCounters { rx_missed: Measurement::Measured(pool.missed), ..Default::default() })
    }
    fn tx_retry_later(&self) -> bool { self.down() }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> { if self.down() { return Ok(TxOutcome::WouldBlock); } let mut f = packet.to_vec(); Self::finish(&mut f, false); self.outgoing.push(f); Ok(TxOutcome::Submitted) }
    fn fast_path_burst_supported(&self) -> bool { true }
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        let n = self.incoming.len().min(max).min(RX_BURST_MAX);
        (n != 0).then_some(n)
    }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.give_back_burst();
        let (cap, mut n) = (out.len().min(RX_BURST_MAX), 0);
        while n < cap && let Some(pkt) = self.incoming.pop() {
            let len = pkt.len() as u16;
            let (slot, data) = match &mut self.pool {
                None => { let b = pkt.into_boxed_slice(); let data = b.as_ptr(); (BurstSlot::Heap(b), data) }
                Some(pool) => {
                    let Some(el) = pool.shared.free.lock().unwrap().pop() else { pool.missed += 1; continue };
                    let data = unsafe { el.0.as_ptr().add(POOL_HEADROOM) };
                    unsafe { std::ptr::copy_nonoverlapping(pkt.as_ptr(), data, pkt.len()) };
                    (BurstSlot::Pool(el, pkt.len()), data.cast_const())
                }
            };
            out[n] = RxBurstSlot { data, len, l3_good: true, l4_good: true, slot_token: n as u32, rss_hash: 0, fdir_mark: 0 };
            self.active_burst.push(Some(slot)); n += 1;
        }
        Ok(n)
    }
    fn release_rx_burst(&mut self, count: usize) { assert!(count <= self.active_burst.len()); self.give_back_burst(); }
    fn promote_rx_slot(&mut self, token: u32) -> io::Result<Option<RxFrame>> {
        Ok(match self.active_burst.get_mut(token as usize).and_then(Option::take) {
            None => None,
            Some(BurstSlot::Heap(b)) => Some(RxFrame::copy_from_slice(&b)),
            Some(BurstSlot::Pool(el, len)) => {
                let shared = self.pool.as_ref().unwrap().shared.clone();
                let data = NonNull::new(unsafe { el.0.as_ptr().add(POOL_HEADROOM) }).unwrap();
                let ctx = Box::into_raw(Box::new((shared, el))).cast();
                Some(unsafe { RxFrame::from_raw_parts(data, len as u32, POOL_ELEMENT as u32, &POOL_FRAME, ctx, 0) })
            }
        })
    }
    fn transmit_fast_path_copy_staged(&mut self, hdr: &[u8], body: &[u8], flags: FastPathTxFlags) -> std::result::Result<TxOutcome, TransmitError> {
        if flags.tcp_checksum_offload { return Err(TransmitError::Unsupported); }
        let mut f = [hdr, body].concat(); Self::finish(&mut f, flags.ipv4_checksum_offload);
        self.fast_tx_stage.push(f); Ok(TxOutcome::Submitted)
    }
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> { if self.down() { return Ok(self.fast_tx_stage.len()); } self.outgoing.extend(self.fast_tx_stage.drain(..)); Ok(0) }
}

// TSO presets, checksums, packet builders, and packet inspectors.
fn set_be16(b: &mut [u8], at: usize, v: u16) { b[at..at + 2].copy_from_slice(&v.to_be_bytes()); }
pub fn tso_dpdk() -> TcpSegmentationCapabilities {
    TcpSegmentationCapabilities { max_aggregate_len: 65535, max_segments: 64, max_wire_bytes: 65535 + 63 * 114, local_ip_mtu: 1500, allow_psh: false, allow_cwr: false }
}
pub fn tso_mlx5() -> TcpSegmentationCapabilities { TcpSegmentationCapabilities { allow_psh: true, ..tso_dpdk() } }
fn l2_len(layer: PacketLayer) -> usize { usize::from(layer == PacketLayer::Ethernet) * 14 }
pub fn tcp_layout(frame: &[u8], layer: PacketLayer) -> (usize, usize, usize) {
    let ip = l2_len(layer); let tcp = ip + ip_header_len(&frame[ip..]);
    (ip, tcp, tcp + usize::from(frame[tcp + 12] >> 4) * 4)
}
fn cut_tso(frame: &[u8], layer: PacketLayer, mss: usize) -> Vec<Vec<u8>> {
    let ((ip, tcp, payload), seq, meta) = (tcp_layout(frame, layer), u32::from_be_bytes(frame[tcp_layout(frame, layer).1 + 4..tcp_layout(frame, layer).1 + 8].try_into().unwrap()), ip_metadata(&frame[l2_len(layer)..]));
    let (data, count) = (&frame[payload..], (frame.len() - payload).div_ceil(mss));
    (0..count).map(|n| {
        let mut s = [&frame[..payload], &data[n * mss..((n + 1) * mss).min(data.len())]].concat();
        let len = s.len();
        if s[ip] >> 4 == 4 { set_be16(&mut s, ip + 2, (len - ip) as u16); set_be16(&mut s, ip + 10, 0); let sum = checksum(&s[ip..tcp]); set_be16(&mut s, ip + 10, sum); }
        else { set_be16(&mut s, ip + 4, (len - tcp) as u16); }
        s[tcp + 4..tcp + 8].copy_from_slice(&seq.wrapping_add((n * mss) as u32).to_be_bytes());
        if n + 1 != count { s[tcp + 13] &= !0x09; }
        if n != 0 { s[tcp + 13] &= !0x80; }
        set_be16(&mut s, tcp + 16, 0);
        let sum = ntcp::wire::checksum(meta, &s[tcp..]).unwrap();
        set_be16(&mut s, tcp + 16, sum);
        if layer == PacketLayer::Ethernet && s.len() < 60 { s.resize(60, 0); }
        s
    }).collect()
}

pub fn xorshift(s: &mut u64) -> u64 { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; *s }
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)]))).sum();
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}
fn pseudo_checksum(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> u16 {
    checksum(&match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => [&s.octets()[..], &d.octets(), &[0, proto], &(payload.len() as u16).to_be_bytes(), payload].concat(),
        (IpAddr::V6(s), IpAddr::V6(d)) => [&s.octets()[..], &d.octets(), &(payload.len() as u32).to_be_bytes(), &[0, 0, 0, proto], payload].concat(),
        _ => panic!("mismatched IP families"),
    })
}
pub fn checksum6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, payload: &[u8]) -> u16 { pseudo_checksum(src.into(), dst.into(), proto, payload) }
fn complete_tcp_checksum(packet: &mut [u8]) {
    assert_eq!((packet[0] >> 4, packet[9]), (4, 6));
    let h = usize::from(packet[0] & 15) * 4;
    let pseudo = [&packet[12..20], &[0, 6], &((packet.len() - h) as u16).to_be_bytes()].concat();
    let tcp = &mut packet[h..];
    assert_eq!(tcp[16..18], (!checksum(&pseudo)).to_be_bytes());
    let sum = checksum(tcp); set_be16(tcp, 16, sum);
}
fn strip_ipv4_syn_mss(frame: &mut [u8]) {
    if frame.len() < 40 || (frame[0] >> 4) != 4 || frame[9] != 6 { return; }
    let ihl = usize::from(frame[0] & 0x0f) * 4;
    if frame[ihl + 13] & SYN == 0 { return; }
    let (mut pos, end, mut modified) = (ihl + 20, (ihl + usize::from(frame[ihl + 12] >> 4) * 4).min(frame.len()), false);
    while pos < end {
        match frame[pos] {
            0 => break,
            1 => pos += 1,
            2 if pos + 4 <= end && frame[pos + 1] == 4 => { frame[pos..pos + 4].fill(1); modified = true; pos += 4; }
            _ => pos += usize::from(frame.get(pos + 1).copied().unwrap_or(2)).max(2),
        }
    }
    if modified {
        set_be16(frame, ihl + 16, 0);
        let (s, d) = (Ipv4Addr::from(<[u8; 4]>::try_from(&frame[12..16]).unwrap()), Ipv4Addr::from(<[u8; 4]>::try_from(&frame[16..20]).unwrap()));
        let sum = pseudo_checksum(s.into(), d.into(), 6, &frame[ihl..]);
        set_be16(frame, ihl + 16, sum);
    }
}

pub fn ipv4_with(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, frag: u16, payload: &[u8]) -> Vec<u8> {
    let mut h = [&[0x45, 0], &(20 + payload.len() as u16).to_be_bytes()[..], &[0, 7], &frag.to_be_bytes(), &[64, proto, 0, 0], &src.octets(), &dst.octets()].concat();
    let sum = checksum(&h); set_be16(&mut h, 10, sum); h.extend(payload); h
}
pub fn ipv4(s: Ipv4Addr, d: Ipv4Addr, proto: u8, p: &[u8]) -> Vec<u8> { ipv4_with(s, d, proto, 0x4000, p) }
pub fn ipv6_with(s: Ipv6Addr, d: Ipv6Addr, proto: u8, hop: u8, p: &[u8]) -> Vec<u8> {
    [&[0x60, 0, 0, 0][..], &(p.len() as u16).to_be_bytes(), &[proto, hop], &s.octets(), &d.octets(), p].concat()
}
pub fn ipv6(s: Ipv6Addr, d: Ipv6Addr, proto: u8, p: &[u8]) -> Vec<u8> { ipv6_with(s, d, proto, 64, p) }
fn wrap_ip(src: IpAddr, dst: IpAddr, proto: u8, seg: &[u8]) -> Vec<u8> {
    match (src, dst) { (IpAddr::V4(s), IpAddr::V4(d)) => ipv4(s, d, proto, seg), (IpAddr::V6(s), IpAddr::V6(d)) => ipv6(s, d, proto, seg), _ => panic!("family") }
}
fn udp_ip(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, p: &[u8]) -> Vec<u8> {
    let mut seg = [&sport.to_be_bytes()[..], &dport.to_be_bytes(), &((8 + p.len()) as u16).to_be_bytes(), &[0, 0], p].concat();
    let sum = pseudo_checksum(src, dst, 17, &seg); set_be16(&mut seg, 6, sum);
    wrap_ip(src, dst, 17, &seg)
}
pub fn udp4(s: Ipv4Addr, d: Ipv4Addr, sp: u16, dp: u16, p: &[u8]) -> Vec<u8> { udp_ip(s.into(), d.into(), sp, dp, p) }
pub fn udp6(s: Ipv6Addr, d: Ipv6Addr, sp: u16, dp: u16, p: &[u8]) -> Vec<u8> { udp_ip(s.into(), d.into(), sp, dp, p) }
#[allow(clippy::too_many_arguments)]
pub fn tcp_packet(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, p: &[u8]) -> Vec<u8> {
    let mut seg = [&sport.to_be_bytes()[..], &dport.to_be_bytes(), &seq.to_be_bytes(), &ack.to_be_bytes(), &[5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0], p].concat();
    let sum = pseudo_checksum(src, dst, 6, &seg); set_be16(&mut seg, 16, sum);
    wrap_ip(src, dst, 6, &seg)
}
pub fn icmp4_msg(kind: u8, code: u8, rest: [u8; 4], quote: &[u8]) -> Vec<u8> {
    let mut msg = [&[kind, code, 0, 0][..], &rest, quote].concat();
    let sum = checksum(&msg); set_be16(&mut msg, 2, sum); msg
}
pub fn icmp4_echo(id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let ([a, b], [c, d]) = (id.to_be_bytes(), seq.to_be_bytes());
    icmp4_msg(8, 0, [a, b, c, d], data)
}
pub fn icmp6_echo(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut msg = [&[128, 0, 0, 0][..], &id.to_be_bytes(), &seq.to_be_bytes(), data].concat();
    let sum = checksum6(src, dst, 58, &msg); set_be16(&mut msg, 2, sum); msg
}
pub fn eth_frame(dst: [u8; 6], src: [u8; 6], et: u16, p: &[u8]) -> Vec<u8> {
    let mut f = [&dst[..], &src, &et.to_be_bytes(), p].concat(); f.resize(f.len().max(60), 0); f
}
pub fn ethertype(f: &[u8]) -> u16 { u16::from_be_bytes([f[12], f[13]]) }
pub fn arp_request(sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> ntcp_arp::Arp {
    ntcp_arp::Arp { operation: ntcp_arp::Operation::Request, sender_mac, sender_ip, target_mac: [0; 6], target_ip }
}
pub fn arp_reply(sender_mac: [u8; 6], sender_ip: Ipv4Addr, target_mac: [u8; 6], target_ip: Ipv4Addr) -> ntcp_arp::Arp {
    ntcp_arp::Arp { operation: ntcp_arp::Operation::Reply, sender_mac, sender_ip, target_mac, target_ip }
}
pub fn arp_frame(dst: [u8; 6], arp: &ntcp_arp::Arp) -> Vec<u8> {
    let mut out = vec![0; 60]; let len = ntcp_arp::encode_frame(&mut out, arp.sender_mac, dst, arp).unwrap(); out.truncate(len); out
}
pub fn arps(frames: &[Vec<u8>]) -> Vec<([u8; 6], ntcp_arp::Arp)> { frames.iter().filter_map(|f| ntcp_arp::parse_frame(f).ok()).map(|(d, _, a)| (d, a)).collect() }
pub fn eth_ipv4(frames: &[Vec<u8>]) -> Vec<&Vec<u8>> { frames.iter().filter(|f| ethertype(f) == 0x0800).collect() }
pub fn ip_header_len(ip: &[u8]) -> usize { if ip[0] >> 4 == 6 { 40 } else { usize::from(ip[0] & 0x0f) * 4 } }
pub fn ip_total_len(ip: &[u8]) -> usize { if ip[0] >> 4 == 6 { 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]])) } else { usize::from(u16::from_be_bytes([ip[2], ip[3]])) } }
fn ip_metadata(ip: &[u8]) -> ntcp::IpMetadata {
    if ip[0] >> 4 == 4 { ntcp::IpMetadata { source: IpAddr::from(<[u8; 4]>::try_from(&ip[12..16]).unwrap()), destination: IpAddr::from(<[u8; 4]>::try_from(&ip[16..20]).unwrap()) } }
    else { ntcp::IpMetadata { source: IpAddr::from(<[u8; 16]>::try_from(&ip[8..24]).unwrap()), destination: IpAddr::from(<[u8; 16]>::try_from(&ip[24..40]).unwrap()) } }
}
pub fn tcp_slice(ip: &[u8]) -> &[u8] { &ip[ip_header_len(ip)..] }
pub fn tcp_flags(ip: &[u8]) -> u8 { tcp_slice(ip)[13] }
pub fn tcp_payload_len(ip: &[u8]) -> usize {
    if (if ip[0] >> 4 == 6 { ip[6] } else { ip[9] }) != 6 { return 0; }
    let ihl = ip_header_len(ip); ip_total_len(ip).saturating_sub(ihl + usize::from(ip[ihl + 12] >> 4) * 4)
}
fn frame_tcp_payload_len(f: &[u8], layer: PacketLayer) -> usize {
    let ip = l2_len(layer);
    if f.len() < ip + 20 || (layer == PacketLayer::Ethernet && !matches!(ethertype(f), 0x0800 | 0x86dd)) { 0 } else { tcp_payload_len(&f[ip..]) }
}
pub fn tcp_ports(ip: &[u8]) -> (u16, u16) { let t = tcp_slice(ip); (u16::from_be_bytes([t[0], t[1]]), u16::from_be_bytes([t[2], t[3]])) }
pub fn tcp_option(ip: &[u8], wanted: u8) -> Option<&[u8]> {
    let t = tcp_slice(ip); let mut opts = &t[20..usize::from(t[12] >> 4) * 4];
    while let [kind, rest @ ..] = opts {
        match kind { 0 => return None, 1 => opts = rest, _ => { let len = usize::from(*rest.first()?).max(2).min(opts.len()); if *kind == wanted { return Some(&opts[2..len]); } opts = &opts[len..]; } }
    }
    None
}
pub fn window_scale(ip: &[u8]) -> Option<u8> { tcp_option(ip, 3)?.first().copied() }
pub fn window_field(ip: &[u8]) -> usize { let t = tcp_slice(ip); usize::from(u16::from_be_bytes([t[14], t[15]])) }
pub fn fragment_piece(ip: &[u8], id: u32, start: usize, end: usize) -> Vec<u8> {
    let (h, data, more) = (ip_header_len(ip), &ip[ip_header_len(ip)..], end < ip.len() - ip_header_len(ip));
    let mut p = ip[..h].to_vec();
    if ip[0] >> 4 == 6 {
        set_be16(&mut p, 4, (8 + end - start) as u16); p[6] = 44;
        p.extend([ip[6], 0]); p.extend((start as u16 | u16::from(more)).to_be_bytes()); p.extend(id.to_be_bytes());
    } else {
        set_be16(&mut p, 2, (h + end - start) as u16); set_be16(&mut p, 4, id as u16);
        set_be16(&mut p, 6, u16::from(more) << 13 | (start / 8) as u16); set_be16(&mut p, 10, 0);
        let sum = checksum(&p); set_be16(&mut p, 10, sum);
    }
    p.extend(&data[start..end]); p
}
pub fn fragment_ip(ip: &[u8], limit: usize, id: u32) -> Vec<Vec<u8>> {
    let h = ip_header_len(ip);
    let room = (limit - h - usize::from(ip[0] >> 4 == 6) * 8) & !7;
    (0..ip.len() - h).step_by(room).map(|s| fragment_piece(ip, id, s, (s + room).min(ip.len() - h))).collect()
}

// Network / Station / Pair helpers.
pub fn pattern(len: usize) -> Vec<u8> { (0..len).map(|i| (i * 7 % 251) as u8).collect() }
pub fn count_event(events: &[Event], wanted: Event) -> usize { events.iter().filter(|&&e| e == wanted).count() }
pub fn drain_events<P: PacketIo>(net: &mut Network<P>) -> Vec<Event> {
    let (mut res, mut out) = (Vec::new(), [Event::NetworkStopped; 16]);
    loop { let r = net.drain_events(&mut out); res.extend_from_slice(&out[..r.written]); if !r.more { return res; } }
}
pub fn drain_timestamps<P: PacketIo>(net: &mut Network<P>, conn: ConnId) -> Vec<TimestampEvent> {
    let empty = TimestampEvent { connection: conn, observation: TxTimestampEvent { cookie: 0, target: 0, stage: TxTimestampStage::Scheduled, source: TxTimestampSource::Software, outcome: TxTimestampOutcome::Cancelled } };
    let (mut res, mut out) = (Vec::new(), [empty; 16]);
    loop { let r = net.drain_timestamps(&mut out); res.extend_from_slice(&out[..r.written]); if !r.more { return res; } }
}
pub fn read_all<P: PacketIo>(net: &mut Network<P>, id: ConnId) -> Vec<u8> {
    let (mut res, mut buf) = (Vec::new(), [0u8; 16384]);
    loop {
        match net.try_read(id, &mut buf) {
            Ok(ReadOutcome::Data { len, .. }) => res.extend_from_slice(&buf[..len]),
            Err(e) if e.is_would_block() => return res,
            Ok(ReadOutcome::Eof) => return res,
            other => panic!("read_all: {other:?}"),
        }
    }
}
pub fn write_all<P: PacketIo>(net: &mut Network<P>, id: ConnId, data: &[u8]) -> usize {
    match net.try_write(id, data, WriteOptions::default()) { Ok(r) => r.accepted, Err(e) if e.is_would_block() => 0, Err(e) => panic!("write_all: {e:?}") }
}
/// For a test that steps its networks itself and asserts on them after the step: it has no sleep
/// to decide on, so it drops the report of what is left to do.
pub trait Stepped {
    fn drive_step(&mut self, now: u64, budget: WorkBudget);
    fn push_step(&mut self, id: ConnId, now: u64);
    /// A write that has to be taken whole.
    fn write_whole(&mut self, id: ConnId, data: &[u8], options: WriteOptions);
}
impl<P: PacketIo> Stepped for Network<P> {
    #[track_caller]
    fn drive_step(&mut self, now: u64, budget: WorkBudget) {
        let _report = self.drive(now, budget).unwrap();
        #[cfg(debug_assertions)]
        self.debug_assert_charge_balanced();
    }
    #[track_caller]
    fn push_step(&mut self, id: ConnId, now: u64) {
        let _report = self.push(id, now).unwrap();
        #[cfg(debug_assertions)]
        self.debug_assert_charge_balanced();
    }
    #[track_caller]
    fn write_whole(&mut self, id: ConnId, data: &[u8], options: WriteOptions) {
        assert_eq!(self.try_write(id, data, options).unwrap().accepted, data.len());
    }
}
pub fn write_ok<P: PacketIo>(net: &mut Network<P>, id: ConnId, data: &[u8]) -> usize { net.try_write(id, data, WriteOptions::default()).unwrap().accepted }
pub fn base_config(addr: IpAddr) -> NetworkConfig { let mut c = NetworkConfig::new(addr, 1500); (c.tcp.max_connections, c.tcp.max_listeners) = (8, 2); c }
pub fn eth_arp_config(local: Ipv4Addr, mac: [u8; 6], gateway: Option<Ipv4Addr>) -> NetworkConfig {
    let mut c = NetworkConfig::new(IpAddr::V4(local), 1500);
    (c.tcp.max_connections, c.tcp.max_listeners, c.tcp.connection.send_capacity, c.tcp.connection.receive_capacity) = (4, 1, 4096, 4096);
    c.link = Link::Ethernet { local_mac: mac, next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway } }; c
}

pub struct Station { pub network: Network<Wire>, pub incoming: Queue, pub outgoing: Queue, pub ctrl: WireControl, pub now: u64 }
impl Station {
    pub fn build(layer: PacketLayer, make: impl FnOnce(Wire) -> Result<Network<Wire>>) -> Result<Self> {
        let (inc, out) = (Queue::default(), Queue::default());
        let wire = Wire::new(layer, inc.clone(), out.clone()); let ctrl = wire.ctrl();
        Ok(Self { network: make(wire)?, incoming: inc, outgoing: out, ctrl, now: 0 })
    }
    pub fn from_wire(wire: Wire, config: NetworkConfig, secret: [u8; 32]) -> Self {
        let (incoming, outgoing, ctrl) = (wire.incoming(), wire.outgoing(), wire.ctrl());
        Self { network: Network::new(config, wire, secret, 0).unwrap(), incoming, outgoing, ctrl, now: 0 }
    }
    pub fn drive(&mut self, now: u64) -> DriveReport {
        self.now = now;
        let report = self.network.drive(now, BUDGET).unwrap();
        #[cfg(debug_assertions)]
        self.network.debug_assert_charge_balanced();
        report
    }
    #[track_caller]
    pub fn step(&mut self, now: u64) { self.now = now; self.network.drive_step(now, BUDGET); }
    pub fn sent(&self) -> Vec<Vec<u8>> { self.outgoing.drain() }
    pub fn deliver(&self, frames: &[Vec<u8>]) { self.incoming.extend(frames.iter().cloned()); }
}

pub struct Pair {
    pub client: Network<Wire>, pub server: Network<Wire>, pub listener: ListenerId,
    pub client_ctrl: WireControl, pub server_ctrl: WireControl, pub to_client: Queue, pub to_server: Queue,
    pub now: u64, pub step_us: u64, pub budget: WorkBudget, pub server_addr: SocketAddr,
}
impl Pair {
    pub fn new() -> Self { Self::build(false, false, |_| {}, |_| {}, |w| w, |w| w) }
    pub fn with_cfg(cfg: impl Fn(&mut NetworkConfig)) -> Self { Self::build(false, false, &cfg, &cfg, |w| w, |w| w) }
    pub fn build_addrs(
        ip_c: IpAddr, ip_s: IpAddr, ethernet: bool, adj_c: impl FnOnce(&mut NetworkConfig), adj_s: impl FnOnce(&mut NetworkConfig),
        adj_wc: impl FnOnce(Wire) -> Wire, adj_ws: impl FnOnce(Wire) -> Wire,
    ) -> Self {
        let (wc, ws) = Wire::pair(if ethernet { PacketLayer::Ethernet } else { PacketLayer::Ip });
        let (wc, ws) = (adj_wc(wc), adj_ws(ws));
        let (to_client, to_server, client_ctrl, server_ctrl) = (wc.incoming(), ws.incoming(), wc.ctrl(), ws.ctrl());
        let make = |ip: IpAddr, side: u8| {
            let mut c = base_config(ip);
            if ethernet { c.link = Link::Ethernet { local_mac: [2, 0, 0, 0, 0, side], next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 3 - side]) }; }
            c
        };
        let (mut cc, mut cs) = (make(ip_c, 1), make(ip_s, 2)); adj_c(&mut cc); adj_s(&mut cs);
        let backlog = cs.tcp.max_connections.min(8);
        let (client, mut server) = (Network::new(cc, wc, [1; 32], 0).unwrap(), Network::new(cs, ws, [2; 32], 0).unwrap());
        let listener = server.listen(PORT, backlog).unwrap();
        Self { client, server, listener, client_ctrl, server_ctrl, to_client, to_server, now: 0, step_us: MS, budget: BUDGET, server_addr: SocketAddr::new(ip_s, PORT) }
    }
    pub fn build(ipv6: bool, ethernet: bool, adj_c: impl FnOnce(&mut NetworkConfig), adj_s: impl FnOnce(&mut NetworkConfig), adj_wc: impl FnOnce(Wire) -> Wire, adj_ws: impl FnOnce(Wire) -> Wire) -> Self {
        let (a, b): (IpAddr, IpAddr) = if ipv6 { ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap()) } else { ([10, 75, 0, 1].into(), [10, 75, 0, 2].into()) };
        Self::build_addrs(a, b, ethernet, adj_c, adj_s, adj_wc, adj_ws)
    }
    pub fn step(&mut self) { self.now += self.step_us; self.client.drive_step(self.now, self.budget); self.server.drive_step(self.now, self.budget); }
    pub fn steps(&mut self, n: usize) { for _ in 0..n { self.step(); } }
    pub fn step_draining(&mut self) { self.step(); drain_events(&mut self.client); drain_events(&mut self.server); }
    pub fn accept(&mut self) -> ConnId { self.accept_from(self.listener) }
    pub fn accept_from(&mut self, listener: ListenerId) -> ConnId {
        for _ in 0..200 { self.step(); if let Ok(id) = self.server.accept(listener) { return id; } }
        panic!("handshake did not finish");
    }
    pub fn connect(&mut self) -> (ConnId, ConnId) { let c = self.client.connect(self.server_addr).unwrap(); let s = self.accept(); self.steps(2); (c, s) }
    pub fn connect_drained(&mut self, nodelay: bool) -> (ConnId, ConnId) {
        let (c, s) = self.connect(); self.client.set_nodelay(c, nodelay).unwrap(); self.server.set_nodelay(s, nodelay).unwrap();
        drain_events(&mut self.client); drain_events(&mut self.server); (c, s)
    }
    pub fn transfer(&mut self, client: ConnId, server: ConnId, data: &[u8]) -> Vec<u8> {
        let (mut sent, mut recv, mut out) = (0, Vec::with_capacity(data.len()), vec![0u8; 65536]);
        for _ in 0..20_000 {
            if sent < data.len() { sent += write_all(&mut self.client, client, &data[sent..]); }
            self.step();
            while let Ok(ReadOutcome::Data { len, .. }) = self.server.try_read(server, &mut out) { recv.extend_from_slice(&out[..len]); }
            if recv.len() == data.len() { return recv; }
        }
        panic!("transfer stalled: {} of {}", recv.len(), data.len());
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
            let _ = (&self.0).read(&mut [0; 8]); true
        }
        pub fn signal(&self) { let _ = (&self.0).write(&1u64.to_ne_bytes()); }
    }
}
