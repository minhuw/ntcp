use crate::common::{checksum, tcp_layout};
use ntcp_io::{
    FastPathTxFlags, PacketIo, PacketLayer, PacketTimestamps, RX_BURST_MAX, ReceivedPacket,
    RxBurstSlot, RxChecksum, RxFrame, RxFrameVtable, TcpSegmentationCapabilities,
    TcpSegmentationError, TcpSegmentationRequest, TransmitError, TxOutcome,
};
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::NonNull,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

const POOL_SLOT_BYTES: usize = 2368;
const POOL_HEADROOM: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SlotState {
    Free,
    Held,
}

struct PoolSlot {
    ptr: NonNull<u8>,
}
unsafe impl Send for PoolSlot {}

struct FramePoolInner {
    capacity: usize,
    budget: usize,
    states: Mutex<Vec<SlotState>>,
    free: Mutex<Vec<(usize, PoolSlot)>>,
    outstanding: AtomicUsize,
    peak_outstanding: AtomicUsize,
    total_allocated: AtomicU64,
    total_released: AtomicU64,
    double_release_errors: AtomicU64,
    invalid_slot_errors: AtomicU64,
}

impl Drop for FramePoolInner {
    fn drop(&mut self) {
        let free = self.free.get_mut().unwrap();
        for (_, slot) in free.drain(..) {
            drop(unsafe { Box::from_raw(slot.ptr.as_ptr().cast::<[u8; POOL_SLOT_BYTES]>()) });
        }
    }
}

static SIM_POOL_VTABLE: RxFrameVtable = RxFrameVtable {
    release: |ctx, _| {
        let (inner, idx, slot) =
            *unsafe { Box::from_raw(ctx.cast::<(Arc<FramePoolInner>, usize, PoolSlot)>()) };
        let mut states = inner.states.lock().unwrap();
        if idx >= states.len() {
            inner.invalid_slot_errors.fetch_add(1, Ordering::Relaxed);
        } else if states[idx] != SlotState::Held {
            inner.double_release_errors.fetch_add(1, Ordering::Relaxed);
        } else {
            states[idx] = SlotState::Free;
            drop(states);
            inner.outstanding.fetch_sub(1, Ordering::Relaxed);
            inner.total_released.fetch_add(1, Ordering::Relaxed);
            inner.free.lock().unwrap().push((idx, slot));
        }
    },
};

#[derive(Clone)]
pub struct FramePoolHandle(Arc<FramePoolInner>);

impl FramePoolHandle {
    pub fn new(capacity: usize, budget: usize) -> Self {
        let mut free = Vec::with_capacity(capacity);
        for idx in 0..capacity {
            let raw = Box::into_raw(Box::new([0u8; POOL_SLOT_BYTES])).cast::<u8>();
            free.push((idx, PoolSlot { ptr: NonNull::new(raw).unwrap() }));
        }
        Self(Arc::new(FramePoolInner {
            capacity,
            budget,
            states: Mutex::new(vec![SlotState::Free; capacity]),
            free: Mutex::new(free),
            outstanding: AtomicUsize::new(0),
            peak_outstanding: AtomicUsize::new(0),
            total_allocated: AtomicU64::new(0),
            total_released: AtomicU64::new(0),
            double_release_errors: AtomicU64::new(0),
            invalid_slot_errors: AtomicU64::new(0),
        }))
    }

    pub fn alloc_copy(&self, bytes: &[u8]) -> Option<RxFrame> {
        if bytes.len() > POOL_SLOT_BYTES - POOL_HEADROOM {
            return None;
        }
        let (idx, slot) = self.0.free.lock().unwrap().pop()?;
        {
            let mut states = self.0.states.lock().unwrap();
            assert_eq!(states[idx], SlotState::Free, "pool slot {idx} not Free");
            states[idx] = SlotState::Held;
        }
        let base = slot.ptr.as_ptr();
        unsafe {
            let dst = base.add(POOL_HEADROOM);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            let data = NonNull::new(dst).unwrap();
            let ctx = Box::into_raw(Box::new((self.0.clone(), idx, slot))).cast();
            let cur = self.0.outstanding.fetch_add(1, Ordering::Relaxed) + 1;
            self.0.peak_outstanding.fetch_max(cur, Ordering::Relaxed);
            self.0.total_allocated.fetch_add(1, Ordering::Relaxed);
            Some(RxFrame::from_raw_parts(
                data,
                bytes.len() as u32,
                POOL_SLOT_BYTES as u32,
                &SIM_POOL_VTABLE,
                ctx,
                0,
            ))
        }
    }

    pub fn outstanding(&self) -> usize {
        self.0.outstanding.load(Ordering::Relaxed)
    }

    pub fn check_running_valid(&self) -> Result<(), String> {
        let dbl = self.0.double_release_errors.load(Ordering::Relaxed);
        let inv = self.0.invalid_slot_errors.load(Ordering::Relaxed);
        let out = self.0.outstanding.load(Ordering::Relaxed);
        let free = self.0.free.lock().unwrap().len();
        if dbl != 0 || inv != 0 {
            return Err(format!("pool corruption: double_release={dbl} invalid_slot={inv}"));
        }
        if out > self.0.capacity || out + free != self.0.capacity {
            return Err(format!(
                "pool accounting mismatch: out={out} free={free} cap={}",
                self.0.capacity
            ));
        }
        Ok(())
    }

    pub fn check_baseline_restored(&self) -> Result<(), String> {
        self.check_running_valid()?;
        let out = self.0.outstanding.load(Ordering::Relaxed);
        let alloc = self.0.total_allocated.load(Ordering::Relaxed);
        let rel = self.0.total_released.load(Ordering::Relaxed);
        if out != 0 || alloc != rel {
            return Err(format!(
                "pool leaked frames: outstanding={out} allocated={alloc} released={rel}"
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct SimIoShared {
    pub incoming: VecDeque<Vec<u8>>,
    pub outgoing: VecDeque<Vec<u8>>,
    pub tx_blocked: bool,
    pub tx_would_block_count: u64,
    pub tx_submitted_frames: u64,
    pub tso_aggregates: u64,
    pub fast_staged_frames: u64,
}

#[derive(Clone, Default)]
pub struct SimIoHandle(Arc<Mutex<SimIoShared>>);

impl SimIoHandle {
    pub fn push_incoming(&self, frame: Vec<u8>) {
        self.0.lock().unwrap().incoming.push_back(frame);
    }

    pub fn drain_outgoing(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().outgoing.drain(..).collect()
    }

    pub fn incoming_len(&self) -> usize {
        self.0.lock().unwrap().incoming.len()
    }

    pub fn set_tx_blocked(&self, blocked: bool) {
        self.0.lock().unwrap().tx_blocked = blocked;
    }

    pub fn is_tx_blocked(&self) -> bool {
        self.0.lock().unwrap().tx_blocked
    }

    pub fn tx_would_block_count(&self) -> u64 {
        self.0.lock().unwrap().tx_would_block_count
    }

    pub fn tso_aggregates(&self) -> u64 {
        self.0.lock().unwrap().tso_aggregates
    }
}

#[derive(Clone, Debug)]
pub struct SimIoConfig {
    pub layer: PacketLayer,
    pub mtu: usize,
    pub fast_path_burst: bool,
    pub tso: Option<TcpSegmentationCapabilities>,
    pub pool_capacity: Option<(usize, usize)>,
}

impl SimIoConfig {
    pub fn ethernet_burst(mtu: usize) -> Self {
        Self {
            layer: PacketLayer::Ethernet,
            mtu,
            fast_path_burst: true,
            tso: None,
            pool_capacity: Some((256, 192)),
        }
    }

    pub fn ethernet_tso(mtu: usize, caps: TcpSegmentationCapabilities) -> Self {
        Self {
            layer: PacketLayer::Ethernet,
            mtu,
            fast_path_burst: true,
            tso: Some(caps),
            pool_capacity: Some((256, 192)),
        }
    }

    pub fn ip_plain(mtu: usize) -> Self {
        Self {
            layer: PacketLayer::Ip,
            mtu,
            fast_path_burst: false,
            tso: None,
            pool_capacity: None,
        }
    }
}

/// Deterministic `PacketIo` backend supporting Ethernet/IP, burst fast path,
/// post-segmentation TSO emission, refcounted `RxFrame` pool, and `TxOutcome::WouldBlock`.
pub struct SimIo {
    cfg: SimIoConfig,
    handle: SimIoHandle,
    pool: Option<FramePoolHandle>,
    active_burst: Vec<Option<Box<[u8]>>>,
    fast_tx_stage: Vec<Vec<u8>>,
}

impl SimIo {
    pub fn new(cfg: SimIoConfig) -> (Self, SimIoHandle, Option<FramePoolHandle>) {
        let handle = SimIoHandle::default();
        let pool = cfg
            .pool_capacity
            .map(|(cap, budget)| FramePoolHandle::new(cap, budget));
        let io = Self {
            cfg,
            handle: handle.clone(),
            pool: pool.clone(),
            active_burst: Vec::with_capacity(RX_BURST_MAX),
            fast_tx_stage: Vec::with_capacity(256),
        };
        (io, handle, pool)
    }

    fn finish_eth(frame: &mut Vec<u8>, ipv4_csum: bool) {
        if ipv4_csum
            && frame.len() >= 34
            && frame[12..14] == [0x08, 0x00]
            && frame[14] == 0x45
        {
            frame[24..26].fill(0);
            let sum = checksum(&frame[14..34]);
            frame[24..26].copy_from_slice(&sum.to_be_bytes());
        }
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
    }
}

impl PacketIo for SimIo {
    fn layer(&self) -> PacketLayer {
        self.cfg.layer
    }

    fn max_packet_len(&self) -> Option<usize> {
        let base = if let Some(caps) = self.cfg.tso {
            caps.max_aggregate_len
        } else {
            self.cfg.mtu + if self.cfg.layer == PacketLayer::Ethernet { 14 } else { 0 }
        };
        if self.pool.is_some() && self.cfg.tso.is_none() {
            Some(base.min(POOL_SLOT_BYTES - POOL_HEADROOM))
        } else {
            Some(base)
        }
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(pkt) = self.handle.0.lock().unwrap().incoming.pop_front() else {
            return Ok(None);
        };
        assert!(pkt.len() <= out.len());
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }

    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(len) = self.receive(out)? else {
            return Ok(None);
        };
        Ok(Some(ReceivedPacket {
            len,
            timestamps: PacketTimestamps::default(),
            tcp_segment_size: None,
            l4_checksum: RxChecksum::Unknown,
        }))
    }

    fn receive_frame(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
    ) -> io::Result<Option<ReceivedPacket>> {
        let Some(meta) = self.receive_with_metadata(scratch)? else {
            return Ok(None);
        };
        let bytes = &scratch[..meta.len];
        if let Some(pool) = &self.pool
            && let Some(f) = pool.alloc_copy(bytes)
        {
            *frame = Some(f);
            return Ok(Some(meta));
        }
        *frame = Some(RxFrame::copy_from_slice(bytes));
        Ok(Some(meta))
    }

    fn rx_frame_budget(&self) -> Option<usize> {
        self.pool.as_ref().map(|p| p.0.budget)
    }

    fn rx_frames_outstanding(&self) -> Option<usize> {
        self.pool.as_ref().map(FramePoolHandle::outstanding)
    }

    fn rx_frame_truesize(&self) -> Option<u32> {
        self.pool.as_ref().map(|_| POOL_SLOT_BYTES as u32)
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let mut s = self.handle.0.lock().unwrap();
        if s.tx_blocked {
            s.tx_would_block_count += 1;
            return Ok(TxOutcome::WouldBlock);
        }
        let mut f = packet.to_vec();
        if self.cfg.layer == PacketLayer::Ethernet {
            Self::finish_eth(&mut f, false);
        }
        s.tx_submitted_frames += 1;
        s.outgoing.push_back(f);
        Ok(TxOutcome::Submitted)
    }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        self.cfg.tso
    }

    fn transmit_segmented(
        &mut self,
        packet: &[u8],
        req: TcpSegmentationRequest,
    ) -> Result<TxOutcome, TcpSegmentationError> {
        let caps = self.cfg.tso.ok_or(TcpSegmentationError::Unsupported)?;
        let mut s = self.handle.0.lock().unwrap();
        if s.tx_blocked {
            s.tx_would_block_count += 1;
            return Ok(TxOutcome::WouldBlock);
        }
        assert!(packet.len() <= caps.max_aggregate_len);
        let segs = segment_tso_wire(packet, self.cfg.layer, req.segment_payload_len);
        s.tso_aggregates += 1;
        for seg in segs {
            s.tx_submitted_frames += 1;
            s.outgoing.push_back(seg);
        }
        Ok(TxOutcome::Submitted)
    }

    fn fast_path_burst_supported(&self) -> bool {
        self.cfg.fast_path_burst && self.cfg.layer == PacketLayer::Ethernet
    }

    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        if !self.fast_path_burst_supported() {
            return None;
        }
        let n = self.handle.incoming_len().min(max).min(RX_BURST_MAX);
        (n != 0).then_some(n)
    }

    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.active_burst.clear();
        let cap = out.len().min(RX_BURST_MAX);
        let mut n = 0;
        let mut s = self.handle.0.lock().unwrap();
        while n < cap {
            let Some(pkt) = s.incoming.pop_front() else {
                break;
            };
            let b = pkt.into_boxed_slice();
            out[n] = RxBurstSlot {
                data: b.as_ptr(),
                len: b.len() as u16,
                l3_good: true,
                l4_good: true,
                slot_token: n as u32,
                rss_hash: 0,
                fdir_mark: 0,
            };
            self.active_burst.push(Some(b));
            n += 1;
        }
        Ok(n)
    }

    fn release_rx_burst(&mut self, count: usize) {
        assert!(count <= self.active_burst.len());
        self.active_burst.clear();
    }

    fn promote_rx_slot(&mut self, token: u32) -> io::Result<Option<RxFrame>> {
        let Some(b) = self
            .active_burst
            .get_mut(token as usize)
            .and_then(Option::take)
        else {
            return Ok(None);
        };
        if let Some(pool) = &self.pool
            && let Some(f) = pool.alloc_copy(&b)
        {
            return Ok(Some(f));
        }
        Ok(Some(RxFrame::copy_from_slice(&b)))
    }

    fn transmit_fast_path_copy_staged(
        &mut self,
        hdr: &[u8],
        body: &[u8],
        flags: FastPathTxFlags,
    ) -> Result<TxOutcome, TransmitError> {
        if flags.tcp_checksum_offload {
            return Err(TransmitError::Unsupported);
        }
        {
            let mut s = self.handle.0.lock().unwrap();
            if s.tx_blocked {
                s.tx_would_block_count += 1;
                return Ok(TxOutcome::WouldBlock);
            }
        }
        let mut f = [hdr, body].concat();
        Self::finish_eth(&mut f, flags.ipv4_checksum_offload);
        self.fast_tx_stage.push(f);
        Ok(TxOutcome::Submitted)
    }

    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        let mut s = self.handle.0.lock().unwrap();
        for f in self.fast_tx_stage.drain(..) {
            s.fast_staged_frames += 1;
            s.tx_submitted_frames += 1;
            s.outgoing.push_back(f);
        }
        Ok(0)
    }
}

/// NIC-side TSO segmentation producing real post-segmentation wire frames.
fn segment_tso_wire(frame: &[u8], layer: PacketLayer, mss: usize) -> Vec<Vec<u8>> {
    let (ip, tcp, payload) = tcp_layout(frame, layer);
    let seq = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap());
    let ip_hdr = &frame[ip..];
    let meta = if ip_hdr[0] >> 4 == 4 {
        ntcp::IpMetadata {
            source: IpAddr::V4(Ipv4Addr::new(ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15])),
            destination: IpAddr::V4(Ipv4Addr::new(ip_hdr[16], ip_hdr[17], ip_hdr[18], ip_hdr[19])),
        }
    } else {
        ntcp::IpMetadata {
            source: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip_hdr[8..24]).unwrap())),
            destination: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip_hdr[24..40]).unwrap())),
        }
    };
    let data = &frame[payload..];
    let count = data.len().div_ceil(mss).max(1);
    (0..count)
        .map(|n| {
            let chunk = &data[n * mss..((n + 1) * mss).min(data.len())];
            let mut s = [&frame[..payload], chunk].concat();
            let len = s.len();
            if s[ip] >> 4 == 4 {
                s[ip + 2..ip + 4].copy_from_slice(&((len - ip) as u16).to_be_bytes());
                s[ip + 10..ip + 12].fill(0);
                let sum = checksum(&s[ip..tcp]);
                s[ip + 10..ip + 12].copy_from_slice(&sum.to_be_bytes());
            } else {
                s[ip + 4..ip + 6].copy_from_slice(&((len - tcp) as u16).to_be_bytes());
            }
            let seg_seq = seq.wrapping_add((n * mss) as u32);
            s[tcp + 4..tcp + 8].copy_from_slice(&seg_seq.to_be_bytes());
            if n + 1 != count {
                // Keep PSH & FIN only on last segment.
                s[tcp + 13] &= !0x09;
            }
            if n != 0 {
                // Keep CWR only on first segment.
                s[tcp + 13] &= !0x80;
            }
            s[tcp + 16..tcp + 18].fill(0);
            let sum = ntcp::wire::checksum(meta, &s[tcp..]).unwrap();
            s[tcp + 16..tcp + 18].copy_from_slice(&sum.to_be_bytes());
            if layer == PacketLayer::Ethernet && s.len() < 60 {
                s.resize(60, 0);
            }
            s
        })
        .collect()
}
