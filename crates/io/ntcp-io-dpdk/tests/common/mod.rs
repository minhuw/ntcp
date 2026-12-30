#![allow(dead_code)]

#[cfg(feature = "tx-acceptance")]
use ntcp_io::TxToken;
use ntcp_io::{
    FastPathTxFlags, PacketIo, PacketLayer, ReceivedPacket, RxBurstSlot, RxFrame, TransmitError,
    TransmitRequest, TxChunk, TxChunkSource, TxOutcome, TxPacket,
};
use ntcp_io_dpdk::{Eal, HostedQueue, Port};
use ntcp_native::{ConnId, EthernetNextHop, Link, Network, NetworkConfig, WorkBudget, WriteOptions};
use std::{
    cell::RefCell,
    ffi::{CString, c_char, c_void},
    rc::Rc,
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
};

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
    fn drive_step(&mut self, now: u64, budget: WorkBudget) { let _report = self.drive(now, budget).unwrap(); }
    #[track_caller]
    fn push_step(&mut self, id: ConnId, now: u64) { let _report = self.push(id, now).unwrap(); }
    #[track_caller]
    fn write_whole(&mut self, id: ConnId, data: &[u8], options: WriteOptions) {
        assert_eq!(self.try_write(id, data, options).unwrap().accepted, data.len());
    }
}

pub struct Received {
    pub frame: RxFrame,
    pub metadata: ReceivedPacket,
}

pub trait ReceiveWhole {
    fn receive_whole(&mut self, scratch: &mut [u8]) -> std::io::Result<Option<Received>>;
}

impl<P: PacketIo + ?Sized> ReceiveWhole for P {
    fn receive_whole(&mut self, scratch: &mut [u8]) -> std::io::Result<Option<Received>> {
        let mut frame = None;
        let metadata = self.receive_frame(scratch, &mut frame)?;
        Ok(metadata.map(|metadata| Received {
            frame: frame.expect("a received packet's frame"),
            metadata,
        }))
    }
}

unsafe extern "C" {
    pub fn ntcp_host_test_cpu() -> i32;
    pub fn ntcp_host_test_pools(full: *mut u32) -> u32;
    pub fn ntcp_host_test_port_named(name: *const c_char) -> i32;
    pub fn ntcp_host_test_ring_driver() -> *mut c_void;
    pub fn ntcp_host_test_lcore() -> u32;
}

pub fn pools() -> (u32, u32) {
    let mut full = 0;
    let total = unsafe { ntcp_host_test_pools(&mut full) };
    (total, full)
}

pub fn port_named(name: &str) -> Option<u16> {
    let name = CString::new(name).unwrap();
    let port = unsafe { ntcp_host_test_port_named(name.as_ptr()) };
    (port >= 0).then_some(port as u16)
}

pub fn lcore() -> u32 {
    unsafe { ntcp_host_test_lcore() }
}

pub fn eal_args(prefix: &str, mem_mb: &str) -> Vec<String> {
    assert!(!unsafe { ntcp_host_test_ring_driver() }.is_null());
    let cpu = unsafe { ntcp_host_test_cpu() };
    assert!(cpu >= 0);
    vec![
        format!("--lcores=0@{cpu}"),
        "--no-huge".into(),
        "--no-pci".into(),
        "--in-memory".into(),
        format!("--file-prefix={prefix}-{}", std::process::id()),
        "--no-telemetry".into(),
        "-m".into(),
        mem_mb.into(),
    ]
}

pub fn init_ring_eal(prefix: &str, mem_mb: &str) -> &'static Eal {
    Eal::init(eal_args(prefix, mem_mb)).unwrap()
}

pub fn parse_eth_ipv4_tcp_payload_len(header: &[u8], total_len: usize) -> Option<usize> {
    if header.len() < 54 || header[12..14] != [0x08, 0x00] || (header[14] >> 4) != 4 || header[23] != 6 {
        return None;
    }
    let ihl = usize::from(header[14] & 0x0f) * 4;
    if ihl < 20 || header.len() < 14 + ihl + 20 {
        return None;
    }
    let ip_total = usize::from(u16::from_be_bytes([header[16], header[17]]));
    let tcp_off = usize::from(header[14 + ihl + 12] >> 4) * 4;
    if tcp_off < 20 || ip_total < ihl + tcp_off || 14 + ip_total > total_len {
        return None;
    }
    Some(ip_total - ihl - tcp_off)
}

#[derive(Default)]
pub struct CrossTelemetry {
    pub tx_tcp_payload_lens: Vec<usize>,
    /// Frames of `transmit_fast_path_in_place_staged`.
    pub tx_in_place: usize,
    /// Chunks taken from the queue's transmit chunk source.
    pub tx_chunks: Arc<AtomicUsize>,
    pub rx_direct_frame_lens: Vec<usize>,
    pub rx_non_direct_slots: usize,
}

impl CrossTelemetry {
    pub fn clear(&mut self) {
        self.tx_tcp_payload_lens.clear();
        self.tx_in_place = 0;
        self.tx_chunks.store(0, Ordering::Relaxed);
        self.rx_direct_frame_lens.clear();
        self.rx_non_direct_slots = 0;
    }
}

struct CountedChunks {
    source: Box<dyn TxChunkSource>,
    taken: Arc<AtomicUsize>,
}

impl TxChunkSource for CountedChunks {
    fn chunk_size(&self) -> usize { self.source.chunk_size() }
    fn take_returned(&mut self) -> usize { self.source.take_returned() }
    fn detach_returns(&mut self) -> Option<ntcp_io::TxChunkReturns> { self.source.detach_returns() }
    fn kept_bytes(&self) -> usize { self.source.kept_bytes() }
    fn allocate(&mut self) -> Option<TxChunk> {
        self.taken.fetch_add(1, Ordering::Relaxed);
        self.source.allocate()
    }
    fn allocate_for_write(&mut self, bytes: usize) -> Option<TxChunk> {
        self.taken.fetch_add(1, Ordering::Relaxed);
        self.source.allocate_for_write(bytes)
    }
}

/// Cross-wired pair of DPDK `HostedQueue`s on a 2-queue `net_ring` port.
pub struct CrossQueue {
    pub tx: Rc<RefCell<HostedQueue>>,
    pub rx: Rc<RefCell<HostedQueue>>,
    pub stats: Option<Rc<RefCell<CrossTelemetry>>>,
}

impl CrossQueue {
    pub fn plain(tx: Rc<RefCell<HostedQueue>>, rx: Rc<RefCell<HostedQueue>>) -> Self {
        Self { tx, rx, stats: None }
    }

    pub fn tracked(tx: Rc<RefCell<HostedQueue>>, rx: Rc<RefCell<HostedQueue>>) -> (Self, Rc<RefCell<CrossTelemetry>>) {
        let stats: Rc<RefCell<CrossTelemetry>> = Rc::default();
        (Self { tx, rx, stats: Some(Rc::clone(&stats)) }, stats)
    }

    fn record_in_place(&self, frame: &[u8]) {
        self.record_tx(frame, 0);
        if let Some(stats) = &self.stats { stats.borrow_mut().tx_in_place += 1; }
    }

    fn record_tx(&self, header: &[u8], extra: usize) {
        if let Some(stats) = &self.stats
            && let Some(len) = parse_eth_ipv4_tcp_payload_len(header, header.len().saturating_add(extra))
            && len > 0
        {
            stats.borrow_mut().tx_tcp_payload_lens.push(len);
        }
    }
}

impl PacketIo for CrossQueue {
    fn layer(&self) -> PacketLayer { self.tx.borrow().layer() }
    fn local_ip_mtu(&self) -> std::io::Result<Option<u32>> { self.tx.borrow().local_ip_mtu() }
    fn max_packet_len(&self) -> Option<usize> { self.tx.borrow().max_packet_len() }
    fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> { self.rx.borrow_mut().receive(out) }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> std::io::Result<Option<ReceivedPacket>> { self.rx.borrow_mut().receive_with_metadata(out) }
    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> std::io::Result<Option<ReceivedPacket>> { self.rx.borrow_mut().receive_frame(scratch, frame) }
    fn receive_frame_into(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>, metadata: &mut ReceivedPacket) -> std::io::Result<bool> { self.rx.borrow_mut().receive_frame_into(scratch, frame, metadata) }
    fn rx_frame_budget(&self) -> Option<usize> { self.rx.borrow().rx_frame_budget() }
    fn rx_frames_outstanding(&self) -> Option<usize> { self.rx.borrow().rx_frames_outstanding() }
    fn rx_frame_truesize(&self) -> Option<u32> { self.rx.borrow().rx_frame_truesize() }
    fn transmit(&mut self, packet: &[u8]) -> std::io::Result<TxOutcome> {
        let res = self.tx.borrow_mut().transmit(packet)?;
        if res == TxOutcome::Submitted { self.record_tx(packet, 0); }
        Ok(res)
    }
    fn flush_transmit(&mut self) -> std::io::Result<usize> { self.tx.borrow_mut().flush_transmit() }
    fn transmit_packet(&mut self, packet: &TxPacket<'_>, request: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        let extra: usize = packet.payload.iter().map(|p| p.bytes().len()).sum();
        let res = self.tx.borrow_mut().transmit_packet(packet, request)?;
        if res == TxOutcome::Submitted { self.record_tx(packet.header, extra); }
        Ok(res)
    }
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        let source = self.tx.borrow().tx_chunk_source();
        match &self.stats {
            Some(stats) => Box::new(CountedChunks { source, taken: Arc::clone(&stats.borrow().tx_chunks) }),
            None => source,
        }
    }
    fn fast_path_burst_supported(&self) -> bool {
        self.stats.is_some()
            && self.rx.borrow().fast_path_burst_supported()
            && self.tx.borrow().fast_path_burst_supported()
    }
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> { self.rx.borrow_mut().rx_next_batch_hint(max) }
    fn rx_burst_len(&self, cap: usize) -> usize { self.rx.borrow().rx_burst_len(cap) }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> std::io::Result<usize> {
        let n = self.rx.borrow_mut().receive_rx_burst(out)?;
        if let Some(stats) = &self.stats {
            let mut s = stats.borrow_mut();
            for slot in &out[..n] {
                if slot.data.is_null() { s.rx_non_direct_slots += 1; } else { s.rx_direct_frame_lens.push(usize::from(slot.len)); }
            }
        }
        Ok(n)
    }
    fn release_rx_burst(&mut self, count: usize) { self.rx.borrow_mut().release_rx_burst(count); }
    fn promote_rx_slot(&mut self, slot_token: u32) -> std::io::Result<Option<RxFrame>> { self.rx.borrow_mut().promote_rx_slot(slot_token) }
    fn promote_rx_slot_with_metadata(&mut self, slot_token: u32) -> std::io::Result<Option<(RxFrame, ReceivedPacket)>> { self.rx.borrow_mut().promote_rx_slot_with_metadata(slot_token) }
    fn transmit_fast_path_copy_staged(&mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags) -> Result<TxOutcome, TransmitError> {
        let res = self.tx.borrow_mut().transmit_fast_path_copy_staged(header, payload, flags)?;
        if res == TxOutcome::Submitted { self.record_tx(header, payload.len()); }
        Ok(res)
    }
    fn fast_path_in_place_tx_supported(&self) -> bool { self.tx.borrow().fast_path_in_place_tx_supported() }
    fn transmit_fast_path_in_place_staged(&mut self, len: usize, flags: FastPathTxFlags, write: impl FnOnce(&mut [u8])) -> Result<TxOutcome, TransmitError> {
        let mut frame = Vec::new();
        let res = self.tx.borrow_mut().transmit_fast_path_in_place_staged(len, flags, |dst| {
            write(dst);
            frame.extend_from_slice(dst);
        })?;
        if res == TxOutcome::Submitted { self.record_in_place(&frame); }
        Ok(res)
    }
    fn flush_fast_path_staged(&mut self) -> std::io::Result<usize> { self.tx.borrow_mut().flush_fast_path_staged() }

    #[cfg(feature = "tx-acceptance")]
    fn tx_acceptance_position(&self) -> Option<u64> { self.tx.borrow().tx_acceptance_position() }
    #[cfg(feature = "tx-acceptance")]
    fn transmit_tagged(&mut self, packet: &[u8], token: TxToken) -> std::io::Result<TxOutcome> {
        let res = self.tx.borrow_mut().transmit_tagged(packet, token)?;
        if res == TxOutcome::Submitted { self.record_tx(packet, 0); }
        Ok(res)
    }
    #[cfg(feature = "tx-acceptance")]
    fn transmit_packet_tagged(&mut self, packet: &TxPacket<'_>, request: TransmitRequest, token: TxToken) -> Result<TxOutcome, TransmitError> {
        let extra: usize = packet.payload.iter().map(|p| p.bytes().len()).sum();
        let res = self.tx.borrow_mut().transmit_packet_tagged(packet, request, token)?;
        if res == TxOutcome::Submitted { self.record_tx(packet.header, extra); }
        Ok(res)
    }
    #[cfg(feature = "tx-acceptance")]
    fn transmit_fast_path_copy_staged_tagged(
        &mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags, token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        let res = self.tx.borrow_mut().transmit_fast_path_copy_staged_tagged(header, payload, flags, token)?;
        if res == TxOutcome::Submitted { self.record_tx(header, payload.len()); }
        Ok(res)
    }
    #[cfg(feature = "tx-acceptance")]
    fn transmit_fast_path_in_place_staged_tagged(
        &mut self, len: usize, flags: FastPathTxFlags, token: TxToken, write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        let mut frame = Vec::new();
        let res = self.tx.borrow_mut().transmit_fast_path_in_place_staged_tagged(len, flags, token, |dst| {
            write(dst);
            frame.extend_from_slice(dst);
        })?;
        if res == TxOutcome::Submitted { self.record_in_place(&frame); }
        Ok(res)
    }
}

pub fn make_cross_net_cfg(addr: &str, mtu: u32, mac_tag: u8, side: u8, cap: usize, max_buf: usize) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(addr.parse().unwrap(), mtu, 256 << 20);
    cfg.tcp.max_connections = 4;
    cfg.tcp.max_listeners = 2;
    cfg.tcp.connection.send_capacity = cap;
    cfg.tcp.connection.receive_capacity = cap;
    cfg.tcp.connection.receive_capacity_max = cap;
    cfg.tcp.connection.nagle = false;
    cfg.tcp.max_buffer_bytes = max_buf;
    cfg.link = Link::Ethernet {
        local_mac: [2, 0, 0, 0, mac_tag, side],
        next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, mac_tag, 3 - side]),
    };
    cfg
}

/// A network whose limit is beside its fixed stores: what an idle one has, less its places for ICMP messages and its
/// reservations, which counted before the stores did.
#[track_caller]
pub fn network<P: PacketIo>(mut cfg: NetworkConfig, io: P, secret: [u8; 32]) -> Network<P> {
    let idle = |messages| {
        let mut cfg = cfg.clone();
        cfg.icmp_output_messages = messages;
        cfg.buffer_budget(0, &io).unwrap()
    };
    let places = cfg.icmp_output_messages * (idle(2) - idle(1));
    let reservations = cfg.tcp.output_reservations_charge(cfg.tcp.max_connections + 1, 0, None).unwrap();
    let stores = idle(cfg.icmp_output_messages) - places - reservations;
    cfg.tcp.max_buffer_bytes += stores;
    Network::new(cfg, io, secret, 0).unwrap()
}

pub fn teardown_cross(
    mut a: Network<CrossQueue>,
    mut b: Network<CrossQueue>,
    q0: Rc<RefCell<HostedQueue>>,
    q1: Rc<RefCell<HostedQueue>>,
    port: Port,
    port_name: &str,
    now: u64,
    budget: WorkBudget,
    drain_len: usize,
) {
    for step in 1..64u64 {
        let t = now + step * 1_000;
        a.drive_step(t, budget);
        b.drive_step(t, budget);
    }
    drop((a, b));
    let mut drain_buf = vec![0u8; drain_len];
    while q0.borrow_mut().receive(&mut drain_buf).unwrap().is_some() {}
    while q1.borrow_mut().receive(&mut drain_buf).unwrap().is_some() {}
    drop((q0, q1));
    assert_eq!(pools(), (2, 2), "all DPDK mbufs must return to their pools");
    drop(port);
    assert_eq!(port_named(port_name), None);
    assert_eq!(pools(), (0, 0));
}

#[cfg(feature = "tx-acceptance")]
pub fn send_tagged(io: &mut impl PacketIo, way: usize, marker: u8, token: ntcp_io::TxToken) {
    let frame = [marker; 64];
    let header_len = match token {
        ntcp_io::TxToken::Data { payload_len, .. } => frame.len() - usize::from(payload_len.get()),
        _ => frame.len(),
    };
    let flags = FastPathTxFlags::default();
    let result = match way {
        0 => io.transmit_tagged(&frame, token).unwrap(),
        1 => io.transmit_packet_tagged(&TxPacket { header: &frame, payload: &[] }, TransmitRequest::default(), token).unwrap(),
        2 => io.transmit_fast_path_copy_staged_tagged(&frame[..header_len], &frame[header_len..], flags, token).unwrap(),
        3 => io.transmit_fast_path_in_place_staged_tagged(64, flags, token, |out| out.copy_from_slice(&frame)).unwrap(),
        _ => unreachable!(),
    };
    assert_eq!(result, TxOutcome::Submitted);
}
