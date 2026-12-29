#![allow(dead_code)]
//! Shared in-memory `PacketIo` mock, chunk pool, frame builders, and pair
//! harness for `ntcp-native` unit tests.

use crate::fast_path_core::{
    FAST_PATH_RETX_SLOT_BYTES, MAX_FAST_PATH_TX_PARTS, complete_tcp_checksum_from_pseudo,
    ipv4_header_checksum_20b,
};
use crate::{
    BlockReason, ConnId, Error, EthernetNextHop, Event, Link, ListenerId, Network, NetworkConfig,
    PacketIo, WorkBudget, WriteOptions,
};
#[cfg(feature = "arrival-log")]
use ntcp_io::ReceivedPacket;
use ntcp_io::{
    BorrowedFrame, FastPathTxFlags, PacketLayer, RX_BURST_MAX, RxBurstSlot, RxChecksum, RxFrame,
    TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest, TransmitError, TransmitRequest, TxChunk,
    TxChunkSource, TxChunkVtable, TxCompletion, TxOutcome, TxPart,
};
include!("../tests/common/summed_memory.rs");

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// For a test that steps its networks itself and asserts on them after the step: it has no sleep
/// to decide on, so it drops the report of what is left to do.
pub(crate) trait Stepped {
    fn drive_step(&mut self, now: u64, budget: WorkBudget);
    fn push_step(&mut self, id: ConnId, now: u64);
    /// A write that has to be taken whole.
    fn write_whole(&mut self, id: ConnId, data: &[u8], options: WriteOptions);
}
impl<P: PacketIo> Stepped for Network<P> {
    #[track_caller]
    fn drive_step(&mut self, now: u64, budget: WorkBudget) {
        let _report = self.drive(now, budget).unwrap();
        self.assert_charge_balanced();
    }
    #[track_caller]
    fn push_step(&mut self, id: ConnId, now: u64) {
        let _report = self.push(id, now).unwrap();
        self.assert_charge_balanced();
    }
    #[track_caller]
    fn write_whole(&mut self, id: ConnId, data: &[u8], options: WriteOptions) {
        assert_eq!(self.try_write(id, data, options).unwrap().accepted, data.len());
    }
}

pub(crate) const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
pub(crate) const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
pub(crate) const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);
/// For a receiver that takes in few frames per drive, and so sends an ACK for every few segments.
pub(crate) const FEW_FRAMES: WorkBudget = WorkBudget::new(9, 64, 64, 64);

pub(crate) type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;
pub(crate) type StagedTxRecord = (Vec<u8>, FastPathTxFlags);

pub(crate) fn us_to_ticks<P: PacketIo>(net: &Network<P>, us: u64) -> u64 {
    match net.config.tcp.connection.timebase.units_per_second {
        1_000_000 => us,
        1_000_000_000 => us * 1_000,
        u => us * (u / 1_000_000),
    }
}

pub(crate) fn ones_complement_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(crate) fn tso_caps(local_ip_mtu: u32, allow_psh: bool) -> TcpSegmentationCapabilities {
    TcpSegmentationCapabilities {
        max_aggregate_len: 65_535,
        max_segments: 64,
        max_wire_bytes: 65_535 + 63 * 114,
        local_ip_mtu,
        allow_psh,
        allow_cwr: false,
    }
}

pub(crate) fn dpdk_tso_caps() -> TcpSegmentationCapabilities { tso_caps(1500, false) }

pub(crate) fn default_bulk_tso_caps(allow_psh: bool) -> TcpSegmentationCapabilities {
    TcpSegmentationCapabilities {
        max_aggregate_len: 65_535,
        max_segments: 45,
        max_wire_bytes: 65_535,
        local_ip_mtu: 1500,
        allow_psh,
        allow_cwr: false,
    }
}

pub(crate) fn jumbo_tso_caps(allow_psh: bool) -> TcpSegmentationCapabilities { tso_caps(9000, allow_psh) }

pub(crate) fn cut_tso_segments(frame: &[u8], mss: usize, eth: bool) -> Vec<Vec<u8>> {
    let ip = usize::from(eth) * 14;
    if eth {
        assert_eq!(frame[12..14], [0x08, 0x00]);
    }
    assert_eq!(frame[ip] >> 4, 4);
    let tcp = ip + usize::from(frame[ip] & 0x0f) * 4;
    let payload = tcp + usize::from(frame[tcp + 12] >> 4) * 4;
    let data = &frame[payload..];
    let count = data.len().div_ceil(mss);
    let base_seq = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap());
    let addrs = ntcp::IpMetadata {
        source: IpAddr::from(<[u8; 4]>::try_from(&frame[ip + 12..ip + 16]).unwrap()),
        destination: IpAddr::from(<[u8; 4]>::try_from(&frame[ip + 16..ip + 20]).unwrap()),
    };
    (0..count)
        .map(|n| {
            let mut seg = frame[..payload].to_vec();
            seg.extend_from_slice(&data[n * mss..((n + 1) * mss).min(data.len())]);
            let ip_len = (seg.len() - ip) as u16;
            seg[ip + 2..ip + 4].copy_from_slice(&ip_len.to_be_bytes());
            seg[ip + 10..ip + 12].fill(0);
            let ip_csum = ones_complement_checksum(&seg[ip..tcp]);
            seg[ip + 10..ip + 12].copy_from_slice(&ip_csum.to_be_bytes());
            seg[tcp + 4..tcp + 8]
                .copy_from_slice(&base_seq.wrapping_add((n * mss) as u32).to_be_bytes());
            if n + 1 != count {
                seg[tcp + 13] &= !0x09;
            }
            if n != 0 {
                seg[tcp + 13] &= !0x80;
            }
            seg[tcp + 16..tcp + 18].fill(0);
            let tcp_csum = ntcp::wire::checksum(addrs, &seg[tcp..]).unwrap();
            seg[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            if eth && seg.len() < 60 {
                seg.resize(60, 0);
            }
            seg
        })
        .collect()
}

pub(crate) fn inject_ipv4_nop_option(frame: &[u8], ip_off: usize) -> Vec<u8> {
    let ip_total = u16::from_be_bytes([frame[ip_off + 2], frame[ip_off + 3]]) as usize;
    let mut out = Vec::with_capacity(frame.len() + 4);
    out.extend_from_slice(&frame[..ip_off + 20]);
    out.extend_from_slice(&[1, 1, 1, 1]);
    out.extend_from_slice(&frame[ip_off + 20..ip_off + ip_total]);
    out[ip_off] = (4 << 4) | 6;
    out[ip_off + 2..ip_off + 4].copy_from_slice(&((ip_total + 4) as u16).to_be_bytes());
    out[ip_off + 10..ip_off + 12].fill(0);
    let csum = ones_complement_checksum(&out[ip_off..ip_off + 24]);
    out[ip_off + 10..ip_off + 12].copy_from_slice(&csum.to_be_bytes());
    if ip_off == 14 && out.len() < 60 {
        out.resize(60, 0);
    }
    out
}

pub(crate) fn verify_and_finish_eth_ipv4_tcp(
    frame: &mut Vec<u8>,
    ipv4_offload: bool,
    tcp_offload: bool,
    check_zero_ip_csum: bool,
) {
    if frame.len() >= 54 && frame[12..14] == [0x08, 0x00] && frame[14] == 0x45 {
        let ip_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        assert!(14 + ip_len <= frame.len(), "truncated IPv4 frame");
        let expected_ip_csum = ipv4_header_checksum_20b(frame[14..34].try_into().unwrap());
        if ipv4_offload {
            if check_zero_ip_csum {
                assert_eq!(&frame[24..26], &[0, 0]);
            }
            frame[24..26].copy_from_slice(&expected_ip_csum.to_be_bytes());
        } else {
            assert_eq!(u16::from_be_bytes([frame[24], frame[25]]), expected_ip_csum);
        }
        if frame[23] == 6 {
            let tcp_end = 14 + ip_len;
            let tcp_hdr_len = usize::from(frame[34 + 12] >> 4) * 4;
            assert!(34 + tcp_hdr_len <= tcp_end);
            let addrs = ntcp::IpMetadata {
                source: IpAddr::from(<[u8; 4]>::try_from(&frame[26..30]).unwrap()),
                destination: IpAddr::from(<[u8; 4]>::try_from(&frame[30..34]).unwrap()),
            };
            if tcp_offload {
                let (tcp_hdr, payload) = frame[34..tcp_end].split_at_mut(tcp_hdr_len);
                complete_tcp_checksum_from_pseudo(tcp_hdr, payload);
            }
            ntcp::wire::parse(addrs, &frame[34..tcp_end]).expect("valid TCP frame");
        }
    }
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
}

fn fill_tcp_hdr(
    tcp: &mut [u8],
    addrs: ntcp::IpMetadata,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    payload: &[u8],
) {
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x10;
    tcp[14..16].copy_from_slice(&65_535u16.to_be_bytes());
    tcp[20..].copy_from_slice(payload);
    let csum = ntcp::wire::checksum(addrs, tcp).unwrap();
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_eth_ipv4_tcp_data_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0u8; 54 + payload.len()];
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
    frame[20] = 0x40;
    frame[22] = 64;
    frame[23] = 6;
    frame[26..30].copy_from_slice(&src_ip);
    frame[30..34].copy_from_slice(&dst_ip);
    let ip_csum = ipv4_header_checksum_20b(frame[14..34].try_into().unwrap());
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let addrs = ntcp::IpMetadata { source: IpAddr::from(src_ip), destination: IpAddr::from(dst_ip) };
    fill_tcp_hdr(&mut frame[34..], addrs, src_port, dst_port, seq, ack, payload);
    frame
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_eth_ipv6_tcp_data_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![0u8; 74 + payload.len()];
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
    frame[14] = 0x60;
    frame[18..20].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    frame[20] = 6;
    frame[21] = 64;
    frame[22..38].copy_from_slice(&src_ip.octets());
    frame[38..54].copy_from_slice(&dst_ip.octets());
    let addrs = ntcp::IpMetadata { source: IpAddr::V6(src_ip), destination: IpAddr::V6(dst_ip) };
    fill_tcp_hdr(&mut frame[54..], addrs, src_port, dst_port, seq, ack, payload);
    frame
}

pub(crate) fn build_eth_icmpv4_ptb_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    router_ip: [u8; 4],
    dst_ip: [u8; 4],
    next_hop_mtu: u16,
    quoted_eth_frame: &[u8],
) -> Vec<u8> {
    let quoted = &quoted_eth_frame[14..42];
    let mut icmp = vec![3, 4, 0, 0, 0, 0, (next_hop_mtu >> 8) as u8, next_hop_mtu as u8];
    icmp.extend_from_slice(quoted);
    let icmp_sum = ones_complement_checksum(&icmp);
    icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());

    let ip_len = (20 + icmp.len()) as u16;
    let mut ip = vec![0x45, 0, (ip_len >> 8) as u8, ip_len as u8, 0, 7, 0x40, 0, 64, 1, 0, 0];
    ip.extend_from_slice(&router_ip);
    ip.extend_from_slice(&dst_ip);
    let ip_sum = ones_complement_checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    ip.extend_from_slice(&icmp);

    let mut frame = Vec::with_capacity((14 + ip.len()).max(60));
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

pub(crate) fn parse_eth_ipv4_tcp(frame: &[u8]) -> Option<(u32, u8, &[u8])> {
    if frame.len() < 54 || frame[12..14] != [0x08, 0x00] || (frame[14] >> 4) != 4 || frame[23] != 6 {
        return None;
    }
    let tcp_start = 14 + usize::from(frame[14] & 0x0f) * 4;
    let tcp_end = (14 + usize::from(u16::from_be_bytes([frame[16], frame[17]]))).min(frame.len());
    if tcp_end < tcp_start + 20 {
        return None;
    }
    let tcp = &frame[tcp_start..tcp_end];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    (tcp.len() >= tcp_hdr_len).then(|| {
        (u32::from_be_bytes(tcp[4..8].try_into().unwrap()), tcp[13], &tcp[tcp_hdr_len..])
    })
}

pub(crate) fn drain_all_events<P: PacketIo>(net: &mut Network<P>) -> Vec<Event> {
    let mut events = Vec::new();
    let mut out = [Event::NetworkStopped; 16];
    loop {
        let report = net.drain_events(&mut out);
        events.extend_from_slice(&out[..report.written]);
        if !report.more {
            return events;
        }
    }
}

pub(crate) fn read_all_len<P: PacketIo>(net: &mut Network<P>, id: ConnId) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while let Ok(n) = net.try_read_len(id, &mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

pub(crate) fn read_all_frames<P: PacketIo>(net: &mut Network<P>, id: ConnId) -> Vec<u8> {
    let mut out = Vec::new();
    let mut frames: [Option<RxFrame>; 16] = core::array::from_fn(|_| None);
    loop {
        match net.try_read_frames(id, &mut frames) {
            Ok(crate::ReadFramesOutcome::Data { frames: n, bytes, .. }) => {
                let mut sum = 0usize;
                for slot in &mut frames[..n] {
                    let f = slot.take().expect("populated frame slot");
                    sum += f.len();
                    out.extend_from_slice(&f);
                }
                assert_eq!(sum, bytes);
            }
            Ok(crate::ReadFramesOutcome::Eof | crate::ReadFramesOutcome::EmptyBuffer)
            | Err(Error::WouldBlock(BlockReason::Receive)) => break,
            Err(e) => panic!("unexpected try_read_frames error: {e:?}"),
        }
    }
    out
}

/// A limit for a group whose only member holds nearly all of it. `set_aside` are that member's reserves.
pub(crate) fn tight_buffer_memory(
    set_aside: usize,
    low: usize,
    pressure: usize,
    high: usize,
) -> ntcp::SharedBufferMemory {
    ntcp::SharedBufferMemory::new(2, ntcp::BufferMemory { low, pressure, high: high + set_aside }, 1).unwrap()
}

/// Limit and thresholds as given, beside the fixed stores of a network on `io`: tests set them for what connections hold.
pub(crate) fn beside_stores(cfg: &mut NetworkConfig, io: &impl PacketIo) {
    let (memory, stores) = (cfg.tcp.buffer_memory(), cfg.fixed_stores(io).unwrap());
    let above = |bytes: usize| bytes.saturating_add(stores);
    (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes, cfg.tcp.buffer_low_bytes) =
        (above(memory.high), Some(above(memory.pressure)), Some(above(memory.low)));
}

/// The same for a group whose members have a configuration and a port like the server of [`FastPathHarness`].
pub(crate) fn group_beside_stores(mut limits: crate::SharedFlowLimits) -> crate::SharedFlowLimits {
    let h = FastPathHarness::builder().connect(false).build();
    let stores = limits.members * h.server.config.fixed_stores(&h.server.io).unwrap();
    let ntcp::BufferMemory { low, pressure, high } = limits.buffer_memory;
    limits.buffer_memory = ntcp::BufferMemory { low: low + stores, pressure: pressure + stores, high: high + stores };
    limits
}

pub(crate) fn make_pattern(len: usize, mul: usize, add: usize) -> Vec<u8> {
    (0..len).map(|i| ((i.wrapping_mul(mul) + add) & 0xff) as u8).collect()
}

// =========================================================================
// Unified zero-copy chunk pool + backend PacketIo mock
// =========================================================================

pub(crate) struct TestChunkPool {
    pub(crate) chunk_size: usize,
    pub(crate) limit: AtomicUsize,
    pub(crate) live: AtomicUsize,
    pub(crate) allocs: AtomicUsize,
    pub(crate) refusals: AtomicUsize,
    returned: AtomicUsize,
    /// What its sources say that they keep empty. The pool itself gives every chunk back at once.
    kept: usize,
}

thread_local! {
    /// What happens elsewhere as soon as the pool has given a chunk.
    pub(crate) static AS_A_CHUNK_GOES: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}

impl TestChunkPool {
    pub(crate) fn new(chunk_size: usize, limit: usize) -> Arc<Self> {
        Arc::new(Self {
            chunk_size,
            limit: AtomicUsize::new(limit),
            live: AtomicUsize::new(0),
            allocs: AtomicUsize::new(0),
            refusals: AtomicUsize::new(0),
            returned: AtomicUsize::new(0),
            kept: 0,
        })
    }
    /// Counts as a DPDK port's or the heap's, which keep 64 chunks.
    pub(crate) fn that_keeps_chunks(chunk_size: usize, limit: usize) -> Arc<Self> {
        let mut pool = Self::new(chunk_size, limit);
        Arc::get_mut(&mut pool).unwrap().kept = 64 * chunk_size;
        pool
    }
    pub(crate) fn live(&self) -> usize { self.live.load(Ordering::Acquire) }

    #[allow(unsafe_code)]
    pub(crate) fn try_alloc_chunk(self: &Arc<Self>) -> Option<TxChunk> {
        let limit = self.limit.load(Ordering::Acquire);
        self.live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur < limit).then_some(cur + 1))
            .inspect_err(|_| { self.refusals.fetch_add(1, Ordering::Relaxed); })
            .ok()?;
        self.allocs.fetch_add(1, Ordering::Relaxed);
        // Let the test allocator refuse a heap chunk without refusing a mock device buffer.
        let mut mem = std::mem::ManuallyDrop::new(Vec::<u8>::with_capacity(self.chunk_size + 1));
        let (ptr, cap) = (mem.as_mut_ptr(), mem.capacity());
        let ctx = Box::into_raw(Box::new(TestChunkCtx { pool: self.clone(), buf: ptr, cap, refs: AtomicUsize::new(1) }));
        if let Some(elsewhere) = AS_A_CHUNK_GOES.take() { elsewhere(); }
        // SAFETY: valid buffer owned by `TestChunkCtx` until `release_test_chunk`.
        Some(unsafe {
            TxChunk::from_raw_parts(
                core::ptr::NonNull::new_unchecked(ptr),
                self.chunk_size as u32,
                &TEST_CHUNK_VTABLE,
                ctx.cast(),
                0,
            )
        })
    }
}

struct TestChunkCtx {
    pool: Arc<TestChunkPool>,
    buf: *mut u8,
    cap: usize,
    refs: AtomicUsize,
}

impl TestChunkCtx {
    /// Gives one reference back, and with the last one the memory. False if there are others.
    #[allow(unsafe_code)]
    unsafe fn release(ctx: *mut Self) -> bool {
        // SAFETY: `ctx` came from `Box::into_raw` in `try_alloc_chunk` and lives until its last reference.
        if unsafe { &*ctx }.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
            return false;
        }
        // SAFETY: the last reference; `buf` came from `Vec::with_capacity(cap)` via `ManuallyDrop`.
        let ctx = unsafe { Box::from_raw(ctx) };
        drop(unsafe { Vec::from_raw_parts(ctx.buf, 0, ctx.cap) });
        ctx.pool.live.fetch_sub(1, Ordering::Release);
        true
    }
}

/// A reference of the device to a chunk that it is sending.
pub(crate) struct DeviceChunk(*mut TestChunkCtx, Arc<TestChunkPool>);

impl DeviceChunk {
    #[allow(unsafe_code)]
    fn new(chunk: &TxChunk) -> Self {
        assert!(core::ptr::eq(chunk.vtable(), &TEST_CHUNK_VTABLE));
        let ctx = chunk.context().cast::<TestChunkCtx>();
        // SAFETY: `chunk` is alive, and has a reference.
        let live = unsafe { &*ctx };
        live.refs.fetch_add(1, Ordering::AcqRel);
        Self(ctx, live.pool.clone())
    }
}

impl Drop for DeviceChunk {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the reference that `new` took.
        if unsafe { TestChunkCtx::release(self.0) } {
            self.1.returned.fetch_add(self.1.chunk_size, Ordering::Release);
        }
    }
}

pub(crate) static TEST_CHUNK_VTABLE: TxChunkVtable = TxChunkVtable { release: release_test_chunk };

#[allow(unsafe_code)]
unsafe fn release_test_chunk(context: *mut (), _token: usize) -> bool {
    // SAFETY: the owner's reference, from `TestChunkPool::try_alloc_chunk`.
    !unsafe { TestChunkCtx::release(context.cast()) }
}

pub(crate) fn source_of(pool: &Arc<TestChunkPool>) -> Box<dyn TxChunkSource> { Box::new(TestChunkSource(pool.clone())) }

struct TestChunkSource(Arc<TestChunkPool>);
impl TxChunkSource for TestChunkSource {
    fn allocate(&mut self) -> Option<TxChunk> { self.0.try_alloc_chunk() }
    fn chunk_size(&self) -> usize { self.0.chunk_size }
    fn take_returned(&mut self) -> usize { self.0.returned.swap(0, Ordering::Acquire) }
    fn detach_returns(&mut self) -> Option<ntcp_io::TxChunkReturns> {
        struct Counter(Arc<TestChunkPool>);
        impl AsRef<AtomicUsize> for Counter {
            fn as_ref(&self) -> &AtomicUsize { &self.0.returned }
        }
        Some(ntcp_io::TxChunkReturns::new(Counter(self.0.clone())))
    }
    fn kept_bytes(&self) -> usize { self.0.kept }
}

impl<P: PacketIo> Network<P> {
    /// For the end of a test: once the device has sent everything, no chunk counts as held by it.
    pub(crate) fn check_chunks_returned(&mut self) {
        if std::thread::panicking() || self.io.reclaim_transmit(usize::MAX).is_err() { return; }
        self.endpoint.collect_returned_chunks();
        assert_eq!(self.endpoint.tx_store().arena().held(), 0, "octets of chunks that never came back");
    }
}

#[derive(Default)]
pub(crate) struct TestIoStats {
    pub(crate) rx_burst_calls: Cell<usize>,
    pub(crate) rx_release_calls: Cell<usize>,
    pub(crate) on_rx_release: Cell<Option<Box<dyn FnOnce()>>>,
    pub(crate) rx_released_slots: Cell<usize>,
    pub(crate) rx_promote_calls: Cell<usize>,
    pub(crate) duplicate_promote_calls: Cell<usize>,
    pub(crate) fail_promote_slot: Cell<Option<u32>>,
    pub(crate) fail_after_receives: Cell<Option<usize>>,
    pub(crate) fail_reclaim: Cell<bool>,
    /// The device keeps the chunks that it sends until this is over and it's asked to reclaim.
    pub(crate) hold_chunks: Cell<bool>,
    /// If not 0, the device that keeps its chunks looks at what it has sent only when it gets a burst, and marks the
    /// end of a burst for that only once so many packets have gone since the last mark. mlx5 under DPDK: 32.
    pub(crate) later_burst: Cell<usize>,
    pub(crate) fail_transmit: Cell<bool>,
    pub(crate) fail_fast_flush: Cell<bool>,
    /// What happens elsewhere while the device fails.
    pub(crate) as_it_fails: Cell<Option<Box<dyn FnOnce()>>>,
    pub(crate) scalar_transmits: Cell<usize>,
    pub(crate) tx_staged_calls: Cell<usize>,
    pub(crate) tx_flush_calls: Cell<usize>,
    pub(crate) tso_calls: Cell<usize>,
    pub(crate) tso_segments: Cell<usize>,
    pub(crate) flow_mark_installs: Cell<usize>,
    pub(crate) flow_mark_removals: Cell<usize>,
    pub(crate) marked_rx_hits: Cell<usize>,
    pub(crate) tx_blocked: Cell<bool>,
    pub(crate) tx_block_remaining: Cell<usize>,
    pub(crate) fast_path_tx_block_remaining: Cell<usize>,
    pub(crate) fast_path_tx_reject_remaining: Cell<usize>,
    pub(crate) add_ipv4_nop_options: Cell<bool>,
    /// Lends a frame that arrives alone to the driver, as the DPDK, iavf and mlx5 backends do.
    pub(crate) lend_frames: Cell<bool>,
    pub(crate) in_place_records: RefCell<Vec<StagedTxRecord>>,
    pub(crate) copy_records: RefCell<Vec<StagedTxRecord>>,
    pub(crate) write_invocations: Cell<usize>,
    pub(crate) tx_packet_calls: Cell<usize>,
    pub(crate) tx_packet_chunk_calls: Cell<usize>,
    pub(crate) tx_packet_tso_calls: Cell<usize>,
    pub(crate) tx_packet_tso_segments: Cell<usize>,
    pub(crate) tx_packet_max_tso_payload: Cell<usize>,
    pub(crate) tx_packet_jumbo_scalar_calls: Cell<usize>,
    pub(crate) tx_packet_max_scalar_payload: Cell<usize>,
    pub(crate) reclaim_calls: Cell<usize>,
    pub(crate) reclaimed_chunks: Cell<usize>,
    pub(crate) gso_refuse_remaining: Cell<usize>,
    pub(crate) fast_flush_cap: Cell<usize>,
    pub(crate) pkt_flush_cap: Cell<usize>,
    /// The receive stamp of the next frame, which counts frames; none if the device has none.
    #[cfg(feature = "arrival-log")]
    pub(crate) next_stamp: Cell<Option<u32>>,
}

impl TestIoStats {
    #[cfg(feature = "arrival-log")]
    fn stamp(&self) -> Option<u32> {
        let stamp = self.next_stamp.get()?;
        self.next_stamp.set(Some(stamp.wrapping_add(1)));
        Some(stamp)
    }

    pub(crate) fn new() -> Rc<Self> {
        Rc::new(Self {
            fast_flush_cap: Cell::new(usize::MAX),
            pkt_flush_cap: Cell::new(usize::MAX),
            ..Self::default()
        })
    }
}

#[derive(Clone, Copy)]
struct MockFlowRule {
    handle: u64,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    mark: u32,
}

/// ENODEV, the error of `TestIoStats::fail_transmit`.
pub(crate) const NO_DEVICE: i32 = 19;

pub(crate) struct TestIo {
    pub(crate) layer: PacketLayer,
    pub(crate) incoming: Queue,
    pub(crate) outgoing: Queue,
    pub(crate) active_burst: Vec<Option<Box<[u8]>>>,
    #[cfg(feature = "arrival-log")]
    burst_stamps: Vec<Option<u32>>,
    tx_stage: Vec<Vec<u8>>,
    pkt_tx_stage: Vec<Vec<u8>>,
    pub(crate) stats: Rc<TestIoStats>,
    pub(crate) tx_ipv4_csum: bool,
    pub(crate) tx_tcp_csum: bool,
    pub(crate) rx_l3_good: bool,
    pub(crate) rx_l4_good: bool,
    /// Whether a frame of a burst can be looked at in place. DPDK has no view of one that it merged.
    pub(crate) rx_views: bool,
    pub(crate) tx_completion: TxCompletion,
    pub(crate) tso: Option<TcpSegmentationCapabilities>,
    pub(crate) rx_frame_truesize: Option<u32>,
    pub(crate) burst_supported: bool,
    pub(crate) max_packet_len: usize,
    pub(crate) in_place_max_inline: Option<usize>,
    pub(crate) chunk_pool: Option<Arc<TestChunkPool>>,
    /// Chunks come from the heap, as with a backend that has none of its own.
    pub(crate) heap_chunks: bool,
    pub(crate) chunk_source: Option<fn() -> Box<dyn TxChunkSource>>,
    pub(crate) reclaimable_chunks: Vec<TxChunk>,
    pub(crate) device_chunks: Vec<DeviceChunk>,
    /// How many of `device_chunks` lie before the last mark, and the packets since then.
    pub(crate) marked: (usize, usize),
    pub(crate) verify_wire: bool,
    flow_marks: Vec<MockFlowRule>,
    next_flow_handle: u64,
}

impl TestIo {
    pub(crate) fn new(incoming: &Queue, outgoing: &Queue, stats: Rc<TestIoStats>) -> Self {
        Self {
            layer: PacketLayer::Ethernet,
            incoming: incoming.clone(),
            outgoing: outgoing.clone(),
            active_burst: Vec::new(),
            #[cfg(feature = "arrival-log")]
            burst_stamps: Vec::new(),
            tx_stage: Vec::new(),
            pkt_tx_stage: Vec::new(),
            stats,
            tx_ipv4_csum: true,
            tx_tcp_csum: false,
            rx_l3_good: true,
            rx_l4_good: true,
            rx_views: true,
            tx_completion: TxCompletion::Synchronous,
            tso: None,
            rx_frame_truesize: None,
            burst_supported: true,
            max_packet_len: 1514,
            in_place_max_inline: None,
            chunk_pool: None,
            heap_chunks: false,
            chunk_source: None,
            reclaimable_chunks: Vec::new(),
            device_chunks: Vec::new(),
            marked: (0, 0),
            verify_wire: false,
            flow_marks: Vec::new(),
            next_flow_handle: 1,
        }
    }

    pub(crate) fn ip(incoming: &Queue, outgoing: &Queue) -> Self {
        let mut io = Self::new(incoming, outgoing, TestIoStats::new());
        io.layer = PacketLayer::Ip;
        io.max_packet_len = 1500;
        io.burst_supported = false;
        io
    }

    fn lookup_mark(&self, frame: &[u8]) -> u32 {
        if frame.len() < 54 || frame[12..14] != [0x08, 0x00] || frame[14] != 0x45 || frame[23] != 6
        {
            return 0;
        }
        let src_ip = Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
        let dst_ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
        let src_port = u16::from_be_bytes([frame[34], frame[35]]);
        let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
        self.flow_marks
            .iter()
            .find(|r| {
                r.local_ip == dst_ip
                    && r.remote_ip == src_ip
                    && r.local_port == dst_port
                    && r.remote_port == src_port
            })
            .map_or(0, |r| r.mark)
    }

    fn check_staged_preconditions(
        &self,
        flags: FastPathTxFlags,
    ) -> Option<core::result::Result<TxOutcome, TransmitError>> {
        if (flags.ipv4_checksum_offload && !self.tx_ipv4_csum)
            || (flags.tcp_checksum_offload && !self.tx_tcp_csum)
        {
            return Some(Err(TransmitError::Unsupported));
        }
        let reject = self.stats.fast_path_tx_reject_remaining.get();
        if reject != 0 {
            self.stats.fast_path_tx_reject_remaining.set(reject - 1);
            return Some(Ok(TxOutcome::Rejected));
        }
        let block = self.stats.fast_path_tx_block_remaining.get();
        if block != 0 {
            self.stats.fast_path_tx_block_remaining.set(block - 1);
            return Some(Ok(TxOutcome::WouldBlock));
        }
        None
    }
}

#[cfg(feature = "arrival-log")]
fn stamped_packet(len: usize, stamp: Option<u32>) -> ReceivedPacket {
    let hardware = stamp.map(|stamp| ntcp_io::PacketTimestamp {
        value: 7 << 32 | u64::from(stamp),
        source: ntcp_io::TimestampSource::Hardware,
        point: ntcp_io::TimestampPoint::DeviceReceive,
        clock: ntcp_io::ClockDescriptor {
            domain: ntcp_io::ClockDomain::Device(0),
            unit: ntcp_io::TimestampUnit::RawTicks { identity: 1 },
        },
    });
    let timestamps = ntcp_io::PacketTimestamps { software: None, hardware };
    ReceivedPacket { len, timestamps, tcp_segment_size: None, l4_checksum: RxChecksum::Unknown }
}

fn inc(cell: &Cell<usize>, n: usize) { cell.set(cell.get() + n); }

impl TestIo {
    fn burst(&mut self, packets: usize) {
        let every = self.stats.later_burst.get();
        if every == 0 || packets == 0 { return; }
        self.device_chunks.drain(..self.marked.0);
        self.marked = (0, self.marked.1 + packets);
        if self.marked.1 >= every { self.marked = (self.device_chunks.len(), 0); }
    }
}

impl PacketIo for TestIo {
    fn layer(&self) -> PacketLayer { self.layer }
    fn max_packet_len(&self) -> Option<usize> {
        Some(if self.chunk_pool.is_none() && self.tso.is_some() { 65_535 } else { self.max_packet_len })
    }
    fn tcp_checksum_offload(&self) -> bool { self.tx_tcp_csum }
    fn tx_completion(&self) -> TxCompletion { self.tx_completion }
    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> { self.tso }
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        if let Some(source) = self.chunk_source { return source(); }
        if self.heap_chunks { return Box::new(ntcp_io::HeapChunkSource::default()); }
        let pool = self.chunk_pool.clone().unwrap_or_else(|| TestChunkPool::new(65_536, usize::MAX));
        Box::new(TestChunkSource(pool))
    }
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        inc(&self.stats.reclaim_calls, 1);
        if self.stats.fail_reclaim.take() {
            return Err(io::Error::other("injected transmit failure"));
        }
        let n = budget.min(self.reclaimable_chunks.len());
        for _ in 0..n {
            drop(self.reclaimable_chunks.pop());
        }
        inc(&self.stats.reclaimed_chunks, n);
        if !self.stats.hold_chunks.get() { self.device_chunks.clear(); }
        Ok(n)
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        if let Some(rem) = self.stats.fail_after_receives.get() {
            if rem == 0 {
                self.stats.fail_after_receives.set(None);
                return Err(io::Error::other("injected backend receive failure"));
            }
            self.stats.fail_after_receives.set(Some(rem - 1));
        }
        let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
            return Ok(None);
        };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
    fn consume_unannotated_frame_with_rss(
        &mut self,
        consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool,
    ) -> BorrowedFrame {
        if !self.stats.lend_frames.get() {
            return BorrowedFrame::Deferred;
        }
        let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
            return BorrowedFrame::Empty;
        };
        if consume(&pkt, RxChecksum::Good, None) {
            return BorrowedFrame::Consumed;
        }
        self.incoming.borrow_mut().push_front(pkt);
        BorrowedFrame::Deferred
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if self.stats.fail_transmit.take() {
            if let Some(happens) = self.stats.as_it_fails.take() { happens(); }
            return Err(io::Error::from_raw_os_error(NO_DEVICE));
        }
        if self.stats.tx_blocked.get() {
            return Ok(TxOutcome::WouldBlock);
        }
        let block = self.stats.tx_block_remaining.get();
        if block != 0 {
            self.stats.tx_block_remaining.set(block - 1);
            return Ok(TxOutcome::WouldBlock);
        }
        inc(&self.stats.scalar_transmits, 1);
        let mut frame = packet.to_vec();
        if self.verify_wire && self.layer == PacketLayer::Ethernet {
            verify_and_finish_eth_ipv4_tcp(&mut frame, false, false, false);
        }
        if self.stats.add_ipv4_nop_options.get() {
            let ip_off = usize::from(self.layer == PacketLayer::Ethernet) * 14;
            if frame.len() >= ip_off + 20 && (frame[ip_off] >> 4) == 4 && (frame[ip_off] & 0x0f) == 5 {
                frame = inject_ipv4_nop_option(&frame, ip_off);
            }
        }
        self.outgoing.borrow_mut().push_back(frame);
        self.burst(1);
        Ok(TxOutcome::Submitted)
    }
    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if !self.tx_tcp_csum {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "TCP checksum offload unsupported"));
        }
        let mut wire = packet.to_vec();
        let tcp_hdr_len = usize::from(wire[34 + 12] >> 4) * 4;
        let (tcp_hdr, payload) = wire[34..].split_at_mut(tcp_hdr_len);
        complete_tcp_checksum_from_pseudo(tcp_hdr, payload);
        self.transmit(&wire)
    }
    fn transmit_segmented(
        &mut self,
        packet: &[u8],
        request: TcpSegmentationRequest,
    ) -> core::result::Result<TxOutcome, TcpSegmentationError> {
        if self.stats.tx_blocked.get() {
            return Ok(TxOutcome::WouldBlock);
        }
        let caps = self.tso.ok_or(TcpSegmentationError::Unsupported)?;
        assert!(packet.len() <= caps.max_aggregate_len);
        let segs = cut_tso_segments(packet, request.segment_payload_len, self.layer == PacketLayer::Ethernet);
        inc(&self.stats.tso_calls, 1);
        inc(&self.stats.tso_segments, segs.len());
        self.outgoing.borrow_mut().extend(segs);
        self.burst(1);
        Ok(TxOutcome::Submitted)
    }
    fn transmit_packet(
        &mut self,
        packet: &ntcp::TxPacket<'_>,
        request: TransmitRequest,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        let payload_len: usize = packet.payload.iter().map(|p| p.bytes().len()).sum();
        let mut frame = Vec::with_capacity(packet.header.len() + payload_len);
        frame.extend_from_slice(packet.header);
        for part in packet.payload {
            frame.extend_from_slice(part.bytes());
        }
        if self.chunk_pool.is_none() {
            return if let Some(seg) = request.segmentation {
                self.transmit_segmented(&frame, seg).map_err(|e| match e {
                    TcpSegmentationError::Unsupported => TransmitError::Unsupported,
                    TcpSegmentationError::InvalidInput => TransmitError::InvalidInput,
                    TcpSegmentationError::Other(io_e) => TransmitError::Other(io_e),
                })
            } else if request.tcp_checksum_offload {
                self.transmit_tcp_checksum_offload(&frame).map_err(TransmitError::Other)
            } else {
                self.transmit(&frame).map_err(TransmitError::Other)
            };
        }
        // What was staged before goes out first, as on every device.
        if !self.tx_stage.is_empty() && self.flush_fast_path_staged().map_err(TransmitError::Other)? != 0 {
            return Ok(TxOutcome::WouldBlock);
        }
        assert!(packet.payload.len() <= MAX_FAST_PATH_TX_PARTS);
        inc(&self.stats.tx_packet_calls, 1);
        let (mut has_chunk, mut foreign) = (false, false);
        for part in packet.payload {
            if let TxPart::Chunk(cs) = part {
                if !core::ptr::eq(cs.chunk().vtable(), &TEST_CHUNK_VTABLE) {
                    let pool = self.chunk_pool.as_ref().unwrap();
                    if cs.chunk().capacity() == pool.chunk_size {
                        assert_ne!(pool.refusals.load(Ordering::Relaxed), 0);
                    } else {
                        // A writer short of memory can also send a fully used, exact block.
                        assert_eq!(cs.chunk().capacity(), cs.chunk().len());
                        assert!(cs.chunk().len() < pool.chunk_size);
                    }
                    foreign = true;
                } else if self.stats.hold_chunks.get() {
                    self.device_chunks.push(DeviceChunk::new(cs.chunk()));
                }
                has_chunk = true;
            }
        }
        if foreign {
            // As on iavf and mlx5, copy aggregates into a device chunk. A frame has its own buffer.
            let pool = self.chunk_pool.as_ref().unwrap();
            if request.segmentation.is_some() {
                let Some(copy) = pool.try_alloc_chunk() else { return Err(TransmitError::Unsupported) };
                self.reclaimable_chunks.push(copy);
            }
        }
        if has_chunk {
            inc(&self.stats.tx_packet_chunk_calls, 1);
        }
        if let Some(seg) = request.segmentation {
            assert!(!request.ipv4_checksum_offload && !request.tcp_checksum_offload);
            let caps = self.tso.ok_or(TransmitError::Unsupported)?;
            assert!(frame.len() <= caps.max_aggregate_len && frame[24..26] == [0, 0]);
            let tcp_off = 14 + usize::from(frame[14] & 0x0f) * 4;
            assert_eq!(frame[tcp_off + 16..tcp_off + 18], [0, 0]);
            let ref_rem = self.stats.gso_refuse_remaining.get();
            if ref_rem != 0 {
                self.stats.gso_refuse_remaining.set(ref_rem - 1);
                return Err(TransmitError::Unsupported);
            }
            let segs = cut_tso_segments(&frame, seg.segment_payload_len, true);
            inc(&self.stats.tx_packet_tso_calls, 1);
            inc(&self.stats.tx_packet_tso_segments, segs.len());
            self.stats.tx_packet_max_tso_payload.set(self.stats.tx_packet_max_tso_payload.get().max(payload_len));
            self.pkt_tx_stage.extend(segs);
            return Ok(TxOutcome::Submitted);
        }
        assert!(!request.ipv4_checksum_offload && frame.len() <= self.max_packet_len);
        verify_and_finish_eth_ipv4_tcp(&mut frame, false, request.tcp_checksum_offload, false);
        if payload_len > FAST_PATH_RETX_SLOT_BYTES {
            inc(&self.stats.tx_packet_jumbo_scalar_calls, 1);
        }
        self.stats.tx_packet_max_scalar_payload.set(self.stats.tx_packet_max_scalar_payload.get().max(payload_len));
        self.pkt_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }
    fn flush_transmit(&mut self) -> io::Result<usize> {
        let n = self.stats.pkt_flush_cap.get().min(self.pkt_tx_stage.len());
        self.outgoing.borrow_mut().extend(self.pkt_tx_stage.drain(..n));
        self.burst(n);
        Ok(self.pkt_tx_stage.len())
    }
    fn fast_path_burst_supported(&self) -> bool { self.burst_supported }
    fn rx_frame_truesize(&self) -> Option<u32> { self.rx_frame_truesize }
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        let incoming = self.incoming.borrow();
        let avail = incoming.len().min(max);
        if avail == 0 {
            return None;
        }
        let same_flow = |a: &[u8], b: &[u8]| -> bool {
            if a.len() < 54 || b.len() < 54 || a[12..14] != b[12..14] {
                return false;
            }
            match &a[12..14] {
                [0x08, 0x00] => {
                    a[14] == 0x45 && b[14] == 0x45 && a[23] == 6 && b[23] == 6
                        && a[34..38] == b[34..38] && a[26..34] == b[26..34]
                }
                [0x86, 0xdd] => {
                    a.len() >= 74 && b.len() >= 74 && a[20] == 6 && b[20] == 6
                        && a[54..58] == b[54..58] && a[22..54] == b[22..54]
                }
                _ => false,
            }
        };
        let mut run = 1usize;
        while run < avail && same_flow(&incoming[0], &incoming[run]) {
            run += 1;
        }
        Some(run)
    }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        inc(&self.stats.rx_burst_calls, 1);
        self.active_burst.clear();
        #[cfg(feature = "arrival-log")]
        self.burst_stamps.clear();
        let cap = out.len().min(RX_BURST_MAX);
        let mut n = 0;
        while n < cap {
            let Some(pkt) = self.incoming.borrow_mut().pop_front() else { break };
            let fdir_mark = self.lookup_mark(&pkt);
            if fdir_mark != 0 {
                inc(&self.stats.marked_rx_hits, 1);
            }
            let boxed = pkt.into_boxed_slice();
            out[n] = RxBurstSlot {
                data: if self.rx_views { boxed.as_ptr() } else { std::ptr::null() },
                len: if self.rx_views { boxed.len() as u16 } else { 0 },
                l3_good: self.rx_l3_good,
                l4_good: self.rx_l4_good,
                slot_token: n as u32,
                rss_hash: 0,
                fdir_mark,
            };
            self.active_burst.push(Some(boxed));
            #[cfg(feature = "arrival-log")]
            self.burst_stamps.push(self.stats.stamp());
            n += 1;
        }
        Ok(n)
    }
    #[cfg(feature = "arrival-log")]
    fn rx_slot_stamp(&self, slot_token: u32) -> Option<u32> {
        assert!(self.active_burst[slot_token as usize].is_some(), "a stamp of a promoted slot");
        self.burst_stamps[slot_token as usize]
    }
    #[cfg(feature = "arrival-log")]
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(len) = self.receive(out)? else { return Ok(None) };
        Ok(Some(stamped_packet(len, self.stats.stamp())))
    }
    #[cfg(feature = "arrival-log")]
    fn promote_rx_slot_with_metadata(&mut self, slot_token: u32) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        let stamp = self.burst_stamps.get(slot_token as usize).copied().flatten();
        Ok(self.promote_rx_slot(slot_token)?.map(|frame| {
            let packet = stamped_packet(frame.len(), stamp);
            (frame, packet)
        }))
    }
    fn release_rx_burst(&mut self, count: usize) {
        inc(&self.stats.rx_release_calls, 1);
        if let Some(observe) = self.stats.on_rx_release.take() { observe(); }
        assert!(count <= self.active_burst.len());
        inc(&self.stats.rx_released_slots, self.active_burst.iter().filter(|s| s.is_some()).count());
        self.active_burst.clear();
    }
    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        inc(&self.stats.rx_promote_calls, 1);
        let Some(slot) = self.active_burst.get_mut(slot_token as usize) else {
            return Ok(None);
        };
        let Some(bytes) = slot.take() else {
            inc(&self.stats.duplicate_promote_calls, 1);
            return Ok(None);
        };
        if self.stats.fail_promote_slot.get() == Some(slot_token) {
            self.stats.fail_promote_slot.set(None);
            return Err(io::Error::new(io::ErrorKind::InvalidData, "injected promotion failure"));
        }
        // A frame keeps its whole buffer.
        let mut buffer = Vec::with_capacity(bytes.len().max(self.rx_frame_truesize.unwrap_or(0) as usize));
        buffer.extend_from_slice(&bytes);
        Ok(Some(RxFrame::from_vec(buffer)))
    }
    fn fast_path_in_place_tx_supported(&self) -> bool { self.in_place_max_inline.is_some() }
    fn transmit_fast_path_in_place_staged(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        write: impl FnOnce(&mut [u8]),
    ) -> core::result::Result<TxOutcome, TransmitError> {
        let Some(max_inline) = self.in_place_max_inline else {
            return Err(TransmitError::Unsupported);
        };
        if len == 0 {
            return Err(TransmitError::InvalidInput);
        }
        if len > max_inline {
            return Err(TransmitError::Unsupported);
        }
        if let Some(early) = self.check_staged_preconditions(flags) {
            return early;
        }
        inc(&self.stats.tx_staged_calls, 1);
        inc(&self.stats.write_invocations, 1);
        let mut wqe = vec![0xAAu8; len];
        write(&mut wqe[..len]);
        self.stats.in_place_records.borrow_mut().push((wqe.clone(), flags));
        verify_and_finish_eth_ipv4_tcp(&mut wqe, flags.ipv4_checksum_offload, flags.tcp_checksum_offload, true);
        self.tx_stage.push(wqe);
        Ok(TxOutcome::Submitted)
    }
    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        if let Some(early) = self.check_staged_preconditions(flags) {
            return early;
        }
        inc(&self.stats.tx_staged_calls, 1);
        let mut frame = Vec::with_capacity((header.len() + payload.len()).max(60));
        frame.extend_from_slice(header);
        frame.extend_from_slice(payload);
        if self.in_place_max_inline.is_some() {
            self.stats.copy_records.borrow_mut().push((frame.clone(), flags));
        }
        if self.verify_wire {
            verify_and_finish_eth_ipv4_tcp(
                &mut frame,
                flags.ipv4_checksum_offload,
                flags.tcp_checksum_offload,
                self.in_place_max_inline.is_some(),
            );
        } else if frame.len() < 60 {
            frame.resize(60, 0);
        }
        self.tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        inc(&self.stats.tx_flush_calls, 1);
        if self.stats.fail_fast_flush.take() { return Err(io::Error::from_raw_os_error(NO_DEVICE)); }
        let n = self.stats.fast_flush_cap.get().min(self.tx_stage.len());
        self.outgoing.borrow_mut().extend(self.tx_stage.drain(..n));
        self.burst(n);
        Ok(self.tx_stage.len())
    }
    fn install_fast_path_flow_mark(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        mark: u32,
    ) -> Option<u64> {
        let handle = self.next_flow_handle;
        self.next_flow_handle += 1;
        self.flow_marks.push(MockFlowRule { handle, local_ip, remote_ip, local_port, remote_port, mark });
        inc(&self.stats.flow_mark_installs, 1);
        Some(handle)
    }
    fn remove_fast_path_flow_mark(&mut self, handle: u64) {
        let before = self.flow_marks.len();
        self.flow_marks.retain(|r| r.handle != handle);
        if self.flow_marks.len() < before {
            inc(&self.stats.flow_mark_removals, 1);
        }
    }
}

// =========================================================================
// Unified FastPathHarness
// =========================================================================

pub(crate) struct FastPathHarness {
    pub(crate) client: Network<TestIo>,
    pub(crate) server: Network<TestIo>,
    pub(crate) c: ConnId,
    pub(crate) s: ConnId,
    pub(crate) listener: ListenerId,
    pub(crate) client_stats: Rc<TestIoStats>,
    pub(crate) server_stats: Rc<TestIoStats>,
    pub(crate) server_pool: Option<Arc<TestChunkPool>>,
    pub(crate) to_server: Queue,
    pub(crate) to_client: Queue,
    pub(crate) peer_addr: SocketAddr,
    pub(crate) now: u64,
}

pub(crate) struct HarnessBuilder {
    layer: PacketLayer,
    client_ip: IpAddr,
    server_ip: IpAddr,
    mtu: usize,
    max_packet_len_override: Option<usize>,
    port: u16,
    arp: bool,
    server_burst: bool,
    client_burst: bool,
    server_tso: Option<TcpSegmentationCapabilities>,
    client_tso: Option<TcpSegmentationCapabilities>,
    server_completion: TxCompletion,
    client_completion: TxCompletion,
    server_tx_csum: (bool, bool),
    server_af_packet_sw: bool,
    client_af_packet_sw: bool,
    server_in_place: Option<usize>,
    server_chunks: Option<Arc<TestChunkPool>>,
    server_rx_truesize: Option<u32>,
    client_rx_truesize: Option<u32>,
    add_ipv4_nop_options: bool,
    server_flows: Option<crate::SharedFlows>,
    connect: bool,
    warmup_rpc: bool,
    assert_graduated: bool,
    whole_limit: bool,
    server_member: u8,
}

impl Default for HarnessBuilder {
    fn default() -> Self {
        Self {
            layer: PacketLayer::Ethernet,
            client_ip: IpAddr::from([10, 99, 0, 1]),
            server_ip: IpAddr::from([10, 99, 0, 2]),
            mtu: 1500,
            max_packet_len_override: None,
            port: 7000,
            arp: false,
            server_burst: true,
            client_burst: true,
            server_tso: None,
            client_tso: None,
            server_completion: TxCompletion::Synchronous,
            client_completion: TxCompletion::Synchronous,
            server_tx_csum: (true, false),
            server_af_packet_sw: false,
            client_af_packet_sw: false,
            server_in_place: None,
            server_chunks: None,
            server_rx_truesize: None,
            client_rx_truesize: None,
            add_ipv4_nop_options: false,
            server_flows: None,
            connect: true,
            warmup_rpc: false,
            assert_graduated: false,
            whole_limit: false,
            server_member: 0,
        }
    }
}

impl HarnessBuilder {
    pub(crate) fn layer(mut self, layer: PacketLayer) -> Self {
        self.layer = layer;
        if layer == PacketLayer::Ip {
            self.server_burst = false;
            self.client_burst = false;
        }
        self
    }
    pub(crate) fn ipv6(mut self) -> Self {
        self.client_ip = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        self.server_ip = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
        self
    }
    pub(crate) fn mtu(mut self, mtu: usize) -> Self { self.mtu = mtu; self }
    pub(crate) fn max_packet_len(mut self, len: usize) -> Self { self.max_packet_len_override = Some(len); self }
    pub(crate) fn port(mut self, port: u16) -> Self { self.port = port; self }
    pub(crate) fn arp(mut self, enabled: bool) -> Self { self.arp = enabled; self }
    pub(crate) fn server_burst(mut self, enabled: bool) -> Self { self.server_burst = enabled; self }
    pub(crate) fn burst(mut self, enabled: bool) -> Self { self.server_burst = enabled; self.client_burst = enabled; self }
    pub(crate) fn server_tso(mut self, caps: Option<TcpSegmentationCapabilities>) -> Self { self.server_tso = caps; self }
    pub(crate) fn client_tso(mut self, caps: Option<TcpSegmentationCapabilities>) -> Self { self.client_tso = caps; self }
    pub(crate) fn server_completion(mut self, c: TxCompletion) -> Self { self.server_completion = c; self }
    pub(crate) fn client_completion(mut self, c: TxCompletion) -> Self { self.client_completion = c; self }
    pub(crate) fn server_tx_csum(mut self, ipv4: bool, tcp: bool) -> Self { self.server_tx_csum = (ipv4, tcp); self }
    pub(crate) fn server_af_packet_sw(mut self) -> Self { self.server_af_packet_sw = true; self }
    pub(crate) fn client_af_packet_sw(mut self) -> Self { self.client_af_packet_sw = true; self }
    pub(crate) fn server_in_place(mut self, max_inline: usize) -> Self { self.server_in_place = Some(max_inline); self }
    pub(crate) fn server_chunks(self, sz: usize, lim: usize) -> Self { self.server_pool(TestChunkPool::new(sz, lim)) }
    pub(crate) fn server_pool(mut self, pool: Arc<TestChunkPool>) -> Self { self.server_chunks = Some(pool); self }
    pub(crate) fn server_rx_truesize(mut self, ts: u32) -> Self { self.server_rx_truesize = Some(ts); self }
    pub(crate) fn client_rx_truesize(mut self, ts: u32) -> Self { self.client_rx_truesize = Some(ts); self }
    pub(crate) fn add_ipv4_nop_options(mut self, enabled: bool) -> Self { self.add_ipv4_nop_options = enabled; self }
    /// The server is member 0 of `flows`.
    pub(crate) fn server_flows(mut self, flows: Option<crate::SharedFlows>) -> Self { self.server_flows = flows; self }
    pub(crate) fn connect(mut self, enabled: bool) -> Self { self.connect = enabled; self }
    pub(crate) fn warmup_rpc(mut self, enabled: bool) -> Self { self.warmup_rpc = enabled; self }
    pub(crate) fn assert_graduated(mut self, enabled: bool) -> Self { self.assert_graduated = enabled; self }
    /// The server's number in [`Self::server_flows`], with an address of its own.
    pub(crate) fn server_member(mut self, member: u8) -> Self { (self.server_member, self.server_ip) = (member, IpAddr::from([10, 99, 0, 2 + member])); self }
    /// The limits are for the fixed stores, too, instead of [`beside_stores`].
    pub(crate) fn whole_limit(mut self) -> Self { self.whole_limit = true; self }

    pub(crate) fn build_with(
        self,
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
    ) -> FastPathHarness {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let (client_stats, server_stats) = (TestIoStats::new(), TestIoStats::new());
        client_stats.add_ipv4_nop_options.set(self.add_ipv4_nop_options);
        server_stats.add_ipv4_nop_options.set(self.add_ipv4_nop_options);

        let make_cfg = |ip: IpAddr, local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(ip, self.mtu as u32, 256 << 20);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            if self.layer == PacketLayer::Ethernet {
                cfg.link = Link::Ethernet {
                    local_mac,
                    next_hop: if self.arp {
                        EthernetNextHop::Arp { prefix_len: 24, gateway: None }
                    } else {
                        EthernetNextHop::Fixed(peer_mac)
                    },
                };
            }
            cfg
        };
        let mut client_cfg = make_cfg(self.client_ip, CLIENT_MAC, SERVER_MAC);
        configure_client(&mut client_cfg);
        let mut server_cfg = make_cfg(self.server_ip, SERVER_MAC, CLIENT_MAC);
        configure_server(&mut server_cfg);

        let max_len = self.max_packet_len_override
            .unwrap_or(self.mtu + usize::from(self.layer == PacketLayer::Ethernet) * 14);
        let make_io = |inc_q: &Queue, out_q: &Queue, stats: Rc<TestIoStats>, burst: bool,
                       tso: Option<TcpSegmentationCapabilities>, comp: TxCompletion,
                       sw: bool, truesize: Option<u32>, csum: (bool, bool)| {
            let mut io = TestIo::new(inc_q, out_q, stats);
            io.layer = self.layer;
            io.max_packet_len = max_len;
            io.burst_supported = burst;
            io.tso = tso;
            io.tx_completion = comp;
            io.rx_frame_truesize = truesize;
            io.tx_ipv4_csum = csum.0;
            io.tx_tcp_csum = csum.1;
            if sw {
                io.rx_l3_good = false;
                io.rx_l4_good = false;
                io.tx_ipv4_csum = false;
                io.tx_tcp_csum = false;
            }
            io
        };
        let mut client_io = make_io(
            &to_client, &to_server, client_stats.clone(), self.client_burst,
            self.client_tso, self.client_completion, self.client_af_packet_sw,
            self.client_rx_truesize, (true, false),
        );
        let mut server_io = make_io(
            &to_server, &to_client, server_stats.clone(), self.server_burst,
            self.server_tso, self.server_completion, self.server_af_packet_sw,
            self.server_rx_truesize, self.server_tx_csum,
        );
        if let Some(cap) = self.server_in_place {
            server_io.in_place_max_inline = Some(cap);
            server_io.verify_wire = true;
        }
        let server_pool = self.server_chunks.map(|p| {
            server_io.chunk_pool = Some(p.clone());
            server_io.verify_wire = true;
            client_io.chunk_pool = Some(TestChunkPool::new(65_536, 512));
            client_io.verify_wire = true;
            p
        });

        if !self.whole_limit {
            beside_stores(&mut client_cfg, &client_io);
            beside_stores(&mut server_cfg, &server_io);
        }
        let client = Network::new(client_cfg, client_io, [3; 32], 0).unwrap();
        let mut server = match &self.server_flows {
            Some(flows) => Network::with_shared_flows(server_cfg, server_io, [4; 32], 0, None, flows, self.server_member.into()),
            None => Network::new(server_cfg, server_io, [4; 32], 0),
        }.unwrap();
        let listener = if server.config.tcp.max_listeners > 0 {
            server.listen(self.port, server.config.tcp.max_connections.clamp(1, 256)).unwrap()
        } else {
            ListenerId { instance: 0, slot: 0, generation: 0 }
        };
        let peer_addr = SocketAddr::new(self.server_ip, self.port);
        let dummy = ConnId { instance: 0, slot: 0, generation: 0 };
        let mut h = FastPathHarness {
            client, server, c: dummy, s: dummy, listener, client_stats, server_stats,
            server_pool, to_server, to_client, peer_addr, now: 0,
        };
        if self.connect {
            let c = h.client.connect(peer_addr).unwrap();
            let s = loop {
                h.step(1_000);
                if let Ok(s) = h.server.accept(listener) {
                    break s;
                }
                assert!(h.now < 1_000_000, "handshake did not complete");
            };
            h.step(1_000);
            drain_all_events(&mut h.client);
            drain_all_events(&mut h.server);
            h.c = c;
            h.s = s;
        }
        if self.warmup_rpc {
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            h.exchange_transparent_rpc(b"init", b"rdy!");
            h.to_client.borrow_mut().clear();
            h.to_server.borrow_mut().clear();
        }
        if self.assert_graduated {
            assert!(h.server_fast_ok(), "server connection did not graduate onto FAST_PATH_OK");
        }
        h
    }

    pub(crate) fn build(self) -> FastPathHarness { self.build_with(|_| {}, |_| {}) }
}

impl FastPathHarness {
    pub(crate) fn builder() -> HarnessBuilder { HarnessBuilder::default() }
    pub(crate) fn new() -> Self { Self::builder().build() }

    /// What the server has charged beside its fixed stores, as the limits that tests give are.
    pub(crate) fn charged(&self) -> usize {
        self.server.endpoint.buffer_bytes() - self.server.config.fixed_stores(&self.server.io).unwrap()
    }
    /// `buffer_budget` of the server without its fixed stores: [`beside_stores`] adds them to each limit.
    pub(crate) fn budget_beside_stores(&self, connections: usize) -> usize {
        let (config, io) = (&self.server.config, &self.server.io);
        config.buffer_budget(connections, io).unwrap() - config.fixed_stores(io).unwrap()
    }

    pub(crate) fn graduated(
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
        server_next_poll: bool,
        port: u16,
    ) -> Self {
        let mut b = Self::builder().port(port).warmup_rpc(true).assert_graduated(true);
        if server_next_poll {
            b = b.server_completion(TxCompletion::NextPoll);
        }
        let base = |cfg: &mut NetworkConfig| {
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.receive_capacity = 262_144;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.delayed_ack_us = 10_000;
        };
        b.build_with(
            |cfg| { base(cfg); configure_client(cfg); },
            |cfg| { base(cfg); configure_server(cfg); },
        )
    }

    pub(crate) fn bulk(
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
        tso: Option<TcpSegmentationCapabilities>,
        port: u16,
    ) -> Self {
        let base = |cfg: &mut NetworkConfig| {
            cfg.tcp.connection.send_capacity = 262_144;
            cfg.tcp.connection.receive_capacity = 262_144;
        };
        Self::builder().port(port).server_tso(tso).assert_graduated(true).build_with(
            |cfg| { base(cfg); configure_client(cfg); },
            |cfg| { base(cfg); configure_server(cfg); },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage2(
        mtu: usize,
        chunk_size: usize,
        chunk_limit: usize,
        tso: Option<TcpSegmentationCapabilities>,
        tx_tcp_csum: bool,
        client_cfg_fn: impl FnOnce(&mut NetworkConfig),
        server_cfg_fn: impl FnOnce(&mut NetworkConfig),
        port: u16,
    ) -> Self {
        let base = |cfg: &mut NetworkConfig| {
            cfg.tcp.max_connections = 16;
            cfg.tcp.max_listeners = 4;
            cfg.tcp.max_buffer_bytes = 64 * 1024 * 1024;
            cfg.tcp.connection.mss = (mtu - 40) as u16;
            cfg.tcp.connection.send_capacity = 512 * 1024;
            cfg.tcp.connection.send_capacity_max = 1024 * 1024;
            cfg.tcp.connection.receive_capacity = 512 * 1024;
            cfg.tcp.connection.receive_capacity_max = 1024 * 1024;
            cfg.tcp.connection.timestamps = true;
            cfg.tcp.connection.sack = true;
            cfg.tcp.connection.rack = true;
            cfg.tcp.connection.tlp = true;
            cfg.tcp.connection.nagle = false;
        };
        Self::builder()
            .mtu(mtu)
            .port(port)
            .server_tso(tso)
            .server_tx_csum(true, tx_tcp_csum)
            .server_chunks(chunk_size, chunk_limit)
            .assert_graduated(true)
            .build_with(
                |cfg| { base(cfg); client_cfg_fn(cfg); },
                |cfg| { base(cfg); server_cfg_fn(cfg); },
            )
    }

    pub(crate) fn tick(&mut self, us: u64) -> u64 {
        self.now += us_to_ticks(&self.server, us);
        self.now
    }
    pub(crate) fn step(&mut self, us: u64) {
        let now = self.tick(us);
        self.client.drive_step(now, BUDGET);
        self.server.drive_step(now, BUDGET);
    }
    /// Fills the server's budget: another member of a group holds all that the server doesn't. What the server gives
    /// back when a drive ends, `set_embedding_charge(usize::MAX)` takes for the other one, too.
    pub(crate) fn fill_for_good(&mut self) -> ntcp::Endpoint {
        let memory = summed_memory(2, &self.server.config.tcp);
        let group = ntcp::SharedBufferMemory::new(2, memory, 1).unwrap();
        self.server.endpoint.share_buffer_memory(&group, 0).unwrap();
        let mut other = ntcp::Endpoint::new(Default::default(), [6; 32], 0, |_| true).unwrap();
        other.share_buffer_memory(&group, 1).unwrap();
        other.set_embedding_charge(usize::MAX);
        other
    }
    /// The same for a server alone, for which nobody else can hold the limit: charges what it has given back since
    /// the last time. `charged` starts at 0.
    pub(crate) fn fill_again(&mut self, charged: &mut usize) {
        if *charged == 0 { self.server.endpoint.set_embedding_charge(0); }
        *charged += self.server.endpoint.buffer_room();
        self.server.endpoint.set_embedding_charge(*charged);
        assert_eq!(self.server.endpoint.buffer_room(), 0);
    }
    pub(crate) fn server_core(&self) -> ntcp::ConnectionId {
        self.server.connections[self.s.slot()].value.as_ref().unwrap().core
    }
    pub(crate) fn server_core_slot(&self) -> u32 { self.server_core().index() as u32 }
    pub(crate) fn server_fast_ok(&self) -> bool {
        self.server.endpoint.fast_path_slot_hot(self.server_core_slot()).is_some_and(|h| h.fast_ok())
    }
    pub(crate) fn read_client_str(&mut self) -> Vec<u8> { read_all_len(&mut self.client, self.c) }
    pub(crate) fn read_server_str(&mut self) -> Vec<u8> { read_all_len(&mut self.server, self.s) }

    pub(crate) fn connect_extra(&mut self) -> (ConnId, ConnId) {
        let c = self.client.connect(self.peer_addr).unwrap();
        for _ in 0..100 {
            self.step(1_000);
            if let Ok(s) = self.server.accept(self.listener) {
                self.client.set_nodelay(c, true).unwrap();
                self.server.set_nodelay(s, true).unwrap();
                self.step(1_000);
                self.step(1_000);
                drain_all_events(&mut self.client);
                drain_all_events(&mut self.server);
                return (c, s);
            }
        }
        panic!("handshake did not complete");
    }

    pub(crate) fn exchange_transparent_rpc(&mut self, req: &[u8], rep: &[u8]) {
        let now = self.now;
        self.client.write_turn(self.c, req, true, || now).unwrap();
        let now = self.tick(500);
        self.server.drive_step(now, BUDGET);
        assert_eq!(self.read_server_str(), req);
        self.server.write_turn(self.s, rep, true, || now).unwrap();
        let now = self.tick(500);
        self.client.drive_step(now, BUDGET);
        assert_eq!(self.read_client_str(), rep);
        self.step(20_000);
    }

    pub(crate) fn graduate_adaptive_ack(&mut self) {
        for iter in 0..24 {
            if iter != 0 && self.server_fast_ok() && self.server.transport_info(self.s).unwrap().unacked == 0 {
                break;
            }
            let now = self.tick(1_000);
            self.client.write_turn(self.c, b"w", true, || now).unwrap();
            self.server.drive_step(now, BUDGET);
            assert_eq!(self.read_server_str(), b"w");
            let now = self.tick(1_000);
            self.server.write_turn(self.s, b"k", true, || now).unwrap();
            let now = self.tick(1_000);
            self.client.drive_step(now, BUDGET);
            assert_eq!(self.read_client_str(), b"k");
            self.step(250_000);
        }
        assert!(self.server_fast_ok(), "server slot failed to graduate");
        drain_all_events(&mut self.client);
        drain_all_events(&mut self.server);
    }

    /// Graduate `pairs` without allocating cold `SendBuffer` storage on `server`.
    pub(crate) fn graduate_zero_cold_tx(&mut self, pairs: &[(ConnId, ConnId)]) {
        for &(c_id, s_id) in pairs {
            let now = self.tick(1_000);
            self.client.write_turn(c_id, b"w", true, || now).unwrap();
            self.server.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut self.server, s_id), b"w");
            self.server.write_turn(s_id, b"ok", true, || now).unwrap();
            let now = self.tick(1_000);
            self.client.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut self.client, c_id), b"ok");
            self.step(250_000);
            self.to_client.borrow_mut().clear();
        }
    }

    pub(crate) fn drive_bulk_transfer(&mut self, payload: &[u8], step_us: u64) -> Vec<u8> {
        let (mut sent, mut got) = (0usize, Vec::with_capacity(payload.len()));
        for _ in 0..400 {
            while sent < payload.len() {
                match self.server.try_write(self.s, &payload[sent..], WriteOptions::default()) {
                    Ok(w) if w.accepted > 0 => sent += w.accepted,
                    Ok(_) | Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                    Err(e) => panic!("unexpected bulk server write error: {e:?}"),
                }
            }
            let _ = self.server.push(self.s, self.now);
            self.server.drive_step(self.now, BUDGET);
            self.client.drive_step(self.now, BUDGET);
            got.extend_from_slice(&self.read_client_str());
            if sent == payload.len() && got.len() == payload.len() && self.server.transport_info(self.s).unwrap().unacked == 0 {
                break;
            }
            self.tick(step_us);
        }
        assert_eq!((sent, &got, self.server.transport_info(self.s).unwrap().unacked), (payload.len(), &payload.to_vec(), 0));
        got
    }

    pub(crate) fn pump_server_to_client(&mut self, expected: &[u8], max_steps: usize, step_us: u64) {
        let mut got = Vec::with_capacity(expected.len());
        for _ in 0..max_steps {
            let now = self.tick(step_us);
            self.client.drive_step(now, BUDGET);
            got.extend_from_slice(&self.read_client_str());
            self.server.drive_step(now, BUDGET);
            if got.len() == expected.len() && self.server.transport_info(self.s).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got, expected);
        assert_eq!(self.server.transport_info(self.s).unwrap().unacked, 0);
    }

    pub(crate) fn connect_n(&mut self, n: usize, graduate: bool) -> Vec<(ConnId, ConnId)> {
        let budget = WorkBudget::new(256, 256, 256, 256);
        let c_handles: Vec<_> = (0..n).map(|_| self.client.connect(self.peer_addr).unwrap()).collect();
        let mut accepted = Vec::with_capacity(n);
        while accepted.len() < n {
            let now = self.tick(1_000);
            self.client.drive_step(now, budget);
            self.server.drive_step(now, budget);
            while let Ok(s) = self.server.accept(self.listener) {
                accepted.push(s);
            }
            assert!(self.now < 20_000_000, "connect_n({n}) stalled");
        }
        for _ in 0..4 {
            let now = self.tick(1_000);
            self.client.drive_step(now, budget);
            self.server.drive_step(now, budget);
        }
        let pairs: Vec<_> = c_handles
            .into_iter()
            .map(|c| {
                let cport = self.client.connection_info(c).unwrap().local.port();
                let s = accepted
                    .iter()
                    .copied()
                    .find(|&s| self.server.connection_info(s).unwrap().peer.port() == cport)
                    .expect("matching server handle");
                self.client.set_nodelay(c, true).unwrap();
                self.server.set_nodelay(s, true).unwrap();
                (c, s)
            })
            .collect();
        if graduate {
            for iter in 0..24 {
                let all_ready = iter != 0
                    && pairs.iter().all(|&(c, s)| {
                        let cs = self.server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
                        self.server.endpoint.fast_path_slot_hot(cs).is_some_and(|h| h.fast_ok())
                            && self.server.transport_info(s).unwrap().unacked == 0
                            && self.client.transport_info(c).unwrap().unacked == 0
                    });
                if all_ready {
                    break;
                }
                for &(c, _) in &pairs {
                    self.client.write_whole(c, b"hi", WriteOptions::default());
                }
                for _ in 0..8 {
                    let now = self.tick(50);
                    self.client.drive_step(now, budget);
                    self.server.drive_step(now, budget);
                }
                for &(_, s) in &pairs {
                    assert_eq!(read_all_len(&mut self.server, s), b"hi");
                    self.server.write_whole(s, b"ok", WriteOptions::default());
                }
                for _ in 0..8 {
                    let now = self.tick(50);
                    self.server.drive_step(now, budget);
                    self.client.drive_step(now, budget);
                }
                for &(c, _) in &pairs {
                    assert_eq!(read_all_len(&mut self.client, c), b"ok");
                }
                for _ in 0..30 {
                    if pairs.iter().all(|&(c, s)| {
                        self.server.transport_info(s).unwrap().unacked == 0
                            && self.client.transport_info(c).unwrap().unacked == 0
                    }) {
                        break;
                    }
                    let now = self.tick(10_000);
                    self.client.drive_step(now, budget);
                    self.server.drive_step(now, budget);
                }
            }
            self.to_client.borrow_mut().clear();
            self.to_server.borrow_mut().clear();
        }
        drain_all_events(&mut self.client);
        drain_all_events(&mut self.server);
        pairs
    }

    /// Many ACKs, as slow start counts only so many octets of each.
    pub(crate) fn warm_cwnd(&mut self, target_cwnd: u32, both_sides: bool) {
        let chunk = vec![0xA5u8; 64 * 1024];
        for spin in 0..2000 {
            if self.server.transport_info(self.s).unwrap().cwnd >= target_cwnd
                && (!both_sides || self.client.transport_info(self.c).unwrap().cwnd >= target_cwnd)
            {
                break;
            }
            assert!(spin < 1999, "cwnd warmup stalled");
            let _ = self.server.try_write(self.s, &chunk, WriteOptions::default());
            let _ = self.server.push(self.s, self.now);
            if both_sides {
                let _ = self.client.try_write(self.c, &chunk, WriteOptions::default());
                let _ = self.client.push(self.c, self.now);
            }
            let now = self.tick(200);
            self.client.drive_step(now, FEW_FRAMES);
            self.server.drive_step(now, FEW_FRAMES);
            let _ = self.read_client_str();
            let _ = self.read_server_str();
        }
        for _ in 0..400 {
            let (si, ci) = (self.server.transport_info(self.s).unwrap(), self.client.transport_info(self.c).unwrap());
            if si.unacked == 0 && si.send_used == 0 && si.receive_used == 0
                && ci.unacked == 0 && ci.send_used == 0 && ci.receive_used == 0
                && self.to_server.borrow().is_empty() && self.to_client.borrow().is_empty()
            {
                break;
            }
            self.step(5_000);
            let _ = self.read_client_str();
            let _ = self.read_server_str();
        }
    }

    pub(crate) fn regraduate_rpc(&mut self, rounds: usize) {
        let ack_wait = self.client.config.tcp.connection.delayed_ack_us
            .max(self.server.config.tcp.connection.delayed_ack_us)
            .saturating_add(5_000)
            .max(20_000);
        for _ in 0..rounds {
            let now = self.now;
            self.client.write_turn(self.c, b"ping", true, || now).unwrap();
            let now = self.tick(500);
            self.server.drive_step(now, BUDGET);
            assert_eq!(self.read_server_str(), b"ping");
            self.server.write_turn(self.s, b"pong", true, || now).unwrap();
            let now = self.tick(500);
            self.client.drive_step(now, BUDGET);
            assert_eq!(self.read_client_str(), b"pong");
            self.step(ack_wait);
            self.step(500);
        }
    }
}

/// Refuses allocations of the sizes a test names, on its own thread.
#[allow(unsafe_code)]
pub(crate) mod refuse {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<Option<fn(usize) -> bool>> = const { Cell::new(None) };
        static FREE: Cell<Option<fn(usize)>> = const { Cell::new(None) };
        static REFUSED: Cell<usize> = const { Cell::new(0) };
        static KEPT: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    /// Whoever asks without end gets the block at last, so that its test fails instead of going on for ever.
    const MOST: usize = 1_000;

    fn refused(size: usize) -> bool {
        let hit = ARMED.try_with(Cell::get).ok().flatten().is_some_and(|hit| hit(size)) && REFUSED.get() < MOST;
        if hit {
            REFUSED.with(|n| n.set(n.get() + 1));
        }
        hit
    }

    /// Buffers for data are the blocks of alignment 1.
    fn count(layout: Layout, more: isize) {
        if layout.align() == 1 {
            let _ = KEPT.try_with(|kept| { kept.set(kept.get() + more); PEAK.set(PEAK.get().max(kept.get())); });
        }
    }

    /// How many octets more in blocks of alignment 1 this thread has after `call`.
    pub(crate) fn kept<T>(call: impl FnOnce() -> T) -> (T, isize) {
        let before = KEPT.get();
        let value = call();
        (value, KEPT.get() - before)
    }

    /// How many octets more there were at most during `call`.
    pub(crate) fn peak<T>(call: impl FnOnce() -> T) -> (T, isize) {
        let before = KEPT.get();
        PEAK.set(before);
        let value = call();
        (value, PEAK.get() - before)
    }

    struct Allocator;
    #[global_allocator]
    static ALLOCATOR: Allocator = Allocator;
    // SAFETY: all of it is `System`'s, or null, which a caller has to expect.
    unsafe impl GlobalAlloc for Allocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            count(layout, layout.size() as isize);
            if refused(layout.size()) { std::ptr::null_mut() } else { unsafe { System.alloc(layout) } }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            // While the block moves, both are there.
            count(layout, size as isize);
            count(layout, -(layout.size() as isize));
            if refused(size) { std::ptr::null_mut() } else { unsafe { System.realloc(ptr, layout, size) } }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if let Some(free) = FREE.try_with(Cell::get).ok().flatten() { free(layout.size()); }
            count(layout, -(layout.size() as isize));
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// Calls `free` just before this thread frees each block. The callback mustn't allocate or panic.
    pub(crate) fn watch_frees<T>(free: fn(usize), call: impl FnOnce() -> T) -> T {
        FREE.set(Some(free));
        let value = call();
        FREE.set(None);
        value
    }

    /// Runs `call` without memory for a block whose size `hit` picks. Returns how often it asked.
    pub(crate) fn during(hit: fn(usize) -> bool, call: impl FnOnce()) -> usize {
        REFUSED.set(0);
        ARMED.set(Some(hit));
        call();
        ARMED.set(None);
        REFUSED.get()
    }
}
