#![allow(dead_code)]
//! Shared in-memory `PacketIo` mock, chunk pool, frame builders, and pair
//! harness for `ntcp-native` unit tests (`fast_path.rs`, `fast_path_tests.rs`,
//! `handle_tests.rs`).

use crate::{
    BlockReason, ConnId, Error, EthernetNextHop, Event, FastPathReadyEvent, Link, ListenerId,
    Network, NetworkConfig, PacketIo, WorkBudget, WriteOptions,
};
use crate::fast_path_core::{
    FAST_PATH_RETX_SLOT_BYTES, MAX_FAST_PATH_TX_PARTS, complete_tcp_checksum_from_pseudo,
    ipv4_header_checksum_20b,
};
use ntcp_io::{
    FastPathTxFlags, PacketLayer, RX_BURST_MAX, RxBurstSlot, RxFrame, TcpSegmentationCapabilities,
    TcpSegmentationError, TcpSegmentationRequest, TransmitError, TransmitRequest, TxChunk,
    TxChunkSource, TxChunkVtable, TxCompletion, TxOutcome, TxPart,
};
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

pub(crate) const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
pub(crate) const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
pub(crate) const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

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

pub(crate) fn dpdk_tso_caps() -> TcpSegmentationCapabilities {
    tso_caps(1500, false)
}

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

pub(crate) fn jumbo_tso_caps(allow_psh: bool) -> TcpSegmentationCapabilities {
    tso_caps(9000, allow_psh)
}

/// Split an IPv4 TCP TSO aggregate (raw IP or Ethernet+IPv4) into MTU-sized
/// wire frames with valid IPv4 & TCP checksums.
pub(crate) fn cut_tso_segments(frame: &[u8], mss: usize, eth: bool) -> Vec<Vec<u8>> {
    let ip = if eth { 14usize } else { 0usize };
    if eth {
        assert_eq!(frame[12..14], [0x08, 0x00]);
    }
    assert_eq!(frame[ip] >> 4, 4);
    let ip_hdr_len = usize::from(frame[ip] & 0x0f) * 4;
    let tcp = ip + ip_hdr_len;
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
            let chunk = &data[n * mss..((n + 1) * mss).min(data.len())];
            let mut seg = frame[..payload].to_vec();
            seg.extend_from_slice(chunk);
            let ip_len = (seg.len() - ip) as u16;
            seg[ip + 2..ip + 4].copy_from_slice(&ip_len.to_be_bytes());
            seg[ip + 10..ip + 12].fill(0);
            let ip_csum = ones_complement_checksum(&seg[ip..tcp]);
            seg[ip + 10..ip + 12].copy_from_slice(&ip_csum.to_be_bytes());
            seg[tcp + 4..tcp + 8]
                .copy_from_slice(&base_seq.wrapping_add((n * mss) as u32).to_be_bytes());
            if n + 1 != count {
                seg[tcp + 13] &= !0x09; // PSH | FIN only on final segment
            }
            if n != 0 {
                seg[tcp + 13] &= !0x80; // CWR only on first segment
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
    let payload_end = ip_off + ip_total;
    let mut out = Vec::with_capacity(frame.len() + 4);
    out.extend_from_slice(&frame[..ip_off + 20]);
    out.extend_from_slice(&[1, 1, 1, 1]);
    out.extend_from_slice(&frame[ip_off + 20..payload_end]);
    out[ip_off] = (4 << 4) | 6;
    let new_total = (ip_total + 4) as u16;
    out[ip_off + 2..ip_off + 4].copy_from_slice(&new_total.to_be_bytes());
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
        let ip_hdr: &[u8; 20] = frame[14..34].try_into().unwrap();
        let expected_ip_csum = ipv4_header_checksum_20b(ip_hdr);
        if ipv4_offload {
            if check_zero_ip_csum {
                assert_eq!(
                    &frame[24..26],
                    &[0, 0],
                    "IPv4 checksum must be zeroed when ipv4_checksum_offload is true"
                );
            }
            frame[24..26].copy_from_slice(&expected_ip_csum.to_be_bytes());
        } else {
            assert_eq!(
                u16::from_be_bytes([frame[24], frame[25]]),
                expected_ip_csum,
                "software IPv4 header checksum mismatch"
            );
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
            ntcp::wire::parse(addrs, &frame[34..tcp_end])
                .expect("wire frame must carry valid TCP header & checksum");
        }
    }
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
}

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
    let mut frame = vec![0u8; 14 + 20 + 20 + payload.len()];
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
    let ip_len = (20 + 20 + payload.len()) as u16;
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
    frame[20] = 0x40;
    frame[22] = 64;
    frame[23] = 6;
    frame[26..30].copy_from_slice(&src_ip);
    frame[30..34].copy_from_slice(&dst_ip);
    let ip_csum = ipv4_header_checksum_20b(frame[14..34].try_into().unwrap());
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let tcp = 34;
    frame[tcp..tcp + 2].copy_from_slice(&src_port.to_be_bytes());
    frame[tcp + 2..tcp + 4].copy_from_slice(&dst_port.to_be_bytes());
    frame[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
    frame[tcp + 8..tcp + 12].copy_from_slice(&ack.to_be_bytes());
    frame[tcp + 12] = 5 << 4;
    frame[tcp + 13] = 0x10;
    frame[tcp + 14..tcp + 16].copy_from_slice(&65_535u16.to_be_bytes());
    frame[tcp + 20..].copy_from_slice(payload);
    let addrs = ntcp::IpMetadata {
        source: IpAddr::from(src_ip),
        destination: IpAddr::from(dst_ip),
    };
    let tcp_csum = ntcp::wire::checksum(addrs, &frame[tcp..]).unwrap();
    frame[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame
}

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
    let mut frame = vec![0u8; 14 + 40 + 20 + payload.len()];
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
    frame[14] = 0x60;
    let payload_len = (20 + payload.len()) as u16;
    frame[18..20].copy_from_slice(&payload_len.to_be_bytes());
    frame[20] = 6;
    frame[21] = 64;
    frame[22..38].copy_from_slice(&src_ip.octets());
    frame[38..54].copy_from_slice(&dst_ip.octets());
    let tcp = 54;
    frame[tcp..tcp + 2].copy_from_slice(&src_port.to_be_bytes());
    frame[tcp + 2..tcp + 4].copy_from_slice(&dst_port.to_be_bytes());
    frame[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
    frame[tcp + 8..tcp + 12].copy_from_slice(&ack.to_be_bytes());
    frame[tcp + 12] = 5 << 4;
    frame[tcp + 13] = 0x10;
    frame[tcp + 14..tcp + 16].copy_from_slice(&65_535u16.to_be_bytes());
    frame[tcp + 20..].copy_from_slice(payload);
    let addrs = ntcp::IpMetadata {
        source: IpAddr::V6(src_ip),
        destination: IpAddr::V6(dst_ip),
    };
    let tcp_csum = ntcp::wire::checksum(addrs, &frame[tcp..]).unwrap();
    frame[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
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
    let quoted_ip_and_tcp8 = &quoted_eth_frame[14..42];
    let mut icmp = Vec::with_capacity(8 + quoted_ip_and_tcp8.len());
    icmp.extend_from_slice(&[
        3,
        4,
        0,
        0,
        0,
        0,
        (next_hop_mtu >> 8) as u8,
        next_hop_mtu as u8,
    ]);
    icmp.extend_from_slice(quoted_ip_and_tcp8);
    let icmp_sum = ones_complement_checksum(&icmp);
    icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());

    let ip_total_len = (20 + icmp.len()) as u16;
    let mut ip = vec![
        0x45,
        0,
        (ip_total_len >> 8) as u8,
        ip_total_len as u8,
        0,
        7,
        0x40,
        0,
        64,
        1,
        0,
        0,
    ];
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
    if frame.len() < 54 || frame[12..14] != [0x08, 0x00] || (frame[14] >> 4) != 4 || frame[23] != 6
    {
        return None;
    }
    let ip_hdr_len = usize::from(frame[14] & 0x0f) * 4;
    let ip_total_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let tcp_start = 14 + ip_hdr_len;
    let tcp_end = (14 + ip_total_len).min(frame.len());
    if tcp_end < tcp_start + 20 {
        return None;
    }
    let tcp = &frame[tcp_start..tcp_end];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp.len() < tcp_hdr_len {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    Some((seq, tcp[13], &tcp[tcp_hdr_len..]))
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

pub(crate) fn tight_buffer_memory(
    base: usize,
    low: usize,
    pressure: usize,
    high: usize,
) -> ntcp::SharedBufferMemory {
    let _ = base;
    ntcp::SharedBufferMemory::new(2, Some(ntcp::BufferMemory { low, pressure, high }), 1).unwrap()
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
}

impl TestChunkPool {
    pub(crate) fn new(chunk_size: usize, limit: usize) -> Arc<Self> {
        Arc::new(Self {
            chunk_size,
            limit: AtomicUsize::new(limit),
            live: AtomicUsize::new(0),
            allocs: AtomicUsize::new(0),
        })
    }

    pub(crate) fn live(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    #[allow(unsafe_code)]
    pub(crate) fn try_alloc_chunk(self: &Arc<Self>) -> Option<TxChunk> {
        let limit = self.limit.load(Ordering::Acquire);
        self.live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < limit).then_some(cur + 1)
            })
            .ok()?;
        self.allocs.fetch_add(1, Ordering::Relaxed);
        let mut mem = std::mem::ManuallyDrop::new(Vec::<u8>::with_capacity(self.chunk_size));
        let ptr = mem.as_mut_ptr();
        let cap = mem.capacity();
        let ctx = Box::into_raw(Box::new(TestChunkCtx {
            pool: self.clone(),
            buf: ptr,
            cap,
        }));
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
}

pub(crate) static TEST_CHUNK_VTABLE: TxChunkVtable = TxChunkVtable {
    release: release_test_chunk,
};

#[allow(unsafe_code)]
unsafe fn release_test_chunk(context: *mut (), _token: usize) {
    // SAFETY: created by `TestChunkPool::try_alloc_chunk` via `Box::into_raw`.
    let ctx = unsafe { Box::from_raw(context.cast::<TestChunkCtx>()) };
    // SAFETY: `buf` came from `Vec::with_capacity(cap)` via `ManuallyDrop`.
    drop(unsafe { Vec::from_raw_parts(ctx.buf, 0, ctx.cap) });
    ctx.pool.live.fetch_sub(1, Ordering::Release);
}

struct TestChunkSource(Arc<TestChunkPool>);

impl TxChunkSource for TestChunkSource {
    fn allocate(&mut self) -> Option<TxChunk> {
        self.0.try_alloc_chunk()
    }
    fn chunk_size(&self) -> usize {
        self.0.chunk_size
    }
}

#[derive(Default)]
pub(crate) struct TestIoStats {
    pub(crate) rx_burst_calls: Cell<usize>,
    pub(crate) rx_release_calls: Cell<usize>,
    pub(crate) rx_released_slots: Cell<usize>,
    pub(crate) rx_promote_calls: Cell<usize>,
    pub(crate) duplicate_promote_calls: Cell<usize>,
    pub(crate) fail_promote_slot: Cell<Option<u32>>,
    pub(crate) fail_after_receives: Cell<Option<usize>>,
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
}

impl TestIoStats {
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

pub(crate) struct TestIo {
    pub(crate) layer: PacketLayer,
    pub(crate) incoming: Queue,
    pub(crate) outgoing: Queue,
    pub(crate) active_burst: Vec<Option<Box<[u8]>>>,
    tx_stage: Vec<Vec<u8>>,
    pkt_tx_stage: Vec<Vec<u8>>,
    pub(crate) stats: Rc<TestIoStats>,
    pub(crate) tx_ipv4_csum: bool,
    pub(crate) tx_tcp_csum: bool,
    pub(crate) rx_l3_good: bool,
    pub(crate) rx_l4_good: bool,
    pub(crate) tx_completion: TxCompletion,
    pub(crate) tso: Option<TcpSegmentationCapabilities>,
    pub(crate) rx_frame_truesize: Option<u32>,
    pub(crate) burst_supported: bool,
    pub(crate) max_packet_len: usize,
    pub(crate) in_place_max_inline: Option<usize>,
    pub(crate) chunk_pool: Option<Arc<TestChunkPool>>,
    pub(crate) reclaimable_chunks: Vec<TxChunk>,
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
            tx_stage: Vec::new(),
            pkt_tx_stage: Vec::new(),
            stats,
            tx_ipv4_csum: true,
            tx_tcp_csum: false,
            rx_l3_good: true,
            rx_l4_good: true,
            tx_completion: TxCompletion::Synchronous,
            tso: None,
            rx_frame_truesize: None,
            burst_supported: true,
            max_packet_len: 1514,
            in_place_max_inline: None,
            chunk_pool: None,
            reclaimable_chunks: Vec::new(),
            verify_wire: false,
            flow_marks: Vec::new(),
            next_flow_handle: 1,
        }
    }

    pub(crate) fn ip(incoming: &Queue, outgoing: &Queue) -> Self {
        Self::new(incoming, outgoing, TestIoStats::new())
            .with_layer(PacketLayer::Ip)
            .with_max_packet_len(1500)
            .without_rx_burst()
    }

    pub(crate) fn with_layer(mut self, layer: PacketLayer) -> Self {
        self.layer = layer;
        self
    }

    pub(crate) fn with_max_packet_len(mut self, len: usize) -> Self {
        self.max_packet_len = len;
        self
    }

    pub(crate) fn with_tso(mut self, caps: TcpSegmentationCapabilities) -> Self {
        self.tso = Some(caps);
        self
    }

    pub(crate) fn with_rx_frame_truesize(mut self, truesize: u32) -> Self {
        self.rx_frame_truesize = Some(truesize);
        self
    }

    pub(crate) fn without_rx_burst(mut self) -> Self {
        self.burst_supported = false;
        self
    }

    pub(crate) fn with_tx_completion(mut self, completion: TxCompletion) -> Self {
        self.tx_completion = completion;
        self
    }

    pub(crate) fn with_tx_csum(mut self, ipv4: bool, tcp: bool) -> Self {
        self.tx_ipv4_csum = ipv4;
        self.tx_tcp_csum = tcp;
        self
    }

    pub(crate) fn with_af_packet_sw_csum(mut self) -> Self {
        self.rx_l3_good = false;
        self.rx_l4_good = false;
        self.tx_ipv4_csum = false;
        self.tx_tcp_csum = false;
        self
    }

    pub(crate) fn with_in_place(mut self, max_inline_len: usize) -> Self {
        self.in_place_max_inline = Some(max_inline_len);
        self.verify_wire = true;
        self
    }

    pub(crate) fn with_chunk_pool(mut self, pool: Arc<TestChunkPool>) -> Self {
        self.chunk_pool = Some(pool);
        self.verify_wire = true;
        self
    }

    fn lookup_mark(&self, frame: &[u8]) -> u32 {
        if frame.len() < 54
            || frame[12] != 0x08
            || frame[13] != 0x00
            || frame[14] != 0x45
            || frame[23] != 6
        {
            return 0;
        }
        let src_ip = Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
        let dst_ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
        let src_port = u16::from_be_bytes([frame[34], frame[35]]);
        let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
        for rule in &self.flow_marks {
            if rule.local_ip == dst_ip
                && rule.remote_ip == src_ip
                && rule.local_port == dst_port
                && rule.remote_port == src_port
            {
                return rule.mark;
            }
        }
        0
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

impl PacketIo for TestIo {
    fn layer(&self) -> PacketLayer {
        self.layer
    }
    fn max_packet_len(&self) -> Option<usize> {
        Some(if self.chunk_pool.is_none() && self.tso.is_some() {
            65_535
        } else {
            self.max_packet_len
        })
    }
    fn tcp_checksum_offload(&self) -> bool {
        self.tx_tcp_csum
    }
    fn tx_completion(&self) -> TxCompletion {
        self.tx_completion
    }
    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        self.tso
    }
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        let pool = self
            .chunk_pool
            .clone()
            .unwrap_or_else(|| TestChunkPool::new(65_536, usize::MAX));
        Box::new(TestChunkSource(pool))
    }
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        self.stats
            .reclaim_calls
            .set(self.stats.reclaim_calls.get() + 1);
        let n = budget.min(self.reclaimable_chunks.len());
        for _ in 0..n {
            drop(self.reclaimable_chunks.pop());
        }
        self.stats
            .reclaimed_chunks
            .set(self.stats.reclaimed_chunks.get() + n);
        Ok(n)
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        if let Some(remaining) = self.stats.fail_after_receives.get() {
            if remaining == 0 {
                self.stats.fail_after_receives.set(None);
                return Err(io::Error::other("injected backend receive failure"));
            }
            self.stats.fail_after_receives.set(Some(remaining - 1));
        }
        let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
            return Ok(None);
        };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if self.stats.tx_blocked.get() {
            return Ok(TxOutcome::WouldBlock);
        }
        let block = self.stats.tx_block_remaining.get();
        if block != 0 {
            self.stats.tx_block_remaining.set(block - 1);
            return Ok(TxOutcome::WouldBlock);
        }
        self.stats
            .scalar_transmits
            .set(self.stats.scalar_transmits.get() + 1);
        let mut frame = packet.to_vec();
        if self.verify_wire && self.layer == PacketLayer::Ethernet {
            verify_and_finish_eth_ipv4_tcp(&mut frame, false, false, false);
        }
        if self.stats.add_ipv4_nop_options.get() {
            let ip_off = usize::from(self.layer == PacketLayer::Ethernet) * 14;
            if frame.len() >= ip_off + 20
                && (frame[ip_off] >> 4) == 4
                && (frame[ip_off] & 0x0f) == 5
            {
                frame = inject_ipv4_nop_option(&frame, ip_off);
            }
        }
        self.outgoing.borrow_mut().push_back(frame);
        Ok(TxOutcome::Submitted)
    }
    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if !self.tx_tcp_csum {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TCP checksum offload unsupported",
            ));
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
        let segs = cut_tso_segments(
            packet,
            request.segment_payload_len,
            self.layer == PacketLayer::Ethernet,
        );
        self.stats.tso_calls.set(self.stats.tso_calls.get() + 1);
        self.stats
            .tso_segments
            .set(self.stats.tso_segments.get() + segs.len());
        self.outgoing.borrow_mut().extend(segs);
        Ok(TxOutcome::Submitted)
    }
    fn transmit_packet(
        &mut self,
        packet: &ntcp::TxPacket<'_>,
        request: TransmitRequest,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        if self.chunk_pool.is_none() {
            let mut contiguous = Vec::with_capacity(
                packet.header.len()
                    + packet.payload.iter().map(|p| p.bytes().len()).sum::<usize>(),
            );
            contiguous.extend_from_slice(packet.header);
            for part in packet.payload {
                contiguous.extend_from_slice(part.bytes());
            }
            return if let Some(seg) = request.segmentation {
                self.transmit_segmented(&contiguous, seg)
                    .map_err(|e| match e {
                        TcpSegmentationError::Unsupported => TransmitError::Unsupported,
                        TcpSegmentationError::InvalidInput => TransmitError::InvalidInput,
                        TcpSegmentationError::Other(io_e) => TransmitError::Other(io_e),
                    })
            } else if request.tcp_checksum_offload {
                self.transmit_tcp_checksum_offload(&contiguous)
                    .map_err(TransmitError::Other)
            } else {
                self.transmit(&contiguous).map_err(TransmitError::Other)
            };
        }
        assert!(
            self.tx_stage.is_empty(),
            "staged scalar frames MUST be flushed before io.transmit_packet"
        );
        assert!(
            packet.payload.len() <= MAX_FAST_PATH_TX_PARTS,
            "transmit_packet exceeded SGE cap: {}",
            packet.payload.len()
        );
        self.stats
            .tx_packet_calls
            .set(self.stats.tx_packet_calls.get() + 1);
        let mut has_backend_chunk = false;
        let mut payload_len = 0usize;
        for part in packet.payload {
            payload_len += part.bytes().len();
            if let TxPart::Chunk(cs) = part {
                assert!(
                    core::ptr::eq(cs.chunk().vtable(), &TEST_CHUNK_VTABLE),
                    "zero-copy TxPart::Chunk must come from backend TxChunkSource"
                );
                has_backend_chunk = true;
            }
        }
        if has_backend_chunk {
            self.stats
                .tx_packet_chunk_calls
                .set(self.stats.tx_packet_chunk_calls.get() + 1);
        }
        let mut frame = Vec::with_capacity(packet.header.len() + payload_len);
        frame.extend_from_slice(packet.header);
        for part in packet.payload {
            frame.extend_from_slice(part.bytes());
        }
        if let Some(seg) = request.segmentation {
            assert!(
                !request.ipv4_checksum_offload && !request.tcp_checksum_offload,
                "segmentation request must have ipv4_checksum_offload=false and tcp_checksum_offload=false"
            );
            let caps = self.tso.ok_or(TransmitError::Unsupported)?;
            assert!(frame.len() <= caps.max_aggregate_len);
            assert_eq!(frame[24..26], [0, 0], "TSO IPv4 checksum must be 0");
            let tcp_off = 14 + usize::from(frame[14] & 0x0f) * 4;
            assert_eq!(
                frame[tcp_off + 16..tcp_off + 18],
                [0, 0],
                "TSO TCP checksum must be 0"
            );
            let ref_rem = self.stats.gso_refuse_remaining.get();
            if ref_rem != 0 {
                self.stats.gso_refuse_remaining.set(ref_rem - 1);
                return Err(TransmitError::Unsupported);
            }
            let segs = cut_tso_segments(&frame, seg.segment_payload_len, true);
            self.stats
                .tx_packet_tso_calls
                .set(self.stats.tx_packet_tso_calls.get() + 1);
            self.stats
                .tx_packet_tso_segments
                .set(self.stats.tx_packet_tso_segments.get() + segs.len());
            self.stats
                .tx_packet_max_tso_payload
                .set(self.stats.tx_packet_max_tso_payload.get().max(payload_len));
            self.pkt_tx_stage.extend(segs);
            return Ok(TxOutcome::Submitted);
        }
        assert!(
            !request.ipv4_checksum_offload,
            "scalar transmit_packet uses SW IPv4 checksum"
        );
        assert!(
            frame.len() <= self.max_packet_len,
            "scalar frame len {} exceeds max_packet_len ({})",
            frame.len(),
            self.max_packet_len
        );
        verify_and_finish_eth_ipv4_tcp(&mut frame, false, request.tcp_checksum_offload, false);
        if payload_len > FAST_PATH_RETX_SLOT_BYTES {
            self.stats
                .tx_packet_jumbo_scalar_calls
                .set(self.stats.tx_packet_jumbo_scalar_calls.get() + 1);
        }
        self.stats.tx_packet_max_scalar_payload.set(
            self.stats
                .tx_packet_max_scalar_payload
                .get()
                .max(payload_len),
        );
        self.pkt_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }
    fn flush_transmit(&mut self) -> io::Result<usize> {
        let cap = self.stats.pkt_flush_cap.get();
        let n = cap.min(self.pkt_tx_stage.len());
        self.outgoing
            .borrow_mut()
            .extend(self.pkt_tx_stage.drain(..n));
        Ok(self.pkt_tx_stage.len())
    }
    fn fast_path_burst_supported(&self) -> bool {
        self.burst_supported
    }
    fn rx_frame_truesize(&self) -> Option<u32> {
        self.rx_frame_truesize
    }
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        let incoming = self.incoming.borrow();
        let avail = incoming.len().min(max);
        if avail == 0 {
            return None;
        }
        if avail < 2 {
            return Some(1);
        }
        let same_flow = |a: &[u8], b: &[u8]| -> bool {
            if a.len() < 54 || b.len() < 54 || a[12..14] != b[12..14] {
                return false;
            }
            if a[12..14] == [0x08, 0x00] {
                a[14] == 0x45
                    && b[14] == 0x45
                    && a[23] == 6
                    && b[23] == 6
                    && a[34..38] == b[34..38]
                    && a[26..34] == b[26..34]
            } else if a[12..14] == [0x86, 0xdd] {
                a.len() >= 74
                    && b.len() >= 74
                    && a[20] == 6
                    && b[20] == 6
                    && a[54..58] == b[54..58]
                    && a[22..54] == b[22..54]
            } else {
                false
            }
        };
        let first = &incoming[0];
        if !same_flow(first, &incoming[1]) {
            return Some(1);
        }
        let mut run = 2usize;
        while run < avail && same_flow(first, &incoming[run]) {
            run += 1;
        }
        Some(run)
    }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.stats
            .rx_burst_calls
            .set(self.stats.rx_burst_calls.get() + 1);
        self.active_burst.clear();
        let cap = out.len().min(RX_BURST_MAX);
        let mut n = 0;
        while n < cap {
            let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
                break;
            };
            let fdir_mark = self.lookup_mark(&pkt);
            if fdir_mark != 0 {
                self.stats
                    .marked_rx_hits
                    .set(self.stats.marked_rx_hits.get() + 1);
            }
            let boxed = pkt.into_boxed_slice();
            out[n] = RxBurstSlot {
                data: boxed.as_ptr(),
                len: boxed.len() as u16,
                l3_good: self.rx_l3_good,
                l4_good: self.rx_l4_good,
                slot_token: n as u32,
                rss_hash: 0,
                fdir_mark,
            };
            self.active_burst.push(Some(boxed));
            n += 1;
        }
        Ok(n)
    }
    fn release_rx_burst(&mut self, count: usize) {
        self.stats
            .rx_release_calls
            .set(self.stats.rx_release_calls.get() + 1);
        let unpromoted = self.active_burst.iter().filter(|s| s.is_some()).count();
        assert!(count <= self.active_burst.len());
        self.stats
            .rx_released_slots
            .set(self.stats.rx_released_slots.get() + unpromoted);
        self.active_burst.clear();
    }
    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        self.stats
            .rx_promote_calls
            .set(self.stats.rx_promote_calls.get() + 1);
        let Some(slot) = self.active_burst.get_mut(slot_token as usize) else {
            return Ok(None);
        };
        let Some(bytes) = slot.take() else {
            self.stats
                .duplicate_promote_calls
                .set(self.stats.duplicate_promote_calls.get() + 1);
            return Ok(None);
        };
        if self.stats.fail_promote_slot.get() == Some(slot_token) {
            self.stats.fail_promote_slot.set(None);
            drop(bytes);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "injected promotion failure",
            ));
        }
        Ok(Some(RxFrame::copy_from_slice(&bytes)))
    }
    fn fast_path_in_place_tx_supported(&self) -> bool {
        self.in_place_max_inline.is_some()
    }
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
        self.stats
            .tx_staged_calls
            .set(self.stats.tx_staged_calls.get() + 1);
        let mut wqe = vec![0xAAu8; len];
        self.stats
            .write_invocations
            .set(self.stats.write_invocations.get() + 1);
        write(&mut wqe[..len]);
        self.stats
            .in_place_records
            .borrow_mut()
            .push((wqe.clone(), flags));
        verify_and_finish_eth_ipv4_tcp(
            &mut wqe,
            flags.ipv4_checksum_offload,
            flags.tcp_checksum_offload,
            true,
        );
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
        self.stats
            .tx_staged_calls
            .set(self.stats.tx_staged_calls.get() + 1);
        let mut frame = Vec::with_capacity((header.len() + payload.len()).max(60));
        frame.extend_from_slice(header);
        frame.extend_from_slice(payload);
        if self.in_place_max_inline.is_some() {
            self.stats
                .copy_records
                .borrow_mut()
                .push((frame.clone(), flags));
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
        self.stats
            .tx_flush_calls
            .set(self.stats.tx_flush_calls.get() + 1);
        let cap = self.stats.fast_flush_cap.get();
        let n = cap.min(self.tx_stage.len());
        self.outgoing.borrow_mut().extend(self.tx_stage.drain(..n));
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
        self.flow_marks.push(MockFlowRule {
            handle,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            mark,
        });
        self.stats
            .flow_mark_installs
            .set(self.stats.flow_mark_installs.get() + 1);
        Some(handle)
    }
    fn remove_fast_path_flow_mark(&mut self, handle: u64) {
        let before = self.flow_marks.len();
        self.flow_marks.retain(|r| r.handle != handle);
        if self.flow_marks.len() < before {
            self.stats
                .flow_mark_removals
                .set(self.stats.flow_mark_removals.get() + 1);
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
    server_chunks: Option<(usize, usize)>,
    server_rx_truesize: Option<u32>,
    client_rx_truesize: Option<u32>,
    add_ipv4_nop_options: bool,
    connect: bool,
    warmup_rpc: bool,
    assert_graduated: bool,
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
            connect: true,
            warmup_rpc: false,
            assert_graduated: false,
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
    pub(crate) fn mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }
    pub(crate) fn max_packet_len(mut self, len: usize) -> Self {
        self.max_packet_len_override = Some(len);
        self
    }
    pub(crate) fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }
    pub(crate) fn arp(mut self, enabled: bool) -> Self {
        self.arp = enabled;
        self
    }
    pub(crate) fn server_burst(mut self, enabled: bool) -> Self {
        self.server_burst = enabled;
        self
    }
    pub(crate) fn burst(mut self, enabled: bool) -> Self {
        self.server_burst = enabled;
        self.client_burst = enabled;
        self
    }
    pub(crate) fn server_tso(mut self, caps: Option<TcpSegmentationCapabilities>) -> Self {
        self.server_tso = caps;
        self
    }
    pub(crate) fn client_tso(mut self, caps: Option<TcpSegmentationCapabilities>) -> Self {
        self.client_tso = caps;
        self
    }
    pub(crate) fn server_completion(mut self, completion: TxCompletion) -> Self {
        self.server_completion = completion;
        self
    }
    pub(crate) fn client_completion(mut self, completion: TxCompletion) -> Self {
        self.client_completion = completion;
        self
    }
    pub(crate) fn server_tx_csum(mut self, ipv4: bool, tcp: bool) -> Self {
        self.server_tx_csum = (ipv4, tcp);
        self
    }
    pub(crate) fn server_af_packet_sw(mut self) -> Self {
        self.server_af_packet_sw = true;
        self
    }
    pub(crate) fn client_af_packet_sw(mut self) -> Self {
        self.client_af_packet_sw = true;
        self
    }
    pub(crate) fn server_in_place(mut self, max_inline: usize) -> Self {
        self.server_in_place = Some(max_inline);
        self
    }
    pub(crate) fn server_chunks(mut self, chunk_size: usize, chunk_limit: usize) -> Self {
        self.server_chunks = Some((chunk_size, chunk_limit));
        self
    }
    pub(crate) fn server_rx_truesize(mut self, ts: u32) -> Self {
        self.server_rx_truesize = Some(ts);
        self
    }
    pub(crate) fn client_rx_truesize(mut self, ts: u32) -> Self {
        self.client_rx_truesize = Some(ts);
        self
    }
    pub(crate) fn add_ipv4_nop_options(mut self, enabled: bool) -> Self {
        self.add_ipv4_nop_options = enabled;
        self
    }
    pub(crate) fn connect(mut self, enabled: bool) -> Self {
        self.connect = enabled;
        self
    }
    pub(crate) fn warmup_rpc(mut self, enabled: bool) -> Self {
        self.warmup_rpc = enabled;
        self
    }
    pub(crate) fn assert_graduated(mut self, enabled: bool) -> Self {
        self.assert_graduated = enabled;
        self
    }

    pub(crate) fn build_with(
        self,
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
    ) -> FastPathHarness {
        let to_client = Queue::default();
        let to_server = Queue::default();
        let client_stats = TestIoStats::new();
        let server_stats = TestIoStats::new();
        client_stats
            .add_ipv4_nop_options
            .set(self.add_ipv4_nop_options);
        server_stats
            .add_ipv4_nop_options
            .set(self.add_ipv4_nop_options);

        let make_cfg = |ip: IpAddr, local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(ip, self.mtu as u32);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            if self.layer == PacketLayer::Ethernet {
                cfg.link = Link::Ethernet {
                    local_mac,
                    next_hop: if self.arp {
                        EthernetNextHop::Arp {
                            prefix_len: 24,
                            gateway: None,
                        }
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

        let max_len = self.max_packet_len_override.unwrap_or(if self.layer == PacketLayer::Ethernet {
            self.mtu + 14
        } else {
            self.mtu
        });
        let mut client_io = TestIo::new(&to_client, &to_server, client_stats.clone())
            .with_layer(self.layer)
            .with_max_packet_len(max_len)
            .with_tx_completion(self.client_completion);
        if !self.client_burst {
            client_io = client_io.without_rx_burst();
        }
        if let Some(caps) = self.client_tso {
            client_io = client_io.with_tso(caps);
        }
        if self.client_af_packet_sw {
            client_io = client_io.with_af_packet_sw_csum();
        }
        if let Some(ts) = self.client_rx_truesize {
            client_io = client_io.with_rx_frame_truesize(ts);
        }
        let mut server_io = TestIo::new(&to_server, &to_client, server_stats.clone())
            .with_layer(self.layer)
            .with_max_packet_len(max_len)
            .with_tx_completion(self.server_completion)
            .with_tx_csum(self.server_tx_csum.0, self.server_tx_csum.1);
        if !self.server_burst {
            server_io = server_io.without_rx_burst();
        }
        if let Some(caps) = self.server_tso {
            server_io = server_io.with_tso(caps);
        }
        if self.server_af_packet_sw {
            server_io = server_io.with_af_packet_sw_csum();
        }
        if let Some(cap) = self.server_in_place {
            server_io = server_io.with_in_place(cap);
        }
        if let Some(ts) = self.server_rx_truesize {
            server_io = server_io.with_rx_frame_truesize(ts);
        }
        let server_pool = if let Some((csz, clim)) = self.server_chunks {
            let p = TestChunkPool::new(csz, clim);
            server_io = server_io.with_chunk_pool(p.clone());
            client_io = client_io.with_chunk_pool(TestChunkPool::new(65_536, 512));
            Some(p)
        } else {
            None
        };

        let mut client = Network::new(client_cfg, client_io, [3; 32], 0).unwrap();
        let mut server = Network::new(server_cfg, server_io, [4; 32], 0).unwrap();
        let backlog = server.config.tcp.max_connections.clamp(1, 256);
        let listener = if server.config.tcp.max_listeners > 0 {
            server.listen(self.port, backlog).unwrap()
        } else {
            ListenerId {
                instance: 0,
                slot: 0,
                generation: 0,
            }
        };
        let peer_addr = SocketAddr::new(self.server_ip, self.port);

        let mut now = 0u64;
        let (c, s) = if self.connect {
            let c = client.connect(peer_addr).unwrap();
            let s = loop {
                now += 1_000;
                client.drive(now, BUDGET).unwrap();
                server.drive(now, BUDGET).unwrap();
                if let Ok(s) = server.accept(listener) {
                    break s;
                }
                assert!(now < 1_000_000, "handshake did not complete");
            };
            now += 1_000;
            client.drive(now, BUDGET).unwrap();
            server.drive(now, BUDGET).unwrap();
            drain_all_events(&mut client);
            drain_all_events(&mut server);
            (c, s)
        } else {
            let dummy = ConnId {
                instance: 0,
                slot: 0,
                generation: 0,
            };
            (dummy, dummy)
        };

        let mut h = FastPathHarness {
            client,
            server,
            c,
            s,
            listener,
            client_stats,
            server_stats,
            server_pool,
            to_server,
            to_client,
            peer_addr,
            now,
        };
        if self.warmup_rpc {
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            h.exchange_transparent_rpc(b"init", b"rdy!");
            h.to_client.borrow_mut().clear();
            h.to_server.borrow_mut().clear();
        }
        if self.assert_graduated {
            assert!(
                h.server_fast_ok(),
                "expected server connection to graduate onto FAST_PATH_OK"
            );
        }
        h
    }

    pub(crate) fn build(self) -> FastPathHarness {
        self.build_with(|_| {}, |_| {})
    }
}

impl FastPathHarness {
    pub(crate) fn builder() -> HarnessBuilder {
        HarnessBuilder::default()
    }

    pub(crate) fn new() -> Self {
        Self::builder().build()
    }

    pub(crate) fn graduated(
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
        server_next_poll: bool,
        port: u16,
    ) -> Self {
        let mut b = Self::builder()
            .port(port)
            .warmup_rpc(true)
            .assert_graduated(true);
        if server_next_poll {
            b = b.server_completion(TxCompletion::NextPoll);
        }
        b.build_with(
            |cfg| {
                cfg.tcp.connection.send_capacity = 262_144;
                cfg.tcp.connection.receive_capacity = 262_144;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 10_000;
                configure_client(cfg);
            },
            |cfg| {
                cfg.tcp.connection.send_capacity = 262_144;
                cfg.tcp.connection.receive_capacity = 262_144;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 10_000;
                configure_server(cfg);
            },
        )
    }

    pub(crate) fn bulk(
        configure_client: impl FnOnce(&mut NetworkConfig),
        configure_server: impl FnOnce(&mut NetworkConfig),
        tso: Option<TcpSegmentationCapabilities>,
        port: u16,
    ) -> Self {
        Self::builder()
            .port(port)
            .server_tso(tso)
            .assert_graduated(true)
            .build_with(
                |cfg| {
                    cfg.tcp.connection.send_capacity = 262_144;
                    cfg.tcp.connection.receive_capacity = 262_144;
                    configure_client(cfg);
                },
                |cfg| {
                    cfg.tcp.connection.send_capacity = 262_144;
                    cfg.tcp.connection.receive_capacity = 262_144;
                    configure_server(cfg);
                },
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
        let base_cfg = |cfg: &mut NetworkConfig| {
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
                |cfg| {
                    base_cfg(cfg);
                    client_cfg_fn(cfg);
                },
                |cfg| {
                    base_cfg(cfg);
                    server_cfg_fn(cfg);
                },
            )
    }

    pub(crate) fn tick(&mut self, us: u64) -> u64 {
        self.now += us_to_ticks(&self.server, us);
        self.now
    }

    pub(crate) fn step(&mut self, us: u64) {
        let now = self.tick(us);
        self.client.drive(now, BUDGET).unwrap();
        self.server.drive(now, BUDGET).unwrap();
    }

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

    pub(crate) fn server_core(&self) -> ntcp::ConnectionId {
        self.server.connections[self.s.slot()]
            .value
            .as_ref()
            .unwrap()
            .core
    }

    pub(crate) fn server_core_slot(&self) -> u32 {
        self.server_core().index() as u32
    }

    pub(crate) fn server_fast_ok(&self) -> bool {
        let cs = self.server_core_slot();
        self.server
            .endpoint
            .fast_path_slot_hot(cs)
            .is_some_and(|h| h.fast_ok())
    }

    pub(crate) fn exchange_transparent_rpc(&mut self, req: &[u8], rep: &[u8]) {
        let now = self.now;
        self.client.write_turn(self.c, req, true, || now).unwrap();
        let now = self.tick(500);
        self.server.drive(now, BUDGET).unwrap();
        assert_eq!(read_all_len(&mut self.server, self.s), req);
        self.server.write_turn(self.s, rep, true, || now).unwrap();
        let now = self.tick(500);
        self.client.drive(now, BUDGET).unwrap();
        assert_eq!(read_all_len(&mut self.client, self.c), rep);
        self.step(20_000);
    }

    pub(crate) fn graduate_adaptive_ack(&mut self) {
        let core_slot = self.server_core_slot();
        let mut buf = [0u8; 64];
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        for iter in 0..24 {
            let info = self.server.transport_info(self.s).unwrap();
            if iter != 0 && self.server_fast_ok() && info.unacked == 0 {
                break;
            }
            self.client
                .try_write(self.c, b"w", WriteOptions::default())
                .unwrap();
            let now = self.tick(1_000);
            self.client.push(self.c, now).unwrap();

            let _ = self.server.drive_fast_path(now, 8, &mut ready).unwrap();
            self.server.finish_fast_path_rx_burst().unwrap();
            let n = self.server.try_read_len(self.s, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"w");
            self.server
                .try_write(self.s, b"k", WriteOptions::default())
                .unwrap();
            let now = self.tick(1_000);
            self.server.push(self.s, now).unwrap();

            let now = self.tick(1_000);
            self.client.drive(now, BUDGET).unwrap();
            let n = self.client.try_read_len(self.c, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"k");

            let now = self.tick(250_000);
            self.client.drive(now, BUDGET).unwrap();
            let _ = self.server.drive_fast_path(now, 8, &mut ready).unwrap();
            self.server.finish_fast_path_rx_burst().unwrap();
            self.server
                .drive(now, WorkBudget::new(0, 16, 16, 16))
                .unwrap();
        }
        assert!(
            self.server
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok()),
            "server slot failed to graduate after adaptive_ack warm-up"
        );
        drain_all_events(&mut self.client);
        drain_all_events(&mut self.server);
    }

    pub(crate) fn drive_bulk_transfer(&mut self, payload: &[u8], step_us: u64) -> Vec<u8> {
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(payload.len());
        let mut buf = [0u8; 16_384];
        for _ in 0..400 {
            while sent < payload.len() {
                match self
                    .server
                    .try_write(self.s, &payload[sent..], WriteOptions::default())
                {
                    Ok(w) => {
                        sent += w.accepted;
                        if w.accepted == 0 {
                            break;
                        }
                    }
                    Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                    Err(e) => panic!("unexpected bulk server write error: {e:?}"),
                }
            }
            let _ = self.server.push(self.s, self.now);
            self.server.drive(self.now, BUDGET).unwrap();
            self.client.drive(self.now, BUDGET).unwrap();
            while let Ok(n) = self.client.try_read_len(self.c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if sent == payload.len()
                && got.len() == payload.len()
                && self.server.transport_info(self.s).unwrap().unacked == 0
            {
                break;
            }
            self.tick(step_us);
        }
        assert_eq!(sent, payload.len());
        assert_eq!(got, payload);
        assert_eq!(self.server.transport_info(self.s).unwrap().unacked, 0);
        got
    }

    /// Drive both peers until `client` receives `expected` and `server` has `unacked == 0`.
    pub(crate) fn pump_server_to_client(&mut self, expected: &[u8], max_steps: usize, step_us: u64) {
        let mut got = Vec::with_capacity(expected.len());
        for _ in 0..max_steps {
            let now = self.tick(step_us);
            self.client.drive(now, BUDGET).unwrap();
            got.extend_from_slice(&read_all_len(&mut self.client, self.c));
            self.server.drive(now, BUDGET).unwrap();
            if got.len() == expected.len()
                && self.server.transport_info(self.s).unwrap().unacked == 0
            {
                break;
            }
        }
        assert_eq!(got, expected);
        assert_eq!(self.server.transport_info(self.s).unwrap().unacked, 0);
    }

    pub(crate) fn read_client_str(&mut self) -> Vec<u8> {
        read_all_len(&mut self.client, self.c)
    }

    pub(crate) fn read_server_str(&mut self) -> Vec<u8> {
        read_all_len(&mut self.server, self.s)
    }

    pub(crate) fn connect_n(&mut self, n: usize, graduate: bool) -> Vec<(ConnId, ConnId)> {
        let budget = WorkBudget::new(256, 256, 256, 256);
        let c_handles: Vec<_> = (0..n)
            .map(|_| self.client.connect(self.peer_addr).unwrap())
            .collect();
        let mut accepted = Vec::with_capacity(n);
        while accepted.len() < n {
            let now = self.tick(1_000);
            self.client.drive(now, budget).unwrap();
            self.server.drive(now, budget).unwrap();
            while let Ok(s) = self.server.accept(self.listener) {
                accepted.push(s);
            }
            assert!(self.now < 20_000_000, "connect_n({n}) stalled");
        }
        for _ in 0..4 {
            let now = self.tick(1_000);
            self.client.drive(now, budget).unwrap();
            self.server.drive(now, budget).unwrap();
        }
        let mut pairs = Vec::with_capacity(n);
        for c in c_handles {
            let cport = self.client.connection_info(c).unwrap().local.port();
            let s = accepted
                .iter()
                .copied()
                .find(|&s| self.server.connection_info(s).unwrap().peer.port() == cport)
                .expect("matching server handle");
            self.client.set_nodelay(c, true).unwrap();
            self.server.set_nodelay(s, true).unwrap();
            pairs.push((c, s));
        }
        if graduate {
            let mut tmp = [0u8; 64];
            for iter in 0..24 {
                if iter != 0
                    && pairs.iter().all(|&(c, s)| {
                        let cs = self.server.connections[s.slot()]
                            .value
                            .as_ref()
                            .unwrap()
                            .core
                            .index() as u32;
                        self.server
                            .endpoint
                            .fast_path_slot_hot(cs)
                            .is_some_and(|h| h.fast_ok())
                            && self.server.transport_info(s).unwrap().unacked == 0
                            && self.client.transport_info(c).unwrap().unacked == 0
                    })
                {
                    break;
                }
                for &(c, _) in &pairs {
                    self.client.try_write(c, b"hi", WriteOptions::default()).unwrap();
                }
                for _ in 0..8 {
                    let now = self.tick(50);
                    self.client.drive(now, budget).unwrap();
                    self.server.drive(now, budget).unwrap();
                }
                for &(_, s) in &pairs {
                    assert_eq!(self.server.try_read_len(s, &mut tmp).unwrap(), 2);
                    self.server.try_write(s, b"ok", WriteOptions::default()).unwrap();
                }
                for _ in 0..8 {
                    let now = self.tick(50);
                    self.server.drive(now, budget).unwrap();
                    self.client.drive(now, budget).unwrap();
                }
                for &(c, _) in &pairs {
                    assert_eq!(self.client.try_read_len(c, &mut tmp).unwrap(), 2);
                }
                for _ in 0..30 {
                    if pairs.iter().all(|&(c, s)| {
                        self.server.transport_info(s).unwrap().unacked == 0
                            && self.client.transport_info(c).unwrap().unacked == 0
                    }) {
                        break;
                    }
                    let now = self.tick(10_000);
                    self.client.drive(now, budget).unwrap();
                    self.server.drive(now, budget).unwrap();
                }
            }
            self.to_client.borrow_mut().clear();
            self.to_server.borrow_mut().clear();
        }
        drain_all_events(&mut self.client);
        drain_all_events(&mut self.server);
        pairs
    }

    pub(crate) fn graduate_zero_cold_tx(&mut self, pairs: &[(ConnId, ConnId)]) {
        let mut ready = [FastPathReadyEvent::EMPTY; 8];
        let mut b = [0u8; 32];
        for &(c_id, s_id) in pairs {
            self.client.try_write(c_id, b"w", WriteOptions::default()).unwrap();
            let now = self.tick(1_000);
            self.client.push(c_id, now).unwrap();
            let _ = self.server.drive_fast_path(now, 8, &mut ready).unwrap();
            self.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(self.server.try_read_len(s_id, &mut b).unwrap(), 1);
            let _ = self.server.drive_fast_path(now, 8, &mut ready).unwrap();
            self.server.finish_fast_path_rx_burst().unwrap();
            assert_eq!(self.server.try_write_fast_path(s_id, b"ok", now).unwrap().unwrap(), 2);
            self.server.flush_fast_path_tx().unwrap();
            let now = self.tick(1_000);
            self.client.drive(now, BUDGET).unwrap();
            assert_eq!(self.client.try_read_len(c_id, &mut b).unwrap(), 2);
            let now = self.tick(250_000);
            self.client.drive(now, BUDGET).unwrap();
            let _ = self.server.drive_fast_path(now, 8, &mut ready).unwrap();
            self.server.finish_fast_path_rx_burst().unwrap();
            self.server.drive(now, WorkBudget::new(0, 16, 16, 16)).unwrap();
            self.to_client.borrow_mut().clear();
        }
    }

    pub(crate) fn warm_cwnd(&mut self, target_cwnd: u32, both_sides: bool) {
        let chunk = vec![0xA5u8; 64 * 1024];
        let mut sink = [0u8; 16 * 1024];
        let mut spins = 0usize;
        while self.server.transport_info(self.s).unwrap().cwnd < target_cwnd
            || (both_sides && self.client.transport_info(self.c).unwrap().cwnd < target_cwnd)
        {
            spins += 1;
            assert!(spins < 2000, "cwnd warmup stalled");
            let _ = self.server.try_write(self.s, &chunk, WriteOptions::default());
            let _ = self.server.push(self.s, self.now);
            if both_sides {
                let _ = self.client.try_write(self.c, &chunk, WriteOptions::default());
                let _ = self.client.push(self.c, self.now);
            }
            let now = self.tick(200);
            self.server.drive(now, BUDGET).unwrap();
            self.client.drive(now, BUDGET).unwrap();
            while let Ok(n) = self.client.try_read_len(self.c, &mut sink) {
                if n == 0 {
                    break;
                }
            }
            while let Ok(n) = self.server.try_read_len(self.s, &mut sink) {
                if n == 0 {
                    break;
                }
            }
        }
        for _ in 0..400 {
            let si = self.server.transport_info(self.s).unwrap();
            let ci = self.client.transport_info(self.c).unwrap();
            if si.unacked == 0
                && si.send_used == 0
                && si.receive_used == 0
                && ci.unacked == 0
                && ci.send_used == 0
                && ci.receive_used == 0
                && self.to_server.borrow().is_empty()
                && self.to_client.borrow().is_empty()
            {
                break;
            }
            let now = self.tick(5_000);
            self.client.drive(now, BUDGET).unwrap();
            self.server.drive(now, BUDGET).unwrap();
            while let Ok(n) = self.client.try_read_len(self.c, &mut sink) {
                if n == 0 {
                    break;
                }
            }
            while let Ok(n) = self.server.try_read_len(self.s, &mut sink) {
                if n == 0 {
                    break;
                }
            }
        }
    }

    pub(crate) fn regraduate_rpc(&mut self, rounds: usize) {
        let mut buf = [0u8; 64];
        let ack_wait = self
            .client
            .config
            .tcp
            .connection
            .delayed_ack_us
            .max(self.server.config.tcp.connection.delayed_ack_us)
            .saturating_add(5_000)
            .max(20_000);
        for _ in 0..rounds {
            let now = self.now;
            self.client.write_turn(self.c, b"ping", true, || now).unwrap();
            let now = self.tick(500);
            self.server.drive(now, BUDGET).unwrap();
            assert_eq!(self.server.try_read_len(self.s, &mut buf).unwrap(), 4);
            self.server.write_turn(self.s, b"pong", true, || now).unwrap();
            let now = self.tick(500);
            self.client.drive(now, BUDGET).unwrap();
            assert_eq!(self.client.try_read_len(self.c, &mut buf).unwrap(), 4);
            self.step(ack_wait);
            self.step(500);
        }
    }
}
