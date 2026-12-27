// MTU 9000 + TSO (`MockBurstIo`) integration tests matching the official 4c/9K
// r650 mlx5 server configuration (`mtu = 9000`, IPv4 + timestamps -> `MSS = 8948`,
// `max_aggregate_len = 65_535`, `max_segments = 64`, `max_wire_bytes = 72_717`,
// `local_ip_mtu = 9000`).
//
// Verifies:
// 1. Exact derived `counters.segmented` formula from `(caps, mss, tcp_hdr_len, pdu_len)`
//    for isolated 128 KiB NVMe/TCP PDUs (`131_096` B = 128 KiB + 24 B header, and
//    exact `131_072` B), sequential PDUs, and back-to-back coalesced writes
//    (`262_192` B), for both `allow_psh = true` (mlx5) and `allow_psh = false`.
// 2. Zero-copy chunk-backed GSO (`TxPart::Chunk`), one logical fast-path pipe
//    slot per GSO flight (`in_flight_segs == chunk_retx_live`, `retx_ring_live == 0`),
//    and `<= 7` segments / `<= 62_636` B payload per 9K GSO aggregate.
// 3. In-flight 9K GSO wire-segment loss -> SACK -> fast-to-cold handoff ->
//    chunk-backed retransmission -> byte-exact recovery -> pipelined cold-to-fast
//    re-graduation with live unacked 9K GSO flights (`allow_chunks`), with
//    `DropReason::FastPathRxRewind == 0` on both peers.
// 4. Deterministic GSO refusal (`TransmitError::Unsupported` and
//    `TransmitError::InvalidInput`) driving `counters.segmentation_refused` strictly
//    off zero to exact expected counts, with clean fast-path fallback to 8,948 B
//    chunk-backed jumbo scalar segments and byte-exact delivery.

mod common;

use common::Stepped;
use ntcp::{DropReason, IpMetadata};
use ntcp_io::{
    DeviceCounters, FastPathTxFlags, PacketIo, PacketLayer, RX_BURST_MAX, RxBurstSlot, RxFrame,
    TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest, TransmitError,
    TransmitRequest, TxOutcome, TxPacket, TxPart,
};
use ntcp_native::*;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io,
    net::{IpAddr, SocketAddr},
    rc::Rc,
};

const MTU_9K: u32 = 9000;
const MSS_9K_TS: usize = 8948; // 9000 - 20 (IPv4) - 20 (TCP) - 12 (RFC 7323 TS)
const TCP_HDR_LEN_TS: usize = 32;
const ETH_HDR_LEN: usize = 14;
const ETH_IPV4_LEN: usize = ETH_HDR_LEN + 20;
const MAX_FRAME_9K: usize = ETH_HDR_LEN + MTU_9K as usize; // 9014 B
const MAX_AGGREGATE_LEN_MLX5: usize = 65_535;
const MAX_SEGMENTS_MLX5: usize = 64;
const MAX_WIRE_BYTES_MLX5: usize = MAX_AGGREGATE_LEN_MLX5 + 63 * 114; // 72_717 B
const MAX_FAST_PATH_TX_PARTS: usize = 8;

/// 128 KiB NVMe/TCP-shaped PDU (`131_072` B data + 24 B NVMe/TCP header).
const NVME_TCP_PDU_LEN: usize = 128 * 1024 + 24; // 131_096 B
/// Exact 128 KiB bulk payload.
const BULK_128K_LEN: usize = 128 * 1024; // 131_072 B

const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x22];
const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;

/// Official r650 mlx5 server `tcp_segmentation` capabilities at MTU 9000.
fn r650_mlx5_tso_caps(allow_psh: bool) -> TcpSegmentationCapabilities {
    TcpSegmentationCapabilities {
        max_aggregate_len: MAX_AGGREGATE_LEN_MLX5,
        max_segments: MAX_SEGMENTS_MLX5,
        max_wire_bytes: MAX_WIRE_BYTES_MLX5,
        local_ip_mtu: MTU_9K,
        allow_psh,
        allow_cwr: false,
    }
}

/// Exact derived emission plan for a single contiguous window-unconstrained
/// write/drain of `burst_len` bytes on an Ethernet/IPv4 `FAST_PATH_OK`
/// connection (`nodelay = true`, `output_group_flush = false`, no pacing).
///
/// Mirrors `Network::drain_fast_path_tx_conn` (`crates/adapters/ntcp-native/src/fast_path.rs:10006-10078`)
/// and `Network::build` `aggregate_max_len` (`crates/adapters/ntcp-native/src/lib.rs:1308-1312`).
#[derive(Clone, Debug, Eq, PartialEq)]
struct ExpectedTxPlan {
    /// Expected `counters.segmented` increments (GSO super-segment submissions).
    gso_submissions: u64,
    /// Exact TCP payload byte length of each GSO aggregate in emission order.
    gso_payload_lens: Vec<usize>,
    /// Exact cut wire-segment count of each GSO aggregate in emission order.
    gso_segment_counts: Vec<usize>,
    /// Exact TCP payload byte length of each scalar segment in emission order.
    scalar_payload_lens: Vec<usize>,
    /// Total wire data segments emitted (sum of cut GSO segments + scalar segments).
    total_wire_segments: usize,
    /// Total logical fast-path pipe flight slots consumed (1 per GSO + 1 per scalar).
    logical_flights: usize,
    /// Maximum full segments per GSO aggregate (`min(max_gso_bytes / mss, max_gso_segs)`).
    max_gso_full_segments: usize,
    /// Maximum full-MSS payload bytes per GSO aggregate (`max_gso_full_segments * mss`).
    max_gso_payload_bytes: usize,
}

fn derive_expected_gso_plan(
    caps: TcpSegmentationCapabilities,
    mss: usize,
    tcp_header_len: usize,
    burst_len: usize,
) -> ExpectedTxPlan {
    // `lib.rs:1308-1312`: largest frame an IPv4/Ethernet aggregate fills.
    let aggregate_max_len = caps
        .max_aggregate_len
        .min(ETH_HDR_LEN + usize::from(u16::MAX));
    // `fast_path.rs:10015-10018`: payload ceiling inside IPv4 + L2 + TCP headers.
    let max_gso_bytes = aggregate_max_len
        .saturating_sub(ETH_IPV4_LEN + tcp_header_len)
        .min(usize::from(u16::MAX) - 20 - tcp_header_len);
    let ip_pkt_mss = 20 + tcp_header_len + mss;
    let frame_wire = (ETH_HDR_LEN + ip_pkt_mss).max(60);
    // `fast_path.rs:10026-10030`: segment ceiling bounded by max_segments and max_wire_bytes.
    let max_gso_segs = caps.max_segments.min(caps.max_wire_bytes / frame_wire);
    let max_gso_full_segments = (max_gso_bytes / mss).min(max_gso_segs);
    let max_gso_payload_bytes = max_gso_full_segments * mss;

    let mut gso_payload_lens = Vec::new();
    let mut gso_segment_counts = Vec::new();
    let mut scalar_payload_lens = Vec::new();
    let mut remaining = burst_len;

    while remaining > 0 {
        // `fast_path.rs:10006-10078`: GSO only considered when strictly > 1 MSS remains.
        if ip_pkt_mss <= caps.local_ip_mtu as usize && remaining > mss {
            let bounded = remaining.min(max_gso_bytes);
            let full = (bounded / mss).min(max_gso_segs);
            if full >= 1 {
                let rem_tail = bounded - full * mss;
                let tail = if full < max_gso_segs
                    && rem_tail > 0
                    && full * mss + rem_tail == remaining
                {
                    rem_tail
                } else {
                    0
                };
                let mut segs = full + usize::from(tail > 0);
                let mut total = full * mss + tail;
                let push_end = total == remaining;
                if push_end && !caps.allow_psh {
                    if segs <= 2 {
                        segs = 0;
                    } else {
                        segs -= 1;
                        total = segs * mss;
                    }
                }
                if segs >= 2 {
                    gso_payload_lens.push(total);
                    gso_segment_counts.push(segs);
                    remaining -= total;
                    continue;
                }
            }
        }

        // `fast_path.rs:10256`: single scalar segment (up to full `mss`, chunk-backed
        // whenever `seg_len > 1460` or the connection already holds live chunk flights).
        let seg_len = remaining.min(mss);
        scalar_payload_lens.push(seg_len);
        remaining -= seg_len;
    }

    let gso_submissions = gso_payload_lens.len() as u64;
    let total_wire_segments =
        gso_segment_counts.iter().sum::<usize>() + scalar_payload_lens.len();
    let logical_flights = gso_payload_lens.len() + scalar_payload_lens.len();

    ExpectedTxPlan {
        gso_submissions,
        gso_payload_lens,
        gso_segment_counts,
        scalar_payload_lens,
        total_wire_segments,
        logical_flights,
        max_gso_full_segments,
        max_gso_payload_bytes,
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum RefuseMode {
    #[default]
    None,
    Unsupported,
    InvalidInput,
}

#[derive(Clone, Debug)]
struct GsoRecord {
    payload_len: usize,
    segment_payload_len: usize,
    cut_segments: usize,
    max_cut_frame_len: usize,
    tcp_flags: u8,
    chunk_parts: usize,
    submitted: bool,
    refuse_mode: RefuseMode,
}

#[derive(Clone, Debug)]
struct ScalarRecord {
    payload_len: usize,
    tcp_flags: u8,
    chunk_parts: usize,
}

#[derive(Default)]
struct IoTrace {
    gso: RefCell<Vec<GsoRecord>>,
    scalars: RefCell<Vec<ScalarRecord>>,
    refuse_mode: Cell<RefuseMode>,
    refuse_remaining: Cell<usize>,
    tx_packet_chunk_calls: Cell<usize>,
}

impl IoTrace {
    fn new() -> Rc<Self> {
        Rc::new(Self::default())
    }

    fn arm_refusal(&self, mode: RefuseMode, count: usize) {
        self.refuse_mode.set(mode);
        self.refuse_remaining.set(count);
    }

    fn clear_refusal(&self) {
        self.refuse_mode.set(RefuseMode::None);
        self.refuse_remaining.set(0);
    }
}

fn ipv4_header_checksum_20b(hdr: &[u8; 20]) -> u16 {
    let mut sum = 0u32;
    for i in (0..20).step_by(2) {
        if i == 10 {
            continue;
        }
        sum += u32::from(u16::from_be_bytes([hdr[i], hdr[i + 1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn complete_tcp_checksum_from_pseudo_seed(tcp_segment: &mut [u8]) {
    let mut sum = 0u32;
    let (chunks, remainder) = tcp_segment.as_chunks::<2>();
    for &pair in chunks {
        sum += u32::from(u16::from_be_bytes(pair));
    }
    if let Some(&odd) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([odd, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    tcp_segment[16..18].copy_from_slice(&csum.to_be_bytes());
}

fn verify_and_finish_scalar_eth_frame(
    frame: &mut Vec<u8>,
    ipv4_offload: bool,
    tcp_offload: bool,
    mtu: u32,
) {
    assert!(
        frame.len() <= ETH_HDR_LEN + mtu as usize,
        "scalar frame {} B exceeds MTU+14 ({} B)",
        frame.len(),
        ETH_HDR_LEN + mtu as usize
    );
    if frame.len() >= 54 && frame[12..14] == [0x08, 0x00] && frame[14] == 0x45 {
        let ip_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        assert!(ETH_HDR_LEN + ip_len <= frame.len(), "truncated IPv4 frame");
        let ip_hdr: &[u8; 20] = frame[14..34].try_into().unwrap();
        let expected_ip_csum = ipv4_header_checksum_20b(ip_hdr);
        if ipv4_offload {
            frame[24..26].copy_from_slice(&expected_ip_csum.to_be_bytes());
        } else {
            let wire_ip_csum = u16::from_be_bytes([frame[24], frame[25]]);
            assert_eq!(
                wire_ip_csum, expected_ip_csum,
                "scalar frame without ipv4_checksum_offload must carry valid SW IPv4 checksum"
            );
        }
        if frame[23] == 6 {
            let tcp_end = ETH_HDR_LEN + ip_len;
            let tcp_hdr_len = usize::from(frame[34 + 12] >> 4) * 4;
            assert!(34 + tcp_hdr_len <= tcp_end);
            let addrs = IpMetadata {
                source: IpAddr::from(<[u8; 4]>::try_from(&frame[26..30]).unwrap()),
                destination: IpAddr::from(<[u8; 4]>::try_from(&frame[30..34]).unwrap()),
            };
            if tcp_offload {
                complete_tcp_checksum_from_pseudo_seed(&mut frame[34..tcp_end]);
            }
            ntcp::wire::parse(addrs, &frame[34..tcp_end])
                .expect("scalar wire frame must carry a valid TCP header and checksum");
        }
    }
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
}

/// Segment an Ethernet + IPv4 + TCP TSO aggregate into MTU-sized wire frames
/// matching Linux `tcp_gso_segment` / mlx5 hardware LSO semantics.
fn cut_eth_ipv4_tso(frame: &[u8], mss: usize, mtu: u32) -> Vec<Vec<u8>> {
    let ip = ETH_HDR_LEN;
    assert_eq!(frame[12..14], [0x08, 0x00]);
    assert_eq!(frame[ip], 0x45);
    assert_eq!(frame[ip + 10..ip + 12], [0, 0], "TSO IPv4 checksum must be 0");
    let tcp = ip + 20;
    assert_eq!(
        frame[tcp + 16..tcp + 18],
        [0, 0],
        "TSO TCP checksum must be 0"
    );
    let payload = tcp + usize::from(frame[tcp + 12] >> 4) * 4;
    let data = &frame[payload..];
    assert!(
        data.len() > mss,
        "GSO aggregate payload {} must exceed single MSS {mss}",
        data.len()
    );
    let count = data.len().div_ceil(mss);
    let base_seq = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap());
    let addrs = IpMetadata {
        source: IpAddr::from(<[u8; 4]>::try_from(&frame[ip + 12..ip + 16]).unwrap()),
        destination: IpAddr::from(<[u8; 4]>::try_from(&frame[ip + 16..ip + 20]).unwrap()),
    };
    (0..count)
        .map(|n| {
            let chunk = &data[n * mss..((n + 1) * mss).min(data.len())];
            let mut seg = frame[..payload].to_vec();
            seg.extend_from_slice(chunk);
            assert!(
                seg.len() <= ETH_HDR_LEN + mtu as usize,
                "cut GSO wire segment {} B exceeds MTU+14 ({} B)",
                seg.len(),
                ETH_HDR_LEN + mtu as usize
            );
            let ip_len = (seg.len() - ip) as u16;
            seg[ip + 2..ip + 4].copy_from_slice(&ip_len.to_be_bytes());
            seg[ip + 10..ip + 12].fill(0);
            let ip_hdr: &[u8; 20] = seg[ip..tcp].try_into().unwrap();
            let ip_csum = ipv4_header_checksum_20b(ip_hdr);
            seg[ip + 10..ip + 12].copy_from_slice(&ip_csum.to_be_bytes());
            seg[tcp + 4..tcp + 8]
                .copy_from_slice(&base_seq.wrapping_add((n * mss) as u32).to_be_bytes());
            if n + 1 != count {
                seg[tcp + 13] &= !0x09; // PSH | FIN on final cut segment only
            }
            if n != 0 {
                seg[tcp + 13] &= !0x80; // CWR on first cut segment only
            }
            seg[tcp + 16..tcp + 18].fill(0);
            let tcp_csum = ntcp::wire::checksum(addrs, &seg[tcp..]).unwrap();
            seg[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            if seg.len() < 60 {
                seg.resize(60, 0);
            }
            seg
        })
        .collect()
}

/// Burst-capable Ethernet mock backend supporting MTU 9000, zero-copy
/// `transmit_packet` TSO/GSO + jumbo scalar TX, hardware TX checksum offload,
/// and deterministic GSO refusal injection.
struct MockBurstIo {
    incoming: Queue,
    outgoing: Queue,
    active_burst: Vec<Option<Box<[u8]>>>,
    fast_tx_stage: Vec<Vec<u8>>,
    pkt_tx_stage: Vec<Vec<u8>>,
    mtu: u32,
    tso: Option<TcpSegmentationCapabilities>,
    tx_tcp_csum: bool,
    trace: Rc<IoTrace>,
}

impl MockBurstIo {
    fn new(
        incoming: &Queue,
        outgoing: &Queue,
        mtu: u32,
        tso: Option<TcpSegmentationCapabilities>,
        tx_tcp_csum: bool,
        trace: Rc<IoTrace>,
    ) -> Self {
        Self {
            incoming: incoming.clone(),
            outgoing: outgoing.clone(),
            active_burst: Vec::with_capacity(RX_BURST_MAX),
            fast_tx_stage: Vec::with_capacity(64),
            pkt_tx_stage: Vec::with_capacity(64),
            mtu,
            tso,
            tx_tcp_csum,
            trace,
        }
    }

    fn handle_gso_frame(
        &mut self,
        frame: &[u8],
        payload_len: usize,
        chunk_parts: usize,
        seg: TcpSegmentationRequest,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        let caps = self.tso.ok_or(TransmitError::Unsupported)?;
        assert!(
            frame.len() <= caps.max_aggregate_len,
            "GSO aggregate {} B exceeds max_aggregate_len {}",
            frame.len(),
            caps.max_aggregate_len
        );
        let tcp_off = ETH_HDR_LEN + usize::from(frame[ETH_HDR_LEN] & 0x0f) * 4;
        let tcp_flags = frame[tcp_off + 13];
        assert_eq!(frame[24..26], [0, 0], "GSO IPv4 checksum must be 0");
        assert_eq!(
            frame[tcp_off + 16..tcp_off + 18],
            [0, 0],
            "GSO TCP checksum must be 0"
        );

        let rem = self.trace.refuse_remaining.get();
        if rem != 0 {
            let mode = self.trace.refuse_mode.get();
            self.trace.refuse_remaining.set(rem - 1);
            if rem == 1 {
                self.trace.refuse_mode.set(RefuseMode::None);
            }
            self.trace.gso.borrow_mut().push(GsoRecord {
                payload_len,
                segment_payload_len: seg.segment_payload_len,
                cut_segments: 0,
                max_cut_frame_len: 0,
                tcp_flags,
                chunk_parts,
                submitted: false,
                refuse_mode: mode,
            });
            return match mode {
                RefuseMode::Unsupported => Err(TransmitError::Unsupported),
                RefuseMode::InvalidInput => Err(TransmitError::InvalidInput),
                RefuseMode::None => unreachable!(),
            };
        }

        let cut = cut_eth_ipv4_tso(frame, seg.segment_payload_len, self.mtu);
        let max_cut_frame_len = cut.iter().map(Vec::len).max().unwrap_or(0);
        let wire_bytes: usize = cut.iter().map(Vec::len).sum();
        assert!(
            cut.len() <= caps.max_segments,
            "GSO cut count {} exceeds max_segments {}",
            cut.len(),
            caps.max_segments
        );
        assert!(
            wire_bytes <= caps.max_wire_bytes,
            "GSO emitted wire bytes {wire_bytes} exceeds max_wire_bytes {}",
            caps.max_wire_bytes
        );

        self.trace.gso.borrow_mut().push(GsoRecord {
            payload_len,
            segment_payload_len: seg.segment_payload_len,
            cut_segments: cut.len(),
            max_cut_frame_len,
            tcp_flags,
            chunk_parts,
            submitted: true,
            refuse_mode: RefuseMode::None,
        });

        for s in cut {
            self.pkt_tx_stage.push(s);
        }
        Ok(TxOutcome::Submitted)
    }
}

impl PacketIo for MockBurstIo {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }

    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        Ok(Some(self.mtu))
    }

    fn max_packet_len(&self) -> Option<usize> {
        Some(MAX_AGGREGATE_LEN_MLX5)
    }

    fn tcp_checksum_offload(&self) -> bool {
        self.tx_tcp_csum
    }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        self.tso
    }

    fn device_counters(&self) -> io::Result<DeviceCounters> {
        // Mirrors upcoming `PacketIo::device_counters` default (`Err(Unsupported)`):
        // all assertions read `Network::stack_counters()` and never touch device counters.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mock burst backend exposes no hardware device counters",
        ))
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
            return Ok(None);
        };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let mut frame = packet.to_vec();
        verify_and_finish_scalar_eth_frame(&mut frame, false, false, self.mtu);
        self.outgoing.borrow_mut().push_back(frame);
        Ok(TxOutcome::Submitted)
    }

    fn transmit_segmented(
        &mut self,
        packet: &[u8],
        request: TcpSegmentationRequest,
    ) -> core::result::Result<TxOutcome, TcpSegmentationError> {
        let tcp_off = ETH_HDR_LEN + usize::from(packet[ETH_HDR_LEN] & 0x0f) * 4;
        let payload_off = tcp_off + usize::from(packet[tcp_off + 12] >> 4) * 4;
        let payload_len = packet.len() - payload_off;
        match self.handle_gso_frame(packet, payload_len, 0, request) {
            Ok(outcome) => {
                let mut out = self.outgoing.borrow_mut();
                for f in self.pkt_tx_stage.drain(..) {
                    out.push_back(f);
                }
                Ok(outcome)
            }
            Err(TransmitError::Unsupported) => Err(TcpSegmentationError::Unsupported),
            Err(TransmitError::InvalidInput) => Err(TcpSegmentationError::InvalidInput),
            Err(TransmitError::Other(e)) => Err(TcpSegmentationError::Other(e)),
        }
    }

    fn transmit_packet(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        assert!(
            self.fast_tx_stage.is_empty(),
            "staged scalar frames must be flushed before io.transmit_packet"
        );
        assert!(
            packet.payload.len() <= MAX_FAST_PATH_TX_PARTS,
            "transmit_packet SGE count {} exceeds MAX_FAST_PATH_TX_PARTS ({MAX_FAST_PATH_TX_PARTS})",
            packet.payload.len()
        );

        let mut payload_len = 0usize;
        let mut chunk_parts = 0usize;
        for part in packet.payload {
            payload_len += part.bytes().len();
            if matches!(part, TxPart::Chunk(_)) {
                chunk_parts += 1;
            }
        }
        if chunk_parts != 0 {
            self.trace
                .tx_packet_chunk_calls
                .set(self.trace.tx_packet_chunk_calls.get() + 1);
        }

        let mut frame = Vec::with_capacity(packet.header.len() + payload_len);
        frame.extend_from_slice(packet.header);
        for part in packet.payload {
            frame.extend_from_slice(part.bytes());
        }

        if let Some(seg) = request.segmentation {
            // Real mlx5 / DPDK contract: checksum offload flags must both be false on TSO.
            assert!(
                !request.ipv4_checksum_offload && !request.tcp_checksum_offload,
                "GSO transmit_packet must have ipv4_checksum_offload=false and tcp_checksum_offload=false"
            );
            return self.handle_gso_frame(&frame, payload_len, chunk_parts, seg);
        }

        assert!(
            !request.ipv4_checksum_offload,
            "scalar transmit_packet carries SW IPv4 header checksum"
        );
        let tcp_off = ETH_HDR_LEN + usize::from(frame[ETH_HDR_LEN] & 0x0f) * 4;
        let tcp_flags = if frame.len() > tcp_off + 13 {
            frame[tcp_off + 13]
        } else {
            0
        };
        let actual_payload = if frame.len() >= 54 && frame[12..14] == [0x08, 0x00] && frame[23] == 6
        {
            let ip_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
            let tcp_hdr_len = usize::from(frame[tcp_off + 12] >> 4) * 4;
            ip_len.saturating_sub(20 + tcp_hdr_len)
        } else {
            payload_len
        };
        verify_and_finish_scalar_eth_frame(
            &mut frame,
            false,
            request.tcp_checksum_offload,
            self.mtu,
        );
        if actual_payload > 0 {
            self.trace.scalars.borrow_mut().push(ScalarRecord {
                payload_len: actual_payload,
                tcp_flags,
                chunk_parts,
            });
        }
        self.pkt_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }

    fn flush_transmit(&mut self) -> io::Result<usize> {
        let mut out = self.outgoing.borrow_mut();
        for frame in self.pkt_tx_stage.drain(..) {
            out.push_back(frame);
        }
        Ok(0)
    }

    fn fast_path_burst_supported(&self) -> bool {
        true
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
        let same_v4_tcp_flow = |a: &[u8], b: &[u8]| -> bool {
            a.len() >= 54
                && b.len() >= 54
                && a[12..14] == [0x08, 0x00]
                && b[12..14] == [0x08, 0x00]
                && a[14] == 0x45
                && b[14] == 0x45
                && a[23] == 6
                && b[23] == 6
                && a[26..34] == b[26..34]
                && a[34..38] == b[34..38]
        };
        let first = &incoming[0];
        if !same_v4_tcp_flow(first, &incoming[1]) {
            return Some(1);
        }
        let mut run = 2usize;
        while run < avail && same_v4_tcp_flow(first, &incoming[run]) {
            run += 1;
        }
        Some(run)
    }

    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.active_burst.clear();
        let cap = out.len().min(RX_BURST_MAX);
        let mut n = 0;
        while n < cap {
            let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
                break;
            };
            let boxed = pkt.into_boxed_slice();
            out[n] = RxBurstSlot {
                data: boxed.as_ptr(),
                len: boxed.len() as u16,
                l3_good: true,
                l4_good: true,
                slot_token: n as u32,
                rss_hash: 0,
                fdir_mark: 0,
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
        let Some(slot) = self.active_burst.get_mut(slot_token as usize) else {
            return Ok(None);
        };
        let Some(bytes) = slot.take() else {
            return Ok(None);
        };
        Ok(Some(RxFrame::copy_from_slice(&bytes)))
    }

    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        if flags.tcp_checksum_offload && !self.tx_tcp_csum {
            return Err(TransmitError::Unsupported);
        }
        let mut frame = Vec::with_capacity((header.len() + payload.len()).max(60));
        frame.extend_from_slice(header);
        frame.extend_from_slice(payload);
        verify_and_finish_scalar_eth_frame(
            &mut frame,
            flags.ipv4_checksum_offload,
            flags.tcp_checksum_offload,
            self.mtu,
        );
        self.fast_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }

    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        let mut out = self.outgoing.borrow_mut();
        for frame in self.fast_tx_stage.drain(..) {
            out.push_back(frame);
        }
        Ok(0)
    }
}

struct JumboPair {
    client: Network<MockBurstIo>,
    server: Network<MockBurstIo>,
    c: ConnId,
    s: ConnId,
    server_trace: Rc<IoTrace>,
    to_client: Queue,
    to_server: Queue,
    now: u64,
}

impl JumboPair {
    fn new(server_tso: TcpSegmentationCapabilities, port: u16) -> Self {
        let to_server: Queue = Rc::new(RefCell::new(VecDeque::with_capacity(256)));
        let to_client: Queue = Rc::new(RefCell::new(VecDeque::with_capacity(256)));
        let client_trace = IoTrace::new();
        let server_trace = IoTrace::new();

        let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(ip), MTU_9K, 256 << 20);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.max_buffer_bytes = 64 * 1024 * 1024;
            cfg.tcp.connection.send_capacity = 2 * 1024 * 1024;
            cfg.tcp.connection.send_capacity_max = 4 * 1024 * 1024;
            cfg.tcp.connection.receive_capacity = 2 * 1024 * 1024;
            cfg.tcp.connection.receive_capacity_max = 4 * 1024 * 1024;
            cfg.tcp.connection.timestamps = true;
            cfg.tcp.connection.sack = true;
            cfg.tcp.connection.rack = true;
            cfg.tcp.connection.tlp = true;
            cfg.tcp.connection.nagle = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Fixed(peer_mac),
            };
            cfg
        };

        let client_io = MockBurstIo::new(
            &to_client,
            &to_server,
            MTU_9K,
            None,
            true,
            client_trace,
        );
        let server_io = MockBurstIo::new(
            &to_server,
            &to_client,
            MTU_9K,
            Some(server_tso),
            true,
            server_trace.clone(),
        );

        let mut client = Network::new(
            make_cfg([10, 90, 0, 1], CLIENT_MAC, SERVER_MAC),
            client_io,
            [31; 32],
            0,
        )
        .unwrap();
        let mut server = Network::new(
            make_cfg([10, 90, 0, 2], SERVER_MAC, CLIENT_MAC),
            server_io,
            [32; 32],
            0,
        )
        .unwrap();

        assert!(client.fast_path_supported());
        assert!(server.fast_path_supported());

        let listener = server.listen(port, 8).unwrap();
        let c = client
            .connect(SocketAddr::from(([10, 90, 0, 2], port)))
            .unwrap();
        let mut now = 0u64;
        let s = loop {
            now += 1_000;
            client.drive_step(now, BUDGET);
            server.drive_step(now, BUDGET);
            if let Ok(s) = server.accept(listener) {
                break s;
            }
            assert!(now < 1_000_000, "MTU 9000 handshake did not complete");
        };
        now += 1_000;
        client.drive_step(now, BUDGET);
        server.drive_step(now, BUDGET);

        assert_eq!(
            server.transport_info(s).unwrap().mss as usize,
            MSS_9K_TS,
            "MTU 9000 + IPv4 + 12 B TCP timestamps must negotiate MSS = 8948"
        );
        assert_eq!(client.transport_info(c).unwrap().mss as usize, MSS_9K_TS);
        assert!(
            server.fast_path_stats().graduations >= 1,
            "server must graduate onto fast path after handshake"
        );
        assert!(
            server.connection_fast_path_state(s).unwrap().fast_ok,
            "server connection must be FAST_PATH_OK"
        );

        Self {
            client,
            server,
            c,
            s,
            server_trace,
            to_client,
            to_server,
            now,
        }
    }

    /// Organically ramp server `cwnd` past `target_cwnd` in slow start with
    /// constant simulated RTT so subsequent 128 KiB / 256 KiB bursts are never
    /// cwnd- or rwnd-clipped, then drain all in-flight bytes to idle.
    fn warm_cwnd_above(&mut self, target_cwnd: u32) {
        let mut scratch = vec![0u8; 65_536];
        let mut round = 0usize;
        while self.server.transport_info(self.s).unwrap().cwnd < target_cwnd {
            // Stream a large continuous write (>= 2 * target_cwnd) so the sender
            // stays cwnd-limited long enough for slow-start cwnd growth rather than
            // becoming application-limited at 64 KiB.
            let len = (target_cwnd as usize * 2).max(512 * 1024);
            let chunk = make_pattern(len, 0x1000_0000 + round * len);
            let got = self.deliver_written_and_read(&chunk);
            assert_eq!(got, chunk);
            round += 1;
            assert!(
                round < 16,
                "cwnd failed to reach {target_cwnd} (stuck at {})",
                self.server.transport_info(self.s).unwrap().cwnd
            );
        }
        // Drain any remaining delayed ACK / read buffers cleanly.
        for _ in 0..4 {
            self.now += 500;
            self.client.drive_step(self.now, BUDGET);
            self.server.drive_step(self.now, BUDGET);
            while matches!(self.client.try_read_len(self.c, &mut scratch), Ok(n) if n > 0) {}
        }
        assert_eq!(self.server.transport_info(self.s).unwrap().unacked, 0);
        assert!(self.server.connection_fast_path_state(self.s).unwrap().fast_ok);
        assert!(
            self.server.transport_info(self.s).unwrap().cwnd >= target_cwnd,
            "warmed cwnd must meet target"
        );
    }

    /// Write `data`, push, drive both peers until all bytes are read by client
    /// and ACKed at server, and return the client's received bytes.
    fn deliver_written_and_read(&mut self, data: &[u8]) -> Vec<u8> {
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(data.len());
        let mut buf = vec![0u8; 65_536];
        for _ in 0..400 {
            while sent < data.len() {
                match self
                    .server
                    .try_write(self.s, &data[sent..], WriteOptions::default())
                {
                    Ok(r) if r.accepted > 0 => sent += r.accepted,
                    Ok(_) | Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                    Err(e) => panic!("server try_write failed: {e:?}"),
                }
            }
            let _ = self.server.push(self.s, self.now);
            self.server.drive_step(self.now, BUDGET);
            self.client.drive_step(self.now, BUDGET);
            while let Ok(n) = self.client.try_read_len(self.c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if sent == data.len()
                && got.len() == data.len()
                && self.server.transport_info(self.s).unwrap().unacked == 0
            {
                return got;
            }
            self.now += 500;
        }
        panic!(
            "transfer did not finish: sent={sent}/{}, got={}/{}, unacked={}",
            data.len(),
            got.len(),
            data.len(),
            self.server.transport_info(self.s).unwrap().unacked
        );
    }

    /// Complete delivery of bytes already written and pushed on the server.
    fn drain_in_flight_to_client(&mut self, expected_len: usize) -> Vec<u8> {
        let mut got = Vec::with_capacity(expected_len);
        let mut buf = vec![0u8; 65_536];
        for _ in 0..400 {
            self.now += 500;
            self.client.drive_step(self.now, BUDGET);
            while let Ok(n) = self.client.try_read_len(self.c, &mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            self.server.drive_step(self.now, BUDGET);
            if got.len() == expected_len
                && self.server.transport_info(self.s).unwrap().unacked == 0
            {
                return got;
            }
        }
        panic!(
            "in-flight drain stalled: got={}/{expected_len}, unacked={}",
            got.len(),
            self.server.transport_info(self.s).unwrap().unacked
        );
    }

    fn assert_no_rx_rewind(&self, context: &str) {
        assert_eq!(
            self.server.stack_counters().drops[DropReason::FastPathRxRewind],
            0,
            "{context}: server recorded FastPathRxRewind"
        );
        assert_eq!(
            self.client.stack_counters().drops[DropReason::FastPathRxRewind],
            0,
            "{context}: client recorded FastPathRxRewind"
        );
    }
}

fn make_pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let x = i.wrapping_add(seed);
            ((x.wrapping_mul(37) ^ (x >> 8).wrapping_mul(19) ^ 0x5A) & 0xff) as u8
        })
        .collect()
}

// -----------------------------------------------------------------------------
// Test 1: Exact derived `counters.segmented` formula + remainder handling +
//         one-pipe-slot-per-GSO-flight + zero `FastPathRetxRing` at MTU 9000.
// -----------------------------------------------------------------------------
#[test]
fn mtu_9000_tso_exact_segmented_derivation_and_pipe_slots() {
    for (idx, allow_psh) in [true, false].into_iter().enumerate() {
        let caps = r650_mlx5_tso_caps(allow_psh);
        let label = format!("allow_psh={allow_psh}");
        let mut pair = JumboPair::new(caps, 7900 + idx as u16);
        pair.warm_cwnd_above(512 * 1024);

        // --- Subcase 1: Isolated 128 KiB NVMe/TCP PDU (131,096 B = 128 KiB + 24 B) ---
        // At MSS=8948, max_aggregate_len=65535, 131,096 = 62,636 + 62,636 + 5,824 (7 + 7 + 1).
        // The 1-segment 5,824 B remainder (<= 8948 B MSS) exits scalar (not GSO), so an
        // isolated 131,096 B PDU emits EXACTLY 2 GSO submissions + 1 chunk-backed scalar!
        let plan_nvme = derive_expected_gso_plan(caps, MSS_9K_TS, TCP_HDR_LEN_TS, NVME_TCP_PDU_LEN);
        assert_eq!(plan_nvme.max_gso_full_segments, 7, "{label}");
        assert_eq!(plan_nvme.max_gso_payload_bytes, 62_636, "{label}");
        assert_eq!(plan_nvme.gso_submissions, 2, "{label}");
        assert_eq!(plan_nvme.gso_payload_lens, vec![62_636, 62_636], "{label}");
        assert_eq!(plan_nvme.gso_segment_counts, vec![7, 7], "{label}");
        assert_eq!(plan_nvme.scalar_payload_lens, vec![5_824], "{label}");
        assert_eq!(plan_nvme.total_wire_segments, 15, "{label}");
        assert_eq!(plan_nvme.logical_flights, 3, "{label}");

        let pdu_nvme = make_pattern(NVME_TCP_PDU_LEN, 1);
        let seg_before = pair.server.stack_counters().segmented;
        let gso_idx = pair.server_trace.gso.borrow().len();
        let scalar_idx = pair.server_trace.scalars.borrow().len();
        let chunk_calls_before = pair.server_trace.tx_packet_chunk_calls.get();
        let fb_before = pair.server.fast_path_stats().total_tx_core_fallbacks();

        let receipt = pair
            .server
            .try_write(pair.s, &pdu_nvme, WriteOptions::default())
            .unwrap();
        assert_eq!(receipt.accepted, NVME_TCP_PDU_LEN, "{label}");
        pair.server.push_step(pair.s, pair.now);

        // Inspect live in-flight fast-path pipe state BEFORE client ACKs:
        // 15 wire segments occupy ONLY 3 logical pipe flights (2 GSO + 1 scalar)
        // in `ChunkRetxTable` and 0 slots in `FastPathRetxRing`!
        let mid_conn = pair.server.connection_fast_path_state(pair.s).unwrap();
        let mid_fp = pair.server.fast_path_stats();
        assert!(mid_conn.fast_ok, "{label}: must stay FAST_PATH_OK");
        assert_eq!(
            usize::from(mid_conn.in_flight_segs),
            plan_nvme.logical_flights,
            "{label}: 15 wire segments must occupy exactly 3 logical pipe slots (1 per GSO + 1 scalar)"
        );
        assert_eq!(mid_conn.flight_bytes as usize, NVME_TCP_PDU_LEN, "{label}");
        assert_eq!(
            mid_fp.chunk_retx_live as usize,
            plan_nvme.logical_flights,
            "{label}: all 3 jumbo/GSO flights must live in ChunkRetxTable"
        );
        assert_eq!(
            mid_fp.retx_ring_live, 0,
            "{label}: MTU 9000 GSO + jumbo scalar must consume 0 FastPathRetxRing slots"
        );
        assert_eq!(
            pair.to_client.borrow().len(),
            plan_nvme.total_wire_segments,
            "{label}: wire queue must hold all 15 cut+scalar frames"
        );

        let received = pair.drain_in_flight_to_client(NVME_TCP_PDU_LEN);
        assert_eq!(received, pdu_nvme, "{label}: byte-exact 131,096 B delivery");

        let counters = pair.server.stack_counters();
        let seg_delta = counters.segmented - seg_before;
        assert!(seg_delta > 0, "{label}: counters.segmented must be > 0");
        assert_eq!(
            seg_delta, plan_nvme.gso_submissions,
            "{label}: exact counters.segmented for isolated 131,096 B PDU"
        );
        assert_eq!(counters.segmentation_refused, 0, "{label}");

        let new_gso: Vec<_> = pair.server_trace.gso.borrow()[gso_idx..].to_vec();
        let new_scalars: Vec<_> = pair.server_trace.scalars.borrow()[scalar_idx..].to_vec();
        assert_eq!(new_gso.len(), plan_nvme.gso_submissions as usize, "{label}");
        for (i, g) in new_gso.iter().enumerate() {
            assert!(g.submitted, "{label} gso[{i}]");
            assert_eq!(g.segment_payload_len, MSS_9K_TS, "{label} gso[{i}] mss");
            assert!(g.cut_segments <= plan_nvme.max_gso_full_segments, "{label} gso[{i}]");
            assert!(g.payload_len <= plan_nvme.max_gso_payload_bytes, "{label} gso[{i}]");
            assert_eq!(g.payload_len, plan_nvme.gso_payload_lens[i], "{label} gso[{i}]");
            assert_eq!(g.cut_segments, plan_nvme.gso_segment_counts[i], "{label} gso[{i}]");
            assert!(g.max_cut_frame_len <= MAX_FRAME_9K, "{label} gso[{i}]");
            assert_eq!(g.tcp_flags, 0x10, "{label} gso[{i}] intermediate GSO carries ACK only");
            assert!(g.chunk_parts >= 1, "{label} gso[{i}] must use zero-copy TxPart::Chunk");
        }
        let scalar_lens: Vec<usize> = new_scalars.iter().map(|s| s.payload_len).collect();
        assert_eq!(scalar_lens, plan_nvme.scalar_payload_lens, "{label}: exact 5,824 B scalar tail");
        assert_eq!(new_scalars[0].tcp_flags, 0x18, "{label}: final 5,824 B scalar carries PSH|ACK");
        assert!(new_scalars.iter().all(|s| s.chunk_parts >= 1), "{label}: jumbo scalar uses chunks");
        assert_eq!(
            pair.server_trace.tx_packet_chunk_calls.get() - chunk_calls_before,
            plan_nvme.logical_flights,
            "{label}: every submission (2 GSO + 1 jumbo scalar) must be chunk-backed"
        );
        assert_eq!(pair.server.fast_path_stats().total_tx_core_fallbacks(), fb_before, "{label}");
        assert_eq!(pair.server.fast_path_stats().chunk_retx_live, 0, "{label}");

        // --- Subcase 2: Isolated exact 128 KiB PDU (131,072 B = 62,636 + 62,636 + 5,800) ---
        let plan_128k = derive_expected_gso_plan(caps, MSS_9K_TS, TCP_HDR_LEN_TS, BULK_128K_LEN);
        assert_eq!(plan_128k.gso_submissions, 2, "{label}");
        assert_eq!(plan_128k.scalar_payload_lens, vec![5_800], "{label}");
        let seg_before = pair.server.stack_counters().segmented;
        let scalar_idx = pair.server_trace.scalars.borrow().len();
        let pdu_128k = make_pattern(BULK_128K_LEN, 2);
        assert_eq!(pair.deliver_written_and_read(&pdu_128k), pdu_128k, "{label}");
        assert_eq!(
            pair.server.stack_counters().segmented - seg_before,
            plan_128k.gso_submissions,
            "{label}: exact counters.segmented for isolated 131,072 B PDU"
        );
        let scalar_lens_128k: Vec<usize> = pair.server_trace.scalars.borrow()[scalar_idx..]
            .iter()
            .map(|s| s.payload_len)
            .collect();
        assert_eq!(scalar_lens_128k, plan_128k.scalar_payload_lens, "{label}");

        // --- Subcase 3: 4 sequential isolated 131,096 B PDUs (PDU-by-PDU write+push) ---
        let seg_before = pair.server.stack_counters().segmented;
        for pdu_num in 0..4usize {
            let pdu = make_pattern(NVME_TCP_PDU_LEN, 100 + pdu_num);
            assert_eq!(pair.deliver_written_and_read(&pdu), pdu, "{label} pdu={pdu_num}");
        }
        assert_eq!(
            pair.server.stack_counters().segmented - seg_before,
            4 * plan_nvme.gso_submissions,
            "{label}: 4 isolated 131,096 B PDUs must emit exactly 8 GSO submissions"
        );

        // --- Subcase 4: 2 back-to-back coalesced 131,096 B PDUs (262,192 B queued before push) ---
        // 262,192 = 4 * 62,636 + 11,648 (where 11,648 = 8,948 + 2,700 = 2 segments > 1 MSS!).
        // - With `allow_psh = true` (mlx5): the 2-segment pushed remainder joins a 5th GSO
        //   aggregate -> exact `segmented == 5`, 0 scalars, 5 logical pipe slots for 30 wire segs.
        // - With `allow_psh = false`: the final 2-segment pushed remainder falls back to 2 scalars
        //   (`8,948 + 2,700`) -> exact `segmented == 4`, 2 scalars, 6 logical pipe slots.
        let plan_2x =
            derive_expected_gso_plan(caps, MSS_9K_TS, TCP_HDR_LEN_TS, 2 * NVME_TCP_PDU_LEN);
        if allow_psh {
            assert_eq!(plan_2x.gso_submissions, 5, "{label}");
            assert_eq!(
                plan_2x.gso_payload_lens,
                vec![62_636, 62_636, 62_636, 62_636, 11_648],
                "{label}"
            );
            assert_eq!(plan_2x.gso_segment_counts, vec![7, 7, 7, 7, 2], "{label}");
            assert!(plan_2x.scalar_payload_lens.is_empty(), "{label}");
            assert_eq!(plan_2x.logical_flights, 5, "{label}");
        } else {
            assert_eq!(plan_2x.gso_submissions, 4, "{label}");
            assert_eq!(
                plan_2x.gso_payload_lens,
                vec![62_636, 62_636, 62_636, 62_636],
                "{label}"
            );
            assert_eq!(plan_2x.gso_segment_counts, vec![7, 7, 7, 7], "{label}");
            assert_eq!(plan_2x.scalar_payload_lens, vec![8_948, 2_700], "{label}");
            assert_eq!(plan_2x.logical_flights, 6, "{label}");
        }
        assert_eq!(plan_2x.total_wire_segments, 30, "{label}");

        let pdu_a = make_pattern(NVME_TCP_PDU_LEN, 200);
        let pdu_b = make_pattern(NVME_TCP_PDU_LEN, 201);
        let mut expected_2x = Vec::with_capacity(2 * NVME_TCP_PDU_LEN);
        expected_2x.extend_from_slice(&pdu_a);
        expected_2x.extend_from_slice(&pdu_b);

        let seg_before = pair.server.stack_counters().segmented;
        let gso_idx = pair.server_trace.gso.borrow().len();
        let scalar_idx = pair.server_trace.scalars.borrow().len();

        assert_eq!(
            pair.server
                .try_write(pair.s, &pdu_a, WriteOptions::default())
                .unwrap()
                .accepted,
            NVME_TCP_PDU_LEN
        );
        assert_eq!(
            pair.server
                .try_write(pair.s, &pdu_b, WriteOptions::default())
                .unwrap()
                .accepted,
            NVME_TCP_PDU_LEN
        );
        pair.server.push_step(pair.s, pair.now);

        let mid_conn = pair.server.connection_fast_path_state(pair.s).unwrap();
        let mid_fp = pair.server.fast_path_stats();
        assert!(mid_conn.fast_ok, "{label}");
        assert_eq!(usize::from(mid_conn.in_flight_segs), plan_2x.logical_flights, "{label}");
        assert_eq!(mid_conn.flight_bytes as usize, 2 * NVME_TCP_PDU_LEN, "{label}");
        assert_eq!(mid_fp.chunk_retx_live as usize, plan_2x.logical_flights, "{label}");
        assert_eq!(mid_fp.retx_ring_live, 0, "{label}");
        assert_eq!(pair.to_client.borrow().len(), plan_2x.total_wire_segments, "{label}");

        let got_2x = pair.drain_in_flight_to_client(2 * NVME_TCP_PDU_LEN);
        assert_eq!(got_2x, expected_2x, "{label}: byte-exact 2x131,096 B delivery");

        let counters = pair.server.stack_counters();
        assert_eq!(
            counters.segmented - seg_before,
            plan_2x.gso_submissions,
            "{label}: exact counters.segmented for 2 coalesced 131,096 B PDUs"
        );
        assert_eq!(counters.segmentation_refused, 0, "{label}");

        let gso_2x_records = &pair.server_trace.gso.borrow()[gso_idx..];
        let gso_2x: Vec<usize> = gso_2x_records.iter().map(|g| g.payload_len).collect();
        let gso_2x_segs: Vec<usize> = gso_2x_records.iter().map(|g| g.cut_segments).collect();
        let scalar_2x_records = &pair.server_trace.scalars.borrow()[scalar_idx..];
        let scalar_2x: Vec<usize> = scalar_2x_records.iter().map(|s| s.payload_len).collect();
        assert_eq!(gso_2x, plan_2x.gso_payload_lens, "{label}");
        assert_eq!(gso_2x_segs, plan_2x.gso_segment_counts, "{label}");
        assert_eq!(scalar_2x, plan_2x.scalar_payload_lens, "{label}");
        if allow_psh {
            assert_eq!(
                gso_2x_records.last().unwrap().tcp_flags,
                0x18,
                "{label}: final 2-segment GSO carries PSH|ACK when allow_psh=true"
            );
            assert!(gso_2x_records[..4].iter().all(|g| g.tcp_flags == 0x10));
        } else {
            assert!(gso_2x_records.iter().all(|g| g.tcp_flags == 0x10));
            assert_eq!(scalar_2x_records[0].tcp_flags, 0x10);
            assert_eq!(scalar_2x_records[1].tcp_flags, 0x18);
        }

        pair.assert_no_rx_rewind(&label);
    }
}

// -----------------------------------------------------------------------------
// Test 2: Chunk-backed retransmit (`allow_chunks`) + fast-to-cold handoff on
//         9K GSO wire-segment loss + pipelined cold-to-fast re-graduation with
//         live unacked 9K GSO flights + `FastPathRxRewind == 0`.
// -----------------------------------------------------------------------------
#[test]
fn mtu_9000_tso_chunk_retx_loss_cold_handoff_sack_recovery_and_regraduation() {
    let caps = r650_mlx5_tso_caps(true);
    let plan_nvme = derive_expected_gso_plan(caps, MSS_9K_TS, TCP_HDR_LEN_TS, NVME_TCP_PDU_LEN);
    let mut pair = JumboPair::new(caps, 7910);
    pair.warm_cwnd_above(512 * 1024);

    // --- Phase A: Drop one interior 8,948 B wire segment from an in-flight 9K GSO flight ---
    let pdu_loss = make_pattern(NVME_TCP_PDU_LEN, 300);
    let seg_before = pair.server.stack_counters().segmented;
    let retx_before = pair.server.stack_counters().retransmitted_segments;
    let sack_before = pair.server.stack_counters().sack_recoveries;
    let grads_before = pair.server.fast_path_stats().graduations;
    let exits_before = pair.server.fast_path_stats().total_exits();

    assert_eq!(
        pair.server
            .try_write(pair.s, &pdu_loss, WriteOptions::default())
            .unwrap()
            .accepted,
        NVME_TCP_PDU_LEN
    );
    pair.server.push_step(pair.s, pair.now);

    // Confirm chunk-backed 9K GSO flight is live in `ChunkRetxTable` (1 slot per GSO).
    let pre_loss_conn = pair.server.connection_fast_path_state(pair.s).unwrap();
    let pre_loss_fp = pair.server.fast_path_stats();
    assert!(pre_loss_conn.fast_ok);
    assert_eq!(usize::from(pre_loss_conn.in_flight_segs), plan_nvme.logical_flights);
    assert_eq!(pre_loss_fp.chunk_retx_live as usize, plan_nvme.logical_flights);
    assert_eq!(pre_loss_fp.retx_ring_live, 0);
    assert_eq!(
        pair.server.stack_counters().segmented - seg_before,
        plan_nvme.gso_submissions
    );
    assert_eq!(pair.to_client.borrow().len(), plan_nvme.total_wire_segments);

    // Drop wire segment #3 (an interior 8,948 B cut from GSO aggregate #1) on the mock wire.
    let wire_frames: Vec<Vec<u8>> = pair.to_client.borrow_mut().drain(..).collect();
    assert_eq!(wire_frames.len(), 15);
    assert_eq!(
        wire_frames[3].len(),
        MAX_FRAME_9K,
        "dropped segment #3 must be a full 9,014 B Ethernet frame (8,948 B TCP payload)"
    );
    for (i, frame) in wire_frames.into_iter().enumerate() {
        if i != 3 {
            pair.to_client.borrow_mut().push_back(frame);
        }
    }

    // Drive client + server until SACK triggers fast-to-cold handoff, chunk-backed
    // retransmission completes, and the full 131,096 B PDU is delivered byte-exact.
    let mut got = Vec::with_capacity(NVME_TCP_PDU_LEN);
    let mut buf = vec![0u8; 65_536];
    let mut saw_sacked = false;
    let mut saw_demoted_cold = false;
    for _ in 0..400 {
        pair.now += 1_000;
        pair.client.drive_step(pair.now, BUDGET);
        while let Ok(n) = pair.client.try_read_len(pair.c, &mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        pair.server.drive_step(pair.now, BUDGET);
        if pair.server.transport_info(pair.s).unwrap().sacked > 0 {
            saw_sacked = true;
        }
        if !pair.server.connection_fast_path_state(pair.s).unwrap().fast_ok {
            saw_demoted_cold = true;
        }
        if got.len() == NVME_TCP_PDU_LEN
            && pair.server.transport_info(pair.s).unwrap().unacked == 0
        {
            break;
        }
    }

    assert_eq!(got, pdu_loss, "131,096 B payload after 9K GSO segment loss must be byte-exact");
    assert!(saw_sacked, "dropping interior 9K GSO segment must trigger SACK scoreboard");
    assert!(saw_demoted_cold, "SACK recovery must demote server from fast path to cold");
    let post_loss_counters = pair.server.stack_counters();
    assert!(
        post_loss_counters.retransmitted_segments > retx_before,
        "chunk-backed cold handoff must retransmit lost 8,948 B segment"
    );
    assert!(
        post_loss_counters.sack_recoveries > sack_before,
        "SACK recovery counter must increment"
    );
    assert_eq!(post_loss_counters.segmentation_refused, 0);

    let post_loss_fp = pair.server.fast_path_stats();
    assert!(
        post_loss_fp.total_exits() > exits_before,
        "fast-to-cold handoff must record a fast-path exit"
    );
    assert!(
        post_loss_fp.graduations > grads_before,
        "server must re-graduate onto fast path after SACK recovery"
    );
    assert!(
        pair.server.connection_fast_path_state(pair.s).unwrap().fast_ok,
        "server must be back on FAST_PATH_OK after recovery"
    );
    assert_eq!(post_loss_fp.chunk_retx_live, 0);
    assert_eq!(post_loss_fp.retx_ring_live, 0);
    pair.assert_no_rx_rewind("phase_a_9k_gso_loss");

    // Verify post-recovery fast-path 9K GSO still forms full 7 x 8,948 B aggregates.
    let post_gso_len = plan_nvme.max_gso_payload_bytes; // 62,636 B (7 x 8,948 B)
    let plan_post = derive_expected_gso_plan(caps, MSS_9K_TS, TCP_HDR_LEN_TS, post_gso_len);
    assert_eq!(plan_post.gso_submissions, 1);
    assert_eq!(plan_post.gso_segment_counts, vec![7]);
    assert!(plan_post.scalar_payload_lens.is_empty());
    let seg_post = pair.server.stack_counters().segmented;
    let pdu_post = make_pattern(post_gso_len, 600);
    assert_eq!(pair.deliver_written_and_read(&pdu_post), pdu_post);
    assert_eq!(
        pair.server.stack_counters().segmented - seg_post,
        plan_post.gso_submissions
    );
    pair.assert_no_rx_rewind("phase_a_post_recovery_gso");
}

// -----------------------------------------------------------------------------
// Test 3: Pipelined cold->fast re-graduation with live unacked 9K GSO flights
//         (`allow_chunks == true` in `try_graduate_with_cold_flights`), moving
//         a full 131,096 B cold burst (2 GSO + 1 jumbo scalar) directly into
//         `ChunkRetxTable` without draining to idle.
// -----------------------------------------------------------------------------
#[test]
fn mtu_9000_tso_allow_chunks_live_cold_to_fast_regraduation() {
    let caps = r650_mlx5_tso_caps(true);
    let plan_nvme = derive_expected_gso_plan(caps, MSS_9K_TS, TCP_HDR_LEN_TS, NVME_TCP_PDU_LEN);
    let mut pair = JumboPair::new(caps, 7915);
    pair.warm_cwnd_above(512 * 1024);

    // Step 1: Drop frame #1 of a 262,192 B (2 x 131,096 B) burst so server demotes to
    // cold SACK recovery while keeping post-loss CUBIC `cwnd` (~0.7 * 253 KiB ~= 177 KiB)
    // comfortably above 131,096 B.
    let pdu_demote = make_pattern(2 * NVME_TCP_PDU_LEN, 400);
    assert_eq!(
        pair.server
            .try_write(pair.s, &pdu_demote, WriteOptions::default())
            .unwrap()
            .accepted,
        pdu_demote.len()
    );
    pair.server.push_step(pair.s, pair.now);
    let frames: Vec<Vec<u8>> = pair.to_client.borrow_mut().drain(..).collect();
    assert_eq!(frames.len(), 30);
    for (i, frame) in frames.into_iter().enumerate() {
        if i != 1 {
            pair.to_client.borrow_mut().push_back(frame);
        }
    }

    // Drive until client receives the retransmitted segment #1 and has all 262,192 B,
    // stopping before server consumes the final cumulative ACK.
    let mut buf = vec![0u8; 65_536];
    let mut got_demote = Vec::with_capacity(pdu_demote.len());
    for _ in 0..200 {
        pair.now += 1_000;
        pair.client.drive_step(pair.now, BUDGET);
        while let Ok(n) = pair.client.try_read_len(pair.c, &mut buf) {
            if n == 0 {
                break;
            }
            got_demote.extend_from_slice(&buf[..n]);
        }
        if got_demote.len() == pdu_demote.len() {
            break;
        }
        pair.server.drive_step(pair.now, BUDGET);
    }
    assert_eq!(got_demote, pdu_demote);
    assert!(
        !pair.server.connection_fast_path_state(pair.s).unwrap().fast_ok,
        "server must still be cold while recovery ACK is unconsumed"
    );

    // Replace pure ACK with the second half of a client 64 B request so server exits
    // recovery while the gap before it blocks graduation until the first half arrives.
    pair.to_server.borrow_mut().clear();
    let req = make_pattern(64, 450);
    pair.now += 500;
    for half in req.chunks(32) {
        pair.client
            .write_whole(pair.c, half, WriteOptions::default());
        pair.client.push_step(pair.c, pair.now);
    }
    let first_half = pair.to_server.borrow_mut().pop_front().unwrap();
    assert_eq!(pair.to_server.borrow().len(), 1);
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!(pair.server.transport_info(pair.s).unwrap().unacked, 0);
    assert!(
        pair.server.transport_info(pair.s).unwrap().cwnd as usize >= NVME_TCP_PDU_LEN,
        "post-loss CUBIC cwnd ({}) must still admit a full 131,096 B burst",
        pair.server.transport_info(pair.s).unwrap().cwnd
    );
    assert!(
        !pair.server.connection_fast_path_state(pair.s).unwrap().fast_ok,
        "out-of-order data must keep server cold"
    );

    // Step 2: While cold (half of `req` missing), send a full 131,096 B NVMe/TCP PDU on the
    // cold path and hold its 15 cut frames on `to_client` so ALL 131,096 B remain
    // live and unacked in cold RACK as 9K GSO flights (`> 1460 B`).
    let pdu_live_regrad = make_pattern(NVME_TCP_PDU_LEN, 500);
    let grads_before_live = pair.server.fast_path_stats().graduations;
    let seg_before_cold = pair.server.stack_counters().segmented;
    assert_eq!(
        pair.server
            .try_write(pair.s, &pdu_live_regrad, WriteOptions::default())
            .unwrap()
            .accepted,
        NVME_TCP_PDU_LEN
    );
    pair.now += 500;
    pair.server.push_step(pair.s, pair.now);
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!(
        pair.server.stack_counters().segmented - seg_before_cold,
        plan_nvme.gso_submissions,
        "cold 131,096 B write must emit exact 2 GSO aggregates"
    );
    assert_eq!(
        pair.server.transport_info(pair.s).unwrap().unacked as usize,
        plan_nvme.total_wire_segments,
        "all 15 wire segments (7+7+1 = 131,096 B) of cold 9K GSO flights must remain unacked before re-graduation"
    );
    assert!(
        !pair.server.connection_fast_path_state(pair.s).unwrap().fast_ok,
        "server must still be cold before the gap fills"
    );

    // Step 3: Fill the gap and drain the 64 B request via `try_read_len` while ALL 131,096 B remain
    // unacked in cold RACK -> `try_graduate_with_cold_flights` (`allow_chunks == true`)
    // MUST immediately extract the live 9K GSO flights into `ChunkRetxTable` and
    // graduate onto `FAST_PATH_OK` WITHOUT draining to idle!
    pair.to_server.borrow_mut().push_back(first_half);
    pair.server.drive_step(pair.now, BUDGET);
    let mut req_out = [0u8; 64];
    let n = pair.server.try_read_len(pair.s, &mut req_out).unwrap();
    assert_eq!(n, 64);
    assert_eq!(&req_out[..n], req.as_slice());

    let regrad_conn = pair.server.connection_fast_path_state(pair.s).unwrap();
    let regrad_fp = pair.server.fast_path_stats();
    assert!(
        regrad_conn.fast_ok,
        "allow_chunks must allow pipelined cold->fast re-graduation with live unacked 9K GSO flights"
    );
    assert!(
        regrad_fp.graduations > grads_before_live,
        "live-flight cold->fast re-graduation must increment graduations"
    );
    assert_eq!(
        regrad_conn.flight_bytes as usize, NVME_TCP_PDU_LEN,
        "all 131,096 B of unacked cold 9K flights must move intact onto fast path"
    );
    assert_eq!(
        usize::from(regrad_conn.in_flight_segs),
        plan_nvme.logical_flights,
        "extracted cold 9K flights (2 GSO + 1 jumbo scalar) must occupy 3 pipe slots"
    );
    assert_eq!(
        regrad_fp.chunk_retx_live as usize,
        plan_nvme.logical_flights,
        "all 3 extracted cold 9K flights must live in ChunkRetxTable (`allow_chunks`)"
    );
    assert_eq!(
        regrad_fp.retx_ring_live, 0,
        "extracted >1460 B cold flights must consume 0 FastPathRetxRing slots"
    );

    // Deliver the held frames to client and confirm byte-exact receipt + clean ACK retirement.
    let got_live = pair.drain_in_flight_to_client(NVME_TCP_PDU_LEN);
    assert_eq!(got_live, pdu_live_regrad);
    assert_eq!(pair.server.fast_path_stats().chunk_retx_live, 0);
    assert!(pair.server.connection_fast_path_state(pair.s).unwrap().fast_ok);

    // Step 4: Follow-up 131,096 B PDU on the re-graduated fast path emits exact 2 GSO + 1 scalar.
    let seg_post = pair.server.stack_counters().segmented;
    let pdu_post = make_pattern(NVME_TCP_PDU_LEN, 600);
    assert_eq!(pair.deliver_written_and_read(&pdu_post), pdu_post);
    assert_eq!(
        pair.server.stack_counters().segmented - seg_post,
        plan_nvme.gso_submissions
    );
    pair.assert_no_rx_rewind("allow_chunks_live_cold_to_fast_regraduation");
}

// -----------------------------------------------------------------------------
// Test 3: Drive BOTH `counters.segmented` (> 0) AND `counters.segmentation_refused`
//         (> 0) to exact derived values at MTU 9000, verifying clean fast-path
//         fallback to 8,948 B chunk-backed jumbo scalars and byte-exact delivery.
// -----------------------------------------------------------------------------
#[test]
fn mtu_9000_tso_segmentation_refused_falls_back_to_jumbo_scalar_and_recovers() {
    let caps = r650_mlx5_tso_caps(true);
    let plan_nvme = derive_expected_gso_plan(caps, MSS_9K_TS, TCP_HDR_LEN_TS, NVME_TCP_PDU_LEN);
    let expected_scalar_fallback: Vec<usize> = {
        let full = NVME_TCP_PDU_LEN / MSS_9K_TS; // 14
        let rem = NVME_TCP_PDU_LEN % MSS_9K_TS; // 5_824
        let mut v = vec![MSS_9K_TS; full];
        if rem > 0 {
            v.push(rem);
        }
        v
    };
    assert_eq!(expected_scalar_fallback.len(), 15);
    assert_eq!(expected_scalar_fallback[0], 8_948);
    assert_eq!(*expected_scalar_fallback.last().unwrap(), 5_824);

    let mut pair = JumboPair::new(caps, 7920);
    pair.warm_cwnd_above(512 * 1024);

    let warmup_segmented = pair.server.stack_counters().segmented;
    assert_eq!(pair.server.stack_counters().segmentation_refused, 0);

    // Step 1: Normal 131,096 B PDU succeeds via GSO (`segmented += 2`, `refused += 0`).
    let pdu_ok_1 = make_pattern(NVME_TCP_PDU_LEN, 700);
    assert_eq!(pair.deliver_written_and_read(&pdu_ok_1), pdu_ok_1);
    assert_eq!(
        pair.server.stack_counters().segmented,
        warmup_segmented + plan_nvme.gso_submissions
    );
    assert_eq!(pair.server.stack_counters().segmentation_refused, 0);

    // Step 2 & 3: Deterministically refuse GSO with BOTH certified rejection variants
    // (`TransmitError::Unsupported` and `TransmitError::InvalidInput`).
    // In `drain_fast_path_tx_conn` (`fast_path.rs:10240-10246`), each refused call
    // increments `counters.segmentation_refused` by EXACTLY 1, sets `gso_refused_this_call`,
    // and emits all 15 chunk-backed jumbo scalar segments (`14 x 8,948 + 5,824 B`)
    // directly on the fast path with zero cold handoff!
    let mut expected_refused_total = 0u64;
    for (idx, mode) in [RefuseMode::Unsupported, RefuseMode::InvalidInput]
        .into_iter()
        .enumerate()
    {
        let seg_before = pair.server.stack_counters().segmented;
        let refused_before = pair.server.stack_counters().segmentation_refused;
        let gso_idx = pair.server_trace.gso.borrow().len();
        let scalar_idx = pair.server_trace.scalars.borrow().len();
        let fb_before = pair.server.fast_path_stats().total_tx_core_fallbacks();

        pair.server_trace.arm_refusal(mode, 1);
        let pdu_refused = make_pattern(NVME_TCP_PDU_LEN, 710 + idx);
        assert_eq!(
            pair.server
                .try_write(pair.s, &pdu_refused, WriteOptions::default())
                .unwrap()
                .accepted,
            NVME_TCP_PDU_LEN
        );
        pair.server.push_step(pair.s, pair.now);

        // Inspect in-flight state BEFORE ACKs: 15 jumbo scalar flights in `ChunkRetxTable`,
        // 0 in `FastPathRetxRing`, still `FAST_PATH_OK`!
        let mid_conn = pair.server.connection_fast_path_state(pair.s).unwrap();
        let mid_fp = pair.server.fast_path_stats();
        assert!(mid_conn.fast_ok, "refusal {mode:?} must remain on fast path");
        assert_eq!(usize::from(mid_conn.in_flight_segs), expected_scalar_fallback.len());
        assert_eq!(mid_conn.flight_bytes as usize, NVME_TCP_PDU_LEN);
        assert_eq!(mid_fp.chunk_retx_live as usize, expected_scalar_fallback.len());
        assert_eq!(mid_fp.retx_ring_live, 0);

        let got = pair.drain_in_flight_to_client(NVME_TCP_PDU_LEN);
        assert_eq!(got, pdu_refused, "refusal {mode:?}: byte-exact 131,096 B delivery");

        expected_refused_total += 1;
        let c = pair.server.stack_counters();
        assert_eq!(c.segmented - seg_before, 0, "refusal {mode:?}: 0 GSO submitted");
        assert_eq!(
            c.segmentation_refused - refused_before,
            1,
            "refusal {mode:?}: exact +1 segmentation_refused"
        );
        assert_eq!(c.segmentation_refused, expected_refused_total);
        assert_eq!(
            pair.server.fast_path_stats().total_tx_core_fallbacks(),
            fb_before,
            "refusal {mode:?}: fast-path jumbo scalar fallback must incur 0 cold fallbacks"
        );

        let gso_attempts = &pair.server_trace.gso.borrow()[gso_idx..];
        assert_eq!(gso_attempts.len(), 1, "refusal {mode:?}: exactly 1 refused GSO attempt");
        assert!(!gso_attempts[0].submitted);
        assert_eq!(gso_attempts[0].refuse_mode, mode);
        assert_eq!(gso_attempts[0].segment_payload_len, MSS_9K_TS);

        let fallback_scalars = &pair.server_trace.scalars.borrow()[scalar_idx..];
        let fallback_lens: Vec<usize> = fallback_scalars.iter().map(|s| s.payload_len).collect();
        assert_eq!(
            fallback_lens, expected_scalar_fallback,
            "refusal {mode:?}: must fall back cleanly to 14 x 8,948 B + 5,824 B jumbo scalars"
        );
        assert!(
            fallback_scalars.iter().all(|s| s.chunk_parts >= 1),
            "refusal {mode:?}: fallback jumbo scalars must use chunk-backed TxPart::Chunk"
        );
    }

    // Step 4: Clear refusal -> subsequent 131,096 B PDU resumes GSO seamlessly.
    pair.server_trace.clear_refusal();
    let seg_before = pair.server.stack_counters().segmented;
    let pdu_ok_2 = make_pattern(NVME_TCP_PDU_LEN, 720);
    assert_eq!(pair.deliver_written_and_read(&pdu_ok_2), pdu_ok_2);

    let final_counters = pair.server.stack_counters();
    assert_eq!(
        final_counters.segmented - seg_before,
        plan_nvme.gso_submissions,
        "post-refusal 131,096 B PDU must resume exact 2 GSO submissions"
    );
    assert!(final_counters.segmented > 0);
    assert_eq!(
        final_counters.segmented,
        warmup_segmented + 2 * plan_nvme.gso_submissions
    );
    assert!(final_counters.segmentation_refused > 0);
    assert_eq!(final_counters.segmentation_refused, 2);
    assert!(pair.server.connection_fast_path_state(pair.s).unwrap().fast_ok);
    assert_eq!(pair.server.fast_path_stats().chunk_retx_live, 0);
    pair.assert_no_rx_rewind("segmentation_refused_and_recovery");
}
