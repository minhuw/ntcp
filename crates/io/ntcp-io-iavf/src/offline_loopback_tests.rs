//! Offline end-to-end tests wiring pure-Rust [`Iavf`] queues through a
//! wire-faithful software E810 / X710 VF simulator and a software PF behind
//! the Admin Queue, driving real [`ntcp_native::Network`] TCP traffic.
//!
//! The simulator reads the sender's real 16 B TX Data / TSO Context
//! descriptors and DMA buffers, checks the hardware checksum and TSO
//! preconditions (non-inverted pseudo-header seeds, zeroed IPv4 checksum,
//! `ICRC`, <= 8 data descriptors), performs the checksum / TSO work the NIC
//! would, marks `DESC_DONE` on `RS`, and writes real 32 B Flex (RXDID 22) or
//! Legacy (RXDID 1) writebacks, splitting frames larger than one RX buffer
//! across `EOF = 0` descriptor chains.

use crate::{
    DeviceGeneration, HostedQueue, Iavf, IavfConfig, IavfDevice, Port, PortConfig,
    RXDID_COMMS_OVS_1, RXDID_LEGACY_32B, RxDescriptorFormat,
    desc::{
        FlexRxWriteback, LegacyRxWriteback, RX_FLEX_FLOW_ID_INVALID, RX_FLEX_STAT0_DD,
        RX_FLEX_STAT0_EOF, RX_FLEX_STAT0_IPE, RX_FLEX_STAT0_L3L4P, RX_FLEX_STAT0_L4E,
        RX_FLEX_STAT0_RSS_VALID, RX_FLEX_TS_LOW_VALID, RX_LEGACY_ERR_IPE, RX_LEGACY_ERR_L4E,
        RX_LEGACY_FLTSTAT_RSS_HASH, RX_LEGACY_FLTSTAT_SHIFT, RX_LEGACY_PKT_LEN_SHIFT,
        RX_LEGACY_STAT_DD, RX_LEGACY_STAT_EOF, RX_LEGACY_STAT_FLM, RX_LEGACY_STAT_L3L4P, RxDesc,
        RxDescProfile, TX_CTX_CMD_TSO, TX_DESC_CMD_EOP, TX_DESC_CMD_ICRC,
        TX_DESC_CMD_IIPT_IPV4_CSUM, TX_DESC_CMD_L4T_TCP, TX_DESC_CMD_RS, TX_DESC_DTYPE_CTX,
        TX_DESC_DTYPE_DATA,
    },
    mem::{DmaRegion, HugepagePolicy, IovaAllocator},
    regs::{BarAccess, MockBar, VfrState, qrx_tail, qtx_tail},
    ring::{IavfChunkPool, RxBufPool, RxRing, TxBouncePool, TxRing},
    virtchnl::{
        DEFAULT_REQUESTED_VF_CAPS, OP_1588_PTP_GET_CAPS, OP_ADD_ETH_ADDR, OP_ADD_FDIR_FILTER,
        OP_CONFIG_IRQ_MAP, OP_CONFIG_PROMISCUOUS_MODE, OP_CONFIG_RSS_KEY, OP_CONFIG_RSS_LUT,
        OP_CONFIG_VSI_QUEUES, OP_DISABLE_QUEUES, OP_DISABLE_QUEUES_V2, OP_ENABLE_QUEUES,
        OP_GET_SUPPORTED_RXDIDS, OP_GET_VF_RESOURCES, OP_REQUEST_QUEUES,
        PF_EVENT_SEVERITY_CERTAIN_DOOM, PTP_CAP_READ_PHC, PTP_CAP_RX_TSTAMP, PfEvent, PhcRegs,
        PtpCaps, VF_LARGE_NUM_QPAIRS, VF_OFFLOAD_ADV_RSS_PF,
        mock_pf::{MockPf, MockPfConfig},
    },
};
use ntcp_io::{ClockCalibration, ClockDomain, PacketIo, TimestampUnit, TxCompletion};
use ntcp_native::{
    CallerTimebase, ConnId, EthernetNextHop, Event, Link, Network, NetworkConfig, ReadOutcome,
    WorkBudget, WriteOptions,
};
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};

const NANOS: u64 = 1_000_000_000;
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0xE8, 0x10, 0x02];
const POLICY: HugepagePolicy = HugepagePolicy::RegularOnly;

// ===========================================================================
// Internet checksum helpers
// ===========================================================================

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn ones_sum(data: &[u8], mut sum: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for p in pairs {
        sum += u32::from(u16::from_be_bytes(*p));
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn is_ipv4_tcp(f: &[u8]) -> bool {
    f.len() >= 54 && f[12..14] == [0x08, 0x00] && (f[14] >> 4) == 4 && f[23] == 6
}

fn ihl(f: &[u8]) -> usize {
    usize::from(f[14] & 0x0f) * 4
}

fn ip_total(f: &[u8]) -> usize {
    usize::from(be16(f, 16))
}

/// Non-inverted IPv4 TCP pseudo-header sum for `tcp_len` bytes.
fn pseudo(f: &[u8], tcp_len: usize) -> u16 {
    fold(ones_sum(&f[26..34], 0) + 6 + tcp_len as u32)
}

fn ipv4_csum_ok(f: &[u8]) -> bool {
    fold(ones_sum(&f[14..14 + ihl(f)], 0)) == 0xffff
}

fn tcp_csum_ok(f: &[u8]) -> bool {
    let tcp_off = 14 + ihl(f);
    let end = 14 + ip_total(f);
    let tcp_len = end - tcp_off;
    fold(ones_sum(&f[tcp_off..end], u32::from(pseudo(f, tcp_len)))) == 0xffff
}

fn fill_ipv4_csum(f: &mut [u8]) {
    f[24] = 0;
    f[25] = 0;
    let c = !fold(ones_sum(&f[14..14 + ihl(f)], 0));
    f[24..26].copy_from_slice(&c.to_be_bytes());
}

fn flow_hash(f: &[u8]) -> u32 {
    f[26..38].iter().fold(0x811c_9dc5u32, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

fn e810_pf_cfg() -> MockPfConfig {
    let mut c = MockPfConfig::e810();
    c.vf_cap_flags = DEFAULT_REQUESTED_VF_CAPS | VF_OFFLOAD_ADV_RSS_PF;
    c.max_queue_pairs = 4;
    c.max_vectors = 5;
    c.vsi_id = 9;
    c.mac = SERVER_MAC;
    c.phc_step = 1_000_000;
    c.stats.rx_discards = 17;
    c.hena_caps = u64::MAX;
    c.ptp_caps = PtpCaps {
        phc_regs: PhcRegs::default(),
        caps: PTP_CAP_RX_TSTAMP | PTP_CAP_READ_PHC,
        max_adj: 0,
        tx_tstamp_idx: 0,
        n_ext_ts: 0,
        n_per_out: 0,
        n_pins: 0,
        tx_tstamp_format: 0,
    };
    c
}

fn x710_pf_cfg() -> MockPfConfig {
    let mut c = MockPfConfig::x710();
    c.mac = SERVER_MAC;
    c
}

/// [`IavfDevice`] over [`MockPf`] with unmapped DMA registered for PF access.
struct MockDevice {
    pf: Arc<MockPf>,
    alloc: IovaAllocator,
    generation: DeviceGeneration,
}

impl MockDevice {
    fn new(cfg: MockPfConfig) -> Self {
        let generation = cfg.generation;
        Self {
            pf: MockPf::new(cfg),
            alloc: IovaAllocator::new(),
            generation,
        }
    }
}

impl IavfDevice for MockDevice {
    type Bar = Arc<MockPf>;
    fn bar(&self) -> Self::Bar { Arc::clone(&self.pf) }
    fn pci_addr(&self) -> &str { "0000:00:01.0" }
    fn generation(&self) -> DeviceGeneration { self.generation }
    fn alloc_dma(&self, min_len: usize, _policy: HugepagePolicy) -> io::Result<DmaRegion> {
        let r = DmaRegion::allocate_unmapped(min_len, POLICY, &self.alloc)?;
        self.pf.register_dma(&r);
        Ok(r)
    }
    fn alloc_dma_ring(&self, min_len: usize, _policy: HugepagePolicy) -> io::Result<DmaRegion> {
        let r = DmaRegion::allocate_ring_unmapped(min_len, POLICY, &self.alloc)?;
        self.pf.register_dma(&r);
        Ok(r)
    }
}

fn small_port_config(queues: u16, mtu: u16) -> PortConfig {
    let mut cfg = PortConfig::new("0000:00:01.0");
    cfg.queues = queues;
    cfg.mtu = mtu;
    cfg.rx_desc = 512;
    cfg.tx_desc = 512;
    cfg.rx_buffers_per_queue = 2048;
    cfg.tx_chunks_per_queue = 64;
    cfg.tx_bounce_buffers_per_queue = 256;
    cfg.tcp_segmentation = true;
    cfg
}

// ===========================================================================
// Wire-faithful VF data-plane simulator
// ===========================================================================

trait AsIavf {
    type Bar: BarAccess;
    fn as_iavf(&self) -> &Iavf<Self::Bar>;
}

impl<B: BarAccess> AsIavf for Iavf<B> {
    type Bar = B;
    fn as_iavf(&self) -> &Iavf<B> {
        self
    }
}

impl AsIavf for HostedQueue<MockDevice> {
    type Bar = Arc<MockPf>;
    fn as_iavf(&self) -> &Iavf<Arc<MockPf>> {
        self.iavf()
    }
}

#[derive(Default, Debug)]
struct SimStats {
    tx_frames: u64,
    tx_data_descs: u64,
    max_data_desc_len: usize,
    max_descs_per_packet: usize,
    tso_aggregates: u64,
    tso_segments: u64,
    l4_offloaded: u64,
    l3_offloaded: u64,
    rx_frames: u64,
    rx_multiseg_frames: u64,
    rx_marked_frames: u64,
    rx_timestamped_frames: u64,
    max_rx_frame: usize,
}

#[derive(Default)]
struct SimNic {
    tx_head: u16,
    rx_head: u16,
    pkt: Vec<u8>,
    pkt_descs: usize,
    tso: Option<(u32, u16)>,
    backlog: VecDeque<Vec<u8>>,
    pf: Option<Arc<MockPf>>,
    rx_timestamps: bool,
    stats: SimStats,
}

impl SimNic {
    fn with_pf(pf: Arc<MockPf>, rx_timestamps: bool) -> Self {
        Self {
            pf: Some(pf),
            rx_timestamps,
            ..Self::default()
        }
    }

    fn translate_tx<B: BarAccess>(io: &Iavf<B>, iova: u64, len: usize) -> *const u8 {
        for dma in [
            io.tx_ring().bounce_pool().dma(),
            io.tx_ring().chunk_pool().dma(),
        ] {
            if iova >= dma.iova() && (iova - dma.iova()) as usize + len <= dma.len() {
                // SAFETY: inside a live TX DMA pool.
                return unsafe { dma.as_ptr().add((iova - dma.iova()) as usize) };
            }
        }
        panic!("TX descriptor references unmapped IOVA {iova:#x} (+{len})");
    }

    /// Fetch every descriptor up to `QTX_TAIL`, emitting wire frames.
    fn drain_tx<B: BarAccess>(&mut self, io: &Iavf<B>) -> Vec<Vec<u8>> {
        let ring = io.tx_ring();
        let mask = ring.ring_size() - 1;
        let tail = io.bar().read32(qtx_tail(io.queue_id())) as u16;
        let mut out = Vec::new();
        while self.tx_head != tail {
            let idx = self.tx_head;
            let d = ring.desc_at(idx);
            match d.dtype() {
                TX_DESC_DTYPE_CTX => {
                    assert_ne!(d.ctx_cmd() & TX_CTX_CMD_TSO, 0, "context desc without TSO");
                    assert!(self.pkt.is_empty(), "context desc must precede data descs");
                    self.tso = Some((d.ctx_tlen(), d.ctx_mss()));
                }
                TX_DESC_DTYPE_DATA => {
                    let len = usize::from(d.data_buf_size());
                    assert!((1..=16_383).contains(&len));
                    let src = Self::translate_tx(io, d.qw0(), len);
                    // SAFETY: DMA buffer pinned by the TX ring until DESC_DONE.
                    self.pkt
                        .extend_from_slice(unsafe { std::slice::from_raw_parts(src, len) });
                    self.pkt_descs += 1;
                    self.stats.tx_data_descs += 1;
                    self.stats.max_data_desc_len = self.stats.max_data_desc_len.max(len);
                    let cmd = d.data_cmd();
                    if cmd & TX_DESC_CMD_EOP != 0 {
                        assert_ne!(cmd & TX_DESC_CMD_ICRC, 0, "EOP without ICRC");
                        assert!(self.pkt_descs <= 8, "{} data descs", self.pkt_descs);
                        self.stats.max_descs_per_packet =
                            self.stats.max_descs_per_packet.max(self.pkt_descs);
                        let pkt = std::mem::take(&mut self.pkt);
                        self.pkt_descs = 0;
                        out.extend(self.finish_packet(pkt, cmd, d.data_offset_fields()));
                    }
                    if cmd & TX_DESC_CMD_RS != 0 {
                        ring.mark_simulated_done(idx);
                    }
                }
                other => panic!("unexpected TX DTYPE {other:#x} at {idx}"),
            }
            self.tx_head = (idx + 1) & mask;
        }
        self.stats.tx_frames += out.len() as u64;
        out
    }

    fn finish_packet(&mut self, pkt: Vec<u8>, cmd: u64, offs: (u8, u8, u8)) -> Vec<Vec<u8>> {
        let (l2, l3, l4) = (
            usize::from(offs.0) * 2,
            usize::from(offs.1) * 4,
            usize::from(offs.2) * 4,
        );
        let mut out = Vec::new();
        if let Some((tlen, mss)) = self.tso.take() {
            assert_eq!(cmd & TX_DESC_CMD_IIPT_IPV4_CSUM, TX_DESC_CMD_IIPT_IPV4_CSUM);
            assert_ne!(cmd & TX_DESC_CMD_L4T_TCP, 0);
            assert!(is_ipv4_tcp(&pkt));
            assert_eq!((l2, l3), (14, ihl(&pkt)));
            let tcp = l2 + l3;
            assert_eq!(l4, usize::from(pkt[tcp + 12] >> 4) * 4);
            let hdr_len = tcp + l4;
            assert_eq!(pkt.len() - hdr_len, tlen as usize, "TSO TLEN mismatch");
            assert_eq!(be16(&pkt, 24), 0, "TSO needs a zeroed IPv4 checksum");
            let seed = be16(&pkt, tcp + 16);
            assert_eq!(
                seed,
                pseudo(&pkt, 0),
                "TSO seed must be pseudo-header with len 0"
            );
            let hdr = &pkt[..hdr_len];
            let payload = &pkt[hdr_len..];
            let n = payload.len().div_ceil(usize::from(mss));
            let ip_id = be16(hdr, 18);
            let seq = u32::from_be_bytes(hdr[tcp + 4..tcp + 8].try_into().unwrap());
            let flags = hdr[tcp + 13];
            for (i, chunk) in payload.chunks(usize::from(mss)).enumerate() {
                let mut seg = Vec::with_capacity(hdr_len + chunk.len());
                seg.extend_from_slice(hdr);
                seg.extend_from_slice(chunk);
                let total = (seg.len() - 14) as u16;
                seg[16..18].copy_from_slice(&total.to_be_bytes());
                seg[18..20].copy_from_slice(&ip_id.wrapping_add(i as u16).to_be_bytes());
                let s = seq.wrapping_add((i * usize::from(mss)) as u32);
                seg[tcp + 4..tcp + 8].copy_from_slice(&s.to_be_bytes());
                let mut fl = flags;
                if i + 1 != n {
                    fl &= !(0x01 | 0x08);
                }
                if i != 0 {
                    fl &= !0x80;
                }
                seg[tcp + 13] = fl;
                // Hardware adds the segment's TCP length to the seed.
                let tcp_len = seg.len() - tcp;
                seg[tcp + 16] = 0;
                seg[tcp + 17] = 0;
                let c = !fold(ones_sum(&seg[tcp..], u32::from(seed) + tcp_len as u32));
                seg[tcp + 16..tcp + 18].copy_from_slice(&c.to_be_bytes());
                fill_ipv4_csum(&mut seg);
                out.push(seg);
            }
            self.stats.tso_aggregates += 1;
            self.stats.tso_segments += n as u64;
        } else {
            let mut f = pkt;
            if cmd & TX_DESC_CMD_L4T_TCP != 0 {
                assert!(is_ipv4_tcp(&f));
                assert_eq!((l2, l3), (14, ihl(&f)));
                let tcp = l2 + l3;
                let end = 14 + ip_total(&f);
                let seed = be16(&f, tcp + 16);
                assert_eq!(
                    seed,
                    pseudo(&f, end - tcp),
                    "L4T_TCP seed must be the non-inverted pseudo-header sum with tcp_len"
                );
                let c = !fold(ones_sum(&f[tcp..end], 0));
                f[tcp + 16..tcp + 18].copy_from_slice(&c.to_be_bytes());
                self.stats.l4_offloaded += 1;
            }
            if cmd & TX_DESC_CMD_IIPT_IPV4_CSUM == TX_DESC_CMD_IIPT_IPV4_CSUM {
                assert_eq!(
                    be16(&f, 24),
                    0,
                    "IIPT_IPV4_CSUM needs a zeroed IPv4 checksum"
                );
                fill_ipv4_csum(&mut f);
                self.stats.l3_offloaded += 1;
            }
            out.push(f);
        }
        for f in &mut out {
            if is_ipv4_tcp(f) {
                assert!(ipv4_csum_ok(f), "bad IPv4 checksum on the wire");
                assert!(tcp_csum_ok(f), "bad TCP checksum on the wire");
            }
            if f.len() < 60 {
                f.resize(60, 0);
            }
        }
        out
    }

    /// Deliver backlogged frames while the receiver has posted descriptors.
    fn flush_rx<B: BarAccess>(&mut self, io: &Iavf<B>) {
        while let Some(f) = self.backlog.pop_front() {
            if !self.deliver_one(io, &f) {
                self.backlog.push_front(f);
                break;
            }
        }
    }

    fn deliver_one<B: BarAccess>(&mut self, io: &Iavf<B>, frame: &[u8]) -> bool {
        let rx = io.rx_ring();
        let mask = rx.ring_size() - 1;
        let slot_size = usize::from(rx.buf_pool().slot_size());
        let tail = io.bar().read32(qrx_tail(io.queue_id())) as u16;
        let avail = usize::from(tail.wrapping_sub(self.rx_head) & mask);
        let nsegs = frame.len().div_ceil(slot_size);
        if nsegs > avail {
            return false;
        }
        let tcp = is_ipv4_tcp(frame);
        let (ip_ok, l4_ok) = if tcp {
            (ipv4_csum_ok(frame), tcp_csum_ok(frame))
        } else {
            (false, false)
        };
        let hash = if tcp { flow_hash(frame) } else { 0 };
        let mark = self
            .pf
            .as_ref()
            .and_then(|pf| pf.fdir_lookup(frame))
            .map_or(0, |(_, m)| m);
        let ts = (self.rx_timestamps)
            .then(|| self.pf.as_ref().map(|pf| pf.phc_now() as u32))
            .flatten();
        let profile = rx.rx_profile();
        for (i, seg) in frame.chunks(slot_size).enumerate() {
            let idx = self.rx_head;
            let (slot_idx, read) = rx.posted_desc_at(idx);
            assert_eq!(
                read.read_hdr_addr(),
                0,
                "posted RX descriptor must have DD clear"
            );
            assert_eq!(read.read_pkt_addr(), rx.buf_pool().slot_iova(slot_idx));
            // SAFETY: the slot is posted to "hardware" and owned by the simulator.
            unsafe {
                ptr::copy_nonoverlapping(
                    seg.as_ptr(),
                    rx.buf_pool().slot_mut_ptr(slot_idx),
                    seg.len(),
                );
            }
            let eof = i + 1 == nsegs;
            let wb = if profile.is_flex() {
                let mut stat = RX_FLEX_STAT0_DD | RX_FLEX_STAT0_RSS_VALID;
                if eof {
                    stat |= RX_FLEX_STAT0_EOF;
                }
                if tcp {
                    stat |= RX_FLEX_STAT0_L3L4P;
                    if !ip_ok {
                        stat |= RX_FLEX_STAT0_IPE;
                    }
                    if !l4_ok {
                        stat |= RX_FLEX_STAT0_L4E;
                    }
                }
                let flow_id = if mark != 0 {
                    mark
                } else {
                    RX_FLEX_FLOW_ID_INVALID
                };
                let (meta0, meta1) = match profile {
                    RxDescProfile::FlexCommsOvs1 => (flow_id, hash),
                    RxDescProfile::FlexCommsGeneric => (hash, flow_id),
                    _ => (hash, 0),
                };
                RxDesc::from_flex_wb(FlexRxWriteback {
                    rxdid: profile.rxdid(),
                    ptype: 26,
                    pkt_len: seg.len() as u16,
                    status_error0: stat,
                    flex_meta0: meta0,
                    ts_low: if ts.is_some() {
                        RX_FLEX_TS_LOW_VALID
                    } else {
                        0
                    },
                    flex_meta1: meta1,
                    ts_high: ts.unwrap_or(0),
                    ..FlexRxWriteback::default()
                })
            } else {
                let mut q1 = RX_LEGACY_STAT_DD
                    | (RX_LEGACY_FLTSTAT_RSS_HASH << RX_LEGACY_FLTSTAT_SHIFT)
                    | ((seg.len() as u64) << RX_LEGACY_PKT_LEN_SHIFT);
                if eof {
                    q1 |= RX_LEGACY_STAT_EOF;
                }
                if tcp {
                    q1 |= RX_LEGACY_STAT_L3L4P;
                    if !ip_ok {
                        q1 |= RX_LEGACY_ERR_IPE;
                    }
                    if !l4_ok {
                        q1 |= RX_LEGACY_ERR_L4E;
                    }
                }
                if mark != 0 {
                    q1 |= RX_LEGACY_STAT_FLM;
                }
                RxDesc::from_legacy_wb(LegacyRxWriteback {
                    l2tag1: 0,
                    rss_hash: hash,
                    status_error_len: q1,
                    fd_id: mark,
                })
            };
            rx.write_simulated_wb(idx, wb);
            self.rx_head = (idx + 1) & mask;
        }
        self.stats.rx_frames += 1;
        self.stats.max_rx_frame = self.stats.max_rx_frame.max(frame.len());
        if nsegs > 1 {
            self.stats.rx_multiseg_frames += 1;
        }
        if mark != 0 {
            self.stats.rx_marked_frames += 1;
        }
        if ts.is_some() {
            self.stats.rx_timestamped_frames += 1;
        }
        true
    }
}

/// Move every rung frame between the two endpoints (with link-level
/// backpressure: frames wait in the switch until RX descriptors are posted).
fn pump<P, Q>(a: &Network<P>, sa: &mut SimNic, b: &Network<Q>, sb: &mut SimNic) -> usize
where
    P: PacketIo + AsIavf,
    Q: PacketIo + AsIavf,
{
    let a2b = sa.drain_tx(a.backend().as_iavf());
    let b2a = sb.drain_tx(b.backend().as_iavf());
    let moved = a2b.len() + b2a.len();
    sb.backlog.extend(a2b);
    sa.backlog.extend(b2a);
    sb.flush_rx(b.backend().as_iavf());
    sa.flush_rx(a.backend().as_iavf());
    moved
}

// ===========================================================================
// Direct `Iavf<Arc<MockBar>>` endpoints
// ===========================================================================

struct EpSpec {
    rx_desc: u16,
    rx_bufs: u32,
    rx_buf: u16,
    tx_desc: u16,
    bounce: usize,
    chunk_n: u32,
    profile: RxDescProfile,
    cfg: IavfConfig,
}

impl EpSpec {
    fn std() -> Self {
        Self {
            rx_desc: 512,
            rx_bufs: 2048,
            rx_buf: 2048,
            tx_desc: 512,
            bounce: 2048,
            chunk_n: 64,
            profile: RxDescProfile::FlexCommsOvs1,
            cfg: IavfConfig::default(),
        }
    }

    fn jumbo(rx_buf: u16) -> Self {
        Self {
            rx_desc: 1024,
            rx_bufs: 2048,
            rx_buf,
            tx_desc: 1024,
            bounce: TxBouncePool::recommended_buf_size(9000),
            chunk_n: 128,
            cfg: IavfConfig {
                local_ip_mtu: 9000,
                tcp_segmentation: true,
                ..IavfConfig::default()
            },
            ..Self::std()
        }
    }
}

fn make_iavf(spec: &EpSpec) -> Iavf<Arc<MockBar>> {
    let alloc = IovaAllocator::new();
    let bar = Arc::new(MockBar::new_active());
    let rx_dma = DmaRegion::allocate_ring_unmapped(
        RxRing::required_ring_bytes(spec.rx_desc).unwrap(),
        POLICY,
        &alloc,
    )
    .unwrap();
    let pool = RxBufPool::allocate_unmapped(spec.rx_bufs, spec.rx_buf, POLICY, &alloc).unwrap();
    let rx = RxRing::new(rx_dma, spec.rx_desc, spec.profile, Arc::new(pool)).unwrap();
    let tx_dma = DmaRegion::allocate_ring_unmapped(
        TxRing::required_ring_bytes(spec.tx_desc).unwrap(),
        POLICY,
        &alloc,
    )
    .unwrap();
    let bounce = TxBouncePool::allocate_unmapped(256, spec.bounce, POLICY, &alloc).unwrap();
    let chunks = IavfChunkPool::allocate_unmapped(spec.chunk_n, 64 * 1024, POLICY, &alloc).unwrap();
    let tx = TxRing::new(tx_dma, spec.tx_desc, Arc::new(bounce), Arc::new(chunks)).unwrap();
    let mut io = Iavf::new(bar, 0, rx, tx, spec.cfg.clone());
    assert_eq!(io.prime_rx(), usize::from(spec.rx_desc) - 1);
    io
}

fn net_config(
    local_ip: Ipv4Addr,
    local_mac: [u8; 6],
    peer_mac: [u8; 6],
    mtu: u32,
) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::V4(local_ip), mtu);
    cfg.tcp.connection.mss = (mtu - 40) as u16;
    cfg.tcp.connection.timebase = CallerTimebase {
        units_per_second: NANOS,
        ..CallerTimebase::default()
    };
    cfg.link = Link::Ethernet {
        local_mac,
        next_hop: EthernetNextHop::Fixed(peer_mac),
    };
    cfg
}

const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

#[allow(clippy::too_many_arguments)]
fn establish<P, Q>(
    client: &mut Network<P>,
    cs: &mut SimNic,
    server: &mut Network<Q>,
    ss: &mut SimNic,
    port: u16,
    now: &mut u64,
    nodelay: bool,
) -> (ConnId, ConnId)
where
    P: PacketIo + AsIavf,
    Q: PacketIo + AsIavf,
{
    let listener = server.listen(port, 16).unwrap();
    let cconn = client
        .connect(SocketAddr::new(IpAddr::V4(SERVER_IP), port))
        .unwrap();
    if nodelay {
        let _ = client.set_nodelay(cconn, true);
    }
    let mut evs = [Event::NetworkStopped; 32];
    let mut sconn = None;
    let mut connected = false;
    for _ in 0..40 {
        *now += 1_000_000;
        client.drive(*now, BUDGET).unwrap();
        server.drive(*now, BUDGET).unwrap();
        pump(client, cs, server, ss);
        let dc = client.drain_events(&mut evs);
        connected |= evs[..dc.written].contains(&Event::Connected(cconn));
        let ds = server.drain_events(&mut evs);
        if evs[..ds.written].contains(&Event::Acceptable(listener)) {
            let id = server.accept(listener).unwrap();
            if nodelay {
                let _ = server.set_nodelay(id, true);
            }
            sconn = Some(id);
        }
        if connected && sconn.is_some() {
            break;
        }
    }
    assert!(connected, "client must complete the 3-way handshake");
    (cconn, sconn.expect("server must accept the connection"))
}

/// Stream `payload` client -> server through the plain (cold) path.
#[allow(clippy::too_many_arguments)]
fn stream<P, Q>(
    client: &mut Network<P>,
    cs: &mut SimNic,
    server: &mut Network<Q>,
    ss: &mut SimNic,
    cconn: ConnId,
    sconn: ConnId,
    payload: &[u8],
    now: &mut u64,
) -> Vec<u8>
where
    P: PacketIo + AsIavf,
    Q: PacketIo + AsIavf,
{
    let mut sent = 0usize;
    let mut received = Vec::with_capacity(payload.len());
    let mut buf = vec![0u8; 64 * 1024];
    let mut evs = [Event::NetworkStopped; 32];
    for _ in 0..5_000 {
        *now += 200_000;
        while sent < payload.len() {
            match client.try_write(cconn, &payload[sent..], WriteOptions::default()) {
                Ok(r) if r.accepted == 0 => break,
                Ok(r) => sent += r.accepted,
                Err(e) if e.is_would_block() => break,
                Err(e) => panic!("client write failed: {e}"),
            }
        }
        client.drive(*now, BUDGET).unwrap();
        pump(client, cs, server, ss);
        server.drive(*now, BUDGET).unwrap();
        while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(sconn, &mut buf) {
            if len == 0 {
                break;
            }
            received.extend_from_slice(&buf[..len]);
        }
        pump(client, cs, server, ss);
        let _ = client.drain_events(&mut evs);
        let _ = server.drain_events(&mut evs);
        if received.len() == payload.len() {
            break;
        }
    }
    // Let the final ACKs flow so every TX submission completes.
    for _ in 0..8 {
        *now += 1_000_000;
        client.drive(*now, BUDGET).unwrap();
        server.drive(*now, BUDGET).unwrap();
        pump(client, cs, server, ss);
    }
    received
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7) ^ seed) & 0xff) as u8)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn echo_rounds<P, Q>(
    client: &mut Network<P>,
    cs: &mut SimNic,
    server: &mut Network<Q>,
    ss: &mut SimNic,
    cconn: ConnId,
    sconn: ConnId,
    now: &mut u64,
    lens: &[usize],
) where
    P: PacketIo + AsIavf,
    Q: PacketIo + AsIavf,
{
    let mut buf = vec![0u8; 4096];
    let mut evs = [Event::NetworkStopped; 32];
    for (round, &len) in lens.iter().enumerate() {
        let payload = pattern(len, round);
        let (accepted, _) = client.write_turn(cconn, &payload, true, || *now).unwrap();
        assert_eq!(accepted, len);
        let mut received = Vec::with_capacity(len);
        for _ in 0..30 {
            *now += 500_000;
            client.drive(*now, BUDGET).unwrap();
            pump(client, cs, server, ss);
            server.drive(*now, BUDGET).unwrap();
            while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(sconn, &mut buf) {
                if len == 0 { break; }
                let (echoed, _) = server.write_turn(sconn, &buf[..len], true, || *now).unwrap();
                assert_eq!(echoed, len);
            }
            let _ = server.drain_events(&mut evs);
            pump(client, cs, server, ss);
            client.drive(*now, BUDGET).unwrap();
            let _ = client.drain_events(&mut evs);
            while let Ok(ReadOutcome::Data { len, .. }) = client.try_read(cconn, &mut buf) {
                if len == 0 { break; }
                received.extend_from_slice(&buf[..len]);
            }
            if received.len() == len { break; }
        }
        assert_eq!(received, payload, "echo mismatch on round {round}");
    }
}

#[test]
fn e2e_handshake_fast_path_burst_rx_and_in_place_tx() {
    let client_io = make_iavf(&EpSpec::std());
    let server_io = make_iavf(&EpSpec::std());
    assert!(server_io.fast_path_in_place_tx_supported() && server_io.fast_path_burst_supported());
    assert_eq!(server_io.tx_completion(), TxCompletion::Counter);
    assert!(!server_io.rx_lro_enabled() && server_io.tcp_checksum_offload());

    let mut client = Network::new(net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC, 1500), client_io, [0x11; 32], 0).unwrap();
    let mut server = Network::new(net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC, 1500), server_io, [0x22; 32], 0).unwrap();
    assert!(client.fast_path_supported() && server.fast_path_supported());

    let (mut cs, mut ss) = (SimNic::default(), SimNic::default());
    let mut now = 1_000_000u64;
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 8080, &mut now, true);
    let lens: Vec<usize> = (0..24).map(|r| if r < 18 { 64 } else { 1200 }).collect();
    echo_rounds(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &mut now, &lens);

    let st = server.fast_path_stats();
    assert!(st.graduations > 0 && st.tx_fast_wire_packets > 0);
    let sio = server.backend();
    assert!(sio.tx_submissions_completed() > 0 && client.backend().tx_submissions_completed() > 0);
    assert!(sio.tx_queue_stats().bounce_packets > 0);
    assert!(ss.stats.l4_offloaded > 0 && cs.stats.l4_offloaded > 0);
    assert_eq!(sio.rx_queue_stats().error_descs, 0);
    assert_eq!(sio.rx_frames_outstanding(), Some(0));
}

// ===========================================================================
// 2. Zero-copy `IavfChunkSource` TSO bulk transfer
// ===========================================================================

#[test]
fn e2e_tso_zero_copy_chunk_bulk_transfer() {
    let mut cspec = EpSpec::std();
    cspec.cfg.tcp_segmentation = true;
    let client_io = make_iavf(&cspec);
    let caps = client_io.tcp_segmentation_capabilities().unwrap();
    assert_eq!(caps.max_segments, 64);
    assert_eq!(caps.max_aggregate_len, 65_535);
    assert!(caps.allow_psh && !caps.allow_cwr);
    let server_io = make_iavf(&EpSpec::std());

    let mut client = Network::new(
        net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC, 1500),
        client_io,
        [0x33; 32],
        0,
    )
    .unwrap();
    let mut server = Network::new(
        net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC, 1500),
        server_io,
        [0x44; 32],
        0,
    )
    .unwrap();
    let (mut cs, mut ss) = (SimNic::default(), SimNic::default());
    let mut now = 1_000_000u64;
    let (cconn, sconn) = establish(
        &mut client,
        &mut cs,
        &mut server,
        &mut ss,
        9090,
        &mut now,
        false,
    );

    let payload = pattern(512 * 1024, 7);
    let received = stream(
        &mut client,
        &mut cs,
        &mut server,
        &mut ss,
        cconn,
        sconn,
        &payload,
        &mut now,
    );
    assert_eq!(received.len(), payload.len());
    assert!(received == payload, "TSO payload must match byte for byte");

    assert!(
        client.counters().segmented > 0,
        "ntcp must hand TSO aggregates to the NIC"
    );
    assert!(cs.stats.tso_aggregates > 0 && cs.stats.tso_segments > cs.stats.tso_aggregates);
    assert!(
        cs.stats.max_data_desc_len <= 16_320,
        "data descs auto-split <= 16320 B"
    );
    assert!(cs.stats.max_descs_per_packet <= 8);
    let cio = client.backend();
    assert!(cio.tx_queue_stats().tso_packets > 0);
    assert!(
        cio.tx_queue_stats().sge_packets > 0,
        "TSO payload must go by reference"
    );
    // TxCompletion::Counter: every submission completed and released its chunks.
    let ring = cio.tx_ring();
    assert_eq!(ring.in_flight_submissions(), 0);
    assert_eq!(cio.tx_submissions_completed(), ring.submissions_posted());
    assert!(cio.tx_chunks().free_count() + 2 >= cio.tx_chunks().chunk_count() as usize);
    assert_eq!(server.backend().rx_frames_outstanding(), Some(0));
}

// ===========================================================================
// 3. 9000 MTU: (a) single-slot 9216 B buffers, (b) 2048 B scatter chains
// ===========================================================================

fn jumbo_transfer(server_rx_buf: u16) -> (SimNic, SimNic, Network<Iavf<Arc<MockBar>>>, usize) {
    let client_io = make_iavf(&EpSpec::jumbo(9216));
    let server_io = make_iavf(&EpSpec::jumbo(server_rx_buf));
    let mut client = Network::new(
        net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC, 9000),
        client_io,
        [0x55; 32],
        0,
    )
    .unwrap();
    let mut server = Network::new(
        net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC, 9000),
        server_io,
        [0x66; 32],
        0,
    )
    .unwrap();
    let (mut cs, mut ss) = (SimNic::default(), SimNic::default());
    let mut now = 1_000_000u64;
    let (cconn, sconn) = establish(
        &mut client,
        &mut cs,
        &mut server,
        &mut ss,
        7000,
        &mut now,
        false,
    );

    // Send one jumbo scalar (~8948 B) first, then stream 1 MiB to exercise
    // multi-segment 9000 MTU TSO (up to 7 x 8948 B) and fast-path burst RX.
    let payload = pattern(1024 * 1024, 3);
    let mut sent = 0usize;
    let mut received = Vec::with_capacity(payload.len());
    let mut buf = vec![0u8; 64 * 1024];
    let mut evs = [Event::NetworkStopped; 32];
    let mut fast_rx_bytes = 0usize;

    // Warm up with a single ~8948 B jumbo scalar segment before bulk streaming.
    let scalar_chunk = 8948usize;
    sent += client
        .try_write(cconn, &payload[..scalar_chunk], WriteOptions::default())
        .unwrap()
        .accepted;

    for iter in 0..5_000 {
        now += 200_000;
        if iter >= 4 {
            while sent < payload.len() {
                match client.try_write(cconn, &payload[sent..], WriteOptions::default()) {
                    Ok(r) if r.accepted == 0 => break,
                    Ok(r) => sent += r.accepted,
                    Err(e) if e.is_would_block() => break,
                    Err(e) => panic!("client write failed: {e}"),
                }
            }
        }
        client.drive(now, BUDGET).unwrap();
        pump(&client, &mut cs, &server, &mut ss);

        server.drive(now, BUDGET).unwrap();
        while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(sconn, &mut buf) {
            if len == 0 {
                break;
            }
            if server.fast_path_stats().active_flows > 0 {
                fast_rx_bytes += len;
            }
            received.extend_from_slice(&buf[..len]);
        }
        pump(&client, &mut cs, &server, &mut ss);
        let _ = client.drain_events(&mut evs);
        let _ = server.drain_events(&mut evs);
        if received.len() == payload.len() {
            break;
        }
    }
    for _ in 0..8 {
        now += 1_000_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        pump(&client, &mut cs, &server, &mut ss);
    }

    assert_eq!(received.len(), payload.len());
    assert!(
        received == payload,
        "jumbo payload must match byte for byte"
    );
    assert!(
        ss.stats.max_rx_frame > 8_900,
        "server must receive ~9014 B frames"
    );
    assert!(
        cs.stats.tso_aggregates > 0,
        "jumbo TSO (multi x 8948 B) must be used"
    );
    assert!(
        cs.stats.tso_segments > cs.stats.tso_aggregates,
        "jumbo TSO must segment into multiple ~8948 B frames"
    );
    assert!(
        cs.stats.l4_offloaded > 0,
        "scalar jumbo frame must also exercise L4 offload"
    );
    assert_eq!(server.backend().rx_queue_stats().error_descs, 0);
    assert_eq!(server.backend().rx_frames_outstanding(), Some(0));
    (cs, ss, server, fast_rx_bytes)
}

#[test]
fn e2e_jumbo_9000_mtu_single_slot_zero_copy() {
    let (_cs, ss, server, fast_rx_bytes) = jumbo_transfer(9216);
    assert!(
        fast_rx_bytes > 0,
        "9216 B single-slot RX buffers must deliver 9000 MTU frames via zero-copy receive_rx_burst fast path"
    );
    assert_eq!(ss.stats.rx_multiseg_frames, 0);
    assert_eq!(server.backend().rx_queue_stats().multiseg_packets, 0);
}

#[test]
fn e2e_jumbo_9000_mtu_scatter_into_2048_buffers() {
    let (_cs, ss, server, _fast_rx_bytes) = jumbo_transfer(2048);
    assert!(
        ss.stats.rx_multiseg_frames > 0,
        "9014 B frames span 5 x 2048 B descs"
    );
    let rx = server.backend().rx_ring();
    assert!(rx.stats.multiseg_packets > 0);
    // Zero slot leaks: every slot is either posted or free.
    let pool = rx.buf_pool();
    assert_eq!(
        pool.free_count() + usize::from(rx.posted_count()),
        pool.num_slots() as usize
    );
}

#[test]
fn e2e_e810_port_boot_flex22_fdir_mark_to_ntcp() {
    let mut pf_cfg = e810_pf_cfg();
    pf_cfg.max_queue_pairs = 1; // forces REQUEST_QUEUES + VF reset re-init for 2 queues
    let dev = MockDevice::new(pf_cfg);
    let pf = Arc::clone(&dev.pf);
    pf.regs.set_vfr_state(VfrState::InProgress);
    pf.st().reset_countdown = 2;
    pf.regs.write_tx_tail(0, 123);
    pf.regs.write_tx_tail(1, 77);
    let mut cfg = small_port_config(2, 1500);
    cfg.rss = true;
    cfg.promiscuous = true;
    let port = Port::start_with_device(dev, cfg).unwrap();

    assert_eq!((port.rxdid(), port.mac(), port.queues()), (RXDID_COMMS_OVS_1, SERVER_MAC, 2));
    assert_eq!(pf.st().tx_tails_at_enable, vec![0, 0]);
    assert!(port.capabilities().supports_fdir() && !port.reset_detected());
    {
        let st = pf.st();
        let pos = |op: u32| st.received_ops.iter().rposition(|(o, _)| *o == op).unwrap();
        assert!(st.received_ops.iter().any(|(o, _)| *o == OP_REQUEST_QUEUES));
        assert!(pos(OP_GET_VF_RESOURCES) < pos(OP_GET_SUPPORTED_RXDIDS));
        assert!(pos(OP_GET_SUPPORTED_RXDIDS) < pos(OP_CONFIG_VSI_QUEUES));
        assert!(pos(OP_CONFIG_VSI_QUEUES) < pos(OP_CONFIG_IRQ_MAP));
        assert!(pos(OP_CONFIG_IRQ_MAP) < pos(OP_CONFIG_RSS_KEY));
        assert!(pos(OP_CONFIG_RSS_LUT) < pos(OP_ENABLE_QUEUES));
        assert!(pos(OP_ADD_ETH_ADDR) < pos(OP_ENABLE_QUEUES));
        assert!(st.received_ops.iter().any(|(o, _)| *o == OP_CONFIG_PROMISCUOUS_MODE));
        assert_eq!((st.enabled_rx_mask, st.last_rss_lut.len(), st.last_rss_key.len()), (0b11, 64, 52));
        for q in &st.configured_rxqs {
            assert_eq!((q.rxdid, q.databuffer_size, q.max_pkt_size), (RXDID_COMMS_OVS_1, 2048, 1526));
            assert!(!q.crc_disable && !q.rx_timestamp);
        }
    }
    let reta: Vec<u16> = (0..64).map(|i| (i % 2) as u16 ^ 1).collect();
    port.set_rss_reta(&reta).unwrap();
    assert_eq!(port.rss().unwrap().reta, reta);
    assert_eq!(pf.st().last_rss_lut[0], 1);
    assert_eq!(port.device_counters().unwrap().rx_missed, 17);

    let flow = port.flow_tcp_4tuple(CLIENT_IP, SERVER_IP, 4000, 9443, 0, Some(77)).unwrap();
    assert_eq!(pf.st().fdir.len(), 1);
    drop(flow);
    assert!(pf.st().fdir.is_empty());
    let flow = port.flow_tcp_port(SERVER_IP, 9443, 1, None).unwrap();
    assert_eq!(pf.st().fdir[0].queue, 1);
    drop(flow);
    assert_eq!(port.flow_ipv4(SERVER_IP, 6, 5, None).unwrap_err().kind(), io::ErrorKind::InvalidInput);

    drop(port.take_queue(1).unwrap().into_hosted());
    assert_eq!(pf.st().disable_masks, vec![0b10]);
    let server_q = port.take_queue(0).unwrap().into_hosted();
    assert_eq!(port.take_queue(0).unwrap_err().kind(), io::ErrorKind::AlreadyExists);

    let mut client = Network::new(net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC, 1500), make_iavf(&EpSpec::std()), [0x77; 32], 0).unwrap();
    let mut server = Network::new(net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC, 1500), server_q, [0x88; 32], 0).unwrap();
    let (mut cs, mut ss) = (SimNic::default(), SimNic::with_pf(Arc::clone(&pf), false));
    let mut now = 1_000_000u64;
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 9443, &mut now, true);
    echo_rounds(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &mut now, &[96; 16]);

    assert!(server.fast_path_stats().flow_marks_installed > 0);
    assert!(ss.stats.rx_marked_frames > 0);
    assert_eq!(server.backend().fast_path_flow_marks_len(), 1);

    drop(server);
    assert!(pf.st().fdir.is_empty());
    drop(port);
    let st = pf.st();
    assert_eq!((&st.disable_masks[..], st.enabled_rx_mask), (&[0b10, 0b01][..], 0));
    drop(st);

    let mut v2_cfg = e810_pf_cfg();
    v2_cfg.vf_cap_flags |= VF_LARGE_NUM_QPAIRS;
    let v2_dev = MockDevice::new(v2_cfg);
    let v2_pf = Arc::clone(&v2_dev.pf);
    drop(Port::start_with_device(v2_dev, small_port_config(2, 1500)).unwrap());
    assert!(v2_pf.st().received_ops.iter().any(|(o, _)| *o == OP_DISABLE_QUEUES || *o == OP_DISABLE_QUEUES_V2));

    let nic_dev = MockDevice::new(e810_pf_cfg());
    let nic_pf = Arc::clone(&nic_dev.pf);
    let mut nic_cfg = small_port_config(1, 1500);
    nic_cfg.rx_descriptor_format = RxDescriptorFormat::FlexNic;
    let nic_port = Port::start_with_device(nic_dev, nic_cfg).unwrap();
    assert_eq!(nic_port.rxdid(), crate::RXDID_FLEX_NIC);
    let mut nic_q = nic_port.take_queue(0).unwrap().into_hosted();
    assert_eq!(nic_q.install_fast_path_flow_mark(SERVER_IP, CLIENT_IP, 8080, 40000, 1), None);
    assert!(!nic_pf.st().received_ops.iter().any(|(o, _)| *o == OP_ADD_FDIR_FILTER));
}

#[test]
fn e2e_x710_legacy_rxdid1_fallback_and_fdir_unsupported() {
    let dev = MockDevice::new(x710_pf_cfg());
    let pf = Arc::clone(&dev.pf);
    let mut cfg = small_port_config(1, 1500);
    cfg.rss = true;
    cfg.rx_timestamps = true;
    let port = Port::start_with_device(dev, cfg).unwrap();
    assert_eq!(port.rxdid(), RXDID_LEGACY_32B);
    assert!(!port.capabilities().supports_fdir());
    assert_eq!((port.capabilities().rss_key_size, port.capabilities().rss_lut_size), (0, 0));
    let x710_rss = port.rss().expect("X710 RSS_REG-only PF configures legacy RSS");
    assert_eq!((x710_rss.key.len(), x710_rss.reta.len()), (52, 64));
    assert!(port.clock().is_none());
    assert_eq!(port.read_clock().unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert!(!pf.st().received_ops.iter().any(|(o, _)| *o == OP_GET_SUPPORTED_RXDIDS || *o == OP_CONFIG_RSS_KEY));
    assert_eq!(port.flow_tcp_4tuple(CLIENT_IP, SERVER_IP, 1, 2, 0, Some(5)).unwrap_err().kind(), io::ErrorKind::Unsupported);
    let mut flex = small_port_config(1, 1500);
    flex.rx_descriptor_format = RxDescriptorFormat::FlexCommsOvs1;
    assert_eq!(Port::start_with_device(MockDevice::new(x710_pf_cfg()), flex).unwrap_err().kind(), io::ErrorKind::Unsupported);

    let server_q = port.take_queue(0).unwrap().into_hosted();
    assert!(!server_q.timestamp_capabilities().rx_hardware);
    let mut client = Network::new(net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC, 1500), make_iavf(&EpSpec::std()), [0x99; 32], 0).unwrap();
    let mut server = Network::new(net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC, 1500), server_q, [0xAA; 32], 0).unwrap();
    let (mut cs, mut ss) = (SimNic::default(), SimNic::with_pf(Arc::clone(&pf), false));
    let mut now = 1_000_000u64;
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 8443, &mut now, false);
    let payload = pattern(256 * 1024, 11);
    let received = stream(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &payload, &mut now);
    assert_eq!(received, payload);
    assert_eq!((ss.stats.rx_marked_frames, server.backend().rx_queue_stats().error_descs), (0, 0));
    assert!(server.backend().rx_queue_stats().csum_l4_good > 0);
}

#[test]
fn e810_ptp_rx_timestamps_extend_across_32bit_wrap_and_calibrate() {
    let dev = MockDevice::new(e810_pf_cfg());
    let pf = Arc::clone(&dev.pf);
    let mut cfg = small_port_config(1, 1500);
    cfg.rx_timestamps = true;
    let port = Port::start_with_device(dev, cfg).unwrap();
    assert!(port.capabilities().supports_rx_timestamps());
    assert!(pf.st().received_ops.iter().any(|(o, _)| *o == OP_1588_PTP_GET_CAPS));
    assert!(pf.st().configured_rxqs.iter().all(|q| q.rx_timestamp));
    let clock = port.clock().expect("PTP clock active");
    assert!(matches!(clock.domain, ClockDomain::Device(_)) && clock.unit == TimestampUnit::Nanoseconds);

    let mut q = port.take_queue(0).unwrap().into_hosted();
    let caps = q.timestamp_capabilities();
    assert!(caps.rx_hardware && !caps.tx_hardware && !q.fast_path_burst_supported() && q.tx_scheduling_capabilities().is_none());

    let start = Instant::now();
    let mut cal = ClockCalibration::new(8).unwrap();
    let mut last = 0;
    for _ in 0..8 {
        let (caller, phc) = ntcp_io::bracketed_reading(2, || start.elapsed().as_nanos() as u64, || q.read_clock()).unwrap();
        assert!(phc > last);
        last = phc;
        cal.push(caller, phc).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(cal.fit().is_some() && cal.to_caller(last).is_some());

    pf.st().cfg.phc_time_ns = 0x0000_0006_FFFF_FFF0;
    let phc_cache = q.read_clock().unwrap();
    assert_eq!(phc_cache, 0x0000_0006_FFFF_FFF0);
    let mut sim = SimNic::with_pf(Arc::clone(&pf), true);
    let mut frame = vec![0u8; 60];
    frame[0..6].copy_from_slice(&SERVER_MAC);
    frame[6..12].copy_from_slice(&CLIENT_MAC);
    frame[12..14].copy_from_slice(&[0x08, 0x06]);
    let mut out = vec![0u8; 2048];
    for delta in [-1_000_000i64, 300, 400_000_000, 0x1_0000] {
        let hw = phc_cache.wrapping_add_signed(delta);
        pf.st().cfg.phc_time_ns = hw;
        assert!(sim.deliver_one(q.iavf(), &frame));
        let ts = q.receive_with_metadata(&mut out).unwrap().expect("frame").timestamps.hardware.expect("hw ts");
        assert_eq!((ts.value, ts.clock), (hw, clock));
        if delta > 0x10 {
            assert_ne!(hw >> 32, phc_cache >> 32);
        }
    }
    assert_eq!(sim.stats.rx_timestamped_frames, 4);
}

#[test]
fn pf_reset_impending_event_and_vfgen_rstat_fail_fast() {
    let dev = MockDevice::new(e810_pf_cfg());
    let pf = Arc::clone(&dev.pf);
    let port = Port::start_with_device(dev, small_port_config(1, 1500)).unwrap();
    let q = port.take_queue(0).unwrap().into_hosted();
    assert!(port.check_events().unwrap().is_empty() && !port.reset_detected() && !q.reset_detected());
    pf.inject_event(PfEvent::LinkChange { link_up: true, link_speed_mbps: 100_000, severity: 0 });
    pf.inject_event(PfEvent::ResetImpending { severity: PF_EVENT_SEVERITY_CERTAIN_DOOM });
    assert!(port.check_events().unwrap().contains(&PfEvent::ResetImpending { severity: PF_EVENT_SEVERITY_CERTAIN_DOOM }));
    assert!(port.reset_detected() && q.reset_detected());
    let ops_before = pf.st().received_ops.len();
    let t0 = Instant::now();
    drop((q, port));
    assert!(t0.elapsed() < Duration::from_secs(1) && pf.st().received_ops.len() == ops_before);

    let dev = MockDevice::new(e810_pf_cfg());
    let pf = Arc::clone(&dev.pf);
    let port = Port::start_with_device(dev, small_port_config(1, 1500)).unwrap();
    let q = port.take_queue(0).unwrap().into_hosted();
    pf.regs.set_vfr_state(VfrState::InProgress);
    assert!(q.reset_detected() && port.reset_detected());
    assert_eq!(port.check_events().unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    let ops_before = pf.st().received_ops.len();
    let t0 = Instant::now();
    drop((q, port));
    assert!(t0.elapsed() < Duration::from_secs(1) && pf.st().received_ops.len() == ops_before);
}

// ===========================================================================
// Transmit contract checks on a bare queue
// ===========================================================================

#[test]
fn transmit_packet_contracts_and_tx_completion_counter() {
    use ntcp_io::{
        TcpSegmentationRequest, TransmitError, TransmitRequest, TxOutcome, TxPacket, TxPart,
    };
    let mut spec = EpSpec::std();
    spec.cfg.tcp_segmentation = true;
    let mut io = make_iavf(&spec);
    let mut sim = SimNic::default();

    // IPv4 checksum offload together with TSO is refused before submission.
    let hdr = tcp_header(54 + 4000, 0x10);
    let body = vec![0xAB; 4000];
    let req = TransmitRequest {
        ipv4_checksum_offload: true,
        segmentation: Some(TcpSegmentationRequest {
            segment_payload_len: 1448,
        }),
        ..TransmitRequest::default()
    };
    let mut src = io.tx_chunk_source();
    let mut chunk = src.allocate().unwrap();
    chunk.append(&body);
    let part = TxPart::Chunk(ntcp_io::ChunkSlice::new(&chunk, 0..body.len()).unwrap());
    let pkt = TxPacket {
        header: &hdr,
        payload: std::slice::from_ref(&part),
    };
    assert!(matches!(
        io.transmit_packet(&pkt, req),
        Err(TransmitError::Unsupported)
    ));
    assert_eq!(io.tx_ring().submissions_posted(), 0);

    // Zero-copy TSO from the chunk source.
    let req = TransmitRequest {
        segmentation: Some(TcpSegmentationRequest {
            segment_payload_len: 1448,
        }),
        ..TransmitRequest::default()
    };
    assert_eq!(io.transmit_packet(&pkt, req).unwrap(), TxOutcome::Submitted);
    drop(chunk);
    // Scalar TCP checksum offload with a caller pseudo-header seed.
    let mut small = tcp_header(54 + 10, 0x18);
    small.extend_from_slice(&[7; 10]);
    let seed = pseudo(&small, small.len() - 34);
    small[50..52].copy_from_slice(&seed.to_be_bytes());
    fill_ipv4_csum(&mut small);
    assert_eq!(
        io.transmit_tcp_checksum_offload(&small).unwrap(),
        TxOutcome::Submitted
    );
    io.flush_transmit().unwrap();
    let frames = sim.drain_tx(&io);
    assert_eq!(
        frames.len(),
        3 + 1,
        "4000 B / 1448 MSS = 3 segments + 1 scalar"
    );
    assert_eq!(sim.stats.tso_aggregates, 1);
    assert_eq!(io.tx_submissions_completed(), 0);
    assert_eq!(io.reclaim_transmit(usize::MAX).unwrap(), 2);
    assert_eq!(io.tx_submissions_completed(), 2);
    assert_eq!(
        io.tx_chunks().free_count(),
        io.tx_chunks().chunk_count() as usize
    );

    // Fragmented scalar packet exceeding 8 data descriptors falls back cleanly to bounce copy.
    let mut frag_chunk = src.allocate().unwrap();
    frag_chunk.append(&[0x5A; 900]);
    let parts: Vec<_> = (0..9)
        .map(|i| {
            TxPart::Chunk(ntcp_io::ChunkSlice::new(&frag_chunk, i * 100..(i + 1) * 100).unwrap())
        })
        .collect();
    let mut frag_hdr = tcp_header(54 + 900, 0x18);
    let mut full = frag_hdr.clone();
    full.extend_from_slice(&[0x5A; 900]);
    let frag_seed = pseudo(&full, full.len() - 34);
    frag_hdr[50..52].copy_from_slice(&frag_seed.to_be_bytes());
    fill_ipv4_csum(&mut frag_hdr);
    let frag_pkt = TxPacket {
        header: &frag_hdr,
        payload: &parts,
    };
    let frag_req = TransmitRequest {
        tcp_checksum_offload: true,
        ..TransmitRequest::default()
    };
    assert_eq!(
        io.transmit_packet(&frag_pkt, frag_req).unwrap(),
        TxOutcome::Submitted
    );
    drop(parts);
    drop(frag_chunk);
    io.flush_transmit().unwrap();
    let frag_frames = sim.drain_tx(&io);
    assert_eq!(frag_frames.len(), 1);
    assert_eq!(frag_frames[0].len(), 54 + 900);
    assert_eq!(io.reclaim_transmit(usize::MAX).unwrap(), 1);
    assert_eq!(io.tx_submissions_completed(), 3);

    // Malformed non-IPv4/TCP frame written to `transmit_fast_path_in_place_staged`
    // with offload flags must fail with InvalidInput and leak zero bounce slots.
    let free_before = io.tx_ring().bounce_pool().free_count();
    let res = io.transmit_fast_path_in_place_staged(
        64,
        ntcp_io::FastPathTxFlags {
            ipv4_checksum_offload: true,
            tcp_checksum_offload: true,
        },
        |buf| buf.fill(0xAA),
    );
    assert!(matches!(res, Err(TransmitError::InvalidInput)));
    assert_eq!(io.tx_ring().bounce_pool().free_count(), free_before);
    assert_eq!(io.tx_ring().submissions_posted(), 3);
}

/// Ethernet + IPv4 (no options) + 20 B TCP header for `total` frame bytes,
/// with zeroed IPv4 and TCP checksums.
fn tcp_header(total: usize, flags: u8) -> Vec<u8> {
    let mut h = vec![0u8; 54];
    h[0..6].copy_from_slice(&SERVER_MAC);
    h[6..12].copy_from_slice(&CLIENT_MAC);
    h[12..14].copy_from_slice(&[0x08, 0x00]);
    h[14] = 0x45;
    h[16..18].copy_from_slice(&((total - 14) as u16).to_be_bytes());
    h[20] = 0x40;
    h[22] = 64;
    h[23] = 6;
    h[26..30].copy_from_slice(&CLIENT_IP.octets());
    h[30..34].copy_from_slice(&SERVER_IP.octets());
    h[34..36].copy_from_slice(&4000u16.to_be_bytes());
    h[36..38].copy_from_slice(&9000u16.to_be_bytes());
    h[38..42].copy_from_slice(&1u32.to_be_bytes());
    h[46] = 5 << 4;
    h[47] = flags;
    h[48..50].copy_from_slice(&65535u16.to_be_bytes());
    h
}
