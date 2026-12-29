//! Offline end-to-end tests wiring pure-Rust [`Iavf`] queues through a wire-faithful
//! software E810/X710 VF simulator and [`MockPf`], driving real [`ntcp_native::Network`] TCP.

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
        PtpCaps, STATUS_ERR_NOT_SUPPORTED, VF_LARGE_NUM_QPAIRS, VF_OFFLOAD_ADV_RSS_PF,
        mock_pf::{MockPf, MockPfConfig},
    },
};
use ntcp_io::{
    ClockCalibration, ClockDomain, PacketIo, TcpSegmentationRequest, TimestampUnit, TxCompletion,
    TransmitError, TransmitRequest, TxOutcome, TxPacket, TxPart,
};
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
const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

// The tests step their networks themselves: what a report leaves to do is for the next step.
#[track_caller]
fn step<P: PacketIo>(net: &mut Network<P>, now: u64) { let _report = net.drive(now, BUDGET).unwrap(); }

fn be16(b: &[u8], off: usize) -> u16 { u16::from_be_bytes([b[off], b[off + 1]]) }

fn ones_sum(data: &[u8], mut sum: u32) -> u32 {
    let (pairs, rest) = data.as_chunks::<2>();
    for p in pairs { sum += u32::from(u16::from_be_bytes(*p)); }
    if let [last] = rest { sum += u32::from(*last) << 8; }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    sum as u16
}

fn is_ipv4_tcp(f: &[u8]) -> bool { f.len() >= 54 && f[12..14] == [0x08, 0x00] && (f[14] >> 4) == 4 && f[23] == 6 }
fn ihl(f: &[u8]) -> usize { usize::from(f[14] & 0x0f) * 4 }
fn ip_total(f: &[u8]) -> usize { usize::from(be16(f, 16)) }
fn pseudo(f: &[u8], tcp_len: usize) -> u16 { fold(ones_sum(&f[26..34], 0) + 6 + tcp_len as u32) }
fn ipv4_csum_ok(f: &[u8]) -> bool { fold(ones_sum(&f[14..14 + ihl(f)], 0)) == 0xffff }
fn tcp_csum_ok(f: &[u8]) -> bool {
    let (tcp_off, end) = (14 + ihl(f), 14 + ip_total(f));
    fold(ones_sum(&f[tcp_off..end], u32::from(pseudo(f, end - tcp_off)))) == 0xffff
}
fn fill_ipv4_csum(f: &mut [u8]) {
    f[24..26].fill(0);
    let c = !fold(ones_sum(&f[14..14 + ihl(f)], 0));
    f[24..26].copy_from_slice(&c.to_be_bytes());
}
fn flow_hash(f: &[u8]) -> u32 {
    f[26..38].iter().fold(0x811c_9dc5u32, |h, &b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193))
}

fn e810_pf_cfg() -> MockPfConfig {
    let mut c = MockPfConfig::e810();
    c.vf_cap_flags = DEFAULT_REQUESTED_VF_CAPS | VF_OFFLOAD_ADV_RSS_PF;
    (c.max_queue_pairs, c.max_vectors, c.vsi_id, c.mac, c.phc_step) = (4, 5, 9, SERVER_MAC, 1_000_000);
    (c.stats.rx_discards, c.hena_caps) = (17, u64::MAX);
    c.ptp_caps = PtpCaps {
        phc_regs: PhcRegs::default(), caps: PTP_CAP_RX_TSTAMP | PTP_CAP_READ_PHC,
        max_adj: 0, tx_tstamp_idx: 0, n_ext_ts: 0, n_per_out: 0, n_pins: 0, tx_tstamp_format: 0,
    };
    c
}

fn x710_pf_cfg() -> MockPfConfig {
    let mut c = MockPfConfig::x710();
    c.mac = SERVER_MAC;
    c
}

struct MockDevice { pf: Arc<MockPf>, alloc: IovaAllocator, generation: DeviceGeneration }

impl MockDevice {
    fn new(cfg: MockPfConfig) -> Self {
        let generation = cfg.generation;
        Self { pf: MockPf::new(cfg), alloc: IovaAllocator::new(), generation }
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
    (cfg.queues, cfg.mtu, cfg.rx_desc, cfg.tx_desc) = (queues, mtu, 512, 512);
    (cfg.rx_buffers_per_queue, cfg.tx_chunks_per_queue, cfg.tx_bounce_buffers_per_queue, cfg.tcp_segmentation) =
        (2048, 64, 256, true);
    cfg
}

trait AsIavf {
    type Bar: BarAccess;
    fn as_iavf(&self) -> &Iavf<Self::Bar>;
}
impl<B: BarAccess> AsIavf for Iavf<B> {
    type Bar = B;
    fn as_iavf(&self) -> &Iavf<B> { self }
}
impl AsIavf for HostedQueue<MockDevice> {
    type Bar = Arc<MockPf>;
    fn as_iavf(&self) -> &Iavf<Arc<MockPf>> { self.iavf() }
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
        Self { pf: Some(pf), rx_timestamps, ..Self::default() }
    }

    fn translate_tx<B: BarAccess>(io: &Iavf<B>, iova: u64, len: usize) -> *const u8 {
        for dma in [io.tx_ring().bounce_pool().dma(), io.tx_ring().chunk_pool().dma()] {
            if iova >= dma.iova() && (iova - dma.iova()) as usize + len <= dma.len() {
                return unsafe { dma.as_ptr().add((iova - dma.iova()) as usize) };
            }
        }
        panic!("TX descriptor references unmapped IOVA {iova:#x} (+{len})");
    }

    fn drain_tx<B: BarAccess>(&mut self, io: &Iavf<B>) -> Vec<Vec<u8>> {
        let (ring, mask, tail) = (io.tx_ring(), io.tx_ring().ring_size() - 1, io.bar().read32(qtx_tail(io.queue_id())) as u16);
        let mut out = Vec::new();
        while self.tx_head != tail {
            let (idx, d) = (self.tx_head, ring.desc_at(self.tx_head));
            match d.dtype() {
                TX_DESC_DTYPE_CTX => {
                    assert!(d.ctx_cmd() & TX_CTX_CMD_TSO != 0 && self.pkt.is_empty());
                    self.tso = Some((d.ctx_tlen(), d.ctx_mss()));
                }
                TX_DESC_DTYPE_DATA => {
                    let len = usize::from(d.data_buf_size());
                    assert!((1..=16_383).contains(&len));
                    let src = Self::translate_tx(io, d.qw0(), len);
                    self.pkt.extend_from_slice(unsafe { std::slice::from_raw_parts(src, len) });
                    self.pkt_descs += 1;
                    self.stats.tx_data_descs += 1;
                    self.stats.max_data_desc_len = self.stats.max_data_desc_len.max(len);
                    let cmd = d.data_cmd();
                    if cmd & TX_DESC_CMD_EOP != 0 {
                        assert!(cmd & TX_DESC_CMD_ICRC != 0 && self.pkt_descs <= 8);
                        self.stats.max_descs_per_packet = self.stats.max_descs_per_packet.max(self.pkt_descs);
                        let pkt = std::mem::take(&mut self.pkt);
                        self.pkt_descs = 0;
                        out.extend(self.finish_packet(pkt, cmd, d.data_offset_fields()));
                    }
                    if cmd & TX_DESC_CMD_RS != 0 { ring.mark_simulated_done(idx); }
                }
                other => panic!("unexpected TX DTYPE {other:#x} at {idx}"),
            }
            self.tx_head = (idx + 1) & mask;
        }
        self.stats.tx_frames += out.len() as u64;
        out
    }

    fn finish_packet(&mut self, pkt: Vec<u8>, cmd: u64, offs: (u8, u8, u8)) -> Vec<Vec<u8>> {
        let (l2, l3, l4) = (usize::from(offs.0) * 2, usize::from(offs.1) * 4, usize::from(offs.2) * 4);
        let mut out = Vec::new();
        if let Some((tlen, mss)) = self.tso.take() {
            assert!(cmd & TX_DESC_CMD_IIPT_IPV4_CSUM == TX_DESC_CMD_IIPT_IPV4_CSUM && cmd & TX_DESC_CMD_L4T_TCP != 0 && is_ipv4_tcp(&pkt));
            assert_eq!((l2, l3), (14, ihl(&pkt)));
            let tcp = l2 + l3;
            assert_eq!(l4, usize::from(pkt[tcp + 12] >> 4) * 4);
            let hdr_len = tcp + l4;
            let seed = be16(&pkt, tcp + 16);
            assert_eq!((pkt.len() - hdr_len, be16(&pkt, 24), seed), (tlen as usize, 0, pseudo(&pkt, 0)));
            let (hdr, payload) = (&pkt[..hdr_len], &pkt[hdr_len..]);
            let (n, ip_id) = (payload.len().div_ceil(usize::from(mss)), be16(hdr, 18));
            let (seq, flags) = (u32::from_be_bytes(hdr[tcp + 4..tcp + 8].try_into().unwrap()), hdr[tcp + 13]);
            for (i, chunk) in payload.chunks(usize::from(mss)).enumerate() {
                let mut seg = Vec::with_capacity(hdr_len + chunk.len());
                seg.extend_from_slice(hdr);
                seg.extend_from_slice(chunk);
                let total = (seg.len() - 14) as u16;
                seg[16..18].copy_from_slice(&total.to_be_bytes());
                seg[18..20].copy_from_slice(&ip_id.wrapping_add(i as u16).to_be_bytes());
                seg[tcp + 4..tcp + 8].copy_from_slice(&seq.wrapping_add((i * usize::from(mss)) as u32).to_be_bytes());
                let mut fl = flags;
                if i + 1 != n { fl &= !(0x01 | 0x08); }
                if i != 0 { fl &= !0x80; }
                seg[tcp + 13] = fl;
                let tcp_len = seg.len() - tcp;
                seg[tcp + 16..tcp + 18].fill(0);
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
                assert!(is_ipv4_tcp(&f) && (l2, l3) == (14, ihl(&f)));
                let (tcp, end) = (l2 + l3, 14 + ip_total(&f));
                assert_eq!(be16(&f, tcp + 16), pseudo(&f, end - tcp));
                let c = !fold(ones_sum(&f[tcp..end], 0));
                f[tcp + 16..tcp + 18].copy_from_slice(&c.to_be_bytes());
                self.stats.l4_offloaded += 1;
            }
            if cmd & TX_DESC_CMD_IIPT_IPV4_CSUM == TX_DESC_CMD_IIPT_IPV4_CSUM {
                assert_eq!(be16(&f, 24), 0);
                fill_ipv4_csum(&mut f);
                self.stats.l3_offloaded += 1;
            }
            out.push(f);
        }
        for f in &mut out {
            if is_ipv4_tcp(f) { assert!(ipv4_csum_ok(f) && tcp_csum_ok(f)); }
            if f.len() < 60 { f.resize(60, 0); }
        }
        out
    }

    fn flush_rx<B: BarAccess>(&mut self, io: &Iavf<B>) {
        while let Some(f) = self.backlog.pop_front() {
            if !self.deliver_one(io, &f) { self.backlog.push_front(f); break; }
        }
    }

    fn deliver_one<B: BarAccess>(&mut self, io: &Iavf<B>, frame: &[u8]) -> bool {
        let rx = io.rx_ring();
        let (mask, slot_size) = (rx.ring_size() - 1, usize::from(rx.buf_pool().slot_size()));
        let tail = io.bar().read32(qrx_tail(io.queue_id())) as u16;
        let nsegs = frame.len().div_ceil(slot_size);
        if nsegs > usize::from(tail.wrapping_sub(self.rx_head) & mask) { return false; }
        let tcp = is_ipv4_tcp(frame);
        let (ip_ok, l4_ok, hash) = if tcp { (ipv4_csum_ok(frame), tcp_csum_ok(frame), flow_hash(frame)) } else { (false, false, 0) };
        let mark = self.pf.as_ref().and_then(|pf| pf.fdir_lookup(frame)).map_or(0, |(_, m)| m);
        let ts = self.rx_timestamps.then(|| self.pf.as_ref().map(|pf| pf.phc_now() as u32)).flatten();
        let profile = rx.rx_profile();
        for (i, seg) in frame.chunks(slot_size).enumerate() {
            let idx = self.rx_head;
            let (slot_idx, read) = rx.posted_desc_at(idx);
            assert_eq!((read.read_hdr_addr(), read.read_pkt_addr()), (0, rx.buf_pool().slot_iova(slot_idx)));
            unsafe { ptr::copy_nonoverlapping(seg.as_ptr(), rx.buf_pool().slot_mut_ptr(slot_idx), seg.len()); }
            let eof = i + 1 == nsegs;
            let wb = if profile.is_flex() {
                let mut stat = RX_FLEX_STAT0_DD | RX_FLEX_STAT0_RSS_VALID | if eof { RX_FLEX_STAT0_EOF } else { 0 };
                if tcp {
                    stat |= RX_FLEX_STAT0_L3L4P | if !ip_ok { RX_FLEX_STAT0_IPE } else { 0 } | if !l4_ok { RX_FLEX_STAT0_L4E } else { 0 };
                }
                let flow_id = if mark != 0 { mark } else { RX_FLEX_FLOW_ID_INVALID };
                let (flex_meta0, flex_meta1) = match profile {
                    RxDescProfile::FlexCommsOvs1 => (flow_id, hash),
                    RxDescProfile::FlexCommsGeneric => (hash, flow_id),
                    _ => (hash, 0),
                };
                RxDesc::from_flex_wb(FlexRxWriteback {
                    rxdid: profile.rxdid(), ptype: 26, pkt_len: seg.len() as u16, status_error0: stat,
                    flex_meta0, flex_meta1,
                    ts_low: if ts.is_some() { RX_FLEX_TS_LOW_VALID } else { 0 }, ts_high: ts.unwrap_or(0),
                    ..FlexRxWriteback::default()
                })
            } else {
                let mut q1 = RX_LEGACY_STAT_DD | (RX_LEGACY_FLTSTAT_RSS_HASH << RX_LEGACY_FLTSTAT_SHIFT)
                    | ((seg.len() as u64) << RX_LEGACY_PKT_LEN_SHIFT) | if eof { RX_LEGACY_STAT_EOF } else { 0 }
                    | if mark != 0 { RX_LEGACY_STAT_FLM } else { 0 };
                if tcp {
                    q1 |= RX_LEGACY_STAT_L3L4P | if !ip_ok { RX_LEGACY_ERR_IPE } else { 0 } | if !l4_ok { RX_LEGACY_ERR_L4E } else { 0 };
                }
                RxDesc::from_legacy_wb(LegacyRxWriteback { l2tag1: 0, rss_hash: hash, status_error_len: q1, fd_id: mark })
            };
            rx.write_simulated_wb(idx, wb);
            self.rx_head = (idx + 1) & mask;
        }
        self.stats.rx_frames += 1;
        self.stats.max_rx_frame = self.stats.max_rx_frame.max(frame.len());
        self.stats.rx_multiseg_frames += u64::from(nsegs > 1);
        self.stats.rx_marked_frames += u64::from(mark != 0);
        self.stats.rx_timestamped_frames += u64::from(ts.is_some());
        true
    }
}

fn pump<P: PacketIo + AsIavf, Q: PacketIo + AsIavf>(a: &Network<P>, sa: &mut SimNic, b: &Network<Q>, sb: &mut SimNic) {
    let (a2b, b2a) = (sa.drain_tx(a.backend().as_iavf()), sb.drain_tx(b.backend().as_iavf()));
    sb.backlog.extend(a2b);
    sa.backlog.extend(b2a);
    sb.flush_rx(b.backend().as_iavf());
    sa.flush_rx(a.backend().as_iavf());
}

struct EpSpec {
    rx_desc: u16, rx_bufs: u32, rx_buf: u16, tx_desc: u16, bounce: usize, chunk_n: u32,
    profile: RxDescProfile, cfg: IavfConfig,
}

impl EpSpec {
    fn std() -> Self {
        Self {
            rx_desc: 512, rx_bufs: 2048, rx_buf: 2048, tx_desc: 512, bounce: 2048, chunk_n: 64,
            profile: RxDescProfile::FlexCommsOvs1, cfg: IavfConfig::default(),
        }
    }

    fn jumbo(rx_buf: u16) -> Self {
        Self {
            rx_desc: 1024, rx_buf, tx_desc: 1024, bounce: TxBouncePool::recommended_buf_size(9000), chunk_n: 128,
            cfg: IavfConfig { local_ip_mtu: 9000, tcp_segmentation: true, ..IavfConfig::default() },
            ..Self::std()
        }
    }
}

fn make_iavf(spec: &EpSpec) -> Iavf<Arc<MockBar>> {
    let (alloc, bar) = (IovaAllocator::new(), Arc::new(MockBar::new_active()));
    let rx_dma = DmaRegion::allocate_ring_unmapped(RxRing::required_ring_bytes(spec.rx_desc).unwrap(), POLICY, &alloc).unwrap();
    let pool = RxBufPool::allocate_unmapped(spec.rx_bufs, spec.rx_buf, POLICY, &alloc).unwrap();
    let rx = RxRing::new(rx_dma, spec.rx_desc, spec.profile, Arc::new(pool)).unwrap();
    let tx_dma = DmaRegion::allocate_ring_unmapped(TxRing::required_ring_bytes(spec.tx_desc).unwrap(), POLICY, &alloc).unwrap();
    let bounce = TxBouncePool::allocate_unmapped(256, spec.bounce, POLICY, &alloc).unwrap();
    let chunks = IavfChunkPool::allocate_unmapped(spec.chunk_n, 64 * 1024, POLICY, &alloc).unwrap();
    let tx = TxRing::new(tx_dma, spec.tx_desc, Arc::new(bounce), Arc::new(chunks)).unwrap();
    let mut io = Iavf::new(bar, 0, rx, tx, spec.cfg.clone());
    assert_eq!(io.prime_rx(), usize::from(spec.rx_desc) - 1);
    io
}

fn net_config(local_ip: Ipv4Addr, local_mac: [u8; 6], peer_mac: [u8; 6], mtu: u32) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::V4(local_ip), mtu, 256 << 20);
    cfg.tcp.connection.mss = (mtu - 40) as u16;
    cfg.tcp.connection.timebase = CallerTimebase { units_per_second: NANOS, ..CallerTimebase::default() };
    cfg.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
    cfg
}

fn make_pair<P: PacketIo, Q: PacketIo>(cio: P, sio: Q, mtu: u32, seeds: (u8, u8)) -> (Network<P>, Network<Q>) {
    (
        Network::new(net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC, mtu), cio, [seeds.0; 32], 0).unwrap(),
        Network::new(net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC, mtu), sio, [seeds.1; 32], 0).unwrap(),
    )
}

fn establish<P: PacketIo + AsIavf, Q: PacketIo + AsIavf>(
    client: &mut Network<P>, cs: &mut SimNic, server: &mut Network<Q>, ss: &mut SimNic,
    port: u16, now: &mut u64, nodelay: bool,
) -> (ConnId, ConnId) {
    let listener = server.listen(port, 16).unwrap();
    let cconn = client.connect(SocketAddr::new(IpAddr::V4(SERVER_IP), port)).unwrap();
    if nodelay { let _ = client.set_nodelay(cconn, true); }
    let (mut evs, mut sconn, mut connected) = ([Event::NetworkStopped; 32], None, false);
    for _ in 0..40 {
        *now += 1_000_000;
        step(client, *now);
        step(server, *now);
        pump(client, cs, server, ss);
        let nc = client.drain_events(&mut evs).written;
        connected |= evs[..nc].contains(&Event::Connected(cconn));
        let ns = server.drain_events(&mut evs).written;
        if evs[..ns].contains(&Event::Acceptable(listener)) {
            let id = server.accept(listener).unwrap();
            if nodelay { let _ = server.set_nodelay(id, true); }
            sconn = Some(id);
        }
        if connected && sconn.is_some() { break; }
    }
    assert!(connected);
    (cconn, sconn.expect("accepted"))
}

fn stream_counted<P: PacketIo + AsIavf, Q: PacketIo + AsIavf>(
    client: &mut Network<P>, cs: &mut SimNic, server: &mut Network<Q>, ss: &mut SimNic,
    cconn: ConnId, sconn: ConnId, payload: &[u8], now: &mut u64, warm_up_first: usize,
) -> (Vec<u8>, usize) {
    let (mut sent, mut received, mut buf, mut evs, mut fast_rx) =
        (0usize, Vec::with_capacity(payload.len()), vec![0u8; 64 * 1024], [Event::NetworkStopped; 32], 0usize);
    if warm_up_first > 0 {
        sent += client.try_write(cconn, &payload[..warm_up_first], WriteOptions::default()).unwrap().accepted;
    }
    for iter in 0..5_000 {
        *now += 200_000;
        if warm_up_first == 0 || iter >= 4 {
            while sent < payload.len() {
                match client.try_write(cconn, &payload[sent..], WriteOptions::default()) {
                    Ok(r) if r.accepted == 0 => break,
                    Ok(r) => sent += r.accepted,
                    Err(e) if e.is_would_block() => break,
                    Err(e) => panic!("client write failed: {e}"),
                }
            }
        }
        step(client, *now);
        pump(client, cs, server, ss);
        step(server, *now);
        while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(sconn, &mut buf) {
            if len == 0 { break; }
            if server.fast_path_stats().active_flows > 0 { fast_rx += len; }
            received.extend_from_slice(&buf[..len]);
        }
        pump(client, cs, server, ss);
        let _ = client.drain_events(&mut evs);
        let _ = server.drain_events(&mut evs);
        if received.len() == payload.len() { break; }
    }
    for _ in 0..8 {
        *now += 1_000_000;
        step(client, *now);
        step(server, *now);
        pump(client, cs, server, ss);
    }
    (received, fast_rx)
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| ((i.wrapping_mul(31) ^ (i >> 7) ^ seed) & 0xff) as u8).collect()
}

fn echo_rounds<P: PacketIo + AsIavf, Q: PacketIo + AsIavf>(
    client: &mut Network<P>, cs: &mut SimNic, server: &mut Network<Q>, ss: &mut SimNic,
    cconn: ConnId, sconn: ConnId, now: &mut u64, lens: &[usize],
) {
    let (mut buf, mut evs) = (vec![0u8; 4096], [Event::NetworkStopped; 32]);
    for (round, &len) in lens.iter().enumerate() {
        let payload = pattern(len, round);
        assert_eq!(client.write_turn(cconn, &payload, true, || *now).unwrap().0, len);
        let mut received = Vec::with_capacity(len);
        for _ in 0..30 {
            *now += 500_000;
            step(client, *now);
            pump(client, cs, server, ss);
            step(server, *now);
            while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(sconn, &mut buf) {
                if len == 0 { break; }
                assert_eq!(server.write_turn(sconn, &buf[..len], true, || *now).unwrap().0, len);
            }
            let _ = server.drain_events(&mut evs);
            pump(client, cs, server, ss);
            step(client, *now);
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
    let (client_io, server_io) = (make_iavf(&EpSpec::std()), make_iavf(&EpSpec::std()));
    assert!(server_io.fast_path_in_place_tx_supported() && server_io.fast_path_burst_supported());
    assert_eq!(server_io.tx_completion(), TxCompletion::Counter);
    assert!(!server_io.rx_lro_enabled() && server_io.tcp_checksum_offload());
    let (mut client, mut server) = make_pair(client_io, server_io, 1500, (0x11, 0x22));
    assert!(client.fast_path_supported() && server.fast_path_supported());
    let (mut cs, mut ss, mut now) = (SimNic::default(), SimNic::default(), 1_000_000u64);
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 8080, &mut now, true);
    let lens: Vec<usize> = (0..24).map(|r| if r < 18 { 64 } else { 1200 }).collect();
    echo_rounds(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &mut now, &lens);

    let st = server.fast_path_stats();
    let sio = server.backend();
    assert!(st.graduations > 0 && st.tx_fast_wire_packets > 0 && sio.tx_queue_stats().bounce_packets > 0);
    assert!(sio.tx_submissions_completed() > 0 && client.backend().tx_submissions_completed() > 0);
    assert!(ss.stats.l4_offloaded > 0 && cs.stats.l4_offloaded > 0);
    assert_eq!((sio.rx_queue_stats().error_descs, sio.rx_frames_outstanding()), (0, Some(0)));
}

#[test]
fn e2e_tso_zero_copy_chunk_bulk_transfer() {
    let mut cspec = EpSpec::std();
    cspec.cfg.tcp_segmentation = true;
    let client_io = make_iavf(&cspec);
    let caps = client_io.tcp_segmentation_capabilities().unwrap();
    assert_eq!((caps.max_segments, caps.max_aggregate_len, caps.allow_psh, caps.allow_cwr), (64, 65_535, true, false));
    let (mut client, mut server) = make_pair(client_io, make_iavf(&EpSpec::std()), 1500, (0x33, 0x44));
    let (mut cs, mut ss, mut now) = (SimNic::default(), SimNic::default(), 1_000_000u64);
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 9090, &mut now, false);
    let payload = pattern(512 * 1024, 7);
    let (received, _) = stream_counted(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &payload, &mut now, 0);
    assert!(received == payload && client.stack_counters().segmented > 0);
    assert!(cs.stats.tso_aggregates > 0 && cs.stats.tso_segments > cs.stats.tso_aggregates);
    assert!(cs.stats.max_data_desc_len <= 16_320 && cs.stats.max_descs_per_packet <= 8);
    let cio = client.backend();
    assert!(cio.tx_queue_stats().tso_packets > 0 && cio.tx_queue_stats().sge_packets > 0);
    let ring = cio.tx_ring();
    assert_eq!((ring.in_flight_submissions(), cio.tx_submissions_completed()), (0, ring.submissions_posted()));
    assert!(cio.tx_chunks().free_count() + 2 >= cio.tx_chunks().chunk_count() as usize);
    assert_eq!(server.backend().rx_frames_outstanding(), Some(0));
}

type Side = (Network<Iavf<Arc<MockBar>>>, SimNic);

/// A sender whose peers mostly read nothing more, and who beside them has `others` that do. All of its
/// chunks are taken but those that are kept for copies, the last few by the test itself.
fn peers_that_stopped_reading(chunk_n: u32, others: u16, mtu: u32) -> (Side, Side, Vec<(ConnId, ConnId)>, u64, Vec<ntcp_io::TxChunk>) {
    let spec = || if mtu == 1_500 { EpSpec::std() } else { EpSpec { bounce: 2048, ..EpSpec::jumbo(9216) } };
    let mut cspec = spec();
    (cspec.cfg.tcp_segmentation, cspec.chunk_n) = (mtu == 1_500, chunk_n);
    let mut cfg = net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC, mtu);
    (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (1 << 20, 0);
    cfg.tcp.max_connections = 63;
    let mut client = Network::new(cfg, make_iavf(&cspec), [0x35; 32], 0).unwrap();
    let mut scfg = net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC, mtu);
    // The buffers of peers that read nothing must not grow, or they go on acknowledging and give chunks back.
    scfg.tcp.connection.receive_capacity_max = 0;
    let window = scfg.tcp.connection.receive_capacity as u64;
    let mut server = Network::new(scfg, make_iavf(&spec()), [0x46; 32], 0).unwrap();
    let (mut cs, mut ss, mut now) = (SimNic::default(), SimNic::default(), 1_000_000u64);
    let mut open = |port: u16| establish(&mut client, &mut cs, &mut server, &mut ss, port, &mut now, false);
    let reading: Vec<_> = (0..others).map(|i| open(9_000 + i)).collect();
    // Each has room for almost 16 chunks.
    let stopped: Vec<_> = (0..chunk_n as u16 / 16 + 2).map(|i| open(9_100 + i)).collect();
    let data = pattern(1 << 20, 5);
    for _ in 0..40 {
        for &(c, _) in &stopped {
            while client.try_write(c, &data, WriteOptions::default()).is_ok() {}
        }
        now += 200_000;
        step(&mut client, now);
        pump(&client, &mut cs, &server, &mut ss);
        step(&mut server, now);
        pump(&client, &mut cs, &server, &mut ss);
    }
    // Each took no more than its first window, and has data outstanding.
    for &(c, _) in &stopped {
        let p = client.send_progress(c).unwrap();
        assert!(p.acknowledged <= window && p.acknowledged < p.queued_end, "{p:?}");
    }
    let (chunks, mut source) = (client.backend().tx_chunks(), client.backend().tx_chunk_source());
    let rest: Vec<_> = std::iter::from_fn(|| source.allocate()).collect();
    assert!(rest.len() < 4 && chunks.free_count() == chunks.kept_for_copies(), "{} of {chunk_n}", rest.len());
    ((client, cs), (server, ss), reading, now, rest)
}

/// What was written for a peer stays in the device's chunks until it is acknowledged. Peers that read
/// nothing more may hold all that there are, for as long as they like. Others write to the heap then, and
/// what they write is copied when it is sent, into the chunks that are kept for that: whole aggregates, or
/// without those the frames that are too long for a bounce buffer.
#[test]
fn e2e_peers_that_stop_reading_keep_every_chunk_and_stop_nobody_else() {
    let payload = pattern(1 << 20, 7);
    for (chunk_n, mtu) in [1, 2, 4, 256].into_iter().flat_map(|n| [(n, 1_500), (n, 9_000)]) {
        let ((mut client, mut cs), (mut server, mut ss), reading, mut now, _rest) = peers_that_stopped_reading(chunk_n, 1, mtu);
        let (cconn, sconn) = reading[0];
        let began = now;
        let (aggregates, copied) = (cs.stats.tso_aggregates, client.backend().tx_queue_stats().sge_packets);
        let (received, _) = stream_counted(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &payload, &mut now, 0);
        assert!(received == payload, "{chunk_n} chunks, mtu {mtu}: {} octets", received.len());
        assert!(client.backend().tx_queue_stats().sge_packets > copied, "{chunk_n} chunks, mtu {mtu}");
        assert_eq!(cs.stats.tso_aggregates > aggregates, mtu == 1_500, "{chunk_n} chunks");
        // Long before anybody gives a chunk back at a timeout.
        assert!(now - began < 50_000_000, "{chunk_n} chunks, mtu {mtu}: {} us", (now - began) / 1_000);
    }
}

/// What lies on the heap leaves in frames of their own once no chunk is left to copy an aggregate into, and
/// each needs a bounce buffer until the device has sent it. The fast path stops at the first blocked frame.
#[test]
fn e2e_frames_wait_for_a_bounce_buffer_and_a_drive_stops_at_the_first_blocked_frame() {
    let payload = pattern(512 * 1024, 7);
    let ((mut client, mut cs), (mut server, mut ss), reading, mut now, _rest) = peers_that_stopped_reading(4, 8, 1_500);
    for &(c, _) in &reading {
        assert_eq!(client.try_write(c, &payload, WriteOptions::default()).unwrap().accepted, payload.len());
    }
    let mut received = vec![Vec::new(); reading.len()];
    let (mut buf, mut evs) = (vec![0u8; 64 * 1024], [Event::NetworkStopped; 32]);
    // Leave room for one scalar after the first aggregate takes the last copy chunk.
    let bounce = client.backend().tx_ring().bounce_pool().clone();
    let held: Vec<_> = (1..bounce.free_count()).map(|_| bounce.copy_in_lease(b"held").unwrap()).collect();
    step(&mut client, now);
    assert_eq!(bounce.free_count(), 0);
    for _ in 0..16 {
        now += 100_000;
        let refused = client.backend().tx_nombuf();
        let report = client.drive(now, BUDGET).unwrap();
        assert!(report.tx_blocked && report.more_work && report.transmitted == 0);
        assert_eq!(client.backend().tx_nombuf() - refused, 1);
    }
    drop(held);
    for _ in 0..4_000 {
        now += 100_000;
        step(&mut client, now);
        pump(&client, &mut cs, &server, &mut ss);
        step(&mut server, now);
        for (&(_, s), received) in reading.iter().zip(&mut received) {
            while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(s, &mut buf) && len != 0 { received.extend_from_slice(&buf[..len]); }
        }
        pump(&client, &mut cs, &server, &mut ss);
        let _ = (client.drain_events(&mut evs), server.drain_events(&mut evs));
        if received.iter().all(|r| r.len() == payload.len()) { break; }
    }
    assert!(received.iter().all(|r| *r == payload), "{:?}", received.iter().map(Vec::len).collect::<Vec<_>>());
}

fn jumbo_transfer(server_rx_buf: u16) -> (SimNic, SimNic, Network<Iavf<Arc<MockBar>>>, usize) {
    let (mut client, mut server) = make_pair(make_iavf(&EpSpec::jumbo(9216)), make_iavf(&EpSpec::jumbo(server_rx_buf)), 9000, (0x55, 0x66));
    let (mut cs, mut ss, mut now) = (SimNic::default(), SimNic::default(), 1_000_000u64);
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 7000, &mut now, false);
    let payload = pattern(1024 * 1024, 3);
    let (received, fast_rx) = stream_counted(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &payload, &mut now, 8948);
    assert!(received == payload && ss.stats.max_rx_frame > 8_900 && cs.stats.l4_offloaded > 0);
    assert!(cs.stats.tso_aggregates > 0 && cs.stats.tso_segments > cs.stats.tso_aggregates);
    assert_eq!((server.backend().rx_queue_stats().error_descs, server.backend().rx_frames_outstanding()), (0, Some(0)));
    (cs, ss, server, fast_rx)
}

#[test]
fn e2e_jumbo_9000_mtu_single_slot_zero_copy() {
    let (_cs, ss, server, fast_rx) = jumbo_transfer(9216);
    assert!(fast_rx > 0 && ss.stats.rx_multiseg_frames == 0 && server.backend().rx_queue_stats().multiseg_packets == 0);
}

#[test]
fn e2e_jumbo_9000_mtu_scatter_into_2048_buffers() {
    let (_cs, ss, server, _) = jumbo_transfer(2048);
    let rx = server.backend().rx_ring();
    assert!(ss.stats.rx_multiseg_frames > 0 && rx.stats.multiseg_packets > 0);
    assert_eq!(rx.buf_pool().free_count() + usize::from(rx.posted_count()), rx.buf_pool().num_slots() as usize);
}

#[test]
fn e2e_e810_port_boot_flex22_fdir_mark_to_ntcp() {
    let mut pf_cfg = e810_pf_cfg();
    pf_cfg.max_queue_pairs = 1;
    let dev = MockDevice::new(pf_cfg);
    let pf = Arc::clone(&dev.pf);
    pf.regs.set_vfr_state(VfrState::InProgress);
    pf.st().reset_countdown = 2;
    pf.regs.write_tx_tail(0, 123);
    pf.regs.write_tx_tail(1, 77);
    let mut cfg = small_port_config(2, 1500);
    (cfg.rss, cfg.promiscuous) = (true, true);
    let port = Port::start_with_device(dev, cfg).unwrap();

    assert_eq!((port.rxdid(), port.mac(), port.queues()), (RXDID_COMMS_OVS_1, SERVER_MAC, 2));
    assert!(pf.st().tx_tails_at_enable == [0, 0] && port.capabilities().supports_fdir() && !port.reset_detected());
    {
        let st = pf.st();
        let pos = |op: u32| st.received_ops.iter().rposition(|(o, _)| *o == op).unwrap();
        assert!(st.received_ops.iter().any(|(o, _)| *o == OP_REQUEST_QUEUES));
        assert!(pos(OP_GET_VF_RESOURCES) < pos(OP_GET_SUPPORTED_RXDIDS) && pos(OP_GET_SUPPORTED_RXDIDS) < pos(OP_CONFIG_VSI_QUEUES));
        assert!(pos(OP_CONFIG_VSI_QUEUES) < pos(OP_CONFIG_IRQ_MAP) && pos(OP_CONFIG_IRQ_MAP) < pos(OP_CONFIG_RSS_KEY));
        assert!(pos(OP_CONFIG_RSS_LUT) < pos(OP_ENABLE_QUEUES) && pos(OP_ADD_ETH_ADDR) < pos(OP_ENABLE_QUEUES));
        assert!(st.received_ops.iter().any(|(o, _)| *o == OP_CONFIG_PROMISCUOUS_MODE));
        assert_eq!((st.enabled_rx_mask, st.last_rss_lut.len(), st.last_rss_key.len()), (0b11, 64, 52));
        for q in &st.configured_rxqs {
            assert_eq!((q.rxdid, q.databuffer_size, q.max_pkt_size, q.crc_disable, q.rx_timestamp), (RXDID_COMMS_OVS_1, 2048, 1526, false, false));
        }
    }
    let reta: Vec<u16> = (0..64).map(|i| (i % 2) as u16 ^ 1).collect();
    port.set_rss_reta(&reta).unwrap();
    assert!(port.rss().unwrap().reta == reta && pf.st().last_rss_lut[0] == 1 && port.device_counters().unwrap().rx_missed == ntcp_io::Measurement::Measured(17));
    pf.st().cfg.stats_error = Some(STATUS_ERR_NOT_SUPPORTED);
    assert_eq!(port.device_counters().unwrap_err().kind(), io::ErrorKind::Unsupported);
    pf.st().cfg.stats_error = None;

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

    let (mut client, mut server) = make_pair(make_iavf(&EpSpec::std()), server_q, 1500, (0x77, 0x88));
    let (mut cs, mut ss, mut now) = (SimNic::default(), SimNic::with_pf(Arc::clone(&pf), false), 1_000_000u64);
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 9443, &mut now, true);
    echo_rounds(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &mut now, &[96; 16]);
    assert!(server.fast_path_stats().flow_marks_installed > 0 && ss.stats.rx_marked_frames > 0);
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
    (cfg.rss, cfg.rx_timestamps) = (true, true);
    let port = Port::start_with_device(dev, cfg).unwrap();
    assert!(port.rxdid() == RXDID_LEGACY_32B && !port.capabilities().supports_fdir() && port.clock().is_none());
    assert_eq!((port.capabilities().rss_key_size, port.capabilities().rss_lut_size), (0, 0));
    let x710_rss = port.rss().expect("legacy RSS");
    assert_eq!((x710_rss.key.len(), x710_rss.reta.len()), (52, 64));
    assert_eq!(port.read_clock().unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert!(!pf.st().received_ops.iter().any(|(o, _)| *o == OP_GET_SUPPORTED_RXDIDS || *o == OP_CONFIG_RSS_KEY));
    assert_eq!(port.flow_tcp_4tuple(CLIENT_IP, SERVER_IP, 1, 2, 0, Some(5)).unwrap_err().kind(), io::ErrorKind::Unsupported);
    let mut flex = small_port_config(1, 1500);
    flex.rx_descriptor_format = RxDescriptorFormat::FlexCommsOvs1;
    assert_eq!(Port::start_with_device(MockDevice::new(x710_pf_cfg()), flex).unwrap_err().kind(), io::ErrorKind::Unsupported);

    let server_q = port.take_queue(0).unwrap().into_hosted();
    assert!(!server_q.timestamp_capabilities().rx_hardware);
    let (mut client, mut server) = make_pair(make_iavf(&EpSpec::std()), server_q, 1500, (0x99, 0xAA));
    let (mut cs, mut ss, mut now) = (SimNic::default(), SimNic::with_pf(Arc::clone(&pf), false), 1_000_000u64);
    let (cconn, sconn) = establish(&mut client, &mut cs, &mut server, &mut ss, 8443, &mut now, false);
    let payload = pattern(256 * 1024, 11);
    let (received, _) = stream_counted(&mut client, &mut cs, &mut server, &mut ss, cconn, sconn, &payload, &mut now, 0);
    assert!(received == payload && ss.stats.rx_marked_frames == 0 && server.backend().rx_queue_stats().error_descs == 0);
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
    assert!(pf.st().received_ops.iter().any(|(o, _)| *o == OP_1588_PTP_GET_CAPS) && pf.st().configured_rxqs.iter().all(|q| q.rx_timestamp));
    let clock = port.clock().expect("PTP clock active");
    assert!(matches!(clock.domain, ClockDomain::Device(_)) && clock.unit == TimestampUnit::Nanoseconds);

    let mut q = port.take_queue(0).unwrap().into_hosted();
    let caps = q.timestamp_capabilities();
    assert!(caps.rx_hardware && !caps.tx_hardware && !q.fast_path_burst_supported() && q.tx_scheduling_capabilities().is_none());

    let (start, mut cal, mut last) = (Instant::now(), ClockCalibration::new(8).unwrap(), 0);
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
    let (mut sim, mut frame, mut out) = (SimNic::with_pf(Arc::clone(&pf), true), vec![0u8; 60], vec![0u8; 2048]);
    frame[0..6].copy_from_slice(&SERVER_MAC);
    frame[6..12].copy_from_slice(&CLIENT_MAC);
    frame[12..14].copy_from_slice(&[0x08, 0x06]);
    for delta in [-1_000_000i64, 300, 400_000_000, 0x1_0000] {
        let hw = phc_cache.wrapping_add_signed(delta);
        pf.st().cfg.phc_time_ns = hw;
        assert!(sim.deliver_one(q.iavf(), &frame));
        let ts = q.receive_with_metadata(&mut out).unwrap().unwrap().timestamps.hardware.unwrap();
        assert_eq!((ts.value, ts.clock), (hw, clock));
        if delta > 0x10 { assert_ne!(hw >> 32, phc_cache >> 32); }
    }
    assert_eq!(sim.stats.rx_timestamped_frames, 4);
}

#[test]
fn pf_reset_impending_event_and_vfgen_rstat_fail_fast() {
    for via_vfr in [false, true] {
        let dev = MockDevice::new(e810_pf_cfg());
        let pf = Arc::clone(&dev.pf);
        let port = Port::start_with_device(dev, small_port_config(1, 1500)).unwrap();
        let q = port.take_queue(0).unwrap().into_hosted();
        if !via_vfr {
            assert!(port.check_events().unwrap().is_empty() && !port.reset_detected() && !q.reset_detected());
            pf.inject_event(PfEvent::LinkChange { link_up: true, link_speed_mbps: 100_000, severity: 0 });
            pf.inject_event(PfEvent::ResetImpending { severity: PF_EVENT_SEVERITY_CERTAIN_DOOM });
            assert!(port.check_events().unwrap().contains(&PfEvent::ResetImpending { severity: PF_EVENT_SEVERITY_CERTAIN_DOOM }));
            assert!(port.reset_detected() && q.reset_detected());
        } else {
            pf.regs.set_vfr_state(VfrState::InProgress);
            assert!(q.reset_detected() && port.reset_detected());
            assert_eq!(port.check_events().unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        }
        let (ops_before, t0) = (pf.st().received_ops.len(), Instant::now());
        drop((q, port));
        assert!(t0.elapsed() < Duration::from_secs(1) && pf.st().received_ops.len() == ops_before);
    }
}

#[test]
fn transmit_packet_contracts_and_tx_completion_counter() {
    let mut spec = EpSpec::std();
    spec.cfg.tcp_segmentation = true;
    let (mut io, mut sim) = (make_iavf(&spec), SimNic::default());

    let (hdr, body) = (tcp_header(54 + 4000, 0x10), vec![0xAB; 4000]);
    let mut src = io.tx_chunk_source();
    let mut chunk = src.allocate().unwrap();
    chunk.append(&body);
    let part = TxPart::Chunk(ntcp_io::ChunkSlice::new(&chunk, 0..body.len()).unwrap());
    let pkt = TxPacket { header: &hdr, payload: std::slice::from_ref(&part) };
    let tso = Some(TcpSegmentationRequest { segment_payload_len: 1448 });
    assert!(matches!(io.transmit_packet(&pkt, TransmitRequest { ipv4_checksum_offload: true, segmentation: tso, ..Default::default() }), Err(TransmitError::Unsupported)));
    assert_eq!(io.tx_ring().submissions_posted(), 0);

    assert_eq!(io.transmit_packet(&pkt, TransmitRequest { segmentation: tso, ..Default::default() }).unwrap(), TxOutcome::Submitted);
    drop(chunk);
    let mut small = tcp_header(54 + 10, 0x18);
    small.extend_from_slice(&[7; 10]);
    let seed = pseudo(&small, small.len() - 34);
    small[50..52].copy_from_slice(&seed.to_be_bytes());
    fill_ipv4_csum(&mut small);
    assert_eq!(io.transmit_tcp_checksum_offload(&small).unwrap(), TxOutcome::Submitted);
    io.flush_transmit().unwrap();
    assert_eq!((sim.drain_tx(&io).len(), sim.stats.tso_aggregates, io.tx_submissions_completed()), (4, 1, 0));
    assert_eq!((io.reclaim_transmit(usize::MAX).unwrap(), io.tx_submissions_completed()), (2, 2));
    assert_eq!(io.tx_chunks().free_count(), io.tx_chunks().chunk_count() as usize);

    // >8 data descriptors falls back cleanly to bounce copy.
    let mut frag_chunk = src.allocate().unwrap();
    frag_chunk.append(&[0x5A; 900]);
    let parts: Vec<_> = (0..9).map(|i| TxPart::Chunk(ntcp_io::ChunkSlice::new(&frag_chunk, i * 100..(i + 1) * 100).unwrap())).collect();
    let mut frag_hdr = tcp_header(54 + 900, 0x18);
    let mut full = frag_hdr.clone();
    full.extend_from_slice(&[0x5A; 900]);
    frag_hdr[50..52].copy_from_slice(&pseudo(&full, full.len() - 34).to_be_bytes());
    fill_ipv4_csum(&mut frag_hdr);
    assert_eq!(io.transmit_packet(&TxPacket { header: &frag_hdr, payload: &parts }, TransmitRequest { tcp_checksum_offload: true, ..Default::default() }).unwrap(), TxOutcome::Submitted);
    drop(parts);
    drop(frag_chunk);
    io.flush_transmit().unwrap();
    let frag_frames = sim.drain_tx(&io);
    assert_eq!((frag_frames.len(), frag_frames[0].len()), (1, 54 + 900));
    assert_eq!((io.reclaim_transmit(usize::MAX).unwrap(), io.tx_submissions_completed()), (1, 3));

    // Malformed non-IPv4/TCP in-place offload rejects cleanly and leaks zero bounce slots.
    let free_before = io.tx_ring().bounce_pool().free_count();
    let res = io.transmit_fast_path_in_place_staged(
        64, ntcp_io::FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true }, |buf| buf.fill(0xAA),
    );
    assert!(matches!(res, Err(TransmitError::InvalidInput)));
    assert_eq!((io.tx_ring().bounce_pool().free_count(), io.tx_ring().submissions_posted()), (free_before, 3));

    // Empty header with payload >= tx_copybreak falls back cleanly to gathered copy without WouldBlock or tx_nombuf.
    let empty_hdr_body = vec![0xCD; io.tx_copybreak() + 128];
    let mut eh_chunk = src.allocate().unwrap();
    eh_chunk.append(&empty_hdr_body);
    let eh_part = TxPart::Chunk(ntcp_io::ChunkSlice::new(&eh_chunk, 0..empty_hdr_body.len()).unwrap());
    let nombuf_before = io.tx_nombuf();
    assert_eq!(
        io.transmit_packet(&TxPacket { header: &[], payload: std::slice::from_ref(&eh_part) }, TransmitRequest::default()).unwrap(),
        TxOutcome::Submitted
    );
    assert_eq!(io.tx_nombuf(), nombuf_before);
    drop(eh_chunk);
    io.flush_transmit().unwrap();
    let eh_frames = sim.drain_tx(&io);
    assert_eq!((eh_frames.len(), &eh_frames[0][..]), (1, &empty_hdr_body[..]));
    assert_eq!(io.reclaim_transmit(usize::MAX).unwrap(), 1);

    // Truncated IPv6 TCP (< 74 B) returns InvalidInput; full IPv6 TCP (>= 74 B) returns Unsupported.
    let mut short_v6 = vec![0u8; 73];
    short_v6[12..14].copy_from_slice(&[0x86, 0xdd]);
    (short_v6[14], short_v6[20]) = (0x60, 6);
    assert!(matches!(
        io.transmit_packet(&TxPacket { header: &short_v6, payload: &[] }, TransmitRequest { tcp_checksum_offload: true, ..Default::default() }),
        Err(TransmitError::InvalidInput)
    ));
    let mut full_v6 = vec![0u8; 74];
    full_v6[12..14].copy_from_slice(&[0x86, 0xdd]);
    (full_v6[14], full_v6[20]) = (0x60, 6);
    assert!(matches!(
        io.transmit_packet(&TxPacket { header: &full_v6, payload: &[] }, TransmitRequest { tcp_checksum_offload: true, ..Default::default() }),
        Err(TransmitError::Unsupported)
    ));
}

/// An aggregate that has to be copied takes a chunk, and connections may hold all of them, but for a few,
/// until their peers acknowledge the very bytes that wait here. So it is refused while the device has
/// those few. Its sender falls back to frames, and those are copied into buffers of their own.
#[test]
fn an_aggregate_does_not_wait_for_a_chunk_to_be_copied_into() {
    let mut spec = EpSpec::std();
    (spec.cfg.tcp_segmentation, spec.chunk_n) = (true, 2);
    let (mut io, mut sim) = (make_iavf(&spec), SimNic::default());
    let mut source = io.tx_chunk_source();
    let mut held: Vec<_> = std::iter::from_fn(|| source.allocate()).collect();
    let mut heap = ntcp_io::TxChunk::heap(16_384);
    let body = pattern(12_000, 5);
    assert_eq!((held.len(), held[0].append(&body), heap.append(&body)), (1, 12_000, 12_000));

    let tso = TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1_448 }), ..Default::default() };
    let checksums = TransmitRequest { ipv4_checksum_offload: true, tcp_checksum_offload: true, ..Default::default() };
    let (header, mut frame) = (tcp_header(54 + 6_000, 0x10), tcp_header(54 + 1_448, 0x10));
    let seed = pseudo(&frame, 20 + 1_448);
    frame[50..52].copy_from_slice(&seed.to_be_bytes());
    let foreign = [TxPart::Chunk(ntcp_io::ChunkSlice::new(&heap, 0..6_000).unwrap())];
    assert_eq!(io.transmit_packet(&TxPacket { header: &header, payload: &foreign }, tso).unwrap(), TxOutcome::Submitted);
    {
        let part = |chunk, from, len| TxPart::Chunk(ntcp_io::ChunkSlice::new(chunk, from..from + len).unwrap());
        // In more pieces than the device takes, and in none of its chunks.
        let pieces: Vec<_> = (0..60).map(|i| part(&held[0], i * 200, 100)).collect();
        for (payload, first) in [(&pieces[..], part(&held[0], 0, 1_448)), (&[part(&heap, 0, 6_000)][..], part(&heap, 0, 1_448))] {
            let sent = io.transmit_packet(&TxPacket { header: &header, payload }, tso);
            assert!(matches!(sent, Err(TransmitError::Unsupported)), "{sent:?}");
            let sent = io.transmit_packet(&TxPacket { header: &frame, payload: &[first] }, checksums);
            assert_eq!(sent.unwrap(), TxOutcome::Submitted);
        }
    }
    io.flush_transmit().unwrap();
    assert_eq!((sim.drain_tx(&io).len(), sim.stats.tso_aggregates), (5 + 2, 1));
    assert_eq!(io.transmit_packet(&TxPacket { header: &header, payload: &foreign }, tso).unwrap(), TxOutcome::Submitted);
    io.flush_transmit().unwrap();
    assert_eq!((sim.drain_tx(&io).len(), sim.stats.tso_aggregates), (5, 2));
}

/// With a chunk free to be copied into, an aggregate waits for room in a full ring, as frames do. The
/// device makes that room, so it is not refused.
#[test]
fn an_aggregate_waits_for_room_in_a_full_ring() {
    let mut spec = EpSpec::std();
    (spec.cfg.tcp_segmentation, spec.tx_desc) = (true, 128);
    let (mut io, mut sim) = (make_iavf(&spec), SimNic::default());
    let mut heap = ntcp_io::TxChunk::heap(16_384);
    assert_eq!(heap.append(&pattern(6_000, 5)), 6_000);
    let checksums = TransmitRequest { ipv4_checksum_offload: true, tcp_checksum_offload: true, ..Default::default() };
    let mut frame = tcp_header(54 + 1_448, 0x10);
    let seed = pseudo(&frame, 20 + 1_448);
    frame[50..52].copy_from_slice(&seed.to_be_bytes());
    let send = |io: &mut Iavf<_>, header: &[u8], len, request| {
        let payload = [TxPart::Chunk(ntcp_io::ChunkSlice::new(&heap, 0..len).unwrap())];
        io.transmit_packet(&TxPacket { header, payload: &payload }, request).unwrap()
    };
    // Of the 256 bounce buffers there are some left.
    let mut frames = 0;
    while send(&mut io, &frame, 1_448, checksums) == TxOutcome::Submitted {
        frames += 1;
    }
    assert!((64..128).contains(&frames), "{frames}");

    let tso = TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1_448 }), ..Default::default() };
    let header = tcp_header(54 + 6_000, 0x10);
    assert_eq!(send(&mut io, &header, 6_000, tso), TxOutcome::WouldBlock);
    assert_eq!(sim.drain_tx(&io).len(), frames);
    assert_eq!(send(&mut io, &header, 6_000, tso), TxOutcome::Submitted);
}

/// Data that lie in none of the device's chunks are copied. That is for nothing while the ring has no
/// room for the frame or aggregate, and its sender tries again and again until then. So the ring comes
/// first, but nothing that fits is refused.
#[test]
fn no_data_are_copied_before_the_ring_has_room() {
    let mut spec = EpSpec::std();
    (spec.cfg.tcp_segmentation, spec.tx_desc, spec.chunk_n) = (true, 128, 4);
    let tso = TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1_448 }), ..Default::default() };
    let mut heap = ntcp_io::TxChunk::heap(16_384);
    assert_eq!(heap.append(&[9; 6_000]), 6_000);
    let packet = |io: &mut Iavf<_>, len: usize, request| {
        let payload = [TxPart::Chunk(ntcp_io::ChunkSlice::new(&heap, 0..len).unwrap())];
        io.transmit_packet(&TxPacket { header: &tcp_header(54 + len, 0x10), payload: &payload }, request).unwrap()
    };
    // What is sent, and how many descriptors it takes. A long frame fits into no bounce buffer.
    let sends: [(&str, usize, &dyn Fn(&mut Iavf<Arc<MockBar>>) -> TxOutcome); 5] = [
        ("an aggregate", 2, &|io| packet(io, 6_000, tso)),
        ("a frame", 1, &|io| packet(io, 1_448, TransmitRequest::default())),
        ("a long frame", 1, &|io| packet(io, 4_000, TransmitRequest::default())),
        ("a long frame in one piece", 1, &|io| io.transmit(&[9; 4_000]).unwrap()),
        ("a long frame from the fast path", 1, &|io| {
            io.transmit_fast_path_copy_staged(&tcp_header(4_054, 0x10), &[9; 4_000], Default::default()).unwrap()
        }),
    ];
    let copied = |io: &Iavf<Arc<MockBar>>| [io.tx_ring().chunk_pool().dma(), io.tx_ring().bounce_pool().dma()].iter().any(|m| {
        // SAFETY: `io` keeps the mapping, and nobody writes to it meanwhile.
        unsafe { std::slice::from_raw_parts(m.as_ptr(), m.len()) }.contains(&9)
    });
    for (what, needs, send) in sends {
        for free in [needs, needs - 1] {
            let (mut io, mut sim, mut frames) = (make_iavf(&spec), SimNic::default(), 0);
            while io.tx_ring().free_descs() > free {
                assert_eq!(io.transmit(&[7; 1_500]).unwrap(), TxOutcome::Submitted);
                frames += 1;
            }
            if free < needs {
                for _ in 0..20 {
                    assert_eq!(send(&mut io), TxOutcome::WouldBlock, "{what}");
                }
                assert_eq!((copied(&io), io.tx_queue_stats().tx_nombuf), (false, 20), "{what}");
                assert_eq!(sim.drain_tx(&io).len(), frames);
            }
            assert_eq!((send(&mut io), copied(&io)), (TxOutcome::Submitted, true), "{what}, {free} free");
        }
    }
}

fn tcp_header(total: usize, flags: u8) -> Vec<u8> {
    let mut h = vec![0u8; 54];
    h[0..6].copy_from_slice(&SERVER_MAC);
    h[6..12].copy_from_slice(&CLIENT_MAC);
    h[12..14].copy_from_slice(&[0x08, 0x00]);
    (h[14], h[20], h[22], h[23], h[46], h[47]) = (0x45, 0x40, 64, 6, 5 << 4, flags);
    h[16..18].copy_from_slice(&((total - 14) as u16).to_be_bytes());
    h[26..30].copy_from_slice(&CLIENT_IP.octets());
    h[30..34].copy_from_slice(&SERVER_IP.octets());
    h[34..36].copy_from_slice(&4000u16.to_be_bytes());
    h[36..38].copy_from_slice(&9000u16.to_be_bytes());
    h[38..42].copy_from_slice(&1u32.to_be_bytes());
    h[48..50].copy_from_slice(&65535u16.to_be_bytes());
    h
}
