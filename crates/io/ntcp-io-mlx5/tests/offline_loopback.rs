//! Offline end-to-end integration tests wiring two pure-Rust [`Mlx5`] queues
//! through a wire-faithful software ConnectX NIC emulator and driving real
//! [`ntcp_native::Network`] TCP handshakes, fast-path burst RX, zero-copy
//! in-place SQ eMPW TX, Regular RQ, MPRQ + hardware TCP LRO, TSO
//! (`MLX5_OPCODE_LSO`) + `Mlx5ChunkSource` zero-copy MR SGEs, hardware RX/TX
//! timestamps, and Wait-on-Time scheduled TX — with zero real hardware required.

use ntcp_io::{
    ClockDescriptor, ClockDomain, PacketIo, RX_BURST_MAX, TimestampPoint, TimestampUnit,
    TransmitTime, TxCompletion, TxOutcome, TxTimestampRequest,
};
use ntcp_io_mlx5::{
    Mlx5, Mlx5Config, RxQueueKind,
    cqe::{
        Cqe64, MLX5_CQE_L2_OK, MLX5_CQE_L3_OK, MLX5_CQE_L4_OK, MLX5_CQE_RESP_SEND, build_rx_cqe,
        build_tx_cqe, cqe64_ptr_at,
    },
    mem::{AlignedRegion, HugepagePolicy},
    prm::{CqeSize, InlineMode, MiniCqeResFormat},
    ring::{
        CqRing, MPRQ_WQE_SIZE, Mlx5ChunkPool, MprqPool, MprqRing, RegularRqRing, RegularRxPool,
        SqConfig, SqRing, TxBouncePool,
    },
    wqe::{
        DS_SIZE, MLX5_ETH_WQE_L3_CSUM, MLX5_ETH_WQE_L4_CSUM, MLX5_OPCODE_ENHANCED_MPSW,
        MLX5_OPCODE_LSO, MLX5_OPCODE_SEND, MLX5_OPCODE_WAIT, MLX5_WQE_CTRL_CQ_UPDATE, WQEBB_SIZE,
        WqeCtrlSeg, WqeDataSeg, WqeEthSeg, WqeInlineHeader, ds_to_wqebbs, eth_seg_ds_count,
        inline_seg_ds_count,
    },
};
use ntcp_native::{
    CallerTimebase, EthernetNextHop, Event, FastPathReadyEvent, Link, Network, NetworkConfig,
    ReadOutcome, WorkBudget, WriteOptions,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ptr,
};

const NANOS: u64 = 1_000_000_000;
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 1);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 2);
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

// ---------------------------------------------------------------------------
// Wire-Faithful Software ConnectX NIC Emulator
// ---------------------------------------------------------------------------

struct SimEndpointMem {
    rx_cq_buf: AlignedRegion,
    _rx_cq_dbr: AlignedRegion,
    tx_cq_buf: AlignedRegion,
    _tx_cq_dbr: AlignedRegion,
    _rq_buf: AlignedRegion,
    _rq_dbr: AlignedRegion,
    _sq_buf: AlignedRegion,
    sq_dbr: AlignedRegion,
    _bf_buf: AlignedRegion,
    log_rx_cq: u8,
    log_tx_cq: u8,
    hw_sq_ci: u16,
    hw_rq_ci: u16,
    hw_rx_cq_pi: u32,
    hw_tx_cq_pi: u32,
    // MPRQ cursor state
    mprq_active_wqe: u16,
    mprq_next_stride: u16,
    mprq_strides_per_wqe: u16,
    mprq_stride_bytes: usize,
    mprq_two_byte_shift: bool,
    is_mprq: bool,
    sim_clock: u64,
}

impl SimEndpointMem {
    fn create(
        sq_wqebbs: u16,
        rq_size: u16,
        use_mprq: bool,
        cfg: Mlx5Config,
        wait_on_time: bool,
        tx_inline_max: usize,
    ) -> (Mlx5, Self) {
        let log_rx_cq = 9u8; // 512 CQEs
        let log_tx_cq = 9u8; // 512 CQEs
        let rx_cq_buf =
            AlignedRegion::allocate_ring((1 << log_rx_cq) * 64, HugepagePolicy::RegularOnly)
                .unwrap();
        let rx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let tx_cq_buf =
            AlignedRegion::allocate_ring((1 << log_tx_cq) * 64, HugepagePolicy::RegularOnly)
                .unwrap();
        let tx_cq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let rq_wqe_size = if use_mprq { MPRQ_WQE_SIZE } else { DS_SIZE };
        let rq_buf = AlignedRegion::allocate_ring(
            usize::from(rq_size) * rq_wqe_size,
            HugepagePolicy::RegularOnly,
        )
        .unwrap();
        let rq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let sq_buf = AlignedRegion::allocate_ring(
            usize::from(sq_wqebbs) * WQEBB_SIZE,
            HugepagePolicy::RegularOnly,
        )
        .unwrap();
        let sq_dbr = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();
        let bf_buf = AlignedRegion::allocate_ring(4096, HugepagePolicy::RegularOnly).unwrap();

        let rx_cq = unsafe {
            CqRing::new(
                rx_cq_buf.as_mut_ptr(),
                rx_cq_dbr.as_mut_ptr().cast(),
                log_rx_cq,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };
        let tx_cq = unsafe {
            CqRing::new(
                tx_cq_buf.as_mut_ptr(),
                tx_cq_dbr.as_mut_ptr().cast(),
                log_tx_cq,
                CqeSize::Bytes64,
                MiniCqeResFormat::Hash,
            )
        };

        let (rx, mprq_stride_bytes, mprq_strides_per_wqe) = if use_mprq {
            // 256 B strides, 512 strides/chunk (128 KiB chunks), 16 chunks for 4-entry MPRQ.
            let pool = MprqPool::new(
                u32::from(rq_size) * 4,
                8,
                9,
                0x1111_0001,
                HugepagePolicy::RegularOnly,
            )
            .unwrap();
            let mut mprq = unsafe {
                MprqRing::new(
                    rq_buf.as_mut_ptr(),
                    rq_dbr.as_mut_ptr().cast(),
                    rq_size,
                    true,
                    pool,
                )
            };
            assert_eq!(mprq.refill(usize::from(rq_size)), usize::from(rq_size));
            (RxQueueKind::Mprq(mprq), 256usize, 512u16)
        } else {
            let pool = RegularRxPool::new(
                u32::from(rq_size) * 4,
                2048,
                0x1111_0002,
                HugepagePolicy::RegularOnly,
            )
            .unwrap();
            let mut rq = unsafe {
                RegularRqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), rq_size, pool)
            };
            assert_eq!(rq.refill(usize::from(rq_size)), usize::from(rq_size));
            (RxQueueKind::Regular(rq), 0usize, 0u16)
        };

        let sq = unsafe {
            SqRing::new(
                sq_buf.as_mut_ptr(),
                sq_dbr.as_mut_ptr().cast(),
                bf_buf.as_mut_ptr(),
                SqConfig {
                    sqn: 0x100,
                    sq_wqebbs,
                    min_inline_mode: InlineMode::L2,
                    tx_inline_max,
                    empw_enabled: true,
                    wait_on_time_enabled: wait_on_time,
                    bf_size: 64,
                    tx_cqe_interval: 16,
                    ..Default::default()
                },
            )
        };
        let tx_chunks =
            Mlx5ChunkPool::new(16, 64 * 1024, 0x2222_0001, HugepagePolicy::RegularOnly).unwrap();
        let tx_bounce =
            TxBouncePool::new(64, 2048, 0x3333_0001, HugepagePolicy::RegularOnly).unwrap();

        let mlx5 = Mlx5::new(rx_cq, tx_cq, rx, sq, tx_chunks, tx_bounce, cfg);
        let mem = Self {
            rx_cq_buf,
            _rx_cq_dbr: rx_cq_dbr,
            tx_cq_buf,
            _tx_cq_dbr: tx_cq_dbr,
            _rq_buf: rq_buf,
            _rq_dbr: rq_dbr,
            _sq_buf: sq_buf,
            sq_dbr,
            _bf_buf: bf_buf,
            log_rx_cq,
            log_tx_cq,
            hw_sq_ci: 0,
            hw_rq_ci: 0,
            hw_rx_cq_pi: 0,
            hw_tx_cq_pi: 0,
            mprq_active_wqe: 0,
            mprq_next_stride: 0,
            mprq_strides_per_wqe,
            mprq_stride_bytes,
            mprq_two_byte_shift: true,
            is_mprq: use_mprq,
            sim_clock: 1_000_000,
        };
        (mlx5, mem)
    }

    fn read_sq_dbr(&self) -> u16 {
        let ptr = self.sq_dbr.as_ptr().cast::<u32>();
        unsafe { u32::from_be(ptr::read_volatile(ptr.add(crate::wqe_snd_dbr()))) as u16 }
    }

    fn write_tx_cqe(&mut self, wqe_bb: u16) {
        self.sim_clock += 100;
        let pi = self.hw_tx_cq_pi;
        let owner = ((pi >> self.log_tx_cq) & 1) as u8;
        let mask = (1usize << self.log_tx_cq) - 1;
        let slot = (pi as usize) & mask;
        let cqe = build_tx_cqe(owner, wqe_bb, 0x100, self.sim_clock);
        unsafe {
            ptr::write_volatile(
                cqe64_ptr_at(self.tx_cq_buf.as_mut_ptr(), slot, CqeSize::Bytes64),
                cqe,
            );
        }
        self.hw_tx_cq_pi = pi.wrapping_add(1);
    }

    fn write_rx_cqe_raw(&mut self, cqe: Cqe64) {
        let pi = self.hw_rx_cq_pi;
        let mask = (1usize << self.log_rx_cq) - 1;
        let slot = (pi as usize) & mask;
        unsafe {
            ptr::write_volatile(
                cqe64_ptr_at(self.rx_cq_buf.as_mut_ptr(), slot, CqeSize::Bytes64),
                cqe,
            );
        }
        self.hw_rx_cq_pi = pi.wrapping_add(1);
    }

    /// Parse newly rung WQEs from `sender.sq()` (`hw_sq_ci..sq_dbr`), perform
    /// hardware checksum offload + LSO segmentation, emit signaled TX CQEs, and
    /// return the wire Ethernet frames produced.
    fn drain_tx_wqes(&mut self, sender: &Mlx5) -> Vec<Vec<u8>> {
        let sq = sender.sq();
        let target_pi = self.read_sq_dbr();
        let mut frames = Vec::new();

        while self.hw_sq_ci != target_pi {
            let start_bb = self.hw_sq_ci;
            let ctrl_raw = sq.inspect_wqe_bytes(start_bb, 16);
            let ctrl = WqeCtrlSeg::from_bytes(ctrl_raw[0..16].try_into().unwrap());
            let ds_cnt = usize::from(ctrl.ds_count());
            let bb_cnt = ds_to_wqebbs(ds_cnt) as u16;
            let wqe_bytes = sq.inspect_wqe_bytes(start_bb, ds_cnt * DS_SIZE);

            match ctrl.opcode() {
                MLX5_OPCODE_WAIT => {
                    // Wait-on-Time pacing WQE emits no wire packet.
                }
                MLX5_OPCODE_ENHANCED_MPSW => {
                    let eth = WqeEthSeg::from_bytes(wqe_bytes[16..32].try_into().unwrap());
                    let mut ds_pos = 2usize;
                    while ds_pos < ds_cnt {
                        let off = ds_pos * DS_SIZE;
                        let inl =
                            WqeInlineHeader::from_bytes(wqe_bytes[off..off + 4].try_into().unwrap());
                        assert!(inl.is_inline(), "expected inline segment inside eMPW");
                        let len = inl.len() as usize;
                        let mut pkt = wqe_bytes[off + 4..off + 4 + len].to_vec();
                        apply_hw_tx_checksums(&mut pkt, eth.cs_flags);
                        frames.push(pkt);
                        ds_pos += inline_seg_ds_count(len);
                    }
                }
                MLX5_OPCODE_SEND => {
                    let eth = WqeEthSeg::from_bytes(wqe_bytes[16..32].try_into().unwrap());
                    let inl_hdr_sz = usize::from(eth.inline_hdr_sz());
                    let eth_ds = eth_seg_ds_count(inl_hdr_sz);
                    let mut pkt = Vec::new();
                    if inl_hdr_sz > 0 {
                        let first = inl_hdr_sz.min(2);
                        pkt.extend_from_slice(&eth.inline_hdr_start[..first]);
                        if inl_hdr_sz > 2 {
                            pkt.extend_from_slice(&wqe_bytes[32..32 + (inl_hdr_sz - 2)]);
                        }
                    }
                    let mut ds_pos = 1 + eth_ds;
                    while ds_pos < ds_cnt {
                        let off = ds_pos * DS_SIZE;
                        let word = u32::from_be_bytes(wqe_bytes[off..off + 4].try_into().unwrap());
                        if (word & 0x8000_0000) != 0 {
                            let len = (word & 0x7fff_ffff) as usize;
                            pkt.extend_from_slice(&wqe_bytes[off + 4..off + 4 + len]);
                            ds_pos += inline_seg_ds_count(len);
                        } else {
                            let dseg = WqeDataSeg::from_bytes(
                                wqe_bytes[off..off + 16].try_into().unwrap(),
                            );
                            let slice = unsafe {
                                std::slice::from_raw_parts(
                                    dseg.addr() as usize as *const u8,
                                    dseg.byte_count() as usize,
                                )
                            };
                            pkt.extend_from_slice(slice);
                            ds_pos += 1;
                        }
                    }
                    apply_hw_tx_checksums(&mut pkt, eth.cs_flags);
                    frames.push(pkt);
                }
                MLX5_OPCODE_LSO => {
                    let eth = WqeEthSeg::from_bytes(wqe_bytes[16..32].try_into().unwrap());
                    let mss = usize::from(eth.mss());
                    let inl_hdr_sz = usize::from(eth.inline_hdr_sz());
                    let eth_ds = eth_seg_ds_count(inl_hdr_sz);
                    let mut hdr = Vec::with_capacity(inl_hdr_sz);
                    hdr.extend_from_slice(&eth.inline_hdr_start[..inl_hdr_sz.min(2)]);
                    if inl_hdr_sz > 2 {
                        hdr.extend_from_slice(&wqe_bytes[32..32 + (inl_hdr_sz - 2)]);
                    }
                    let mut payload = Vec::new();
                    for ds_pos in (1 + eth_ds)..ds_cnt {
                        let off = ds_pos * DS_SIZE;
                        let dseg =
                            WqeDataSeg::from_bytes(wqe_bytes[off..off + 16].try_into().unwrap());
                        let slice = unsafe {
                            std::slice::from_raw_parts(
                                dseg.addr() as usize as *const u8,
                                dseg.byte_count() as usize,
                            )
                        };
                        payload.extend_from_slice(slice);
                    }
                    frames.extend(segment_lso_wqe(&hdr, &payload, mss));
                }
                other => panic!("unexpected SQ WQE opcode {other:#x}"),
            }

            if (ctrl.fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE) != 0 {
                self.write_tx_cqe(start_bb);
            }
            self.hw_sq_ci = start_bb.wrapping_add(bb_cnt);
        }

        frames
    }

    /// Deliver `frames` into `receiver`'s RQ/MPRQ + RX CQ.
    /// When `coalesce_lro` is true and `receiver` uses `MprqRing`, coalesces
    /// consecutive in-order TCP data frames into hardware LRO aggregates.
    fn deliver_rx_frames(
        &mut self,
        receiver: &Mlx5,
        frames: Vec<Vec<u8>>,
        coalesce_lro: bool,
    ) {
        if coalesce_lro && self.is_mprq {
            let grouped = coalesce_tcp_for_lro(frames);
            for (pkt, lro_segs, min_ttl, tcp_win, ack_seq, psh) in grouped {
                self.deliver_one_mprq(receiver, &pkt, lro_segs, min_ttl, tcp_win, ack_seq, psh);
            }
            return;
        }
        for pkt in frames {
            if self.is_mprq {
                self.deliver_one_mprq(receiver, &pkt, 0, 0, 0, 0, false);
            } else {
                self.deliver_one_regular(receiver, &pkt);
            }
        }
    }

    fn deliver_one_regular(&mut self, receiver: &Mlx5, pkt: &[u8]) {
        let RxQueueKind::Regular(rq) = receiver.rx() else {
            panic!("expected Regular RQ");
        };
        let wqe_idx = self.hw_rq_ci;
        let (slot_idx, dseg) = rq.posted_wqe_at(wqe_idx);
        assert_ne!(slot_idx, u32::MAX, "RX RQ ring starved in test");
        assert!(pkt.len() <= dseg.byte_count() as usize);
        unsafe {
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), dseg.addr() as usize as *mut u8, pkt.len());
        }
        self.hw_rq_ci = wqe_idx.wrapping_add(1);
        self.sim_clock += 50;
        let owner = ((self.hw_rx_cq_pi >> self.log_rx_cq) & 1) as u8;
        let is_ipv4_tcp = is_ipv4_tcp_frame(pkt);
        let cqe = build_rx_cqe(
            owner,
            wqe_idx,
            pkt.len() as u32,
            is_ipv4_tcp,
            is_ipv4_tcp,
            0x1234_5678,
            0,
            self.sim_clock,
        );
        self.write_rx_cqe_raw(cqe);
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_one_mprq(
        &mut self,
        receiver: &Mlx5,
        pkt: &[u8],
        lro_num_seg: u8,
        lro_min_ttl: u8,
        lro_tcp_win: u16,
        lro_ack_seq: u32,
        lro_psh: bool,
    ) {
        let shift = if self.mprq_two_byte_shift { 2usize } else { 0 };
        let needed_strides = (pkt.len() + shift).div_ceil(self.mprq_stride_bytes) as u16;
        let remaining = self.mprq_strides_per_wqe - self.mprq_next_stride;
        if needed_strides > remaining {
            // Emit filler CQE to consume remainder of current chunk and advance WQE.
            let owner = ((self.hw_rx_cq_pi >> self.log_rx_cq) & 1) as u8;
            let filler = Cqe64 {
                wqe_id: self.mprq_active_wqe.to_be(),
                wqe_counter: self.mprq_next_stride.to_be(),
                byte_cnt: ((0x8000u32 | u32::from(remaining)) << 16).to_be(),
                op_own: (MLX5_CQE_RESP_SEND << 4) | owner,
                ..Default::default()
            };
            self.write_rx_cqe_raw(filler);
            self.mprq_active_wqe = self.mprq_active_wqe.wrapping_add(1);
            self.mprq_next_stride = 0;
        }

        let RxQueueKind::Mprq(mprq) = receiver.rx() else {
            panic!("expected Mprq RQ");
        };
        let (chunk_idx, dseg) = mprq.posted_wqe_at(self.mprq_active_wqe);
        assert_ne!(chunk_idx, u32::MAX, "MPRQ starved in test");
        let start_stride = self.mprq_next_stride;
        let byte_off = usize::from(start_stride) * self.mprq_stride_bytes;
        assert!(byte_off + shift + pkt.len() <= dseg.byte_count() as usize);
        unsafe {
            let dst = (dseg.addr() as usize as *mut u8).add(byte_off);
            if shift == 2 {
                *dst = 0;
                *dst.add(1) = 0;
            }
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), dst.add(shift), pkt.len());
        }

        self.sim_clock += 50;
        let owner = ((self.hw_rx_cq_pi >> self.log_rx_cq) & 1) as u8;
        let is_ipv4_tcp = is_ipv4_tcp_frame(pkt);
        let cqe = Cqe64 {
            wqe_id: self.mprq_active_wqe.to_be(),
            wqe_counter: start_stride.to_be(),
            byte_cnt: ((u32::from(needed_strides) << 16) | ((pkt.len() + shift) as u32)).to_be(),
            srqn_lro_num_seg: (u32::from(lro_num_seg) << 24).to_be(),
            lro_tcppsh_abort_dupack: if lro_psh { 1 << 6 } else { 0 },
            lro_min_ttl,
            lro_tcp_win: lro_tcp_win.to_be(),
            lro_ack_seq_num: lro_ack_seq.to_be(),
            hds_ip_ext: if is_ipv4_tcp {
                MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK
            } else {
                MLX5_CQE_L2_OK
            },
            l4_l3_hdr_type: if is_ipv4_tcp { (2 << 2) | (4 << 4) } else { 0 },
            rss_hash_result: 0xabcd_1234u32.to_be(),
            rss_hash_type: if is_ipv4_tcp { 0x44 } else { 0 },
            timestamp_h: ((self.sim_clock >> 32) as u32).to_be(),
            timestamp_l: (self.sim_clock as u32).to_be(),
            op_own: (MLX5_CQE_RESP_SEND << 4) | owner,
            ..Default::default()
        };
        self.write_rx_cqe_raw(cqe);

        self.mprq_next_stride += needed_strides;
        if self.mprq_next_stride >= self.mprq_strides_per_wqe {
            self.mprq_active_wqe = self.mprq_active_wqe.wrapping_add(1);
            self.mprq_next_stride = 0;
        }
    }
}

fn wqe_snd_dbr() -> usize {
    ntcp_io_mlx5::wqe::MLX5_SND_DBR
}

fn is_ipv4_tcp_frame(pkt: &[u8]) -> bool {
    pkt.len() >= 54 && pkt[12..14] == [0x08, 0x00] && (pkt[14] >> 4) == 4 && pkt[23] == 6
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn compute_ipv4_tcp_checksum(ip_and_tcp: &[u8], ihl: usize) -> u16 {
    let tcp = &ip_and_tcp[ihl..];
    let mut sum = 0u32;
    for &pair in ip_and_tcp[12..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(pair));
    }
    sum += 6u32; // TCP
    sum += tcp.len() as u32;
    let mut i = 0;
    while i + 1 < tcp.len() {
        if i != 16 {
            sum += u32::from(u16::from_be_bytes([tcp[i], tcp[i + 1]]));
        }
        i += 2;
    }
    if i < tcp.len() {
        sum += u32::from(tcp[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn apply_hw_tx_checksums(pkt: &mut [u8], cs_flags: u8) {
    if cs_flags == 0 || pkt.len() < 34 || pkt[12..14] != [0x08, 0x00] {
        return;
    }
    let ihl = usize::from(pkt[14] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < 14 + ihl {
        return;
    }
    if (cs_flags & MLX5_ETH_WQE_L3_CSUM) != 0 {
        pkt[24] = 0;
        pkt[25] = 0;
        let csum = internet_checksum(&pkt[14..14 + ihl]);
        pkt[24..26].copy_from_slice(&csum.to_be_bytes());
    }
    if (cs_flags & MLX5_ETH_WQE_L4_CSUM) != 0 && pkt[23] == 6 && pkt.len() >= 14 + ihl + 20 {
        let tcp_off = 14 + ihl;
        pkt[tcp_off + 16] = 0;
        pkt[tcp_off + 17] = 0;
        let csum = compute_ipv4_tcp_checksum(&pkt[14..], ihl);
        pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&csum.to_be_bytes());
    }
}

/// Emulate ConnectX hardware `MLX5_OPCODE_LSO` segmentation:
/// cuts `payload` into `mss`-byte segments, updates IPv4 `tot_len`, `id`,
/// TCP `seq`, keeps `PSH`/`FIN` only on the last segment, and computes L3+L4
/// checksums on every emitted segment.
fn segment_lso_wqe(hdr: &[u8], payload: &[u8], mss: usize) -> Vec<Vec<u8>> {
    assert!(hdr.len() >= 54 && hdr[12..14] == [0x08, 0x00]);
    let ihl = usize::from(hdr[14] & 0x0f) * 4;
    let tcp_off = 14 + ihl;
    let base_ip_id = u16::from_be_bytes([hdr[18], hdr[19]]);
    let base_seq = u32::from_be_bytes(hdr[tcp_off + 4..tcp_off + 8].try_into().unwrap());
    let orig_flags = hdr[tcp_off + 13];

    let num_segs = payload.len().div_ceil(mss);
    let mut out = Vec::with_capacity(num_segs);
    for (idx, chunk) in payload.chunks(mss).enumerate() {
        let is_last = idx + 1 == num_segs;
        let mut seg = Vec::with_capacity(hdr.len() + chunk.len());
        seg.extend_from_slice(hdr);
        seg.extend_from_slice(chunk);

        let ip_len = (seg.len() - 14) as u16;
        seg[16..18].copy_from_slice(&ip_len.to_be_bytes());
        seg[18..20].copy_from_slice(&base_ip_id.wrapping_add(idx as u16).to_be_bytes());
        let seq = base_seq.wrapping_add((idx * mss) as u32);
        seg[tcp_off + 4..tcp_off + 8].copy_from_slice(&seq.to_be_bytes());
        if !is_last {
            // ConnectX clears PSH (0x08) and FIN (0x01) on non-final segments.
            seg[tcp_off + 13] = orig_flags & !(0x08 | 0x01);
        }
        apply_hw_tx_checksums(&mut seg, MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM);
        out.push(seg);
    }
    out
}

type LroFrame = (Vec<u8>, u8, u8, u16, u32, bool);

/// Emulate ConnectX hardware TCP LRO coalescing on consecutive same-flow
/// full-size TCP data segments (leaving IP `tot_len` and TCP `ack`/`win`/`psh`
/// for `apply_lro_header_fixup`, just as real ConnectX hardware does).
fn coalesce_tcp_for_lro(frames: Vec<Vec<u8>>) -> Vec<LroFrame> {
    let mut out: Vec<LroFrame> = Vec::new();
    let mut i = 0;
    while i < frames.len() {
        let first = &frames[i];
        if !is_ipv4_tcp_frame(first) {
            out.push((first.clone(), 0, 0, 0, 0, false));
            i += 1;
            continue;
        }
        let ihl = usize::from(first[14] & 0x0f) * 4;
        let tcp_off = 14 + ihl;
        let tcp_len = usize::from(first[tcp_off + 12] >> 4) * 4;
        let hdr_len = tcp_off + tcp_len;
        let flags0 = first[tcp_off + 13];
        let payload0 = first.len() - hdr_len;
        // Only coalesce pure ACK/PSH data segments with matching MSS-sized head.
        if payload0 == 0 || (flags0 & !(0x10 | 0x08)) != 0 || (flags0 & 0x10) == 0 {
            out.push((first.clone(), 0, 0, 0, 0, false));
            i += 1;
            continue;
        }
        let mut combined = first.clone();
        let mut segs = 1u8;
        let mut next_seq =
            u32::from_be_bytes(first[tcp_off + 4..tcp_off + 8].try_into().unwrap())
                .wrapping_add(payload0 as u32);
        let mut min_ttl = first[22];
        let mut last_win = u16::from_be_bytes([first[tcp_off + 14], first[tcp_off + 15]]);
        let mut last_ack = u32::from_be_bytes(first[tcp_off + 8..tcp_off + 12].try_into().unwrap());
        let mut saw_psh = (flags0 & 0x08) != 0;

        let mut j = i + 1;
        while j < frames.len() && segs < 8 && !saw_psh {
            let nxt = &frames[j];
            if !is_ipv4_tcp_frame(nxt) || nxt.len() <= hdr_len {
                break;
            }
            let nxt_ihl = usize::from(nxt[14] & 0x0f) * 4;
            let nxt_tcp_len = usize::from(nxt[14 + nxt_ihl + 12] >> 4) * 4;
            if 14 + nxt_ihl + nxt_tcp_len != hdr_len {
                break;
            }
            // Same IPv4 4-tuple and contiguous TCP sequence number.
            if nxt[26..34] != first[26..34] || nxt[tcp_off..tcp_off + 4] != first[tcp_off..tcp_off + 4] {
                break;
            }
            let seq = u32::from_be_bytes(nxt[tcp_off + 4..tcp_off + 8].try_into().unwrap());
            let fl = nxt[tcp_off + 13];
            if seq != next_seq || (fl & !(0x10 | 0x08)) != 0 || (fl & 0x10) == 0 {
                break;
            }
            let pay = &nxt[hdr_len..];
            if combined.len() + pay.len() > 60_000 {
                break;
            }
            combined.extend_from_slice(pay);
            next_seq = next_seq.wrapping_add(pay.len() as u32);
            min_ttl = min_ttl.min(nxt[22]);
            last_win = u16::from_be_bytes([nxt[tcp_off + 14], nxt[tcp_off + 15]]);
            last_ack = u32::from_be_bytes(nxt[tcp_off + 8..tcp_off + 12].try_into().unwrap());
            saw_psh = (fl & 0x08) != 0;
            segs += 1;
            j += 1;
        }
        if segs > 1 {
            out.push((combined, segs, min_ttl, last_win, last_ack, saw_psh));
        } else {
            out.push((combined, 0, 0, 0, 0, false));
        }
        i = j;
    }
    out
}

fn make_net_config(local_ip: Ipv4Addr, local_mac: [u8; 6], peer_mac: [u8; 6]) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::V4(local_ip), 1500);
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

/// Transfer all rung TX WQEs between client & server and reclaim TX completions.
fn pump_wire(
    client: &mut Network<Mlx5>,
    client_mem: &mut SimEndpointMem,
    server: &mut Network<Mlx5>,
    server_mem: &mut SimEndpointMem,
    server_lro: bool,
) -> (usize, usize) {
    let c2s = client_mem.drain_tx_wqes(client.backend());
    let s2c = server_mem.drain_tx_wqes(server.backend());
    let c2s_n = c2s.len();
    let s2c_n = s2c.len();
    if !c2s.is_empty() {
        server_mem.deliver_rx_frames(server.backend(), c2s, server_lro);
    }
    if !s2c.is_empty() {
        client_mem.deliver_rx_frames(client.backend(), s2c, false);
    }
    (c2s_n, s2c_n)
}

// ---------------------------------------------------------------------------
// Integration Test 1: Full TCP Handshake + Fast-Path Burst RX + In-Place TX
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_tcp_handshake_fast_path_burst_rx_and_in_place_tx() {
    let (client_io, mut client_mem) =
        SimEndpointMem::create(128, 64, false, Mlx5Config::default(), false, 256);
    let (server_io, mut server_mem) =
        SimEndpointMem::create(128, 64, false, Mlx5Config::default(), false, 256);

    assert!(client_io.fast_path_in_place_tx_supported());
    assert!(server_io.fast_path_in_place_tx_supported());
    assert!(client_io.fast_path_burst_supported());
    assert_eq!(client_io.tx_completion(), TxCompletion::Counter);

    let mut client = Network::new(
        make_net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC),
        client_io,
        [0x11; 32],
        0,
    )
    .unwrap();
    let mut server = Network::new(
        make_net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC),
        server_io,
        [0x22; 32],
        0,
    )
    .unwrap();

    assert!(server.fast_path_supported());
    assert!(client.fast_path_supported());

    let listener = server.listen(8080, 16).unwrap();
    let client_conn = client
        .connect(SocketAddr::new(IpAddr::V4(SERVER_IP), 8080))
        .unwrap();
    let _ = client.set_nodelay(client_conn, true);

    let budget = WorkBudget::new(64, 64, 64, 64);
    let mut now = 1_000_000u64;
    let mut server_conn = None;
    let mut client_connected = false;
    let mut evs = [Event::NetworkStopped; 32];

    for _ in 0..20 {
        now += 1_000_000;
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, false);

        let dc = client.drain_events(&mut evs);
        for &e in &evs[..dc.written] {
            if e == Event::Connected(client_conn) {
                client_connected = true;
            }
        }
        let ds = server.drain_events(&mut evs);
        for &e in &evs[..ds.written] {
            if e == Event::Acceptable(listener) {
                let id = server.accept(listener).unwrap();
                let _ = server.set_nodelay(id, true);
                server_conn = Some(id);
            }
        }
        if client_connected && server_conn.is_some() {
            break;
        }
    }
    let server_conn = server_conn.expect("server must accept TCP connection");
    assert!(client_connected, "client must complete 3-way TCP handshake");

    // Exchange 16 small RPC echoes (64 B, fits `tx_inline_max` -> in-place SQ eMPW TX)
    // plus 4 medium echoes (600 B, > `tx_inline_max = 256` -> clean fallback to bounce/copy_staged!).
    let mut fast_ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
    let mut buf = vec![0u8; 4096];

    for round in 0..20usize {
        let msg_len = if round < 16 { 64 } else { 600 };
        let payload: Vec<u8> = (0..msg_len)
            .map(|i| ((round * 31 + i * 7) & 0xff) as u8)
            .collect();

        // Client sends request (via fast-path TX when graduated, else try_write).
        if client
            .try_write_fast_path(client_conn, &payload, now)
            .is_none()
        {
            assert_eq!(
                client
                    .try_write(client_conn, &payload, WriteOptions::default())
                    .unwrap()
                    .accepted,
                msg_len
            );
        }

        let mut received = Vec::with_capacity(msg_len);
        for _ in 0..20 {
            now += 500_000;
            client.drive(now, budget).unwrap();
            pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, false);

            // Server runs burst fast-path RX + in-place fast-path TX echo!
            let summary = server
                .drive_fast_path(now, RX_BURST_MAX, &mut fast_ready)
                .unwrap();
            for r in &fast_ready[..summary.fast_ready] {
                if let Some(n) = server.try_read_fast_rx(r.conn_id, &mut buf)
                    && server
                        .try_write_fast_path(r.conn_id, &buf[..n], now)
                        .is_none()
                {
                    assert_eq!(
                        server
                            .try_write(r.conn_id, &buf[..n], WriteOptions::default())
                            .unwrap()
                            .accepted,
                        n
                    );
                }
            }
            server.finish_fast_path_rx_burst().unwrap();
            if summary.slow_work_pending || summary.slow_packets > 0 {
                server.drive(now, budget).unwrap();
                if let Ok(ReadOutcome::Data { len, .. }) = server.try_read(server_conn, &mut buf)
                    && len > 0
                {
                    assert_eq!(
                        server
                            .try_write(server_conn, &buf[..len], WriteOptions::default())
                            .unwrap()
                            .accepted,
                        len
                    );
                }
                let _ = server.drain_events(&mut evs);
            }

            pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, false);
            client.drive(now, budget).unwrap();
            let _ = client.drain_events(&mut evs);
            while let Ok(ReadOutcome::Data { len, .. }) = client.try_read(client_conn, &mut buf) {
                if len == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..len]);
            }
            if received.len() == msg_len {
                break;
            }
        }
        assert_eq!(received, payload, "echo mismatch on round {round}");
    }

    // Verify TX completions advanced via Counter, eMPW + inline + bounce paths all ran!
    assert!(client.backend().tx_submissions_completed() > 0);
    assert!(server.backend().tx_submissions_completed() > 0);
    assert!(server.backend().tx_queue_stats().empw_packets > 0);
    assert!(server.backend().tx_queue_stats().inline_packets > 0);
    assert!(server.backend().tx_queue_stats().bounce_packets > 0);
    assert!(client.backend().rx_queue_stats().packets > 0);
    assert!(server.backend().rx_queue_stats().packets > 0);
}

// ---------------------------------------------------------------------------
// Integration Test 2: TSO (`MLX5_OPCODE_LSO`) + `Mlx5ChunkSource` Zero-Copy
//                     + MPRQ Hardware TCP LRO End-to-End
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_tso_zero_copy_chunks_and_mprq_hardware_lro() {
    let client_cfg = Mlx5Config {
        tcp_segmentation: true,
        max_lso_bytes: 65_535,
        ..Default::default()
    };
    let server_cfg = Mlx5Config {
        rx_lro: true,
        ..Default::default()
    };

    let (client_io, mut client_mem) =
        SimEndpointMem::create(256, 64, false, client_cfg, false, 256);
    let (server_io, mut server_mem) =
        SimEndpointMem::create(256, 8, true, server_cfg, false, 256);

    assert!(client_io.tcp_segmentation_capabilities().is_some());
    assert!(server_io.rx_lro_enabled());
    assert!(matches!(
        server_io.rx_mode(),
        ntcp_io_mlx5::RxMode::StridingMprq { .. }
    ));

    let mut client = Network::new(
        make_net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC),
        client_io,
        [0x33; 32],
        0,
    )
    .unwrap();
    let mut server = Network::new(
        make_net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC),
        server_io,
        [0x44; 32],
        0,
    )
    .unwrap();

    let listener = server.listen(9090, 16).unwrap();
    let client_conn = client
        .connect(SocketAddr::new(IpAddr::V4(SERVER_IP), 9090))
        .unwrap();

    let budget = WorkBudget::new(64, 64, 64, 64);
    let mut now = 1_000_000u64;
    let mut server_conn = None;
    let mut evs = [Event::NetworkStopped; 32];

    for _ in 0..20 {
        now += 1_000_000;
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, true);
        let _ = client.drain_events(&mut evs);
        let ds = server.drain_events(&mut evs);
        for &e in &evs[..ds.written] {
            if e == Event::Acceptable(listener) {
                server_conn = Some(server.accept(listener).unwrap());
            }
        }
        if server_conn.is_some() {
            break;
        }
    }
    let server_conn = server_conn.expect("server must accept connection");

    // Stream 64 KiB from client -> server: exercises TSO (`MLX5_OPCODE_LSO`) +
    // zero-copy `Mlx5ChunkSource` SGEs on TX and MPRQ + HW LRO coalescing on RX!
    let total_bytes = 64 * 1024usize;
    let payload: Vec<u8> = (0..total_bytes)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8)
        .collect();

    let mut sent = 0usize;
    let mut received = Vec::with_capacity(total_bytes);
    let mut read_buf = vec![0u8; 16 * 1024];

    for _ in 0..200 {
        now += 500_000;
        while sent < total_bytes {
            match client.try_write(client_conn, &payload[sent..], WriteOptions::default()) {
                Ok(receipt) if receipt.accepted == 0 => break,
                Ok(receipt) => sent += receipt.accepted,
                Err(e) if e.is_would_block() => break,
                Err(e) => panic!("client write failed: {e}"),
            }
        }
        client.drive(now, budget).unwrap();
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, true);
        server.drive(now, budget).unwrap();
        while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(server_conn, &mut read_buf) {
            if len == 0 {
                break;
            }
            received.extend_from_slice(&read_buf[..len]);
        }
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, true);
        let _ = client.drain_events(&mut evs);
        let _ = server.drain_events(&mut evs);
        if received.len() == total_bytes {
            break;
        }
    }

    assert_eq!(received.len(), total_bytes, "must receive full 64 KiB stream");
    assert_eq!(received, payload, "64 KiB TSO+LRO payload must match byte-for-byte");

    // Final TX completion drain so all zero-copy MR chunks recycle.
    for _ in 0..4 {
        now += 500_000;
        client.drive(now, budget).unwrap();
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, true);
    }

    assert!(
        client.backend().tx_queue_stats().lso_wqes > 0,
        "client must emit hardware MLX5_OPCODE_LSO TSO WQEs"
    );
    assert!(
        client.backend().tx_queue_stats().sge_packets > 0,
        "client must use zero-copy MR SGEs from Mlx5ChunkSource"
    );
    assert!(
        server.backend().rx_queue_stats().lro_packets > 0,
        "server MPRQ must receive hardware LRO coalesced frames"
    );
    assert_eq!(
        server.backend().rx_frames_outstanding(),
        Some(0),
        "all borrowed MPRQ frames must be released after reading"
    );
}

// ---------------------------------------------------------------------------
// Integration Test 3: Wait-on-Time Scheduled TX + Hardware TX Timestamps
// ---------------------------------------------------------------------------

#[test]
fn wait_on_time_scheduled_tx_and_hw_tx_timestamps_wire_roundtrip() {
    let clock = ClockDescriptor {
        domain: ClockDomain::Device(9),
        unit: TimestampUnit::RawTicks { identity: 99 },
    };
    let cfg = Mlx5Config {
        rx_timestamp_clock: Some(clock),
        tx_timestamp_clock: Some(clock),
        tx_scheduling_clock: Some(clock),
        ..Default::default()
    };

    // Enabled (ConnectX-6 Dx / ConnectX-7): `wait_on_time = true`.
    let (mut io, mut mem) = SimEndpointMem::create(64, 32, false, cfg, true, 256);
    let sched_caps = io.tx_scheduling_capabilities().unwrap();
    assert!(sched_caps.hardware);
    assert_eq!(sched_caps.clock, clock);

    let frame = vec![0x55u8; 64];
    let outcome = io
        .transmit_at(
            &frame,
            TransmitTime {
                value: 5_000_000,
                clock,
            },
            Some(TxTimestampRequest {
                cookie: 42,
                software: false,
                hardware: true,
            }),
        )
        .unwrap();
    assert_eq!(outcome, TxOutcome::Submitted);
    assert_eq!(io.tx_queue_stats().wait_wqes, 1);
    io.flush_transmit().unwrap();

    // Emulate NIC draining the WAIT + SEND WQEs and generating TX CQE.
    let wire_frames = mem.drain_tx_wqes(&io);
    assert_eq!(wire_frames.len(), 1);
    assert_eq!(wire_frames[0], frame);

    let ts = io.poll_tx_timestamp().unwrap().unwrap();
    assert_eq!(ts.cookie, 42);
    assert_eq!(ts.timestamp.point, TimestampPoint::DeviceTransmit);
    assert_eq!(ts.timestamp.clock, clock);
    assert!(ts.timestamp.value > 0);
    assert_eq!(io.poll_tx_scheduling_error().unwrap(), None);
    assert_eq!(io.tx_submissions_completed(), 1);
}

// ---------------------------------------------------------------------------
// Integration Test 4: Network<Mlx5> device_counters() returns Unsupported
// ---------------------------------------------------------------------------

#[test]
fn network_over_mlx5_reports_unsupported_device_counters() {
    let (io, _mem) = SimEndpointMem::create(64, 32, false, Mlx5Config::default(), false, 256);
    assert_eq!(
        io.device_counters().unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );

    let net = Network::new(
        make_net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC),
        io,
        [0x33; 32],
        0,
    )
    .expect("Network::new(Mlx5)");

    // Pure in-memory stack counters remain infallible, while device_counters()
    // and combined counters() fail with Unsupported instead of fabricating
    // kernel ethtool or zero rx_missed values.
    let _ = net.stack_counters();
    assert_eq!(
        net.device_counters().unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
    assert_eq!(
        net.counters().unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}
