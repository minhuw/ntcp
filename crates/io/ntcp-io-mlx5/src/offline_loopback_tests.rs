//! Offline end-to-end integration tests wiring two pure-Rust [`Mlx5`] queues
//! through a wire-faithful software ConnectX NIC emulator and driving real
//! [`ntcp_native::Network`] TCP handshakes, fast-path burst RX, in-place SQ
//! eMPW TX, Regular RQ, MPRQ + hardware TCP LRO, TSO (`MLX5_OPCODE_LSO`) +
//! `Mlx5ChunkSource` zero-copy MR SGEs, HW timestamps, and Wait-on-Time TX.

use crate::{
    Mlx5, Mlx5Config,
    cqe::{
        Cqe64, MLX5_CQE_L2_OK, MLX5_CQE_L3_OK, MLX5_CQE_L4_OK, MLX5_CQE_RESP_SEND, build_rx_cqe,
        build_tx_cqe, cqe64_ptr_at,
    },
    mem::{AlignedRegion, HugepagePolicy},
    native::RxQueueKind,
    prm::{CqeSize, InlineMode, MiniCqeResFormat},
    ring::{
        CqRing, MPRQ_WQE_SIZE, Mlx5ChunkPool, MprqPool, MprqRing, RegularRqRing, RegularRxPool,
        SqConfig, SqRing, TxBouncePool,
    },
    wqe::{
        DS_SIZE, MLX5_ETH_WQE_L3_CSUM, MLX5_ETH_WQE_L4_CSUM, MLX5_OPCODE_ENHANCED_MPSW,
        MLX5_OPCODE_LSO, MLX5_OPCODE_SEND, MLX5_OPCODE_WAIT, MLX5_SND_DBR, MLX5_WQE_CTRL_CQ_UPDATE,
        WQEBB_SIZE, WqeCtrlSeg, WqeDataSeg, WqeEthSeg, WqeInlineHeader, ds_to_wqebbs,
        eth_seg_ds_count, inline_seg_ds_count,
    },
};
use ntcp_io::{
    ClockDescriptor, ClockDomain, PacketIo, TimestampPoint, TimestampUnit, TransmitTime,
    TxCompletion, TxOutcome, TxTimestampRequest,
};
use ntcp_native::{
    CallerTimebase, ConnId, EthernetNextHop, Event, Link, Network, NetworkConfig, ReadOutcome,
    WorkBudget, WriteOptions,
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
const LOG_CQ: u8 = 9; // 512 CQEs

fn alloc_ring(bytes: usize) -> AlignedRegion {
    AlignedRegion::allocate_ring(bytes.max(4096), HugepagePolicy::RegularOnly).unwrap()
}

struct SimEndpointMem {
    rx_cq_buf: AlignedRegion,
    tx_cq_buf: AlignedRegion,
    sq_dbr: AlignedRegion,
    _other_bufs: Vec<AlignedRegion>,
    hw_sq_ci: u16,
    hw_rq_ci: u16,
    hw_rx_cq_pi: u32,
    hw_tx_cq_pi: u32,
    mprq_active_wqe: u16,
    mprq_next_stride: u16,
    mprq_strides_per_wqe: u16,
    mprq_stride_bytes: usize,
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
        let rx_cq_buf = alloc_ring((1 << LOG_CQ) * 64);
        let rx_cq_dbr = alloc_ring(4096);
        let tx_cq_buf = alloc_ring((1 << LOG_CQ) * 64);
        let tx_cq_dbr = alloc_ring(4096);
        let rq_buf = alloc_ring(usize::from(rq_size) * if use_mprq { MPRQ_WQE_SIZE } else { DS_SIZE });
        let rq_dbr = alloc_ring(4096);
        let sq_buf = alloc_ring(usize::from(sq_wqebbs) * WQEBB_SIZE);
        let sq_dbr = alloc_ring(4096);
        let bf_buf = alloc_ring(4096);

        let rx_cq = unsafe { CqRing::new(rx_cq_buf.as_mut_ptr(), rx_cq_dbr.as_mut_ptr().cast(), LOG_CQ, CqeSize::Bytes64, MiniCqeResFormat::Hash) };
        let tx_cq = unsafe { CqRing::new(tx_cq_buf.as_mut_ptr(), tx_cq_dbr.as_mut_ptr().cast(), LOG_CQ, CqeSize::Bytes64, MiniCqeResFormat::Hash) };

        let (rx, mprq_stride_bytes, mprq_strides_per_wqe) = if use_mprq {
            let pool = MprqPool::new(u32::from(rq_size) * 4, 8, 9, 0x1111_0001, HugepagePolicy::RegularOnly).unwrap();
            let mut mprq = unsafe { MprqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), rq_size, true, pool) };
            assert_eq!(mprq.refill(usize::from(rq_size)), usize::from(rq_size));
            (RxQueueKind::Mprq(mprq), 256usize, 512u16)
        } else {
            let pool = RegularRxPool::new(u32::from(rq_size) * 4, 2048, 0x1111_0002, HugepagePolicy::RegularOnly).unwrap();
            let mut rq = unsafe { RegularRqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), rq_size, pool) };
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
        let tx_chunks = Mlx5ChunkPool::new(16, 64 * 1024, 0x2222_0001, HugepagePolicy::RegularOnly).unwrap();
        let tx_bounce = TxBouncePool::new(64, 2048, 0x3333_0001, HugepagePolicy::RegularOnly).unwrap();

        let mlx5 = Mlx5::new(rx_cq, tx_cq, rx, sq, tx_chunks, tx_bounce, cfg);
        let mem = Self {
            rx_cq_buf,
            tx_cq_buf,
            sq_dbr,
            _other_bufs: vec![rx_cq_dbr, tx_cq_dbr, rq_buf, rq_dbr, sq_buf, bf_buf],
            hw_sq_ci: 0,
            hw_rq_ci: 0,
            hw_rx_cq_pi: 0,
            hw_tx_cq_pi: 0,
            mprq_active_wqe: 0,
            mprq_next_stride: 0,
            mprq_strides_per_wqe,
            mprq_stride_bytes,
            is_mprq: use_mprq,
            sim_clock: 1_000_000,
        };
        (mlx5, mem)
    }

    fn read_sq_dbr(&self) -> u16 {
        unsafe { u32::from_be(ptr::read_volatile(self.sq_dbr.as_ptr().cast::<u32>().add(MLX5_SND_DBR))) as u16 }
    }

    fn write_cqe(buf: &AlignedRegion, pi: &mut u32, cqe: Cqe64) {
        let slot = (*pi as usize) & ((1usize << LOG_CQ) - 1);
        unsafe { ptr::write_volatile(cqe64_ptr_at(buf.as_mut_ptr(), slot, CqeSize::Bytes64), cqe) }
        *pi = pi.wrapping_add(1);
    }

    fn write_tx_cqe(&mut self, wqe_bb: u16) {
        self.sim_clock += 100;
        let owner = ((self.hw_tx_cq_pi >> LOG_CQ) & 1) as u8;
        let cqe = build_tx_cqe(owner, wqe_bb, 0x100, self.sim_clock);
        Self::write_cqe(&self.tx_cq_buf, &mut self.hw_tx_cq_pi, cqe);
    }

    fn write_rx_cqe_raw(&mut self, cqe: Cqe64) {
        Self::write_cqe(&self.rx_cq_buf, &mut self.hw_rx_cq_pi, cqe);
    }

    fn read_eth_inline_hdr(eth: &WqeEthSeg, wqe: &[u8]) -> (Vec<u8>, usize) {
        let inl_sz = usize::from(eth.inline_hdr_sz());
        let mut hdr = Vec::with_capacity(inl_sz);
        if inl_sz > 0 {
            hdr.extend_from_slice(&eth.inline_hdr_start[..inl_sz.min(2)]);
            if inl_sz > 2 {
                hdr.extend_from_slice(&wqe[32..32 + (inl_sz - 2)]);
            }
        }
        (hdr, eth_seg_ds_count(inl_sz))
    }

    fn drain_tx_wqes(&mut self, sender: &Mlx5) -> Vec<Vec<u8>> {
        let (sq, target_pi) = (sender.sq(), self.read_sq_dbr());
        let mut frames = Vec::new();
        while self.hw_sq_ci != target_pi {
            let start_bb = self.hw_sq_ci;
            let ctrl = WqeCtrlSeg::from_bytes(sq.inspect_wqe_bytes(start_bb, 16)[0..16].try_into().unwrap());
            let ds_cnt = usize::from(ctrl.ds_count());
            let wqe = sq.inspect_wqe_bytes(start_bb, ds_cnt * DS_SIZE);

            match ctrl.opcode() {
                MLX5_OPCODE_WAIT => {}
                MLX5_OPCODE_ENHANCED_MPSW => {
                    let eth = WqeEthSeg::from_bytes(wqe[16..32].try_into().unwrap());
                    let mut ds_pos = 2usize;
                    while ds_pos < ds_cnt {
                        let off = ds_pos * DS_SIZE;
                        let inl = WqeInlineHeader::from_bytes(wqe[off..off + 4].try_into().unwrap());
                        assert!(inl.is_inline());
                        let len = inl.len() as usize;
                        let mut pkt = wqe[off + 4..off + 4 + len].to_vec();
                        apply_hw_tx_checksums(&mut pkt, eth.cs_flags);
                        frames.push(pkt);
                        ds_pos += inline_seg_ds_count(len);
                    }
                }
                MLX5_OPCODE_SEND => {
                    let eth = WqeEthSeg::from_bytes(wqe[16..32].try_into().unwrap());
                    let (mut pkt, eth_ds) = Self::read_eth_inline_hdr(&eth, &wqe);
                    let mut ds_pos = 1 + eth_ds;
                    while ds_pos < ds_cnt {
                        let off = ds_pos * DS_SIZE;
                        let word = u32::from_be_bytes(wqe[off..off + 4].try_into().unwrap());
                        if (word & 0x8000_0000) != 0 {
                            let len = (word & 0x7fff_ffff) as usize;
                            pkt.extend_from_slice(&wqe[off + 4..off + 4 + len]);
                            ds_pos += inline_seg_ds_count(len);
                        } else {
                            let dseg = WqeDataSeg::from_bytes(wqe[off..off + 16].try_into().unwrap());
                            pkt.extend_from_slice(unsafe { std::slice::from_raw_parts(dseg.addr() as usize as *const u8, dseg.byte_count() as usize) });
                            ds_pos += 1;
                        }
                    }
                    apply_hw_tx_checksums(&mut pkt, eth.cs_flags);
                    frames.push(pkt);
                }
                MLX5_OPCODE_LSO => {
                    let eth = WqeEthSeg::from_bytes(wqe[16..32].try_into().unwrap());
                    let (hdr, eth_ds) = Self::read_eth_inline_hdr(&eth, &wqe);
                    let mut payload = Vec::new();
                    for ds_pos in (1 + eth_ds)..ds_cnt {
                        let dseg = WqeDataSeg::from_bytes(wqe[ds_pos * DS_SIZE..(ds_pos + 1) * DS_SIZE].try_into().unwrap());
                        payload.extend_from_slice(unsafe { std::slice::from_raw_parts(dseg.addr() as usize as *const u8, dseg.byte_count() as usize) });
                    }
                    frames.extend(segment_lso_wqe(&hdr, &payload, usize::from(eth.mss())));
                }
                other => panic!("unexpected SQ WQE opcode {other:#x}"),
            }

            if (ctrl.fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE) != 0 {
                self.write_tx_cqe(start_bb);
            }
            self.hw_sq_ci = start_bb.wrapping_add(ds_to_wqebbs(ds_cnt) as u16);
        }
        frames
    }

    fn deliver_rx_frames(&mut self, receiver: &Mlx5, frames: Vec<Vec<u8>>, coalesce_lro: bool) {
        if coalesce_lro && self.is_mprq {
            for (pkt, segs, min_ttl, win, ack, psh) in coalesce_tcp_for_lro(frames) {
                self.deliver_one_mprq(receiver, &pkt, segs, min_ttl, win, ack, psh);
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
        let RxQueueKind::Regular(rq) = receiver.rx() else { panic!("expected Regular RQ") };
        let wqe_idx = self.hw_rq_ci;
        let (slot_idx, dseg) = rq.posted_wqe_at(wqe_idx);
        assert_ne!(slot_idx, u32::MAX, "RX RQ ring starved in test");
        assert!(pkt.len() <= dseg.byte_count() as usize);
        unsafe { ptr::copy_nonoverlapping(pkt.as_ptr(), dseg.addr() as usize as *mut u8, pkt.len()) };
        self.hw_rq_ci = wqe_idx.wrapping_add(1);
        self.sim_clock += 50;
        let owner = ((self.hw_rx_cq_pi >> LOG_CQ) & 1) as u8;
        let tcp = is_ipv4_tcp_frame(pkt);
        self.write_rx_cqe_raw(build_rx_cqe(owner, wqe_idx, pkt.len() as u32, tcp, tcp, 0x1234_5678, 0, self.sim_clock));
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
        const SHIFT: usize = 2; // mprq_two_byte_shift is always true in SimEndpointMem
        let needed_strides = (pkt.len() + SHIFT).div_ceil(self.mprq_stride_bytes) as u16;
        let remaining = self.mprq_strides_per_wqe - self.mprq_next_stride;
        if needed_strides > remaining {
            let owner = ((self.hw_rx_cq_pi >> LOG_CQ) & 1) as u8;
            self.write_rx_cqe_raw(Cqe64 {
                wqe_id: self.mprq_active_wqe.to_be(),
                wqe_counter: self.mprq_next_stride.to_be(),
                byte_cnt: ((0x8000u32 | u32::from(remaining)) << 16).to_be(),
                op_own: (MLX5_CQE_RESP_SEND << 4) | owner,
                ..Default::default()
            });
            self.mprq_active_wqe = self.mprq_active_wqe.wrapping_add(1);
            self.mprq_next_stride = 0;
        }

        let RxQueueKind::Mprq(mprq) = receiver.rx() else { panic!("expected Mprq RQ") };
        let (chunk_idx, dseg) = mprq.posted_wqe_at(self.mprq_active_wqe);
        assert_ne!(chunk_idx, u32::MAX, "MPRQ starved in test");
        let start_stride = self.mprq_next_stride;
        let byte_off = usize::from(start_stride) * self.mprq_stride_bytes;
        assert!(byte_off + SHIFT + pkt.len() <= dseg.byte_count() as usize);
        unsafe {
            let dst = (dseg.addr() as usize as *mut u8).add(byte_off);
            (*dst, *dst.add(1)) = (0, 0);
            ptr::copy_nonoverlapping(pkt.as_ptr(), dst.add(SHIFT), pkt.len());
        }

        self.sim_clock += 50;
        let owner = ((self.hw_rx_cq_pi >> LOG_CQ) & 1) as u8;
        let tcp = is_ipv4_tcp_frame(pkt);
        self.write_rx_cqe_raw(Cqe64 {
            wqe_id: self.mprq_active_wqe.to_be(),
            wqe_counter: start_stride.to_be(),
            byte_cnt: ((u32::from(needed_strides) << 16) | ((pkt.len() + SHIFT) as u32)).to_be(),
            srqn_lro_num_seg: (u32::from(lro_num_seg) << 24).to_be(),
            lro_tcppsh_abort_dupack: if lro_psh { 1 << 6 } else { 0 },
            lro_min_ttl,
            lro_tcp_win: lro_tcp_win.to_be(),
            lro_ack_seq_num: lro_ack_seq.to_be(),
            hds_ip_ext: if tcp { MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK } else { MLX5_CQE_L2_OK },
            l4_l3_hdr_type: if tcp { (2 << 2) | (4 << 4) } else { 0 },
            rss_hash_result: 0xabcd_1234u32.to_be(),
            rss_hash_type: if tcp { 0x44 } else { 0 },
            timestamp_h: ((self.sim_clock >> 32) as u32).to_be(),
            timestamp_l: (self.sim_clock as u32).to_be(),
            op_own: (MLX5_CQE_RESP_SEND << 4) | owner,
            ..Default::default()
        });

        self.mprq_next_stride += needed_strides;
        if self.mprq_next_stride >= self.mprq_strides_per_wqe {
            self.mprq_active_wqe = self.mprq_active_wqe.wrapping_add(1);
            self.mprq_next_stride = 0;
        }
    }
}

fn is_ipv4_tcp_frame(pkt: &[u8]) -> bool {
    pkt.len() >= 54 && pkt[12..14] == [0x08, 0x00] && (pkt[14] >> 4) == 4 && pkt[23] == 6
}

fn ones_fold(mut sum: u32, data: &[u8], skip: Option<usize>) -> u16 {
    let mut i = 0;
    while i + 1 < data.len() {
        if skip != Some(i) {
            sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        }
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

fn apply_hw_tx_checksums(pkt: &mut [u8], cs_flags: u8) {
    if cs_flags == 0 || pkt.len() < 34 || pkt[12..14] != [0x08, 0x00] {
        return;
    }
    let ihl = usize::from(pkt[14] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < 14 + ihl {
        return;
    }
    if (cs_flags & MLX5_ETH_WQE_L3_CSUM) != 0 {
        let csum = ones_fold(0, &pkt[14..14 + ihl], Some(10));
        pkt[24..26].copy_from_slice(&csum.to_be_bytes());
    }
    if (cs_flags & MLX5_ETH_WQE_L4_CSUM) != 0 && pkt[23] == 6 && pkt.len() >= 14 + ihl + 20 {
        let tcp_off = 14 + ihl;
        let mut pseudo = 6u32 + (pkt.len() - tcp_off) as u32;
        for &pair in pkt[26..34].as_chunks::<2>().0 {
            pseudo += u32::from(u16::from_be_bytes(pair));
        }
        let csum = ones_fold(pseudo, &pkt[tcp_off..], Some(16));
        pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&csum.to_be_bytes());
    }
}

fn segment_lso_wqe(hdr: &[u8], payload: &[u8], mss: usize) -> Vec<Vec<u8>> {
    assert!(hdr.len() >= 54 && hdr[12..14] == [0x08, 0x00]);
    let tcp_off = 14 + usize::from(hdr[14] & 0x0f) * 4;
    let base_ip_id = u16::from_be_bytes([hdr[18], hdr[19]]);
    let base_seq = u32::from_be_bytes(hdr[tcp_off + 4..tcp_off + 8].try_into().unwrap());
    let orig_flags = hdr[tcp_off + 13];
    let num_segs = payload.len().div_ceil(mss);
    payload
        .chunks(mss)
        .enumerate()
        .map(|(idx, chunk)| {
            let mut seg = Vec::with_capacity(hdr.len() + chunk.len());
            seg.extend_from_slice(hdr);
            seg.extend_from_slice(chunk);
            let ip_len = (seg.len() - 14) as u16;
            seg[16..18].copy_from_slice(&ip_len.to_be_bytes());
            seg[18..20].copy_from_slice(&base_ip_id.wrapping_add(idx as u16).to_be_bytes());
            seg[tcp_off + 4..tcp_off + 8].copy_from_slice(&base_seq.wrapping_add((idx * mss) as u32).to_be_bytes());
            if idx + 1 != num_segs {
                seg[tcp_off + 13] = orig_flags & !(0x08 | 0x01);
            }
            apply_hw_tx_checksums(&mut seg, MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM);
            seg
        })
        .collect()
}

type LroFrame = (Vec<u8>, u8, u8, u16, u32, bool);

fn coalesce_tcp_for_lro(frames: Vec<Vec<u8>>) -> Vec<LroFrame> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < frames.len() {
        let first = &frames[i];
        if !is_ipv4_tcp_frame(first) {
            out.push((first.clone(), 0, 0, 0, 0, false));
            i += 1;
            continue;
        }
        let tcp_off = 14 + usize::from(first[14] & 0x0f) * 4;
        let hdr_len = tcp_off + usize::from(first[tcp_off + 12] >> 4) * 4;
        let (flags0, payload0) = (first[tcp_off + 13], first.len() - hdr_len);
        if payload0 == 0 || (flags0 & !(0x10 | 0x08)) != 0 || (flags0 & 0x10) == 0 {
            out.push((first.clone(), 0, 0, 0, 0, false));
            i += 1;
            continue;
        }
        let mut combined = first.clone();
        let mut segs = 1u8;
        let mut next_seq = u32::from_be_bytes(first[tcp_off + 4..tcp_off + 8].try_into().unwrap()).wrapping_add(payload0 as u32);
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
            let nxt_tcp = 14 + usize::from(nxt[14] & 0x0f) * 4;
            if nxt_tcp + usize::from(nxt[nxt_tcp + 12] >> 4) * 4 != hdr_len
                || nxt[26..34] != first[26..34]
                || nxt[tcp_off..tcp_off + 4] != first[tcp_off..tcp_off + 4]
            {
                break;
            }
            let (seq, fl) = (u32::from_be_bytes(nxt[tcp_off + 4..tcp_off + 8].try_into().unwrap()), nxt[tcp_off + 13]);
            if seq != next_seq || (fl & !(0x10 | 0x08)) != 0 || (fl & 0x10) == 0 || combined.len() + (nxt.len() - hdr_len) > 60_000 {
                break;
            }
            let pay = &nxt[hdr_len..];
            combined.extend_from_slice(pay);
            next_seq = next_seq.wrapping_add(pay.len() as u32);
            min_ttl = min_ttl.min(nxt[22]);
            last_win = u16::from_be_bytes([nxt[tcp_off + 14], nxt[tcp_off + 15]]);
            last_ack = u32::from_be_bytes(nxt[tcp_off + 8..tcp_off + 12].try_into().unwrap());
            saw_psh = (fl & 0x08) != 0;
            segs += 1;
            j += 1;
        }
        out.push(if segs > 1 { (combined, segs, min_ttl, last_win, last_ack, saw_psh) } else { (combined, 0, 0, 0, 0, false) });
        i = j;
    }
    out
}

fn make_net_config(local_ip: Ipv4Addr, local_mac: [u8; 6], peer_mac: [u8; 6]) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::V4(local_ip), 1500);
    cfg.tcp.connection.timebase = CallerTimebase { units_per_second: NANOS, ..CallerTimebase::default() };
    cfg.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
    cfg
}

fn pump_wire(
    client: &mut Network<Mlx5>,
    client_mem: &mut SimEndpointMem,
    server: &mut Network<Mlx5>,
    server_mem: &mut SimEndpointMem,
    server_lro: bool,
) {
    let c2s = client_mem.drain_tx_wqes(client.backend());
    let s2c = server_mem.drain_tx_wqes(server.backend());
    if !c2s.is_empty() {
        server_mem.deliver_rx_frames(server.backend(), c2s, server_lro);
    }
    if !s2c.is_empty() {
        client_mem.deliver_rx_frames(client.backend(), s2c, false);
    }
}

fn connect_pair(
    client: &mut Network<Mlx5>,
    client_mem: &mut SimEndpointMem,
    server: &mut Network<Mlx5>,
    server_mem: &mut SimEndpointMem,
    port: u16,
    nodelay: bool,
    server_lro: bool,
) -> (ConnId, ConnId, u64) {
    let listener = server.listen(port, 16).unwrap();
    let client_conn = client.connect(SocketAddr::new(IpAddr::V4(SERVER_IP), port)).unwrap();
    if nodelay {
        let _ = client.set_nodelay(client_conn, true);
    }
    let budget = WorkBudget::new(64, 64, 64, 64);
    let (mut now, mut server_conn, mut client_connected) = (1_000_000u64, None, false);
    let mut evs = [Event::NetworkStopped; 32];
    for _ in 0..20 {
        now += 1_000_000;
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
        pump_wire(client, client_mem, server, server_mem, server_lro);
        let nc = client.drain_events(&mut evs).written;
        for &e in &evs[..nc] {
            if e == Event::Connected(client_conn) {
                client_connected = true;
            }
        }
        let ns = server.drain_events(&mut evs).written;
        for &e in &evs[..ns] {
            if e == Event::Acceptable(listener) {
                let id = server.accept(listener).unwrap();
                if nodelay {
                    let _ = server.set_nodelay(id, true);
                }
                server_conn = Some(id);
            }
        }
        if client_connected && server_conn.is_some() {
            break;
        }
    }
    assert!(client_connected, "client must complete 3-way TCP handshake");
    (client_conn, server_conn.expect("server must accept TCP connection"), now)
}

#[test]
fn end_to_end_tcp_handshake_fast_path_burst_rx_and_in_place_tx() {
    let (client_io, mut client_mem) = SimEndpointMem::create(128, 64, false, Mlx5Config::default(), false, 256);
    let (server_io, mut server_mem) = SimEndpointMem::create(128, 64, false, Mlx5Config::default(), false, 256);
    assert!(client_io.fast_path_in_place_tx_supported() && server_io.fast_path_in_place_tx_supported() && client_io.fast_path_burst_supported());
    assert_eq!(client_io.tx_completion(), TxCompletion::Counter);

    let mut client = Network::new(make_net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC), client_io, [0x11; 32], 0).unwrap();
    let mut server = Network::new(make_net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC), server_io, [0x22; 32], 0).unwrap();
    assert!(server.fast_path_supported() && client.fast_path_supported());

    let (client_conn, server_conn, mut now) = connect_pair(&mut client, &mut client_mem, &mut server, &mut server_mem, 8080, true, false);

    // 16 small echoes (64 B -> in-place SQ eMPW TX) + 4 medium echoes (600 B -> bounce fallback).
    let budget = WorkBudget::new(64, 64, 64, 64);
    let (mut buf, mut evs) = (vec![0u8; 4096], [Event::NetworkStopped; 32]);
    for round in 0..20usize {
        let msg_len = if round < 16 { 64 } else { 600 };
        let payload: Vec<u8> = (0..msg_len).map(|i| ((round * 31 + i * 7) & 0xff) as u8).collect();
        assert_eq!(client.write_turn(client_conn, &payload, true, || now).unwrap().0, msg_len);

        let mut received = Vec::with_capacity(msg_len);
        for _ in 0..20 {
            now += 500_000;
            client.drive(now, budget).unwrap();
            pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, false);
            server.drive(now, budget).unwrap();
            while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(server_conn, &mut buf) {
                if len == 0 { break; }
                assert_eq!(server.write_turn(server_conn, &buf[..len], true, || now).unwrap().0, len);
            }
            let _ = server.drain_events(&mut evs);
            pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, false);
            client.drive(now, budget).unwrap();
            let _ = client.drain_events(&mut evs);
            while let Ok(ReadOutcome::Data { len, .. }) = client.try_read(client_conn, &mut buf) {
                if len == 0 { break; }
                received.extend_from_slice(&buf[..len]);
            }
            if received.len() == msg_len { break; }
        }
        assert_eq!(received, payload, "echo mismatch on round {round}");
    }

    assert!(server.fast_path_stats().tx_fast_writes > 0);
    assert!(client.backend().tx_submissions_completed() > 0 && server.backend().tx_submissions_completed() > 0);
    let stx = server.backend().tx_queue_stats();
    assert!(stx.empw_packets > 0 && stx.inline_packets > 0 && stx.bounce_packets > 0);
    assert!(client.backend().rx_queue_stats().packets > 0 && server.backend().rx_queue_stats().packets > 0);
}

#[test]
fn end_to_end_tso_zero_copy_chunks_and_mprq_hardware_lro() {
    let client_cfg = Mlx5Config { tcp_segmentation: true, max_lso_bytes: 65_535, ..Default::default() };
    let server_cfg = Mlx5Config { rx_lro: true, ..Default::default() };
    let (client_io, mut client_mem) = SimEndpointMem::create(256, 64, false, client_cfg, false, 256);
    let (server_io, mut server_mem) = SimEndpointMem::create(256, 8, true, server_cfg, false, 256);
    assert!(client_io.tcp_segmentation_capabilities().is_some() && server_io.rx_lro_enabled());
    assert!(matches!(server_io.rx_mode(), crate::RxMode::StridingMprq { .. }));

    let mut client = Network::new(make_net_config(CLIENT_IP, CLIENT_MAC, SERVER_MAC), client_io, [0x33; 32], 0).unwrap();
    let mut server = Network::new(make_net_config(SERVER_IP, SERVER_MAC, CLIENT_MAC), server_io, [0x44; 32], 0).unwrap();
    let (client_conn, server_conn, mut now) = connect_pair(&mut client, &mut client_mem, &mut server, &mut server_mem, 9090, false, true);

    let total_bytes = 64 * 1024usize;
    let payload: Vec<u8> = (0..total_bytes).map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8).collect();
    let (mut sent, mut received, mut read_buf) = (0usize, Vec::with_capacity(total_bytes), vec![0u8; 16 * 1024]);
    let (budget, mut evs) = (WorkBudget::new(64, 64, 64, 64), [Event::NetworkStopped; 32]);

    for _ in 0..200 {
        now += 500_000;
        while sent < total_bytes {
            match client.try_write(client_conn, &payload[sent..], WriteOptions::default()) {
                Ok(r) if r.accepted == 0 => break,
                Ok(r) => sent += r.accepted,
                Err(e) if e.is_would_block() => break,
                Err(e) => panic!("client write failed: {e}"),
            }
        }
        client.drive(now, budget).unwrap();
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, true);
        server.drive(now, budget).unwrap();
        while let Ok(ReadOutcome::Data { len, .. }) = server.try_read(server_conn, &mut read_buf) {
            if len == 0 { break; }
            received.extend_from_slice(&read_buf[..len]);
        }
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, true);
        let _ = (client.drain_events(&mut evs), server.drain_events(&mut evs));
        if received.len() == total_bytes { break; }
    }
    assert_eq!(received, payload);

    for _ in 0..4 {
        now += 500_000;
        client.drive(now, budget).unwrap();
        pump_wire(&mut client, &mut client_mem, &mut server, &mut server_mem, true);
    }

    assert!(client.backend().tx_queue_stats().lso_wqes > 0);
    assert!(client.backend().tx_queue_stats().sge_packets > 0);
    assert!(server.backend().rx_queue_stats().lro_packets > 0);
    assert_eq!(server.backend().rx_frames_outstanding(), Some(0));
}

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
    let (mut io, mut mem) = SimEndpointMem::create(64, 32, false, cfg, true, 256);
    let sched_caps = io.tx_scheduling_capabilities().unwrap();
    assert!(sched_caps.hardware && sched_caps.clock == clock);

    let frame = vec![0x55u8; 64];
    let req = Some(TxTimestampRequest { cookie: 42, software: false, hardware: true });
    assert_eq!(io.transmit_at(&frame, TransmitTime { value: 5_000_000, clock }, req).unwrap(), TxOutcome::Submitted);
    assert_eq!(io.tx_queue_stats().wait_wqes, 1);
    io.flush_transmit().unwrap();

    assert_eq!(mem.drain_tx_wqes(&io), vec![frame]);
    let ts = io.poll_tx_timestamp().unwrap().unwrap();
    assert_eq!((ts.cookie, ts.timestamp.point, ts.timestamp.clock), (42, TimestampPoint::DeviceTransmit, clock));
    assert!(ts.timestamp.value > 0);
    assert_eq!((io.poll_tx_scheduling_error().unwrap(), io.tx_submissions_completed()), (None, 1));
}
