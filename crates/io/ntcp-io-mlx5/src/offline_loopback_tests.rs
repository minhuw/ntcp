//! Offline end-to-end tests wiring two pure-Rust [`Mlx5`] queues through a wire-faithful
//! ConnectX NIC emulator: TCP handshake, fast-path burst RX, in-place SQ eMPW TX,
//! Regular RQ, MPRQ + HW LRO, TSO + zero-copy MR chunks, HW timestamps, and Wait-on-Time.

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
    ChunkSlice, ClockDescriptor, ClockDomain, PacketIo, TcpSegmentationRequest, TimestampPoint,
    TimestampUnit, TransmitError, TransmitRequest, TransmitTime, TxChunk, TxCompletion, TxOutcome,
    TxPacket, TxPart, TxTimestampRequest, slab::SlabMemory,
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
const CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const SERVER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
const LOG_CQ: u8 = 9;

fn alloc_ring(bytes: usize) -> AlignedRegion {
    AlignedRegion::allocate_ring(bytes.max(4096), HugepagePolicy::RegularOnly).unwrap()
}

struct SimEndpointMem {
    rx_cq_buf: AlignedRegion,
    tx_cq_buf: AlignedRegion,
    sq_dbr: AlignedRegion,
    _other_bufs: Vec<AlignedRegion>,
    tx_chunks: Mlx5ChunkPool,
    tx_bounce: TxBouncePool,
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
    fn create(sq_wqebbs: u16, rq_size: u16, use_mprq: bool, cfg: Mlx5Config, wait_on_time: bool, tx_inline_max: usize) -> (Mlx5, Self) {
        let sq = SqConfig { sq_wqebbs, tx_inline_max, wait_on_time_enabled: wait_on_time, ..Default::default() };
        Self::with_sq(sq, rq_size, use_mprq, cfg, (16, 64 * 1024))
    }

    fn with_sq(sq: SqConfig, rq_size: u16, use_mprq: bool, cfg: Mlx5Config, (count, size): (u32, usize)) -> (Mlx5, Self) {
        let (rx_cq_buf, rx_cq_dbr, tx_cq_buf, tx_cq_dbr) = (alloc_ring((1 << LOG_CQ) * 64), alloc_ring(4096), alloc_ring((1 << LOG_CQ) * 64), alloc_ring(4096));
        let (rq_buf, rq_dbr) = (alloc_ring(usize::from(rq_size) * if use_mprq { MPRQ_WQE_SIZE } else { DS_SIZE }), alloc_ring(4096));
        let (sq_buf, sq_dbr, bf_buf) = (alloc_ring(usize::from(sq.sq_wqebbs) * WQEBB_SIZE), alloc_ring(4096), alloc_ring(4096));
        let rx_cq = unsafe { CqRing::new(rx_cq_buf.as_mut_ptr(), rx_cq_dbr.as_mut_ptr().cast(), LOG_CQ, CqeSize::Bytes64, MiniCqeResFormat::Hash) };
        let tx_cq = unsafe { CqRing::new(tx_cq_buf.as_mut_ptr(), tx_cq_dbr.as_mut_ptr().cast(), LOG_CQ, CqeSize::Bytes64, MiniCqeResFormat::Hash) };

        let (rx, mprq_stride_bytes, mprq_strides_per_wqe) = if use_mprq {
            let mut m = unsafe { MprqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), rq_size, true, MprqPool::new(u32::from(rq_size) * 4, 8, 9, 0x1111_0001, HugepagePolicy::RegularOnly).unwrap()) };
            assert_eq!(m.refill(usize::from(rq_size)), usize::from(rq_size));
            (RxQueueKind::Mprq(m), 256usize, 512u16)
        } else {
            let mut r = unsafe { RegularRqRing::new(rq_buf.as_mut_ptr(), rq_dbr.as_mut_ptr().cast(), rq_size, RegularRxPool::new(u32::from(rq_size) * 4, 2048, 0x1111_0002, HugepagePolicy::RegularOnly).unwrap()) };
            assert_eq!(r.refill(usize::from(rq_size)), usize::from(rq_size));
            (RxQueueKind::Regular(r), 0, 0)
        };
        let sq = unsafe {
            SqRing::new(sq_buf.as_mut_ptr(), sq_dbr.as_mut_ptr().cast(), bf_buf.as_mut_ptr(), SqConfig {
                sqn: 0x100, tx_cqe_interval: 16, ..sq
            })
        };
        let tx_chunks = Mlx5ChunkPool::new(count, size, 0x2222_0001, HugepagePolicy::RegularOnly).unwrap();
        let tx_bounce = TxBouncePool::new(64, 2048, 0x3333_0001, HugepagePolicy::RegularOnly).unwrap();
        let io = Mlx5::new(rx_cq, tx_cq, rx, sq, tx_chunks.clone(), tx_bounce.clone(), cfg);
        let mem = Self {
            rx_cq_buf, tx_cq_buf, sq_dbr, _other_bufs: vec![rx_cq_dbr, tx_cq_dbr, rq_buf, rq_dbr, sq_buf, bf_buf],
            tx_chunks, tx_bounce,
            hw_sq_ci: 0, hw_rq_ci: 0, hw_rx_cq_pi: 0, hw_tx_cq_pi: 0,
            mprq_active_wqe: 0, mprq_next_stride: 0, mprq_strides_per_wqe, mprq_stride_bytes, is_mprq: use_mprq, sim_clock: 1_000_000,
        };
        (io, mem)
    }

    fn read_sq_dbr(&self) -> u16 {
        unsafe { u32::from_be(ptr::read_volatile(self.sq_dbr.as_ptr().cast::<u32>().add(MLX5_SND_DBR))) as u16 }
    }

    fn write_cqe(buf: &AlignedRegion, pi: &mut u32, cqe: Cqe64) {
        unsafe { ptr::write_volatile(cqe64_ptr_at(buf.as_mut_ptr(), (*pi as usize) & ((1 << LOG_CQ) - 1), CqeSize::Bytes64), cqe) }
        *pi = pi.wrapping_add(1);
    }

    fn read_eth_inline_hdr(eth: &WqeEthSeg, wqe: &[u8]) -> (Vec<u8>, usize) {
        let inl_sz = usize::from(eth.inline_hdr_sz());
        let mut hdr = Vec::with_capacity(inl_sz);
        if inl_sz > 0 {
            hdr.extend_from_slice(&eth.inline_hdr_start[..inl_sz.min(2)]);
            if inl_sz > 2 { hdr.extend_from_slice(&wqe[32..32 + inl_sz - 2]); }
        }
        (hdr, eth_seg_ds_count(inl_sz))
    }

    fn drain_tx_wqes(&mut self, sender: &Mlx5) -> Vec<Vec<u8>> {
        let (sq, target_pi, mut frames) = (sender.sq(), self.read_sq_dbr(), Vec::new());
        while self.hw_sq_ci != target_pi {
            let start_bb = self.hw_sq_ci;
            let ctrl = WqeCtrlSeg::from_bytes(sq.inspect_wqe_bytes(start_bb, 16)[..16].try_into().unwrap());
            let ds_cnt = usize::from(ctrl.ds_count());
            let wqe = sq.inspect_wqe_bytes(start_bb, ds_cnt * DS_SIZE);
            match ctrl.opcode() {
                MLX5_OPCODE_WAIT => {}
                MLX5_OPCODE_ENHANCED_MPSW => {
                    let eth = WqeEthSeg::from_bytes(wqe[16..32].try_into().unwrap());
                    let mut ds = 2usize;
                    while ds < ds_cnt {
                        let off = ds * DS_SIZE;
                        let inl = WqeInlineHeader::from_bytes(wqe[off..off + 4].try_into().unwrap());
                        assert!(inl.is_inline());
                        let mut pkt = wqe[off + 4..off + 4 + inl.len() as usize].to_vec();
                        apply_hw_tx_checksums(&mut pkt, eth.cs_flags);
                        frames.push(pkt);
                        ds += inline_seg_ds_count(inl.len() as usize);
                    }
                }
                MLX5_OPCODE_SEND => {
                    let eth = WqeEthSeg::from_bytes(wqe[16..32].try_into().unwrap());
                    let (mut pkt, eth_ds) = Self::read_eth_inline_hdr(&eth, &wqe);
                    let mut ds = 1 + eth_ds;
                    while ds < ds_cnt {
                        let off = ds * DS_SIZE;
                        let word = u32::from_be_bytes(wqe[off..off + 4].try_into().unwrap());
                        if (word & 0x8000_0000) != 0 {
                            let len = (word & 0x7fff_ffff) as usize;
                            pkt.extend_from_slice(&wqe[off + 4..off + 4 + len]);
                            ds += inline_seg_ds_count(len);
                        } else {
                            let dseg = WqeDataSeg::from_bytes(wqe[off..off + 16].try_into().unwrap());
                            pkt.extend_from_slice(unsafe { std::slice::from_raw_parts(dseg.addr() as usize as *const u8, dseg.byte_count() as usize) });
                            ds += 1;
                        }
                    }
                    apply_hw_tx_checksums(&mut pkt, eth.cs_flags);
                    frames.push(pkt);
                }
                MLX5_OPCODE_LSO => {
                    let eth = WqeEthSeg::from_bytes(wqe[16..32].try_into().unwrap());
                    let (hdr, eth_ds) = Self::read_eth_inline_hdr(&eth, &wqe);
                    let mut payload = Vec::new();
                    for ds in (1 + eth_ds)..ds_cnt {
                        let dseg = WqeDataSeg::from_bytes(wqe[ds * DS_SIZE..(ds + 1) * DS_SIZE].try_into().unwrap());
                        payload.extend_from_slice(unsafe { std::slice::from_raw_parts(dseg.addr() as usize as *const u8, dseg.byte_count() as usize) });
                    }
                    frames.extend(segment_lso_wqe(&hdr, &payload, usize::from(eth.mss())));
                }
                other => panic!("unexpected SQ WQE opcode {other:#x}"),
            }
            if (ctrl.fm_ce_se & MLX5_WQE_CTRL_CQ_UPDATE) != 0 {
                self.sim_clock += 100;
                let cqe = build_tx_cqe(((self.hw_tx_cq_pi >> LOG_CQ) & 1) as u8, start_bb, 0x100, self.sim_clock);
                Self::write_cqe(&self.tx_cq_buf, &mut self.hw_tx_cq_pi, cqe);
            }
            self.hw_sq_ci = start_bb.wrapping_add(ds_to_wqebbs(ds_cnt) as u16);
        }
        frames
    }

    fn deliver_rx_frames(&mut self, receiver: &Mlx5, frames: Vec<Vec<u8>>, coalesce_lro: bool) {
        if coalesce_lro && self.is_mprq {
            for f in coalesce_tcp_for_lro(frames) {
                self.deliver_one_mprq(receiver, &f.0, f.1, f.2, f.3, f.4, f.5);
            }
            return;
        }
        for pkt in frames {
            if self.is_mprq {
                self.deliver_one_mprq(receiver, &pkt, 0, 0, 0, 0, false);
            } else {
                let RxQueueKind::Regular(rq) = receiver.rx() else { panic!("expected Regular RQ") };
                let (wqe_idx, (slot_idx, dseg)) = (self.hw_rq_ci, rq.posted_wqe_at(self.hw_rq_ci));
                assert!(slot_idx != u32::MAX && pkt.len() <= dseg.byte_count() as usize);
                unsafe { ptr::copy_nonoverlapping(pkt.as_ptr(), dseg.addr() as usize as *mut u8, pkt.len()) };
                self.hw_rq_ci = wqe_idx.wrapping_add(1);
                self.sim_clock += 50;
                let tcp = is_ipv4_tcp_frame(&pkt);
                let cqe = build_rx_cqe(((self.hw_rx_cq_pi >> LOG_CQ) & 1) as u8, wqe_idx, pkt.len() as u32, tcp, tcp, 0x1234_5678, 0, self.sim_clock);
                Self::write_cqe(&self.rx_cq_buf, &mut self.hw_rx_cq_pi, cqe);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_one_mprq(&mut self, receiver: &Mlx5, pkt: &[u8], lro_segs: u8, lro_ttl: u8, lro_win: u16, lro_ack: u32, lro_psh: bool) {
        const SHIFT: usize = 2;
        let needed = (pkt.len() + SHIFT).div_ceil(self.mprq_stride_bytes) as u16;
        let rem = self.mprq_strides_per_wqe - self.mprq_next_stride;
        if needed > rem {
            let cqe = Cqe64 {
                wqe_id: self.mprq_active_wqe.to_be(), wqe_counter: self.mprq_next_stride.to_be(),
                byte_cnt: ((0x8000u32 | u32::from(rem)) << 16).to_be(),
                op_own: (MLX5_CQE_RESP_SEND << 4) | (((self.hw_rx_cq_pi >> LOG_CQ) & 1) as u8), ..Default::default()
            };
            Self::write_cqe(&self.rx_cq_buf, &mut self.hw_rx_cq_pi, cqe);
            (self.mprq_active_wqe, self.mprq_next_stride) = (self.mprq_active_wqe.wrapping_add(1), 0);
        }
        let RxQueueKind::Mprq(mprq) = receiver.rx() else { panic!("expected Mprq RQ") };
        let (chunk_idx, dseg) = mprq.posted_wqe_at(self.mprq_active_wqe);
        let byte_off = usize::from(self.mprq_next_stride) * self.mprq_stride_bytes;
        assert!(chunk_idx != u32::MAX && byte_off + SHIFT + pkt.len() <= dseg.byte_count() as usize);
        unsafe {
            let dst = (dseg.addr() as usize as *mut u8).add(byte_off);
            (*dst, *dst.add(1)) = (0, 0);
            ptr::copy_nonoverlapping(pkt.as_ptr(), dst.add(SHIFT), pkt.len());
        }
        self.sim_clock += 50;
        let tcp = is_ipv4_tcp_frame(pkt);
        let cqe = Cqe64 {
            wqe_id: self.mprq_active_wqe.to_be(), wqe_counter: self.mprq_next_stride.to_be(),
            byte_cnt: ((u32::from(needed) << 16) | ((pkt.len() + SHIFT) as u32)).to_be(),
            srqn_lro_num_seg: (u32::from(lro_segs) << 24).to_be(), lro_tcppsh_abort_dupack: if lro_psh { 1 << 6 } else { 0 },
            lro_min_ttl: lro_ttl, lro_tcp_win: lro_win.to_be(), lro_ack_seq_num: lro_ack.to_be(),
            hds_ip_ext: if tcp { MLX5_CQE_L2_OK | MLX5_CQE_L3_OK | MLX5_CQE_L4_OK } else { MLX5_CQE_L2_OK },
            l4_l3_hdr_type: if tcp { (2 << 2) | (4 << 4) } else { 0 }, rss_hash_result: 0xabcd_1234u32.to_be(),
            rss_hash_type: if tcp { 0x44 } else { 0 }, timestamp_h: ((self.sim_clock >> 32) as u32).to_be(),
            timestamp_l: (self.sim_clock as u32).to_be(),
            op_own: (MLX5_CQE_RESP_SEND << 4) | (((self.hw_rx_cq_pi >> LOG_CQ) & 1) as u8), ..Default::default()
        };
        Self::write_cqe(&self.rx_cq_buf, &mut self.hw_rx_cq_pi, cqe);
        self.mprq_next_stride += needed;
        if self.mprq_next_stride >= self.mprq_strides_per_wqe {
            (self.mprq_active_wqe, self.mprq_next_stride) = (self.mprq_active_wqe.wrapping_add(1), 0);
        }
    }
}

fn is_ipv4_tcp_frame(pkt: &[u8]) -> bool {
    pkt.len() >= 54 && pkt[12..14] == [0x08, 0x00] && (pkt[14] >> 4) == 4 && pkt[23] == 6
}

fn ones_fold(mut sum: u32, data: &[u8], skip: Option<usize>) -> u16 {
    let mut i = 0;
    while i + 1 < data.len() {
        if skip != Some(i) { sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]])); }
        i += 2;
    }
    if i < data.len() { sum += u32::from(data[i]) << 8; }
    while (sum >> 16) != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

fn apply_hw_tx_checksums(pkt: &mut [u8], cs_flags: u8) {
    if cs_flags == 0 || pkt.len() < 34 || pkt[12..14] != [0x08, 0x00] { return; }
    let ihl = usize::from(pkt[14] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < 14 + ihl { return; }
    if (cs_flags & MLX5_ETH_WQE_L3_CSUM) != 0 {
        let c = ones_fold(0, &pkt[14..14 + ihl], Some(10));
        pkt[24..26].copy_from_slice(&c.to_be_bytes());
    }
    if (cs_flags & MLX5_ETH_WQE_L4_CSUM) != 0 && pkt[23] == 6 && pkt.len() >= 14 + ihl + 20 {
        let tcp_off = 14 + ihl;
        let pseudo = 6u32 + (pkt.len() - tcp_off) as u32 + pkt[26..34].as_chunks::<2>().0.iter().map(|p| u32::from(u16::from_be_bytes(*p))).sum::<u32>();
        let c = ones_fold(pseudo, &pkt[tcp_off..], Some(16));
        pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&c.to_be_bytes());
    }
}

fn segment_lso_wqe(hdr: &[u8], payload: &[u8], mss: usize) -> Vec<Vec<u8>> {
    let tcp_off = 14 + usize::from(hdr[14] & 0x0f) * 4;
    let (base_id, base_seq, orig_flags, nsegs) = (
        u16::from_be_bytes([hdr[18], hdr[19]]),
        u32::from_be_bytes(hdr[tcp_off + 4..tcp_off + 8].try_into().unwrap()),
        hdr[tcp_off + 13],
        payload.len().div_ceil(mss),
    );
    payload.chunks(mss).enumerate().map(|(idx, chunk)| {
        let mut seg = Vec::with_capacity(hdr.len() + chunk.len());
        seg.extend_from_slice(hdr);
        seg.extend_from_slice(chunk);
        let ip_len = (seg.len() - 14) as u16;
        seg[16..18].copy_from_slice(&ip_len.to_be_bytes());
        seg[18..20].copy_from_slice(&base_id.wrapping_add(idx as u16).to_be_bytes());
        seg[tcp_off + 4..tcp_off + 8].copy_from_slice(&base_seq.wrapping_add((idx * mss) as u32).to_be_bytes());
        if idx + 1 != nsegs { seg[tcp_off + 13] = orig_flags & !0x09; }
        apply_hw_tx_checksums(&mut seg, MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM);
        seg
    }).collect()
}

type LroFrame = (Vec<u8>, u8, u8, u16, u32, bool);

fn coalesce_tcp_for_lro(frames: Vec<Vec<u8>>) -> Vec<LroFrame> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < frames.len() {
        let first = &frames[i];
        let tcp_off = if is_ipv4_tcp_frame(first) { 14 + usize::from(first[14] & 0x0f) * 4 } else { 0 };
        let hdr_len = if tcp_off > 0 { tcp_off + usize::from(first[tcp_off + 12] >> 4) * 4 } else { 0 };
        if tcp_off == 0 || first.len() <= hdr_len || (first[tcp_off + 13] & !0x18) != 0 || (first[tcp_off + 13] & 0x10) == 0 {
            out.push((first.clone(), 0, 0, 0, 0, false));
            i += 1;
            continue;
        }
        let (mut combined, mut segs) = (first.clone(), 1u8);
        let mut next_seq = u32::from_be_bytes(first[tcp_off + 4..tcp_off + 8].try_into().unwrap()).wrapping_add((first.len() - hdr_len) as u32);
        let (mut min_ttl, mut last_win, mut last_ack, mut saw_psh) = (
            first[22], u16::from_be_bytes([first[tcp_off + 14], first[tcp_off + 15]]),
            u32::from_be_bytes(first[tcp_off + 8..tcp_off + 12].try_into().unwrap()), (first[tcp_off + 13] & 0x08) != 0,
        );
        let mut j = i + 1;
        while j < frames.len() && segs < 8 && !saw_psh {
            let nxt = &frames[j];
            if !is_ipv4_tcp_frame(nxt) || nxt.len() <= hdr_len { break; }
            let nt = 14 + usize::from(nxt[14] & 0x0f) * 4;
            if nt + usize::from(nxt[nt + 12] >> 4) * 4 != hdr_len || nxt[26..34] != first[26..34] || nxt[tcp_off..tcp_off + 4] != first[tcp_off..tcp_off + 4] { break; }
            let (seq, fl) = (u32::from_be_bytes(nxt[tcp_off + 4..tcp_off + 8].try_into().unwrap()), nxt[tcp_off + 13]);
            if seq != next_seq || (fl & !0x18) != 0 || (fl & 0x10) == 0 || combined.len() + (nxt.len() - hdr_len) > 60_000 { break; }
            combined.extend_from_slice(&nxt[hdr_len..]);
            next_seq = next_seq.wrapping_add((nxt.len() - hdr_len) as u32);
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

fn make_net(local_ip: Ipv4Addr, local_mac: [u8; 6], peer_mac: [u8; 6], io: Mlx5, seed: u8) -> Network<Mlx5> {
    let mut cfg = NetworkConfig::new(IpAddr::V4(local_ip), 1500, 256 << 20);
    cfg.tcp.connection.timebase = CallerTimebase { units_per_second: NANOS, ..CallerTimebase::default() };
    cfg.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
    Network::new(cfg, io, [seed; 32], 0).unwrap()
}

// The tests step their networks themselves: what a report leaves to do is for the next step.
#[track_caller]
fn step(net: &mut Network<Mlx5>, now: u64, budget: WorkBudget) { let _report = net.drive(now, budget).unwrap(); }

fn pump_wire(c: &mut Network<Mlx5>, cm: &mut SimEndpointMem, s: &mut Network<Mlx5>, sm: &mut SimEndpointMem, server_lro: bool) {
    let (c2s, s2c) = (cm.drain_tx_wqes(c.backend()), sm.drain_tx_wqes(s.backend()));
    if !c2s.is_empty() { sm.deliver_rx_frames(s.backend(), c2s, server_lro); }
    if !s2c.is_empty() { cm.deliver_rx_frames(c.backend(), s2c, false); }
}

fn connect_pair(c: &mut Network<Mlx5>, cm: &mut SimEndpointMem, s: &mut Network<Mlx5>, sm: &mut SimEndpointMem, port: u16, nodelay: bool, lro: bool) -> (ConnId, ConnId, u64) {
    let listener = s.listen(port, 16).unwrap();
    let cc = c.connect(SocketAddr::new(IpAddr::V4(SERVER_IP), port)).unwrap();
    if nodelay { let _ = c.set_nodelay(cc, true); }
    let (budget, mut now, mut sc, mut ok, mut evs) = (WorkBudget::new(64, 64, 64, 64), 1_000_000u64, None, false, [Event::NetworkStopped; 32]);
    for _ in 0..20 {
        now += 1_000_000;
        step(c, now, budget);
        step(s, now, budget);
        pump_wire(c, cm, s, sm, lro);
        let nc = c.drain_events(&mut evs).written;
        for &e in &evs[..nc] { if e == Event::Connected(cc) { ok = true; } }
        let ns = s.drain_events(&mut evs).written;
        for &e in &evs[..ns] {
            if e == Event::Acceptable(listener) {
                let id = s.accept(listener).unwrap();
                if nodelay { let _ = s.set_nodelay(id, true); }
                sc = Some(id);
            }
        }
        if ok && sc.is_some() { break; }
    }
    assert!(ok);
    (cc, sc.expect("server must accept"), now)
}

#[test]
fn inline_capacity_empw_and_copy_fallbacks() {
    // The control and Ethernet segments take 32 bytes, the inline header another four.
    for (sq_wqebbs, max_wqe_ds, tx_inline_max, limit) in [
        (4, 63, 256, 220), (8, 63, 512, 476), (8, 15, 512, 204), (8, 63, 256, 256), (8, 6, 256, 60), (64, 63, 1024, 972),
    ] {
        let sq = SqConfig { sq_wqebbs, max_wqe_ds, tx_inline_max, ..Default::default() };
        let (mut io, mut mem) = SimEndpointMem::with_sq(sq, 32, false, Mlx5Config::default(), (2, 1600));
        let bytes: Vec<_> = (0..=limit).map(|i| i as u8).collect();
        let frame = bytes.as_slice();
        let too_big = io.transmit_fast_path_in_place_staged(limit + 1, Default::default(), |_| unreachable!());
        assert!(matches!(too_big, Err(TransmitError::Unsupported)), "{too_big:?}");
        let fits = io.transmit_fast_path_in_place_staged(limit, Default::default(), |dst| dst.copy_from_slice(&frame[..limit]));
        assert_eq!(fits.unwrap(), TxOutcome::Submitted);
        if io.sq().free_wqebbs() == 0 {
            let blocked = io.transmit_fast_path_in_place_staged(64, Default::default(), |_| unreachable!());
            assert_eq!(blocked.unwrap(), TxOutcome::WouldBlock);
        }
        io.flush_transmit().unwrap();
        assert_eq!(mem.drain_tx_wqes(&io), [&frame[..limit]]);
        assert_eq!(io.poll_tx_completions().unwrap(), 1);

        let (header, data) = frame.split_at(54);
        let mut heap = TxChunk::heap(1600);
        assert_eq!(heap.append(data), data.len());
        let parts = [TxPart::Chunk(ChunkSlice::new(&heap, 0..data.len()).unwrap())];
        let packet = TxPacket { header, payload: &parts };
        assert_eq!(io.transmit(frame).unwrap(), TxOutcome::Submitted);
        assert_eq!(io.transmit_packet(&packet, Default::default()).unwrap(), TxOutcome::Submitted);
        if sq_wqebbs == 4 {
            assert_eq!(io.transmit_fast_path_copy_staged(header, data, Default::default()).unwrap(), TxOutcome::WouldBlock);
        }
        io.flush_transmit().unwrap();
        assert_eq!(mem.drain_tx_wqes(&io), [frame; 2]);
        assert_eq!(io.transmit_fast_path_copy_staged(header, data, Default::default()).unwrap(), TxOutcome::Submitted);
        io.flush_transmit().unwrap();
        assert_eq!(mem.drain_tx_wqes(&io), [frame]);
        assert_eq!(io.tx_queue_stats().inline_packets, 1);
    }
}

#[test]
fn inline_capacity_send_includes_the_ethernet_header_and_wait_prefix() {
    let clock = ClockDescriptor { domain: ClockDomain::Device(9), unit: TimestampUnit::RawTicks { identity: 99 } };
    let cfg = Mlx5Config { tx_scheduling_clock: Some(clock), ..Default::default() };
    for (min_inline_mode, scheduled, limit) in [
        (InlineMode::L2, false, 222), (InlineMode::Ip, false, 210), (InlineMode::TcpUdp, true, 150),
    ] {
        let sq = SqConfig { sq_wqebbs: 4, min_inline_mode, empw_enabled: scheduled, wait_on_time_enabled: true, ..Default::default() };
        let (mut io, mut mem) = SimEndpointMem::with_sq(sq, 32, false, cfg.clone(), (2, 1600));
        for len in [limit, limit + 1] {
            let frame = vec![5; len];
            let out = if scheduled { io.transmit_at(&frame, TransmitTime { value: 42, clock }, None) } else { io.transmit(&frame) };
            assert_eq!(out.unwrap(), TxOutcome::Submitted, "{min_inline_mode:?}, {len}");
            io.flush_transmit().unwrap();
            assert_eq!(mem.drain_tx_wqes(&io), [frame]);
            assert_eq!(io.poll_tx_completions().unwrap(), 1);
        }
        assert_eq!((io.tx_queue_stats().inline_packets, io.tx_queue_stats().wait_wqes), (1, 2 * u64::from(scheduled)));
    }
    // A 14-byte header leaves four bytes of padding in the Ethernet segment.
    let sq = SqConfig { sq_wqebbs: 4, empw_enabled: false, ..Default::default() };
    let (mut io, _mem) = SimEndpointMem::with_sq(sq, 32, false, cfg, (2, 1600));
    assert_eq!(io.transmit_fast_path_copy_staged(&[1; 14], &[2; 205], Default::default()).unwrap(), TxOutcome::Submitted);
    assert_eq!(io.tx_queue_stats().bounce_packets, 1);
}

#[test]
fn a_header_only_send_can_use_the_last_ds() {
    // A TCP ACK with timestamps. The entire header fits in the Ethernet segment and needs no SGE.
    let mut header = tcp_header(12).to_vec();
    header[46] = 8 << 4;
    header.extend_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
    apply_hw_tx_checksums(&mut header, MLX5_ETH_WQE_L3_CSUM | MLX5_ETH_WQE_L4_CSUM);
    let packet = TxPacket { header: &header, payload: &[] };
    let clock = ClockDescriptor { domain: ClockDomain::Device(9), unit: TimestampUnit::RawTicks { identity: 99 } };
    let cfg = Mlx5Config { tx_scheduling_clock: Some(clock), tx_timestamp_clock: Some(clock), ..Default::default() };
    let sq = SqConfig {
        sq_wqebbs: 4, max_wqe_ds: 1 + eth_seg_ds_count(header.len()), min_inline_mode: InlineMode::TcpUdp,
        tx_inline_max: WQEBB_SIZE, wait_on_time_enabled: true, ..Default::default()
    };
    let (mut io, mut mem) = SimEndpointMem::with_sq(sq, 32, false, cfg, (2, 1600));
    let scheduled = TransmitRequest {
        when: Some(TransmitTime { value: 5_000_000, clock }),
        timestamp: Some(TxTimestampRequest { cookie: 42, software: false, hardware: true }), ..Default::default()
    };
    let mut drain = |io: &mut Mlx5| {
        io.flush_transmit().unwrap();
        let frames = mem.drain_tx_wqes(io);
        assert_eq!(io.poll_tx_completions().unwrap(), frames.len());
        frames
    };
    let sends = [
        ("ordinary", io.transmit_packet(&packet, Default::default()), drain(&mut io)),
        ("staged copy", io.transmit_fast_path_copy_staged(&header, &[], Default::default()), drain(&mut io)),
        ("scheduled", io.transmit_packet(&packet, scheduled), drain(&mut io)),
    ];
    assert!(sends.iter().all(|(_, out, _)| matches!(out, Ok(TxOutcome::Submitted))), "{sends:?}");
    for (path, _, frames) in sends { assert_eq!(frames, [header.as_slice()], "{path}"); }
    assert_eq!(io.tx_queue_stats().wait_wqes, 1);
    assert_eq!(io.poll_tx_timestamp().unwrap().unwrap().cookie, 42);
}

#[test]
fn inline_capacity_tcp_write_delivers_the_last_frame() {
    for tcp_segmentation in [true, false] {
        let cfg = Mlx5Config { tcp_segmentation, ..Default::default() };
        let sq = SqConfig { sq_wqebbs: 4, tx_inline_max: crate::DEFAULT_TX_INLINE_MAX.into(), ..Default::default() };
        let (cio, mut cm) = SimEndpointMem::with_sq(sq, 64, false, cfg, (2, 1600));
        let (sio, mut sm) = SimEndpointMem::create(128, 64, false, Mlx5Config::default(), false, 256);
        let mut c = make_net(CLIENT_IP, CLIENT_MAC, SERVER_MAC, cio, 0x11);
        let mut s = make_net(SERVER_IP, SERVER_MAC, CLIENT_MAC, sio, 0x22);
        let (cc, sc, mut now) = connect_pair(&mut c, &mut cm, &mut s, &mut sm, 8080, true, false);
        // Two full segments leave 190 bytes, a 256-byte frame with headers.
        let data: Vec<_> = (0..3086).map(|i| (i % 251) as u8).collect();
        let budget = WorkBudget::new(64, 64, 64, 64);
        now += 500_000;
        step(&mut c, now, budget);
        assert_eq!(c.try_write(cc, &data, WriteOptions::default()).unwrap().accepted, data.len());
        let mut got = vec![0; data.len()];
        let mut read = 0;
        for _ in 0..32 {
            now += 500_000;
            step(&mut c, now, budget);
            pump_wire(&mut c, &mut cm, &mut s, &mut sm, false);
            step(&mut s, now, budget);
            if let Ok(ReadOutcome::Data { len, .. }) = s.try_read(sc, &mut got[read..]) { read += len; }
            if read == data.len() { break; }
        }
        assert_eq!(read, data.len(), "TSO enabled = {tcp_segmentation}");
        assert_eq!(got, data);
    }
}

#[test]
fn end_to_end_tcp_handshake_fast_path_burst_rx_and_in_place_tx() {
    let (cio, mut cm) = SimEndpointMem::create(128, 64, false, Mlx5Config::default(), false, 256);
    let (sio, mut sm) = SimEndpointMem::create(128, 64, false, Mlx5Config::default(), false, 256);
    assert!(cio.fast_path_in_place_tx_supported() && sio.fast_path_in_place_tx_supported() && cio.fast_path_burst_supported() && cio.tx_completion() == TxCompletion::Counter);
    let (mut c, mut s) = (make_net(CLIENT_IP, CLIENT_MAC, SERVER_MAC, cio, 0x11), make_net(SERVER_IP, SERVER_MAC, CLIENT_MAC, sio, 0x22));
    assert!(s.fast_path_supported() && c.fast_path_supported());
    let (cc, sc, mut now) = connect_pair(&mut c, &mut cm, &mut s, &mut sm, 8080, true, false);

    let (budget, mut buf, mut evs) = (WorkBudget::new(64, 64, 64, 64), vec![0u8; 4096], [Event::NetworkStopped; 32]);
    for round in 0..20usize {
        let len = if round < 16 { 64 } else { 600 };
        let payload: Vec<u8> = (0..len).map(|i| ((round * 31 + i * 7) & 0xff) as u8).collect();
        assert_eq!(c.write_turn(cc, &payload, true, || now).unwrap().0, len);
        let mut got = Vec::with_capacity(len);
        for _ in 0..20 {
            now += 500_000;
            step(&mut c, now, budget);
            pump_wire(&mut c, &mut cm, &mut s, &mut sm, false);
            step(&mut s, now, budget);
            while let Ok(ReadOutcome::Data { len: n, .. }) = s.try_read(sc, &mut buf) {
                if n == 0 { break; }
                assert_eq!(s.write_turn(sc, &buf[..n], true, || now).unwrap().0, n);
            }
            let _ = s.drain_events(&mut evs);
            pump_wire(&mut c, &mut cm, &mut s, &mut sm, false);
            step(&mut c, now, budget);
            let _ = c.drain_events(&mut evs);
            while let Ok(ReadOutcome::Data { len: n, .. }) = c.try_read(cc, &mut buf) {
                if n == 0 { break; }
                got.extend_from_slice(&buf[..n]);
            }
            if got.len() == len { break; }
        }
        assert_eq!(got, payload, "echo mismatch on round {round}");
    }
    let stx = s.backend().tx_queue_stats();
    assert!(s.fast_path_stats().tx_fast_writes > 0 && c.backend().tx_submissions_completed() > 0 && s.backend().tx_submissions_completed() > 0);
    assert!(stx.empw_packets > 0 && stx.inline_packets > 0 && stx.bounce_packets > 0);
    assert!(c.backend().rx_queue_stats().packets > 0 && s.backend().rx_queue_stats().packets > 0);
}

#[test]
fn end_to_end_tso_zero_copy_chunks_and_mprq_hardware_lro() {
    let (cio, mut cm) = SimEndpointMem::create(256, 64, false, Mlx5Config { tcp_segmentation: true, max_lso_bytes: 65_535, ..Default::default() }, false, 256);
    let (sio, mut sm) = SimEndpointMem::create(256, 8, true, Mlx5Config { rx_lro: true, ..Default::default() }, false, 256);
    assert!(cio.tcp_segmentation_capabilities().is_some() && sio.rx_lro_enabled() && matches!(sio.rx_mode(), crate::RxMode::StridingMprq { .. }));
    let (mut c, mut s) = (make_net(CLIENT_IP, CLIENT_MAC, SERVER_MAC, cio, 0x33), make_net(SERVER_IP, SERVER_MAC, CLIENT_MAC, sio, 0x44));
    let (cc, sc, mut now) = connect_pair(&mut c, &mut cm, &mut s, &mut sm, 9090, false, true);

    let total = 64 * 1024usize;
    let payload: Vec<u8> = (0..total).map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8).collect();
    let (mut sent, mut got, mut rbuf, budget, mut evs) = (0, Vec::with_capacity(total), vec![0u8; 16 * 1024], WorkBudget::new(64, 64, 64, 64), [Event::NetworkStopped; 32]);
    for _ in 0..200 {
        now += 500_000;
        while sent < total {
            match c.try_write(cc, &payload[sent..], WriteOptions::default()) {
                Ok(r) if r.accepted > 0 => sent += r.accepted,
                Ok(_) => break,
                Err(e) if e.is_would_block() => break,
                Err(e) => panic!("client write failed: {e}"),
            }
        }
        step(&mut c, now, budget);
        pump_wire(&mut c, &mut cm, &mut s, &mut sm, true);
        step(&mut s, now, budget);
        while let Ok(ReadOutcome::Data { len: n, .. }) = s.try_read(sc, &mut rbuf) {
            if n == 0 { break; }
            got.extend_from_slice(&rbuf[..n]);
        }
        pump_wire(&mut c, &mut cm, &mut s, &mut sm, true);
        let _ = (c.drain_events(&mut evs), s.drain_events(&mut evs));
        if got.len() == total { break; }
    }
    assert_eq!(got, payload);
    for _ in 0..4 {
        now += 500_000;
        step(&mut c, now, budget);
        pump_wire(&mut c, &mut cm, &mut s, &mut sm, true);
    }
    assert!(c.backend().tx_queue_stats().lso_wqes > 0 && c.backend().tx_queue_stats().sge_packets > 0);
    assert!(s.backend().rx_queue_stats().lro_packets > 0 && s.backend().rx_frames_outstanding() == Some(0));
}

fn tcp_header(payload_len: u16) -> [u8; 54] {
    let mut h = [0u8; 54];
    (h[12], h[14], h[20], h[22], h[23], h[46], h[47]) = (0x08, 0x45, 0x40, 64, 6, 5 << 4, 0x10);
    h[16..18].copy_from_slice(&(40 + payload_len).to_be_bytes());
    h
}

/// An aggregate that has to be copied takes a chunk, and connections may hold all of them, but for a few,
/// until their peers acknowledge the very bytes that wait here. So it is refused while the device has
/// those few. Its sender falls back to frames, and those are copied into buffers of their own.
#[test]
fn an_aggregate_does_not_wait_for_a_chunk_to_be_copied_into() {
    let cfg = Mlx5Config { tcp_segmentation: true, max_lso_bytes: 65_535, ..Default::default() };
    let (mut io, mut mem) = SimEndpointMem::create(256, 32, false, cfg, false, 256);
    let mut source = io.tx_chunk_source();
    let mut held: Vec<_> = std::iter::from_fn(|| source.allocate()).collect();
    let mut heap = TxChunk::heap(16_384);
    let body: Vec<u8> = (0..12_000).map(|i| (i % 251) as u8).collect();
    assert_eq!((held.len(), held[0].append(&body), heap.append(&body)), (12, 12_000, 12_000));

    let tso = TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1_448 }), ..Default::default() };
    let (header, frame) = (tcp_header(6_000), tcp_header(1_448));
    let foreign = [TxPart::Chunk(ChunkSlice::new(&heap, 0..6_000).unwrap())];
    // The device has 4 of the 16 for itself.
    for _ in 0..4 {
        assert_eq!(io.transmit_packet(&TxPacket { header: &header, payload: &foreign }, tso).unwrap(), TxOutcome::Submitted);
    }
    {
        let part = |chunk, from, len| TxPart::Chunk(ChunkSlice::new(chunk, from..from + len).unwrap());
        // In more pieces than the device takes, and in none of its chunks.
        let pieces: Vec<_> = (0..60).map(|i| part(&held[0], i * 200, 100)).collect();
        for (payload, first) in [(&pieces[..], part(&held[0], 0, 1_448)), (&[part(&heap, 0, 6_000)][..], part(&heap, 0, 1_448))] {
            let sent = io.transmit_packet(&TxPacket { header: &header, payload }, tso);
            assert!(matches!(sent, Err(TransmitError::Unsupported)), "{sent:?}");
            let sent = io.transmit_packet(&TxPacket { header: &frame, payload: &[first] }, TransmitRequest::default());
            assert_eq!(sent.unwrap(), TxOutcome::Submitted);
        }
    }
    io.flush_transmit().unwrap();
    assert_eq!((mem.drain_tx_wqes(&io).len(), io.tx_queue_stats().lso_wqes), (4 * 5 + 2, 4));
    assert_eq!(io.transmit_packet(&TxPacket { header: &header, payload: &foreign }, tso).unwrap(), TxOutcome::Submitted);
    io.flush_transmit().unwrap();
    assert_eq!((mem.drain_tx_wqes(&io).len(), io.tx_queue_stats().lso_wqes), (5, 5));
}

/// A small aggregate is copied into a bounce buffer, and nobody but the device holds those. So it is not
/// refused if there is none: it goes out as soon as the device has sent something.
#[test]
fn a_small_aggregate_waits_for_a_bounce_buffer() {
    let cfg = Mlx5Config { tcp_segmentation: true, max_lso_bytes: 65_535, ..Default::default() };
    let (mut io, mut mem) = SimEndpointMem::create(256, 32, false, cfg, false, 256);
    let mut heap = TxChunk::heap(4_096);
    assert_eq!(heap.append(&[7; 2_000]), 2_000);
    let send = |io: &mut Mlx5, len: u16, request| {
        let payload = [TxPart::Chunk(ChunkSlice::new(&heap, 0..usize::from(len)).unwrap())];
        io.transmit_packet(&TxPacket { header: &tcp_header(len), payload: &payload }, request).unwrap()
    };
    // Frames take all 64, and the ring has room left.
    let mut frames = 0;
    while send(&mut io, 1_448, TransmitRequest::default()) == TxOutcome::Submitted {
        frames += 1;
    }
    assert!(frames == 64 && io.sq().free_wqebbs() > 64, "{frames}, {} left", io.sq().free_wqebbs());

    let tso = TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1_000 }), ..Default::default() };
    assert_eq!(send(&mut io, 2_000, tso), TxOutcome::WouldBlock);
    assert_eq!(mem.drain_tx_wqes(&io).len(), 64);
    assert_eq!(send(&mut io, 2_000, tso), TxOutcome::Submitted);
}

/// Data that lie in none of the device's chunks are copied. That is for nothing while the ring has no
/// room for the frame or aggregate, and its sender tries again and again until then. So the ring comes
/// first, but nothing that fits is refused.
#[test]
fn no_data_are_copied_before_the_ring_has_room() {
    let clock = ClockDescriptor { domain: ClockDomain::Device(9), unit: TimestampUnit::RawTicks { identity: 99 } };
    let cfg = Mlx5Config { tcp_segmentation: true, max_lso_bytes: 65_535, tx_scheduling_clock: Some(clock), ..Default::default() };
    let tso = TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1_448 }), ..Default::default() };
    let at = TransmitTime { value: 5_000_000, clock };
    let mut heap = TxChunk::heap(16_384);
    assert_eq!(heap.append(&[9; 6_000]), 6_000);
    let packet = |io: &mut Mlx5, len: u16, request| {
        let payload = [TxPart::Chunk(ChunkSlice::new(&heap, 0..usize::from(len)).unwrap())];
        io.transmit_packet(&TxPacket { header: &tcp_header(len), payload: &payload }, request).unwrap()
    };
    let fast = |io: &mut Mlx5, payload: &[u8]| {
        io.transmit_fast_path_copy_staged(&tcp_header(payload.len() as u16), payload, Default::default()).unwrap()
    };
    // What is sent, and how many of the ring's blocks it takes: one more if it is sent at a given time.
    // A long frame fits into no bounce buffer.
    let sends: [(&str, usize, &dyn Fn(&mut Mlx5) -> TxOutcome); 9] = [
        ("an aggregate", 2, &|io| packet(io, 6_000, tso)),
        ("a frame", 2, &|io| packet(io, 1_448, TransmitRequest::default())),
        ("a long frame", 2, &|io| packet(io, 4_000, TransmitRequest::default())),
        ("a frame at a given time", 3, &|io| packet(io, 1_448, TransmitRequest { when: Some(at), ..Default::default() })),
        ("a long frame in one piece", 1, &|io| io.transmit(&[9; 4_000]).unwrap()),
        ("a frame in one piece at a given time", 2, &|io| io.transmit_at(&[9; 1_448], at, None).unwrap()),
        ("a long one in one piece at a given time", 2, &|io| io.transmit_at(&[9; 4_000], at, None).unwrap()),
        ("a frame from the fast path", 2, &|io| fast(io, &[9; 1_448])),
        ("a long frame from the fast path", 2, &|io| fast(io, &[9; 4_000])),
    ];
    let copied = |mem: &SimEndpointMem| [mem.tx_chunks.memory(), mem.tx_bounce.memory()].iter().any(|m| {
        // SAFETY: `mem` keeps the memory, and nobody writes to it meanwhile.
        unsafe { std::slice::from_raw_parts(m.as_mut_ptr(), m.len()) }.contains(&9)
    });
    for (what, needs, send) in sends {
        for free in [needs, needs - 1] {
            let ((mut io, mut mem), mut frames) = (SimEndpointMem::create(64, 32, false, cfg.clone(), true, 256), 0);
            while io.sq().free_wqebbs() > free {
                assert_eq!(io.transmit(&[7; 1_448]).unwrap(), TxOutcome::Submitted);
                frames += 1;
            }
            if free < needs {
                for _ in 0..20 {
                    assert_eq!(send(&mut io), TxOutcome::WouldBlock, "{what}");
                }
                assert_eq!((copied(&mem), io.tx_queue_stats().tx_nombuf), (false, 20), "{what}");
                assert_eq!(mem.drain_tx_wqes(&io).len(), frames);
            }
            assert_eq!((send(&mut io), copied(&mem)), (TxOutcome::Submitted, true), "{what}, {free} free");
        }
    }
}

#[test]
fn wait_on_time_scheduled_tx_and_hw_tx_timestamps_wire_roundtrip() {
    let clock = ClockDescriptor { domain: ClockDomain::Device(9), unit: TimestampUnit::RawTicks { identity: 99 } };
    let cfg = Mlx5Config { rx_timestamp_clock: Some(clock), tx_timestamp_clock: Some(clock), tx_scheduling_clock: Some(clock), ..Default::default() };
    let (mut io, mut mem) = SimEndpointMem::create(64, 32, false, cfg, true, 256);
    let caps = io.tx_scheduling_capabilities().unwrap();
    assert!(caps.hardware && caps.clock == clock);
    let frame = vec![0x55u8; 64];
    let req = Some(TxTimestampRequest { cookie: 42, software: false, hardware: true });
    assert_eq!(io.transmit_at(&frame, TransmitTime { value: 5_000_000, clock }, req).unwrap(), TxOutcome::Submitted);
    assert_eq!(io.tx_queue_stats().wait_wqes, 1);
    io.flush_transmit().unwrap();
    assert_eq!(mem.drain_tx_wqes(&io), vec![frame]);
    let ts = io.poll_tx_timestamp().unwrap().unwrap();
    assert!((ts.cookie, ts.timestamp.point, ts.timestamp.clock) == (42, TimestampPoint::DeviceTransmit, clock) && ts.timestamp.value > 0);
    assert_eq!((io.poll_tx_scheduling_error().unwrap(), io.tx_submissions_completed()), (None, 1));
    assert_eq!(io.device_counters().unwrap_err().kind(), std::io::ErrorKind::Unsupported);
}

#[test]
fn network_over_mlx5_reports_unsupported_device_counters() {
    let (io, _mem) = SimEndpointMem::create(64, 32, false, Mlx5Config::default(), false, 256);
    assert_eq!(io.device_counters().unwrap_err().kind(), std::io::ErrorKind::Unsupported);
    let net = make_net(CLIENT_IP, CLIENT_MAC, SERVER_MAC, io, 0x33);
    let _ = net.stack_counters();
    assert_eq!(net.device_counters().unwrap_err().kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(net.counters().unwrap_err().kind(), std::io::ErrorKind::Unsupported);
}

/// The slab's slots lie next to each other, so a packet that goes on from the end of one chunk to the start of the next
/// slot's takes one data segment for both. The device reads from both, so both stay until it has completed the packet.
#[test]
fn a_packet_that_goes_on_in_the_next_slot_holds_both_chunks() {
    let cfg = Mlx5Config { tcp_segmentation: true, max_lso_bytes: 65_535, ..Default::default() };
    let tso = TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1_448 }), ..Default::default() };
    for (half, request) in [(724, TransmitRequest::default()), (2_896, tso)] {
        let (mut io, mut mem) = SimEndpointMem::create(256, 32, false, cfg.clone(), false, 256);
        let mut source = io.tx_chunk_source();
        let (size, mut chunks) = (source.chunk_size(), [(); 2].map(|()| source.allocate().unwrap()));
        chunks.sort_by_key(TxChunk::token);
        let ids = [0, 1].map(|k: usize| chunks[k].token() as u32);
        assert_eq!(ids[0] + 1, ids[1]);
        assert_eq!((chunks[0].append(&vec![1; size]), chunks[1].append(&vec![2; half])), (size, half));
        {
            // Two pieces of each chunk, which need no more than one reference.
            let part = |k: usize, from, to| TxPart::Chunk(ChunkSlice::new(&chunks[k], from..to).unwrap());
            let payload = [part(0, size - half, size - 100), part(0, size - 100, size), part(1, 0, 100), part(1, 100, half)];
            let packet = TxPacket { header: &tcp_header(2 * half as u16), payload: &payload };
            assert_eq!(io.transmit_packet(&packet, request).unwrap(), TxOutcome::Submitted);
        }
        assert_eq!(ids.map(|id| mem.tx_chunks.chunk_refcnt(id)), [2, 2]);
        // The connection is gone. Fill every free slot before the device reads, including the
        // four kept for driver copies after the next writer has taken its share.
        drop(chunks);
        let mut next: Vec<_> = std::iter::from_fn(|| source.allocate()).collect();
        assert_eq!((next.len(), mem.tx_chunks.free_count()), (10, 4));
        next.extend(std::iter::from_fn(|| mem.tx_chunks.allocate()));
        assert_eq!(next.len(), 14);
        for chunk in &mut next { chunk.append(&vec![9; size]); }
        io.flush_transmit().unwrap();
        let payload = mem.drain_tx_wqes(&io).iter().flat_map(|frame| frame[54..].to_vec()).collect::<Vec<_>>();
        assert!(payload.len() == 2 * half && payload[..half].iter().all(|&b| b == 1) && payload[half..].iter().all(|&b| b == 2));
        // The device is done, so both are free again.
        io.reclaim_transmit(usize::MAX).unwrap();
        assert_eq!((mem.tx_chunks.free_count(), ids.map(|id| mem.tx_chunks.chunk_refcnt(id))), (2, [0, 0]));
    }
}
