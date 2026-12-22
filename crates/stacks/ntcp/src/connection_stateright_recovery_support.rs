extern crate alloc;
use alloc::{boxed::Box, vec::Vec};
use core::hash::{Hash, Hasher};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{
    Connection, ConnectionConfig, FrtoState, IpMetadata, RxTimestamps, SharedConfig, State, Tuple,
};
use crate::{
    BatchSegment, CongestionAlgorithm, ConnectionId, CorrelatedPmtu, DropReason, Endpoint,
    EndpointConfig, InitialWindow, Ipv4Options, PmtudConfig, RecoveryAlgorithm, RxFrame,
    RxPacketMetadata, ScopedTuple, TransmitAttempt,
    seq::Seq,
    tx_pool::TxPool,
    wire::{self, ACK, ECE, FIN, Header, Options, Segment},
};

struct Fnv1aHasher(u64);

impl Fnv1aHasher {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for Fnv1aHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x100_0000_01b3);
        }
    }
}

fn hash_value<T: Hash>(v: &T) -> u64 {
    let mut h = Fnv1aHasher::new();
    v.hash(&mut h);
    h.finish()
}

pub fn encode_segment_with_options(
    ip: IpMetadata,
    h: Header,
    opts: &Options,
    payload: &[u8],
) -> Vec<u8> {
    let mut raw_opts = [0u8; 40];
    let olen = wire::write_options(opts, &mut raw_opts);
    let mut out = alloc::vec![0u8; 20 + olen + payload.len()];
    let n = wire::encode(ip, h, &raw_opts[..olen], payload, &mut out).unwrap();
    out.truncate(n);
    out
}

/// Real `Connection` ACK undo outcome observed directly from production `LossCounters`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RealAckOutcome {
    None,
    FrtoUndo,
    DsackUndo,
}

/// Canonical internal `#[cfg(test)]` observation snapshot of a real production
/// `Connection`'s recovery, congestion, F-RTO, SACK/scoreboard, and D-SACK undo state
/// for L4 Replay-BFS (`RealRecoveryUndoFrtoBfsModel`) so distinct internal states never alias.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RealRecoveryConnObs {
    pub snd_una_off: u32,
    pub snd_nxt_off: u32,
    pub mss: u32,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub in_ca: bool,
    pub in_recovery: bool,
    pub cubic_w_max: Option<u32>,
    pub sack_recovery: Option<(u32, u32)>,
    pub sack_recovery_entry_pending: bool,
    pub sack_post_rto: Option<(u32, u32)>,
    pub sack_guard: Option<u32>,
    pub retx_pending: bool,
    pub tlp_pending: bool,
    pub probe_pending: bool,
    pub sacked_mask: u8,
    pub scoreboard_sig: u64,
    pub scoreboard_is_lost_at_una: bool,
    pub frto_code: u8,
    pub frto_step2_remaining: u8,
    pub dsack_undo_disabled: bool,
    pub undo_from_rto: bool,
    pub undo_has_episode_retrans: bool,
    pub undo_eligible: bool,
    pub undo_is_active_fr: bool,
    pub undo_all_ranges_dsacked: bool,
    pub undo_window: Option<(u32, u32)>,
    pub undo_eligible_snapshot: Option<(u32, u32, bool)>,
    pub undo_sig: u64,
    pub consecutive_timeouts: u8,
    pub dsack_undos: u16,
    pub frto_undos: u16,
    pub snd_wnd_zero: bool,
    pub has_tlp_deadline: bool,
    pub has_persist_deadline: bool,
    pub has_rto_deadline: bool,
    pub has_any_loss_timer: bool,
    pub retrans_sig: u64,
}

/// Thin L4 harness driving a REAL production `Connection` directly with real wire TCP
/// segments, real timeouts (RTO / TLP / ZWP persist), real F-RTO / D-SACK / SACK / CUBIC /
/// Reno state transitions, and real `lower_mss` rescaling.
pub struct RealRecoveryConnHarness {
    conn: Box<Connection>,
    pool: TxPool,
    base_seq: u32,
    peer_seq: u32,
    peer_ip: IpMetadata,
    peer_tuple: Tuple,
    now: u64,
    max_snd_nxt_off: u32,
    retrans_intervals: Vec<(u32, u32)>,
}

impl RealRecoveryConnHarness {
    const INIT_MSS: u32 = 1000;

    pub fn new(
        cc: CongestionAlgorithm,
        frto: bool,
        tlp: bool,
        rack: bool,
        ecn: bool,
    ) -> Self {
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 55, 0, 1)), 45000);
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 55, 0, 2)), 8080);
        let cli_tuple = Tuple {
            local: client_addr,
            remote: server_addr,
        };
        let srv_tuple = Tuple {
            local: server_addr,
            remote: client_addr,
        };
        let cfg = ConnectionConfig {
            mss: Self::INIT_MSS as u16,
            receive_capacity: 65536,
            receive_capacity_min: 65536,
            receive_capacity_max: 65536,
            send_capacity: 65536,
            send_capacity_min: 65536,
            send_capacity_max: 65536,
            timestamps: false,
            sack: true,
            ecn,
            ecn_initiate: ecn,
            accecn: false,
            frto,
            dsack_undo: true,
            tlp,
            rack,
            prr: false,
            abe: false,
            cubic_hystart: false,
            delayed_ack_us: 0,
            adaptive_ack: false,
            nagle: false,
            congestion_algorithm: cc,
            recovery_algorithm: RecoveryAlgorithm::NewReno,
            initial_window: InitialWindow::Iw10,
            ..ConnectionConfig::default()
        };
        let shared = SharedConfig::try_new(cfg).expect("valid recovery config");
        let mut pool = TxPool::heap_default();
        let mut cli = Connection::active_in_endpoint(
            cli_tuple,
            shared.clone(),
            10_000,
            1_000_000,
            None,
            None,
            None,
        )
        .expect("active");
        let mut buf = [0u8; 256];
        let syn_out = cli
            .transmit_selected_in(&mut pool, 1_000_000, &mut buf, 1500, false, false)
            .unwrap()
            .expect("SYN");
        let syn_seg = wire::parse(
            IpMetadata {
                source: client_addr.ip(),
                destination: server_addr.ip(),
            },
            &buf[..syn_out.written_len],
        )
        .unwrap();
        let mut srv = Connection::passive_in_endpoint(
            srv_tuple,
            shared,
            50_000,
            1_010_000,
            &syn_seg,
            0,
            false,
            RxTimestamps::default(),
            Default::default(),
            None,
            None,
            None,
        )
        .expect("passive");
        let synack_out = srv
            .transmit_selected_in(&mut pool, 1_010_000, &mut buf, 1500, false, false)
            .unwrap()
            .expect("SYN-ACK");
        let synack_seg = wire::parse(
            IpMetadata {
                source: server_addr.ip(),
                destination: client_addr.ip(),
            },
            &buf[..synack_out.written_len],
        )
        .unwrap();
        cli.input_validated_in(
            &mut pool,
            1_020_000,
            0,
            &synack_seg,
            &RxPacketMetadata::default(),
            None,
        )
        .unwrap();
        let ack_out = cli
            .transmit_selected_in(&mut pool, 1_020_000, &mut buf, 1500, false, false)
            .unwrap()
            .expect("3rd-leg ACK");
        let ack_seg = wire::parse(
            IpMetadata {
                source: client_addr.ip(),
                destination: server_addr.ip(),
            },
            &buf[..ack_out.written_len],
        )
        .unwrap();
        srv.input_validated_in(
            &mut pool,
            1_030_000,
            0,
            &ack_seg,
            &RxPacketMetadata::default(),
            None,
        )
        .unwrap();
        srv.send.clear_chunks(&mut pool);
        let base_seq = cli.snd_una.0;
        let peer_seq = cli.receive.next().0;
        let peer_ip = IpMetadata {
            source: server_addr.ip(),
            destination: client_addr.ip(),
        };
        Self {
            conn: cli,
            pool,
            base_seq,
            peer_seq,
            peer_ip,
            peer_tuple: srv_tuple,
            now: 1_040_000,
            max_snd_nxt_off: 0,
            retrans_intervals: Vec::new(),
        }
    }

    /// Construct a real CUBIC `Connection` genuinely in congestion avoidance
    /// (`ssthresh = 7000`, `W_max = 10000`, `ecn_end` cleared) via real wire ECN-Echo
    /// and advancing cumulative ACK, then transmit 4 fresh segments `[0, 4000)`.
    pub fn new_cubic_ca() -> Self {
        let mut h = Self::new(CongestionAlgorithm::Cubic, true, false, false, true);
        for _ in 0..10 {
            let sent = h.send_orig_seg();
            debug_assert!(sent.is_some());
        }
        // Feed real wire ECE ACK at 1000 -> CUBIC on_ecn sets ssthresh=7000, W_max=10000.
        h.now += 20_000;
        let raw_ece = encode_segment_with_options(
            h.peer_ip,
            Header {
                source_port: h.peer_tuple.local.port(),
                destination_port: h.peer_tuple.remote.port(),
                sequence: h.peer_seq,
                acknowledgment: h.base_seq.wrapping_add(Self::INIT_MSS),
                flags: ACK | ECE,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &Options::default(),
            &[],
        );
        let seg_ece = wire::parse(h.peer_ip, &raw_ece).unwrap();
        h.conn
            .input_validated_in(&mut h.pool, h.now, 0, &seg_ece, &RxPacketMetadata::default(), None)
            .unwrap();
        // Advance cumulative ACK past all 10 segments, then send+ACK one additional segment
        // carrying CWR so `ack` is strictly after `ecn_end` and ECN recovery genuinely clears!
        let _ = h.feed_ack_wire(10 * Self::INIT_MSS, 65535, &[]);
        let cwr_seg = h.send_orig_seg();
        debug_assert!(cwr_seg.is_some());
        let _ = h.feed_ack_wire(11 * Self::INIT_MSS, 65535, &[]);
        debug_assert_eq!(h.conn.congestion.ssthresh(), 7000);
        debug_assert!(h.conn.congestion.in_congestion_avoidance());
        h.rebase_window();
        for _ in 0..4 {
            let sent = h.send_orig_seg();
            debug_assert!(sent.is_some());
        }
        h
    }

    /// Construct a real Reno `Connection` genuinely in congestion avoidance with finite
    /// `ssthresh = 5000` via a real prior SACK fast recovery on 10 segments `[0, 10000)`,
    /// cleanly retired and grown back into CA (`cwnd >= ssthresh = 5000`), then transmit
    /// 4 fresh segments `[0, 4000)` (`flight = 4000 < ssthresh = 5000` so `prior_ssthresh`
    /// dominates `pipe_prev`).
    pub fn new_reno_ca() -> Self {
        let mut h = Self::new(CongestionAlgorithm::Reno, true, false, false, false);
        for _ in 0..10 {
            let sent = h.send_orig_seg();
            debug_assert!(sent.is_some());
        }
        // Enter real SACK fast recovery on Seg 0 via SACK [1000, 4000) -> ssthresh = 5000!
        let _ = h.feed_ack_wire(0, 65535, &[(Self::INIT_MSS, 4 * Self::INIT_MSS)]);
        debug_assert!(h.conn.sack_recovery.is_some());
        let retx = h.commit_retrans_wire();
        debug_assert!(retx.is_some());
        // Exit recovery cleanly and send+ACK segments until cwnd >= ssthresh (5000)
        // and prior undo has fully retired.
        let _ = h.feed_ack_wire(10 * Self::INIT_MSS, 65535, &[]);
        let mut off = 10 * Self::INIT_MSS;
        for _ in 0..8 {
            let extra = h.send_orig_seg();
            debug_assert!(extra.is_some());
            off += Self::INIT_MSS;
            let _ = h.feed_ack_wire(off, 65535, &[]);
            if h.conn.congestion.in_congestion_avoidance()
                && h.conn.congestion.cwnd() >= 5 * Self::INIT_MSS
                && h.conn.cold.congestion_undo.is_none()
            {
                break;
            }
        }
        debug_assert_eq!(h.conn.congestion.ssthresh(), 5000);
        debug_assert!(h.conn.congestion.in_congestion_avoidance());
        debug_assert!(h.conn.cold.congestion_undo.is_none());
        h.rebase_window();
        for _ in 0..4 {
            let sent = h.send_orig_seg();
            debug_assert!(sent.is_some());
        }
        h
    }

    fn rebase_window(&mut self) {
        self.base_seq = self.conn.snd_una.0;
        self.max_snd_nxt_off = self.conn.snd_nxt.distance_from(Seq(self.base_seq));
        self.retrans_intervals.clear();
    }

    pub fn ensure_unsent_bytes(&mut self, needed: usize) {
        let cur = self
            .conn
            .send
            .len()
            .saturating_sub(self.conn.data_flight() as usize);
        if cur < needed {
            let add = needed - cur;
            let payload = alloc::vec![0x5Au8; add];
            let written = self
                .conn
                .write_with_push_in(&mut self.pool, &payload, true)
                .expect("write unsent");
            debug_assert_eq!(written, add);
        }
    }

    /// Transmit one fresh original segment on the real wire.
    pub fn send_orig_seg(&mut self) -> Option<(u32, u32)> {
        let seg_len = self.conn.mss;
        self.ensure_unsent_bytes(seg_len);
        self.now += 1_000;
        let mut buf = [0u8; 2048];
        let out = self
            .conn
            .transmit_selected_in(&mut self.pool, self.now, &mut buf, 1500, true, false)
            .unwrap()?;
        let seg = wire::parse(self.conn.ip, &buf[..out.total_len]).unwrap();
        if seg.payload.is_empty() {
            return None;
        }
        let start_off = Seq(seg.header.sequence).distance_from(Seq(self.base_seq));
        let end_off = start_off + seg.payload.len() as u32;
        if start_off < self.max_snd_nxt_off {
            self.retrans_intervals
                .push((start_off, end_off.min(self.max_snd_nxt_off)));
        }
        if end_off > self.max_snd_nxt_off {
            self.max_snd_nxt_off = end_off;
        }
        Some((start_off, end_off))
    }

    /// Transmit one pending retransmission (FastRetx, RTO head, TLP, or ZWP persist) on the real wire.
    pub fn commit_retrans_wire(&mut self) -> Option<(u32, u32)> {
        self.now += 1_000;
        let mut buf = [0u8; 2048];
        let out = self
            .conn
            .transmit_selected_in(&mut self.pool, self.now, &mut buf, 1500, true, false)
            .unwrap()?;
        let seg = wire::parse(self.conn.ip, &buf[..out.total_len]).unwrap();
        if seg.payload.is_empty() {
            return None;
        }
        let start_off = Seq(seg.header.sequence).distance_from(Seq(self.base_seq));
        let end_off = start_off + seg.payload.len() as u32;
        if start_off < self.max_snd_nxt_off {
            self.retrans_intervals
                .push((start_off, end_off.min(self.max_snd_nxt_off)));
        }
        if end_off > self.max_snd_nxt_off {
            self.max_snd_nxt_off = end_off;
        }
        Some((start_off, end_off))
    }

    pub fn trigger_tlp(&mut self) -> Option<(u32, u32)> {
        let dl = self.conn.tlp_deadline?;
        self.now = self.now.max(dl);
        self.conn.timeout(self.now).unwrap();
        self.commit_retrans_wire()
    }

    pub fn trigger_persist_probe(&mut self) -> Option<(u32, u32)> {
        let dl = self.conn.persist_deadline.or(self.conn.rto_deadline)?;
        self.now = self.now.max(dl);
        self.conn.timeout(self.now).unwrap();
        self.commit_retrans_wire()
    }

    pub fn trigger_rto_expire(&mut self) -> bool {
        let Some(dl) = self.conn.rto_deadline else {
            return false;
        };
        self.now = self.now.max(dl);
        self.conn.timeout(self.now).unwrap();
        if !self.conn.retx_pending
            && let Some(dl2) = self.conn.rto_deadline
        {
            self.now = self.now.max(dl2);
            self.conn.timeout(self.now).unwrap();
        }
        self.conn.retx_pending
    }

    pub fn lower_mss(&mut self, new_mss: u16) {
        self.conn.lower_mss(new_mss).unwrap();
    }

    pub fn feed_ack_wire(
        &mut self,
        ack_off: u32,
        window: u16,
        sack_blocks_off: &[(u32, u32)],
    ) -> RealAckOutcome {
        self.now += 10_000;
        let pre_frto = self.conn.cold.loss_events.spurious_rto_undos;
        let pre_dsack = self.conn.cold.loss_events.dsack_undos;
        let mut opts = Options::default();
        for (idx, &(l, r)) in sack_blocks_off.iter().take(4).enumerate() {
            opts.sack_blocks[idx] = Some((
                self.base_seq.wrapping_add(l),
                self.base_seq.wrapping_add(r),
            ));
        }
        let raw = encode_segment_with_options(
            self.peer_ip,
            Header {
                source_port: self.peer_tuple.local.port(),
                destination_port: self.peer_tuple.remote.port(),
                sequence: self.peer_seq,
                acknowledgment: self.base_seq.wrapping_add(ack_off),
                flags: ACK,
                ae: false,
                window,
                urgent_pointer: 0,
            },
            &opts,
            &[],
        );
        let seg = wire::parse(self.peer_ip, &raw).unwrap();
        self.conn
            .input_validated_in(
                &mut self.pool,
                self.now,
                0,
                &seg,
                &RxPacketMetadata::default(),
                None,
            )
            .unwrap();
        if self.conn.cold.loss_events.dsack_undos > pre_dsack {
            RealAckOutcome::DsackUndo
        } else if self.conn.cold.loss_events.spurious_rto_undos > pre_frto {
            RealAckOutcome::FrtoUndo
        } else {
            RealAckOutcome::None
        }
    }

    /// Encode and deliver a real wire ACK carrying optional RFC 2018 SACK blocks from
    /// `sack_mask` (1000B segments) and an optional RFC 2883 D-SACK block `dsack_off`.
    pub fn feed_ack_with_mask_and_dsack(
        &mut self,
        ack_off: u32,
        window: u16,
        sack_mask: u8,
        dsack_off: Option<(u32, u32)>,
    ) -> RealAckOutcome {
        let mut blocks: Vec<(u32, u32)> = Vec::new();
        if let Some((dl, dr)) = dsack_off {
            blocks.push((dl, dr));
            if dl >= ack_off {
                // RFC 2883 §4.1: above-ACK D-SACK requires an enclosing SACK block in blocks[1].
                blocks.push((dl, dr));
            }
        }
        let mut seg = 0u32;
        while seg < 8 && blocks.len() < 4 {
            if (sack_mask & (1u8 << seg)) != 0 {
                let start = seg * Self::INIT_MSS;
                let mut end_seg = seg + 1;
                while end_seg < 8 && (sack_mask & (1u8 << end_seg)) != 0 {
                    end_seg += 1;
                }
                let end = end_seg * Self::INIT_MSS;
                if end > ack_off {
                    let blk = (start.max(ack_off), end);
                    if !blocks.contains(&blk) {
                        blocks.push(blk);
                    }
                }
                seg = end_seg;
            } else {
                seg += 1;
            }
        }
        self.feed_ack_wire(ack_off, window, &blocks)
    }

    /// Probe post-undo CUBIC/Reno CA growth by simulating one cwnd-limited 1-MSS ACK on
    /// a clone of the real `Connection`'s live `Congestion` state.
    pub fn ca_ack_probe_cwnd(&self) -> u32 {
        let mut c = self.conn.congestion.clone();
        let cwnd = c.cwnd();
        let mss = self.conn.mss as u32;
        let ack = self.conn.snd_nxt.wrapping_add(mss);
        c.on_data_sent(self.now.saturating_add(1_000_000), cwnd, ack, true);
        c.prepare_ack(
            self.now.saturating_add(1_100_000),
            Some(50_000),
            ack,
            mss,
            0x7fff_ffff,
        );
        let _ = c.on_ack_with_ecn(ack, mss, cwnd, false, None);
        c.cwnd()
    }

    pub fn max_retrans_in_range(&self, start_off: u32, end_off: u32) -> u8 {
        if end_off <= start_off {
            return 0;
        }
        let mut pts: Vec<u32> = Vec::new();
        pts.push(start_off);
        pts.push(end_off);
        for &(l, r) in &self.retrans_intervals {
            let cl = l.clamp(start_off, end_off);
            let cr = r.clamp(start_off, end_off);
            if cr > cl {
                pts.push(cl);
                pts.push(cr);
            }
        }
        pts.sort_unstable();
        pts.dedup();
        let mut max_cnt = 0u8;
        for win in pts.windows(2) {
            let (a, b) = (win[0], win[1]);
            if b <= a {
                continue;
            }
            let mut cnt = 0u8;
            for &(l, r) in &self.retrans_intervals {
                if l <= a && r >= b {
                    cnt = cnt.saturating_add(1);
                }
            }
            max_cnt = max_cnt.max(cnt);
        }
        max_cnt
    }

    pub fn has_never_retransmitted_in_range(&self, start_off: u32, end_off: u32) -> bool {
        if end_off <= start_off {
            return false;
        }
        let mut pts: Vec<u32> = Vec::new();
        pts.push(start_off);
        pts.push(end_off);
        for &(l, r) in &self.retrans_intervals {
            let cl = l.clamp(start_off, end_off);
            let cr = r.clamp(start_off, end_off);
            if cr > cl {
                pts.push(cl);
                pts.push(cr);
            }
        }
        pts.sort_unstable();
        pts.dedup();
        for win in pts.windows(2) {
            let (a, b) = (win[0], win[1]);
            if b <= a {
                continue;
            }
            let covered = self.retrans_intervals.iter().any(|&(l, r)| l <= a && r >= b);
            if !covered {
                return true;
            }
        }
        false
    }

    /// Return the most recent real wire retransmission interval overlapping 1000B segment `seg`.
    pub fn latest_retrans_covering(&self, seg: u8) -> Option<(u32, u32)> {
        let s = u32::from(seg) * Self::INIT_MSS;
        let e = s + Self::INIT_MSS;
        self.retrans_intervals
            .iter()
            .rev()
            .copied()
            .find(|&(l, r)| l < e && r > s)
    }

    pub fn snapshot(&self) -> RealRecoveryConnObs {
        let c = &self.conn;
        let base = Seq(self.base_seq);
        let snd_una_off = c.snd_una.distance_from(base);
        let snd_nxt_off = c.snd_nxt.distance_from(base);
        let mut sacked_mask = 0u8;
        for &(l, r) in c.scoreboard.ranges() {
            let lo = l.distance_from(base);
            let hi = r.distance_from(base);
            for seg in 0..8u32 {
                let s0 = seg * Self::INIT_MSS;
                let s1 = s0 + Self::INIT_MSS;
                if lo <= s0 && hi >= s1 {
                    sacked_mask |= 1u8 << seg;
                }
            }
        }
        let (frto_code, frto_step2_remaining) = match c.cold.frto {
            FrtoState::Inactive => (0, 0),
            FrtoState::Step1 {
                rto_retrans_end: None,
                ..
            } => (1, 0),
            FrtoState::Step1 {
                rto_retrans_end: Some(_),
                ..
            } => (2, 0),
            FrtoState::Step2 {
                new_segs_remaining, ..
            } => (3 + new_segs_remaining, new_segs_remaining),
        };
        let undo = c.cold.congestion_undo.as_deref();
        let undo_from_rto = undo.is_some_and(|u| u.from_rto);
        let undo_has_episode_retrans = undo.is_some_and(|u| u.has_episode_retrans);
        let undo_eligible = undo.is_some_and(|u| u.undo_eligible);
        let undo_is_active_fr =
            undo.is_some_and(|u| u.undo_eligible && !u.from_rto && u.undo_marker.after(c.snd_una));
        let undo_all_ranges_dsacked = undo.is_some_and(|u| {
            !u.retransmitted_ranges().is_empty()
                && u.retransmitted_ranges().iter().all(|r| r.dsacked)
        });
        let undo_window = undo.map(|u| {
            (
                u.undo_start.distance_from(base),
                u.undo_expire.distance_from(base),
            )
        });
        let undo_eligible_snapshot = undo
            .filter(|u| u.undo_eligible)
            .map(|u| (u.prior_ssthresh, u.prior_cwnd, u.prior_ca));
        let undo_sig = {
            let mut h = Fnv1aHasher::new();
            undo.hash(&mut h);
            c.cold.last_tlp_retrans.hash(&mut h);
            c.cold.prior_retrans.hash(&mut h);
            h.finish()
        };
        let scoreboard_sig = {
            let mut h = Fnv1aHasher::new();
            c.scoreboard.ranges().len().hash(&mut h);
            for &(l, r) in c.scoreboard.ranges() {
                l.0.hash(&mut h);
                r.0.hash(&mut h);
            }
            h.finish()
        };
        let retrans_sig = hash_value(&self.retrans_intervals);
        RealRecoveryConnObs {
            snd_una_off,
            snd_nxt_off,
            mss: c.mss as u32,
            cwnd: c.congestion.cwnd(),
            ssthresh: c.congestion.ssthresh(),
            in_ca: c.congestion.in_congestion_avoidance(),
            in_recovery: c.congestion.in_recovery() || c.sack_recovery.is_some(),
            cubic_w_max: c.congestion.cubic_w_max(),
            sack_recovery: c.sack_recovery.map(|r| {
                (
                    r.recovery_point.distance_from(base),
                    r.high_rxt.distance_from(base),
                )
            }),
            sack_recovery_entry_pending: c.sack_recovery.is_some_and(|r| r.entry_pending),
            sack_post_rto: c
                .sack_post_rto
                .map(|(a, b)| (a.distance_from(base), b.distance_from(base))),
            sack_guard: c.sack_guard.map(|g| g.distance_from(base)),
            retx_pending: c.retx_pending,
            tlp_pending: c.tlp_pending,
            probe_pending: c.probe_pending,
            sacked_mask,
            scoreboard_sig,
            scoreboard_is_lost_at_una: c.scoreboard.is_lost(c.snd_una, c.mss as u32),
            frto_code,
            frto_step2_remaining,
            dsack_undo_disabled: c.cold.dsack_undo_disabled,
            undo_from_rto,
            undo_has_episode_retrans,
            undo_eligible,
            undo_is_active_fr,
            undo_all_ranges_dsacked,
            undo_window,
            undo_eligible_snapshot,
            undo_sig,
            consecutive_timeouts: c.consecutive_timeouts.min(u8::MAX as u32) as u8,
            dsack_undos: c.cold.loss_events.dsack_undos.min(u16::MAX as u64) as u16,
            frto_undos: c.cold.loss_events.spurious_rto_undos.min(u16::MAX as u64) as u16,
            snd_wnd_zero: c.snd_wnd == 0,
            has_tlp_deadline: c.tlp_deadline.is_some(),
            has_persist_deadline: c.persist_deadline.is_some(),
            has_rto_deadline: c.rto_deadline.is_some(),
            has_any_loss_timer: c.rto_deadline.is_some()
                || c.tlp_deadline.is_some()
                || c.rack.deadline.is_some()
                || c.persist_deadline.is_some(),
            retrans_sig,
        }
    }
}

impl Drop for RealRecoveryConnHarness {
    fn drop(&mut self) {
        self.conn.send.clear_chunks(&mut self.pool);
        self.pool.release_tail();
    }
}

/// Canonical internal `#[cfg(test)]` observation snapshot of a real production
/// `Endpoint` + `Connection`'s `ack_nomem` / rmem-pressure / resize / reservation state
/// for L4 Replay-BFS (`RealAckNomemReservationBfsModel`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RealAckNomemObs {
    pub readable: usize,
    pub received_read: u64,
    pub receive_capacity: usize,
    pub rcv_nxt_off: u32,
    pub last_ack_sent_off: u32,
    pub queue_within_limit: bool,
    pub endpoint_memory_pressure: bool,
    pub conn_memory_pressure: bool,
    pub ack_nomem: bool,
    pub ack_pending: bool,
    pub has_pending_output: bool,
    pub advertised_window: u32,
    pub reserved_active: bool,
    pub reserved_repaired: bool,
    pub reserved_is_fresh_data: bool,
    pub reserved_undo: Option<(bool, bool, u64, usize, u32)>,
    pub proto_mem_drops: u64,
    pub last_reserved_window: Option<u16>,
    pub buffer_room_zero: bool,
}

/// Thin L4 harness driving a REAL production `Endpoint` + `Connection` across
/// `max_buffer_bytes` / `set_embedding_charge` global pressure, per-socket
/// `set_receive_buffer` resize, partial/full `read`, and reserved output
/// (`poll_reserved_transmit_for` / `reject_unsubmitted` / `discard_unsubmitted` /
/// `accept_transmit`, including fresh-data+ACK synthetic discard).
pub struct RealAckNomemEndpointHarness {
    ep: Endpoint,
    sid: ConnectionId,
    base_seq: u32,
    peer_ip: IpMetadata,
    peer_port: u16,
    local_port: u16,
    peer_snd_una: u32,
    now: u64,
    embedding_charge: usize,
    pending_attempt: Option<TransmitAttempt>,
    pending_repaired: bool,
    pending_is_fresh_data: bool,
    last_reserved_window: Option<u16>,
}

impl RealAckNomemEndpointHarness {
    pub const NORMAL_CAP: usize = 5500;
    pub const SHRUNK_CAP: usize = 1024;
    pub const GROWN_CAP: usize = 16384;
    pub const HIGH_BUDGET: usize = 256_000;

    pub fn new(initial_global_pressure: bool) -> Self {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)), 46000);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2)), 8080);
        let cli_cfg = ConnectionConfig {
            mss: 1000,
            timestamps: false,
            sack: true,
            ecn: true,
            ecn_initiate: true,
            accecn: true,
            nagle: false,
            delayed_ack_us: 0,
            adaptive_ack: false,
            send_capacity: 65536,
            receive_capacity: 65536,
            ..ConnectionConfig::default()
        };
        let srv_cfg = ConnectionConfig {
            receive_capacity: Self::NORMAL_CAP,
            receive_capacity_min: Self::SHRUNK_CAP,
            receive_capacity_max: Self::GROWN_CAP,
            ..cli_cfg.clone()
        };
        let mut cli = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 1,
                connection: cli_cfg,
                ..EndpointConfig::default()
            },
            [61u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        let mut srv = Endpoint::new(
            EndpointConfig {
                max_connections: 4,
                max_listeners: 2,
                max_buffer_bytes: Self::HIGH_BUDGET,
                connection: srv_cfg,
                ..EndpointConfig::default()
            },
            [62u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        let l = srv.listen(srv_addr, 4).unwrap();
        let _cid = cli.connect(0, cli_addr, srv_addr).unwrap();
        let mut buf = [0u8; 2048];
        for step in 0..3u64 {
            let (src, dst) = if step == 1 {
                (&mut srv, &mut cli)
            } else {
                (&mut cli, &mut srv)
            };
            let p = src.poll_transmit(step + 1, &mut buf, 8).unwrap().packet.unwrap();
            dst.input_with_traffic_class(step + 1, p.ip, p.ecn, &buf[..p.len])
                .unwrap();
        }
        let sid = srv.accept(l).unwrap();
        srv.enable_output_reservations().unwrap();
        let (base_seq, peer_snd_una) = {
            let c = &srv.slots[sid.index()].as_ref().unwrap().connection;
            (c.receive.next().0, c.snd_nxt.0)
        };
        let mut h = Self {
            ep: srv,
            sid,
            base_seq,
            peer_ip: IpMetadata {
                source: cli_addr.ip(),
                destination: srv_addr.ip(),
            },
            peer_port: cli_addr.port(),
            local_port: srv_addr.port(),
            peer_snd_una,
            now: 100,
            embedding_charge: 0,
            pending_attempt: None,
            pending_repaired: false,
            pending_is_fresh_data: false,
            last_reserved_window: None,
        };
        // Seed 4 x 1000B in-order frames (`readable = 4000B > SOCK_MIN_RCVBUF = 2304` even after
        // a 1000B partial read, within 5500B initial limit, leaving 1500B remaining window) and
        // commit their ACKs.
        for _ in 0..4 {
            h.rx_in_order(1000);
            if h.ep.has_pending_output() {
                let (_, tok) = h
                    .ep
                    .poll_reserved_transmit_for(h.now, h.sid, &mut buf, 8)
                    .unwrap();
                if let Some(t) = tok {
                    let ok = h.ep.accept_transmit(h.now, t).unwrap();
                    debug_assert!(ok);
                }
            }
        }
        h.last_reserved_window = None;
        if initial_global_pressure {
            h.set_global_pressure(true);
        }
        h
    }

    pub fn set_global_pressure(&mut self, on: bool) {
        if on {
            let conn_bytes = self.ep.buffer_bytes().saturating_sub(self.embedding_charge);
            let target = Self::HIGH_BUDGET.saturating_sub(conn_bytes);
            self.embedding_charge = target;
            self.ep.set_embedding_charge(target);
        } else {
            self.embedding_charge = 0;
            self.ep.set_embedding_charge(0);
        }
    }

    pub fn set_receive_buffer(&mut self, bytes: usize) {
        self.ep.set_receive_buffer(self.sid, bytes).unwrap();
    }

    pub fn rx_in_order(&mut self, len: usize) {
        self.now += 10;
        let seq = self.ep.slots[self.sid.index()]
            .as_ref()
            .unwrap()
            .connection
            .receive
            .next()
            .0;
        let payload = alloc::vec![0x42u8; len];
        let mut raw = alloc::vec![0u8; 20 + len];
        let n = wire::encode(
            self.peer_ip,
            Header {
                source_port: self.peer_port,
                destination_port: self.local_port,
                sequence: seq,
                acknowledgment: self.peer_snd_una,
                flags: ACK,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &[],
            &payload,
            &mut raw,
        )
        .unwrap();
        raw.truncate(n);
        let _ = self
            .ep
            .input_with_traffic_class(self.now, self.peer_ip, 2, &raw)
            .unwrap();
    }

    pub fn app_read(&mut self, bytes: usize) -> usize {
        if bytes == 0 {
            return 0;
        }
        let mut out = alloc::vec![0u8; bytes];
        self.ep.read(self.sid, &mut out).unwrap_or(0)
    }

    pub fn reserve_ack(&mut self, piggyback_fresh: bool) -> Option<u16> {
        if self.pending_attempt.is_some() || self.pending_repaired {
            return None;
        }
        self.now += 10;
        if piggyback_fresh {
            let written = self.ep.write(self.sid, &[0x77u8; 100]).unwrap_or(0);
            if written == 0 {
                return None;
            }
        }
        let mut buf = [0u8; 2048];
        let (poll, tok) = self
            .ep
            .poll_reserved_transmit_for(self.now, self.sid, &mut buf, 8)
            .unwrap();
        let pkt = poll.packet?;
        let tok = tok?;
        let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
        self.pending_attempt = Some(tok);
        self.pending_repaired = false;
        self.pending_is_fresh_data = !seg.payload.is_empty();
        self.last_reserved_window = Some(seg.header.window);
        Some(seg.header.window)
    }

    pub fn reject_reserved(&mut self) -> bool {
        let Some(tok) = self.pending_attempt.take() else {
            return false;
        };
        let ok = self.ep.reject_unsubmitted(tok).unwrap();
        if ok {
            self.pending_repaired = true;
        }
        ok
    }

    fn take_or_repoll_attempt(&mut self) -> Option<TransmitAttempt> {
        if let Some(tok) = self.pending_attempt.take() {
            return Some(tok);
        }
        if !self.pending_repaired {
            return None;
        }
        self.now += 10;
        let mut buf = [0u8; 2048];
        let (poll, tok) = self
            .ep
            .poll_reserved_transmit_for(self.now, self.sid, &mut buf, 8)
            .unwrap();
        if let Some(pkt) = poll.packet {
            let seg = wire::parse(pkt.ip, &buf[..pkt.len]).unwrap();
            self.last_reserved_window = Some(seg.header.window);
        }
        tok
    }

    pub fn discard_reserved(&mut self) -> bool {
        let Some(tok) = self.take_or_repoll_attempt() else {
            return false;
        };
        self.now += 10;
        let ok = self
            .ep
            .discard_unsubmitted(self.now, tok, None, DropReason::NeighQueueFull)
            .unwrap();
        self.pending_repaired = false;
        self.pending_is_fresh_data = false;
        ok
    }

    pub fn accept_reserved(&mut self) -> bool {
        let Some(tok) = self.take_or_repoll_attempt() else {
            return false;
        };
        self.now += 10;
        let ok = self.ep.accept_transmit(self.now, tok).unwrap();
        self.pending_repaired = false;
        self.pending_is_fresh_data = false;
        ok
    }

    pub fn snapshot(&self) -> RealAckNomemObs {
        let c = &self.ep.slots[self.sid.index()].as_ref().unwrap().connection;
        let base = Seq(self.base_seq);
        let reserved_undo = c.cold.reserved_ack_undo.as_deref().map(|b| {
            let u = &b[0];
            (
                u.ack_nomem,
                u.restored,
                u.received_read,
                u.receive_capacity,
                u.new_ack_sent.distance_from(base),
            )
        });
        RealAckNomemObs {
            readable: c.receive.readable(),
            received_read: c.received_read,
            receive_capacity: c.receive_capacity,
            rcv_nxt_off: c.receive.next().distance_from(base),
            last_ack_sent_off: c.last_ack_sent.distance_from(base),
            queue_within_limit: c.receive_queue_within_limit(),
            endpoint_memory_pressure: self.ep.memory_pressure(),
            conn_memory_pressure: c.memory_pressure,
            ack_nomem: c.ack_nomem,
            ack_pending: c.ack_pending,
            has_pending_output: self.ep.has_pending_output(),
            advertised_window: u32::from(c.advertised_window(false)),
            reserved_active: self.pending_attempt.is_some() || self.pending_repaired,
            reserved_repaired: self.pending_repaired,
            reserved_is_fresh_data: self.pending_is_fresh_data,
            reserved_undo,
            proto_mem_drops: self.ep.drop_counts()[DropReason::ProtoMem],
            last_reserved_window: self.last_reserved_window,
            buffer_room_zero: self.ep.buffer_room() == 0,
        }
    }
}

/// Snapshot of GRO vs per-segment receiver state for Model #4 differential tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GroDiffSnapshot {
    pub rcv_nxt: u32,
    pub rcv_wnd: u32,
    pub readable_bytes: usize,
    pub r_cep: u64,
    pub r_ceb: u64,
}

/// Thin real-`Connection` harness for Model #4 GRO vs per-segment differential tests.
pub struct GroDiffHarness {
    conn: Box<Connection>,
    pool: TxPool,
    peer_snd_una: u32,
    peer_tuple: Tuple,
}

impl GroDiffHarness {
    pub fn new(receive_capacity: usize, accecn: bool) -> Self {
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40000);
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 80);
        let cli_tuple = Tuple { local: client_addr, remote: server_addr };
        let srv_tuple = Tuple { local: server_addr, remote: client_addr };
        let cfg = ConnectionConfig {
            mss: 1000,
            receive_capacity,
            receive_capacity_min: receive_capacity,
            receive_capacity_max: receive_capacity,
            send_capacity: 65536,
            send_capacity_min: 65536,
            send_capacity_max: 65536,
            timestamps: false,
            sack: true,
            ecn: accecn,
            ecn_initiate: accecn,
            accecn,
            delayed_ack_us: 0,
            nagle: false,
            congestion_algorithm: CongestionAlgorithm::Reno,
            ..ConnectionConfig::default()
        };
        let shared = SharedConfig::try_new(cfg).expect("valid config");
        let mut pool = TxPool::heap_default();
        let mut cli = Connection::active_in_endpoint(
            cli_tuple,
            shared.clone(),
            1000,
            0,
            None,
            None,
            None,
        )
        .expect("active");
        let mut buf = [0u8; 256];
        let syn_out = cli
            .transmit_selected_in(&mut pool, 1, &mut buf, 1500, false, false)
            .unwrap()
            .expect("SYN");
        let syn_seg = wire::parse(
            IpMetadata { source: client_addr.ip(), destination: server_addr.ip() },
            &buf[..syn_out.written_len],
        )
        .unwrap();
        let mut srv = Connection::passive_in_endpoint(
            srv_tuple,
            shared,
            5000,
            2,
            &syn_seg,
            0,
            false,
            RxTimestamps::default(),
            Default::default(),
            None,
            None,
            None,
        )
        .expect("passive");
        let synack_out = srv
            .transmit_selected_in(&mut pool, 3, &mut buf, 1500, false, false)
            .unwrap()
            .expect("SYN-ACK");
        let synack_seg = wire::parse(
            IpMetadata { source: server_addr.ip(), destination: client_addr.ip() },
            &buf[..synack_out.written_len],
        )
        .unwrap();
        cli.input_validated_in(
            &mut pool,
            4,
            0,
            &synack_seg,
            &RxPacketMetadata::default(),
            None,
        )
        .unwrap();
        let ack_out = cli
            .transmit_selected_in(&mut pool, 5, &mut buf, 1500, false, false)
            .unwrap()
            .expect("3rd-leg ACK");
        let ack_seg = wire::parse(
            IpMetadata { source: client_addr.ip(), destination: server_addr.ip() },
            &buf[..ack_out.written_len],
        )
        .unwrap();
        srv.input_validated_in(
            &mut pool,
            6,
            0,
            &ack_seg,
            &RxPacketMetadata::default(),
            None,
        )
        .unwrap();
        debug_assert_eq!(srv.receive.next().0, 1001);
        Self {
            conn: srv,
            pool,
            peer_snd_una: 5001,
            peer_tuple: cli_tuple,
        }
    }

    pub fn feed_segment(
        &mut self,
        now: u64,
        seq: u32,
        payload: &[u8],
        flags: u8,
        traffic_class: u8,
        gro_seg_size: Option<u16>,
    ) {
        let seg = Segment {
            header: Header {
                source_port: self.peer_tuple.local.port(),
                destination_port: self.peer_tuple.remote.port(),
                sequence: seq,
                acknowledgment: self.peer_snd_una,
                flags: flags | ACK,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            options: Options::default(),
            raw_options: &[],
            payload,
        };
        let meta = RxPacketMetadata {
            tcp_segment_size: gro_seg_size.and_then(core::num::NonZeroU16::new),
            ..RxPacketMetadata::default()
        };
        self.conn
            .input_validated_in(&mut self.pool, now, traffic_class, &seg, &meta, None)
            .unwrap();
    }

    pub fn read(&mut self, max_len: usize) -> usize {
        if max_len == 0 {
            return 0;
        }
        let mut out = alloc::vec![0u8; max_len];
        match self.conn.read_stream(&mut out) {
            Ok((n, _, _)) => n,
            Err(_) => 0,
        }
    }

    pub fn had_rmem_drop(&self) -> bool {
        self.conn.cold.receive_events.rcv_queue_drops != 0
            || self.conn.cold.receive_events.ofo_drops != 0
    }

    pub fn snapshot(&self) -> GroDiffSnapshot {
        GroDiffSnapshot {
            rcv_nxt: self.conn.receive.next().0,
            rcv_wnd: self.conn.receive_window(),
            readable_bytes: self.conn.receive.readable(),
            r_cep: if self.conn.accecn { self.conn.cold.accecn.r_cep } else { 0 },
            r_ceb: if self.conn.accecn { u64::from(self.conn.cold.accecn.r_ceb()) } else { 0 },
        }
    }

    pub fn poll_ack_header(&mut self, now: u64) -> Option<(u32, u16, u8)> {
        let mut buf = [0u8; 256];
        let out = self
            .conn
            .transmit_selected_in(&mut self.pool, now, &mut buf, 1500, false, false)
            .unwrap()?;
        let seg = wire::parse(self.conn.ip, &buf[..out.written_len]).unwrap();
        Some((seg.header.acknowledgment, seg.header.window, seg.header.ace()))
    }
}

/// Full observable receiver snapshot across all 4 GRO/per-segment modes in Model #4.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GroFullSnapshot {
    pub state: State,
    pub rcv_nxt: u32,
    pub rcv_wnd: u32,
    pub readable_bytes: usize,
    pub r_cep: u64,
    pub r_ceb: u64,
    pub buffer_bytes: usize,
}

/// Parsed outgoing wire ACK summary (including wire D-SACK block extraction).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GroWireAck {
    pub ack: u32,
    pub window: u16,
    pub ace: u8,
    pub dsack: Option<(u32, u32)>,
    pub sack_blocks: [Option<(u32, u32)>; 4],
}

fn extract_wire_dsack(ack: u32, blocks: &[Option<(u32, u32)>; 4]) -> Option<(u32, u32)> {
    let (l, r) = blocks[0]?;
    if Seq(ack).after(Seq(l)) {
        return Some((l, r));
    }
    if let Some((ol, or)) = blocks[1] {
        let contained = l.wrapping_sub(ol) < or.wrapping_sub(ol)
            && r.wrapping_sub(ol) <= or.wrapping_sub(ol);
        if contained && l.wrapping_sub(ack) < (1u32 << 31) {
            return Some((l, r));
        }
    }
    None
}

/// Endpoint-backed differential harness for Model #4 comparing Per-Segment,
/// Borrowed GRO (`input_with_metadata`), Owned GRO (`input_frame`), and
/// Explicit GRO Batch (`input_batch`) under tight `max_buffer_bytes` budgets.
pub struct GroEndpointDiffHarness {
    ep: Endpoint,
    srv_id: ConnectionId,
    peer_ip: IpMetadata,
    peer_port: u16,
    local_port: u16,
    peer_snd_una: u32,
}

impl GroEndpointDiffHarness {
    pub fn new(
        receive_capacity: usize,
        max_buffer_bytes: usize,
        sack: bool,
        accecn: bool,
    ) -> Self {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 41000);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 8080);
        let conn_cfg = ConnectionConfig {
            mss: 1000,
            receive_capacity,
            receive_capacity_min: receive_capacity,
            receive_capacity_max: receive_capacity,
            send_capacity: 65536,
            send_capacity_min: 65536,
            send_capacity_max: 65536,
            timestamps: false,
            sack,
            ecn: accecn,
            ecn_initiate: accecn,
            accecn,
            delayed_ack_us: 0,
            nagle: false,
            congestion_algorithm: CongestionAlgorithm::Reno,
            ..ConnectionConfig::default()
        };
        let cli_ep_cfg = EndpointConfig {
            max_connections: 4,
            max_listeners: 1,
            connection: conn_cfg.clone(),
            ..EndpointConfig::default()
        };
        let srv_ep_cfg = EndpointConfig {
            max_connections: 4,
            max_listeners: 2,
            max_buffer_bytes: usize::MAX / 2,
            connection: conn_cfg,
            ..EndpointConfig::default()
        };
        let mut cli = Endpoint::new(cli_ep_cfg, [1u8; 32], 0, |_| true).unwrap();
        let mut srv = Endpoint::new(srv_ep_cfg, [2u8; 32], 0, |_| true).unwrap();
        let listener = srv.listen(srv_addr, 4).unwrap();
        let _cid = cli.connect(0, cli_addr, srv_addr).unwrap();
        let mut buf = [0u8; 2048];
        for step in 0..3u64 {
            let (src, dst) = if step == 1 {
                (&mut srv, &mut cli)
            } else {
                (&mut cli, &mut srv)
            };
            let p = src.poll_transmit(step + 1, &mut buf, 8).unwrap().packet.unwrap();
            dst.input_with_traffic_class(step + 1, p.ip, p.ecn, &buf[..p.len]).unwrap();
        }
        let srv_id = srv.accept(listener).unwrap();
        let (rcv_nxt, snd_nxt) = {
            let c = &srv.slots[srv_id.index()].as_ref().unwrap().connection;
            (c.receive.next().0, c.snd_nxt.0)
        };
        debug_assert!(rcv_nxt != 0);
        srv.config.max_buffer_bytes = max_buffer_bytes;
        Self {
            ep: srv,
            srv_id,
            peer_ip: IpMetadata { source: cli_addr.ip(), destination: srv_addr.ip() },
            peer_port: cli_addr.port(),
            local_port: srv_addr.port(),
            peer_snd_una: snd_nxt,
        }
    }

    pub fn initial_seq(&self) -> u32 {
        self.ep.slots[self.srv_id.index()]
            .as_ref()
            .unwrap()
            .connection
            .receive
            .next()
            .0
    }

    pub fn set_max_buffer_bytes(&mut self, bytes: usize) {
        self.ep.config.max_buffer_bytes = bytes;
    }

    pub fn max_buffer_bytes(&self) -> usize {
        self.ep.config.max_buffer_bytes
    }

    pub fn buffer_bytes(&self) -> usize {
        self.ep.buffer_bytes()
    }

    pub fn rx_storage_and_rmem(&self) -> (usize, usize) {
        let c = &self.ep.slots[self.srv_id.index()].as_ref().unwrap().connection;
        (c.receive.storage(), c.receive.rmem())
    }

    pub fn rx_container_overhead(&self) -> usize {
        let c = &self.ep.slots[self.srv_id.index()].as_ref().unwrap().connection;
        c.receive.storage().saturating_sub(c.receive.occupied())
    }

    pub fn shutdown_local(&mut self, now: u64, ack_fin: bool) {
        self.ep.shutdown(self.srv_id).unwrap();
        let mut buf = [0u8; 256];
        if let Some(p) = self.ep.poll_transmit(now, &mut buf, 8).unwrap().packet {
            let seg = wire::parse(p.ip, &buf[..p.len]).unwrap();
            if ack_fin && seg.header.flags & FIN != 0 {
                let fin_ack = seg.header.sequence.wrapping_add(1);
                self.peer_snd_una = fin_ack;
                let rcv_nxt = self.snapshot().rcv_nxt;
                let ack_raw = self.encode_tcp(rcv_nxt, &[], 0);
                self.ep
                    .input_with_traffic_class(now + 1, self.peer_ip, 0, &ack_raw)
                    .unwrap();
            }
        }
    }

    fn encode_tcp(&self, seq: u32, payload: &[u8], flags: u8) -> Vec<u8> {
        let mut out = alloc::vec![0u8; 20 + payload.len()];
        let hdr = Header {
            source_port: self.peer_port,
            destination_port: self.local_port,
            sequence: seq,
            acknowledgment: self.peer_snd_una,
            flags: flags | ACK,
            ae: false,
            window: 65535,
            urgent_pointer: 0,
        };
        let n = wire::encode(self.peer_ip, hdr, &[], payload, &mut out).unwrap();
        out.truncate(n);
        out
    }

    pub fn feed_single(
        &mut self,
        now: u64,
        seq: u32,
        payload: &[u8],
        flags: u8,
        traffic_class: u8,
    ) {
        let raw = self.encode_tcp(seq, payload, flags);
        let _ = self
            .ep
            .input_with_traffic_class(now, self.peer_ip, traffic_class, &raw)
            .unwrap();
    }

    /// Feed constituent segments one by one and return the RFC 2883 §4.2 first
    /// contiguous duplicate block observed across constituents (if any).
    pub fn feed_per_segment(
        &mut self,
        now: u64,
        seq: u32,
        payload: &[u8],
        flags: u8,
        traffic_class: u8,
        seg_size: u16,
    ) -> Option<(u32, u32)> {
        let stride = usize::from(seg_size);
        let mut merged_first_dsack: Option<(u32, u32)> = None;
        let mut frozen = false;
        let mut feed_one = |this: &mut Self, s_seq: u32, slice: &[u8], s_flags: u8| {
            let pre_readable = this.snapshot().readable_bytes;
            let pre_buf = this.buffer_bytes();
            let (pre_s, pre_r) = this.rx_storage_and_rmem();
            let raw = this.encode_tcp(s_seq, slice, s_flags);
            let _ = this
                .ep
                .input_with_traffic_class(now, this.peer_ip, traffic_class, &raw)
                .unwrap();
            if pre_readable > 0 {
                let (post_s, post_r) = this.rx_storage_and_rmem();
                let delta_s = post_s as i64 - pre_s as i64;
                let delta_r = post_r as i64 - pre_r as i64;
                let slab_overshoot = (delta_s - delta_r).max(0) as usize;
                let allowed = this.max_buffer_bytes().max(pre_buf).saturating_add(slab_overshoot);
                assert!(
                    this.buffer_bytes() <= allowed,
                    "Per-Segment budget violation: used={} pre={pre_buf} slab_overshoot={slab_overshoot} > allowed={allowed} (max={})",
                    this.buffer_bytes(),
                    this.max_buffer_bytes()
                );
            }
            let d = this.pending_dsack();
            if let Some((dl, dr)) = d {
                match merged_first_dsack {
                    None => merged_first_dsack = Some((dl, dr)),
                    Some((ml, mr)) if !frozen && dl == mr => {
                        merged_first_dsack = Some((ml, dr));
                    }
                    _ => frozen = true,
                }
            } else if merged_first_dsack.is_some() {
                frozen = true;
            }
        };
        if payload.is_empty() {
            feed_one(self, seq, payload, flags);
        } else {
            let mut off = 0usize;
            while off < payload.len() {
                let end = (off + stride).min(payload.len());
                let is_last = end == payload.len();
                let seg_flags = if is_last { flags } else { flags & !FIN };
                feed_one(self, seq.wrapping_add(off as u32), &payload[off..end], seg_flags);
                off = end;
            }
        }
        merged_first_dsack
    }

    pub fn feed_borrowed_gro(
        &mut self,
        now: u64,
        seq: u32,
        payload: &[u8],
        flags: u8,
        traffic_class: u8,
        seg_size: u16,
    ) {
        let raw = self.encode_tcp(seq, payload, flags);
        let meta = RxPacketMetadata {
            tcp_segment_size: core::num::NonZeroU16::new(seg_size),
            ..RxPacketMetadata::default()
        };
        let _ = self
            .ep
            .input_with_metadata(now, self.peer_ip, traffic_class, Ipv4Options::default(), &raw, meta)
            .unwrap();
    }

    pub fn feed_owned_gro(
        &mut self,
        now: u64,
        seq: u32,
        payload: &[u8],
        flags: u8,
        traffic_class: u8,
        seg_size: u16,
    ) {
        let raw = self.encode_tcp(seq, payload, flags);
        let meta = RxPacketMetadata {
            tcp_segment_size: core::num::NonZeroU16::new(seg_size),
            ..RxPacketMetadata::default()
        };
        let _ = self
            .ep
            .input_frame(
                now,
                self.peer_ip,
                traffic_class,
                Ipv4Options::default(),
                RxFrame::from_vec(raw),
                meta,
            )
            .unwrap();
    }

    pub fn feed_explicit_gro_batch(
        &mut self,
        now: u64,
        seq: u32,
        payload: &[u8],
        flags: u8,
        traffic_class: u8,
        seg_size: u16,
    ) {
        let stride = usize::from(seg_size);
        let mut raws: Vec<Vec<u8>> = Vec::new();
        if payload.is_empty() {
            raws.push(self.encode_tcp(seq, payload, flags));
        } else {
            let mut off = 0usize;
            while off < payload.len() {
                let end = (off + stride).min(payload.len());
                let is_last = end == payload.len();
                let seg_flags = if is_last { flags } else { flags & !FIN };
                raws.push(self.encode_tcp(
                    seq.wrapping_add(off as u32),
                    &payload[off..end],
                    seg_flags,
                ));
                off = end;
            }
        }
        let mut batch: Vec<BatchSegment<'_>> = raws
            .iter()
            .map(|buf| BatchSegment {
                ip: self.peer_ip,
                traffic_class,
                tcp: buf.as_slice(),
                metadata: RxPacketMetadata::default(),
                backing: None,
                rss_hash: 0,
            })
            .collect();
        let _ = self.ep.input_batch(now, &mut batch).unwrap();
    }

    pub fn pending_dsack(&self) -> Option<(u32, u32)> {
        let c = &self.ep.slots[self.srv_id.index()].as_ref().unwrap().connection;
        if !c.sack_send || !c.receive.dsack_pending() {
            return None;
        }
        let blocks = c.receive.sack_blocks(4);
        extract_wire_dsack(c.receive.next().0, &blocks)
    }

    pub fn read_bytes(&mut self, max_len: usize) -> Vec<u8> {
        if max_len == 0 {
            return Vec::new();
        }
        let mut out = alloc::vec![0u8; max_len];
        match self.ep.read(self.srv_id, &mut out) {
            Ok(n) => {
                out.truncate(n);
                out
            }
            Err(_) => Vec::new(),
        }
    }

    pub fn read_all(&mut self) -> Vec<u8> {
        let n = self.snapshot().readable_bytes;
        self.read_bytes(n)
    }

    pub fn had_rmem_drop(&self) -> bool {
        self.ep.drop_counts()[DropReason::ProtoMem] != 0
    }

    pub fn ofo_pruned_count(&self) -> u64 {
        self.ep.memory_counters().ofo_pruned
    }

    pub fn snapshot(&self) -> GroFullSnapshot {
        let c = &self.ep.slots[self.srv_id.index()].as_ref().unwrap().connection;
        GroFullSnapshot {
            state: c.state,
            rcv_nxt: c.receive.next().0,
            rcv_wnd: c.receive_window(),
            readable_bytes: c.receive.readable(),
            r_cep: if c.accecn { c.cold.accecn.r_cep } else { 0 },
            r_ceb: if c.accecn { u64::from(c.cold.accecn.r_ceb()) } else { 0 },
            buffer_bytes: self.ep.buffer_bytes(),
        }
    }

    pub fn poll_ack_full(&mut self, now: u64) -> Option<GroWireAck> {
        let mut buf = [0u8; 256];
        let p = self.ep.poll_transmit(now, &mut buf, 8).unwrap().packet?;
        let seg = wire::parse(p.ip, &buf[..p.len]).unwrap();
        let dsack = extract_wire_dsack(seg.header.acknowledgment, &seg.options.sack_blocks);
        Some(GroWireAck {
            ack: seg.header.acknowledgment,
            window: seg.header.window,
            ace: seg.header.ace(),
            dsack,
            sack_blocks: seg.options.sack_blocks,
        })
    }
}

pub type PmtuSentRecord = (u32, u32, u32, u16);

/// Model #8 oracle helpers exercising PTB deferred replay (#21), re-polled TFO SYN
/// PMTU records (#22), and synthetically discarded F-RTO probes (#23).
pub struct PtbReservationOracle;

impl PtbReservationOracle {
    fn drain(ep: &mut Endpoint, now: u64) -> Vec<(IpMetadata, u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        while let Some(p) = ep.poll_transmit(now, &mut buf, 16).unwrap().packet {
            out.push((p.ip, p.ecn, buf[..p.len].to_vec()));
        }
        out
    }

    /// Reproduces P2 #21: original 1500B IPv4 packet (`1460B` payload) correlated against
    /// a zero-MTU PTB BEFORE a shorter 1500B SACK-option retransmit (`1448B` payload)
    /// commits; replays the deferred zero-MTU PTB AFTER the 1448B retransmit commits.
    /// Returns `(initial_correlated_span, ptb_pending_bytes_after_replay, max_repaired_offset)`.
    pub fn zero_mtu_deferred_replay_after_shorter_retx(
        evict_original: bool,
    ) -> ((u32, u32), usize, u32) {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)), 42001);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)), 8081);
        let cfg_a = ConnectionConfig {
            pmtud: Some(PmtudConfig {
                initial_search_low: Some(1500),
                ..PmtudConfig::new(1500)
            }),
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: true,
            prr: false,
            tlp: false,
            frto: false,
            nagle: false,
            delayed_ack_us: 0,
            adaptive_ack: false,
            initial_window: InitialWindow::Iw10,
            send_capacity: 131_072,
            receive_capacity: 131_072,
            ..ConnectionConfig::default()
        };
        let cfg_b = ConnectionConfig { pmtud: None, ..cfg_a.clone() };
        let mut a = Endpoint::new(
            EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_a, ..Default::default() },
            [21u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        a.enable_output_reservations().unwrap();
        let mut b = Endpoint::new(
            EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_b, ..Default::default() },
            [22u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        let l = b.listen(srv_addr, 4).unwrap();
        let cid = a.connect(0, cli_addr, srv_addr).unwrap();
        let mut out = [0u8; 2048];
        // Handshake with reserved transmit on `a`.
        let (p0, tok0) = a.poll_reserved_transmit_for(1, cid, &mut out, 8).unwrap();
        let syn_raw = out[..p0.packet.unwrap().len].to_vec();
        assert!(a.accept_transmit(1, tok0.unwrap()).unwrap());
        b.input(2, p0.packet.unwrap().ip, &syn_raw).unwrap();
        for (ip, ecn, raw) in Self::drain(&mut b, 2) {
            a.input_with_traffic_class(3, ip, ecn, &raw).unwrap();
        }
        let (p1, tok1) = a.poll_reserved_transmit_for(4, cid, &mut out, 8).unwrap();
        let ack_raw = out[..p1.packet.unwrap().len].to_vec();
        assert!(a.accept_transmit(4, tok1.unwrap()).unwrap());
        b.input(5, p1.packet.unwrap().ip, &ack_raw).unwrap();
        let sid = b.accept(l).unwrap();

        // If !evict_original, advance PMTU ring cursor so `seq1`'s 1500B original lands in
        // slot 63 and the upcoming 1448B SACK-option retransmit wraps to slot 0!
        if !evict_original {
            let c = &mut a.slots[cid.index()].as_mut().unwrap().connection;
            let base = c.snd_una.0.wrapping_sub(63 * 1460);
            let p = c.cold.pmtud.as_mut().unwrap();
            for k in 0..63u32 {
                let s = Seq(base.wrapping_add(k * 1460));
                p.sent(s, s.wrapping_add(1460), 1500, 20, false);
            }
        }

        // Send 4 x 1460B segments (`1500B` IPv4 each).
        a.write(cid, &alloc::vec![0x5Au8; 4 * 1460]).unwrap();
        let mut sent_pkts = Vec::new();
        for step in 0..4u64 {
            let (p, tok) = a.poll_reserved_transmit_for(10 + step, cid, &mut out, 8).unwrap();
            let pkt = p.packet.unwrap();
            let raw = out[..pkt.len].to_vec();
            assert!(a.accept_transmit(10 + step, tok.unwrap()).unwrap());
            assert_eq!(pkt.len + 20, 1500);
            sent_pkts.push((pkt.ip, raw));
        }
        let seq1 = wire::parse(sent_pkts[0].0, &sent_pkts[0].1).unwrap().header.sequence;

        // Deliver segments 1, 2, 3 (drop segment 0!) to `b` -> 3 SACK ACKs.
        for (ip, raw) in &sent_pkts[1..] {
            b.input(20, *ip, raw).unwrap();
        }
        let b_acks = Self::drain(&mut b, 20);

        // Feed 1 small OOO segment from `b` to `a` so `a`'s retransmit carries a 12B SACK
        // option (32B TCP header -> 1448B payload, 1500B IPv4!).
        let (b_nxt, b_ack) = {
            let c = &b.slots[sid.index()].as_ref().unwrap().connection;
            (c.snd_nxt.0, c.receive.next().0)
        };
        let mut ooo_buf = [0u8; 128];
        let ooo_ip = IpMetadata { source: srv_addr.ip(), destination: cli_addr.ip() };
        let ooo_len = wire::encode(
            ooo_ip,
            Header {
                source_port: srv_addr.port(),
                destination_port: cli_addr.port(),
                sequence: b_nxt.wrapping_add(100),
                acknowledgment: b_ack,
                flags: ACK,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &[],
            &[0xEE; 10],
            &mut ooo_buf,
        )
        .unwrap();
        a.input(25, ooo_ip, &ooo_buf[..ooo_len]).unwrap();

        if evict_original {
            let c = &mut a.slots[cid.index()].as_mut().unwrap().connection;
            let p = c.cold.pmtud.as_mut().unwrap();
            for k in 4..68u32 {
                let s = Seq(seq1.wrapping_add(k * 1460));
                p.sent(s, s.wrapping_add(1460), 1500, 20, false);
            }
        }

        // Deliver `b`'s SACK ACKs to `a` -> enters recovery & reserves 1448B SACK-option retx.
        for (ip, ecn, raw) in &b_acks {
            a.input_with_traffic_class(30, *ip, *ecn, raw).unwrap();
        }
        let (r_poll, r_tok) = a.poll_reserved_transmit_for(35, cid, &mut out, 8).unwrap();
        let r_pkt = r_poll.packet.expect("reserved 1448B SACK-option retransmit");
        let r_seg = wire::parse(r_pkt.ip, &out[..r_pkt.len]).unwrap();
        assert_eq!((r_seg.header.sequence, r_seg.payload.len(), r_pkt.len + 20), (seq1, 1448, 1500));

        // Zero-MTU PTB arrives BEFORE the 1448B retransmit commits -> correlates full 1460B span!
        let scoped = ScopedTuple::new(Tuple { local: cli_addr, remote: srv_addr }, None).unwrap();
        let (_, corr) = a.quoted_segment(scoped, seq1, 1500, 20).unwrap();
        let corr = corr.expect("PTB for original 1500B must correlate");
        let initial_span = (corr.start, corr.end);

        // Commit the reserved 1448B SACK-option retransmit (inserts 1448B/1500B into pmtud.sent!).
        assert!(a.accept_transmit(36, r_tok.unwrap()).unwrap());

        // Replay the deferred zero-MTU PTB AFTER the shorter 1448B retransmit committed!
        let report = CorrelatedPmtu {
            segment: corr,
            quoted_packet_len: 1500,
            candidate_mtu: 0,
            current_path: true,
            path_estimate: Some(1500),
        };
        let outcome = a.slots[cid.index()]
            .as_mut()
            .unwrap()
            .connection
            .correlated_pmtu_feedback(37, report, None)
            .unwrap();
        assert!(
            matches!(outcome.feedback, crate::PmtuFeedback::Decreased { .. }),
            "zero-MTU PTB must decrease PMTU: {outcome:?}"
        );
        let pending_after_replay = a.slots[cid.index()].as_ref().unwrap().connection.cold.ptb.pending;

        // Poll PTB repair output to verify the final 12 bytes `[1448, 1460)` are actually repaired!
        let mut max_repaired_off = 1448u32;
        if let Some(pkt) = a.poll_reserved_transmit_for(38, cid, &mut out, 8).unwrap().0.packet {
            let s = wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
            if !s.payload.is_empty() {
                let end_off = Seq(s.header.sequence)
                    .wrapping_add(s.payload.len() as u32)
                    .distance_from(Seq(seq1));
                if end_off <= 1460 && end_off > max_repaired_off {
                    max_repaired_off = end_off;
                }
            }
        }
        (initial_span, pending_after_replay, max_repaired_off)
    }

    /// Reproduces P2 #22: compares PMTU sent records between DirectCommit and
    /// Reject+Re-poll on a TFO SYN carrying 800B of early data.
    /// Returns `(iss, syn_ip_len, sent_records, quoted_span_at_iss)`.
    pub fn tfo_syn_pmtu_record(
        repoll: bool,
    ) -> (u32, u32, Vec<PmtuSentRecord>, Option<(u32, u32)>) {
        let cli_addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 43001);
        let cli_addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 43002);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)), 8082);
        let cfg = ConnectionConfig {
            pmtud: Some(PmtudConfig::new(1500)),
            mss: 1460,
            timestamps: true,
            sack: true,
            nagle: false,
            delayed_ack_us: 0,
            send_capacity: 16_384,
            receive_capacity: 16_384,
            ..ConnectionConfig::default()
        };
        let mut a = Endpoint::new(
            EndpointConfig { max_connections: 8, max_listeners: 2, connection: cfg.clone(), ..Default::default() },
            [31u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        a.enable_fast_open().unwrap();
        a.enable_output_reservations().unwrap();
        let mut b = Endpoint::new(
            EndpointConfig { max_connections: 8, max_listeners: 2, connection: cfg, ..Default::default() },
            [32u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        b.enable_fast_open().unwrap();
        let l = b.listen(srv_addr, 8).unwrap();
        b.set_listener_fast_open(l, 8).unwrap();

        // 1st connection: acquire TFO cookie from server `b`.
        let (c1, _) = a.connect_fast_open(10, cli_addr1, srv_addr, b"prime").unwrap();
        let mut out = [0u8; 2048];
        let (p0, t0) = a.poll_reserved_transmit_for(10, c1, &mut out, 8).unwrap();
        let raw0 = out[..p0.packet.unwrap().len].to_vec();
        assert!(a.accept_transmit(10, t0.unwrap()).unwrap());
        b.input(11, p0.packet.unwrap().ip, &raw0).unwrap();
        for (ip, ecn, raw) in Self::drain(&mut b, 11) {
            a.input_with_traffic_class(12, ip, ecn, &raw).unwrap();
        }

        // 2nd connection: TFO SYN with 800B of early data using cached cookie!
        let (c2, accepted) = a
            .connect_fast_open(100, cli_addr2, srv_addr, &alloc::vec![0x77u8; 800])
            .unwrap();
        assert_eq!(accepted, 800, "TFO must accept 800B early data");
        let (p_syn, tok) = a.poll_reserved_transmit_for(100, c2, &mut out, 8).unwrap();
        let pkt = p_syn.packet.expect("TFO SYN+data packet");
        let seg = wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
        assert_ne!(seg.header.flags & wire::SYN, 0);
        assert_eq!(seg.payload.len(), 800);
        let iss = seg.header.sequence;
        let syn_ip_len = pkt.len as u32 + 20;

        if repoll {
            assert!(a.reject_unsubmitted(tok.unwrap()).unwrap());
            let (p_syn2, tok2) = a.poll_reserved_transmit_for(110, c2, &mut out, 8).unwrap();
            let pkt2 = p_syn2.packet.expect("re-polled TFO SYN+data");
            let seg2 = wire::parse(pkt2.ip, &out[..pkt2.len]).unwrap();
            assert_eq!((seg2.header.sequence, seg2.payload.len()), (iss, 800));
            assert!(a.accept_transmit(110, tok2.unwrap()).unwrap());
        } else {
            assert!(a.accept_transmit(100, tok.unwrap()).unwrap());
        }

        let conn = &a.slots[c2.index()].as_ref().unwrap().connection;
        let records = conn.cold.pmtud.as_ref().unwrap().sent_records();
        let span = conn.quoted_span_for_packet(iss, syn_ip_len, 20);
        (iss, syn_ip_len, records, span)
    }

    /// Reproduces P3 #23: synthetically discards a reserved F-RTO Step-2 probe via
    /// `discard_unsubmitted` and checks whether it polluted `pmtud.sent` or accepts a PTB.
    /// Returns `(probe_seq, probe_ip_len, sent_records_for_probe, ptb_accepted)`.
    pub fn frto_probe_synthetic_discard_pmtu() -> (u32, u32, Vec<PmtuSentRecord>, bool) {
        let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1)), 44001);
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 2)), 8083);
        let cfg_a = ConnectionConfig {
            pmtud: Some(PmtudConfig {
                initial_search_low: Some(1500),
                ..PmtudConfig::new(1500)
            }),
            mss: 1460,
            timestamps: false,
            sack: true,
            rack: false,
            frto: true,
            dsack_undo: false,
            tlp: false,
            nagle: false,
            delayed_ack_us: 0,
            adaptive_ack: false,
            initial_window: InitialWindow::Iw10,
            send_capacity: 65_536,
            receive_capacity: 65_536,
            ..ConnectionConfig::default()
        };
        let cfg_b = ConnectionConfig { pmtud: None, ..cfg_a.clone() };
        let mut a = Endpoint::new(
            EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_a, ..Default::default() },
            [41u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        a.enable_output_reservations().unwrap();
        let mut b = Endpoint::new(
            EndpointConfig { max_connections: 4, max_listeners: 2, connection: cfg_b, ..Default::default() },
            [42u8; 32],
            0,
            |_| true,
        )
        .unwrap();
        let l = b.listen(srv_addr, 4).unwrap();
        let cid = a.connect(0, cli_addr, srv_addr).unwrap();
        let mut out = [0u8; 2048];
        let (p0, t0) = a.poll_reserved_transmit_for(1, cid, &mut out, 8).unwrap();
        let r0 = out[..p0.packet.unwrap().len].to_vec();
        assert!(a.accept_transmit(1, t0.unwrap()).unwrap());
        b.input(2, p0.packet.unwrap().ip, &r0).unwrap();
        for (ip, ecn, raw) in Self::drain(&mut b, 2) {
            a.input_with_traffic_class(3, ip, ecn, &raw).unwrap();
        }
        let (p1, t1) = a.poll_reserved_transmit_for(4, cid, &mut out, 8).unwrap();
        let r1 = out[..p1.packet.unwrap().len].to_vec();
        assert!(a.accept_transmit(4, t1.unwrap()).unwrap());
        b.input(5, p1.packet.unwrap().ip, &r1).unwrap();
        let _sid = b.accept(l).unwrap();

        // Write 4 segments (4 * 1460B), transmit & accept all 4 (hold them from `b`).
        a.write(cid, &alloc::vec![0x11u8; 4 * 1460]).unwrap();
        let mut origs = Vec::new();
        for step in 0..4u64 {
            let (p, tok) = a.poll_reserved_transmit_for(10 + step, cid, &mut out, 8).unwrap();
            let pkt = p.packet.unwrap();
            let raw = out[..pkt.len].to_vec();
            assert!(a.accept_transmit(10 + step, tok.unwrap()).unwrap());
            origs.push((pkt.ip, raw));
        }
        // Wait for RTO -> F-RTO Step 1 -> transmit & accept RTO head!
        let rto_at = a.next_deadline().expect("RTO deadline");
        a.on_timeout(rto_at, 8).unwrap();
        let (rto_p, rto_tok) = a.poll_reserved_transmit_for(rto_at, cid, &mut out, 8).unwrap();
        let _ = rto_p.packet.expect("RTO head");
        assert!(a.accept_transmit(rto_at, rto_tok.unwrap()).unwrap());

        // Write 2920B fresh unsent data, then deliver original Seg 0 to `b` and feed ACK
        // into `a` -> `a` enters F-RTO Step 2!
        a.write(cid, &alloc::vec![0x22u8; 2 * 1460]).unwrap();
        b.input(rto_at + 1, origs[0].0, &origs[0].1).unwrap();
        for (ip, ecn, raw) in Self::drain(&mut b, rto_at + 1) {
            a.input_with_traffic_class(rto_at + 2, ip, ecn, &raw).unwrap();
        }
        assert!(
            a.slots[cid.index()].as_ref().unwrap().connection.cold.frto_in_step2(),
            "must be in F-RTO Step 2"
        );

        // Poll reserved F-RTO Step-2 probe, then permanently discard via `discard_unsubmitted`!
        let (probe_p, probe_tok) =
            a.poll_reserved_transmit_for(rto_at + 3, cid, &mut out, 8).unwrap();
        let probe_pkt = probe_p.packet.expect("F-RTO Step 2 probe");
        let probe_seg = wire::parse(probe_pkt.ip, &out[..probe_pkt.len]).unwrap();
        let probe_seq = probe_seg.header.sequence;
        let probe_ip_len = probe_pkt.len as u32 + 20;
        assert!(
            a.discard_unsubmitted(rto_at + 4, probe_tok.unwrap(), None, DropReason::NeighQueueFull)
                .unwrap()
        );

        let matching: Vec<_> = a.slots[cid.index()]
            .as_ref()
            .unwrap()
            .connection
            .cold
            .pmtud
            .as_ref()
            .unwrap()
            .sent_records()
            .into_iter()
            .filter(|&(s, _, _, _)| s == probe_seq)
            .collect();
        let ptb_accepted = a
            .pmtu_feedback(
                rto_at + 5,
                Tuple { local: cli_addr, remote: srv_addr },
                probe_seq,
                probe_ip_len,
                20,
                900,
            )
            .unwrap();
        (probe_seq, probe_ip_len, matching, ptb_accepted)
    }
}

