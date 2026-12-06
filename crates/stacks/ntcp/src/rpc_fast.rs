//! 1-cache-line (64 B) single-small-packet RPC fast path for `ntcp`.
//!
//! All fields in [`HotRpcConn`] are plain primitives (`neigh_id` and `tx_slot` are
//! opaque tokens owned by `ntcp-host` and `ntcp-native` respectively), preserving
//! `#![no_std]` and the strict crate DAG (`ntcp` -> `ntcp-host` -> `ntcp-native`).

use crate::{ConnectionId, Endpoint, Instant, wire};

/// Sentinel value for an absent 16-bit opaque index (`neigh_id`, `tx_slot`).
pub const RPC_NONE_U16: u16 = u16::MAX;

/// Sentinel value for `HotRpcConn::min_rtt_us` when RTT exceeds 65.534 ms or
/// has not yet been sampled, deferring RACK min-RTT tracking to cold state.
pub const RPC_MIN_RTT_COLD: u16 = u16::MAX;

/// Master fast-path eligibility gate: connection is `Established`, has no
/// loss/SACK/OOO/FIN/URG/ECN/PMTUD/PTB/pacing/keepalive/cork/more/tx_ts/rx_ts/
/// queued-RX/multi-flight state, has valid `neigh_id`, and `snd_wnd`, `cwnd`,
/// `rcv_wnd` all cover at least one `mss`.
pub const RPC_FAST_OK: u32 = 1 << 0;
/// RFC 7323 Timestamps negotiated on this connection.
pub const RPC_FLAG_TIMESTAMPS: u32 = 1 << 1;
/// RFC 7323 Window Scaling negotiated on this connection.
pub const RPC_FLAG_SCALING: u32 = 1 << 2;
/// Single-flight reply span `[snd_una, snd_nxt)` is currently unacknowledged.
pub const RPC_FLAG_HAS_FLIGHT: u32 = 1 << 3;
/// An incoming fast-path request awaits a piggybacked or delayed ACK.
pub const RPC_FLAG_ACK_PENDING: u32 = 1 << 4;
/// Delayed ACK was armed (`last_ack_sent != rcv_nxt`, RFC 7323 §4.3).
pub const RPC_FLAG_ACK_DELAYED: u32 = 1 << 5;
/// Cold state exists and must be synchronized on fast-path exit.
pub const RPC_FLAG_HAS_COLD: u32 = 1 << 6;
/// Backend completes the TCP checksum (emit pseudo-header sum only).
pub const RPC_FLAG_TX_CSUM_OFFLOAD: u32 = 1 << 7;

/// Bit-field shifts and masks within `HotRpcConn::hot_flags`.
pub const RPC_STATE_SHIFT: u32 = 8;
pub const RPC_STATE_MASK: u32 = 0xF << RPC_STATE_SHIFT;
pub const RPC_LOCAL_SCALE_SHIFT: u32 = 12;
pub const RPC_LOCAL_SCALE_MASK: u32 = 0xF << RPC_LOCAL_SCALE_SHIFT;
pub const RPC_PEER_SCALE_SHIFT: u32 = 16;
pub const RPC_PEER_SCALE_MASK: u32 = 0xF << RPC_PEER_SCALE_SHIFT;
pub const RPC_CFG_ID_SHIFT: u32 = 20;
pub const RPC_CFG_ID_MASK: u32 = 0xF << RPC_CFG_ID_SHIFT;

/// Mask applied to TCP header word 3 (`(doff << 28) | (flags << 16) | window`)
/// to validate the top 16 bits (exact `doff`, reserved == 0, `ACK` set, no
/// `FIN/SYN/RST/URG/ECE/CWR`, ignoring `PSH`). The low 16-bit peer window is
/// checked separately against `>= mss` so normal peer window jitter (e.g.
/// `63 <-> 64` or DRS growth) stays on the 1-CL fast path.
const PRED_HDR_MASK: u32 = 0xfff7_0000;

/// Aligned RFC 7323 Timestamp option header `[NOP=1, NOP=1, Kind=8, Len=10]`.
const ALIGNED_TSOPT_WORD: u32 = 0x0101_080a;

/// Maximum RTT sample accepted on the fast path (60 seconds = RFC 6298 MAX_RTO).
const MAX_FAST_RTT_US: u32 = 60_000_000;

/// 1-cache-line (64 B) established single-flight small-packet RPC state.
///
/// 256 connections occupy 16 KiB (50% of Cascade Lake's 32 KiB L1D; 33% of
/// Ice Lake's 48 KiB L1D). Cold/general TCP state lives separately and is
/// never touched on fast-path hits.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct HotRpcConn {
    /// Port pair `(local_port << 16) | remote_port` (matches `Connection::wire_ports`).
    pub wire_ports: u32,
    /// Peer IPv4 address in network byte order (`u32::from_ne_bytes(octets)`).
    pub ipv4_dst: u32,
    /// Expected TCP header word 3 `(doff << 28) | (ACK << 16) | peer_wnd_wire`
    /// (masked to ignore PSH).
    pub pred_flags: u32,
    /// Packed `RPC_*` fast-path gate, negotiation bits, state, window scales,
    /// and shared config profile index.
    pub hot_flags: u32,
    /// Cumulative ACK edge (`SND.UNA`).
    pub snd_una: u32,
    /// Next sequence number to send (`SND.NXT`). Single-flight payload span is
    /// implicitly `[snd_una, snd_nxt)` while `RPC_FLAG_HAS_FLIGHT` is set.
    pub snd_nxt: u32,
    /// Next expected receive sequence number (`RCV.NXT`).
    pub rcv_nxt: u32,
    /// Peer `TSval` to echo as `TSecr` (RFC 7323 §4.3).
    pub ts_recent: u32,
    /// Local RFC 7323 `TSval` offset.
    pub ts_offset: u32,
    /// 4-in-1 32-bit microsecond clock (71.5-minute wrap): single-flight RACK
    /// send time, RTT start, RFC 5681 §4.1 idle-restart check, and FIFO
    /// RTO/TLP timeout anchor.
    pub last_tx_us: u32,
    /// Smoothed RTT scaled by 8 (`srtt << 3`, microseconds).
    pub srtt_us8: u32,
    /// RTT variance scaled by 4 (`rttvar << 2`, microseconds).
    pub rttvar_us4: u32,
    /// Retransmission timeout in 16 µs units (`1 ms..1.048 s`).
    pub rto_16us: u16,
    /// Minimum RTT in exact 1 µs units (`0..65.534 ms`; `RPC_MIN_RTT_COLD`
    /// defers to cold RACK buckets). Preserves sub-16 µs LAN RTT precision.
    pub min_rtt_us: u16,
    /// Effective TCP payload MSS (excluding TCP options).
    pub mss: u16,
    /// Pre-shifted wire receive window advertised when the RX queue is empty.
    pub rcv_wnd_wire: u16,
    /// Precomputed IPv4 pseudo-header base sum (addresses + protocol 6).
    pub pseudo_sum: u16,
    /// Opaque index into `ntcp-host::RpcEgressTable` (`RPC_NONE_U16` = unset).
    pub neigh_id: u16,
    /// Opaque index into `RpcRetxRing` or direct TX SQ (`RPC_NONE_U16` = none).
    pub tx_slot: u16,
    /// Low 16 bits of the slot's connection generation.
    pub generation: u16,
}

impl Default for HotRpcConn {
    fn default() -> Self {
        Self {
            wire_ports: 0,
            ipv4_dst: 0,
            pred_flags: 0,
            hot_flags: 0,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            ts_recent: 0,
            ts_offset: 0,
            last_tx_us: 0,
            srtt_us8: 0,
            rttvar_us4: 0,
            rto_16us: 0,
            min_rtt_us: RPC_MIN_RTT_COLD,
            mss: 0,
            rcv_wnd_wire: 0,
            pseudo_sum: 0,
            neigh_id: RPC_NONE_U16,
            tx_slot: RPC_NONE_U16,
            generation: 0,
        }
    }
}

impl HotRpcConn {
    #[inline(always)]
    pub const fn fast_ok(&self) -> bool {
        (self.hot_flags & RPC_FAST_OK) != 0
    }

    #[inline(always)]
    pub const fn has_flight(&self) -> bool {
        (self.hot_flags & RPC_FLAG_HAS_FLIGHT) != 0
    }

    #[inline(always)]
    pub const fn flight_bytes(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<HotRpcConn>() == 64);
    assert!(align_of::<HotRpcConn>() == 64);
    assert!(offset_of!(HotRpcConn, wire_ports) == 0);
    assert!(offset_of!(HotRpcConn, ipv4_dst) == 4);
    assert!(offset_of!(HotRpcConn, pred_flags) == 8);
    assert!(offset_of!(HotRpcConn, hot_flags) == 12);
    assert!(offset_of!(HotRpcConn, snd_una) == 16);
    assert!(offset_of!(HotRpcConn, snd_nxt) == 20);
    assert!(offset_of!(HotRpcConn, rcv_nxt) == 24);
    assert!(offset_of!(HotRpcConn, ts_recent) == 28);
    assert!(offset_of!(HotRpcConn, ts_offset) == 32);
    assert!(offset_of!(HotRpcConn, last_tx_us) == 36);
    assert!(offset_of!(HotRpcConn, srtt_us8) == 40);
    assert!(offset_of!(HotRpcConn, rttvar_us4) == 44);
    assert!(offset_of!(HotRpcConn, rto_16us) == 48);
    assert!(offset_of!(HotRpcConn, min_rtt_us) == 50);
    assert!(offset_of!(HotRpcConn, mss) == 52);
    assert!(offset_of!(HotRpcConn, rcv_wnd_wire) == 54);
    assert!(offset_of!(HotRpcConn, pseudo_sum) == 56);
    assert!(offset_of!(HotRpcConn, neigh_id) == 58);
    assert!(offset_of!(HotRpcConn, tx_slot) == 60);
    assert!(offset_of!(HotRpcConn, generation) == 62);
};

/// 8-byte IPv4/TCP demux key matching `HotRpcConn::{ipv4_dst, wire_ports}`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct RpcDemuxKey {
    /// Peer IPv4 address in network byte order.
    pub peer_ipv4_be: u32,
    /// `(local_port << 16) | remote_port` (matches `HotRpcConn::wire_ports`).
    pub wire_ports: u32,
}

impl RpcDemuxKey {
    #[inline(always)]
    pub const fn as_u64(self) -> u64 {
        (self.peer_ipv4_be as u64) | ((self.wire_ports as u64) << 32)
    }
}

/// Outcome of attempting `Endpoint::rpc_rx_accept` on one incoming TCP segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcRxOutcome {
    /// In-order RPC request accepted on the 1-CL fast path.
    /// Payload resides at `tcp_bytes[payload_offset..payload_offset + payload_len]`.
    FastData {
        slot: u32,
        payload_offset: u16,
        payload_len: u16,
        /// Prior unacked `tx_slot` retired by this segment's ACK, or `RPC_NONE_U16`.
        retired_tx_slot: u16,
    },
    /// In-order pure ACK accepted on the 1-CL fast path.
    FastPureAck {
        slot: u32,
        /// Prior unacked `tx_slot` retired by this ACK, or `RPC_NONE_U16`.
        retired_tx_slot: u16,
    },
    /// Segment or connection requires the full general TCP state machine.
    SlowPath,
}

/// Outcome of attempting `Endpoint::rpc_tx_reply` for one single-segment reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcTxOutcome {
    /// TCP header written into `tcp_hdr_out[..tcp_header_len]`; caller emits
    /// the 34-byte L2+L3 header using `neigh_id` and `ipv4_dst_be`.
    Fast {
        tcp_header_len: u8,
        neigh_id: u16,
        ipv4_dst_be: u32,
        /// Previously occupied `tx_slot` if any (`RPC_NONE_U16` on single-flight).
        replaced_tx_slot: u16,
    },
    /// Reply requires the general write/offer/segmentation path.
    SlowPath,
}

/// Tunables for the single-small-packet RPC fast path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcFastConfig {
    pub enabled: bool,
    /// Lower bound (microseconds) for the O(1) FIFO oldest-slot timeout check.
    pub min_pto_us: u32,
    /// Maximum idle interval (microseconds) before clearing `RPC_FAST_OK` to
    /// guard 32-bit microsecond wrap and RFC 7323 PAWS aging.
    pub idle_sweep_us: u32,
}

impl Default for RpcFastConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_pto_us: 40_000,
            idle_sweep_us: 1_800_000_000,
        }
    }
}

/// Snapshot synchronized from `HotRpcConn` back into cold `Connection` state
/// whenever a connection exits `RPC_FAST_OK`.
///
/// Invariant (RFC 9293 §3.10.7.4): `wl1 == rcv_nxt` and `wl2 == snd_una` so
/// stale segments (`seq < rcv_nxt`) cannot bypass slow-path window admission.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RpcSlowSync {
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub wl1: u32,
    pub wl2: u32,
    pub ts_recent: u32,
    pub last_tx_us: u32,
    pub srtt_us8: u32,
    pub rttvar_us4: u32,
    pub rto_16us: u16,
    pub min_rtt_us: u16,
    pub has_flight: bool,
    pub ack_pending: bool,
    pub tx_slot: u16,
}

/// Cold per-slot metadata kept in a parallel slab on `Endpoint` and never
/// touched on fast-path hits (except once every 4 GiB of stream wrap).
#[derive(Clone, Copy, Debug)]
pub(crate) struct RpcSlotMeta {
    pub(crate) neigh_id: u16,
    pub(crate) path_mtu_payload: u16,
    pub(crate) demux_key: Option<RpcDemuxKey>,
    pub(crate) enter_rcv_nxt: u32,
    pub(crate) enter_snd_una: u32,
    pub(crate) enter_last_tx_us: u32,
    pub(crate) enter_now_us64: u64,
    pub(crate) rx_wrap_hi: u64,
    pub(crate) tx_wrap_hi: u64,
}

impl Default for RpcSlotMeta {
    fn default() -> Self {
        Self {
            neigh_id: RPC_NONE_U16,
            path_mtu_payload: 0,
            demux_key: None,
            enter_rcv_nxt: 0,
            enter_snd_una: 0,
            enter_last_tx_us: 0,
            enter_now_us64: 0,
            rx_wrap_hi: 0,
            tx_wrap_hi: 0,
        }
    }
}

impl RpcSlotMeta {
    /// Reconstruct a 64-bit microsecond timestamp from a 32-bit microsecond
    /// clock value anchored at `enter_now_us64`.
    #[inline]
    pub(crate) fn us64_from_us32(&self, us32: u32) -> u64 {
        let delta = us32.wrapping_sub(self.enter_now_us64 as u32);
        if delta < 0x8000_0000 {
            self.enter_now_us64.saturating_add(u64::from(delta))
        } else {
            self.enter_now_us64
                .saturating_sub(u64::from(0u32.wrapping_sub(delta)))
        }
    }

    /// Reconstruct a 64-bit caller `Instant` from a 32-bit microsecond clock
    /// value anchored at `enter_now_us64`.
    #[inline]
    pub(crate) fn instant_from_us32(&self, us32: u32, timebase: crate::CallerTimebase) -> Instant {
        timebase.ticks_from_us(self.us64_from_us32(us32))
    }

    #[inline]
    pub(crate) fn rx_bytes_delta(&self, rcv_nxt: u32) -> u64 {
        (self.rx_wrap_hi + u64::from(rcv_nxt)).saturating_sub(u64::from(self.enter_rcv_nxt))
    }

    #[inline]
    pub(crate) fn tx_acked_delta(&self, snd_una: u32) -> u64 {
        (self.tx_wrap_hi + u64::from(snd_una)).saturating_sub(u64::from(self.enter_snd_una))
    }
}

/// Fold a 16-bit IPv4 pseudo-header base sum with a TCP segment length
/// (`tcp_hdr_len + reply_len <= 65535`) to produce the HW TX checksum seed.
#[inline(always)]
fn fold_pseudo_with_len(pseudo_sum: u16, tcp_len: u16) -> u16 {
    let sum = u32::from(pseudo_sum) + u32::from(tcp_len);
    let sum = (sum & 0xffff) + (sum >> 16);
    ((sum & 0xffff) + (sum >> 16)) as u16
}

/// Cross-crate `Endpoint` hooks for the Tier A/B RPC fast path.
impl Endpoint {
    /// Prefetch the demux target for an upcoming RX packet into L1D (`T0`):
    /// prefetches `hot_rpc[fdir_mark - 1]` directly when hardware `fdir_mark`
    /// is present, otherwise prefetches the `rpc_demux` home bucket.
    #[inline(always)]
    pub fn rpc_prefetch_demux(&self, key: RpcDemuxKey, _rss_hash: u32, fdir_mark: u32) {
        if fdir_mark != 0 {
            self.rpc_prefetch_hot(fdir_mark - 1);
        } else {
            self.rpc_demux.prefetch_bucket(0, key);
        }
    }

    /// Prefetch one 1-CL `HotRpcConn` record into L1D (`T0`).
    #[inline(always)]
    pub fn rpc_prefetch_hot(&self, slot: u32) {
        if let Some(hot) = self.hot_rpc.get(slot as usize) {
            crate::rpc_demux::prefetch_read_t0((hot as *const HotRpcConn).cast::<i8>());
        }
    }

    /// Look up an established RPC connection slot by NIC `fdir_mark` (1-based,
    /// `0` = unmarked) or `rss_hash` + `key`.
    #[inline(always)]
    pub fn rpc_demux_lookup(&self, fdir_mark: u32, _rss_hash: u32, key: RpcDemuxKey) -> Option<u32> {
        if fdir_mark != 0 {
            let slot = (fdir_mark - 1) as usize;
            if let Some(hot) = self.hot_rpc.get(slot)
                && (((hot.hot_flags & RPC_FAST_OK) ^ RPC_FAST_OK)
                    | (hot.ipv4_dst ^ key.peer_ipv4_be)
                    | (hot.wire_ports ^ key.wire_ports))
                    == 0
            {
                return Some(slot as u32);
            }
        }
        // Endpoint inserts/removes entries with its keyed 3-cycle software hash
        // (`hash = 0`) because NIC Toeplitz RSS hashes are unavailable during
        // handshake/cold insert.
        self.rpc_demux.lookup(0, key)
    }

    /// Attempt the 1-CL single-branch established RX fast path.
    #[inline(always)]
    pub fn rpc_rx_accept(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        key: RpcDemuxKey,
        tcp_bytes: &[u8],
    ) -> RpcRxOutcome {
        let idx = slot as usize;
        let Some(hot) = self.hot_rpc.get_mut(idx) else {
            return RpcRxOutcome::SlowPath;
        };
        let hot_flags = hot.hot_flags;
        let has_ts = (hot_flags & RPC_FLAG_TIMESTAMPS) != 0;
        let hdr_len = if has_ts { 32usize } else { 20usize };
        if (hot_flags & RPC_FAST_OK) == 0 || tcp_bytes.len() < hdr_len {
            return RpcRxOutcome::SlowPath;
        }

        let req_len = tcp_bytes.len() - hdr_len;
        let pkt_ports =
            u32::from_be_bytes([tcp_bytes[0], tcp_bytes[1], tcp_bytes[2], tcp_bytes[3]])
                .rotate_left(16);
        let seq = u32::from_be_bytes([tcp_bytes[4], tcp_bytes[5], tcp_bytes[6], tcp_bytes[7]]);
        let ack = u32::from_be_bytes([tcp_bytes[8], tcp_bytes[9], tcp_bytes[10], tcp_bytes[11]]);
        let word3 =
            u32::from_be_bytes([tcp_bytes[12], tcp_bytes[13], tcp_bytes[14], tcp_bytes[15]]);

        // When `!HAS_FLIGHT`, `snd_una == snd_nxt`, so `ack ^ hot.snd_nxt`
        // validates both single-flight cumulative ACKs and idle exact ACKs.
        // Peer window updates >= mss stay on the 1-CL fast path (handling
        // normal `63 <-> 64` receive-buffer jitter and DRS growth), while
        // sub-MSS / zero-window reductions fall back to slow path.
        debug_assert!((hot_flags & RPC_FLAG_HAS_FLIGHT) != 0 || hot.snd_una == hot.snd_nxt);
        let pkt_wnd_wire = word3 & 0xffff;
        let peer_shift = (hot_flags >> RPC_PEER_SCALE_SHIFT) & 0xF;
        let pkt_snd_wnd = pkt_wnd_wire << peer_shift;
        let mut bad = (hot.ipv4_dst ^ key.peer_ipv4_be)
            | (hot.wire_ports ^ key.wire_ports)
            | (hot.wire_ports ^ pkt_ports)
            | ((word3 ^ hot.pred_flags) & PRED_HDR_MASK)
            | (seq ^ hot.rcv_nxt)
            | (ack ^ hot.snd_nxt)
            | u32::from(req_len > usize::from(hot.mss))
            | u32::from(pkt_snd_wnd < u32::from(hot.mss));

        let mut ts_val = 0u32;
        if has_ts {
            let ts_hdr =
                u32::from_be_bytes([tcp_bytes[20], tcp_bytes[21], tcp_bytes[22], tcp_bytes[23]]);
            ts_val =
                u32::from_be_bytes([tcp_bytes[24], tcp_bytes[25], tcp_bytes[26], tcp_bytes[27]]);
            // RFC 7323 §5.2 PAWS: reject if TSval < TS.Recent (mod 2^32).
            let paws_fail = ts_val.wrapping_sub(hot.ts_recent) >> 31;
            bad |= (ts_hdr ^ ALIGNED_TSOPT_WORD) | paws_fail;
        }
        // Back-to-back unacked data without an intervening reply falls back so
        // the general path can emit an immediate ACK (RFC 5681 §4.2) and track
        // exact `last_ack_sent` (RFC 7323 §4.3).
        if req_len != 0 {
            bad |= hot_flags & RPC_FLAG_ACK_DELAYED;
        }
        if bad != 0 {
            return RpcRxOutcome::SlowPath;
        }

        // RFC 9293 §3.10.7.4: segment is in-order (seq == rcv_nxt, ack == snd_nxt),
        // so track the latest >= MSS peer wire window directly in `pred_flags`.
        hot.pred_flags = (hot.pred_flags & 0xffff_0000) | pkt_wnd_wire;

        // RFC 7323 §4.3: update TS.Recent only when SEG.SEQ <= Last.ACK.sent
        // (i.e. `!RPC_FLAG_ACK_DELAYED`).
        if has_ts && (hot_flags & RPC_FLAG_ACK_DELAYED) == 0 {
            hot.ts_recent = ts_val;
        }

        // Retire single-flight reply [snd_una, snd_nxt) and update RFC 6298
        // SRTT/RTTVAR/RTO + exact 1 us RACK min_rtt (RFC 8985 §6.2).
        let mut retired_tx_slot = RPC_NONE_U16;
        let mut tx_wrapped = false;
        let mut cold_rtt_us = 0u32;
        if (hot_flags & RPC_FLAG_HAS_FLIGHT) != 0 {
            retired_tx_slot = hot.tx_slot;
            hot.tx_slot = RPC_NONE_U16;
            hot.hot_flags &= !RPC_FLAG_HAS_FLIGHT;
            let old_snd_una = hot.snd_una;
            let new_snd_una = hot.snd_nxt;
            hot.snd_una = new_snd_una;
            tx_wrapped = new_snd_una < old_snd_una;

            let rtt_us = burst_now_us.wrapping_sub(hot.last_tx_us);
            if rtt_us <= MAX_FAST_RTT_US {
                // Branchless 32-bit RFC 6298 §2.2 / §2.3 update (RTTVAR before SRTT).
                let had_srtt = hot.srtt_us8 != 0;
                let srtt = hot.srtt_us8 >> 3;
                let err = srtt.abs_diff(rtt_us);
                let next_var = hot
                    .rttvar_us4
                    .wrapping_sub(hot.rttvar_us4 >> 2)
                    .wrapping_add(err);
                let next_srtt = hot.srtt_us8.wrapping_sub(srtt).wrapping_add(rtt_us);
                hot.rttvar_us4 = if had_srtt { next_var } else { rtt_us << 1 };
                hot.srtt_us8 = if had_srtt { next_srtt } else { rtt_us << 3 };

                // RFC 6298 §2.3 & §2.4: RTO = SRTT + max(G=1000us, 4*RTTVAR),
                // rounded conservatively up to 16 us units and floored by rto_min.
                let rto_us = (hot.srtt_us8 >> 3).saturating_add(hot.rttvar_us4.max(1_000));
                let rto_16us = rto_us.div_ceil(16).max(u32::from(self.rpc_rto_min_16us));
                hot.rto_16us = rto_16us.min(u32::from(u16::MAX)) as u16;

                // RFC 8985 §6.2: exact 1 us min_rtt tracking (0..65.534 ms);
                // rare WAN RTTs >= 65.535 ms sample directly into Rack.
                if rtt_us < u32::from(hot.min_rtt_us) {
                    hot.min_rtt_us = rtt_us as u16;
                } else if rtt_us >= u32::from(RPC_MIN_RTT_COLD) {
                    cold_rtt_us = rtt_us;
                }
            }
        }

        let mut rx_wrapped = false;
        let outcome = if req_len != 0 {
            let old_rcv_nxt = hot.rcv_nxt;
            let new_rcv_nxt = old_rcv_nxt.wrapping_add(req_len as u32);
            hot.rcv_nxt = new_rcv_nxt;
            hot.hot_flags |= RPC_FLAG_ACK_PENDING | RPC_FLAG_ACK_DELAYED;
            rx_wrapped = new_rcv_nxt < old_rcv_nxt;
            RpcRxOutcome::FastData {
                slot,
                payload_offset: hdr_len as u16,
                payload_len: req_len as u16,
                retired_tx_slot,
            }
        } else {
            RpcRxOutcome::FastPureAck {
                slot,
                retired_tx_slot,
            }
        };

        // 4 GiB wrap-hi guards and rare >=65.535 ms WAN min_rtt sampling.
        if tx_wrapped | rx_wrapped | (cold_rtt_us != 0) {
            if tx_wrapped | rx_wrapped {
                self.rpc_record_wrap_hi(idx, tx_wrapped, rx_wrapped);
            }
            if cold_rtt_us != 0 {
                self.rpc_record_cold_min_rtt(idx, cold_rtt_us, burst_now_us);
            }
        }

        outcome
    }

    /// Attempt the 1-CL single-segment TX reply fast path, writing 20 or 32
    /// bytes of TCP header into `tcp_hdr_out`.
    #[inline(always)]
    pub fn rpc_tx_reply(
        &mut self,
        slot: u32,
        burst_now_us: u32,
        burst_ts_tick: u32,
        reply_len: u16,
        new_tx_slot: u16,
        tcp_hdr_out: &mut [u8; 32],
    ) -> RpcTxOutcome {
        let idx = slot as usize;
        let Some(hot) = self.hot_rpc.get_mut(idx) else {
            return RpcTxOutcome::SlowPath;
        };
        let hot_flags = hot.hot_flags;
        // Require RPC_FAST_OK && !HAS_FLIGHT, non-empty reply <= mss, valid
        // egress prefix, and RFC 5681 §4.1 not idle >= RTO in one branch.
        let idle_16us = burst_now_us.wrapping_sub(hot.last_tx_us) >> 4;
        let bad = ((hot_flags & (RPC_FAST_OK | RPC_FLAG_HAS_FLIGHT)) ^ RPC_FAST_OK)
            | u32::from(reply_len.wrapping_sub(1) >= hot.mss)
            | u32::from(hot.neigh_id == RPC_NONE_U16)
            | u32::from(idle_16us >= u32::from(hot.rto_16us));
        if bad != 0 {
            return RpcTxOutcome::SlowPath;
        }

        let has_ts = (hot_flags & RPC_FLAG_TIMESTAMPS) != 0;
        let tcp_header_len: u8 = if has_ts { 32 } else { 20 };
        let tcp_len = u16::from(tcp_header_len) + reply_len;
        let seq = hot.snd_nxt;
        let ack = hot.rcv_nxt;
        let csum = fold_pseudo_with_len(hot.pseudo_sum, tcp_len);
        let word3 = ((if has_ts { 0x80u32 } else { 0x50u32 }) << 24)
            | (u32::from(wire::ACK | wire::PSH) << 16)
            | u32::from(hot.rcv_wnd_wire);
        let word4 = u32::from(csum) << 16;

        tcp_hdr_out[0..4].copy_from_slice(&hot.wire_ports.to_be_bytes());
        tcp_hdr_out[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp_hdr_out[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp_hdr_out[12..16].copy_from_slice(&word3.to_be_bytes());
        tcp_hdr_out[16..20].copy_from_slice(&word4.to_be_bytes());
        if has_ts {
            let ts_val = burst_ts_tick.wrapping_add(hot.ts_offset);
            tcp_hdr_out[20..24].copy_from_slice(&ALIGNED_TSOPT_WORD.to_be_bytes());
            tcp_hdr_out[24..28].copy_from_slice(&ts_val.to_be_bytes());
            tcp_hdr_out[28..32].copy_from_slice(&hot.ts_recent.to_be_bytes());
        }

        let prev_tx_us = hot.last_tx_us;
        let replaced_tx_slot = hot.tx_slot;
        let neigh_id = hot.neigh_id;
        let ipv4_dst_be = hot.ipv4_dst;
        hot.snd_nxt = seq.wrapping_add(u32::from(reply_len));
        hot.last_tx_us = burst_now_us;
        hot.hot_flags =
            (hot_flags | RPC_FLAG_HAS_FLIGHT) & !(RPC_FLAG_ACK_PENDING | RPC_FLAG_ACK_DELAYED);
        hot.tx_slot = new_tx_slot;

        // Every 2^23 us (~8.39 s), flush the current window's `min_rtt_us` into
        // `Rack`'s 300 s sliding window (RFC 8985 §6.2) and re-anchor
        // `enter_now_us64` so long-lived fast flows never age out or wrap.
        if ((burst_now_us ^ prev_tx_us) >> 23) != 0 {
            self.rpc_roll_min_rtt_window(idx, burst_now_us);
        }

        RpcTxOutcome::Fast {
            tcp_header_len,
            neigh_id,
            ipv4_dst_be,
            replaced_tx_slot,
        }
    }

    /// Install a validated `ntcp-host` `EgressPrefix` index and path TCP budget
    /// on a live connection, allowing it to enter `RPC_FAST_OK`.
    #[inline]
    pub fn rpc_set_fast_egress(
        &mut self,
        id: ConnectionId,
        neigh_id: u16,
        path_mtu_payload: u16,
    ) {
        let idx = id.index();
        let Some(slot) = self.slots.get(idx).and_then(Option::as_ref) else {
            return;
        };
        if slot.generation != id.generation() || slot.released {
            return;
        }
        if neigh_id == RPC_NONE_U16 {
            let _ = self.rpc_sync_to_cold_slot(idx);
            self.rpc_set_meta_egress(idx, RPC_NONE_U16, 0);
            self.hot_rpc[idx].neigh_id = RPC_NONE_U16;
            return;
        }
        // Idempotent refresh when already armed with the exact same egress.
        if self.hot_rpc[idx].fast_ok()
            && self.rpc_cold_meta[idx].neigh_id == neigh_id
            && self.rpc_cold_meta[idx].path_mtu_payload == path_mtu_payload
        {
            return;
        }
        // If already armed with a different egress, sync before re-arming.
        if self.hot_rpc[idx].fast_ok() {
            let _ = self.rpc_sync_to_cold_slot(idx);
        }
        self.rpc_set_meta_egress(idx, neigh_id, path_mtu_payload);
        self.rpc_try_arm_slot(idx, true);
    }

    /// Invalidate `RPC_FAST_OK` on every connection (called by `ntcp-host` on
    /// route, PMTU, or address-policy changes).
    #[inline]
    pub fn rpc_invalidate_fast_all(&mut self) {
        if self.rpc_fast_active == 0 && self.rpc_egress_armed == 0 && self.rpc_demux.is_empty() {
            return;
        }
        self.rpc_invalidate_fast_all_slow();
    }

    /// Synchronize one connection's `HotRpcConn` state back to cold `Connection`
    /// and clear `RPC_FAST_OK`.
    #[inline]
    pub fn rpc_invalidate_slot(&mut self, slot: u32) -> Option<RpcSlowSync> {
        let idx = slot as usize;
        let sync = self.rpc_sync_to_cold_slot(idx)?;
        // Explicit invalidation keeps the slot off the fast path until
        // `rpc_set_fast_egress` re-validates its egress path.
        self.rpc_set_meta_egress(idx, RPC_NONE_U16, 0);
        self.hot_rpc[idx].neigh_id = RPC_NONE_U16;
        Some(sync)
    }

    /// Map a fast-path slot index back to its live `ConnectionId`.
    #[inline]
    pub fn rpc_connection_id(&self, slot: u32) -> Option<ConnectionId> {
        let idx = slot as usize;
        let s = self.slots.get(idx)?.as_ref()?;
        if s.released {
            return None;
        }
        Some(self.id(idx))
    }

    /// Read-only view of one connection's 1-CL fast-path record (e.g. for the
    /// O(1) FIFO oldest-slot timeout check).
    ///
    /// When `RPC_FAST_OK` is set, the slot is guaranteed live (`rpc_clear_slot`
    /// always zeroes `hot_rpc[idx]` before freeing `slots[idx]`), so fast-path
    /// callers never touch the cold 224 B `Endpoint::Slot` array.
    #[inline(always)]
    pub fn rpc_slot_hot(&self, slot: u32) -> Option<&HotRpcConn> {
        let idx = slot as usize;
        let hot = self.hot_rpc.get(idx)?;
        if hot.fast_ok() {
            return Some(hot);
        }
        self.slots.get(idx)?.as_ref()?;
        Some(hot)
    }

    /// Effective single-flight PTO interval (microseconds) for `slot`, matching
    /// `Connection::single_tlp_interval(1)` capped by `RTO` (RFC 8985 §7.2:
    /// `min(2 * SRTT + peer_max_ack_delay_us, RTO)` once SRTT is sampled, else
    /// `min(1_000_000, RTO)`).
    #[inline]
    pub fn rpc_effective_pto_us(&self, slot: u32) -> u32 {
        let cfg = &self.config.connection;
        let peer_delay_us = cfg.peer_max_ack_delay_us;
        let fallback_rto_us = cfg.rto_min_us.max(1_000);
        let Some(hot) = self.hot_rpc.get(slot as usize) else {
            return fallback_rto_us.min(u64::from(u32::MAX)) as u32;
        };
        let rto_us = if hot.rto_16us != 0 {
            u64::from(hot.rto_16us) * 16
        } else {
            fallback_rto_us
        };
        let pto_us = if hot.srtt_us8 != 0 {
            let srtt_us = u64::from(hot.srtt_us8 >> 3);
            srtt_us.saturating_mul(2).saturating_add(peer_delay_us)
        } else {
            1_000_000
        };
        pto_us.min(rto_us).max(1).min(u64::from(u32::MAX)) as u32
    }

    /// Endpoint-wide lower bound (microseconds) on any single-flight PTO timer
    /// (RFC 8985 §7.2: `min(peer_max_ack_delay_us, rto_min_us)` when peer ACK
    /// delay is configured, else `min(40_000, rto_min_us)`).
    #[inline]
    pub fn rpc_default_min_pto_us(&self) -> u32 {
        let cfg = &self.config.connection;
        let bound = if cfg.peer_max_ack_delay_us != 0 {
            cfg.peer_max_ack_delay_us.min(cfg.rto_min_us).min(1_000_000)
        } else {
            cfg.rto_min_us.min(40_000)
        };
        bound.max(1).min(u64::from(u32::MAX)) as u32
    }

    /// Promote a lingering in-flight RPC connection from the O(1) FIFO ring
    /// into the general loss timer (`wheel.rs`) and cold recovery path.
    ///
    /// Safe both when called directly (e.g., delayed-ACK timeout or already-
    /// synced flight) and immediately after [`Endpoint::rpc_retire_evicted_slot`]
    /// has injected the unacked payload and cleared `RPC_FAST_OK`.
    #[inline]
    pub fn rpc_promote_timeout(&mut self, slot: u32, now: Instant) -> bool {
        let idx = slot as usize;
        if self.slots.get(idx).and_then(Option::as_ref).is_none() {
            return false;
        }
        if self.hot_rpc[idx].fast_ok() {
            let _ = self.rpc_sync_to_cold_slot(idx);
        }
        let effective_now = now.max(self.now);
        let _ = self.clock(effective_now);
        if let Some(s) = self.slots[idx].as_mut() {
            s.connection.rpc_arm_timeout_recovery(effective_now);
        }
        self.refresh(idx);
        true
    }

    /// Lazily evict an unacked reply out of a wrapping `RpcRetxRing` / direct
    /// TX SQ into cold `SendBuffer` storage and clear `RPC_FAST_OK`.
    #[inline]
    pub fn rpc_retire_evicted_slot(&mut self, slot: u32, unacked_payload: &[u8]) -> bool {
        let idx = slot as usize;
        if self.slots.get(idx).and_then(Option::as_ref).is_none() {
            return false;
        }
        let hot_snapshot = self.hot_rpc[idx];
        if !hot_snapshot.has_flight() {
            if hot_snapshot.fast_ok() {
                let _ = self.rpc_sync_to_cold_slot(idx);
            }
            return false;
        }
        if unacked_payload.is_empty()
            || unacked_payload.len() != hot_snapshot.flight_bytes() as usize
        {
            if hot_snapshot.fast_ok() {
                let _ = self.rpc_sync_to_cold_slot(idx);
            }
            return false;
        }

        // Sync any accumulated hot RX/TX/RTT/wl1/wl2 state to cold first and
        // clear RPC_FAST_OK (keeping `hot.has_flight()` until payload injection
        // succeeds below).
        if hot_snapshot.fast_ok() {
            let _ = self.rpc_sync_to_cold_slot(idx);
        }

        let timebase = self.config.connection.timebase;
        let last_tx_instant = self.rpc_cold_meta[idx].instant_from_us32(hot_snapshot.last_tx_us, timebase);
        let injected = {
            let s = self.slots[idx].as_mut().unwrap();
            s.connection.rpc_inject_fast_flight(
                &mut self.tx_pool,
                usize::MAX,
                unacked_payload,
                hot_snapshot.snd_una,
                hot_snapshot.snd_nxt,
                last_tx_instant,
            )
        };
        let Ok((old_charge, new_charge)) = injected else {
            return false;
        };
        self.recharge(old_charge, new_charge);
        self.settle_tx_pool_charge();

        self.hot_rpc[idx].hot_flags &= !RPC_FLAG_HAS_FLIGHT;
        self.hot_rpc[idx].tx_slot = RPC_NONE_U16;
        self.refresh(idx);
        true
    }

    // -------------------------------------------------------------------------
    // Internal lifecycle & cold-sync helpers (called by `endpoint.rs`)
    // -------------------------------------------------------------------------

    #[cold]
    #[inline(never)]
    fn rpc_record_wrap_hi(&mut self, idx: usize, tx_wrapped: bool, rx_wrapped: bool) {
        let meta = &mut self.rpc_cold_meta[idx];
        if tx_wrapped {
            meta.tx_wrap_hi += 1u64 << 32;
        }
        if rx_wrapped {
            meta.rx_wrap_hi += 1u64 << 32;
        }
    }

    #[cold]
    #[inline(never)]
    fn rpc_roll_min_rtt_window(&mut self, idx: usize, burst_now_us: u32) {
        let timebase = self.config.connection.timebase;
        let now_us64 = self.rpc_cold_meta[idx].us64_from_us32(burst_now_us);
        self.rpc_cold_meta[idx].enter_now_us64 = now_us64;
        let min_rtt_us = self.hot_rpc[idx].min_rtt_us;
        if min_rtt_us != RPC_MIN_RTT_COLD {
            self.hot_rpc[idx].min_rtt_us = RPC_MIN_RTT_COLD;
            if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                let min_ticks = timebase.ticks_from_us(u64::from(min_rtt_us));
                let now_instant = timebase.ticks_from_us(now_us64);
                s.connection.rpc_sample_min_rtt(min_ticks, now_instant);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn rpc_record_cold_min_rtt(&mut self, idx: usize, rtt_us: u32, burst_now_us: u32) {
        let timebase = self.config.connection.timebase;
        let now_instant = self.rpc_cold_meta[idx].instant_from_us32(burst_now_us, timebase);
        if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            s.connection
                .rpc_sample_min_rtt(timebase.ticks_from_us(u64::from(rtt_us)), now_instant);
        }
    }

    /// Evict active fast-path connections when the endpoint enters memory
    /// pressure so receive windows and pruning match the ordinary path exactly.
    #[inline(always)]
    pub(crate) fn rpc_check_memory_pressure(&mut self) {
        if self.rpc_fast_active != 0 && self.memory_pressure() {
            self.rpc_sync_fast_for_pressure();
        }
    }

    #[cold]
    #[inline(never)]
    fn rpc_sync_fast_for_pressure(&mut self) {
        let len = self.hot_rpc.len();
        for idx in 0..len {
            if self.hot_rpc[idx].fast_ok() {
                let _ = self.rpc_sync_to_cold_slot(idx);
                if let Some(s) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                    s.connection.memory_pressure = true;
                }
            }
        }
    }

    /// Synchronize one slot from `HotRpcConn` back to cold `Connection` before
    /// any slow-path inspection or mutation. Single predicted-not-taken check
    /// when no connections are active on the fast path.
    #[inline(always)]
    pub(crate) fn rpc_ensure_cold_slot(&mut self, index: usize) {
        if self.rpc_fast_active != 0
            && let Some(hot) = self.hot_rpc.get(index)
            && hot.fast_ok()
        {
            self.rpc_sync_to_cold_slot_cold(index);
        }
    }

    #[inline(always)]
    fn rpc_set_meta_egress(&mut self, idx: usize, neigh_id: u16, path_mtu_payload: u16) {
        let was_armed = self.rpc_cold_meta[idx].neigh_id != RPC_NONE_U16;
        let now_armed = neigh_id != RPC_NONE_U16;
        self.rpc_cold_meta[idx].neigh_id = neigh_id;
        self.rpc_cold_meta[idx].path_mtu_payload = path_mtu_payload;
        if !was_armed && now_armed {
            self.rpc_egress_armed += 1;
        } else if was_armed && !now_armed {
            self.rpc_egress_armed = self.rpc_egress_armed.saturating_sub(1);
        }
    }

    /// Drop a slot's cached egress prefix (e.g., DSCP/TTL/route/PMTU changed)
    /// and synchronize to cold if currently fast-armed.
    #[inline]
    pub(crate) fn rpc_drop_slot_egress(&mut self, index: usize) {
        if self.rpc_egress_armed == 0 && self.rpc_fast_active == 0 {
            return;
        }
        if index < self.rpc_cold_meta.len() {
            if self.hot_rpc[index].fast_ok() {
                self.rpc_sync_to_cold_slot_cold(index);
            }
            self.rpc_set_meta_egress(index, RPC_NONE_U16, 0);
            self.hot_rpc[index].neigh_id = RPC_NONE_U16;
        }
    }

    #[cold]
    #[inline(never)]
    fn rpc_sync_to_cold_slot_cold(&mut self, index: usize) {
        let _ = self.rpc_sync_to_cold_slot(index);
    }

    /// Exact `HotRpcConn` -> cold `Connection` synchronization.
    ///
    /// Syncs `wl1 = rcv_nxt`, `wl2 = snd_una` (RFC 9293 §3.10.7.4), `snd_una`,
    /// `snd_nxt` (when `!has_flight`), `rcv_nxt`, `ts_recent`, `srtt`/`rttvar`/
    /// `rto`/`min_rtt`, 64-bit `acknowledged`/`received_read`/`received_total`,
    /// delayed-ACK state, and clears `RPC_FAST_OK`.
    pub(crate) fn rpc_sync_to_cold_slot(&mut self, index: usize) -> Option<RpcSlowSync> {
        let hot = *self.hot_rpc.get(index)?;
        if !hot.fast_ok() {
            return None;
        }
        let s = self.slots.get_mut(index)?.as_mut()?;
        let meta = &mut self.rpc_cold_meta[index];
        let timebase = self.config.connection.timebase;
        let rx_bytes_delta = meta.rx_bytes_delta(hot.rcv_nxt);
        let tx_acked_delta = meta.tx_acked_delta(hot.snd_una);
        let last_tx_instant = meta.instant_from_us32(hot.last_tx_us, timebase);
        let last_tx_updated = hot.last_tx_us != meta.enter_last_tx_us;

        s.connection.rpc_sync_from_hot(
            &hot,
            rx_bytes_delta,
            tx_acked_delta,
            last_tx_instant,
            last_tx_updated,
            self.now,
        );

        // Reset anchors so any follow-up call cannot double-count byte deltas.
        meta.enter_rcv_nxt = hot.rcv_nxt;
        meta.enter_snd_una = hot.snd_una;
        meta.enter_last_tx_us = hot.last_tx_us;
        meta.rx_wrap_hi = 0;
        meta.tx_wrap_hi = 0;

        self.hot_rpc[index].hot_flags &= !RPC_FAST_OK;
        self.hot_rpc[index].min_rtt_us = RPC_MIN_RTT_COLD;
        self.rpc_fast_active = self.rpc_fast_active.saturating_sub(1);

        Some(RpcSlowSync {
            snd_una: hot.snd_una,
            snd_nxt: hot.snd_nxt,
            rcv_nxt: hot.rcv_nxt,
            wl1: hot.rcv_nxt,
            wl2: hot.snd_una,
            ts_recent: hot.ts_recent,
            last_tx_us: hot.last_tx_us,
            srtt_us8: hot.srtt_us8,
            rttvar_us4: hot.rttvar_us4,
            rto_16us: hot.rto_16us,
            min_rtt_us: hot.min_rtt_us,
            has_flight: hot.has_flight(),
            ack_pending: (hot.hot_flags & RPC_FLAG_ACK_PENDING) != 0,
            tx_slot: hot.tx_slot,
        })
    }

    /// Populate `HotRpcConn` and register in `rpc_demux` when slot `index` has
    /// a valid cached `neigh_id` and satisfies all fast-path eligibility gates.
    ///
    /// When `defer_pending_ack` is `true` (e.g. immediately after `read()` or
    /// `rpc_set_fast_egress`), a single-segment quick-ACK `ack_pending` is
    /// converted to a delayed-ACK safety timer so the upcoming `rpc_tx_reply`
    /// can piggyback it on the fast path. Timer/refresh paths pass `false` so
    /// an expired delayed ACK is transmitted immediately instead of re-deferred.
    #[inline]
    pub(crate) fn rpc_try_arm_slot(&mut self, index: usize, defer_pending_ack: bool) -> bool {
        let Some(meta) = self.rpc_cold_meta.get(index) else {
            return false;
        };
        let neigh_id = meta.neigh_id;
        let path_mtu_payload = meta.path_mtu_payload;
        if neigh_id == RPC_NONE_U16 || self.memory_pressure() {
            return false;
        }
        if self.hot_rpc[index].fast_ok() || self.hot_rpc[index].has_flight() {
            return false;
        }
        if self.slot_output_reserved(index) {
            return false;
        }
        let Some(s) = self.slots.get_mut(index).and_then(Option::as_mut) else {
            return false;
        };
        if !s.mapped
            || s.released
            || s.listener.is_some()
            || !s.ipv4_options.is_empty()
            || s.memory_retry.is_some()
        {
            return false;
        }
        // Pressure has cleared (`!self.budget.under_pressure()` above); refresh
        // the connection's cached pressure flag before checking eligibility.
        s.connection.memory_pressure = false;
        let Some(hot) = s.connection.rpc_fast_candidate(
            neigh_id,
            path_mtu_payload,
            s.generation as u16,
            self.now,
            self.rpc_rto_min_16us,
            defer_pending_ack,
        ) else {
            return false;
        };

        let key = RpcDemuxKey {
            peer_ipv4_be: hot.ipv4_dst,
            wire_ports: hot.wire_ports,
        };
        if self.rpc_cold_meta[index].demux_key != Some(key) {
            if let Some(old_key) = self.rpc_cold_meta[index].demux_key.take() {
                self.rpc_demux.remove(0, old_key);
            }
            if !self.rpc_demux.insert(0, key, index as u32) {
                return false;
            }
            self.rpc_cold_meta[index].demux_key = Some(key);
        }

        let now_us64 = self.config.connection.timebase.us_from_ticks(self.now);
        let meta = &mut self.rpc_cold_meta[index];
        meta.enter_rcv_nxt = hot.rcv_nxt;
        meta.enter_snd_una = hot.snd_una;
        meta.enter_last_tx_us = hot.last_tx_us;
        meta.enter_now_us64 = now_us64;
        meta.rx_wrap_hi = 0;
        meta.tx_wrap_hi = 0;

        // If `HotRpcConn` took ownership of a single-segment unacked request's
        // pending ACK (so the upcoming `rpc_tx_reply` can piggyback it), remove
        // the slot from the slow output queue and keep a delayed-ACK safety
        // timer in `deadlines` in case the application does not reply in time.
        if (hot.hot_flags & RPC_FLAG_ACK_PENDING) != 0 {
            let now = self.now;
            let slot = self.slots[index].as_mut().unwrap();
            if slot.connection.rpc_defer_pending_ack_to_fast(now) {
                self.output.remove(index);
                self.deadlines.set(index, slot.deadline());
            }
        }

        self.hot_rpc[index] = hot;
        self.rpc_fast_active += 1;
        true
    }

    /// Clear all fast-path and demux state when a slot is reclaimed or unmapped.
    #[inline]
    pub(crate) fn rpc_clear_slot(&mut self, index: usize) {
        if (self.rpc_fast_active == 0 && self.rpc_egress_armed == 0 && self.rpc_demux.is_empty())
            || index >= self.hot_rpc.len()
        {
            return;
        }
        if self.hot_rpc[index].fast_ok() {
            self.rpc_fast_active = self.rpc_fast_active.saturating_sub(1);
        }
        if self.rpc_cold_meta[index].neigh_id != RPC_NONE_U16 {
            self.rpc_egress_armed = self.rpc_egress_armed.saturating_sub(1);
        }
        self.hot_rpc[index] = HotRpcConn::default();
        if let Some(old_key) = self.rpc_cold_meta[index].demux_key.take() {
            self.rpc_demux.remove(0, old_key);
        }
        self.rpc_cold_meta[index] = RpcSlotMeta::default();
    }

    #[cold]
    #[inline(never)]
    fn rpc_invalidate_fast_all_slow(&mut self) {
        let len = self.hot_rpc.len();
        for idx in 0..len {
            if self.hot_rpc[idx].fast_ok() {
                let _ = self.rpc_sync_to_cold_slot(idx);
            }
            self.rpc_cold_meta[idx].neigh_id = RPC_NONE_U16;
            self.rpc_cold_meta[idx].path_mtu_payload = 0;
            self.hot_rpc[idx].neigh_id = RPC_NONE_U16;
        }
        self.rpc_egress_armed = 0;
    }

    /// Exact live 64-bit acknowledged byte count for a slot (accounting for
    /// fast-path progress not yet synced to cold).
    #[inline]
    pub(crate) fn rpc_live_acknowledged(&self, index: usize, cold_acknowledged: u64) -> u64 {
        if self.rpc_fast_active != 0
            && let Some(hot) = self.hot_rpc.get(index)
            && hot.fast_ok()
        {
            cold_acknowledged.saturating_add(self.rpc_cold_meta[index].tx_acked_delta(hot.snd_una))
        } else {
            cold_acknowledged
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    use crate::{
        ConnectionConfig, EndpointConfig, IpMetadata, State,
        seq::Seq,
        wire::{self, ACK, FIN, Header, Options, PSH},
    };

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const CLIENT_PORT: u16 = 40_000;
    const SERVER_PORT: u16 = 8_080;

    fn rpc_endpoint_config(timestamps: bool, offload: bool) -> EndpointConfig {
        let mut cfg = EndpointConfig {
            max_connections: 16,
            max_listeners: 4,
            connection: ConnectionConfig {
                mss: 1460,
                send_capacity: 65_536,
                receive_capacity: 65_536,
                timestamps,
                sack: true,
                rack: true,
                tlp: true,
                ecn: true,
                ecn_initiate: false,
                rto_min_us: 200_000,
                tcp_checksum_offload: offload,
                nagle: false,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        cfg.connection.delayed_ack_us = 40_000;
        cfg
    }

    fn drain_tx(ep: &mut Endpoint, now: Instant) -> Vec<(IpMetadata, Vec<u8>)> {
        let mut out = Vec::new();
        for _ in 0..64 {
            let mut buf = [0u8; 2048];
            let polled = ep.poll_transmit(now, &mut buf, 16).unwrap();
            if let Some(pkt) = polled.packet {
                out.push((pkt.ip, buf[..pkt.len].to_vec()));
            }
            if !polled.more_work {
                break;
            }
        }
        out
    }

    /// Establish a real IPv4 TCP connection between `client` and `server` and
    /// return `(client_ep, server_ep, client_id, server_id, now)`.
    fn establish_pair_with_cfg(
        client_cfg: EndpointConfig,
        server_cfg: EndpointConfig,
    ) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Instant) {
        let client_addr = SocketAddr::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT);
        let server_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT);
        let offload = server_cfg.connection.tcp_checksum_offload;

        let mut client =
            Endpoint::for_local_address(client_cfg, [1; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
        let mut server =
            Endpoint::for_local_address(server_cfg, [2; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();

        let listener = server.listen(server_addr, 8).unwrap();
        let cid = client.connect(1_000, client_addr, server_addr).unwrap();

        // SYN -> server at t = 1_000
        for (ip, seg) in drain_tx(&mut client, 1_000) {
            server.input(1_050, ip, &seg).unwrap();
        }
        // SYN-ACK -> client at t = 1_100 (complete offloaded partial checksum for client input)
        for (ip, mut seg) in drain_tx(&mut server, 1_050) {
            if offload {
                seg[16] = 0;
                seg[17] = 0;
                let csum = wire::checksum(ip, &seg).unwrap();
                seg[16..18].copy_from_slice(&csum.to_be_bytes());
            }
            client.input(1_100, ip, &seg).unwrap();
        }
        // ACK -> server at t = 1_150 (gives server a 100 us initial handshake RTT)
        for (ip, seg) in drain_tx(&mut client, 1_100) {
            server.input(1_150, ip, &seg).unwrap();
        }
        let sid = server.accept(listener).unwrap();
        assert_eq!(server.state(sid).unwrap(), State::Established);
        assert_eq!(client.state(cid).unwrap(), State::Established);
        (client, server, cid, sid, 1_150)
    }

    fn establish_pair(
        timestamps: bool,
        offload: bool,
    ) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, Instant) {
        establish_pair_with_cfg(
            rpc_endpoint_config(timestamps, false),
            rpc_endpoint_config(timestamps, offload),
        )
    }

    fn server_key() -> RpcDemuxKey {
        RpcDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(CLIENT_IP.octets()),
            wire_ports: (u32::from(SERVER_PORT) << 16) | u32::from(CLIENT_PORT),
        }
    }

    fn client_to_server_ip() -> IpMetadata {
        IpMetadata {
            source: IpAddr::V4(CLIENT_IP),
            destination: IpAddr::V4(SERVER_IP),
        }
    }

    fn server_to_client_ip() -> IpMetadata {
        IpMetadata {
            source: IpAddr::V4(SERVER_IP),
            destination: IpAddr::V4(CLIENT_IP),
        }
    }

    /// Build a client -> server TCP segment with exact RFC checksum.
    #[allow(clippy::too_many_arguments)]
    fn build_client_segment(
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        ts: Option<(u32, u32)>,
        payload: &[u8],
    ) -> Vec<u8> {
        let header = Header {
            source_port: CLIENT_PORT,
            destination_port: SERVER_PORT,
            sequence: seq,
            acknowledgment: ack,
            flags,
            window,
            urgent_pointer: 0,
        };
        let mut opts_buf = [0u8; 40];
        let opt_len = wire::write_options(
            &Options {
                timestamps: ts,
                ..Options::default()
            },
            &mut opts_buf,
        );
        let mut out = vec![0u8; 20 + opt_len + payload.len()];
        let n = wire::encode(
            client_to_server_ip(),
            header,
            &opts_buf[..opt_len],
            payload,
            &mut out,
        )
        .unwrap();
        out.truncate(n);
        out
    }

    /// Complete a hardware-offloaded partial TCP checksum (where bytes 16..18
    /// hold the folded pseudo-header sum) so `wire::parse` can validate the
    /// complete wire segment emitted by `rpc_tx_reply`.
    fn finalize_partial_tcp_checksum(hdr: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut seg = Vec::with_capacity(hdr.len() + payload.len());
        seg.extend_from_slice(hdr);
        seg.extend_from_slice(payload);
        // Replace the partial seed with the completed ones' complement checksum
        // by summing the entire segment with the seed in place (exact HW behavior).
        let seed = u16::from_be_bytes([seg[16], seg[17]]);
        seg[16] = 0;
        seg[17] = 0;
        let expected_seed = {
            let mut sum = u32::from(u32::from(SERVER_IP) >> 16)
                + u32::from(u32::from(SERVER_IP) & 0xffff)
                + u32::from(u32::from(CLIENT_IP) >> 16)
                + u32::from(u32::from(CLIENT_IP) & 0xffff)
                + 6u32
                + seg.len() as u32;
            sum = (sum & 0xffff) + (sum >> 16);
            ((sum & 0xffff) + (sum >> 16)) as u16
        };
        assert_eq!(seed, expected_seed, "partial pseudo-header checksum seed mismatch");
        let full = wire::checksum(server_to_client_ip(), &seg).unwrap();
        seg[16..18].copy_from_slice(&full.to_be_bytes());
        seg
    }

    #[test]
    fn fast_path_round_trip_with_timestamps_and_10us_min_rtt() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();

        server.rpc_set_fast_egress(sid, 3, 1480);

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(hot0.neigh_id, 3);
        assert_eq!(hot0.mss, 1448); // 1480 - 20 TCP - 12 TS
        assert_eq!(hot0.hot_flags & RPC_FLAG_TIMESTAMPS, RPC_FLAG_TIMESTAMPS);
        assert_eq!(hot0.hot_flags & RPC_FLAG_TX_CSUM_OFFLOAD, RPC_FLAG_TX_CSUM_OFFLOAD);
        assert_eq!(server.rpc_demux_lookup(0, 0, key), Some(slot));
        assert_eq!(server.rpc_demux_lookup(slot + 1, 0, key), Some(slot));
        assert_eq!(server.rpc_connection_id(slot), Some(sid));
        // Exercise prefetch helpers for unmarked, marked, and out-of-bounds slots.
        server.rpc_prefetch_demux(key, 0, 0);
        server.rpc_prefetch_demux(key, 0, slot + 1);
        server.rpc_prefetch_demux(key, 0, 999);
        server.rpc_prefetch_hot(slot);
        server.rpc_prefetch_hot(999);
        // Unoccupied slots return None from `rpc_slot_hot`.
        assert!(server.rpc_slot_hot(slot + 1).is_none());

        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);

        // Turn 1: client sends 18-byte request; server replies with 24-byte reply at t = 10_000 us.
        let req1 = b"get key_0000000001";
        let pkt1 = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), req1);
        assert_eq!(
            server.rpc_rx_accept(slot, 10_000, key, &pkt1),
            RpcRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req1.len() as u16,
                retired_tx_slot: RPC_NONE_U16,
            }
        );
        c_seq = c_seq.wrapping_add(req1.len() as u32);
        let hot_after_rx1 = *server.rpc_slot_hot(slot).unwrap();
        assert_eq!(hot_after_rx1.rcv_nxt, c_seq);
        assert_eq!(hot_after_rx1.ts_recent, c_ts);
        assert_ne!(hot_after_rx1.hot_flags & RPC_FLAG_ACK_PENDING, 0);

        let reply1 = b"val_00000000000000000001";
        let mut hdr_out = [0u8; 32];
        assert_eq!(
            server.rpc_tx_reply(slot, 10_000, 10, reply1.len() as u16, 42, &mut hdr_out),
            RpcTxOutcome::Fast {
                tcp_header_len: 32,
                neigh_id: 3,
                ipv4_dst_be: u32::from_ne_bytes(SERVER_IP.octets()) ^ u32::from_ne_bytes(SERVER_IP.octets()) ^ u32::from_ne_bytes(CLIENT_IP.octets()),
                replaced_tx_slot: RPC_NONE_U16,
            }
        );
        // Validate exact wire TCP header, options, and partial checksum seed.
        let wire_seg = finalize_partial_tcp_checksum(&hdr_out[..32], reply1);
        let parsed = wire::parse(server_to_client_ip(), &wire_seg).unwrap();
        assert_eq!(parsed.header.source_port, SERVER_PORT);
        assert_eq!(parsed.header.destination_port, CLIENT_PORT);
        assert_eq!(parsed.header.sequence, c_ack);
        assert_eq!(parsed.header.acknowledgment, c_seq);
        assert_eq!(parsed.header.flags, ACK | PSH);
        assert_eq!(parsed.header.window, hot0.rcv_wnd_wire);
        let (ts_val, ts_ecr) = parsed.options.timestamps.unwrap();
        assert_eq!(ts_val, 10u32.wrapping_add(hot0.ts_offset));
        assert_eq!(ts_ecr, c_ts);
        assert_eq!(parsed.payload, reply1);

        c_ack = c_ack.wrapping_add(reply1.len() as u32);
        let hot_in_flight = *server.rpc_slot_hot(slot).unwrap();
        assert!(hot_in_flight.has_flight());
        assert_eq!(hot_in_flight.tx_slot, 42);
        assert_eq!(hot_in_flight.hot_flags & RPC_FLAG_ACK_PENDING, 0);

        // Turn 2 arrives exactly 10 us later -> retires tx_slot 42 & records exact 10 us min_rtt_us!
        c_ts = c_ts.wrapping_add(1);
        let req2 = b"get key_0000000002";
        let pkt2 = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, ts_val)), req2);
        assert_eq!(
            server.rpc_rx_accept(slot, 10_010, key, &pkt2),
            RpcRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req2.len() as u16,
                retired_tx_slot: 42,
            }
        );
        c_seq = c_seq.wrapping_add(req2.len() as u32);

        let hot_after_rx2 = *server.rpc_slot_hot(slot).unwrap();
        assert!(!hot_after_rx2.has_flight());
        assert_eq!(hot_after_rx2.tx_slot, RPC_NONE_U16);
        assert_eq!(hot_after_rx2.snd_una, c_ack);
        assert_eq!(hot_after_rx2.min_rtt_us, 10);
        assert_eq!(server.acknowledged(sid).unwrap(), reply1.len() as u64);

        // Sync to cold and verify exact wl1/wl2, 64-bit counters, and 10 us RACK min_rtt!
        let sync = server.rpc_invalidate_slot(slot).unwrap();
        assert_eq!(sync.wl1, c_seq);
        assert_eq!(sync.wl2, c_ack);
        assert_eq!(sync.min_rtt_us, 10);
        assert!(sync.ack_pending);
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.acknowledged(sid).unwrap(), reply1.len() as u64);

        let info = server.transport_info(sid).unwrap();
        assert_eq!(info.min_rtt_us, Some(10));
        // Second invalidate is idempotent (already cold).
        assert_eq!(server.rpc_invalidate_slot(slot), None);
    }

    #[test]
    fn fast_path_without_timestamps_emits_20b_header() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(false, true);
        let slot = sid.index() as u32;
        let key = server_key();

        server.rpc_set_fast_egress(sid, 1, 1480);
        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        assert!(hot0.fast_ok());
        assert_eq!(hot0.hot_flags & RPC_FLAG_TIMESTAMPS, 0);
        assert_eq!(hot0.mss, 1460); // 1480 - 20 TCP

        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let req = b"ping";
        let pkt = build_client_segment(hot0.rcv_nxt, hot0.snd_nxt, ACK | PSH, peer_wnd, None, req);
        assert_eq!(
            server.rpc_rx_accept(slot, 5_000, key, &pkt),
            RpcRxOutcome::FastData {
                slot,
                payload_offset: 20,
                payload_len: 4,
                retired_tx_slot: RPC_NONE_U16,
            }
        );

        let reply = b"pong!";
        let mut hdr_out = [0xAAu8; 32];
        assert_eq!(
            server.rpc_tx_reply(slot, 5_005, 5, reply.len() as u16, 9, &mut hdr_out),
            RpcTxOutcome::Fast {
                tcp_header_len: 20,
                neigh_id: 1,
                ipv4_dst_be: u32::from_ne_bytes(CLIENT_IP.octets()),
                replaced_tx_slot: RPC_NONE_U16,
            }
        );
        let wire_seg = finalize_partial_tcp_checksum(&hdr_out[..20], reply);
        let parsed = wire::parse(server_to_client_ip(), &wire_seg).unwrap();
        assert_eq!(parsed.options.timestamps, None);
        assert_eq!(parsed.header.flags, ACK | PSH);
        assert_eq!(parsed.payload, reply);
    }

    #[test]
    fn wl1_wl2_sync_rejects_stale_window_update_on_slow_path() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.rpc_set_fast_egress(sid, 2, 1480);

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let req = b"advance-seq-16by";
        let ts = hot0.ts_recent.wrapping_add(1);
        let pkt = build_client_segment(hot0.rcv_nxt, hot0.snd_nxt, ACK | PSH, peer_wnd, Some((ts, 0)), req);
        assert!(matches!(
            server.rpc_rx_accept(slot, 2_000, key, &pkt),
            RpcRxOutcome::FastData { .. }
        ));

        let sync = server.rpc_invalidate_slot(slot).unwrap();
        assert_eq!(sync.wl1, hot0.rcv_nxt.wrapping_add(req.len() as u32));
        assert_eq!(sync.wl2, hot0.snd_nxt);
        let orig_snd_wnd = server.slots[slot as usize]
            .as_ref()
            .unwrap()
            .connection
            .rpc_test_snd_wnd();

        // Feed a STALE segment (seq = old rcv_nxt < wl1) trying to shrink peer
        // window to 1: RFC 9293 §3.10.7.4 MUST ignore its window update!
        let stale = build_client_segment(
            hot0.rcv_nxt,
            sync.snd_una,
            ACK,
            1,
            Some((ts, 0)),
            &[],
        );
        server.input(2_100, client_to_server_ip(), &stale).unwrap();
        assert_eq!(
            server.slots[slot as usize]
                .as_ref()
                .unwrap()
                .connection
                .rpc_test_snd_wnd(),
            orig_snd_wnd,
            "stale segment bypassed wl1/wl2 window admission"
        );

        // A fresh segment at seq == wl1, ack == wl2 updates snd_wnd cleanly.
        let fresh = build_client_segment(
            sync.rcv_nxt,
            sync.snd_una,
            ACK,
            1234,
            Some((ts.wrapping_add(1), 0)),
            &[],
        );
        server.input(2_200, client_to_server_ip(), &fresh).unwrap();
        let peer_scale = (hot0.hot_flags & RPC_PEER_SCALE_MASK) >> RPC_PEER_SCALE_SHIFT;
        let scaling = (hot0.hot_flags & RPC_FLAG_SCALING) != 0;
        let shift = if scaling { peer_scale } else { 0 };
        assert_eq!(
            server.slots[slot as usize]
                .as_ref()
                .unwrap()
                .connection
                .rpc_test_snd_wnd(),
            1234u32 << shift
        );
    }

    #[test]
    fn four_gib_sequence_wrap_preserves_64bit_counters() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(false, true);
        let slot = sid.index() as u32;
        let idx = slot as usize;
        let key = server_key();
        server.rpc_set_fast_egress(sid, 4, 1480);

        // Position both hot & cold frontiers right before the 4 GiB wrap boundary.
        let near_wrap = 0xFFFF_FFF0u32;
        {
            let hot = &mut server.hot_rpc[idx];
            hot.rcv_nxt = near_wrap;
            hot.snd_una = near_wrap;
            hot.snd_nxt = near_wrap;
            let meta = &mut server.rpc_cold_meta[idx];
            meta.enter_rcv_nxt = near_wrap;
            meta.enter_snd_una = near_wrap;
        }
        let peer_wnd = (server.hot_rpc[idx].pred_flags & 0xffff) as u16;

        // RX 32 bytes: 0xFFFF_FFF0 -> 0x0000_0010 (wraps across 0!)
        let req1 = [b'R'; 32];
        let pkt1 = build_client_segment(near_wrap, near_wrap, ACK | PSH, peer_wnd, None, &req1);
        assert!(matches!(
            server.rpc_rx_accept(slot, 3_000, key, &pkt1),
            RpcRxOutcome::FastData { payload_len: 32, .. }
        ));
        assert_eq!(server.hot_rpc[idx].rcv_nxt, 0x0000_0010);
        assert_eq!(server.rpc_cold_meta[idx].rx_wrap_hi, 1u64 << 32);

        // TX 40 bytes: 0xFFFF_FFF0 -> 0x0000_0018 (wraps across 0!)
        let mut hdr = [0u8; 32];
        assert!(matches!(
            server.rpc_tx_reply(slot, 3_005, 3, 40, 11, &mut hdr),
            RpcTxOutcome::Fast { .. }
        ));
        assert_eq!(server.hot_rpc[idx].snd_nxt, 0x0000_0018);

        // Pure ACK retires the wrapped 40-byte reply.
        let ack_pkt = build_client_segment(0x0000_0010, 0x0000_0018, ACK, peer_wnd, None, &[]);
        assert_eq!(
            server.rpc_rx_accept(slot, 3_025, key, &ack_pkt),
            RpcRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: 11,
            }
        );
        assert_eq!(server.hot_rpc[idx].snd_una, 0x0000_0018);
        assert_eq!(server.rpc_cold_meta[idx].tx_wrap_hi, 1u64 << 32);
        assert_eq!(server.acknowledged(sid).unwrap(), 40);

        // Second turn post-wrap (16 B RX, 24 B TX + ACK).
        let req2 = [b'Q'; 16];
        let pkt2 = build_client_segment(0x0000_0010, 0x0000_0018, ACK | PSH, peer_wnd, None, &req2);
        assert!(matches!(
            server.rpc_rx_accept(slot, 3_030, key, &pkt2),
            RpcRxOutcome::FastData { payload_len: 16, .. }
        ));
        assert!(matches!(
            server.rpc_tx_reply(slot, 3_035, 3, 24, 12, &mut hdr),
            RpcTxOutcome::Fast { .. }
        ));
        let ack2 = build_client_segment(0x0000_0020, 0x0000_0030, ACK, peer_wnd, None, &[]);
        assert_eq!(
            server.rpc_rx_accept(slot, 3_050, key, &ack2),
            RpcRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: 12,
            }
        );

        let sync = server.rpc_invalidate_slot(slot).unwrap();
        assert_eq!(sync.rcv_nxt, 0x0000_0020);
        assert_eq!(sync.snd_una, 0x0000_0030);
        assert_eq!(server.acknowledged(sid).unwrap(), 64);
        let conn = &server.slots[idx].as_ref().unwrap().connection;
        assert_eq!(conn.acknowledged(), 64);
        assert_eq!(conn.rpc_test_receive_next(), Seq(0x0000_0020));
        assert_eq!(conn.rpc_test_received_counts(), (48, 48));
    }

    #[test]
    fn retire_evicted_slot_and_promote_timeout_retransmit_payload() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.rpc_set_fast_egress(sid, 5, 1480);

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let ts = hot0.ts_recent.wrapping_add(1);

        // Complete Round 1 on the fast path first so `hot.snd_una` advances
        // past cold `Connection::snd_nxt` before Round 2 is evicted (tests B6!).
        let req0 = b"round-1-req";
        let pkt0 = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK | PSH,
            peer_wnd,
            Some((ts, 0)),
            req0,
        );
        assert!(matches!(
            server.rpc_rx_accept(slot, 9_000, key, &pkt0),
            RpcRxOutcome::FastData { .. }
        ));
        let reply0 = b"round-1-reply";
        let mut hdr = [0u8; 32];
        assert!(matches!(
            server.rpc_tx_reply(slot, 9_010, 9, reply0.len() as u16, 76, &mut hdr),
            RpcTxOutcome::Fast { .. }
        ));

        // Round 2: retire Round 1 on fast path, then send Round 2 (64-byte payload)
        // and evict Round 2 while `HAS_FLIGHT` is set!
        let r2_rcv_start = hot0.rcv_nxt.wrapping_add(req0.len() as u32);
        let reply_seq = hot0.snd_nxt.wrapping_add(reply0.len() as u32);
        let req = b"req-payload";
        let pkt = build_client_segment(
            r2_rcv_start,
            reply_seq,
            ACK | PSH,
            peer_wnd,
            Some((ts.wrapping_add(1), 0)),
            req,
        );
        assert_eq!(
            server.rpc_rx_accept(slot, 10_000, key, &pkt),
            RpcRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req.len() as u16,
                retired_tx_slot: 76,
            }
        );

        let reply_payload = b"0123456789abcdef-fast-path-evicted-reply-payload-for-retransmit!";
        assert_eq!(reply_payload.len(), 64);
        assert!(matches!(
            server.rpc_tx_reply(slot, 10_000, 10, reply_payload.len() as u16, 77, &mut hdr),
            RpcTxOutcome::Fast { .. }
        ));
        assert!(server.rpc_slot_hot(slot).unwrap().has_flight());

        // Evict Round 2 unacked reply from RpcRetxRing into cold SendBuffer, then promote timeout.
        assert!(server.rpc_retire_evicted_slot(slot, reply_payload));
        let hot_evicted = *server.rpc_slot_hot(slot).unwrap();
        assert!(!hot_evicted.fast_ok());
        assert!(!hot_evicted.has_flight());
        assert_eq!(hot_evicted.tx_slot, RPC_NONE_U16);

        assert!(server.rpc_promote_timeout(slot, 15_000));
        let deadline = server.next_deadline().expect("loss/TLP timer must be armed");
        assert!(deadline >= 10_000);

        // Fire the timer past RTO (200 ms -> 300_000 us) and verify exact retransmission on wire!
        let fire_at = 300_000u64;
        server.on_timeout(fire_at, 16).unwrap();
        let retx_packets = drain_tx(&mut server, fire_at);
        assert!(
            !retx_packets.is_empty(),
            "expected retransmission/probe packet after promoted timeout"
        );
        let (_ip, raw) = &retx_packets[0];
        let seg = wire::parse_unchecked(server_to_client_ip(), raw).unwrap();
        assert_eq!(seg.header.sequence, reply_seq);
        assert_eq!(seg.payload, reply_payload);

        // Deliver peer cumulative ACK on the slow path -> retires the evicted flight.
        let rcv_next = r2_rcv_start.wrapping_add(req.len() as u32);
        let ack_end = reply_seq.wrapping_add(reply_payload.len() as u32);
        let total_acked_r2 = (reply0.len() + reply_payload.len()) as u64;
        let ack_pkt = build_client_segment(
            rcv_next,
            ack_end,
            ACK,
            peer_wnd,
            Some((ts.wrapping_add(10), 0)),
            &[],
        );
        server.input(fire_at + 100, client_to_server_ip(), &ack_pkt).unwrap();
        assert_eq!(server.acknowledged(sid).unwrap(), total_acked_r2);

        // If a TLP retransmitted probe fired (RFC 8985 §7.4.2), ntcp stays on
        // the slow path until an ACK past `tlp_end` resolves probe ambiguity.
        // One subsequent fresh slow-path turn clears it and re-arms RPC_FAST_OK.
        assert_eq!(server.write(sid, b"ok").unwrap(), 2);
        let post_tlp = drain_tx(&mut server, fire_at + 200);
        assert_eq!(post_tlp.len(), 1);
        let ack_post = build_client_segment(
            rcv_next,
            ack_end.wrapping_add(2),
            ACK,
            peer_wnd,
            Some((ts.wrapping_add(11), 0)),
            &[],
        );
        server.input(fire_at + 300, client_to_server_ip(), &ack_post).unwrap();
        assert_eq!(server.acknowledged(sid).unwrap(), total_acked_r2 + 2);
        assert!(
            server.rpc_slot_hot(slot).unwrap().fast_ok(),
            "connection should cleanly re-enter RPC_FAST_OK once slow recovery completes"
        );

        // Round 3: send another fast reply, evict on incoming FIN+ACK -> must
        // cleanly retire Round 3 flight and transition to CloseWait!
        let r3_seq = ack_end.wrapping_add(2);
        let reply3 = b"round-3-final";
        assert!(matches!(
            server.rpc_tx_reply(slot, (fire_at + 400) as u32, 300, reply3.len() as u16, 78, &mut hdr),
            RpcTxOutcome::Fast { .. }
        ));
        assert!(server.rpc_retire_evicted_slot(slot, reply3));
        let fin_ack = build_client_segment(
            rcv_next,
            r3_seq.wrapping_add(reply3.len() as u32),
            ACK | FIN,
            peer_wnd,
            Some((ts.wrapping_add(12), 0)),
            &[],
        );
        server.input(fire_at + 500, client_to_server_ip(), &fin_ack).unwrap();
        assert_eq!(server.state(sid).unwrap(), State::CloseWait);
        assert_eq!(
            server.acknowledged(sid).unwrap(),
            total_acked_r2 + 2 + reply3.len() as u64
        );
    }

    #[test]
    fn window_change_ooo_fin_paws_and_idle_restart_fallback_to_slow_path() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.rpc_set_fast_egress(sid, 6, 1480);

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let ts = hot0.ts_recent.wrapping_add(5);

        // 1. PAWS failure (TSval < ts_recent) -> SlowPath.
        let paws_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK | PSH,
            peer_wnd,
            Some((hot0.ts_recent.wrapping_sub(1), 0)),
            b"badts",
        );
        assert_eq!(server.rpc_rx_accept(slot, 2_000, key, &paws_pkt), RpcRxOutcome::SlowPath);

        // 2. Normal peer window jitter (>= mss, e.g. 64 -> 63 -> 128) MUST stay
        //    on the 1-CL fast path and update `pred_flags` + cold `snd_wnd` on sync.
        let peer_shift = (hot0.hot_flags >> RPC_PEER_SCALE_SHIFT) & 0xF;
        let min_fast_wnd = ((u32::from(hot0.mss) + (1u32 << peer_shift) - 1) >> peer_shift) as u16;
        let jitter_wnd = peer_wnd.saturating_sub(1).max(min_fast_wnd);
        let wnd_jitter_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            jitter_wnd,
            Some((ts, 0)),
            &[],
        );
        assert_eq!(
            server.rpc_rx_accept(slot, 2_005, key, &wnd_jitter_pkt),
            RpcRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: RPC_NONE_U16,
            }
        );
        let grown_wnd = jitter_wnd.saturating_add(64);
        let wnd_grow_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            grown_wnd,
            Some((ts.wrapping_add(1), 0)),
            &[],
        );
        assert_eq!(
            server.rpc_rx_accept(slot, 2_008, key, &wnd_grow_pkt),
            RpcRxOutcome::FastPureAck {
                slot,
                retired_tx_slot: RPC_NONE_U16,
            }
        );
        let hot_after_grow = *server.rpc_slot_hot(slot).unwrap();
        assert!(hot_after_grow.fast_ok());
        assert_eq!((hot_after_grow.pred_flags & 0xffff) as u16, grown_wnd);

        // 2b. Zero / sub-MSS window shrink -> SlowPath; cold input updates snd_wnd
        //     and leaves `fast_ok() == false` until window reopens >= mss.
        let zero_wnd_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            0,
            Some((ts.wrapping_add(2), 0)),
            &[],
        );
        assert_eq!(
            server.rpc_rx_accept(slot, 2_010, key, &zero_wnd_pkt),
            RpcRxOutcome::SlowPath
        );
        server.input(2_010, client_to_server_ip(), &zero_wnd_pkt).unwrap();
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        // Reopen peer window >= mss -> cleanly re-arms RPC_FAST_OK!
        let new_wnd = grown_wnd;
        let reopen_pkt = build_client_segment(
            hot0.rcv_nxt,
            hot0.snd_nxt,
            ACK,
            new_wnd,
            Some((ts.wrapping_add(3), 0)),
            &[],
        );
        server.input(2_015, client_to_server_ip(), &reopen_pkt).unwrap();
        let hot_rearmed = *server.rpc_slot_hot(slot).unwrap();
        assert!(hot_rearmed.fast_ok());
        assert_eq!((hot_rearmed.pred_flags & 0xffff) as u16, new_wnd);
        assert_eq!(
            server.slots[slot as usize]
                .as_ref()
                .unwrap()
                .connection
                .rpc_test_snd_wnd(),
            u32::from(new_wnd) << peer_shift
        );

        // 3. RFC 5681 idle-restart: idle >= RTO -> rpc_tx_reply returns SlowPath.
        let mut hdr = [0u8; 32];
        let idle_now = hot_rearmed
            .last_tx_us
            .wrapping_add(u32::from(hot_rearmed.rto_16us) * 16 + 16);
        assert_eq!(
            server.rpc_tx_reply(slot, idle_now, 500, 16, 1, &mut hdr),
            RpcTxOutcome::SlowPath
        );
        // Zero-length or >MSS reply -> SlowPath.
        assert_eq!(
            server.rpc_tx_reply(slot, 2_020, 2, 0, 1, &mut hdr),
            RpcTxOutcome::SlowPath
        );
        assert_eq!(
            server.rpc_tx_reply(slot, 2_020, 2, hot_rearmed.mss + 1, 1, &mut hdr),
            RpcTxOutcome::SlowPath
        );

        // 4. Back-to-back unacked data (ACK_DELAYED) -> 2nd packet returns SlowPath.
        let d1 = build_client_segment(
            hot_rearmed.rcv_nxt,
            hot_rearmed.snd_nxt,
            ACK | PSH,
            new_wnd,
            Some((ts.wrapping_add(4), 0)),
            b"first",
        );
        assert!(matches!(
            server.rpc_rx_accept(slot, 2_020, key, &d1),
            RpcRxOutcome::FastData { payload_len: 5, .. }
        ));
        let d2 = build_client_segment(
            hot_rearmed.rcv_nxt.wrapping_add(5),
            hot_rearmed.snd_nxt,
            ACK | PSH,
            new_wnd,
            Some((ts.wrapping_add(5), 0)),
            b"second",
        );
        assert_eq!(server.rpc_rx_accept(slot, 2_025, key, &d2), RpcRxOutcome::SlowPath);

        // 5. Out-of-order segment -> SlowPath; cold input queues OOO cleanly.
        let cur_rcv = server.rpc_slot_hot(slot).unwrap().rcv_nxt;
        let ooo = build_client_segment(
            cur_rcv.wrapping_add(100),
            hot_rearmed.snd_nxt,
            ACK | PSH,
            new_wnd,
            Some((ts.wrapping_add(6), 0)),
            b"ooo-data",
        );
        assert_eq!(server.rpc_rx_accept(slot, 2_030, key, &ooo), RpcRxOutcome::SlowPath);
        server.input(2_030, client_to_server_ip(), &ooo).unwrap();
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());

        // 6. FIN segment on a clean fast connection -> SlowPath; cold input enters CloseWait.
        let (_c2, mut s2, _cid2, sid2, _now2) = establish_pair(true, true);
        let slot2 = sid2.index() as u32;
        s2.rpc_set_fast_egress(sid2, 7, 1480);
        let h2 = *s2.rpc_slot_hot(slot2).unwrap();
        let w2 = (h2.pred_flags & 0xffff) as u16;
        let fin_pkt = build_client_segment(
            h2.rcv_nxt,
            h2.snd_nxt,
            ACK | FIN,
            w2,
            Some((h2.ts_recent.wrapping_add(1), 0)),
            &[],
        );
        assert_eq!(s2.rpc_rx_accept(slot2, 2_100, key, &fin_pkt), RpcRxOutcome::SlowPath);
        s2.input(2_100, client_to_server_ip(), &fin_pkt).unwrap();
        assert_eq!(s2.state(sid2).unwrap(), State::CloseWait);
        assert!(!s2.rpc_slot_hot(slot2).unwrap().fast_ok());
    }

    #[test]
    fn invalidate_fast_all_and_dscp_ttl_change_clear_egress() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;

        server.rpc_set_fast_egress(sid, 10, 1480);
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());

        server.rpc_invalidate_fast_all();
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.rpc_slot_hot(slot).unwrap().neigh_id, RPC_NONE_U16);

        // Re-arm and verify DSCP change drops cached egress.
        server.rpc_set_fast_egress(sid, 11, 1480);
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());
        server.set_dscp(sid, 46).unwrap();
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.rpc_slot_hot(slot).unwrap().neigh_id, RPC_NONE_U16);

        // Re-arm and verify hop_limit (TTL) change drops cached egress.
        server.rpc_set_fast_egress(sid, 12, 1480);
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());
        server.set_hop_limit(sid, 32).unwrap();
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(server.rpc_slot_hot(slot).unwrap().neigh_id, RPC_NONE_U16);
    }

    #[test]
    fn ping_pong_regraduation_after_slow_fallback_and_set_nagle() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();

        // 1. Arm egress, then call `set_nagle(sid, false)` (as `owner.rs` does
        //    right after `accept()`): connection must remain/re-arm `RPC_FAST_OK`.
        server.rpc_set_fast_egress(sid, 8, 1480);
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());
        server.set_nagle(sid, false).unwrap();
        assert!(
            server.rpc_slot_hot(slot).unwrap().fast_ok(),
            "set_nagle must re-arm RPC_FAST_OK on a clean connection"
        );

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);

        // 2. Simulate a slow-path ping-pong RPC request (e.g. arriving before
        //    `RPC_FAST_OK` is armed, or delivered via cold `input` + `read()`).
        let new_wnd = peer_wnd.saturating_sub(1).max(32);
        let req1 = b"slow-path-req-18by";
        let pkt1 = build_client_segment(c_seq, c_ack, ACK | PSH, new_wnd, Some((c_ts, 0)), req1);
        server.input(10_000, client_to_server_ip(), &pkt1).unwrap();
        c_seq = c_seq.wrapping_add(req1.len() as u32);
        // While unread request data sits in `receive`, connection stays cold.
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());

        // App drains the request via slow `read()` -> MUST immediately re-arm
        // `RPC_FAST_OK` with `RPC_FLAG_ACK_PENDING | RPC_FLAG_ACK_DELAYED`
        // (and NOT leave a standalone pure ACK queued in `output`)!
        let mut read_buf = [0u8; 64];
        let n = server.read(sid, &mut read_buf).unwrap();
        assert_eq!(&read_buf[..n], req1);
        let hot_rearmed = *server.rpc_slot_hot(slot).unwrap();
        assert!(
            hot_rearmed.fast_ok(),
            "ping-pong read() must immediately re-arm RPC_FAST_OK"
        );
        assert_ne!(hot_rearmed.hot_flags & RPC_FLAG_ACK_PENDING, 0);
        assert_ne!(hot_rearmed.hot_flags & RPC_FLAG_ACK_DELAYED, 0);
        assert_eq!((hot_rearmed.pred_flags & 0xffff) as u16, new_wnd);
        assert!(
            !server.has_pending_output(),
            "fast-armed delayed ACK must not trigger a slow pure-ACK poll before reply"
        );

        // App immediately replies on the 1-CL fast path -> piggybacks ACK and
        // clears `ACK_PENDING | ACK_DELAYED`!
        let reply1 = b"fast-reply-piggyback-ack";
        let mut hdr = [0u8; 32];
        assert_eq!(
            server.rpc_tx_reply(slot, 10_010, 10, reply1.len() as u16, 55, &mut hdr),
            RpcTxOutcome::Fast {
                tcp_header_len: 32,
                neigh_id: 8,
                ipv4_dst_be: u32::from_ne_bytes(CLIENT_IP.octets()),
                replaced_tx_slot: RPC_NONE_U16,
            }
        );
        let wire_seg = finalize_partial_tcp_checksum(&hdr[..32], reply1);
        let parsed = wire::parse(server_to_client_ip(), &wire_seg).unwrap();
        assert_eq!(parsed.header.acknowledgment, c_seq);
        assert_eq!(parsed.payload, reply1);
        c_ack = c_ack.wrapping_add(reply1.len() as u32);

        // Passing the old 40 ms delayed-ACK deadline via `on_timeout` must clear
        // the stale cold deadline WITHOUT kicking the slot off `RPC_FAST_OK` or
        // disturbing `HAS_FLIGHT`!
        server.on_timeout(60_000, 16).unwrap();
        let hot_after_timer = *server.rpc_slot_hot(slot).unwrap();
        assert!(hot_after_timer.fast_ok());
        assert!(hot_after_timer.has_flight());
        assert_eq!(hot_after_timer.tx_slot, 55);

        // Next request with 1-unit peer window jitter (e.g. 64 <-> 63) still
        // hits the 1-CL fast path and retires `tx_slot = 55`!
        c_ts = c_ts.wrapping_add(1);
        let jitter_wnd2 = new_wnd.saturating_add(1);
        let req2 = b"fast-path-req-next";
        let pkt2 = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            jitter_wnd2,
            Some((c_ts, 0)),
            req2,
        );
        assert_eq!(
            server.rpc_rx_accept(slot, 60_020, key, &pkt2),
            RpcRxOutcome::FastData {
                slot,
                payload_offset: 32,
                payload_len: req2.len() as u16,
                retired_tx_slot: 55,
            }
        );
        assert_eq!(
            (server.rpc_slot_hot(slot).unwrap().pred_flags & 0xffff) as u16,
            jitter_wnd2
        );
        c_seq = c_seq.wrapping_add(req2.len() as u32);

        // 3. Verify delayed-ACK safety timer: if a slow-re-armed request with
        //    `ACK_PENDING` is NOT replied to within `delayed_ack_us` (40 ms),
        //    `on_timeout` promotes to cold and emits the delayed pure ACK.
        let req3 = b"unreplied-req";
        let pkt3 = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            new_wnd,
            Some((c_ts.wrapping_add(1), 0)),
            req3,
        );
        // Back-to-back unacked data goes to slow path, then drain via read():
        assert_eq!(server.rpc_rx_accept(slot, 60_030, key, &pkt3), RpcRxOutcome::SlowPath);
        server.input(60_030, client_to_server_ip(), &pkt3).unwrap();
        c_seq = c_seq.wrapping_add(req3.len() as u32);
        // That 2nd segment triggered an immediate ACK; drain it cleanly first.
        let ack_pkts = drain_tx(&mut server, 60_030);
        assert_eq!(ack_pkts.len(), 1);
        let n3 = server.read(sid, &mut read_buf).unwrap();
        assert_eq!(&read_buf[..n3], req3);

        // Now deliver ONE slow-path request (window bump) + read() -> re-armed
        // with delayed ACK timer, and do NOT reply before 40 ms elapses.
        let wnd4 = new_wnd.saturating_add(1);
        let req4 = b"delayed-ack-only";
        let pkt4 = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            wnd4,
            Some((c_ts.wrapping_add(2), 0)),
            req4,
        );
        server.input(70_000, client_to_server_ip(), &pkt4).unwrap();
        c_seq = c_seq.wrapping_add(req4.len() as u32);
        let n4 = server.read(sid, &mut read_buf).unwrap();
        assert_eq!(&read_buf[..n4], req4);
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());
        assert_ne!(server.rpc_slot_hot(slot).unwrap().hot_flags & RPC_FLAG_ACK_PENDING, 0);

        server.on_timeout(120_000, 16).unwrap();
        let delayed_ack_pkts = drain_tx(&mut server, 120_000);
        assert_eq!(delayed_ack_pkts.len(), 1, "unreplied fast-armed request must fire delayed ACK");
        let ack_seg = wire::parse_unchecked(server_to_client_ip(), &delayed_ack_pkts[0].1).unwrap();
        assert_eq!(ack_seg.header.acknowledgment, c_seq);
        assert!(ack_seg.payload.is_empty());
    }

    #[test]
    fn promoted_flight_matches_ordinary_tlp_and_rto_deadlines_after_long_fast_run() {
        // Use peer_max_ack_delay_us = 40 ms (< rto_min_us = 200 ms) so TLP PTO
        // (~40 ms) and RTO (200 ms) are distinct and both verified to the tick.
        let mut s_cfg = rpc_endpoint_config(true, true);
        s_cfg.connection.peer_max_ack_delay_us = 40_000;
        let (_client, mut server, _cid, sid, _now) =
            establish_pair_with_cfg(rpc_endpoint_config(true, false), s_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        server.rpc_set_fast_egress(sid, 1, 1480);
        assert_eq!(server.rpc_default_min_pto_us(), 40_000);

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr = [0u8; 32];

        // Advance wall clock by 20 seconds across fast-path rounds so cold
        // `Connection::now` would be 20s stale if `rpc_sync_from_hot` failed to
        // advance it! (Step every 100ms < 200ms RTO, 200 us RTT.)
        let mut t = 2_000u64;
        for i in 0..200u32 {
            let req = b"ping";
            let pkt = build_client_segment(
                c_seq,
                c_ack,
                ACK | PSH,
                peer_wnd,
                Some((c_ts, 0)),
                req,
            );
            assert!(matches!(
                server.rpc_rx_accept(slot, t as u32, key, &pkt),
                RpcRxOutcome::FastData { .. }
            ));
            c_seq = c_seq.wrapping_add(req.len() as u32);
            c_ts = c_ts.wrapping_add(1);

            let reply = b"pong";
            assert!(matches!(
                server.rpc_tx_reply(slot, t as u32, (t / 1000) as u32, reply.len() as u16, (i % 64) as u16, &mut hdr),
                RpcTxOutcome::Fast { .. }
            ));
            c_ack = c_ack.wrapping_add(reply.len() as u32);

            // Ack reply 200 us later via pure ACK so RTT converges to 200 us.
            t += 200;
            let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                server.rpc_rx_accept(slot, t as u32, key, &ack),
                RpcRxOutcome::FastPureAck { .. }
            ));
            c_ts = c_ts.wrapping_add(1);
            t += 99_800;
        }
        assert!(t > 20_000_000);

        // Send a reply at `t_tx` (~20 s), advance Endpoint clock to `t_tx + 1 ms`,
        // and evict the flight via `rpc_retire_evicted_slot` WITHOUT calling
        // `rpc_promote_timeout` (exact RpcRetxRing eviction scenario!).
        let t_tx = t;
        let reply = b"evicted-after-20s-fast-run";
        assert!(matches!(
            server.rpc_tx_reply(slot, t_tx as u32, (t_tx / 1000) as u32, reply.len() as u16, 7, &mut hdr),
            RpcTxOutcome::Fast { .. }
        ));
        let expected_pto = u64::from(server.rpc_effective_pto_us(slot));
        assert!(
            expected_pto >= 40_000 && expected_pto <= 41_000,
            "expected single-flight PTO ~40.4ms, got {expected_pto} us"
        );

        server.on_timeout(t_tx + 1_000, 16).unwrap();
        assert!(server.rpc_retire_evicted_slot(slot, reply));

        let (tlp_dl, rto_dl) = server.slots[slot as usize]
            .as_ref()
            .unwrap()
            .connection
            .rpc_test_loss_deadlines();
        assert_eq!(
            tlp_dl,
            Some(t_tx + expected_pto),
            "TLP deadline must anchor to last_tx_instant + PTO, not stale pre-graduation now"
        );
        assert_eq!(rto_dl, Some(t_tx + 200_000));

        // Advancing 5 ms later must emit ZERO spurious TLP probes or RTO timeouts!
        server.on_timeout(t_tx + 5_000, 16).unwrap();
        assert!(drain_tx(&mut server, t_tx + 5_000).is_empty());
        assert_eq!(server.loss_counters().loss_probes, 0);
        assert_eq!(server.loss_counters().timeouts, 0);

        // Calling `rpc_promote_timeout` must NOT push the anchored TLP deadline forward.
        assert!(server.rpc_promote_timeout(slot, t_tx + 5_000));
        let (tlp_after_promote, rto_after_promote) = server.slots[slot as usize]
            .as_ref()
            .unwrap()
            .connection
            .rpc_test_loss_deadlines();
        assert_eq!(tlp_after_promote, tlp_dl);
        assert_eq!(rto_after_promote, rto_dl);

        // At exact `t_tx + expected_pto`, real TLP fires once (retransmitting `reply`).
        let t_tlp = t_tx + expected_pto;
        server.on_timeout(t_tlp, 16).unwrap();
        let tlp_pkts = drain_tx(&mut server, t_tlp);
        assert_eq!(tlp_pkts.len(), 1);
        assert_eq!(server.loss_counters().loss_probes, 1);
        assert_eq!(server.loss_counters().timeouts, 0);

        // Deliver cumulative ACK + 2-byte post-TLP fresh turn -> cleanly re-graduates.
        c_ack = c_ack.wrapping_add(reply.len() as u32);
        let ack_pkt = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        server.input(t_tlp + 200, client_to_server_ip(), &ack_pkt).unwrap();
        server.write(sid, b"ok").unwrap();
        let post = drain_tx(&mut server, t_tlp + 300);
        assert_eq!(post.len(), 1);
        c_ack = c_ack.wrapping_add(2);
        let ack_post =
            build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts.wrapping_add(1), 0)), &[]);
        server.input(t_tlp + 500, client_to_server_ip(), &ack_post).unwrap();
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());
    }

    #[test]
    fn adaptive_ack_quick_budget_gates_graduation_until_exhausted() {
        let mut s_cfg = rpc_endpoint_config(true, true);
        s_cfg.connection.adaptive_ack = true;
        s_cfg.connection.delayed_ack_us = 40_000;
        let (mut client, mut server, cid, sid, mut now) =
            establish_pair_with_cfg(rpc_endpoint_config(true, false), s_cfg);
        let slot = sid.index() as u32;

        // With `adaptive_ack = true`, the connection must NOT graduate before
        // initializing and exhausting its initial `ack_quick` budget.
        server.rpc_set_fast_egress(sid, 2, 1480);
        assert!(
            !server.rpc_slot_hot(slot).unwrap().fast_ok(),
            "adaptive_ack connection must stay off fast path until ack_quick drains to 0"
        );

        // Run interactive ping-pong turns through client <-> server until `ack_quick == 0`.
        let mut buf = [0u8; 64];
        let mut saw_quick_ack = false;
        for round in 0..24u32 {
            assert_eq!(client.write(cid, b"req").unwrap(), 3);
            now += 100;
            for (ip, pkt) in drain_tx(&mut client, now) {
                server.input(now, ip, &pkt).unwrap();
            }
            let quick = server.slots[slot as usize]
                .as_ref()
                .unwrap()
                .connection
                .rpc_test_ack_quick();
            if round == 0 {
                assert!(quick > 0, "first segment must initialize ack_quick budget");
                saw_quick_ack = true;
            }
            if quick > 0 {
                assert!(
                    !server.rpc_slot_hot(slot).unwrap().fast_ok(),
                    "must not graduate while ack_quick == {quick} > 0"
                );
            }
            // Drain any immediate quick-ACK before reading/replying.
            for (ip, mut seg) in drain_tx(&mut server, now) {
                seg[16] = 0;
                seg[17] = 0;
                let full = wire::checksum(ip, &seg).unwrap();
                seg[16..18].copy_from_slice(&full.to_be_bytes());
                client.input(now, ip, &seg).unwrap();
            }
            assert_eq!(server.read(sid, &mut buf).unwrap(), 3);
            if server.rpc_slot_hot(slot).unwrap().fast_ok() {
                assert_eq!(
                    server.slots[slot as usize]
                        .as_ref()
                        .unwrap()
                        .connection
                        .rpc_test_ack_quick(),
                    0
                );
                break;
            }
            assert_eq!(server.write(sid, b"rsp").unwrap(), 3);
            now += 100;
            for (ip, mut seg) in drain_tx(&mut server, now) {
                seg[16] = 0;
                seg[17] = 0;
                let full = wire::checksum(ip, &seg).unwrap();
                seg[16..18].copy_from_slice(&full.to_be_bytes());
                client.input(now, ip, &seg).unwrap();
            }
            assert_eq!(client.read(cid, &mut buf).unwrap(), 3);
            now += 100;
            for (ip, pkt) in drain_tx(&mut client, now) {
                server.input(now, ip, &pkt).unwrap();
            }
        }
        assert!(saw_quick_ack);
        assert!(
            server.rpc_slot_hot(slot).unwrap().fast_ok(),
            "connection must automatically graduate once ack_quick reaches 0"
        );
    }

    #[test]
    fn min_rtt_sliding_window_ages_out_across_long_fast_path_run() {
        let mut s_cfg = rpc_endpoint_config(true, true);
        s_cfg.connection.rto_min_us = 1_000_000;
        let (_client, mut server, _cid, sid, _now) =
            establish_pair_with_cfg(rpc_endpoint_config(true, false), s_cfg);
        let slot = sid.index() as u32;
        let key = server_key();
        server.rpc_set_fast_egress(sid, 1, 1480);

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut hdr = [0u8; 32];

        // Phase 1 (t = 1s): observe a fast 20 us RTT on the fast path.
        let mut t = 1_000_000u64;
        let pkt = build_client_segment(c_seq, c_ack, ACK | PSH, peer_wnd, Some((c_ts, 0)), b"a");
        assert!(matches!(
            server.rpc_rx_accept(slot, t as u32, key, &pkt),
            RpcRxOutcome::FastData { .. }
        ));
        c_seq = c_seq.wrapping_add(1);
        c_ts = c_ts.wrapping_add(1);
        assert!(matches!(
            server.rpc_tx_reply(slot, t as u32, (t / 1000) as u32, 1, 1, &mut hdr),
            RpcTxOutcome::Fast { .. }
        ));
        c_ack = c_ack.wrapping_add(1);
        t += 20;
        let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        assert!(matches!(
            server.rpc_rx_accept(slot, t as u32, key, &ack),
            RpcRxOutcome::FastPureAck { .. }
        ));
        c_ts = c_ts.wrapping_add(1);
        assert_eq!(server.rpc_slot_hot(slot).unwrap().min_rtt_us, 20);

        // Phase 2: path migrates to 500 us RTT and stays on the fast path for
        // 450 seconds (> 300s..400s RACK sliding window). Step by 0.5s (< 1s RTO).
        for step in 0..900u32 {
            t += 500_000;
            let req = build_client_segment(
                c_seq,
                c_ack,
                ACK | PSH,
                peer_wnd,
                Some((c_ts, 0)),
                b"m",
            );
            assert!(matches!(
                server.rpc_rx_accept(slot, t as u32, key, &req),
                RpcRxOutcome::FastData { .. }
            ));
            c_seq = c_seq.wrapping_add(1);
            c_ts = c_ts.wrapping_add(1);
            assert!(matches!(
                server.rpc_tx_reply(slot, t as u32, (t / 1000) as u32, 1, (step % 64) as u16, &mut hdr),
                RpcTxOutcome::Fast { .. }
            ));
            c_ack = c_ack.wrapping_add(1);
            t += 500;
            let ack = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
            assert!(matches!(
                server.rpc_rx_accept(slot, t as u32, key, &ack),
                RpcRxOutcome::FastPureAck { .. }
            ));
            c_ts = c_ts.wrapping_add(1);
        }

        // Sync to cold and verify the ancient 20 us minimum expired cleanly!
        server.on_timeout(t, 16).unwrap();
        server.rpc_invalidate_slot(slot).unwrap();
        assert_eq!(
            server.transport_info(sid).unwrap().min_rtt_us,
            Some(500),
            "20 us min_rtt must expire from Rack's 300s sliding window across long fast runs"
        );
    }

    #[test]
    fn memory_pressure_invalidates_fast_path_and_blocks_rearm_until_cleared() {
        let mut s_cfg = rpc_endpoint_config(true, true);
        s_cfg.max_buffer_bytes = 64 * 1024;
        s_cfg.buffer_pressure_bytes = Some(16 * 1024);
        s_cfg.buffer_low_bytes = Some(8 * 1024);
        let c_cfg = rpc_endpoint_config(true, false);

        let mut server =
            Endpoint::for_local_address(s_cfg, [0x51; 32], 1_000, IpAddr::V4(SERVER_IP)).unwrap();
        let mut client =
            Endpoint::for_local_address(c_cfg, [0x52; 32], 1_000, IpAddr::V4(CLIENT_IP)).unwrap();
        let listener = server
            .listen(SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT), 4)
            .unwrap();

        let mut now = 1_000u64;
        let establish_one = |client: &mut Endpoint, server: &mut Endpoint, cport: u16, now: &mut u64| {
            let cid = client
                .connect(
                    *now,
                    SocketAddr::new(IpAddr::V4(CLIENT_IP), cport),
                    SocketAddr::new(IpAddr::V4(SERVER_IP), SERVER_PORT),
                )
                .unwrap();
            let mut sid = None;
            for _ in 0..8 {
                for (ip, pkt) in drain_tx(client, *now) {
                    server.input(*now, ip, &pkt).unwrap();
                }
                if sid.is_none() {
                    sid = server.accept(listener).ok();
                }
                *now += 100;
                for (ip, mut seg) in drain_tx(server, *now) {
                    seg[16] = 0;
                    seg[17] = 0;
                    let full = wire::checksum(ip, &seg).unwrap();
                    seg[16..18].copy_from_slice(&full.to_be_bytes());
                    client.input(*now, ip, &seg).unwrap();
                }
                *now += 100;
                if sid.is_some()
                    && server.state(sid.unwrap()).unwrap() == State::Established
                    && client.state(cid).unwrap() == State::Established
                {
                    break;
                }
            }
            (cid, sid.unwrap())
        };

        let (_cid_a, sid_a) = establish_one(&mut client, &mut server, CLIENT_PORT, &mut now);
        let (cid_b, sid_b) = establish_one(&mut client, &mut server, CLIENT_PORT + 1, &mut now);
        let slot_a = sid_a.index() as u32;

        // Graduate connection A onto RPC_FAST_OK while outside memory pressure.
        server.rpc_set_fast_egress(sid_a, 1, 1480);
        assert!(server.rpc_slot_hot(slot_a).unwrap().fast_ok());
        assert!(!server.memory_pressure());

        // Write 24 KiB on connection B to push the endpoint over its 16 KiB
        // memory-pressure threshold.
        let big = vec![0x5a; 24 * 1024];
        assert_eq!(server.write(sid_b, &big).unwrap(), big.len());
        assert!(server.memory_pressure());
        assert!(
            !server.rpc_slot_hot(slot_a).unwrap().fast_ok(),
            "entering memory pressure must immediately evict active fast-path slots"
        );

        // Attempting to re-arm while still under memory pressure must be rejected.
        server.rpc_set_fast_egress(sid_a, 1, 1480);
        assert!(!server.rpc_slot_hot(slot_a).unwrap().fast_ok());

        // Drain & acknowledge connection B so buffer usage drops below low watermark.
        now += 100;
        let mut read_buf = vec![0u8; 32 * 1024];
        for _ in 0..8 {
            for (ip, mut seg) in drain_tx(&mut server, now) {
                seg[16] = 0;
                seg[17] = 0;
                let full = wire::checksum(ip, &seg).unwrap();
                seg[16..18].copy_from_slice(&full.to_be_bytes());
                client.input(now, ip, &seg).unwrap();
            }
            let _ = client.read(cid_b, &mut read_buf);
            now += 100;
            for (ip, pkt) in drain_tx(&mut client, now) {
                server.input(now, ip, &pkt).unwrap();
            }
            if !server.memory_pressure() {
                break;
            }
        }
        assert!(!server.memory_pressure());
        server.rpc_set_fast_egress(sid_a, 1, 1480);
        assert!(
            server.rpc_slot_hot(slot_a).unwrap().fast_ok(),
            "connection must cleanly re-graduate once memory pressure clears"
        );
    }

    #[test]
    fn fast_path_ooo_dsack_window_shrink_and_large_write_handoff() {
        let (_client, mut server, _cid, sid, _now) = establish_pair(true, true);
        let slot = sid.index() as u32;
        let key = server_key();
        server.rpc_set_fast_egress(sid, 4, 1480);

        let hot0 = *server.rpc_slot_hot(slot).unwrap();
        let peer_wnd = (hot0.pred_flags & 0xffff) as u16;
        let mut c_seq = hot0.rcv_nxt;
        let mut c_ack = hot0.snd_nxt;
        let mut c_ts = hot0.ts_recent.wrapping_add(1);
        let mut read_buf = [0u8; 64];

        // 1. Out-of-order segment (`seq = c_seq + 4`) -> SlowPath -> SACK -> gap fill -> re-arm.
        let ooo = build_client_segment(
            c_seq.wrapping_add(4),
            c_ack,
            ACK | PSH,
            peer_wnd,
            Some((c_ts, 0)),
            b"TAIL",
        );
        assert_eq!(server.rpc_rx_accept(slot, 10_000, key, &ooo), RpcRxOutcome::SlowPath);
        server.input(10_000, client_to_server_ip(), &ooo).unwrap();
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        assert_eq!(drain_tx(&mut server, 10_000).len(), 1); // SACK dup-ACK

        let gap = build_client_segment(
            c_seq,
            c_ack,
            ACK | PSH,
            peer_wnd,
            Some((c_ts.wrapping_add(1), 0)),
            b"HEAD",
        );
        server.input(10_100, client_to_server_ip(), &gap).unwrap();
        let _ = drain_tx(&mut server, 10_100);
        assert_eq!(server.read(sid, &mut read_buf).unwrap(), 8);
        assert_eq!(&read_buf[..8], b"HEADTAIL");
        c_seq = c_seq.wrapping_add(8);
        c_ts = c_ts.wrapping_add(2);
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());

        // 2. Duplicate segment (old `seq = c_seq - 8`) -> SlowPath -> DSACK -> still re-arms.
        let dup = build_client_segment(
            c_seq.wrapping_sub(8),
            c_ack,
            ACK | PSH,
            peer_wnd,
            Some((c_ts, 0)),
            b"HEAD",
        );
        assert_eq!(server.rpc_rx_accept(slot, 10_200, key, &dup), RpcRxOutcome::SlowPath);
        server.input(10_200, client_to_server_ip(), &dup).unwrap();
        let dsack_pkts = drain_tx(&mut server, 10_200);
        assert_eq!(dsack_pkts.len(), 1);
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());

        // 3. Peer window shrink to 0 -> SlowPath -> reopen -> re-arms.
        c_ts = c_ts.wrapping_add(1);
        let zwin = build_client_segment(c_seq, c_ack, ACK, 0, Some((c_ts, 0)), &[]);
        assert_eq!(server.rpc_rx_accept(slot, 10_300, key, &zwin), RpcRxOutcome::SlowPath);
        server.input(10_300, client_to_server_ip(), &zwin).unwrap();
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        c_ts = c_ts.wrapping_add(1);
        let open = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        server.input(10_400, client_to_server_ip(), &open).unwrap();
        assert!(server.rpc_slot_hot(slot).unwrap().fast_ok());

        // 4. Large >MSS write (4096 B) -> `rpc_tx_reply` rejects -> cold segmentation -> ACK -> re-arms!
        let mut hdr = [0u8; 32];
        assert_eq!(
            server.rpc_tx_reply(slot, 10_500, 10, 4096, 1, &mut hdr),
            RpcTxOutcome::SlowPath
        );
        let large = vec![0x42; 4096];
        assert_eq!(server.write(sid, &large).unwrap(), 4096);
        assert!(!server.rpc_slot_hot(slot).unwrap().fast_ok());
        let segs = drain_tx(&mut server, 10_500);
        assert_eq!(segs.len(), 3, "4096 B with 1448 B MSS must emit 3 segments");
        c_ack = c_ack.wrapping_add(4096);
        c_ts = c_ts.wrapping_add(1);
        let ack_large = build_client_segment(c_seq, c_ack, ACK, peer_wnd, Some((c_ts, 0)), &[]);
        server.input(10_600, client_to_server_ip(), &ack_large).unwrap();
        assert!(
            server.rpc_slot_hot(slot).unwrap().fast_ok(),
            "connection must re-graduate after >MSS slow write is acknowledged"
        );
    }
}
