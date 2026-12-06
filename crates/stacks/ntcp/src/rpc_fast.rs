//! Frozen contract for the 1-cache-line (64 B) single-small-packet RPC fast path.
//!
//! All fields in [`HotRpcConn`] are plain primitives (`neigh_id` and `tx_slot` are
//! opaque tokens owned by `ntcp-host` and `ntcp-native` respectively), preserving
//! `#![no_std]` and the strict crate DAG (`ntcp` -> `ntcp-host` -> `ntcp-native`).

use crate::{ConnectionId, Endpoint, Instant};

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
    #[inline]
    pub const fn fast_ok(&self) -> bool {
        (self.hot_flags & RPC_FAST_OK) != 0
    }

    #[inline]
    pub const fn has_flight(&self) -> bool {
        (self.hot_flags & RPC_FLAG_HAS_FLIGHT) != 0
    }

    #[inline]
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
    #[inline]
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
            min_pto_us: 2_000,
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

/// Frozen cross-crate `Endpoint` hooks for the Tier A/B RPC fast path.
///
/// Default contract stubs are pure no-ops / `SlowPath` so existing behavior is
/// completely unchanged until `impl-tcp` wires the fast-path slab and transitions.
impl Endpoint {
    /// Look up an established RPC connection slot by NIC `fdir_mark` (1-based,
    /// `0` = unmarked) or `rss_hash` + `key`.
    #[inline]
    pub fn rpc_demux_lookup(&self, _fdir_mark: u32, _rss_hash: u32, _key: RpcDemuxKey) -> Option<u32> {
        None
    }

    /// Attempt the 1-CL single-branch established RX fast path.
    #[inline]
    pub fn rpc_rx_accept(
        &mut self,
        _slot: u32,
        _burst_now_us: u32,
        _key: RpcDemuxKey,
        _tcp_bytes: &[u8],
    ) -> RpcRxOutcome {
        RpcRxOutcome::SlowPath
    }

    /// Attempt the 1-CL single-segment TX reply fast path, writing 20 or 32
    /// bytes of TCP header into `tcp_hdr_out`.
    #[inline]
    pub fn rpc_tx_reply(
        &mut self,
        _slot: u32,
        _burst_now_us: u32,
        _burst_ts_tick: u32,
        _reply_len: u16,
        _new_tx_slot: u16,
        _tcp_hdr_out: &mut [u8; 32],
    ) -> RpcTxOutcome {
        RpcTxOutcome::SlowPath
    }

    /// Install a validated `ntcp-host` `EgressPrefix` index and path TCP budget
    /// on a live connection, allowing it to enter `RPC_FAST_OK`.
    #[inline]
    pub fn rpc_set_fast_egress(
        &mut self,
        _id: ConnectionId,
        _neigh_id: u16,
        _path_mtu_payload: u16,
    ) {
    }

    /// Invalidate `RPC_FAST_OK` on every connection (called by `ntcp-host` on
    /// route, PMTU, or address-policy changes).
    #[inline]
    pub fn rpc_invalidate_fast_all(&mut self) {}

    /// Synchronize one connection's `HotRpcConn` state back to cold `Connection`
    /// and clear `RPC_FAST_OK`.
    #[inline]
    pub fn rpc_invalidate_slot(&mut self, _slot: u32) -> Option<RpcSlowSync> {
        None
    }

    /// Map a fast-path slot index back to its live `ConnectionId`.
    #[inline]
    pub fn rpc_connection_id(&self, _slot: u32) -> Option<ConnectionId> {
        None
    }

    /// Read-only view of one connection's 1-CL fast-path record (e.g. for the
    /// O(1) FIFO oldest-slot timeout check).
    #[inline]
    pub fn rpc_slot_hot(&self, _slot: u32) -> Option<&HotRpcConn> {
        None
    }

    /// Promote a lingering in-flight RPC connection from the O(1) FIFO ring
    /// into the general loss timer (`wheel.rs`) and cold recovery path.
    #[inline]
    pub fn rpc_promote_timeout(&mut self, _slot: u32, _now: Instant) -> bool {
        false
    }

    /// Lazily evict an unacked reply out of a wrapping `RpcRetxRing` / direct
    /// TX SQ into cold `SendBuffer` storage and clear `RPC_FAST_OK`.
    #[inline]
    pub fn rpc_retire_evicted_slot(&mut self, _slot: u32, _unacked_payload: &[u8]) -> bool {
        false
    }
}
