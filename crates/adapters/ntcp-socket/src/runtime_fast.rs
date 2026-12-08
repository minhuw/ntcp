// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! Transparent always-on RPC fast path for `ntcp-socket`.
//!
//! Covers both `PacketLayer::Ethernet` (`AfPacket` `recvmmsg`/`sendmmsg` burst
//! and scalar Ethernet) and `PacketLayer::Ip` (`Tun` and `PacketBackend`).
//! All rings and per-slot tables are lazily allocated on first IPv4 fast-path
//! graduation (zero heap allocation when disabled, IPv6, or unused).

use super::*;
use ntcp::{
    HotFastPathConn, FAST_PATH_FLAG_ACK_PENDING, FAST_PATH_FLAG_TIMESTAMPS, FAST_PATH_NONE_U16, FastPathDemuxKey,
    FastPathExtractedFlight, FastPathPipeRxOutcome,
};
use ntcp_host::{
    EgressPrefix, FAST_PATH_ETH_IPV4_LEN, FAST_PATH_IPV4_LEN, emit_tx_eth_ipv4_34b_with_csum,
    emit_tx_ipv4_20b_with_csum, validate_rx_eth_ipv4_tcp_sw_l4, validate_rx_ipv4_tcp,
};
use ntcp_io::{FastPathTxFlags, RxBurstSlot, RxFrame, TransmitError, TxOutcome};
use ntcp_fast_path::{
    ConnTxFifo, HandoffOutcome, HandoffTracker, LazyFastPathDelayedAckRing, LazyFastPathRetxRing,
    PendingFastRx, PendingIcmpPtb, FAST_PATH_RETX_SLOT_BYTES, FastPathClockCache, FastPathDelayedAckRing,
    complete_tcp_checksum_from_pseudo, copy_small_slice, sync_core_slot_to_cold, ticks_from_us,
};

const FAST_RX_BURST_CAP: usize = 32;
const FAST_REGRADUATE_MAX_FLIGHTS: usize = 64;
const FAST_REGRADUATE_MAX_BYTES: usize = FAST_REGRADUATE_MAX_FLIGHTS * FAST_PATH_RETX_SLOT_BYTES;
const FAST_SMALL_IO_RESET_BYTES: usize = 256;
const FAST_BULK_STRIKE_LIMIT: u8 = 2;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct SocketFastStats {
    pub graduations: u64,
    pub regraduations_with_flights: u64,
    pub fast_rx_data: u64,
    pub fast_rx_acks: u64,
    pub fast_tx_replies: u64,
    pub fast_tx_pure_acks: u64,
    pub fast_tx_rejected: u64,
    pub fast_handoffs: u64,
    pub fast_pto_promotions: u64,
    pub fast_delack_flushes: u64,
}

pub(super) struct SocketFastState {
    max_connections: usize,
    initialized: bool,
    retx_ring: LazyFastPathRetxRing,
    delack_ring: LazyFastPathDelayedAckRing,
    conn_tx_fifo: Vec<ConnTxFifo>,
    pending_rx: Vec<PendingFastRx>,
    conn_delack_slot: Vec<u16>,
    handoff: HandoffTracker,
    deferred_close: Vec<ConnectionId>,
    clock_cache: FastPathClockCache,
    burst_slots: Vec<RxBurstSlot>,
    grad_payload_scratch: Vec<u8>,
    pub(super) last_now: u64,
    pub(super) in_run_loop: bool,
    pub(super) tx_staged_since_flush: bool,
    pub(super) stats: SocketFastStats,
}

impl SocketFastState {
    pub(super) fn new(max_connections: usize) -> Self {
        Self {
            max_connections,
            initialized: false,
            retx_ring: LazyFastPathRetxRing::for_connections(max_connections),
            delack_ring: LazyFastPathDelayedAckRing::for_connections(max_connections),
            conn_tx_fifo: Vec::new(),
            pending_rx: Vec::new(),
            conn_delack_slot: Vec::new(),
            handoff: HandoffTracker::default(),
            deferred_close: Vec::new(),
            clock_cache: FastPathClockCache::new(),
            burst_slots: Vec::new(),
            grad_payload_scratch: Vec::new(),
            last_now: 0,
            in_run_loop: false,
            tx_staged_since_flush: false,
            stats: SocketFastStats::default(),
        }
    }

    #[inline(always)]
    pub(super) fn is_initialized(&self) -> bool {
        self.initialized
    }

    #[inline(always)]
    pub(super) fn is_handoff_pending(&self, core_slot: u32) -> bool {
        self.initialized && self.handoff.is_pending(core_slot)
    }

    #[inline(always)]
    pub(super) fn is_deferred_close(&self, cid: ConnectionId) -> bool {
        !self.deferred_close.is_empty() && self.deferred_close.contains(&cid)
    }

    #[inline]
    pub(super) fn has_live_state(&self) -> bool {
        self.initialized
            && (self.retx_ring.live_count() != 0
                || self.delack_ring.live_count() != 0
                || !self.handoff.is_empty()
                || !self.deferred_close.is_empty()
                || self.pending_rx.iter().any(|p| !p.is_empty()))
    }

    #[inline]
    pub(super) fn has_slot_state(&self, endpoint: &Endpoint, core_slot: u32) -> bool {
        if !self.initialized {
            return false;
        }
        let idx = core_slot as usize;
        endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok() || h.has_flight())
            || self.conn_tx_fifo.get(idx).is_some_and(|f| !f.is_empty())
            || self.pending_rx.get(idx).is_some_and(|p| !p.is_empty())
            || self
                .conn_delack_slot
                .get(idx)
                .is_some_and(|&slot| slot != FAST_PATH_NONE_U16)
            || self.handoff.is_pending(core_slot)
    }

    #[inline(always)]
    pub(super) fn pending_rx_bytes(&self, core_slot: u32) -> usize {
        if !self.initialized {
            return 0;
        }
        self.pending_rx
            .get(core_slot as usize)
            .map_or(0, PendingFastRx::bytes)
    }

    #[cold]
    #[inline(never)]
    fn ensure_tables(&mut self) -> bool {
        if self.initialized {
            return true;
        }
        let n = self.max_connections;
        let mut conn_tx_fifo = Vec::new();
        if conn_tx_fifo.try_reserve_exact(n).is_err() {
            return false;
        }
        conn_tx_fifo.resize(n, ConnTxFifo::default());

        let mut pending_rx = Vec::new();
        if pending_rx.try_reserve_exact(n).is_err() {
            return false;
        }
        pending_rx.resize_with(n, PendingFastRx::new);

        let mut conn_delack_slot = Vec::new();
        if conn_delack_slot.try_reserve_exact(n).is_err() {
            return false;
        }
        conn_delack_slot.resize(n, FAST_PATH_NONE_U16);

        let Ok(handoff) = HandoffTracker::try_new(n) else {
            return false;
        };

        self.conn_tx_fifo = conn_tx_fifo;
        self.pending_rx = pending_rx;
        self.conn_delack_slot = conn_delack_slot;
        self.handoff = handoff;
        self.initialized = true;
        true
    }

    #[inline]
    pub(super) fn clear_slot(&mut self, core_slot: u32) {
        if !self.initialized {
            return;
        }
        let idx = core_slot as usize;
        if let (Some(ring), Some(fifo)) = (self.retx_ring.as_mut(), self.conn_tx_fifo.get_mut(idx))
            && !fifo.is_empty()
        {
            ring.commit_detach_conn_fifo(fifo);
        }
        if let Some(pending) = self.pending_rx.get_mut(idx) {
            pending.clear();
        }
        if let (Some(ring), Some(dslot_ref)) = (
            self.delack_ring.as_mut(),
            self.conn_delack_slot.get_mut(idx),
        ) {
            let dslot = *dslot_ref;
            if dslot != FAST_PATH_NONE_U16 {
                *dslot_ref = FAST_PATH_NONE_U16;
                ring.retire(dslot);
            }
        }
        self.handoff.clear(core_slot);
    }

    #[inline]
    fn retire_delack(&mut self, core_slot: u32) {
        if !self.initialized {
            return;
        }
        let idx = core_slot as usize;
        if let (Some(ring), Some(dslot_ref)) = (
            self.delack_ring.as_mut(),
            self.conn_delack_slot.get_mut(idx),
        ) {
            let dslot = *dslot_ref;
            if dslot != FAST_PATH_NONE_U16 {
                *dslot_ref = FAST_PATH_NONE_U16;
                ring.retire(dslot);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn rings_allocated(&self) -> (bool, bool) {
        (
            self.retx_ring.is_allocated(),
            self.delack_ring.is_allocated(),
        )
    }
}

enum FastTxWireResult {
    Submitted,
    Rejected,
    Fallback,
}

impl Owner {
    #[inline(always)]
    fn has_fast_tx_backend(&self) -> bool {
        self.ports
            .first()
            .is_some_and(|p| p.ethernet.is_some() || p.tun.is_some())
            || self.packet_backend()
    }

    #[inline(always)]
    pub(super) fn fast_path_supported(&self) -> bool {
        self.ports.len() == 1
            && self.local.is_ipv4()
            && self.host.is_some()
            && self.has_fast_tx_backend()
    }

    #[cfg(test)]
    #[inline(always)]
    pub(super) fn fast_path_active(&self) -> bool {
        self.fast_path_supported() && self.fast.is_initialized()
    }

    #[inline]
    pub(super) fn fast_readable_bytes(&self, cid: ConnectionId) -> usize {
        self.fast.pending_rx_bytes(cid.index() as u32)
    }

    /// Fast-aware equivalent of `Endpoint::stream_writable(cid, Some(lowat))`
    /// matching Linux `tcp_poll` / `Connection::stream_writable` bit-for-bit
    /// without demoting `FAST_PATH_OK`.
    #[inline]
    pub(super) fn fast_aware_stream_writable(&self, cid: ConnectionId, lowat: u32) -> Result<bool> {
        let core_slot = cid.index() as u32;
        if self.fast.initialized
            && let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot)
            && (hot.fast_ok() || hot.has_flight())
        {
            if lowat == 0 {
                return Ok(false);
            }
            let usage = hot.flight_bytes() as usize;
            let (space, _) = self.endpoint.buffer_capacities(cid).map_err(engine)?;
            return Ok(if usage == 0 {
                space != 0
            } else {
                usage < space && space - usage >= usage / 2
            });
        }
        self.endpoint
            .stream_writable(cid, Some(lowat))
            .map_err(engine)
    }

    /// 2-strike Bulk hysteresis: suppress fast-path re-graduation after 2
    /// consecutive `> FAST_PATH_RETX_SLOT_BYTES` ops until a small `<= 256 B` op
    /// resets it (zero heap allocation, matching `ntcp-native`).
    #[inline]
    pub(super) fn note_socket_io_size(&mut self, id: u64, len: usize) {
        if let Some(s) = self.sockets.get_mut(&id) {
            if len > FAST_PATH_RETX_SLOT_BYTES {
                s.bulk_strikes = s.bulk_strikes.saturating_add(1).min(FAST_BULK_STRIKE_LIMIT);
            } else if len != 0 && len <= FAST_SMALL_IO_RESET_BYTES {
                s.bulk_strikes = 0;
            }
        }
    }

    /// Full socket-layer POSIX eligibility gate for fast-path graduation/TX.
    #[inline]
    fn socket_fast_eligible(&self, id: u64, cid: ConnectionId) -> bool {
        let Some(s) = self.sockets.get(&id) else {
            return false;
        };
        if !matches!(s.handle, Handle::Connection(c) if c == cid)
            || !s.connected
            || s.bulk_strikes >= FAST_BULK_STRIKE_LIMIT
            || s.peer_fin
            || s.read_shutdown
            || s.write_shutdown
            || s.error != 0
            || s.soft_error != 0
            || s.cork
            || s.keepalive
            || s.user_timeout_ms != 0
            || s.mark != 0
            || s.wire_tos(self.local) != 0
            || s.wire_discover(self.local) == IP_PMTUDISC_DONT
            || effective_notsent_lowat(s.notsent_lowat, self.socket_policy.notsent_lowat)
                != u32::MAX
            || s.timestamps.options.flags != 0
            || s.timestamps.reserved() != 0
            || s.timestamps.staging_charge() != 0
            || !s.zc_leases.is_empty()
            || s.zc_reserved != 0
        {
            return false;
        }
        let core_slot = cid.index() as u32;
        !self.endpoint.is_output_reserved(cid)
            && !self.egress.as_ref().is_some_and(|e| e.retained_rx(cid))
            && !self.fast.is_handoff_pending(core_slot)
    }

    #[inline]
    pub(super) fn maybe_graduate_socket_by_id(&mut self, id: u64) {
        if !self.fast_path_supported() {
            return;
        }
        let Some(Handle::Connection(cid)) = self.sockets.get(&id).map(|s| s.handle) else {
            return;
        };
        let _ = self.maybe_graduate_socket(id, cid);
    }

    /// Attempt lazy graduation (idle or with clean in-flight segments) of a
    /// live established IPv4 socket onto `FAST_PATH_OK`. Zero clock reads.
    pub(super) fn maybe_graduate_socket(&mut self, id: u64, cid: ConnectionId) -> bool {
        if !self.fast_path_supported() {
            return false;
        }
        let core_slot = cid.index() as u32;
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(HotFastPathConn::fast_ok)
        {
            return true;
        }
        if !self.socket_fast_eligible(id, cid) {
            return false;
        }
        let idle_candidate = self.endpoint.fast_path_candidate_quick(cid);
        let flights_candidate = !idle_candidate
            && self.endpoint.fast_path_candidate_with_flights_bounded_quick(
                cid,
                FAST_REGRADUATE_MAX_FLIGHTS as u16,
                FAST_PATH_RETX_SLOT_BYTES as u16,
                FAST_REGRADUATE_MAX_BYTES as u32,
            );
        if !idle_candidate && !flights_candidate {
            return false;
        }
        if !self.fast.ensure_tables() {
            return false;
        }
        let static_peer_mac = self.host.as_ref().and_then(|host| {
            let next_hop = host.binding_next_hop_ipv4(cid)?;
            self.ports[0].static_neighbor(IpAddr::V4(next_hop))
        });
        let Some(host) = self.host.as_mut() else {
            return false;
        };
        let Some(neigh_id) = host.fast_path_prepare_egress_with_peer_mac(
            &mut self.endpoint,
            cid,
            0,
            static_peer_mac,
        ) else {
            return false;
        };
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(HotFastPathConn::fast_ok)
        {
            self.arm_delack_if_pending(core_slot, self.fast.last_now);
            self.fast.stats.graduations += 1;
            return true;
        }
        if !flights_candidate {
            return false;
        }
        let Some(mtu_payload) = self
            .host
            .as_ref()
            .and_then(|h| h.fast_path_egress_table())
            .and_then(|t| t.get(neigh_id))
            .map(|p| p.mtu_payload)
        else {
            return false;
        };
        let Ok(ring) = self.fast.retx_ring.get_or_init() else {
            return false;
        };
        let mut free = ring.free_tail_run();
        if free < FAST_REGRADUATE_MAX_FLIGHTS && ring.expand_active_window(&mut self.fast.conn_tx_fifo)
        {
            free = ring.free_tail_run();
        }
        let max_flights = free.min(FAST_REGRADUATE_MAX_FLIGHTS);
        if max_flights == 0 {
            return false;
        }
        let buf_len = max_flights * FAST_PATH_RETX_SLOT_BYTES;
        let mut payload_buf = core::mem::take(&mut self.fast.grad_payload_scratch);
        if payload_buf.capacity() < buf_len
            && payload_buf
                .try_reserve_exact(buf_len - payload_buf.len())
                .is_err()
        {
            self.fast.grad_payload_scratch = payload_buf;
            return false;
        }
        payload_buf.resize(buf_len, 0);
        let mut extracted = [FastPathExtractedFlight {
            seq_start: 0,
            seq_end: 0,
            tx_instant: 0,
            payload_offset: 0,
            payload_len: 0,
        }; FAST_REGRADUATE_MAX_FLIGHTS];
        let graduated = self.endpoint.fast_path_graduate_with_cold_flights(
            cid,
            neigh_id,
            mtu_payload,
            FAST_PATH_RETX_SLOT_BYTES as u16,
            &mut extracted[..max_flights],
            &mut payload_buf,
        );
        let Some(count) = graduated else {
            self.fast.grad_payload_scratch = payload_buf;
            return false;
        };
        let idx = core_slot as usize;
        if let Some(ring) = self.fast.retx_ring.as_mut() {
            let fifo = &mut self.fast.conn_tx_fifo[idx];
            for flight in &extracted[..count] {
                let off = flight.payload_offset as usize;
                let len = usize::from(flight.payload_len);
                ring.alloc_slot_for_conn(
                    fifo,
                    core_slot,
                    flight.tx_instant,
                    flight.seq_start,
                    flight.seq_end,
                    &payload_buf[off..off + len],
                );
            }
            if count != 0 {
                ring.note_out_of_order_tx();
            }
        }
        self.fast.grad_payload_scratch = payload_buf;
        self.arm_delack_if_pending(core_slot, self.fast.last_now);
        self.fast.stats.graduations += 1;
        if count != 0 {
            self.fast.stats.regraduations_with_flights += 1;
        }
        true
    }

    /// If a newly graduated connection entered `FAST_PATH_OK` with
    /// `FAST_PATH_FLAG_ACK_PENDING` already set (from a prior cold delayed ACK),
    /// ensure its delayed-ACK deadline is armed in `delack_ring`.
    fn arm_delack_if_pending(&mut self, core_slot: u32, now: u64) {
        let idx = core_slot as usize;
        if self.fast.conn_delack_slot.get(idx).copied() != Some(FAST_PATH_NONE_U16) {
            return;
        }
        let pending = self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok() && (h.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0);
        if !pending {
            return;
        }
        let ato_us = self.endpoint.fast_path_delayed_ack_us(core_slot);
        if ato_us == 0 {
            if !self.fast_emit_pure_ack(core_slot, now) {
                self.fast.handoff.mark_pending(core_slot, true, true);
                let _ = self.sync_fast_slot_to_cold(core_slot, now);
            }
            return;
        }
        let timebase = self.endpoint.caller_timebase();
        let due_at = now.saturating_add(ticks_from_us(timebase, u64::from(ato_us)));
        let mut evicted: Option<u32> = None;
        if let Ok(ring) = self.fast.delack_ring.get_or_init() {
            let dslot = ring.arm(core_slot, due_at, |ev| {
                evicted = Some(ev);
            });
            self.fast.conn_delack_slot[idx] = dslot;
        } else if !self.fast_emit_pure_ack(core_slot, now) {
            self.fast.handoff.mark_pending(core_slot, true, true);
            let _ = self.sync_fast_slot_to_cold(core_slot, now);
        }
        if let Some(ev_slot) = evicted {
            if let Some(slot_ref) = self.fast.conn_delack_slot.get_mut(ev_slot as usize) {
                *slot_ref = FAST_PATH_NONE_U16;
            }
            if !self.fast_emit_pure_ack(ev_slot, now) {
                self.fast.handoff.mark_pending(ev_slot, true, true);
                let _ = self.sync_fast_slot_to_cold(ev_slot, now);
            }
        }
    }

    #[inline]
    pub(super) fn sync_fast_conn_to_cold(&mut self, cid: ConnectionId, now: u64) -> bool {
        if !self.fast.initialized {
            return true;
        }
        self.sync_fast_slot_to_cold(cid.index() as u32, now)
    }

    #[cold]
    #[inline(never)]
    pub(super) fn sync_fast_slot_to_cold(&mut self, core_slot: u32, now: u64) -> bool {
        if !self.fast.initialized || !self.fast.has_slot_state(&self.endpoint, core_slot) {
            return true;
        }
        let idx = core_slot as usize;
        let outcome = sync_core_slot_to_cold(
            &mut self.endpoint,
            self.fast.retx_ring.as_mut(),
            self.fast.conn_tx_fifo.get_mut(idx),
            self.fast.pending_rx.get_mut(idx),
            self.fast.delack_ring.as_mut(),
            self.fast.conn_delack_slot.get_mut(idx),
            &mut self.fast.handoff,
            core_slot,
            now,
        );
        match outcome {
            HandoffOutcome::Synced { .. } => {
                // Clear cached `meta.neigh_id` so core `Endpoint::read`/
                // `refresh` never auto-rearms `FAST_PATH_OK` without passing
                // `Owner::socket_fast_eligible` (SO_MARK, IP_PMTUDISC_DONT,
                // TCP_NOTSENT_LOWAT, SO_TIMESTAMPING, read window ACKs).
                let _ = self.endpoint.fast_path_invalidate_slot(core_slot);
                let pending_ptb = self.fast.handoff.take_pending_ptb(core_slot);
                self.fast.handoff.clear(core_slot);
                self.fast.stats.fast_handoffs += 1;
                if let Some(ptb) = pending_ptb {
                    self.replay_pending_ptb(ptb, now);
                }
                if let Some(cid) = self.endpoint.fast_path_connection_id(core_slot)
                    && let Some(sock_id) = self.connection_socket(cid)
                {
                    self.touch(sock_id);
                }
                true
            }
            HandoffOutcome::Blocked => false,
        }
    }

    #[cold]
    #[inline(never)]
    fn replay_pending_ptb(&mut self, ptb: PendingIcmpPtb, now: u64) {
        if let (Some(env), Some(host)) = (ptb.envelope, self.host.as_mut()) {
            if let Some(datagram) = env.datagram(&ptb.datagram) {
                let _ = host.input_icmp_datagram(&mut self.endpoint, now, datagram);
                if host.fast_path_egress_table().is_none() && self.fast.has_live_state() {
                    let _ = self.sync_all_fast_to_cold(now);
                }
            }
            return;
        }
        if let Ok(feedback) = ntcp_icmp::decode_icmp(&ptb.datagram)
            && feedback.kind == ntcp_icmp::FeedbackKind::PacketTooBig
        {
            let q = feedback.quoted;
            let tuple = ntcp::Tuple {
                local: SocketAddr::new(q.ip.source, q.source_port),
                remote: SocketAddr::new(q.ip.destination, q.destination_port),
            };
            let _ = self.endpoint.pmtu_feedback(
                now,
                tuple,
                q.sequence,
                q.ip_packet_len,
                q.ip_header_len,
                feedback.candidate_mtu.unwrap_or(0),
            );
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn sync_all_fast_to_cold(&mut self, now: u64) -> bool {
        if !self.fast.initialized {
            return true;
        }
        let mut all_ok = true;
        for core_slot in 0..self.fast.max_connections as u32 {
            if self.fast.has_slot_state(&self.endpoint, core_slot)
                && !self.sync_fast_slot_to_cold(core_slot, now)
            {
                all_ok = false;
            }
        }
        all_ok
    }

    #[cold]
    #[inline(never)]
    pub(super) fn sync_fast_for_icmp_bytes(
        &mut self,
        ip_bytes: &[u8],
        envelope: Option<ntcp_host::ProcessedEnvelope>,
        now: u64,
    ) -> bool {
        if !self.fast.initialized || ip_bytes.len() < 28 || (ip_bytes[0] >> 4) != 4 {
            return true;
        }
        let ihl = usize::from(ip_bytes[0] & 0x0f) * 4;
        if ihl < 20 || ip_bytes.len() < ihl + 8 || ip_bytes[9] != 1 {
            return true;
        }
        let icmp_type = ip_bytes[ihl];
        let icmp_code = ip_bytes[ihl + 1];
        // Echo Request (8), Echo Reply (0), and RFC 6633 Source Quench (4)
        // MUST NOT alter TCP connection state.
        if icmp_type == 8 || icmp_type == 0 || icmp_type == 4 {
            return true;
        }
        // ICMP Redirect (5) mutates Host routes across connections.
        if icmp_type == 5 {
            return self.sync_all_fast_to_cold(now);
        }
        // Dest Unreach / PTB (3), Time Exceeded (11), Param Problem (12):
        // validate quoted IPv4+TCP 4-tuple and RFC 5927 §4.1 sequence window
        // before syncing only the matching connection (never demote unrelated
        // connections on foreign/uncorrelated ICMP traffic). Returns `false`
        // if handoff is OOM-blocked; for ICMPv4 PTB (type 3, code 4) retains
        // the tightest next_hop_mtu datagram on `HandoffTracker` so retry
        // replays it through `Host::input_icmp_datagram` without dropping PMTUD.
        let quoted = &ip_bytes[ihl + 8..];
        if quoted.len() >= 28 && (quoted[0] >> 4) == 4 {
            let q_ihl = usize::from(quoted[0] & 0x0f) * 4;
            let q_frag_off = u16::from_be_bytes([quoted[6], quoted[7]]) & 0x1fff;
            if q_ihl >= 20 && q_frag_off == 0 && quoted.len() >= q_ihl + 8 && quoted[9] == 6 {
                let src_ip = IpAddr::V4(Ipv4Addr::new(
                    quoted[12], quoted[13], quoted[14], quoted[15],
                ));
                let dst_ip = IpAddr::V4(Ipv4Addr::new(
                    quoted[16], quoted[17], quoted[18], quoted[19],
                ));
                let src_port = u16::from_be_bytes([quoted[q_ihl], quoted[q_ihl + 1]]);
                let dst_port = u16::from_be_bytes([quoted[q_ihl + 2], quoted[q_ihl + 3]]);
                let q_seq = u32::from_be_bytes([
                    quoted[q_ihl + 4],
                    quoted[q_ihl + 5],
                    quoted[q_ihl + 6],
                    quoted[q_ihl + 7],
                ]);
                let tuple = ntcp::Tuple {
                    local: SocketAddr::new(src_ip, src_port),
                    remote: SocketAddr::new(dst_ip, dst_port),
                };
                if let Some(cid) = self.endpoint.connection_id(tuple) {
                    let core_slot = cid.index() as u32;
                    // Match `Connection::quote_in_window` / Linux `tcp_v4_err`:
                    // accept `SND.UNA <= seq <= SND.NXT` (including 0-flight pure
                    // ACKs quoting `seq == snd_nxt`, and live blocked flights).
                    let in_window = self.endpoint.fast_path_slot_hot(core_slot).is_none_or(|hot| {
                        (!hot.fast_ok() && !hot.has_flight())
                            || q_seq.wrapping_sub(hot.snd_una) <= hot.snd_nxt.wrapping_sub(hot.snd_una)
                    });
                    if in_window {
                        if !self.sync_fast_conn_to_cold(cid, now) {
                            if icmp_type == 3 && icmp_code == 4 {
                                let next_hop_mtu =
                                    u16::from_be_bytes([ip_bytes[ihl + 6], ip_bytes[ihl + 7]]);
                                self.fast.handoff.record_pending_ptb_with_envelope(
                                    core_slot,
                                    next_hop_mtu,
                                    envelope,
                                    ip_bytes,
                                );
                            }
                            return false;
                        }
                        return true;
                    }
                }
            }
        }
        true
    }

    pub(super) fn abort_fast_conn(&mut self, cid: ConnectionId) {
        if !self.fast.initialized {
            return;
        }
        self.fast.clear_slot(cid.index() as u32);
        self.fast.deferred_close.retain(|&c| c != cid);
    }

    pub(super) fn record_deferred_close(&mut self, cid: ConnectionId) {
        if !self.fast.deferred_close.contains(&cid) {
            self.fast.deferred_close.push(cid);
        }
    }

    /// Retry any OOM-blocked fast-to-cold handoffs and finalize deferred closes.
    pub(super) fn retry_fast_handoffs(&mut self, now: u64) {
        if !self.fast.initialized {
            return;
        }
        if !self.fast.handoff.is_empty() {
            let pending: Vec<u32> = self.fast.handoff.pending_slots().to_vec();
            for core_slot in pending {
                let _ = self.sync_fast_slot_to_cold(core_slot, now);
            }
        }
        if !self.fast.deferred_close.is_empty() {
            let mut remaining = Vec::new();
            let deferred = core::mem::take(&mut self.fast.deferred_close);
            for cid in deferred {
                if self.sync_fast_conn_to_cold(cid, now) {
                    if !matches!(
                        self.endpoint.state(cid),
                        Ok(State::Closed | State::TimeWait) | Err(_)
                    ) {
                        let _ = self.endpoint.close(cid);
                    }
                } else {
                    remaining.push(cid);
                }
            }
            self.fast.deferred_close = remaining;
        }
    }

    /// Unified Owner timer tick: retries OOM-blocked fast handoffs, drives
    /// fast delayed-ACK and flight-PTO timers, and runs `Endpoint::on_timeout`.
    pub(super) fn on_timeout(
        &mut self,
        now: u64,
        budget: usize,
    ) -> std::result::Result<bool, EndpointError> {
        self.fast.last_now = self.fast.last_now.max(now);
        self.retry_fast_handoffs(now);
        self.service_fast_timers(now);
        self.endpoint.on_timeout(now, budget)
    }

    /// Unified earliest deadline across `Endpoint` and fast-path timers.
    pub(super) fn next_deadline(&self, now: u64) -> Option<u64> {
        match (self.endpoint.next_deadline(), self.fast_timer_deadline(now)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Drive due fast-path delayed ACKs and fast-flight PTO promotions BEFORE
    /// `self.endpoint.on_timeout(now, BUDGET)` runs.
    pub(super) fn service_fast_timers(&mut self, now: u64) {
        self.fast.last_now = self.fast.last_now.max(now);
        if !self.fast.initialized {
            return;
        }
        if self
            .host
            .as_ref()
            .is_some_and(|h| h.fast_path_egress_table().is_none())
            && self.fast.has_live_state()
        {
            let _ = self.sync_all_fast_to_cold(now);
            return;
        }
        // 1. Due delayed ACKs: emit fast pure ACK in place when possible, or
        //    sync & promote to cold if wire transmit is blocked/rejected.
        for _ in 0..BUDGET {
            let popped = self
                .fast
                .delack_ring
                .as_mut()
                .and_then(|ring| ring.pop_due(now));
            let Some((core_slot, dslot)) = popped else {
                break;
            };
            let idx = core_slot as usize;
            if self.fast.conn_delack_slot.get(idx).copied() == Some(dslot) {
                self.fast.conn_delack_slot[idx] = FAST_PATH_NONE_U16;
            }
            let ack_needed = self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok() && (h.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0);
            if !ack_needed {
                continue;
            }
            if self.fast_emit_pure_ack(core_slot, now) {
                self.fast.stats.fast_delack_flushes += 1;
            } else {
                self.fast.handoff.mark_pending(core_slot, true, true);
                let _ = self.sync_fast_slot_to_cold(core_slot, now);
            }
        }
        // 2. Due retransmit / TLP / RTO PTOs: sync live flights to cold and arm
        //    the cold loss timer so `endpoint.on_timeout` immediately recovers.
        let timebase = self.endpoint.caller_timebase();
        let min_pto_ticks = ticks_from_us(timebase, u64::from(self.endpoint.fast_path_default_min_pto_us()));
        let needs_scan = self
            .fast
            .retx_ring
            .as_mut()
            .is_some_and(|ring| ring.oldest_reached_floor(now, min_pto_ticks));
        if !needs_scan {
            return;
        }
        let mut expired = Vec::new();
        if let Some(ring) = self.fast.retx_ring.as_ref() {
            let endpoint = &self.endpoint;
            let handoff = &self.fast.handoff;
            let _ = ring.scan_floor_expired(
                now,
                min_pto_ticks,
                |cs| handoff.is_pending(cs),
                |cs| {
                    let due = endpoint
                        .fast_path_flight_pto_deadline(cs)
                        .is_some_and(|deadline| now >= deadline);
                    if due {
                        expired.push(cs);
                    }
                    expired.len() < BUDGET
                },
            );
        }
        for core_slot in expired {
            self.fast.handoff.mark_pending(core_slot, true, false);
            if self.sync_fast_slot_to_cold(core_slot, now) {
                self.fast.stats.fast_pto_promotions += 1;
            }
        }
    }

    /// Earliest deadline across fast delayed ACKs, fast-flight PTOs, staged
    /// TX retries, and pending OOM handoff retries (zero clock reads).
    pub(super) fn fast_timer_deadline(&self, now: u64) -> Option<u64> {
        if self.fast.tx_staged_since_flush {
            return Some(now);
        }
        if !self.fast.initialized {
            return None;
        }
        let mut earliest: Option<u64> = None;
        let mut consider = |d: u64| {
            earliest = Some(match earliest {
                Some(prev) => prev.min(d),
                None => d,
            });
        };
        if !self.fast.handoff.is_empty() || !self.fast.deferred_close.is_empty() {
            consider(now.saturating_add(1_000));
        }
        if let Some(d) = self
            .fast
            .delack_ring
            .as_ref()
            .and_then(FastPathDelayedAckRing::earliest_deadline)
        {
            consider(d);
        }
        if let Some(ring) = self.fast.retx_ring.as_ref()
            && ring.live_count() != 0
        {
            let timebase = self.endpoint.caller_timebase();
            if ring.live_count() <= 16 {
                if let Some(d) = ring.earliest_exact_deadline(|cs, tx_instant| {
                    self.endpoint.fast_path_flight_pto_deadline(cs).or_else(|| {
                        let pto_us = self.endpoint.fast_path_effective_pto_us(cs);
                        Some(tx_instant.saturating_add(ticks_from_us(timebase, u64::from(pto_us))))
                    })
                }) {
                    consider(d);
                }
            } else if let Some(oldest) = ring.oldest_live_tx_instant() {
                let min_pto =
                    ticks_from_us(timebase, u64::from(self.endpoint.fast_path_default_min_pto_us()));
                consider(oldest.saturating_add(min_pto));
            }
        }
        earliest
    }

    /// Flush any staged fast-path Ethernet frames (`sendmmsg`) to the NIC.
    #[inline]
    pub(super) fn flush_fast_tx(&mut self) -> std::io::Result<()> {
        if !self.fast.tx_staged_since_flush {
            return Ok(());
        }
        let mut remaining = false;
        if let Some(eth) = self.ports.first_mut().and_then(|p| p.ethernet.as_mut()) {
            remaining = eth.io.flush_fast_path_staged()? != 0;
        }
        self.fast.tx_staged_since_flush = remaining;
        Ok(())
    }

    /// Transmit one assembled fast-path packet (L3 IPv4 or L2 Ethernet+IPv4)
    /// over the active single-port backend without advancing TCP state.
    #[allow(clippy::too_many_arguments)]
    fn fast_transmit_wire(
        &mut self,
        prefix: &EgressPrefix,
        is_ip_layer: bool,
        ipv4_dst_be: u32,
        tcp_hdr: &[u8],
        payload: &[u8],
    ) -> FastTxWireResult {
        if self.backend_mark_nonzero && self.set_backend_mark(0).is_err() {
            return FastTxWireResult::Fallback;
        }
        let ip_total_len = (FAST_PATH_IPV4_LEN + tcp_hdr.len() + payload.len()) as u16;
        if is_ip_layer {
            let mut frame = [0u8; FAST_PATH_IPV4_LEN + 32 + FAST_PATH_RETX_SLOT_BYTES];
            let mut ip_hdr = [0u8; FAST_PATH_IPV4_LEN];
            emit_tx_ipv4_20b_with_csum(prefix, ipv4_dst_be, ip_total_len, false, &mut ip_hdr);
            frame[..FAST_PATH_IPV4_LEN].copy_from_slice(&ip_hdr);
            let tcp_end = FAST_PATH_IPV4_LEN + tcp_hdr.len();
            frame[FAST_PATH_IPV4_LEN..tcp_end].copy_from_slice(tcp_hdr);
            if !payload.is_empty() {
                copy_small_slice(&mut frame[tcp_end..tcp_end + payload.len()], payload);
            }
            let wire = &frame[..usize::from(ip_total_len)];
            let outcome = {
                #[cfg(feature = "packet-test")]
                if let Some(packets) = &mut self.packets {
                    packets.transmit(wire)
                } else if let Some(tun) = &mut self.ports[0].tun {
                    tun.transmit(wire)
                } else {
                    return FastTxWireResult::Fallback;
                }
                #[cfg(not(feature = "packet-test"))]
                if let Some(tun) = &mut self.ports[0].tun {
                    tun.transmit(wire)
                } else {
                    return FastTxWireResult::Fallback;
                }
            };
            return match outcome {
                Ok(TxOutcome::Submitted) => FastTxWireResult::Submitted,
                Ok(TxOutcome::Rejected) => {
                    self.fast.stats.fast_tx_rejected += 1;
                    FastTxWireResult::Rejected
                }
                Ok(TxOutcome::WouldBlock) | Err(_) => FastTxWireResult::Fallback,
            };
        }

        // Layer-2 Ethernet (`AfPacket` or external `EthernetPacketIo`).
        let mut eth_ip_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN];
        emit_tx_eth_ipv4_34b_with_csum(prefix, ipv4_dst_be, ip_total_len, false, &mut eth_ip_hdr);
        let raw_len = FAST_PATH_ETH_IPV4_LEN + tcp_hdr.len() + payload.len();
        let Some(eth) = self.ports[0].ethernet.as_mut() else {
            return FastTxWireResult::Fallback;
        };
        if self.fast.in_run_loop && eth.io.fast_path_burst_supported() {
            let staged = if raw_len < 60 {
                let mut padded = [0u8; 60];
                padded[..FAST_PATH_ETH_IPV4_LEN].copy_from_slice(&eth_ip_hdr);
                let tcp_end = FAST_PATH_ETH_IPV4_LEN + tcp_hdr.len();
                padded[FAST_PATH_ETH_IPV4_LEN..tcp_end].copy_from_slice(tcp_hdr);
                if !payload.is_empty() {
                    padded[tcp_end..raw_len].copy_from_slice(payload);
                }
                eth.io
                    .transmit_fast_path_copy_staged(&padded, &[], FastPathTxFlags::default())
            } else {
                let mut hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
                let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_hdr.len();
                hdr[..FAST_PATH_ETH_IPV4_LEN].copy_from_slice(&eth_ip_hdr);
                hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len].copy_from_slice(tcp_hdr);
                eth.io
                    .transmit_fast_path_copy_staged(&hdr[..hdr_len], payload, FastPathTxFlags::default())
            };
            match staged {
                Ok(TxOutcome::Submitted) => {
                    self.fast.tx_staged_since_flush = true;
                    return FastTxWireResult::Submitted;
                }
                Ok(TxOutcome::Rejected) => {
                    self.fast.stats.fast_tx_rejected += 1;
                    return FastTxWireResult::Rejected;
                }
                Ok(TxOutcome::WouldBlock) => return FastTxWireResult::Fallback,
                Err(TransmitError::Unsupported) => {}
                Err(_) => return FastTxWireResult::Fallback,
            }
        }
        let wire_len = raw_len.max(60);
        let mut frame = [0u8; FAST_PATH_ETH_IPV4_LEN + 32 + FAST_PATH_RETX_SLOT_BYTES];
        frame[..FAST_PATH_ETH_IPV4_LEN].copy_from_slice(&eth_ip_hdr);
        let tcp_end = FAST_PATH_ETH_IPV4_LEN + tcp_hdr.len();
        frame[FAST_PATH_ETH_IPV4_LEN..tcp_end].copy_from_slice(tcp_hdr);
        if !payload.is_empty() {
            copy_small_slice(&mut frame[tcp_end..raw_len], payload);
        }
        if wire_len > raw_len {
            frame[raw_len..wire_len].fill(0);
        }
        match eth.io.transmit(&frame[..wire_len]) {
            Ok(TxOutcome::Submitted) => FastTxWireResult::Submitted,
            Ok(TxOutcome::Rejected) => {
                self.fast.stats.fast_tx_rejected += 1;
                FastTxWireResult::Rejected
            }
            Ok(TxOutcome::WouldBlock) | Err(_) => FastTxWireResult::Fallback,
        }
    }

    /// Strict 2-step fast-path pure ACK (`prepare` -> `transmit` -> `commit`).
    /// Never clears `ACK_PENDING` or updates window deficit on rejection/block.
    fn fast_emit_pure_ack(&mut self, core_slot: u32, now: u64) -> bool {
        let idx = core_slot as usize;
        let (unread_truesize, unread_segs) = self
            .fast
            .pending_rx
            .get(idx)
            .map_or((0, 0), |p| (p.truesize(), p.frame_count_u16()));
        self.fast_emit_pure_ack_with_unread(core_slot, now, unread_truesize, unread_segs)
    }

    fn fast_emit_pure_ack_with_unread(
        &mut self,
        core_slot: u32,
        now: u64,
        unread_truesize: u32,
        unread_segs: u16,
    ) -> bool {
        let Some((prefix, is_ip_layer)) = self.host.as_ref().and_then(|h| {
            let table = h.fast_path_egress_table()?;
            let neigh_id = self.endpoint.fast_path_slot_hot(core_slot)?.neigh_id;
            Some((*table.get(neigh_id)?, table.is_ip_layer()))
        }) else {
            return false;
        };
        let timebase = self.endpoint.caller_timebase();
        let granularity = self.defaults.connection.timestamp_granularity;
        let now_us = self.fast.clock_cache.now_us(now, timebase);
        let ts_tick = self.fast.clock_cache.ts_tick(now, timebase, granularity);
        let mut tcp_hdr = [0u8; 32];
        let Ok(prepared) = self.endpoint.fast_path_tx_pure_ack_prepare_pipelined(
            core_slot,
            now_us,
            ts_tick,
            unread_truesize,
            unread_segs,
            &mut tcp_hdr,
        ) else {
            return false;
        };
        let tcp_len = usize::from(prepared.tcp_header_len);
        complete_tcp_checksum_from_pseudo(&mut tcp_hdr[..tcp_len], &[]);
        match self.fast_transmit_wire(
            &prefix,
            is_ip_layer,
            prepared.ipv4_dst_be,
            &tcp_hdr[..tcp_len],
            &[],
        ) {
            FastTxWireResult::Submitted => {
                let _ = self.endpoint.fast_path_tx_pure_ack_commit_pipelined(prepared);
                self.fast.retire_delack(core_slot);
                self.fast.stats.fast_tx_pure_acks += 1;
                true
            }
            FastTxWireResult::Rejected | FastTxWireResult::Fallback => false,
        }
    }

    /// Strict 2-step fast-path data reply (`prepare` -> `transmit` -> `commit`).
    /// Guarantees `TxOutcome::Rejected`/`WouldBlock` leaves `snd_nxt` and RTO/TLP
    /// timers completely untouched (`#263` §2.1).
    pub(super) fn try_fast_write_slice(
        &mut self,
        id: u64,
        cid: ConnectionId,
        payload: &[u8],
        now: u64,
    ) -> bool {
        if payload.is_empty() || payload.len() > FAST_PATH_RETX_SLOT_BYTES {
            return false;
        }
        if !self.maybe_graduate_socket(id, cid) {
            return false;
        }
        let core_slot = cid.index() as u32;
        let (mss, has_flight, neigh_id) = {
            let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot) else {
                return false;
            };
            if !hot.fast_ok() {
                return false;
            }
            (hot.mss, hot.has_flight(), hot.neigh_id)
        };
        if payload.len() > usize::from(mss) {
            return false;
        }
        // RFC 896 Nagle check: with `!nodelay`, send immediately when idle or
        // full-MSS; hold sub-MSS writes with in-flight data on cold path.
        let nodelay = self.sockets.get(&id).is_some_and(|s| s.nodelay);
        if !nodelay && has_flight && payload.len() < usize::from(mss) {
            return false;
        }
        // Ensure `retx_ring` has a free slot BEFORE wire transmit so commit is
        // 100% infallible once `TxOutcome::Submitted` returns.
        let occupied_owner = {
            let Ok(ring) = self.fast.retx_ring.get_or_init() else {
                return false;
            };
            match ring.next_slot_occupied() {
                None => None,
                Some(owner) => {
                    if ring.expand_active_window(&mut self.fast.conn_tx_fifo) {
                        None
                    } else {
                        Some(owner)
                    }
                }
            }
        };
        if let Some(evicted_slot) = occupied_owner {
            if evicted_slot == core_slot || !self.sync_fast_slot_to_cold(evicted_slot, now) {
                return false;
            }
            if !self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(HotFastPathConn::fast_ok)
            {
                return false;
            }
            if self
                .fast
                .retx_ring
                .as_ref()
                .is_none_or(|r| r.next_slot_occupied().is_some())
            {
                return false;
            }
        }
        let Some((prefix, is_ip_layer)) = self.host.as_ref().and_then(|h| {
            let table = h.fast_path_egress_table()?;
            Some((*table.get(neigh_id)?, table.is_ip_layer()))
        }) else {
            return false;
        };
        let timebase = self.endpoint.caller_timebase();
        let granularity = self.defaults.connection.timestamp_granularity;
        let now_us = self.fast.clock_cache.now_us(now, timebase);
        let ts_tick = self.fast.clock_cache.ts_tick(now, timebase, granularity);
        let idx = core_slot as usize;
        let (unread_truesize, unread_segs) = self
            .fast
            .pending_rx
            .get(idx)
            .map_or((0, 0), |p| (p.truesize(), p.frame_count_u16()));
        let mut tcp_hdr = [0u8; 32];
        let Ok(prepared) = self.endpoint.fast_path_tx_reply_prepare_pipelined(
            core_slot,
            now_us,
            ts_tick,
            payload.len() as u16,
            unread_truesize,
            unread_segs,
            &mut tcp_hdr,
        ) else {
            return false;
        };
        let tcp_len = usize::from(prepared.tcp_header_len);
        if u16::from(prepared.tcp_header_len) + payload.len() as u16 > prefix.mtu_payload {
            return false;
        }
        complete_tcp_checksum_from_pseudo(&mut tcp_hdr[..tcp_len], payload);
        match self.fast_transmit_wire(
            &prefix,
            is_ip_layer,
            prepared.ipv4_dst_be,
            &tcp_hdr[..tcp_len],
            payload,
        ) {
            FastTxWireResult::Submitted => {
                let seq_start = prepared.seq_start;
                let seq_end = prepared.seq_end;
                let _ = self.endpoint.fast_path_tx_reply_commit_pipelined(prepared);
                let ring = self
                    .fast
                    .retx_ring
                    .as_mut()
                    .expect("retx_ring allocated before transmit");
                ring.alloc_slot_for_conn(
                    &mut self.fast.conn_tx_fifo[idx],
                    core_slot,
                    now,
                    seq_start,
                    seq_end,
                    payload,
                );
                self.fast.retire_delack(core_slot);
                self.fast.stats.fast_tx_replies += 1;
                self.touch(id);
                true
            }
            FastTxWireResult::Rejected | FastTxWireResult::Fallback => false,
        }
    }

    /// Fast-path attempt for `send_step` (`Op::Send`/`Op::SendTimestamp`/`Op::SendTo`).
    /// Returns `Ok(true)` if the entire remaining payload was sent via fast TX,
    /// `Ok(false)` to fall through to cold `send_step`, or `Err(EFAULT)` on bad user buffer.
    pub(super) fn try_fast_send_step(
        &mut self,
        id: u64,
        cid: ConnectionId,
        send: &mut send::LogicalSend,
    ) -> Result<bool> {
        let remaining = send.remaining();
        if send.accepted == 0 {
            self.note_socket_io_size(id, remaining);
        }
        let eligible_op = self.fast_path_supported()
            && send.accepted == 0
            && remaining != 0
            && remaining <= FAST_PATH_RETX_SLOT_BYTES
            && send.flags & (MSG_MORE | MSG_EOR | MSG_OOB | MSG_ZEROCOPY | MSG_FASTOPEN) == 0
            && send.bits == 0
            && !send.zerocopy
            && send.destination.is_none()
            && self.socket_fast_eligible(id, cid);
        if !eligible_op {
            if self.fast.has_slot_state(&self.endpoint, cid.index() as u32) {
                let now = self.clock()?;
                if !self.sync_fast_conn_to_cold(cid, now) {
                    return Err(EAGAIN);
                }
            }
            return Ok(false);
        }
        if !self.maybe_graduate_socket(id, cid) {
            if self.fast.has_slot_state(&self.endpoint, cid.index() as u32) {
                let now = self.clock()?;
                if !self.sync_fast_conn_to_cold(cid, now) {
                    return Err(EAGAIN);
                }
            }
            return Ok(false);
        }
        let core_slot = cid.index() as u32;
        let (mss, has_flight) = match self.endpoint.fast_path_slot_hot(core_slot) {
            Some(hot) if hot.fast_ok() => (hot.mss, hot.has_flight()),
            _ => {
                if self.fast.has_slot_state(&self.endpoint, core_slot) {
                    let now = self.clock()?;
                    if !self.sync_fast_conn_to_cold(cid, now) {
                        return Err(EAGAIN);
                    }
                }
                return Ok(false);
            }
        };
        let nodelay = self.sockets.get(&id).is_some_and(|s| s.nodelay);
        if remaining > usize::from(mss) || (!nodelay && has_flight && remaining < usize::from(mss))
        {
            let now = self.clock()?;
            if !self.sync_fast_conn_to_cold(cid, now) {
                return Err(EAGAIN);
            }
            return Ok(false);
        }
        let mut stack_buf = [0u8; FAST_PATH_RETX_SLOT_BYTES];
        send.copy_chunk_into(&mut stack_buf[..remaining])?;
        let now = self.clock()?;
        self.endpoint.advance_clock(now).map_err(engine)?;
        if self.try_fast_write_slice(id, cid, &stack_buf[..remaining], now) {
            send.advance_fast(remaining);
            if let Some(s) = self.sockets.get_mut(&id) {
                s.send_batch = None;
            }
            return Ok(true);
        }
        if !self.sync_fast_conn_to_cold(cid, now) {
            return Err(EAGAIN);
        }
        Ok(false)
    }

    /// Core fast-path RX processor shared by burst Ethernet and scalar IP/Eth.
    /// Returns `true` if the segment was completely handled on `FAST_PATH_OK`.
    fn try_fast_rx_tcp(
        &mut self,
        core_slot: u32,
        key: FastPathDemuxKey,
        tcp_bytes: &[u8],
        now: u64,
    ) -> bool {
        let idx = core_slot as usize;
        let (has_ts, mss) = match self.endpoint.fast_path_slot_hot(core_slot) {
            Some(hot) if hot.fast_ok() => ((hot.hot_flags & FAST_PATH_FLAG_TIMESTAMPS) != 0, hot.mss),
            _ => return false,
        };
        let hdr_len = if has_ts { 32 } else { 20 };
        if tcp_bytes.len() < hdr_len {
            return false;
        }
        let req_len = tcp_bytes.len() - hdr_len;
        if req_len > usize::from(mss) {
            return false;
        }
        // Pre-validate receive capacity and fallibly pre-allocate payload buffer
        // BEFORE mutating `HotFastPathConn` so OOM or buffer-full leaves TCP untouched.
        let mut payload_buf = Vec::new();
        if req_len != 0 {
            let Some(cid) = self.endpoint.fast_path_connection_id(core_slot) else {
                return false;
            };
            let Ok((_, rcv_cap)) = self.endpoint.buffer_capacities(cid) else {
                return false;
            };
            let pending = &mut self.fast.pending_rx[idx];
            if pending.bytes().saturating_add(req_len) > rcv_cap {
                return false;
            }
            if pending.frames.try_reserve(1).is_err() {
                return false;
            }
            if payload_buf.try_reserve_exact(req_len).is_err() {
                return false;
            }
        }
        let timebase = self.endpoint.caller_timebase();
        let now_us = self.fast.clock_cache.now_us(now, timebase);
        match self
            .endpoint
            .fast_path_rx_accept_pipelined(core_slot, now_us, key, tcp_bytes)
        {
            FastPathPipeRxOutcome::FastData {
                payload_offset,
                payload_len,
                acked_to,
                acked_bytes,
                in_flight_segs,
                need_immediate_ack,
                ..
            } => {
                let off = usize::from(payload_offset);
                let len = usize::from(payload_len);
                payload_buf.extend_from_slice(&tcp_bytes[off..off + len]);
                self.fast.pending_rx[idx].push_back(RxFrame::from_vec(payload_buf));
                if acked_bytes != 0
                    && let Some(ring) = self.fast.retx_ring.as_mut()
                {
                    ring.retire_conn_acked(
                        &mut self.fast.conn_tx_fifo[idx],
                        acked_to,
                        in_flight_segs,
                    );
                }
                if need_immediate_ack {
                    self.fast.retire_delack(core_slot);
                    if !self.fast_emit_pure_ack(core_slot, now) {
                        self.fast.handoff.mark_pending(core_slot, true, true);
                        let _ = self.sync_fast_slot_to_cold(core_slot, now);
                    }
                } else if self.fast.conn_delack_slot[idx] == FAST_PATH_NONE_U16 {
                    let ato_us = self.endpoint.fast_path_delayed_ack_us(core_slot);
                    if ato_us == 0 {
                        if !self.fast_emit_pure_ack(core_slot, now) {
                            self.fast.handoff.mark_pending(core_slot, true, true);
                            let _ = self.sync_fast_slot_to_cold(core_slot, now);
                        }
                    } else {
                        let due_at = now.saturating_add(ticks_from_us(timebase, u64::from(ato_us)));
                        let mut evicted: Option<u32> = None;
                        if let Ok(ring) = self.fast.delack_ring.get_or_init() {
                            let dslot = ring.arm(core_slot, due_at, |ev| {
                                evicted = Some(ev);
                            });
                            self.fast.conn_delack_slot[idx] = dslot;
                        } else if !self.fast_emit_pure_ack(core_slot, now) {
                            self.fast.handoff.mark_pending(core_slot, true, true);
                            let _ = self.sync_fast_slot_to_cold(core_slot, now);
                        }
                        if let Some(ev_slot) = evicted {
                            if let Some(slot_ref) = self.fast.conn_delack_slot.get_mut(ev_slot as usize)
                            {
                                *slot_ref = FAST_PATH_NONE_U16;
                            }
                            if !self.fast_emit_pure_ack(ev_slot, now) {
                                self.fast.handoff.mark_pending(ev_slot, true, true);
                                let _ = self.sync_fast_slot_to_cold(ev_slot, now);
                            }
                        }
                    }
                }
                if let Some(cid) = self.endpoint.fast_path_connection_id(core_slot)
                    && let Some(sock_id) = self.connection_socket(cid)
                {
                    if let Some(s) = self.sockets.get_mut(&sock_id) {
                        s.readiness_generations[0] = s.readiness_generations[0].wrapping_add(1);
                    }
                    self.touch(sock_id);
                }
                self.fast.stats.fast_rx_data += 1;
                true
            }
            FastPathPipeRxOutcome::FastPureAck {
                acked_to,
                acked_bytes,
                in_flight_segs,
                ..
            } => {
                if acked_bytes != 0
                    && let Some(ring) = self.fast.retx_ring.as_mut()
                {
                    ring.retire_conn_acked(
                        &mut self.fast.conn_tx_fifo[idx],
                        acked_to,
                        in_flight_segs,
                    );
                }
                if acked_bytes != 0
                    && let Some(cid) = self.endpoint.fast_path_connection_id(core_slot)
                    && let Some(sock_id) = self.connection_socket(cid)
                {
                    self.touch(sock_id);
                }
                self.fast.stats.fast_rx_acks += 1;
                true
            }
            FastPathPipeRxOutcome::SlowPath(_) => false,
        }
    }

    /// Scalar RX inline check for `PacketLayer::Ip` (`Tun`, `PacketBackend`)
    /// and non-burst Ethernet backends inside `receive_scheduled`.
    /// Returns `Ok(true)` if consumed on the fast path, `Ok(false)` for cold path.
    pub(super) fn try_fast_rx_scalar_ip(
        &mut self,
        port: usize,
        bytes: &[u8],
        segment_size: Option<core::num::NonZeroU16>,
        link_multicast: bool,
    ) -> std::io::Result<bool> {
        if port != 0
            || segment_size.is_some()
            || link_multicast
            || !self.fast.initialized
            || !self.fast_path_supported()
        {
            return Ok(false);
        }
        let Some((local_ipv4_be, is_ip_layer)) = self.host.as_ref().and_then(|h| {
            let table = h.fast_path_egress_table()?;
            Some((table.local_ipv4_be(), table.is_ip_layer()))
        }) else {
            return Ok(false);
        };
        let ip_slice = if is_ip_layer {
            bytes
        } else {
            if bytes.len() < 40 {
                return Ok(false);
            }
            let ip_total = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            if ip_total < 40 || ip_total > bytes.len() || (ip_total != bytes.len() && bytes.len() != 46)
            {
                return Ok(false);
            }
            &bytes[..ip_total]
        };
        let Some(l2l3) = validate_rx_ipv4_tcp(ip_slice, local_ipv4_be, false, false) else {
            return Ok(false);
        };
        let wire_ports = u32::from_be_bytes([
            l2l3.tcp_bytes[0],
            l2l3.tcp_bytes[1],
            l2l3.tcp_bytes[2],
            l2l3.tcp_bytes[3],
        ])
        .rotate_left(16);
        let key = FastPathDemuxKey {
            peer_ipv4_be: l2l3.peer_ipv4_be,
            wire_ports,
        };
        let Some(core_slot) = self.endpoint.fast_path_demux_lookup(0, 0, key) else {
            return Ok(false);
        };
        let now = self.clock().map_err(std::io::Error::from_raw_os_error)?;
        self.fast.last_now = self.fast.last_now.max(now);
        if self.fast.is_handoff_pending(core_slot) {
            return Ok(false);
        }
        if self.try_fast_rx_tcp(core_slot, key, l2l3.tcp_bytes, now) {
            return Ok(true);
        }
        let _ = self.sync_fast_slot_to_cold(core_slot, now);
        Ok(false)
    }

    #[inline]
    pub(super) fn can_use_fast_eth_burst(&self) -> bool {
        self.fast.initialized
            && self.fast_path_supported()
            && self
                .ports
                .first()
                .and_then(|p| p.ethernet.as_ref())
                .is_some_and(|e| e.io.fast_path_burst_supported())
            && self
                .host
                .as_ref()
                .and_then(|h| h.fast_path_egress_table())
                .is_some_and(|t| !t.is_ip_layer())
    }

    /// Burst `recvmmsg` Ethernet RX path preserving strict FIFO arrival order
    /// across fast-path and promoted cold/ICMP frames.
    pub(super) fn receive_fast_eth_burst(
        &mut self,
        egress: &mut egress::Egress,
    ) -> std::io::Result<()> {
        let free_rx = egress.rx.iter().filter(|slot| slot.owner.is_none()).count();
        if free_rx == 0 {
            return Ok(());
        }
        let cap = free_rx.min(BUDGET).min(FAST_RX_BURST_CAP);
        if self.fast.burst_slots.len() < cap {
            self.fast.burst_slots.resize(cap, RxBurstSlot::default());
        }
        let Some((local_mac, local_ipv4_be)) = self.host.as_ref().and_then(|h| {
            let table = h.fast_path_egress_table()?;
            Some((table.local_mac(), table.local_ipv4_be()))
        }) else {
            return Ok(());
        };
        let mut slots = core::mem::take(&mut self.fast.burst_slots);
        let count = {
            let Some(eth) = self.ports[0].ethernet.as_mut() else {
                self.fast.burst_slots = slots;
                return Ok(());
            };
            match eth.io.receive_rx_burst(&mut slots[..cap]) {
                Ok(n) => n,
                Err(error) => {
                    self.fast.burst_slots = slots;
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::InvalidData
                            | std::io::ErrorKind::Unsupported
                    ) {
                        return Ok(());
                    }
                    return Err(error);
                }
            }
        };
        if count == 0 {
            self.fast.burst_slots = slots;
            return Ok(());
        }
        let result = (|| -> std::io::Result<()> {
            let now = self.clock().map_err(std::io::Error::from_raw_os_error)?;
            self.fast.last_now = self.fast.last_now.max(now);
            for desc in &slots[..count] {
                if !desc.data.is_null() && usize::from(desc.len) >= 54 {
                    let frame =
                        unsafe { core::slice::from_raw_parts(desc.data, usize::from(desc.len)) };
                    if let Some(l2l3) = validate_rx_eth_ipv4_tcp_sw_l4(
                        frame,
                        local_mac,
                        local_ipv4_be,
                        desc.l3_good,
                        desc.l4_good,
                    ) {
                        let wire_ports = u32::from_be_bytes([
                            l2l3.tcp_bytes[0],
                            l2l3.tcp_bytes[1],
                            l2l3.tcp_bytes[2],
                            l2l3.tcp_bytes[3],
                        ])
                        .rotate_left(16);
                        let key = FastPathDemuxKey {
                            peer_ipv4_be: l2l3.peer_ipv4_be,
                            wire_ports,
                        };
                        if let Some(core_slot) =
                            self.endpoint
                                .fast_path_demux_lookup(desc.fdir_mark, desc.rss_hash, key)
                        {
                            if !self.fast.is_handoff_pending(core_slot)
                                && self.try_fast_rx_tcp(core_slot, key, l2l3.tcp_bytes, now)
                            {
                                continue;
                            }
                            let _ = self.sync_fast_slot_to_cold(core_slot, now);
                        }
                    }
                }
                // Cold/non-fast frame: promote slot into an owned RxFrame + metadata
                // and dispatch through the exact Host pipeline in FIFO order.
                let promoted = match self.ports[0]
                    .ethernet
                    .as_mut()
                    .expect("ethernet port")
                    .io
                    .promote_rx_slot_with_metadata(desc.slot_token)
                {
                    Ok(promoted) => promoted,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::InvalidData
                                | std::io::ErrorKind::Unsupported
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let Some((owned_frame, meta)) = promoted else {
                    continue;
                };
                let Ok(eth_frame) = ntcp_ethernet::parse_ethernet_fragment(owned_frame.as_slice())
                else {
                    continue;
                };
                let link_multicast = eth_frame.destination[0] & 1 != 0;
                let stamps = backend::core_stamps(meta.timestamps);
                let segment_size = meta.tcp_segment_size;
                let Some(rx_index) = egress.rx.iter().position(|slot| slot.owner.is_none()) else {
                    break;
                };
                self.dispatch_cold_host_rx(
                    egress,
                    rx_index,
                    0,
                    eth_frame.payload,
                    stamps,
                    segment_size,
                    link_multicast,
                )?;
            }
            Ok(())
        })();
        if let Some(eth) = self.ports[0].ethernet.as_mut() {
            eth.io.release_rx_burst(count);
        }
        self.fast.burst_slots = slots;
        result
    }

    /// Serve `Op::Read`, `Op::Peek`, or `Op::ReadTo` directly from owned
    /// `pending_fast_rx` with exact `EFAULT` atomicity and receive-window
    /// update parity.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fast_read_op(
        &mut self,
        cid: ConnectionId,
        capacity: usize,
        peek: bool,
        read_to: Option<(i32, Vec<(usize, usize)>, Vec<(usize, Vec<u8>)>)>,
        now_opt: Option<u64>,
        out: &mut Reply,
    ) -> Result<()> {
        let core_slot = cid.index() as u32;
        let idx = core_slot as usize;
        let available = self.fast.pending_rx[idx].bytes();
        let want = capacity.min(BYTES).min(available);
        out.bytes.resize(want, 0);
        let is_read_to = read_to.is_some();
        let wnd_check = !peek
            && want != 0
            && self.endpoint.fast_path_slot_hot(core_slot).is_some_and(|hot| {
                hot.fast_ok()
                    && (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) == 0
                    && hot.rcv_wnd_deficit != 0
            });
        // Hot path (`!peek && !read_to && !wnd_check`): single-pass consume.
        // Otherwise peek first so `ReadTo` `EFAULT` and cold window-update
        // fallback both observe the exact unconsumed `pending_fast_rx` queue.
        let (n, already_consumed) = if !peek && !is_read_to && !wnd_check {
            (self.fast.pending_rx[idx].read_into(&mut out.bytes), true)
        } else {
            (self.fast.pending_rx[idx].peek_into(&mut out.bytes), false)
        };
        out.bytes.truncate(n);
        out.value = n as i32;
        let mut should_consume = !peek && n != 0 && !already_consumed;
        if let Some((flags, destinations, copies)) = read_to {
            let mut at = 0;
            for (address, cap) in destinations {
                let count = cap.min(n - at);
                copy_out(address as *mut u8, &out.bytes[at..at + count])?;
                at += count;
                if at == n {
                    break;
                }
            }
            if at != n {
                return Err(EIO);
            }
            for (address, bytes) in copies {
                copy_out(address as *mut u8, &bytes)?;
            }
            should_consume = flags & MSG_PEEK == 0 && n != 0;
        }
        if should_consume {
            let mut consumed_via_cold = false;
            if wnd_check {
                // Mirror `Connection::read_window_update` (`connection.rs:8782-8807`):
                // a read can only warrant a window-update ACK when the total
                // accumulated deficit (`ceiling - old`) reaches both RFC 9293
                // `window_threshold = min(rcvbuf/2, mss)` and Linux's
                // `__tcp_cleanup_rbuf` coalescing threshold (`old`, unless
                // `old < 1 << local_shift` or coalescing is disabled).
                let (_, rcv_cap) = self.endpoint.buffer_capacities(cid).map_err(engine)?;
                let (could_update, spilled) =
                    self.endpoint.fast_path_slot_hot(core_slot).map_or((false, false), |hot| {
                        if !hot.fast_ok()
                            || (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0
                            || hot.rcv_wnd_deficit == 0
                        {
                            return (false, false);
                        }
                        if hot.rcv_wnd_deficit == u16::MAX {
                            return (true, true);
                        }
                        let local_shift = if (hot.hot_flags & ntcp::FAST_PATH_FLAG_SCALING) != 0 {
                            (hot.hot_flags >> ntcp::FAST_PATH_LOCAL_SCALE_SHIFT) & 0xF
                        } else {
                            0
                        };
                        let full_bytes = u32::from(hot.rcv_wnd_wire) << local_shift;
                        let deficit = u32::from(hot.rcv_wnd_deficit);
                        let old = full_bytes.saturating_sub(deficit);
                        let sws_thresh = (rcv_cap / 2).max(1).min(usize::from(hot.mss)) as u32;
                        let unit = 1u32 << local_shift;
                        let read_thresh = if !self.defaults.connection.coalesce_read_window_updates
                            || old < unit
                        {
                            sws_thresh
                        } else {
                            old
                        };
                        (deficit >= read_thresh && deficit >= sws_thresh, false)
                    });
                if could_update {
                    let now = match now_opt {
                        Some(t) => t,
                        None => self.clock()?,
                    };
                    if n == available && !spilled {
                        if !self.fast_emit_pure_ack_with_unread(core_slot, now, 0, 0)
                            && self.sync_fast_slot_to_cold(core_slot, now)
                        {
                            // Fast pure ACK was blocked/rejected: hand off unconsumed
                            // `pending_rx` to cold and consume via `Endpoint::read` so
                            // `Connection::read_window_update()` arms an immediate cold
                            // window-update ACK for `service_egress` retry.
                            let read_n = self
                                .endpoint
                                .read(cid, &mut out.bytes[..n])
                                .map_err(engine)?;
                            debug_assert_eq!(read_n, n);
                            consumed_via_cold = true;
                        }
                    } else if self.sync_fast_slot_to_cold(core_slot, now) {
                        // Partial read (or >64 KiB spilled deficit) from a shrunk/zero
                        // window with no pending ACK: delegate to cold `Endpoint::read`
                        // so exact post-read `read_window_update()` fires an immediate
                        // ACK whenever freed credit meets the threshold.
                        let read_n = self
                            .endpoint
                            .read(cid, &mut out.bytes[..n])
                            .map_err(engine)?;
                        debug_assert_eq!(read_n, n);
                        consumed_via_cold = true;
                    }
                }
            }
            if !consumed_via_cold {
                let consumed = self.fast.pending_rx[idx].read_into(&mut out.bytes[..n]);
                if consumed != n {
                    return Err(EIO);
                }
            }
        }
        if is_read_to {
            out.bytes.clear();
        }
        if (already_consumed || should_consume)
            && n != 0
            && let Some(id) = self.connection_socket(cid)
        {
            self.note_socket_io_size(id, n);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "runtime_fast_tests.rs"]
mod tests;
