// SPDX-License-Identifier: MIT
//! Single audited atomic fast-to-cold handoff state machine shared by
//! `ntcp-native` and `ntcp-socket`.

use crate::{
    AllocError, ChunkRetxTable, ConnTxFifo, FastPathChunkPool, FastPathDelayedAckRing,
    FastPathRetxRing, PendingFastRx,
};
use ntcp::{Endpoint, HotFastPathConn, Instant, FAST_PATH_NONE_U16};

const FLAG_PENDING: u8 = 1 << 0;
const FLAG_PTO: u8 = 1 << 1;
const FLAG_DELACK: u8 = 1 << 2;

/// Maximum raw IPv4+ICMP Packet Too Big datagram size retained during an
/// OOM-blocked fast-to-cold handoff (covers RFC 1812 576 B and full 1500 B
/// Ethernet IPv4 frames while bounding per-slot heap use).
pub const MAX_PENDING_PTB_BYTES: usize = 2048;

/// Retained ICMPv4 Packet Too Big (Type 3, Code 4) datagram captured while a
/// connection's fast-to-cold handoff is temporarily OOM-blocked.
#[derive(Clone, Debug)]
pub struct PendingIcmpPtb {
    pub next_hop_mtu: u16,
    pub envelope: Option<ntcp_host::ProcessedEnvelope>,
    pub datagram: Vec<u8>,
}

/// Tracks connections whose atomic cold handoff (`fast_path_inject_flights` or
/// `fast_path_inject_unread_rx_batch`) was refused under memory pressure and must be
/// retried non-destructively before cold ingress/writes proceed.
#[derive(Default)]
pub struct HandoffTracker {
    flags: Vec<u8>,
    pending: Vec<u32>,
    pending_ptb: Vec<(u32, PendingIcmpPtb)>,
}

impl HandoffTracker {
    pub fn try_new(max_connections: usize) -> Result<Self, AllocError> {
        let mut flags = Vec::new();
        flags
            .try_reserve_exact(max_connections)
            .map_err(|_| AllocError::OutOfMemory)?;
        flags.resize(max_connections, 0);
        Ok(Self {
            flags,
            pending: Vec::new(),
            pending_ptb: Vec::new(),
        })
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[inline(always)]
    pub fn pending_slots(&self) -> &[u32] {
        &self.pending
    }

    #[inline(always)]
    pub fn is_pending(&self, core_slot: u32) -> bool {
        !self.pending.is_empty()
            && self
                .flags
                .get(core_slot as usize)
                .is_some_and(|&f| (f & FLAG_PENDING) != 0)
    }

    #[cold]
    #[inline(never)]
    pub fn mark_pending(&mut self, core_slot: u32, promote_timeout: bool, is_delack: bool) {
        let idx = core_slot as usize;
        if idx >= self.flags.len() {
            return;
        }
        let f = &mut self.flags[idx];
        if (*f & FLAG_PENDING) == 0 {
            *f |= FLAG_PENDING;
            self.pending.push(core_slot);
        }
        if promote_timeout {
            *f |= FLAG_PTO;
            if is_delack {
                *f |= FLAG_DELACK;
            }
        }
    }

    /// Consume and return any latched `(is_delack)` timeout-promotion request
    /// for `core_slot` without removing `core_slot` from `pending`.
    #[inline]
    pub fn take_pto_flags(&mut self, core_slot: u32) -> Option<bool> {
        let f = self.flags.get_mut(core_slot as usize)?;
        if (*f & FLAG_PTO) == 0 {
            return None;
        }
        let is_delack = (*f & FLAG_DELACK) != 0;
        *f &= !(FLAG_PTO | FLAG_DELACK);
        Some(is_delack)
    }

    #[inline]
    fn ptb_replaces(existing_mtu: u16, new_mtu: u16) -> bool {
        (existing_mtu == 0 && new_mtu != 0) || (new_mtu != 0 && new_mtu < existing_mtu)
    }

    /// Retain an incoming ICMPv4 Packet Too Big datagram for an OOM-blocked
    /// `core_slot`, keeping only the smallest positive `next_hop_mtu` per slot.
    #[cold]
    #[inline(never)]
    pub fn record_pending_ptb(
        &mut self,
        core_slot: u32,
        next_hop_mtu: u16,
        datagram: &[u8],
    ) -> bool {
        self.record_pending_ptb_with_envelope(core_slot, next_hop_mtu, None, datagram)
    }

    /// Retain an incoming ICMPv4 Packet Too Big datagram (and optional
    /// pre-processed `ntcp_host::ProcessedEnvelope`) for an OOM-blocked
    /// `core_slot`, keeping only the smallest positive `next_hop_mtu` per slot.
    #[cold]
    #[inline(never)]
    pub fn record_pending_ptb_with_envelope(
        &mut self,
        core_slot: u32,
        next_hop_mtu: u16,
        envelope: Option<ntcp_host::ProcessedEnvelope>,
        datagram: &[u8],
    ) -> bool {
        if (core_slot as usize) >= self.flags.len()
            || datagram.is_empty()
            || datagram.len() > MAX_PENDING_PTB_BYTES
        {
            return false;
        }
        if let Some((_, existing)) = self
            .pending_ptb
            .iter_mut()
            .find(|(cs, _)| *cs == core_slot)
        {
            if !Self::ptb_replaces(existing.next_hop_mtu, next_hop_mtu) {
                return true;
            }
            let mut copy = Vec::new();
            if copy.try_reserve_exact(datagram.len()).is_err() {
                return false;
            }
            copy.extend_from_slice(datagram);
            existing.next_hop_mtu = next_hop_mtu;
            existing.envelope = envelope;
            existing.datagram = copy;
            return true;
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(datagram.len()).is_err()
            || self.pending_ptb.try_reserve(1).is_err()
        {
            return false;
        }
        copy.extend_from_slice(datagram);
        self.pending_ptb.push((
            core_slot,
            PendingIcmpPtb {
                next_hop_mtu,
                envelope,
                datagram: copy,
            },
        ));
        true
    }

    #[inline(always)]
    pub fn has_pending_ptb(&self, core_slot: u32) -> bool {
        !self.pending_ptb.is_empty() && self.pending_ptb.iter().any(|(cs, _)| *cs == core_slot)
    }

    /// Take any retained ICMPv4 Packet Too Big datagram for `core_slot` so the
    /// caller can replay it immediately after cold handoff succeeds.
    #[inline]
    pub fn take_pending_ptb(&mut self, core_slot: u32) -> Option<PendingIcmpPtb> {
        if self.pending_ptb.is_empty() {
            return None;
        }
        let pos = self.pending_ptb.iter().position(|(cs, _)| *cs == core_slot)?;
        Some(self.pending_ptb.swap_remove(pos).1)
    }

    #[cold]
    #[inline(never)]
    pub fn clear(&mut self, core_slot: u32) -> (bool, bool) {
        if !self.pending_ptb.is_empty()
            && let Some(pos) = self.pending_ptb.iter().position(|(cs, _)| *cs == core_slot)
        {
            self.pending_ptb.swap_remove(pos);
        }
        let Some(f) = self.flags.get_mut(core_slot as usize) else {
            return (false, false);
        };
        let was_pending = (*f & FLAG_PENDING) != 0;
        let had_pto = (*f & FLAG_PTO) != 0;
        let is_delack = (*f & FLAG_DELACK) != 0;
        *f &= !(FLAG_PENDING | FLAG_PTO | FLAG_DELACK);
        if was_pending && let Some(pos) = self.pending.iter().position(|&cs| cs == core_slot) {
            self.pending.swap_remove(pos);
        }
        (had_pto, is_delack)
    }
}

/// Result of [`sync_core_slot_to_cold`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandoffOutcome {
    /// Cold `Endpoint` now owns 100% of live TX flights, unread fast-RX frames,
    /// and `HotFastPathConn` state.
    Synced {
        tx_injected: bool,
        rx_injected: bool,
        pto_promoted: bool,
        delack_promoted: bool,
    },
    /// Atomic memory/budget refusal: every unacked TX flight, original
    /// `tx_instant`, and unread RX frame remains intact in the adapter's fast
    /// queues, `FAST_PATH_OK` is cleared, and `core_slot` is recorded in
    /// [`HandoffTracker`] for non-destructive retry.
    Blocked,
}

/// Non-destructively inject all live unacknowledged TX flights of `core_slot`
/// from `retx_ring` / `fifo` into cold `Endpoint::fast_path_inject_flights`.
///
/// Detaches and retires ring slots ONLY after `Endpoint::fast_path_inject_flights`
/// confirms `true`. On `false`, leaves `fifo` and `retx_ring` completely intact.
#[cold]
#[inline(never)]
pub fn inject_conn_tx_fifo_to_cold(
    endpoint: &mut Endpoint,
    retx_ring: &mut FastPathRetxRing,
    fifo: &mut ConnTxFifo,
    core_slot: u32,
) -> bool {
    if fifo.is_empty() {
        return true;
    }
    let single_opt = retx_ring.peek_single_slot(fifo);
    let injected = if let Some(single) = single_opt {
        let slice = [retx_ring.flight_slice(single)];
        endpoint.fast_path_inject_flights(core_slot, &slice)
    } else {
        let mut slots_buf = Vec::new();
        retx_ring.collect_conn_fifo(fifo, &mut slots_buf);
        let mut flights = Vec::with_capacity(slots_buf.len());
        for &slot in &slots_buf {
            flights.push(retx_ring.flight_slice(slot));
        }
        endpoint.fast_path_inject_flights(core_slot, &flights)
    };
    if !injected {
        return false;
    }
    if let Some(single) = single_opt {
        retx_ring.commit_detach_single_slot(fifo, single);
    } else {
        retx_ring.commit_detach_conn_fifo(fifo);
    }
    true
}

/// Non-destructively inject all owned unread fast-RX frames of `pending` into
/// cold `Endpoint::fast_path_inject_unread_rx_batch`. On refusal (atomic: every frame
/// untouched), restores all frames in exact FIFO order back into `pending`.
#[cold]
#[inline(never)]
pub fn inject_pending_fast_rx_to_cold(
    endpoint: &mut Endpoint,
    pending: &mut PendingFastRx,
    core_slot: u32,
    now: Instant,
) -> bool {
    if pending.is_empty() {
        return true;
    }
    let mut frames_vec = pending.drain_to_options();
    let injected = endpoint.fast_path_inject_unread_rx_batch(core_slot, &mut frames_vec, now);
    if injected == frames_vec.len() {
        true
    } else {
        pending.restore_from_options(frames_vec);
        false
    }
}

/// Non-destructively inject all live unacknowledged TX flights of `core_slot`
/// in strict `[ring prefix, chunk suffix]` FIFO order into cold
/// `Endpoint::fast_path_inject_flights` in one atomic batch.
///
/// Detaches and retires BOTH `fifo` (ring) and `chunk_retx` (releasing all
/// `ChunkRef`s via `chunk_pool`) ONLY after `Endpoint::fast_path_inject_flights`
/// confirms `true`. On `false` (or OOM preparing `handoff_scratch`), leaves BOTH
/// `fifo` and `chunk_retx` completely intact.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn inject_conn_tx_with_chunks_to_cold(
    endpoint: &mut Endpoint,
    retx_ring: Option<&mut FastPathRetxRing>,
    fifo: Option<&mut ConnTxFifo>,
    chunk_retx: &mut ChunkRetxTable,
    chunk_pool: &mut FastPathChunkPool,
    handoff_scratch: &mut Vec<u8>,
    core_slot: u32,
) -> bool {
    let has_chunks = chunk_retx.conn_has_flights(core_slot);
    if !has_chunks {
        return match (retx_ring, fifo) {
            (Some(ring), Some(fifo)) if !fifo.is_empty() => {
                inject_conn_tx_fifo_to_cold(endpoint, ring, fifo, core_slot)
            }
            _ => true,
        };
    }

    let mut ring_slots = Vec::new();
    let has_ring = match (&retx_ring, &fifo) {
        (Some(ring), Some(fifo)) if !fifo.is_empty() => {
            ring.collect_conn_fifo(fifo, &mut ring_slots);
            !ring_slots.is_empty()
        }
        _ => false,
    };

    let mut chunk_nodes = Vec::new();
    chunk_retx.collect_conn_nodes(core_slot, &mut chunk_nodes);
    let Ok(scratch_ranges) =
        chunk_retx.prepare_handoff_scratch(&chunk_nodes, chunk_pool, handoff_scratch)
    else {
        return false;
    };

    let total_flights = ring_slots.len() + chunk_nodes.len();
    let mut flights = Vec::new();
    if flights.try_reserve_exact(total_flights).is_err() {
        return false;
    }
    if has_ring {
        let ring = retx_ring.as_deref().expect("ring present");
        for &slot in &ring_slots {
            flights.push(ring.flight_slice(slot));
        }
    }
    for (&node_idx, &range) in chunk_nodes.iter().zip(scratch_ranges.iter()) {
        flights.push(chunk_retx.flight_slice(node_idx, chunk_pool, handoff_scratch, range));
    }

    let injected = endpoint.fast_path_inject_flights(core_slot, &flights);
    drop(flights);
    handoff_scratch.clear();
    if !injected {
        return false;
    }
    if has_ring
        && let (Some(ring), Some(fifo)) = (retx_ring, fifo)
    {
        ring.commit_detach_conn_fifo(fifo);
    }
    chunk_retx.commit_detach_conn_fifo(core_slot, chunk_pool);
    true
}

/// Synchronize one `core_slot`'s live fast-TX flights, unread fast-RX queue,
/// delayed-ACK entry, and `HotFastPathConn` state atomically into cold `Endpoint`
/// without clearing `meta.neigh_id` (enabling automatic re-graduation once idle).
///
/// Callers with no additional adapter-specific TX spill should call
/// `handoff.clear(core_slot)` upon receiving [`HandoffOutcome::Synced`].
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn sync_core_slot_to_cold(
    endpoint: &mut Endpoint,
    retx_ring: Option<&mut FastPathRetxRing>,
    fifo: Option<&mut ConnTxFifo>,
    pending_rx: Option<&mut PendingFastRx>,
    delack_ring: Option<&mut FastPathDelayedAckRing>,
    conn_delack_slot: Option<&mut u16>,
    handoff: &mut HandoffTracker,
    core_slot: u32,
    now: Instant,
) -> HandoffOutcome {
    sync_core_slot_to_cold_impl(
        endpoint,
        retx_ring,
        fifo,
        None,
        pending_rx,
        delack_ring,
        conn_delack_slot,
        handoff,
        core_slot,
        now,
    )
}

/// Like [`sync_core_slot_to_cold`], also atomically handing off chunk-backed
/// fast-path flights in strict `[ring prefix, chunk suffix]` FIFO order.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn sync_core_slot_to_cold_with_chunks(
    endpoint: &mut Endpoint,
    retx_ring: Option<&mut FastPathRetxRing>,
    fifo: Option<&mut ConnTxFifo>,
    chunk_retx: &mut ChunkRetxTable,
    chunk_pool: &mut FastPathChunkPool,
    handoff_scratch: &mut Vec<u8>,
    pending_rx: Option<&mut PendingFastRx>,
    delack_ring: Option<&mut FastPathDelayedAckRing>,
    conn_delack_slot: Option<&mut u16>,
    handoff: &mut HandoffTracker,
    core_slot: u32,
    now: Instant,
) -> HandoffOutcome {
    sync_core_slot_to_cold_impl(
        endpoint,
        retx_ring,
        fifo,
        Some((chunk_retx, chunk_pool, handoff_scratch)),
        pending_rx,
        delack_ring,
        conn_delack_slot,
        handoff,
        core_slot,
        now,
    )
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn sync_core_slot_to_cold_impl(
    endpoint: &mut Endpoint,
    retx_ring: Option<&mut FastPathRetxRing>,
    fifo: Option<&mut ConnTxFifo>,
    chunk_state: Option<(&mut ChunkRetxTable, &mut FastPathChunkPool, &mut Vec<u8>)>,
    pending_rx: Option<&mut PendingFastRx>,
    mut delack_ring: Option<&mut FastPathDelayedAckRing>,
    mut conn_delack_slot: Option<&mut u16>,
    handoff: &mut HandoffTracker,
    core_slot: u32,
    now: Instant,
) -> HandoffOutcome {
    let mut clear_delack = || {
        if let (Some(ring), Some(slot_ref)) = (delack_ring.as_deref_mut(), conn_delack_slot.as_deref_mut()) {
            let dslot = *slot_ref;
            if dslot != FAST_PATH_NONE_U16 {
                *slot_ref = FAST_PATH_NONE_U16;
                ring.retire(dslot);
            }
        }
    };

    let mut tx_injected = false;
    let mut rx_injected = false;
    let mut pto_promoted = false;
    let mut delack_promoted = false;

    // Ensure cold `Endpoint::now` is at least `now` before injecting flights or
    // writing buffered fast unsent bytes so cold operations never see
    // `TimeWentBackwards` against `Connection::now` set from `last_tx_instant`.
    let _ = endpoint.advance_clock(now);

    // 1. Atomic live-flight TX handoff (`[ring prefix, chunk suffix]`).
    let has_ring_flights = retx_ring.is_some() && fifo.as_deref().is_some_and(|f| !f.is_empty());
    let has_chunk_flights = chunk_state
        .as_ref()
        .is_some_and(|(ct, _, _)| ct.conn_has_flights(core_slot));
    if has_ring_flights || has_chunk_flights {
        let injected = if let Some((chunk_retx, chunk_pool, handoff_scratch)) = chunk_state
            && has_chunk_flights
        {
            inject_conn_tx_with_chunks_to_cold(
                endpoint,
                retx_ring,
                fifo,
                chunk_retx,
                chunk_pool,
                handoff_scratch,
                core_slot,
            )
        } else if let (Some(ring), Some(fifo)) = (retx_ring, fifo) {
            inject_conn_tx_fifo_to_cold(endpoint, ring, fifo, core_slot)
        } else {
            true
        };
        if !injected {
            handoff.mark_pending(core_slot, false, false);
            return HandoffOutcome::Blocked;
        }
        tx_injected = true;
        clear_delack();
        if endpoint.fast_path_slot_is_closed(core_slot) {
            if let Some(pending) = pending_rx {
                let _ = pending.clear();
            }
            let _ = handoff.take_pto_flags(core_slot);
            return HandoffOutcome::Synced {
                tx_injected,
                rx_injected: false,
                pto_promoted: false,
                delack_promoted: false,
            };
        }
        if let Some(is_delack) = handoff.take_pto_flags(core_slot) {
            if is_delack {
                delack_promoted = true;
            } else {
                pto_promoted = true;
            }
            endpoint.fast_path_promote_timeout(core_slot, now);
        }
    }

    // 2. Atomic unread fast-RX handoff (strictly AFTER TX flights clear so
    //    `Endpoint::fast_path_inject_unread_rx_batch` never sees `hot.has_flight()`).
    if let Some(pending) = pending_rx
        && !pending.is_empty()
    {
        if !inject_pending_fast_rx_to_cold(endpoint, pending, core_slot, now) {
            if endpoint.fast_path_slot_is_closed(core_slot) {
                let _ = pending.clear();
                clear_delack();
                let _ = handoff.take_pto_flags(core_slot);
                return HandoffOutcome::Synced {
                    tx_injected,
                    rx_injected: false,
                    pto_promoted,
                    delack_promoted,
                };
            }
            handoff.mark_pending(core_slot, false, false);
            return HandoffOutcome::Blocked;
        }
        rx_injected = true;
    }

    // 3. Clear any remaining delayed-ACK entry.
    clear_delack();

    // 4. If `HotFastPathConn` is still `fast_ok()` or parked in `sync_pending`
    //    (0 flights and 0 unread RX), sync hot state to cold and clear
    //    `FAST_PATH_OK` while preserving `neigh_id`.
    if (endpoint
        .fast_path_slot_hot(core_slot)
        .is_some_and(HotFastPathConn::fast_ok)
        || endpoint.fast_path_slot_sync_pending(core_slot))
        && !endpoint.fast_path_inject_flights(core_slot, &[])
    {
        handoff.mark_pending(core_slot, false, false);
        return HandoffOutcome::Blocked;
    }

    // 5. Fire any latched PTO/delack promotion now that cold `Endpoint` owns all state.
    if let Some(is_delack) = handoff.take_pto_flags(core_slot) {
        if !endpoint.fast_path_slot_is_closed(core_slot) {
            if is_delack {
                delack_promoted = true;
            } else {
                pto_promoted = true;
            }
            endpoint.fast_path_promote_timeout(core_slot, now);
        }
    }

    HandoffOutcome::Synced {
        tx_injected,
        rx_injected,
        pto_promoted,
        delack_promoted,
    }
}
