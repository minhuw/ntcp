// SPDX-License-Identifier: MIT
//! Single audited atomic fast-to-cold handoff state machine shared by
//! `ntcp-native` and `ntcp-socket`.

use crate::{AllocError, ConnTxFifo, PendingFastRx, RpcDelayedAckRing, RpcRetxRing};
use ntcp::{Endpoint, HotRpcConn, Instant, RPC_NONE_U16};

const FLAG_PENDING: u8 = 1 << 0;
const FLAG_PTO: u8 = 1 << 1;
const FLAG_DELACK: u8 = 1 << 2;

/// Tracks connections whose atomic cold handoff (`rpc_inject_fast_flights` or
/// `rpc_inject_unread_rx_batch`) was refused under memory pressure and must be
/// retried non-destructively before cold ingress/writes proceed.
#[derive(Default)]
pub struct HandoffTracker {
    flags: Vec<u8>,
    pending: Vec<u32>,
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

    #[cold]
    #[inline(never)]
    pub fn clear(&mut self, core_slot: u32) -> (bool, bool) {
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
    /// and `HotRpcConn` state.
    Synced {
        tx_injected: bool,
        rx_injected: bool,
        pto_promoted: bool,
        delack_promoted: bool,
    },
    /// Atomic memory/budget refusal: every unacked TX flight, original
    /// `tx_instant`, and unread RX frame remains intact in the adapter's fast
    /// queues, `RPC_FAST_OK` is cleared, and `core_slot` is recorded in
    /// [`HandoffTracker`] for non-destructive retry.
    Blocked,
}

/// Non-destructively inject all live unacknowledged TX flights of `core_slot`
/// from `retx_ring` / `fifo` into cold `Endpoint::rpc_inject_fast_flights`.
///
/// Detaches and retires ring slots ONLY after `Endpoint::rpc_inject_fast_flights`
/// confirms `true`. On `false`, leaves `fifo` and `retx_ring` completely intact.
#[cold]
#[inline(never)]
pub fn inject_conn_tx_fifo_to_cold(
    endpoint: &mut Endpoint,
    retx_ring: &mut RpcRetxRing,
    fifo: &mut ConnTxFifo,
    core_slot: u32,
) -> bool {
    if fifo.is_empty() {
        return true;
    }
    let single_opt = retx_ring.peek_single_slot(fifo);
    let injected = if let Some(single) = single_opt {
        let slice = [retx_ring.flight_slice(single)];
        endpoint.rpc_inject_fast_flights(core_slot, &slice)
    } else {
        let mut slots_buf = Vec::new();
        retx_ring.collect_conn_fifo(fifo, &mut slots_buf);
        let mut flights = Vec::with_capacity(slots_buf.len());
        for &slot in &slots_buf {
            flights.push(retx_ring.flight_slice(slot));
        }
        endpoint.rpc_inject_fast_flights(core_slot, &flights)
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
/// cold `Endpoint::rpc_inject_unread_rx_batch`. On refusal (atomic: every frame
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
    let injected = endpoint.rpc_inject_unread_rx_batch(core_slot, &mut frames_vec, now);
    if injected == frames_vec.len() {
        true
    } else {
        pending.restore_from_options(frames_vec);
        false
    }
}

/// Synchronize one `core_slot`'s live fast-TX flights, unread fast-RX queue,
/// delayed-ACK entry, and `HotRpcConn` state atomically into cold `Endpoint`
/// without clearing `meta.neigh_id` (enabling automatic re-graduation once idle).
///
/// Callers with no additional adapter-specific TX spill should call
/// `handoff.clear(core_slot)` upon receiving [`HandoffOutcome::Synced`].
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn sync_core_slot_to_cold(
    endpoint: &mut Endpoint,
    retx_ring: Option<&mut RpcRetxRing>,
    fifo: Option<&mut ConnTxFifo>,
    pending_rx: Option<&mut PendingFastRx>,
    mut delack_ring: Option<&mut RpcDelayedAckRing>,
    mut conn_delack_slot: Option<&mut u16>,
    handoff: &mut HandoffTracker,
    core_slot: u32,
    now: Instant,
) -> HandoffOutcome {
    let mut clear_delack = || {
        if let (Some(ring), Some(slot_ref)) = (delack_ring.as_deref_mut(), conn_delack_slot.as_deref_mut()) {
            let dslot = *slot_ref;
            if dslot != RPC_NONE_U16 {
                *slot_ref = RPC_NONE_U16;
                ring.retire(dslot);
            }
        }
    };

    let mut tx_injected = false;
    let mut rx_injected = false;
    let mut pto_promoted = false;
    let mut delack_promoted = false;

    // 1. Atomic live-flight TX handoff.
    if let (Some(ring), Some(fifo)) = (retx_ring, fifo)
        && !fifo.is_empty()
    {
        if !inject_conn_tx_fifo_to_cold(endpoint, ring, fifo, core_slot) {
            handoff.mark_pending(core_slot, false, false);
            return HandoffOutcome::Blocked;
        }
        tx_injected = true;
        clear_delack();
        if let Some(is_delack) = handoff.take_pto_flags(core_slot) {
            if is_delack {
                delack_promoted = true;
            } else {
                pto_promoted = true;
            }
            endpoint.rpc_promote_timeout(core_slot, now);
        }
    }

    // 2. Atomic unread fast-RX handoff (strictly AFTER TX flights clear so
    //    `Endpoint::rpc_inject_unread_rx_batch` never sees `hot.has_flight()`).
    if let Some(pending) = pending_rx
        && !pending.is_empty()
    {
        if !inject_pending_fast_rx_to_cold(endpoint, pending, core_slot, now) {
            handoff.mark_pending(core_slot, false, false);
            return HandoffOutcome::Blocked;
        }
        rx_injected = true;
    }

    // 3. Clear any remaining delayed-ACK entry.
    clear_delack();

    // 4. If `HotRpcConn` is still `fast_ok()` (0 flights and 0 unread RX), sync
    //    hot state to cold and clear `RPC_FAST_OK` while preserving `neigh_id`.
    if endpoint
        .rpc_slot_hot(core_slot)
        .is_some_and(HotRpcConn::fast_ok)
        && !endpoint.rpc_inject_fast_flights(core_slot, &[])
    {
        handoff.mark_pending(core_slot, false, false);
        return HandoffOutcome::Blocked;
    }

    // 5. Fire any latched PTO/delack promotion now that cold `Endpoint` owns all state.
    if let Some(is_delack) = handoff.take_pto_flags(core_slot) {
        if is_delack {
            delack_promoted = true;
        } else {
            pto_promoted = true;
        }
        endpoint.rpc_promote_timeout(core_slot, now);
    }

    HandoffOutcome::Synced {
        tx_injected,
        rx_injected,
        pto_promoted,
        delack_promoted,
    }
}
