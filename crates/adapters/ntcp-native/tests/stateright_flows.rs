//! Formal `stateright` exhaustive BFS model checking of `ntcp-native`'s multi-worker
//! 4-tuple ownership, redirect, pending-cookie, overflow-SYN release, direct-RX vs
//! queued-handoff, retained-input, and listener-close lifecycle.
//!
//! Contains BOTH:
//! - **Legacy L3 abstract regression models** (`FlowOwnershipModel`, `RetainedModel`,
//!   `ListenerCloseReservationModel`), which exercise `ntcp_native::ownership_kernel::*`
//!   and abstract worker/inbox/reservation models (distinct from full L4 production proofs); and
//! - **L4 real-production-code Replay-BFS proofs** (`l4_real_shared_flows_*`), which drive
//!   real `ntcp_native::Network` + `SharedFlows` + `Endpoint` instances directly.

mod common;

use ntcp_native::ownership_kernel::{
    ClaimDecision, CookieReserve, FlowMutation, IngressRoute, KernelFlow,
    NonPendingHandoffDecision, PendingDecision, SynRedirectDecision, decide_claim_on_open,
    decide_ingress_route, decide_non_pending_handoff, decide_pending_handoff,
    decide_syn_held_release, decide_syn_redirect, decide_unmatched_cookie_reserve,
};
use stateright::{Checker, Model, Property};

const WORKER_A: usize = 0; // RSS owner for all modeled flows
const WORKER_B: usize = 1; // Sibling worker
const NUM_WORKERS: usize = 2;
const MAX_COOKIE_RETARGET_HOPS: u8 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum CookieMode {
    Overflow,
    Always,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum PktKind {
    Syn,
    RetxSyn,
    CookieAck,
    Data,
    Rst,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct QueuedHandoff {
    flow: usize,
    kind: PktKind,
    held: bool,
    redirected: bool,
    pending_cookie: bool,
    cookie_hops: u8,
    syn_bounces: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum LocalConn {
    None,
    /// Stateful SYN-RCVD child with distinct random ISN generation.
    SynReceived(u8),
    Established,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct FlowWorkerState {
    conn: LocalConn,
    consumed_cookie: bool,
    tx_blocked: bool,
    retained: Vec<u8>, // sequence IDs of retained Data packets (checks strict FIFO)
}

impl Default for FlowWorkerState {
    fn default() -> Self {
        Self {
            conn: LocalConn::None,
            consumed_cookie: false,
            tx_blocked: false,
            retained: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct ClientFlowState {
    syn_sent: bool,
    retx_syn_sent: bool,
    cookie_synack_epoch: Option<u8>,
    stateful_synack_isn: Option<u8>,
    next_isn: u8,
    cookie_ack_sent: bool,
    data_sent: u8,
    rst_sent: bool,
    delivered_data: u8,
    last_delivered_seq: u8,
    fifo_violation: bool,
    accepted_count: u8,
    spurious_rst: bool,
    max_syn_bounces: u8,
}

impl Default for ClientFlowState {
    fn default() -> Self {
        Self {
            syn_sent: false,
            retx_syn_sent: false,
            cookie_synack_epoch: None,
            stateful_synack_isn: None,
            next_isn: 1,
            cookie_ack_sent: false,
            data_sent: 0,
            rst_sent: false,
            delivered_data: 0,
            last_delivered_seq: 0,
            fifo_violation: false,
            accepted_count: 0,
            spurious_rst: false,
            max_syn_bounces: 0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct SystemState<const FLOWS: usize> {
    listener_open: [bool; NUM_WORKERS],
    listener_closing: [bool; NUM_WORKERS],
    registered_in_flows: [bool; NUM_WORKERS],
    listener_ever_closed: [bool; NUM_WORKERS],
    listener_reopened: [bool; NUM_WORKERS],
    /// Current bind-group cookie epoch (bumps when ALL listeners close and a new bind group opens).
    port_epoch: u8,
    listener_epoch: [u8; NUM_WORKERS],
    syn_queue_full: [bool; NUM_WORKERS],
    inboxes: [Vec<QueuedHandoff>; NUM_WORKERS],
    kernel: [KernelFlow; FLOWS],
    workers: [[FlowWorkerState; FLOWS]; NUM_WORKERS],
    clients: [ClientFlowState; FLOWS],
    overflow_freed_once: bool,
    retain_triggered_once: bool,
    requeue_self_dropped: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Action {
    OpenListener(usize),
    CloseListener(usize),
    StartCloseListenerBlocked(usize),
    FinishCloseListener(usize),
    ReopenListener(usize),
    RxAt { worker: usize, flow: usize, kind: PktKind },
    DrainInbox { worker: usize, budget: usize },
    OverflowSynFreeRedirect { worker: usize, flow: usize },
    RetainBlocked { worker: usize, flow: usize },
    ReplayRetained { worker: usize, budget: usize },
}

/// Legacy L3 abstract regression model over `ownership_kernel` + abstract worker/inbox
/// state (distinct from the L4 real-`Network`+`SharedFlows` Replay-BFS proofs
/// `l4_real_shared_flows_*` below).
#[derive(Clone, Copy, Debug)]
struct FlowOwnershipModel<const FLOWS: usize> {
    mode: CookieMode,
    allow_rst: bool,
    allow_overflow_scenario: bool,
    allow_retain_scenario: bool,
    allow_reopen: bool,
    allow_tx_blocked_close: bool,
    inbox_capacity: usize,
    /// True models fixed `inbox.rs:drain_handed` (slot released BEFORE callback).
    /// False models legacy `inbox.rs:drain_handed` (slot held DURING callback).
    release_slot_before_callback: bool,
    /// True models fixed `lib.rs:close_listener` (`flows.unlisten(port)` on close start).
    /// False models legacy behavior (stays registered in `flows` while TX-blocked closing).
    unlisten_on_close_start: bool,
    /// True models fixed `driver.rs:take_syn` preserving `cookie_hops` across SYN redirects.
    /// False models legacy behavior resetting `cookie_hops = 0` on every redirect.
    preserve_syn_hops: bool,
    /// When true, injects legacy Bug #1 (deliver stale `held` handoff locally without
    /// re-verifying authoritative ownership in `flows`).
    inject_bug1_stale_held: bool,
    /// When true, injects legacy Bug #2 (`reserve_pending_cookie` returns `Local` when
    /// `pending.target == me` even after `me` closed its listener, skipping self-enqueue).
    inject_bug2_direct_rx_local: bool,
}

impl<const FLOWS: usize> FlowOwnershipModel<FLOWS> {
    fn has_any_cookie_listener(state: &SystemState<FLOWS>) -> bool {
        state.registered_in_flows.iter().any(|&reg| reg)
    }

    fn candidate_cookie_listener(state: &SystemState<FLOWS>, exclude: usize) -> Option<usize> {
        (0..NUM_WORKERS).find(|&w| w != exclude && state.registered_in_flows[w])
    }

    fn has_stateless_syn_listener(&self, state: &SystemState<FLOWS>, w: usize) -> bool {
        state.listener_open[w]
            && match self.mode {
                CookieMode::Always => true,
                CookieMode::Overflow => state.syn_queue_full[w],
            }
    }

    fn registered_stateless_syn_listener(&self, state: &SystemState<FLOWS>, w: usize) -> bool {
        state.registered_in_flows[w]
            && match self.mode {
                CookieMode::Always => true,
                CookieMode::Overflow => state.syn_queue_full[w],
            }
    }

    fn push_inbox(
        &self,
        state: &mut SystemState<FLOWS>,
        target: usize,
        draining_worker: Option<usize>,
        item: QueuedHandoff,
    ) -> bool {
        let held_slot =
            usize::from(!self.release_slot_before_callback && draining_worker == Some(target));
        if state.inboxes[target].len() + held_slot >= self.inbox_capacity {
            return false;
        }
        state.inboxes[target].push(item);
        true
    }

    fn any_live_owner_or_matching_listener(state: &SystemState<FLOWS>, flow: usize) -> bool {
        let live_owner = state
            .workers
            .iter()
            .any(|w| w[flow].conn == LocalConn::Established);
        let matching_listener = state.clients[flow].cookie_synack_epoch.is_some_and(|epoch| {
            (0..NUM_WORKERS).any(|w| state.listener_open[w] && state.listener_epoch[w] == epoch)
        });
        live_owner || matching_listener
    }

    fn establish_on_worker(
        state: &mut SystemState<FLOWS>,
        w: usize,
        flow: usize,
        from_pending: bool,
        is_cookie_open: bool,
    ) {
        let already_held_tw = false;
        let record = state.kernel[flow].snapshot(w);
        let (mutation, decision) =
            decide_claim_on_open(w, WORKER_A, from_pending, already_held_tw, record, true);
        state.kernel[flow].apply(mutation);
        match decision {
            ClaimDecision::Accepted { .. } => {
                state.workers[w][flow].conn = LocalConn::Established;
                if is_cookie_open {
                    state.workers[w][flow].consumed_cookie = true;
                }
                state.clients[flow].accepted_count += 1;
            }
            ClaimDecision::Rejected => {
                state.workers[w][flow].conn = LocalConn::None;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_local_syn(
        &self,
        state: &mut SystemState<FLOWS>,
        w: usize,
        flow: usize,
        held: bool,
        redirected: bool,
        from_pending: bool,
        handoff_hops: u8,
        syn_bounces: u8,
        draining_worker: Option<usize>,
    ) {
        let before = state.workers[w][flow].conn != LocalConn::None;
        // RSS owner receiving unredirected SYN while not listening -> redirect to sibling!
        if !redirected && !held && !state.registered_in_flows[w] {
            if before {
                return;
            }
            if self.preserve_syn_hops && handoff_hops >= MAX_COOKIE_RETARGET_HOPS {
                return;
            }
            let selected = Self::candidate_cookie_listener(state, w)
                .map(|m| (m, self.registered_stateless_syn_listener(state, m)));
            let record = state.kernel[flow].snapshot(w);
            let (mutation, decision) = decide_syn_redirect(selected, record, true);
            state.kernel[flow].apply(mutation);
            let next_bounces = syn_bounces.saturating_add(1).min(MAX_COOKIE_RETARGET_HOPS + 1);
            let next_hops = if self.preserve_syn_hops { handoff_hops } else { 0 };
            match decision {
                SynRedirectDecision::To { holder, inserted } => {
                    state.clients[flow].max_syn_bounces =
                        state.clients[flow].max_syn_bounces.max(next_bounces);
                    if !self.push_inbox(
                        state,
                        holder,
                        draining_worker,
                        QueuedHandoff {
                            flow,
                            kind: PktKind::Syn,
                            held: true,
                            redirected: true,
                            pending_cookie: false,
                            cookie_hops: next_hops,
                            syn_bounces: next_bounces,
                        },
                    ) && inserted
                    {
                        state.kernel[flow].apply(FlowMutation::RemoveHolder { holder });
                    }
                }
                SynRedirectDecision::Stateless(target) => {
                    state.clients[flow].max_syn_bounces =
                        state.clients[flow].max_syn_bounces.max(next_bounces);
                    let _ = self.push_inbox(
                        state,
                        target,
                        draining_worker,
                        QueuedHandoff {
                            flow,
                            kind: PktKind::Syn,
                            held: false,
                            redirected: true,
                            pending_cookie: false,
                            cookie_hops: next_hops,
                            syn_bounces: next_bounces,
                        },
                    );
                }
                SynRedirectDecision::Full | SynRedirectDecision::Nobody => {}
            }
            return;
        }

        // Deliver SYN to worker `w`'s local endpoint.
        if !before && state.listener_open[w] {
            if self.has_stateless_syn_listener(state, w) {
                // Stateless cookie SYN-ACK: no local child created.
                if !state.clients[flow].cookie_ack_sent && !state.clients[flow].rst_sent {
                    state.clients[flow].cookie_synack_epoch = Some(state.listener_epoch[w]);
                }
            } else {
                // Stateful SYN-RCVD child created with a fresh random server ISN.
                let isn = state.clients[flow].next_isn;
                state.clients[flow].next_isn = isn.saturating_add(1);
                state.workers[w][flow].conn = LocalConn::SynReceived(isn);
                if !state.clients[flow].cookie_ack_sent && !state.clients[flow].rst_sent {
                    state.clients[flow].stateful_synack_isn = Some(isn);
                }
            }
        }

        let after = state.workers[w][flow].conn != LocalConn::None;
        if held {
            if w != WORKER_A && decide_syn_held_release(false, before, after) {
                state.kernel[flow].apply(FlowMutation::RemoveHolder { holder: w });
            }
        } else if !before && after {
            let record = state.kernel[flow].snapshot(w);
            let (mutation, decision) =
                decide_claim_on_open(w, WORKER_A, from_pending, false, record, true);
            state.kernel[flow].apply(mutation);
            if matches!(decision, ClaimDecision::Rejected) {
                state.workers[w][flow].conn = LocalConn::None;
            }
        } else if from_pending {
            state.kernel[flow].apply(FlowMutation::SubPendingRef { member: w });
        }
    }

    fn deliver_local_non_syn(
        &self,
        state: &mut SystemState<FLOWS>,
        w: usize,
        flow: usize,
        kind: PktKind,
        holds_pending_ref: bool,
    ) {
        let mut opened_cookie = false;
        match kind {
            PktKind::CookieAck => match state.workers[w][flow].conn {
                LocalConn::Established => {}
                LocalConn::SynReceived(isn) => {
                    if state.clients[flow].stateful_synack_isn == Some(isn) {
                        state.workers[w][flow].conn = LocalConn::Established;
                        state.clients[flow].accepted_count += 1;
                    }
                }
                LocalConn::None => {
                    if state.listener_open[w]
                        && state.clients[flow].cookie_synack_epoch == Some(state.listener_epoch[w])
                        && !state.workers[w][flow].consumed_cookie
                    {
                        opened_cookie = true;
                        Self::establish_on_worker(state, w, flow, holds_pending_ref, true);
                    } else if state.clients[flow].cookie_ack_sent
                        && !state.clients[flow].rst_sent
                        && Self::any_live_owner_or_matching_listener(state, flow)
                    {
                        // Invalid/closed-port ACK triggers RST!
                        state.clients[flow].spurious_rst = true;
                    }
                }
            },
            PktKind::Data => match state.workers[w][flow].conn {
                LocalConn::Established => {
                    let seq = state.clients[flow].delivered_data + 1;
                    if state.workers[w][flow].tx_blocked {
                        let next_seq = state.clients[flow].delivered_data
                            + state.workers[w][flow].retained.len() as u8
                            + 1;
                        state.workers[w][flow].retained.push(next_seq);
                    } else {
                        if seq <= state.clients[flow].last_delivered_seq {
                            state.clients[flow].fifo_violation = true;
                        }
                        state.clients[flow].last_delivered_seq = seq;
                        state.clients[flow].delivered_data += 1;
                    }
                }
                LocalConn::SynReceived(isn) => {
                    if state.clients[flow].stateful_synack_isn == Some(isn) {
                        state.workers[w][flow].conn = LocalConn::Established;
                        state.clients[flow].accepted_count += 1;
                        let seq = state.clients[flow].delivered_data + 1;
                        state.clients[flow].last_delivered_seq = seq;
                        state.clients[flow].delivered_data += 1;
                    }
                }
                LocalConn::None => {
                    // Data packet has seq > IRS+1, so cookie verification fails -> RST!
                    if state.clients[flow].cookie_ack_sent
                        && !state.clients[flow].rst_sent
                        && Self::any_live_owner_or_matching_listener(state, flow)
                    {
                        state.clients[flow].spurious_rst = true;
                    }
                }
            },
            PktKind::Rst => {
                if state.workers[w][flow].conn != LocalConn::None {
                    state.workers[w][flow].conn = LocalConn::None;
                    state.workers[w][flow].tx_blocked = false;
                    state.workers[w][flow].retained.clear();
                    if w != WORKER_A {
                        state.kernel[flow].apply(FlowMutation::RemoveHolder { holder: w });
                    }
                }
            }
            PktKind::Syn | PktKind::RetxSyn => unreachable!(),
        }
        if holds_pending_ref && !opened_cookie {
            state.kernel[flow].apply(FlowMutation::SubPendingRef { member: w });
        }
    }

    fn try_hand_off_unmatched_cookie(
        &self,
        state: &mut SystemState<FLOWS>,
        w: usize,
        flow: usize,
        kind: PktKind,
        draining_worker: Option<usize>,
    ) -> bool {
        if !Self::has_any_cookie_listener(state) {
            return false;
        }
        if state.workers[w][flow].conn != LocalConn::None {
            return false;
        }
        if state.listener_open[w] {
            return false;
        }
        match kind {
            PktKind::CookieAck | PktKind::Data => {
                let candidate = Self::candidate_cookie_listener(state, w);
                let record = state.kernel[flow].snapshot(w);
                if self.inject_bug2_direct_rx_local
                    && record.pending.is_some_and(|p| p.target == Some(w))
                {
                    // Legacy Bug #2: returned `CookieReserve::Local` even when listener closed!
                    return false;
                }
                let (mutation, decision) = decide_unmatched_cookie_reserve(
                    w,
                    WORKER_A,
                    candidate,
                    |t| state.registered_in_flows[t],
                    record,
                    true,
                    |_| true,
                );
                state.kernel[flow].apply(mutation);
                match decision {
                    CookieReserve::Pending { target, cookie_hops } => {
                        if !self.push_inbox(
                            state,
                            target,
                            draining_worker,
                            QueuedHandoff {
                                flow,
                                kind,
                                held: false,
                                redirected: true,
                                pending_cookie: true,
                                cookie_hops,
                                syn_bounces: 0,
                            },
                        ) {
                            state.kernel[flow].apply(FlowMutation::SubPendingRef { member: target });
                        }
                        true
                    }
                    CookieReserve::Redirected(holder) => {
                        let _ = self.push_inbox(
                            state,
                            holder,
                            draining_worker,
                            QueuedHandoff {
                                flow,
                                kind,
                                held: true,
                                redirected: false,
                                pending_cookie: false,
                                cookie_hops: 0,
                                syn_bounces: 0,
                            },
                        );
                        true
                    }
                    CookieReserve::Full => true,
                    CookieReserve::Local | CookieReserve::None => false,
                }
            }
            PktKind::Rst => {
                let Some(target) = Self::candidate_cookie_listener(state, w) else {
                    return false;
                };
                let _ = self.push_inbox(
                    state,
                    target,
                    draining_worker,
                    QueuedHandoff {
                        flow,
                        kind,
                        held: false,
                        redirected: true,
                        pending_cookie: false,
                        cookie_hops: 0,
                        syn_bounces: 0,
                    },
                );
                true
            }
            PktKind::Syn | PktKind::RetxSyn => false,
        }
    }

    fn handle_direct_rx(
        &self,
        state: &mut SystemState<FLOWS>,
        w: usize,
        flow: usize,
        kind: PktKind,
    ) {
        let local_exists = state.workers[w][flow].conn != LocalConn::None;
        let inlet_pending = !state.inboxes[w].is_empty();
        let record = state.kernel[flow].snapshot(w);

        let route = if self.inject_bug2_direct_rx_local
            && record.holder.is_none()
            && record.pending.is_some_and(|p| p.target == Some(w))
        {
            // Legacy Bug #2: skipped self-enqueue when pending.target == me
            IngressRoute::Local { held: false }
        } else {
            let (mutation, route) = decide_ingress_route(
                w,
                WORKER_A,
                local_exists,
                inlet_pending,
                record,
                |_| true,
            );
            state.kernel[flow].apply(mutation);
            route
        };

        let route_held = match route {
            IngressRoute::HandOff { target, held, pending, cookie_hops } => {
                if !self.push_inbox(
                    state,
                    target,
                    None,
                    QueuedHandoff {
                        flow,
                        kind,
                        held,
                        redirected: pending,
                        pending_cookie: pending,
                        cookie_hops,
                        syn_bounces: 0,
                    },
                ) && pending
                {
                    state.kernel[flow].apply(FlowMutation::SubPendingRef { member: target });
                }
                return;
            }
            IngressRoute::Drop => return,
            IngressRoute::Local { held } => held,
        };

        match kind {
            PktKind::Syn | PktKind::RetxSyn => {
                self.deliver_local_syn(state, w, flow, route_held, false, false, 0, 0, None);
            }
            PktKind::CookieAck | PktKind::Data | PktKind::Rst => {
                if !route_held && self.try_hand_off_unmatched_cookie(state, w, flow, kind, None) {
                    return;
                }
                self.deliver_local_non_syn(state, w, flow, kind, false);
            }
        }
    }

    fn drain_one_handoff(&self, state: &mut SystemState<FLOWS>, w: usize, mut h: QueuedHandoff) {
        let flow = h.flow;
        let local_exists = state.workers[w][flow].conn != LocalConn::None;

        if h.pending_cookie {
            let mut holds_pending_ref = true;
            if !local_exists {
                let has_local_cookie_listener = state.listener_open[w];
                let allow_retarget = h.cookie_hops < MAX_COOKIE_RETARGET_HOPS;
                let candidate = if !has_local_cookie_listener && allow_retarget {
                    Self::candidate_cookie_listener(state, w)
                } else {
                    None
                };
                let record = state.kernel[flow].snapshot(w);
                let (mutation, decision) = decide_pending_handoff(
                    w,
                    WORKER_A,
                    h.cookie_hops,
                    has_local_cookie_listener,
                    allow_retarget,
                    candidate,
                    record,
                    true,
                    |_| true,
                );
                state.kernel[flow].apply(mutation);
                match decision {
                    PendingDecision::DeliverLocal { holds_pending_ref: d } => {
                        holds_pending_ref = d;
                    }
                    PendingDecision::RequeueSelf { target_gen } => {
                        if !self.push_inbox(
                            state,
                            w,
                            Some(w),
                            QueuedHandoff {
                                flow,
                                kind: h.kind,
                                held: false,
                                redirected: true,
                                pending_cookie: true,
                                cookie_hops: target_gen,
                                syn_bounces: h.syn_bounces,
                            },
                        ) {
                            state.requeue_self_dropped = true;
                            state.kernel[flow].apply(FlowMutation::SubPendingRef { member: w });
                        }
                        return;
                    }
                    PendingDecision::Pending { target, to_claimed_owner, next_hops } => {
                        if !self.push_inbox(
                            state,
                            target,
                            Some(w),
                            QueuedHandoff {
                                flow,
                                kind: h.kind,
                                held: false,
                                redirected: true,
                                pending_cookie: true,
                                cookie_hops: if to_claimed_owner { 0 } else { next_hops },
                                syn_bounces: h.syn_bounces,
                            },
                        ) {
                            state.kernel[flow].apply(FlowMutation::SubPendingRef { member: target });
                        }
                        return;
                    }
                    PendingDecision::Redirected(holder) => {
                        let _ = self.push_inbox(
                            state,
                            holder,
                            Some(w),
                            QueuedHandoff {
                                flow,
                                kind: h.kind,
                                held: true,
                                redirected: false,
                                pending_cookie: false,
                                cookie_hops: 0,
                                syn_bounces: h.syn_bounces,
                            },
                        );
                        return;
                    }
                    PendingDecision::ForwardToOwner(owner) => {
                        let _ = self.push_inbox(
                            state,
                            owner,
                            Some(w),
                            QueuedHandoff {
                                flow,
                                kind: h.kind,
                                held: false,
                                redirected: false,
                                pending_cookie: false,
                                cookie_hops: h.cookie_hops.saturating_add(1),
                                syn_bounces: h.syn_bounces,
                            },
                        );
                        return;
                    }
                    PendingDecision::Drop => return,
                    PendingDecision::None => {
                        holds_pending_ref = false;
                    }
                }
            }
            if matches!(h.kind, PktKind::Syn | PktKind::RetxSyn) {
                self.deliver_local_syn(
                    state,
                    w,
                    flow,
                    false,
                    true,
                    holds_pending_ref,
                    h.cookie_hops,
                    h.syn_bounces,
                    Some(w),
                );
            } else {
                self.deliver_local_non_syn(state, w, flow, h.kind, holds_pending_ref);
            }
            return;
        }

        // Non-pending handoff (`take_handoff` in `driver.rs`).
        if !local_exists && !self.inject_bug1_stale_held {
            let has_local_cookie_listener = state.listener_open[w];
            let is_syn = matches!(h.kind, PktKind::Syn | PktKind::RetxSyn);
            let has_local_stateless_syn_listener =
                is_syn && self.has_stateless_syn_listener(state, w);
            let allow_retarget = h.cookie_hops < MAX_COOKIE_RETARGET_HOPS;
            let candidate = if !has_local_cookie_listener && allow_retarget {
                Self::candidate_cookie_listener(state, w)
            } else {
                None
            };
            let record = state.kernel[flow].snapshot(w);
            let (mutation, decision) = decide_non_pending_handoff(
                w,
                WORKER_A,
                h.held,
                is_syn,
                h.redirected,
                h.kind == PktKind::Rst,
                has_local_cookie_listener,
                has_local_stateless_syn_listener,
                allow_retarget,
                candidate,
                record,
                |_| true,
            );
            state.kernel[flow].apply(mutation);
            match decision {
                NonPendingHandoffDecision::DeliverLocal { still_held } => {
                    h.held = still_held;
                }
                NonPendingHandoffDecision::ForwardHeld { holder } => {
                    let _ = self.push_inbox(
                        state,
                        holder,
                        Some(w),
                        QueuedHandoff {
                            flow,
                            kind: h.kind,
                            held: true,
                            redirected: false,
                            pending_cookie: false,
                            cookie_hops: 0,
                            syn_bounces: h.syn_bounces,
                        },
                    );
                    return;
                }
                NonPendingHandoffDecision::ForwardPending {
                    target,
                    to_claimed_owner,
                    next_hops,
                } => {
                    if !self.push_inbox(
                        state,
                        target,
                        Some(w),
                        QueuedHandoff {
                            flow,
                            kind: h.kind,
                            held: false,
                            redirected: true,
                            pending_cookie: true,
                            cookie_hops: if to_claimed_owner { 0 } else { next_hops },
                            syn_bounces: h.syn_bounces,
                        },
                    ) {
                        state.kernel[flow].apply(FlowMutation::SubPendingRef { member: target });
                    }
                    return;
                }
                NonPendingHandoffDecision::ForwardToOwner { owner } => {
                    let next_bounces = if is_syn {
                        let b = h.syn_bounces.saturating_add(1).min(MAX_COOKIE_RETARGET_HOPS + 1);
                        state.clients[flow].max_syn_bounces =
                            state.clients[flow].max_syn_bounces.max(b);
                        b
                    } else {
                        h.syn_bounces
                    };
                    let _ = self.push_inbox(
                        state,
                        owner,
                        Some(w),
                        QueuedHandoff {
                            flow,
                            kind: h.kind,
                            held: false,
                            redirected: false,
                            pending_cookie: false,
                            cookie_hops: h.cookie_hops.saturating_add(1),
                            syn_bounces: next_bounces,
                        },
                    );
                    return;
                }
                NonPendingHandoffDecision::Drop => return,
            }
        }

        if matches!(h.kind, PktKind::Syn | PktKind::RetxSyn) {
            self.deliver_local_syn(
                state,
                w,
                flow,
                h.held,
                h.redirected,
                false,
                h.cookie_hops,
                h.syn_bounces,
                Some(w),
            );
            return;
        }
        if !h.held
            && !h.redirected
            && self.try_hand_off_unmatched_cookie(state, w, flow, h.kind, Some(w))
        {
            return;
        }
        self.deliver_local_non_syn(state, w, flow, h.kind, false);
    }
}

impl<const FLOWS: usize> Model for FlowOwnershipModel<FLOWS> {
    type State = SystemState<FLOWS>;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        let mk = |syn_full_b: bool, pre_cookie: bool| {
            let mut s = SystemState {
                listener_open: [false, true], // Initially sibling B listens, RSS owner A does not
                listener_closing: [false, false],
                registered_in_flows: [false, true],
                listener_ever_closed: [false, false],
                listener_reopened: [false, false],
                port_epoch: 1,
                listener_epoch: [0, 1],
                syn_queue_full: [false, syn_full_b],
                inboxes: [Vec::new(), Vec::new()],
                kernel: core::array::from_fn(|_| KernelFlow::default()),
                workers: core::array::from_fn(|_| {
                    core::array::from_fn(|_| FlowWorkerState::default())
                }),
                clients: core::array::from_fn(|_| ClientFlowState::default()),
                overflow_freed_once: false,
                retain_triggered_once: false,
                requeue_self_dropped: false,
            };
            if pre_cookie {
                for c in &mut s.clients {
                    c.syn_sent = true;
                    c.cookie_synack_epoch = Some(1);
                }
            }
            s
        };
        match self.mode {
            CookieMode::Always => {
                if self.allow_tx_blocked_close {
                    vec![mk(false, false), mk(false, true)]
                } else {
                    vec![mk(false, true)]
                }
            }
            CookieMode::Overflow => vec![mk(false, false), mk(true, false)],
        }
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        // 1. Listener lifecycle: OpenListener / CloseListener / StartCloseListenerBlocked / FinishCloseListener / ReopenListener.
        for w in 0..NUM_WORKERS {
            if !state.listener_open[w] && !state.listener_closing[w] && !state.listener_ever_closed[w] {
                actions.push(Action::OpenListener(w));
            } else if state.listener_open[w] && !state.listener_ever_closed[w] {
                if state.listener_open[1 - w] || self.allow_reopen {
                    actions.push(Action::CloseListener(w));
                }
                if self.allow_tx_blocked_close {
                    actions.push(Action::StartCloseListenerBlocked(w));
                }
            } else if state.listener_closing[w] {
                actions.push(Action::FinishCloseListener(w));
            } else if !state.listener_open[w]
                && !state.listener_closing[w]
                && state.listener_ever_closed[w]
                && !state.listener_reopened[w]
                && self.allow_reopen
            {
                actions.push(Action::ReopenListener(w));
            }
        }

        // 2. Overflow SYN scenario: B's SYN queue fills while a held redirect + queued ACK exist!
        if self.allow_overflow_scenario
            && self.mode == CookieMode::Overflow
            && !state.overflow_freed_once
            && state.listener_open[WORKER_B]
        {
            for flow in 0..FLOWS {
                if state.clients[flow].cookie_synack_epoch == Some(state.listener_epoch[WORKER_B])
                    && !state.clients[flow].rst_sent
                    && !state.clients[flow].cookie_ack_sent
                    && state.clients[flow].accepted_count == 0
                    && state.workers[WORKER_B][flow].conn == LocalConn::None
                    && state.workers[WORKER_A][flow].conn == LocalConn::None
                    && state.kernel[flow].holder.is_none()
                    && state.kernel[flow].pending.is_none()
                {
                    actions.push(Action::OverflowSynFreeRedirect { worker: WORKER_B, flow });
                }
            }
        }

        // 3. Direct RX at RSS-owner A AND direct RX at sibling B!
        for flow in 0..FLOWS {
            let c = &state.clients[flow];
            if c.rst_sent {
                continue;
            }
            if !c.syn_sent {
                actions.push(Action::RxAt { worker: WORKER_A, flow, kind: PktKind::Syn });
            } else if self.mode == CookieMode::Overflow
                && !c.retx_syn_sent
                && !c.cookie_ack_sent
                && state.inboxes[WORKER_B].len() < 3
            {
                actions.push(Action::RxAt { worker: WORKER_A, flow, kind: PktKind::RetxSyn });
            }

            if (c.cookie_synack_epoch.is_some() || c.stateful_synack_isn.is_some())
                && !c.cookie_ack_sent
            {
                actions.push(Action::RxAt { worker: WORKER_A, flow, kind: PktKind::CookieAck });
            }

            // Follow-up Data after 3WHS CookieAck: can arrive at RSS owner A OR directly at B!
            if c.cookie_ack_sent && c.data_sent < 1 {
                actions.push(Action::RxAt { worker: WORKER_A, flow, kind: PktKind::Data });
                // Direct RX at sibling B models the exact listener-migration / budget-2 race (#2)!
                actions.push(Action::RxAt { worker: WORKER_B, flow, kind: PktKind::Data });
            }

            if self.allow_rst && c.cookie_ack_sent && !c.rst_sent {
                actions.push(Action::RxAt { worker: WORKER_A, flow, kind: PktKind::Rst });
            }
        }

        // 4. DrainInbox(w, budget=1 | 2).
        for w in 0..NUM_WORKERS {
            if !state.inboxes[w].is_empty() {
                actions.push(Action::DrainInbox { worker: w, budget: 1 });
                if state.inboxes[w].len() >= 2 {
                    actions.push(Action::DrainInbox { worker: w, budget: 2 });
                }
            }
        }

        // 5. RetainBlocked / ReplayRetained(w, budget=1).
        if self.allow_retain_scenario {
            for w in 0..NUM_WORKERS {
                for flow in 0..FLOWS {
                    if state.workers[w][flow].conn == LocalConn::Established
                        && !state.workers[w][flow].tx_blocked
                        && !state.retain_triggered_once
                        && state.clients[flow].data_sent < 1
                    {
                        actions.push(Action::RetainBlocked { worker: w, flow });
                    }
                }
                if state.workers[w].iter().any(|fw| !fw.retained.is_empty() || fw.tx_blocked) {
                    actions.push(Action::ReplayRetained { worker: w, budget: 1 });
                }
            }
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut state = last_state.clone();
        match action {
            Action::OpenListener(w) => {
                let was_empty = !state.registered_in_flows.iter().any(|&o| o);
                if was_empty {
                    state.port_epoch = state.port_epoch.saturating_add(1);
                }
                state.listener_open[w] = true;
                state.registered_in_flows[w] = true;
                state.listener_epoch[w] = state.port_epoch;
            }
            Action::CloseListener(w) => {
                state.listener_open[w] = false;
                state.registered_in_flows[w] = false;
                state.listener_epoch[w] = 0;
                state.listener_ever_closed[w] = true;
            }
            Action::StartCloseListenerBlocked(w) => {
                state.listener_open[w] = false;
                state.listener_closing[w] = true;
                state.listener_epoch[w] = 0;
                if self.unlisten_on_close_start {
                    state.registered_in_flows[w] = false;
                }
            }
            Action::FinishCloseListener(w) => {
                state.listener_closing[w] = false;
                state.registered_in_flows[w] = false;
                state.listener_ever_closed[w] = true;
            }
            Action::ReopenListener(w) => {
                let was_empty = !state.registered_in_flows.iter().any(|&o| o);
                if was_empty {
                    state.port_epoch = state.port_epoch.saturating_add(1);
                }
                state.listener_open[w] = true;
                state.registered_in_flows[w] = true;
                state.listener_epoch[w] = state.port_epoch;
                state.listener_reopened[w] = true;
            }
            Action::OverflowSynFreeRedirect { worker, flow } => {
                // Exact Astra Bug #1 Overflow sequence:
                // 1) A redirects retx SYN (`held: true`) + original cookie ACK (`held: true`)
                //    into B's inbox while `map[flow] = B`.
                // 2) B's SYN queue becomes full (`Overflow` stateless mode) -> B drains the
                //    retx SYN, emits stateless cookie SYN-ACK (no local child), and releases
                //    `map[flow] = B` while the old `held` CookieAck stays queued in B's inbox!
                state.overflow_freed_once = true;
                state.kernel[flow].apply(FlowMutation::InsertHolder { holder: worker });
                let retx_syn = QueuedHandoff {
                    flow,
                    kind: PktKind::RetxSyn,
                    held: true,
                    redirected: true,
                    pending_cookie: false,
                    cookie_hops: 0,
                    syn_bounces: 0,
                };
                let _ = self.push_inbox(
                    &mut state,
                    worker,
                    None,
                    QueuedHandoff {
                        flow,
                        kind: PktKind::CookieAck,
                        held: true,
                        redirected: false,
                        pending_cookie: false,
                        cookie_hops: 0,
                        syn_bounces: 0,
                    },
                );
                state.clients[flow].retx_syn_sent = true;
                state.syn_queue_full[worker] = true;
                // B drains the retx SYN first -> Overflow full -> stateless cookie + releases redirect!
                self.drain_one_handoff(&mut state, worker, retx_syn);
            }
            Action::RxAt { worker, flow, kind } => {
                match kind {
                    PktKind::Syn => state.clients[flow].syn_sent = true,
                    PktKind::RetxSyn => state.clients[flow].retx_syn_sent = true,
                    PktKind::CookieAck => state.clients[flow].cookie_ack_sent = true,
                    PktKind::Data => state.clients[flow].data_sent += 1,
                    PktKind::Rst => state.clients[flow].rst_sent = true,
                }
                self.handle_direct_rx(&mut state, worker, flow, kind);
            }
            Action::DrainInbox { worker, budget } => {
                // Matches `driver.rs:1570-1573`: `take_handoffs(budget.div_ceil(2))`
                // for budget 1 -> drains 1; for budget 2 -> drains 1 or 2.
                let take = budget.min(state.inboxes[worker].len());
                for _ in 0..take {
                    let h = state.inboxes[worker].remove(0);
                    self.drain_one_handoff(&mut state, worker, h);
                }
            }
            Action::RetainBlocked { worker, flow } => {
                state.retain_triggered_once = true;
                state.workers[worker][flow].tx_blocked = true;
            }
            Action::ReplayRetained { worker, budget } => {
                // Unblock TX and replay up to `budget` retained packets in strict FIFO.
                let mut replayed = 0usize;
                for flow in 0..FLOWS {
                    state.workers[worker][flow].tx_blocked = false;
                    while replayed < budget && !state.workers[worker][flow].retained.is_empty() {
                        let seq = state.workers[worker][flow].retained.remove(0);
                        if state.workers[worker][flow].conn == LocalConn::Established {
                            if seq <= state.clients[flow].last_delivered_seq {
                                state.clients[flow].fifo_violation = true;
                            }
                            state.clients[flow].last_delivered_seq = seq;
                            state.clients[flow].delivered_data += 1;
                        }
                        replayed += 1;
                    }
                }
            }
        }
        Some(state)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("unique_owner", |_, state| {
                (0..FLOWS).all(|flow| {
                    let live_established = state
                        .workers
                        .iter()
                        .filter(|w| w[flow].conn == LocalConn::Established)
                        .count();
                    let live_any = state
                        .workers
                        .iter()
                        .filter(|w| w[flow].conn != LocalConn::None)
                        .count();
                    live_established <= 1
                        && live_any <= 1
                        && (state.clients[flow].rst_sent
                            || state.clients[flow].accepted_count <= 1)
                })
            }),
            Property::<Self>::always("no_spurious_rst", |_, state| {
                state.clients.iter().all(|c| !c.spurious_rst)
            }),
            Property::<Self>::always("no_pending_ref_leak_and_delivery", |_, state| {
                let all_inboxes_empty = state.inboxes.iter().all(Vec::is_empty);
                let all_retained_empty = state
                    .workers
                    .iter()
                    .all(|w| w.iter().all(|fw| fw.retained.is_empty()));
                if state.clients.iter().any(|c| c.fifo_violation) {
                    return false;
                }
                if all_inboxes_empty && all_retained_empty {
                    for flow in 0..FLOWS {
                        if state.kernel[flow].pending_total() != 0
                            || state.kernel[flow].pending.is_some()
                        {
                            return false;
                        }
                        let c = &state.clients[flow];
                        let has_live_owner = state
                            .workers
                            .iter()
                            .any(|w| w[flow].conn == LocalConn::Established);
                        if !c.rst_sent
                            && has_live_owner
                            && c.delivered_data != c.data_sent
                        {
                            return false;
                        }
                    }
                }
                true
            }),
            Property::<Self>::always("no_requeue_self_drop", |_, state| {
                !state.requeue_self_dropped
            }),
            Property::<Self>::always("no_unbounded_syn_bounce", |_, state| {
                state.clients.iter().all(|c| c.max_syn_bounces <= MAX_COOKIE_RETARGET_HOPS)
            }),
        ]
    }
}

#[test]
fn stateright_bfs_overflow_handoff_stale_held_ack_and_retain() {
    let model = FlowOwnershipModel::<1> {
        mode: CookieMode::Overflow,
        allow_rst: true,
        allow_overflow_scenario: true,
        allow_retain_scenario: true,
        allow_reopen: true,
        allow_tx_blocked_close: false,
        inbox_capacity: 8,
        release_slot_before_callback: true,
        unlisten_on_close_start: true,
        preserve_syn_hops: true,
        inject_bug1_stale_held: false,
        inject_bug2_direct_rx_local: false,
    };
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 500, "expected nontrivial Overflow BFS state space, got {states}");
    eprintln!(
        "[Legacy L3 abstract FlowOwnershipModel] overflow_handoff_stale_held_ack_and_retain: proved 5 properties across {states} unique states"
    );
}

#[test]
fn stateright_bfs_always_two_flows_listener_migration_direct_rx() {
    let model = FlowOwnershipModel::<2> {
        mode: CookieMode::Always,
        allow_rst: false,
        allow_overflow_scenario: false,
        allow_retain_scenario: false,
        allow_reopen: false,
        allow_tx_blocked_close: false,
        inbox_capacity: 8,
        release_slot_before_callback: true,
        unlisten_on_close_start: true,
        preserve_syn_hops: true,
        inject_bug1_stale_held: false,
        inject_bug2_direct_rx_local: false,
    };
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 500, "expected nontrivial Always 2-flow BFS state space, got {states}");
    eprintln!(
        "[Legacy L3 abstract FlowOwnershipModel] always_two_flows_listener_migration_direct_rx: proved 5 properties across {states} unique states"
    );
}

#[test]
fn stateright_bfs_retained_per_owner_fifo_and_fairness() {
    /// Legacy L3 abstract regression model of `RetainedQueue`'s O(1) per-owner FIFO
    /// scheduling across 3 owners (up to 2 packets each), arbitrary TX block/unblock
    /// transitions, budget=1|2 replay, and cookie-open owner rekeying (distinct from the
    /// L4 real-`Network`+`SharedFlows` Replay-BFS proofs `l4_real_shared_flows_*`).
    #[derive(Clone, Debug, Eq, PartialEq, Hash)]
    struct RetainedState {
        order: Vec<u8>,
        chains: [Vec<u8>; 3],
        blocked: [bool; 3],
        sent: [u8; 3],
        delivered: [u8; 3],
        last_seq: [u8; 3],
        fifo_violation: bool,
        duplicate_order: bool,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    enum RetainedAct {
        Push(u8),
        ToggleBlock(u8),
        Replay(usize),
    }

    struct RetainedModel;

    impl Model for RetainedModel {
        type State = RetainedState;
        type Action = RetainedAct;

        fn init_states(&self) -> Vec<Self::State> {
            vec![RetainedState {
                order: Vec::new(),
                chains: [Vec::new(), Vec::new(), Vec::new()],
                blocked: [true, true, false],
                sent: [0; 3],
                delivered: [0; 3],
                last_seq: [0; 3],
                fifo_violation: false,
                duplicate_order: false,
            }]
        }

        fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
            for owner in 0..3u8 {
                if state.sent[owner as usize] < 2 {
                    actions.push(RetainedAct::Push(owner));
                }
                if state.blocked[owner as usize] {
                    actions.push(RetainedAct::ToggleBlock(owner));
                }
            }
            if !state.order.is_empty() {
                actions.push(RetainedAct::Replay(1));
                actions.push(RetainedAct::Replay(2));
            }
        }

        fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
            let mut s = last.clone();
            match action {
                RetainedAct::Push(o) => {
                    let idx = o as usize;
                    s.sent[idx] += 1;
                    let seq = s.sent[idx];
                    let was_empty = s.chains[idx].is_empty();
                    s.chains[idx].push(seq);
                    if was_empty {
                        if s.order.contains(&o) {
                            s.duplicate_order = true;
                        }
                        s.order.push(o);
                    }
                }
                RetainedAct::ToggleBlock(o) => {
                    s.blocked[o as usize] = false;
                }
                RetainedAct::Replay(limit) => {
                    let mut owners_left = s.order.len();
                    let mut attempts = 0usize;
                    while attempts < limit && owners_left != 0 {
                        let owner = s.order.remove(0);
                        owners_left -= 1;
                        attempts += 1;
                        let idx = owner as usize;
                        if s.blocked[idx] {
                            // Strictly O(1) rotation of multi-packet owner to back of `order`!
                            s.order.push(owner);
                            continue;
                        }
                        let owners_before = s.order.len();
                        let seq = s.chains[idx].remove(0);
                        if seq <= s.last_seq[idx] {
                            s.fifo_violation = true;
                        }
                        s.last_seq[idx] = seq;
                        s.delivered[idx] += 1;
                        if !s.chains[idx].is_empty() {
                            s.order.push(owner);
                        }
                        owners_left = owners_left.saturating_add(s.order.len().saturating_sub(owners_before));
                    }
                }
            }
            Some(s)
        }

        fn properties(&self) -> Vec<Property<Self>> {
            vec![
                Property::<Self>::always("per_owner_strict_fifo_and_unique_order", |_, s| {
                    !s.fifo_violation
                        && !s.duplicate_order
                        && s.order.len() == s.chains.iter().filter(|c| !c.is_empty()).count()
                }),
                Property::<Self>::always("no_lost_packets_when_empty", |_, s| {
                    if s.order.is_empty() {
                        s.delivered == s.sent
                    } else {
                        true
                    }
                }),
            ]
        }
    }

    let checker = RetainedModel.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 500, "expected nontrivial RetainedQueue BFS state space, got {states}");
    eprintln!(
        "[Legacy L3 abstract RetainedModel] retained_per_owner_fifo_and_fairness: proved 2 properties across {states} unique states"
    );
}

#[test]
fn stateright_bfs_always_single_flow_reopen_rst_and_retain() {
    let model = FlowOwnershipModel::<1> {
        mode: CookieMode::Always,
        allow_rst: true,
        allow_overflow_scenario: false,
        allow_retain_scenario: true,
        allow_reopen: true,
        allow_tx_blocked_close: false,
        inbox_capacity: 8,
        release_slot_before_callback: true,
        unlisten_on_close_start: true,
        preserve_syn_hops: true,
        inject_bug1_stale_held: false,
        inject_bug2_direct_rx_local: false,
    };
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 200, "expected nontrivial Always 1-flow BFS state space, got {states}");
    eprintln!(
        "[Legacy L3 abstract FlowOwnershipModel] always_single_flow_reopen_rst_and_retain: proved 5 properties across {states} unique states"
    );
}

#[test]
fn stateright_bfs_bounded_inbox_cap2_requeue_self_and_tx_blocked_closing_syn_bounce() {
    // Round-8 Model #1 upgrade:
    // 1) Bounded inbox CAP=2 with slot released BEFORE callback proves zero RequeueSelf drops
    //    AND zero unbounded SYN bounces when a TX-blocked listener closes.
    let fixed_model = FlowOwnershipModel::<1> {
        mode: CookieMode::Always,
        allow_rst: false,
        allow_overflow_scenario: false,
        allow_retain_scenario: false,
        allow_reopen: true,
        allow_tx_blocked_close: true,
        inbox_capacity: 2,
        release_slot_before_callback: true,
        unlisten_on_close_start: true,
        preserve_syn_hops: true,
        inject_bug1_stale_held: false,
        inject_bug2_direct_rx_local: false,
    };
    let checker = fixed_model.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 500, "expected nontrivial bounded CAP=2 + closing-listener state space, got {states}");
    eprintln!(
        "[Legacy L3 abstract FlowOwnershipModel] bounded_inbox_cap2_requeue_self_and_tx_blocked_closing_syn_bounce: proved 5 properties across {states} unique states"
    );

    // Negative check A (P2 #20a): legacy slot-held-during-callback on CAP=2 MUST fail `no_requeue_self_drop`!
    let legacy_inbox_model = FlowOwnershipModel::<1> {
        release_slot_before_callback: false,
        allow_tx_blocked_close: false,
        ..fixed_model
    };
    let legacy_inbox_checker = legacy_inbox_model.checker().threads(num_threads()).spawn_bfs().join();
    assert!(
        legacy_inbox_checker.discovery("no_requeue_self_drop").is_some(),
        "Model #1 MUST catch P2 #20a (full-inbox CAP=2 RequeueSelf CpuBacklog drop when slot held during callback)"
    );

    // Negative check B (P2 #20b): legacy TX-blocked closing listener staying registered in flows
    // with hop-resetting SYN redirect MUST fail `no_unbounded_syn_bounce`!
    let legacy_bounce_model = FlowOwnershipModel::<1> {
        allow_reopen: false,
        unlisten_on_close_start: false,
        preserve_syn_hops: false,
        ..fixed_model
    };
    let legacy_bounce_checker = legacy_bounce_model.checker().threads(num_threads()).spawn_bfs().join();
    assert!(
        legacy_bounce_checker.discovery("no_unbounded_syn_bounce").is_some(),
        "Model #1 MUST catch P2 #20b (unbounded SYN ping-pong on TX-blocked closing listener)"
    );
}

#[test]
fn stateright_negative_check_catches_bug1_and_bug2() {
    // Negative sanity check 1: legacy stale-`held` ACK delivery MUST fail `unique_owner`!
    let bug1_model = FlowOwnershipModel::<1> {
        mode: CookieMode::Overflow,
        allow_rst: false,
        allow_overflow_scenario: true,
        allow_retain_scenario: false,
        allow_reopen: false,
        allow_tx_blocked_close: false,
        inbox_capacity: 8,
        release_slot_before_callback: true,
        unlisten_on_close_start: true,
        preserve_syn_hops: true,
        inject_bug1_stale_held: true,
        inject_bug2_direct_rx_local: false,
    };
    let bug1_checker = bug1_model.checker().threads(num_threads()).spawn_bfs().join();
    assert!(
        bug1_checker.discovery("unique_owner").is_some(),
        "model MUST catch legacy Bug #1 (duplicate Established accept on stale held ACK)"
    );

    // Negative sanity check 2: legacy direct-RX `CookieReserve::Local` MUST fail `no_spurious_rst`!
    let bug2_model = FlowOwnershipModel::<2> {
        mode: CookieMode::Always,
        allow_rst: false,
        allow_overflow_scenario: false,
        allow_retain_scenario: false,
        allow_reopen: false,
        allow_tx_blocked_close: false,
        inbox_capacity: 8,
        release_slot_before_callback: true,
        unlisten_on_close_start: true,
        preserve_syn_hops: true,
        inject_bug1_stale_held: false,
        inject_bug2_direct_rx_local: true,
    };
    let bug2_checker = bug2_model.checker().threads(num_threads()).spawn_bfs().join();
    assert!(
        bug2_checker.discovery("no_spurious_rst").is_some(),
        "model MUST catch legacy Bug #2 (spurious RST on listener migration direct RX)"
    );
}

// ============================================================================
// Legacy L3 abstract Model #7 (Round-8 / Round-10): Listener Close x Stateful
//            Children x Delayed Core Close x Reserved Stateless SYN-ACK x Rebind
//            (distinct from the L4 real-Network+SharedFlows Replay-BFS proofs
//            `l4_real_shared_flows_*` below)
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Model7ChildState {
    QueuedSynAck,
    ReservedOutput,
    Reset,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Model7Child {
    listener_gen: u8,
    state: Model7ChildState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Model7Reservation {
    listener_gen: u8,
    attempt_id: u8,
    tx_blocked: bool,
    prepared: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct Model7State {
    /// Whether `Network` / caller API considers the current listener open.
    listener_active: bool,
    listener_gen: u8,
    /// Generation closed by `Network::close_listener()` -> `Ok(())` whose core
    /// `Endpoint::close_listener()` was delayed by `Err(OutputReserved)`.
    delayed_core_close_gen: Option<u8>,
    /// Generation accepted by core `Endpoint::close_listener()` -> `Ok(())` whose
    /// half-open children are still awaiting incremental `cleanup_one()`.
    core_cleanup_gen: Option<u8>,
    /// Up to 2 half-open stateful children, each independently in
    /// `{QueuedSynAck, ReservedOutput, Reset}`.
    children: Vec<Model7Child>,
    /// Queued stateless cookie SYN-ACKs in `Endpoint.control`, tagged with `listener_gen`.
    queued_synacks: Vec<u8>,
    reserved: Option<Model7Reservation>,
    /// Caller-held `(listener_gen, attempt_id)` tokens retained across close/rebind.
    held_attempts: Vec<(u8, u8)>,
    /// Bitmask of listener generations for which `close_listener()` has returned `Ok(())`.
    closed_gens_mask: u8,
    next_attempt_id: u8,
    post_close_prepared: bool,
    post_close_committed: bool,
    stale_synack_after_close_ok: bool,
    rebind_failed: bool,
    fresh_reserve_blocked_by_stale: bool,
    fresh_committed_after_rebind: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Model7Action {
    SynStatelessArrive,
    SynStatefulArrive,
    PollReserveStateless,
    PollReserveChild(usize),
    CompleteChildTx(usize),
    AbandonChildTx(usize),
    TxBlockStateless,
    PrepareSubmitStateless(usize),
    CommitSubmitStateless(usize),
    AbandonOrRejectStateless(usize),
    CloseListener,
    RetryDelayedCoreClose,
    CleanupOneChild,
    RebindAndListen,
}

/// Legacy L3 abstract regression model of listener close vs. stateful children
/// and reserved stateless SYN-ACKs (distinct from the L4 real-`Network`+`SharedFlows`
/// Replay-BFS proofs `l4_real_shared_flows_*` below).
#[derive(Clone, Copy, Debug)]
struct ListenerCloseReservationModel {
    /// True models legacy `31af6e46` (P1 #17): closed listener's reserved stateless
    /// SYN-ACK stays alive across `close_listener`.
    inject_legacy_p1_17: bool,
    /// False models `c325949a` (P1 #6): `close_listener` leaves >1 half-open stateful
    /// children un-aborted until incremental `cleanup_one()`, allowing `poll_transmit`
    /// to emit a closed listener's half-open child's SYN-ACK after `close_listener` returns `Ok`.
    eager_suppress_half_open_children: bool,
    /// False models `c325949a` (P2 #13): core `close_listener()` returns `Err(OutputReserved)`
    /// BEFORE purging `self.control` queued stateless replies while `Network::close_listener()`
    /// already returned `Ok`, allowing queued cookie SYN-ACKs to be polled and emitted!
    purge_control_on_close_ok: bool,
}

impl Model for ListenerCloseReservationModel {
    type State = Model7State;
    type Action = Model7Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![Model7State {
            listener_active: true,
            listener_gen: 1,
            delayed_core_close_gen: None,
            core_cleanup_gen: None,
            children: Vec::new(),
            queued_synacks: Vec::new(),
            reserved: None,
            held_attempts: Vec::new(),
            closed_gens_mask: 0,
            next_attempt_id: 1,
            post_close_prepared: false,
            post_close_committed: false,
            stale_synack_after_close_ok: false,
            rebind_failed: false,
            fresh_reserve_blocked_by_stale: false,
            fresh_committed_after_rebind: false,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.listener_active {
            if state.queued_synacks.len() < 2 {
                actions.push(Model7Action::SynStatelessArrive);
            }
            if state.children.len() < 2 {
                actions.push(Model7Action::SynStatefulArrive);
            }
            actions.push(Model7Action::CloseListener);
        } else if state.listener_gen < 2 && state.delayed_core_close_gen.is_none() {
            actions.push(Model7Action::RebindAndListen);
        }
        if state.delayed_core_close_gen.is_some() {
            actions.push(Model7Action::RetryDelayedCoreClose);
        }
        if state.core_cleanup_gen.is_some() {
            actions.push(Model7Action::CleanupOneChild);
        }
        if !state.queued_synacks.is_empty() && state.next_attempt_id < 5 {
            actions.push(Model7Action::PollReserveStateless);
        }
        for (i, ch) in state.children.iter().enumerate() {
            match ch.state {
                Model7ChildState::QueuedSynAck => {
                    actions.push(Model7Action::PollReserveChild(i));
                }
                Model7ChildState::ReservedOutput => {
                    actions.push(Model7Action::CompleteChildTx(i));
                    actions.push(Model7Action::AbandonChildTx(i));
                }
                Model7ChildState::Reset => {}
            }
        }
        if let Some(r) = state.reserved
            && !r.tx_blocked
        {
            actions.push(Model7Action::TxBlockStateless);
        }
        for i in 0..state.held_attempts.len() {
            actions.push(Model7Action::PrepareSubmitStateless(i));
            actions.push(Model7Action::CommitSubmitStateless(i));
            actions.push(Model7Action::AbandonOrRejectStateless(i));
        }
    }

    fn next_state(&self, last: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut s = last.clone();
        let is_closed = |mask: u8, lgen: u8| (mask & (1u8 << lgen)) != 0;
        let finish_core_close = |s: &mut Model7State, closing_gen: u8, eager: bool, legacy_p1_17: bool| {
            s.queued_synacks.retain(|&g| g != closing_gen);
            if !legacy_p1_17
                && s.reserved.is_some_and(|r| r.listener_gen == closing_gen)
            {
                s.reserved = None;
            }
            if eager {
                for ch in &mut s.children {
                    if ch.listener_gen == closing_gen {
                        ch.state = Model7ChildState::Reset;
                    }
                }
                s.children.retain(|ch| ch.listener_gen != closing_gen);
                s.core_cleanup_gen = None;
            } else if s.children.iter().any(|ch| ch.listener_gen == closing_gen) {
                s.core_cleanup_gen = Some(closing_gen);
            } else {
                s.core_cleanup_gen = None;
            }
        };

        match action {
            Model7Action::SynStatelessArrive => {
                if s.listener_active && s.queued_synacks.len() < 2 {
                    s.queued_synacks.push(s.listener_gen);
                }
            }
            Model7Action::SynStatefulArrive => {
                if s.listener_active && s.children.len() < 2 {
                    s.children.push(Model7Child {
                        listener_gen: s.listener_gen,
                        state: Model7ChildState::QueuedSynAck,
                    });
                }
            }
            Model7Action::PollReserveStateless => {
                if let Some(r) = s.reserved {
                    let front_gen = s.queued_synacks[0];
                    if !is_closed(s.closed_gens_mask, front_gen)
                        && is_closed(s.closed_gens_mask, r.listener_gen)
                    {
                        s.fresh_reserve_blocked_by_stale = true;
                    }
                    return Some(s);
                }
                let lgen = s.queued_synacks.remove(0);
                if is_closed(s.closed_gens_mask, lgen) {
                    // Polling & reserving a queued stateless cookie SYN-ACK for a listener
                    // whose `close_listener()` already returned `Ok` violates the universal
                    // invariant (P2 #13)!
                    s.stale_synack_after_close_ok = true;
                }
                let aid = s.next_attempt_id;
                s.next_attempt_id = aid.saturating_add(1);
                s.reserved = Some(Model7Reservation {
                    listener_gen: lgen,
                    attempt_id: aid,
                    tx_blocked: false,
                    prepared: false,
                });
                if s.held_attempts.len() < 2 {
                    s.held_attempts.push((lgen, aid));
                }
            }
            Model7Action::PollReserveChild(idx) => {
                // In `Endpoint::poll_transmit_inner`, one `cleanup_one()` runs before selecting
                // output; if a second child of the closed listener remains `QueuedSynAck`,
                // `poll_transmit` selects and emits its stale SYN-ACK!
                if let Some(cgen) = s.core_cleanup_gen {
                    if let Some(pos) = s.children.iter().rposition(|c| c.listener_gen == cgen) {
                        if s.children[pos].state != Model7ChildState::ReservedOutput {
                            s.children.remove(pos);
                            if !s.children.iter().any(|c| c.listener_gen == cgen) {
                                s.core_cleanup_gen = None;
                            }
                            if pos == idx {
                                return Some(s);
                            }
                        }
                    }
                }
                if idx < s.children.len() && s.children[idx].state == Model7ChildState::QueuedSynAck {
                    let lgen = s.children[idx].listener_gen;
                    if is_closed(s.closed_gens_mask, lgen) {
                        // A half-open stateful child of a closed listener emitted a SYN-ACK
                        // AFTER `close_listener()` returned `Ok` (P1 #6)!
                        s.stale_synack_after_close_ok = true;
                    }
                    s.children[idx].state = Model7ChildState::ReservedOutput;
                }
            }
            Model7Action::CompleteChildTx(idx) => {
                if idx < s.children.len() && s.children[idx].state == Model7ChildState::ReservedOutput {
                    let lgen = s.children[idx].listener_gen;
                    if is_closed(s.closed_gens_mask, lgen) {
                        s.stale_synack_after_close_ok = true;
                    }
                    s.children[idx].state = Model7ChildState::Reset;
                }
            }
            Model7Action::AbandonChildTx(idx) => {
                if idx < s.children.len() && s.children[idx].state == Model7ChildState::ReservedOutput {
                    s.children[idx].state = Model7ChildState::Reset;
                }
            }
            Model7Action::TxBlockStateless => {
                if let Some(r) = &mut s.reserved {
                    r.tx_blocked = true;
                }
            }
            Model7Action::PrepareSubmitStateless(idx) => {
                let (lgen, aid) = s.held_attempts[idx];
                if let Some(r) = &mut s.reserved
                    && r.attempt_id == aid
                {
                    let passes = self.inject_legacy_p1_17 || !is_closed(s.closed_gens_mask, r.listener_gen);
                    if passes {
                        r.prepared = true;
                        if is_closed(s.closed_gens_mask, lgen) {
                            s.post_close_prepared = true;
                        }
                    }
                }
            }
            Model7Action::CommitSubmitStateless(idx) => {
                let (lgen, aid) = s.held_attempts[idx];
                if let Some(r) = s.reserved
                    && r.attempt_id == aid
                {
                    let passes = self.inject_legacy_p1_17 || !is_closed(s.closed_gens_mask, r.listener_gen);
                    if passes {
                        s.reserved = None;
                        s.held_attempts.remove(idx);
                        if is_closed(s.closed_gens_mask, lgen) {
                            s.post_close_committed = true;
                        } else if lgen >= 2 {
                            s.fresh_committed_after_rebind = true;
                        }
                    }
                }
            }
            Model7Action::AbandonOrRejectStateless(idx) => {
                let (_, aid) = s.held_attempts.remove(idx);
                if s.reserved.is_some_and(|r| r.attempt_id == aid) {
                    s.reserved = None;
                }
            }
            Model7Action::CloseListener => {
                let closing_gen = s.listener_gen;
                // `Network::close_listener()` returns `Ok(())` immediately!
                s.listener_active = false;
                s.closed_gens_mask |= 1u8 << closing_gen;
                // `cancel_listener_stateless_tx` clears any already-reserved stateless attempt
                // unless legacy P1 #17 is injected.
                if !self.inject_legacy_p1_17
                    && s.reserved.is_some_and(|r| r.listener_gen == closing_gen)
                {
                    s.reserved = None;
                }
                let any_child_reserved = s.children.iter().any(|c| {
                    c.listener_gen == closing_gen && c.state == Model7ChildState::ReservedOutput
                });
                if any_child_reserved {
                    // Core `Endpoint::close_listener()` returns `Err(OutputReserved)`!
                    // Under `purge_control_on_close_ok == false` (c325949a), `self.control`
                    // queued stateless replies AND non-reserved children remain live!
                    s.delayed_core_close_gen = Some(closing_gen);
                    if self.purge_control_on_close_ok {
                        s.queued_synacks.retain(|&g| g != closing_gen);
                    }
                    if self.eager_suppress_half_open_children {
                        for ch in &mut s.children {
                            if ch.listener_gen == closing_gen
                                && ch.state == Model7ChildState::QueuedSynAck
                            {
                                ch.state = Model7ChildState::Reset;
                            }
                        }
                        // Also cancel/discard the reserved child's SYN-ACK so it cannot commit.
                        for ch in &mut s.children {
                            if ch.listener_gen == closing_gen
                                && ch.state == Model7ChildState::ReservedOutput
                            {
                                ch.state = Model7ChildState::Reset;
                            }
                        }
                    }
                } else {
                    finish_core_close(
                        &mut s,
                        closing_gen,
                        self.eager_suppress_half_open_children,
                        self.inject_legacy_p1_17,
                    );
                }
            }
            Model7Action::RetryDelayedCoreClose => {
                if let Some(closing_gen) = s.delayed_core_close_gen {
                    let any_child_reserved = s.children.iter().any(|c| {
                        c.listener_gen == closing_gen && c.state == Model7ChildState::ReservedOutput
                    });
                    if !any_child_reserved {
                        s.delayed_core_close_gen = None;
                        finish_core_close(
                            &mut s,
                            closing_gen,
                            self.eager_suppress_half_open_children,
                            self.inject_legacy_p1_17,
                        );
                    }
                }
            }
            Model7Action::CleanupOneChild => {
                if let Some(cgen) = s.core_cleanup_gen {
                    if let Some(pos) = s.children.iter().rposition(|c| c.listener_gen == cgen) {
                        if s.children[pos].state != Model7ChildState::ReservedOutput {
                            s.children.remove(pos);
                        }
                    }
                    if !s.children.iter().any(|c| c.listener_gen == cgen) {
                        s.core_cleanup_gen = None;
                    }
                }
            }
            Model7Action::RebindAndListen => {
                if s.listener_active {
                    s.rebind_failed = true;
                } else {
                    s.listener_gen += 1;
                    s.listener_active = true;
                }
            }
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("no_post_close_prepare_or_commit", |_, s| {
                !s.post_close_prepared && !s.post_close_committed
            }),
            Property::<Self>::always("no_stale_synack_after_close_ok", |_, s| {
                !s.stale_synack_after_close_ok
            }),
            Property::<Self>::always("immediate_rebind_and_fresh_reserve_succeeds", |_, s| {
                !s.rebind_failed && !s.fresh_reserve_blocked_by_stale
            }),
            Property::<Self>::sometimes("reached_close_rebind_and_fresh_commit", |_, s| {
                s.fresh_committed_after_rebind && s.closed_gens_mask != 0
            }),
        ]
    }
}

#[test]
fn stateright_model7_listener_close_stateless_reservation_lifecycle() {
    let fixed = ListenerCloseReservationModel {
        inject_legacy_p1_17: false,
        eager_suppress_half_open_children: true,
        purge_control_on_close_ok: true,
    };
    let checker = fixed.checker().threads(num_threads()).spawn_bfs().join();
    checker.assert_properties();
    let states = checker.unique_state_count();
    assert!(states > 500, "expected nontrivial upgraded Model #7 BFS state space, got {states}");
    eprintln!(
        "[Legacy L3 abstract ListenerCloseReservationModel] model7_listener_close_stateless_reservation_lifecycle: proved 3 safety + 1 reachability properties across {states} unique states"
    );

    // Negative check A (P1 #17): legacy reserved stateless SYN-ACK surviving close MUST fail!
    let legacy_p1_17 = ListenerCloseReservationModel { inject_legacy_p1_17: true, ..fixed };
    let c17 = legacy_p1_17.checker().threads(num_threads()).spawn_bfs().join();
    assert!(
        c17.discovery("no_post_close_prepare_or_commit").is_some(),
        "Model #7 MUST catch P1 #17 (post-close prepare/commit of closed listener's reserved stateless SYN-ACK)"
    );
    assert!(
        c17.discovery("immediate_rebind_and_fresh_reserve_succeeds").is_some(),
        "Model #7 MUST catch P1 #17 (stale closed-listener stateless reservation blocking fresh listener reservation)"
    );

    // Negative check B (P1 #6): incremental cleanup leaving a 2nd half-open stateful child
    // un-aborted after close_listener() returns Ok MUST fail `no_stale_synack_after_close_ok`!
    let legacy_p1_6 = ListenerCloseReservationModel {
        eager_suppress_half_open_children: false,
        ..fixed
    };
    let c6 = legacy_p1_6.checker().threads(num_threads()).spawn_bfs().join();
    let d6 = c6.discovery("no_stale_synack_after_close_ok");
    assert!(
        d6.is_some(),
        "Model #7 MUST catch P1 #6 (2nd half-open stateful child emitting SYN-ACK after close_listener Ok)"
    );
    eprintln!(
        "[stateright] Model #7 negative check P1 #6 counterexample: {:?}",
        d6.unwrap().into_actions()
    );

    // Negative check C (P2 #13): delayed core close_listener() returning Err(OutputReserved)
    // before purging queued stateless replies while Network::close_listener() returned Ok
    // MUST fail `no_stale_synack_after_close_ok`!
    let legacy_p2_13 = ListenerCloseReservationModel {
        purge_control_on_close_ok: false,
        ..fixed
    };
    let c13 = legacy_p2_13.checker().threads(num_threads()).spawn_bfs().join();
    let d13 = c13.discovery("no_stale_synack_after_close_ok");
    assert!(
        d13.is_some(),
        "Model #7 MUST catch P2 #13 (delayed core close_listener leaving queued stateless SYN-ACKs alive)"
    );
    eprintln!(
        "[stateright] Model #7 negative check P2 #13 counterexample: {:?}",
        d13.unwrap().into_actions()
    );
}

#[test]
fn model7_real_endpoint_no_stale_synack_after_close_ok_conformance() {
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use ntcp::{
        Endpoint, EndpointConfig, IpMetadata, Ipv4Options, PathFactoryRequest, PathProvider,
        PreparedFactory, PreparedPath, ReceiveIpCapability, RxPacketMetadata, SynCookies,
    };

    struct SimpleManaged {
        service: ntcp_host::path::PathService,
        link: ntcp_host::path::LinkId,
        source: ntcp_host::path::SourceId,
    }
    impl SimpleManaged {
        fn new(local: Ipv4Addr) -> Self {
            use ntcp_host::path::{
                ContextId, InterfaceKey, IpPrefix, Limits, NextHop, PathService, Route,
                ScopedAddress,
            };
            let mut service = PathService::new(
                ContextId::new(78),
                Limits { links: 2, sources: 2, source_owners: 2, routes: 2, paths: 8, clients: 16 },
                [78; 16],
            )
            .unwrap();
            let link = service.register_link(InterfaceKey(1), 1500).unwrap();
            let source = service
                .register_source(ScopedAddress::new(IpAddr::V4(local), None).unwrap(), link)
                .unwrap();
            service
                .add_route(Route {
                    destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                    source: None,
                    dscp: None,
                    link,
                    next_hop: NextHop::OnLink,
                    metric: 0,
                })
                .unwrap();
            Self { service, link, source }
        }
    }
    impl PathProvider for SimpleManaged {
        type Error = ntcp_host::path::Error;
        fn prepare(&mut self, req: PathFactoryRequest) -> Result<PreparedFactory, Self::Error> {
            let (client, snapshot) = self.service.acquire(ntcp_host::path::PathRequest {
                source: self.source,
                destination: ntcp_host::path::ScopedAddress::new(req.tuple.remote.ip(), req.zone)
                    .unwrap(),
                dscp: req.dscp,
            })?;
            Ok(PreparedFactory {
                path: PreparedPath { client, snapshot },
                receive: ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap(),
            })
        }
        fn commit(&mut self, _: PreparedPath, _: ntcp::ConnectionId) {}
        fn cancel(&mut self, p: PreparedPath) {
            let _ = self.service.release(p.client);
        }
        fn receive_capability(&self, ipv6: bool) -> Option<ReceiveIpCapability> {
            (!ipv6).then(|| ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap())
        }
    }

    let srv_ip = Ipv4Addr::new(10, 89, 0, 2);
    let cli_ip = Ipv4Addr::new(10, 89, 0, 1);
    let srv_addr = SocketAddr::new(IpAddr::V4(srv_ip), 8080);
    let ip_c2s = IpMetadata { source: IpAddr::V4(cli_ip), destination: IpAddr::V4(srv_ip) };
    let make_syn = |sport: u16, seq: u32| -> Vec<u8> {
        let mut buf = [0u8; 64];
        let n = ntcp::wire::encode(
            ip_c2s,
            ntcp::wire::Header {
                source_port: sport,
                destination_port: 8080,
                sequence: seq,
                acknowledgment: 0,
                flags: ntcp::wire::SYN,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &[2, 4, 0x05, 0xb4],
            &[],
            &mut buf,
        )
        .unwrap();
        buf[..n].to_vec()
    };

    // Universal conformance sweep across:
    //   {unmanaged, managed} x {Off, Overflow, Always} x {1, 2, 3 pre-close SYNs}
    //   x {rebind_immediately: false, true} x {reserved_mode: false, true}
    // Universal invariants after `ep.close_listener(l1)` returns `Ok(())`:
    //   1) NO pre-close client port may EVER receive a SYN-ACK (flags SYN|ACK)!
    //   2) After immediate rebind `l2 = ep.listen(srv_addr, 4)`, a fresh SYN reusing
    //      the EXACT SAME 4-tuple as an old pre-close child MUST be accepted by `l2`
    //      (never colliding with or hijacked by `l1`'s uncleaned half-open child!).
    let mut violations = Vec::new();
    for managed in [false, true] {
        for mode in [SynCookies::Off, SynCookies::Overflow, SynCookies::Always] {
            for num_syns in [1u16, 2, 3] {
                for rebind in [false, true] {
                    for reserved_mode in [false, true] {
                        if managed && !reserved_mode {
                            continue; // Managed paths use reserved transmit with path provider.
                        }
                        let mut cfg = EndpointConfig {
                            max_connections: 16,
                            max_listeners: 4,
                            max_control_packets: 16,
                            syn_cookies: mode,
                            ..EndpointConfig::default()
                        };
                        cfg.connection.timestamps = false;
                        let mut ep = Endpoint::new(cfg, [19; 32], 0, |_| true).unwrap();
                        let mut prov = managed.then(|| SimpleManaged::new(srv_ip));
                        if let Some(p) = &prov {
                            ep.enable_managed_paths(p.service.context()).unwrap();
                        }
                        if reserved_mode {
                            ep.enable_output_reservations_with_capacity(8).unwrap();
                        }
                        let l1 = ep.listen(srv_addr, 2).unwrap();

                        let mut pre_close_ports = Vec::new();
                        for i in 0..num_syns {
                            let sport = 42_000 + i;
                            pre_close_ports.push(sport);
                            let syn = make_syn(sport, 10_000 + u32::from(i) * 1_000);
                            if let Some(p) = prov.as_mut() {
                                ep.input_with_path_provider(
                                    10 + u64::from(i), p.link, ip_c2s, 0, Ipv4Options::default(),
                                    &syn, RxPacketMetadata::default(), 0, p,
                                )
                                .unwrap();
                            } else {
                                ep.input(10 + u64::from(i), ip_c2s, &syn).unwrap();
                            }
                        }

                        // Close listener l1 (no child is output-reserved -> MUST return Ok(())).
                        ep.close_listener(l1).expect("close_listener with unreserved children must succeed");

                        // Optionally rebind immediately on the exact same address.
                        let l2 = if rebind {
                            Some(ep.listen(srv_addr, 4).expect("immediate rebind after close_listener Ok"))
                        } else {
                            None
                        };

                        // Drain ALL outbound packets emitted after close_listener Ok.
                        let mut out = [0u8; 256];
                        for step in 0..16u64 {
                            let pkt = if reserved_mode {
                                let (polled, att) = if let Some(p) = prov.as_mut() {
                                    ep.poll_reserved_transmit_with_path_provider(
                                        50 + step, &mut out, 8, p,
                                    )
                                    .unwrap()
                                } else {
                                    ep.poll_reserved_transmit(50 + step, &mut out, 8).unwrap()
                                };
                                let Some(pkt) = polled.packet else { break };
                                if let Some(a) = att {
                                    let _ = ep.accept_transmit(50 + step, a).unwrap();
                                }
                                pkt
                            } else {
                                let polled = ep.poll_transmit(50 + step, &mut out, 8).unwrap();
                                let Some(pkt) = polled.packet else { break };
                                pkt
                            };
                            let seg = ntcp::wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
                            let is_synack =
                                (seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK))
                                    == (ntcp::wire::SYN | ntcp::wire::ACK);
                            if is_synack && pre_close_ports.contains(&seg.header.destination_port) {
                                violations.push(format!(
                                    "[Endpoint stale SYN-ACK] managed={managed} mode={mode:?} num_syns={num_syns} rebind={rebind} reserved={reserved_mode}: \
                                     emitted stale SYN-ACK to pre-close port {} (conn={:?}, step={step})",
                                    seg.header.destination_port, pkt.connection
                                ));
                                break;
                            }
                        }

                        // Also test immediate 4-tuple reuse on l2 BEFORE any poll_transmit/cleanup!
                        if let Some(l2) = l2 {
                            let mut ep2 = Endpoint::new(
                                EndpointConfig {
                                    max_connections: 16,
                                    max_listeners: 4,
                                    max_control_packets: 16,
                                    syn_cookies: mode,
                                    ..EndpointConfig::default()
                                },
                                [23; 32],
                                0,
                                |_| true,
                            )
                            .unwrap();
                            let mut prov2 = managed.then(|| SimpleManaged::new(srv_ip));
                            if let Some(p) = &prov2 {
                                ep2.enable_managed_paths(p.service.context()).unwrap();
                            }
                            if reserved_mode {
                                ep2.enable_output_reservations_with_capacity(8).unwrap();
                            }
                            let _ = l2;
                            let la = ep2.listen(srv_addr, 2).unwrap();
                            let reused_port = 43_000u16;
                            let syn_old = make_syn(reused_port, 1_000);
                            if let Some(p) = prov2.as_mut() {
                                ep2.input_with_path_provider(
                                    10, p.link, ip_c2s, 0, Ipv4Options::default(), &syn_old,
                                    RxPacketMetadata::default(), 0, p,
                                )
                                .unwrap();
                            } else {
                                ep2.input(10, ip_c2s, &syn_old).unwrap();
                            }
                            ep2.close_listener(la).unwrap();
                            let lb = ep2.listen(srv_addr, 2).unwrap();
                            // Fresh SYN on exact same 4-tuple with distinct ISN 90_000 immediately after rebind!
                            let syn_new = make_syn(reused_port, 90_000);
                            if let Some(p) = prov2.as_mut() {
                                ep2.input_with_path_provider(
                                    20, p.link, ip_c2s, 0, Ipv4Options::default(), &syn_new,
                                    RxPacketMetadata::default(), 0, p,
                                )
                                .unwrap();
                            } else {
                                ep2.input(20, ip_c2s, &syn_new).unwrap();
                            }
                            let mut saw_fresh_synack = false;
                            let mut saw_stale_isn_ack = false;
                            let mut buf2 = [0u8; 256];
                            for step in 0..8u64 {
                                let pkt = if reserved_mode {
                                    let (polled, att) = if let Some(p) = prov2.as_mut() {
                                        ep2.poll_reserved_transmit_with_path_provider(
                                            30 + step, &mut buf2, 8, p,
                                        )
                                        .unwrap()
                                    } else {
                                        ep2.poll_reserved_transmit(30 + step, &mut buf2, 8).unwrap()
                                    };
                                    let Some(pkt) = polled.packet else { break };
                                    if let Some(a) = att {
                                        let _ = ep2.accept_transmit(30 + step, a).unwrap();
                                    }
                                    pkt
                                } else {
                                    let polled = ep2.poll_transmit(30 + step, &mut buf2, 8).unwrap();
                                    let Some(pkt) = polled.packet else { break };
                                    pkt
                                };
                                let seg = ntcp::wire::parse(pkt.ip, &buf2[..pkt.len]).unwrap();
                                if (seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK))
                                    == (ntcp::wire::SYN | ntcp::wire::ACK)
                                    && seg.header.destination_port == reused_port
                                {
                                    if seg.header.acknowledgment == 90_001 {
                                        saw_fresh_synack = true;
                                    } else if seg.header.acknowledgment == 1_001 {
                                        saw_stale_isn_ack = true;
                                    }
                                }
                            }
                            let _ = lb;
                            if saw_stale_isn_ack || !saw_fresh_synack {
                                violations.push(format!(
                                    "[Endpoint immediate 4-tuple reuse after close+rebind] managed={managed} mode={mode:?} reserved={reserved_mode}: \
                                     saw_fresh_synack={saw_fresh_synack} saw_stale_isn_ack={saw_stale_isn_ack}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if !violations.is_empty() {
        violations.sort();
        violations.dedup();
        panic!(
            "Universal invariant `no_stale_synack_after_close_ok` (Endpoint) FAILED with {} distinct violations:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn model7_real_network_close_listener_no_stale_synack_conformance() {
    use common::*;
    use core::net::{IpAddr, Ipv4Addr};
    use ntcp::SynCookies;
    use ntcp_io::PacketLayer;
    use ntcp_native::*;

    let srv_ip = Ipv4Addr::new(10, 90, 0, 2);
    let cli_ip = Ipv4Addr::new(10, 90, 0, 1);
    let listen_port = 8080u16;

    let make_syn_frame = |sport: u16, seq: u32| -> Vec<u8> {
        let ip = tcp_packet(
            IpAddr::V4(cli_ip),
            IpAddr::V4(srv_ip),
            sport,
            listen_port,
            seq,
            0,
            SYN,
            &[],
        );
        eth_frame(MAC_A, MAC_B, 0x0800, &ip)
    };

    // Universal conformance sweep across real `ntcp_native::Network<Wire>`:
    //   {SynCookies::Off, Overflow, Always} x {backlog: 0, 1}
    //   x {tx_blocked_before_close: false, true} x {num_syns: 1, 2, 3}
    //   x {send_post_close_syn_before_rebind: false, true}
    // Universal invariant:
    //   Once `net.close_listener(l1)` returns `Ok(())`, NO pre-close SYN AND NO post-close
    //   SYN (while no replacement listener is open) may EVER receive a SYN-ACK on the wire!
    let mut violations = Vec::new();
    for mode in [SynCookies::Off, SynCookies::Overflow, SynCookies::Always] {
        for backlog in [0usize, 1] {
            for tx_blocked in [false, true] {
                for num_syns in [1u16, 2, 3] {
                    for post_close_syn in [false, true] {
                        let mut cfg = base_config(IpAddr::V4(srv_ip));
                        cfg.tcp.syn_cookies = mode;
                        cfg.tcp.max_connections = 16;
                        cfg.tcp.max_listeners = 4;
                        cfg.tcp.max_control_packets = 16;
                        cfg.tcp.connection.timestamps = false;
                        cfg.link = Link::Ethernet {
                            local_mac: MAC_A,
                            next_hop: EthernetNextHop::Fixed(MAC_B),
                        };

                        let mut st = Station::build(PacketLayer::Ethernet, |w| {
                            Network::new(cfg, w, [31; 32], 0)
                        })
                        .unwrap();
                        let l1 = st.network.listen(listen_port, backlog).unwrap();

                        let mut now = 1_000u64;
                        let mut pre_ports = Vec::new();
                        if tx_blocked {
                            // Block wire TX so the 1st stateful child gets output-reserved in tx_frames!
                            st.ctrl.set_blocked(true);
                            // Deliver 1st SYN and drive so child #1 becomes ReservedOutput!
                            let p0 = 45_000u16;
                            pre_ports.push(p0);
                            st.deliver(&[make_syn_frame(p0, 10_000)]);
                            st.drive(now);
                            now += MS;
                            // Deliver remaining SYNs while child #1 is ReservedOutput
                            // (in Overflow backlog=0, 2nd SYN queues stateless cookie SYN-ACK in Endpoint.control!).
                            for i in 1..num_syns {
                                let p = 45_000 + i;
                                pre_ports.push(p);
                                st.deliver(&[make_syn_frame(p, 10_000 + u32::from(i) * 1_000)]);
                            }
                            if num_syns > 1 {
                                st.drive(now);
                                now += MS;
                            }
                        } else {
                            // Deliver all SYNs before close, without polling egress first (use receive-only budget!).
                            for i in 0..num_syns {
                                let p = 45_000 + i;
                                pre_ports.push(p);
                                st.deliver(&[make_syn_frame(p, 10_000 + u32::from(i) * 1_000)]);
                            }
                            let rx_only = WorkBudget::new(32, 0, 0, 0);
                            st.network.drive(now, rx_only).unwrap();
                            now += MS;
                        }
                        // Discard any frames sent before close_listener (should be empty when blocked/rx-only).
                        let _ = st.sent();

                        // Close listener l1 -> MUST return Ok(()).
                        st.network.close_listener(l1).expect("Network::close_listener must succeed");

                        // Optionally inject a brand-new SYN AFTER close_listener returned Ok
                        // (with NO replacement listener open!).
                        let post_port = 46_999u16;
                        if post_close_syn {
                            st.deliver(&[make_syn_frame(post_port, 99_000)]);
                        }

                        // Unblock wire TX (if blocked) and drive repeatedly to observe every frame emitted!
                        st.ctrl.set_blocked(false);
                        for step in 0..8u64 {
                            now += MS;
                            st.drive(now);
                            for frame in st.sent() {
                                if ethertype(&frame) != 0x0800 {
                                    continue;
                                }
                                let ip = &frame[14..];
                                let flags = tcp_flags(ip);
                                let (_sp, dp) = tcp_ports(ip);
                                if (flags & (SYN | ACK)) == (SYN | ACK) {
                                    let kind = if pre_ports.contains(&dp) {
                                        "pre-close SYN"
                                    } else if post_close_syn && dp == post_port {
                                        "post-close SYN (no listener open!)"
                                    } else {
                                        "unexpected port"
                                    };
                                    violations.push(format!(
                                        "[Network stale SYN-ACK] mode={mode:?} backlog={backlog} tx_blocked={tx_blocked} num_syns={num_syns} post_close_syn={post_close_syn}: \
                                         emitted SYN-ACK for {kind} dst_port={dp} at step={step}"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !violations.is_empty() {
        violations.sort();
        violations.dedup();
        panic!(
            "Universal invariant `no_stale_synack_after_close_ok` (Network) FAILED with {} distinct violations:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn shared_arp_neighbor_hold_lifecycle_conformance() {
    use common::*;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use ntcp::{DropReason, SynCookies};
    use ntcp_io::PacketLayer;
    use ntcp_native::*;

    let local_ip = Ipv4Addr::new(10, 91, 0, 1);
    let silent_peer = Ipv4Addr::new(10, 91, 0, 50);
    let good_peer = Ipv4Addr::new(10, 91, 0, 60);
    let third_peer = Ipv4Addr::new(10, 91, 0, 70);
    let good_mac: [u8; 6] = [2, 0, 0, 0, 0, 0x60];
    let third_mac: [u8; 6] = [2, 0, 0, 0, 0, 0x70];

    let mut violations = Vec::new();

    // Case 1: Single-entry Shared ARP (entries=1) + stateless cookie listener close.
    // Unreachable `silent_peer` triggers a held ARP entry on the listener's stateless SYN-ACK;
    // closing the listener abandons the hold -> `good_peer` MUST resolve immediately (< 10ms)
    // with ZERO `NeighQueueFull` drops and NO 3-second stall!
    {
        let shared = SharedNeighbors::new(
            MAC_A,
            SECOND,
            SharedNeighborLimits { members: 1, entries: 1, held: 8, replies: 4 },
        )
        .unwrap();
        let mut cfg = eth_arp_config(local_ip, MAC_A, None);
        cfg.tcp.syn_cookies = SynCookies::Always;
        cfg.tcp.max_listeners = 2;
        let mut st = Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_neighbors(cfg, w, [41; 32], 0, &shared)
        })
        .unwrap();

        let l1 = st.network.listen(8080, 4).unwrap();
        let syn_silent = eth_frame(
            MAC_A,
            MAC_B,
            0x0800,
            &tcp_packet(IpAddr::V4(silent_peer), IpAddr::V4(local_ip), 50_001, 8080, 100, 0, SYN, &[]),
        );
        st.deliver(&[syn_silent]);
        st.drive(10 * MS);
        let sent1 = st.sent();
        assert!(
            arps(&sent1).iter().any(|(_, a)| a.target_ip == silent_peer),
            "expected ARP request for silent_peer"
        );

        // Close listener l1 -> abandons held stateless cookie SYN-ACK!
        st.network.close_listener(l1).unwrap();
        st.drive(11 * MS);
        let _ = st.sent();

        // Immediately open l2 and receive SYN from reachable `good_peer` (1ms later, NOT 3s!).
        let _l2 = st.network.listen(8080, 4).unwrap();
        let syn_good = eth_frame(
            MAC_A,
            good_mac,
            0x0800,
            &tcp_packet(IpAddr::V4(good_peer), IpAddr::V4(local_ip), 50_002, 8080, 200, 0, SYN, &[]),
        );
        st.deliver(&[syn_good]);
        st.drive(12 * MS);
        let sent2 = st.sent();
        let nqf = st.network.stack_counters().drops.get(DropReason::NeighQueueFull);
        let asked_good = arps(&sent2).iter().any(|(_, a)| a.target_ip == good_peer);
        if nqf != 0 || !asked_good {
            violations.push(format!(
                "[Shared-ARP Case 1: listener close] entries=1: after close_listener abandoned silent_peer hold, \
                 good_peer hit NeighQueueFull={nqf} asked_good_arp={asked_good} (3s stall!)"
            ));
        } else {
            st.deliver(&[arp_frame(MAC_A, &arp_reply(good_mac, good_peer, MAC_A, local_ip))]);
            st.drive(13 * MS);
            let sent3 = st.sent();
            if eth_ipv4(&sent3).is_empty() {
                violations.push(
                    "[Shared-ARP Case 1: listener close] good_peer did not receive SYN-ACK after ARP reply".into(),
                );
            }
        }
    }

    // Case 2: Single-entry Shared ARP (entries=1) + active connection abort.
    // Active connect to unreachable `silent_peer` holds the single ARP entry; aborting it
    // MUST immediately free the hold so a new connection to `good_peer` resolves immediately!
    {
        let shared = SharedNeighbors::new(
            MAC_A,
            SECOND,
            SharedNeighborLimits { members: 1, entries: 1, held: 8, replies: 4 },
        )
        .unwrap();
        let cfg = eth_arp_config(local_ip, MAC_A, None);
        let mut st = Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_neighbors(cfg, w, [42; 32], 0, &shared)
        })
        .unwrap();

        let c1 = st.network.connect(SocketAddr::new(IpAddr::V4(silent_peer), 80)).unwrap();
        st.drive(10 * MS);
        let sent1 = st.sent();
        assert!(arps(&sent1).iter().any(|(_, a)| a.target_ip == silent_peer));

        st.network.abort(c1).unwrap();
        st.drive(11 * MS);
        let _ = st.sent();

        let _c2 = st.network.connect(SocketAddr::new(IpAddr::V4(good_peer), 80)).unwrap();
        st.drive(12 * MS);
        let sent2 = st.sent();
        let nqf = st.network.stack_counters().drops.get(DropReason::NeighQueueFull);
        let asked_good = arps(&sent2).iter().any(|(_, a)| a.target_ip == good_peer);
        if nqf != 0 || !asked_good {
            violations.push(format!(
                "[Shared-ARP Case 2: active abort] entries=1: after abort abandoned silent_peer hold, \
                 good_peer hit NeighQueueFull={nqf} asked_good_arp={asked_good} (3s stall!)"
            ));
        } else {
            st.deliver(&[arp_frame(MAC_A, &arp_reply(good_mac, good_peer, MAC_A, local_ip))]);
            st.drive(13 * MS);
            if eth_ipv4(&st.sent()).is_empty() {
                violations.push(
                    "[Shared-ARP Case 2: active abort] good_peer SYN was not sent after ARP reply".into(),
                );
            }
        }
    }

    // Case 3: Two-entry Shared ARP (entries=2) concurrent-wake + abandon lifecycle!
    // Tests `has_held_where` tracking: hold BOTH `good_peer` AND `silent_peer`, resolve
    // `good_peer` first (waking hold #1 while hold #2 remains held!), then abort `silent_peer`,
    // then immediately connect to `third_peer` (requires hold #2's slot to be reclaimed even
    // after hold #1 woke!).
    {
        let shared = SharedNeighbors::new(
            MAC_A,
            SECOND,
            SharedNeighborLimits { members: 1, entries: 2, held: 8, replies: 4 },
        )
        .unwrap();
        let cfg = eth_arp_config(local_ip, MAC_A, None);
        let mut st = Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_neighbors(cfg, w, [43; 32], 0, &shared)
        })
        .unwrap();

        let _c_good = st.network.connect(SocketAddr::new(IpAddr::V4(good_peer), 80)).unwrap();
        let c_silent = st.network.connect(SocketAddr::new(IpAddr::V4(silent_peer), 80)).unwrap();
        st.drive(10 * MS);
        let _ = st.sent();

        // Resolve ONLY `good_peer` -> triggers `next_neighbor_wake` while `silent_peer` is STILL held!
        st.deliver(&[arp_frame(MAC_A, &arp_reply(good_mac, good_peer, MAC_A, local_ip))]);
        st.drive(11 * MS);
        let sent_good = st.sent();
        assert!(
            !eth_ipv4(&sent_good).is_empty(),
            "good_peer SYN should transmit once resolved"
        );

        // Now abort `c_silent` -> its abandoned ARP hold MUST still be cancelled & reclaimed!
        st.network.abort(c_silent).unwrap();
        st.drive(12 * MS);
        let _ = st.sent();

        // Immediately connect to `third_peer` -> must reuse `silent_peer`'s freed entry (slot 2 of 2)!
        let _c_third = st.network.connect(SocketAddr::new(IpAddr::V4(third_peer), 80)).unwrap();
        st.drive(13 * MS);
        let sent3 = st.sent();
        let nqf = st.network.stack_counters().drops.get(DropReason::NeighQueueFull);
        let asked_third = arps(&sent3).iter().any(|(_, a)| a.target_ip == third_peer);
        if nqf != 0 || !asked_third {
            violations.push(format!(
                "[Shared-ARP Case 3: concurrent-wake + abort] entries=2: after good_peer woke and silent_peer aborted, \
                 third_peer hit NeighQueueFull={nqf} asked_third_arp={asked_third} (leaked hold / broken has_held_where!)"
            ));
        } else {
            st.deliver(&[arp_frame(MAC_A, &arp_reply(third_mac, third_peer, MAC_A, local_ip))]);
            st.drive(14 * MS);
            if eth_ipv4(&st.sent()).is_empty() {
                violations.push(
                    "[Shared-ARP Case 3: concurrent-wake + abort] third_peer SYN was not sent after ARP reply".into(),
                );
            }
        }
    }

    if !violations.is_empty() {
        panic!(
            "Universal invariant `shared_arp_neighbor_hold_reclaimed_immediately` FAILED with {} violations:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }
}

#[test]
fn model7_real_endpoint_conformance_unmanaged_and_managed() {
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use ntcp::{
        Endpoint, EndpointConfig, IpMetadata, Ipv4Options, PathFactoryRequest, PathProvider,
        PreparedFactory, PreparedPath, ReceiveIpCapability, RxPacketMetadata, SynCookies,
    };

    struct SimpleManaged {
        service: ntcp_host::path::PathService,
        link: ntcp_host::path::LinkId,
        source: ntcp_host::path::SourceId,
    }
    impl SimpleManaged {
        fn new(local: Ipv4Addr) -> Self {
            use ntcp_host::path::{
                ContextId, InterfaceKey, IpPrefix, Limits, NextHop, PathService, Route,
                ScopedAddress,
            };
            let mut service = PathService::new(
                ContextId::new(77),
                Limits { links: 2, sources: 2, source_owners: 2, routes: 2, paths: 8, clients: 16 },
                [77; 16],
            )
            .unwrap();
            let link = service.register_link(InterfaceKey(1), 1500).unwrap();
            let source = service
                .register_source(ScopedAddress::new(IpAddr::V4(local), None).unwrap(), link)
                .unwrap();
            service
                .add_route(Route {
                    destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                    source: None,
                    dscp: None,
                    link,
                    next_hop: NextHop::OnLink,
                    metric: 0,
                })
                .unwrap();
            Self { service, link, source }
        }
    }
    impl PathProvider for SimpleManaged {
        type Error = ntcp_host::path::Error;
        fn prepare(&mut self, req: PathFactoryRequest) -> Result<PreparedFactory, Self::Error> {
            let (client, snapshot) = self.service.acquire(ntcp_host::path::PathRequest {
                source: self.source,
                destination: ntcp_host::path::ScopedAddress::new(req.tuple.remote.ip(), req.zone)
                    .unwrap(),
                dscp: req.dscp,
            })?;
            Ok(PreparedFactory {
                path: PreparedPath { client, snapshot },
                receive: ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap(),
            })
        }
        fn commit(&mut self, _: PreparedPath, _: ntcp::ConnectionId) {}
        fn cancel(&mut self, p: PreparedPath) {
            let _ = self.service.release(p.client);
        }
        fn receive_capability(&self, ipv6: bool) -> Option<ReceiveIpCapability> {
            (!ipv6).then(|| ReceiveIpCapability::new(self.service.context(), false, 1500).unwrap())
        }
    }

    let srv_ip = Ipv4Addr::new(10, 88, 0, 2);
    let cli_ip = Ipv4Addr::new(10, 88, 0, 1);
    let srv_addr = SocketAddr::new(IpAddr::V4(srv_ip), 8080);
    let ip_c2s = IpMetadata { source: IpAddr::V4(cli_ip), destination: IpAddr::V4(srv_ip) };
    let make_syn = |sport: u16, seq: u32| -> Vec<u8> {
        let mut buf = [0u8; 64];
        let n = ntcp::wire::encode(
            ip_c2s,
            ntcp::wire::Header {
                source_port: sport,
                destination_port: 8080,
                sequence: seq,
                acknowledgment: 0,
                flags: ntcp::wire::SYN,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &[2, 4, 0x05, 0xb4],
            &[],
            &mut buf,
        )
        .unwrap();
        buf[..n].to_vec()
    };

    // Exercise ALL combinations: {unmanaged, managed} x {childless immediate free, with non-reserved child closing}
    for managed in [false, true] {
        for with_child in [false, true] {
            let mut cfg = EndpointConfig {
                max_connections: 8,
                max_listeners: 4,
                max_control_packets: 16,
                syn_cookies: SynCookies::Always,
                ..EndpointConfig::default()
            };
            cfg.connection.timestamps = false;
            let mut ep = Endpoint::new(cfg, [9; 32], 0, |_| true).unwrap();
            let mut prov = managed.then(|| SimpleManaged::new(srv_ip));
            if let Some(p) = &prov {
                ep.enable_managed_paths(p.service.context()).unwrap();
            }
            ep.enable_output_reservations_with_capacity(4).unwrap();
            let l1 = ep.listen(srv_addr, 4).unwrap();

            // Optionally complete one child on l1 so `close_listener(l1)` takes the `closing = true` path too.
            if with_child {
                let syn0 = make_syn(41_000, 1_000);
                if let Some(p) = prov.as_mut() {
                    ep.input_with_path_provider(
                        10, p.link, ip_c2s, 0, Ipv4Options::default(), &syn0,
                        RxPacketMetadata::default(), 0, p,
                    )
                    .unwrap();
                } else {
                    ep.input(10, ip_c2s, &syn0).unwrap();
                }
                let mut out = [0u8; 256];
                let (polled0, att0) = if let Some(p) = prov.as_mut() {
                    ep.poll_reserved_transmit_with_path_provider(10, &mut out, 8, p).unwrap()
                } else {
                    ep.poll_reserved_transmit(10, &mut out, 8).unwrap()
                };
                let sa0 = ntcp::wire::parse(polled0.packet.unwrap().ip, &out[..polled0.packet.unwrap().len]).unwrap();
                assert!(ep.accept_transmit(10, att0.unwrap()).unwrap());
                let mut ack0 = [0u8; 64];
                let n = ntcp::wire::encode(
                    ip_c2s,
                    ntcp::wire::Header {
                        source_port: 41_000,
                        destination_port: 8080,
                        sequence: 1_001,
                        acknowledgment: sa0.header.sequence.wrapping_add(1),
                        flags: ntcp::wire::ACK,
                        ae: false,
                        window: 65535,
                        urgent_pointer: 0,
                    },
                    &[],
                    &[],
                    &mut ack0,
                )
                .unwrap();
                if let Some(p) = prov.as_mut() {
                    ep.input_with_path_provider(
                        20, p.link, ip_c2s, 0, Ipv4Options::default(), &ack0[..n],
                        RxPacketMetadata::default(), 0, p,
                    )
                    .unwrap();
                } else {
                    ep.input(20, ip_c2s, &ack0[..n]).unwrap();
                }
            }

            // 1) Client SYN -> stateless cookie SYN-ACK reserved as `att1`, NOT yet submitted (TX blocked).
            let syn1 = make_syn(41_001, 10_000);
            if let Some(p) = prov.as_mut() {
                ep.input_with_path_provider(
                    30, p.link, ip_c2s, 0, Ipv4Options::default(), &syn1,
                    RxPacketMetadata::default(), 0, p,
                )
                .unwrap();
            } else {
                ep.input(30, ip_c2s, &syn1).unwrap();
            }
            let mut out = [0u8; 256];
            let (polled1, att1) = if let Some(p) = prov.as_mut() {
                ep.poll_reserved_transmit_with_path_provider(30, &mut out, 8, p).unwrap()
            } else {
                ep.poll_reserved_transmit(30, &mut out, 8).unwrap()
            };
            assert!(polled1.packet.is_some() && polled1.packet.unwrap().connection.is_none());
            let att1 = att1.expect("reserved stateless SYN-ACK attempt");
            assert_eq!(ep.transmit_attempt_listener(att1), Some(l1));

            // 2) Close listener l1 while `att1` is reserved -> MUST succeed immediately!
            ep.close_listener(l1).expect("close_listener must succeed even with reserved stateless SYN-ACK");

            // 3) CRITICAL P1 #17 INVARIANT: `att1` MUST NEVER pass `prepare_transmit_submission`
            //    or `accept_transmit` after `close_listener(l1)`!
            assert!(
                ep.prepare_transmit_submission(40, att1).unwrap().is_none(),
                "P1 #17: closed listener's reserved stateless SYN-ACK must NOT pass prepare_transmit_submission (managed={managed} with_child={with_child})"
            );
            assert!(
                !ep.accept_transmit(40, att1).unwrap(),
                "P1 #17: closed listener's reserved stateless SYN-ACK must NOT commit via accept_transmit (managed={managed} with_child={with_child})"
            );

            // 4) Rebind + listen on the exact same address MUST succeed immediately AND emit a fresh SYN-ACK!
            let l2 = ep.listen(srv_addr, 4).expect("immediate rebind on same address must succeed");
            let syn2 = make_syn(41_002, 20_000);
            if let Some(p) = prov.as_mut() {
                ep.input_with_path_provider(
                    50, p.link, ip_c2s, 0, Ipv4Options::default(), &syn2,
                    RxPacketMetadata::default(), 0, p,
                )
                .unwrap();
            } else {
                ep.input(50, ip_c2s, &syn2).unwrap();
            }
            let (pkt2, att2) = loop {
                let (polled2, att2) = if let Some(p) = prov.as_mut() {
                    ep.poll_reserved_transmit_with_path_provider(50, &mut out, 8, p).unwrap()
                } else {
                    ep.poll_reserved_transmit(50, &mut out, 8).unwrap()
                };
                let pkt = polled2.packet.expect("fresh listener l2 SYN-ACK must reserve immediately");
                let att = att2.expect("fresh attempt");
                if pkt.connection.is_some() {
                    // Closed l1's unaccepted child (`41_000`) was immediately aborted on
                    // `close_listener(l1)` and may emit its RST ahead of `l2`'s control reply.
                    let rst = ntcp::wire::parse(pkt.ip, &out[..pkt.len]).unwrap();
                    assert_eq!(rst.header.destination_port, 41_000);
                    assert_ne!(rst.header.flags & ntcp::wire::RST, 0);
                    assert_eq!(rst.header.flags & ntcp::wire::SYN, 0);
                    assert!(ep.accept_transmit(50, att).unwrap());
                    continue;
                }
                break (pkt, att);
            };
            assert_eq!(ep.transmit_attempt_listener(att2), Some(l2));
            let parsed2 = ntcp::wire::parse(pkt2.ip, &out[..pkt2.len]).unwrap();
            assert_eq!(parsed2.header.destination_port, 41_002);
            // Old `att1` STILL rejected even after `l2` reuses the slot!
            assert!(ep.prepare_transmit_submission(50, att1).unwrap().is_none());
            assert!(!ep.accept_transmit(50, att1).unwrap());
            // Fresh `att2` passes `prepare_transmit_submission` and commits cleanly!
            let permit2 = ep.prepare_transmit_submission(50, att2).unwrap().expect("fresh att2 permit");
            permit2.submitted(ntcp::PhysicalReceipt { ip_packet_len: (20 + pkt2.len) as u32, dont_fragment: true });
        }
    }
}

// =============================================================================
// L4 BFS 1 — Real Dual-Worker `Network + SharedFlows` Close/Immediate-Rebind
// Replay-BFS (Round-10 P1 #1 + companion stale-handle close hunt)
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum RealSharedFlowsAction {
    ListenW0,
    CloseW0,
    CloseStaleW0,
    DriveW0,
    DriveW1,
    ClientSynToW0,
    ClientSynToW1,
    RelayWireAndDrive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum ObsState {
    Closed,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl From<ntcp::State> for ObsState {
    fn from(s: ntcp::State) -> Self {
        match s {
            ntcp::State::Closed => Self::Closed,
            ntcp::State::SynSent => Self::SynSent,
            ntcp::State::SynReceived => Self::SynReceived,
            ntcp::State::Established => Self::Established,
            ntcp::State::FinWait1 => Self::FinWait1,
            ntcp::State::FinWait2 => Self::FinWait2,
            ntcp::State::CloseWait => Self::CloseWait,
            ntcp::State::Closing => Self::Closing,
            ntcp::State::LastAck => Self::LastAck,
            ntcp::State::TimeWait => Self::TimeWait,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum ObsCloseReason {
    Normal,
    Reset,
    TimedOut,
    Aborted,
    NetworkError,
}

impl From<ntcp::CloseReason> for ObsCloseReason {
    fn from(r: ntcp::CloseReason) -> Self {
        match r {
            ntcp::CloseReason::Normal => Self::Normal,
            ntcp::CloseReason::Reset => Self::Reset,
            ntcp::CloseReason::TimedOut => Self::TimedOut,
            ntcp::CloseReason::Aborted => Self::Aborted,
            ntcp::CloseReason::NetworkError => Self::NetworkError,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct RealSharedFlowsSnapshot {
    w0_active_listener_gen: Option<u8>,
    w0_listen_ops: u8,
    w0_close_ops: u8,
    w0_free_listener_slots: u8,
    w0_maintain_pending: bool,
    w0_has_stale_handle: bool,
    w0_stale_reclosed_after_rebind: bool,
    shared_listened_port80: bool,
    w0_drove_after_action: bool,
    w0_immediate_rebind: bool,
    w0_immediate_rebind_driven: bool,
    client_target: Option<u8>,
    client_state: Option<ObsState>,
    client_reason: Option<ObsCloseReason>,
    client_saw_rst: bool,
    client_started_after_immediate_rebind_drive: bool,
    closed_after_client_syn: bool,
    server_emitted_rst: bool,
    accepted_count: u8,
    w0_acceptable: bool,
    w0_rx_wire: Vec<u8>,
    w1_rx_wire: Vec<u8>,
    cli_rx_wire: Vec<u8>,
    flows_redirected_w0: usize,
    flows_redirected_w1: usize,
    w0_counters: (u64, u64, u64, u64, u64),
    w1_counters: (u64, u64, u64, u64, u64),
}

#[derive(Clone, Debug)]
struct RealSharedFlowsReplayState {
    snapshot: RealSharedFlowsSnapshot,
    trace: Vec<RealSharedFlowsAction>,
}

impl PartialEq for RealSharedFlowsReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for RealSharedFlowsReplayState {}
impl std::hash::Hash for RealSharedFlowsReplayState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

type SharedFlowsShortestMap = std::sync::Arc<
    std::sync::Mutex<
        std::collections::BTreeMap<
            &'static str,
            (Vec<RealSharedFlowsAction>, RealSharedFlowsSnapshot),
        >,
    >,
>;

#[derive(Clone, Debug)]
struct RealSharedFlowsRebindBfsModel {
    allow_close_stale_w0: bool,
    port_rss_w0: u16,
    port_rss_w1: u16,
    probe_port_w1: u16,
    shortest: SharedFlowsShortestMap,
}

impl RealSharedFlowsRebindBfsModel {
    const SRV_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 92, 0, 1);
    const CLI_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 92, 0, 2);
    const PROBE_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 92, 0, 99);
    const LISTEN_PORT: u16 = 80;

    fn make_flows() -> ntcp_native::SharedFlows {
        use ntcp_native::{DEFAULT_FLOW_KEY, FlowOwnership, SharedFlowLimits, SharedFlows};
        let limits = SharedFlowLimits {
            members: 2,
            inbox_packets: 16,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..SharedFlowLimits::default()
        };
        SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..128).map(|i| i % 2).collect(),
            },
            limits,
        )
        .unwrap()
    }

    fn new(allow_close_stale_w0: bool) -> Self {
        use common::*;
        use ntcp_io::PacketLayer;
        use ntcp_native::Network;
        use std::net::{IpAddr, SocketAddrV4};
        let flows = Self::make_flows();
        let make_cfg = || {
            let mut cfg = base_config(IpAddr::V4(Self::SRV_IP));
            cfg.tcp.max_listeners = 2;
            cfg
        };
        let _w0 = Station::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [51; 32], 0, None, &flows, 0)
        })
        .unwrap();
        let _w1 = Station::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_cfg(), w, [52; 32], 0, None, &flows, 1)
        })
        .unwrap();
        let local = SocketAddrV4::new(Self::SRV_IP, Self::LISTEN_PORT);
        let port_rss_w0 = (40_000..=50_000)
            .find(|&p| flows.owner(local, SocketAddrV4::new(Self::CLI_IP, p)) == Some(0))
            .expect("client port hashed to worker 0");
        let port_rss_w1 = (40_000..=50_000)
            .find(|&p| flows.owner(local, SocketAddrV4::new(Self::CLI_IP, p)) == Some(1))
            .expect("client port hashed to worker 1");
        let probe_port_w1 = (40_000..=50_000)
            .find(|&p| flows.owner(local, SocketAddrV4::new(Self::PROBE_IP, p)) == Some(1))
            .expect("probe port hashed to worker 1");
        Self {
            allow_close_stale_w0,
            port_rss_w0,
            port_rss_w1,
            probe_port_w1,
            shortest: std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    fn record_shortest(&self, name: &'static str, state: &RealSharedFlowsReplayState) {
        let mut map = self.shortest.lock().unwrap();
        let replace = map
            .get(name)
            .is_none_or(|(best, _)| state.trace.len() < best.len());
        if replace {
            map.insert(name, (state.trace.clone(), state.snapshot.clone()));
        }
    }

    fn replay(&self, trace: &[RealSharedFlowsAction]) -> RealSharedFlowsSnapshot {
        use common::*;
        use ntcp::SynCookies;
        use ntcp_io::PacketLayer;
        use ntcp_native::{Error, ListenerId, Network};
        use std::net::{IpAddr, SocketAddr, SocketAddrV4};

        let flows = Self::make_flows();
        let make_worker_cfg = |ephemeral: std::ops::RangeInclusive<u16>| {
            let mut cfg = base_config(IpAddr::V4(Self::SRV_IP));
            cfg.tcp.syn_cookies = SynCookies::Overflow;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.max_connections = 8;
            cfg.tcp.connection.timestamps = false;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.ephemeral_ports = ephemeral;
            cfg
        };
        let mut w0 = Station::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(make_worker_cfg(32768..=60999), w, [51; 32], 0, None, &flows, 0)
        })
        .unwrap();
        // Worker 1 uses ephemeral_ports = 80..=80 so our end-of-replay disposable probe
        // (`w1.connect(probe_peer_w1)`) losslessly reads `SharedFlows.listened(80)` visible to w1.
        let mut w1 = Station::build(PacketLayer::Ip, |w| {
            Network::with_shared_flows(
                make_worker_cfg(Self::LISTEN_PORT..=Self::LISTEN_PORT),
                w,
                [52; 32],
                0,
                None,
                &flows,
                1,
            )
        })
        .unwrap();
        let mut cli_cfg = base_config(IpAddr::V4(Self::CLI_IP));
        cli_cfg.tcp.max_connections = 4;
        cli_cfg.tcp.connection.timestamps = false;
        cli_cfg.tcp.connection.delayed_ack_us = 0;
        cli_cfg.tcp.connection.adaptive_ack = false;
        let mut cli = Station::build(PacketLayer::Ip, |w| {
            Network::new(cli_cfg, w, [53; 32], 0)
        })
        .unwrap();

        let mut now = 1_000u64;
        let mut active_listener: Option<(ListenerId, u8)> = None;
        let mut stale_closed_listener: Option<ListenerId> = None;
        let mut w0_listen_ops = 0u8;
        let mut w0_close_ops = 0u8;
        let mut maintain_pending_tracker = false;
        let mut w0_stale_reclosed_after_rebind = false;
        let mut w0_drove_after_action = false;
        let mut w0_immediate_rebind = false;
        let mut w0_immediate_rebind_driven = false;
        let mut client: Option<(ntcp_native::ConnId, u8)> = None;
        let mut client_started_after_immediate_rebind_drive = false;
        let mut closed_after_client_syn = false;
        let mut server_emitted_rst = false;
        let mut accepted_count = 0u8;

        let forward_server_tx = |frames: Vec<Vec<u8>>, cli_in: &Queue, saw_rst: &mut bool| {
            for f in frames {
                if tcp_flags(&f) & RST != 0 {
                    *saw_rst = true;
                }
                cli_in.push(f);
            }
        };

        let route_cli_tx = |frames: Vec<Vec<u8>>, w0_in: &Queue, w1_in: &Queue| {
            for f in frames {
                let (sp, dp) = tcp_ports(&f);
                let owner = flows
                    .owner(
                        SocketAddrV4::new(Self::SRV_IP, dp),
                        SocketAddrV4::new(Self::CLI_IP, sp),
                    )
                    .expect("IPv4 flow owner");
                if owner == 0 {
                    w0_in.push(f);
                } else {
                    w1_in.push(f);
                }
            }
        };

        for &act in trace {
            match act {
                RealSharedFlowsAction::ListenW0 => {
                    let lid = w0.network.listen(Self::LISTEN_PORT, 4).unwrap();
                    w0_listen_ops += 1;
                    active_listener = Some((lid, w0_listen_ops));
                    if maintain_pending_tracker {
                        w0_immediate_rebind = true;
                    }
                    w0_drove_after_action = false;
                }
                RealSharedFlowsAction::CloseW0 => {
                    let (lid, _) = active_listener.take().unwrap();
                    w0.network.close_listener(lid).unwrap();
                    stale_closed_listener = Some(lid);
                    w0_close_ops += 1;
                    maintain_pending_tracker = true;
                    if client.is_some() {
                        closed_after_client_syn = true;
                    }
                    w0_drove_after_action = false;
                }
                RealSharedFlowsAction::CloseStaleW0 => {
                    if let Some(old_lid) = stale_closed_listener {
                        let _ = w0.network.close_listener(old_lid);
                        if active_listener.is_some() {
                            w0_stale_reclosed_after_rebind = true;
                        }
                    }
                    w0_drove_after_action = false;
                }
                RealSharedFlowsAction::DriveW0 => {
                    now += MS;
                    w0.network.drive(now, BUDGET).unwrap();
                    forward_server_tx(w0.sent(), &cli.incoming, &mut server_emitted_rst);
                    if let Some((lid, _)) = active_listener {
                        while w0.network.accept(lid).is_ok() {
                            accepted_count += 1;
                        }
                    }
                    maintain_pending_tracker = false;
                    stale_closed_listener = None;
                    w0_drove_after_action = true;
                    if w0_immediate_rebind && active_listener.is_some() {
                        w0_immediate_rebind_driven = true;
                    }
                }
                RealSharedFlowsAction::DriveW1 => {
                    now += MS;
                    w1.network.drive(now, BUDGET).unwrap();
                    forward_server_tx(w1.sent(), &cli.incoming, &mut server_emitted_rst);
                }
                RealSharedFlowsAction::ClientSynToW0 => {
                    let cid = cli
                        .network
                        .connect_from(
                            SocketAddr::new(IpAddr::V4(Self::SRV_IP), Self::LISTEN_PORT),
                            Some(self.port_rss_w0),
                        )
                        .unwrap();
                    now += MS;
                    cli.network.drive(now, BUDGET).unwrap();
                    for f in cli.sent() {
                        w0.incoming.push(f);
                    }
                    client = Some((cid, 0));
                }
                RealSharedFlowsAction::ClientSynToW1 => {
                    let cid = cli
                        .network
                        .connect_from(
                            SocketAddr::new(IpAddr::V4(Self::SRV_IP), Self::LISTEN_PORT),
                            Some(self.port_rss_w1),
                        )
                        .unwrap();
                    now += MS;
                    cli.network.drive(now, BUDGET).unwrap();
                    for f in cli.sent() {
                        w1.incoming.push(f);
                    }
                    client = Some((cid, 1));
                    if w0_immediate_rebind_driven && active_listener.is_some() {
                        client_started_after_immediate_rebind_drive = true;
                    }
                }
                RealSharedFlowsAction::RelayWireAndDrive => {
                    now += MS;
                    cli.network.drive(now, BUDGET).unwrap();
                    route_cli_tx(cli.sent(), &w0.incoming, &w1.incoming);
                    now += MS;
                    w1.network.drive(now, BUDGET).unwrap();
                    forward_server_tx(w1.sent(), &cli.incoming, &mut server_emitted_rst);
                    now += MS;
                    w0.network.drive(now, BUDGET).unwrap();
                    forward_server_tx(w0.sent(), &cli.incoming, &mut server_emitted_rst);
                    if let Some((lid, _)) = active_listener {
                        while w0.network.accept(lid).is_ok() {
                            accepted_count += 1;
                        }
                    }
                    maintain_pending_tracker = false;
                    stale_closed_listener = None;
                    w0_drove_after_action = true;
                    if w0_immediate_rebind && active_listener.is_some() {
                        w0_immediate_rebind_driven = true;
                    }
                }
            }
        }

        let (client_state, client_reason) = match client {
            Some((cid, _)) => {
                let info = cli.network.connection_info(cid).unwrap();
                (Some(ObsState::from(info.state)), info.reason.map(ObsCloseReason::from))
            }
            None => (None, None),
        };
        let client_saw_rst = client_reason == Some(ObsCloseReason::Reset);
        let w0_acceptable = active_listener
            .map(|(lid, _)| w0.network.acceptable(lid).unwrap_or(false))
            .unwrap_or(false);
        let w0_rx_wire: Vec<u8> = w0.incoming.packets().iter().map(|p| tcp_flags(p)).collect();
        let w1_rx_wire: Vec<u8> = w1.incoming.packets().iter().map(|p| tcp_flags(p)).collect();
        let cli_rx_wire: Vec<u8> = cli.incoming.packets().iter().map(|p| tcp_flags(p)).collect();
        let c0 = w0.network.stack_counters();
        let c1 = w1.network.stack_counters();
        let flows_redirected_w0 = flows.redirected(0);
        let flows_redirected_w1 = flows.redirected(1);

        // Disposable end-of-replay read-only probes directly on the real `SharedFlows` + `Network`:
        // 1) Worker 1's `ephemeral_ports = 80..=80` + `probe_peer_w1` owned by w1 reads
        //    the exact `SharedFlows.listened(80)` bit visible to worker 1!
        let probe_peer = SocketAddr::new(IpAddr::V4(Self::PROBE_IP), self.probe_port_w1);
        let shared_listened_port80 = match w1.network.connect(probe_peer) {
            Err(Error::AddressNotAvailable) => true,
            Ok(_) => false,
            Err(other) => panic!("unexpected SharedFlows listener probe error: {other:?}"),
        };
        // 2) Probe exact free listener slots remaining on worker 0 (`max_listeners = 2`)
        //    to directly observe whether a closed listener slot is still queued in `maintain`!
        let mut w0_free_listener_slots = 0u8;
        for probe_port in [81u16, 82u16] {
            match w0.network.listen(probe_port, 1) {
                Ok(_) => w0_free_listener_slots += 1,
                Err(Error::Capacity) => break,
                Err(other) => panic!("unexpected w0 free listener probe error: {other:?}"),
            }
        }
        let w0_maintain_pending =
            (u8::from(active_listener.is_some()) + w0_free_listener_slots) < 2;
        assert_eq!(
            w0_maintain_pending, maintain_pending_tracker,
            "probed worker 0 maintain-pending flag must match real listener slot occupancy"
        );

        RealSharedFlowsSnapshot {
            w0_active_listener_gen: active_listener.map(|(_, g)| g),
            w0_listen_ops,
            w0_close_ops,
            w0_free_listener_slots,
            w0_maintain_pending,
            w0_has_stale_handle: stale_closed_listener.is_some(),
            w0_stale_reclosed_after_rebind,
            shared_listened_port80,
            w0_drove_after_action,
            w0_immediate_rebind,
            w0_immediate_rebind_driven,
            client_target: client.map(|(_, t)| t),
            client_state,
            client_reason,
            client_saw_rst,
            client_started_after_immediate_rebind_drive,
            closed_after_client_syn,
            server_emitted_rst,
            accepted_count,
            w0_acceptable,
            w0_rx_wire,
            w1_rx_wire,
            cli_rx_wire,
            flows_redirected_w0,
            flows_redirected_w1,
            w0_counters: (
                c0.received,
                c0.transmitted,
                c0.handed_off,
                c0.handoffs_received,
                c0.redirected,
            ),
            w1_counters: (
                c1.received,
                c1.transmitted,
                c1.handed_off,
                c1.handoffs_received,
                c1.redirected,
            ),
        }
    }
}

impl Model for RealSharedFlowsRebindBfsModel {
    type State = RealSharedFlowsReplayState;
    type Action = RealSharedFlowsAction;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![RealSharedFlowsReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        if s.w0_active_listener_gen.is_none()
            && s.w0_listen_ops < 2
            && s.w0_free_listener_slots > 0
        {
            actions.push(RealSharedFlowsAction::ListenW0);
        }
        if s.w0_active_listener_gen.is_some() {
            actions.push(RealSharedFlowsAction::CloseW0);
        }
        if self.allow_close_stale_w0
            && s.w0_has_stale_handle
            && !s.w0_stale_reclosed_after_rebind
        {
            actions.push(RealSharedFlowsAction::CloseStaleW0);
        }
        let pending_handoffs = (s.w0_counters.2 + s.w1_counters.2 + s.w0_counters.4 + s.w1_counters.4)
            > (s.w0_counters.3 + s.w1_counters.3);
        if s.w0_maintain_pending
            || !s.w0_rx_wire.is_empty()
            || pending_handoffs
            || s.w0_acceptable
            || !s.w0_drove_after_action
        {
            actions.push(RealSharedFlowsAction::DriveW0);
        }
        if !s.w1_rx_wire.is_empty() || pending_handoffs {
            actions.push(RealSharedFlowsAction::DriveW1);
        }
        if s.client_target.is_none() {
            actions.push(RealSharedFlowsAction::ClientSynToW0);
            actions.push(RealSharedFlowsAction::ClientSynToW1);
        }
        if s.client_target.is_some()
            && (!s.cli_rx_wire.is_empty()
                || !s.w0_rx_wire.is_empty()
                || !s.w1_rx_wire.is_empty()
                || pending_handoffs
                || s.w0_acceptable
                || s.w0_maintain_pending)
        {
            actions.push(RealSharedFlowsAction::RelayWireAndDrive);
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(RealSharedFlowsReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            // Universal Invariant 1 (P1 #1): after ANY `drive()`, if worker 0 has an active
            // listener on port 80, `SharedFlows` MUST report worker 0 listening on port 80!
            Property::always("shared_registry_matches_local_listener", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let ok = !(snap.w0_drove_after_action
                    && snap.w0_active_listener_gen.is_some()
                    && !snap.shared_listened_port80);
                if !ok {
                    m.record_shortest("shared_registry_matches_local_listener", s);
                }
                ok
            }),
            // Universal Invariant 2 (P1 #1): after `close -> immediate listen -> drive`,
            // a cross-worker client SYN landing on worker 1 (RSS owner != listener) MUST
            // complete handshake and be accepted (NEVER RST while listener stays open!).
            Property::always(
                "immediate_rebind_accepts_cross_worker_client",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let ok = if snap.client_started_after_immediate_rebind_drive
                        && snap.w0_active_listener_gen.is_some()
                        && !snap.closed_after_client_syn
                    {
                        !snap.client_saw_rst
                    } else {
                        true
                    };
                    if !ok {
                        m.record_shortest("immediate_rebind_accepts_cross_worker_client", s);
                    }
                    ok
                },
            ),
            // Universal Invariant 3 (always-on consistency check): even without a drive,
            // an active local listener on worker 0 MUST ALWAYS be registered in `SharedFlows`.
            Property::always(
                "active_listener_always_registered_in_shared_flows",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let ok = snap.w0_active_listener_gen.is_none() || snap.shared_listened_port80;
                    if !ok {
                        m.record_shortest("active_listener_always_registered_in_shared_flows", s);
                    }
                    ok
                },
            ),
            // Mandatory non-vacuity `sometimes` checks:
            Property::sometimes("reached_close_immediate_rebind_drive", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let hit = snap.w0_immediate_rebind_driven && snap.w0_active_listener_gen.is_some();
                if hit {
                    m.record_shortest("reached_close_immediate_rebind_drive", s);
                }
                hit
            }),
            Property::sometimes("reached_cross_worker_syn_accepted", |m: &Self, s: &Self::State| {
                let snap = &s.snapshot;
                let hit = snap.client_target == Some(1)
                    && snap.accepted_count == 1
                    && snap.client_state == Some(ObsState::Established);
                if hit {
                    m.record_shortest("reached_cross_worker_syn_accepted", s);
                }
                hit
            }),
            Property::sometimes(
                "reached_close_immediate_rebind_drive_cross_worker_accepted",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let hit = snap.client_started_after_immediate_rebind_drive
                        && snap.accepted_count == 1
                        && snap.client_state == Some(ObsState::Established);
                    if hit {
                        m.record_shortest(
                            "reached_close_immediate_rebind_drive_cross_worker_accepted",
                            s,
                        );
                    }
                    hit
                },
            ),
        ];
        if self.allow_close_stale_w0 {
            props.push(Property::always(
                "stale_reclose_before_drive_preserves_shared_registry",
                |m: &Self, s: &Self::State| {
                    let snap = &s.snapshot;
                    let ok = !(snap.w0_stale_reclosed_after_rebind
                        && !snap.w0_drove_after_action
                        && snap.w0_active_listener_gen.is_some()
                        && !snap.shared_listened_port80);
                    if !ok {
                        m.record_shortest(
                            "stale_reclose_before_drive_preserves_shared_registry",
                            s,
                        );
                    }
                    ok
                },
            ));
            props.push(Property::sometimes("reached_stale_reclose_after_rebind", |m: &Self, s: &Self::State| {
                let hit = s.snapshot.w0_stale_reclosed_after_rebind;
                if hit {
                    m.record_shortest("reached_stale_reclose_after_rebind", s);
                }
                hit
            }));
        }
        props
    }
}

#[test]
fn l4_real_shared_flows_rebind_bfs() {
    let model = RealSharedFlowsRebindBfsModel::new(false);
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 1: RealSharedFlowsRebindBfsModel] explored {unique_states} unique canonical states"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "shared_registry_matches_local_listener",
        "immediate_rebind_accepts_cross_worker_client",
        "active_listener_always_registered_in_shared_flows",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_close_immediate_rebind_drive",
        "reached_cross_worker_syn_accepted",
        "reached_close_immediate_rebind_drive_cross_worker_accepted",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let actions = best
                    .get(name)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_else(|| path.into_actions());
                eprintln!(
                    "  sometimes `{name}` REACHED (min_len={}): {actions:?}",
                    actions.len(),
                );
            }
            None => {
                failures.push(format!(
                    "UNREACHED sometimes `{name}` across {unique_states} unique states"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "L4 BFS 1 (`RealSharedFlowsRebindBfsModel`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn l4_real_shared_flows_stale_listener_reclose_bfs() {
    let model = RealSharedFlowsRebindBfsModel::new(true);
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(num_threads()).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 1b: RealSharedFlowsRebindBfsModel + CloseStaleW0] explored {unique_states} unique canonical states"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "stale_reclose_before_drive_preserves_shared_registry",
        "active_listener_always_registered_in_shared_flows",
        "shared_registry_matches_local_listener",
        "immediate_rebind_accepts_cross_worker_client",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_stale_reclose_after_rebind",
        "reached_close_immediate_rebind_drive",
        "reached_cross_worker_syn_accepted",
        "reached_close_immediate_rebind_drive_cross_worker_accepted",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let actions = best
                    .get(name)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_else(|| path.into_actions());
                eprintln!(
                    "  sometimes `{name}` REACHED (min_len={}): {actions:?}",
                    actions.len(),
                );
            }
            None => {
                failures.push(format!(
                    "UNREACHED sometimes `{name}` across {unique_states} unique states"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "L4 BFS 1b (`CloseStaleW0`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn num_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2)
}
