use crate::{
    scheduler::{DiagnosticContext, Rng, Scheduler},
    sim_io::{FramePoolHandle, SimIo, SimIoConfig, SimIoHandle},
    wire_oracle::{
        ACK, FIN, ParsedTcp, RST, ResourceOracle, SYN, WireChecker, parse_and_validate_wire_frame,
    },
};
use ntcp_io::PacketLayer;
use ntcp_native::{
    DriveReport, Event, Network, NetworkConfig, WorkBudget,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    pub fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

#[derive(Clone, Debug)]
pub enum SimEvent {
    Drive(Side),
    Timer { side: Side, generation: u64 },
    DeliverFrame {
        to: Side,
        send_index: u64,
        is_dup: bool,
        frame: Vec<u8>,
    },
    TxReady(Side),
    Custom(u32),
}

pub enum StepHook<'a> {
    Events(Side, &'a [Event]),
    Custom(u32),
    CheckGoal,
}

#[derive(Clone, Debug)]
pub struct LinkConfig {
    pub one_way_delay_us: u64,
    pub jitter_us: u64,
    pub drop_prob: (u32, u32),
    pub max_random_drops: u64,
    pub reorder_prob: (u32, u32),
    pub reorder_extra_us: u64,
    pub dup_prob: (u32, u32),
    pub dup_delay_us: u64,
    pub drop_direction: Option<Side>,
    /// When set, drops the N-th (1-based) data segment emitted by `drop_direction` (or Client).
    pub drop_data_segment_indices: Vec<u64>,
    /// Guarantee at least one reorder and one duplicate on data segments when enabled.
    pub force_reorder_on_data_idx: Option<u64>,
    pub force_dup_on_data_idx: Option<u64>,
    pub healed: bool,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            one_way_delay_us: 1_000,
            jitter_us: 0,
            drop_prob: (0, 1),
            max_random_drops: 0,
            reorder_prob: (0, 1),
            reorder_extra_us: 0,
            dup_prob: (0, 1),
            dup_delay_us: 500,
            drop_direction: None,
            drop_data_segment_indices: Vec::new(),
            force_reorder_on_data_idx: None,
            force_dup_on_data_idx: None,
            healed: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinkStats {
    pub frames_sent: u64,
    pub frames_delivered: u64,
    pub frames_in_flight: usize,
    pub drops_injected: u64,
    pub tail_drops_injected: u64,
    pub reorders_scheduled: u64,
    pub reorders_observed: u64,
    pub dups_scheduled: u64,
    pub dups_delivered: u64,
}

pub struct EndpointNode {
    pub net: Network<SimIo>,
    pub io: SimIoHandle,
    pub pool: Option<FramePoolHandle>,
    pub timer_gen: u64,
    pub drive_scheduled_at: Option<u64>,
    pub data_segs_emitted: u64,
    pub next_send_index: u64,
    pub max_recv_send_index: u64,
}

impl EndpointNode {
    fn new(net: Network<SimIo>, io: SimIoHandle, pool: Option<FramePoolHandle>) -> Self {
        Self {
            net,
            io,
            pool,
            timer_gen: 0,
            drive_scheduled_at: None,
            data_segs_emitted: 0,
            next_send_index: 0,
            max_recv_send_index: 0,
        }
    }
}

/// Event-driven dual-endpoint simulator (`ntcp <-> SimLink <-> ntcp`) with exact Oracles
/// and global event-driven `LivenessOracle` (ZERO blind polling of `drive()`).
pub struct SimCluster {
    pub client: EndpointNode,
    pub server: EndpointNode,
    pub link: LinkConfig,
    pub link_stats: LinkStats,
    pub wire: WireChecker,
    pub sched: Scheduler<SimEvent>,
    pub rng: Rng,
    pub diag: DiagnosticContext,
    pub budget: WorkBudget,
    pub layer: PacketLayer,
}

impl SimCluster {
    pub fn new(
        scenario: &str,
        seed: u64,
        client_cfg: NetworkConfig,
        server_cfg: NetworkConfig,
        client_io_cfg: SimIoConfig,
        server_io_cfg: SimIoConfig,
        link: LinkConfig,
    ) -> Self {
        let layer = client_io_cfg.layer;
        assert_eq!(layer, server_io_cfg.layer);
        let pmtu = (client_cfg.mtu.min(server_cfg.mtu)) as usize;
        let config_desc = format!(
            "layer={layer:?} mtu={pmtu} delay={}us jitter={}us drop={:?} reorder={:?} dup={:?} tso=({},{})",
            link.one_way_delay_us,
            link.jitter_us,
            link.drop_prob,
            link.reorder_prob,
            link.dup_prob,
            client_io_cfg.tso.is_some(),
            server_io_cfg.tso.is_some(),
        );
        let (c_io, c_handle, c_pool) = SimIo::new(client_io_cfg);
        let (s_io, s_handle, s_pool) = SimIo::new(server_io_cfg);
        let client_net = Network::new(client_cfg, c_io, [1u8; 32], 0).unwrap();
        let server_net = Network::new(server_cfg, s_io, [2u8; 32], 0).unwrap();
        Self {
            client: EndpointNode::new(client_net, c_handle, c_pool),
            server: EndpointNode::new(server_net, s_handle, s_pool),
            link,
            link_stats: LinkStats::default(),
            wire: WireChecker::new(layer, pmtu),
            sched: Scheduler::new(0),
            rng: Rng::new(seed),
            diag: DiagnosticContext::new(scenario, seed, config_desc),
            budget: WorkBudget::new(64, 64, 64, 64),
            layer,
        }
    }

    pub fn now(&self) -> u64 {
        self.sched.now()
    }

    pub fn node(&self, side: Side) -> &EndpointNode {
        match side {
            Side::Client => &self.client,
            Side::Server => &self.server,
        }
    }

    pub fn node_mut(&mut self, side: Side) -> &mut EndpointNode {
        match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    pub fn net_mut(&mut self, side: Side) -> &mut Network<SimIo> {
        &mut self.node_mut(side).net
    }

    pub fn schedule_custom(&mut self, time_us: u64, tag: u32) {
        self.sched.schedule(time_us, SimEvent::Custom(tag));
    }

    /// Block backend TX on `side` until a real `TxReady(side)` event fires at `unblock_at`.
    pub fn block_tx_until(&mut self, side: Side, unblock_at: u64) {
        self.node(side).io.set_tx_blocked(true);
        self.diag.record(
            self.now(),
            format!("tx_block {} until {}us", side.name(), unblock_at),
        );
        self.sched.schedule(unblock_at, SimEvent::TxReady(side));
    }

    /// Heal network faults and lift backend TX backpressure for the drain phase.
    pub fn heal_for_drain(&mut self) {
        self.link.healed = true;
        self.link.drop_prob = (0, 1);
        self.link.reorder_prob = (0, 1);
        self.link.dup_prob = (0, 1);
        self.link.jitter_us = 0;
        self.link.drop_data_segment_indices.clear();
        self.link.force_reorder_on_data_idx = None;
        self.link.force_dup_on_data_idx = None;
        let now = self.now();
        for side in [Side::Client, Side::Server] {
            if self.node(side).io.is_tx_blocked() {
                self.sched.schedule(now, SimEvent::TxReady(side));
            }
        }
        self.diag.record(now, "link healed for drain phase");
    }

    /// Call after any app operation (`connect`, `try_write`, `write_turn`, `try_read`, `close`, etc.)
    /// to forward any synchronously emitted wire frames and arm `next_deadline()` if newly pending.
    pub fn sync_after_app(&mut self, side: Side) {
        self.flush_outgoing(side);
        self.arm_from_deadline(side, false);
    }

    fn schedule_drive_now(&mut self, side: Side) {
        let now = self.now();
        let node = self.node_mut(side);
        if node.drive_scheduled_at == Some(now) {
            return;
        }
        node.drive_scheduled_at = Some(now);
        self.sched.schedule(now, SimEvent::Drive(side));
    }

    /// Strictly event-driven deadline arming: wakes `side` ONLY from `net.next_deadline()`.
    fn arm_from_deadline(&mut self, side: Side, tx_blocked_report: bool) {
        let now = self.now();
        let deadline = self.node(side).net.next_deadline();
        let io_blocked = self.node(side).io.is_tx_blocked();
        let Some(dl) = deadline else {
            return;
        };
        if (tx_blocked_report || io_blocked) && dl <= now {
            // Backend TX is currently blocked (`TxOutcome::WouldBlock`); do NOT busy-spin at `now`.
            // Real wakeup will arrive via `SimEvent::TxReady(side)` or incoming packet arrival.
            return;
        }
        let target = dl.max(now);
        let generation = {
            let n = self.node_mut(side);
            n.timer_gen += 1;
            n.timer_gen
        };
        self.sched
            .schedule(target, SimEvent::Timer { side, generation });
    }

    /// Drains post-segmentation wire frames emitted by `side`, validates each through `WireChecker`,
    /// and schedules them across `SimLink` (applying configured faults).
    fn flush_outgoing(&mut self, from: Side) {
        let frames = self.node(from).io.drain_outgoing();
        if frames.is_empty() {
            return;
        }
        let now = self.now();
        let to = from.other();

        for frame in frames {
            let parsed = match self.wire.on_transmit(&frame) {
                Ok(p) => p,
                Err(e) => self.diag.panic_with(format!(
                    "WireChecker violation on TX from {}: {e}",
                    from.name()
                )),
            };
            self.link_stats.frames_sent += 1;

            let is_data = parsed.as_ref().is_some_and(|t| {
                t.payload_len() > 0 && !t.has_flag(SYN) && !t.has_flag(RST)
            });
            let data_idx = if is_data {
                let n = self.node_mut(from);
                n.data_segs_emitted += 1;
                Some(n.data_segs_emitted)
            } else {
                None
            };

            let summary = fmt_frame_summary(from, parsed.as_ref());

            // Determine fault actions only when link is not healed and segment is ordinary data
            // (never drop/corrupt SYN/FIN/RST control handshakes unless explicitly desired).
            let target_dir_matches = self.link.drop_direction.is_none_or(|d| d == from);
            if !self.link.healed && is_data && target_dir_matches {
                let idx = data_idx.unwrap();
                if let Some(pos) = self
                    .link
                    .drop_data_segment_indices
                    .iter()
                    .position(|&x| x == idx)
                {
                    self.link.drop_data_segment_indices.remove(pos);
                    self.link_stats.drops_injected += 1;
                    self.link_stats.tail_drops_injected += 1;
                    self.diag.record(
                        now,
                        format!("DROP(target#{idx}) {summary}"),
                    );
                    continue;
                }
                if self.link_stats.drops_injected < self.link.max_random_drops
                    && self.rng.chance(self.link.drop_prob.0, self.link.drop_prob.1)
                {
                    self.link_stats.drops_injected += 1;
                    self.diag.record(now, format!("DROP(rand) {summary}"));
                    continue;
                }
            }

            let mut delay = self.link.one_way_delay_us;
            if !self.link.healed && self.link.jitter_us > 0 {
                delay = delay.saturating_add(self.rng.gen_range_inclusive(0, self.link.jitter_us));
            }
            if !self.link.healed && is_data {
                let idx = data_idx.unwrap();
                let force_reorder = self.link.force_reorder_on_data_idx == Some(idx);
                if force_reorder
                    || (self.link.reorder_extra_us > 0
                        && self
                            .rng
                            .chance(self.link.reorder_prob.0, self.link.reorder_prob.1))
                {
                    if force_reorder {
                        self.link.force_reorder_on_data_idx = None;
                    }
                    delay = delay.saturating_add(self.link.reorder_extra_us.max(2_000));
                    self.link_stats.reorders_scheduled += 1;
                    self.diag
                        .record(now, format!("REORDER(+{delay}us) {summary}"));
                }
            }

            let send_index = {
                let n = self.node_mut(from);
                n.next_send_index += 1;
                n.next_send_index
            };

            let deliver_at = now.saturating_add(delay);
            self.link_stats.frames_in_flight += 1;
            self.sched.schedule(
                deliver_at,
                SimEvent::DeliverFrame {
                    to,
                    send_index,
                    is_dup: false,
                    frame: frame.clone(),
                },
            );

            if !self.link.healed && is_data {
                let idx = data_idx.unwrap();
                let force_dup = self.link.force_dup_on_data_idx == Some(idx);
                if force_dup
                    || self.rng.chance(self.link.dup_prob.0, self.link.dup_prob.1)
                {
                    if force_dup {
                        self.link.force_dup_on_data_idx = None;
                    }
                    let dup_at = deliver_at.saturating_add(self.link.dup_delay_us.max(200));
                    self.link_stats.dups_scheduled += 1;
                    self.link_stats.frames_in_flight += 1;
                    self.diag.record(now, format!("DUP(@{dup_at}us) {summary}"));
                    self.sched.schedule(
                        dup_at,
                        SimEvent::DeliverFrame {
                            to,
                            send_index,
                            is_dup: true,
                            frame,
                        },
                    );
                }
            }
        }
    }

    fn drive_side(
        &mut self,
        side: Side,
        reason: &str,
        handler: &mut impl FnMut(&mut Self, StepHook<'_>) -> bool,
    ) {
        let now = self.now();
        {
            let node = self.node_mut(side);
            if node.drive_scheduled_at == Some(now) {
                node.drive_scheduled_at = None;
            }
        }
        let budget = self.budget;
        let rep: DriveReport = match self.node_mut(side).net.drive(now, budget) {
            Ok(r) => r,
            Err(e) => self.diag.panic_with(format!(
                "Network::drive({}) error at {}us ({reason}): {e:?}",
                side.name(),
                now
            )),
        };
        if rep.received != 0 || rep.transmitted != 0 || rep.tx_blocked || rep.events_pending {
            self.diag.record(
                now,
                format!(
                    "drive({}) [{reason}] rx={} tx={} more={} tx_blk={} ev={}",
                    side.name(),
                    rep.received,
                    rep.transmitted,
                    rep.more_work,
                    rep.tx_blocked,
                    rep.events_pending
                ),
            );
        }

        self.flush_outgoing(side);
        self.check_running_resources(side);

        if rep.events_pending {
            let events = crate::common::drain_events(&mut self.node_mut(side).net);
            if !events.is_empty() {
                let _ = handler(self, StepHook::Events(side, &events));
                self.flush_outgoing(side);
            }
        }

        if rep.more_work && !rep.tx_blocked {
            self.schedule_drive_now(side);
        } else {
            self.arm_from_deadline(side, rep.tx_blocked);
        }
    }

    pub fn check_running_resources(&self, side: Side) {
        let node = self.node(side);
        let pool_check = node.pool.as_ref().map(FramePoolHandle::check_running_valid);
        if let Err(e) = ResourceOracle::check_running(side.name(), &node.net, pool_check) {
            self.diag.panic_with(e);
        }
    }

    pub fn check_post_drain_resources(&self) {
        for side in [Side::Client, Side::Server] {
            let node = self.node(side);
            let pool_check = node
                .pool
                .as_ref()
                .map(FramePoolHandle::check_baseline_restored);
            if let Err(e) = ResourceOracle::check_post_drain(side.name(), &node.net, pool_check) {
                self.diag.panic_with(e);
            }
        }
    }

    /// Global event-driven `LivenessOracle` runner.
    /// Wakes endpoints strictly from real notifications (packet arrivals, `events_pending`,
    /// `more_work`, backend `TxReady`, armed `next_deadline()`, scheduled app events).
    /// NEVER blind-polls `drive()`. Detects both deadlock (empty queue before goal) and
    /// livelock (sim-time or event-count cap exceeded).
    pub fn run_until(
        &mut self,
        max_sim_time_us: u64,
        max_events: u64,
        mut handler: impl FnMut(&mut Self, StepHook<'_>) -> bool,
    ) {
        if handler(self, StepHook::CheckGoal) {
            return;
        }
        let start_dispatched = self.sched.dispatched();
        while let Some((now, _order, event)) = self.sched.pop() {
            if now > max_sim_time_us {
                self.diag.panic_with(format!(
                    "LIVELOCK: sim time {}us exceeded cap {}us (client_dl={:?}, server_dl={:?}, in_flight={}, wire={:?}, link={:?})",
                    now,
                    max_sim_time_us,
                    self.client.net.next_deadline(),
                    self.server.net.next_deadline(),
                    self.link_stats.frames_in_flight,
                    self.wire.stats,
                    self.link_stats,
                ));
            }
            if self.sched.dispatched() - start_dispatched > max_events {
                self.diag.panic_with(format!(
                    "LIVELOCK: event count exceeded cap {max_events} at {now}us (client_dl={:?}, server_dl={:?}, in_flight={}, wire={:?})",
                    self.client.net.next_deadline(),
                    self.server.net.next_deadline(),
                    self.link_stats.frames_in_flight,
                    self.wire.stats,
                ));
            }

            match event {
                SimEvent::Drive(side) => {
                    self.drive_side(side, "wake", &mut handler);
                }
                SimEvent::Timer { side, generation } => {
                    if self.node(side).timer_gen != generation {
                        continue; // Superseded timer; ignore cleanly.
                    }
                    self.drive_side(side, "timer", &mut handler);
                }
                SimEvent::DeliverFrame {
                    to,
                    send_index,
                    is_dup,
                    frame,
                } => {
                    self.link_stats.frames_in_flight =
                        self.link_stats.frames_in_flight.saturating_sub(1);
                    self.link_stats.frames_delivered += 1;
                    if is_dup {
                        self.link_stats.dups_delivered += 1;
                    } else {
                        let node = self.node_mut(to);
                        if send_index < node.max_recv_send_index {
                            self.link_stats.reorders_observed += 1;
                        } else {
                            node.max_recv_send_index = send_index;
                        }
                    }
                    self.wire.on_delivered(&frame);
                    let parsed = parse_and_validate_wire_frame(&frame, self.layer)
                        .ok()
                        .flatten();
                    self.diag.record(
                        now,
                        format!(
                            "rx({}){} {}",
                            to.name(),
                            if is_dup { "[DUP]" } else { "" },
                            fmt_frame_summary(to.other(), parsed.as_ref())
                        ),
                    );
                    self.node(to).io.push_incoming(frame);
                    // Real RX packet-arrival notification!
                    self.schedule_drive_now(to);
                }
                SimEvent::TxReady(side) => {
                    self.node(side).io.set_tx_blocked(false);
                    self.diag.record(now, format!("tx_ready({})", side.name()));
                    // Real backend TX-ready notification!
                    self.schedule_drive_now(side);
                }
                SimEvent::Custom(tag) => {
                    self.diag.record(now, format!("custom(tag={tag})"));
                    let _ = handler(self, StepHook::Custom(tag));
                }
            }

            if handler(self, StepHook::CheckGoal) {
                return;
            }
        }

        // Queue exhausted with zero runnable events, zero in-flight frames, zero armed timers!
        self.diag.panic_with(format!(
            "DEADLOCK at {}us: scheduler empty while goal unmet (client_dl={:?}, server_dl={:?}, client_fp={:?}, server_fp={:?}, wire={:?}, link={:?})",
            self.now(),
            self.client.net.next_deadline(),
            self.server.net.next_deadline(),
            self.client.net.fast_path_stats(),
            self.server.net.fast_path_stats(),
            self.wire.stats,
            self.link_stats,
        ));
    }
}

fn fmt_frame_summary(from: Side, parsed: Option<&ParsedTcp>) -> String {
    match parsed {
        Some(t) => {
            let mut fl = String::new();
            if t.has_flag(SYN) {
                fl.push('S');
            }
            if t.has_flag(FIN) {
                fl.push('F');
            }
            if t.has_flag(RST) {
                fl.push('R');
            }
            if t.has_flag(ACK) {
                fl.push('.');
            }
            let sack = if t.options.sack_blocks.is_empty() {
                String::new()
            } else {
                format!(" sack={:?}", t.options.sack_blocks)
            };
            format!(
                "{}->{} [{fl}] seq={} len={} ack={} win={}{sack}",
                from.name(),
                from.other().name(),
                t.seq,
                t.payload_len(),
                t.ack,
                t.window
            )
        }
        None => format!("{}->{} [non-tcp]", from.name(), from.other().name()),
    }
}
