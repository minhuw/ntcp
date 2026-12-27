// SPDX-License-Identifier: MIT
// Fixed-size selection-time undo snapshots for unsubmitted local repair, fresh
// flight, and sequence-bearing control outputs.
use super::*;

pub(super) enum ReservationUndo {
    Data(RepairUndo),
    Control(ControlUndo),
}

impl ReservationUndo {
    pub(super) fn data(&self) -> Option<&RepairUndo> {
        match self { Self::Data(u) => Some(u), _ => None }
    }
}

#[derive(Clone, Copy)]
enum SelectionUndo {
    Fresh(FreshState),
    Retry(crate::rack::RetryUndo),
}

pub(super) struct RepairUndo {
    selection: SelectionUndo,
    mss: usize,
    receive: crate::rx_queue::RxOutputUndo,
    congestion: Congestion,
    prr: Option<Prr>,
    sack_recovery: Option<SackRecovery>,
    sample: Option<(Seq, Instant)>,
    sample_departure: Option<Instant>,
    rto_deadline: Option<Instant>,
    loss_timer: Option<(LossTimer, Instant)>,
    last_sent: Instant,
    last_ack_sent: Seq,
    ack_pending: bool,
    ack_nomem: bool,
    ack_deadline: Option<Instant>,
    unacked_segments: u8,
    unacked_bytes: u32,
    advertised_edge: Seq,
    advertised_snd_up: Option<Seq>,
    timestamp_tick: u64,
    timestamp_bytes: u32,
    last_timestamp_sent_at: Option<Instant>,
    retransmit_burst: Option<(Seq, u32)>,
    sws_deadline: Option<Instant>,
    sws_override: bool,
    retx_pending: bool,
    shrink_unanswered_since: Option<Instant>,
    fast_open_retry: Option<(Seq, Seq)>,
    sack_omit: bool,
    sack_data_turn: bool,
}

#[derive(Clone, Copy)]
struct FreshState {
    snd_nxt: Seq,
    snd_sml: Seq,
    iw_epoch: Option<IwEpoch>,
    iw_started: bool,
    iw_fallback: bool,
    iw_state: IwState,
    tlp_deadline: Option<Instant>,
    tlp_end: Option<(Seq, Seq, bool)>,
    tlp_flight: Option<Seq>,
    tlp_fresh_rtt: bool,
    last_output_ecn: u8,
    last_pmtu_output: Option<(Seq, Seq)>,
    cork_flush: Option<Seq>,
    cork_deadline: Option<Instant>,
    keepalive_deadline: Option<Instant>,
}

pub(super) struct ControlUndo {
    state: RepairUndo,
    connection_state: State,
    syn_pending: bool,
    syn_retransmissions: u32,
    syn_loss_detected: bool,
    sack_receive: bool,
    ecn_sent_setup: bool,
    ecn_sent_plain: bool,
    ecn_cwr_pending: bool,
    initial_pacing_open: bool,
    fin_sequence: Option<Seq>,
    fin_standalone: bool,
    fin_sent_at: Option<Instant>,
}

impl ControlUndo {
    pub(super) fn capture(a: &Connection) -> Self {
        Self {
            state: RepairUndo::capture_state(a, SelectionUndo::Fresh(FreshState::capture(a))),
            connection_state: a.state, syn_pending: a.syn_pending,
            syn_retransmissions: a.cold.syn_retransmissions, syn_loss_detected: a.cold.syn_loss_detected,
            sack_receive: a.sack_receive, ecn_sent_setup: a.ecn_sent_setup,
            ecn_sent_plain: a.ecn_sent_plain, ecn_cwr_pending: a.ecn_cwr_pending,
            initial_pacing_open: a.initial_pacing_open, fin_sequence: a.cold.fin_sequence,
            fin_standalone: a.cold.fin_standalone, fin_sent_at: a.cold.fin_sent_at,
        }
    }
}

impl FreshState {
    fn capture(a: &Connection) -> Self {
        Self {
            snd_nxt: a.snd_nxt, snd_sml: a.snd_sml, iw_epoch: a.cold.iw_epoch,
            iw_started: a.cold.iw_started, iw_fallback: a.cold.iw_fallback, iw_state: a.iw_state,
            tlp_deadline: a.tlp_deadline, tlp_end: a.cold.tlp_end, tlp_flight: a.cold.tlp_flight,
            tlp_fresh_rtt: a.tlp_fresh_rtt, last_output_ecn: a.last_output_ecn,
            last_pmtu_output: a.cold.last_pmtu_output, cork_flush: a.cork_flush,
            cork_deadline: a.cork_deadline, keepalive_deadline: a.keepalive_deadline,
        }
    }
}

impl RepairUndo {
    pub(super) fn is_fresh(&self) -> bool { matches!(self.selection, SelectionUndo::Fresh(_)) }

    pub(super) fn capture(a: &mut Connection, start: Seq, count: usize) {
        if let Some(rack) = a.rack.retry_undo(start, start.wrapping_add(count as u32)) {
            a.cold_tx_dirty = true;
            a.cold.repair_undo = Some(ReservationUndo::Data(Self::capture_state(a, SelectionUndo::Retry(rack))));
        }
    }

    pub(super) fn capture_fresh(a: &mut Connection) {
        if a.flight() != 0 || !a.rack.empty_valid() || a.prr.is_some()
            || a.congestion.in_recovery() || a.congestion.ecn_prr_end().is_some()
            || a.sack_recovery.is_some() || a.sack_post_rto.is_some()
            || a.cold.sack_fallback.is_some() || a.limited_pending || a.pacing_enabled()
            || !a.cold.tx_timestamps.is_empty() || a.fast_open_retry.is_some()
            || a.cold.pmtud.as_ref().is_some_and(|p| p.probe.is_some())
        {
            return;
        }
        let fresh = FreshState::capture(a);
        a.cold_tx_dirty = true;
        a.cold.repair_undo = Some(ReservationUndo::Data(Self::capture_state(a, SelectionUndo::Fresh(fresh))));
    }

    fn capture_state(a: &Connection, selection: SelectionUndo) -> Self {
        Self {
            selection, mss: a.mss, receive: a.receive.output_undo(), congestion: a.congestion.clone(),
            prr: a.prr, sack_recovery: a.sack_recovery, sample: a.sample,
            sample_departure: a.sample_departure, rto_deadline: a.rto_deadline,
            loss_timer: a.loss_timer, last_sent: a.last_sent, last_ack_sent: a.last_ack_sent,
            ack_pending: a.ack_pending, ack_nomem: a.ack_nomem, ack_deadline: a.ack_deadline,
            unacked_segments: a.unacked_segments, unacked_bytes: a.unacked_bytes,
            advertised_edge: a.advertised_edge, advertised_snd_up: a.advertised_snd_up,
            timestamp_tick: a.timestamp_tick, timestamp_bytes: a.timestamp_bytes,
            last_timestamp_sent_at: a.last_timestamp_sent_at, retransmit_burst: a.cold.retransmit_burst,
            sws_deadline: a.sws_deadline, sws_override: a.sws_override, retx_pending: a.retx_pending,
            shrink_unanswered_since: a.cold.shrink_unanswered_since, fast_open_retry: a.fast_open_retry,
            sack_omit: a.sack_omit, sack_data_turn: a.cold.sack_data_turn,
        }
    }
}

impl Connection {
    pub(crate) fn forget_reserved_undo(&mut self) { self.cold.repair_undo = None; }

    pub(crate) fn cancel_reserved_repair(&mut self) -> bool {
        matches!(self.cold.repair_undo.as_ref().and_then(ReservationUndo::data), Some(u) if !u.is_fresh())
            && self.cancel_reserved_local()
    }

    pub(crate) fn cancel_reserved_resource(&mut self, now: Instant) -> Result<bool, Error> {
        self.check_time(now)?;
        let expired = due(self.application_deadline(), now);
        if !self.cold.repair_undo.as_ref().and_then(ReservationUndo::data).is_some_and(RepairUndo::is_fresh)
            || !self.cancel_reserved_local()
        {
            return Ok(false);
        }
        self.update_time(now)?;
        if expired { self.terminal(CloseReason::TimedOut); return Ok(true); }
        self.schedule_local_resource(now, self.cold.local_resource.is_some());
        Ok(true)
    }

    pub(crate) fn cancel_reserved_unsubmitted(&mut self, now: Instant) -> Result<bool, Error> {
        self.check_time(now)?;
        let expired = due(self.application_deadline(), now);
        if !self.cancel_reserved_local() && !self.cancel_reserved_control() { return Ok(false); }
        self.update_time(now)?;
        if expired { self.terminal(CloseReason::TimedOut); return Ok(true); }
        self.schedule_local_resource(now, false);
        Ok(true)
    }

    pub(crate) fn release_reserved_unsubmitted(
        &mut self,
        now: Instant,
        departure: Option<&crate::output_reservation::Departure>,
    ) -> Result<(), Error> {
        self.check_time(now)?;
        let expired = due(self.application_deadline(), now);
        self.update_time(now)?;
        self.reject_reserved_output();
        self.cold.repair_undo = None;
        self.clear_reserved_output_fields();
        if let Some(d) = departure {
            let end = Seq(d.start).wrapping_add(if d.syn { 1 } else { d.payload as u32 + u32::from(d.fin) });
            if self.sample.is_some_and(|(edge, _)| edge == end) {
                (self.sample, self.sample_departure) = (None, None);
            }
        }
        if expired { self.terminal(CloseReason::TimedOut); return Ok(()); }
        if self.flight() != 0 && self.rto_deadline.is_none() && self.persist_deadline.is_none() {
            self.rto_deadline = Some(now.saturating_add(self.rto()));
        }
        self.schedule_local_resource(now, false);
        Ok(())
    }

    fn schedule_local_resource(&mut self, now: Instant, fixed_500ms: bool) {
        let delay = if fixed_500ms {
            self.config.timebase.ticks_from_us(500_000)
        } else {
            self.rto().max(self.rtt.srtt().unwrap_or(0).saturating_add(self.config.timebase.ticks_from_us(self.config.rto_min_us)))
        };
        // With octets still outstanding after withdrawal, the wait for an ACK is already running.
        // Only a first send rolled back to an empty flight gets to wait for the local retry.
        let epoch = self.cold.local_resource.and_then(|r| r.epoch)
            .or_else(|| (self.flight() != 0).then_some(self.application_progress_at));
        self.cold.local_resource = Some(LocalResource { retry_at: Some(now.saturating_add(delay)), epoch });
        self.has_local_resource = true;
        self.rare_timers.set(true);
        self.select_loss_timer();
    }

    fn clear_reserved_output_fields(&mut self) {
        self.cold.reserved_retransmit_counts = None;
        self.cold.last_departure = None;
        self.cold.last_discovery = None;
        self.cold.reserved_ledger = None;
        self.last_output_range = None;
    }

    fn cancel_reserved_control(&mut self) -> bool {
        let Some(ReservationUndo::Control(u)) = &self.cold.repair_undo else { return false };
        if self.mss != u.state.mss { return false; }
        let Some(ReservationUndo::Control(u)) = self.cold.repair_undo.take() else { return false };
        self.reject_reserved_output();
        self.restore_selection(u.state);
        self.state = u.connection_state;
        self.syn_pending = u.syn_pending;
        self.cold.syn_retransmissions = u.syn_retransmissions;
        self.cold.syn_loss_detected = u.syn_loss_detected;
        self.sack_receive = u.sack_receive;
        self.slow_path = true;
        self.ecn_sent_setup = u.ecn_sent_setup;
        self.ecn_sent_plain = u.ecn_sent_plain;
        self.ecn_cwr_pending = u.ecn_cwr_pending;
        self.initial_pacing_open = u.initial_pacing_open;
        self.cold.fin_sequence = u.fin_sequence;
        self.cold.fin_standalone = u.fin_standalone;
        self.cold.fin_sent_at = u.fin_sent_at;
        self.clear_reserved_output_fields();
        self.resolve_probe_response();
        self.select_loss_timer();
        true
    }

    fn cancel_reserved_local(&mut self) -> bool {
        let Some(ReservationUndo::Data(u)) = &self.cold.repair_undo else { return false };
        let Some(sel) = self.cold.reserved_ledger else { return false };
        if self.mss != u.mss { return false; }
        let ok = match u.selection {
            SelectionUndo::Retry(rack) => self.rack.cancel_retry(sel, rack),
            SelectionUndo::Fresh(_) => self.rack.cancel_unsubmitted_fresh(sel),
        };
        if !ok { return false; }
        self.reject_reserved_output();
        let Some(ReservationUndo::Data(u)) = self.cold.repair_undo.take() else { return false };
        self.restore_selection(u);
        self.clear_reserved_output_fields();
        self.resolve_probe_response();
        self.select_loss_timer();
        true
    }

    fn restore_selection(&mut self, u: RepairUndo) {
        self.refresh_work |= self.receive.restore_output(u.receive);
        self.congestion = u.congestion;
        self.slow_path = true;
        self.prr = u.prr;
        self.sack_recovery = u.sack_recovery;
        self.sample_review = 0;
        self.sample = u.sample;
        self.sample_departure = u.sample_departure;
        self.rto_deadline = u.rto_deadline;
        self.send_deadline = None;
        self.loss_timer = u.loss_timer;
        self.last_sent = u.last_sent;
        self.last_ack_sent = u.last_ack_sent;
        self.ack_pending = u.ack_pending;
        self.ack_nomem = u.ack_nomem;
        self.ack_deadline = u.ack_deadline;
        self.unacked_segments = u.unacked_segments;
        self.unacked_bytes = u.unacked_bytes;
        self.advertised_edge = u.advertised_edge;
        self.advertised_snd_up = u.advertised_snd_up;
        self.timestamp_tick = u.timestamp_tick;
        self.set_timestamp_bytes(u.timestamp_bytes);
        self.last_timestamp_sent_at = u.last_timestamp_sent_at;
        self.cold.retransmit_burst = u.retransmit_burst;
        self.sws_deadline = u.sws_deadline;
        self.sws_override = u.sws_override;
        self.retx_pending = u.retx_pending;
        self.cold.shrink_unanswered_since = u.shrink_unanswered_since;
        self.fast_open_retry = u.fast_open_retry;
        self.sack_omit = u.sack_omit;
        self.cold.sack_data_turn = u.sack_data_turn;
        if let SelectionUndo::Fresh(f) = u.selection {
            self.snd_nxt = f.snd_nxt;
            self.snd_sml = f.snd_sml;
            self.cold.iw_epoch = f.iw_epoch;
            self.cold.iw_started = f.iw_started;
            self.cold.iw_fallback = f.iw_fallback;
            self.iw_state = f.iw_state;
            self.tlp_deadline = f.tlp_deadline;
            self.cold.tlp_end = f.tlp_end;
            self.cold.tlp_flight = f.tlp_flight;
            self.tlp_fresh_rtt = f.tlp_fresh_rtt;
            self.last_output_ecn = f.last_output_ecn;
            self.cold.last_pmtu_output = f.last_pmtu_output;
            self.cork_flush = f.cork_flush;
            self.cork_deadline = f.cork_deadline;
            self.keepalive_deadline = f.keepalive_deadline;
            if self.cork_deadline.is_some() || self.keepalive_deadline.is_some() {
                self.rare_timers.set(true);
            }
        }
    }
}
