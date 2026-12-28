// SPDX-License-Identifier: MIT
use super::*;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub(super) struct PtbRepair {
    pub(super) pending: usize,
    pub(super) copies: usize,
    next: Option<Seq>,
    pub(super) rto_flight_end: Option<Seq>,
    span: Option<(Seq, Seq)>,
    pub(super) fin_pending: bool,
    restart: bool,
    restart_spent: bool,
    lost_edge: Option<(Seq, usize)>,
    fin_retransmitted: bool,
}

impl Connection {
    pub(super) fn quoted_outstanding(&self, start: Seq, end: Seq) -> Option<(Seq, Seq)> {
        let (flight, len) = (self.flight(), end.distance_from(start));
        if flight == 0 || len == 0 || len >= 1 << 31 {
            return None;
        }
        let low = if start.in_window(self.snd_una, flight) == Some(true) {
            start
        } else if self.snd_una.in_window(start, len) == Some(true) {
            self.snd_una
        } else {
            return None;
        };
        let count = end.distance_from(low).min(self.snd_nxt.distance_from(low));
        Some((low, low.wrapping_add(count)))
    }

    pub(crate) fn quote_in_window(&self, sequence: Seq) -> bool {
        match self.state {
            State::SynReceived if self.cold.passive_open && !self.cold.fast_open_early => {
                sequence == self.cold.iss
            }
            State::SynSent if self.flight() == 0 => false,
            _ => sequence.distance_from(self.snd_una) <= self.flight(),
        }
    }

    #[cfg(test)]
    pub(crate) fn quoted_span(&self, sequence: u32, ip_payload: u32) -> Option<(u32, u32)> {
        self.quoted_span_for_packet(
            sequence,
            ip_payload.saturating_add(u32::from(self.ip_header_len)),
            self.ip_header_len,
        )
    }

    pub(crate) fn quoted_span_for_packet(
        &self,
        sequence: u32,
        ip_packet_len: u32,
        ip_header_len: u16,
    ) -> Option<(u32, u32)> {
        self.quoted_span_for_packet_with_candidate(sequence, ip_packet_len, ip_header_len, None)
    }

    pub(crate) fn quoted_span_for_packet_with_candidate(
        &self,
        sequence: u32,
        ip_packet_len: u32,
        ip_header_len: u16,
        candidate: Option<u32>,
    ) -> Option<(u32, u32)> {
        self.quoted_segment_for_packet_with_candidate(
            sequence,
            ip_packet_len,
            ip_header_len,
            candidate,
            || None,
        )
        .map(|seg| (seg.start, seg.end))
    }

    pub(crate) fn quoted_segment_for_packet_with_candidate(
        &self,
        sequence: u32,
        ip_packet_len: u32,
        ip_header_len: u16,
        candidate: Option<u32>,
        path_estimate: impl FnOnce() -> Option<u32>,
    ) -> Option<crate::CorrelatedSegment> {
        let ignored = matches!(self.state, State::Closed | State::TimeWait)
            || self.state == State::SynSent && self.flight() == 0;
        if !ignored && !self.quote_in_window(Seq(sequence)) {
            return None;
        }
        // Prefer an exact in-flight match (original, retried, or active PLPMTUD
        // probe) before any RFC 1191 §5 4.2BSD header-length subtraction so
        // compliant zero-MTU quotes of upward probes are never shrunk.
        if !ignored
            && let Some((start, end, actual_len)) = self.cold.pmtud.as_ref().and_then(|p| {
                p.known_exact(Seq(sequence), ip_packet_len, ip_header_len)
            })
        {
            return Some(crate::CorrelatedSegment {
                start: start.0,
                end: end.0,
                ip_packet_len: actual_len,
                ip_header_len,
            });
        }
        let mut effective_ip_packet_len = ip_packet_len;
        if !ignored && self.cold.tuple.local.is_ipv4() && candidate == Some(0) {
            let reference = path_estimate()
                .or_else(|| {
                    self.cold
                        .managed_path
                        .and_then(|b| b.snapshot.pmtu_estimate().ok())
                })
                .or_else(|| self.cold.pmtud.as_ref().map(|p| p.info.current_mtu));
            if reference.is_some_and(|est| ip_packet_len >= est)
                && let Some(len) = ip_packet_len
                    .checked_sub(u32::from(ip_header_len))
                    .filter(|&l| l >= u32::from(ip_header_len) + 20)
            {
                effective_ip_packet_len = len;
                if let Some((start, end, actual_len)) = self.cold.pmtud.as_ref().and_then(|p| {
                    p.known_exact(Seq(sequence), effective_ip_packet_len, ip_header_len)
                }) {
                    return Some(crate::CorrelatedSegment {
                        start: start.0,
                        end: end.0,
                        ip_packet_len: actual_len,
                        ip_header_len,
                    });
                }
            }
        }
        let ip_payload = effective_ip_packet_len.saturating_sub(u32::from(ip_header_len));
        let min_header = 20 + if self.timestamps { 12 } else { 0 };
        let seq = Seq(sequence);
        let tcp_hdr = if !ignored {
            self.rack
                .original_tcp_hdr_len(seq)
                .map(u32::from)
                .filter(|&hdr| (min_header..=60).contains(&hdr) && hdr.is_multiple_of(4))
                .unwrap_or(min_header)
        } else {
            min_header
        };
        let payload_len = ip_payload.saturating_sub(tcp_hdr);
        let end = seq.wrapping_add(payload_len);
        let fin = u32::from(
            !ignored
                && payload_len != 0
                && self.cold.fin_sequence == Some(end)
                && !self.cold.fin_standalone,
        );
        let end = seq.wrapping_add(payload_len.saturating_add(fin));
        Some(crate::CorrelatedSegment {
            start: sequence,
            end: end.0,
            ip_packet_len: effective_ip_packet_len,
            ip_header_len,
        })
    }

    pub(crate) fn delivered_sent_at(&self) -> Option<Instant> {
        let syn = self.cold.syn_sent_at.filter(|_| self.cold.syn_delivered);
        self.rack.latest_delivered().max(syn)
    }

    pub(super) fn quote_covers_syn(&self, start: Seq, end: Seq) -> bool {
        self.handshake_pending()
            && self.quoted_outstanding(start, end).is_some_and(|(low, high)| {
                self.cold.iss.in_window(low, high.distance_from(low)) == Some(true)
            })
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
    //= reason=Drop notification is distinct from path-change notification: Host::input_icmp correlates a validated PTB with committed submission evidence and hands it to the quoting connection at once (a report for an owner whose output is reserved is deferred with its normalized evidence and replayed when the reservation ends, without the possibly evicted ledger record), while the PMTU change reaches other users of the path only through Host::service_changes before their next output. Only bytes a PTB names are retransmitted: repair work is the quoted span's intersection with outstanding, unSACKed, never-retransmitted bytes, reclipped at selection, including non-head, partially acknowledged, wrapped and SACK-split ranges, and a PTB-caused MSS decrease no longer schedules a head retry. Dual-family Host tests repair exactly the quoted range of the quoted connection while an unquoted connection on the same path only adopts the budget and never retransmits; the isolated namespace tcp-staged case shows from captured packets that the first PTB-driven retransmission lies inside the quoted non-head range milliseconds after the real router PTB, while the head is unacknowledged.
    //# It is important to understand that the notification of the packetization layer instances using the path about the change in the PMTU is distinct from the notification of a specific instance that a packet has been dropped. The latter should be done as soon as practical (i.e., asynchronously from the point of view of the packetization layer instance), while the former may be delayed until a packetization layer instance wants to create a packet. Retransmission should be done for only for those packets that are known to be dropped, as indicated by a Datagram Too Big message.
    pub(super) fn note_ptb_drop(&mut self, start: Seq, end: Seq) -> bool {
        let Some((mut low, high)) = self.quoted_outstanding(start, end) else {
            return false;
        };
        if let Some(boundary) = self.cold.ptb.rto_flight_end {
            if boundary.at_or_after(high) {
                return false;
            }
            if boundary.after(low) {
                low = boundary;
            }
        }
        if self.quote_covers_syn(low, high) {
            return false;
        }
        let mut added = false;
        if let Some(fin) = self.cold.fin_sequence
            && !self.cold.ptb.fin_retransmitted
            && !self.cold.ptb.fin_pending
            && fin.in_window(low, high.distance_from(low)) == Some(true)
        {
            self.cold.ptb.fin_pending = true;
            added = true;
        }
        let data_end = self.send_base.wrapping_add(self.send.len() as u32);
        let high = if data_end.in_window(low, high.distance_from(low)) == Some(true) {
            data_end
        } else {
            high
        };
        if low.at_or_after(self.send_base) && high.after(low) {
            let base = self.send_base;
            for (left, right) in self.scoreboard.unsacked(low, high) {
                let marked = change_marks(
                    &mut self.rack,
                    &mut self.send,
                    base,
                    &mut self.cold.ptb.lost_edge,
                    (left, right),
                    |send, offset, count| send.mark_ptb(offset, count) as isize,
                ) as usize;
                if marked != 0 {
                    self.cold.ptb.next = Some(match self.cold.ptb.next {
                        Some(next) if self.cold.ptb.pending != 0 => earlier(next, left),
                        _ => left,
                    });
                    widen(&mut self.cold.ptb.span, left, right);
                    self.cold.ptb.pending += marked;
                    added = true;
                }
            }
        }
        self.ptb_charge_changes();
        if added {
            self.ptb_active = true;
            if !self.cold.ptb.restart {
                self.cold.ptb.restart = true;
                self.cold.ptb.restart_spent = false;
            }
        }
        added
    }

    fn ptb_progress(&mut self) {
        self.cold.ptb.restart = false;
        self.cold.ptb.restart_spent = false;
    }

    pub(super) fn ptb_repair_committed(&mut self) {
        if self.cold.ptb.restart {
            self.cold.ptb.restart_spent = true;
        }
    }

    pub(super) fn ptb_in_restart(&self) -> bool {
        self.cold.ptb.restart
    }

    pub(super) fn commit_ptb_copy(
        &mut self,
        now: Instant,
        selected_at: Instant,
        start: Seq,
        count: usize,
        fin: bool,
        last: bool,
    ) {
        let end = start.wrapping_add(count as u32);
        self.ptb_active = true;
        if count != 0 {
            if let Some(prr) = &mut self.prr {
                prr.sent(1);
                if last {
                    prr.finish_timer_repair();
                }
            }
            self.rack.transmit(start, end, selected_at, true);
            self.rack.commit_retry_span(start, end);
            if let Some(selection) = self.rack.departure_selection() {
                let committed = self.rack.commit_departure(selection, start, end, now);
                debug_assert!(committed);
            }
            if !self.rack.valid() {
                self.congestion.end_ecn_prr();
                self.prr = None;
            }
            if let Some(mut recovery) = self.sack_recovery {
                if !self.rack_enabled() && self.ptb_extends_frontier(recovery.high_rxt, start) {
                    recovery.high_rxt = end;
                }
                recovery.pipe = if self.rack_enabled() {
                    self.rack.pipe()
                } else {
                    recovery.pipe.saturating_add(count as u32)
                };
                self.sack_recovery = Some(recovery);
            }
            if let Some((old, boundary)) = self.sack_post_rto
                && self.ptb_extends_frontier(old, start)
                && end.after(old)
            {
                self.sack_post_rto = Some((end, boundary));
            }
        }
        if count != 0 || fin {
            self.congestion.on_retransmit(end.wrapping_add(u32::from(fin)));
        }
    }

    pub(super) fn ptb_estimate(&self) -> u32 {
        let rack = self.rack_enabled();
        let (estimate, counted) = if let Some(recovery) = self.sack_recovery {
            (recovery.pipe, self.ptb_still_counted(rack))
        } else if self.sack_post_rto.is_some() && self.cold.sack_fallback.is_none() {
            (
                self.post_rto_pipe(),
                if rack { self.ptb_still_counted(true) } else { self.cold.ptb.pending as u32 },
            )
        } else {
            (self.flight(), self.cold.ptb.pending as u32)
        };
        estimate.saturating_sub(counted)
    }

    pub(super) fn ptb_still_counted(&self, rack: bool) -> u32 {
        if self.cold.ptb.pending == 0 {
            return 0;
        }
        let lost = if rack {
            let (base, send) = (self.send_base, &self.send);
            match self.rack.ptb_lost(|left, right| marked(send, base, left, right)) {
                Some(lost) => lost as usize,
                None => return self.ptb_still_counted_rack_scan(),
            }
        } else {
            self.ptb_below(self.scoreboard.lost_edge(self.mss as u32))
        };
        let counted = self.cold.ptb.pending.saturating_sub(lost) as u32;
        debug_assert_eq!(
            counted,
            if rack {
                self.ptb_still_counted_rack_scan()
            } else {
                let edge = self.scoreboard.lost_edge(self.mss as u32);
                let scan = self.cold.ptb.span
                    .and_then(|(low, _)| self.ptb_window(low, edge))
                    .map_or(0, |(off, cnt)| self.send.count_ptb(off, cnt));
                self.cold.ptb.pending.saturating_sub(scan) as u32
            }
        );
        counted
    }

    fn ptb_still_counted_rack_scan(&self) -> u32 {
        let Some((low, high)) = self.cold.ptb.span.filter(|_| self.cold.ptb.pending != 0) else {
            return 0;
        };
        let base = self.send_base;
        let start = later(later(self.cold.ptb.next.map_or(low, |n| later(n, low)), self.snd_una), base);
        let end = earlier(high, self.snd_nxt);
        if !end.after(start) {
            return self.cold.ptb.pending as u32;
        }
        let lost: usize = self.rack
            .lost_ranges(start, end)
            .filter(|(l, r)| r.after(*l))
            .map(|(l, r)| self.send.count_ptb(l.distance_from(base) as usize, r.distance_from(l) as usize))
            .sum();
        self.cold.ptb.pending.saturating_sub(lost) as u32
    }

    fn ptb_below(&self, edge: Seq) -> usize {
        match self.cold.ptb.lost_edge {
            Some((old, below)) if edge.after(old) => below + self.ptb_count(old, edge),
            Some((old, below)) => below - self.ptb_count(edge, old),
            None => self.cold.ptb.span.map_or(0, |(low, _)| self.ptb_count(low, edge)),
        }
    }

    fn ptb_count(&self, left: Seq, right: Seq) -> usize {
        self.ptb_window(left, right)
            .map_or(0, |(offset, count)| self.send.count_ptb(offset, count))
    }

    fn ptb_sync(&mut self) {
        if self.cold.ptb.pending == 0 {
            return;
        }
        let (base, send) = (self.send_base, &self.send);
        self.rack.settle_ptb(|left, right| marked(send, base, left, right));
        self.cold.ptb.lost_edge = if self.sack_recovery.is_some() && !self.rack_enabled() {
            let edge = self.scoreboard.lost_edge(self.mss as u32);
            Some((edge, self.ptb_below(edge)))
        } else {
            None
        };
    }

    fn change_ptb(
        &mut self,
        left: Seq,
        right: Seq,
        op: impl FnMut(&mut SendBuffer, usize, usize) -> isize,
    ) -> isize {
        let (offset, count) = (left.distance_from(self.send_base) as usize, right.distance_from(left) as usize);
        let end = self.send_base.wrapping_add(self.send.ptb_removal_end(offset, count) as u32);
        // Without room for another run the rest of this one goes, too. Loss detection finds what is lost of it.
        let right = if end.after(right) {
            self.cold.ptb.lost_edge = None;
            end
        } else {
            right
        };
        change_marks(&mut self.rack, &mut self.send, self.send_base, &mut self.cold.ptb.lost_edge, (left, right), op)
    }

    pub(super) fn ptb_extends_frontier(&self, from: Seq, seq: Seq) -> bool {
        let from = later(from, self.snd_una);
        seq.at_or_after(from) && self.scoreboard.unsacked_bytes(from, seq) == 0
    }

    pub(super) fn next_seg_hole(&self, mut after: Seq, mss: u32, lost_only: bool) -> Option<(Seq, Seq)> {
        loop {
            let (left, right) = self.scoreboard.lowest_hole(after, self.data_high(), mss, lost_only)?;
            let (Some((_, high)), true) = (self.cold.ptb.span, self.cold.ptb.copies != 0) else {
                return Some((left, right));
            };
            let Some((offset, count)) = self.ptb_window(left, right) else {
                return Some((left, right));
            };
            let Some((first, _)) = self.send.next_ptb_copy(offset, offset + count) else {
                return Some((left, right));
            };
            let first_seq = self.send_base.wrapping_add(first as u32);
            if first_seq.after(left) {
                return Some((left, first_seq));
            }
            let end = high.distance_from(self.send_base) as usize;
            let run = self.send.next_ptb_copy(first, end).map_or(1, |(_, run)| run);
            after = first_seq.wrapping_add(run as u32);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
    //= reason=A PTB never causes a retransmission by itself: it only adds eligible bytes to the connection's pending repair set, which duplicate, repair-copy, path-incarnation and size variants and reports about a flight an RTO took over never enlarge, and each pending byte is repaired at most once. A notification that adds new work enters Restart, which admits one accepted physical repair packet until useful ACK progress (a cumulative advance or newly SACKed bytes; DSACK-only, duplicate and window-only ACKs do not count); remaining work then follows ordinary congestion admission. The dual-family real-receiver scheduler test sends four successively decreasing PTBs, one per oversized original, across many output polls without an ACK and observes exactly one repair packet, then every remaining byte resent exactly once without a timeout; Host reservation tests keep one physical packet when a racing decrease splits the repair; the isolated namespace tcp-burst case shows one repair packet, within a quoted range, before the first useful ACK for three real router PTBs, and no range resent twice between ACK progress.
    //# Note: One MUST not retransmit in response to every Datagram Too Big message, since a burst of several oversized segments will give rise to several such messages and hence several retransmissions of the same data. If the new estimated PMTU is still wrong, the process repeats, and there is an exponential growth in the number of superfluous segments sent!
    pub(super) fn ptb_segment(&mut self, packet_mss: usize) -> Option<(Seq, usize, bool)> {
        if self.ptb_idle() || self.cold.ptb.restart && self.cold.ptb.restart_spent || self.snd_wnd == 0 {
            return None;
        }
        let base = self.send_base;
        let run = (self.cold.ptb.pending != 0).then(|| {
            let sent = if self.snd_nxt.after(base) {
                (self.snd_nxt.distance_from(base) as usize).min(self.send.len())
            } else {
                0
            };
            let from = later(self.cold.ptb.next.unwrap_or(base), base).distance_from(base) as usize;
            let run = self.send.next_ptb(from, sent, packet_mss);
            if let Some((offset, _)) = run {
                self.cold.ptb.next = Some(base.wrapping_add(offset as u32));
            }
            run
        }).flatten();
        self.ptb_sync();
        let credit = match self.prr {
            Some(prr) => prr.credit().saturating_mul(packet_mss as u32),
            None if self.cold.ptb.restart => u32::MAX,
            None => self.congestion.cwnd().saturating_sub(self.ptb_estimate()),
        } as usize;
        if let Some((offset, run)) = run {
            let left = base.wrapping_add(offset as u32);
            let limit = self.retry_limit(left, run.min(packet_mss) as u32) as usize;
            let count = limit.min(credit);
            if count == 0 || self.prr.is_none() && credit < limit.min(self.mss) {
                return None;
            }
            let end = left.wrapping_add(count as u32);
            let fin = self.cold.ptb.fin_pending
                && self.cold.fin_sequence == Some(end)
                && end.distance_from(self.snd_una) < self.snd_wnd;
            return Some((left, count, fin));
        }
        let fin = self.cold.fin_sequence.filter(|_| self.cold.ptb.fin_pending)?;
        (fin.distance_from(self.snd_una) < self.snd_wnd).then_some((fin, 0, true))
    }

    pub(super) fn ptb_idle(&self) -> bool {
        !self.ptb_active || (self.cold.ptb.pending == 0 && !self.cold.ptb.fin_pending)
    }

    pub(super) fn ptb_copy_pipe(&self) -> u32 {
        self.cold.ptb.copies as u32
    }

    pub(super) fn ptb_high_rxt_crossed(&mut self, from: Seq, seq: Seq) {
        if self.cold.ptb.copies == 0 {
            return;
        }
        if let Some((offset, count)) = self.ptb_window(later(from, self.snd_una), seq) {
            self.cold.ptb.copies -= self.send.clear_ptb_copy(offset, count);
            self.ptb_settle();
        }
    }

    pub(super) fn record_retransmission(&mut self, start: Seq, count: usize, fin: bool, ptb: bool) {
        if fin {
            self.cold.ptb.fin_retransmitted = true;
            self.cold.ptb.fin_pending = false;
        }
        if count == 0 {
            return;
        }
        let end = start.wrapping_add(count as u32);
        let start = later(start, self.send_base);
        if !end.after(start) {
            return;
        }
        let base = self.send_base;
        let cleared = if self.cold.ptb.pending == 0 {
            self.send.mark_retransmitted(
                start.distance_from(base) as usize,
                end.distance_from(start) as usize,
            )
        } else {
            -self.change_ptb(start, end, |send, offset, count| {
                -(send.mark_retransmitted(offset, count) as isize)
            }) as usize
        };
        self.cold.ptb.pending -= cleared;
        if ptb && self.sack_recovery_enabled() {
            let low = match self.sack_recovery {
                Some(r) if !self.rack_enabled() && self.ptb_extends_frontier(r.high_rxt, start) => end,
                Some(r) => later(start, r.high_rxt),
                None => start,
            };
            if end.after(low) {
                let marked = self.send.mark_ptb_copy(
                    low.distance_from(base) as usize,
                    end.distance_from(low) as usize,
                );
                if marked != 0 {
                    self.cold.ptb.copies += marked;
                    widen(&mut self.cold.ptb.span, low, end);
                }
            }
        }
        self.ptb_settle();
    }

    pub(super) fn ptb_acknowledged<const DRAINED: bool>(&mut self, ack: Seq, bytes: usize) {
        self.ptb_progress();
        if DRAINED || bytes != 0 {
            if self.cold.ptb.span.is_some() {
                self.ptb_release(self.send_base, self.send_base.wrapping_add(bytes as u32));
            } else {
                self.ptb_settle();
            }
        }
        if self.cold.fin_sequence.is_some_and(|fin| ack.after(fin)) {
            self.cold.ptb.fin_pending = false;
        }
        if self.cold.ptb.rto_flight_end.is_some_and(|end| ack.at_or_after(end)) {
            self.cold.ptb.rto_flight_end = None;
        }
        if self.cold.ptb.pending == 0
            && self.cold.ptb.copies == 0
            && self.cold.ptb.span.is_none()
            && !self.cold.ptb.fin_pending
            && self.cold.ptb.rto_flight_end.is_none()
            && !self.cold.ptb.restart
            && self.cold.send_ptb_charged == 0
        {
            self.ptb_active = false;
        }
    }

    pub(super) fn ptb_retire_fast_ack(&mut self, ack: Seq, crossed_half_space: bool) {
        if self
            .cold
            .ptb
            .rto_flight_end
            .is_some_and(|end| crossed_half_space || ack.at_or_after(end))
        {
            self.cold.ptb.rto_flight_end = None;
        }
        if self.cold.ptb.pending == 0
            && self.cold.ptb.copies == 0
            && self.cold.ptb.span.is_none()
            && !self.cold.ptb.fin_pending
            && self.cold.ptb.rto_flight_end.is_none()
            && !self.cold.ptb.restart
            && self.cold.send_ptb_charged == 0
        {
            self.ptb_active = false;
        }
    }

    pub(super) fn ptb_sack_candidates(&self, blocks: &[Option<(u32, u32)>; 4]) -> [Option<(Seq, Seq)>; 4] {
        let mut hulls = [None; 4];
        let Some((low, high)) = self.cold.ptb.span else {
            return hulls;
        };
        let low = later(low, self.snd_una);
        for (hull, block) in hulls.iter_mut().zip(blocks) {
            let Some((left, right)) = *block else { continue };
            let (left, right) = (later(Seq(left), low), earlier(Seq(right), high));
            if !right.after(left) {
                continue;
            }
            let mut holes = self.scoreboard.unsacked(left, right);
            if let Some((first, end)) = holes.next() {
                *hull = Some((first, holes.last().map_or(end, |(_, end)| end)));
            }
        }
        hulls
    }

    pub(super) fn ptb_sacked(&mut self, hulls: &[Option<(Seq, Seq)>; 4]) {
        self.ptb_progress();
        for &(left, right) in hulls.iter().flatten() {
            let mut cursor = left;
            while right.after(cursor) {
                let (sacked_end, next) = self.scoreboard.unsacked(cursor, right).next().unwrap_or((right, right));
                if sacked_end.after(cursor) {
                    self.ptb_release(cursor, sacked_end);
                }
                cursor = next;
            }
        }
    }

    pub(super) fn ptb_timeout(&mut self) {
        self.abandon_ptb();
        self.ptb_progress();
        self.cold.ptb.rto_flight_end = Some(self.snd_nxt);
        self.ptb_active = true;
    }

    pub(super) fn abandon_ptb(&mut self) {
        if let Some((low, high)) = self.cold.ptb.span {
            self.ptb_release(low, high);
        }
        debug_assert!(self.cold.ptb.pending == 0 && self.cold.ptb.copies == 0);
        self.cold.ptb.fin_pending = false;
    }

    fn ptb_release(&mut self, left: Seq, right: Seq) {
        if let Some((offset, count)) = self.ptb_window(left, right) {
            let left = self.send_base.wrapping_add(offset as u32);
            let right = left.wrapping_add(count as u32);
            let mut copies = 0;
            let pending = -self.change_ptb(left, right, |send, offset, count| {
                let (pending, released) = send.release_ptb(offset, count);
                copies += released;
                -(pending as isize)
            }) as usize;
            self.cold.ptb.pending -= pending;
            self.cold.ptb.copies -= copies;
            if let Some((low, high)) = &mut self.cold.ptb.span {
                if *low == left { *low = right; }
                if *high == right { *high = left; }
                if !high.after(*low) { self.cold.ptb.span = None; }
            }
        }
        self.ptb_settle();
    }

    #[cfg(test)]
    pub(super) fn ptb_bounds(&self) -> (Option<(Seq, Seq)>, Option<Seq>) {
        (self.cold.ptb.span, self.cold.ptb.next)
    }

    /// Only the whole refresh settles what is charged for the marks, and it doesn't come by itself. Called where they
    /// change, and for an ACK before it drops some.
    fn ptb_charge_changes(&mut self) {
        self.refresh_work |= self.cold.send_ptb_charged != 0 || self.send.ptb_wanted_bytes() != 0;
    }

    fn ptb_settle(&mut self) {
        self.ptb_charge_changes();
        if self.cold.ptb.pending == 0 {
            self.cold.ptb.next = None;
            self.cold.ptb.lost_edge = None;
            if self.cold.ptb.copies == 0 {
                self.cold.ptb.span = None;
            }
        }
    }

    fn ptb_window(&self, left: Seq, right: Seq) -> Option<(usize, usize)> {
        let (low, high) = self.cold.ptb.span?;
        let base = self.send_base;
        let left = later(later(left, low), base);
        let right = earlier(earlier(right, high), base.wrapping_add(self.send.len() as u32));
        right.after(left).then(|| (left.distance_from(base) as usize, right.distance_from(left) as usize))
    }
}

fn later(a: Seq, b: Seq) -> Seq { if a.after(b) { a } else { b } }
fn earlier(a: Seq, b: Seq) -> Seq { if a.after(b) { b } else { a } }

fn widen(span: &mut Option<(Seq, Seq)>, left: Seq, right: Seq) {
    *span = Some(match *span {
        Some((low, high)) => (earlier(low, left), later(high, right)),
        None => (left, right),
    });
}

fn change_marks(
    rack: &mut Rack,
    send: &mut SendBuffer,
    base: Seq,
    lost_edge: &mut Option<(Seq, usize)>,
    (left, right): (Seq, Seq),
    mut op: impl FnMut(&mut SendBuffer, usize, usize) -> isize,
) -> isize {
    if !right.after(left) {
        return 0;
    }
    let mut apply = |send: &mut SendBuffer, left: Seq, right: Seq| {
        if right.after(left) {
            op(send, left.distance_from(base) as usize, right.distance_from(left) as usize)
        } else {
            0
        }
    };
    let total = match lost_edge {
        Some((edge, below)) if edge.after(left) => {
            let cut = earlier(*edge, right);
            let low = apply(send, left, cut);
            *below = below.wrapping_add_signed(low);
            low + apply(send, cut, right)
        }
        _ => apply(send, left, right),
    };
    if total != 0 {
        let send = &*send;
        rack.restate_ptb(left, right, |left, right| marked(send, base, left, right));
    }
    total
}

fn marked(send: &SendBuffer, base: Seq, left: Seq, right: Seq) -> u32 {
    let len = send.len();
    let offset = (later(left, base).distance_from(base) as usize).min(len);
    let end = (later(right, base).distance_from(base) as usize).min(len);
    send.count_ptb(offset, end.saturating_sub(offset)) as u32
}
