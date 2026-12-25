//! Connectionless TIME-WAIT table (Linux `inet_timewait_sock` equivalent).
extern crate alloc;

use alloc::{boxed::Box, vec::Vec};
use crate::{
    DropReason, OutgoingIpv4Options,
    connection::{
        ConnectionConfig, Instant, PAWS_RECENT_EXPIRY_US, PEER_TS_RECENT_IDLE_US,
        REFUSED_ACK_INTERVAL_US, ScopedTuple,
    },
    seq::Seq,
    wheel::{TimerLink, TimerLinks, Wheel},
    wire::{ACK, CWR, ECE, FIN, Header, RST, SYN, Segment, URG},
};

const NONE: u32 = u32::MAX;
const MIN_BUCKETS: usize = 16;
const CHAIN: usize = 64;
const PORT_PAGE: usize = 256;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Record {
    pub(crate) tuple: ScopedTuple,
    pub(crate) snd_nxt: Seq,
    pub(crate) rcv_nxt: Seq,
    pub(crate) window: u16,
    pub(crate) ack_floor: Seq,
    pub(crate) timestamps: bool,
    pub(crate) timestamp_offset: u32,
    pub(crate) ts_recent: u32,
    pub(crate) ts_latest: u32,
    pub(crate) ts_recent_at: Instant,
    pub(crate) last_timestamp_sent_at: Option<Instant>,
    pub(crate) deadline: Instant,
    pub(crate) challenge_start: Option<Instant>,
    pub(crate) challenge_sent: u32,
    /// Until then no other refused segment that carries nothing is answered.
    pub(crate) refused_quiet_until: Instant,
    pub(crate) ack_pending: bool,
    pub(crate) challenge_pending: bool,
    pub(crate) hop_limit: u8,
    pub(crate) dscp: u8,
    pub(crate) accecn_ace: u8,
    pub(crate) mark: u32,
    pub(crate) reuse_address: bool,
    pub(crate) ipv4_options: OutgoingIpv4Options,
    pub(crate) reply_header: Option<u16>,
    pub(crate) reply_budget: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Input {
    Kept,
    Dropped(DropReason),
    /// Dropped, and the answer it would get is left out.
    Unanswered(DropReason),
    Reset,
}

impl Record {
    fn timestamp_value(&self, now: Instant, cfg: &ConnectionConfig) -> u32 {
        (cfg.timestamp_granularity.tick_in(now, cfg.timebase) as u32).wrapping_add(self.timestamp_offset)
    }

    fn refresh_challenge_budget(&mut self, now: Instant, cfg: &ConnectionConfig) {
        if self.challenge_start.is_none_or(|s| now.saturating_sub(s) >= cfg.timebase.ticks_from_us(cfg.challenge_ack_interval_us)) {
            (self.challenge_start, self.challenge_sent) = (Some(now), 0);
        }
    }

    fn challenge(&mut self, now: Instant, cfg: &ConnectionConfig) {
        self.refresh_challenge_budget(now, cfg);
        if self.challenge_sent < cfg.challenge_ack_limit { self.challenge_pending = true; }
    }

    /// Refuses a segment and answers it, but of those without data or FIN only one in
    /// `REFUSED_ACK_INTERVAL_US`. A peer that refuses the answer answers it in turn, and that would go on
    /// until TIME-WAIT is over. What is old falls under the limit here too: a peer that waits for the ACK
    /// of its FIN repeats the FIN, and nobody waits for more.
    #[cold]
    #[inline(never)]
    fn refuse(
        &mut self,
        now: Instant,
        segment: &Segment<'_>,
        config: &ConnectionConfig,
        reason: DropReason,
    ) -> Input {
        if segment.payload.is_empty() && segment.header.flags & FIN == 0 {
            if now < self.refused_quiet_until { return Input::Unanswered(reason); }
            let interval = config.timebase.ticks_from_us(REFUSED_ACK_INTERVAL_US);
            self.refused_quiet_until = now.saturating_add(interval);
        }
        self.ack_pending = true;
        Input::Dropped(reason)
    }

    fn note_ts_latest(&mut self, value: u32, recent_valid: bool) {
        if !recent_valid || Seq(value).after(Seq(self.ts_latest)) { self.ts_latest = value; }
    }

    pub(crate) fn valid(&self, now: Instant) -> bool { now < self.deadline }
    pub(crate) fn owes_output(&self) -> bool { self.ack_pending || self.challenge_pending }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= reason=The restarted timeout is the configured TIME-WAIT duration, not 2xMSL; the section 3.6.1 exception records that deviation.
    //# The only thing that can arrive in this state is a retransmission of the
    //# remote FIN. Acknowledge it, and restart the 2 MSL timeout.
    pub(crate) fn input(&mut self, now: Instant, segment: &Segment<'_>, config: &ConnectionConfig) -> Input {
        let (gran, tb) = (config.timestamp_granularity, config.timebase);
        if self.last_timestamp_sent_at.is_some_and(|s| gran.tick_in(now, tb).saturating_sub(gran.tick_in(s, tb)) >= 1 << 31) {
            self.last_timestamp_sent_at = None;
        }
        let h = segment.header;
        let (seq, ack) = (Seq(h.sequence), Seq(h.acknowledgment));
        let recent_valid = now.saturating_sub(self.ts_recent_at) < tb.ticks_from_us(PAWS_RECENT_EXPIRY_US);
        //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
        //= reason=Negotiated PAWS/missing TS gate precedes receive-window, RST-exempt, ACK and metadata processing. R1 drop schedules ACK; regular R2/R4/R5 follows for accepted TS.
        //# If the PAWS algorithm is used, the following processing MUST be
        //# performed on all incoming segments for a synchronized connection.
        if self.timestamps && h.flags & RST == 0 {
            let Some((value, _)) = segment.options.timestamps else {
                if h.flags & SYN != 0 { self.challenge(now, config); return Input::Dropped(DropReason::TcpInvalidSyn); }
                return Input::Dropped(DropReason::TcpMissingTimestamp);
            };
            if recent_valid && !Seq(value).at_or_after(Seq(self.ts_recent)) {
                if h.flags & SYN != 0 { self.challenge(now, config); return Input::Dropped(DropReason::TcpRfc7323TwPaws); }
                return self.refuse(now, segment, config, DropReason::TcpRfc7323TwPaws);
            }
        }
        //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
        //= reason=Selected RFC5961 mitigation challenges and drops synchronized non-handshake SYN regardless of TS presence/sequence, under the existing bounded challenge budget. Narrow RFC7323 missing-TS SHOULD departure accepts no data/ACK/metadata/TS updates; valid/stale TS still traverse PAWS and RST remains exempt. Precedence/output rollback matrix covers all three TS cases.
        //# 1) If the SYN bit is set, irrespective of the sequence number, TCP
        //# MUST send an ACK (also referred to as challenge ACK) to the remote
        //# peer:
        if h.flags & (SYN | RST) == SYN {
            self.challenge(now, config);
            return Input::Dropped(DropReason::TcpInvalidSyn);
        }
        if h.flags & (FIN | ACK | RST | SYN) == (FIN | ACK)
            && seq.wrapping_add(segment.payload.len() as u32).wrapping_add(1) == self.rcv_nxt
        {
            if !self.snd_nxt.at_or_after(ack) || !ack.at_or_after(self.ack_floor) {
                self.ack_pending = true;
                return Input::Dropped(if self.snd_nxt.at_or_after(ack) {
                    DropReason::TcpTooOldAck
                } else {
                    DropReason::TcpAckUnsentData
                });
            }
            if self.timestamps && let Some((v, _)) = segment.options.timestamps {
                self.note_ts_latest(v, recent_valid);
                if self.rcv_nxt.at_or_after(seq) && (!recent_valid || Seq(v).at_or_after(Seq(self.ts_recent))) {
                    (self.ts_recent, self.ts_recent_at) = (v, now);
                }
            }
            self.ack_pending = true;
            self.deadline = now.saturating_add(tb.ticks_from_us(config.time_wait_us));
            return Input::Kept;
        }
        let len = segment.payload.len() as u64 + u64::from(h.flags & SYN != 0) + u64::from(h.flags & FIN != 0);
        //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
        //= reason=TIME-WAIT acceptability is RCV.NXT only, as Linux's tcp_timewait_state_process takes only a bare ACK or RST at rcv_nxt, although its ACKs repeat the window last offered (tw_rcv_wnd): no data can follow the peer's FIN, so an inexact RST is dropped unanswered, as before that window was offered. Scoped departure for TIME-WAIT only; the held connection's TIME-WAIT and its record agree (time_wait_record matrix).
        //# 3) If the RST bit is set and the sequence number does not exactly
        //# match the next expected sequence value, yet is within the current
        //# receive window (RCV.NXT < SEG.SEQ < RCV.NXT+RCV.WND), TCP MUST
        //# send an acknowledgment (challenge ACK):
        let next = self.rcv_nxt;
        if !(seq == next && (h.flags & RST != 0 || len == 0 || h.flags & (ACK | URG) != 0)) {
            if h.flags & RST != 0 { return Input::Dropped(DropReason::TcpReset); }
            return self.refuse(now, segment, config, if next.at_or_after(seq.wrapping_add(len as u32)) { DropReason::TcpOldSequence } else { DropReason::TcpInvalidSequence });
        }
        //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
        //= reason=Selected RST/SYN defenses: existing state/sequence matrix asserts exact reset termination, outside reset silence, nonexact in-window challenge and SYN challenge fields/drop. Matrix exercises sequence wrap and rejects appended text/URG/FIN/ACK effects.
        //# 2) If the RST bit is set and the sequence number exactly matches the
        //# next expected sequence number (RCV.NXT), then TCP MUST reset the
        //# connection.
        if h.flags & RST != 0 { return Input::Reset; }
        if h.flags & ACK == 0 { return Input::Dropped(DropReason::TcpFlags); }
        //= https://www.rfc-editor.org/rfc/rfc5961#section-5.2
        //= reason=Inclusive lower/upper bounds, adjacent invalid values and modular wrap are explicitly asserted.
        //# The ACK value is considered acceptable only if it is in the range of ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT).
        if !self.snd_nxt.at_or_after(ack) || !ack.at_or_after(self.ack_floor) {
            return self.refuse(now, segment, config, if self.snd_nxt.at_or_after(ack) { DropReason::TcpTooOldAck } else { DropReason::TcpAckUnsentData });
        }
        if self.timestamps && let Some((value, _)) = segment.options.timestamps {
            self.note_ts_latest(value, recent_valid);
            //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
            //= reason=Accepted synchronized non-RST traffic uses serial nondecrease and last successful ACK gate; expired baseline is separate section5.5 path.
            //# R3)  If an arriving segment satisfies SEG.TSval >= TS.Recent and
            //# SEG.SEQ <= Last.ACK.sent (see Section 4.3), then record its
            //# timestamp in TS.Recent.
            if self.rcv_nxt.at_or_after(seq) && (!recent_valid || Seq(value).at_or_after(Seq(self.ts_recent))) {
                (self.ts_recent, self.ts_recent_at) = (value, now);
            }
        }
        if segment.payload.is_empty() { Input::Kept } else { Input::Dropped(DropReason::TcpOverWindow) }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6
    //= reason=Every TIME-WAIT ACK repeats the window field of the ACK of the peer's FIN (Linux's tw_rcv_wnd >> tw_rcv_wscale), so the right edge stays where that ACK put it.
    //# A TCP receiver SHOULD NOT shrink the window, i.e., move the right window
    //# edge to the left (SHLD-14).
    pub(crate) fn ack(&self, now: Instant, config: &ConnectionConfig) -> (Header, [u8; 12], usize) {
        let mut flags = ACK;
        let mut ae = false;
        if self.accecn_ace != 0 {
            let ace = self.accecn_ace & 7;
            ae = (ace & 0b100) != 0;
            if ace & 0b010 != 0 { flags |= CWR; }
            if ace & 0b001 != 0 { flags |= ECE; }
        }
        let header = Header {
            source_port: self.tuple.tuple.local.port(),
            destination_port: self.tuple.tuple.remote.port(),
            sequence: self.snd_nxt.0,
            acknowledgment: self.rcv_nxt.0,
            flags,
            ae,
            window: self.window,
            urgent_pointer: 0,
        };
        let mut opts = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        if !self.timestamps { return (header, opts, 0); }
        opts[4..8].copy_from_slice(&self.timestamp_value(now, config).to_be_bytes());
        opts[8..].copy_from_slice(&self.ts_recent.to_be_bytes());
        (header, opts, 12)
    }

    pub(crate) fn sent(&mut self, now: Instant, config: &ConnectionConfig) {
        if self.challenge_pending {
            self.refresh_challenge_budget(now, config);
            self.challenge_sent += 1;
        }
        (self.challenge_pending, self.ack_pending) = (false, false);
        if self.timestamps { self.last_timestamp_sent_at = Some(now); }
    }

    pub(crate) fn timestamp_appears_older(&self, now: Instant, cfg: &ConnectionConfig) -> bool {
        let Some(sent) = self.last_timestamp_sent_at.filter(|_| self.timestamps) else { return false };
        let tick = |at| cfg.timestamp_granularity.tick_in(at, cfg.timebase);
        (tick(now) - tick(sent)) as u32 >= 1 << 31 && now - sent <= cfg.timebase.ticks_from_us(PEER_TS_RECENT_IDLE_US)
    }

    pub(crate) fn reuse_syn(&self, now: Instant, syn: &Segment<'_>, timestamps: bool) -> bool {
        self.valid(now) && fresh_syn(self.timestamps, self.ts_latest, self.rcv_nxt, syn, timestamps)
    }

    pub(crate) fn reuse_iss(&self, candidate: u32) -> u32 { reincarnation_iss(self.snd_nxt, candidate) }
}

pub(crate) fn fresh_syn(old_ts: bool, ts_latest: u32, rcv_nxt: Seq, syn: &Segment<'_>, timestamps: bool) -> bool {
    let newer = Seq(syn.header.sequence).after(rcv_nxt.wrapping_add(u32::MAX));
    match (old_ts, timestamps.then_some(syn.options.timestamps).flatten()) {
        (true, Some((v, _))) => Seq(v).after(Seq(ts_latest)) || (v == ts_latest && newer),
        (false, Some(_)) => true,
        (_, None) => newer,
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//# (1)  assigns its initial sequence number for the new connection to be
//# larger than the largest sequence number it used on the previous
//# connection incarnation, and
pub(crate) fn reincarnation_iss(snd_nxt: Seq, candidate: u32) -> u32 {
    if Seq(candidate).after(snd_nxt) { candidate } else { snd_nxt.wrapping_add(1 + candidate % 0x7fff_ffff).0 }
}

#[derive(Clone, Copy)]
struct Links { previous: u32, next: u32 }
const UNLINKED: Links = Links { previous: NONE, next: NONE };

struct Entry { record: Record, hash: u64, flow_label: u32, next: u32, timer: TimerLink, output: Links, queued: bool }
type Stored = Option<Box<[Entry; 1]>>;

fn allocate(entry: Entry) -> Stored {
    let mut s = Vec::new();
    s.try_reserve_exact(1).ok()?;
    s.push(entry);
    s.into_boxed_slice().try_into().ok()
}

fn try_vec<T: Clone>(len: usize, val: T) -> Option<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).ok()?;
    v.resize(len, val);
    Some(v)
}

fn at_ref(entries: &[Stored], index: u32) -> &Entry { &entries[index as usize].as_ref().unwrap()[0] }
fn at(entries: &mut [Stored], index: u32) -> &mut Entry { &mut entries[index as usize].as_mut().unwrap()[0] }
fn output(e: &mut Entry) -> &mut Links { &mut e.output }

#[derive(Clone, Copy, Default)]
struct Ends { first: Option<u32>, last: Option<u32> }

fn link(entries: &mut [Stored], ends: &mut Ends, index: u32, field: fn(&mut Entry) -> &mut Links) {
    *field(at(entries, index)) = Links { previous: ends.last.unwrap_or(NONE), next: NONE };
    match ends.last { Some(last) => field(at(entries, last)).next = index, None => ends.first = Some(index) }
    ends.last = Some(index);
}

fn unlink(entries: &mut [Stored], ends: &mut Ends, index: u32, field: fn(&mut Entry) -> &mut Links) {
    let l = core::mem::replace(field(at(entries, index)), UNLINKED);
    if l.previous == NONE { ends.first = (l.next != NONE).then_some(l.next); } else { field(at(entries, l.previous)).next = l.next; }
    if l.next == NONE { ends.last = (l.previous != NONE).then_some(l.previous); } else { field(at(entries, l.next)).previous = l.previous; }
}

/// Bounded incrementally-rehashed TIME-WAIT table with intrusive timer-wheel links and output FIFO.
#[derive(Default)]
pub(crate) struct TimeWaitTable {
    entries: Vec<Stored>,
    free: Vec<u32>,
    buckets: Vec<u32>,
    previous: Vec<u32>,
    moving: usize,
    ports: Vec<Box<[u32]>>,
    output: Ends,
    len: usize,
    limit: usize,
}

impl TimerLinks for TimeWaitTable {
    fn timer(&mut self, id: u32) -> &mut TimerLink { &mut at(&mut self.entries, id).timer }
}

impl TimeWaitTable {
    pub(crate) fn new(limit: usize) -> Self { Self { limit, ..Self::default() } }
    pub(crate) fn len(&self) -> usize { self.len }
    fn entry(&self, index: u32) -> &Entry { at_ref(&self.entries, index) }

    fn chain(&self, hash: u64) -> (bool, usize) {
        if !self.previous.is_empty() {
            let b = hash as usize & (self.previous.len() - 1);
            if self.previous[b] != NONE { return (true, b); }
        }
        (false, hash as usize & (self.buckets.len() - 1))
    }

    pub(crate) fn find(&self, hash: u64, tuple: ScopedTuple) -> Option<u32> {
        if self.buckets.is_empty() { return None; }
        let mut index = match self.chain(hash) { (true, b) => self.previous[b], (false, b) => self.buckets[b] };
        while index != NONE {
            let e = self.entry(index);
            if e.hash == hash && e.record.tuple == tuple { return Some(index); }
            index = e.next;
        }
        None
    }

    fn unmap(&mut self, index: u32) {
        let (next, hash) = { let e = self.entry(index); (e.next, e.hash) };
        let head = match self.chain(hash) { (true, b) => &mut self.previous[b], (false, b) => &mut self.buckets[b] };
        if *head == index { *head = next; return; }
        let mut before = *head;
        loop {
            let e = at(&mut self.entries, before);
            if e.next == index { e.next = next; return; }
            before = e.next;
        }
    }

    fn move_bucket(&mut self, bucket: usize) {
        let (mut index, mask) = (core::mem::replace(&mut self.previous[bucket], NONE), self.buckets.len() - 1);
        while index != NONE {
            let e = at(&mut self.entries, index);
            let head = &mut self.buckets[e.hash as usize & mask];
            let next = core::mem::replace(&mut e.next, *head);
            (*head, index) = (index, next);
        }
    }

    fn migrate(&mut self) {
        for _ in 0..2 {
            if self.moving == self.previous.len() { break; }
            self.move_bucket(self.moving);
            self.moving += 1;
        }
        if self.moving == self.previous.len() { (self.previous, self.moving) = (Vec::new(), 0); }
    }

    fn grow(&mut self) -> bool {
        let (count, most) = (self.buckets.len(), self.limit.next_power_of_two());
        if self.len < count || count == most { return true; }
        assert!(self.previous.is_empty());
        let Some(buckets) = try_vec((count * 2).clamp(MIN_BUCKETS.min(most), most), NONE) else { return false };
        (self.previous, self.moving) = (core::mem::replace(&mut self.buckets, buckets), 0);
        true
    }

    fn page(&mut self, port: u16) -> bool {
        if self.ports.is_empty() {
            let pages = (usize::from(u16::MAX) + 1) / PORT_PAGE;
            if self.ports.try_reserve_exact(pages).is_err() { return false; }
            self.ports.resize_with(pages, Box::default);
        }
        let page = &mut self.ports[usize::from(port) / PORT_PAGE];
        if page.is_empty() {
            let Some(counts) = try_vec(PORT_PAGE, 0) else { return false };
            *page = counts.into_boxed_slice();
        }
        true
    }

    fn port(&mut self, port: u16) -> &mut u32 {
        let p = usize::from(port);
        &mut self.ports[p / PORT_PAGE][p % PORT_PAGE]
    }

    pub(crate) fn insert(&mut self, hash: u64, record: Record, flow_label: u32, wheel: &mut Wheel) -> bool {
        let port = record.tuple.tuple.local.port();
        if self.len >= self.limit || !self.grow() || !self.page(port) { return false; }
        self.migrate();
        if !self.previous.is_empty() { self.move_bucket(hash as usize & (self.previous.len() - 1)); }
        let bucket = hash as usize & (self.buckets.len() - 1);
        let (mut chained, mut length) = (self.buckets[bucket], 0);
        while chained != NONE && length < CHAIN { (chained, length) = (self.entry(chained).next, length + 1); }
        if length == CHAIN
            || (self.free.is_empty() && (self.entries.try_reserve(1).is_err() || self.free.try_reserve(self.entries.len() + 1).is_err()))
        {
            return false;
        }
        let deadline = record.deadline;
        let Some(stored) = allocate(Entry {
            record, hash, flow_label, next: self.buckets[bucket], timer: TimerLink::UNLINKED, output: UNLINKED, queued: false,
        }) else { return false };
        let index = self.free.pop().unwrap_or_else(|| { self.entries.push(None); (self.entries.len() - 1) as u32 });
        self.entries[index as usize] = Some(stored);
        self.buckets[bucket] = index;
        wheel.arm(self, index, deadline);
        *self.port(port) += 1;
        self.len += 1;
        true
    }

    pub(crate) fn remove(&mut self, index: u32, wheel: &mut Wheel) -> Record {
        self.unmap(index);
        self.dequeue(index);
        wheel.cancel(self, index);
        let [entry] = *self.entries[index as usize].take().unwrap();
        *self.port(entry.record.tuple.tuple.local.port()) -= 1;
        self.free.push(index);
        self.len -= 1;
        entry.record
    }

    pub(crate) fn contains(&self, index: u32) -> bool { self.entries.get(index as usize).is_some_and(Option::is_some) }
    pub(crate) fn record(&self, index: u32) -> &Record { &self.entry(index).record }
    pub(crate) fn record_mut(&mut self, index: u32) -> &mut Record { &mut at(&mut self.entries, index).record }
    pub(crate) fn flow_label(&self, index: u32) -> u32 { self.entry(index).flow_label }

    pub(crate) fn update(&mut self, index: u32, restarted: bool, wheel: &mut Wheel) {
        if restarted {
            self.refile(index, wheel);
        }
        let e = at(&mut self.entries, index);
        if e.record.owes_output() && !e.queued {
            e.queued = true;
            link(&mut self.entries, &mut self.output, index, output);
        } else if !e.record.owes_output() {
            self.dequeue(index);
        }
    }

    pub(crate) fn refile(&mut self, index: u32, wheel: &mut Wheel) {
        let deadline = self.record(index).deadline;
        wheel.cancel(self, index);
        wheel.arm(self, index, deadline);
    }

    fn dequeue(&mut self, index: u32) {
        if core::mem::take(&mut at(&mut self.entries, index).queued) {
            unlink(&mut self.entries, &mut self.output, index, output);
        }
    }

    pub(crate) fn first_output(&self) -> Option<u32> { self.output.first }
    pub(crate) fn has_output(&self) -> bool { self.output.first.is_some() }
    pub(crate) fn holds_port(&self, port: u16) -> bool {
        let p = usize::from(port);
        self.ports.get(p / PORT_PAGE).and_then(|pg| pg.get(p % PORT_PAGE)).is_some_and(|&c| c != 0)
    }
    pub(crate) fn indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.entries.iter().enumerate().filter(|(_, e)| e.is_some()).map(|(i, _)| i as u32)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::connection::Tuple;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::collections::BTreeMap;

    fn record(peer: u32, lp: u16, deadline: Instant) -> Record {
        let addr = |ip: u32, port| SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
        Record {
            tuple: ScopedTuple { tuple: Tuple { local: addr(0x0a00_0001, lp), remote: addr(0x0b00_0000 | peer, 40_000) }, zone: None },
            snd_nxt: Seq(1), rcv_nxt: Seq(1), window: 0, ack_floor: Seq(1),
            timestamps: false, timestamp_offset: 0, ts_recent: 0, ts_latest: 0, ts_recent_at: 0,
            last_timestamp_sent_at: None, deadline, challenge_start: None, challenge_sent: 0,
            refused_quiet_until: 0, ack_pending: false, challenge_pending: false, hop_limit: 64, dscp: 0, accecn_ace: 0,
            mark: 0, reuse_address: false, ipv4_options: OutgoingIpv4Options::default(), reply_header: None, reply_budget: None,
        }
    }

    fn mix(mut x: u64) -> u64 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn wheel() -> Wheel {
        Wheel::new(crate::TimerWheel::Internet.geometry(1_000_000).unwrap()).unwrap()
    }

    fn check(t: &mut TimeWaitTable, wheel: &Wheel, model: &BTreeMap<u32, (u64, u32)>) {
        assert_eq!((t.len(), t.indices().count()), (model.len(), model.len()));
        wheel.check(t, model.values().map(|&(_, i)| i));
        for &(_, i) in model.values() {
            assert!(wheel.filed(&t.entry(i).timer).unwrap() >= t.record(i).deadline);
        }
        for (&peer, &(hash, i)) in model {
            let tup = t.record(i).tuple;
            assert_eq!((tup.tuple.remote.ip(), t.find(hash, tup)), (record(peer, 0, 0).tuple.tuple.remote.ip(), Some(i)));
        }
        let chained: usize = t.buckets.iter().chain(&t.previous).map(|&head| {
            let (mut n, mut i) = (0, head);
            while i != NONE { (n, i) = (n + 1, t.entry(i).next); }
            assert!(n <= CHAIN);
            n
        }).sum();
        assert!(chained == model.len() && t.buckets.len() <= t.limit.next_power_of_two());
        let mut ports = [0u32; 8];
        for &(_, i) in model.values() { ports[usize::from(t.record(i).tuple.tuple.local.port() - 1000)] += 1; }
        for (off, &c) in ports.iter().enumerate() { assert_eq!(t.holds_port(1000 + off as u16), c != 0); }
    }

    #[test]
    fn nothing_is_allocated_before_a_record_is_stored() {
        let t = TimeWaitTable::new(1 << 30);
        assert_eq!((t.buckets.capacity(), t.ports.capacity(), t.entries.capacity()), (0, 0, 0));
        assert!(t.find(7, record(1, 1000, 5).tuple).is_none() && !t.holds_port(1000));
    }

    #[test]
    fn records_are_found_while_the_buckets_double() {
        for limit in [1, 5, 16, 100, 3000] {
            let (mut w, mut t, mut model, mut colliding, mut peak) = (wheel(), TimeWaitTable::new(limit), BTreeMap::new(), 0usize, 0usize);
            for step in 0..20_000u64 {
                let roll = mix(step ^ (limit as u64) << 32);
                let peer = (roll % (limit as u64 * 2)) as u32;
                if let Some((hash, idx)) = model.remove(&peer) {
                    colliding -= usize::from(hash & 0xf_ffff == 5);
                    let rm = t.remove(idx, &mut w);
                    assert_eq!(rm.tuple, record(peer, rm.tuple.tuple.local.port(), 0).tuple);
                } else {
                    let hash = if roll & 3 == 0 && colliding < 32 { colliding += 1; (roll >> 40) << 20 | 5 } else { mix(u64::from(peer)) | 0x8_0000 };
                    let rec = record(peer, 1000 + (peer % 8) as u16, roll >> 48);
                    assert_eq!(t.insert(hash, rec, 0, &mut w), model.len() < limit, "limit {limit} step {step}");
                    if let Some(idx) = t.find(hash, rec.tuple) { model.insert(peer, (hash, idx)); } else { colliding -= usize::from(hash & 0xf_ffff == 5); }
                }
                peak = peak.max(model.len());
                assert!(t.buckets.len() <= (2 * peak).max(MIN_BUCKETS));
                if limit <= 100 || step % 101 == 0 { check(&mut t, &w, &model); }
            }
            check(&mut t, &w, &model);
        }
    }

    #[test]
    fn a_full_chain_refuses_a_record() {
        let (mut w, mut t, mut model) = (wheel(), TimeWaitTable::new(1000), BTreeMap::new());
        for peer in 0..CHAIN as u32 {
            let rec = record(peer, 1000, 1);
            assert!(t.insert(9, rec, 0, &mut w));
            model.insert(peer, (9, t.find(9, rec.tuple).unwrap()));
        }
        let (r500, r501) = (record(500, 1000, 1), record(501, 1001, 1));
        assert!(!t.insert(9, r500, 0, &mut w) && t.insert(10, r501, 0, &mut w));
        model.insert(501, (10, t.find(10, r501.tuple).unwrap()));
        check(&mut t, &w, &model);
        t.remove(model.remove(&3).unwrap().1, &mut w);
        assert!(t.insert(9, r500, 0, &mut w));
        model.insert(500, (9, t.find(9, r500.tuple).unwrap()));
        check(&mut t, &w, &model);
    }

    #[test]
    fn a_failed_allocation_stores_nothing() {
        let (mut w, mut t, mut model) = (wheel(), TimeWaitTable::new(1000), BTreeMap::new());
        for peer in 0..200u32 {
            let (hash, rec) = (mix(u64::from(peer)), record(peer, 1000 + (peer % 8) as u16, u64::from(peer)));
            let mut fail = 0;
            while !crate::allocation_tests::fail_after(fail, || t.insert(hash, rec, 0, &mut w)) { check(&mut t, &w, &model); fail += 1; }
            model.insert(peer, (hash, t.find(hash, rec.tuple).unwrap()));
            check(&mut t, &w, &model);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-4.3
    //= type=test
    //= reason=Connectionless TIME-WAIT retransmitted FIN+ACK enforces RFC 5961 section 5.2 ACK range before updating ts_recent/ts_latest/ts_recent_at and echoing the updated TSval in TIME-WAIT ACKs across normal, wrapped, and post-idle arrivals.
    //# SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent
    //#
    //# then SEG.TSval is copied to TS.Recent; otherwise, it is ignored.

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.3
    //= type=test
    //= reason=Connectionless TIME-WAIT retransmitted FIN+ACK runs Rule R3 on valid-ACK arrivals (including wrap and post-idle) while dropping out-of-range ACKs without mutating TS.Recent or the TIME-WAIT deadline.
    //# R3)  If an arriving segment satisfies SEG.TSval >= TS.Recent and
    //# SEG.SEQ <= Last.ACK.sent (see Section 4.3), then record its
    //# timestamp in TS.Recent.
    #[test]
    fn time_wait_retransmitted_fin_updates_ts_recent_and_enforces_ack_range() {
        let cfg = ConnectionConfig { timestamps: true, ..ConnectionConfig::default() };
        let mut rec = record(1, 1000, 100_000);
        rec.snd_nxt = Seq(500);
        rec.ack_floor = Seq(400);
        rec.rcv_nxt = Seq(1000);
        rec.timestamps = true;
        rec.ts_recent = 100;
        rec.ts_latest = 100;
        rec.ts_recent_at = 10_000;
        let (rp, lp) = (rec.tuple.tuple.remote.port(), rec.tuple.tuple.local.port());
        let seg = |seq: Seq, ack: Seq, flags: u8, ts: Option<(u32, u32)>, payload: &'static [u8]| {
            crate::test_support::make_seg(
                rp,
                lp,
                seq.0,
                ack.0,
                flags,
                65535,
                crate::wire::Options { timestamps: ts, ..Default::default() },
                payload,
            )
        };

        // Out-of-range ACKs on retransmitted <FIN,ACK> must be dropped without mutating TS or deadline.
        let dl0 = rec.deadline;
        assert_eq!(
            rec.input(20_000, &seg(Seq(999), Seq(501), FIN | ACK, Some((180, 0)), b""), &cfg),
            Input::Dropped(DropReason::TcpAckUnsentData)
        );
        assert!(rec.ack_pending);
        assert_eq!((rec.ts_recent, rec.ts_latest, rec.ts_recent_at, rec.deadline), (100, 100, 10_000, dl0));
        rec.ack_pending = false;

        assert_eq!(
            rec.input(21_000, &seg(Seq(999), Seq(399), FIN | ACK, Some((181, 0)), b""), &cfg),
            Input::Dropped(DropReason::TcpTooOldAck)
        );
        assert!(rec.ack_pending);
        assert_eq!((rec.ts_recent, rec.ts_latest, rec.ts_recent_at, rec.deadline), (100, 100, 10_000, dl0));
        rec.ack_pending = false;

        // Valid-ACK retransmitted bare <FIN,ACK> updates ts_recent, ts_latest, ts_recent_at, deadline, and echoed TSecr.
        assert_eq!(
            rec.input(30_000, &seg(Seq(999), Seq(500), FIN | ACK, Some((150, 0)), b""), &cfg),
            Input::Kept
        );
        assert!(rec.ack_pending && rec.deadline == 30_000 + cfg.timebase.ticks_from_us(cfg.time_wait_us));
        assert_eq!((rec.ts_recent, rec.ts_latest, rec.ts_recent_at), (150, 150, 30_000));
        let (_, opts, opt_len) = rec.ack(30_000, &cfg);
        assert_eq!((opt_len, u32::from_be_bytes(opts[8..12].try_into().unwrap())), (12, 150));

        // Valid-ACK retransmitted <FIN,ACK> with payload at ack_floor across u32 TSval wrap.
        rec.ts_recent = u32::MAX;
        rec.ts_latest = u32::MAX;
        assert_eq!(
            rec.input(40_000, &seg(Seq(995), Seq(400), FIN | ACK, Some((0, 0)), b"abcd"), &cfg),
            Input::Kept
        );
        assert_eq!((rec.ts_recent, rec.ts_latest, rec.ts_recent_at), (0, 0, 40_000));
        let (_, opts, _) = rec.ack(40_000, &cfg);
        assert_eq!(u32::from_be_bytes(opts[8..12].try_into().unwrap()), 0);

        // Post-idle expired TS.Recent accepts older TSval on retransmitted <FIN,ACK> and refreshes TS.Recent.
        let idle = 40_000 + cfg.timebase.ticks_from_us(PAWS_RECENT_EXPIRY_US);
        assert_eq!(
            rec.input(idle, &seg(Seq(999), Seq(500), FIN | ACK, Some((u32::MAX - 5, 0)), b""), &cfg),
            Input::Kept
        );
        assert_eq!((rec.ts_recent, rec.ts_latest, rec.ts_recent_at), (u32::MAX - 5, u32::MAX - 5, idle));
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
    //= type=test
    //= reason=Connectionless TIME-WAIT exempts received RST from PAWS (including genuinely stale normal and u32-wrapped TSval) and never mutates ts_recent/ts_latest/ts_recent_at on either exact-reset or dropped inexact RST carrying newer TSval.
    //# When an <RST> segment is
    //# received, it MUST NOT be subjected to the PAWS check by verifying an
    //# acceptable value in SEG.TSval, and information from the Timestamps
    //# option MUST NOT be used to update connection state information.
    #[test]
    fn time_wait_rst_bypasses_paws_and_does_not_mutate_timestamp_state() {
        let cfg = ConnectionConfig { timestamps: true, ..ConnectionConfig::default() };
        for (ts_recent, stale_ts) in [(50u32, 49u32), (0u32, u32::MAX)] {
            let mut rec = record(2, 1001, 100_000);
            rec.snd_nxt = Seq(500);
            rec.ack_floor = Seq(400);
            rec.rcv_nxt = Seq(1000);
            rec.window = 1024;
            rec.timestamps = true;
            rec.ts_recent = ts_recent;
            rec.ts_latest = ts_recent;
            rec.ts_recent_at = 10_000;
            let (rp, lp) = (rec.tuple.tuple.remote.port(), rec.tuple.tuple.local.port());
            let seg = |seq: Seq, ts: Option<(u32, u32)>| {
                crate::test_support::make_seg(
                    rp,
                    lp,
                    seq.0,
                    500,
                    RST,
                    65535,
                    crate::wire::Options { timestamps: ts, ..Default::default() },
                    b"",
                )
            };

            // Non-exact RST with strictly newer TSval is dropped and must not mutate TS state.
            assert_eq!(
                rec.input(20_000, &seg(Seq(1001), Some((ts_recent.wrapping_add(50), 0))), &cfg),
                Input::Dropped(DropReason::TcpReset)
            );
            assert_eq!((rec.ts_recent, rec.ts_latest, rec.ts_recent_at), (ts_recent, ts_recent, 10_000));

            // Exact-match RST with genuinely stale TSval (ts_recent - 1) bypasses PAWS and resets without mutating TS state.
            assert_eq!(
                rec.input(21_000, &seg(Seq(1000), Some((stale_ts, 0))), &cfg),
                Input::Reset
            );
            assert_eq!((rec.ts_recent, rec.ts_latest, rec.ts_recent_at), (ts_recent, ts_recent, 10_000));
        }
    }
}
