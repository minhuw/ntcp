// Bounded transmission intervals shared by RACK selection and diagnostics.
// Sequence ranges are exclusive and always smaller than half the sequence space.
use crate::{
    connection::{CallerTimebase, TimestampGranularity},
    sack::{FRESH, Scoreboard},
    seq::Seq,
};
#[cfg(test)]
use alloc::vec::Vec;

#[cfg(all(test, debug_assertions))]
pub(crate) mod verify_work {
    extern crate std;

    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct Work {
        pub(crate) calls: usize,
        pub(crate) intervals: usize,
        pub(crate) last_width: usize,
        pub(crate) small_audits: usize,
        pub(crate) submitted: usize,
        pub(crate) trim: usize,
        pub(crate) detect: usize,
    }

    std::thread_local! {
        static WORK: core::cell::Cell<Option<Work>> = const { core::cell::Cell::new(None) };
    }

    pub(crate) fn count(f: impl FnOnce(&mut Work)) {
        WORK.with(|cell| {
            if let Some(mut w) = cell.get() {
                f(&mut w);
                cell.set(Some(w));
            }
        });
    }

    pub(super) fn completed(width: usize) {
        count(|w| {
            if width <= 1 {
                w.small_audits += 1;
            } else {
                w.calls += 1;
                w.intervals += width;
                w.last_width = width;
            }
        });
    }

    pub(crate) fn measure(run: impl FnOnce()) -> Work {
        WORK.with(|cell| {
            assert!(cell.replace(Some(Work::default())).is_none());
            run();
            cell.take().unwrap()
        })
    }
}

#[cfg(test)]
const CAPACITY: usize = 256;
const MIN_RTT_WINDOW: u64 = 300_000_000;
const MIN_RTT_BUCKET: u64 = MIN_RTT_WINDOW / 3;
const MAX_MULTIPLIER: u128 = 4 * u64::MAX as u128;
pub(crate) const SPARE: usize = 2;
pub(crate) const ENTRY_BYTES: usize =
    core::mem::size_of::<Interval>() + core::mem::size_of::<(Seq, Seq)>() / 2;
const SPLIT_ALLOWANCE: usize = 128 * 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct SplitBound {
    pub queued: usize,
    pub limit: usize,
}

impl SplitBound {
    #[cfg(test)]
    pub(crate) const NONE: Self = Self { queued: 0, limit: usize::MAX / 4 };

    pub(crate) fn entries(limit: usize) -> usize {
        limit.saturating_add(SPLIT_ALLOWANCE).saturating_mul(2).saturating_add(2).div_ceil(ENTRY_BYTES)
    }

    fn refuses(&self, entries: usize) -> bool {
        self.queued.saturating_add(entries.saturating_mul(ENTRY_BYTES)) / 2
            > self.limit.saturating_add(SPLIT_ALLOWANCE)
    }
}

const META_ORIGINALLY_IN_WINDOW: u8 = 1 << 0;
const META_TIMESTAMP_ELIGIBLE: u8 = 1 << 1;
const META_DEPARTURE_COMMITTED: u8 = 1 << 2;
const META_ORIGINAL_RETRANSMITTED: u8 = 1 << 3;
const META_LOSS_RESPONSE_PENDING: u8 = 1 << 4;
const META_PTB_SHIFT: u8 = 6;
const META_PTB_MASK: u8 = 0b11 << META_PTB_SHIFT;

const PACKET_DELIVERED: u8 = 1 << 0;
const PACKET_INCLUDES_FIN: u8 = 1 << 1;
const SYN_PAYLOAD: u8 = 1 << 2;
const DELIVERY_END: u8 = 1 << 3;
const DIAGNOSTIC_RETRY: u8 = 1 << 4;
const DIAGNOSTIC_LOST: u8 = 1 << 5;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Ptb { #[default] None, All, Some }

const PTB_SOME_SPANS: usize = 8;

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.2
//# Segment.lost
//# True if the most recent (re)transmission of the segment has been
//# marked as lost and needs to be retransmitted.  False otherwise.
//#
//# Segment.retransmitted
//# True if the segment has ever been retransmitted.  False otherwise.
//#
//# Segment.xmit_ts
//# The time of the last transmission of a data segment, including
//# retransmissions, if any, with a clock granularity specified in the
//# "Requirements" section.  A maximum value INFINITE_TS indicates an
//# invalid timestamp that represents that the segment is not
//# currently in flight.
//#
//# Segment.end_seq
//# The next sequence number after the last sequence number of the
//# data segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Interval {
    start: Seq,
    end: Seq,
    original_start: Seq,
    original_end: Seq,
    original_wire_start: Seq,
    original_wire_end: Seq,
    original_sent: u64,
    successful_retries: u32,
    transmission_start: Seq,
    transmission_end: Seq,
    sent: u64,
    gso_segs: u16,
    gso_size: u16,
    retransmitted: bool,
    delivered: bool,
    sacked: bool,
    original_lost: bool,
    needs_retransmit: bool,
    original_tcp_hdr_len: u8,
    meta_flags: u8,
    stats_flags: u8,
}

const _: () = {
    assert!(core::mem::size_of::<Interval>() == 64);
};

#[inline(always)]
fn set_bit(flags: &mut u8, bit: u8, value: bool) {
    if value { *flags |= bit; } else { *flags &= !bit; }
}

impl Interval {
    #[inline(always)] fn meta_flag(&self, bit: u8) -> bool { self.meta_flags & bit != 0 }
    #[inline(always)] fn set_meta_flag(&mut self, bit: u8, v: bool) { set_bit(&mut self.meta_flags, bit, v); }
    #[inline(always)] fn originally_in_window(&self) -> bool { self.meta_flag(META_ORIGINALLY_IN_WINDOW) }
    #[cfg(test)] #[inline(always)] fn set_originally_in_window(&mut self, v: bool) { self.set_meta_flag(META_ORIGINALLY_IN_WINDOW, v); }
    #[inline(always)] fn timestamp_eligible(&self) -> bool { self.meta_flag(META_TIMESTAMP_ELIGIBLE) }
    #[inline(always)] fn set_timestamp_eligible(&mut self, v: bool) { self.set_meta_flag(META_TIMESTAMP_ELIGIBLE, v); }
    #[inline(always)] fn departure_committed(&self) -> bool { self.meta_flag(META_DEPARTURE_COMMITTED) }
    #[inline(always)] fn set_departure_committed(&mut self, v: bool) { self.set_meta_flag(META_DEPARTURE_COMMITTED, v); }
    #[inline(always)] fn original_retransmitted(&self) -> bool { self.meta_flag(META_ORIGINAL_RETRANSMITTED) }
    #[inline(always)] fn set_original_retransmitted(&mut self, v: bool) { self.set_meta_flag(META_ORIGINAL_RETRANSMITTED, v); }
    #[inline(always)] fn loss_response_pending(&self) -> bool { self.meta_flag(META_LOSS_RESPONSE_PENDING) }
    #[inline(always)] fn set_loss_response_pending(&mut self, v: bool) { self.set_meta_flag(META_LOSS_RESPONSE_PENDING, v); }
    #[inline(always)]
    fn ptb(&self) -> Ptb {
        match (self.meta_flags & META_PTB_MASK) >> META_PTB_SHIFT {
            1 => Ptb::All,
            2 => Ptb::Some,
            _ => Ptb::None,
        }
    }
    #[inline(always)]
    fn set_ptb(&mut self, ptb: Ptb) {
        let bits = match ptb {
            Ptb::None => 0,
            Ptb::All => 1,
            Ptb::Some => 2,
        };
        self.meta_flags = (self.meta_flags & !META_PTB_MASK) | (bits << META_PTB_SHIFT);
    }
    #[inline(always)] fn stats_flag(&self, bit: u8) -> bool { self.stats_flags & bit != 0 }
    #[inline(always)] fn set_stats_flag(&mut self, bit: u8, v: bool) { set_bit(&mut self.stats_flags, bit, v); }
    #[inline(always)] fn is_super(&self) -> bool { self.gso_segs > 1 }

    #[inline(always)]
    fn first_seg_end(&self) -> Seq {
        if self.gso_segs > 1 { self.start.wrapping_add(u32::from(self.gso_size)) } else { self.end }
    }

    #[inline(always)]
    fn last_seg_start(&self) -> Seq {
        if self.gso_segs > 1 {
            self.start.wrapping_add(u32::from(self.gso_segs - 1) * u32::from(self.gso_size))
        } else {
            self.start
        }
    }

    #[inline]
    fn seg_bounds_at(&self, seq: Seq) -> (Seq, Seq) {
        debug_assert!(self.is_super() && !self.start.after(seq) && self.end.after(seq));
        let size = u32::from(self.gso_size);
        let k = seq.distance_from(self.start) / size;
        let seg_start = self.start.wrapping_add(k * size);
        let seg_end = if k + 1 == u32::from(self.gso_segs) { self.end } else { seg_start.wrapping_add(size) };
        (seg_start, seg_end)
    }

    #[inline]
    fn slice_super(&self, start: Seq, end: Seq, segs: u16) -> Self {
        debug_assert!(segs >= 1);
        Self {
            start, end,
            original_wire_start: start, original_wire_end: end,
            transmission_start: start, transmission_end: end,
            gso_segs: segs,
            gso_size: if segs > 1 { self.gso_size } else { 0 },
            ..*self
        }
    }

    #[cfg(test)]
    fn original(start: Seq, end: Seq, now: u64, originally_in_window: bool, committed: bool) -> Self {
        Self::original_group(start, end, 1, 0, now, originally_in_window, 0, committed)
    }

    fn original_with_hdr(
        start: Seq, end: Seq, now: u64, originally_in_window: bool,
        original_tcp_hdr_len: u8, committed: bool,
    ) -> Self {
        Self::original_group(start, end, 1, 0, now, originally_in_window, original_tcp_hdr_len, committed)
    }

    #[allow(clippy::too_many_arguments)]
    fn original_group(
        start: Seq, end: Seq, gso_segs: u16, gso_size: u16,
        now: u64, originally_in_window: bool, original_tcp_hdr_len: u8, committed: bool,
    ) -> Self {
        let mut meta_flags = META_TIMESTAMP_ELIGIBLE;
        if originally_in_window { meta_flags |= META_ORIGINALLY_IN_WINDOW; }
        if committed { meta_flags |= META_DEPARTURE_COMMITTED; }
        Self {
            start, end,
            original_start: start, original_end: end,
            original_wire_start: start, original_wire_end: end,
            original_sent: now, successful_retries: 0,
            transmission_start: start, transmission_end: end,
            sent: now, gso_segs,
            gso_size: if gso_segs > 1 { gso_size } else { 0 },
            retransmitted: false, delivered: false, sacked: false,
            original_lost: false, needs_retransmit: false, original_tcp_hdr_len,
            meta_flags, stats_flags: if committed { DELIVERY_END } else { 0 },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DepartureSelection {
    generation: u64,
    start: Seq,
    end: Seq,
    selected: u64,
    // Of a resend: the index of its first interval when it was recorded. An ACK can move it.
    at: u32,
    retransmit: bool,
}

#[derive(Clone, Copy, Debug)]
enum DepartureKind {
    Absent,
    Original,
    Retransmit { at: u32 },
    Single { originally_in_window: bool, original_tcp_hdr_len: u8, gso_segs: u16, gso_size: u16 },
}

#[derive(Clone, Copy, Debug)]
struct RecordedDeparture {
    generation: u64,
    start: Seq,
    end: Seq,
    selected: u64,
    kind: DepartureKind,
}

const _: () = {
    assert!(core::mem::size_of::<RecordedDeparture>() == 32);
};

impl RecordedDeparture {
    const EMPTY: Self = Self {
        generation: 0, start: Seq(0), end: Seq(0), selected: 0, kind: DepartureKind::Absent,
    };

    fn clear(&mut self) { *self = Self { generation: self.generation, ..Self::EMPTY }; }

    fn selection(&self) -> Option<DepartureSelection> {
        match self.kind {
            DepartureKind::Absent => None,
            kind => Some(DepartureSelection {
                generation: self.generation, start: self.start, end: self.end, selected: self.selected,
                at: if let DepartureKind::Retransmit { at } = kind { at } else { u32::MAX },
                retransmit: matches!(kind, DepartureKind::Retransmit { .. }),
            }),
        }
    }

    fn is_single(&self) -> bool { matches!(self.kind, DepartureKind::Single { .. }) }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RetryUndo {
    start: Seq,
    end: Seq,
    prior: Interval,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OriginalRetrySpan {
    pub original_start: Seq,
    pub original_end: Seq,
    pub originally_in_window: bool,
    pub successful_retries: u32,
    pub retry_end: Seq,
    /// The index of the interval that holds the span's first octet.
    pub at: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Counts {
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retransmitted: u32,
}

impl Counts {
    const fn originals(n: u32) -> Self { Self { unacked: n, sacked: 0, lost: 0, retransmitted: 0 } }

    fn apply(&mut self, before: Self, after: Self) {
        self.unacked = self.unacked - before.unacked + after.unacked;
        self.sacked = self.sacked - before.sacked + after.sacked;
        self.lost = self.lost - before.lost + after.lost;
        self.retransmitted = self.retransmitted - before.retransmitted + after.retransmitted;
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Tally {
    pipe: u32,
    lost: u32,
    ptb_lost: u32,
    packets: Counts,
    units: Counts,
}

impl Tally {
    fn apply(&mut self, before: Self, after: Self) {
        self.pipe = self.pipe - before.pipe + after.pipe;
        self.lost = self.lost - before.lost + after.lost;
        self.ptb_lost = self.ptb_lost - before.ptb_lost + after.ptb_lost;
        self.packets.apply(before.packets, after.packets);
        self.units.apply(before.units, after.units);
    }
}

#[derive(Clone, Copy)]
struct Run { sacked: bool, lost: bool, retransmitted: bool }

impl Run {
    const EMPTY: Self = Self { sacked: true, lost: false, retransmitted: false };

    fn packet(self, r: &Interval) -> Self {
        Self {
            sacked: self.sacked && r.sacked,
            lost: self.lost || r.original_lost && !r.sacked,
            retransmitted: self.retransmitted || r.retransmitted && !r.sacked && !r.needs_retransmit,
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9937#section-13
    //= reason=Packet-unit PRR marks a transmission unit SACKed only when every sub-interval of that unit is SACKed (self.sacked && r.sacked), and trim_cumulative retains partially acknowledged units until fully covered so split ACKs cannot inflate PRR delivery.
    //# Implementers that change PRR from counting bytes to segments have to
    //# be cautious about the effects of ACK splitting attacks [Savage99],
    //# where the receiver acknowledges partial segments for the purpose of
    //# confusing the sender's congestion accounting.
    fn unit(self, r: &Interval) -> Self {
        Self {
            sacked: self.sacked && r.sacked,
            lost: self.lost || r.original_lost && !r.sacked,
            retransmitted: self.retransmitted
                || r.stats_flag(DIAGNOSTIC_RETRY) && !r.stats_flag(DIAGNOSTIC_LOST) && !r.sacked,
        }
    }

    fn add_to(self, counts: &mut Counts) { self.add_n_to(counts, 1); }

    fn add_n_to(self, counts: &mut Counts, n: u32) {
        counts.unacked += n;
        if self.sacked { counts.sacked += n; }
        if self.lost { counts.lost += n; }
        if self.retransmitted { counts.retransmitted += n; }
    }
}

#[derive(Clone, Copy)]
struct Hull { items: (usize, usize), packets: (usize, usize), units: (usize, usize) }

const DIRTY: usize = 4;
const SPANS: usize = 1 + DIRTY + FRESH;

struct AckInput<'a> {
    ack: Seq,
    scoreboard: &'a Scoreboard,
    now: u64,
    echo: Option<u32>,
    timestamps: Option<TimestampGranularity>,
    mss: u32,
    probe: Option<(Seq, Seq)>,
}

struct AckWalk {
    delivered: u32,
    newest: Option<(u64, Seq, u64, bool)>,
    prior_fack: Option<Seq>,
    sack_reordered: bool,
    cumulative_reordered: bool,
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-5.3
//# RACK.xmit_ts
//# The latest transmission timestamp of RACK.segment.
//#
//# RACK.end_seq
//# The Segment.end_seq of RACK.segment.
//#
//# RACK.segs_sacked
//# Returns the total number of segments selectively acknowledged in
//# the SACK scoreboard.
//#
//# RACK.fack
//# The highest selectively or cumulatively acknowledged sequence
//# (i.e., forward acknowledgment).
//#
//# RACK.min_RTT
//# The estimated minimum round-trip time (RTT) of the connection.
//#
//# RACK.rtt
//# The RTT of the most recently delivered segment on the connection
//# (either cumulatively acknowledged or selectively acknowledged)
//# that was not marked as invalid as a possible spurious
//# retransmission.
//#
//# RACK.reordering_seen
//# Indicates whether the sender has detected data segment reordering
//# event(s).
//#
//# RACK.reo_wnd
//# A reordering window computed in the unit of time used for
//# recording segment transmission times.  It is used to defer the
//# moment at which RACK marks a segment as lost.
//#
//# RACK.dsack_round
//# Indicates if a DSACK option has been received in the latest round
//# trip.
//#
//# RACK.reo_wnd_mult
//# The multiplier applied to adjust RACK.reo_wnd.
//#
//# RACK.reo_wnd_persist
//# The number of loss recoveries before resetting RACK.reo_wnd.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
#[repr(C)]
pub(crate) struct Rack {
    min_rtt: Option<u64>,
    pub(crate) deadline: Option<u64>,
    pub(crate) ack_sample: Option<u64>,
    departure: RecordedDeparture,
    intervals: storage::Intervals,
    latest: Option<(u64, Seq)>,
    capacity: usize,
    pub(crate) split_refusals: u64,
    sample_floor: u64,
    min_rtt_epoch: u64,
    current_bucket_start: u64,
    current_bucket_last: u64,
    current_bucket_min: u64,
    rtt: u64,
    pub(crate) delivered_segments: u64,
    dirty_len: usize,
    fallback: Option<Seq>,
    fack: Option<Seq>,
    dsack_round: Option<Seq>,
    pub(crate) reo_grew: bool,
    pub(crate) delivered_segments_valid: bool,
    rescan: bool,
    dirty: [(Seq, Seq); DIRTY],
    tally: Tally,
    min_rtt_buckets: [Option<(u64, u64)>; 4],
    multiplier: u128,
    timebase: CallerTimebase,
    pub(crate) reordering_events: u64,
    ptb_some_len: usize,
    ptb_some: [(Seq, Seq); PTB_SOME_SPANS],
    pub(crate) reordering: u32,
    reordering_seen: bool,
    ptb_some_all: bool,
    persist: u8,
    super_extra: u32,
}

pub(crate) struct Single {
    start: Seq,
    end: Seq,
    sent: u64,
    originally_in_window: bool,
    original_tcp_hdr_len: u8,
    gso_segs: u16,
    gso_size: u16,
}

impl Single {
    #[inline(always)] fn is_super(&self) -> bool { self.gso_segs > 1 }
    #[inline(always)] fn first_seg_end(&self) -> Seq {
        if self.gso_segs > 1 { self.start.wrapping_add(u32::from(self.gso_size)) } else { self.end }
    }
    #[inline(always)] fn last_seg_start(&self) -> Seq {
        if self.gso_segs > 1 {
            self.start.wrapping_add(u32::from(self.gso_segs - 1) * u32::from(self.gso_size))
        } else {
            self.start
        }
    }
    #[inline] fn seg_end_at(&self, seq: Seq) -> Seq {
        if !self.is_super() { return self.end; }
        let size = u32::from(self.gso_size);
        let k = seq.distance_from(self.start) / size;
        if k + 1 == u32::from(self.gso_segs) { self.end } else { self.start.wrapping_add((k + 1) * size) }
    }
}

pub(crate) enum InOrderAck {
    Single,
    SinglePartial { trim_segs: u16 },
    Prefix(usize),
    PrefixTrim { count: usize, trim_segs: u16 },
}

const _: () = {
    assert!(core::mem::size_of::<InOrderAck>() <= 16);
};

impl InOrderAck {
    pub(crate) fn count(&self) -> usize {
        match self {
            Self::Single | Self::SinglePartial { .. } => 1,
            Self::Prefix(count) => *count,
            Self::PrefixTrim { count, .. } => *count + 1,
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
//# RACK_sent_after(t1, seq1, t2, seq2):
//# If t1 > t2:
//# Return true
//# Else if t1 == t2 AND seq1 > seq2:
//# Return true
//# Else:
//# Return false
fn sent_after(a: (u64, Seq), b: (u64, Seq)) -> bool {
    a.0 > b.0 || a.0 == b.0 && a.1.after(b.1)
}

#[inline(always)]
fn clean_flight_seg_mss(
    is_super: bool, gso_size: u16, seg_len: u32,
    eff_mss: u16, max_payload_per_flight: u16, allow_gso: bool,
) -> Option<u16> {
    if is_super {
        (allow_gso
            && gso_size != 0
            && gso_size <= eff_mss
            && seg_len > u32::from(gso_size)
            && seg_len <= u32::from(max_payload_per_flight))
        .then_some(gso_size)
    } else {
        (seg_len != 0 && seg_len <= u32::from(eff_mss.min(max_payload_per_flight)))
            .then_some(seg_len as u16)
    }
}

#[path = "rack_storage.rs"]
mod storage;

impl Rack {
    #[cfg(test)] fn new() -> Result<Self, ()> { Self::with_capacity(CAPACITY) }
    pub(crate) fn allocation_bytes(&self) -> usize { self.intervals.allocation_bytes() }
    pub(crate) fn capacity(&self) -> usize { self.capacity }
    pub(crate) fn growth_bytes(&self, entries: usize) -> Option<usize> { self.intervals.growth_bytes(entries) }
    pub(crate) fn prepare_growth(&self, entries: usize) -> Result<storage::Growth, ()> { self.intervals.prepare_growth(entries) }
    pub(crate) fn storage_bytes(entries: usize) -> Option<usize> { storage::Intervals::storage_bytes(entries) }
    pub(crate) fn latest_delivered(&self) -> Option<u64> { self.latest.map(|(sent, _)| sent) }
    pub(crate) fn valid(&self) -> bool { self.fallback.is_none() }
    pub(crate) fn min_rtt(&self) -> Option<u64> { self.min_rtt }

    #[cfg(test)]
    pub(crate) fn with_capacity(capacity: usize) -> Result<Self, ()> {
        Self::with_timebase(capacity, CallerTimebase::default())
    }

    pub(crate) fn commit_growth(&mut self, growth: storage::Growth, entries: usize) {
        self.intervals.commit_growth(growth);
        self.capacity = entries;
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        if let Some(s) = self.single() {
            usize::from(s.gso_segs)
        } else {
            let len = self.intervals.len();
            if len == 0 { 0 } else { len + self.super_extra as usize }
        }
    }

    #[inline]
    pub(crate) fn physical_len(&self) -> usize {
        if self.departure.is_single() { 1 } else { self.intervals.len() }
    }

    pub(crate) fn release(&mut self) {
        debug_assert!(self.intervals.is_empty() && !self.departure.is_single() && self.super_extra == 0);
        self.intervals.release();
        self.capacity = 0;
    }

    pub(crate) fn fresh_room(&self) -> usize {
        if !self.valid() { usize::MAX } else { self.capacity.saturating_sub(self.len()).saturating_sub(SPARE) }
    }

    pub(crate) fn fresh_group_segments(&self, gso_size: u32, max_segments: usize) -> usize {
        if !self.valid() { return max_segments; }
        let limit = self.fresh_room().min(max_segments);
        if gso_size <= u32::from(u16::MAX) { limit.min(usize::from(u16::MAX)) } else { limit }
    }

    fn single(&self) -> Option<Single> {
        let DepartureKind::Single { originally_in_window, original_tcp_hdr_len, gso_segs, gso_size } = self.departure.kind else { return None };
        Some(Single { start: self.departure.start, end: self.departure.end, sent: self.departure.selected, originally_in_window, original_tcp_hdr_len, gso_segs, gso_size })
    }

    #[inline]
    fn settle(&mut self) { if self.departure.is_single() { self.settle_single(); } }

    #[cold]
    #[inline(never)]
    fn settle_single(&mut self) {
        let Some(s) = self.single() else { return };
        debug_assert!(self.intervals.is_empty() && self.valid());
        self.departure.kind = DepartureKind::Original;
        self.tally_original_group(s.end.distance_from(s.start), s.gso_segs);
        self.intervals.push(Interval::original_group(s.start, s.end, s.gso_segs, s.gso_size, s.sent, s.originally_in_window, s.original_tcp_hdr_len, true));
        self.super_extra = u32::from(s.gso_segs - 1);
        self.intervals.originals = 1;
        self.verify();
    }

    #[cfg(test)]
    pub(crate) fn grown(&self, capacity: usize) -> Result<Self, ()> {
        let mut intervals = storage::Intervals::new(capacity)?;
        for interval in self.intervals.iter() { intervals.push(*interval); }
        Ok(Self { intervals, capacity, ..*self })
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# To track the linear scaling factor for the adaptive reordering
    //# window, RACK uses the variable RACK.reo_wnd_mult, which is
    //# initialized to 1 and adapts with the observed reordering.
    pub(crate) fn with_timebase(capacity: usize, timebase: CallerTimebase) -> Result<Self, ()> {
        Ok(Self {
            intervals: storage::Intervals::new(capacity)?, capacity, split_refusals: 0,
            departure: RecordedDeparture::EMPTY, timebase, sample_floor: 0,
            fallback: None, latest: None, fack: None, min_rtt: None,
            min_rtt_buckets: [None; 4], min_rtt_epoch: 0, current_bucket_start: 1,
            current_bucket_last: 0, current_bucket_min: u64::MAX, rtt: 0,
            reordering_seen: false, reordering: 3, reordering_events: 0,
            multiplier: 1, persist: 0, reo_grew: false, dsack_round: None,
            deadline: None, ack_sample: None, delivered_segments: 0,
            delivered_segments_valid: true, tally: Tally::default(),
            dirty: [(Seq(0), Seq(0)); DIRTY], dirty_len: 0, rescan: false, super_extra: 0,
            ptb_some: [(Seq(0), Seq(0)); PTB_SOME_SPANS], ptb_some_len: 0, ptb_some_all: false,
        })
    }

    pub(crate) fn original_retry_span(&self, seq: Seq, proposed_end: Seq) -> Option<OriginalRetrySpan> {
        if !self.valid() || !proposed_end.after(seq) { return None; }
        let clamp = |end: Seq| if end.after(proposed_end) { proposed_end } else { end };
        if let Some(s) = self.single() {
            return (!s.start.after(seq) && s.end.after(seq)).then(|| OriginalRetrySpan {
                original_start: s.start, original_end: s.end, originally_in_window: s.originally_in_window,
                successful_retries: 0, retry_end: clamp(s.end), at: 0,
            });
        }
        let index = self.locate(seq);
        if index == self.intervals.len() || self.intervals[index].start.after(seq) { return None; }
        let head = self.intervals[index];
        let end = self.intervals.range(index, self.intervals.len())
            .take_while(|r| (r.original_start, r.original_end, r.successful_retries) == (head.original_start, head.original_end, head.successful_retries))
            .last()?.end;
        Some(OriginalRetrySpan {
            original_start: head.original_start, original_end: head.original_end,
            originally_in_window: head.originally_in_window(),
            successful_retries: head.successful_retries, retry_end: clamp(end), at: index,
        })
    }

    #[cfg(test)]
    pub(crate) fn commit_original_window(&mut self, start: Seq, end: Seq, in_window: bool) {
        self.settle();
        let (first, last) = self.overlapping(start, end);
        for r in self.intervals.range_mut(first, last) {
            if (r.original_start, r.original_end) == (start, end) { r.set_originally_in_window(in_window); }
        }
    }

    pub(crate) fn commit_retry_span(&mut self, start: Seq, end: Seq) {
        self.settle();
        if !end.after(start) || !self.valid() { return; }
        if !self.split(start) || !self.split(end) {
            self.abandon(self.intervals.last().map_or(end, |r| r.end));
            return;
        }
        let (first, last) = self.overlapping(start, end);
        for r in self.intervals.range_mut(first, last) {
            if !start.after(r.start) && !r.end.after(end) { r.successful_retries = r.successful_retries.saturating_add(1); }
        }
        self.verify();
    }

    /// Return the immutable wire TCP header length (20..=60) recorded at initial
    /// physical transmission of the original segment containing `seq`, preserved
    /// unchanged across splits, GSO expansion, TLP probes, and retransmissions.
    pub(crate) fn original_tcp_hdr_len(&self, seq: Seq) -> Option<u8> {
        if !self.valid() {
            return None;
        }
        if let Some(s) = self.single() {
            return (!s.start.after(seq) && s.end.after(seq) && s.original_tcp_hdr_len != 0)
                .then_some(s.original_tcp_hdr_len);
        }
        let index = self.locate(seq);
        if index == self.intervals.len() || self.intervals[index].start.after(seq) {
            return None;
        }
        let hdr = self.intervals[index].original_tcp_hdr_len;
        (hdr != 0).then_some(hdr)
    }

    pub(crate) fn head_transmission(&self, start: Seq) -> Option<(Seq, u64)> {
        if let Some(s) = self.single() {
            return (!s.start.after(start) && s.end.after(start)).then(|| (s.seg_end_at(start), s.sent));
        }
        let first = self.locate(start);
        if first == self.intervals.len() || self.intervals[first].start.after(start) { return None; }
        let head = self.intervals[first];
        if head.is_super() { return Some((head.seg_bounds_at(start).1, head.sent)); }
        let end = self.intervals.range(first, self.intervals.len())
            .take_while(|r| !r.is_super() && (r.sent, r.transmission_start, r.transmission_end) == (head.sent, head.transmission_start, head.transmission_end))
            .last()?.end;
        Some((end, head.sent))
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Four fixed buckets conservatively estimate a recent 300-second minimum; acknowledge contributes only eligible non-retransmitted full-transmission samples.
    //# Use the RTT measurements obtained via [RFC6298] or [RFC7323] to
    //# update the estimated minimum RTT in RACK.min_RTT.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Retains all minima within the window and at most one extra bucket; longer paths replace old minima without allocation.
    //# The sender SHOULD
    //# track a windowed min-filtered estimate of recent RTT measurements
    //# that can adapt when migrating to significantly longer paths rather
    //# than tracking a simple global minimum of all RTT measurements.
    pub(crate) fn sample(&mut self, rtt: u64, now: u64) {
        if self.latest.is_none() {
            self.rtt = rtt;
        }
        self.sample_min_rtt(rtt, now);
    }

    #[inline]
    fn sample_min_rtt(&mut self, rtt: u64, now: u64) {
        let in_current_bucket = now >= self.current_bucket_start && now <= self.current_bucket_last;
        if !in_current_bucket || rtt < self.current_bucket_min {
            self.update_min_rtt(rtt, now, in_current_bucket);
        }
    }

    #[inline(never)]
    fn update_min_rtt(&mut self, rtt: u64, now: u64, in_current_bucket: bool) {
        if in_current_bucket {
            self.current_bucket_min = rtt;
            self.min_rtt_buckets[(self.min_rtt_epoch % 4) as usize] = Some((self.min_rtt_epoch, rtt));
            self.min_rtt = Some(self.min_rtt.unwrap().min(rtt));
            return;
        }
        let epoch = self.timebase.us_from_ticks(now) / MIN_RTT_BUCKET;
        let bucket = &mut self.min_rtt_buckets[(epoch % 4) as usize];
        match bucket {
            Some((time, best)) if *time == epoch => {
                if rtt >= *best && epoch == self.min_rtt_epoch {
                    return;
                }
                *best = (*best).min(rtt);
            }
            _ => *bucket = Some((epoch, rtt)),
        }
        let width = self.timebase.ticks_from_us(MIN_RTT_BUCKET);
        self.current_bucket_start = epoch.saturating_mul(width);
        self.current_bucket_last = self.current_bucket_start.saturating_add(width - 1);
        self.current_bucket_min = bucket.unwrap().1;
        self.min_rtt = if epoch == self.min_rtt_epoch {
            Some(self.min_rtt.map_or(rtt, |old| old.min(rtt)))
        } else {
            self.min_rtt_epoch = epoch;
            self.min_rtt_buckets
                .iter()
                .flatten()
                .filter(|&&(time, _)| time <= epoch && epoch - time < 4)
                .map(|&(_, value)| value)
                .min()
        };
    }

    pub(crate) fn discard_samples_before(&mut self, now: u64) {
        self.sample_floor = now;
    }

    fn trim_super_head_aligned(&mut self, head: Interval, ack: Seq, trim_segs: u16) {
        let trimmed_bytes = ack.distance_from(head.start);
        let trimmed = head.slice_super(ack, head.end, head.gso_segs - trim_segs);
        self.super_extra -= u32::from(trim_segs);
        if self.intervals.originals > 0 {
            self.tally.pipe -= trimmed_bytes;
            self.tally.packets.unacked -= u32::from(trim_segs);
            self.tally.units.unacked -= u32::from(trim_segs);
            self.intervals.replace_head_preserving_originals(trimmed);
        } else {
            self.retally(0, 1, |s| s.intervals[0] = trimmed);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
    //# A segment on the retransmission queue is fully acknowledged if the
    //# sum of its sequence number and length is less than or equal to the
    //# acknowledgment value in the incoming segment.
    pub(crate) fn trim_cumulative(&mut self, ack: Seq) {
        #[cfg(all(test, debug_assertions))]
        verify_work::count(|w| w.trim += 1);
        if self.single().is_some_and(|s| ack.after(s.start)) {
            self.settle();
        }
        let trim_ledger = self.intervals.first().is_some_and(|r| ack.after(r.start));
        if trim_ledger {
            let count = self.locate(ack);
            self.acknowledge_units(ack, None, &[(0, count)]);
            if self.intervals.range(0, count).any(|r| {
                !r.stats_flag(PACKET_DELIVERED) && r.end == r.transmission_end && !r.stats_flag(SYN_PAYLOAD)
            }) {
                self.delivered_segments_valid = false;
            }
            self.remove_prefix(count);
            if self.intervals.first().is_some_and(|r| ack.after(r.start)) {
                let head = self.intervals[0];
                if head.is_super() {
                    let (offset, size) = (ack.distance_from(head.start), u32::from(head.gso_size));
                    let (full_segs, rem) = ((offset / size) as u16, offset % size);
                    if full_segs > 0
                        && head.departure_committed()
                        && !head.stats_flag(PACKET_DELIVERED)
                        && !head.stats_flag(SYN_PAYLOAD)
                        && self.delivered_segments_valid
                    {
                        self.delivered_segments = self.delivered_segments.saturating_add(u64::from(full_segs));
                    }
                    if rem == 0 {
                        self.trim_super_head_aligned(head, ack, full_segs);
                    } else {
                        let seg_start = head.start.wrapping_add(u32::from(full_segs) * size);
                        let has_suffix = full_segs + 1 < head.gso_segs;
                        let seg_end = if has_suffix { seg_start.wrapping_add(size) } else { head.end };
                        let partial = Interval {
                            start: ack, end: seg_end,
                            original_wire_start: seg_start, original_wire_end: seg_end,
                            transmission_start: seg_start, transmission_end: seg_end,
                            gso_segs: 1, gso_size: 0, ..head
                        };
                        if !has_suffix {
                            self.super_extra -= u32::from(head.gso_segs - 1);
                            self.retally(0, 1, |s| s.intervals[0] = partial);
                        } else {
                            debug_assert!(self.intervals.len() < self.capacity);
                            let before = self.contribution(Hull { items: (0, 1), packets: (0, 1), units: (0, 1) });
                            let suffix = head.slice_super(seg_end, head.end, head.gso_segs - full_segs - 1);
                            self.intervals[0] = partial;
                            self.intervals.insert(1, suffix);
                            self.super_extra -= u32::from(full_segs) + 1;
                            let after = self.contribution(Hull { items: (0, 2), packets: (0, 2), units: (0, 2) });
                            self.tally.apply(before, after);
                        }
                    }
                } else {
                    self.edit(0, 1, |s| s.intervals[0].start = ack);
                }
            }
        }
        if self.fallback.is_some_and(|boundary| !boundary.after(ack)) {
            self.fallback = None;
            self.fack = Some(ack);
            self.rescan = true;
        }
        #[cfg(debug_assertions)]
        if !trim_ledger && self.valid() && !self.intervals.is_empty() {
            self.verify_boundary(0);
            return;
        }
        self.verify();
    }

    fn clear_live(&mut self) {
        self.intervals.clear();
        self.super_extra = 0;
        self.tally = Tally::default();
        self.dirty_len = 0;
        self.ptb_some_len = 0;
        self.ptb_some_all = false;
        self.departure.clear();
    }

    pub(crate) fn purge(&mut self) {
        self.clear_live();
        self.deadline = None;
        self.release();
    }

    #[inline(always)]
    fn is_clean_original_interval(
        r: &Interval, eff_mss: u16, max_payload_per_flight: u16, allow_gso: bool,
    ) -> Option<u16> {
        if !r.end.after(r.start)
            || r.retransmitted || r.sacked || r.original_lost || r.needs_retransmit || r.delivered
            || r.original_retransmitted() || r.loss_response_pending()
            || !r.departure_committed() || !r.timestamp_eligible()
            || r.ptb() != Ptb::None
            // A fast flight carries the first in-window retry, never a retry history.
            || !r.originally_in_window() || r.successful_retries != 0
            || r.stats_flags & (PACKET_DELIVERED | PACKET_INCLUDES_FIN | SYN_PAYLOAD | DIAGNOSTIC_RETRY | DIAGNOSTIC_LOST) != 0
            || r.start != r.original_wire_start || r.end != r.original_wire_end
            || r.start != r.transmission_start || r.end != r.transmission_end
        {
            return None;
        }
        clean_flight_seg_mss(r.is_super(), r.gso_size, r.end.distance_from(r.start), eff_mss, max_payload_per_flight, allow_gso)
    }

    #[inline]
    fn clean_flights_precheck(
        &self, flight_bytes: u32, max_flights: usize, eff_mss: u16, max_payload_per_flight: u16, allow_gso: bool,
    ) -> bool {
        self.valid()
            && self.deadline.is_none()
            && (allow_gso || self.super_extra == 0)
            && max_flights != 0
            && eff_mss != 0
            && max_payload_per_flight != 0
            && (self.departure.is_single()
                || (self.intervals.len() != 0
                    && self.intervals.len() <= max_flights
                    && self.tally.packets.sacked == 0
                    && self.tally.packets.lost == 0
                    && self.tally.packets.retransmitted == 0
                    && self.tally.lost == 0
                    && self.tally.ptb_lost == 0
                    && u64::from(flight_bytes)
                        <= (self.intervals.len() as u64).saturating_mul(u64::from(if allow_gso {
                            max_payload_per_flight
                        } else {
                            eff_mss.min(max_payload_per_flight)
                        }))))
    }

    #[inline]
    pub(crate) fn can_extract_clean_flights_quick(
        &self, snd_una: Seq, snd_nxt: Seq, max_flights: u16, eff_mss: u16,
        max_payload_per_flight: u16, allow_gso: bool,
    ) -> bool {
        let flight_bytes = snd_nxt.distance_from(snd_una);
        if flight_bytes == 0 {
            return self.valid() && self.len() == 0;
        }
        if !self.clean_flights_precheck(flight_bytes, usize::from(max_flights), eff_mss, max_payload_per_flight, allow_gso) {
            return false;
        }
        if let Some(s) = self.single() {
            return s.originally_in_window && s.start == snd_una && s.end == snd_nxt && s.sent >= self.sample_floor
                && clean_flight_seg_mss(s.is_super(), s.gso_size, flight_bytes, eff_mss, max_payload_per_flight, allow_gso).is_some();
        }
        let len = self.intervals.len();
        let (first, last) = (&self.intervals[0], &self.intervals[len - 1]);
        if first.start != snd_una || last.end != snd_nxt || first.sent < self.sample_floor || last.sent < first.sent
            || Self::is_clean_original_interval(first, eff_mss, max_payload_per_flight, allow_gso).is_none()
            || Self::is_clean_original_interval(last, eff_mss, max_payload_per_flight, allow_gso).is_none()
        {
            return false;
        }
        if len <= 2 {
            return len == 1 || first.end == last.start;
        }
        let (mut expect_seq, mut prev_sent) = (first.end, first.sent);
        for r in self.intervals.range(1, len - 1) {
            if r.start != expect_seq || r.sent < prev_sent
                || Self::is_clean_original_interval(r, eff_mss, max_payload_per_flight, allow_gso).is_none()
            {
                return false;
            }
            (expect_seq, prev_sent) = (r.end, r.sent);
        }
        expect_seq == last.start && last.sent >= prev_sent
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn extract_clean_original_flights(
        &self, snd_una: Seq, snd_nxt: Seq, eff_mss: u16, max_payload_per_flight: u16,
        allow_gso: bool, max_payload_bytes: usize, out: &mut [crate::FastPathExtractedFlight],
    ) -> Option<usize> {
        let flight_bytes = snd_nxt.distance_from(snd_una);
        if flight_bytes == 0 {
            return (self.valid() && self.len() == 0).then_some(0);
        }
        if (flight_bytes as usize) > max_payload_bytes
            || !self.clean_flights_precheck(flight_bytes, out.len(), eff_mss, max_payload_per_flight, allow_gso)
        {
            return None;
        }
        if let Some(s) = self.single() {
            if !s.originally_in_window || s.start != snd_una || s.end != snd_nxt || s.sent < self.sample_floor {
                return None;
            }
            let seg_mss = clean_flight_seg_mss(s.is_super(), s.gso_size, flight_bytes, eff_mss, max_payload_per_flight, allow_gso)?;
            out[0] = crate::FastPathExtractedFlight {
                seq_start: s.start.0, seq_end: s.end.0, tx_instant: s.sent,
                payload_offset: 0, payload_len: flight_bytes as u16, seg_mss,
            };
            return Some(1);
        }
        let (mut expect_seq, mut prev_sent, mut offset) = (snd_una, self.sample_floor, 0u32);
        for (i, r) in self.intervals.iter().enumerate() {
            if r.start != expect_seq || r.sent < prev_sent {
                return None;
            }
            let seg_mss = Self::is_clean_original_interval(r, eff_mss, max_payload_per_flight, allow_gso)?;
            let seg_len = r.end.distance_from(r.start);
            out[i] = crate::FastPathExtractedFlight {
                seq_start: r.start.0, seq_end: r.end.0, tx_instant: r.sent,
                payload_offset: offset, payload_len: seg_len as u16, seg_mss,
            };
            offset = offset.checked_add(seg_len)?;
            (expect_seq, prev_sent) = (r.end, r.sent);
        }
        (expect_seq == snd_nxt && offset == flight_bytes).then_some(self.intervals.len())
    }

    pub(crate) fn clear_for_fast_path(&mut self) {
        self.clear_live();
        self.deadline = None;
        self.verify();
    }

    /// Advance RACK's cumulative/reordering sequence anchors (`fack`,
    /// `dsack_round`, and `latest` sequence end) after fast-path cumulative ACK
    /// progress (`tx_acked_delta > 0`), preventing `>= 2 GiB` modular wrap
    /// inversions on subsequent cold deliveries and loss detection.
    pub(crate) fn observe_fast_ack(&mut self, ack: Seq, tx_acked_delta: u64) {
        if tx_acked_delta == 0 {
            return;
        }
        self.fack = Some(ack);
        if self
            .dsack_round
            .is_some_and(|end| tx_acked_delta >= (1u64 << 30) || !end.after(ack))
        {
            self.dsack_round = None;
        }
        if let Some((_, end)) = &mut self.latest {
            *end = ack;
        }
    }

    #[cfg(test)]
    pub(crate) fn reordering_seen_for_test(&self) -> bool {
        self.reordering_seen
    }

    pub(crate) fn abandon(&mut self, boundary: Seq) {
        self.clear_live();
        self.delivered_segments_valid = false;
        self.fallback = Some(boundary);
        self.latest = None;
        self.deadline = None;
    }

    fn split(&mut self, edge: Seq) -> bool {
        self.inside(edge).is_none_or(|i| self.split_at(i, edge).is_some())
    }

    // Split interval `i`, which holds `edge`, there. Gives the index of the interval that starts at
    // `edge`, or `None` if the ledger is full.
    fn split_at(&mut self, i: usize, edge: Seq) -> Option<usize> {
        let r = self.intervals[i];
        debug_assert!(!r.start.after(edge) && r.end.after(edge));
        if !edge.after(r.start) {
            return Some(i);
        }
        if !r.is_super() {
            if self.len() >= self.capacity { return None; }
            self.tally.lost += u32::from(!r.sacked && r.needs_retransmit);
            self.divide(i, edge);
            return Some(i + 1);
        }
        let (offset, size) = (edge.distance_from(r.start), u32::from(r.gso_size));
        let (seg_idx, rem) = (offset / size, offset % size);
        if rem == 0 {
            debug_assert!(self.intervals.len() < self.capacity && self.super_extra >= 1);
            let left_segs = seg_idx as u16;
            self.super_extra -= 1;
            self.intervals.split_preserving_originals(
                i,
                r.slice_super(r.start, edge, left_segs),
                r.slice_super(edge, r.end, r.gso_segs - left_segs),
            );
            return Some(i + 1);
        }
        if self.len() >= self.capacity { return None; }
        let (has_prefix, has_suffix) = (seg_idx > 0, seg_idx + 1 < u32::from(r.gso_segs));
        let seg_start = r.start.wrapping_add(seg_idx * size);
        let seg_end = if has_suffix { seg_start.wrapping_add(size) } else { r.end };
        let mut mid = i;
        if has_prefix {
            self.super_extra -= 1;
            self.intervals.split_preserving_originals(
                mid,
                r.slice_super(r.start, seg_start, seg_idx as u16),
                r.slice_super(seg_start, r.end, r.gso_segs - seg_idx as u16),
            );
            mid += 1;
        }
        if has_suffix {
            let cur = self.intervals[mid];
            self.super_extra -= 1;
            self.intervals.split_preserving_originals(
                mid,
                cur.slice_super(seg_start, seg_end, 1),
                cur.slice_super(seg_end, r.end, cur.gso_segs - 1),
            );
        }
        self.divide(mid, edge);
        self.tally.lost += u32::from(!r.sacked && r.needs_retransmit);
        Some(mid + 1)
    }

    fn expand_super(&mut self, index: usize) {
        let r = self.intervals[index];
        if !r.is_super() { return; }
        let needed = usize::from(r.gso_segs) - 1;
        debug_assert!(self.intervals.len() + needed <= self.capacity && self.super_extra as usize >= needed);
        for k in 0..needed {
            let cur = self.intervals[index + k];
            let edge = cur.first_seg_end();
            self.super_extra -= 1;
            self.intervals.split_preserving_originals(
                index + k,
                cur.slice_super(cur.start, edge, 1),
                cur.slice_super(edge, cur.end, cur.gso_segs - 1),
            );
        }
    }

    fn divide(&mut self, i: usize, edge: Seq) {
        let mut right = self.intervals[i];
        right.start = edge;
        self.intervals[i].end = edge;
        self.intervals[i].set_stats_flag(DELIVERY_END, false);
        self.intervals.insert(i + 1, right);
    }

    fn locate(&self, seq: Seq) -> usize {
        let Some(base) = self.intervals.first().map(|r| r.start) else { return 0 };
        let target = seq.distance_from(base);
        if target >= 1 << 31 { return 0; }
        let last = self.intervals.len() - 1;
        let tail = &self.intervals[last];
        if target >= tail.start.distance_from(base) {
            return last + usize::from(target >= tail.end.distance_from(base));
        }
        let (mut low, mut high) = (0, self.intervals.len());
        while low < high {
            let mid = (low + high) / 2;
            if self.intervals[mid].end.distance_from(base) <= target { low = mid + 1; } else { high = mid; }
        }
        low
    }

    fn overlapping(&self, start: Seq, end: Seq) -> (usize, usize) {
        let first = self.locate(start);
        if first < self.intervals.len() && !end.after(self.intervals[first].end) {
            return (first, first + usize::from(end.after(self.intervals[first].start)));
        }
        let mut last = self.locate(end);
        if last < self.intervals.len() && end.after(self.intervals[last].start) { last += 1; }
        (first, last.max(first))
    }

    fn inside(&self, edge: Seq) -> Option<usize> {
        let i = self.locate(edge);
        (i < self.intervals.len() && edge.after(self.intervals[i].start)).then_some(i)
    }

    fn same_packet(&self, a: usize, b: usize) -> bool {
        let (a, b) = (&self.intervals[a], &self.intervals[b]);
        !a.is_super() && !b.is_super()
            && a.original_wire_start == b.original_wire_start
            && a.original_wire_end == b.original_wire_end
    }

    fn packet_start(&self, mut i: usize) -> usize { while i > 0 && self.same_packet(i - 1, i) { i -= 1; } i }
    fn packet_end(&self, mut i: usize) -> usize { while i > 0 && i < self.intervals.len() && self.same_packet(i - 1, i) { i += 1; } i }
    fn unit_start(&self, mut i: usize) -> usize { while i > 0 && !self.intervals[i - 1].stats_flag(DELIVERY_END) { i -= 1; } i }
    fn unit_end(&self, mut i: usize) -> usize {
        while i < self.intervals.len() && (i == 0 || !self.intervals[i - 1].stats_flag(DELIVERY_END)) { i += 1; }
        i
    }

    fn hull(&self, a: usize, b: usize) -> Hull {
        let len = self.intervals.len();
        Hull {
            items: (a, b),
            packets: (self.packet_start(a.saturating_sub(1)), if b < len { self.packet_end(b + 1) } else { len }),
            units: (self.unit_start(a), if b < len { self.unit_end(b + 1) } else { len }),
        }
    }

    fn runs(&self, a: usize, b: usize) -> Hull {
        Hull { items: (a, b), packets: (self.packet_start(a), self.packet_end(b)), units: (self.unit_start(a), self.unit_end(b)) }
    }

    fn item(&self, r: &Interval) -> Tally {
        let lost = !r.sacked && r.needs_retransmit;
        let len = r.end.distance_from(r.start);
        Tally {
            pipe: if !r.sacked && !r.needs_retransmit { len } else { 0 },
            lost: if lost { u32::from(r.gso_segs) } else { 0 },
            ptb_lost: if lost && r.ptb() == Ptb::All { len } else { 0 },
            ..Tally::default()
        }
    }

    fn contribution(&self, hull: Hull) -> Tally {
        let mut tally = Tally::default();
        for r in self.intervals.range(hull.items.0, hull.items.1) {
            tally.apply(Tally::default(), self.item(r));
        }
        let (mut i, end) = hull.packets;
        while i < end {
            let first = i;
            let head = &self.intervals[first];
            if head.is_super() {
                Run::EMPTY
                    .packet(head)
                    .add_n_to(&mut tally.packets, u32::from(head.gso_segs));
                i += 1;
                continue;
            }
            let mut run = Run::EMPTY;
            while i < end && (i == first || self.same_packet(i - 1, i)) {
                run = run.packet(&self.intervals[i]);
                i += 1;
            }
            run.add_to(&mut tally.packets);
        }
        let mut run = Run::EMPTY;
        for r in self.intervals.range(hull.units.0, hull.units.1) {
            if r.is_super() {
                Run::EMPTY
                    .unit(r)
                    .add_n_to(&mut tally.units, u32::from(r.gso_segs));
                run = Run::EMPTY;
                continue;
            }
            run = run.unit(r);
            // Intervals after the last DELIVERY_END form no unit yet.
            if r.stats_flag(DELIVERY_END) {
                run.add_to(&mut tally.units);
                run = Run::EMPTY;
            }
        }
        tally
    }

    // Applies change, which alters only fields of intervals [a, b), and its
    // effect on the tally.
    fn retally<R>(&mut self, a: usize, b: usize, change: impl FnOnce(&mut Self) -> R) -> R {
        let hull = self.hull(a, b);
        let before = self.contribution(hull);
        let result = change(self);
        let after = self.contribution(hull);
        self.tally.apply(before, after);
        result
    }

    // `retally` of a change that keeps every original wire range and
    // DELIVERY_END: the packets and units stay, so only those holding
    // [a, b) count differently, as Linux moves an skb's pcount between
    // sacked_out, lost_out and retrans_out when it tags only that skb
    // (tcp_sacktag_one, tcp_mark_skb_lost).
    fn edit<R>(&mut self, a: usize, b: usize, change: impl FnOnce(&mut Self) -> R) -> R {
        let hull = self.runs(a, b);
        let before = self.contribution(hull);
        let result = change(self);
        debug_assert!({
            let after = self.runs(a, b);
            after.packets == hull.packets && after.units == hull.units
        });
        let after = self.contribution(hull);
        self.tally.apply(before, after);
        result
    }

    // A fresh interval lies above every entry, so it is an original packet
    // of its own; with no DELIVERY_END it joins the intervals after the
    // last delivery unit, which count none: it adds its own sums and one
    // packet, as Linux adds the skb's pcount to packets_out
    // (tcp_event_new_data_sent).
    fn push(&mut self, interval: Interval) {
        debug_assert!(!interval.stats_flag(DELIVERY_END));
        debug_assert_eq!(interval.gso_segs, 1);
        debug_assert!(self.intervals.last().is_none_or(|last| {
            (last.original_wire_start, last.original_wire_end)
                != (interval.original_wire_start, interval.original_wire_end)
        }));
        let mut after = self.item(&interval);
        Run::EMPTY.packet(&interval).add_to(&mut after.packets);
        self.tally.apply(Tally::default(), after);
        self.intervals.push(interval);
    }

    fn remove_prefix(&mut self, count: usize) {
        if count == 0 { return; }
        let len = self.intervals.len();
        if count == len {
            self.intervals.remove_prefix(count);
            self.super_extra = 0;
            self.tally = Tally::default();
            self.ptb_some_len = 0;
            self.ptb_some_all = false;
            return;
        }
        if self.intervals.originals >= count && !self.same_packet(count - 1, count) {
            let data = self.intervals[count - 1].end.distance_from(self.intervals[0].start);
            let segs = if count == 1 {
                u32::from(self.intervals[0].gso_segs)
            } else {
                self.intervals.range(0, count).map(|r| u32::from(r.gso_segs)).sum()
            };
            self.tally.pipe -= data;
            self.tally.packets.unacked -= segs;
            self.tally.units.unacked -= segs;
            self.super_extra -= segs - count as u32;
            self.intervals.remove_prefix(count);
            return;
        }
        if self.super_extra != 0 {
            let removed_extra: u32 = self.intervals.range(0, count).map(|r| u32::from(r.gso_segs - 1)).sum();
            self.super_extra -= removed_extra;
        }
        let (packets, units) = (self.packet_end(count + 1), self.unit_end(count + 1));
        let before = self.contribution(Hull { items: (0, count), packets: (0, packets), units: (0, units) });
        self.intervals.remove_prefix(count);
        let after = self.contribution(Hull { items: (0, 0), packets: (0, packets - count), units: (0, units - count) });
        self.tally.apply(before, after);
        if let Some(first) = self.intervals.first() {
            self.mark_dirty(first.start, first.first_seg_end());
        }
    }

    #[inline]
    fn mark_dirty(&mut self, start: Seq, end: Seq) {
        if end.after(start) {
            if self.dirty_len == 0 {
                self.dirty[0] = (start, end);
                self.dirty_len = 1;
            } else {
                self.merge_dirty(start, end);
            }
        }
    }

    fn merge_dirty(&mut self, start: Seq, end: Seq) {
        for span in &mut self.dirty[..self.dirty_len] {
            if !start.after(span.1) && !span.0.after(end) {
                if span.0.after(start) { span.0 = start; }
                if end.after(span.1) { span.1 = end; }
                return;
            }
        }
        if self.dirty_len < DIRTY {
            self.dirty[self.dirty_len] = (start, end);
            self.dirty_len += 1;
            return;
        }
        let nearest = (0..DIRTY)
            .min_by_key(|&i| {
                let (l, r) = self.dirty[i];
                if l.after(end) { l.distance_from(end) } else { start.distance_from(r) }
            })
            .unwrap();
        let span = &mut self.dirty[nearest];
        if span.0.after(start) { span.0 = start; }
        if end.after(span.1) { span.1 = end; }
    }

    fn index_ranges(&self, spans: &[(Seq, Seq)]) -> ([(usize, usize); SPANS], usize) {
        let (mut ranges, mut len) = ([(0, 0); SPANS], 0);
        for &(start, end) in spans {
            let (first, last) = self.overlapping(start, end);
            if first < last { ranges[len] = (first, last); len += 1; }
        }
        ranges[..len].sort_unstable();
        let mut merged = 0;
        for i in 0..len {
            if merged > 0 && ranges[i].0 <= ranges[merged - 1].1 {
                ranges[merged - 1].1 = ranges[merged - 1].1.max(ranges[i].1);
            } else {
                ranges[merged] = ranges[i];
                merged += 1;
            }
        }
        (ranges, merged)
    }

    #[cfg(test)]
    pub(crate) fn recount(&mut self) {
        self.settle();
        let len = self.intervals.len();
        self.super_extra = self.intervals.iter().map(|r| u32::from(r.gso_segs - 1)).sum();
        self.tally = self.contribution(Hull { items: (0, len), packets: (0, len), units: (0, len) });
    }

    #[cfg(all(test, debug_assertions))]
    pub(crate) fn audit_test_flight(&self) { self.verify(); }

    #[cfg(debug_assertions)]
    fn verify(&self) {
        if let Some(s) = self.single() {
            debug_assert!(self.intervals.is_empty() && self.super_extra == 0 && self.valid() && s.end.after(s.start) && s.gso_segs >= 1 && usize::from(s.gso_segs) <= self.capacity);
            if s.is_super() {
                debug_assert!(s.gso_size > 0 && s.end.distance_from(s.start).div_ceil(u32::from(s.gso_size)) == u32::from(s.gso_segs));
            } else {
                debug_assert_eq!(s.gso_size, 0);
            }
        }
        let len = self.intervals.len();
        debug_assert!(self.len() <= self.capacity && self.intervals.originals <= len);
        debug_assert_eq!(self.super_extra, self.intervals.iter().map(|r| u32::from(r.gso_segs - 1)).sum::<u32>());
        debug_assert_eq!(self.tally, self.contribution(Hull { items: (0, len), packets: (0, len), units: (0, len) }));
        let mut previous = None;
        for (i, r) in self.intervals.iter().enumerate() {
            self.verify_entry(i, r, previous);
            previous = Some((r.end, r.sent));
        }
        #[cfg(test)]
        verify_work::completed(len);
    }

    #[cfg(debug_assertions)]
    fn verify_boundary(&self, i: usize) {
        if self.intervals.is_empty() { self.verify(); return; }
        debug_assert!(self.intervals.originals <= self.intervals.len() && self.len() <= self.capacity);
        let previous = i.checked_sub(1).map(|j| (self.intervals[j].end, self.intervals[j].sent));
        self.verify_entry(i, &self.intervals[i], previous);
    }

    #[cfg(debug_assertions)]
    fn verify_entry(&self, i: usize, r: &Interval, previous: Option<(Seq, u64)>) {
        debug_assert!(r.end.after(r.start) && r.gso_segs >= 1 && previous.is_none_or(|(end, _)| !end.after(r.start)));
        if r.is_super() {
            debug_assert!(r.gso_size > 0 && r.end.distance_from(r.start).div_ceil(u32::from(r.gso_size)) == u32::from(r.gso_segs));
            debug_assert!((r.start, r.end) == (r.original_wire_start, r.original_wire_end) && (r.start, r.end) == (r.transmission_start, r.transmission_end));
            debug_assert!(r.departure_committed() && !r.retransmitted && !r.original_retransmitted() && r.stats_flag(DELIVERY_END));
            debug_assert!(!r.stats_flag(DIAGNOSTIC_RETRY) && !r.stats_flag(SYN_PAYLOAD) && (i == 0 || self.intervals[i - 1].stats_flag(DELIVERY_END)));
        } else {
            debug_assert_eq!(r.gso_size, 0);
        }
        if i < self.intervals.originals {
            debug_assert!((r.start, r.end) == (r.original_wire_start, r.original_wire_end) && (r.start, r.end) == (r.transmission_start, r.transmission_end));
            debug_assert!(r.departure_committed() && !r.retransmitted && !r.original_retransmitted() && !r.delivered && !r.sacked && !r.original_lost && !r.needs_retransmit);
            debug_assert!(r.stats_flags == DELIVERY_END && previous.is_none_or(|(end, sent)| end == r.start && sent <= r.sent));
        }
    }

    #[cfg(not(debug_assertions))]
    fn verify(&self) {}

    pub(crate) fn retry_undo(&self, start: Seq, end: Seq) -> Option<RetryUndo> {
        if !self.valid() || !end.after(start) { return None; }
        let (first, last) = self.overlapping(start, end);
        let head = *self.intervals.range(first, last).next()?;
        if head.sacked || !head.needs_retransmit || head.successful_retries == u32::MAX { return None; }
        if head.is_super() {
            if head.start.after(start) || !head.end.after(start) { return None; }
            let (seg_start, seg_end) = head.seg_bounds_at(start);
            return (start == seg_start && !end.after(seg_end))
                .then(|| RetryUndo { start, end, prior: head.slice_super(seg_start, seg_end, 1) });
        }
        if head.start != start { return None; }
        let mut covered = start;
        for r in self.intervals.range(first, last) {
            if r.is_super()
                || r.start != covered
                || (r.original_wire_start, r.original_wire_end) != (head.original_wire_start, head.original_wire_end)
                || (r.transmission_start, r.transmission_end, r.sent) != (head.transmission_start, head.transmission_end, head.sent)
                || r.retransmitted != head.retransmitted
                || r.successful_retries != head.successful_retries
                || r.sacked || !r.needs_retransmit
                || r.meta_flags & !(META_ORIGINALLY_IN_WINDOW | META_PTB_MASK)
                    != head.meta_flags & !(META_ORIGINALLY_IN_WINDOW | META_PTB_MASK)
                || r.stats_flag(SYN_PAYLOAD) != head.stats_flag(SYN_PAYLOAD)
            {
                return None;
            }
            covered = if r.end.after(end) { end } else { r.end };
        }
        (covered == end).then_some(RetryUndo { start, end, prior: head })
    }

    pub(crate) fn cancel_retry(&mut self, selection: DepartureSelection, undo: RetryUndo) -> bool {
        self.settle();
        let (first, last) = self.overlapping(undo.start, undo.end);
        if self.departure.selection() != Some(selection)
            || !self.valid() || !selection.retransmit
            || (selection.start, selection.end) != (undo.start, undo.end)
            || self.intervals.range(first, last).any(Interval::departure_committed)
        {
            return false;
        }
        let (wf, wl) = self.overlapping(undo.prior.original_wire_start, undo.prior.original_wire_end);
        let (a, b) = (first.min(wf), last.max(wl));
        if a < b {
            self.edit(a, b, |s| {
                for r in s.intervals.range_mut(a, b) {
                    if !r.is_super() && (r.original_wire_start, r.original_wire_end) == (undo.prior.original_wire_start, undo.prior.original_wire_end) {
                        r.set_original_retransmitted(undo.prior.original_retransmitted());
                    }
                    if !undo.start.after(r.start) && !r.end.after(undo.end) {
                        (r.transmission_start, r.transmission_end, r.sent) = (undo.prior.transmission_start, undo.prior.transmission_end, undo.prior.sent);
                        r.retransmitted = undo.prior.retransmitted;
                        r.successful_retries = undo.prior.successful_retries;
                        (r.needs_retransmit, r.sacked) = (undo.prior.needs_retransmit, undo.prior.sacked);
                        r.set_timestamp_eligible(undo.prior.timestamp_eligible());
                        r.set_departure_committed(undo.prior.departure_committed());
                        r.set_loss_response_pending(undo.prior.loss_response_pending());
                        r.set_stats_flag(SYN_PAYLOAD, undo.prior.stats_flag(SYN_PAYLOAD));
                    }
                }
            });
            let (s, e) = (self.intervals[a].start, self.intervals[b - 1].end);
            self.mark_dirty(s, e);
        }
        self.departure.clear();
        self.verify();
        true
    }

    // Capture only when this output actually called transmit, not for pure ACKs.
    // The caller binds the token to its connection generation and freezes input
    // and timeout processing until the reserved output has been resolved.
    pub(crate) fn departure_selection(&self) -> Option<DepartureSelection> {
        self.departure.selection().filter(|_| self.valid())
    }

    // Shared read-only preflight lets the endpoint reject invalid departures
    // before advancing its clock. Commit uses the same edge/coverage checks.
    pub(crate) fn validate_departure(
        &self,
        selection: DepartureSelection,
        start: Seq,
        end: Seq,
        now: u64,
    ) -> bool {
        if !self.valid()
            || self.departure.selection() != Some(selection)
            || !end.after(start)
            || start.distance_from(selection.start) >= selection.end.distance_from(selection.start)
            || end.distance_from(selection.start) > selection.end.distance_from(selection.start)
            || now < selection.selected
        {
            return false;
        }
        let matches = |r: &Interval| {
            !r.departure_committed()
                && r.sent == selection.selected
                && r.transmission_start == selection.start
                && r.transmission_end == selection.end
                && r.retransmitted == selection.retransmit
        };
        if let Some(tail) = self.intervals.last()
            && (tail.start, tail.end) == (start, end)
        {
            return matches(tail);
        }
        let mut covered = start;
        let (first, last) = self.overlapping(start, end);
        if last == first + 1 {
            let r = &self.intervals[first];
            return !r.start.after(start) && !end.after(r.end) && matches(r);
        }
        for r in self.intervals.range(first, last) {
            if r.start.after(covered) || !matches(r) {
                return false;
            }
            covered = if r.end.after(end) { end } else { r.end };
        }
        // Splits that find no free entry coalesce instead
        // (commit_validated_departure).
        covered == end
    }

    fn can_commit_as_super_segment(
        &self, selection: DepartureSelection, start: Seq, size: u32, bytes: usize,
    ) -> bool {
        if selection.retransmit || size > u32::from(u16::MAX) {
            return false;
        }
        let segments = bytes.div_ceil(size as usize);
        if segments < 2 || segments > usize::from(u16::MAX) {
            return false;
        }
        let (first, last) = self.overlapping(start, start.wrapping_add(bytes as u32));
        if last != first + 1 {
            return false;
        }
        let r = &self.intervals[first];
        !r.sacked && !r.original_lost && !r.retransmitted && !r.original_retransmitted()
            && !r.delivered && !r.needs_retransmit && r.stats_flags == 0 && r.ptb() == Ptb::None
            && (first == 0 || start.after(r.start) || self.intervals[first - 1].stats_flag(DELIVERY_END) || self.intervals[first - 1].end == start)
    }

    pub(crate) fn validate_departure_group(
        &self, selection: DepartureSelection, start: Seq, size: u32, bytes: usize, now: u64,
    ) -> bool {
        if size == 0 || bytes == 0 || bytes >= 1 << 31 {
            return false;
        }
        let end = start.wrapping_add(bytes as u32);
        if !self.validate_departure(selection, start, end, now) {
            return false;
        }
        let segments = bytes.div_ceil(size as usize);
        let needed = if self.can_commit_as_super_segment(selection, start, size, bytes) {
            usize::from(self.inside(start).is_some()) + usize::from(self.inside(end).is_some()) + (segments - 1)
        } else {
            (0..=segments)
                .filter(|&i| self.inside(start.wrapping_add((i * size as usize).min(bytes) as u32)).is_some())
                .count()
        };
        needed <= self.capacity.saturating_sub(self.len())
    }

    pub(crate) fn commit_departure(
        &mut self, selection: DepartureSelection, start: Seq, end: Seq, now: u64,
    ) -> bool {
        self.validate_departure(selection, start, end, now) && {
            self.commit_validated_departure(selection, start, end, now);
            true
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_tail_original(
        &mut self, index: usize, selection: DepartureSelection,
        start: Seq, end: Seq, gso_segs: u16, gso_size: u16, now: u64, tcp_hdr_len: u8, extend: bool,
    ) {
        let prev_from = index
            .checked_sub(1)
            .map(|i| &self.intervals[i])
            .filter(|r| r.end == start)
            .map_or(start, Interval::last_seg_start);
        let tail = &mut self.intervals[index];
        Self::depart(tail, selection, start, end, now, tcp_hdr_len);
        if gso_segs > 1 {
            tail.gso_segs = gso_segs;
            tail.gso_size = gso_size;
            self.super_extra += u32::from(gso_segs - 1);
            self.tally.packets.unacked += u32::from(gso_segs) - 1;
        }
        if extend {
            self.intervals.originals = index + 1;
        }
        self.tally.units.unacked += u32::from(gso_segs);
        self.mark_dirty(prev_from, end);
        self.verify();
    }

    fn close_previous_unit(&mut self, first: usize, start: Seq) -> Option<usize> {
        let prev = first.checked_sub(1).filter(|&i| self.intervals[i].end == start);
        if let Some(p) = prev && !self.intervals[p].stats_flag(DELIVERY_END) {
            self.intervals[p].set_stats_flag(DELIVERY_END, true);
        }
        prev
    }

    fn mark_commit_dirty(&mut self, previous: Option<usize>, first: usize, last: usize, end: Seq) {
        let dirty_start = previous.map_or(self.intervals[first].start, |p| self.intervals[p].last_seg_start());
        let dirty_end = self.intervals.range(last, self.intervals.len()).next().map_or(end, Interval::first_seg_end);
        self.mark_dirty(dirty_start, dirty_end);
    }

    pub(crate) fn commit_new_packet(&mut self, selection: DepartureSelection) -> bool {
        let DepartureSelection { start, end, selected: now, .. } = selection;
        debug_assert!(self.validate_departure(selection, start, end, now) && !selection.retransmit);
        let Some(index) = self.intervals.len().checked_sub(1) else {
            return false;
        };
        let prior = index.checked_sub(1).map(|i| &self.intervals[i]);
        if self.intervals.originals == index && prior.is_none_or(|r| r.end == start && r.sent <= now) {
            self.commit_tail_original(index, selection, start, end, 1, 0, now, 0, true);
            true
        } else {
            self.commit_validated_departure_with_hdr(selection, start, end, now, 0)
        }
    }

    pub(crate) fn commit_validated_departure(
        &mut self, selection: DepartureSelection, start: Seq, end: Seq, now: u64,
    ) -> bool {
        self.commit_validated_departure_with_hdr(selection, start, end, now, 0)
    }

    pub(crate) fn commit_validated_departure_with_hdr(
        &mut self, selection: DepartureSelection, start: Seq, end: Seq, now: u64, tcp_hdr_len: u8,
    ) -> bool {
        debug_assert!(self.validate_departure(selection, start, end, now));
        if !selection.retransmit
            && let Some(tail) = self.intervals.last()
            && (tail.start, tail.end) == (start, end)
            && (tail.original_wire_start, tail.original_wire_end) == (start, end)
            && (tail.transmission_start, tail.transmission_end) == (start, end)
            && !tail.sacked && !tail.original_lost
            && tail.stats_flags & (DIAGNOSTIC_RETRY | DELIVERY_END) == 0
        {
            let index = self.intervals.len() - 1;
            let previous = index.checked_sub(1).map(|i| &self.intervals[i]);
            if previous.is_none_or(|r| r.stats_flag(DELIVERY_END)) {
                let extend = self.intervals.originals == index
                    && (selection.start, selection.end) == (start, end)
                    && previous.is_none_or(|r| r.end == start && r.sent <= now)
                    && !tail.delivered && !tail.retransmitted && !tail.original_retransmitted()
                    && !tail.needs_retransmit && tail.stats_flags == 0 && tail.ptb() == Ptb::None;
                self.commit_tail_original(index, selection, start, end, 1, 0, now, tcp_hdr_len, extend);
                return true;
            }
        }
        let at = selection.at as usize;
        let i = if at < self.intervals.len() && self.intervals[at].start == start {
            at
        } else {
            self.locate(start)
        };
        let (first, last) = if i < self.intervals.len()
            && self.intervals[i].start == start
            && self.intervals[i].end == end
        {
            (i, i + 1)
        } else {
            for edge in [start, end] {
                if self.len() + SPARE < self.capacity {
                    self.split(edge);
                }
            }
            self.overlapping(start, end)
        };
        let previous = first.checked_sub(1).filter(|&i| self.intervals[i].end == start);
        let from = previous.unwrap_or(first);
        let r = &self.intervals[first];
        if last == first + 1
            && r.start == start && r.end == end
            && (selection.retransmit || (r.original_wire_start, r.original_wire_end) == (start, end))
            && (first == 0 || self.intervals[first - 1].stats_flag(DELIVERY_END))
            && (r.stats_flag(DELIVERY_END) || last == self.intervals.len())
        {
            let unit = |r: &Interval| {
                let mut counts = Counts::default();
                if r.stats_flag(DELIVERY_END) { Run::EMPTY.unit(r).add_to(&mut counts); }
                counts
            };
            let unit_before = unit(r);
            let r = &mut self.intervals[first];
            Self::depart(r, selection, start, end, now, tcp_hdr_len);
            self.tally.units.apply(unit_before, unit(r));
        } else {
            self.retally(from, last, |s| {
                s.close_previous_unit(first, start);
                for r in s.intervals.range_mut(first, last) {
                    if !r.end.after(end) {
                        let from = if start.after(r.start) { r.start } else { start };
                        Self::depart(r, selection, from, end, now, tcp_hdr_len);
                    }
                }
            });
        }
        if !selection.retransmit && last == first + 1 && self.can_extend_originals(first) {
            self.intervals.originals = first + 1;
        }
        self.mark_commit_dirty(previous, first, last, end);
        self.verify();
        false
    }

    fn can_extend_originals(&self, index: usize) -> bool {
        if self.intervals.originals != index {
            return false;
        }
        let r = &self.intervals[index];
        (r.start, r.end) == (r.original_wire_start, r.original_wire_end)
            && (r.start, r.end) == (r.transmission_start, r.transmission_end)
            && r.departure_committed() && !r.retransmitted && !r.original_retransmitted()
            && !r.delivered && !r.sacked && !r.original_lost && !r.needs_retransmit
            && r.stats_flags == DELIVERY_END
            && (index == 0 || {
                let prev = &self.intervals[index - 1];
                prev.end == r.start && prev.sent <= r.sent
            })
    }

    fn depart(
        r: &mut Interval, selection: DepartureSelection, start: Seq, end: Seq, now: u64,
        tcp_hdr_len: u8,
    ) {
        r.set_stats_flag(DELIVERY_END, r.end == end);
        if selection.retransmit { r.set_stats_flag(SYN_PAYLOAD, false); }
        r.set_stats_flag(DIAGNOSTIC_RETRY, selection.retransmit);
        r.set_stats_flag(DIAGNOSTIC_LOST, false);
        if !r.stats_flag(PACKET_DELIVERED) { r.set_stats_flag(PACKET_INCLUDES_FIN, false); }
        r.sent = now;
        r.set_timestamp_eligible(r.timestamp_eligible() && now == selection.selected);
        (r.transmission_start, r.transmission_end) = (start, end);
        r.set_departure_committed(true);
        if !selection.retransmit {
            (r.original_wire_start, r.original_wire_end, r.original_sent) = (start, end, now);
            if tcp_hdr_len != 0 {
                r.original_tcp_hdr_len = tcp_hdr_len;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn commit_validated_group(
        &mut self, selection: DepartureSelection, start: Seq, size: u32, bytes: usize, now: u64,
    ) {
        self.commit_validated_group_with_hdr(selection, start, size, bytes, now, 0);
    }

    pub(crate) fn commit_validated_group_with_hdr(
        &mut self, selection: DepartureSelection, start: Seq, size: u32, bytes: usize, now: u64,
        tcp_hdr_len: u8,
    ) {
        debug_assert!(self.validate_departure_group(selection, start, size, bytes, now));
        let end = start.wrapping_add(bytes as u32);
        if bytes <= size as usize {
            self.commit_validated_departure_with_hdr(selection, start, end, now, tcp_hdr_len);
            return;
        }
        if self.can_commit_as_super_segment(selection, start, size, bytes) {
            self.commit_validated_super_segment(selection, start, end, size as u16, bytes, now, tcp_hdr_len);
            return;
        }
        let edge = |k: usize| start.wrapping_add((k * size as usize).min(bytes) as u32);
        let (mut first, last) = self.overlapping(start, end);
        let from = first.checked_sub(1).filter(|&i| self.intervals[i].end == start).unwrap_or(first);
        let hull = self.hull(from, last);
        let before = self.contribution(hull);
        let len = self.intervals.len();
        if start.after(self.intervals[first].start) {
            self.divide(first, start);
            first += 1;
        }
        let mut previous = self.close_previous_unit(first, start);
        let mut i = first;
        for k in 0..bytes.div_ceil(size as usize) {
            let (a, b) = (edge(k), edge(k + 1));
            let dirty_start = self.intervals[previous.unwrap_or(i)].start;
            while i < self.intervals.len() && !self.intervals[i].end.after(b) {
                Self::depart(&mut self.intervals[i], selection, a, b, now, tcp_hdr_len);
                i += 1;
            }
            if i < self.intervals.len() && b.after(self.intervals[i].start) {
                self.divide(i, b);
                Self::depart(&mut self.intervals[i], selection, a, b, now, tcp_hdr_len);
                i += 1;
            }
            let dirty_end = self.intervals.range(i, self.intervals.len()).next().map_or(b, |r| r.end);
            self.mark_dirty(dirty_start, dirty_end);
            previous = Some(i - 1);
        }
        if !selection.retransmit {
            while self.intervals.originals < i && self.can_extend_originals(self.intervals.originals) {
                self.intervals.originals += 1;
            }
        }
        let added = self.intervals.len() - len;
        let after = self.contribution(Hull {
            items: (from, last + added),
            packets: (hull.packets.0, hull.packets.1 + added),
            units: (hull.units.0, hull.units.1 + added),
        });
        self.tally.apply(before, after);
        self.verify();
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_validated_super_segment(
        &mut self, selection: DepartureSelection, start: Seq, end: Seq, gso_size: u16, bytes: usize, now: u64,
        tcp_hdr_len: u8,
    ) {
        let gso_segs = bytes.div_ceil(usize::from(gso_size)) as u16;
        let index = self.locate(start);
        if index + 1 == self.intervals.len()
            && self.intervals[index].start == start
            && self.intervals[index].end == end
        {
            let previous = index.checked_sub(1).map(|i| &self.intervals[i]);
            if previous.is_none_or(|r| r.stats_flag(DELIVERY_END)) {
                let extend = self.intervals.originals == index
                    && previous.is_none_or(|r| r.end == start && r.sent <= now);
                self.commit_tail_original(index, selection, start, end, gso_segs, gso_size, now, tcp_hdr_len, extend);
                return;
            }
        }
        let mut first = index;
        let from = first.checked_sub(1).filter(|&i| self.intervals[i].end == start).unwrap_or(first);
        let hull = self.hull(from, first + 1);
        let before = self.contribution(hull);
        let len_before = self.intervals.len();
        if start.after(self.intervals[first].start) {
            self.divide(first, start);
            first += 1;
        }
        if self.intervals[first].end.after(end) {
            self.divide(first, end);
        }
        let previous = self.close_previous_unit(first, start);
        let r = &mut self.intervals[first];
        Self::depart(r, selection, start, end, now, tcp_hdr_len);
        (r.gso_segs, r.gso_size) = (gso_segs, gso_size);
        self.super_extra += u32::from(gso_segs - 1);
        if self.can_extend_originals(first) {
            self.intervals.originals = first + 1;
        }
        let added = self.intervals.len() - len_before;
        let after = self.contribution(Hull {
            items: (from, index + 1 + added),
            packets: (hull.packets.0, hull.packets.1 + added),
            units: (hull.units.0, hull.units.1 + added),
        });
        self.tally.apply(before, after);
        self.mark_commit_dirty(previous, first, first + 1, end);
        self.verify();
    }

    // Called only after encoding succeeds. Fresh output takes an entry only
    // from Rack::fresh_room, which the write that queued its bytes grew;
    // a retransmission split past the allocated entries keeps the
    // defensive fallback (abandon).
    //= https://www.rfc-editor.org/rfc/rfc8985#section-4
    //= reason=Each transmitted segment gets its own entry, allocated at write and charged in send usage; entries retain every committed original/retransmission timestamp, including the pieces ACK, SACK and retransmission splits make, in caller ticks without microsecond truncation. A SACK split refused at the send-usage bound or past the allocated entries leaves its entry whole, with one transmission time (duvet exception in rfc8985-todos.toml). Physical precision finer than min_RTT/4 is a caller precondition, never measured or runtime-gated; violation leaves protocol timing guarantees unspecified, not Rust UB or memory-safety violations.
    //# For each data segment sent, the sender MUST store its most recent
    //# transmission time with a timestamp whose granularity is finer
    //# than 1/4 of the minimum RTT of the connection.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.1
    //= reason=Original commit stores timestamp and clear pending loss; retransmit changes timestamp, sets retransmitted, clears needs_retransmit. original_lost is historical diagnostic state, not Segment.lost.
    //# Upon transmitting a new segment or retransmitting an old segment,
    //# record the time in Segment.xmit_ts and set Segment.lost to FALSE.
    //# Upon retransmitting a segment, set Segment.retransmitted to TRUE.

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.1
    //# RACK_transmit_new_data(Segment):
    //# Segment.xmit_ts = Now()
    //# Segment.lost = FALSE
    //#
    //# RACK_retransmit_data(Segment):
    //# Segment.retransmitted = TRUE
    //# Segment.xmit_ts = Now()
    //# Segment.lost = FALSE
    pub(crate) fn transmit(&mut self, start: Seq, end: Seq, now: u64, retransmit: bool) {
        self.record_transmission(start, end, now, retransmit, false);
    }

    pub(crate) fn record_transmission(
        &mut self, start: Seq, end: Seq, now: u64, retransmit: bool, originally_in_window: bool,
    ) {
        self.record_transmission_with_hdr(start, end, now, retransmit, originally_in_window, 0);
    }

    pub(crate) fn record_transmission_with_hdr(
        &mut self, start: Seq, end: Seq, now: u64, retransmit: bool, originally_in_window: bool,
        original_tcp_hdr_len: u8,
    ) {
        if retransmit {
            self.record_resend(None, start, end, now, false);
        } else {
            self.record::<false, false>(start, end, now, originally_in_window, original_tcp_hdr_len, 1, 0);
        }
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn record_submitted_original(
        &mut self, start: Seq, end: Seq, now: u64, originally_in_window: bool,
    ) -> bool {
        self.record_submitted_original_inner::<false>(start, end, now, originally_in_window, 0)
    }

    #[inline(always)]
    pub(crate) fn record_submitted_original_with_hdr(
        &mut self, start: Seq, end: Seq, now: u64, originally_in_window: bool,
        original_tcp_hdr_len: u8,
    ) -> bool {
        self.record_submitted_original_inner::<false>(start, end, now, originally_in_window, original_tcp_hdr_len)
    }

    #[inline(always)]
    fn record_submitted_original_inner<const STAGED: bool>(
        &mut self, start: Seq, end: Seq, now: u64, originally_in_window: bool,
        original_tcp_hdr_len: u8,
    ) -> bool {
        if !self.departure.is_single()
            && self.intervals.is_empty()
            && self.fallback.is_none()
            && self.capacity != 0
            && let Some(generation) = self.departure.generation.checked_add(1)
        {
            self.departure = RecordedDeparture {
                generation, start, end, selected: now,
                kind: DepartureKind::Single { originally_in_window, original_tcp_hdr_len, gso_segs: 1, gso_size: 0 },
            };
            self.mark_dirty(start, end);
            if !STAGED { self.verify(); }
            return true;
        }
        self.record::<true, STAGED>(start, end, now, originally_in_window, original_tcp_hdr_len, 1, 0)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn record_submitted_flights_batch<I>(&mut self, items: I)
    where
        I: IntoIterator<Item = (Seq, Seq, u16, u64, bool, u8)>,
    {
        for (start, end, gso_size, now, originally_in_window, tcp_hdr_len) in items {
            if gso_size == 0 || end.distance_from(start) <= u32::from(gso_size) {
                self.record_submitted_original_inner::<true>(start, end, now, originally_in_window, tcp_hdr_len);
            } else {
                self.record_submitted_group_inner::<true>(start, end, u32::from(gso_size), now, originally_in_window, tcp_hdr_len);
            }
        }
        self.verify();
    }

    #[cfg(test)]
    pub(crate) fn record_submitted_group(
        &mut self, start: Seq, end: Seq, gso_size: u32, now: u64, originally_in_window: bool,
    ) -> bool {
        self.record_submitted_group_inner::<false>(start, end, gso_size, now, originally_in_window, 0)
    }

    pub(crate) fn record_submitted_group_with_hdr(
        &mut self, start: Seq, end: Seq, gso_size: u32, now: u64, originally_in_window: bool,
        original_tcp_hdr_len: u8,
    ) -> bool {
        self.record_submitted_group_inner::<false>(start, end, gso_size, now, originally_in_window, original_tcp_hdr_len)
    }

    fn record_submitted_group_inner<const STAGED: bool>(
        &mut self, start: Seq, end: Seq, gso_size: u32, now: u64, originally_in_window: bool,
        original_tcp_hdr_len: u8,
    ) -> bool {
        let bytes = end.distance_from(start);
        if gso_size == 0 || bytes <= gso_size {
            return self.record_submitted_original_inner::<STAGED>(start, end, now, originally_in_window, original_tcp_hdr_len);
        }
        let segs = bytes.div_ceil(gso_size);
        if gso_size > u32::from(u16::MAX) || segs > u32::from(u16::MAX) {
            self.record_transmission_with_hdr(start, end, now, false, originally_in_window, original_tcp_hdr_len);
            if let Some(sel) = self.departure_selection() {
                if self.validate_departure_group(sel, start, gso_size, bytes as usize, now) {
                    self.commit_validated_group_with_hdr(sel, start, gso_size, bytes as usize, now, original_tcp_hdr_len);
                } else {
                    self.abandon(end);
                }
            }
            return false;
        }
        self.record::<true, STAGED>(start, end, now, originally_in_window, original_tcp_hdr_len, segs as u16, gso_size as u16)
    }

    fn expand_supers_in(&mut self, start: Seq, end: Seq, whole_only: bool) {
        let (first, mut last) = self.overlapping(start, end);
        let mut idx = first;
        while idx < last {
            let r = self.intervals[idx];
            if r.is_super() && (!whole_only || !start.after(r.start) && !r.end.after(end)) {
                let added = usize::from(r.gso_segs) - 1;
                self.expand_super(idx);
                last += added;
                idx += added + 1;
            } else {
                idx += 1;
            }
        }
    }

    /// Record the resend of `[start, end)`. `at` is the index of the interval that holds `start`, if the
    /// caller knows it. `count_retry`: it spends a retry of these octets (RFC 7323 §2.4).
    pub(crate) fn record_resend(
        &mut self, at: Option<usize>, start: Seq, end: Seq, now: u64, count_retry: bool,
    ) {
        self.settle();
        if let Some(generation) = self.departure.generation.checked_add(1) {
            self.departure = RecordedDeparture {
                generation, start, end, selected: now,
                kind: DepartureKind::Retransmit { at: u32::MAX },
            };
        } else {
            self.departure.clear();
        }
        if let Some(boundary) = self.fallback {
            self.departure.clear();
            if end.after(boundary) { self.fallback = Some(end); }
            return;
        }
        let len = self.intervals.len();
        let mut first = match at {
            Some(i) if i < len && !self.intervals[i].start.after(start) && self.intervals[i].end.after(start) => i,
            _ => self.locate(start),
        };
        if first < len && start.after(self.intervals[first].start) {
            let Some(next) = self.split_at(first, start) else {
                self.abandon(self.intervals.last().map_or(end, |r| r.end));
                return;
            };
            first = next;
        }
        let mut last = first;
        while last < self.intervals.len() && end.after(self.intervals[last].end) {
            last += 1;
        }
        if last < self.intervals.len() && end.after(self.intervals[last].start) {
            if self.intervals[last].end.after(end) {
                let Some(next) = self.split_at(last, end) else {
                    self.abandon(self.intervals.last().map_or(end, |r| r.end));
                    return;
                };
                last = next;
            } else {
                last += 1;
            }
        }
        let mut idx = first;
        while idx < last {
            let r = self.intervals[idx];
            if r.is_super() {
                let added = usize::from(r.gso_segs) - 1;
                self.expand_super(idx);
                last += added;
                idx += added + 1;
            } else {
                idx += 1;
            }
        }
        if first < last {
            if let DepartureKind::Retransmit { at } = &mut self.departure.kind {
                *at = first as u32;
            }
            let (a, b) = (self.packet_start(first), self.packet_end(last));
            let unsacked = self.edit(a, b, |s| {
                for r in s.intervals.range_mut(a, b) { r.set_original_retransmitted(true); }
                let mut unsacked = false;
                for r in s.intervals.range_mut(first, last) {
                    if !start.after(r.start) && !r.end.after(end) {
                        unsacked |= r.sacked;
                        r.set_stats_flag(SYN_PAYLOAD, false);
                        (r.transmission_start, r.transmission_end, r.sent) = (start, end, now);
                        r.set_timestamp_eligible(true);
                        r.set_departure_committed(false);
                        r.retransmitted = true;
                        r.set_loss_response_pending(true);
                        r.needs_retransmit = false;
                        r.sacked = false;
                        if count_retry {
                            r.successful_retries = r.successful_retries.saturating_add(1);
                        }
                    }
                }
                unsacked
            });
            if unsacked { self.mark_dirty(start, end); }
        }
        self.verify();
    }

    #[allow(clippy::too_many_arguments)]
    fn record<const SUBMITTED: bool, const STAGED: bool>(
        &mut self, start: Seq, end: Seq, now: u64,
        originally_in_window: bool, original_tcp_hdr_len: u8, gso_segs: u16, gso_size: u16,
    ) -> bool {
        self.settle();
        if let Some(generation) = self.departure.generation.checked_add(1) {
            self.departure = RecordedDeparture {
                generation, start, end, selected: now,
                kind: DepartureKind::Original,
            };
        } else {
            self.departure.clear();
        }
        if let Some(boundary) = self.fallback {
            self.departure.clear();
            if end.after(boundary) { self.fallback = Some(end); }
            return true;
        }
        let needed = if matches!(self.departure.kind, DepartureKind::Absent) { 1 } else { usize::from(gso_segs) };
        if self.len() + needed > self.capacity {
            self.abandon(end);
            self.verify();
            return true;
        }
        let previous = if SUBMITTED { self.intervals.last() } else { None };
        let committed = SUBMITTED
            && !matches!(self.departure.kind, DepartureKind::Absent)
            && self.intervals.originals == self.intervals.len()
            && previous.is_none_or(|r| r.end == start && r.sent <= now);
        if committed {
            let Some(previous) = previous else {
                self.departure.kind = DepartureKind::Single { originally_in_window, original_tcp_hdr_len, gso_segs, gso_size };
                self.mark_dirty(start, end);
                if !STAGED { self.verify(); }
                return true;
            };
            let from = previous.last_seg_start();
            let bytes = end.distance_from(start);
            self.tally_original_group(bytes, gso_segs);
            self.intervals.push(Interval::original_group(
                start, end, gso_segs, gso_size, now, originally_in_window, original_tcp_hdr_len, true,
            ));
            self.super_extra += u32::from(gso_segs - 1);
            self.intervals.originals = self.intervals.len();
            self.mark_dirty(from, end);
            #[cfg(debug_assertions)]
            if !STAGED { self.verify_boundary(self.intervals.len() - 1); }
            return true;
        }
        self.push(Interval::original_with_hdr(start, end, now, originally_in_window, original_tcp_hdr_len, false));
        if SUBMITTED && let Some(selection) = self.departure_selection() {
            if gso_segs > 1 {
                let bytes = end.distance_from(start) as usize;
                if self.validate_departure_group(selection, start, u32::from(gso_size), bytes, now) {
                    self.commit_validated_group_with_hdr(selection, start, u32::from(gso_size), bytes, now, original_tcp_hdr_len);
                } else {
                    self.abandon(end);
                }
                return false;
            }
            return self.commit_new_packet(selection);
        }
        self.verify();
        true
    }

    fn tally_original_group(&mut self, bytes: u32, gso_segs: u16) {
        self.tally.pipe += bytes;
        self.tally.packets.unacked += u32::from(gso_segs);
        self.tally.units.unacked += u32::from(gso_segs);
    }

    fn isolate_super_segments_within(&mut self, start: Seq, end: Seq) {
        if !end.after(start) {
            return;
        }
        if let Some(i) = self.inside(start) {
            let r = self.intervals[i];
            if r.is_super() {
                let sz = u32::from(r.gso_size);
                let first_k = start.distance_from(r.start).div_ceil(sz);
                if first_k < u32::from(r.gso_segs) {
                    let edge = r.start.wrapping_add(first_k * sz);
                    if !edge.after(end) { let ok = self.split(edge); debug_assert!(ok); }
                }
            }
        }
        if let Some(i) = self.inside(end) {
            let r = self.intervals[i];
            if r.is_super() {
                let sz = u32::from(r.gso_size);
                let last_k = end.distance_from(r.start) / sz;
                if last_k > 0 {
                    let edge = r.start.wrapping_add(last_k * sz);
                    if !start.after(edge) { let ok = self.split(edge); debug_assert!(ok); }
                }
            }
        }
    }

    pub(crate) fn record_fin_payload(&mut self, start: Seq, end: Seq) -> bool {
        self.settle();
        self.isolate_super_segments_within(start, end);
        let (mut all_credited, mut fin_credited) = (true, false);
        let (first, last) = self.overlapping(start, end);
        for r in self.intervals.range_mut(first, last) {
            if !start.after(r.start) && !r.end.after(end) {
                all_credited &= r.stats_flag(PACKET_DELIVERED);
                fin_credited |= r.stats_flag(PACKET_DELIVERED) && r.stats_flag(PACKET_INCLUDES_FIN);
                if !r.stats_flag(PACKET_DELIVERED) { r.set_stats_flag(PACKET_INCLUDES_FIN, true); }
            }
        }
        self.mark_dirty(start, end);
        all_credited && !fin_credited
    }

    fn acknowledge_units(&mut self, ack: Seq, scoreboard: Option<&Scoreboard>, ranges: &[(usize, usize)]) {
        let mut done = 0;
        for &(a, b) in ranges {
            if a >= b { continue; }
            let (a, b) = (self.unit_start(a).max(done), self.unit_end(b));
            let mut start = a;
            for end in a..b {
                if self.intervals[end].stats_flag(DELIVERY_END) {
                    self.acknowledge_unit(ack, scoreboard, start, end);
                    start = end + 1;
                }
            }
            done = done.max(b);
        }
    }

    fn acknowledge_unit(&mut self, ack: Seq, scoreboard: Option<&Scoreboard>, start: usize, end: usize) {
        let complete = self.intervals.range(start, end + 1).all(|r| {
            r.departure_committed()
                && (!r.end.after(ack)
                    || scoreboard.is_some_and(|s| s.unsacked_bytes(if r.start.after(ack) { r.start } else { ack }, r.end) == 0))
        });
        if !complete {
            return;
        }
        let newly_delivered = self.intervals.range(start, end + 1)
            .any(|r| !r.stats_flag(PACKET_DELIVERED) && !r.stats_flag(SYN_PAYLOAD));
        let includes_fin = self.intervals.range(start, end + 1).any(|r| r.stats_flag(PACKET_INCLUDES_FIN));
        if newly_delivered && self.delivered_segments_valid {
            let units = if start == end { u64::from(self.intervals[start].gso_segs) } else { 1 };
            self.delivered_segments = self.delivered_segments.saturating_add(units);
        }
        for r in self.intervals.range_mut(start, end + 1) {
            r.set_stats_flag(PACKET_DELIVERED, true);
            if includes_fin && newly_delivered { r.set_stats_flag(PACKET_INCLUDES_FIN, true); }
        }
    }

    pub(crate) fn record_syn_payload(&mut self, start: Seq, end: Seq) {
        self.settle();
        self.isolate_super_segments_within(start, end);
        self.expand_supers_in(start, end, true);
        let (first, last) = self.overlapping(start, end);
        for r in self.intervals.range_mut(first, last) {
            if !start.after(r.start) && !r.end.after(end) {
                r.set_stats_flag(SYN_PAYLOAD, true);
            }
        }
        self.mark_dirty(start, end);
    }

    // Scoreboard is authoritative. Split at its byte edges, never scan send-buffer bytes.
    // Return newly delivered bytes, counting SACK-to-cumulative transitions only once.
    #[allow(clippy::too_many_arguments)]
    //= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
    //= reason=DSACK grows the multiplier at most once per cumulative flight boundary.
    //# The RACK reordering window SHOULD adaptively increase (using the
    //# algorithm in "Step 4: Update RACK reordering window" below) if
    //# the sender receives a Duplicate Selective Acknowledgment (DSACK)
    //# option [RFC2883].
    //= https://www.rfc-editor.org/rfc/rfc8985#section-4
    //= reason=DSACK adaptation is implemented even though optional in section 4.
    //# RACK DSACK-based reordering window adaptation is RECOMMENDED but
    //# is not required.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-5.1
    //= reason=Full transmission coverage is required for latest timestamp/RTT qualification; byte delivery accounting is separately one-shot.
    //# Denotes the time when the full sequence range of RACK.segment was
    //# selectively or cumulatively acknowledged.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Scoreboard byte coverage marks delivered/SACKed intervals, cumulative transitions do not double count delivery.
    //# Given the information provided in an ACK, each segment
    //# cumulatively ACKed or SACKed is marked as delivered in the
    //# scoreboard.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Ambiguous original pieces cannot qualify; retransmitted range requires full coverage, RTT >= minimum and matching normalized local-tick TSecr when timestamps negotiated, except a SACKed tail loss probe, whose ACK echoes an older segment and so indicates nothing. Equality check is stricter than merely rejecting old echoes.
    //# To avoid spurious inferences, ignore a segment as invalid if any of
    //# its sequence range has been retransmitted before and if either of two
    //# conditions is true:
    //#
    //# 1.  The Timestamp Echo Reply field (TSecr) of the ACK's timestamp
    //# option [RFC7323], if available, indicates the ACK was not
    //# acknowledging the last retransmission of the segment.
    //#
    //# 2.  The segment was last retransmitted less than RACK.min_rtt ago.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Chooses most recently sent eligible full transmission for current ACK RTT; latest reference advances only by timestamp and serial end-sequence tie break.
    //# Among all the segments newly ACKed or SACKed by this ACK that pass
    //# the checks above, update the RACK.rtt to be the RTT sample calculated
    //# using this ACK.  Furthermore, record the most recent Segment.xmit_ts
    //# in RACK.xmit_ts if it is ahead of RACK.xmit_ts.  If Segment.xmit_ts
    //# equals RACK.xmit_ts (e.g., due to clock granularity limits), then
    //# compare Segment.end_seq and RACK.end_seq to break the tie when
    //# deciding whether to update the RACK.segment's associated state.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Original non-retransmitted intervals acknowledged below fack set reordering_seen; retransmitted originals are excluded.
    //# If a never-retransmitted segment
    //# that's below RACK.fack is (selectively or cumulatively) acknowledged,
    //# it has been delivered out of order.  The sender sets
    //# RACK.reordering_seen to TRUE if such a segment is identified.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Cumulative ACK covers round boundary before a new DSACK can grow multiplier and reset 16-recovery persistence.
    //# If RACK.dsack_round is not None AND
    //# SND.UNA >= RACK.dsack_round:
    //# RACK.dsack_round = None
    //# /* Grow the reordering window per round that sees DSACK.
    //# Reset the window after 16 DSACK-free recoveries */
    //# If RACK.dsack_round is None AND
    //# any DSACK option is present on latest received ACK:
    //# RACK.dsack_round = SND.NXT
    //# RACK.reo_wnd_mult += 1
    //# RACK.reo_wnd_persist = 16
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=RACK may advance its loss-detection RTT on retransmission; ack_sample supplied to ordinary RTO estimator is restricted to non-retransmitted, complete, unambiguous original intervals.
    //# TCP MUST use Karn's algorithm [KP87] for taking RTT samples.
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=RACK may advance its loss-detection RTT on retransmission; ack_sample supplied to ordinary RTO estimator is restricted to non-retransmitted, complete, unambiguous original intervals.
    //# That is, RTT samples MUST NOT be made using segments that were retransmitted (and thus
    //# for which it is ambiguous whether the reply was for the first instance of the packet
    //# or a later instance).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Partial evidence only; TODO remains. RACK may advance its loss-detection RTT on retransmission; ack_sample supplied to ordinary RTO estimator is restricted to non-retransmitted, complete, unambiguous original intervals.
    //# A TCP implementation MUST take at least one RTT measurement per RTT (unless that is
    //# not possible per Karn's algorithm).
    //= https://www.rfc-editor.org/rfc/rfc6298#section-3
    //= reason=Partial evidence only; TODO remains. RACK may advance its loss-detection RTT on retransmission; ack_sample supplied to ordinary RTO estimator is restricted to non-retransmitted, complete, unambiguous original intervals.
    //# However, when using the timestamp option, each ACK can be used as an RTT sample. RFC
    //# 1323 [JBB92] suggests that TCP connections utilizing large congestion windows should
    //# take many RTT samples per window of data to avoid aliasing effects in the estimated
    //# RTT.
    /// `probe`: the range of a tail loss probe that resent old data, until its fate is known.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn acknowledge_within(
        &mut self, ack: Seq, high: Seq, scoreboard: &mut Scoreboard, now: u64,
        echo: Option<u32>, timestamps: Option<TimestampGranularity>, mss: u32, dsack: bool, bound: SplitBound,
        probe: Option<(Seq, Seq)>,
    ) -> u32 {
        self.settle();
        if scoreboard.is_empty() && self.valid() {
            let count = if self.ledger_covered_by(ack) { self.intervals.len() } else { self.locate(ack) };
            if count == self.intervals.len() || !ack.after(self.intervals[count].start) {
                return self.acknowledge_in_order(InOrderAck::Prefix(count), ack, high, scoreboard, now, echo, timestamps, mss, dsack);
            }
            if count < self.intervals.originals && self.intervals[count].is_super() {
                let (first, r) = (self.intervals[0].start, &self.intervals[count]);
                if self.fack_at_or_below(first, ack)
                    && let Some((trim_segs, _)) = Self::super_trim_at(r.start, r.end, r.gso_segs, r.gso_size, ack)
                {
                    return self.acknowledge_in_order(InOrderAck::PrefixTrim { count, trim_segs }, ack, high, scoreboard, now, echo, timestamps, mss, dsack);
                }
            }
        }
        (self.ack_sample, self.reo_grew) = (None, false);
        let fresh = scoreboard.take_fresh();
        let scoreboard = &*scoreboard;
        let (mut spans, mut count, mut fresh_from) = ([(Seq(0), Seq(0)); SPANS], 0, 0);
        let everything = self.rescan || fresh.is_none();
        if let Some(base) = self.intervals.first().map(|r| r.start) {
            if everything {
                spans[0] = (base, self.intervals.last().unwrap().end);
                count = 1;
            } else {
                spans[0] = (base, ack);
                count = 1;
                for &span in &self.dirty[..self.dirty_len] { spans[count] = span; count += 1; }
                fresh_from = count;
                let (fresh, len) = fresh.unwrap();
                for &span in &fresh[..len] { spans[count] = span; count += 1; }
            }
        }
        (self.dirty_len, self.rescan) = (0, false);
        if self.fallback.is_some() {
            self.trim_cumulative(ack);
            return 0;
        }
        if !self.split(ack) {
            let (ranges, len) = self.index_ranges(&spans[..count]);
            self.acknowledge_units(ack, Some(scoreboard), &ranges[..len]);
            self.abandon(high);
            return 0;
        }
        let advice = scoreboard.ranges();
        let (mut first, mut last) = (0, advice.len());
        if !everything && let Some(&(base, _)) = advice.first() {
            let offset = |seq: Seq| Some(seq.distance_from(base)).filter(|&d| d < 1 << 31).unwrap_or(0);
            let fresh = &spans[fresh_from..count];
            if fresh.is_empty() {
                last = 0;
            } else {
                let low = fresh.iter().map(|&(l, _)| offset(l)).min().unwrap();
                let high = fresh.iter().map(|&(_, r)| offset(r)).max().unwrap();
                first = advice.partition_point(|&(_, right)| offset(right) < low);
                last = advice.partition_point(|&(left, _)| offset(left) <= high);
            }
        }
        for &(left, right) in &advice[first..last.max(first)] {
            self.sack_split(left, ack, bound);
            self.sack_split(right, ack, bound);
        }
        let mut walk = AckWalk { delivered: 0, newest: None, prior_fack: self.fack, sack_reordered: false, cumulative_reordered: false };
        let input = AckInput { ack, scoreboard, now, echo, timestamps, mss, probe };
        let (ranges, len) = self.index_ranges(&spans[..count]);
        self.acknowledge_units(ack, Some(scoreboard), &ranges[..len]);
        for &(a, b) in &ranges[..len] {
            let mut i = a;
            while i < b {
                if !self.newly_covered(i, &input) { i += 1; continue; }
                let mut j = i + 1;
                while j < b && self.newly_covered(j, &input) { j += 1; }
                self.edit(i, j, |s| for k in i..j { s.deliver::<false>(k, &input, &mut walk); });
                i = j;
            }
        }
        #[cfg(debug_assertions)]
        for i in 0..self.intervals.len() { debug_assert!(!self.newly_covered(i, &input)); }
        let acked = self.locate(ack);
        self.finish_ack::<false>(walk, acked, ack, high, now, dsack)
    }

    fn ledger_covered_by(&self, ack: Seq) -> bool {
        self.intervals
            .last()
            .map_or_else(|| self.valid(), |r| !r.end.after(ack))
    }

    // A drained flight has no remaining loss candidates. For a partial
    // ACK the unretired packets must all be intact originals transmitted
    // at or after everything that can advance RACK's delivery frontier.
    #[inline(always)]
    pub(crate) fn in_order_ack(
        &self,
        low: Seq,
        ack: Seq,
        high: Seq,
        advancing: bool,
        carries_data: bool,
    ) -> Option<InOrderAck> {
        if ack == high {
            if !advancing {
                return (ack == low && self.empty_valid()).then_some(InOrderAck::Prefix(0));
            }
            if matches!(self.departure.kind, DepartureKind::Single { .. }) {
                return (!self.departure.end.after(ack)).then_some(InOrderAck::Single);
            }
            return self
                .ledger_covered_by(ack)
                .then_some(InOrderAck::Prefix(self.intervals.len()));
        }
        if advancing || ack == low && carries_data {
            self.in_order_prefix(low, ack, high)
        } else {
            None
        }
    }

    fn fack_at_or_below(&self, low: Seq, end: Seq) -> bool {
        self.fack.is_none_or(|fack| low == fack || low.after(fack) && end.after(fack))
    }

    fn latest_before_or_at(&self, sent: u64, first_end: Seq, tail_end: Seq) -> bool {
        self.latest.is_none_or(|(ls, edge)| {
            ls < sent || ls == sent && first_end.at_or_after(edge) && tail_end.at_or_after(edge)
        })
    }

    fn super_trim_at(
        start: Seq, end: Seq, gso_segs: u16, gso_size: u16, ack: Seq,
    ) -> Option<(u16, Seq)> {
        let (offset, size) = (ack.distance_from(start), u32::from(gso_size));
        if offset % size != 0 {
            return None;
        }
        let trim_segs = (offset / size) as u16;
        let next_first_end = if gso_segs - trim_segs == 1 { end } else { ack.wrapping_add(size) };
        Some((trim_segs, next_first_end))
    }

    #[inline(never)]
    fn in_order_prefix(&self, low: Seq, ack: Seq, high: Seq) -> Option<InOrderAck> {
        if let Some(s) = self.single() {
            if s.start != low || s.end != high {
                return None;
            }
            if ack == low {
                return self
                    .latest_before_or_at(s.sent, s.first_seg_end(), s.end)
                    .then_some(InOrderAck::Prefix(0));
            }
            if s.is_super() && ack.after(low) && s.end.after(ack) && self.fack_at_or_below(s.start, ack)
                && let Some((trim_segs, next_end)) = Self::super_trim_at(s.start, s.end, s.gso_segs, s.gso_size, ack)
                && self.latest_before_or_at(s.sent, next_end, s.end)
            {
                return Some(InOrderAck::SinglePartial { trim_segs });
            }
            return None;
        }
        let len = self.intervals.len();
        if len == 0 || self.intervals.originals != len || self.intervals[0].start != low {
            return None;
        }
        let tail = &self.intervals[len - 1];
        if tail.end != high {
            return None;
        }
        let count = if ack == low { 0 } else { self.locate(ack) };
        let next = (count < len).then(|| &self.intervals[count])?;
        if next.start == ack {
            return self
                .latest_before_or_at(next.sent, next.first_seg_end(), tail.end)
                .then_some(InOrderAck::Prefix(count));
        }
        if next.is_super() && ack.after(next.start) && self.fack_at_or_below(low, ack)
            && let Some((trim_segs, next_end)) = Self::super_trim_at(next.start, next.end, next.gso_segs, next.gso_size, ack)
            && self.latest_before_or_at(next.sent, next_end, tail.end)
        {
            return Some(InOrderAck::PrefixTrim { count, trim_segs });
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub(crate) fn acknowledge_in_order(
        &mut self, admitted: InOrderAck, ack: Seq, high: Seq, scoreboard: &mut Scoreboard,
        now: u64, echo: Option<u32>, timestamps: Option<TimestampGranularity>, mss: u32, dsack: bool,
    ) -> u32 {
        debug_assert!(admitted.count() <= self.physical_len());
        if matches!(admitted, InOrderAck::Single)
            && let DepartureKind::Single { gso_segs, .. } = self.departure.kind
            && self.fack_at_or_below(self.departure.start, self.departure.end)
        {
            let (start, end, sent) = (self.departure.start, self.departure.end, self.departure.selected);
            debug_assert!(!end.after(ack));
            self.begin_in_order_ack(scoreboard);
            self.departure.kind = DepartureKind::Original;
            self.fack = Some(end);
            if self.delivered_segments_valid {
                self.delivered_segments = self.delivered_segments.saturating_add(u64::from(gso_segs));
            }
            if sent >= self.sample_floor {
                self.record_delivery(sent, end, now.saturating_sub(sent), now, false);
            }
            self.finish_dsack_round(ack, high, dsack);
            self.verify();
            return end.distance_from(start);
        }
        self.acknowledge_in_order_other(admitted, ack, high, scoreboard, now, echo, timestamps, mss, dsack)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn acknowledge_in_order_other(
        &mut self, admitted: InOrderAck, ack: Seq, high: Seq, scoreboard: &mut Scoreboard,
        now: u64, echo: Option<u32>, timestamps: Option<TimestampGranularity>, mss: u32, dsack: bool,
    ) -> u32 {
        match admitted {
            InOrderAck::SinglePartial { trim_segs } => {
                self.settle_single();
                self.acknowledge_in_order_trim(0, trim_segs, ack, high, scoreboard, now, dsack)
            }
            InOrderAck::PrefixTrim { count, trim_segs } => {
                self.acknowledge_in_order_trim(count, trim_segs, ack, high, scoreboard, now, dsack)
            }
            _ => self.acknowledge_in_order_ledger(admitted.count(), ack, high, scoreboard, now, echo, timestamps, mss, dsack),
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn acknowledge_in_order_trim(
        &mut self, count: usize, trim_segs: u16, ack: Seq, high: Seq,
        scoreboard: &mut Scoreboard, now: u64, dsack: bool,
    ) -> u32 {
        self.begin_in_order_ack(scoreboard);
        debug_assert!(count < self.intervals.originals);
        let (first, head) = (self.intervals[0].start, self.intervals[count]);
        debug_assert!(head.is_super() && trim_segs > 0 && trim_segs < head.gso_segs);
        let delivered = ack.distance_from(first);
        let total_segs: u64 = u64::from(trim_segs)
            + self.intervals.range(0, count).map(|r| u64::from(r.gso_segs)).sum::<u64>();
        self.fack = Some(ack);
        if self.delivered_segments_valid {
            self.delivered_segments = self.delivered_segments.saturating_add(total_segs);
        }
        if head.sent >= self.sample_floor {
            self.record_delivery(head.sent, ack, now.saturating_sub(head.sent), now, false);
        }
        self.remove_prefix(count);
        self.trim_super_head_aligned(head, ack, trim_segs);
        self.finish_dsack_round(ack, high, dsack);
        self.verify();
        delivered
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn acknowledge_in_order_ledger(
        &mut self, count: usize, ack: Seq, high: Seq, scoreboard: &mut Scoreboard,
        now: u64, echo: Option<u32>, timestamps: Option<TimestampGranularity>, mss: u32, dsack: bool,
    ) -> u32 {
        self.begin_in_order_ack(scoreboard);
        if count == 0 {
            self.finish_dsack_round(ack, high, dsack);
            self.verify();
            return 0;
        }
        self.settle();
        self.acknowledge_prefix(count, ack, high, scoreboard, now, echo, timestamps, mss, dsack)
    }

    fn begin_in_order_ack(&mut self, scoreboard: &mut Scoreboard) {
        debug_assert!(scoreboard.is_empty());
        scoreboard.discard_fresh();
        (self.ack_sample, self.reo_grew, self.dirty_len, self.rescan) = (None, false, 0, false);
    }

    pub(crate) fn acknowledge_unchanged(&mut self, ack: Seq, scoreboard: &mut Scoreboard) {
        self.begin_in_order_ack(scoreboard);
        self.finish_dsack_round(ack, ack, false);
        self.verify();
    }

    #[allow(clippy::too_many_arguments)]
    fn acknowledge_prefix(
        &mut self, count: usize, ack: Seq, high: Seq, scoreboard: &mut Scoreboard,
        now: u64, echo: Option<u32>, timestamps: Option<TimestampGranularity>, mss: u32, dsack: bool,
    ) -> u32 {
        if count <= self.intervals.originals {
            let (first, tail) = (self.intervals[0].start, &self.intervals[count - 1]);
            if self.fack_at_or_below(first, tail.end) {
                let (delivered, tail_sent, tail_end) = (tail.end.distance_from(first), tail.sent, tail.end);
                let total_segs: u64 = self.intervals.range(0, count).map(|r| u64::from(r.gso_segs)).sum();
                self.fack = Some(tail_end);
                if self.delivered_segments_valid {
                    self.delivered_segments = self.delivered_segments.saturating_add(total_segs);
                }
                if tail_sent >= self.sample_floor {
                    self.record_delivery(tail_sent, tail_end, now.saturating_sub(tail_sent), now, false);
                }
                self.retire_delivered::<true>(count, ack, high, dsack);
                return delivered;
            }
        }
        let input = AckInput { ack, scoreboard, now, echo, timestamps, mss, probe: None };
        let mut walk = AckWalk { delivered: 0, newest: None, prior_fack: self.fack, sack_reordered: false, cumulative_reordered: false };
        let (mut committed, mut newly) = (true, false);
        for i in 0..count {
            let r = &self.intervals[i];
            let sacked = r.sacked;
            committed &= r.departure_committed();
            newly |= !r.stats_flag(PACKET_DELIVERED) && !r.stats_flag(SYN_PAYLOAD);
            if r.stats_flag(DELIVERY_END) {
                if committed && newly && self.delivered_segments_valid {
                    self.delivered_segments = self.delivered_segments.saturating_add(u64::from(r.gso_segs));
                }
                (committed, newly) = (true, false);
            }
            if !sacked { self.deliver::<true>(i, &input, &mut walk); }
        }
        self.finish_ack::<true>(walk, count, ack, high, now, dsack)
    }

    fn finish_ack<const PREFIX_ONLY: bool>(
        &mut self, walk: AckWalk, acked: usize, ack: Seq, high: Seq, now: u64, dsack: bool,
    ) -> u32 {
        self.reordering_events = self.reordering_events
            .saturating_add(u64::from(walk.sack_reordered) + u64::from(walk.cumulative_reordered));
        if let Some((sent, end, rtt, retransmitted)) = walk.newest {
            self.record_delivery(sent, end, rtt, now, retransmitted);
        }
        self.retire_delivered::<PREFIX_ONLY>(acked, ack, high, dsack);
        walk.delivered
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-5.1
    //# RACK.segment
    //# Among all the segments that have been either selectively or
    //# cumulatively acknowledged, the term "RACK.segment" denotes the
    //# segment that was sent most recently (including retransmissions).
    #[inline(always)]
    fn record_delivery(&mut self, sent: u64, end: Seq, rtt: u64, now: u64, retransmitted: bool) {
        self.rtt = rtt;
        if self.latest.is_none_or(|old| sent_after((sent, end), old)) { self.latest = Some((sent, end)); }
        if !retransmitted {
            self.ack_sample = Some(rtt);
            self.sample_min_rtt(rtt, now);
        }
    }

    fn retire_delivered<const PREFIX_ONLY: bool>(&mut self, count: usize, ack: Seq, high: Seq, dsack: bool) {
        self.remove_prefix(count);
        self.finish_dsack_round(ack, high, dsack);
        #[cfg(debug_assertions)]
        if PREFIX_ONLY { self.verify_boundary(0); return; }
        self.verify();
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# The RACK.reo_wnd
    //# increases linearly for every round trip in which the sender receives
    //# some DSACK option so that after N round trips in which a DSACK is
    //# received, the RACK.reo_wnd becomes (N+1) * min_RTT / 4, with an
    //# upper-bound of SRTT.
    fn finish_dsack_round(&mut self, ack: Seq, high: Seq, dsack: bool) {
        if self.dsack_round.is_some_and(|end| !end.after(ack)) { self.dsack_round = None; }
        if dsack && self.dsack_round.is_none() {
            self.dsack_round = Some(high);
            self.multiplier = self.multiplier.saturating_add(1).min(MAX_MULTIPLIER);
            (self.persist, self.reo_grew, self.reordering_seen) = (16, true, true);
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn acknowledge(
        &mut self, ack: Seq, high: Seq, scoreboard: &mut Scoreboard, now: u64,
        echo: Option<u32>, timestamps: Option<TimestampGranularity>, mss: u32, dsack: bool,
    ) -> u32 {
        self.acknowledge_within(ack, high, scoreboard, now, echo, timestamps, mss, dsack, SplitBound::NONE, None)
    }

    fn sack_split(&mut self, edge: Seq, ack: Seq, bound: SplitBound) {
        let Some(i) = self.inside(edge) else { return };
        let r = &self.intervals[i];
        let at_end = if r.is_super() {
            let (offset, size) = (edge.distance_from(r.start), u32::from(r.gso_size));
            if offset % size == 0 { let ok = self.split(edge); debug_assert!(ok); return; }
            let seg_idx = offset / size;
            (i == self.locate(ack) && seg_idx == 0) || (i + 1 == self.intervals.len() && seg_idx + 1 == u32::from(r.gso_segs))
        } else {
            i == self.locate(ack) || i + 1 == self.intervals.len()
        };
        let reserved = self.len();
        if reserved + 1 + SPARE > self.capacity || !at_end && bound.refuses(reserved) {
            self.split_refusals = self.split_refusals.saturating_add(1);
            return;
        }
        let ok = self.split(edge);
        debug_assert!(ok);
    }

    fn newly_covered(&self, i: usize, input: &AckInput) -> bool {
        let r = &self.intervals[i];
        !r.sacked && (!r.end.after(input.ack) || input.scoreboard.unsacked_bytes(r.start, r.end) == 0)
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# RACK_update():
    //# For each Segment newly acknowledged, cumulatively or selectively,
    //# in ascending order of Segment.xmit_ts:
    //# rtt = Now() - Segment.xmit_ts
    //# If Segment.retransmitted is TRUE:
    //# If ACK.ts_option.echo_reply < Segment.xmit_ts:
    //# Continue
    //# If rtt < RACK.min_rtt:
    //# Continue
    //#
    //# RACK.rtt = rtt
    //# If RACK_sent_after(Segment.xmit_ts, Segment.end_seq
    //# RACK.xmit_ts, RACK.end_seq):
    //# RACK.xmit_ts = Segment.xmit_ts
    //# RACK.end_seq = Segment.end_seq

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# RACK_detect_reordering():
    //# For each Segment newly acknowledged, cumulatively or selectively,
    //# in ascending order of Segment.end_seq:
    //# If Segment.end_seq > RACK.fack:
    //# RACK.fack = Segment.end_seq
    //# Else if Segment.end_seq < RACK.fack AND
    //# Segment.retransmitted is FALSE:
    //# RACK.reordering_seen = TRUE

    //= https://www.rfc-editor.org/rfc/rfc8985#section-10
    //# Additionally, RACK-TLP has a lower risk profile than the loss
    //# recovery algorithm [RFC6675] because it is not vulnerable to ACK-
    //# splitting attacks [SCWA99]: for an MSS-sized segment sent, the
    //# receiver or the attacker might send MSS ACKs that selectively or
    //# cumulatively acknowledge one additional byte per ACK.  This would not
    //# fool RACK.  In such a scenario, RACK.xmit_ts would not advance
    //# because all the sequence ranges within the segment were transmitted
    //# at the same time and thus carry the same transmission timestamp.  In
    //# other words, SACKing only one byte of a segment or SACKing the
    //# segment in entirety have the same effect with RACK.
    fn deliver<const RETIRED: bool>(&mut self, i: usize, input: &AckInput, walk: &mut AckWalk) {
        let (ack, scoreboard) = (input.ack, input.scoreboard);
        let r = &mut self.intervals[i];
        let cumulative = RETIRED || !r.end.after(ack);
        let packet_complete = !r.transmission_end.after(ack)
            || scoreboard.unsacked_bytes(if r.transmission_start.after(ack) { r.transmission_start } else { ack }, r.transmission_end) == 0;
        if !r.delivered {
            walk.delivered += r.end.distance_from(r.start);
            if !RETIRED { r.delivered = true; }
        }
        let first_end = r.first_seg_end();
        if !r.original_retransmitted() && let Some(fack) = self.fack && fack.after(first_end) {
            self.reordering_seen = true;
            self.reordering = self.reordering.max(fack.distance_from(r.start).div_ceil(input.mss));
            if cumulative {
                walk.cumulative_reordered |= walk.prior_fack.is_some_and(|old| old.after(first_end));
            } else {
                walk.sack_reordered = true;
            }
        }
        if self.fack.is_none_or(|old| r.end.after(old)) { self.fack = Some(r.end); }
        let rtt = input.now.saturating_sub(r.sent);
        // An ACK that only SACKs the segment can't echo it: the receiver keeps the older
        // timestamp while it has a hole (RFC 7323, 4.3). For a tail loss probe the minimum RTT
        // decides alone, or a wholly lost window waits for the RTO although the probe has
        // arrived. The probe went out after two round trips of silence, so an original that is
        // merely late is unlikely. Linux drops the echo test for every resend; with reordering
        // that takes late originals for resends and repeats much more in vain.
        let sacked_probe = !cumulative && input.probe.is_some_and(|(start, end)| r.start.at_or_after(start) && end.at_or_after(r.end));
        let eligible = packet_complete
            && r.sent >= self.sample_floor
            && (r.retransmitted || !r.original_retransmitted())
            && (!r.retransmitted
                || (rtt >= self.min_rtt.unwrap_or(u64::MAX)
                    && input.timestamps.is_none_or(|g| sacked_probe || r.timestamp_eligible() && input.echo == Some(g.tick_in(r.sent, self.timebase) as u32))));
        if eligible && walk.newest.is_none_or(|old| sent_after((r.sent, r.transmission_end), (old.0, old.1))) {
            walk.newest = Some((r.sent, r.transmission_end, rtt, r.retransmitted));
        }
        if !RETIRED { (r.sacked, r.original_lost, r.needs_retransmit) = (true, false, false); }
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Fast/RTO exit decrements persistence unless this same ACK grew the window; resets multiplier on zero.
    //# Else if exiting Fast or RTO recovery:
    //# RACK.reo_wnd_persist -= 1
    //# If RACK.reo_wnd_persist <= 0:
    //# RACK.reo_wnd_mult = 1

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# Therefore,
    //# RACK persists using the inflated RACK.reo_wnd for up to 16 loss
    //# recoveries, after which it resets RACK.reo_wnd to its starting value,
    //# min_RTT / 4.
    pub(crate) fn recovery_exit(&mut self, grew: bool) {
        if grew {
            return;
        }
        self.persist = self.persist.saturating_sub(1);
        if self.persist == 0 {
            self.multiplier = 1;
        }
    }

    #[cfg(test)]
    pub(crate) fn adaptation(&self) -> (u128, u8) {
        (self.multiplier, self.persist)
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
    //= reason=Zero window without observed reordering in recovery or after three complete SACKed logical segments.
    //# The reordering window SHOULD be set to zero if no reordering has
    //# been observed on the connection so far, and either (a) three
    //# segments have been SACKed since the last recovery or (b) the
    //# sender is already in fast or RTO recovery.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
    //= reason=Starts at min_RTT/4 with zero for missing estimates; SRTT bound applies.
    //# Otherwise, the
    //# reordering window SHOULD start from a small fraction of the
    //# round-trip time or zero if no round-trip time estimate is
    //# available.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.2
    //= reason=u128 bounded multiplier/product allows every positive u64 minimum to reach SRTT; effective window is capped at SRTT (zero if unavailable).
    //# The RACK reordering window MUST be bounded, and this bound SHOULD
    //# be SRTT.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Observed reordering preserves nonzero settling window regardless of complete SACK count/recovery.
    //# Otherwise, if some reordering has been observed, then RACK does not
    //# trigger fast recovery based on DupThresh.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Implements zeroing after three complete SACKed original wire packets or in recovery only without observed reordering; otherwise multiplies before integer division by four and caps at SRTT. Missing estimates yield zero.
    //# If RACK.reordering_seen is FALSE:
    //# If in Fast or RTO recovery:
    //# Return 0
    //# Else if RACK.segs_sacked >= DupThresh:
    //# Return 0
    //# Return min(RACK.reo_wnd_mult * RACK.min_RTT / 4, SRTT)

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# If no reordering has been observed based on the previous step, then
    //# one way the sender can enter fast recovery is when the number of
    //# SACKed segments matches or exceeds DupThresh (similar to [RFC6675]).
    //# Furthermore, when no reordering has been observed, the RACK.reo_wnd
    //# is set to 0 both upon entering and during fast recovery or RTO
    //# recovery.

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# When the reordering window is not set to 0, it starts with a
    //# conservative RACK.reo_wnd of RACK.min_RTT/4.
    fn reo_window(&self, recovery: bool, srtt: Option<u64>) -> u64 {
        if !self.reordering_seen && (recovery || self.packet_counts().sacked >= 3) {
            return 0;
        }
        // Divide after multiplication, including minima below four caller ticks.
        // An overflowing u128 product / 4 still exceeds every u64 SRTT.
        ((u128::from(self.min_rtt.unwrap_or(0)).saturating_mul(self.multiplier) / 4)
            .min(u128::from(srtt.unwrap_or(0)))) as u64
    }

    // RFC 8985 §6.2: maximum remaining eligible interval, not minimum.
    // Return whether newly lost retransmission copies require another response.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Computes maximum remaining eligible deadline so all eligible intervals have expired when serviced; loss marking is one-shot until retransmit.
    //# For timely loss detection, it is RECOMMENDED that the
    //# sender install a reordering timer.
    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Uses serial tie-break, RTT+window deadline and maximum remaining deadline. needs_retransmit excludes lost intervals from pipe/repeated detection, equivalent to invalid in-flight timestamp; stored timestamp retained for diagnostics.
    //# RACK_detect_loss():
    //# timeout = 0
    //# RACK.reo_wnd = RACK_update_reo_wnd()
    //# For each segment, Segment, not acknowledged yet:
    //# If RACK_sent_after(RACK.xmit_ts, RACK.end_seq,
    //# Segment.xmit_ts, Segment.end_seq):
    //# remaining = Segment.xmit_ts + RACK.rtt +
    //# RACK.reo_wnd - Now()
    //# If remaining <= 0:
    //# Segment.lost = TRUE
    //# Segment.xmit_ts = INFINITE_TS
    //# Else:
    //# timeout = max(remaining, timeout)
    //# Return timeout

    //= https://www.rfc-editor.org/rfc/rfc8985#section-3.3.1
    //# Specifically, RACK-TLP introduces a new dynamic reordering window
    //# parameter in time units, and the sender considers a data segment S
    //# lost if both of these conditions are met:
    //#
    //# 1.  Another data segment sent later than S has been delivered.
    //#
    //# 2.  S has not been delivered after the estimated round-trip time plus
    //# the reordering window.
    //#
    //# Note that condition (1) implies at least one round trip of time has
    //# elapsed since S has been sent.

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# More precisely, RACK marks a segment as lost if:
    //#
    //# RACK.xmit_ts >= Segment.xmit_ts
    //# AND
    //# RACK.xmit_ts - Segment.xmit_ts + (now - RACK.ack_ts) >= RACK.reo_wnd
    //#
    //# Solving this second condition for "now", the moment at which a
    //# segment is marked as lost, yields:
    //#
    //# now >= Segment.xmit_ts + RACK.reo_wnd + (RACK.ack_ts - RACK.xmit_ts)
    //#
    //# Then (RACK.ack_ts - RACK.xmit_ts) is the round-trip time of the most
    //# recently (re)transmitted segment that's been delivered.  When
    //# segments are delivered in order, the most recently (re)transmitted
    //# segment that's been delivered is also the most recently delivered;
    //# hence, RACK.rtt == RACK.ack_ts - RACK.xmit_ts.  But if segments were
    //# reordered, then the segment delivered most recently was sent before
    //# the most recently (re)transmitted segment.  Hence, RACK.rtt >
    //# (RACK.ack_ts - RACK.xmit_ts).
    //#
    //# Since RACK.RTT >= (RACK.ack_ts - RACK.xmit_ts), the previous equation
    //# reduces to saying that the sender can declare a segment lost when:
    //#
    //# now >= Segment.xmit_ts + RACK.reo_wnd + RACK.rtt
    //#
    //# In turn, that is equivalent to stating that a RACK sender should
    //# declare a segment lost when:
    //#
    //# Segment.xmit_ts + RACK.rtt + RACK.reo_wnd - now <= 0

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //# This timer expires at the
    //# earliest moment when RACK would conclude that all the unacknowledged
    //# segments within the reordering window were lost.
    fn mark_lost_entry(r: &mut Interval) {
        r.original_lost = true;
        r.needs_retransmit = true;
        r.set_stats_flag(DIAGNOSTIC_LOST, true);
    }

    pub(crate) fn detect(&mut self, now: u64, recovery: bool, srtt: Option<u64>) -> bool {
        #[cfg(all(test, debug_assertions))]
        verify_work::count(|w| w.detect += 1);
        self.deadline = None;
        if let Some(s) = self.single() {
            if self.latest.is_none_or(|latest| !sent_after(latest, (s.sent, s.first_seg_end()))) {
                return false;
            }
            self.settle();
        }
        if self.intervals.is_empty() { return false; }
        let window = self.reo_window(recovery, srtt);
        let Some(latest) = self.latest else { return false };
        #[cfg(debug_assertions)]
        let mut ledger_changed = false;
        let (mut retransmission_lost, mut i) = (false, 0);
        while i < self.intervals.len() {
            let r = &self.intervals[i];
            if r.sacked || r.needs_retransmit || !sent_after(latest, (r.sent, r.first_seg_end())) {
                i += 1;
                continue;
            }
            let deadline = r.sent.saturating_add(self.rtt).saturating_add(window);
            if now >= deadline {
                #[cfg(debug_assertions)] { ledger_changed = true; }
                if r.is_super() && !sent_after(latest, (r.sent, r.end)) {
                    let size = u32::from(r.gso_size);
                    let edge = r.start.wrapping_add(((latest.1.distance_from(r.start) - 1) / size) * size);
                    let ok = self.split(edge);
                    debug_assert!(ok);
                }
                let r = &self.intervals[i];
                retransmission_lost |= r.retransmitted && r.loss_response_pending();
                self.edit(i, i + 1, |s| Self::mark_lost_entry(&mut s.intervals[i]));
            } else {
                self.deadline = Some(self.deadline.map_or(deadline, |old| old.max(deadline)));
            }
            i += 1;
        }
        if retransmission_lost {
            for r in self.intervals.iter_mut() { r.set_loss_response_pending(false); }
        }
        #[cfg(debug_assertions)]
        if ledger_changed { self.verify(); }
        retransmission_lost
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.3
    //= reason=First unacknowledged interval is lost regardless of age, others only at recent RTT+window; clears SACK advice for possible reneging.
    //# Upon RTO timer expiration, RACK marks the first outstanding segment
    //# as lost (since it was sent an RTO ago); for all the other segments,
    //# RACK only marks the segment as lost if the time elapsed since the
    //# segment was transmitted is at least the sum of the recent RTT and the
    //# reordering window.
    //= https://www.rfc-editor.org/rfc/rfc8961#section-4
    //# (3)  Loss detected by the RTO mechanism MUST be taken as an
    //# indication of network congestion and the sending rate adapted
    //# using a standard mechanism (e.g., TCP collapses the congestion
    //# window to one packet [RFC5681]).

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.3
    //# RACK_mark_losses_on_RTO():
    //# For each segment, Segment, not acknowledged yet:
    //# If SEG.SEQ == SND.UNA OR
    //# Segment.xmit_ts + RACK.rtt + RACK.reo_wnd - Now() <= 0:
    //# Segment.lost = TRUE
    /// Return the age at which a segment behind the head counts as lost, also for a FIN outside the ledger.
    pub(crate) fn rto(&mut self, now: u64, ack: Seq, srtt: Option<u64>) -> u64 {
        self.settle();
        let age = self.rtt.saturating_add(self.reo_window(true, srtt));
        self.deadline = None;
        if let Some(head) = self.intervals.first()
            && head.is_super() && head.start == ack
            && now < head.sent.saturating_add(age)
        {
            let ok = self.split(head.first_seg_end());
            debug_assert!(ok);
        }
        for r in self.intervals.iter_mut() {
            (r.sacked, r.delivered) = (false, false);
            if r.start == ack || now >= r.sent.saturating_add(age) {
                Self::mark_lost_entry(r);
            }
        }
        let len = self.intervals.len();
        self.tally = self.contribution(Hull { items: (0, len), packets: (0, len), units: (0, len) });
        self.rescan = true;
        self.verify();
        age
    }

    //= https://www.rfc-editor.org/rfc/rfc5682#section-4
    //# When the retransmission timeout is detected
    //# to be spurious, the TCP sender should not continue retransmitting
    //# based on the timeout.
    /// Clear RTO/loss retransmission marks after F-RTO (RFC 5682) or D-SACK
    /// (RFC 3708) confirms a spurious timeout or recovery, preventing needless
    /// retransmission of still-in-flight original segments.
    pub(crate) fn unmark_rto_losses(&mut self) {
        if self.intervals.is_empty() {
            self.deadline = None;
            return;
        }
        for r in self.intervals.iter_mut() {
            if !r.sacked && r.needs_retransmit {
                r.original_lost = false;
                r.needs_retransmit = false;
                r.set_stats_flag(DIAGNOSTIC_LOST, false);
            }
        }
        let len = self.intervals.len();
        self.tally = self.contribution(Hull { items: (0, len), packets: (0, len), units: (0, len) });
        self.deadline = None;
        self.rescan = true;
        self.verify();
    }

    pub(crate) fn mark_head_lost(&mut self) {
        self.settle();
        if let Some(head) = self.intervals.first() && head.is_super() {
            let ok = self.split(head.first_seg_end());
            debug_assert!(ok);
        }
        if let Some(end) = self.intervals.first().map(|r| r.original_wire_end) {
            let count = self.intervals.iter().take_while(|r| r.original_wire_end == end).count();
            self.edit(0, count, |s| {
                for r in s.intervals.range_mut(0, count) {
                    if !r.sacked { Self::mark_lost_entry(r); }
                }
            });
        }
        self.verify();
    }

    pub(crate) fn mark_scoreboard_losses(&mut self, scoreboard: &Scoreboard, mss: u32) -> bool {
        self.settle();
        if scoreboard.is_empty() { return false; }
        let (mut newly_lost, mut i) = (false, 0);
        while i < self.intervals.len() {
            let r = &self.intervals[i];
            if !r.sacked && !r.retransmitted && scoreboard.is_lost(r.start, mss) {
                if r.is_super() && !scoreboard.is_lost(r.last_seg_start(), mss) {
                    let (size, mut k) = (u32::from(r.gso_size), 1u32);
                    while k < u32::from(r.gso_segs) && scoreboard.is_lost(r.start.wrapping_add(k * size), mss) {
                        k += 1;
                    }
                    let ok = self.split(r.start.wrapping_add(k * size));
                    debug_assert!(ok);
                }
                newly_lost |= !self.intervals[i].needs_retransmit;
                self.edit(i, i + 1, |s| Self::mark_lost_entry(&mut s.intervals[i]));
            }
            i += 1;
        }
        self.verify();
        newly_lost
    }

    // SACK splits are byte accounting, not packet boundaries. Include even the
    // SACKed pieces of the highest original segment (RFC 8985 section 7.3).
    //= https://www.rfc-editor.org/rfc/rfc8985#section-7.3
    //= reason=Finds highest original segment, including its SACKed pieces; MSS may clip a suffix but never select an earlier packet.
    //# If such an unsent segment is not available, then the sender SHOULD
    //# retransmit the highest-sequence segment sent so far and set
    //# TLP.is_retrans to true.
    pub(crate) fn tail_segment(&self, mss: u32) -> Option<(Seq, Seq)> {
        if !self.valid() { return None; }
        let (first_start, end) = if let Some(s) = self.single() {
            (s.last_seg_start(), s.end)
        } else {
            let tail = self.intervals.last()?;
            let start = if tail.is_super() {
                tail.last_seg_start()
            } else {
                self.intervals.iter().rev()
                    .take_while(|r| !r.is_super() && r.original_wire_end == tail.original_wire_end)
                    .last()?.start
            };
            (start, tail.end)
        };
        let size = end.distance_from(first_start).min(mss);
        Some((end.wrapping_add(0u32.wrapping_sub(size)), end))
    }

    pub(crate) fn lowest_lost(&self, mss: u32) -> Option<(Seq, Seq)> {
        if self.tally.lost == 0 { return None; }
        let first = self.intervals.iter().find(|r| !r.sacked && r.needs_retransmit)?;
        let packet_end = if first.is_super() { first.first_seg_end() } else { first.original_wire_end };
        Some((first.start, first.start.wrapping_add(packet_end.distance_from(first.start).min(mss))))
    }

    pub(crate) fn pipe(&self) -> u32 {
        self.single()
            .map_or_else(|| self.tally.pipe, |s| s.end.distance_from(s.start))
    }

    pub(crate) fn lost_ranges(&self, start: Seq, end: Seq) -> impl Iterator<Item = (Seq, Seq)> + '_ {
        let first = self.locate(start);
        self.intervals
            .range(first, self.intervals.len())
            .take_while(move |r| end.after(r.start))
            .filter(|r| !r.sacked && r.needs_retransmit)
            .map(move |r| (
                if r.start.after(start) { r.start } else { start },
                if end.after(r.end) { r.end } else { end },
            ))
    }

    pub(crate) fn ptb_lost(&self, mut count: impl FnMut(Seq, Seq) -> u32) -> Option<u32> {
        if self.ptb_some_all { return None; }
        let mut lost = self.tally.ptb_lost;
        for &(start, end) in &self.ptb_some[..self.ptb_some_len] {
            let (first, last) = self.overlapping(start, end);
            for r in self.intervals.range(first, last) {
                if r.ptb() == Ptb::Some && !r.sacked && r.needs_retransmit {
                    lost += count(r.start, r.end);
                }
            }
        }
        Some(lost)
    }

    pub(crate) fn restate_ptb(&mut self, start: Seq, end: Seq, mut count: impl FnMut(Seq, Seq) -> u32) {
        if !end.after(start) { return; }
        self.settle();
        let (first, last) = self.overlapping(start, end);
        for i in first..last { self.restate_one(i, &mut count); }
        self.verify();
    }

    fn restate_one(&mut self, i: usize, count: &mut impl FnMut(Seq, Seq) -> u32) {
        let r = &self.intervals[i];
        let len = r.end.distance_from(r.start);
        let ptb = match count(r.start, r.end) {
            0 => Ptb::None,
            n if n == len => Ptb::All,
            _ => Ptb::Some,
        };
        if ptb == Ptb::Some { self.note_ptb_some(r.start, r.end); }
        let r = &mut self.intervals[i];
        if !r.sacked && r.needs_retransmit {
            if r.ptb() == Ptb::All { self.tally.ptb_lost -= len; }
            if ptb == Ptb::All { self.tally.ptb_lost += len; }
        }
        r.set_ptb(ptb);
    }

    pub(crate) fn settle_ptb(&mut self, mut count: impl FnMut(Seq, Seq) -> u32) {
        self.settle();
        let (mut spans, mut len) = (self.ptb_some, self.ptb_some_len);
        if self.ptb_some_all {
            len = 0;
            if let (Some(first), Some(last)) = (self.intervals.first(), self.intervals.last()) {
                spans[0] = (first.start, last.end);
                len = 1;
            }
        }
        self.ptb_some_len = 0;
        self.ptb_some_all = false;
        for &(start, end) in &spans[..len] {
            let (first, last) = self.overlapping(start, end);
            for i in first..last {
                if self.intervals[i].ptb() == Ptb::Some { self.restate_one(i, &mut count); }
            }
        }
        self.verify();
    }

    fn note_ptb_some(&mut self, mut start: Seq, mut end: Seq) {
        if self.ptb_some_all { return; }
        let mut kept = 0;
        for k in 0..self.ptb_some_len {
            let span = self.ptb_some[k];
            if !start.after(span.1) && !span.0.after(end) {
                if start.after(span.0) { start = span.0; }
                if span.1.after(end) { end = span.1; }
            } else {
                self.ptb_some[kept] = span;
                kept += 1;
            }
        }
        if kept < PTB_SOME_SPANS {
            self.ptb_some[kept] = (start, end);
            self.ptb_some_len = kept + 1;
        } else {
            self.ptb_some_all = true;
        }
    }

    pub(crate) fn empty_valid(&self) -> bool {
        self.valid() && self.intervals.is_empty() && !self.departure.is_single()
    }

    pub(crate) fn cancel_unsubmitted_fresh(&mut self, selection: DepartureSelection) -> bool {
        self.settle();
        if !self.valid()
            || self.departure.selection() != Some(selection)
            || selection.retransmit
            || self.intervals.is_empty()
            || self.intervals.iter().any(|r| {
                r.departure_committed()
                    || r.retransmitted
                    || r.sacked
                    || r.original_start != selection.start
                    || r.original_end != selection.end
            })
        {
            return false;
        }
        self.clear_live();
        true
    }

    pub(crate) fn counts(&self) -> Counts {
        let mut counts = Counts::originals(u32::from(self.departure.is_single()));
        let mut intervals = self.intervals.iter().peekable();
        while let Some(first) = intervals.next() {
            let mut run = Run::EMPTY.packet(first);
            while let Some(next) = intervals.peek()
                && first.original_end == next.original_end
            {
                run = run.packet(intervals.next().unwrap());
            }
            run.add_to(&mut counts);
        }
        counts
    }

    pub(crate) fn diagnostic_packet_counts(&self) -> Counts {
        self.single().map_or(self.tally.units, |s| Counts::originals(u32::from(s.gso_segs)))
    }

    pub(crate) fn packet_counts(&self) -> Counts {
        self.single().map_or(self.tally.packets, |s| Counts::originals(u32::from(s.gso_segs)))
    }
}

#[cfg(test)]
#[path = "rack_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
mod diagnostic_packetization_tests {
    use super::*;
    #[test]
    fn committed_resegmentation_preserves_recovery_identity_and_rejection_snapshot() {
        let mut r = Rack::with_capacity(16).unwrap();
        r.transmit(Seq(100), Seq(1420), 0, false);
        let original = r.departure_selection().unwrap();
        assert!(r.commit_departure(original, Seq(100), Seq(1420), 0) && r.diagnostic_packet_counts().unacked == 1);
        r.mark_head_lost();
        r.transmit(Seq(100), Seq(1420), 1, true);
        let retry = r.departure_selection().unwrap();
        assert_eq!((r.diagnostic_packet_counts().unacked, r.diagnostic_packet_counts().retransmitted), (1, 0));
        assert!(r.commit_departure(retry, Seq(100), Seq(1100), 2));
        assert_eq!((r.diagnostic_packet_counts().unacked, r.diagnostic_packet_counts().retransmitted, r.packet_counts().unacked), (2, 1, 1));
        assert!(r.commit_departure(retry, Seq(1100), Seq(1420), 3));
        assert_eq!((r.diagnostic_packet_counts().unacked, r.diagnostic_packet_counts().retransmitted, r.packet_counts().unacked, r.pipe()), (2, 2, 1, 1320));
    }

    #[test]
    fn fin_on_gso_tail_and_head_loss_split_super_segments() {
        let mut r = Rack::with_capacity(16).unwrap();
        r.transmit(Seq(100), Seq(2600), 10, false);
        let sel = r.departure_selection().unwrap();
        r.commit_validated_group(sel, Seq(100), 1000, 2500, 10);
        assert_eq!((r.physical_len(), r.len(), r.pipe()), (1, 3, 2500));
        assert!(!r.record_fin_payload(Seq(2100), Seq(2600)));
        assert_eq!(r.physical_len(), 2);
        assert!(!r.intervals[0].stats_flag(PACKET_INCLUDES_FIN) && r.intervals[1].stats_flag(PACKET_INCLUDES_FIN));
        assert_eq!((r.intervals[0].start, r.intervals[0].end, r.intervals[1].start, r.intervals[1].end), (Seq(100), Seq(2100), Seq(2100), Seq(2600)));
        r.mark_head_lost();
        assert_eq!((r.physical_len(), r.lowest_lost(1000), r.pipe()), (3, Some((Seq(100), Seq(1100))), 1500));
    }
}
