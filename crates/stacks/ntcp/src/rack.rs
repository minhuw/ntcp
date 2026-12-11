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
            if let Some(mut work) = cell.get() {
                f(&mut work);
                cell.set(Some(work));
            }
        });
    }

    pub(super) fn completed(width: usize) {
        if width <= 1 {
            count(|w| w.small_audits += 1);
        } else {
            WORK.with(|cell| {
                if let Some(mut work) = cell.get() {
                    work.calls += 1;
                    work.intervals += width;
                    work.last_width = width;
                    cell.set(Some(work));
                }
            });
        }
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

// Linux Documentation/networking/ip-sysctl.rst: tcp_min_rtt_wlen defaults
// to 300 seconds, balancing path migration against transient RTT inflation.
const MIN_RTT_WINDOW: u64 = 300_000_000;
const MIN_RTT_BUCKET: u64 = MIN_RTT_WINDOW / 3;
// Even a one-caller-tick minimum can reach any u64 SRTT with this multiplier.
const MAX_MULTIPLIER: u128 = 4 * u64::MAX as u128;

// Entries that fresh output and peer-forced SACK splits leave free, for
// the splits a cumulative ACK and a retransmission make.
pub(crate) const SPARE: usize = 2;

// What one entry costs in send usage: its interval and half a scoreboard
// range (the scoreboard holds a range per two entries), as Linux counts
// each skb's truesize in sk_wmem_queued.
pub(crate) const ENTRY_BYTES: usize =
    core::mem::size_of::<Interval>() + core::mem::size_of::<(Seq, Seq)>() / 2;

// Linux's tcp_fragment allowance above the send buffer for splits of
// entries in the middle of the flight: 2 * SKB_TRUESIZE(GSO_LEGACY_MAX_SIZE).
const SPLIT_ALLOWANCE: usize = 128 * 1024;

// The queued payload plus ENTRY_BYTES for every entry (Linux's
// sk_wmem_queued as tcp_fragment reads it), and the send limit an ACK's
// SACK splits are held to. Write admission charges only the entries beyond
// full-size segments (Connection::send_usage).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SplitBound {
    pub queued: usize,
    pub limit: usize,
}

impl SplitBound {
    #[cfg(test)]
    pub(crate) const NONE: Self = Self {
        queued: 0,
        limit: usize::MAX / 4,
    };

    // The entries at which, with nothing queued, `refuses` starts: more
    // than a write ever needs under a `limit`-byte send limit.
    pub(crate) fn entries(limit: usize) -> usize {
        limit
            .saturating_add(SPLIT_ALLOWANCE)
            .saturating_mul(2)
            .saturating_add(2)
            .div_ceil(ENTRY_BYTES)
    }

    // Linux's tcp_fragment refuses to split an skb other than the first or
    // last of the retransmission queue once sk_wmem_queued / 2 exceeds
    // sk_sndbuf + 2 * SKB_TRUESIZE(64 KiB).
    fn refuses(&self, entries: usize) -> bool {
        let usage = self
            .queued
            .saturating_add(entries.saturating_mul(ENTRY_BYTES));
        usage / 2 > self.limit.saturating_add(SPLIT_ALLOWANCE)
    }
}

const META_ORIGINALLY_IN_WINDOW: u8 = 1 << 0;
const META_TIMESTAMP_ELIGIBLE: u8 = 1 << 1;
const META_DEPARTURE_COMMITTED: u8 = 1 << 2;
const META_ORIGINAL_RETRANSMITTED: u8 = 1 << 3;
const META_LOSS_RESPONSE_PENDING: u8 = 1 << 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Interval {
    start: Seq,
    end: Seq,
    // Splits retain the original logical admission/window identity.
    original_start: Seq,
    original_end: Seq,
    // Physical originals may be smaller than the logical admission/window span.
    // For a super-segment (gso_segs > 1), this spans the whole group; each virtual
    // segment k spans [start + k*gso_size, min(start + (k+1)*gso_size, end)).
    original_wire_start: Seq,
    original_wire_end: Seq,
    original_sent: u64,
    successful_retries: u32,
    transmission_start: Seq,
    transmission_end: Seq,
    sent: u64,
    // Linux tcp_skb_pcount / gso_size model: gso_segs == 1 (gso_size == 0) is a
    // scalar interval; gso_segs > 1 (gso_size > 0) is a committed fresh GSO super-segment.
    gso_segs: u16,
    gso_size: u16,
    retransmitted: bool,
    // One-shot byte delivery attribution is independent of transmission state.
    delivered: bool,
    sacked: bool,
    original_lost: bool,
    needs_retransmit: bool,
    // Packed metadata booleans: originally_in_window, timestamp_eligible,
    // departure_committed, original_retransmitted, loss_response_pending.
    meta_flags: u8,
    // Compact statistics only; leave byte delivery and recovery independent.
    stats_flags: u8,
    // Which bytes carry PTB repair work (the send buffer's marks).
    ptb: Ptb,
}

const _: () = {
    assert!(core::mem::size_of::<Interval>() == 64);
};

// Whether no byte of an interval, all or only some carry PTB work. The
// ledger's interval budget leaves one byte for it, not a count: the bytes
// of Some intervals are counted in the send buffer when asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ptb {
    None,
    All,
    Some,
}

// Ranges holding every Ptb::Some interval.
const PTB_SOME_SPANS: usize = 8;

// Independent of byte/PRR delivery: survives RTO SACK reneging.
const PACKET_DELIVERED: u8 = 1 << 0;
// Current accepted packet carries FIN; once credited, retain whether that
// credit already represented FIN even when a later copy replaces it.
const PACKET_INCLUDES_FIN: u8 = 1 << 1;
const SYN_PAYLOAD: u8 = 1 << 2;
// Independent delivery-unit boundary: latest RACK transmissions can overlap
// only part of a queued packet. Byte/SACK splits preserve this endpoint.
const DELIVERY_END: u8 = 1 << 3;
const DIAGNOSTIC_RETRY: u8 = 1 << 4;
const DIAGNOSTIC_LOST: u8 = 1 << 5;

impl Interval {
    #[inline(always)]
    fn meta_flag(&self, bit: u8) -> bool {
        self.meta_flags & bit != 0
    }

    #[inline(always)]
    fn set_meta_flag(&mut self, bit: u8, value: bool) {
        if value {
            self.meta_flags |= bit;
        } else {
            self.meta_flags &= !bit;
        }
    }

    #[inline(always)]
    fn originally_in_window(&self) -> bool {
        self.meta_flag(META_ORIGINALLY_IN_WINDOW)
    }

    #[inline(always)]
    #[cfg(test)]
    fn set_originally_in_window(&mut self, value: bool) {
        self.set_meta_flag(META_ORIGINALLY_IN_WINDOW, value);
    }

    #[inline(always)]
    fn timestamp_eligible(&self) -> bool {
        self.meta_flag(META_TIMESTAMP_ELIGIBLE)
    }

    #[inline(always)]
    fn set_timestamp_eligible(&mut self, value: bool) {
        self.set_meta_flag(META_TIMESTAMP_ELIGIBLE, value);
    }

    #[inline(always)]
    fn departure_committed(&self) -> bool {
        self.meta_flag(META_DEPARTURE_COMMITTED)
    }

    #[inline(always)]
    fn set_departure_committed(&mut self, value: bool) {
        self.set_meta_flag(META_DEPARTURE_COMMITTED, value);
    }

    #[inline(always)]
    fn original_retransmitted(&self) -> bool {
        self.meta_flag(META_ORIGINAL_RETRANSMITTED)
    }

    #[inline(always)]
    fn set_original_retransmitted(&mut self, value: bool) {
        self.set_meta_flag(META_ORIGINAL_RETRANSMITTED, value);
    }

    #[inline(always)]
    fn loss_response_pending(&self) -> bool {
        self.meta_flag(META_LOSS_RESPONSE_PENDING)
    }

    #[inline(always)]
    fn set_loss_response_pending(&mut self, value: bool) {
        self.set_meta_flag(META_LOSS_RESPONSE_PENDING, value);
    }

    #[inline(always)]
    fn is_super(&self) -> bool {
        self.gso_segs > 1
    }

    #[inline(always)]
    fn first_seg_end(&self) -> Seq {
        if self.gso_segs > 1 {
            self.start.wrapping_add(u32::from(self.gso_size))
        } else {
            self.end
        }
    }

    #[inline(always)]
    fn last_seg_start(&self) -> Seq {
        if self.gso_segs > 1 {
            self.start
                .wrapping_add(u32::from(self.gso_segs - 1) * u32::from(self.gso_size))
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
        let seg_end = if k + 1 == u32::from(self.gso_segs) {
            self.end
        } else {
            seg_start.wrapping_add(size)
        };
        (seg_start, seg_end)
    }

    #[inline]
    fn slice_super(&self, start: Seq, end: Seq, segs: u16) -> Self {
        debug_assert!(segs >= 1);
        Self {
            start,
            end,
            original_wire_start: start,
            original_wire_end: end,
            transmission_start: start,
            transmission_end: end,
            gso_segs: segs,
            gso_size: if segs > 1 { self.gso_size } else { 0 },
            ..*self
        }
    }

    fn stats_flag(&self, bit: u8) -> bool {
        self.stats_flags & bit != 0
    }

    fn set_stats_flag(&mut self, bit: u8, value: bool) {
        if value {
            self.stats_flags |= bit;
        } else {
            self.stats_flags &= !bit;
        }
    }
}

// Scoped to one Rack instance by the owning connection's generation. Never
// compare only sequence/time: two selections may have exactly the same values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DepartureSelection {
    generation: u64,
    start: Seq,
    end: Seq,
    selected: u64,
    retransmit: bool,
}

// A single submitted original and its departure token name the same wire
// record. Changing its kind retains the token when the scalar is retired
// or materialized, without loading a second selection discriminant.
#[derive(Clone, Copy, Debug)]
enum DepartureKind {
    Absent,
    Original,
    Retransmit,
    Single {
        originally_in_window: bool,
        gso_segs: u16,
        gso_size: u16,
    },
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
        generation: 0,
        start: Seq(0),
        end: Seq(0),
        selected: 0,
        kind: DepartureKind::Absent,
    };

    fn clear(&mut self) {
        // An invalidated token can never be reissued, even across wrap.
        *self = Self {
            generation: self.generation,
            ..Self::EMPTY
        };
    }

    fn selection(&self) -> Option<DepartureSelection> {
        match self.kind {
            DepartureKind::Absent => None,
            kind => Some(DepartureSelection {
                generation: self.generation,
                start: self.start,
                end: self.end,
                selected: self.selected,
                retransmit: matches!(kind, DepartureKind::Retransmit),
            }),
        }
    }

    fn is_single(&self) -> bool {
        matches!(self.kind, DepartureKind::Single { .. })
    }
}

// Constant-size undo for one homogeneous original wire packet. Arbitrarily
// split intervals remain in place; no packet-path allocation or ledger clone.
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
    // A retry-coverage split may precede the immutable original boundary.
    pub retry_end: Seq,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Counts {
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retransmitted: u32,
}

impl Counts {
    const fn originals(n: u32) -> Self {
        Self {
            unacked: n,
            sacked: 0,
            lost: 0,
            retransmitted: 0,
        }
    }

    fn apply(&mut self, before: Self, after: Self) {
        self.unacked = self.unacked - before.unacked + after.unacked;
        self.sacked = self.sacked - before.sacked + after.sacked;
        self.lost = self.lost - before.lost + after.lost;
        self.retransmitted = self.retransmitted - before.retransmitted + after.retransmitted;
    }
}

// Sums over the ledger that ACK and output paths read, kept current by
// every change instead of a walk per query.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Tally {
    // Payload of intervals neither SACKed nor awaiting retransmission.
    pipe: u32,
    // Intervals whose transmission is shorter than Rack::short_mss.
    short: u32,
    // Intervals awaiting retransmission and not SACKed.
    lost: u32,
    // Bytes of those intervals wholly carrying PTB work.
    ptb_lost: u32,
    // By original wire packet (packet_counts) and by delivery unit
    // (diagnostic_packet_counts).
    packets: Counts,
    units: Counts,
}

impl Tally {
    fn apply(&mut self, before: Self, after: Self) {
        self.pipe = self.pipe - before.pipe + after.pipe;
        self.short = self.short - before.short + after.short;
        self.lost = self.lost - before.lost + after.lost;
        self.ptb_lost = self.ptb_lost - before.ptb_lost + after.ptb_lost;
        self.packets.apply(before.packets, after.packets);
        self.units.apply(before.units, after.units);
    }
}

// What an original packet or a delivery unit counts, folded over its
// intervals.
#[derive(Clone, Copy)]
struct Run {
    sacked: bool,
    lost: bool,
    retransmitted: bool,
}

impl Run {
    const EMPTY: Self = Self {
        sacked: true,
        lost: false,
        retransmitted: false,
    };

    fn packet(self, r: &Interval) -> Self {
        Self {
            sacked: self.sacked && r.sacked,
            lost: self.lost || r.original_lost && !r.sacked,
            retransmitted: self.retransmitted
                || r.retransmitted && !r.sacked && !r.needs_retransmit,
        }
    }

    fn unit(self, r: &Interval) -> Self {
        Self {
            sacked: self.sacked && r.sacked,
            lost: self.lost || r.original_lost && !r.sacked,
            retransmitted: self.retransmitted
                || r.stats_flag(DIAGNOSTIC_RETRY) && !r.stats_flag(DIAGNOSTIC_LOST) && !r.sacked,
        }
    }

    fn add_to(self, counts: &mut Counts) {
        self.add_n_to(counts, 1);
    }

    fn add_n_to(self, counts: &mut Counts, n: u32) {
        counts.unacked += n;
        if self.sacked {
            counts.sacked += n;
        }
        if self.lost {
            counts.lost += n;
        }
        if self.retransmitted {
            counts.retransmitted += n;
        }
    }
}

// Index ranges whose contribution to the tally is recomputed around a
// change: changed intervals, and whole packets and delivery units.
#[derive(Clone, Copy)]
struct Hull {
    items: (usize, usize),
    packets: (usize, usize),
    units: (usize, usize),
}

// Ranges changed between ACKs in ways ACK processing reads.
const DIRTY: usize = 4;
// What one ACK visits: its cumulative prefix, dirty and fresh ranges.
const SPANS: usize = 1 + DIRTY + FRESH;

struct AckInput<'a> {
    ack: Seq,
    scoreboard: &'a Scoreboard,
    now: u64,
    echo: Option<u32>,
    timestamps: Option<TimestampGranularity>,
    mss: u32,
}

struct AckWalk {
    delivered: u32,
    newest: Option<(u64, Seq, u64, bool)>,
    prior_fack: Option<Seq>,
    sack_reordered: bool,
    cumulative_reordered: bool,
}

// What in-order sends and ACKs read first (`Connection`'s layout).
#[cfg_attr(test, derive(Clone))]
#[repr(C)]
pub(crate) struct Rack {
    min_rtt: Option<u64>,
    pub(crate) deadline: Option<u64>,
    pub(crate) ack_sample: Option<u64>,
    departure: RecordedDeparture,
    // No Clone/snapshot on packet paths: split copies one Interval and all
    // pushes/inserts stay inside the entries allocated at write.
    intervals: storage::Intervals,
    latest: Option<(u64, Seq)>,
    capacity: usize,
    // SACK splits refused at the SplitBound (Linux's TCPWqueueTooBig), for
    // the connection to take.
    pub(crate) split_refusals: u64,
    // Transmissions before this tick give no RTT sample.
    sample_floor: u64,
    min_rtt_epoch: u64,
    // A sample within these endpoints that cannot improve the current
    // bucket leaves all four bucket minima and the aggregate unchanged.
    current_bucket_start: u64,
    current_bucket_last: u64,
    current_bucket_min: u64,
    rtt: u64,
    pub(crate) delivered_segments: u64,
    dirty_len: usize,
    fallback: Option<Seq>,
    fack: Option<Seq>,
    dsack_round: Option<Seq>,
    short_mss: u32,
    pub(crate) reo_grew: bool,
    pub(crate) delivered_segments_valid: bool,
    rescan: bool,
    // Every interval the scoreboard covers is marked SACKed, except in
    // these ranges (or anywhere, with rescan): ACKs visit only them, their
    // cumulative prefix and the scoreboard's fresh ranges.
    dirty: [(Seq, Seq); DIRTY],
    // Counts the stored intervals. A lone original supplies its own counts.
    tally: Tally,
    min_rtt_buckets: [Option<(u64, u64)>; 4],
    // Cold on in-order ACKs: reordering, PTB marks and the timebase.
    multiplier: u128,
    timebase: CallerTimebase,
    pub(crate) reordering_events: u64,
    ptb_some_len: usize,
    // Every Ptb::Some interval lies in one of these disjoint ranges, or
    // anywhere with ptb_some_all.
    ptb_some: [(Seq, Seq); PTB_SOME_SPANS],
    pub(crate) reordering: u32,
    reordering_seen: bool,
    ptb_some_all: bool,
    persist: u8,
    // Extra slots reserved in `capacity` to materialize every live super-segment
    // (`sum(r.gso_segs - 1)` across `self.intervals`), placed in the existing
    // 8-byte tail padding so `size_of::<Rack>()` is unchanged. Keeping
    // `intervals.len() + super_extra <= capacity` guarantees every segment-aligned
    // super-segment split (RACK detect, RTO, mark_head_lost, scoreboard loss,
    // aligned SACK, FIN/SYN isolation, and expand_super) can never fail for lack
    // of space.
    super_extra: u32,
}

// Formats all logical fields (omitting the internal run-length compression
// counter `super_extra`, matching `Intervals::fmt` which formats the logical
// materialized wire segments and omits internal `head`).
impl core::fmt::Debug for Rack {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rack")
            .field("min_rtt", &self.min_rtt)
            .field("deadline", &self.deadline)
            .field("ack_sample", &self.ack_sample)
            .field("departure", &self.departure)
            .field("intervals", &self.intervals)
            .field("latest", &self.latest)
            .field("capacity", &self.capacity)
            .field("split_refusals", &self.split_refusals)
            .field("sample_floor", &self.sample_floor)
            .field("min_rtt_epoch", &self.min_rtt_epoch)
            .field("current_bucket_start", &self.current_bucket_start)
            .field("current_bucket_last", &self.current_bucket_last)
            .field("current_bucket_min", &self.current_bucket_min)
            .field("rtt", &self.rtt)
            .field("delivered_segments", &self.delivered_segments)
            .field("dirty_len", &self.dirty_len)
            .field("fallback", &self.fallback)
            .field("fack", &self.fack)
            .field("dsack_round", &self.dsack_round)
            .field("short_mss", &self.short_mss)
            .field("reo_grew", &self.reo_grew)
            .field("delivered_segments_valid", &self.delivered_segments_valid)
            .field("rescan", &self.rescan)
            .field("dirty", &self.dirty)
            .field("tally", &self.tally)
            .field("min_rtt_buckets", &self.min_rtt_buckets)
            .field("multiplier", &self.multiplier)
            .field("timebase", &self.timebase)
            .field("reordering_events", &self.reordering_events)
            .field("ptb_some_len", &self.ptb_some_len)
            .field("ptb_some", &self.ptb_some)
            .field("reordering", &self.reordering)
            .field("reordering_seen", &self.reordering_seen)
            .field("ptb_some_all", &self.ptb_some_all)
            .field("persist", &self.persist)
            .finish()
    }
}

// The wire record of a lone original (scalar or GSO super-segment), reconstructed
// from the selection.
pub(crate) struct Single {
    start: Seq,
    end: Seq,
    sent: u64,
    originally_in_window: bool,
    gso_segs: u16,
    gso_size: u16,
}

impl Single {
    #[inline(always)]
    fn is_super(&self) -> bool {
        self.gso_segs > 1
    }

    #[inline(always)]
    fn first_seg_end(&self) -> Seq {
        if self.gso_segs > 1 {
            self.start.wrapping_add(u32::from(self.gso_size))
        } else {
            self.end
        }
    }

    #[inline(always)]
    fn last_seg_start(&self) -> Seq {
        if self.gso_segs > 1 {
            self.start
                .wrapping_add(u32::from(self.gso_segs - 1) * u32::from(self.gso_size))
        } else {
            self.start
        }
    }

    #[inline]
    fn seg_end_at(&self, seq: Seq) -> Seq {
        if !self.is_super() {
            return self.end;
        }
        let size = u32::from(self.gso_size);
        let k = seq.distance_from(self.start) / size;
        if k + 1 == u32::from(self.gso_segs) {
            self.end
        } else {
            self.start.wrapping_add((k + 1) * size)
        }
    }

    #[inline]
    fn has_short(&self, mss: u32) -> bool {
        if !self.is_super() {
            return self.end.distance_from(self.start) < mss;
        }
        let seg = u32::from(self.gso_size);
        if seg < mss {
            return true;
        }
        let tail = self.end.distance_from(self.last_seg_start());
        tail < mss
    }
}

// What an ordinary ACK can retire. A covered singleton carries the wire
// record used to admit it through to retirement, before any other Rack change.
pub(crate) enum InOrderAck {
    Single(Single),
    SinglePartial { trim_segs: u16 },
    Prefix(usize),
    PrefixTrim { count: usize, trim_segs: u16 },
}

impl InOrderAck {
    pub(crate) fn count(&self) -> usize {
        match self {
            Self::Single(_) | Self::SinglePartial { .. } => 1,
            Self::Prefix(count) => *count,
            Self::PrefixTrim { count, .. } => *count + 1,
        }
    }
}

impl Interval {
    fn original(
        start: Seq,
        end: Seq,
        now: u64,
        originally_in_window: bool,
        committed: bool,
    ) -> Self {
        Self::original_group(start, end, 1, 0, now, originally_in_window, committed)
    }

    fn original_group(
        start: Seq,
        end: Seq,
        gso_segs: u16,
        gso_size: u16,
        now: u64,
        originally_in_window: bool,
        committed: bool,
    ) -> Self {
        let mut meta_flags = META_TIMESTAMP_ELIGIBLE;
        if originally_in_window {
            meta_flags |= META_ORIGINALLY_IN_WINDOW;
        }
        if committed {
            meta_flags |= META_DEPARTURE_COMMITTED;
        }
        Self {
            start,
            end,
            original_start: start,
            original_end: end,
            original_wire_start: start,
            original_wire_end: end,
            original_sent: now,
            successful_retries: 0,
            transmission_start: start,
            transmission_end: end,
            sent: now,
            gso_segs,
            gso_size: if gso_segs > 1 { gso_size } else { 0 },
            retransmitted: false,
            delivered: false,
            sacked: false,
            original_lost: false,
            needs_retransmit: false,
            meta_flags,
            stats_flags: if committed { DELIVERY_END } else { 0 },
            ptb: Ptb::None,
        }
    }
}

fn sent_after(a: (u64, Seq), b: (u64, Seq)) -> bool {
    a.0 > b.0 || a.0 == b.0 && a.1.after(b.1)
}

#[path = "rack_storage.rs"]
mod storage;

impl Rack {
    #[cfg(test)]
    fn new() -> Result<Self, ()> {
        Self::with_capacity(CAPACITY)
    }

    // The ledger holds one entry per transmitted segment and per piece an
    // ACK, SACK or retransmission split off, in entries the connection
    // allocates at write.
    pub(crate) fn allocation_bytes(&self) -> usize {
        self.intervals.allocation_bytes()
    }

    // Materialized entries reserved now (physical intervals plus `super_extra`
    // slots pre-reserved so every live super-segment can split to 1 entry per
    // wire segment without ever overflowing `capacity`): what SplitBound,
    // ledger_growth, and fresh_room account against.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        if let Some(s) = self.single() {
            usize::from(s.gso_segs)
        } else {
            let len = self.intervals.len();
            if len == 0 {
                0
            } else {
                len + self.super_extra as usize
            }
        }
    }

    // Physical interval entries currently stored (1 per compressed super-segment).
    #[inline]
    pub(crate) fn physical_len(&self) -> usize {
        if self.departure.is_single() {
            1
        } else {
            self.intervals.len()
        }
    }

    // Entries allocated.
    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    // Frees every entry of an empty ledger, as Linux frees the skbs of an
    // emptied retransmission queue; the next write allocates again.
    pub(crate) fn release(&mut self) {
        debug_assert!(
            self.intervals.is_empty() && !self.departure.is_single() && self.super_extra == 0
        );
        self.intervals.release();
        self.capacity = 0;
    }

    // Entries fresh output may still take, leaving SPARE; unbounded while
    // the ledger is abandoned, which records no transmission.
    pub(crate) fn fresh_room(&self) -> usize {
        if !self.valid() {
            return usize::MAX;
        }
        self.capacity
            .saturating_sub(self.len())
            .saturating_sub(SPARE)
    }

    // Max segments a fresh GSO group may carry given `fresh_room()`: bounded by
    // `fresh_room()` so every super-segment pre-reserves enough capacity to split
    // to 1 entry per wire segment on partial loss/SACK/retransmit.
    #[allow(dead_code)] // Additive Phase 2 hook for Connection GSO sizing
    pub(crate) fn fresh_group_segments(&self, gso_size: u32, max_segments: usize) -> usize {
        if !self.valid() {
            return max_segments;
        }
        let room = self.fresh_room();
        if gso_size <= u32::from(u16::MAX) {
            room.min(max_segments).min(usize::from(u16::MAX))
        } else {
            room.min(max_segments)
        }
    }

    fn single(&self) -> Option<Single> {
        let DepartureKind::Single {
            originally_in_window,
            gso_segs,
            gso_size,
        } = self.departure.kind
        else {
            return None;
        };
        Some(Single {
            start: self.departure.start,
            end: self.departure.end,
            sent: self.departure.selected,
            originally_in_window,
            gso_segs,
            gso_size,
        })
    }

    // Moves the single interval into the ledger, for the general code.
    #[inline]
    fn settle(&mut self) {
        if self.departure.is_single() {
            self.settle_single();
        }
    }

    #[cold]
    #[inline(never)]
    fn settle_single(&mut self) {
        let Some(s) = self.single() else {
            return;
        };
        debug_assert!(self.intervals.is_empty() && self.valid());
        self.departure.kind = DepartureKind::Original;
        self.tally_original_group(s.end.distance_from(s.start), s.gso_segs, s.gso_size);
        self.intervals.push(Interval::original_group(
            s.start,
            s.end,
            s.gso_segs,
            s.gso_size,
            s.sent,
            s.originally_in_window,
            true,
        ));
        self.super_extra = u32::from(s.gso_segs - 1);
        self.intervals.originals = 1;
        self.verify();
    }

    #[cfg(test)]
    pub(crate) fn grown(&self, capacity: usize) -> Result<Self, ()> {
        let mut intervals = storage::Intervals::new(capacity)?;
        for interval in self.intervals.iter() {
            intervals.push(*interval);
        }
        Ok(Self {
            intervals,
            capacity,
            ..*self
        })
    }

    pub(crate) fn growth_bytes(&self, entries: usize) -> Option<usize> {
        self.intervals.growth_bytes(entries)
    }

    pub(crate) fn prepare_growth(&self, entries: usize) -> Result<storage::Growth, ()> {
        self.intervals.prepare_growth(entries)
    }

    pub(crate) fn commit_growth(&mut self, growth: storage::Growth, entries: usize) {
        self.intervals.commit_growth(growth);
        self.capacity = entries;
    }

    pub(crate) fn storage_bytes(entries: usize) -> Option<usize> {
        storage::Intervals::storage_bytes(entries)
    }

    #[cfg(test)]
    pub(crate) fn with_capacity(capacity: usize) -> Result<Self, ()> {
        Self::with_timebase(capacity, CallerTimebase::default())
    }

    pub(crate) fn with_timebase(capacity: usize, timebase: CallerTimebase) -> Result<Self, ()> {
        let intervals = storage::Intervals::new(capacity)?;
        Ok(Self {
            intervals,
            capacity,
            split_refusals: 0,
            departure: RecordedDeparture::EMPTY,
            timebase,
            sample_floor: 0,
            fallback: None,
            latest: None,
            fack: None,
            min_rtt: None,
            min_rtt_buckets: [None; 4],
            min_rtt_epoch: 0,
            current_bucket_start: 1,
            current_bucket_last: 0,
            current_bucket_min: u64::MAX,
            rtt: 0,
            reordering_seen: false,
            reordering: 3,
            reordering_events: 0,
            multiplier: 1,
            persist: 0,
            reo_grew: false,
            dsack_round: None,
            deadline: None,
            ack_sample: None,
            delivered_segments: 0,
            delivered_segments_valid: true,
            tally: Tally::default(),
            short_mss: 0,
            dirty: [(Seq(0), Seq(0)); DIRTY],
            dirty_len: 0,
            rescan: false,
            ptb_some: [(Seq(0), Seq(0)); PTB_SOME_SPANS],
            ptb_some_len: 0,
            ptb_some_all: false,
            super_extra: 0,
        })
    }

    pub(crate) fn original_retry_span(
        &self,
        seq: Seq,
        proposed_end: Seq,
    ) -> Option<OriginalRetrySpan> {
        if !self.valid() || !proposed_end.after(seq) {
            return None;
        }
        if let Some(s) = self.single() {
            return (!s.start.after(seq) && s.end.after(seq)).then(|| OriginalRetrySpan {
                original_start: s.start,
                original_end: s.end,
                originally_in_window: s.originally_in_window,
                successful_retries: 0,
                retry_end: if s.end.after(proposed_end) {
                    proposed_end
                } else {
                    s.end
                },
            });
        }
        let index = self.locate(seq);
        if index == self.intervals.len() || self.intervals[index].start.after(seq) {
            return None;
        }
        let head = self.intervals[index];
        let end = self
            .intervals
            .range(index, self.intervals.len())
            .take_while(|r| {
                r.original_start == head.original_start
                    && r.original_end == head.original_end
                    && r.successful_retries == head.successful_retries
            })
            .last()?
            .end;
        Some(OriginalRetrySpan {
            original_start: head.original_start,
            original_end: head.original_end,
            originally_in_window: head.originally_in_window(),
            successful_retries: head.successful_retries,
            retry_end: if end.after(proposed_end) {
                proposed_end
            } else {
                end
            },
        })
    }

    // These two commits are called only after successful wire encoding. Window
    // validity belongs to the complete original, not its surviving ACK suffix.
    #[cfg(test)]
    pub(crate) fn commit_original_window(&mut self, start: Seq, end: Seq, in_window: bool) {
        self.settle();
        // Pieces of an original never leave its own sequence range.
        let (first, last) = self.overlapping(start, end);
        for r in self.intervals.range_mut(first, last) {
            if r.original_start == start && r.original_end == end {
                r.set_originally_in_window(in_window);
            }
        }
    }

    pub(crate) fn commit_retry_span(&mut self, start: Seq, end: Seq) {
        self.settle();
        if !end.after(start) || !self.valid() {
            return;
        }
        if !self.split(start) || !self.split(end) {
            let boundary = self.intervals.last().map_or(end, |r| r.end);
            self.abandon(boundary);
            return;
        }
        let (first, last) = self.overlapping(start, end);
        for r in self.intervals.range_mut(first, last) {
            if !start.after(r.start) && !r.end.after(end) {
                r.successful_retries = r.successful_retries.saturating_add(1);
            }
        }
        self.verify();
    }

    // Preserve the last successful wire packet boundary, including partial ACKs.
    pub(crate) fn head_transmission(&self, start: Seq) -> Option<(Seq, u64)> {
        if let Some(s) = self.single() {
            return (!s.start.after(start) && s.end.after(start))
                .then(|| (s.seg_end_at(start), s.sent));
        }
        let first = self.locate(start);
        if first == self.intervals.len() || self.intervals[first].start.after(start) {
            return None;
        }
        let head = self.intervals[first];
        if head.is_super() {
            return Some((head.seg_bounds_at(start).1, head.sent));
        }
        let end = self
            .intervals
            .range(first, self.intervals.len())
            .take_while(|r| {
                r.sent == head.sent
                    && r.transmission_start == head.transmission_start
                    && r.transmission_end == head.transmission_end
                    && !r.is_super()
            })
            .last()?
            .end;
        Some((end, head.sent))
    }

    // RACK.xmit_ts: the latest transmission time among delivered segments.
    pub(crate) fn latest_delivered(&self) -> Option<u64> {
        self.latest.map(|(sent, _)| sent)
    }

    pub(crate) fn valid(&self) -> bool {
        self.fallback.is_none()
    }

    pub(crate) fn min_rtt(&self) -> Option<u64> {
        self.min_rtt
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
        // ponytail: bucket minima retain samples for 300..400 seconds, giving
        // a conservative (never higher) estimate of the exact 300-second min;
        // use a full sample deque only if exact expiration becomes necessary.
        // Like Linux tcp_update_rtt_min, aging happens on accepted samples,
        // not on timers: idle time alone does not erase the ambiguity guard.
        if in_current_bucket {
            self.current_bucket_min = rtt;
            self.min_rtt_buckets[(self.min_rtt_epoch % 4) as usize] =
                Some((self.min_rtt_epoch, rtt));
            self.min_rtt = Some(self.min_rtt.unwrap().min(rtt));
            return;
        }
        let epoch = self.timebase.us_from_ticks(now) / MIN_RTT_BUCKET;
        let bucket = &mut self.min_rtt_buckets[(epoch % 4) as usize];
        match bucket {
            Some((time, best)) if *time == epoch => {
                // A slower RTT in this same window changes neither
                // the bucket minimum nor the filter's minimum.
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
        // No other bucket enters or leaves the window within this epoch.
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
        #[cfg(debug_assertions)]
        {
            let recomputed = self
                .min_rtt_buckets
                .iter()
                .flatten()
                .filter(|&&(time, _)| time <= epoch && epoch - time < 4)
                .map(|&(_, value)| value)
                .min();
            debug_assert_eq!(self.min_rtt, recomputed);
        }
    }

    pub(crate) fn discard_samples_before(&mut self, now: u64) {
        self.sample_floor = now;
    }

    // Reclaim cumulative bytes without consulting SACK advice or creating
    // delivery/RTT evidence. Trim in place: a full ledger needs no split slot.
    pub(crate) fn trim_cumulative(&mut self, ack: Seq) {
        #[cfg(all(test, debug_assertions))]
        verify_work::count(|w| w.trim += 1);
        if self.single().is_some_and(|s| ack.after(s.start)) {
            self.settle();
        }
        // Usually the ACK's acknowledge_within emptied the ledger already.
        let trim_ledger = self.intervals.first().is_some_and(|r| ack.after(r.start));
        if trim_ledger {
            let count = self.locate(ack);
            self.acknowledge_units(ack, None, &[(0, count)]);
            for r in self.intervals.range(0, count) {
                if !r.stats_flag(PACKET_DELIVERED)
                    && r.end == r.transmission_end
                    && !r.stats_flag(SYN_PAYLOAD)
                {
                    self.delivered_segments_valid = false;
                }
            }
            self.remove_prefix(count);
            if self.intervals.first().is_some_and(|r| ack.after(r.start)) {
                let head = self.intervals[0];
                if head.is_super() {
                    let offset = ack.distance_from(head.start);
                    let size = u32::from(head.gso_size);
                    let full_segs = (offset / size) as u16;
                    let rem = offset % size;
                    if full_segs > 0
                        && head.departure_committed()
                        && !head.stats_flag(PACKET_DELIVERED)
                        && !head.stats_flag(SYN_PAYLOAD)
                        && self.delivered_segments_valid
                    {
                        self.delivered_segments =
                            self.delivered_segments.saturating_add(u64::from(full_segs));
                    }
                    if rem == 0 {
                        let rem_segs = head.gso_segs - full_segs;
                        let trimmed = head.slice_super(ack, head.end, rem_segs);
                        self.super_extra -= u32::from(full_segs);
                        if self.intervals.originals > 0 {
                            let short_delta = if size < self.short_mss {
                                u32::from(full_segs)
                            } else {
                                0
                            };
                            self.tally.pipe -= offset;
                            self.tally.short -= short_delta;
                            self.tally.packets.unacked -= u32::from(full_segs);
                            self.tally.units.unacked -= u32::from(full_segs);
                            self.intervals.replace_head_preserving_originals(trimmed);
                        } else {
                            self.retally(0, 1, |s| s.intervals[0] = trimmed);
                        }
                    } else {
                        let seg_start = head.start.wrapping_add(u32::from(full_segs) * size);
                        let has_suffix = full_segs + 1 < head.gso_segs;
                        let seg_end = if has_suffix {
                            seg_start.wrapping_add(size)
                        } else {
                            head.end
                        };
                        let partial = Interval {
                            start: ack,
                            end: seg_end,
                            original_wire_start: seg_start,
                            original_wire_end: seg_end,
                            transmission_start: seg_start,
                            transmission_end: seg_end,
                            gso_segs: 1,
                            gso_size: 0,
                            ..head
                        };
                        if !has_suffix {
                            self.super_extra -= u32::from(head.gso_segs - 1);
                            self.retally(0, 1, |s| s.intervals[0] = partial);
                        } else {
                            // `head.is_super()` guarantees `super_extra >= head.gso_segs - 1 >= 1`,
                            // so `intervals.len() < capacity` always holds under `len() <= capacity`.
                            debug_assert!(self.intervals.len() < self.capacity);
                            let before = self.contribution(Hull {
                                items: (0, 1),
                                packets: (0, 1),
                                units: (0, 1),
                            });
                            let suffix =
                                head.slice_super(seg_end, head.end, head.gso_segs - full_segs - 1);
                            self.intervals[0] = partial;
                            self.intervals.insert(1, suffix);
                            self.super_extra -= u32::from(full_segs) + 1;
                            let after = self.contribution(Hull {
                                items: (0, 2),
                                packets: (0, 2),
                                units: (0, 2),
                            });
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
            // Advice from before the fallback was never marked.
            self.rescan = true;
        }
        #[cfg(debug_assertions)]
        if !trim_ledger && self.valid() && !self.intervals.is_empty() {
            // The preceding ACK retired the prefix. The trim touched neither
            // the intervals nor their cached totals; check the surviving edge.
            self.verify_boundary(0);
            return;
        }
        self.verify();
    }

    // Frees every entry at an abort, as Linux's tcp_write_queue_purge
    // frees the retransmission queue (packets_out = 0): nothing is sent or
    // acknowledged again. The connection's statistics and the ledger's
    // validity stay, for what TCP_INFO reports of the closed connection.
    pub(crate) fn purge(&mut self) {
        self.intervals.clear();
        self.super_extra = 0;
        self.tally = Tally::default();
        self.dirty_len = 0;
        self.ptb_some_len = 0;
        self.ptb_some_all = false;
        self.departure.clear();
        self.deadline = None;
        self.release();
    }

    #[inline(always)]
    fn is_clean_original_interval(
        r: &Interval,
        eff_mss: u16,
        max_payload_per_flight: u16,
        allow_gso: bool,
    ) -> bool {
        if !r.end.after(r.start)
            || r.retransmitted
            || r.sacked
            || r.original_lost
            || r.needs_retransmit
            || r.delivered
            || r.original_retransmitted()
            || r.loss_response_pending()
            || !r.departure_committed()
            || !r.timestamp_eligible()
            || r.ptb != Ptb::None
            || r.successful_retries != 0
            || (r.stats_flags
                & (PACKET_DELIVERED
                    | PACKET_INCLUDES_FIN
                    | SYN_PAYLOAD
                    | DIAGNOSTIC_RETRY
                    | DIAGNOSTIC_LOST))
                != 0
            || r.start != r.original_wire_start
            || r.end != r.original_wire_end
            || r.start != r.transmission_start
            || r.end != r.transmission_end
        {
            return false;
        }
        let seg_len = r.end.distance_from(r.start);
        if r.is_super() {
            allow_gso
                && r.gso_size != 0
                && r.gso_size <= eff_mss
                && seg_len > u32::from(r.gso_size)
                && seg_len <= u32::from(max_payload_per_flight)
        } else {
            let scalar_cap = u32::from(eff_mss.min(max_payload_per_flight));
            seg_len != 0 && seg_len <= scalar_cap
        }
    }

    /// Exact O(1)-first pre-check whether `self` currently holds at most
    /// `max_flights` clean, unsplit, never-retransmitted/SACKed/lost original
    /// flights covering `[snd_una, snd_nxt)` — scalar segments
    /// `<= min(eff_mss, max_payload_per_flight)` and (when `allow_gso` is true)
    /// GSO super-segments `<= max_payload_per_flight` with `gso_size <= eff_mss`.
    /// Guarantees zero false positives against [`Rack::extract_clean_original_flights`].
    #[inline]
    pub(crate) fn can_extract_clean_flights_quick(
        &self,
        snd_una: Seq,
        snd_nxt: Seq,
        max_flights: u16,
        eff_mss: u16,
        max_payload_per_flight: u16,
        allow_gso: bool,
    ) -> bool {
        let flight_bytes = snd_nxt.distance_from(snd_una);
        if flight_bytes == 0 {
            return self.valid() && self.len() == 0;
        }
        if !self.valid()
            || self.deadline.is_some()
            || (!allow_gso && self.super_extra != 0)
            || max_flights == 0
            || eff_mss == 0
            || max_payload_per_flight == 0
        {
            return false;
        }
        if let Some(s) = self.single() {
            if s.start != snd_una || s.end != snd_nxt || s.sent < self.sample_floor {
                return false;
            }
            return if s.is_super() {
                allow_gso
                    && s.gso_size != 0
                    && s.gso_size <= eff_mss
                    && flight_bytes > u32::from(s.gso_size)
                    && flight_bytes <= u32::from(max_payload_per_flight)
            } else {
                flight_bytes <= u32::from(eff_mss.min(max_payload_per_flight))
            };
        }
        let len = self.intervals.len();
        let max_entry_bytes = if allow_gso {
            u64::from(max_payload_per_flight)
        } else {
            u64::from(eff_mss.min(max_payload_per_flight))
        };
        if len == 0
            || len > usize::from(max_flights)
            || self.tally.packets.sacked != 0
            || self.tally.packets.lost != 0
            || self.tally.packets.retransmitted != 0
            || self.tally.lost != 0
            || self.tally.ptb_lost != 0
            || u64::from(flight_bytes) > (len as u64).saturating_mul(max_entry_bytes)
        {
            return false;
        }
        let first = &self.intervals[0];
        let last = &self.intervals[len - 1];
        if first.start != snd_una
            || last.end != snd_nxt
            || first.sent < self.sample_floor
            || last.sent < first.sent
            || !Self::is_clean_original_interval(first, eff_mss, max_payload_per_flight, allow_gso)
            || !Self::is_clean_original_interval(last, eff_mss, max_payload_per_flight, allow_gso)
        {
            return false;
        }
        if len <= 2 {
            return len == 1 || first.end == last.start;
        }
        self.can_extract_clean_flights_middle(len, eff_mss, max_payload_per_flight, allow_gso)
    }

    #[cold]
    #[inline(never)]
    fn can_extract_clean_flights_middle(
        &self,
        len: usize,
        eff_mss: u16,
        max_payload_per_flight: u16,
        allow_gso: bool,
    ) -> bool {
        let max_len = u32::from(max_payload_per_flight);
        let scalar_cap = u32::from(eff_mss.min(max_payload_per_flight));
        if self.intervals.originals == len && self.ptb_some_len == 0 && !self.ptb_some_all {
            // `originals == len` already proves contiguity, monotonic departure
            // times, committed original flags, and intact wire boundaries.
            for r in self.intervals.range(1, len - 1) {
                let seg_len = r.end.distance_from(r.start);
                let size_ok = if r.is_super() {
                    allow_gso
                        && r.gso_size != 0
                        && r.gso_size <= eff_mss
                        && seg_len > u32::from(r.gso_size)
                        && seg_len <= max_len
                } else {
                    seg_len != 0 && seg_len <= scalar_cap
                };
                if !size_ok
                    || !r.timestamp_eligible()
                    || r.loss_response_pending()
                    || r.successful_retries != 0
                    || r.ptb != Ptb::None
                {
                    return false;
                }
            }
            return true;
        }
        let mut expect_seq = self.intervals[0].end;
        let mut prev_sent = self.intervals[0].sent;
        for r in self.intervals.range(1, len - 1) {
            if r.start != expect_seq
                || r.sent < prev_sent
                || !Self::is_clean_original_interval(r, eff_mss, max_payload_per_flight, allow_gso)
            {
                return false;
            }
            expect_seq = r.end;
            prev_sent = r.sent;
        }
        let last = &self.intervals[len - 1];
        expect_seq == last.start && last.sent >= prev_sent
    }

    /// Read-only extraction of all clean live original flights covering
    /// `[snd_una, snd_nxt)` into `out`. Returns `Some(count)` only when every
    /// byte in `[snd_una, snd_nxt)` is represented by contiguous, unsplit,
    /// non-retransmitted, non-SACKed, non-FIN/SYN/PTB original flights —
    /// scalar segments `<= min(eff_mss, max_payload_per_flight)` and (when
    /// `allow_gso` is true) GSO super-segments `<= max_payload_per_flight` with
    /// `gso_size <= eff_mss` — with monotonic departure instants
    /// `>= sample_floor` and total bytes `<= max_payload_bytes`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn extract_clean_original_flights(
        &self,
        snd_una: Seq,
        snd_nxt: Seq,
        eff_mss: u16,
        max_payload_per_flight: u16,
        allow_gso: bool,
        max_payload_bytes: usize,
        out: &mut [crate::FastPathExtractedFlight],
    ) -> Option<usize> {
        let flight_bytes = snd_nxt.distance_from(snd_una);
        if flight_bytes == 0 {
            return (self.valid() && self.len() == 0).then_some(0);
        }
        if !self.valid()
            || self.deadline.is_some()
            || (!allow_gso && self.super_extra != 0)
            || eff_mss == 0
            || max_payload_per_flight == 0
            || (flight_bytes as usize) > max_payload_bytes
        {
            return None;
        }
        if let Some(s) = self.single() {
            if out.is_empty()
                || s.start != snd_una
                || s.end != snd_nxt
                || s.sent < self.sample_floor
            {
                return None;
            }
            let seg_mss = if s.is_super() {
                if !allow_gso
                    || s.gso_size == 0
                    || s.gso_size > eff_mss
                    || flight_bytes <= u32::from(s.gso_size)
                    || flight_bytes > u32::from(max_payload_per_flight)
                {
                    return None;
                }
                s.gso_size
            } else {
                if flight_bytes > u32::from(eff_mss.min(max_payload_per_flight)) {
                    return None;
                }
                flight_bytes as u16
            };
            out[0] = crate::FastPathExtractedFlight {
                seq_start: s.start.0,
                seq_end: s.end.0,
                tx_instant: s.sent,
                payload_offset: 0,
                payload_len: flight_bytes as u16,
                seg_mss,
            };
            return Some(1);
        }
        let count = self.intervals.len();
        if count == 0
            || count > out.len()
            || self.tally.packets.sacked != 0
            || self.tally.packets.lost != 0
            || self.tally.packets.retransmitted != 0
            || self.tally.lost != 0
            || self.tally.ptb_lost != 0
        {
            return None;
        }
        let mut expect_seq = snd_una;
        let mut prev_sent = self.sample_floor;
        let mut offset = 0u32;
        for (i, r) in self.intervals.iter().enumerate() {
            if r.start != expect_seq
                || r.sent < prev_sent
                || !Self::is_clean_original_interval(r, eff_mss, max_payload_per_flight, allow_gso)
            {
                return None;
            }
            let seg_len = r.end.distance_from(r.start);
            let seg_mss = if r.is_super() {
                r.gso_size
            } else {
                seg_len as u16
            };
            out[i] = crate::FastPathExtractedFlight {
                seq_start: r.start.0,
                seq_end: r.end.0,
                tx_instant: r.sent,
                payload_offset: offset,
                payload_len: seg_len as u16,
                seg_mss,
            };
            offset = offset.checked_add(seg_len)?;
            expect_seq = r.end;
            prev_sent = r.sent;
        }
        if expect_seq != snd_nxt || offset != flight_bytes {
            return None;
        }
        Some(count)
    }

    /// Clear live intervals when handing clean original flights over to the
    /// pipelined RPC fast path (retaining allocated ledger capacity for cheap
    /// cold handoff if a later loss occurs).
    pub(crate) fn clear_for_fast_path(&mut self) {
        self.intervals.clear();
        self.super_extra = 0;
        self.tally = Tally::default();
        self.dirty_len = 0;
        self.ptb_some_len = 0;
        self.ptb_some_all = false;
        self.departure.clear();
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
        self.intervals.clear();
        self.super_extra = 0;
        self.tally = Tally::default();
        self.dirty_len = 0;
        self.ptb_some_len = 0;
        self.ptb_some_all = false;
        self.delivered_segments_valid = false;
        self.departure.clear();
        self.fallback = Some(boundary);
        self.latest = None;
        self.deadline = None;
    }

    fn split(&mut self, edge: Seq) -> bool {
        let Some(i) = self.inside(edge) else {
            return true;
        };
        let r = self.intervals[i];
        if !r.is_super() {
            if self.len() >= self.capacity {
                return false;
            }
            // Both pieces keep the fields, packet and delivery unit of the
            // interval: packets and units count the same and pipe and PTB bytes
            // add up, while the counts of intervals gain the right piece, as
            // tcp_fragment's tcp_adjust_pcount moves only the counts the split
            // changes.
            self.tally.short += self.short_count(&r);
            self.tally.lost += u32::from(!r.sacked && r.needs_retransmit);
            self.divide(i, edge);
            return true;
        }
        let offset = edge.distance_from(r.start);
        let size = u32::from(r.gso_size);
        let seg_idx = offset / size;
        let rem = offset % size;
        if rem == 0 {
            // Segment-aligned super-segment split consumes 1 pre-reserved slot
            // from `super_extra` (net 0 change to `self.len()`), so it is
            // guaranteed to fit under `intervals.len() + super_extra <= capacity`.
            debug_assert!(self.intervals.len() < self.capacity && self.super_extra >= 1);
            let left_segs = seg_idx as u16;
            let right_segs = r.gso_segs - left_segs;
            let left = r.slice_super(r.start, edge, left_segs);
            let right = r.slice_super(edge, r.end, right_segs);
            self.super_extra -= 1;
            self.intervals.split_preserving_originals(i, left, right);
            return true;
        }
        // Mid-segment split inside segment `seg_idx`: isolating `seg_idx` uses
        // pre-reserved slots from `super_extra` (net 0), and dividing `seg_idx`
        // at `edge` takes +1 new reserved slot.
        if self.len() >= self.capacity {
            return false;
        }
        let has_prefix = seg_idx > 0;
        let has_suffix = seg_idx + 1 < u32::from(r.gso_segs);
        let seg_start = r.start.wrapping_add(seg_idx * size);
        let seg_end = if has_suffix {
            seg_start.wrapping_add(size)
        } else {
            r.end
        };
        let seg_len = seg_end.distance_from(seg_start);
        let mut mid = i;
        if has_prefix {
            let prefix = r.slice_super(r.start, seg_start, seg_idx as u16);
            let rest = r.slice_super(seg_start, r.end, r.gso_segs - seg_idx as u16);
            self.super_extra -= 1;
            self.intervals.split_preserving_originals(mid, prefix, rest);
            mid += 1;
        }
        if has_suffix {
            let cur = self.intervals[mid];
            let seg = cur.slice_super(seg_start, seg_end, 1);
            let suffix = cur.slice_super(seg_end, r.end, cur.gso_segs - 1);
            self.super_extra -= 1;
            self.intervals.split_preserving_originals(mid, seg, suffix);
        } else if !has_prefix {
            unreachable!("super-segment has gso_segs >= 2");
        } else {
            // `rest` at `mid` is already the single last segment (gso_segs == 1).
            debug_assert!(!self.intervals[mid].is_super());
        }
        self.divide(mid, edge);
        self.tally.short += u32::from(seg_len < self.short_mss);
        self.tally.lost += u32::from(!r.sacked && r.needs_retransmit);
        true
    }

    // Materializes a super-segment at `index` into its `gso_segs` scalar wire
    // segments (only needed when a single retransmission or SYN-payload marker
    // spans an entire multi-segment super-segment). Uses pre-reserved slots from
    // `super_extra` (net 0 change to `self.len()`), so it can never fail.
    fn expand_super(&mut self, index: usize) {
        let r = self.intervals[index];
        if !r.is_super() {
            return;
        }
        let segs = usize::from(r.gso_segs);
        let needed = segs - 1;
        debug_assert!(
            self.intervals.len() + needed <= self.capacity && self.super_extra as usize >= needed
        );
        for k in 0..needed {
            let cur = self.intervals[index + k];
            let edge = cur.first_seg_end();
            let left = cur.slice_super(cur.start, edge, 1);
            let right = cur.slice_super(edge, cur.end, cur.gso_segs - 1);
            self.super_extra -= 1;
            self.intervals
                .split_preserving_originals(index + k, left, right);
        }
    }

    // Splits interval i at edge, strictly inside it, leaving the tally to
    // the caller.
    fn divide(&mut self, i: usize, edge: Seq) {
        let mut right = self.intervals[i];
        right.start = edge;
        // Pieces of a Some interval stay inside its noted range.
        self.intervals[i].end = edge;
        self.intervals[i].set_stats_flag(DELIVERY_END, false);
        self.intervals.insert(i + 1, right);
    }

    // Index of the first interval ending after seq: the one holding seq, or
    // the first above it. The ledger is ordered and spans less than half the
    // sequence space, so offsets from its first start order it.
    fn locate(&self, seq: Seq) -> usize {
        let Some(base) = self.intervals.first().map(|r| r.start) else {
            return 0;
        };
        let target = seq.distance_from(base);
        if target >= 1 << 31 {
            return 0;
        }
        let last = self.intervals.len() - 1;
        let tail = &self.intervals[last];
        if target >= tail.start.distance_from(base) {
            return last + usize::from(target >= tail.end.distance_from(base));
        }
        let (mut low, mut high) = (0, self.intervals.len());
        while low < high {
            let mid = (low + high) / 2;
            if self.intervals[mid].end.distance_from(base) <= target {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        low
    }

    // Indices of the intervals overlapping [start, end).
    fn overlapping(&self, start: Seq, end: Seq) -> (usize, usize) {
        let first = self.locate(start);
        // Most ranges end inside the interval holding start: no second
        // search.
        if first < self.intervals.len() && !end.after(self.intervals[first].end) {
            return (
                first,
                first + usize::from(end.after(self.intervals[first].start)),
            );
        }
        let mut last = self.locate(end);
        if last < self.intervals.len() && end.after(self.intervals[last].start) {
            last += 1;
        }
        (first, last.max(first))
    }

    // The interval that edge falls strictly inside, which a split divides.
    fn inside(&self, edge: Seq) -> Option<usize> {
        let i = self.locate(edge);
        (i < self.intervals.len() && edge.after(self.intervals[i].start)).then_some(i)
    }

    fn same_packet(&self, a: usize, b: usize) -> bool {
        let (a, b) = (&self.intervals[a], &self.intervals[b]);
        !a.is_super()
            && !b.is_super()
            && a.original_wire_start == b.original_wire_start
            && a.original_wire_end == b.original_wire_end
    }

    // First index of the original packet holding index i.
    fn packet_start(&self, mut i: usize) -> usize {
        while i > 0 && self.same_packet(i - 1, i) {
            i -= 1;
        }
        i
    }

    // End of the original packet holding index i - 1.
    fn packet_end(&self, mut i: usize) -> usize {
        while i > 0 && i < self.intervals.len() && self.same_packet(i - 1, i) {
            i += 1;
        }
        i
    }

    // First index of the delivery unit holding index i.
    fn unit_start(&self, mut i: usize) -> usize {
        while i > 0 && !self.intervals[i - 1].stats_flag(DELIVERY_END) {
            i -= 1;
        }
        i
    }

    // First unit boundary at or after i: just past a DELIVERY_END, or the end.
    fn unit_end(&self, mut i: usize) -> usize {
        while i < self.intervals.len()
            && (i == 0 || !self.intervals[i - 1].stats_flag(DELIVERY_END))
        {
            i += 1;
        }
        i
    }

    // What a change to the fields of intervals [a, b) can alter: those
    // intervals, and every original packet and delivery unit holding one of
    // them or a neighbour (a change can join or part them). The boundaries
    // at the hull's edges depend on unchanged intervals only.
    fn hull(&self, a: usize, b: usize) -> Hull {
        let len = self.intervals.len();
        Hull {
            items: (a, b),
            packets: (
                self.packet_start(a.saturating_sub(1)),
                if b < len { self.packet_end(b + 1) } else { len },
            ),
            units: (
                self.unit_start(a),
                if b < len { self.unit_end(b + 1) } else { len },
            ),
        }
    }

    // The original packets and delivery units holding intervals [a, b):
    // what a change to their fields can alter if it keeps every packet's
    // and unit's boundaries (original wire ranges and DELIVERY_END).
    fn runs(&self, a: usize, b: usize) -> Hull {
        Hull {
            items: (a, b),
            packets: (self.packet_start(a), self.packet_end(b)),
            units: (self.unit_start(a), self.unit_end(b)),
        }
    }

    fn short_count(&self, r: &Interval) -> u32 {
        if !r.is_super() {
            return u32::from(
                r.transmission_end.distance_from(r.transmission_start) < self.short_mss,
            );
        }
        let seg = u32::from(r.gso_size);
        if seg < self.short_mss {
            u32::from(r.gso_segs)
        } else {
            let tail = r.end.distance_from(r.last_seg_start());
            u32::from(tail < self.short_mss)
        }
    }

    // What one interval adds to the sums kept per interval.
    fn item(&self, r: &Interval) -> Tally {
        let lost = !r.sacked && r.needs_retransmit;
        let len = r.end.distance_from(r.start);
        Tally {
            pipe: if !r.sacked && !r.needs_retransmit {
                len
            } else {
                0
            },
            short: self.short_count(r),
            lost: if lost { u32::from(r.gso_segs) } else { 0 },
            ptb_lost: if lost && r.ptb == Ptb::All { len } else { 0 },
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
        if count == 0 {
            return;
        }
        let len = self.intervals.len();
        if count == len {
            // The tally sums the whole ledger, so an empty one counts nothing.
            self.intervals.remove_prefix(count);
            self.super_extra = 0;
            self.tally = Tally::default();
            return;
        }
        if self.intervals.originals >= count && !self.same_packet(count - 1, count) {
            // These complete units have independent wire identities. The
            // suffix cannot inherit any of their packet or loss credit.
            let data = self.intervals[count - 1]
                .end
                .distance_from(self.intervals[0].start);
            let (short, segs) = if count == 1 {
                let r = &self.intervals[0];
                (self.short_count(r), u32::from(r.gso_segs))
            } else {
                let mut short = 0u32;
                let mut segs = 0u32;
                for r in self.intervals.range(0, count) {
                    short += self.short_count(r);
                    segs += u32::from(r.gso_segs);
                }
                (short, segs)
            };
            self.tally.pipe -= data;
            self.tally.short -= short;
            self.tally.packets.unacked -= segs;
            self.tally.units.unacked -= segs;
            self.super_extra -= segs - count as u32;
            self.intervals.remove_prefix(count);
            return;
        }
        if self.super_extra != 0 {
            let mut removed_extra = 0u32;
            for r in self.intervals.range(0, count) {
                removed_extra += u32::from(r.gso_segs - 1);
            }
            self.super_extra -= removed_extra;
        }
        let packets = if count < len {
            self.packet_end(count + 1)
        } else {
            len
        };
        let units = if count < len {
            self.unit_end(count + 1)
        } else {
            len
        };
        let before = self.contribution(Hull {
            items: (0, count),
            packets: (0, packets),
            units: (0, units),
        });
        self.intervals.remove_prefix(count);
        let after = self.contribution(Hull {
            items: (0, 0),
            packets: (0, packets - count),
            units: (0, units - count),
        });
        self.tally.apply(before, after);
        // Losing an incomplete prefix can complete the unit it cut.
        if let Some(first) = self.intervals.first() {
            self.mark_dirty(first.start, first.first_seg_end());
        }
    }

    // Remembers a range whose intervals the next ACK must look at again
    // although the scoreboard did not change there.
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
                if span.0.after(start) {
                    span.0 = start;
                }
                if end.after(span.1) {
                    span.1 = end;
                }
                return;
            }
        }
        if self.dirty_len < DIRTY {
            self.dirty[self.dirty_len] = (start, end);
            self.dirty_len += 1;
            return;
        }
        // Full: widen the nearest range over this one.
        let gap = |&(left, right): &(Seq, Seq)| {
            if left.after(end) {
                left.distance_from(end)
            } else {
                start.distance_from(right)
            }
        };
        let nearest = (0..DIRTY).min_by_key(|&i| gap(&self.dirty[i])).unwrap();
        let span = &mut self.dirty[nearest];
        if span.0.after(start) {
            span.0 = start;
        }
        if end.after(span.1) {
            span.1 = end;
        }
    }

    // Index ranges, ordered and disjoint, of the intervals overlapping spans.
    fn index_ranges(&self, spans: &[(Seq, Seq)]) -> ([(usize, usize); SPANS], usize) {
        let mut ranges = [(0, 0); SPANS];
        let mut len = 0;
        for &(start, end) in spans {
            let (first, last) = self.overlapping(start, end);
            if first < last {
                ranges[len] = (first, last);
                len += 1;
            }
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

    // For tests that edit intervals directly.
    #[cfg(test)]
    pub(crate) fn recount(&mut self) {
        self.settle();
        let len = self.intervals.len();
        self.super_extra = self
            .intervals
            .iter()
            .map(|r| u32::from(r.gso_segs - 1))
            .sum();
        self.tally = self.contribution(Hull {
            items: (0, len),
            packets: (0, len),
            units: (0, len),
        });
    }

    #[cfg(all(test, debug_assertions))]
    pub(crate) fn audit_test_flight(&self) {
        self.verify();
    }

    #[cfg(debug_assertions)]
    fn verify(&self) {
        if let Some(s) = self.single() {
            debug_assert!(
                self.intervals.is_empty()
                    && self.super_extra == 0
                    && self.valid()
                    && s.end.after(s.start)
            );
            debug_assert!(s.gso_segs >= 1);
            debug_assert!(usize::from(s.gso_segs) <= self.capacity);
            if s.is_super() {
                let len = s.end.distance_from(s.start);
                debug_assert!(s.gso_size > 0);
                debug_assert_eq!(len.div_ceil(u32::from(s.gso_size)), u32::from(s.gso_segs));
            } else {
                debug_assert_eq!(s.gso_size, 0);
            }
        }
        let len = self.intervals.len();
        debug_assert!(self.len() <= self.capacity);
        debug_assert!(self.intervals.originals <= len);
        let expected_extra: u32 = self
            .intervals
            .iter()
            .map(|r| u32::from(r.gso_segs - 1))
            .sum();
        debug_assert_eq!(self.super_extra, expected_extra);
        let all = Hull {
            items: (0, len),
            packets: (0, len),
            units: (0, len),
        };
        debug_assert_eq!(self.tally, self.contribution(all));
        let mut previous: Option<(Seq, u64)> = None;
        for (i, r) in self.intervals.iter().enumerate() {
            self.verify_entry(i, r, previous);
            previous = Some((r.end, r.sent));
        }
        #[cfg(test)]
        verify_work::completed(len);
    }

    // The same entry predicates drive both the full audit and a changed edge.
    #[cfg(debug_assertions)]
    fn verify_boundary(&self, i: usize) {
        if self.intervals.is_empty() {
            self.verify();
            return;
        }
        debug_assert!(self.intervals.originals <= self.intervals.len());
        debug_assert!(self.len() <= self.capacity);
        let previous = i.checked_sub(1).map(|j| {
            let r = &self.intervals[j];
            (r.end, r.sent)
        });
        self.verify_entry(i, &self.intervals[i], previous);
    }

    #[cfg(debug_assertions)]
    fn verify_entry(&self, i: usize, r: &Interval, previous: Option<(Seq, u64)>) {
        debug_assert!(r.end.after(r.start));
        debug_assert!(r.gso_segs >= 1);
        debug_assert!(previous.is_none_or(|(end, _)| !end.after(r.start)));
        if r.is_super() {
            let bytes = r.end.distance_from(r.start);
            debug_assert!(r.gso_size > 0);
            debug_assert_eq!(bytes.div_ceil(u32::from(r.gso_size)), u32::from(r.gso_segs));
            debug_assert_eq!(
                (r.start, r.end),
                (r.original_wire_start, r.original_wire_end)
            );
            debug_assert_eq!((r.start, r.end), (r.transmission_start, r.transmission_end));
            debug_assert!(
                r.departure_committed() && !r.retransmitted && !r.original_retransmitted()
            );
            debug_assert!(r.stats_flag(DELIVERY_END));
            debug_assert!(!r.stats_flag(DIAGNOSTIC_RETRY) && !r.stats_flag(SYN_PAYLOAD));
            debug_assert!(i == 0 || self.intervals[i - 1].stats_flag(DELIVERY_END));
        } else {
            debug_assert_eq!(r.gso_size, 0);
        }
        if i < self.intervals.originals {
            debug_assert_eq!(
                (r.start, r.end),
                (r.original_wire_start, r.original_wire_end)
            );
            debug_assert_eq!((r.start, r.end), (r.transmission_start, r.transmission_end));
            debug_assert!(
                r.departure_committed() && !r.retransmitted && !r.original_retransmitted()
            );
            debug_assert!(!r.delivered && !r.sacked && !r.original_lost && !r.needs_retransmit);
            debug_assert_eq!(r.stats_flags, DELIVERY_END);
            debug_assert!(previous.is_none_or(|(end, sent)| end == r.start && sent <= r.sent));
        }
    }

    #[cfg(not(debug_assertions))]
    fn verify(&self) {}

    pub(crate) fn retry_undo(&self, start: Seq, end: Seq) -> Option<RetryUndo> {
        if !self.valid() || !end.after(start) {
            return None;
        }
        let (first, last) = self.overlapping(start, end);
        let head = *self.intervals.range(first, last).next()?;
        if head.is_super() {
            if head.start.after(start) || !head.end.after(start) {
                return None;
            }
            let (seg_start, seg_end) = head.seg_bounds_at(start);
            if start != seg_start
                || end.after(seg_end)
                || head.sacked
                || !head.needs_retransmit
                || head.successful_retries == u32::MAX
            {
                return None;
            }
            let prior = head.slice_super(seg_start, seg_end, 1);
            return Some(RetryUndo { start, end, prior });
        }
        if head.start != start {
            return None;
        }
        let prior = head;
        if prior.sacked || !prior.needs_retransmit || prior.successful_retries == u32::MAX {
            return None;
        }
        let mut covered = start;
        for r in self.intervals.range(first, last) {
            if r.is_super()
                || r.start != covered
                || r.original_wire_start != prior.original_wire_start
                || r.original_wire_end != prior.original_wire_end
                || r.transmission_start != prior.transmission_start
                || r.transmission_end != prior.transmission_end
                || r.sent != prior.sent
                || r.timestamp_eligible() != prior.timestamp_eligible()
                || r.retransmitted != prior.retransmitted
                || r.departure_committed() != prior.departure_committed()
                || r.original_retransmitted() != prior.original_retransmitted()
                || r.loss_response_pending() != prior.loss_response_pending()
                || r.successful_retries != prior.successful_retries
                || r.sacked
                || !r.needs_retransmit
                || r.stats_flag(SYN_PAYLOAD) != prior.stats_flag(SYN_PAYLOAD)
            {
                return None;
            }
            covered = if r.end.after(end) { end } else { r.end };
        }
        (covered == end).then_some(RetryUndo { start, end, prior })
    }

    pub(crate) fn cancel_retry(&mut self, selection: DepartureSelection, undo: RetryUndo) -> bool {
        self.settle();
        let (first, last) = self.overlapping(undo.start, undo.end);
        if self.departure.selection() != Some(selection)
            || !self.valid()
            || !selection.retransmit
            || selection.start != undo.start
            || selection.end != undo.end
            || self
                .intervals
                .range(first, last)
                .any(|r| r.departure_committed())
        {
            return false;
        }
        // The prior packet's pieces lie within its own wire range.
        let (wire_first, wire_last) =
            self.overlapping(undo.prior.original_wire_start, undo.prior.original_wire_end);
        let (a, b) = (first.min(wire_first), last.max(wire_last));
        if a < b {
            self.edit(a, b, |s| {
                for r in s.intervals.range_mut(a, b) {
                    if !r.is_super()
                        && r.original_wire_start == undo.prior.original_wire_start
                        && r.original_wire_end == undo.prior.original_wire_end
                    {
                        r.set_original_retransmitted(undo.prior.original_retransmitted());
                    }
                    if !undo.start.after(r.start) && !r.end.after(undo.end) {
                        r.transmission_start = undo.prior.transmission_start;
                        r.transmission_end = undo.prior.transmission_end;
                        r.sent = undo.prior.sent;
                        r.set_timestamp_eligible(undo.prior.timestamp_eligible());
                        r.retransmitted = undo.prior.retransmitted;
                        r.set_departure_committed(undo.prior.departure_committed());
                        r.set_loss_response_pending(undo.prior.loss_response_pending());
                        r.successful_retries = undo.prior.successful_retries;
                        r.needs_retransmit = undo.prior.needs_retransmit;
                        r.sacked = undo.prior.sacked;
                        r.set_stats_flag(SYN_PAYLOAD, undo.prior.stats_flag(SYN_PAYLOAD));
                    }
                }
            });
            // Restored commitment can complete a delivery unit.
            let (start, end) = (self.intervals[a].start, self.intervals[b - 1].end);
            self.mark_dirty(start, end);
        }
        self.departure.clear(); // Generations are never rolled back.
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
        &self,
        selection: DepartureSelection,
        start: Seq,
        size: u32,
        bytes: usize,
    ) -> bool {
        if selection.retransmit || size > u32::from(u16::MAX) {
            return false;
        }
        let segments = bytes.div_ceil(size as usize);
        if segments < 2 || segments > usize::from(u16::MAX) {
            return false;
        }
        let end = start.wrapping_add(bytes as u32);
        let (first, last) = self.overlapping(start, end);
        if last != first + 1 {
            return false;
        }
        let r = &self.intervals[first];
        if r.sacked
            || r.original_lost
            || r.retransmitted
            || r.original_retransmitted()
            || r.delivered
            || r.needs_retransmit
            || r.stats_flags != 0
            || r.ptb != Ptb::None
        {
            return false;
        }
        first == 0
            || start.after(r.start)
            || self.intervals[first - 1].stats_flag(DELIVERY_END)
            || self.intervals[first - 1].end == start
    }

    // `validate_departure` of the consecutive departures of `bytes` from
    // `start` in `size`-byte segments (the last may be shorter), all
    // committed at `now` one after another. Fresh groups that fit in one
    // super-segment need at most 2 edge splits (0 when committing a whole
    // selection); retransmissions or oversized segments fall back to
    // per-segment splits.
    pub(crate) fn validate_departure_group(
        &self,
        selection: DepartureSelection,
        start: Seq,
        size: u32,
        bytes: usize,
        now: u64,
    ) -> bool {
        if size == 0 || bytes == 0 || bytes >= 1 << 31 {
            return false;
        }
        let end = start.wrapping_add(bytes as u32);
        if !self.validate_departure(selection, start, end, now) {
            return false;
        }
        if self.can_commit_as_super_segment(selection, start, size, bytes) {
            let segments = bytes.div_ceil(size as usize);
            let splits =
                usize::from(self.inside(start).is_some()) + usize::from(self.inside(end).is_some());
            // Reserve 1 slot per wire segment in `capacity` so every super-segment
            // can always split down to per-MSS granularity on loss/SACK/retransmit.
            return splits + (segments - 1) <= self.capacity.saturating_sub(self.len());
        }
        let segments = bytes.div_ceil(size as usize);
        let splits = (0..=segments)
            .filter(|&i| {
                let edge = start.wrapping_add((i * size as usize).min(bytes) as u32);
                self.inside(edge).is_some()
            })
            .count();
        splits <= self.capacity.saturating_sub(self.len())
    }

    pub(crate) fn commit_departure(
        &mut self,
        selection: DepartureSelection,
        start: Seq,
        end: Seq,
        now: u64,
    ) -> bool {
        if !self.validate_departure(selection, start, end, now) {
            return false;
        }
        self.commit_validated_departure(selection, start, end, now);
        true
    }

    // The whole original just appended by record_transmission, leaving at
    // selection time. With the owner exclusively held, all its sequence
    // bounds, flags and timestamps are already those of the wire packet.
    pub(crate) fn commit_new_packet(&mut self, selection: DepartureSelection) -> bool {
        let DepartureSelection {
            start,
            end,
            selected: now,
            ..
        } = selection;
        debug_assert!(self.validate_departure(selection, start, end, now));
        debug_assert!(!selection.retransmit);
        debug_assert!(!self.intervals.is_empty());
        let Some(index) = self.intervals.len().checked_sub(1) else {
            return false;
        };
        let prior = index.checked_sub(1).map(|i| &self.intervals[i]);
        if self.intervals.originals == index
            && prior.is_none_or(|r| r.end == start && r.sent <= now)
        {
            let from = prior.map_or(start, |r| r.last_seg_start());
            let tail = &mut self.intervals[index];
            debug_assert!(tail.start == start && tail.end == end && tail.original_sent == now);
            debug_assert!(tail.original_wire_start == start && tail.original_wire_end == end);
            debug_assert_eq!(tail.stats_flags, 0);
            tail.set_departure_committed(true);
            tail.set_stats_flag(DELIVERY_END, true);
            self.intervals.originals = index + 1;
            self.tally.units.unacked += 1;
            self.mark_dirty(from, end);
            self.verify();
            true
        } else {
            self.commit_validated_departure(selection, start, end, now)
        }
    }

    // `commit_departure` of a departure `validate_departure` accepted, with
    // the intervals unchanged since. Each departure of a selection accepted
    // in parts (an MTU repair's frames) becomes its own entry, split off at
    // its edges. An edge that finds no free entry leaves its entry whole:
    // the entry is committed once the part reaching its end departs, at that
    // part's time and as one transmission, as Linux keeps one skb with one
    // timestamp for the segments of a GSO skb it could not fragment. That is
    // RACK's conservative side: a later transmission time detects loss
    // later, and the whole entry must be acknowledged.
    // Returns true only on the whole-new-packet fast path, where the
    // entire recorded packet is submitted unchanged, keeping its packet
    // counts and the length used by PTO scheduling. Returns false
    // conservatively whenever the slow path runs.
    pub(crate) fn commit_validated_departure(
        &mut self,
        selection: DepartureSelection,
        start: Seq,
        end: Seq,
        now: u64,
    ) -> bool {
        debug_assert!(self.validate_departure(selection, start, end, now));
        // Committing a whole new packet preserves the wire packet, its
        // length and its loss counts. It closes one delivery unit when the
        // previous unit is already closed. Cuts, retries and coalesced
        // units need the accounting walk below.
        if !selection.retransmit
            && let Some(tail) = self.intervals.last()
            && (tail.start, tail.end) == (start, end)
            && (tail.original_wire_start, tail.original_wire_end) == (start, end)
            && (tail.transmission_start, tail.transmission_end) == (start, end)
            && !tail.sacked
            && !tail.original_lost
            && tail.stats_flags & (DIAGNOSTIC_RETRY | DELIVERY_END) == 0
        {
            let index = self.intervals.len() - 1;
            let previous = index.checked_sub(1).map(|i| &self.intervals[i]);
            if previous.is_none_or(|r| r.stats_flag(DELIVERY_END)) {
                let extend = self.intervals.originals == index
                    && (selection.start, selection.end) == (start, end)
                    && previous.is_none_or(|r| r.end == start && r.sent <= now)
                    && !tail.delivered
                    && !tail.retransmitted
                    && !tail.original_retransmitted()
                    && !tail.needs_retransmit
                    && tail.stats_flags == 0;
                let from = previous
                    .filter(|r| r.end == start)
                    .map_or(start, |r| r.last_seg_start());
                Self::depart(&mut self.intervals[index], selection, start, end, now);
                if extend {
                    self.intervals.originals = index + 1;
                }
                self.tally.units.unacked += 1;
                self.mark_dirty(from, end);
                self.verify();
                return true;
            }
        }
        // The usual departure is one whole interval, which neither edge
        // splits.
        let i = self.locate(start);
        let (first, last) = if i < self.intervals.len()
            && self.intervals[i].start == start
            && self.intervals[i].end == end
        {
            (i, i + 1)
        } else {
            // Nothing allocates; a split that would take a SPARE entry, which
            // retransmissions and cumulative ACKs need, coalesces.
            for edge in [start, end] {
                if self.len() + SPARE < self.capacity {
                    self.split(edge);
                }
            }
            self.overlapping(start, end)
        };
        let previous = first
            .checked_sub(1)
            .filter(|&i| self.intervals[i].end == start);
        let from = previous.unwrap_or(first);
        let commit = |s: &mut Self| {
            // Repacketize delivery units only after actual acceptance. Keep the
            // untouched prefix/suffix as separate queued units; do not tie their
            // completion to an overwritten latest-transmission sequence range.
            if let Some(previous) = previous
                && !s.intervals[previous].stats_flag(DELIVERY_END)
            {
                s.intervals[previous].set_stats_flag(DELIVERY_END, true);
            }
            // An entry starting before `start` holds earlier parts of the
            // same selection, which departed already.
            for r in s.intervals.range_mut(first, last) {
                if !r.end.after(end) {
                    let from = if start.after(r.start) { r.start } else { start };
                    Self::depart(r, selection, from, end, now);
                }
            }
        };
        // A departure of one whole interval that keeps its original packet
        // (a retransmission, or the original as selected), whose unit starts
        // at it and either ends there or is the open one after the last
        // unit, changes only that interval's sums and its own unit: the
        // usual departure, of the newest entry.
        let r = &self.intervals[first];
        if last == first + 1
            && r.start == start
            && r.end == end
            && (selection.retransmit
                || (r.original_wire_start, r.original_wire_end) == (start, end))
            && (first == 0 || self.intervals[first - 1].stats_flag(DELIVERY_END))
            && (r.stats_flag(DELIVERY_END) || last == self.intervals.len())
        {
            // A whole interval keeps its length, SACK/loss state and original
            // packet counts. Only its transmission length and its delivery
            // unit can change. The preceding unit already ends at the edge.
            let unit = |r: &Interval| {
                let mut counts = Counts::default();
                if r.stats_flag(DELIVERY_END) {
                    Run::EMPTY.unit(r).add_to(&mut counts);
                }
                counts
            };
            let short_before = self.short_count(r);
            let unit_before = unit(r);
            let r = &mut self.intervals[first];
            Self::depart(r, selection, start, end, now);
            self.tally.units.apply(unit_before, unit(r));
            self.tally.short = self.tally.short - short_before
                + u32::from(end.distance_from(start) < self.short_mss);
        } else {
            self.retally(from, last, commit);
        }
        if !selection.retransmit && last == first + 1 && self.can_extend_originals(first) {
            self.intervals.originals = first + 1;
        }
        // Commitment and the new unit edges at both ends can complete a
        // delivery unit the scoreboard already covers.
        let dirty_start = previous.map_or(self.intervals[first].start, |p| {
            self.intervals[p].last_seg_start()
        });
        let dirty_end = self
            .intervals
            .range(last, self.intervals.len())
            .next()
            .map_or(end, |r| r.first_seg_end());
        self.mark_dirty(dirty_start, dirty_end);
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
            && r.departure_committed()
            && !r.retransmitted
            && !r.original_retransmitted()
            && !r.delivered
            && !r.sacked
            && !r.original_lost
            && !r.needs_retransmit
            && r.stats_flags == DELIVERY_END
            && (index == 0 || {
                let prev = &self.intervals[index - 1];
                prev.end == r.start && prev.sent <= r.sent
            })
    }

    // Records r, inside the departure [start, end), as departed at now.
    fn depart(r: &mut Interval, selection: DepartureSelection, start: Seq, end: Seq, now: u64) {
        r.set_stats_flag(DELIVERY_END, r.end == end);
        if selection.retransmit {
            r.set_stats_flag(SYN_PAYLOAD, false);
        }
        r.set_stats_flag(DIAGNOSTIC_RETRY, selection.retransmit);
        r.set_stats_flag(DIAGNOSTIC_LOST, false);
        if !r.stats_flag(PACKET_DELIVERED) {
            r.set_stats_flag(PACKET_INCLUDES_FIN, false);
        }
        r.sent = now;
        // Even a sub-TS-tick delay separates encoding from departure.
        r.set_timestamp_eligible(r.timestamp_eligible() && now == selection.selected);
        r.transmission_start = start;
        r.transmission_end = end;
        r.set_departure_committed(true);
        if !selection.retransmit {
            r.original_wire_start = start;
            r.original_wire_end = end;
            r.original_sent = now;
        }
    }

    // `commit_validated_departure` of each departure of a group
    // `validate_departure_group` accepted, in order, with the intervals
    // unchanged since. Fresh groups commit as a single super-segment
    // (`gso_segs`, `gso_size`) in O(1) while preserving `originals`;
    // retransmissions or oversized segments fall back to per-segment splits.
    pub(crate) fn commit_validated_group(
        &mut self,
        selection: DepartureSelection,
        start: Seq,
        size: u32,
        bytes: usize,
        now: u64,
    ) {
        debug_assert!(self.validate_departure_group(selection, start, size, bytes, now));
        let end = start.wrapping_add(bytes as u32);
        if bytes <= size as usize {
            self.commit_validated_departure(selection, start, end, now);
            return;
        }
        if self.can_commit_as_super_segment(selection, start, size, bytes) {
            self.commit_validated_super_segment(selection, start, end, size as u16, bytes, now);
            return;
        }
        let edge = |k: usize| start.wrapping_add((k * size as usize).min(bytes) as u32);
        // Everything the commits change lies in [from, last) and its
        // pieces; the hull's packet and unit edges are unchanged intervals,
        // which the splits only shift.
        let (mut first, last) = self.overlapping(start, end);
        let from = first
            .checked_sub(1)
            .filter(|&i| self.intervals[i].end == start)
            .unwrap_or(first);
        let hull = self.hull(from, last);
        let before = self.contribution(hull);
        let len = self.intervals.len();
        if start.after(self.intervals[first].start) {
            self.divide(first, start);
            first += 1;
        }
        // The first commit's previous unit ends at start.
        let mut previous = first
            .checked_sub(1)
            .filter(|&i| self.intervals[i].end == start);
        if let Some(previous) = previous
            && !self.intervals[previous].stats_flag(DELIVERY_END)
        {
            self.intervals[previous].set_stats_flag(DELIVERY_END, true);
        }
        let mut i = first;
        for k in 0..bytes.div_ceil(size as usize) {
            let (a, b) = (edge(k), edge(k + 1));
            // Segment k's commit splits only at b: a is the last one's end.
            let dirty_start = self.intervals[previous.unwrap_or(i)].start;
            while i < self.intervals.len() && !self.intervals[i].end.after(b) {
                Self::depart(&mut self.intervals[i], selection, a, b, now);
                i += 1;
            }
            if i < self.intervals.len() && b.after(self.intervals[i].start) {
                self.divide(i, b);
                Self::depart(&mut self.intervals[i], selection, a, b, now);
                i += 1;
            }
            // As that commit marks: through the interval after the segment,
            // which later segments' splits have not divided yet.
            let dirty_end = self
                .intervals
                .range(i, self.intervals.len())
                .next()
                .map_or(b, |r| r.end);
            self.mark_dirty(dirty_start, dirty_end);
            previous = Some(i - 1);
        }
        if !selection.retransmit {
            while self.intervals.originals < i
                && self.can_extend_originals(self.intervals.originals)
            {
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

    // O(1) super-segment commit for a validated fresh GSO group.
    fn commit_validated_super_segment(
        &mut self,
        selection: DepartureSelection,
        start: Seq,
        end: Seq,
        gso_size: u16,
        bytes: usize,
        now: u64,
    ) {
        let gso_segs = bytes.div_ceil(usize::from(gso_size)) as u16;
        let index = self.locate(start);
        // Fast path: committing the whole tail uncommitted interval in place.
        if index + 1 == self.intervals.len()
            && self.intervals[index].start == start
            && self.intervals[index].end == end
        {
            let previous = index.checked_sub(1).map(|i| &self.intervals[i]);
            if previous.is_none_or(|r| r.stats_flag(DELIVERY_END)) {
                let extend = self.intervals.originals == index
                    && previous.is_none_or(|r| r.end == start && r.sent <= now);
                let from = previous
                    .filter(|r| r.end == start)
                    .map_or(start, |r| r.last_seg_start());
                let short_before = self.short_count(&self.intervals[index]);
                let tail = &mut self.intervals[index];
                Self::depart(tail, selection, start, end, now);
                tail.gso_segs = gso_segs;
                tail.gso_size = gso_size;
                self.super_extra += u32::from(gso_segs - 1);
                let short_after = self.short_count(&self.intervals[index]);
                if extend {
                    self.intervals.originals = index + 1;
                }
                self.tally.short = self.tally.short - short_before + short_after;
                self.tally.packets.unacked += u32::from(gso_segs) - 1;
                self.tally.units.unacked += u32::from(gso_segs);
                self.mark_dirty(from, end);
                self.verify();
                return;
            }
        }
        // General super-segment path: split at `start` and/or `end` (0..2 splits),
        // commit the middle interval as a super-segment, and preserve `originals`
        // when the committed super-segment immediately follows `originals`.
        let mut first = index;
        let from = first
            .checked_sub(1)
            .filter(|&i| self.intervals[i].end == start)
            .unwrap_or(first);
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
        let previous = first
            .checked_sub(1)
            .filter(|&i| self.intervals[i].end == start);
        if let Some(prev) = previous
            && !self.intervals[prev].stats_flag(DELIVERY_END)
        {
            self.intervals[prev].set_stats_flag(DELIVERY_END, true);
        }
        {
            let r = &mut self.intervals[first];
            Self::depart(r, selection, start, end, now);
            r.gso_segs = gso_segs;
            r.gso_size = gso_size;
        }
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
        let dirty_start = previous.map_or(start, |p| self.intervals[p].last_seg_start());
        let dirty_end = self
            .intervals
            .range(first + 1, self.intervals.len())
            .next()
            .map_or(end, |r| r.first_seg_end());
        self.mark_dirty(dirty_start, dirty_end);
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
    pub(crate) fn transmit(&mut self, start: Seq, end: Seq, now: u64, retransmit: bool) {
        self.record_transmission(start, end, now, retransmit, false);
    }

    pub(crate) fn record_transmission(
        &mut self,
        start: Seq,
        end: Seq,
        now: u64,
        retransmit: bool,
        originally_in_window: bool,
    ) {
        self.record::<false, false>(start, end, now, retransmit, originally_in_window);
    }

    // An original submitted at the instant of selection. It can be
    // appended with its final wire bounds, timestamp and delivery-unit
    // boundary in one write.
    #[inline(always)]
    pub(crate) fn record_submitted_original(
        &mut self,
        start: Seq,
        end: Seq,
        now: u64,
        originally_in_window: bool,
    ) -> bool {
        self.record_submitted_original_inner::<false>(start, end, now, originally_in_window)
    }

    #[inline(always)]
    fn record_submitted_original_inner<const STAGED: bool>(
        &mut self,
        start: Seq,
        end: Seq,
        now: u64,
        originally_in_window: bool,
    ) -> bool {
        // Fast path for the steady 1-in-flight request/response case: empty
        // valid ledger records directly into `Single` without touching cold
        // tail fields (`super_extra`) or outlining `record::<true, STAGED>`.
        if !self.departure.is_single()
            && self.intervals.is_empty()
            && self.fallback.is_none()
            && self.capacity != 0
            && let Some(generation) = self.departure.generation.checked_add(1)
        {
            self.departure = RecordedDeparture {
                generation,
                start,
                end,
                selected: now,
                kind: DepartureKind::Single {
                    originally_in_window,
                    gso_segs: 1,
                    gso_size: 0,
                },
            };
            self.mark_dirty(start, end);
            if !STAGED {
                self.verify();
            }
            return true;
        }
        self.record::<true, STAGED>(start, end, now, false, originally_in_window)
    }

    /// Record a batch of submitted original flights (scalar segments with
    /// `gso_size == 0` and GSO super-segments with `gso_size > 0`) 1:1 in O(N),
    /// running full ledger invariant verification once at the batch boundary
    /// (while retaining immediate verification on any non-clean append path).
    #[cold]
    #[inline(never)]
    pub(crate) fn record_submitted_flights_batch<I>(&mut self, items: I)
    where
        I: IntoIterator<Item = (Seq, Seq, u16, u64, bool)>,
    {
        for (start, end, gso_size, now, originally_in_window) in items {
            if gso_size == 0 || end.distance_from(start) <= u32::from(gso_size) {
                self.record_submitted_original_inner::<true>(
                    start,
                    end,
                    now,
                    originally_in_window,
                );
            } else {
                self.record_submitted_group_inner::<true>(
                    start,
                    end,
                    u32::from(gso_size),
                    now,
                    originally_in_window,
                );
            }
        }
        self.verify();
    }

    // GSO counterpart of `record_submitted_original`: commits a freshly
    // submitted GSO group `[start, end)` segmented into `gso_size`-byte
    // physical wire segments (the last may be shorter) at `now` in O(1) as
    // a single super-segment entry (or `Single` when empty), advancing
    // `originals`. Delegates to `record_submitted_original` when
    // `gso_size == 0 || bytes <= gso_size`. Returns `true` on the contiguous
    // whole-original fast path.
    #[allow(dead_code)] // Additive Phase 2 hook for Connection::submit_immediate_group_in
    pub(crate) fn record_submitted_group(
        &mut self,
        start: Seq,
        end: Seq,
        gso_size: u32,
        now: u64,
        originally_in_window: bool,
    ) -> bool {
        self.record_submitted_group_inner::<false>(start, end, gso_size, now, originally_in_window)
    }

    fn record_submitted_group_inner<const STAGED: bool>(
        &mut self,
        start: Seq,
        end: Seq,
        gso_size: u32,
        now: u64,
        originally_in_window: bool,
    ) -> bool {
        let bytes = end.distance_from(start);
        if gso_size == 0 || bytes <= gso_size {
            return self.record_submitted_original_inner::<STAGED>(
                start,
                end,
                now,
                originally_in_window,
            );
        }
        let segs = bytes.div_ceil(gso_size);
        if gso_size > u32::from(u16::MAX) || segs > u32::from(u16::MAX) {
            self.record_transmission(start, end, now, false, originally_in_window);
            if let Some(sel) = self.departure_selection() {
                if self.validate_departure_group(sel, start, gso_size, bytes as usize, now) {
                    self.commit_validated_group(sel, start, gso_size, bytes as usize, now);
                } else {
                    self.abandon(end);
                }
            }
            return false;
        }
        let gso_segs = segs as u16;
        let gso_size16 = gso_size as u16;
        self.settle();
        if let Some(generation) = self.departure.generation.checked_add(1) {
            self.departure = RecordedDeparture {
                generation,
                start,
                end,
                selected: now,
                kind: DepartureKind::Original,
            };
        } else {
            self.departure.clear();
        }
        if let Some(boundary) = self.fallback {
            self.departure.clear();
            if end.after(boundary) {
                self.fallback = Some(end);
            }
            return true;
        }
        let needed = if matches!(self.departure.kind, DepartureKind::Absent) {
            1
        } else {
            usize::from(gso_segs)
        };
        if self.len() + needed <= self.capacity {
            debug_assert_eq!(self.capacity, self.intervals.capacity());
            let previous = self.intervals.last();
            let committed = !matches!(self.departure.kind, DepartureKind::Absent)
                && self.intervals.originals == self.intervals.len()
                && previous.is_none_or(|r| r.end == start && r.sent <= now);
            if committed {
                let Some(previous) = previous else {
                    self.departure.kind = DepartureKind::Single {
                        originally_in_window,
                        gso_segs,
                        gso_size: gso_size16,
                    };
                    self.mark_dirty(start, end);
                    if !STAGED {
                        self.verify();
                    }
                    return true;
                };
                let from = previous.last_seg_start();
                #[cfg(debug_assertions)]
                let (index, mut expected, extra) =
                    (self.intervals.len(), self.tally, self.super_extra);
                self.tally_original_group(bytes, gso_segs, gso_size16);
                self.intervals.push(Interval::original_group(
                    start,
                    end,
                    gso_segs,
                    gso_size16,
                    now,
                    originally_in_window,
                    true,
                ));
                self.super_extra += u32::from(gso_segs - 1);
                self.intervals.originals = self.intervals.len();
                self.mark_dirty(from, end);
                #[cfg(debug_assertions)]
                if !STAGED {
                    debug_assert!(!self.departure.is_single());
                    debug_assert_eq!(self.intervals.originals, index + 1);
                    debug_assert_eq!(self.intervals.len(), index + 1);
                    debug_assert_eq!(self.super_extra, extra + u32::from(gso_segs - 1));
                    debug_assert_eq!(self.intervals[index].gso_segs, gso_segs);
                    debug_assert!(!self.same_packet(index - 1, index));
                    debug_assert!(self.intervals[index - 1].stats_flag(DELIVERY_END));
                    self.verify_boundary(index);
                    let appended = (index, index + 1);
                    expected.apply(
                        Tally::default(),
                        self.contribution(Hull {
                            items: appended,
                            packets: appended,
                            units: appended,
                        }),
                    );
                    debug_assert_eq!(self.tally, expected);
                }
                true
            } else {
                self.push(Interval::original(
                    start,
                    end,
                    now,
                    originally_in_window,
                    false,
                ));
                if let Some(selection) = self.departure_selection() {
                    if self.validate_departure_group(
                        selection,
                        start,
                        gso_size,
                        bytes as usize,
                        now,
                    ) {
                        self.commit_validated_group(
                            selection,
                            start,
                            gso_size,
                            bytes as usize,
                            now,
                        );
                    } else {
                        self.abandon(end);
                    }
                    return false;
                }
                self.verify();
                true
            }
        } else {
            self.abandon(end);
            self.verify();
            true
        }
    }

    fn record<const SUBMITTED: bool, const STAGED: bool>(
        &mut self,
        start: Seq,
        end: Seq,
        now: u64,
        retransmit: bool,
        originally_in_window: bool,
    ) -> bool {
        self.settle();
        if let Some(generation) = self.departure.generation.checked_add(1) {
            self.departure = RecordedDeparture {
                generation,
                start,
                end,
                selected: now,
                kind: if retransmit {
                    DepartureKind::Retransmit
                } else {
                    DepartureKind::Original
                },
            };
        } else {
            self.departure.clear();
        }
        if let Some(boundary) = self.fallback {
            self.departure.clear();
            if end.after(boundary) {
                self.fallback = Some(end);
            }
            return true;
        }
        if retransmit {
            if !self.split(start) || !self.split(end) {
                let boundary = self.intervals.last().map_or(end, |r| r.end);
                self.abandon(boundary);
                return true;
            }
            // If a single retransmission spans an entire multi-segment
            // super-segment, materialize its wire segments so original_wire
            // identities stay intact across retransmission.
            let (mut first, mut last) = self.overlapping(start, end);
            let mut idx = first;
            while idx < last {
                if self.intervals[idx].is_super() {
                    let added = usize::from(self.intervals[idx].gso_segs) - 1;
                    self.expand_super(idx);
                    last += added;
                    idx += added + 1;
                } else {
                    idx += 1;
                }
            }
            (first, last) = self.overlapping(start, end);
            if first < last {
                let (a, b) = (self.packet_start(first), self.packet_end(last));
                let unsacked = self.edit(a, b, |s| {
                    for r in s.intervals.range_mut(a, b) {
                        r.set_original_retransmitted(true);
                    }
                    let mut unsacked = false;
                    for r in s.intervals.range_mut(first, last) {
                        if !start.after(r.start) && !r.end.after(end) {
                            unsacked |= r.sacked;
                            r.set_stats_flag(SYN_PAYLOAD, false);
                            r.transmission_start = start;
                            r.transmission_end = end;
                            r.sent = now;
                            r.set_timestamp_eligible(true);
                            r.set_departure_committed(false);
                            r.retransmitted = true;
                            r.set_loss_response_pending(true);
                            r.needs_retransmit = false;
                            r.sacked = false;
                        }
                    }
                    unsacked
                });
                // The scoreboard still covers these: the next ACK marks them again.
                if unsacked {
                    self.mark_dirty(start, end);
                }
            }
        } else if self.len() < self.capacity {
            debug_assert_eq!(self.capacity, self.intervals.capacity());
            let previous = if SUBMITTED {
                self.intervals.last()
            } else {
                None
            };
            let committed = SUBMITTED
                && !matches!(self.departure.kind, DepartureKind::Absent)
                && self.intervals.originals == self.intervals.len()
                && previous.is_none_or(|r| r.end == start && r.sent <= now);
            if committed {
                let Some(previous) = previous else {
                    self.departure.kind = DepartureKind::Single {
                        originally_in_window,
                        gso_segs: 1,
                        gso_size: 0,
                    };
                    self.mark_dirty(start, end);
                    if !STAGED {
                        self.verify();
                    }
                    return true;
                };
                let from = previous.last_seg_start();
                #[cfg(debug_assertions)]
                let (index, mut expected, extra) =
                    (self.intervals.len(), self.tally, self.super_extra);
                self.tally_original(end.distance_from(start));
                self.intervals.push(Interval::original(
                    start,
                    end,
                    now,
                    originally_in_window,
                    true,
                ));
                self.intervals.originals = self.intervals.len();
                self.mark_dirty(from, end);
                #[cfg(debug_assertions)]
                if !STAGED {
                    debug_assert!(!self.departure.is_single());
                    debug_assert_eq!(self.intervals.originals, index + 1);
                    debug_assert_eq!(self.intervals.len(), index + 1);
                    debug_assert_eq!(self.super_extra, extra);
                    debug_assert_eq!(self.intervals[index].gso_segs, 1);
                    debug_assert!(!self.same_packet(index - 1, index));
                    debug_assert!(self.intervals[index - 1].stats_flag(DELIVERY_END));
                    self.verify_boundary(index);
                    let appended = (index, index + 1);
                    expected.apply(
                        Tally::default(),
                        self.contribution(Hull {
                            items: appended,
                            packets: appended,
                            units: appended,
                        }),
                    );
                    debug_assert_eq!(self.tally, expected);
                }
                return true;
            } else {
                self.push(Interval::original(
                    start,
                    end,
                    now,
                    originally_in_window,
                    false,
                ));
                if SUBMITTED && let Some(selection) = self.departure_selection() {
                    return self.commit_new_packet(selection);
                }
            }
        } else {
            self.abandon(end);
        }
        self.verify();
        true
    }

    fn tally_original(&mut self, bytes: u32) {
        self.tally.pipe += bytes;
        self.tally.short += u32::from(bytes < self.short_mss);
        self.tally.packets.unacked += 1;
        self.tally.units.unacked += 1;
    }

    fn tally_original_group(&mut self, bytes: u32, gso_segs: u16, gso_size: u16) {
        self.tally.pipe += bytes;
        let short = if gso_segs <= 1 {
            u32::from(bytes < self.short_mss)
        } else {
            let sz = u32::from(gso_size);
            if sz < self.short_mss {
                u32::from(gso_segs)
            } else {
                let tail = bytes - u32::from(gso_segs - 1) * sz;
                u32::from(tail < self.short_mss)
            }
        };
        self.tally.short += short;
        self.tally.packets.unacked += u32::from(gso_segs);
        self.tally.units.unacked += u32::from(gso_segs);
    }

    // Splits any super-segment overlapping `[start, end)` only at virtual
    // segment boundaries that isolate the maximal run of complete wire segments
    // wholly inside `[start, end)` (never splitting mid-segment).
    fn isolate_super_segments_within(&mut self, start: Seq, end: Seq) {
        if !end.after(start) {
            return;
        }
        // Left boundary: if `start` falls strictly inside a super-segment, split
        // at the first virtual segment boundary >= `start` (if strictly inside).
        if let Some(i) = self.inside(start) {
            let r = self.intervals[i];
            if r.is_super() {
                let sz = u32::from(r.gso_size);
                let first_k = start.distance_from(r.start).div_ceil(sz);
                if first_k < u32::from(r.gso_segs) {
                    let edge = r.start.wrapping_add(first_k * sz);
                    if !edge.after(end) {
                        let ok = self.split(edge);
                        debug_assert!(ok);
                    }
                }
            }
        }
        // Right boundary: if `end` falls strictly inside a super-segment, split
        // at the last virtual segment boundary <= `end` (if strictly inside).
        if let Some(i) = self.inside(end) {
            let r = self.intervals[i];
            if r.is_super() {
                let sz = u32::from(r.gso_size);
                let last_k = end.distance_from(r.start) / sz;
                if last_k > 0 {
                    let edge = r.start.wrapping_add(last_k * sz);
                    if !start.after(edge) {
                        let ok = self.split(edge);
                        debug_assert!(ok);
                    }
                }
            }
        }
    }

    // Returns whether an already-delivered data-only unit cannot also supply
    // the new FIN's delivery credit. Keep that control credit in Connection.
    pub(crate) fn record_fin_payload(&mut self, start: Seq, end: Seq) -> bool {
        self.settle();
        self.isolate_super_segments_within(start, end);
        let mut all_credited = true;
        let mut fin_credited = false;
        let (first, last) = self.overlapping(start, end);
        for r in self.intervals.range_mut(first, last) {
            if !start.after(r.start) && !r.end.after(end) {
                all_credited &= r.stats_flag(PACKET_DELIVERED);
                fin_credited |= r.stats_flag(PACKET_DELIVERED) && r.stats_flag(PACKET_INCLUDES_FIN);
                if !r.stats_flag(PACKET_DELIVERED) {
                    r.set_stats_flag(PACKET_INCLUDES_FIN, true);
                }
            }
        }
        self.mark_dirty(start, end);
        all_credited && !fin_credited
    }

    // Statistics use queued packetization units, as opposed to unknowable
    // physical-copy attribution. Resegmentation changes their boundaries;
    // per-byte credit survives SACK reneging and prevents repeated delivery.
    fn acknowledge_units(
        &mut self,
        ack: Seq,
        scoreboard: Option<&Scoreboard>,
        ranges: &[(usize, usize)],
    ) {
        // Whole units only: widen each range to the units it touches.
        let mut done = 0;
        for &(a, b) in ranges {
            if a >= b {
                continue;
            }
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

    fn acknowledge_unit(
        &mut self,
        ack: Seq,
        scoreboard: Option<&Scoreboard>,
        start: usize,
        end: usize,
    ) {
        let complete = self.intervals.range(start, end + 1).all(|r| {
            r.departure_committed()
                && (!r.end.after(ack)
                    || scoreboard.is_some_and(|s| {
                        s.unsacked_bytes(if r.start.after(ack) { r.start } else { ack }, r.end) == 0
                    }))
        });
        if complete {
            let newly_delivered = self
                .intervals
                .range(start, end + 1)
                .any(|r| !r.stats_flag(PACKET_DELIVERED) && !r.stats_flag(SYN_PAYLOAD));
            let includes_fin = self
                .intervals
                .range(start, end + 1)
                .any(|r| r.stats_flag(PACKET_INCLUDES_FIN));
            if newly_delivered && self.delivered_segments_valid {
                let units = if start == end {
                    u64::from(self.intervals[start].gso_segs)
                } else {
                    1
                };
                self.delivered_segments = self.delivered_segments.saturating_add(units);
            }
            for r in self.intervals.range_mut(start, end + 1) {
                r.set_stats_flag(PACKET_DELIVERED, true);
                if includes_fin && newly_delivered {
                    r.set_stats_flag(PACKET_INCLUDES_FIN, true);
                }
            }
        }
    }

    // SYN and its payload share one wire packet, counted by Connection when
    // the SYN is acknowledged. A subsequent data repair is a distinct packet.
    pub(crate) fn record_syn_payload(&mut self, start: Seq, end: Seq) {
        self.settle();
        self.isolate_super_segments_within(start, end);
        let (first, mut last) = self.overlapping(start, end);
        let mut idx = first;
        while idx < last {
            let r = self.intervals[idx];
            if r.is_super() && !start.after(r.start) && !r.end.after(end) {
                let added = usize::from(r.gso_segs) - 1;
                self.expand_super(idx);
                last += added;
                idx += added + 1;
            } else {
                idx += 1;
            }
        }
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
    //= reason=Ambiguous original pieces cannot qualify; retransmitted range requires full coverage, RTT >= minimum and matching normalized local-tick TSecr when timestamps negotiated. Equality check is stricter than merely rejecting old echoes.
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
    pub(crate) fn acknowledge_within(
        &mut self,
        ack: Seq,
        high: Seq,
        scoreboard: &mut Scoreboard,
        now: u64,
        echo: Option<u32>,
        timestamps: Option<TimestampGranularity>,
        mss: u32,
        dsack: bool,
        bound: SplitBound,
    ) -> u32 {
        self.settle();
        // With no SACK ranges, only the cumulative prefix can supply
        // delivery evidence. Whole intervals can be retired directly,
        // including when more packets follow them in the flight.
        if scoreboard.is_empty() && self.valid() {
            let count = if self.ledger_covered_by(ack) {
                self.intervals.len()
            } else {
                self.locate(ack)
            };
            if count == self.intervals.len() || !ack.after(self.intervals[count].start) {
                return self.acknowledge_in_order(
                    InOrderAck::Prefix(count),
                    ack,
                    high,
                    scoreboard,
                    now,
                    echo,
                    timestamps,
                    mss,
                    dsack,
                );
            }
            if count < self.intervals.originals && self.intervals[count].is_super() {
                let first = self.intervals[0].start;
                let r = &self.intervals[count];
                let offset = ack.distance_from(r.start);
                let size = u32::from(r.gso_size);
                if offset % size == 0
                    && self
                        .fack
                        .is_none_or(|fack| first == fack || first.after(fack) && ack.after(fack))
                {
                    let trim_segs = (offset / size) as u16;
                    return self.acknowledge_in_order(
                        InOrderAck::PrefixTrim { count, trim_segs },
                        ack,
                        high,
                        scoreboard,
                        now,
                        echo,
                        timestamps,
                        mss,
                        dsack,
                    );
                }
            }
        }
        self.ack_sample = None;
        self.reo_grew = false;
        // Earlier ACKs marked every interval the scoreboard then covered.
        // Only the cumulative prefix, newly SACKed ranges and ranges changed
        // here since can hold work; without a record, visit everything.
        let fresh = scoreboard.take_fresh();
        let scoreboard = &*scoreboard;
        let mut spans = [(Seq(0), Seq(0)); SPANS];
        let mut count = 0;
        let mut fresh_from = 0;
        let everything = self.rescan || fresh.is_none();
        if let Some(base) = self.intervals.first().map(|r| r.start) {
            if everything {
                spans[0] = (base, self.intervals.last().unwrap().end);
                count = 1;
            } else {
                spans[0] = (base, ack);
                count = 1;
                for &span in &self.dirty[..self.dirty_len] {
                    spans[count] = span;
                    count += 1;
                }
                fresh_from = count;
                let (fresh, len) = fresh.unwrap();
                for &span in &fresh[..len] {
                    spans[count] = span;
                    count += 1;
                }
            }
        }
        self.dirty_len = 0;
        self.rescan = false;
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
        // Edges of ranges that existed at the last ACK were split then,
        // or refused.
        let advice = scoreboard.ranges();
        let (mut first, mut last) = (0, advice.len());
        if !everything && let Some(&(base, _)) = advice.first() {
            // Offsets from the lowest range; a span reaching below it counts from 0.
            let offset = |seq: Seq| {
                Some(seq.distance_from(base))
                    .filter(|&d| d < 1 << 31)
                    .unwrap_or(0)
            };
            let fresh = &spans[fresh_from..count];
            // Only ranges touching a fresh span.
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
        let mut walk = AckWalk {
            delivered: 0,
            newest: None,
            prior_fack: self.fack,
            sack_reordered: false,
            cumulative_reordered: false,
        };
        let input = AckInput {
            ack,
            scoreboard,
            now,
            echo,
            timestamps,
            mss,
        };
        // After the splits, every interval lies wholly in or out of a range
        // (and any super-segment split by ack/SACK is now isolated so
        // acknowledge_units credits each covered wire segment accurately).
        let (ranges, len) = self.index_ranges(&spans[..count]);
        self.acknowledge_units(ack, Some(scoreboard), &ranges[..len]);
        for &(a, b) in &ranges[..len] {
            let mut i = a;
            while i < b {
                if !self.newly_covered(i, &input) {
                    i += 1;
                    continue;
                }
                let mut j = i + 1;
                while j < b && self.newly_covered(j, &input) {
                    j += 1;
                }
                self.edit(i, j, |s| {
                    for k in i..j {
                        s.deliver::<false>(k, &input, &mut walk);
                    }
                });
                i = j;
            }
        }
        #[cfg(debug_assertions)]
        for i in 0..self.intervals.len() {
            debug_assert!(!self.newly_covered(i, &input));
        }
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
    #[inline]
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
            if let Some(s) = self.single() {
                return (!s.end.after(ack)).then_some(InOrderAck::Single(s));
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

    #[inline(never)]
    fn in_order_prefix(&self, low: Seq, ack: Seq, high: Seq) -> Option<InOrderAck> {
        if let Some(s) = self.single() {
            if s.start != low || s.end != high {
                return None;
            }
            if ack == low {
                let first_end = s.first_seg_end();
                return self
                    .latest
                    .is_none_or(|(sent, edge)| {
                        sent < s.sent
                            || sent == s.sent
                                && first_end.at_or_after(edge)
                                && s.end.at_or_after(edge)
                    })
                    .then_some(InOrderAck::Prefix(0));
            }
            if s.is_super()
                && ack.after(low)
                && s.end.after(ack)
                && self
                    .fack
                    .is_none_or(|fack| s.start == fack || s.start.after(fack) && ack.after(fack))
            {
                let offset = ack.distance_from(s.start);
                let size = u32::from(s.gso_size);
                if offset % size == 0 {
                    let trim_segs = (offset / size) as u16;
                    let rem_segs = s.gso_segs - trim_segs;
                    let next_first_end = if rem_segs == 1 {
                        s.end
                    } else {
                        ack.wrapping_add(size)
                    };
                    if self.latest.is_none_or(|(sent, edge)| {
                        sent < s.sent
                            || sent == s.sent
                                && next_first_end.at_or_after(edge)
                                && s.end.at_or_after(edge)
                    }) {
                        return Some(InOrderAck::SinglePartial { trim_segs });
                    }
                }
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
        if count >= len {
            return None;
        }
        let next = &self.intervals[count];
        if next.start == ack {
            let next_first_end = next.first_seg_end();
            return self
                .latest
                .is_none_or(|(sent, edge)| {
                    sent < next.sent
                        || sent == next.sent
                            && next_first_end.at_or_after(edge)
                            && tail.end.at_or_after(edge)
                })
                .then_some(InOrderAck::Prefix(count));
        }
        if next.is_super()
            && ack.after(next.start)
            && self
                .fack
                .is_none_or(|fack| low == fack || low.after(fack) && ack.after(fack))
        {
            let offset = ack.distance_from(next.start);
            let size = u32::from(next.gso_size);
            if offset % size == 0 {
                let trim_segs = (offset / size) as u16;
                let rem_segs = next.gso_segs - trim_segs;
                let next_first_end = if rem_segs == 1 {
                    next.end
                } else {
                    ack.wrapping_add(size)
                };
                if self.latest.is_none_or(|(sent, edge)| {
                    sent < next.sent
                        || sent == next.sent
                            && next_first_end.at_or_after(edge)
                            && tail.end.at_or_after(edge)
                }) {
                    return Some(InOrderAck::PrefixTrim { count, trim_segs });
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub(crate) fn acknowledge_in_order(
        &mut self,
        admitted: InOrderAck,
        ack: Seq,
        high: Seq,
        scoreboard: &mut Scoreboard,
        now: u64,
        echo: Option<u32>,
        timestamps: Option<TimestampGranularity>,
        mss: u32,
        dsack: bool,
    ) -> u32 {
        debug_assert!(admitted.count() <= self.physical_len());
        if let InOrderAck::Single(ref s) = admitted
            && self.fack.is_none_or(|fack| {
                s.start == fack || s.start.after(fack) && s.end.after(fack)
            })
        {
            // acknowledge_prefix of one committed original (scalar or super-segment).
            debug_assert!(!s.end.after(ack));
            self.begin_in_order_ack(scoreboard);
            self.departure.kind = DepartureKind::Original;
            self.fack = Some(s.end);
            if self.delivered_segments_valid {
                self.delivered_segments = self
                    .delivered_segments
                    .saturating_add(u64::from(s.gso_segs));
            }
            if s.sent >= self.sample_floor {
                self.record_delivery(s.sent, s.end, now.saturating_sub(s.sent), now, false);
            }
            self.finish_dsack_round(ack, high, dsack);
            self.verify();
            return s.end.distance_from(s.start);
        }
        self.acknowledge_in_order_other(
            admitted, ack, high, scoreboard, now, echo, timestamps, mss, dsack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn acknowledge_in_order_other(
        &mut self,
        admitted: InOrderAck,
        ack: Seq,
        high: Seq,
        scoreboard: &mut Scoreboard,
        now: u64,
        echo: Option<u32>,
        timestamps: Option<TimestampGranularity>,
        mss: u32,
        dsack: bool,
    ) -> u32 {
        match admitted {
            InOrderAck::SinglePartial { trim_segs } => {
                // Settle Single once (preserving departure_selection().start) then
                // trim the super-segment in place without splitting or retracting originals.
                self.settle_single();
                self.acknowledge_in_order_trim(0, trim_segs, ack, high, scoreboard, now, dsack)
            }
            InOrderAck::PrefixTrim { count, trim_segs } => {
                self.acknowledge_in_order_trim(count, trim_segs, ack, high, scoreboard, now, dsack)
            }
            _ => self.acknowledge_in_order_ledger(
                admitted.count(),
                ack,
                high,
                scoreboard,
                now,
                echo,
                timestamps,
                mss,
                dsack,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn acknowledge_in_order_trim(
        &mut self,
        count: usize,
        trim_segs: u16,
        ack: Seq,
        high: Seq,
        scoreboard: &mut Scoreboard,
        now: u64,
        dsack: bool,
    ) -> u32 {
        self.begin_in_order_ack(scoreboard);
        debug_assert!(count < self.intervals.originals);
        let first = self.intervals[0].start;
        let head = self.intervals[count];
        debug_assert!(head.is_super() && trim_segs > 0 && trim_segs < head.gso_segs);
        let delivered = ack.distance_from(first);
        let mut total_segs = u32::from(trim_segs);
        for r in self.intervals.range(0, count) {
            total_segs += u32::from(r.gso_segs);
        }
        self.fack = Some(ack);
        if self.delivered_segments_valid {
            self.delivered_segments = self
                .delivered_segments
                .saturating_add(u64::from(total_segs));
        }
        if head.sent >= self.sample_floor {
            self.record_delivery(head.sent, ack, now.saturating_sub(head.sent), now, false);
        }
        self.remove_prefix(count);
        // Trim the leading `trim_segs` segments of the super-segment now at slot 0
        // in place, keeping `originals` intact with zero splits or shifts.
        let trimmed_bytes = ack.distance_from(head.start);
        let trimmed_short = if u32::from(head.gso_size) < self.short_mss {
            u32::from(trim_segs)
        } else {
            0
        };
        let rem_segs = head.gso_segs - trim_segs;
        let new_head = head.slice_super(ack, head.end, rem_segs);
        self.tally.pipe -= trimmed_bytes;
        self.tally.short -= trimmed_short;
        self.tally.packets.unacked -= u32::from(trim_segs);
        self.tally.units.unacked -= u32::from(trim_segs);
        self.super_extra -= u32::from(trim_segs);
        self.intervals.replace_head_preserving_originals(new_head);
        self.finish_dsack_round(ack, high, dsack);
        self.verify();
        delivered
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn acknowledge_in_order_ledger(
        &mut self,
        count: usize,
        ack: Seq,
        high: Seq,
        scoreboard: &mut Scoreboard,
        now: u64,
        echo: Option<u32>,
        timestamps: Option<TimestampGranularity>,
        mss: u32,
        dsack: bool,
    ) -> u32 {
        self.begin_in_order_ack(scoreboard);
        if count == 0 {
            self.finish_dsack_round(ack, high, dsack);
            self.verify();
            return 0;
        }
        self.settle();
        self.acknowledge_prefix(
            count, ack, high, scoreboard, now, echo, timestamps, mss, dsack,
        )
    }

    fn begin_in_order_ack(&mut self, scoreboard: &mut Scoreboard) {
        debug_assert!(scoreboard.is_empty());
        scoreboard.discard_fresh();
        self.ack_sample = None;
        self.reo_grew = false;
        self.dirty_len = 0;
        self.rescan = false;
    }

    // A nonadvancing ordinary ACK delivers no interval or DSACK. It
    // still clears the previous ACK sample and can finish a DSACK round.
    pub(crate) fn acknowledge_unchanged(&mut self, ack: Seq, scoreboard: &mut Scoreboard) {
        self.begin_in_order_ack(scoreboard);
        self.finish_dsack_round(ack, ack, false);
        self.verify();
    }

    #[allow(clippy::too_many_arguments)]
    fn acknowledge_prefix(
        &mut self,
        count: usize,
        ack: Seq,
        high: Seq,
        scoreboard: &mut Scoreboard,
        now: u64,
        echo: Option<u32>,
        timestamps: Option<TimestampGranularity>,
        mss: u32,
        dsack: bool,
    ) -> u32 {
        if count <= self.intervals.originals {
            let first = self.intervals[0].start;
            let tail = &self.intervals[count - 1];
            if self
                .fack
                .is_none_or(|fack| first == fack || first.after(fack) && tail.end.after(fack))
            {
                // Each extent is one or more newly delivered wire packets. Contiguous
                // sequence space supplies their total bytes, and monotone
                // departures make the last packet the newest RTT candidate.
                let delivered = tail.end.distance_from(first);
                let tail_sent = tail.sent;
                let tail_end = tail.end;
                let total_segs = if count == 1 {
                    u64::from(self.intervals[0].gso_segs)
                } else {
                    self.intervals
                        .range(0, count)
                        .map(|r| u64::from(r.gso_segs))
                        .sum()
                };
                self.fack = Some(tail_end);
                if self.delivered_segments_valid {
                    self.delivered_segments = self.delivered_segments.saturating_add(total_segs);
                }
                if tail_sent >= self.sample_floor {
                    self.record_delivery(
                        tail_sent,
                        tail_end,
                        now.saturating_sub(tail_sent),
                        now,
                        false,
                    );
                }
                self.retire_delivered::<true>(count, ack, high, dsack);
                return delivered;
            }
        }
        let input = AckInput {
            ack,
            scoreboard,
            now,
            echo,
            timestamps,
            mss,
        };
        let mut walk = AckWalk {
            delivered: 0,
            newest: None,
            prior_fack: self.fack,
            sack_reordered: false,
            cumulative_reordered: false,
        };
        // Every complete unit in the prefix is cumulatively covered. A
        // unit continuing into the rest of the flight cannot be credited
        // yet. All individual interval flags in the prefix go away with
        // it, so they need no mutation or retally.
        let (mut committed, mut newly) = (true, false);
        for i in 0..count {
            let r = &self.intervals[i];
            let sacked = r.sacked;
            committed &= r.departure_committed();
            newly |= !r.stats_flag(PACKET_DELIVERED) && !r.stats_flag(SYN_PAYLOAD);
            if r.stats_flag(DELIVERY_END) {
                if committed && newly && self.delivered_segments_valid {
                    self.delivered_segments = self
                        .delivered_segments
                        .saturating_add(u64::from(r.gso_segs));
                }
                (committed, newly) = (true, false);
            }
            if !sacked {
                self.deliver::<true>(i, &input, &mut walk);
            }
        }
        self.finish_ack::<true>(walk, count, ack, high, now, dsack)
    }

    fn finish_ack<const PREFIX_ONLY: bool>(
        &mut self,
        walk: AckWalk,
        acked: usize,
        ack: Seq,
        high: Seq,
        now: u64,
        dsack: bool,
    ) -> u32 {
        self.reordering_events = self
            .reordering_events
            .saturating_add(u64::from(walk.sack_reordered) + u64::from(walk.cumulative_reordered));
        if let Some((sent, end, rtt, retransmitted)) = walk.newest {
            self.record_delivery(sent, end, rtt, now, retransmitted);
        }
        self.retire_delivered::<PREFIX_ONLY>(acked, ack, high, dsack);
        walk.delivered
    }

    fn record_delivery(&mut self, sent: u64, end: Seq, rtt: u64, now: u64, retransmitted: bool) {
        self.rtt = rtt;
        if self.latest.is_none_or(|old| sent_after((sent, end), old)) {
            self.latest = Some((sent, end));
        }
        // Karn: retransmissions can advance RACK's latest delivery.
        // Only an original also updates the ordinary RTT estimator and minimum.
        if !retransmitted {
            self.ack_sample = Some(rtt);
            self.sample_min_rtt(rtt, now);
        }
    }

    fn retire_delivered<const PREFIX_ONLY: bool>(
        &mut self,
        count: usize,
        ack: Seq,
        high: Seq,
        dsack: bool,
    ) {
        #[cfg(debug_assertions)]
        let expected = PREFIX_ONLY.then(|| {
            // A packet or delivery unit may cross the cut. Include its retained
            // fragment when computing the expected delta, before moving head.
            let len = self.intervals.len();
            let packets = self.packet_end(count);
            let units = self.unit_end(count);
            let removed = self.contribution(Hull {
                items: (0, count),
                packets: (0, packets),
                units: (0, units),
            });
            let kept = self.contribution(Hull {
                items: (count, count),
                packets: (count, packets),
                units: (count, units),
            });
            let mut tally = self.tally;
            tally.apply(removed, kept);
            let removed_extra: u32 = self
                .intervals
                .range(0, count)
                .map(|r| u32::from(r.gso_segs - 1))
                .sum();
            let head = (count < len).then(|| self.intervals[count]);
            (
                tally,
                self.super_extra - removed_extra,
                len - count,
                self.intervals.originals.saturating_sub(count),
                head,
            )
        });
        self.remove_prefix(count);
        self.finish_dsack_round(ack, high, dsack);
        #[cfg(debug_assertions)]
        if let Some((tally, extra, len, originals, head)) = expected {
            debug_assert_eq!(self.tally, tally);
            debug_assert_eq!(self.super_extra, extra);
            debug_assert_eq!(self.intervals.len(), len);
            debug_assert_eq!(self.intervals.originals, originals);
            debug_assert_eq!(self.intervals.first().copied(), head);
            debug_assert!(!self.departure.is_single());
            self.verify_boundary(0);
            return;
        }
        self.verify();
    }

    fn finish_dsack_round(&mut self, ack: Seq, high: Seq, dsack: bool) {
        if self.dsack_round.is_some_and(|end| !end.after(ack)) {
            self.dsack_round = None;
        }
        if dsack && self.dsack_round.is_none() {
            self.dsack_round = Some(high);
            self.multiplier = self.multiplier.saturating_add(1).min(MAX_MULTIPLIER);
            self.persist = 16;
            self.reo_grew = true;
            self.reordering_seen = true;
        }
    }

    // `acknowledge_within` with no bound on SACK splits but the entries.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn acknowledge(
        &mut self,
        ack: Seq,
        high: Seq,
        scoreboard: &mut Scoreboard,
        now: u64,
        echo: Option<u32>,
        timestamps: Option<TimestampGranularity>,
        mss: u32,
        dsack: bool,
    ) -> u32 {
        self.acknowledge_within(
            ack,
            high,
            scoreboard,
            now,
            echo,
            timestamps,
            mss,
            dsack,
            SplitBound::NONE,
        )
    }

    // Splits the entry a SACK block's edge falls inside, unless the split
    // would take one of the SPARE entries, or the entry is neither the
    // first one above the cumulative ACK nor the last one and send usage
    // passed the bound: Linux's tcp_fragment refusing (TCPWqueueTooBig),
    // after which tcp_sacktag_walk leaves the skb untagged. A refused entry
    // stays whole and unmarked: the block yields no inference about it, and
    // it is marked once blocks or the cumulative ACK cover all of it
    // (duvet exception to RFC 8985 section 4, rfc8985-todos.toml).
    fn sack_split(&mut self, edge: Seq, ack: Seq, bound: SplitBound) {
        let Some(i) = self.inside(edge) else {
            return;
        };
        let r = &self.intervals[i];
        if r.is_super() {
            let offset = edge.distance_from(r.start);
            let size = u32::from(r.gso_size);
            if offset % size == 0 {
                // Segment-aligned boundary inside a super-segment: wire-level
                // boundary already reserved in `super_extra` (net 0 reserved
                // entries), so never refused by capacity/SPARE or SplitBound.
                let ok = self.split(edge);
                debug_assert!(ok);
                return;
            }
            let seg_idx = offset / size;
            let reserved = self.len();
            let end = (i == self.locate(ack) && seg_idx == 0)
                || (i + 1 == self.intervals.len() && seg_idx + 1 == u32::from(r.gso_segs));
            if reserved + 1 + SPARE > self.capacity || !end && bound.refuses(reserved) {
                self.split_refusals = self.split_refusals.saturating_add(1);
                return;
            }
            let ok = self.split(edge);
            debug_assert!(ok);
            return;
        }
        let reserved = self.len();
        let end = i == self.locate(ack) || i + 1 == self.intervals.len();
        if reserved + 1 + SPARE > self.capacity || !end && bound.refuses(reserved) {
            self.split_refusals = self.split_refusals.saturating_add(1);
            return;
        }
        let ok = self.split(edge);
        debug_assert!(ok);
    }

    // Covered by this ACK or its scoreboard but not marked yet.
    fn newly_covered(&self, i: usize, input: &AckInput) -> bool {
        let r = &self.intervals[i];
        !r.sacked
            && (!r.end.after(input.ack) || input.scoreboard.unsacked_bytes(r.start, r.end) == 0)
    }

    // Marks one newly covered interval delivered, in sequence order.
    fn deliver<const RETIRED: bool>(&mut self, i: usize, input: &AckInput, walk: &mut AckWalk) {
        let (ack, scoreboard) = (input.ack, input.scoreboard);
        let r = &mut self.intervals[i];
        let cumulative = RETIRED || !r.end.after(ack);
        let packet_complete = !r.transmission_end.after(ack)
            || scoreboard.unsacked_bytes(
                if r.transmission_start.after(ack) {
                    r.transmission_start
                } else {
                    ack
                },
                r.transmission_end,
            ) == 0;
        if !r.delivered {
            walk.delivered += r.end.distance_from(r.start);
            if !RETIRED {
                r.delivered = true;
            }
        }
        let first_end = r.first_seg_end();
        if !r.original_retransmitted()
            && let Some(fack) = self.fack
            && fack.after(first_end)
        {
            self.reordering_seen = true;
            self.reordering = self
                .reordering
                .max(fack.distance_from(r.start).div_ceil(input.mss));
            // Preserve loss detection's existing proof. Diagnostics
            // aggregate each evidence stage, not its split intervals;
            // cumulative filling refers to the pre-ACK frontier.
            if cumulative {
                walk.cumulative_reordered |=
                    walk.prior_fack.is_some_and(|old| old.after(first_end));
            } else {
                walk.sack_reordered = true;
            }
        }
        if self.fack.is_none_or(|old| r.end.after(old)) {
            self.fack = Some(r.end);
        }
        let rtt = input.now.saturating_sub(r.sent);
        let eligible = packet_complete
            && r.sent >= self.sample_floor
            && (r.retransmitted || !r.original_retransmitted())
            && (!r.retransmitted
                || (rtt >= self.min_rtt.unwrap_or(u64::MAX)
                    && input.timestamps.is_none_or(|granularity| {
                        r.timestamp_eligible()
                            && input.echo == Some(granularity.tick_in(r.sent, self.timebase) as u32)
                    })));
        if eligible
            && walk
                .newest
                .is_none_or(|old| sent_after((r.sent, r.transmission_end), (old.0, old.1)))
        {
            walk.newest = Some((r.sent, r.transmission_end, rtt, r.retransmitted));
        }
        if !RETIRED {
            r.sacked = true;
            r.original_lost = false;
            r.needs_retransmit = false;
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.2
    //= reason=Fast/RTO exit decrements persistence unless this same ACK grew the window; resets multiplier on zero.
    //# Else if exiting Fast or RTO recovery:
    //# RACK.reo_wnd_persist -= 1
    //# If RACK.reo_wnd_persist <= 0:
    //# RACK.reo_wnd_mult = 1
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
    pub(crate) fn detect(&mut self, now: u64, recovery: bool, srtt: Option<u64>) -> bool {
        #[cfg(all(test, debug_assertions))]
        verify_work::count(|w| w.detect += 1);
        self.deadline = None;
        if let Some(s) = self.single() {
            // The walk below passes over an interval sent after the
            // latest delivery.
            if self
                .latest
                .is_none_or(|latest| !sent_after(latest, (s.sent, s.first_seg_end())))
            {
                return false;
            }
            self.settle();
        }
        // Nothing outstanding can be lost (tcp_identify_packet_loss returns
        // on an empty retransmission queue).
        if self.intervals.is_empty() {
            return false;
        }
        let window = self.reo_window(recovery, srtt);
        let Some(latest) = self.latest else {
            return false;
        };
        #[cfg(debug_assertions)]
        let mut ledger_changed = false;
        let mut retransmission_lost = false;
        let mut i = 0;
        while i < self.intervals.len() {
            let r = &self.intervals[i];
            if r.sacked || r.needs_retransmit || !sent_after(latest, (r.sent, r.first_seg_end())) {
                i += 1;
                continue;
            }
            let deadline = r.sent.saturating_add(self.rtt).saturating_add(window);
            if now >= deadline {
                #[cfg(debug_assertions)]
                {
                    ledger_changed = true;
                }
                if r.is_super() && !sent_after(latest, (r.sent, r.end)) {
                    // Only a prefix of virtual segments ends strictly below latest.1.
                    let size = u32::from(r.gso_size);
                    let eligible_segs = (latest.1.distance_from(r.start) - 1) / size;
                    let edge = r.start.wrapping_add(eligible_segs * size);
                    let ok = self.split(edge);
                    debug_assert!(ok);
                }
                let r = &self.intervals[i];
                retransmission_lost |= r.retransmitted && r.loss_response_pending();
                self.edit(i, i + 1, |s| {
                    let r = &mut s.intervals[i];
                    r.original_lost = true;
                    r.needs_retransmit = true;
                    r.set_stats_flag(DIAGNOSTIC_LOST, true);
                });
            } else {
                self.deadline = Some(self.deadline.map_or(deadline, |old| old.max(deadline)));
            }
            i += 1;
        }
        if retransmission_lost {
            // Snapshot the currently committed transmission window. Later ACKs
            // losing older copies share this response, but replacements sent
            // after it renew their marker even with identical time/sequence.
            for r in self.intervals.iter_mut() {
                r.set_loss_response_pending(false);
            }
        }
        // The scan only adjusted the timer unless it marked a loss. All splits,
        // loss flags and retransmission edits still get a complete audit.
        #[cfg(debug_assertions)]
        if ledger_changed {
            self.verify();
        }
        retransmission_lost
    }

    //= https://www.rfc-editor.org/rfc/rfc8985#section-6.3
    //= reason=First unacknowledged interval is lost regardless of age, others only at recent RTT+window; clears SACK advice for possible reneging.
    //# Upon RTO timer expiration, RACK marks the first outstanding segment
    //# as lost (since it was sent an RTO ago); for all the other segments,
    //# RACK only marks the segment as lost if the time elapsed since the
    //# segment was transmitted is at least the sum of the recent RTT and the
    //# reordering window.
    pub(crate) fn rto(&mut self, now: u64, ack: Seq, srtt: Option<u64>) {
        self.settle();
        let window = self.reo_window(true, srtt);
        self.deadline = None;
        if let Some(head) = self.intervals.first()
            && head.is_super()
            && head.start == ack
            && now < head.sent.saturating_add(self.rtt).saturating_add(window)
        {
            let edge = head.first_seg_end();
            let ok = self.split(edge);
            debug_assert!(ok);
        }
        for r in self.intervals.iter_mut() {
            // RTO discards prior SACK advice (possible receiver reneging).
            r.sacked = false;
            r.delivered = false;
            if r.start == ack || now >= r.sent.saturating_add(self.rtt).saturating_add(window) {
                r.original_lost = true;
                r.needs_retransmit = true;
                r.set_stats_flag(DIAGNOSTIC_LOST, true);
            }
        }
        let len = self.intervals.len();
        self.tally = self.contribution(Hull {
            items: (0, len),
            packets: (0, len),
            units: (0, len),
        });
        // Any advice still held must be marked again.
        self.rescan = true;
        self.verify();
    }

    // Ordinary fast retransmit / NewReno partial ACK marks the missing head.
    // Retain the original packet edge across short retries and ledger splits.
    pub(crate) fn mark_head_lost(&mut self) {
        self.settle();
        if let Some(head) = self.intervals.first()
            && head.is_super()
        {
            let edge = head.first_seg_end();
            let ok = self.split(edge);
            debug_assert!(ok);
        }
        if let Some(end) = self.intervals.first().map(|r| r.original_wire_end) {
            let count = self
                .intervals
                .iter()
                .take_while(|r| r.original_wire_end == end)
                .count();
            self.edit(0, count, |s| {
                for r in s.intervals.range_mut(0, count) {
                    if !r.sacked {
                        r.original_lost = true;
                        r.needs_retransmit = true;
                        r.set_stats_flag(DIAGNOSTIC_LOST, true);
                    }
                }
            });
        }
        self.verify();
    }

    pub(crate) fn mark_scoreboard_losses(&mut self, scoreboard: &Scoreboard, mss: u32) -> bool {
        self.settle();
        let mut newly_lost = false;
        let mut i = 0;
        while i < self.intervals.len() {
            let r = &self.intervals[i];
            if !r.sacked && !r.retransmitted && scoreboard.is_lost(r.start, mss) {
                if r.is_super() && !scoreboard.is_lost(r.last_seg_start(), mss) {
                    let size = u32::from(r.gso_size);
                    let mut k = 1u32;
                    while k < u32::from(r.gso_segs)
                        && scoreboard.is_lost(r.start.wrapping_add(k * size), mss)
                    {
                        k += 1;
                    }
                    let edge = r.start.wrapping_add(k * size);
                    let ok = self.split(edge);
                    debug_assert!(ok);
                }
                newly_lost |= !self.intervals[i].needs_retransmit;
                self.edit(i, i + 1, |s| {
                    let r = &mut s.intervals[i];
                    r.original_lost = true;
                    r.needs_retransmit = true;
                    r.set_stats_flag(DIAGNOSTIC_LOST, true);
                });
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
        if !self.valid() {
            return None;
        }
        if let Some(s) = self.single() {
            let size = s.end.distance_from(s.last_seg_start()).min(mss);
            return Some((s.end.wrapping_add(0u32.wrapping_sub(size)), s.end));
        }
        let tail = self.intervals.last()?;
        if tail.is_super() {
            let size = tail.end.distance_from(tail.last_seg_start()).min(mss);
            return Some((tail.end.wrapping_add(0u32.wrapping_sub(size)), tail.end));
        }
        let first = self
            .intervals
            .iter()
            .rev()
            .take_while(|r| !r.is_super() && r.original_wire_end == tail.original_wire_end)
            .last()?;
        let size = tail.end.distance_from(first.start).min(mss);
        Some((tail.end.wrapping_add(0u32.wrapping_sub(size)), tail.end))
    }

    pub(crate) fn lowest_lost(&self, mss: u32) -> Option<(Seq, Seq)> {
        if self.tally.lost == 0 {
            return None;
        }
        let first = self
            .intervals
            .iter()
            .find(|r| !r.sacked && r.needs_retransmit)?;
        // RFC 6675 §4 starts at the lowest unSACKed byte, up to SMSS;
        // §5.1 leaves post-RTO packetization unspecified. Keep RACK's original
        // packet boundary: SACK splits account bytes, not new packets (RFC 2018 §5).
        // A redundant suffix is allowed, but never include the next packet.
        let packet_end = if first.is_super() {
            first.first_seg_end()
        } else {
            first.original_wire_end
        };
        let size = packet_end.distance_from(first.start).min(mss);
        Some((first.start, first.start.wrapping_add(size)))
    }

    pub(crate) fn pipe(&self) -> u32 {
        self.single()
            .map_or_else(|| self.tally.pipe, |s| s.end.distance_from(s.start))
    }

    // Ranges inside [start, end) that pipe() no longer counts because they
    // await retransmission. The ledger is ordered by sequence, so a binary
    // search finds the first interval; cost follows the intervals visited.
    pub(crate) fn lost_ranges(
        &self,
        start: Seq,
        end: Seq,
    ) -> impl Iterator<Item = (Seq, Seq)> + '_ {
        let len = self.intervals.len();
        let first = if let Some(base) = self.intervals.first().map(|r| r.start) {
            let target = start.distance_from(base);
            let (mut low, mut high) = (0, len);
            if target < 1 << 31 {
                while low < high {
                    let mid = (low + high) / 2;
                    if self.intervals[mid].end.distance_from(base) <= target {
                        low = mid + 1;
                    } else {
                        high = mid;
                    }
                }
            }
            low
        } else {
            0
        };
        self.intervals
            .range(first, len)
            .take_while(move |r| end.after(r.start))
            .filter(|r| !r.sacked && r.needs_retransmit)
            .map(move |r| {
                (
                    if r.start.after(start) { r.start } else { start },
                    if end.after(r.end) { r.end } else { end },
                )
            })
    }

    // PTB repair bytes in intervals awaiting retransmission and not SACKed:
    // those pipe() no longer counts. count returns the marked bytes of a
    // range; only Some intervals are counted. None when they are too
    // scattered to be found but by a walk.
    pub(crate) fn ptb_lost(&self, mut count: impl FnMut(Seq, Seq) -> u32) -> Option<u32> {
        if self.ptb_some_all {
            return None;
        }
        let mut lost = self.tally.ptb_lost;
        for &(start, end) in &self.ptb_some[..self.ptb_some_len] {
            let (first, last) = self.overlapping(start, end);
            for r in self.intervals.range(first, last) {
                if r.ptb == Ptb::Some && !r.sacked && r.needs_retransmit {
                    lost += count(r.start, r.end);
                }
            }
        }
        Some(lost)
    }

    // The PTB marks of [start, end) changed: restate every interval
    // overlapping it from count (the marked bytes of a range). Cost follows
    // those intervals and their bytes.
    pub(crate) fn restate_ptb(
        &mut self,
        start: Seq,
        end: Seq,
        mut count: impl FnMut(Seq, Seq) -> u32,
    ) {
        if !end.after(start) {
            return;
        }
        self.settle();
        let (first, last) = self.overlapping(start, end);
        for i in first..last {
            self.restate_one(i, &mut count);
        }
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
        if ptb == Ptb::Some {
            self.note_ptb_some(r.start, r.end);
        }
        let r = &mut self.intervals[i];
        if !r.sacked && r.needs_retransmit {
            if r.ptb == Ptb::All {
                self.tally.ptb_lost -= len;
            }
            if ptb == Ptb::All {
                self.tally.ptb_lost += len;
            }
        }
        r.ptb = ptb;
    }

    // Restate the Some intervals, so that the noted ranges hold only those
    // still partly carrying PTB work.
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
                if self.intervals[i].ptb == Ptb::Some {
                    self.restate_one(i, &mut count);
                }
            }
        }
        self.verify();
    }

    fn note_ptb_some(&mut self, start: Seq, end: Seq) {
        if self.ptb_some_all {
            return;
        }
        let (mut start, mut end) = (start, end);
        // Join every noted range touching it, keeping the ranges disjoint.
        let mut kept = 0;
        for k in 0..self.ptb_some_len {
            let span = self.ptb_some[k];
            if !start.after(span.1) && !span.0.after(end) {
                if start.after(span.0) {
                    start = span.0;
                }
                if span.1.after(end) {
                    end = span.1;
                }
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

    // SACK/ACK splits are not short wire packets: use the committed span.
    pub(crate) fn has_short_transmission(&mut self, mss: u32) -> bool {
        if let Some(s) = self.single() {
            return s.has_short(mss);
        }
        if mss != self.short_mss {
            self.short_mss = mss;
            self.tally.short = self.intervals.iter().map(|r| self.short_count(r)).sum();
        }
        self.tally.short != 0
    }

    // Pure `&self` view of `has_short_transmission` for debug invariant checks.
    #[cfg(debug_assertions)]
    pub(crate) fn has_short_transmission_ref(&self, mss: u32) -> bool {
        if let Some(s) = self.single() {
            return s.has_short(mss);
        }
        if mss == self.short_mss {
            self.tally.short != 0
        } else {
            self.intervals.iter().any(|r| {
                if !r.is_super() {
                    r.transmission_end.distance_from(r.transmission_start) < mss
                } else {
                    u32::from(r.gso_size) < mss || r.end.distance_from(r.last_seg_start()) < mss
                }
            })
        }
    }

    // Diagnostic/accounting identity remains the logical selection, not local
    // repair packetization (which must not manufacture new loss/retry counts).
    pub(crate) fn empty_valid(&self) -> bool {
        self.valid() && self.intervals.is_empty() && !self.departure.is_single()
    }

    // Only a whole fresh selection with no physical acceptance or feedback.
    // Generations never roll back, so a cancelled token cannot be replayed.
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
        self.intervals.clear();
        self.super_extra = 0;
        self.tally = Tally::default();
        self.dirty_len = 0;
        self.ptb_some_len = 0;
        self.ptb_some_all = false;
        self.departure.clear();
        true
    }

    pub(crate) fn counts(&self) -> Counts {
        self.count_by_original(false)
    }

    // Packet-unit consumers must distinguish the original wire segments of a
    // single logical admission. ACK/SACK splits preserve these boundaries;
    // later retry repacketization must not create extra original packets.
    // Linux-style queued packetization (TCP_INFO's counts and PRR's packets,
    // Linux's skbs) is independent of the original-wire identities consumed
    // by RACK/TLP. Commit, not selection, supplies boundaries and retry
    // status; ACK/SACK splits retain them.
    pub(crate) fn diagnostic_packet_counts(&self) -> Counts {
        if let Some(s) = self.single() {
            Counts::originals(u32::from(s.gso_segs))
        } else {
            self.tally.units
        }
    }

    pub(crate) fn packet_counts(&self) -> Counts {
        if let Some(s) = self.single() {
            Counts::originals(u32::from(s.gso_segs))
        } else {
            self.tally.packets
        }
    }

    fn count_by_original(&self, physical: bool) -> Counts {
        let mut counts = Counts {
            unacked: u32::from(self.departure.is_single()),
            ..Counts::default()
        };
        let mut intervals = self.intervals.iter().peekable();
        while let Some(first) = intervals.next() {
            let mut sacked = first.sacked;
            let mut lost = first.original_lost && !first.sacked;
            let mut retransmitted = first.retransmitted && !first.sacked && !first.needs_retransmit;
            while let Some(next) = intervals.peek() {
                let same = if physical {
                    first.original_wire_start == next.original_wire_start
                        && first.original_wire_end == next.original_wire_end
                } else {
                    first.original_end == next.original_end
                };
                if !same {
                    break;
                }
                let next = intervals.next().unwrap();
                sacked &= next.sacked;
                lost |= next.original_lost && !next.sacked;
                retransmitted |= next.retransmitted && !next.sacked && !next.needs_retransmit;
            }
            counts.unacked += 1;
            counts.sacked += u32::from(sacked);
            counts.lost += u32::from(lost);
            counts.retransmitted += u32::from(retransmitted);
        }
        counts
    }
}

#[cfg(test)]
#[path = "rack_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "rack_reference.rs"]
mod reference;

#[cfg(test)]
#[path = "rack_equivalence_tests.rs"]
mod equivalence_tests;

#[cfg(test)]
mod diagnostic_packetization_tests {
    use super::*;
    #[test]
    fn committed_resegmentation_preserves_recovery_identity_and_rejection_snapshot() {
        let mut r = Rack::with_capacity(16).unwrap();
        r.transmit(Seq(100), Seq(1420), 0, false);
        let original = r.departure_selection().unwrap();
        assert!(r.commit_departure(original, Seq(100), Seq(1420), 0));
        assert_eq!(r.diagnostic_packet_counts().unacked, 1);
        r.mark_head_lost();
        r.transmit(Seq(100), Seq(1420), 1, true);
        let retry = r.departure_selection().unwrap();
        assert_eq!(r.diagnostic_packet_counts().unacked, 1);
        assert_eq!(r.diagnostic_packet_counts().retransmitted, 0);
        assert!(r.commit_departure(retry, Seq(100), Seq(1100), 2));
        assert_eq!(r.diagnostic_packet_counts().unacked, 2);
        assert_eq!(r.diagnostic_packet_counts().retransmitted, 1);
        assert_eq!(r.packet_counts().unacked, 1);
        assert!(r.commit_departure(retry, Seq(1100), Seq(1420), 3));
        assert_eq!(r.diagnostic_packet_counts().unacked, 2);
        assert_eq!(r.diagnostic_packet_counts().retransmitted, 2);
        assert_eq!(r.packet_counts().unacked, 1);
        assert_eq!(r.pipe(), 1320);
    }
}
