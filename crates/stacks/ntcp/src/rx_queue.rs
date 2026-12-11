// The receive queue: received payload held as frames, charged by what it
// holds, as Linux keeps skbs on sk_receive_queue (in order) and in the
// out-of-order rbtree, each charged its truesize to sk_rmem_alloc.
//
// In-order data is a deque of frames, read from the front; a frame is
// released when its last byte is read (Linux tcp_eat_recv_skb). Data
// beyond a gap is a BTreeMap of non-overlapping entries keyed by stream
// offset, beside the maximal contiguous runs they form, which answer the
// SACK, D-SACK and FIN queries in one lookup. Report anchors (one per
// out-of-order arrival, at its first new byte) are a set of offsets.
// Offsets are u64 stream offsets from the queue's start; sequence numbers
// are converted at the edge, so the maps never compare wrapped sequences.
// An empty queue holds no heap storage, except a drained in-order deque
// its connection keeps while active (`spare`).
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use core::mem::size_of;
use ntcp_buffer::RxFrame;

use crate::seq::Seq;

#[derive(Debug, Default)]
pub(crate) struct ReceiveOutcome {
    pub new_bytes: usize,
    pub sack_overflow: bool,
    // next() changed, including consumption of FIN.
    pub advanced: bool,
    // FIN became contiguous during this insertion, not merely accepted.
    pub fin: bool,
    // Nonempty segment starts away from the previous next(), even if rejected.
    pub out_of_order: bool,
    // The allocator refused the memory to hold the new text: nothing of the
    // segment was taken, and the queue is as it was.
    pub refused: bool,
    // The truesize of the frame the insertion took, 0 if none: the skb
    // truesize Linux's receive window rules weigh (scaling_ratio, check #2
    // of tcp_grow_window), less RX_ENTRY_TRUESIZE.
    pub truesize: usize,
}

// Accepted payload: borrowed from the segment, copied into a heap frame
// (truesize = length) for the part the queue keeps, or a frame the queue
// takes as it is.
pub(crate) enum RxPayload<'a> {
    Borrowed(&'a [u8]),
    Owned(RxFrame),
}

impl RxPayload<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(frame) => frame,
        }
    }

    fn len(&self) -> usize {
        self.bytes().len()
    }

    // The frame holding bytes `from..to` of the payload: a borrowed
    // payload is copied into a heap frame of that length, whose allocation
    // may be refused.
    fn into_frame(self, from: usize, to: usize) -> Result<RxFrame, ()> {
        match self {
            Self::Borrowed(bytes) => heap_copy(&bytes[from..to]),
            Self::Owned(mut frame) => {
                frame.truncate(to);
                frame.advance(from);
                Ok(frame)
            }
        }
    }
}

// A heap frame holding a copy of `bytes`, allocated to their length, or
// none if the allocator refuses it.
pub(crate) fn heap_copy(bytes: &[u8]) -> Result<RxFrame, ()> {
    let mut copy = alloc::vec::Vec::new();
    copy.try_reserve_exact(bytes.len()).map_err(|_| ())?;
    copy.extend_from_slice(bytes);
    Ok(RxFrame::from_vec(copy))
}

// An entry beyond a gap: its frame, and whether a PUSH mark lies in it.
struct OfoSeg {
    frame: RxFrame,
    push: bool,
}

// The heap bytes of one BTreeMap node with `pair`-byte entries, an
// internal node's (std's B = 6: 11 entries, 12 edges, parent pointer,
// index and length) and so at least a leaf's.
const fn node_bytes(pair: usize) -> usize {
    16 + 11 * pair + 12 * size_of::<usize>()
}

// What a BTreeMap of `len` entries of `pair` bytes holds at most: its root,
// and one node per 5 entries beyond it, as std keeps every other node at
// least 5 entries full.
const fn map_bytes(len: usize, pair: usize) -> usize {
    if len == 0 {
        0
    } else {
        node_bytes(pair) * (1 + len / 5)
    }
}

const OFO_PAIR: usize = size_of::<u64>() + size_of::<OfoSeg>();
const RUN_PAIR: usize = 2 * size_of::<u64>();
const ANCHOR_PAIR: usize = size_of::<u64>();

// The truesize every held entry adds to its frame's (`rmem`), as Linux's
// SKB_TRUESIZE adds struct sk_buff and skb_shared_info (256 + 320 B on
// x86_64): an in-order deque slot (size_of RxFrame, 40 B), plus an
// out-of-order map node's share at minimum occupancy (an internal node of
// 11 (u64, OfoSeg) pairs and 12 edges, 728 B, over 5 entries: 146 B),
// rounded up to a cache line: 192 B. It leaves out the runs and anchors
// maps' shares (at most one of each per entry: 58 and 40 B) and the
// allocator's per-frame header; storage() charges the maps as allocated.
// Constant, so that the window never depends on the deque's or the map's
// allocation history.
pub(crate) const RX_ENTRY_TRUESIZE: usize =
    (size_of::<RxFrame>() + node_bytes(OFO_PAIR).div_ceil(5)).next_multiple_of(64);

// The in-order deque storage a drained queue keeps for its connection:
// one page, as the send ring's SEND_RING_RESERVE.
pub(crate) const DEQUE_RESERVE: usize = 4096;

#[derive(Clone, Copy)]
pub(crate) struct RxOutputUndo {
    reported: [Option<Seq>; 4],
    dsack: Option<(Seq, Seq)>,
    report_debt: usize,
    pending_first: Option<Seq>,
    // The anchor the output consumed.
    anchor: Option<u64>,
}

// SYN data held until the handshake is validated: its frame (none if
// empty), length, FIN and PUSH.
type DeferredSyn = (Option<RxFrame>, usize, bool, bool);

// One input can lend one frame. While it is in the queue, keep its
// address range so that removing it gives ownership back to the input.
#[derive(Default)]
enum Lend {
    #[default]
    None,
    Available(RxFrame),
    Held(core::ops::Range<usize>),
    Returned(RxFrame),
}

// Take a device buffer straight into an empty socket. Its descriptor is
// local to the receive cursors for both handoff and read, and accepting it
// needs no allocator. The regular deque owns copied data, out-of-order
// promotions and subsequent frames, in stream order after this prefix.
#[derive(Default)]
struct FrameQueue {
    first: Option<RxFrame>,
    rest: VecDeque<RxFrame>,
}

impl FrameQueue {
    fn len(&self) -> usize {
        usize::from(self.first.is_some()) + self.rest.len()
    }

    fn is_empty(&self) -> bool {
        self.first.is_none() && self.rest.is_empty()
    }

    // The inline slot belongs to the connection. Only overflow storage
    // adds a separate allocation to the socket's charge.
    fn capacity(&self) -> usize {
        self.rest.capacity()
    }

    fn try_reserve(&mut self, count: usize) -> Result<(), alloc::collections::TryReserveError> {
        self.rest.try_reserve(count)
    }

    fn push_back(&mut self, frame: RxFrame) {
        self.rest.push_back(frame);
    }

    fn pop_front(&mut self) -> Option<RxFrame> {
        self.first.take().or_else(|| self.rest.pop_front())
    }

    fn pop_back(&mut self) -> Option<RxFrame> {
        self.rest.pop_back().or_else(|| self.first.take())
    }

    fn front_mut(&mut self) -> Option<&mut RxFrame> {
        self.first.as_mut().or_else(|| self.rest.front_mut())
    }

    fn iter(&self) -> impl DoubleEndedIterator<Item = &RxFrame> {
        self.first.iter().chain(self.rest.iter())
    }

    fn into_iter(self) -> impl Iterator<Item = RxFrame> {
        self.first.into_iter().chain(self.rest)
    }

    fn drain(&mut self, range: core::ops::RangeFrom<usize>) -> impl Iterator<Item = RxFrame> + '_ {
        let start = range.start.saturating_sub(usize::from(self.first.is_some()));
        let front = if range.start == 0 {
            self.first.take()
        } else {
            None
        };
        front.into_iter().chain(self.rest.drain(start..))
    }
}

// Keep what an established stream with no gaps reads contiguous: the
// in-order queue and its byte/sequence accounting, the tag of
// `deferred_syn` and the length of `runs` (which end with it) and the head
// of `lend` and `inorder` (which begin with it). The out-of-order maps and
// SACK report history are cold.
#[repr(C)]
pub(crate) struct RxQueue {
    deferred_syn: Option<DeferredSyn>,
    // Start -> end of each maximal run of held out-of-order bytes.
    runs: BTreeMap<u64, u64>,
    // The sequence and stream offset of the first unread byte.
    read: u64,
    readable: usize,
    // Running sums over held frames: their truesize, and how many.
    frames: usize,
    entries: usize,
    report_debt: usize,
    latest: Option<Seq>,
    fin_sequence: Option<Seq>,
    dsack: Option<(Seq, Seq)>,
    read_base: Seq,
    // Set on insertion. `shed` clears it after releasing all three maps.
    rooted: bool,
    pushed: bool,
    eof: bool,
    lend: Lend,
    inorder: FrameQueue,
    ofo_bytes: usize,
    ofo: BTreeMap<u64, OfoSeg>,
    anchors: BTreeSet<u64>,
    reported: [Option<Seq>; 4],
    pending_first: Option<Seq>,
}

impl core::fmt::Debug for RxQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RxQueue")
            .field("read_base", &self.read_base)
            .field("readable", &self.readable)
            .field("ofo_bytes", &self.ofo_bytes)
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl RxQueue {
    pub(crate) fn new(start: Seq) -> Self {
        Self {
            inorder: FrameQueue::default(),
            ofo: BTreeMap::new(),
            runs: BTreeMap::new(),
            anchors: BTreeSet::new(),
            rooted: false,
            read_base: start,
            read: 0,
            readable: 0,
            ofo_bytes: 0,
            pushed: false,
            deferred_syn: None,
            fin_sequence: None,
            eof: false,
            latest: None,
            reported: [None; 4],
            report_debt: 0,
            pending_first: None,
            dsack: None,
            frames: 0,
            entries: 0,
            lend: Lend::None,
        }
    }

    // Whether the in-order deque is drained and still allocated, and its
    // release. Deferred SYN data keeps the slot it reserved for its
    // promotion (`defer_syn`).
    pub(crate) fn spare(&self) -> bool {
        self.inorder.is_empty() && self.inorder.capacity() != 0 && self.deferred_syn.is_none()
    }

    pub(crate) fn release_spare(&mut self) {
        debug_assert!(self.inorder.is_empty());
        self.inorder = FrameQueue::default();
    }

    // What the queue holds less a spare deque (at most DEQUE_RESERVE), as
    // the tests of a drained queue weigh it.
    #[cfg(test)]
    pub(crate) fn storage_less_spare(&self) -> usize {
        if !self.spare() {
            return self.storage();
        }
        let deque = self.inorder.capacity() * size_of::<RxFrame>();
        assert!(deque <= DEQUE_RESERVE, "{deque}");
        self.storage() - deque
    }

    // Lends `frame`, the received segment whose payload the next insertions
    // borrow: the part one of them holds is taken from it, trimmed, in
    // place of a copy. Until `end_lend`, the queue drops no frame it took
    // from it.
    pub(crate) fn lend(&mut self, frame: RxFrame) {
        debug_assert!(matches!(self.lend, Lend::None));
        self.lend = Lend::Available(frame);
    }

    // Ends the lend: the frame if the queue did not take it or has let it
    // go since, which its lender drops once the segment is processed.
    pub(crate) fn end_lend(&mut self) -> Option<RxFrame> {
        match core::mem::take(&mut self.lend) {
            Lend::Available(frame) | Lend::Returned(frame) => Some(frame),
            Lend::None | Lend::Held(_) => None,
        }
    }

    // The frame holding bytes `from..to` of `payload`.
    fn payload_frame(
        &mut self,
        payload: RxPayload<'_>,
        from: usize,
        to: usize,
    ) -> Result<RxFrame, ()> {
        match payload {
            RxPayload::Borrowed(bytes) => self.frame_of(&bytes[from..to]),
            owned => owned.into_frame(from, to),
        }
    }

    // The frame holding `bytes`, part of the payload being inserted: the
    // lent frame trimmed to them, or else a heap copy, whose allocation may
    // be refused. Empty bytes (a SYN's empty text, deferred with its FIN)
    // take nothing from the lend: trimmed to nothing at the segment's end,
    // the lent frame would lie past its range, and `discard` would not
    // know it for the lent frame and would release it during its input.
    pub(crate) fn frame_of(&mut self, bytes: &[u8]) -> Result<RxFrame, ()> {
        if let Lend::Available(frame) = &mut self.lend {
            let base = frame.as_ptr() as usize;
            let end = base + frame.len();
            if !bytes.is_empty() && frame.retain_slice(bytes) {
                let Lend::Available(frame) =
                    core::mem::replace(&mut self.lend, Lend::Held(base..end))
                else {
                    unreachable!()
                };
                return Ok(frame);
            }
        }
        heap_copy(bytes)
    }

    // Drops a frame the queue no longer holds, except the lent one, which
    // goes back to the lend.
    fn discard(&mut self, frame: RxFrame) {
        if let Lend::Held(bytes) = &self.lend
            && bytes.contains(&(frame.as_ptr() as usize))
        {
            self.lend = Lend::Returned(frame);
        }
    }

    pub(crate) fn has_held_frames(&self) -> bool {
        self.entries != 0
    }

    pub(crate) fn inorder_meta(&self, idx: usize) -> Option<(usize, usize)> {
        let frame = if let Some(first) = &self.inorder.first {
            if idx == 0 {
                first
            } else {
                self.inorder.rest.get(idx - 1)?
            }
        } else {
            self.inorder.rest.get(idx)?
        };
        Some((frame.len(), frame.truesize()))
    }

    // Linux's sk_rmem_alloc: every held frame's truesize plus
    // RX_ENTRY_TRUESIZE.
    pub(crate) fn rmem(&self) -> usize {
        self.frames + self.entries * RX_ENTRY_TRUESIZE
    }

    // The heap the queue holds, as the memory budget charges it: the
    // frames, the in-order deque's slots and the maps' nodes (a bound
    // the counting-allocator test checks).
    pub(crate) fn storage(&self) -> usize {
        let inorder = self.frames + self.inorder.capacity() * size_of::<RxFrame>();
        if !self.rooted {
            debug_assert!(self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty());
            return inorder;
        }
        inorder
            + map_bytes(self.ofo.len(), OFO_PAIR)
            + map_bytes(self.runs.len(), RUN_PAIR)
            + map_bytes(self.anchors.len(), ANCHOR_PAIR)
    }

    fn hold(&mut self, frame: &RxFrame) {
        self.frames += frame.truesize();
        self.entries += 1;
    }

    fn release(&mut self, frame: RxFrame) {
        self.frames -= frame.truesize();
        self.entries -= 1;
        self.discard(frame);
    }

    // std's BTreeMap keeps its root leaf after its last entry is removed:
    // an emptied map gives it back, so an idle queue holds no storage.
    fn shed(&mut self) {
        if !self.rooted {
            debug_assert!(self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty());
            return;
        }
        self.rooted = !self.ofo.is_empty() || !self.runs.is_empty() || !self.anchors.is_empty();
        if self.ofo.is_empty() {
            self.ofo = BTreeMap::new();
        }
        if self.runs.is_empty() {
            self.runs = BTreeMap::new();
        }
        if self.anchors.is_empty() {
            self.anchors = BTreeSet::new();
        }
    }

    fn seq(&self, offset: u64) -> Seq {
        self.read_base.wrapping_add((offset - self.read) as u32)
    }

    // The stream offset of `seq`, if it is not before the read point.
    fn offset(&self, seq: Seq) -> Option<u64> {
        let distance = seq.distance_from(self.read_base);
        (distance < 1 << 31).then(|| self.read + u64::from(distance))
    }

    // The out-of-order run holding byte `offset`.
    fn run_at(&self, offset: u64) -> Option<(u64, u64)> {
        self.runs
            .range(..=offset)
            .next_back()
            .filter(|&(_, &end)| end > offset)
            .map(|(&start, &end)| (start, end))
    }

    // The first out-of-order run that ends after `offset`.
    fn run_from(&self, offset: u64) -> Option<(u64, u64)> {
        self.run_at(offset)
            .or_else(|| self.runs.range(offset..).next().map(|(&s, &e)| (s, e)))
    }

    // Only the initial SYN prefix can be staged. No presence/reporting
    // state is published until validated establishment; next() remains
    // IRS+1 throughout. The deque slot promotion needs is taken now, so
    // that establishment never allocates; a refusal stages nothing, and
    // lets the frame go (`discard`: a lent one goes back to the lend).
    pub(crate) fn defer_syn(&mut self, frame: RxFrame, fin: bool, push: bool) -> Result<(), ()> {
        assert!(!self.has_data() && self.fin_sequence.is_none() && self.deferred_syn.is_none());
        let len = frame.len();
        if len != 0 && self.inorder.try_reserve(1).is_err() {
            self.discard(frame);
            return Err(());
        }
        let frame = (len != 0).then_some(frame);
        if let Some(frame) = &frame {
            self.hold(frame);
        }
        self.deferred_syn = Some((frame, len, fin, push));
        Ok(())
    }

    pub(crate) fn promote_syn(&mut self) -> Option<usize> {
        let (frame, count, fin, push) = self.deferred_syn.take()?;
        if let Some(frame) = frame {
            self.inorder.push_back(frame);
        }
        self.readable = count;
        self.pushed = push && count != 0;
        if fin {
            self.fin_sequence = Some(self.next());
            self.eof = true;
        }
        Some(count)
    }

    pub(crate) fn clear(&mut self) {
        if matches!(self.lend, Lend::Held(_)) {
            let inorder = core::mem::take(&mut self.inorder);
            let ofo = core::mem::take(&mut self.ofo);
            let syn = self.deferred_syn.take().and_then(|syn| syn.0);
            for frame in inorder
                .into_iter()
                .chain(ofo.into_values().map(|seg| seg.frame))
                .chain(syn)
            {
                self.discard(frame);
            }
        }
        self.inorder = FrameQueue::default();
        self.ofo = BTreeMap::new();
        self.runs = BTreeMap::new();
        self.anchors = BTreeSet::new();
        self.rooted = false;
        self.read_base = Seq(0);
        self.read = 0;
        self.readable = 0;
        self.ofo_bytes = 0;
        self.pushed = false;
        self.deferred_syn = None;
        self.fin_sequence = None;
        self.eof = false;
        self.latest = None;
        self.reported = [None; 4];
        self.report_debt = 0;
        self.pending_first = None;
        self.dsack = None;
        self.frames = 0;
        self.entries = 0;
    }

    /// Single source of truth for whether `RxQueue::reset_start` will accept
    /// advancing `read_base` on the next fast→cold sync.
    ///
    /// Shared directly between `reset_start` and the four fast-path graduation
    /// predicates so graduation and sync cannot drift apart. Because
    /// graduation checks this at arm time while `reset_start` runs at the next
    /// cold sync, sharing this predicate is sufficient only together with the
    /// cold-input sync invariant (`Endpoint::fast_path_ensure_cold_input` and
    /// the post-sync assert at cold-input entry): no cold ingress may mutate
    /// `receive` (adding data or recording `fin_sequence`) while a slot is
    /// still fast-armed or `sync_pending`.
    pub(crate) fn can_reset_start(&self) -> bool {
        debug_assert!(!self.eof || self.fin_sequence.is_some());
        self.fin_sequence.is_none() && !self.has_data() && self.deferred_syn.is_none()
    }

    pub(crate) fn reset_start(&mut self, start: Seq) -> Result<(), ()> {
        if !self.can_reset_start() {
            return Err(());
        }
        self.read_base = start;
        self.dsack = None;
        self.latest = None;
        self.reported = [None; 4];
        self.pending_first = None;
        Ok(())
    }

    // Reports the contiguous receive frontier; ACK scheduling and transmission belong to
    // the connection.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
    //# The acknowledgment mechanism employed is cumulative so that an acknowledgment of
    //# sequence number X indicates that all octets up to but not including X have been
    //# received.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=Gap filling advances cumulative frontier and removes consumed ordinary SACK ranges; test follows section-7 examples.
    //# When missing segments are received, the data receiver acknowledges the data
    //# normally by advancing the left window edge in the Acknowledgement Number
    //# Field of the TCP header. The SACK option does not change the meaning of the
    //# Acknowledgement Number field.
    pub(crate) fn next(&self) -> Seq {
        self.read_base
            .wrapping_add(self.readable as u32)
            .wrapping_add(u32::from(self.eof))
    }

    pub(crate) fn readable(&self) -> usize {
        self.readable
    }

    // The sequence after the last byte held beyond a gap, if any: the end
    // of Linux's out-of-order queue (ooo_last_skb).
    pub(crate) fn out_of_order_end(&self) -> Option<Seq> {
        let (_, &end) = self.runs.last_key_value()?;
        Some(self.seq(end))
    }

    pub(crate) fn occupied(&self) -> usize {
        self.readable + self.ofo_bytes
    }

    pub(crate) fn has_data(&self) -> bool {
        self.occupied() != 0 || self.deferred_syn.as_ref().is_some_and(|syn| syn.1 != 0)
    }

    pub(crate) fn take_push(&mut self) -> bool {
        core::mem::take(&mut self.pushed)
    }

    pub(crate) fn eof(&self) -> bool {
        self.eof
    }

    #[cfg(test)]
    pub(crate) fn has_fin(&self) -> bool {
        debug_assert!(!self.eof || self.fin_sequence.is_some());
        self.fin_sequence.is_some()
    }

    // Call once on the raw packet, before trimming or inserting; insertion must not
    // replace this record with one based on the trimmed payload. FIN is not data.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-2
    //= reason=Existing SACK negotiation gates duplicate reports, no separate D-SACK capability flag or handshake option.
    //# The use of D-SACK does not require separate negotiation between a TCP
    //# sender and receiver that have already negotiated SACK capability.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Connection input clears prior D-SACK after clock validation and before all protocol drops; Endpoint rejects checksum-invalid packets before this boundary. Only SACK-negotiated, validated duplicate text records a new interval; FIN/control is not duplicate data. Packet batching tests cover ACK-only, rejected ACK/sequence, missing TS and PAWS-stale supersession across wrap, while output failure without new arrival preserves the report.
    //# (1) A D-SACK block is only used to report a duplicate contiguous
    //# sequence of data received by the receiver in the most recent packet.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Records raw duplicate start/exclusive end before trimming, including already-read cumulative bytes and wrap.
    //# (3) The left edge of the D-SACK block specifies the first sequence
    //# number of the duplicate contiguous sequence, and the right edge of
    //# the D-SACK block specifies the sequence number immediately following
    //# the last sequence in the duplicate contiguous sequence.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-4.2
    //= reason=First raw prefix/earliest retained-range overlap wins; erratum365 fixes illustrative second arrival to 2500-2999 and existing example6 test matches it.
    //# When the SACK option is used for reporting partial duplicate
    //# segments, the first D-SACK block reports the first duplicate sub-
    //# segment.  If the data packet being acknowledged contains multiple
    //# partial duplicate sub-segments, then only the first such duplicate
    //# sub-segment is reported in the SACK option.
    pub(crate) fn record_duplicate(&mut self, sequence: Seq, payload_len: usize) {
        self.dsack = None;
        if payload_len == 0 || payload_len >= 1usize << 31 {
            return;
        }
        let frontier = self.read_base.wrapping_add(self.readable as u32);
        let distance = sequence.distance_from(frontier);
        if distance == 1 << 31 {
            return;
        }
        let start = distance as i32 as i64;
        if start < 0 {
            self.dsack = Some((
                sequence,
                sequence.wrapping_add(payload_len.min((-start) as usize) as u32),
            ));
            return;
        }
        // Nothing is held beyond a gap, so data at or above the frontier
        // duplicates nothing: as Linux tcp_data_queue sets a D-SACK only
        // below rcv_nxt or over its out-of-order queue.
        if self.runs.is_empty() {
            return;
        }
        let edge = self.read + self.readable as u64;
        let from = edge + start as u64;
        if let Some((left, right)) = self.run_from(from) {
            let (left, right) = (left.max(from), right.min(from + payload_len as u64));
            if left < right {
                self.dsack = Some((self.seq(left), self.seq(right)));
            }
        }
    }

    pub(crate) fn clear_dsack(&mut self) {
        self.dsack = None;
    }

    // Whether the next SACK-bearing output reports a duplicate.
    pub(crate) fn dsack_pending(&self) -> bool {
        self.dsack.is_some()
    }

    // Whether sack_blocks reports any block: a pending duplicate, or data
    // held beyond a gap, as Linux tests its out-of-order queue for
    // emptiness.
    pub(crate) fn has_sack_blocks(&self) -> bool {
        self.dsack.is_some() || !self.runs.is_empty()
    }

    // The next in-sequence segment can append all its admitted text. This
    // also excludes a FIN held beyond a gap without accompanying text.
    pub(crate) fn can_append(&self) -> bool {
        debug_assert!(!self.eof || self.fin_sequence.is_some());
        self.runs.is_empty() && self.fin_sequence.is_none()
    }

    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Ordinary SACK selects newest contiguous retained union first, except arrivals advancing the cumulative frontier. RFC 2883 DSACK is a separate first-block extension, not asserted as ordinary RFC 2018 behavior.
    //# * The first SACK block (i.e., the one immediately following the kind and
    //# length fields in the option) MUST specify the contiguous block of data
    //# containing the segment which triggered this ACK, unless that segment
    //# advanced the Acknowledgment Number field in the header.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=Four successful first-block anchors provide report history; anchors resolve through the out-of-order runs after merges and cumulative advancement. Encoding failure does not change history.
    //# * The SACK option SHOULD be filled out by repeating the most recently
    //# reported SACK blocks (based on first SACK blocks in previous SACK options)
    //# that are not subsets of a SACK block already included in the SACK option
    //# being constructed.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=Ordinary emitted ranges represent queued contiguous non-frontier data, not holes or FIN; focused examples assert full edges and coalescing.
    //# This option contains a list of some of the blocks of contiguous sequence
    //# space occupied by data that has been received and queued within the window.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=Receive ranges begin at first retained byte, as asserted by RFC example edges.
    //# This is the first sequence number of this block.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=Ranges use exclusive right edges; example tests assert last+1 and merges.
    //# This is the sequence number immediately following the last sequence number
    //# of this block.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=Ordinary ranges coalesce adjacent retained bytes and exclude contiguous frontier. DSACK extension is not an ordinary isolated block.
    //# Each block represents received bytes of data that are contiguous and
    //# isolated; that is, the bytes just below the block, (Left Edge of Block - 1),
    //# and just above the block, (Right Edge of Block), have not been received.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-2
    //= reason=D-SACK alters option contents only; cumulative ACK still follows receive frontier and ACK scheduling remains normal TCP.
    //# This document does not make any changes to TCP's use of the
    //# cumulative acknowledgement field, or to the TCP receiver's decision
    //# of *when* to send an acknowledgement packet.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Above-ACK DSACK emits full containing range second; one-slot budget declines that duplicate report and emits ordinary enclosing block instead, avoiding ambiguous DSACK. Conditional rule applies only if DSACK actually reported.
    //# (4) If the D-SACK block reports a duplicate contiguous sequence from
    //# a (possibly larger) block of data in the receiver's data queue above
    //# the cumulative acknowledgement, then the second SACK block in that
    //# SACK option should specify that (possibly larger) block of data.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Remaining available slots contain other retained ranges (at most four total/three with padded TS); ordinary RFC2018 reporting resource gaps remain separate TODOs.
    //# (5) Following the SACK blocks described above for reporting duplicate
    //# segments, additional SACK blocks can be used for reporting additional
    //# blocks of data, as specified in RFC 2018.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Pending raw duplicate occupies first block, ahead of containing/other ordinary SACK ranges; option budget may decline duplicate report, not mislabel an ordinary block as DSACK.
    //# When D-SACK is used, the
    //# first block of the SACK option should be a D-SACK block specifying
    //# the sequence numbers for the duplicate segment that triggers the
    //# acknowledgement.
    pub(crate) fn sack_blocks(&self, max_blocks: usize) -> [Option<(u32, u32)>; 4] {
        let mut blocks = [None; 4];
        let limit = max_blocks.min(blocks.len());
        if !self.has_sack_blocks() || limit == 0 {
            return blocks;
        }
        let mut count = 0;
        fn add(
            blocks: &mut [Option<(u32, u32)>; 4],
            count: &mut usize,
            limit: usize,
            range: Option<(Seq, Seq)>,
        ) {
            if let Some((left, right)) = range {
                let block = Some((left.0, right.0));
                if *count < limit && !blocks[..*count].contains(&block) {
                    blocks[*count] = block;
                    *count += 1;
                }
            }
        }
        if let Some(duplicate) = self.dsack {
            let containing = self.block_at(duplicate.0);
            if containing.is_none() || limit > 1 {
                add(&mut blocks, &mut count, limit, Some(duplicate));
            }
            if let Some((left, right)) = containing {
                blocks[count] = Some((left.0, right.0));
                count += 1;
            }
        }
        add(
            &mut blocks,
            &mut count,
            limit,
            self.report_anchor().and_then(|seq| self.block_at(seq)),
        );
        for &seq in &self.reported {
            add(
                &mut blocks,
                &mut count,
                limit,
                seq.and_then(|seq| self.block_at(seq)),
            );
        }
        // Fill unused wire slots with actual held runs, not arrival history.
        for (&left, &right) in &self.runs {
            if count == limit {
                break;
            }
            let block = Some((self.seq(left).0, self.seq(right).0));
            if !blocks[..count].contains(&block) {
                blocks[count] = block;
                count += 1;
            }
        }
        blocks
    }

    pub(crate) fn output_undo(&self) -> RxOutputUndo {
        RxOutputUndo {
            reported: self.reported,
            dsack: self.dsack,
            report_debt: self.report_debt,
            pending_first: self.pending_first,
            anchor: self
                .report_anchor()
                .filter(|&seq| self.pending(seq))
                .and_then(|seq| self.offset(seq)),
        }
    }

    // Output consumes at most one pending anchor. Reservation ownership
    // excludes input/read mutation, so restoring it and the fixed report
    // metadata is exact. Whether an anchor was put back (storage may have
    // changed).
    pub(crate) fn restore_output(&mut self, undo: RxOutputUndo) -> bool {
        self.reported = undo.reported;
        self.dsack = undo.dsack;
        self.report_debt = undo.report_debt;
        self.pending_first = undo.pending_first;
        undo.anchor.is_some_and(|anchor| {
            self.rooted = true;
            self.anchors.insert(anchor)
        })
    }

    // Called only after a SACK-bearing packet has been successfully encoded.
    pub(crate) fn commit_sack(&mut self, first: (u32, u32)) {
        let mut history = [None; 4];
        let mut count = 0;
        // A bridge can merge several historical anchors into one block. Resolve
        // and deduplicate before truncation so distinct recent blocks survive.
        for anchor in core::iter::once(Some(Seq(first.0)))
            .chain(self.reported)
            .flatten()
        {
            if let Some((left, _)) = self.block_at(anchor)
                && count < history.len()
                && !history[..count].contains(&Some(left))
            {
                history[count] = Some(left);
                count += 1;
            }
        }
        self.reported = history;
        self.dsack = None;
    }

    pub(crate) fn has_pending_report(&self) -> bool {
        self.report_debt != 0
    }

    fn pending(&self, seq: Seq) -> bool {
        self.offset(seq)
            .is_some_and(|offset| self.anchors.contains(&offset))
    }

    fn report_anchor(&self) -> Option<Seq> {
        if let Some(latest) = self.latest
            && self.pending(latest)
        {
            return Some(latest);
        }
        self.pending_first.or(self.latest)
    }

    // Whether an anchor was taken (storage may have changed).
    #[inline]
    pub(crate) fn commit_report(&mut self) -> bool {
        if !self.rooted {
            // After the last anchor was read a cumulative ACK can still
            // pay down report debt. There is no map entry to release.
            debug_assert!(self.anchors.is_empty());
            self.report_debt = self.report_debt.saturating_sub(1);
            return false;
        }
        self.commit_anchored_report()
    }

    #[inline(never)]
    fn commit_anchored_report(&mut self) -> bool {
        self.report_debt = self.report_debt.saturating_sub(1);
        let Some(anchor) = self.report_anchor() else {
            return false;
        };
        let Some(offset) = self.offset(anchor) else {
            return false;
        };
        if !self.anchors.remove(&offset) {
            return false;
        }
        if self.pending_first == Some(anchor) {
            self.pending_first = self.find_pending(offset + 1);
        }
        self.shed();
        true
    }

    // The first anchor at or after `offset`, while anything is held and a
    // report is owed.
    fn find_pending(&self, offset: u64) -> Option<Seq> {
        if self.occupied() == 0 || self.report_debt == 0 {
            return None;
        }
        let &anchor = self.anchors.range(offset..).next()?;
        Some(self.seq(anchor))
    }

    fn block_at(&self, seq: Seq) -> Option<(Seq, Seq)> {
        let (left, right) = self.run_at(self.offset(seq)?)?;
        Some((self.seq(left), self.seq(right)))
    }

    // Copies frames from the front of the in-order data into `out`; the
    // count copied.
    fn copy_front(&self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.readable);
        let mut copied = 0;
        for frame in self.inorder.iter() {
            if copied == count {
                break;
            }
            let len = frame.len().min(count - copied);
            out[copied..copied + len].copy_from_slice(&frame[..len]);
            copied += len;
        }
        count
    }

    pub(crate) fn peek(&self, out: &mut [u8]) -> usize {
        self.copy_front(out)
    }

    pub(crate) fn read(&mut self, out: &mut [u8]) -> usize {
        self.read_with_storage(out).0
    }

    // The receive budget settles the heap left after the read. At this point
    // both the deque reserve decision and any anchor removals are final.
    pub(crate) fn read_with_storage(&mut self, out: &mut [u8]) -> (usize, usize) {
        let count = out.len().min(self.readable);
        if count == 0 {
            return (0, self.storage());
        }
        // Each frame read to its end is released (Linux
        // tcp_eat_recv_skb); a partly read one keeps its whole charge.
        let mut remaining = &mut out[..count];
        if self.inorder.len() == 1 && count == self.readable {
            // The last frame is both ends of the deque. Popping the back
            // keeps its head (and the next append) on the same slot.
            let frame = self.inorder.pop_back().unwrap();
            debug_assert_eq!(frame.len(), count);
            remaining.copy_from_slice(&frame);
            self.release(frame);
        } else if count == self.readable {
            // The destination takes every remaining byte. Each entire
            // frame can leave the queue before its copy, with no cursor
            // to advance or partial-frame ownership to retain.
            while !remaining.is_empty() {
                let frame = self.inorder.pop_front().unwrap();
                let (bytes, rest) = remaining.split_at_mut(frame.len());
                bytes.copy_from_slice(&frame);
                self.release(frame);
                remaining = rest;
            }
        } else {
            while !remaining.is_empty() {
                let front = self.inorder.front_mut().unwrap();
                let copied = remaining.len().min(front.len());
                remaining[..copied].copy_from_slice(&front[..copied]);
                if copied < front.len() {
                    front.advance(copied);
                    break;
                }
                remaining = &mut remaining[copied..];
                let frame = self.inorder.pop_front().unwrap();
                self.release(frame);
            }
        }
        // A drained deque within DEQUE_RESERVE keeps its allocation,
        // charged as held, until its connection frees it (`release_spare`);
        // a larger one, grown for a burst of small frames, goes at once.
        if self.inorder.capacity() > DEQUE_RESERVE / size_of::<RxFrame>() && self.inorder.is_empty()
        {
            self.inorder = FrameQueue::default();
        }
        self.readable -= count;
        self.read += count as u64;
        self.read_base = self.read_base.wrapping_add(count as u32);
        if !self.rooted {
            debug_assert!(self.anchors.is_empty() && self.pending_first.is_none());
            return (count, self.storage());
        }
        // Anchors survive in the in-order data only after out-of-order
        // input.
        while let Some(&anchor) = self.anchors.first()
            && anchor < self.read
        {
            self.anchors.pop_first();
        }
        self.shed();
        if self
            .pending_first
            .is_some_and(|seq| seq.distance_from(self.read_base) >= 1 << 31)
        {
            self.pending_first = self.find_pending(self.read);
        }
        (count, self.storage())
    }

    // Total readable payload bytes across the first `max_frames` queued
    // in-order frames (used to peek RX timestamps before zero-copy popping).
    pub(crate) fn peek_frames_bytes(&self, max_frames: usize) -> usize {
        self.inorder
            .iter()
            .take(max_frames)
            .map(|frame| frame.len())
            .sum()
    }

    // Zero-copy pop of up to `out.len()` whole in-order frames, returning
    // `(frames_taken, total_bytes, storage_bytes)`.
    pub(crate) fn read_frames_with_storage(
        &mut self,
        out: &mut [Option<RxFrame>],
    ) -> (usize, usize, usize) {
        debug_assert!(!matches!(self.lend, Lend::Held(_)));
        if out.is_empty() || self.readable == 0 {
            return (0, 0, self.storage());
        }
        let mut taken = 0usize;
        let mut total_bytes = 0usize;
        for slot in out.iter_mut() {
            let Some(frame) = self.inorder.pop_front() else {
                break;
            };
            let len = frame.len();
            self.frames -= frame.truesize();
            self.entries -= 1;
            *slot = Some(frame);
            taken += 1;
            total_bytes += len;
        }
        if total_bytes == 0 {
            return (taken, 0, self.storage());
        }
        if self.inorder.capacity() > DEQUE_RESERVE / size_of::<RxFrame>() && self.inorder.is_empty()
        {
            self.inorder = FrameQueue::default();
        }
        self.readable -= total_bytes;
        self.read += total_bytes as u64;
        self.read_base = self.read_base.wrapping_add(total_bytes as u32);
        if !self.rooted {
            debug_assert!(self.anchors.is_empty() && self.pending_first.is_none());
            return (taken, total_bytes, self.storage());
        }
        while let Some(&anchor) = self.anchors.first()
            && anchor < self.read
        {
            self.anchors.pop_first();
        }
        self.shed();
        if self
            .pending_first
            .is_some_and(|seq| seq.distance_from(self.read_base) >= 1 << 31)
        {
            self.pending_first = self.find_pending(self.read);
        }
        (taken, total_bytes, self.storage())
    }

    // Takes the run that starts at the in-order edge, if any, into the
    // in-order data, with its PUSH marks.
    fn promote(&mut self) {
        let edge = self.read + self.readable as u64;
        let Some((&start, &end)) = self.runs.first_key_value() else {
            return;
        };
        if start != edge {
            return;
        }
        self.runs.pop_first();
        while let Some(entry) = self.ofo.first_entry()
            && *entry.key() < end
        {
            let seg = entry.remove();
            self.pushed |= seg.push;
            self.inorder.push_back(seg.frame);
        }
        let len = (end - start) as usize;
        self.readable += len;
        self.ofo_bytes -= len;
    }

    // The new bytes of stream bytes [from, to): from the first one no run
    // holds to the end of the last, if any.
    fn new_span(&self, from: u64, to: u64) -> Option<(u64, u64)> {
        let first = self.run_at(from).map_or(from, |(_, end)| end);
        if first >= to {
            return None;
        }
        let last = self.run_at(to - 1).map_or(to, |(start, _)| start);
        Some((first, last))
    }

    // A heap frame of `span`, the arrival's bytes from stream offset
    // `from`, over which the entries it covers are copied: as Linux's
    // tcp_data_queue_ofo (merge_right) one entry replaces those a new
    // arrival covers, and a byte held twice keeps its first copy, as
    // RFC 9293 processes only the new parts of a segment, so that the bytes
    // read are those whose arrival the receive metadata (RX timestamps)
    // records. A rare path: a retransmission covering held data.
    fn merged_frame(&self, span: &[u8], from: u64) -> Result<RxFrame, ()> {
        let mut bytes = alloc::vec::Vec::new();
        bytes.try_reserve_exact(span.len()).map_err(|_| ())?;
        bytes.extend_from_slice(span);
        for (&start, seg) in self.ofo.range(from..from + span.len() as u64) {
            let at = (start - from) as usize;
            bytes[at..at + seg.frame.len()].copy_from_slice(&seg.frame);
        }
        Ok(RxFrame::from_vec(bytes))
    }

    // Holds `frame`, stream bytes [from, to), which start and end at gaps
    // beyond the in-order edge: every entry between them is replaced by the
    // new frame, which takes its PUSH mark (`merged_frame`).
    fn hold_run(&mut self, frame: RxFrame, from: u64, to: u64) {
        let mut push = false;
        while let Some((&start, _)) = self.ofo.range(from..to).next() {
            let seg = self.ofo.remove(&start).unwrap();
            push |= seg.push;
            self.release(seg.frame);
        }
        while let Some((&start, _)) = self.runs.range(from..to).next() {
            self.runs.remove(&start);
        }
        debug_assert_eq!(frame.len() as u64, to - from);
        self.hold(&frame);
        self.rooted = true;
        self.ofo.insert(from, OfoSeg { frame, push });
        let mut start = from;
        let mut end = to;
        if let Some((&left, &right)) = self.runs.range(..from).next_back()
            && right == from
        {
            start = left;
        }
        if let Some(right) = self.runs.remove(&to) {
            end = right;
        }
        self.rooted = true;
        self.runs.insert(start, end);
    }

    // Every byte is new, follows the readable prefix, and fits ahead of
    // any held FIN. Secure both the frame and its queue slot before
    // publishing it or its metadata.
    fn append(
        &mut self,
        payload: RxPayload<'_>,
        len: usize,
        push: bool,
        mut accepted: impl FnMut(usize, usize),
    ) -> ReceiveOutcome {
        let Ok(frame) = self.payload_frame(payload, 0, len) else {
            return ReceiveOutcome {
                refused: true,
                ..Default::default()
            };
        };
        if self.inorder.try_reserve(1).is_err() {
            self.discard(frame);
            return ReceiveOutcome {
                refused: true,
                ..Default::default()
            };
        }
        let start = self.readable;
        let outcome = self.append_frame(frame, push);
        accepted(start, self.readable);
        outcome
    }

    // A predicted in-order segment on an open read side keeps its entire
    // text until a later input, read or clear. Keep ownership with the caller
    // until there is a slot for it, including when allocation fails.
    pub(crate) fn append_backed(
        &mut self,
        backing: &mut Option<RxFrame>,
        bytes: &[u8],
        push: bool,
    ) -> Option<ReceiveOutcome> {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        let frame = backing.as_mut()?;
        if bytes.is_empty() || !frame.retain_slice(bytes) {
            return None;
        }
        let inline = self.inorder.is_empty() && !frame.is_heap();
        if !inline && self.inorder.try_reserve(1).is_err() {
            return Some(ReceiveOutcome {
                refused: true,
                ..Default::default()
            });
        }
        let frame = backing.take().unwrap();
        if inline {
            let outcome = self.account_append(&frame, push);
            self.inorder.first = Some(frame);
            Some(outcome)
        } else {
            Some(self.append_frame(frame, push))
        }
    }

    // Zero-copy append of an already-trimmed unread `RxFrame` (used by
    // `Endpoint::fast_path_inject_unread_rx` when promoting unread fast-path RX into
    // the cold receive queue). Leaves `*backing` intact on empty or allocation
    // refusal so callers can fall back without losing data.
    pub(crate) fn append_owned_frame(
        &mut self,
        backing: &mut Option<RxFrame>,
        push: bool,
    ) -> Option<ReceiveOutcome> {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        let frame = backing.as_ref()?;
        if frame.is_empty() {
            return None;
        }
        let inline = self.inorder.is_empty() && !frame.is_heap();
        if !inline && self.inorder.try_reserve(1).is_err() {
            return Some(ReceiveOutcome {
                refused: true,
                ..Default::default()
            });
        }
        let frame = backing.take().unwrap();
        if inline {
            let outcome = self.account_append(&frame, push);
            self.inorder.first = Some(frame);
            Some(outcome)
        } else {
            Some(self.append_frame(frame, push))
        }
    }

    // Zero-copy batch append of already-trimmed unread `RxFrame`s (used by
    // `Endpoint::fast_path_inject_unread_rx_batch` when promoting queued pipelined
    // fast-path RX frames into the cold receive queue). Validates every slot
    // and reserves deque capacity atomically before taking any frame so refusal
    // leaves every caller frame and the queue untouched.
    pub(crate) fn append_owned_frames(
        &mut self,
        frames: &mut [Option<RxFrame>],
        push: bool,
    ) -> Option<ReceiveOutcome> {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        let count = frames.len();
        if count == 0 {
            return None;
        }
        for slot in frames.iter() {
            let frame = slot.as_ref()?;
            if frame.is_empty() {
                return None;
            }
        }
        let inline_first =
            self.inorder.is_empty() && frames[0].as_ref().is_some_and(|f| !f.is_heap());
        let need_deque = count.saturating_sub(usize::from(inline_first));
        if need_deque != 0 && self.inorder.try_reserve(need_deque).is_err() {
            return Some(ReceiveOutcome {
                refused: true,
                ..Default::default()
            });
        }
        let mut new_bytes = 0usize;
        let mut truesize = 0usize;
        for (idx, slot) in frames.iter_mut().enumerate() {
            let frame = slot.take().unwrap();
            new_bytes += frame.len();
            truesize += frame.truesize();
            self.hold(&frame);
            if idx == 0 && inline_first {
                self.inorder.first = Some(frame);
            } else {
                self.inorder.push_back(frame);
            }
        }
        self.readable += new_bytes;
        self.pushed |= push;
        self.latest = None;
        Some(ReceiveOutcome {
            new_bytes,
            truesize,
            advanced: true,
            ..Default::default()
        })
    }

    // Zero-copy batch append for a SW-GRO run of in-order backed frames.
    // Reserves deque capacity atomically before taking any frame so refusal
    // leaves every caller frame and the queue untouched.
    pub(crate) fn append_gro_backed(
        &mut self,
        frames: &mut [Option<RxFrame>],
        payloads: &[&[u8]],
        push: bool,
    ) -> Option<ReceiveOutcome> {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        debug_assert_eq!(frames.len(), payloads.len());
        let count = frames.len();
        if count == 0 {
            return None;
        }
        // Validate every frame slice before committing any mutation.
        for (slot, bytes) in frames.iter_mut().zip(payloads.iter()) {
            let frame = slot.as_mut()?;
            if bytes.is_empty() || !frame.retain_slice(bytes) {
                return None;
            }
        }
        let inline_first =
            self.inorder.is_empty() && frames[0].as_ref().is_some_and(|f| !f.is_heap());
        let need_deque = count.saturating_sub(usize::from(inline_first));
        if need_deque != 0 && self.inorder.try_reserve(need_deque).is_err() {
            return Some(ReceiveOutcome {
                refused: true,
                ..Default::default()
            });
        }
        let mut new_bytes = 0usize;
        let mut truesize = 0usize;
        for (idx, slot) in frames.iter_mut().enumerate() {
            let frame = slot.take().unwrap();
            new_bytes += frame.len();
            truesize += frame.truesize();
            self.hold(&frame);
            if idx == 0 && inline_first {
                self.inorder.first = Some(frame);
            } else {
                self.inorder.push_back(frame);
            }
        }
        self.readable += new_bytes;
        self.pushed |= push;
        self.latest = None;
        Some(ReceiveOutcome {
            new_bytes,
            truesize,
            advanced: true,
            ..Default::default()
        })
    }

    // Single-allocation coalescing append for an unbacked SW-GRO run.
    pub(crate) fn append_gro_merged(
        &mut self,
        payloads: &[&[u8]],
        total_len: usize,
        push: bool,
    ) -> ReceiveOutcome {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        if total_len == 0 {
            return ReceiveOutcome::default();
        }
        let mut merged = alloc::vec::Vec::new();
        if merged.try_reserve_exact(total_len).is_err() {
            return ReceiveOutcome {
                refused: true,
                ..Default::default()
            };
        }
        if self.inorder.try_reserve(1).is_err() {
            return ReceiveOutcome {
                refused: true,
                ..Default::default()
            };
        }
        for payload in payloads {
            merged.extend_from_slice(payload);
        }
        debug_assert_eq!(merged.len(), total_len);
        let frame = RxFrame::from_vec(merged);
        self.append_frame(frame, push)
    }

    fn append_frame(&mut self, frame: RxFrame, push: bool) -> ReceiveOutcome {
        let outcome = self.account_append(&frame, push);
        self.inorder.push_back(frame);
        outcome
    }

    fn account_append(&mut self, frame: &RxFrame, push: bool) -> ReceiveOutcome {
        let len = frame.len();
        let truesize = frame.truesize();
        self.hold(frame);
        self.readable += len;
        self.pushed |= push;
        self.latest = None;
        ReceiveOutcome {
            new_bytes: len,
            truesize,
            advanced: true,
            ..Default::default()
        }
    }

    pub(crate) fn insert_segment<const IN_ORDER: bool>(
        &mut self,
        sequence: Seq,
        payload: RxPayload<'_>,
        fin: bool,
        push: bool,
        limit: Seq,
        accepted: impl FnMut(usize, usize),
    ) -> ReceiveOutcome {
        if IN_ORDER {
            debug_assert!(self.can_append() && !self.eof);
            let len = payload.len();
            debug_assert!(!fin && len != 0 && sequence == self.next() && self.runs.is_empty());
            debug_assert!(self.readable + len <= limit.distance_from(self.read_base) as usize);
            return self.append(payload, len, push, accepted);
        }
        self.insert(sequence, payload, fin, push, limit, accepted)
    }

    // Takes the part of `payload`, the stream from `sequence`, within the
    // right edge `limit` and not already held; the connection performs
    // state and segment acceptability checks. Accepted runs are relative to
    // the unread payload base, excluding duplicates and FIN.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //# Segments with higher beginning sequence numbers SHOULD be held for later processing
    //# (SHLD-31).
    pub(crate) fn insert(
        &mut self,
        sequence: Seq,
        payload: RxPayload<'_>,
        fin: bool,
        push: bool,
        limit: Seq,
        mut accepted: impl FnMut(usize, usize),
    ) -> ReceiveOutcome {
        let len = payload.len();
        let previous_next = self.next();
        let had_holes = !self.runs.is_empty();
        let mut outcome = ReceiveOutcome {
            new_bytes: 0,
            sack_overflow: false,
            advanced: false,
            fin: false,
            out_of_order: (len != 0 || fin) && sequence != previous_next,
            refused: false,
            truesize: 0,
        };
        if self.eof || (len == 0 && !fin) {
            return outcome;
        }
        let capacity = limit.distance_from(self.read_base) as usize;
        debug_assert!(capacity < 1 << 31);
        let data_limit = self
            .fin_sequence
            .map_or(capacity, |end| end.distance_from(self.read_base) as usize);
        let contiguous = self.readable;
        // In-order text that fits, with nothing held beyond a gap: every
        // byte is new and extends the in-order data, with no reporting
        // anchor and PUSH taken at once. A FIN on it follows every held
        // byte, so it is kept when it lies within the limit and none is
        // kept yet, as below. Its frame and deque slot are taken first: a
        // refusal leaves the queue as it was.
        if len != 0 && !outcome.out_of_order && !had_holes && contiguous + len <= data_limit {
            let mut outcome = self.append(payload, len, push, &mut accepted);
            if outcome.refused {
                return outcome;
            }
            let end = self.readable;
            if fin && self.fin_sequence.is_none() && end < capacity {
                self.fin_sequence = Some(self.read_base.wrapping_add(end as u32));
            }
            if self.fin_sequence == Some(self.next()) {
                self.eof = true;
                outcome.fin = true;
            }
            return outcome;
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# If a segment's contents straddle the boundary between old and new, only the
        //# new parts are processed.
        // The payload's bytes within [in-order edge, data_limit), as
        // offsets from the read point; `skew` maps them back into it.
        let start = u64::from(sequence.distance_from(self.read_base));
        let (lo, hi, skew) = if start < 1 << 31 {
            (start, (start + len as u64).min(data_limit as u64), start)
        } else {
            let wrapped = (start + len as u64).saturating_sub(1 << 32);
            (
                0,
                wrapped.min(data_limit as u64),
                start.wrapping_sub(1 << 32),
            )
        };
        let lo = lo.max(contiguous as u64);
        // The frame holding the new bytes, and the deque slots a promotion
        // they cause needs, are taken before anything changes: a refusal
        // leaves the queue as it was. BTreeMap nodes are allocated
        // infallibly (n0bw D8).
        let span = if lo < hi {
            self.new_span(self.read + lo, self.read + hi)
        } else {
            None
        };
        let mut frame = None;
        if let Some((from, to)) = span {
            let skip = (from - self.read).wrapping_sub(skew) as usize;
            let edge = self.read + contiguous as u64;
            let promoted = if from == edge {
                let end = self.runs.get(&to).copied().unwrap_or(to);
                1 + self.ofo.range(to..end).count()
            } else {
                0
            };
            let len = (to - from) as usize;
            let built = if self.ofo.range(from..to).next().is_some() {
                self.merged_frame(&payload.bytes()[skip..skip + len], from)
            } else {
                self.payload_frame(payload, skip, skip + len)
            };
            match built {
                Ok(held) if self.inorder.try_reserve(promoted).is_ok() => frame = Some(held),
                built => {
                    if let Ok(held) = built {
                        self.discard(held);
                    }
                    outcome.refused = true;
                    return outcome;
                }
            }
        }
        let mut new_anchor = None;
        // The first and past the last new byte, as stream offsets.
        let mut stored: Option<(u64, u64)> = None;
        if lo < hi {
            let read = self.read;
            let (from, to) = (read + lo, read + hi);
            let mut at = from;
            let mut gap = |start: u64, end: u64, accepted: &mut dyn FnMut(usize, usize)| {
                if start < end {
                    accepted((start - read) as usize, (end - read) as usize);
                    outcome.new_bytes += (end - start) as usize;
                    let span = stored.get_or_insert((start, end));
                    span.1 = end;
                }
            };
            if let Some((_, end)) = self.run_at(from) {
                at = end;
            }
            for (&left, &right) in self.runs.range(from..to) {
                gap(at, left, &mut accepted);
                at = right;
            }
            gap(at, to, &mut accepted);
        }
        debug_assert_eq!(stored, span);
        if let (Some((from, to)), Some(frame)) = (stored, frame) {
            new_anchor = Some(self.seq(from));
            outcome.truesize = frame.truesize();
            self.hold_run(frame, from, to);
            self.ofo_bytes += outcome.new_bytes;
        }

        if let Some(anchor) = new_anchor
            && (outcome.out_of_order || had_holes)
        {
            let offset = stored.unwrap().0;
            self.rooted = true;
            self.anchors.insert(offset);
            if self.pending_first.is_none_or(|old| {
                anchor.distance_from(self.read_base) < old.distance_from(self.read_base)
            }) {
                self.pending_first = Some(anchor);
            }
            // ponytail: after application reads, cumulative-only ACK debt is
            // coalesced at capacity under prolonged output exhaustion. Retained
            // fragments keep individual anchors; use driver backpressure if
            // every already-consumed arrival must retain a separate ACK.
            self.report_debt = self.report_debt.saturating_add(1).min(capacity);
        }
        if push && len != 0 {
            let last = sequence.wrapping_add(len as u32 - 1);
            let distance = last.distance_from(self.read_base) as usize;
            // A duplicate may introduce PSH on buffered out-of-order text, but
            // never re-notify a mark already passed by the in-order edge.
            if distance >= contiguous && distance < data_limit {
                let offset = self.read + distance as u64;
                if let Some((&start, seg)) = self.ofo.range_mut(..=offset).next_back()
                    && start + seg.frame.len() as u64 > offset
                {
                    seg.push = true;
                }
            }
        }

        if fin && self.fin_sequence.is_none() {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
            //# while the FIN is considered to occur after the last actual data octet in a
            //# segment in which it occurs.
            let end = sequence.wrapping_add(len as u32);
            let distance = end.distance_from(self.read_base) as usize;
            // Reject a FIN before held text.
            let held = self
                .runs
                .last_key_value()
                .map_or(self.readable as u64, |(_, &end)| end - self.read);
            if distance < capacity && held <= distance as u64 {
                self.fin_sequence = Some(end);
            }
        }
        // The in-order data extends over the run at its edge, taking its
        // PUSH marks.
        self.promote();
        self.shed();
        // This queue consumes FIN once after preceding data; SYN processing
        // is in the connection.
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
        //# one and only one copy of the control will be acted upon
        if self.fin_sequence == Some(self.next()) {
            self.eof = true;
            outcome.fin = true;
        }
        outcome.advanced = self.next() != previous_next;
        self.latest = None;
        if !outcome.advanced && len != 0 {
            let offset = u64::from(sequence.distance_from(self.read_base));
            let from = offset.max(self.readable as u64);
            if from < capacity as u64
                && let Some((left, _)) = self.run_from(self.read + from)
            {
                let left = (left - self.read).max(from);
                if left < data_limit as u64 && left < offset + len as u64 {
                    self.latest = new_anchor.or(Some(self.read_base.wrapping_add(left as u32)));
                }
            }
        }
        outcome
    }
}

// The most bytes a collapse copies into one heap frame: Linux's tcp_collapse
// copies into order-0 skbs (SKB_MAX_ORDER(0, 0), a page less
// skb_shared_info); an ntcp frame has no shared info, so a page.
const COLLAPSE_CHUNK: usize = 4096;

// Frames to copy in a collapse: each with its stream offset and PUSH mark.
type Collapsed = alloc::vec::Vec<(u64, RxFrame, bool)>;

// Copies `sources`, contiguous frames in stream order, into heap frames of
// at most COLLAPSE_CHUNK bytes, each marked PUSH if a source it takes
// bytes from was: the frames that replace them, and how many sources were
// copied whole (and so dropped). An allocation refusal stops the copy, as
// Linux's alloc_skb failure stops tcp_collapse: the source being copied is
// advanced past the bytes copied and returned with the rest uncopied.
fn collapse_frames(sources: Collapsed) -> Result<(Collapsed, u32), Collapsed> {
    let total: usize = sources.iter().map(|(_, frame, _)| frame.len()).sum();
    let mut out = Collapsed::new();
    if out
        .try_reserve_exact(total.div_ceil(COLLAPSE_CHUNK) + sources.len())
        .is_err()
    {
        return Err(sources);
    }
    let mut freed = 0;
    let mut chunk: Option<(u64, alloc::vec::Vec<u8>, bool)> = None;
    let mut sources = sources.into_iter();
    while let Some((mut start, mut frame, push)) = sources.next() {
        while !frame.is_empty() {
            if chunk
                .as_ref()
                .is_none_or(|(_, bytes, _)| bytes.len() == COLLAPSE_CHUNK)
            {
                if let Some((at, bytes, push)) = chunk.take() {
                    out.push((at, RxFrame::from_vec(bytes), push));
                }
                let mut bytes = alloc::vec::Vec::new();
                let size = COLLAPSE_CHUNK
                    .min(frame.len() + sources.as_slice().iter().map(|s| s.1.len()).sum::<usize>());
                if bytes.try_reserve_exact(size).is_err() {
                    out.push((start, frame, push));
                    out.extend(sources);
                    return Ok((out, freed));
                }
                chunk = Some((start, bytes, false));
            }
            let (_, bytes, marked) = chunk.as_mut().unwrap();
            let take = frame.len().min(bytes.capacity() - bytes.len());
            bytes.extend_from_slice(&frame[..take]);
            *marked |= push;
            frame.advance(take);
            start += take as u64;
        }
        freed += 1;
    }
    if let Some((at, bytes, push)) = chunk {
        out.push((at, RxFrame::from_vec(bytes), push));
    }
    Ok((out, freed))
}

// What a prune of the out-of-order queue dropped: frames and bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Pruned {
    pub frames: u32,
    pub bytes: usize,
}

impl RxQueue {
    // The truesize of the frame an insertion of `len` new bytes would hold:
    // the lent frame's (`Endpoint::input_frame`), or a copy's.
    pub(crate) fn incoming_truesize(&self, len: usize) -> usize {
        match &self.lend {
            Lend::Available(frame) => frame.truesize(),
            _ => len,
        }
    }

    // A collapse drops the frames it copies whole, which must not include
    // a lent frame its input took (that input still reads its bytes):
    // collapses run before an input takes its frame (tcp_try_rmem_schedule
    // before queueing), so none is taken.
    fn assert_lend_untaken(&self) {
        assert!(matches!(self.lend, Lend::None | Lend::Available(_)));
    }

    // Collapse is worth it for a frame whose window cost, `win` of its
    // truesize with RX_ENTRY_TRUESIZE, passes its length (Linux
    // tcp_collapse's bloated skb).
    fn bloated(frame: &RxFrame, win: &impl Fn(usize) -> usize) -> bool {
        win(frame.truesize() + RX_ENTRY_TRUESIZE) > frame.len()
    }

    // Linux's tcp_collapse_ofo_queue: each run of contiguous out-of-order
    // frames is copied, from its first bloated frame on, into page-sized
    // heap frames; a run of one small frame is left (and once such tiny
    // runs hold `limit` / 8 of truesize, collapsing stops). Runs, anchors
    // and SACK state are unchanged: the bytes held are. The frames copied
    // whole, Linux's TCPRcvCollapsed.
    pub(crate) fn collapse_ofo(&mut self, limit: usize, win: impl Fn(usize) -> usize) -> u32 {
        self.assert_lend_untaken();
        let mut collapsed = 0;
        let mut sum_tiny = 0;
        let mut at = 0;
        while let Some((&start, &end)) = self.runs.range(at..).next() {
            at = end;
            let mut entries = self.ofo.range(start..end);
            let (_, head) = entries.next().unwrap();
            if entries.next().is_none() && ((end - start) as usize) < COLLAPSE_CHUNK - 320 {
                sum_tiny += head.frame.truesize() + RX_ENTRY_TRUESIZE;
                if sum_tiny > limit >> 3 {
                    break;
                }
                continue;
            }
            let Some((&from, _)) = self
                .ofo
                .range(start..end)
                .find(|(_, seg)| Self::bloated(&seg.frame, &win))
            else {
                continue;
            };
            let mut sources = Collapsed::new();
            if sources
                .try_reserve_exact(self.ofo.range(from..end).count())
                .is_err()
            {
                break;
            }
            while let Some(entry) = self.ofo.range(from..end).next().map(|(&k, _)| k) {
                let seg = self.ofo.remove(&entry).unwrap();
                self.frames -= seg.frame.truesize();
                self.entries -= 1;
                sources.push((entry, seg.frame, seg.push));
            }
            let (frames, freed) = match collapse_frames(sources) {
                Ok(done) => done,
                Err(sources) => (sources, 0),
            };
            collapsed += freed;
            for (start, frame, push) in frames {
                self.hold(&frame);
                self.rooted = true;
                self.ofo.insert(start, OfoSeg { frame, push });
            }
        }
        collapsed
    }

    // Linux's tcp_collapse of sk_receive_queue from the read point: the
    // in-order frames from the first bloated one on are copied into
    // page-sized heap frames. The frames copied whole.
    pub(crate) fn collapse_inorder(&mut self, win: impl Fn(usize) -> usize) -> u32 {
        self.assert_lend_untaken();
        let Some(first) = self
            .inorder
            .iter()
            .position(|frame| Self::bloated(frame, &win))
        else {
            return 0;
        };
        // The deque's room for every frame the copy can produce, and the
        // list of sources, are taken first: a refusal collapses nothing.
        let bytes: usize = self.inorder.iter().skip(first).map(|f| f.len()).sum();
        let count = self.inorder.len() - first;
        let mut sources = Collapsed::new();
        if sources.try_reserve_exact(count).is_err()
            || self
                .inorder
                .try_reserve(bytes.div_ceil(COLLAPSE_CHUNK) + count)
                .is_err()
        {
            return 0;
        }
        let mut at = self.read
            + self
                .inorder
                .iter()
                .take(first)
                .map(|f| f.len() as u64)
                .sum::<u64>();
        for frame in self.inorder.drain(first..) {
            self.frames -= frame.truesize();
            self.entries -= 1;
            let len = frame.len() as u64;
            sources.push((at, frame, false));
            at += len;
        }
        let (frames, freed) = match collapse_frames(sources) {
            Ok(done) => done,
            Err(sources) => (sources, 0),
        };
        for (_, frame, _) in frames {
            self.hold(&frame);
            self.inorder.push_back(frame);
        }
        freed
    }

    // Every backend frame held (a device's, not a heap frame: RxFrame::
    // is_heap) copied into page-sized heap frames, in order and out of
    // order, from the first one on in each run, so that the device's pool
    // has it back: the holder collapse of a backend whose frames are held
    // by reference (ntcp-native's frame budget, n0bw 1b C7). Bytes, runs,
    // anchors and SACK state are unchanged. The device frames given back;
    // an allocation refusal stops the copy (fewer given back).
    pub(crate) fn collapse_device(&mut self) -> u32 {
        self.assert_lend_untaken();
        let devices = |frames: &Collapsed| frames.iter().filter(|(_, f, _)| !f.is_heap()).count();
        let mut freed = 0;
        let first = self.inorder.iter().position(|frame| !frame.is_heap());
        if let Some(first) = first {
            let bytes: usize = self.inorder.iter().skip(first).map(|f| f.len()).sum();
            let count = self.inorder.len() - first;
            let mut sources = Collapsed::new();
            if sources.try_reserve_exact(count).is_ok()
                && self
                    .inorder
                    .try_reserve(bytes.div_ceil(COLLAPSE_CHUNK) + count)
                    .is_ok()
            {
                let mut at = self.read
                    + self
                        .inorder
                        .iter()
                        .take(first)
                        .map(|f| f.len() as u64)
                        .sum::<u64>();
                for frame in self.inorder.drain(first..) {
                    self.frames -= frame.truesize();
                    self.entries -= 1;
                    let len = frame.len() as u64;
                    sources.push((at, frame, false));
                    at += len;
                }
                let before = devices(&sources);
                let frames = collapse_frames(sources).map_or_else(|kept| kept, |(done, _)| done);
                freed += before - devices(&frames);
                for (_, frame, _) in frames {
                    self.hold(&frame);
                    self.inorder.push_back(frame);
                }
            }
        }
        let mut at = 0;
        while let Some((&start, &end)) = self.runs.range(at..).next() {
            at = end;
            let Some((&from, _)) = self
                .ofo
                .range(start..end)
                .find(|(_, seg)| !seg.frame.is_heap())
            else {
                continue;
            };
            let mut sources = Collapsed::new();
            if sources
                .try_reserve_exact(self.ofo.range(from..end).count())
                .is_err()
            {
                break;
            }
            while let Some(entry) = self.ofo.range(from..end).next().map(|(&k, _)| k) {
                let seg = self.ofo.remove(&entry).unwrap();
                self.frames -= seg.frame.truesize();
                self.entries -= 1;
                sources.push((entry, seg.frame, seg.push));
            }
            let before = devices(&sources);
            let frames = collapse_frames(sources).map_or_else(|kept| kept, |(done, _)| done);
            freed += before - devices(&frames);
            for (start, frame, push) in frames {
                self.hold(&frame);
                self.rooted = true;
                self.ofo.insert(start, OfoSeg { frame, push });
            }
        }
        freed as u32
    }

    // Linux's tcp_prune_ofo_queue for an arrival at `incoming`: drops
    // out-of-order frames from the last one down, stopping at one that
    // starts before the arrival (which would then land last), `limit` / 8
    // of truesize at a time while the queue's memory passes `limit` (`rmem`
    // over sk_rcvbuf) or `pressure` holds. If anything was dropped, the SACK
    // state is reset (tcp_sack_reset): reported blocks, the latest
    // arrival's and any pending D-SACK go, as do the report anchors in the
    // dropped ranges. The sender keeps all data until cumulatively
    // acknowledged.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-8
    //= reason=Reneging as Linux's tcp_prune_ofo_queue: past the receive memory limit, after collapse, out-of-order frames already reported in SACK blocks are dropped from the top (DropReason::TcpOfoQueuePrune, OfoPruned).
    //# The data receiver MAY elect not to keep data which it has reported in a SACK
    //# option.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-8
    //= reason=After a prune the SACK state is reset as Linux's tcp_sack_reset: the reported blocks, the latest arrival's, any pending D-SACK and the report anchors in the dropped ranges go, and blocks are built only from the out-of-order runs still held.
    //# * Except for the newest segment, all SACK blocks MUST NOT report any old
    //# data which is no longer actually held by the receiver.
    pub(crate) fn prune_ofo(&mut self, incoming: Seq, limit: usize, pressure: bool) -> Pruned {
        let mut pruned = Pruned::default();
        let incoming = self.offset(incoming).unwrap_or(self.read);
        let mut goal = (limit >> 3) as isize;
        while let Some((&start, seg)) = self.ofo.last_key_value() {
            if incoming > start {
                break;
            }
            goal -= (seg.frame.truesize() + RX_ENTRY_TRUESIZE) as isize;
            let seg = self.ofo.remove(&start).unwrap();
            pruned.frames += 1;
            pruned.bytes += seg.frame.len();
            self.ofo_bytes -= seg.frame.len();
            self.release(seg.frame);
            let (&run, _) = self.runs.range(..=start).next_back().unwrap();
            if run == start {
                self.runs.remove(&run);
            } else {
                self.rooted = true;
                self.runs.insert(run, start);
            }
            drop(self.anchors.split_off(&start));
            if (self.ofo.is_empty() || goal <= 0) && {
                if self.rmem() <= limit && !pressure {
                    true
                } else {
                    goal = (limit >> 3) as isize;
                    false
                }
            } {
                break;
            }
        }
        if pruned.frames != 0 {
            self.reported = [None; 4];
            self.latest = None;
            self.dsack = None;
            self.pending_first = self.find_pending(self.read);
            if self.anchors.is_empty() {
                self.report_debt = 0;
            }
            self.shed();
        }
        pruned
    }
}

#[cfg(test)]
impl RxQueue {
    // Every held frame: its stream offset, length and truesize.
    pub(crate) fn held_frames(&self) -> alloc::vec::Vec<(u64, usize, usize)> {
        let mut at = self.read;
        let mut held = alloc::vec::Vec::new();
        for frame in self.inorder.iter() {
            held.push((at, frame.len(), frame.truesize()));
            at += frame.len() as u64;
        }
        for (&start, seg) in &self.ofo {
            held.push((start, seg.frame.len(), seg.frame.truesize()));
        }
        held
    }

    // Inspect the exact refusal predicates checked by `RxQueue::reset_start`:
    // `(readable, ofo_bytes, has_fin, has_deferred_syn, has_data)`.
    pub(crate) fn reset_start_predicates(&self) -> (usize, usize, bool, bool, bool) {
        (
            self.readable,
            self.ofo_bytes,
            self.fin_sequence.is_some(),
            self.deferred_syn.is_some(),
            self.has_data(),
        )
    }
}

#[cfg(debug_assertions)]
impl RxQueue {
    // Whether a held frame's bytes lie in `bytes`. Linear: debug builds
    // only.
    #[cfg(debug_assertions)]
    pub(crate) fn holds(&self, bytes: core::ops::Range<usize>) -> bool {
        let within = |frame: &RxFrame| bytes.contains(&(frame.as_ptr() as usize));
        self.inorder.iter().any(within)
            || self.ofo.values().any(|seg| within(&seg.frame))
            || matches!(&self.deferred_syn, Some((Some(frame), ..)) if within(frame))
    }

    // A full recount of every running total and structural invariant:
    // entries apart and in order, runs the maximal unions of the entries
    // beyond a gap, anchors on held bytes. Linear: debug builds only.
    pub(crate) fn debug_check(&self) {
        let (mut frames, mut entries) = (0, 0);
        let mut readable = 0;
        for frame in self.inorder.iter() {
            assert!(!frame.is_empty());
            frames += frame.truesize();
            entries += 1;
            readable += frame.len();
        }
        if let Some((Some(frame), ..)) = &self.deferred_syn {
            frames += frame.truesize();
            entries += 1;
        }
        assert_eq!(readable, self.readable);
        let edge = self.read + readable as u64;
        let mut runs = alloc::vec::Vec::<(u64, u64)>::new();
        let mut ofo_bytes = 0;
        for (&start, seg) in &self.ofo {
            assert!(!seg.frame.is_empty());
            frames += seg.frame.truesize();
            entries += 1;
            ofo_bytes += seg.frame.len();
            let end = start + seg.frame.len() as u64;
            match runs.last_mut() {
                Some(run) if run.1 == start => run.1 = end,
                Some(run) => {
                    assert!(run.1 < start);
                    runs.push((start, end));
                }
                None => {
                    assert!(start > edge);
                    runs.push((start, end));
                }
            }
        }
        assert_eq!(ofo_bytes, self.ofo_bytes);
        assert!(
            runs.iter()
                .copied()
                .eq(self.runs.iter().map(|(&s, &e)| (s, e)))
        );
        assert_eq!((frames, entries), (self.frames, self.entries));
        assert_eq!(self.rmem(), frames + entries * RX_ENTRY_TRUESIZE);
        let held = runs.last().map_or(edge, |run| run.1);
        for &anchor in &self.anchors {
            assert!(anchor >= self.read && anchor < held);
            assert!(anchor < edge || self.run_at(anchor).is_some());
        }
        assert!(
            self.rooted || (self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty())
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        allocation_tests::counting,
        buffer::receive_differential::{ReceiveQueue, Snapshot, assert_covered, heap_frame, run},
    };
    use alloc::vec::Vec;

    impl ReceiveQueue for RxQueue {
        type Undo = RxOutputUndo;
        fn create(start: Seq, _capacity: usize) -> Self {
            Self::new(start)
        }
        fn defer_syn(&mut self, frame: RxFrame, fin: bool, push: bool) {
            RxQueue::defer_syn(self, frame, fin, push).unwrap()
        }
        fn promote_syn(&mut self) -> Option<usize> {
            RxQueue::promote_syn(self)
        }
        // A frame without spare capacity goes in borrowed, copied for the
        // part kept, as the copying input path does.
        fn insert(
            &mut self,
            sequence: Seq,
            frame: RxFrame,
            fin: bool,
            push: bool,
            limit: Seq,
            accepted: &mut dyn FnMut(usize, usize),
        ) -> ReceiveOutcome {
            if frame.truesize() == frame.len() {
                RxQueue::insert(
                    self,
                    sequence,
                    RxPayload::Borrowed(&frame),
                    fin,
                    push,
                    limit,
                    accepted,
                )
            } else {
                RxQueue::insert(
                    self,
                    sequence,
                    RxPayload::Owned(frame),
                    fin,
                    push,
                    limit,
                    accepted,
                )
            }
        }
        fn record_duplicate(&mut self, sequence: Seq, len: usize) {
            RxQueue::record_duplicate(self, sequence, len)
        }
        fn read(&mut self, out: &mut [u8]) -> usize {
            RxQueue::read(self, out)
        }
        fn peek(&self, out: &mut [u8]) -> usize {
            RxQueue::peek(self, out)
        }
        fn sack_blocks(&self, max_blocks: usize) -> [Option<(u32, u32)>; 4] {
            RxQueue::sack_blocks(self, max_blocks)
        }
        fn output_undo(&self) -> RxOutputUndo {
            RxQueue::output_undo(self)
        }
        fn commit_sack(&mut self, first: (u32, u32)) {
            RxQueue::commit_sack(self, first)
        }
        fn commit_report(&mut self) {
            RxQueue::commit_report(self);
        }
        fn restore_output(&mut self, undo: RxOutputUndo) {
            RxQueue::restore_output(self, undo);
        }
        fn take_push(&mut self) -> bool {
            RxQueue::take_push(self)
        }
        fn clear(&mut self) {
            RxQueue::clear(self)
        }
        fn reset_start(&mut self, start: Seq) -> Result<(), ()> {
            RxQueue::reset_start(self, start)
        }
        fn clear_dsack(&mut self) {
            RxQueue::clear_dsack(self)
        }
        fn grow(&mut self, _capacity: usize) -> Result<(), ()> {
            Ok(())
        }
        fn snapshot(&self) -> Snapshot {
            Snapshot {
                next: self.next(),
                readable: self.readable(),
                eof: self.eof(),
                has_data: self.has_data(),
                out_of_order_end: self.out_of_order_end(),
                has_sack_blocks: self.has_sack_blocks(),
                dsack_pending: self.dsack_pending(),
                has_pending_report: self.has_pending_report(),
                read_base: self.read_base,
                occupied: self.occupied(),
                fin_sequence: self.fin_sequence,
                latest: self.latest,
                reported: self.reported,
                report_debt: self.report_debt,
                pending_first: self.pending_first,
                dsack: self.dsack,
                pushed: self.pushed,
                deferred_syn: self
                    .deferred_syn
                    .as_ref()
                    .map(|(_, len, fin, push)| (*len, *fin, *push)),
            }
        }
        fn byte_at(&self, seq: Seq) -> Option<u8> {
            let offset = self.offset(seq)?;
            let mut at = self.read;
            for frame in self.inorder.iter() {
                if offset < at + frame.len() as u64 {
                    return Some(frame[(offset - at) as usize]);
                }
                at += frame.len() as u64;
            }
            let (&start, seg) = self.ofo.range(..=offset).next_back()?;
            seg.frame.get((offset - start) as usize).copied()
        }
        fn pending(&self, seq: Seq) -> bool {
            RxQueue::pending(self, seq)
        }
        fn block_at(&self, seq: Seq) -> Option<(Seq, Seq)> {
            RxQueue::block_at(self, seq)
        }
        fn runs(&self) -> Vec<(Seq, Seq, bool)> {
            self.runs
                .iter()
                .map(|(&start, &end)| {
                    let push = self.ofo.range(start..end).any(|(_, seg)| seg.push);
                    (self.seq(start), self.seq(end), push)
                })
                .collect()
        }
        fn check(&self) {
            self.debug_check();
        }
    }

    #[test]
    fn rx_queue_matches_the_per_byte_reference() {
        let coverage = run::<RxQueue>(200, 120, 0x7f4a_7c15);
        assert_eq!(coverage.steps, 24_000);
        assert_covered(&coverage);
    }

    // Soak: run once per commit in a release build with debug assertions
    // (`--profile packetdrill`).
    #[test]
    #[ignore]
    fn rx_queue_matches_the_per_byte_reference_soak() {
        let coverage = run::<RxQueue>(2000, 120, 0x2545_f491);
        extern crate std;
        std::eprintln!("{coverage:?}");
    }

    // An RxQueue whose every mutation runs under the counting allocator:
    // `live` is the heap it holds (frames are reallocated inside the count),
    // which must stay within what it charges.
    struct Counted {
        queue: RxQueue,
        live: isize,
    }

    impl Counted {
        fn with<T>(&mut self, call: impl FnOnce(&mut RxQueue) -> T) -> T {
            let queue = &mut self.queue;
            counting(&mut self.live, || call(queue))
        }
        // `frame` reallocated inside the count.
        fn adopt(&mut self, frame: RxFrame) -> RxFrame {
            let spare = frame.truesize() - frame.len();
            counting(&mut self.live, || heap_frame(&frame, spare))
        }
    }

    impl ReceiveQueue for Counted {
        type Undo = RxOutputUndo;
        fn create(start: Seq, capacity: usize) -> Self {
            let mut live = 0;
            let queue = counting(&mut live, || {
                <RxQueue as ReceiveQueue>::create(start, capacity)
            });
            Self { queue, live }
        }
        fn defer_syn(&mut self, frame: RxFrame, fin: bool, push: bool) {
            let frame = self.adopt(frame);
            self.with(|q| q.defer_syn(frame, fin, push)).unwrap()
        }
        fn promote_syn(&mut self) -> Option<usize> {
            self.with(|q| q.promote_syn())
        }
        fn insert(
            &mut self,
            sequence: Seq,
            frame: RxFrame,
            fin: bool,
            push: bool,
            limit: Seq,
            accepted: &mut dyn FnMut(usize, usize),
        ) -> ReceiveOutcome {
            let frame = self.adopt(frame);
            // A frame the queue copies from is freed outside the count, and
            // the accepted runs are recorded into storage reserved outside it.
            let borrowed = frame.truesize() == frame.len();
            let mut kept = None;
            let mut runs = Vec::with_capacity(frame.len() + 1);
            let record = &mut |start, end| runs.push((start, end));
            let outcome = self.with(|q| {
                if borrowed {
                    let outcome = RxQueue::insert(
                        q,
                        sequence,
                        RxPayload::Borrowed(&frame),
                        fin,
                        push,
                        limit,
                        record,
                    );
                    kept = Some(frame);
                    outcome
                } else {
                    RxQueue::insert(
                        q,
                        sequence,
                        RxPayload::Owned(frame),
                        fin,
                        push,
                        limit,
                        record,
                    )
                }
            });
            for (start, end) in runs {
                accepted(start, end);
            }
            if let Some(frame) = kept {
                self.live -= frame.truesize() as isize;
            }
            outcome
        }
        fn record_duplicate(&mut self, sequence: Seq, len: usize) {
            self.with(|q| q.record_duplicate(sequence, len))
        }
        fn read(&mut self, out: &mut [u8]) -> usize {
            self.with(|q| q.read(out))
        }
        fn peek(&self, out: &mut [u8]) -> usize {
            self.queue.peek(out)
        }
        fn sack_blocks(&self, max_blocks: usize) -> [Option<(u32, u32)>; 4] {
            self.queue.sack_blocks(max_blocks)
        }
        fn output_undo(&self) -> RxOutputUndo {
            self.queue.output_undo()
        }
        fn commit_sack(&mut self, first: (u32, u32)) {
            self.with(|q| q.commit_sack(first))
        }
        fn commit_report(&mut self) {
            self.with(|q| q.commit_report());
        }
        fn restore_output(&mut self, undo: RxOutputUndo) {
            self.with(|q| q.restore_output(undo));
        }
        fn take_push(&mut self) -> bool {
            self.queue.take_push()
        }
        fn clear(&mut self) {
            self.with(|q| q.clear())
        }
        fn reset_start(&mut self, start: Seq) -> Result<(), ()> {
            self.queue.reset_start(start)
        }
        fn clear_dsack(&mut self) {
            self.queue.clear_dsack()
        }
        fn grow(&mut self, _capacity: usize) -> Result<(), ()> {
            Ok(())
        }
        fn snapshot(&self) -> Snapshot {
            ReceiveQueue::snapshot(&self.queue)
        }
        fn byte_at(&self, seq: Seq) -> Option<u8> {
            ReceiveQueue::byte_at(&self.queue, seq)
        }
        fn pending(&self, seq: Seq) -> bool {
            self.queue.pending(seq)
        }
        fn block_at(&self, seq: Seq) -> Option<(Seq, Seq)> {
            self.queue.block_at(seq)
        }
        fn runs(&self) -> Vec<(Seq, Seq, bool)> {
            ReceiveQueue::runs(&self.queue)
        }
        fn check(&self) {
            let queue = &self.queue;
            queue.debug_check();
            let live = usize::try_from(self.live).unwrap();
            // Frames are allocated at their truesize, the deque at its
            // capacity: the maps' share is what is left, within its bound.
            assert!(
                live >= queue.frames + queue.inorder.capacity() * size_of::<RxFrame>(),
                "{live}"
            );
            assert!(live <= queue.storage(), "{live} > {}", queue.storage());
        }
    }

    #[test]
    fn heap_held_stays_within_the_charged_storage() {
        let coverage = run::<Counted>(60, 120, 0x51ed_270b);
        assert_eq!(coverage.steps, 7_200);
    }

    // A hostile peer's 1-byte segments, one in every other position, in
    // order, in reverse and interleaved: the queue's heap stays within its
    // charge at every size, and drains to nothing.
    #[test]
    fn one_byte_out_of_order_segments_stay_within_the_charge() {
        let start = Seq(u32::MAX - 3000);
        let mut queue = Counted::create(start, 0);
        let limit = start.wrapping_add(1 << 20);
        let insert = |queue: &mut Counted, offset: u32| {
            let byte = [offset as u8];
            let outcome = queue.insert(
                start.wrapping_add(offset),
                heap_frame(&byte, 0),
                false,
                false,
                limit,
                &mut |_, _| {},
            );
            // The recount is linear: every 64th insertion.
            if offset % 128 < 2 {
                queue.check();
            }
            outcome.new_bytes
        };
        let mut held = 0;
        for i in 0..3000 {
            held += insert(&mut queue, 1 + 2 * i);
        }
        for i in (3000..6000).rev() {
            held += insert(&mut queue, 1 + 2 * i);
        }
        for i in (6000..9000).step_by(3) {
            for k in [2, 0, 1] {
                held += insert(&mut queue, 1 + 2 * (i + k));
            }
        }
        assert_eq!(held, 9000);
        assert_eq!(queue.queue.ofo.len(), 9000);
        assert_eq!(queue.queue.rmem(), 9000 * (1 + RX_ENTRY_TRUESIZE));
        // Filling the gaps promotes everything.
        for i in 0..=9000 {
            insert(&mut queue, 2 * i);
        }
        assert_eq!(queue.queue.readable(), 18_001);
        assert!(queue.queue.ofo.is_empty() && queue.queue.runs.is_empty());
        let mut out = alloc::vec![0; 18_001];
        assert_eq!(queue.read(&mut out), 18_001);
        queue.check();
        assert_eq!(
            (queue.queue.storage(), queue.queue.rmem(), queue.live),
            (0, 0, 0)
        );
    }

    // Out-of-order input roots all three maps; once promotion and reads
    // empty them, shed gives every root back, and the next out-of-order
    // arrival roots them again.
    #[test]
    fn emptied_maps_give_their_roots_back() {
        let start = Seq(5000);
        let limit = start.wrapping_add(65536);
        let mut queue = Counted::create(start, 0);
        assert!(!queue.queue.rooted);
        let insert = |queue: &mut Counted, offset: u32, len: usize| {
            queue.insert(
                start.wrapping_add(offset),
                heap_frame(&alloc::vec![offset as u8; len], 0),
                false,
                false,
                limit,
                &mut |_, _| {},
            )
        };
        for base in [0, 150] {
            assert!(insert(&mut queue, base + 100, 50).out_of_order);
            let held = &queue.queue;
            assert!(held.rooted);
            assert_eq!(
                (held.ofo.len(), held.runs.len(), held.anchors.len()),
                (1, 1, 1)
            );
            queue.check();
            // Filling the hole promotes the held run.
            insert(&mut queue, base, 100);
            assert!(queue.queue.ofo.is_empty() && queue.queue.runs.is_empty());
            queue.check();
            let mut out = [0; 150];
            assert_eq!(queue.read(&mut out), 150);
            queue.check();
            let held = &queue.queue;
            assert!(!held.rooted && held.anchors.is_empty());
            assert_eq!((held.storage_less_spare(), held.rmem()), (0, 0));
            // The spare deque is the heap left.
            queue.with(RxQueue::release_spare);
            assert_eq!((queue.queue.storage(), queue.live), (0, 0));
        }
    }

    // Each frame stays charged its whole truesize until its last byte is
    // read; an empty queue holds nothing.
    #[test]
    fn frames_are_released_when_read_to_their_end() {
        let start = Seq(1000);
        let limit = start.wrapping_add(65536);
        let mut queue = RxQueue::new(start);
        assert_eq!((queue.storage(), queue.rmem()), (0, 0));
        let frame = heap_frame(&[7; 100], 2204);
        let outcome = queue.insert(
            start,
            RxPayload::Owned(frame),
            false,
            true,
            limit,
            |_, _| {},
        );
        assert_eq!(outcome.new_bytes, 100);
        let deque = queue.inorder.capacity() * size_of::<RxFrame>();
        assert_eq!(queue.storage(), 2304 + deque);
        assert_eq!(queue.rmem(), 2304 + RX_ENTRY_TRUESIZE);
        // A borrowed payload is copied at its length.
        queue.insert(
            start.wrapping_add(100),
            RxPayload::Borrowed(&[8; 50]),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(queue.storage(), 2354 + deque);
        let mut out = [0; 99];
        assert_eq!(queue.read(&mut out), 99);
        assert_eq!(
            queue.storage(),
            2354 + deque,
            "a partly read frame keeps its charge"
        );
        assert_eq!(queue.read(&mut out[..1]), 1);
        assert_eq!(queue.storage(), 50 + deque);
        assert_eq!(queue.read(&mut out), 50);
        assert_eq!((queue.storage_less_spare(), queue.rmem()), (0, 0));
        queue.release_spare();
        assert_eq!((queue.storage(), queue.inorder.capacity()), (0, 0));
        assert!(queue.take_push());
    }

    #[test]
    fn drained_deque_respects_the_byte_reserve() {
        let slots = DEQUE_RESERVE / size_of::<RxFrame>();
        for (capacity, retained) in [(slots, slots), (slots + 1, 0)] {
            let mut queue = RxQueue::new(Seq(0));
            queue.inorder.rest.reserve_exact(capacity);
            let outcome = queue.append(RxPayload::Borrowed(b"ab"), 2, false, |_, _| {});
            assert_eq!(outcome.new_bytes, 2);

            let mut out = [0; 2];
            assert_eq!(
                queue.read_with_storage(&mut out[..1]),
                (1, 2 + capacity * size_of::<RxFrame>())
            );
            assert_eq!(queue.inorder.capacity(), capacity);
            assert_eq!(
                queue.read_with_storage(&mut out[1..]),
                (1, retained * size_of::<RxFrame>())
            );
            assert_eq!(&out, b"ab");
            assert_eq!(queue.inorder.capacity(), retained);
            assert_eq!(queue.storage(), retained * size_of::<RxFrame>());
        }
    }

    // Overlapping arrivals with different bytes: a frame covering held
    // entries replaces them with one entry (Linux tcp_data_queue_ofo's
    // merge_right), whose held bytes keep their first copy, as the per-byte
    // ring kept them; a frame inside one entry, or the parts of one that
    // overlap its neighbours, are dropped. A covering frame owned by the
    // queue is copied into a heap frame of the span.
    #[test]
    fn a_frame_covering_held_entries_replaces_them_keeping_their_bytes() {
        let start = Seq(0);
        let limit = Seq(1000);
        let mut queue = RxQueue::new(start);
        let insert = |queue: &mut RxQueue, at: u32, payload: RxPayload<'_>| {
            queue
                .insert(Seq(at), payload, false, false, limit, |_, _| {})
                .new_bytes
        };
        assert_eq!(insert(&mut queue, 10, RxPayload::Borrowed(b"ab")), 2);
        assert_eq!(insert(&mut queue, 13, RxPayload::Borrowed(b"c")), 1);
        let owned = heap_frame(b"XXXXXXX", 2297);
        assert_eq!(insert(&mut queue, 8, RxPayload::Owned(owned)), 4);
        assert_eq!(queue.ofo.len(), 1);
        assert_eq!(&queue.ofo[&8].frame[..], b"XXabXcX");
        assert_eq!(queue.ofo[&8].frame.truesize(), 7);
        // Inside one entry: dropped.
        assert_eq!(insert(&mut queue, 10, RxPayload::Borrowed(b"Z")), 0);
        // Overlapping its neighbours: trimmed to the new bytes.
        assert_eq!(insert(&mut queue, 13, RxPayload::Borrowed(b"QQQQ")), 2);
        assert_eq!(insert(&mut queue, 5, RxPayload::Borrowed(b"PPPP")), 3);
        let stream: Vec<u8> = queue
            .ofo
            .values()
            .flat_map(|seg| seg.frame.to_vec())
            .collect();
        assert_eq!(stream, b"PPPXXabXcXQQ");
        assert_eq!(queue.runs.iter().collect::<Vec<_>>(), [(&5, &17)]);
        queue.debug_check();
    }

    #[test]
    fn single_pass_read_handles_multi_frame_partial_zero_and_oversized_out() {
        let start = Seq(100);
        let limit = Seq(1000);
        let mut queue = RxQueue::new(start);

        // Zero-length frame insert does not enqueue data or corrupt reads.
        let zero = queue.insert(
            start,
            RxPayload::Borrowed(b""),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(zero.new_bytes, 0);
        let mut out = [0u8; 32];
        assert_eq!(queue.read(&mut out), 0);

        // Multiple frames: borrowed, owned heap, borrowed.
        queue.insert(
            start,
            RxPayload::Borrowed(b"abcd"),
            false,
            false,
            limit,
            |_, _| {},
        );
        queue.insert(
            start.wrapping_add(4),
            RxPayload::Owned(heap_frame(b"EFGHIJ", 64)),
            false,
            true,
            limit,
            |_, _| {},
        );
        queue.insert(
            start.wrapping_add(10),
            RxPayload::Borrowed(b"klm"),
            false,
            false,
            limit,
            |_, _| {},
        );
        // Zero-length inserts (borrowed and owned) leave queued frames untouched.
        queue.insert(
            start.wrapping_add(13),
            RxPayload::Borrowed(b""),
            false,
            false,
            limit,
            |_, _| {},
        );
        queue.insert(
            start.wrapping_add(13),
            RxPayload::Owned(heap_frame(b"", 0)),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(queue.readable(), 13);

        // Zero-length output slice is a no-op.
        assert_eq!(queue.read(&mut []), 0);
        assert_eq!(queue.readable(), 13);

        // Partial read of first frame.
        let mut peek = [0u8; 32];
        assert_eq!(queue.peek(&mut peek[..2]), 2);
        assert_eq!(queue.read(&mut out[..2]), 2);
        assert_eq!(&out[..2], b"ab");
        assert_eq!(&peek[..2], &out[..2]);
        assert_eq!(queue.readable(), 11);
        queue.debug_check();

        // Multi-frame read spanning remainder of frame 1 + partial frame 2.
        assert_eq!(queue.peek(&mut peek[..5]), 5);
        assert_eq!(queue.read(&mut out[..5]), 5);
        assert_eq!(&out[..5], b"cdEFG");
        assert_eq!(&peek[..5], &out[..5]);
        assert_eq!(queue.readable(), 6);
        queue.debug_check();

        // Oversized output slice (out.len() > readable) drains remaining frames cleanly.
        assert_eq!(queue.peek(&mut peek), 6);
        assert_eq!(queue.read(&mut out), 6);
        assert_eq!(&out[..6], b"HIJklm");
        assert_eq!(&peek[..6], &out[..6]);
        assert_eq!(queue.readable(), 0);
        assert_eq!((queue.storage_less_spare(), queue.rmem()), (0, 0));
        queue.debug_check();
    }

    #[test]
    fn lend_state_machine_transitions_and_clear_in_held_and_returned() {
        let start = Seq(10);
        let limit = Seq(1000);
        let mut queue = RxQueue::new(start);

        // None -> end_lend returns None.
        assert!(queue.end_lend().is_none());

        // Available -> end_lend returns the untaken frame.
        let frame = heap_frame(b"unused-payload", 128);
        let truesize = frame.truesize();
        let ptr = frame.as_ptr();
        queue.lend(frame);
        assert_eq!(queue.incoming_truesize(4), truesize);
        let back = queue.end_lend().expect("available frame returned");
        assert_eq!(back.as_ptr(), ptr);
        assert_eq!(&back[..], b"unused-payload");

        // Available -> Held -> Returned (via read) -> end_lend returns the frame.
        let frame = heap_frame(b"HDRhelloTRL", 160);
        let truesize = frame.truesize();
        let payload_slice = unsafe { core::slice::from_raw_parts(frame.as_ptr().add(3), 5) };
        let orig_ptr = frame.as_ptr();
        queue.lend(frame);
        let out = queue.insert(
            start,
            RxPayload::Borrowed(payload_slice),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(out.new_bytes, 5);
        assert_eq!(out.truesize, truesize);
        assert!(matches!(queue.lend, Lend::Held(_)));
        // Draining the held frame while lend is active moves it to Returned.
        let mut buf = [0u8; 8];
        assert_eq!(queue.read(&mut buf), 5);
        assert_eq!(&buf[..5], b"hello");
        assert!(matches!(queue.lend, Lend::Returned(_)));
        let returned = queue.end_lend().expect("returned frame handed back");
        assert_eq!(returned.as_ptr(), unsafe { orig_ptr.add(3) });
        assert_eq!(&returned[..], b"hello");

        // Available -> Held -> end_lend while still held returns None.
        let frame = heap_frame(b"XXworldYY", 144);
        let payload_slice = unsafe { core::slice::from_raw_parts(frame.as_ptr().add(2), 5) };
        queue.lend(frame);
        let out = queue.insert(
            queue.next(),
            RxPayload::Borrowed(payload_slice),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(out.new_bytes, 5);
        assert!(matches!(queue.lend, Lend::Held(_)));
        assert!(queue.end_lend().is_none());
        assert_eq!(queue.read(&mut buf), 5);
        assert_eq!(&buf[..5], b"world");

        // clear() in Held state moves frame into Returned and end_lend returns it.
        let frame = heap_frame(b"AAclearBB", 176);
        let payload_slice = unsafe { core::slice::from_raw_parts(frame.as_ptr().add(2), 5) };
        let expected_ptr = unsafe { frame.as_ptr().add(2) };
        queue.lend(frame);
        let out = queue.insert(
            queue.next(),
            RxPayload::Borrowed(payload_slice),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(out.new_bytes, 5);
        assert!(matches!(queue.lend, Lend::Held(_)));
        queue.clear();
        assert!(matches!(queue.lend, Lend::Returned(_)));
        let returned = queue.end_lend().expect("clear in Held returns frame");
        assert_eq!(returned.as_ptr(), expected_ptr);
        assert_eq!(&returned[..], b"clear");

        // clear() in Returned state keeps Returned and end_lend still returns it.
        let frame = heap_frame(b"CCagainDD", 192);
        let payload_slice = unsafe { core::slice::from_raw_parts(frame.as_ptr().add(2), 5) };
        let expected_ptr = unsafe { frame.as_ptr().add(2) };
        queue.lend(frame);
        queue.insert(
            queue.next(),
            RxPayload::Borrowed(payload_slice),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(queue.read(&mut buf), 5);
        assert!(matches!(queue.lend, Lend::Returned(_)));
        queue.clear();
        assert!(matches!(queue.lend, Lend::Returned(_)));
        let returned = queue.end_lend().expect("clear in Returned keeps frame");
        assert_eq!(returned.as_ptr(), expected_ptr);
        assert_eq!(&returned[..], b"again");
    }

    #[test]
    fn frame_of_retain_slice_failure_leaves_lent_frame_unchanged() {
        let mut queue = RxQueue::new(Seq(0));
        let frame = heap_frame(b"HDR:payload:TRL", 200);
        let truesize = frame.truesize();
        let orig_ptr = frame.as_ptr();
        let orig_len = frame.len();
        let interior = unsafe { core::slice::from_raw_parts(orig_ptr.add(4), 7) };
        queue.lend(frame);

        // External bytes fail retain_slice -> heap copy returned, lent frame stays Available & unchanged.
        let external = b"external-bytes";
        let copied = queue.frame_of(external).unwrap();
        assert_eq!(&copied[..], external);
        assert_ne!(copied.as_ptr(), orig_ptr);
        assert_eq!(queue.incoming_truesize(1), truesize);
        match &queue.lend {
            Lend::Available(f) => {
                assert_eq!(f.as_ptr(), orig_ptr);
                assert_eq!(f.len(), orig_len);
                assert_eq!(&f[..], b"HDR:payload:TRL");
            }
            _ => panic!("expected lend to remain Available"),
        }

        // Empty slice takes nothing from the lend either.
        let empty = queue.frame_of(&[]).unwrap();
        assert!(empty.is_empty());
        assert!(matches!(queue.lend, Lend::Available(_)));

        // A valid interior slice subsequently takes the lent frame intact.
        let taken = queue.frame_of(interior).unwrap();
        assert_eq!(taken.as_ptr(), unsafe { orig_ptr.add(4) });
        assert_eq!(&taken[..], b"payload");
        assert_eq!(taken.truesize(), truesize);
        assert!(matches!(queue.lend, Lend::Held(_)));
        queue.discard(taken);
        let back = queue.end_lend().expect("discarded lent frame returned");
        assert_eq!(&back[..], b"payload");
    }

    #[test]
    fn read_three_branches_cover_partial_front_followed_by_full_drain() {
        let start = Seq(500);
        let limit = Seq(2000);
        let mut queue = RxQueue::new(start);
        let mut out = [0u8; 32];

        // Branch A: single frame full drain (inorder.len() == 1 && count == readable).
        queue.insert(
            start,
            RxPayload::Borrowed(b"solo!"),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(queue.inorder.len(), 1);
        assert_eq!(queue.read(&mut out), 5);
        assert_eq!(&out[..5], b"solo!");
        assert_eq!(queue.readable(), 0);
        assert_eq!(queue.rmem(), 0);
        queue.debug_check();

        // Branch C (partial read of single frame) followed by Branch A (full drain of remainder).
        let seq = queue.next();
        queue.insert(
            seq,
            RxPayload::Borrowed(b"abcdef"),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(queue.read(&mut out[..2]), 2);
        assert_eq!(&out[..2], b"ab");
        assert_eq!(queue.readable(), 4);
        assert_eq!(queue.inorder.len(), 1);
        assert_eq!(queue.read(&mut out[..4]), 4);
        assert_eq!(&out[..4], b"cdef");
        assert_eq!(queue.readable(), 0);
        assert_eq!(queue.rmem(), 0);
        queue.debug_check();

        // Branch C (partial read of front frame in multi-frame queue) followed by
        // Branch B (full drain of remaining partial front + subsequent frames).
        let seq = queue.next();
        queue.insert(
            seq,
            RxPayload::Borrowed(b"012345"),
            false,
            false,
            limit,
            |_, _| {},
        );
        let seq = queue.next();
        queue.insert(
            seq,
            RxPayload::Owned(heap_frame(b"ABCDEF", 64)),
            false,
            true,
            limit,
            |_, _| {},
        );
        let seq = queue.next();
        queue.insert(
            seq,
            RxPayload::Borrowed(b"xyz"),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(queue.inorder.len(), 3);
        assert_eq!(queue.readable(), 15);

        // Partial read leaves 3 bytes in front frame (Branch C).
        assert_eq!(queue.read(&mut out[..3]), 3);
        assert_eq!(&out[..3], b"012");
        assert_eq!(queue.readable(), 12);
        assert_eq!(queue.inorder.len(), 3);
        queue.debug_check();

        // Oversized read drains remaining 12 bytes across 3 frames (Branch B).
        assert_eq!(queue.read(&mut out), 12);
        assert_eq!(&out[..12], b"345ABCDEFxyz");
        assert_eq!(queue.readable(), 0);
        assert_eq!((queue.storage_less_spare(), queue.rmem()), (0, 0));
        queue.debug_check();
    }

    #[test]
    fn append_backed_allocation_refusal_keeps_backing_and_retry_succeeds() {
        use crate::allocation_tests::fail_after;

        let mut queue = RxQueue::new(Seq(100));
        let frame = heap_frame(b"HDR:payload:TRL", 256);
        let truesize = frame.truesize();
        let orig_ptr = frame.as_ptr();
        let orig_len = frame.len();
        let payload = unsafe { core::slice::from_raw_parts(orig_ptr.add(4), 7) };
        let mut backing = Some(frame);

        // Empty slice or out-of-frame slice returns None without modifying backing.
        assert!(queue.append_backed(&mut backing, &[], false).is_none());
        assert!(
            queue
                .append_backed(&mut backing, b"outside", false)
                .is_none()
        );
        assert_eq!(backing.as_ref().unwrap().as_ptr(), orig_ptr);
        assert_eq!(backing.as_ref().unwrap().len(), orig_len);
        assert_eq!(queue.readable(), 0);

        // Fresh queue has inorder.capacity() == 0, so try_reserve(1) allocates.
        // Refusing that allocation returns refused=true and keeps ownership in `backing`.
        assert_eq!(queue.inorder.capacity(), 0);
        let refused = fail_after(0, || queue.append_backed(&mut backing, payload, true))
            .expect("valid slice returns Some outcome");
        assert!(refused.refused);
        assert_eq!(refused.new_bytes, 0);
        assert!(!refused.advanced);
        assert_eq!(queue.readable(), 0);
        assert!(!queue.take_push());
        assert_eq!(queue.rmem(), 0);
        let retained = backing
            .as_ref()
            .expect("backing retained by caller on refusal");
        assert_eq!(&retained[..], b"payload");
        queue.debug_check();

        // Retry with the same bytes succeeds and transfers ownership into the queue.
        let retry_slice = unsafe { core::slice::from_raw_parts(retained.as_ptr(), retained.len()) };
        let accepted = queue
            .append_backed(&mut backing, retry_slice, true)
            .expect("retry returns Some outcome");
        assert!(!accepted.refused);
        assert!(accepted.advanced);
        assert_eq!(accepted.new_bytes, 7);
        assert_eq!(accepted.truesize, truesize);
        assert!(backing.is_none());
        assert_eq!(queue.readable(), 7);
        assert!(queue.take_push());
        let mut out = [0u8; 16];
        assert_eq!(queue.read(&mut out), 7);
        assert_eq!(&out[..7], b"payload");
        queue.debug_check();
    }

    #[test]
    fn storage_unrooted_and_insert_segment_equivalence() {
        let start = Seq(1_000);
        let limit = Seq(10_000);
        let mut fast = RxQueue::new(start);
        let mut slow = RxQueue::new(start);

        let check_unrooted_storage = |q: &RxQueue| {
            assert!(!q.rooted);
            let expected = q.frames + q.inorder.capacity() * size_of::<RxFrame>();
            assert_eq!(q.storage(), expected);
        };
        check_unrooted_storage(&fast);
        check_unrooted_storage(&slow);

        // Equivalent in-order non-FIN segments with varying payloads, push flags, and reads.
        let segments: &[(&[u8], bool, bool)] = &[
            (b"alpha", false, false),
            (b"BETA-owned", true, true),
            (b"gamma", false, false),
            (b"DELTA", true, false),
            (b"epsilon-owned", false, true),
        ];
        for &(bytes, push, owned) in segments {
            assert!(fast.can_append() && slow.can_append());
            let seq = fast.next();
            assert_eq!(seq, slow.next());
            let mut fast_acc = Vec::new();
            let mut slow_acc = Vec::new();
            let p_fast = if owned {
                RxPayload::Owned(heap_frame(bytes, 128))
            } else {
                RxPayload::Borrowed(bytes)
            };
            let p_slow = if owned {
                RxPayload::Owned(heap_frame(bytes, 128))
            } else {
                RxPayload::Borrowed(bytes)
            };
            let o_fast = fast.insert_segment::<true>(seq, p_fast, false, push, limit, |a, b| {
                fast_acc.push((a, b));
            });
            let o_slow = slow.insert_segment::<false>(seq, p_slow, false, push, limit, |a, b| {
                slow_acc.push((a, b));
            });
            assert_eq!(o_fast.new_bytes, o_slow.new_bytes);
            assert_eq!(o_fast.truesize, o_slow.truesize);
            assert_eq!(o_fast.advanced, o_slow.advanced);
            assert_eq!(o_fast.out_of_order, o_slow.out_of_order);
            assert_eq!(o_fast.fin, o_slow.fin);
            assert_eq!(o_fast.refused, o_slow.refused);
            assert_eq!(o_fast.sack_overflow, o_slow.sack_overflow);
            assert_eq!(fast_acc, slow_acc);
            assert_eq!(fast.readable(), slow.readable());
            assert_eq!(fast.next(), slow.next());
            assert_eq!(fast.rmem(), slow.rmem());
            assert_eq!(fast.storage(), slow.storage());
            assert_eq!(fast.take_push(), slow.take_push());
            check_unrooted_storage(&fast);
            check_unrooted_storage(&slow);
            fast.debug_check();
            slow.debug_check();

            // Interleave partial read after every second segment.
            if push {
                let mut f_buf = [0u8; 4];
                let mut s_buf = [0u8; 4];
                let fn_read = fast.read(&mut f_buf);
                let sn_read = slow.read(&mut s_buf);
                assert_eq!(fn_read, sn_read);
                assert_eq!(&f_buf[..fn_read], &s_buf[..sn_read]);
                check_unrooted_storage(&fast);
                check_unrooted_storage(&slow);
            }
        }

        // Drain both queues and verify byte-exact equality.
        let mut f_out = [0u8; 64];
        let mut s_out = [0u8; 64];
        let f_n = fast.read(&mut f_out);
        let s_n = slow.read(&mut s_out);
        assert_eq!(f_n, s_n);
        assert_eq!(&f_out[..f_n], &s_out[..s_n]);
        check_unrooted_storage(&fast);
        check_unrooted_storage(&slow);

        // Verify rooted -> unrooted transition (after OOO gap fill + report commit) restores unrooted storage().
        let next = fast.next();
        fast.insert(
            next.wrapping_add(4),
            RxPayload::Borrowed(b"tail"),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert!(fast.rooted);
        assert!(!fast.can_append());
        fast.insert(
            next,
            RxPayload::Borrowed(b"head"),
            false,
            false,
            limit,
            |_, _| {},
        );
        assert_eq!(fast.read(&mut f_out), 8);
        assert_eq!(&f_out[..8], b"headtail");
        assert!(!fast.rooted);
        assert!(fast.can_append());
        assert!(!fast.commit_report());
        check_unrooted_storage(&fast);
        fast.debug_check();
    }
}

#[cfg(test)]
#[path = "rx_queue_tests.rs"]
mod ring_tests;
