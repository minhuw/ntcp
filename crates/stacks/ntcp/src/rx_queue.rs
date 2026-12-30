use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use core::mem::size_of;
use ntcp_buffer::RxFrame;

use crate::seq::Seq;

#[derive(Debug, Default)]
pub(crate) struct ReceiveOutcome {
    pub new_bytes: usize,
    pub sack_overflow: bool,
    pub advanced: bool,
    pub fin: bool,
    pub out_of_order: bool,
    pub refused: bool,
    pub truesize: usize,
}

impl ReceiveOutcome {
    fn refused() -> Self { Self { refused: true, ..Default::default() } }
}

pub(crate) enum RxPayload<'a> {
    Borrowed(&'a [u8]),
    Copied(&'a [u8]),
    #[cfg(test)]
    Owned(RxFrame),
}

impl RxPayload<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) | Self::Copied(bytes) => bytes,
            #[cfg(test)]
            Self::Owned(frame) => frame,
        }
    }
    fn len(&self) -> usize { self.bytes().len() }
    #[cfg(test)]
    fn into_frame(self, from: usize, to: usize) -> Result<RxFrame, ()> {
        match self {
            Self::Borrowed(bytes) | Self::Copied(bytes) => heap_copy(&bytes[from..to]),
            Self::Owned(mut frame) => { frame.truncate(to); frame.advance(from); Ok(frame) }
        }
    }
}

pub(crate) fn heap_copy(bytes: &[u8]) -> Result<RxFrame, ()> {
    let mut copy = alloc::vec::Vec::new();
    copy.try_reserve_exact(bytes.len()).map_err(|_| ())?;
    copy.extend_from_slice(bytes);
    Ok(RxFrame::from_vec(copy))
}

struct OfoSeg { frame: RxFrame, push: bool }

const fn node_bytes(pair: usize) -> usize { 16 + 11 * pair + 12 * size_of::<usize>() }
const fn map_bytes(len: usize, pair: usize) -> usize { if len == 0 { 0 } else { node_bytes(pair) * (1 + len / 5) } }

const OFO_PAIR: usize = size_of::<u64>() + size_of::<OfoSeg>();
const RUN_PAIR: usize = 2 * size_of::<u64>();
const ANCHOR_PAIR: usize = size_of::<u64>();

/// Set in `anchors` for a note that `settle_reports` has not seen yet: the set keeps those behind all others.
const UNSETTLED: u64 = 1 << 63;

const _: () = {
    assert!(4 * size_of::<RxFrame>() + node_bytes(ANCHOR_PAIR) <= RxQueue::OFO_ROOT_OVERHEAD);
};

pub(crate) const RX_ENTRY_TRUESIZE: usize =
    (size_of::<RxFrame>() + node_bytes(OFO_PAIR).div_ceil(5)).next_multiple_of(64);
pub(crate) const DEQUE_RESERVE: usize = 4096;

#[derive(Clone, Copy)]
pub(crate) struct RxOutputUndo {
    reported: [Option<Seq>; 4],
    dsack: Option<(Seq, Seq)>,
    report_debt: usize,
    pending_first: Option<Seq>,
    anchor: Option<u64>,
}

type DeferredSyn = (Option<RxFrame>, usize, bool, bool);

#[derive(Default)]
enum Lend {
    #[default]
    None,
    Available(RxFrame),
    Held(core::ops::Range<usize>),
    Returned(RxFrame),
}

#[derive(Default)]
struct FrameQueue { first: Option<RxFrame>, rest: VecDeque<RxFrame> }

impl FrameQueue {
    fn len(&self) -> usize { usize::from(self.first.is_some()) + self.rest.len() }
    fn is_empty(&self) -> bool { self.first.is_none() && self.rest.is_empty() }
    fn capacity(&self) -> usize { self.rest.capacity() }
    fn try_reserve(&mut self, count: usize) -> Result<(), alloc::collections::TryReserveError> { self.rest.try_reserve(count) }
    fn push_back(&mut self, frame: RxFrame) { self.rest.push_back(frame); }
    fn pop_front(&mut self) -> Option<RxFrame> { self.first.take().or_else(|| self.rest.pop_front()) }
    fn pop_back(&mut self) -> Option<RxFrame> { self.rest.pop_back().or_else(|| self.first.take()) }
    fn front_mut(&mut self) -> Option<&mut RxFrame> { self.first.as_mut().or_else(|| self.rest.front_mut()) }
    fn iter(&self) -> impl DoubleEndedIterator<Item = &RxFrame> { self.first.iter().chain(self.rest.iter()) }
    fn into_iter(self) -> impl Iterator<Item = RxFrame> { self.first.into_iter().chain(self.rest) }
}

// Hot in-order fields contiguous; OOO maps and SACK history cold.
#[repr(C)]
pub(crate) struct RxQueue {
    deferred_syn: Option<DeferredSyn>,
    runs: BTreeMap<u64, u64>,
    read: u64,
    readable: usize,
    frames: usize,
    entries: usize,
    report_debt: usize,
    latest: Option<Seq>,
    fin_sequence: Option<Seq>,
    dsack: Option<(Seq, Seq)>,
    read_base: Seq,
    rooted: bool,
    pushed: bool,
    eof: bool,
    // How many of `anchors` lie below the edge, where the number of the next ACK answers them.
    answered: u32,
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
    pub(crate) const OFO_ROOT_OVERHEAD: usize =
        node_bytes(OFO_PAIR) + node_bytes(RUN_PAIR) + node_bytes(ANCHOR_PAIR);

    pub(crate) fn new(start: Seq) -> Self {
        Self {
            inorder: FrameQueue::default(), ofo: BTreeMap::new(), runs: BTreeMap::new(),
            anchors: BTreeSet::new(), rooted: false, read_base: start, read: 0, readable: 0,
            ofo_bytes: 0, pushed: false, deferred_syn: None, fin_sequence: None, eof: false,
            latest: None, reported: [None; 4], report_debt: 0, pending_first: None, answered: 0, dsack: None,
            frames: 0, entries: 0, lend: Lend::None,
        }
    }

    pub(crate) fn spare(&self) -> bool { self.inorder.is_empty() && self.inorder.capacity() != 0 && self.deferred_syn.is_none() }
    pub(crate) fn release_spare(&mut self) { debug_assert!(self.inorder.is_empty()); self.inorder = FrameQueue::default(); }

    #[cfg(test)]
    pub(crate) fn storage_less_spare(&self) -> usize {
        if !self.spare() { return self.storage(); }
        let deque = self.inorder.capacity() * size_of::<RxFrame>();
        assert!(deque <= DEQUE_RESERVE, "{deque}");
        self.storage() - deque
    }

    pub(crate) fn lend(&mut self, frame: RxFrame) { debug_assert!(matches!(self.lend, Lend::None)); self.lend = Lend::Available(frame); }
    pub(crate) fn end_lend(&mut self) -> Option<RxFrame> {
        match core::mem::take(&mut self.lend) { Lend::Available(f) | Lend::Returned(f) => Some(f), Lend::None | Lend::Held(_) => None }
    }

    fn payload_frame(&mut self, payload: RxPayload<'_>, from: usize, to: usize) -> Result<RxFrame, ()> {
        match payload {
            RxPayload::Borrowed(bytes) => self.frame_of(&bytes[from..to]),
            RxPayload::Copied(bytes) => heap_copy(&bytes[from..to]),
            #[cfg(test)]
            owned => owned.into_frame(from, to),
        }
    }

    pub(crate) fn frame_of(&mut self, bytes: &[u8]) -> Result<RxFrame, ()> {
        if let Lend::Available(frame) = &mut self.lend {
            let base = frame.as_ptr() as usize;
            let end = base + frame.len();
            if !bytes.is_empty() && frame.retain_slice(bytes) {
                let Lend::Available(frame) = core::mem::replace(&mut self.lend, Lend::Held(base..end)) else { unreachable!() };
                return Ok(frame);
            }
        }
        heap_copy(bytes)
    }

    fn discard(&mut self, frame: RxFrame) {
        if let Lend::Held(bytes) = &self.lend && bytes.contains(&(frame.as_ptr() as usize)) {
            self.lend = Lend::Returned(frame);
        }
    }

    pub(crate) fn has_held_frames(&self) -> bool { self.entries != 0 }

    pub(crate) fn inorder_len(&self) -> usize { self.inorder.len() }

    pub(crate) fn inorder_frame(&self, idx: usize) -> Option<&RxFrame> {
        match &self.inorder.first {
            Some(first) if idx == 0 => Some(first),
            Some(_) => self.inorder.rest.get(idx - 1),
            None => self.inorder.rest.get(idx),
        }
    }

    pub(crate) fn rmem(&self) -> usize { self.frames + self.entries * RX_ENTRY_TRUESIZE }

    pub(crate) fn storage(&self) -> usize {
        let inorder = self.frames + self.inorder.capacity() * size_of::<RxFrame>();
        if !self.rooted {
            debug_assert!(self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty());
            return inorder;
        }
        inorder + map_bytes(self.ofo.len(), OFO_PAIR) + map_bytes(self.runs.len(), RUN_PAIR) + map_bytes(self.anchors.len(), ANCHOR_PAIR)
    }

    #[inline(always)]
    pub(crate) fn is_rooted(&self) -> bool { self.rooted }

    #[inline(always)]
    pub(crate) fn inorder_cap(&self) -> usize { self.inorder.rest.capacity() }

    #[inline(always)]
    pub(crate) fn inorder_has_spare(&self, extra_frames: usize) -> bool {
        self.inorder.rest.len() + extra_frames <= self.inorder.rest.capacity()
    }

    /// Container memory that pushing `extra_frames` in-order frames (plus any OOO
    /// frames they may promote, and an anchor entry when OOO holes exist) can
    /// allocate. If the ring of frames grows, that is all of the new one: the old
    /// one goes, and `storage()` has it no longer, only when the frames have moved.
    #[inline]
    pub(crate) fn inorder_insert_overhead_bytes(&self, extra_frames: usize) -> usize {
        if !self.rooted {
            debug_assert!(self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty());
            let cap = self.inorder.rest.capacity();
            if self.inorder.rest.len() + extra_frames <= cap {
                return 0;
            }
            if cap == 0 && extra_frames <= 4 {
                return 4 * size_of::<RxFrame>();
            }
        }
        self.inorder_insert_overhead_slow(extra_frames)
    }

    #[cold]
    #[inline(never)]
    fn inorder_insert_overhead_slow(&self, extra_frames: usize) -> usize {
        let len = self.inorder.rest.len();
        let cap = self.inorder.rest.capacity();
        let needed = len + extra_frames + self.ofo.len();
        let new_ring = if needed <= cap {
            0
        } else {
            // `VecDeque` at least doubles the ring. Round up a larger request for a run of frames.
            (cap * 2).max(needed.next_power_of_two()).max(4) * size_of::<RxFrame>()
        };
        let anchor_growth = if self.runs.is_empty() {
            0
        } else {
            map_bytes(self.anchors.len() + 1, ANCHOR_PAIR)
                - map_bytes(self.anchors.len(), ANCHOR_PAIR)
        };
        new_ring + anchor_growth
    }

    /// Additional container overhead (`storage()` increase excluding frame bytes)
    /// that inserting one new out-of-order segment can incur across `ofo`, `runs`,
    /// and `anchors` — covering both `0 -> 1` map rooting and `5k - 1 -> 5k`
    /// BTreeMap node split steps.
    #[inline]
    pub(crate) fn ofo_insert_overhead_bytes(&self) -> usize {
        if !self.rooted {
            debug_assert!(self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty());
            return Self::OFO_ROOT_OVERHEAD;
        }
        self.ofo_insert_overhead_slow()
    }

    #[cold]
    #[inline(never)]
    fn ofo_insert_overhead_slow(&self) -> usize {
        let step = |len: usize, pair: usize| map_bytes(len + 1, pair) - map_bytes(len, pair);
        step(self.ofo.len(), OFO_PAIR)
            + step(self.runs.len(), RUN_PAIR)
            + step(self.anchors.len(), ANCHOR_PAIR)
    }

    fn hold(&mut self, frame: &RxFrame) { self.frames += frame.truesize(); self.entries += 1; }
    fn release(&mut self, frame: RxFrame) { self.frames -= frame.truesize(); self.entries -= 1; self.discard(frame); }

    fn shed(&mut self) {
        if !self.rooted {
            debug_assert!(self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty());
            return;
        }
        self.rooted = !self.ofo.is_empty() || !self.runs.is_empty() || !self.anchors.is_empty();
        if self.ofo.is_empty() { self.ofo = BTreeMap::new(); }
        if self.runs.is_empty() { self.runs = BTreeMap::new(); }
        if self.anchors.is_empty() { self.anchors = BTreeSet::new(); }
    }

    fn seq(&self, offset: u64) -> Seq { self.read_base.wrapping_add((offset - self.read) as u32) }
    fn offset(&self, seq: Seq) -> Option<u64> {
        let d = seq.distance_from(self.read_base);
        (d < 1 << 31).then(|| self.read + u64::from(d))
    }
    fn run_at(&self, offset: u64) -> Option<(u64, u64)> {
        self.runs.range(..=offset).next_back().filter(|&(_, &end)| end > offset).map(|(&s, &e)| (s, e))
    }
    #[cfg(feature = "arrival-log")]
    pub(crate) fn early_octets(&self, seq: Seq) -> u32 {
        let Some(at) = self.offset(seq) else { return 0 };
        self.run_at(at).map_or(0, |(_, end)| (end - at) as u32)
    }
    fn run_from(&self, offset: u64) -> Option<(u64, u64)> {
        self.run_at(offset).or_else(|| self.runs.range(offset..).next().map(|(&s, &e)| (s, e)))
    }

    pub(crate) fn defer_syn(&mut self, frame: RxFrame, fin: bool, push: bool) -> Result<(), ()> {
        assert!(!self.has_data() && self.fin_sequence.is_none() && self.deferred_syn.is_none());
        let len = frame.len();
        if len != 0 && self.inorder.try_reserve(1).is_err() { self.discard(frame); return Err(()); }
        let frame = (len != 0).then_some(frame);
        if let Some(frame) = &frame { self.hold(frame); }
        self.deferred_syn = Some((frame, len, fin, push));
        Ok(())
    }

    pub(crate) fn promote_syn(&mut self) -> Option<usize> {
        let (frame, count, fin, push) = self.deferred_syn.take()?;
        if let Some(frame) = frame { self.inorder.push_back(frame); }
        self.readable = count;
        self.pushed = push && count != 0;
        if fin { self.fin_sequence = Some(self.next()); self.eof = true; }
        Some(count)
    }

    pub(crate) fn clear(&mut self) {
        if matches!(self.lend, Lend::Held(_)) {
            let inorder = core::mem::take(&mut self.inorder);
            let ofo = core::mem::take(&mut self.ofo);
            let syn = self.deferred_syn.take().and_then(|s| s.0);
            for frame in inorder.into_iter().chain(ofo.into_values().map(|s| s.frame)).chain(syn) {
                self.discard(frame);
            }
        }
        let lend = core::mem::take(&mut self.lend);
        *self = Self::new(Seq(0));
        self.lend = lend;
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
        if !self.can_reset_start() { return Err(()); }
        self.read_base = start;
        self.dsack = None;
        self.latest = None;
        self.reported = [None; 4];
        self.pending_first = None;
        Ok(())
    }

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
    pub(crate) fn next(&self) -> Seq { self.read_base.wrapping_add(self.readable as u32).wrapping_add(u32::from(self.eof)) }
    pub(crate) fn readable(&self) -> usize { self.readable }
    pub(crate) fn out_of_order_end(&self) -> Option<Seq> { Some(self.seq(*self.runs.last_key_value()?.1)) }
    pub(crate) fn occupied(&self) -> usize { self.readable + self.ofo_bytes }
    pub(crate) fn has_data(&self) -> bool { self.occupied() != 0 || self.deferred_syn.as_ref().is_some_and(|s| s.1 != 0) }
    pub(crate) fn take_push(&mut self) -> bool { core::mem::take(&mut self.pushed) }
    pub(crate) fn eof(&self) -> bool { self.eof }

    #[cfg(test)]
    pub(crate) fn has_fin(&self) -> bool {
        debug_assert!(!self.eof || self.fin_sequence.is_some());
        self.fin_sequence.is_some()
    }
    //= https://www.rfc-editor.org/rfc/rfc2883#section-2
    //= reason=Existing SACK negotiation gates duplicate reports, no separate D-SACK capability flag or handshake option.
    //# The use of D-SACK does not require separate negotiation between a TCP
    //# sender and receiver that have already negotiated SACK capability.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Connection input with data or FIN clears prior D-SACK after clock validation and before all protocol drops; Endpoint rejects checksum-invalid packets before this boundary. A pure ACK takes no sequence space and leaves the report to the next ACK, as in Linux. Only SACK-negotiated, validated duplicate text records a new interval; FIN/control is not duplicate data. Packet batching tests cover rejected ACK/sequence, missing TS and PAWS-stale supersession across wrap, while a pure ACK and output failure without new arrival preserve the report.
    //# (1) A D-SACK block is only used to report a duplicate contiguous
    //# sequence of data received by the receiver in the most recent packet.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Records raw duplicate start/exclusive end before trimming, including already-read cumulative bytes and wrap.
    //# (3) The left edge of the D-SACK block specifies the first sequence
    //# number of the duplicate contiguous sequence, and the right edge of
    //# the D-SACK block specifies the sequence number immediately following
    //# the last sequence in the duplicate contiguous sequence.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-4.2
    //= reason=Applies the same Section 4 duplicate-recording and SACK-option block placement guidelines uniformly to partial and full duplicate segments.
    //# The guidelines in Section 4 above apply to
    //# reporting partial as well as full duplicate segments.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-4.2
    //= reason=First raw prefix/earliest retained-range overlap wins; erratum365 fixes illustrative second arrival to 2500-2999 and existing example6 test matches it.
    //# When the SACK option is used for reporting partial duplicate
    //# segments, the first D-SACK block reports the first duplicate sub-
    //# segment.  If the data packet being acknowledged contains multiple
    //# partial duplicate sub-segments, then only the first such duplicate
    //# sub-segment is reported in the SACK option.
    pub(crate) fn record_duplicate(&mut self, sequence: Seq, payload_len: usize) {
        self.dsack = None;
        if payload_len == 0 || payload_len >= 1usize << 31 { return; }
        let frontier = self.read_base.wrapping_add(self.readable as u32);
        let distance = sequence.distance_from(frontier);
        if distance == 1 << 31 { return; }
        let start = distance as i32 as i64;
        if start < 0 {
            self.dsack = Some((sequence, sequence.wrapping_add(payload_len.min((-start) as usize) as u32)));
            return;
        }
        if self.runs.is_empty() { return; }
        let from = self.read + self.readable as u64 + start as u64;
        if let Some((left, right)) = self.run_from(from) {
            let (left, right) = (left.max(from), right.min(from + payload_len as u64));
            if left < right { self.dsack = Some((self.seq(left), self.seq(right))); }
        }
    }

    pub(crate) fn clear_dsack(&mut self) { self.dsack = None; }
    pub(crate) fn dsack_pending(&self) -> bool { self.dsack.is_some() }
    pub(crate) fn has_sack_blocks(&self) -> bool { self.dsack.is_some() || !self.runs.is_empty() }
    /// Whether all there is came in order, with neither a FIN nor a SYN's data waiting, so that a
    /// connection on the fast path may leave it here.
    pub(crate) fn in_order_only(&self) -> bool { self.can_append() && self.deferred_syn.is_none() }
    pub(crate) fn can_append(&self) -> bool { debug_assert!(!self.eof || self.fin_sequence.is_some()); self.runs.is_empty() && self.fin_sequence.is_none() }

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

    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Emits the enclosing non-contiguous run from block_at(dup.0) as blocks[1] (with dedup=false) whenever an above-ACK duplicate belongs to an out-of-order block.
    //# If the duplicate segment is part of a larger block
    //# of non-contiguous data in the receiver's data queue, then the
    //# following SACK block should be used to specify this larger block.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-4
    //= reason=Fills remaining option slots after the D-SACK and containing blocks with additional retained non-contiguous runs in RFC 2018 recency order.
    //# Additional SACK blocks can be used to specify additional non-
    //# contiguous blocks of data, as specified in RFC 2018.

    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=SACK blocks are emitted solely from non-contiguous out-of-order runs queued above RCV.NXT; contiguous queues return no SACK blocks.
    //# The SACK option is to be sent by a data receiver to inform the data
    //# sender of non-contiguous blocks of data that have been received and
    //# queued.

    //= https://www.rfc-editor.org/rfc/rfc2018#section-4
    //= reason=After the triggering first block, subsequent SACK blocks are filled in MRU report-history order followed by remaining runs rather than ascending sequence order.
    //# After the first SACK block, the
    //# following SACK blocks in the SACK option may be listed in
    //# arbitrary order.
    pub(crate) fn sack_blocks(&self, max_blocks: usize) -> [Option<(u32, u32)>; 4] {
        let mut blocks = [None; 4];
        let limit = max_blocks.min(4);
        if !self.has_sack_blocks() || limit == 0 { return blocks; }
        let mut count = 0;
        let mut push = |range: Option<(Seq, Seq)>, dedup: bool| {
            if let Some((l, r)) = range {
                let b = Some((l.0, r.0));
                if count < limit && (!dedup || !blocks[..count].contains(&b)) { blocks[count] = b; count += 1; }
            }
            count < limit
        };
        if let Some(dup) = self.dsack {
            let containing = self.block_at(dup.0);
            if containing.is_none() || limit > 1 { push(Some(dup), true); }
            push(containing, false);
        }
        push(self.report_anchor().and_then(|s| self.block_at(s)), true);
        for &seq in &self.reported { push(seq.and_then(|s| self.block_at(s)), true); }
        for (&l, &r) in &self.runs {
            if !push(Some((self.seq(l), self.seq(r))), true) { break; }
        }
        blocks
    }

    pub(crate) fn output_undo(&self) -> RxOutputUndo {
        RxOutputUndo {
            reported: self.reported, dsack: self.dsack, report_debt: self.report_debt,
            pending_first: self.pending_first,
            anchor: self.report_anchor().filter(|&s| self.pending(s)).and_then(|s| self.offset(s)),
        }
    }

    /// Gives back what an output took that never left. While it waited a prune can have dropped what it
    /// reports, so a note or a D-SACK comes back only if the queue still holds what it tells of.
    pub(crate) fn restore_output(&mut self, undo: RxOutputUndo) -> bool {
        (self.reported, self.report_debt) = (undo.reported, undo.report_debt);
        let edge = self.read + self.readable as u64;
        self.dsack = undo.dsack.filter(|&(left, right)| {
            self.offset(left).is_none_or(|o| o < edge) || self.block_at(left).is_some_and(|(_, end)| !right.after(end))
        });
        let noted = undo.anchor.filter(|&a| self.run_at(a).is_some() && !self.noted(a))
            .is_some_and(|a| { self.rooted = true; self.anchors.insert(a | UNSETTLED) });
        self.pending_first = undo.pending_first.filter(|&s| self.pending(s)).or_else(|| self.find_pending(self.read));
        noted
    }

    pub(crate) fn commit_sack(&mut self, first: (u32, u32)) {
        let (mut history, mut count) = ([None; 4], 0);
        for anchor in core::iter::once(Some(Seq(first.0))).chain(self.reported).flatten() {
            if let Some((left, _)) = self.block_at(anchor) && count < 4 && !history[..count].contains(&Some(left)) {
                history[count] = Some(left);
                count += 1;
            }
        }
        self.reported = history;
        self.dsack = None;
    }

    pub(crate) fn has_pending_report(&self) -> bool { self.report_debt != 0 }
    fn noted(&self, offset: u64) -> bool { self.anchors.contains(&offset) || self.anchors.contains(&(offset | UNSETTLED)) }
    fn pending(&self, seq: Seq) -> bool { self.offset(seq).is_some_and(|o| self.noted(o)) }
    fn report_anchor(&self) -> Option<Seq> {
        if let Some(latest) = self.latest && self.pending(latest) { return Some(latest); }
        self.pending_first.or(self.latest)
    }

    #[inline]
    pub(crate) fn commit_report(&mut self) -> bool {
        if !self.rooted {
            debug_assert!(self.anchors.is_empty());
            if self.report_debt != 0 {
                self.report_debt -= 1;
            }
            return false;
        }
        self.commit_anchored_report()
    }

    #[inline(never)]
    fn commit_anchored_report(&mut self) -> bool {
        self.report_debt = self.report_debt.saturating_sub(1);
        let (edge, before) = (self.read + self.readable as u64, self.anchors.len());
        // The number of this ACK answers every segment below it.
        while self.anchors.first().is_some_and(|&anchor| anchor < edge) { self.anchors.pop_first(); }
        self.answered = 0;
        if let Some(anchor) = self.report_anchor()
            && let Some(offset) = self.offset(anchor)
            && self.take_note(offset)
            && self.pending_first == Some(anchor)
        {
            self.pending_first = self.find_pending(offset + 1);
        }
        self.shed();
        self.anchors.len() != before
    }

    /// Takes the note at `offset` away, if there is one. Where a segment joined runs, each of them can have
    /// left a settled note, and only the note of that segment, which is not settled, shows it. If that one
    /// goes, the next takes over.
    fn take_note(&mut self, offset: u64) -> bool {
        if self.anchors.remove(&offset) { return true; }
        if !self.anchors.remove(&(offset | UNSETTLED)) { return false; }
        if let Some((_, end)) = self.run_at(offset) && let Some(&next) = self.anchors.range(offset..end).next() {
            self.anchors.remove(&next);
            self.anchors.insert(next | UNSETTLED);
        }
        true
    }

    /// The cumulative ACK moves on from `from`: it answers the segments below it, and of what lies beyond
    /// the gaps that are left each run needs one report if it has a segment without one. A block tells a
    /// whole run, so more would repeat an ACK that has nothing new to say, or take the report of another
    /// run. Only a run with a note that is not settled can have more than one. The others are not looked
    /// at: a peer can leave thousands of runs, and move the number with every segment.
    fn settle_reports(&mut self, from: u64) {
        let edge = self.read + self.readable as u64;
        while let Some(&note) = self.anchors.last() && note >= UNSETTLED {
            self.anchors.pop_last();
            let mut first = note - UNSETTLED;
            if first >= edge {
                let run = self.run_at(first);
                debug_assert!(run.is_some(), "a note without its segment");
                // Without its segment a note has nothing to tell.
                let Some((start, end)) = run else { continue };
                while let Some(&other) = self.anchors.range(start..end).next_back() {
                    self.anchors.remove(&other);
                    first = first.min(other);
                }
            }
            self.anchors.insert(first);
        }
        self.answered += self.anchors.range(from..edge).count() as u32;
        let owed = self.anchors.len() - self.answered as usize;
        self.report_debt = self.report_debt.min(owed.max(1));
        self.pending_first = self.find_pending(self.read);
    }

    /// The first report that is still to be made from `offset` on. What the number answers needs none.
    fn find_pending(&self, offset: u64) -> Option<Seq> {
        let offset = offset.max(self.read + self.readable as u64);
        if self.occupied() == 0 || self.report_debt == 0 { return None; }
        let settled = self.anchors.range(offset..UNSETTLED).next().copied();
        let other = self.anchors.range(offset | UNSETTLED..).next().map(|note| note - UNSETTLED);
        Some(self.seq(settled.into_iter().chain(other).min()?))
    }

    fn block_at(&self, seq: Seq) -> Option<(Seq, Seq)> {
        let (l, r) = self.run_at(self.offset(seq)?)?;
        Some((self.seq(l), self.seq(r)))
    }

    pub(crate) fn peek(&self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.readable);
        let mut copied = 0;
        for frame in self.inorder.iter() {
            if copied == count { break; }
            let len = frame.len().min(count - copied);
            out[copied..copied + len].copy_from_slice(&frame[..len]);
            copied += len;
        }
        count
    }

    pub(crate) fn read(&mut self, out: &mut [u8]) -> usize { self.read_with_storage(out).0 }

    #[inline]
    fn finish_read(&mut self, count: usize) -> usize {
        if self.inorder.capacity() > DEQUE_RESERVE / size_of::<RxFrame>() && self.inorder.is_empty() {
            self.inorder = FrameQueue::default();
        }
        self.readable -= count;
        self.read += count as u64;
        self.read_base = self.read_base.wrapping_add(count as u32);
        if !self.rooted {
            debug_assert!(self.anchors.is_empty() && self.pending_first.is_none());
            return self.storage();
        }
        while let Some(&anchor) = self.anchors.first() && anchor < self.read {
            self.anchors.pop_first();
            self.answered -= 1;
        }
        self.shed();
        if self.pending_first.is_some_and(|s| s.distance_from(self.read_base) >= 1 << 31) {
            self.pending_first = self.find_pending(self.read);
        }
        self.storage()
    }

    pub(crate) fn read_with_storage(&mut self, out: &mut [u8]) -> (usize, usize) {
        let count = out.len().min(self.readable);
        if count == 0 { return (0, self.storage()); }
        let mut remaining = &mut out[..count];
        if self.inorder.len() == 1 && count == self.readable {
            let frame = self.inorder.pop_back().unwrap();
            debug_assert_eq!(frame.len(), count);
            remaining.copy_from_slice(&frame);
            self.release(frame);
        } else if count == self.readable {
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
                if copied < front.len() { front.advance(copied); break; }
                remaining = &mut remaining[copied..];
                let frame = self.inorder.pop_front().unwrap();
                self.release(frame);
            }
        }
        (count, self.finish_read(count))
    }

    pub(crate) fn peek_frames_bytes(&self, max_frames: usize) -> usize {
        self.inorder.iter().take(max_frames).map(|f| f.len()).sum()
    }

    pub(crate) fn read_frames_with_storage(&mut self, out: &mut [Option<RxFrame>]) -> (usize, usize, usize) {
        debug_assert!(!matches!(self.lend, Lend::Held(_)));
        if out.is_empty() || self.readable == 0 { return (0, 0, self.storage()); }
        let (mut taken, mut total_bytes) = (0, 0);
        for slot in out.iter_mut() {
            let Some(frame) = self.inorder.pop_front() else { break };
            total_bytes += frame.len();
            self.frames -= frame.truesize();
            self.entries -= 1;
            *slot = Some(frame);
            taken += 1;
        }
        if total_bytes == 0 { return (taken, 0, self.storage()); }
        (taken, total_bytes, self.finish_read(total_bytes))
    }

    fn promote(&mut self) {
        let edge = self.read + self.readable as u64;
        let Some((&start, &end)) = self.runs.first_key_value() else { return };
        if start != edge { return; }
        self.runs.pop_first();
        while let Some(entry) = self.ofo.first_entry() && *entry.key() < end {
            let seg = entry.remove();
            self.pushed |= seg.push;
            self.inorder.push_back(seg.frame);
        }
        let len = (end - start) as usize;
        self.readable += len;
        self.ofo_bytes -= len;
    }

    fn new_span(&self, from: u64, to: u64) -> Option<(u64, u64)> {
        let first = self.run_at(from).map_or(from, |(_, end)| end);
        if first >= to { return None; }
        Some((first, self.run_at(to - 1).map_or(to, |(start, _)| start)))
    }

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

    fn hold_run(&mut self, frame: RxFrame, from: u64, to: u64) {
        let mut push = false;
        while let Some((&start, _)) = self.ofo.range(from..to).next() {
            let seg = self.ofo.remove(&start).unwrap();
            push |= seg.push;
            self.release(seg.frame);
        }
        while let Some((&start, _)) = self.runs.range(from..to).next() { self.runs.remove(&start); }
        debug_assert_eq!(frame.len() as u64, to - from);
        self.hold(&frame);
        self.rooted = true;
        self.ofo.insert(from, OfoSeg { frame, push });
        let start = self.runs.range(..from).next_back().filter(|&(_, &r)| r == from).map_or(from, |(&l, _)| l);
        let end = self.runs.remove(&to).unwrap_or(to);
        self.runs.insert(start, end);
    }

    fn append(&mut self, payload: RxPayload<'_>, len: usize, push: bool, mut accepted: impl FnMut(usize, usize)) -> ReceiveOutcome {
        let Ok(frame) = self.payload_frame(payload, 0, len) else { return ReceiveOutcome::refused() };
        if self.inorder.try_reserve(1).is_err() { self.discard(frame); return ReceiveOutcome::refused(); }
        let start = self.readable;
        let outcome = self.append_frame(frame, push);
        accepted(start, self.readable);
        outcome
    }

    pub(crate) fn append_backed(&mut self, backing: &mut Option<RxFrame>, bytes: &[u8], push: bool) -> Option<ReceiveOutcome> {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        let frame = backing.as_mut()?;
        if bytes.is_empty() || !frame.retain_slice(bytes) { return None; }
        let inline = self.inorder.is_empty() && !frame.is_heap();
        if !inline && self.inorder.try_reserve(1).is_err() { return Some(ReceiveOutcome::refused()); }
        let frame = backing.take().unwrap();
        Some(if inline {
            let outcome = self.account_append(&frame, push);
            self.inorder.first = Some(frame);
            outcome
        } else {
            self.append_frame(frame, push)
        })
    }

    #[inline]
    fn commit_frames(&mut self, frames: &mut [Option<RxFrame>], push: bool) -> ReceiveOutcome {
        let inline_first = self.inorder.is_empty() && frames[0].as_ref().is_some_and(|f| !f.is_heap());
        let need_deque = frames.len().saturating_sub(usize::from(inline_first));
        if need_deque != 0 && self.inorder.try_reserve(need_deque).is_err() { return ReceiveOutcome::refused(); }
        let (mut new_bytes, mut truesize) = (0, 0);
        for (idx, slot) in frames.iter_mut().enumerate() {
            let frame = slot.take().unwrap();
            new_bytes += frame.len();
            truesize += frame.truesize();
            self.hold(&frame);
            if idx == 0 && inline_first { self.inorder.first = Some(frame); } else { self.inorder.push_back(frame); }
        }
        self.readable += new_bytes;
        self.pushed |= push;
        self.latest = None;
        ReceiveOutcome { new_bytes, truesize, advanced: true, ..Default::default() }
    }

    pub(crate) fn append_owned_frames(&mut self, frames: &mut [Option<RxFrame>], push: bool) -> Option<ReceiveOutcome> {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        if frames.is_empty() || frames.iter().any(|s| s.as_ref().is_none_or(|f| f.is_empty())) { return None; }
        Some(self.commit_frames(frames, push))
    }

    pub(crate) fn append_gro_backed(&mut self, frames: &mut [Option<RxFrame>], payloads: &[&[u8]], push: bool) -> Option<ReceiveOutcome> {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        debug_assert_eq!(frames.len(), payloads.len());
        if frames.is_empty() { return None; }
        for (slot, bytes) in frames.iter_mut().zip(payloads.iter()) {
            if bytes.is_empty() || !slot.as_mut()?.retain_slice(bytes) { return None; }
        }
        Some(self.commit_frames(frames, push))
    }

    pub(crate) fn append_gro_merged(&mut self, payloads: &[&[u8]], total_len: usize, push: bool) -> ReceiveOutcome {
        debug_assert!(self.can_append() && !self.eof && matches!(self.lend, Lend::None));
        if total_len == 0 { return ReceiveOutcome::default(); }
        let mut merged = alloc::vec::Vec::new();
        if merged.try_reserve_exact(total_len).is_err() || self.inorder.try_reserve(1).is_err() {
            return ReceiveOutcome::refused();
        }
        for payload in payloads { merged.extend_from_slice(payload); }
        debug_assert_eq!(merged.len(), total_len);
        self.append_frame(RxFrame::from_vec(merged), push)
    }

    fn append_frame(&mut self, frame: RxFrame, push: bool) -> ReceiveOutcome {
        let outcome = self.account_append(&frame, push);
        self.inorder.push_back(frame);
        outcome
    }

    fn account_append(&mut self, frame: &RxFrame, push: bool) -> ReceiveOutcome {
        let (new_bytes, truesize) = (frame.len(), frame.truesize());
        self.hold(frame);
        self.readable += new_bytes;
        self.pushed |= push;
        self.latest = None;
        ReceiveOutcome { new_bytes, truesize, advanced: true, ..Default::default() }
    }

    pub(crate) fn insert_segment<const IN_ORDER: bool>(
        &mut self, sequence: Seq, payload: RxPayload<'_>, fin: bool, push: bool, limit: Seq,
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

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //# Segments with higher beginning sequence numbers SHOULD be held for later processing
    //# (SHLD-31).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
    //# The numbering
    //# scheme of octets within a segment is as follows: the first data octet
    //# immediately following the header is the lowest numbered, and the
    //# following octets are numbered consecutively.
    pub(crate) fn insert(
        &mut self, sequence: Seq, payload: RxPayload<'_>, fin: bool, push: bool, limit: Seq,
        mut accepted: impl FnMut(usize, usize),
    ) -> ReceiveOutcome {
        let len = payload.len();
        let previous_next = self.next();
        let had_holes = !self.runs.is_empty();
        let mut outcome = ReceiveOutcome { out_of_order: (len != 0 || fin) && sequence != previous_next, ..Default::default() };
        if self.eof || (len == 0 && !fin) { return outcome; }
        let capacity = limit.distance_from(self.read_base) as usize;
        debug_assert!(capacity < 1 << 31);
        let data_limit = self.fin_sequence.map_or(capacity, |end| end.distance_from(self.read_base) as usize);
        let contiguous = self.readable;
        if len != 0 && !outcome.out_of_order && !had_holes && contiguous + len <= data_limit {
            let mut outcome = self.append(payload, len, push, &mut accepted);
            if outcome.refused { return outcome; }
            let end = self.readable;
            if fin && self.fin_sequence.is_none() && end < capacity {
                self.fin_sequence = Some(self.read_base.wrapping_add(end as u32));
            }
            if self.fin_sequence == Some(self.next()) { self.eof = true; outcome.fin = true; }
            return outcome;
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
        //# If a segment's contents straddle the boundary between old and new, only the
        //# new parts are processed.
        let start = u64::from(sequence.distance_from(self.read_base));
        let (lo, hi, skew) = if start < 1 << 31 {
            (start, (start + len as u64).min(data_limit as u64), start)
        } else {
            (0, (start + len as u64).saturating_sub(1 << 32).min(data_limit as u64), start.wrapping_sub(1 << 32))
        };
        let lo = lo.max(contiguous as u64);
        let span = (lo < hi).then(|| self.new_span(self.read + lo, self.read + hi)).flatten();
        let mut frame = None;
        if let Some((from, to)) = span {
            let skip = (from - self.read).wrapping_sub(skew) as usize;
            let promoted = if from == self.read + contiguous as u64 {
                let end = self.runs.get(&to).copied().unwrap_or(to);
                1 + self.ofo.range(to..end).count()
            } else { 0 };
            let span_len = (to - from) as usize;
            let built = if self.ofo.range(from..to).next().is_some() {
                self.merged_frame(&payload.bytes()[skip..skip + span_len], from)
            } else {
                self.payload_frame(payload, skip, skip + span_len)
            };
            match built {
                Ok(held) if self.inorder.try_reserve(promoted).is_ok() => frame = Some(held),
                built => { if let Ok(held) = built { self.discard(held); } outcome.refused = true; return outcome; }
            }
        }
        let (mut new_anchor, mut stored): (Option<Seq>, Option<(u64, u64)>) = (None, None);
        if lo < hi {
            let read = self.read;
            let (from, to) = (read + lo, read + hi);
            let mut at = self.run_at(from).map_or(from, |(_, end)| end);
            let mut gap = |s: u64, e: u64, accepted: &mut dyn FnMut(usize, usize)| {
                if s < e {
                    accepted((s - read) as usize, (e - read) as usize);
                    outcome.new_bytes += (e - s) as usize;
                    stored.get_or_insert((s, e)).1 = e;
                }
            };
            for (&l, &r) in self.runs.range(from..to) { gap(at, l, &mut accepted); at = r; }
            gap(at, to, &mut accepted);
        }
        debug_assert_eq!(stored, span);
        if let (Some((from, to)), Some(frame)) = (stored, frame) {
            new_anchor = Some(self.seq(from));
            outcome.truesize = frame.truesize();
            self.hold_run(frame, from, to);
            self.ofo_bytes += outcome.new_bytes;
        }
        if let Some(anchor) = new_anchor && (outcome.out_of_order || had_holes) {
            self.rooted = true;
            self.anchors.insert(stored.unwrap().0 | UNSETTLED);
            if self.pending_first.is_none_or(|old| anchor.distance_from(self.read_base) < old.distance_from(self.read_base)) {
                self.pending_first = Some(anchor);
            }
            self.report_debt = self.report_debt.saturating_add(1).min(capacity);
        }
        if push && len != 0 {
            let distance = sequence.wrapping_add(len as u32 - 1).distance_from(self.read_base) as usize;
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
            let held = self.runs.last_key_value().map_or(self.readable as u64, |(_, &e)| e - self.read);
            if distance < capacity && held <= distance as u64 { self.fin_sequence = Some(end); }
        }
        self.promote();
        self.shed();
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
        //# one and only one copy of the control will be acted upon
        if self.fin_sequence == Some(self.next()) { self.eof = true; outcome.fin = true; }
        outcome.advanced = self.next() != previous_next;
        if outcome.advanced { self.settle_reports(self.read + contiguous as u64); }
        self.latest = None;
        if !outcome.advanced && len != 0 {
            let offset = u64::from(sequence.distance_from(self.read_base));
            let from = offset.max(self.readable as u64);
            if from < capacity as u64 && let Some((left, _)) = self.run_from(self.read + from) {
                let left = (left - self.read).max(from);
                if left < data_limit as u64 && left < offset + len as u64 {
                    self.latest = new_anchor.or(Some(self.read_base.wrapping_add(left as u32)));
                }
            }
        }
        outcome
    }
}

const COLLAPSE_CHUNK: usize = 4096;
/// Copies frames one after the other into chunks. A frame goes once all of it is copied, so `room` is what may be
/// allocated beside the queue. A frame that needs more stays as it is. Fewer octets are held afterwards, unless the heap
/// refuses in the middle of a frame: then more, by no more than was taken for it. The entries may become more.
struct Collapse {
    room: usize,
    left: usize,
    chunk: Option<(u64, alloc::vec::Vec<u8>, bool)>,
    freed: u32,
    device_freed: u32,
}

impl Collapse {
    fn new(room: usize) -> Self { Self { room, left: 0, chunk: None, freed: 0, device_freed: 0 } }

    /// Looks how many of `frames` the room is enough for, each paid by those that went before it.
    fn plan<'a>(&mut self, frames: impl Iterator<Item = &'a RxFrame>) {
        let mut room = self.room;
        for frame in frames {
            if frame.len() > room { break; }
            self.left += frame.len();
            room = room.saturating_add(frame.truesize() - frame.len());
        }
    }

    /// `put` gets each full chunk, and the frame if it stays. The queue has `places` entries free: if the frame
    /// would need more of them, it goes into one chunk of its own length.
    fn add(&mut self, mut at: u64, mut frame: RxFrame, push: bool, places: usize, put: &mut impl FnMut(u64, RxFrame, bool)) {
        let open = self.chunk.as_ref().map_or(0, |(_, b, _)| b.capacity() - b.len());
        let rest = frame.len().saturating_sub(open);
        let chunks = rest.div_ceil(COLLAPSE_CHUNK) + usize::from(self.chunk.is_some());
        let size = if chunks <= places { COLLAPSE_CHUNK } else { rest };
        while !frame.is_empty() {
            if self.chunk.as_ref().is_none_or(|(_, b, _)| b.len() == b.capacity()) {
                self.finish(put);
                let mut bytes = alloc::vec::Vec::new();
                if self.left == 0 { return put(at, frame, push); }
                if bytes.try_reserve_exact(size.min(self.left).min(self.room)).is_err() {
                    (self.left, self.room) = (0, 0);
                    return put(at, frame, push);
                }
                self.room -= bytes.capacity();
                self.chunk = Some((at, bytes, false));
            }
            let (_, bytes, marked) = self.chunk.as_mut().unwrap();
            let take = frame.len().min(bytes.capacity() - bytes.len());
            bytes.extend_from_slice(&frame[..take]);
            *marked |= push;
            frame.advance(take);
            self.left -= take;
            at += take as u64;
        }
        self.room = self.room.saturating_add(frame.truesize());
        self.freed += 1;
        self.device_freed += u32::from(!frame.is_heap());
    }

    fn finish(&mut self, put: &mut impl FnMut(u64, RxFrame, bool)) {
        if let Some((at, bytes, push)) = self.chunk.take() { put(at, RxFrame::from_vec(bytes), push); }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Pruned {
    pub frames: u32,
    pub bytes: usize,
    pub start_offset: u64,
    #[cfg(feature = "arrival-log")]
    pub from: u32,
}

impl RxQueue {
    pub(crate) fn incoming_truesize(&self, len: usize) -> usize {
        match &self.lend { Lend::Available(f) => f.truesize(), _ => len }
    }
    fn assert_lend_untaken(&self) { assert!(matches!(self.lend, Lend::None | Lend::Available(_))); }
    fn bloated(frame: &RxFrame, win: &impl Fn(usize) -> usize) -> bool { win(frame.truesize() + RX_ENTRY_TRUESIZE) > frame.len() }

    pub(crate) fn collapse_ofo(&mut self, limit: usize, room: usize, win: impl Fn(usize) -> usize) -> u32 {
        self.assert_lend_untaken();
        let (mut collapse, mut sum_tiny, mut at) = (Collapse::new(room), 0, 0);
        while let Some((&start, &end)) = self.runs.range(at..).next() {
            at = end;
            let mut entries = self.ofo.range(start..end);
            let (_, head) = entries.next().unwrap();
            if entries.next().is_none() && ((end - start) as usize) < COLLAPSE_CHUNK - 320 {
                sum_tiny += head.frame.truesize() + RX_ENTRY_TRUESIZE;
                if sum_tiny > limit >> 3 { break; }
                continue;
            }
            let Some((&from, _)) = self.ofo.range(start..end).find(|(_, s)| Self::bloated(&s.frame, &win)) else { continue };
            self.collapse_ofo_range(from, end, &mut collapse);
        }
        collapse.freed
    }

    fn collapse_ofo_range(&mut self, mut from: u64, end: u64, collapse: &mut Collapse) {
        // As many entries as `map_bytes` counts the same nodes for.
        let most = self.ofo.len() / 5 * 5 + 4;
        while let Some((&at, _)) = self.ofo.range(from..end).next() {
            if collapse.left == 0 { collapse.plan(self.ofo.range(at..end).map(|(_, s)| &s.frame)); }
            let seg = self.ofo.remove(&at).unwrap();
            self.frames -= seg.frame.truesize();
            self.entries -= 1;
            from = at + seg.frame.len() as u64;
            let places = most - self.ofo.len();
            collapse.add(at, seg.frame, seg.push, places, &mut |at, frame, push| self.put_ofo(at, frame, push));
        }
        collapse.finish(&mut |at, frame, push| self.put_ofo(at, frame, push));
    }

    fn put_ofo(&mut self, at: u64, frame: RxFrame, push: bool) {
        self.hold(&frame);
        self.rooted = true;
        self.ofo.insert(at, OfoSeg { frame, push });
    }

    // Turns the queue round once. The first frame gets the place in front, so the others have enough with theirs.
    fn collapse_inorder_from(&mut self, first: usize, collapse: &mut Collapse) {
        let (count, mut front) = (self.inorder.len(), None);
        for i in 0..count {
            if i >= first && collapse.left == 0 { collapse.plan(self.inorder.iter().take(count - i)); }
            let frame = self.inorder.pop_front().unwrap();
            self.frames -= frame.truesize();
            self.entries -= 1;
            if i < first { self.put_inorder(&mut front, frame); continue; }
            let places = self.inorder.capacity() - self.inorder.rest.len() + usize::from(front.is_none());
            collapse.add(0, frame, false, places, &mut |_, frame, _| self.put_inorder(&mut front, frame));
        }
        collapse.finish(&mut |_, frame, _| self.put_inorder(&mut front, frame));
        self.inorder.first = front;
    }

    fn put_inorder(&mut self, front: &mut Option<RxFrame>, frame: RxFrame) {
        self.hold(&frame);
        if front.is_none() { *front = Some(frame); } else { self.inorder.push_back(frame); }
    }

    pub(crate) fn collapse_inorder(&mut self, room: usize, win: impl Fn(usize) -> usize) -> u32 {
        self.assert_lend_untaken();
        let mut collapse = Collapse::new(room);
        let first = self.inorder.iter().position(|f| Self::bloated(f, &win));
        if let Some(first) = first { self.collapse_inorder_from(first, &mut collapse); }
        collapse.freed
    }

    pub(crate) fn collapse_device(&mut self, room: usize) -> u32 {
        self.assert_lend_untaken();
        let mut collapse = Collapse::new(room);
        let first = self.inorder.iter().position(|f| !f.is_heap());
        if let Some(first) = first { self.collapse_inorder_from(first, &mut collapse); }
        let mut at = 0;
        while let Some((&start, &end)) = self.runs.range(at..).next() {
            at = end;
            let Some(from) = self.ofo.range(start..end).find(|(_, s)| !s.frame.is_heap()).map(|(&k, _)| k) else { continue };
            self.collapse_ofo_range(from, end, &mut collapse);
        }
        collapse.device_freed
    }

    //= https://www.rfc-editor.org/rfc/rfc2018#section-8
    //= reason=Reneging as Linux's tcp_prune_ofo_queue: past the receive memory limit, after collapse, out-of-order frames already reported in SACK blocks are dropped from the top (DropReason::TcpOfoQueuePrune, OfoPruned).
    //# The data receiver MAY elect not to keep data which it has reported in a SACK
    //# option.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-8
    //= reason=After a prune the SACK state is reset as Linux's tcp_sack_reset: the reported blocks, the latest arrival's, any pending D-SACK and the report anchors in the dropped ranges go, and blocks are built only from the out-of-order runs still held.
    //# * Except for the newest segment, all SACK blocks MUST NOT report any old
    //# data which is no longer actually held by the receiver.

    //= https://www.rfc-editor.org/rfc/rfc2018#section-3
    //= reason=SACK is advisory: under receive memory pressure after collapse, prune_ofo discards already-SACKed out-of-order frames from the top and resets SACK state.
    //# The SACK option is advisory, in that, while it notifies the data
    //# sender that the data receiver has received the indicated segments,
    //# the data receiver is permitted to later discard data which have been
    //# reported in a SACK option.
    pub(crate) fn prune_ofo(&mut self, incoming: Seq, limit: usize, pressure: bool) -> Pruned {
        let mut pruned = Pruned::default();
        let incoming = self.offset(incoming).unwrap_or(self.read);
        let mut goal = (limit >> 3) as isize;
        while let Some((&start, seg)) = self.ofo.last_key_value() {
            if incoming > start { break; }
            goal -= (seg.frame.truesize() + RX_ENTRY_TRUESIZE) as isize;
            self.prune_ofo_last(&mut pruned);
            if self.ofo.is_empty() || goal <= 0 {
                if self.rmem() <= limit && !pressure { break; }
                goal = (limit >> 3) as isize;
            }
        }
        self.finish_prune(pruned)
    }

    // The same reneging when the device pool, not the receive limit, is what
    // runs short and collapse could not copy every device frame out (the
    // allocator refused): out-of-order frames go from the top, as above,
    // until `goal` device frames are gone or none is left in the queue.
    // Returns what went and how many of those were device frames.
    pub(crate) fn prune_ofo_device(&mut self, goal: usize) -> (Pruned, usize) {
        self.assert_lend_untaken();
        let (mut pruned, mut freed) = (Pruned::default(), 0);
        let mut left = self.ofo.values().filter(|s| !s.frame.is_heap()).count();
        while freed < goal && left != 0 {
            if !self.prune_ofo_last(&mut pruned) { (freed, left) = (freed + 1, left - 1); }
        }
        (self.finish_prune(pruned), freed)
    }

    // Drops the highest out-of-order segment; returns whether it was a heap frame.
    fn prune_ofo_last(&mut self, pruned: &mut Pruned) -> bool {
        let (start, seg) = self.ofo.pop_last().unwrap();
        // Both pruners work down from the top until the next insertion.
        pruned.start_offset = start - self.read;
        #[cfg(feature = "arrival-log")]
        { pruned.from = self.seq(start).0; }
        let heap = seg.frame.is_heap();
        pruned.frames += 1;
        pruned.bytes += seg.frame.len();
        self.ofo_bytes -= seg.frame.len();
        self.release(seg.frame);
        let (&run, _) = self.runs.range(..=start).next_back().unwrap();
        if run == start { self.runs.remove(&run); } else { self.rooted = true; self.runs.insert(run, start); }
        while let Some(&note) = self.anchors.last() && note >= start | UNSETTLED { self.anchors.pop_last(); }
        while let Some(&note) = self.anchors.range(start..UNSETTLED).next_back() { self.anchors.remove(&note); }
        heap
    }

    fn finish_prune(&mut self, pruned: Pruned) -> Pruned {
        if pruned.frames != 0 {
            (self.reported, self.latest, self.dsack) = ([None; 4], None, None);
            self.pending_first = self.find_pending(self.read);
            if self.anchors.is_empty() { self.report_debt = 0; }
            self.shed();
        }
        pruned
    }
}

#[cfg(debug_assertions)]
impl RxQueue {
    pub(crate) fn holds(&self, bytes: core::ops::Range<usize>) -> bool {
        let within = |f: &RxFrame| bytes.contains(&(f.as_ptr() as usize));
        self.inorder.iter().any(within) || self.ofo.values().any(|s| within(&s.frame))
            || matches!(&self.deferred_syn, Some((Some(f), ..)) if within(f))
    }
}

#[cfg(test)]
impl RxQueue {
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

    pub(crate) fn held_frames(&self) -> alloc::vec::Vec<(u64, usize, usize)> {
        let (mut at, mut held) = (self.read, alloc::vec::Vec::new());
        for f in self.inorder.iter() { held.push((at, f.len(), f.truesize())); at += f.len() as u64; }
        for (&start, s) in &self.ofo { held.push((start, s.frame.len(), s.frame.truesize())); }
        held
    }

    pub(crate) fn debug_check(&self) {
        let (mut frames, mut entries, mut readable, mut ofo_bytes) = (0, 0, 0, 0);
        for f in self.inorder.iter() { assert!(!f.is_empty()); frames += f.truesize(); entries += 1; readable += f.len(); }
        if let Some((Some(f), ..)) = &self.deferred_syn { frames += f.truesize(); entries += 1; }
        assert_eq!(readable, self.readable);
        let edge = self.read + readable as u64;
        let mut runs = alloc::vec::Vec::<(u64, u64)>::new();
        for (&start, seg) in &self.ofo {
            assert!(!seg.frame.is_empty());
            frames += seg.frame.truesize(); entries += 1; ofo_bytes += seg.frame.len();
            let end = start + seg.frame.len() as u64;
            match runs.last_mut() {
                Some(r) if r.1 == start => r.1 = end,
                Some(r) => { assert!(r.1 < start); runs.push((start, end)); }
                None => { assert!(start > edge); runs.push((start, end)); }
            }
        }
        assert_eq!((ofo_bytes, frames, entries, self.rmem()), (self.ofo_bytes, self.frames, self.entries, frames + entries * RX_ENTRY_TRUESIZE));
        assert!(runs.iter().copied().eq(self.runs.iter().map(|(&s, &e)| (s, e))));
        let held = runs.last().map_or(edge, |r| r.1);
        let (mut below, mut told) = (0, 0);
        for &note in &self.anchors {
            let (a, run) = (note & !UNSETTLED, self.run_at(note & !UNSETTLED));
            assert!(a >= self.read && a < held && (a < edge || run.is_some()));
            if a < edge { assert_eq!(note, a); below += 1; }
            // A run has a second settled note only behind one that is not settled.
            if note == a && let Some((start, end)) = run {
                assert!(a >= told || self.anchors.range(start | UNSETTLED..a | UNSETTLED).next().is_some());
                told = end;
            }
        }
        assert_eq!(self.answered, below);
        assert!(self.rooted || (self.ofo.is_empty() && self.runs.is_empty() && self.anchors.is_empty()));
        assert!(self.pending_first.is_none_or(|first| self.pending(first)));
    }

    pub(crate) fn byte_at(&self, seq: Seq) -> Option<u8> {
        let offset = self.offset(seq)?;
        let mut at = self.read;
        for f in self.inorder.iter() {
            if offset < at + f.len() as u64 { return Some(f[(offset - at) as usize]); }
            at += f.len() as u64;
        }
        let (&start, seg) = self.ofo.range(..=offset).next_back()?;
        seg.frame.get((offset - start) as usize).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocation_tests::{counting, fail_after, peak};
    use alloc::vec::Vec;

    fn heap_frame(bytes: &[u8], spare: usize) -> RxFrame {
        let mut v = Vec::with_capacity(bytes.len() + spare);
        v.extend_from_slice(bytes);
        RxFrame::from_vec(v)
    }

    fn ins(q: &mut RxQueue, seq: Seq, payload: RxPayload<'_>, push: bool, limit: Seq) -> ReceiveOutcome {
        q.insert(seq, payload, false, push, limit, |_, _| {})
    }

    struct Counted { queue: RxQueue, live: isize }
    impl Counted {
        fn new(start: Seq) -> Self { let mut live = 0; let queue = counting(&mut live, || RxQueue::new(start)); Self { queue, live } }
        fn with<T>(&mut self, call: impl FnOnce(&mut RxQueue) -> T) -> T { let q = &mut self.queue; counting(&mut self.live, || call(q)) }
        fn adopt(&mut self, f: RxFrame) -> RxFrame { let s = f.truesize() - f.len(); counting(&mut self.live, || heap_frame(&f, s)) }
        fn insert(&mut self, seq: Seq, frame: RxFrame, fin: bool, push: bool, limit: Seq) -> ReceiveOutcome {
            let f = self.adopt(frame);
            let borrowed = f.truesize() == f.len();
            let mut kept = None;
            let out = self.with(|q| if borrowed {
                let o = q.insert(seq, RxPayload::Borrowed(&f), fin, push, limit, |_, _| {});
                kept = Some(f); o
            } else { q.insert(seq, RxPayload::Owned(f), fin, push, limit, |_, _| {}) });
            if let Some(f) = kept { self.live -= f.truesize() as isize; }
            out
        }
        fn read(&mut self, out: &mut [u8]) -> usize { self.with(|q| q.read(out)) }
        fn check(&self) {
            let q = &self.queue; q.debug_check();
            let live = usize::try_from(self.live).unwrap();
            assert!(live >= q.frames + q.inorder.capacity() * size_of::<RxFrame>() && live <= q.storage(), "{live}");
        }
    }

    /// Each chunk is as large as what is left allows, wherever in a frame it begins, and no larger.
    #[test]
    fn collapsed_chunks_are_full_and_the_last_one_fits_the_rest() {
        let mut s = 0x51ed_270b_u32;
        let mut next = |b: usize| { s ^= s << 13; s ^= s >> 17; s ^= s << 5; s as usize % b };
        for round in 0..200 {
            let largest = [100, 1_448, 4_096, 9_000][round % 4];
            let (mut sources, mut bytes) = (Vec::new(), Vec::new());
            for _ in 0..1 + next(40) {
                let part: Vec<u8> = (0..1 + next(largest)).map(|_| next(256) as u8).collect();
                sources.push((7 + bytes.len() as u64, heap_frame(&part, next(200)), false));
                bytes.extend(part);
            }
            let count = sources.len() as u32;
            let (mut chunks, mut collapse) = (Vec::new(), Collapse::new(usize::MAX));
            collapse.plan(sources.iter().map(|(_, frame, _)| frame));
            let mut put = |at, frame, push| chunks.push((at, frame, push));
            for (at, frame, push) in sources { collapse.add(at, frame, push, usize::MAX, &mut put); }
            collapse.finish(&mut put);
            assert_eq!((chunks.len(), collapse.freed), (bytes.len().div_ceil(COLLAPSE_CHUNK), count));
            for (i, ((at, frame, _), expected)) in chunks.iter().zip(bytes.chunks(COLLAPSE_CHUNK)).enumerate() {
                assert_eq!((*at, frame.truesize()), (7 + (i * COLLAPSE_CHUNK) as u64, expected.len()));
                assert!(frame[..] == *expected);
            }
        }
    }

    /// Whatever the frames and the room: the allocator never has more than `room` beside what was held, less is
    /// held afterwards, not a byte and no push is lost, and with one chunk's room every small frame gets packed.
    #[test]
    fn a_collapse_keeps_to_its_room() {
        let mut s = 0x51ed_270b_u32;
        let mut next = |b: usize| { s ^= s << 13; s ^= s >> 17; s ^= s << 5; s as usize % b };
        let (mut refused, mut split) = (0, 0);
        for round in 0..2_000 {
            let largest = [100, 1_448, 4_096, 9_000, 60_000][round % 5];
            let (hole, mut q, mut bytes, mut pushed) = (next(2), RxQueue::new(Seq(0)), Vec::new(), false);
            for _ in 0..1 + next(24) {
                let size = if next(3) == 0 { largest } else { largest.min(1_448) };
                let part: Vec<u8> = (0..1 + next(size)).map(|_| next(256) as u8).collect();
                let at = Seq((hole + bytes.len()) as u32);
                let push = next(24) == 0;
                pushed |= push;
                assert!(!ins(&mut q, at, RxPayload::Owned(heap_frame(&part, next(2_000))), push, Seq(1 << 30)).refused);
                bytes.extend(part);
            }
            let mut out = alloc::vec![0; bytes.len() + 1];
            let read = if hole == 0 { q.read(&mut out[..next(bytes.len())]) } else { 0 };
            let (held, frames, places) = (q.storage(), q.entries, q.inorder.capacity());
            let room = [0, 4_096, 4_096, 20_000, 100_000, 2_000_000][next(6)];
            let (freed, most) = peak(|| if hole == 0 {
                q.collapse_inorder(room, |_| usize::MAX)
            } else {
                let mut collapse = Collapse::new(room);
                q.collapse_ofo_range(1, 1 + bytes.len() as u64, &mut collapse);
                collapse.freed
            });
            // The tree's own nodes come and go with its entries, and are counted beside the frames.
            let nodes = if hole == 0 { 0 } else { map_bytes(q.ofo.len(), OFO_PAIR) };
            assert!(most <= room + nodes, "round {round}: {most} octets allocated with room for {room}");
            assert!(q.storage() <= held && q.inorder.capacity() == places, "round {round}: {held} to {}", q.storage());
            assert!(largest > 4_096 || room < 4_096 || freed as usize == frames, "round {round}: {freed} of {frames}");
            refused += usize::from(room != 0 && (freed as usize) < frames);
            split += usize::from(q.entries > frames);
            q.debug_check();
            if hole != 0 { ins(&mut q, Seq(0), RxPayload::Borrowed(&[0]), false, Seq(1 << 30)); assert_eq!(q.read(&mut out[..1]), 1); }
            assert_eq!(q.take_push(), pushed, "round {round}");
            assert_eq!(q.read(&mut out[read..]), bytes.len() - read);
            assert!(out[..bytes.len()] == bytes[..], "round {round}");
        }
        assert!(refused > 50 && split > 50, "{refused} refused, {split} split");
    }

    /// The old ring of frames is there until the new one has them. What the queue asks for covers that, from any
    /// length, for one frame and for a run of them, and if a segment fills a hole before many others.
    #[test]
    fn what_a_growing_ring_needs_has_the_old_one_beside_it() {
        let mut grown = 0;
        for run in [1, 2, 3, 17, 32] {
            let mut q = RxQueue::new(Seq(0));
            while q.entries < 2_000 {
                let mut frames: Vec<_> = (0..run).map(|_| Some(heap_frame(&[1], 0))).collect();
                let (needed, places) = (q.inorder_insert_overhead_bytes(run), q.inorder.capacity());
                let (outcome, most) = peak(|| q.append_owned_frames(&mut frames, false).unwrap());
                assert!(!outcome.refused && most <= needed, "{run} to {} frames: {most} octets instead of {needed}", q.entries - run);
                grown += usize::from(places != 0 && q.inorder.capacity() != places);
            }
        }
        for (front, behind) in [0usize, 3, 4, 60, 300].into_iter().flat_map(|front| [1usize, 5, 64, 700].map(|behind| (front, behind))) {
            let (mut q, edge) = (RxQueue::new(Seq(0)), Seq(front as u32));
            for i in (0..front).chain(front + 1..front + 1 + behind) {
                assert!(!ins(&mut q, Seq(i as u32), RxPayload::Owned(heap_frame(&[1], 0)), false, Seq(1 << 20)).refused);
            }
            let (needed, places) = (q.inorder_insert_overhead_bytes(1), q.inorder.capacity());
            let frame = heap_frame(&[1], 0);
            let (outcome, most) = peak(|| ins(&mut q, edge, RxPayload::Owned(frame), false, Seq(1 << 20)));
            assert!(!outcome.refused && q.readable() == front + 1 + behind);
            assert!(most <= needed, "{front} frames, {behind} behind a hole: {most} octets instead of {needed}");
            grown += usize::from(places != 0 && q.inorder.capacity() != places);
        }
        assert!(grown > 40, "only {grown} rings grew");
    }

    #[test]
    fn heap_held_stays_within_the_charged_storage() {
        let mut s = 0x51ed_270b_u32;
        let mut next = |b: usize| { s ^= s << 13; s ^= s >> 17; s ^= s << 5; s as usize % b.max(1) };
        let mut out = [0u8; 256];
        for round in 0..24 {
            let (mut c, mut syn) = (Counted::new(Seq(u32::MAX.wrapping_sub(round * 97))), false);
            for step in 0..80 {
                let limit = c.queue.read_base.wrapping_add(1024);
                match next(8) {
                    0 if !syn && c.queue.occupied() == 0 && !c.queue.eof() => {
                        let f = c.adopt(heap_frame(&alloc::vec![step as u8; 1 + next(48)], if next(2) == 0 { 0 } else { 64 }));
                        c.with(|q| q.defer_syn(f, next(4) == 0, next(2) == 0)).unwrap();
                        syn = true;
                    }
                    1 if syn => { let _ = c.with(|q| q.promote_syn()); syn = false; }
                    2..=4 if !syn => {
                        let (off, len) = (next(512) as u32, 1 + next(96));
                        let seq = c.queue.read_base.wrapping_add(off);
                        let _ = c.insert(seq, heap_frame(&alloc::vec![(step ^ len) as u8; len], if next(2) == 0 { 0 } else { 128 }), next(16) == 0, next(3) == 0, limit);
                    }
                    5 => { let n = 1 + next(out.len()); let _ = c.read(&mut out[..n]); }
                    6 => { let _ = c.with(|q| q.commit_report()); }
                    _ => { c.with(|q| q.clear()); syn = false; }
                }
                c.check();
            }
            c.with(|q| q.clear()); c.with(RxQueue::release_spare); c.check();
            assert_eq!((c.queue.storage(), c.live), (0, 0));
        }
    }

    #[test]
    fn one_byte_out_of_order_segments_stay_within_the_charge() {
        let (start, mut q) = (Seq(u32::MAX - 3000), Counted::new(Seq(u32::MAX - 3000)));
        let limit = start.wrapping_add(1 << 20);
        let put = |q: &mut Counted, off: u32| {
            let o = q.insert(start.wrapping_add(off), heap_frame(&[off as u8], 0), false, false, limit);
            if off % 128 < 2 { q.check(); }
            o.new_bytes
        };
        let mut held = (0..3000).map(|i| put(&mut q, 1 + 2 * i)).sum::<usize>()
            + (3000..6000).rev().map(|i| put(&mut q, 1 + 2 * i)).sum::<usize>();
        for i in (6000..9000).step_by(3) { for k in [2, 0, 1] { held += put(&mut q, 1 + 2 * (i + k)); } }
        assert_eq!((held, q.queue.ofo.len(), q.queue.rmem()), (9000, 9000, 9000 * (1 + RX_ENTRY_TRUESIZE)));
        for i in 0..=9000 { put(&mut q, 2 * i); }
        assert!(q.queue.readable() == 18_001 && q.queue.ofo.is_empty() && q.queue.runs.is_empty());
        assert_eq!(q.read(&mut alloc::vec![0; 18_001]), 18_001);
        q.check();
        assert_eq!((q.queue.storage(), q.queue.rmem(), q.live), (0, 0, 0));
    }

    #[test]
    fn emptied_maps_give_their_roots_back() {
        let (start, mut q) = (Seq(5000), Counted::new(Seq(5000)));
        let limit = start.wrapping_add(65536);
        assert!(!q.queue.rooted);
        let put = |q: &mut Counted, off: u32, len: usize| q.insert(start.wrapping_add(off), heap_frame(&alloc::vec![off as u8; len], 0), false, false, limit);
        for base in [0, 150] {
            assert!(put(&mut q, base + 100, 50).out_of_order && q.queue.rooted);
            assert_eq!((q.queue.ofo.len(), q.queue.runs.len(), q.queue.anchors.len()), (1, 1, 1));
            q.check();
            put(&mut q, base, 100);
            assert!(q.queue.ofo.is_empty() && q.queue.runs.is_empty()); q.check();
            assert_eq!(q.read(&mut [0; 150]), 150); q.check();
            assert!(!q.queue.rooted && q.queue.anchors.is_empty() && (q.queue.storage_less_spare(), q.queue.rmem()) == (0, 0));
            q.with(RxQueue::release_spare);
            assert_eq!((q.queue.storage(), q.live), (0, 0));
        }
    }

    #[test]
    fn frames_release_deque_reserve_and_covering_merge() {
        let (start, limit, mut q) = (Seq(1000), Seq(66_536), RxQueue::new(Seq(1000)));
        assert_eq!((q.storage(), q.rmem()), (0, 0));
        assert_eq!(ins(&mut q, start, RxPayload::Owned(heap_frame(&[7; 100], 2204)), true, limit).new_bytes, 100);
        let dq = q.inorder.capacity() * size_of::<RxFrame>();
        assert_eq!((q.storage(), q.rmem()), (2304 + dq, 2304 + RX_ENTRY_TRUESIZE));
        ins(&mut q, start.wrapping_add(100), RxPayload::Borrowed(&[8; 50]), false, limit);
        let mut out = [0; 99];
        assert_eq!((q.storage(), q.read(&mut out), q.storage()), (2354 + dq, 99, 2354 + dq));
        assert_eq!((q.read(&mut out[..1]), q.storage(), q.read(&mut out)), (1, 50 + dq, 50));
        assert_eq!((q.storage_less_spare(), q.rmem()), (0, 0));
        q.release_spare();
        assert!(q.storage() == 0 && q.inorder.capacity() == 0 && q.take_push());

        let slots = DEQUE_RESERVE / size_of::<RxFrame>();
        for (cap, ret) in [(slots, slots), (slots + 1, 0)] {
            let (mut q, mut out) = (RxQueue::new(Seq(0)), [0; 2]);
            q.inorder.rest.reserve_exact(cap);
            assert_eq!(q.append(RxPayload::Borrowed(b"ab"), 2, false, |_, _| {}).new_bytes, 2);
            assert_eq!(q.read_with_storage(&mut out[..1]), (1, 2 + cap * size_of::<RxFrame>()));
            assert_eq!(q.read_with_storage(&mut out[1..]), (1, ret * size_of::<RxFrame>()));
            assert_eq!((&out, q.inorder.capacity(), q.storage()), (b"ab", ret, ret * size_of::<RxFrame>()));
        }

        let mut q = RxQueue::new(Seq(0));
        let put = |q: &mut RxQueue, at: u32, p: RxPayload<'_>| ins(q, Seq(at), p, false, Seq(1000)).new_bytes;
        assert_eq!((put(&mut q, 10, RxPayload::Borrowed(b"ab")), put(&mut q, 13, RxPayload::Borrowed(b"c"))), (2, 1));
        assert_eq!(put(&mut q, 8, RxPayload::Owned(heap_frame(b"XXXXXXX", 2297))), 4);
        assert_eq!((q.ofo.len(), &q.ofo[&8].frame[..], q.ofo[&8].frame.truesize()), (1, &b"XXabXcX"[..], 7));
        assert_eq!((put(&mut q, 10, RxPayload::Borrowed(b"Z")), put(&mut q, 13, RxPayload::Borrowed(b"QQQQ")), put(&mut q, 5, RxPayload::Borrowed(b"PPPP"))), (0, 2, 3));
        let stream: Vec<u8> = q.ofo.values().flat_map(|s| s.frame.to_vec()).collect();
        assert_eq!((stream.as_slice(), q.runs.iter().collect::<Vec<_>>()), (&b"PPPXXabXcXQQ"[..], alloc::vec![(&5, &17)]));
        q.debug_check();
    }

    #[test]
    fn read_branches_zero_len_partial_multi_frame_and_unrooted_storage() {
        let (start, limit, mut q, mut out, mut peek) = (Seq(100), Seq(2000), RxQueue::new(Seq(100)), [0u8; 32], [0u8; 32]);
        assert_eq!((ins(&mut q, start, RxPayload::Borrowed(b""), false, limit).new_bytes, q.read(&mut out)), (0, 0));
        ins(&mut q, start, RxPayload::Borrowed(b"abcd"), false, limit);
        ins(&mut q, start.wrapping_add(4), RxPayload::Owned(heap_frame(b"EFGHIJ", 64)), true, limit);
        ins(&mut q, start.wrapping_add(10), RxPayload::Borrowed(b"klm"), false, limit);
        ins(&mut q, start.wrapping_add(13), RxPayload::Borrowed(b""), false, limit);
        ins(&mut q, start.wrapping_add(13), RxPayload::Owned(heap_frame(b"", 0)), false, limit);
        assert_eq!((q.readable(), q.read(&mut []), q.readable()), (13, 0, 13));
        for (n, exp, rem) in [(2usize, &b"ab"[..], 11usize), (5, b"cdEFG", 6), (32, b"HIJklm", 0)] {
            assert_eq!((q.peek(&mut peek[..n]), q.read(&mut out[..n])), (exp.len(), exp.len()));
            assert_eq!((&out[..exp.len()], &peek[..exp.len()], q.readable()), (exp, exp, rem));
            q.debug_check();
        }
        assert_eq!((q.storage_less_spare(), q.rmem()), (0, 0));

        // Branch A (single full), Branch C -> A (single partial then full), Branch C -> B (multi partial then full).
        let s = q.next(); ins(&mut q, s, RxPayload::Borrowed(b"solo!"), false, limit);
        assert_eq!((q.inorder.len(), q.read(&mut out), &out[..5], q.rmem()), (1, 5, &b"solo!"[..], 0));
        let s = q.next(); ins(&mut q, s, RxPayload::Borrowed(b"abcdef"), false, limit);
        assert!(q.read(&mut out[..2]) == 2 && &out[..2] == b"ab" && q.inorder.len() == 1);
        assert!(q.read(&mut out[..4]) == 4 && &out[..4] == b"cdef" && q.rmem() == 0);
        for p in [RxPayload::Borrowed(b"012345"), RxPayload::Owned(heap_frame(b"ABCDEF", 64)), RxPayload::Borrowed(b"xyz")] {
            let s = q.next(); ins(&mut q, s, p, false, limit);
        }
        assert_eq!((q.inorder.len(), q.read(&mut out[..3]), &out[..3], q.inorder.len()), (3, 3, &b"012"[..], 3));
        assert_eq!((q.read(&mut out), &out[..12], q.storage_less_spare(), q.rmem()), (12, &b"345ABCDEFxyz"[..], 0, 0));
        q.debug_check();

        let mut q = RxQueue::new(Seq(1_000));
        let check_unrooted = |q: &RxQueue| assert!(!q.rooted && q.storage() == q.frames + q.inorder.capacity() * size_of::<RxFrame>());
        check_unrooted(&q);
        let n = q.next(); ins(&mut q, n, RxPayload::Owned(heap_frame(b"alpha", 128)), true, Seq(10_000));
        check_unrooted(&q);
        assert_eq!((q.read(&mut out[..5]), &out[..5]), (5, &b"alpha"[..]));
        check_unrooted(&q);
        let n = q.next();
        ins(&mut q, n.wrapping_add(4), RxPayload::Borrowed(b"tail"), false, Seq(10_000));
        assert!(q.rooted && !q.can_append());
        ins(&mut q, n, RxPayload::Borrowed(b"head"), false, Seq(10_000));
        assert_eq!((q.read(&mut out), &out[..8]), (8, &b"headtail"[..]));
        assert!(!q.rooted && q.can_append() && !q.commit_report());
        check_unrooted(&q); q.debug_check();
    }

    #[test]
    fn lend_transitions_retain_failure_and_append_backed_refusal() {
        let (limit, mut q, mut buf) = (Seq(1000), RxQueue::new(Seq(10)), [0u8; 16]);
        assert!(q.end_lend().is_none());
        let f = heap_frame(b"unused-payload", 128);
        let (ts, ptr) = (f.truesize(), f.as_ptr());
        q.lend(f);
        assert_eq!(q.incoming_truesize(4), ts);
        let back = q.end_lend().unwrap();
        assert_eq!((back.as_ptr(), &back[..]), (ptr, &b"unused-payload"[..]));

        let lend_ins = |q: &mut RxQueue, raw: &[u8], off: usize, len: usize, spare: usize| {
            let f = heap_frame(raw, spare);
            let (ts, ptr) = (f.truesize(), unsafe { f.as_ptr().add(off) });
            let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
            q.lend(f);
            let out = ins(q, q.next(), RxPayload::Borrowed(slice), false, limit);
            assert!(out.new_bytes == len && out.truesize == ts && matches!(q.lend, Lend::Held(_)));
            ptr
        };
        let p = lend_ins(&mut q, b"HDRhelloTRL", 3, 5, 160);
        assert_eq!((q.read(&mut buf), &buf[..5]), (5, &b"hello"[..]));
        assert!(matches!(q.lend, Lend::Returned(_)));
        let r = q.end_lend().unwrap();
        assert_eq!((r.as_ptr(), &r[..]), (p, &b"hello"[..]));

        let _ = lend_ins(&mut q, b"XXworldYY", 2, 5, 144);
        assert!(q.end_lend().is_none() && q.read(&mut buf) == 5 && &buf[..5] == b"world");

        let p = lend_ins(&mut q, b"AAclearBB", 2, 5, 176);
        q.clear();
        let r = q.end_lend().unwrap();
        assert_eq!((r.as_ptr(), &r[..]), (p, &b"clear"[..]));

        let p = lend_ins(&mut q, b"CCagainDD", 2, 5, 192);
        assert!(q.read(&mut buf) == 5 && matches!(q.lend, Lend::Returned(_)));
        q.clear();
        let r = q.end_lend().unwrap();
        assert_eq!((r.as_ptr(), &r[..]), (p, &b"again"[..]));

        let mut q = RxQueue::new(Seq(0));
        let f = heap_frame(b"HDR:payload:TRL", 200);
        let (ts, ptr, len) = (f.truesize(), f.as_ptr(), f.len());
        let interior = unsafe { core::slice::from_raw_parts(ptr.add(4), 7) };
        q.lend(f);
        let copied = q.frame_of(b"external-bytes").unwrap();
        assert!(&copied[..] == b"external-bytes" && copied.as_ptr() != ptr && q.incoming_truesize(1) == ts);
        assert!(matches!(&q.lend, Lend::Available(f) if f.as_ptr() == ptr && f.len() == len && &f[..] == b"HDR:payload:TRL"));
        assert!(q.frame_of(&[]).unwrap().is_empty() && matches!(q.lend, Lend::Available(_)));
        let taken = q.frame_of(interior).unwrap();
        assert_eq!((taken.as_ptr(), &taken[..], taken.truesize()), (unsafe { ptr.add(4) }, &b"payload"[..], ts));
        q.discard(taken);
        assert_eq!(&q.end_lend().unwrap()[..], b"payload");

        let mut q = RxQueue::new(Seq(100));
        let f = heap_frame(b"HDR:payload:TRL", 256);
        let (ts, ptr, len) = (f.truesize(), f.as_ptr(), f.len());
        let payload = unsafe { core::slice::from_raw_parts(ptr.add(4), 7) };
        let mut backing = Some(f);
        assert!(q.append_backed(&mut backing, &[], false).is_none() && q.append_backed(&mut backing, b"outside", false).is_none());
        assert_eq!((backing.as_ref().unwrap().as_ptr(), backing.as_ref().unwrap().len(), q.inorder.capacity()), (ptr, len, 0));
        let refused = fail_after(0, || q.append_backed(&mut backing, payload, true)).unwrap();
        assert!(refused.refused && refused.new_bytes == 0 && !refused.advanced && q.readable() == 0 && !q.take_push() && q.rmem() == 0);
        let ret = backing.as_ref().unwrap();
        assert_eq!(&ret[..], b"payload"); q.debug_check();
        let retry = unsafe { core::slice::from_raw_parts(ret.as_ptr(), ret.len()) };
        let acc = q.append_backed(&mut backing, retry, true).unwrap();
        assert!(!acc.refused && acc.advanced && (acc.new_bytes, acc.truesize) == (7, ts) && backing.is_none() && q.take_push());
        assert_eq!((q.read(&mut buf), &buf[..7]), (7, &b"payload"[..]));
        q.debug_check();
    }
}

#[cfg(test)]
#[path = "rx_queue_tests.rs"]
mod ring_tests;
