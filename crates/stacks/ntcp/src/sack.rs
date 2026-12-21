extern crate alloc;

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::seq::Seq;

#[cfg(test)]
const CAPACITY: usize = 64;
const HALF_SPACE: u32 = 1 << 31;
const EMPTY: (Seq, Seq) = (Seq(0), Seq(0));
pub(crate) const FRESH: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct UpdateOutcome {
    pub(crate) newly_sacked: u32,
    pub(crate) dsack: bool,
    pub(crate) dsack_range: Option<(Seq, Seq)>,
    pub(crate) overflow: bool,
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct Scoreboard {
    fresh: [(Seq, Seq); FRESH],
    // Keep adjacent to `ack` in the same cache line beyond `fresh`.
    fresh_len: Option<usize>,
    capacity: usize,
    len: usize,
    ack: Seq,
    ranges: Vec<(Seq, Seq)>,
}

impl Scoreboard {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_capacity(CAPACITY * 2).unwrap()
    }

    pub(crate) fn with_capacity(entries: usize) -> Result<Self, ()> {
        let capacity = entries.div_ceil(2);
        let mut ranges = Vec::new();
        ranges.try_reserve_exact(capacity.checked_add(4).ok_or(())?).map_err(|_| ())?;
        ranges.resize(capacity + 4, EMPTY);
        Ok(Self { ranges, capacity, len: 0, ack: Seq(0), fresh: [EMPTY; FRESH], fresh_len: Some(0) })
    }

    pub(crate) fn storage_bytes(&self) -> usize {
        self.ranges.capacity() * core::mem::size_of::<(Seq, Seq)>()
    }

    pub(crate) fn admits_entries(&self, entries: usize) -> bool {
        entries.div_ceil(2) <= self.capacity
    }

    pub(crate) fn admitted_entries(&self) -> usize {
        self.capacity.saturating_mul(2)
    }

    pub(crate) fn grown(&self, entries: usize) -> Result<Self, ()> {
        let mut r = Self::with_capacity(entries)?;
        r.ranges[..self.len].copy_from_slice(&self.ranges[..self.len]);
        r.len = self.len;
        r.ack = self.ack;
        r.fresh = self.fresh;
        r.fresh_len = self.fresh_len;
        Ok(r)
    }

    pub(crate) fn allocation_bytes(entries: usize) -> Option<usize> {
        entries.div_ceil(2).checked_add(4)?.checked_mul(core::mem::size_of::<(Seq, Seq)>())
    }

    pub(crate) fn is_empty(&self) -> bool { self.len == 0 }
    pub(crate) fn ranges(&self) -> &[(Seq, Seq)] { &self.ranges[..self.len] }
    pub(crate) fn clear(&mut self) { self.len = 0; }

    pub(crate) fn acknowledge_empty(&mut self, ack: Seq) {
        debug_assert_eq!(self.len, 0);
        self.ack = ack;
    }

    pub(crate) fn release(&mut self) {
        debug_assert_eq!(self.len, 0);
        self.ranges = Vec::new();
        self.capacity = 0;
    }

    pub(crate) fn take_fresh(&mut self) -> Option<([(Seq, Seq); FRESH], usize)> {
        self.fresh_len.replace(0).map(|len| (self.fresh, len))
    }

    pub(crate) fn discard_fresh(&mut self) {
        self.fresh_len = Some(0);
    }

    fn note_fresh(&mut self, left: Seq, right: Seq) {
        if let Some(len) = &mut self.fresh_len {
            if *len == FRESH {
                self.fresh_len = None;
            } else {
                self.fresh[*len] = (left, right);
                *len += 1;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn update(&mut self, ack: Seq, high_data: Seq, blocks: &[Option<(u32, u32)>; 4]) -> UpdateOutcome {
        self.update_with_packet_ack(ack, ack, high_data, blocks)
    }

    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=Writes allocate ceil(entries/2) ranges for the RACK ledger's entries plus four temporary slots, without incoming-SACK allocation: every union of blocks whose edges fall on entry boundaries fits. A union of more ranges takes the overflow path (scoreboard cleared, no inference from it): the sender's ledger, not the peer, sizes the record.
    //# When receiving an ACK containing a SACK option, the data sender SHOULD
    //# record the selective acknowledgment for future reference.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-3
    //= reason=Each Connection owns a Scoreboard; byte-range union persists across ACKs with exact new-byte count.
    //# For a TCP sender to implement the algorithm defined in the next section, it
    //# must keep a data structure to store incoming selective acknowledgment
    //# information on a per connection basis. Such a data structure is commonly
    //# called the "scoreboard".
    //= https://www.rfc-editor.org/rfc/rfc6675#section-3
    //= reason=Unaligned byte ranges, adjacency, partial ACK trim and duplicates are supported, independent of segment boundaries.
    //# The algorithms presented here allow this, but require the ability to mark
    //# arbitrary sequence number ranges as having been selectively acknowledged.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Update trims ACKed bytes and unions SACKed ranges; total is represented by ranges and newly_sacked delta, not a separate stored scalar.
    //# Given the information provided in an ACK, each octet that is cumulatively
    //# ACKed or SACKed should be marked accordingly in the scoreboard data
    //# structure, and the total number of octets SACKed should be recorded.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=RFC 2018 calls bit flags one possible implementation. Equivalent range union records every covered octet, including fully covered segments, without literal flag bits or a segment-alignment restriction.
    //# When an acknowledgment segment arrives containing a SACK option, the data
    //# sender will turn on the SACKed bits for segments that have been selectively
    //# acknowledged. More specifically, for each block in the SACK option, the data
    //# sender will turn on the SACKed flags for all segments in the retransmission
    //# queue that are wholly contained within that block. This requires
    //# straightforward sequence number comparisons.

    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=Byte-granular scoreboard range union tracks arbitrary unaligned SACK block edges independent of original or re-packetized segment boundaries.
    //# If the data sender performs re-packetization
    //# before retransmission, the block boundaries in a SACK option that it
    //# receives may not fall on boundaries of segments in the retransmission
    //# queue; however, this does not pose a serious difficulty for the
    //# sender.
    #[inline]
    pub(crate) fn update_with_packet_ack(
        &mut self,
        ack: Seq,
        packet_ack: Seq,
        high_data: Seq,
        blocks: &[Option<(u32, u32)>; 4],
    ) -> UpdateOutcome {
        if self.len == 0 && blocks.iter().all(Option::is_none) {
            self.acknowledge_empty(ack);
            return UpdateOutcome::default();
        }
        self.walk_update(ack, packet_ack, high_data, blocks)
    }

    fn walk_update(
        &mut self,
        ack: Seq,
        packet_ack: Seq,
        high_data: Seq,
        blocks: &[Option<(u32, u32)>; 4],
    ) -> UpdateOutcome {
        let mut outcome = UpdateOutcome::default();
        if high_data.distance_from(ack) >= HALF_SPACE {
            self.clear();
            self.ack = ack;
            return outcome;
        }
        let (mut count, mut old_bytes) = (0, 0);
        for index in 0..self.len {
            let (left, right) = self.ranges[index];
            if !right.after(ack) {
                continue;
            }
            let left = if left.after(ack) { left } else { ack };
            self.ranges[count] = (left, right);
            count += 1;
            old_bytes += right.distance_from(left);
        }
        self.ack = ack;

        let packet_span = high_data.distance_from(packet_ack);
        let valid = |block: Option<(u32, u32)>| -> Option<(Seq, Seq)> {
            let (l, r) = block?;
            let (left, right) = (Seq(l), Seq(r));
            let (start, end) = (left.distance_from(packet_ack), right.distance_from(packet_ack));
            (packet_span < HALF_SPACE && start < end && end <= packet_span).then_some((left, right))
        };

        //= https://www.rfc-editor.org/rfc/rfc2883#section-5
        //= reason=Detection compares the original first block to the packet ACK, independently of the live trim edge. Reordered ACK regressions distinguish ordinary blocks below snd_una from true below-packet-ACK and contained DSACK, including wrap.
        //# An implementation MUST NOT compare the
        //# sequence space in the SACK block to the TCP state variable snd.una
        //# (which carries the total cumulative ACK), as this may result in the
        //# wrong conclusion if ACK packets are reordered.

        //= https://www.rfc-editor.org/rfc/rfc2883#section-5
        //= reason=Compares wire first/second containment before sorting and excludes DSACK block from newly delivered bytes. Future/malformed bounds excluded.
        //# If the sequence space in the first SACK block is greater than the
        //# cumulative ACK, then the sender next compares the sequence space in
        //# the first SACK block with the sequence space in the second SACK
        //# block, if there is one.

        //= https://www.rfc-editor.org/rfc/rfc2883#section-4.3
        //= reason=Prior-cycle ambiguity is not ruled out by D-SACK; sender bounds interval validity modularly and never releases send bytes, advances SND.UNA, counts delivery, or grants fresh RTT credit on D-SACK (verified across 32-bit wrap during RACK/PRR recovery in dsack_prior_cycle_wrap_is_advisory_during_recovery).
        //# TCP senders receiving D-SACK blocks should be aware that a segment
        //# reported as a duplicate segment could possibly have been from a prior
        //# cycle through the sequence number space.

        //= https://www.rfc-editor.org/rfc/rfc2883#section-5
        //= reason=Connection supplies the wire ACK separately from the live cumulative trim edge; reordered ACK SACK evidence is retained without substituting snd_una for DSACK classification.
        //# In order for the sender to check that the first (D)SACK block of an
        //# acknowledgement in fact acknowledges duplicate data, the sender
        //# should compare the sequence space in the first SACK block to the
        //# cumulative ACK which is carried IN THE SAME PACKET.
        if let Some((left, right)) = blocks[0] {
            let (left, right) = (Seq(left), Seq(right));
            let size = right.distance_from(left);
            //= https://www.rfc-editor.org/rfc/rfc2883#section-5
            //= reason=Classifies a valid first SACK block below the packet cumulative ACK as duplicate data (D-SACK).
            //# If the SACK
            //# sequence space is less than this cumulative ACK, it is an indication
            //# that the segment identified by the SACK block has been received more
            //# than once by the receiver.
            let below = size > 0 && size < HALF_SPACE && packet_ack.after(left) && packet_ack.at_or_after(right);
            //= https://www.rfc-editor.org/rfc/rfc2883#section-5
            //= reason=Checks whether valid blocks[0] is contained within valid blocks[1] above the packet cumulative ACK to detect an above-ACK D-SACK block.
            //# This comparison can determine if the first
            //# SACK block is reporting duplicate data that lies above the cumulative
            //# ACK.
            let contained = matches!(
                (valid(blocks[0]), valid(blocks[1])),
                (Some((a, b)), Some((c, d)))
                    if a.distance_from(packet_ack) >= c.distance_from(packet_ack)
                        && b.distance_from(packet_ack) <= d.distance_from(packet_ack)
            );
            outcome.dsack = below || contained;
            if outcome.dsack {
                //= https://www.rfc-editor.org/rfc/rfc3708#section-3
                //# (A.1) If the SACK scoreboard is empty (i.e., the TCP sender has received no SACK information from the receiver) and the left edge of the incoming DSACK is equal to SND.UNA, processing of this DSACK MUST be terminated and the congestion control state MUST NOT be reverted during the current window of data.
                outcome.dsack_range = Some((left, right));
            }
        }
        let old = count;
        for (index, &block) in blocks.iter().enumerate() {
            //= https://www.rfc-editor.org/rfc/rfc2883#section-2
            //= reason=Skips the D-SACK block (index 0) from scoreboard/delivery accounting and continues processing all remaining valid SACK blocks normally.
            //# In this case, the TCP sender will
            //# simply discard any D-SACK blocks, and process the other SACK blocks
            //# in the SACK option field as it normally would.
            if index == 0 && outcome.dsack {
                continue;
            }
            if let Some((left, right)) = valid(block) && right.after(ack) {
                let left = if left.after(ack) { left } else { ack };
                self.ranges[count] = (left, right);
                count += 1;
                let (mut from, mut to) = (left.distance_from(ack), right.distance_from(ack));
                let first = self.ranges[..old].partition_point(|&(_, r)| r.distance_from(ack) <= from);
                if let Some(&(l, r)) = self.ranges[..old].get(first) && l.distance_from(ack) <= from {
                    from = r.distance_from(ack);
                }
                let last = self.ranges[..old].partition_point(|&(l, _)| l.distance_from(ack) < to);
                if let Some(&(l, r)) = last.checked_sub(1).map(|i| &self.ranges[i]) && r.distance_from(ack) >= to {
                    to = l.distance_from(ack);
                }
                if from < to {
                    self.note_fresh(ack.wrapping_add(from), ack.wrapping_add(to));
                }
            }
        }

        self.ranges[..count].sort_unstable_by_key(|&(left, _)| left.distance_from(ack));
        let mut merged = 0;
        for index in 0..count {
            let (left, right) = self.ranges[index];
            if merged > 0 && left.distance_from(ack) <= self.ranges[merged - 1].1.distance_from(ack) {
                if right.distance_from(ack) > self.ranges[merged - 1].1.distance_from(ack) {
                    self.ranges[merged - 1].1 = right;
                }
            } else {
                self.ranges[merged] = (left, right);
                merged += 1;
            }
        }
        if merged > self.capacity {
            self.clear();
            outcome.overflow = true;
            return outcome;
        }
        self.len = merged;
        let bytes: u32 = self.ranges[..merged].iter().map(|&(l, r)| r.distance_from(l)).sum();
        outcome.newly_sacked = bytes - old_bytes;
        outcome
    }

    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Tests distinguish exactly 2*SMSS from greater, three distinct ranges from merged adjacency, and bytes strictly above SeqNum; reference oracle also covers wrapping edges.
    //# This routine returns whether the given sequence number is considered to be
    //# lost. The routine returns true when either DupThresh discontiguous SACKed
    //# sequences have arrived above 'SeqNum' or more than (DupThresh - 1) * SMSS
    //# bytes with sequence numbers greater than 'SeqNum' have been SACKed.
    //# Otherwise, the routine returns false.
    pub(crate) fn is_lost(&self, seq: Seq, mss: u32) -> bool {
        if seq.distance_from(self.ack) >= HALF_SPACE {
            return false;
        }
        let above = seq.wrapping_add(1);
        let first = self.ranges[..self.len].partition_point(|&(_, r)| {
            r.distance_from(self.ack) <= above.distance_from(self.ack)
        });
        let ranges = &self.ranges[first..self.len];
        if ranges.len() >= 3 {
            return true;
        }
        let bytes: u64 = ranges
            .iter()
            .map(|&(l, r)| u64::from(r.distance_from(if l.after(above) { l } else { above })))
            .sum();
        bytes > 2 * u64::from(mss)
    }

    pub(crate) fn lost_edge(&self, mss: u32) -> Seq {
        let ranges = &self.ranges[..self.len];
        let size = |i: usize| u64::from(ranges[i].1.distance_from(ranges[i].0));
        let limit = 2 * u64::from(mss);
        let n = ranges.len();
        if n >= 1 && size(n - 1) > limit {
            ranges[n - 1].0
        } else if n >= 2 && size(n - 2) + size(n - 1) > limit {
            ranges[n - 2].0
        } else if n >= 3 {
            ranges[n - 3].0
        } else {
            self.ack
        }
    }

    fn holes(&self, ack: Seq, high_data: Seq) -> impl Iterator<Item = (Seq, Seq)> + '_ {
        let span = high_data.distance_from(ack);
        let mut cursor = 0;
        let mut index = if ack.distance_from(self.ack) < HALF_SPACE {
            self.ranges[..self.len].partition_point(|&(_, r)| {
                r.distance_from(self.ack) <= ack.distance_from(self.ack)
            })
        } else {
            0
        };
        core::iter::from_fn(move || {
            if span >= HALF_SPACE {
                return None;
            }
            while index < self.len {
                let (left, right) = self.ranges[index];
                index += 1;
                if !right.after(ack) {
                    continue;
                }
                let start = if left.after(ack) { left.distance_from(ack).min(span) } else { 0 };
                if start == span {
                    break;
                }
                let old = cursor;
                cursor = cursor.max(right.distance_from(ack).min(span));
                if old < start {
                    return Some((ack.wrapping_add(old), ack.wrapping_add(start)));
                }
            }
            if cursor < span {
                let start = cursor;
                cursor = span;
                Some((ack.wrapping_add(start), high_data))
            } else {
                None
            }
        })
    }

    pub(crate) fn unsacked(&self, start: Seq, end: Seq) -> impl Iterator<Item = (Seq, Seq)> + '_ {
        self.holes(start, end)
    }

    #[inline]
    pub(crate) fn unsacked_bytes(&self, start: Seq, end: Seq) -> u32 {
        if self.len == 0 {
            let span = end.distance_from(start);
            return if span < HALF_SPACE { span } else { 0 };
        }
        self.walk_unsacked_bytes(start, end)
    }

    fn walk_unsacked_bytes(&self, start: Seq, end: Seq) -> u32 {
        self.holes(start, end).map(|(l, r)| r.distance_from(l)).sum()
    }

    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Exclusive edges translate RFC inclusive byte variables. Independent per-octet oracle checks both additive conditions, SACK exclusion, unaligned edges and wrapping sequence space.
    //# This routine traverses the sequence space from HighACK to HighData and MUST
    //# set the "pipe" variable to an estimate of the number of octets that are
    //# currently in transit between the TCP sender and the TCP receiver.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=holes traverses only unsacked data and zero-initialized sum is compared against independent octet reference.
    //# After initializing pipe to zero, the following steps are taken for each
    //# octet 'S1' in the sequence space between HighACK and HighData that has not
    //# been SACKed:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Not-lost original unsacked bytes count once in pipe; oracle asserts each byte contribution.
    //# (a) If IsLost (S1) returns false: Pipe is incremented by 1 octet.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Exclusive high_rxt counts retransmitted unsacked bytes below it in addition to any original count; oracle includes high_rxt cutting a hole.
    //# (b) If S1 <= HighRxt: Pipe is incremented by 1 octet.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Explicit 348/199/498 pipe expectations include double counted nonlost retransmitted bytes and exclude SACKed bytes.
    //# Note that octets retransmitted without being considered lost are counted
    //# twice by the above mechanism.
    pub(crate) fn pipe(&self, ack: Seq, high_data: Seq, high_rxt: Seq, mss: u32) -> u32 {
        let span = high_data.distance_from(ack);
        let retransmitted = if high_rxt.after(ack) { high_rxt.distance_from(ack).min(span) } else { 0 };
        let mut pipe = 0;
        for (left, right) in self.holes(ack, high_data) {
            if !self.is_lost(left, mss) {
                pipe += right.distance_from(left);
            }
            pipe += right.distance_from(ack).min(retransmitted).saturating_sub(left.distance_from(ack));
        }
        pipe
    }

    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Lowest-hole selection honors exclusive retransmit frontier, highest SACK edge and lost_only; tests assert partial hole start, bounded length and no candidate above highest SACK.
    //# (1.a) S2 is greater than HighRxt.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Lowest-hole selection honors exclusive retransmit frontier, highest SACK edge and lost_only; tests assert partial hole start, bounded length and no candidate above highest SACK.
    //# (1.b) S2 is less than the highest octet covered by any received SACK.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= reason=Lowest-hole selection honors exclusive retransmit frontier, highest SACK edge and lost_only; tests assert partial hole start, bounded length and no candidate above highest SACK.
    //# (1.c) IsLost (S2) returns true.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= reason=Equivalent byte-range implementation returns only unsacked holes below highest SACK; test excludes ranges at/above the final SACK edge.
    //# Any segment that has the SACKed bit turned off and is less than the highest
    //# SACKed segment is available for retransmission.
    pub(crate) fn lowest_hole(&self, after: Seq, high_data: Seq, mss: u32, lost_only: bool) -> Option<(Seq, Seq)> {
        if mss == 0 || self.len == 0 || high_data.distance_from(self.ack) >= HALF_SPACE {
            return None;
        }
        let after = match after.serial_cmp(self.ack)? {
            Ordering::Less => 0,
            _ => after.distance_from(self.ack),
        };
        let highest = self.ranges[self.len - 1].1.distance_from(self.ack);
        for (left, right) in self.holes(self.ack, high_data) {
            let start = left.distance_from(self.ack).max(after);
            let end = right.distance_from(self.ack).min(highest);
            if start < end {
                let left = self.ack.wrapping_add(start);
                if !lost_only || self.is_lost(left, mss) {
                    return Some((left, left.wrapping_add((end - start).min(mss))));
                }
            }
        }
        None
    }

    pub(crate) fn tail_hole(&self, ack: Seq, high_data: Seq, mss: u32) -> Option<(Seq, Seq)> {
        if mss == 0 {
            return None;
        }
        let (left, right) = self.holes(ack, high_data).last()?;
        Some((left.wrapping_add(right.distance_from(left).saturating_sub(mss)), right))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(s: &mut Scoreboard, ack: u32, end: u32, blocks: &[(u32, u32)]) -> UpdateOutcome {
        let mut opts = [None; 4];
        for (slot, &b) in opts.iter_mut().zip(blocks) { *slot = Some(b); }
        s.update(Seq(ack), Seq(end), &opts)
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6675#section-3
    //= type=test
    //= reason=Capacity-derived storage represents an alternating byte subset through the entire configured send window, with stable allocation, wrap, bridges and cumulative trim.
    //# The algorithms presented here allow this, but require the ability to mark
    //# arbitrary sequence number ranges as having been selectively acknowledged.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Every valid alternating-window byte is retained and counted once, including more than 64 intervals; one full bridge merges them without overflow or allocation.
    //# Given the information provided in an ACK, each octet that is cumulatively
    //# ACKed or SACKed should be marked accordingly in the scoreboard data
    //# structure, and the total number of octets SACKed should be recorded.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= type=test
    //= reason=Whole configured byte-window fragmentation retains every advice interval across successive ACKs without changing allocation.
    //# When receiving an ACK containing a SACK option, the data sender SHOULD
    //# record the selective acknowledgment for future reference.
    fn configured_capacity_covers_every_alternating_byte_and_bridge() {
        for cap in [1usize, 127, 128, 8192] {
            let mut s = Scoreboard::with_capacity(cap).unwrap();
            let (start, ptr) = (Seq(u32::MAX - 62), s.ranges.as_ptr());
            let end = start.wrapping_add(cap as u32);
            for off in (0..cap).step_by(2) {
                let l = start.wrapping_add(off as u32);
                let out = s.update(start, end, &[Some((l.0, l.wrapping_add(1).0)), None, None, None]);
                assert_eq!((out.overflow, out.newly_sacked, s.ranges.as_ptr()), (false, 1, ptr));
            }
            assert_eq!((s.ranges().len(), s.unsacked_bytes(start, end)), (cap.div_ceil(2), cap as u32 / 2));
            let out = s.update(start, end, &[Some((start.0, end.0)), None, None, None]);
            assert_eq!((out.overflow, out.newly_sacked, s.ranges(), s.pipe(start, end, start, 1)), (false, cap as u32 / 2, &[(start, end)][..], 0));
            s.update(end, end, &[None; 4]);
            s.clear();
            assert!((s.ranges().is_empty(), s.ranges.as_ptr()) == (true, ptr));
        }
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc2018#section-8
    //= type=test
    //= reason=Owned storage/scoreboard check SACKs even the head, confirms exact retained payload, clears advice on RTO, and releases only explicit cumulative ACK bytes. Connection-level wire assertions remain separate.
    //# Since the data receiver may later discard data reported in a SACK option,
    //# the sender MUST NOT discard data before it is acknowledged by the
    //# Acknowledgment Number field in the TCP header.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Owned storage/scoreboard check SACKs even the head, confirms exact retained payload, clears advice on RTO, and releases only explicit cumulative ACK bytes. Connection-level wire assertions remain separate.
    //# Note: SACK information is advisory and therefore SACKed data MUST NOT be
    //# removed from the TCP's retransmission buffer until the data is cumulatively
    //# acknowledged [RFC2018].
    fn sack_advice_keeps_send_storage_until_cumulative_ack() {
        let (mut pool, mut send, mut s) = (crate::tx_pool::TxPool::heap_default(), crate::buffer::SendBuffer::new(16).unwrap(), Scoreboard::new());
        assert_eq!(send.write(&mut pool, b"abcdefghijklmnop"), 16);
        assert_eq!((update(&mut s, 100, 116, &[(100, 116)]).newly_sacked, s.pipe(Seq(100), Seq(116), Seq(100), 4)), (16, 0));
        let mut out = [0; 16];
        assert_eq!((send.copy(pool.arena(), 0, &mut out), &out), (16, b"abcdefghijklmnop"));
        s.clear();
        assert_eq!((s.pipe(Seq(100), Seq(116), Seq(100), 4), s.tail_hole(Seq(100), Seq(116), 16), send.len()), (16, Some((Seq(100), Seq(116))), 16));
        send.acknowledge(&mut pool, 7).unwrap();
        update(&mut s, 107, 116, &[(110, 116)]);
        assert_eq!((send.copy(pool.arena(), 0, &mut out), &out[..9]), (9, &b"hijklmnop"[..]));
        send.acknowledge(&mut pool, 9).unwrap();
        pool.release_tail();
        assert_eq!((send.len(), pool.live()), (0, 0));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= type=test
    //= reason=Writes allocate ceil(entries/2) ranges for the RACK ledger's entries plus four temporary slots, without incoming-SACK allocation: every union of blocks whose edges fall on entry boundaries fits. A union of more ranges takes the overflow path (scoreboard cleared, no inference from it): the sender's ledger, not the peer, sizes the record.
    //# When receiving an ACK containing a SACK option, the data sender SHOULD
    //# record the selective acknowledgment for future reference.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-3
    //= type=test
    //= reason=Each Connection owns a Scoreboard; byte-range union persists across ACKs with exact new-byte count.
    //# For a TCP sender to implement the algorithm defined in the next section, it
    //# must keep a data structure to store incoming selective acknowledgment
    //# information on a per connection basis. Such a data structure is commonly
    //# called the "scoreboard".
    //= https://www.rfc-editor.org/rfc/rfc6675#section-3
    //= type=test
    //= reason=Unaligned byte ranges, adjacency, partial ACK trim and duplicates are supported, independent of segment boundaries.
    //# The algorithms presented here allow this, but require the ability to mark
    //# arbitrary sequence number ranges as having been selectively acknowledged.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Update trims ACKed bytes and unions SACKed ranges; total is represented by ranges and newly_sacked delta, not a separate stored scalar.
    //# Given the information provided in an ACK, each octet that is cumulatively
    //# ACKed or SACKed should be marked accordingly in the scoreboard data
    //# structure, and the total number of octets SACKed should be recorded.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= type=test
    //= reason=RFC 2018 calls bit flags one possible implementation. Equivalent range union records every covered octet, including fully covered segments, without literal flag bits or a segment-alignment restriction.
    //# When an acknowledgment segment arrives containing a SACK option, the data
    //# sender will turn on the SACKed bits for segments that have been selectively
    //# acknowledged. More specifically, for each block in the SACK option, the data
    //# sender will turn on the SACKed flags for all segments in the retransmission
    //# queue that are wholly contained within that block. This requires
    //# straightforward sequence number comparisons.
    fn unaligned_union_adjacency_duplicates_and_ack_trim() {
        let mut s = Scoreboard::new();
        assert_eq!((update(&mut s, 10, 500, &[(111, 153), (33, 79)]).newly_sacked, 490 - s.unsacked_bytes(Seq(10), Seq(500))), (88, 88));
        assert_eq!((update(&mut s, 10, 500, &[(70, 120)]).newly_sacked, 490 - s.unsacked_bytes(Seq(10), Seq(500))), (32, 120));
        assert_eq!(s.ranges(), &[(Seq(33), Seq(153))]);
        assert_eq!((update(&mut s, 10, 500, &[(153, 177)]).newly_sacked, update(&mut s, 10, 500, &[(33, 177)]).newly_sacked), (24, 0));
        assert_eq!((update(&mut s, 100, 500, &[]).newly_sacked, s.ranges(), 400 - s.unsacked_bytes(Seq(100), Seq(500))), (0, &[(Seq(100), Seq(177))][..], 77));
        update(&mut s, 177, 500, &[]);
        assert_eq!((s.len, s.unsacked_bytes(Seq(177), Seq(500))), (0, 323));

        // Invalid/reversed/ambiguous/future/straddling blocks.
        for block in [(100, 100), (180, 130), (100, 201), (99, 130), (100, 0x8000_0064), (0x8000_0064, 150), (250, 270)] {
            assert_eq!((update(&mut s, 100, 200, &[block]).newly_sacked, s.len), (0, 0));
        }
        assert_eq!(update(&mut s, 100, 200, &[(170, 201), (130, 157)]).newly_sacked, 27);
        assert_eq!((update(&mut s, 100, 0x8000_0064, &[(140, 160)]), s.len), (UpdateOutcome::default(), 0));
    }

    //= https://www.rfc-editor.org/rfc/rfc2883#section-2
    //= type=test
    //= reason=Verifies D-SACK blocks (below ACK and contained above ACK) are discarded from delivery accounting while subsequent SACK blocks are processed normally.
    //# In this case, the TCP sender will
    //# simply discard any D-SACK blocks, and process the other SACK blocks
    //# in the SACK option field as it normally would.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-5
    //= type=test
    //= reason=Verifies first SACK block below cumulative ACK is classified as duplicate data (D-SACK).
    //# If the SACK
    //# sequence space is less than this cumulative ACK, it is an indication
    //# that the segment identified by the SACK block has been received more
    //# than once by the receiver.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-5
    //= type=test
    //= reason=Compares wire first/second containment before sorting and excludes DSACK block from newly delivered bytes. Future/malformed bounds excluded.
    //# If the sequence space in the first SACK block is greater than the
    //# cumulative ACK, then the sender next compares the sequence space in
    //# the first SACK block with the sequence space in the second SACK
    //# block, if there is one.

    //= https://www.rfc-editor.org/rfc/rfc2883#section-5
    //= type=test
    //= reason=Verifies containment comparison against second SACK block detects above-ACK D-SACK blocks and excludes them from newly_sacked while rejecting non-contained/out-of-bounds pairs.
    //# This comparison can determine if the first
    //# SACK block is reporting duplicate data that lies above the cumulative
    //# ACK.
    #[test]
    fn first_dsack_below_ack_and_contained_above_ack_before_sorting() {
        let mut s = Scoreboard::new();
        let out = update(&mut s, 100, 500, &[(50, 100), (200, 250)]);
        assert_eq!((out.dsack, out.newly_sacked), (true, 50));
        let out = update(&mut s, 100, 500, &[(310, 330), (300, 350), (150, 180)]);
        assert_eq!((out.dsack, out.newly_sacked), (true, 80));
        assert_eq!(update(&mut s, 100, 500, &[(310, 330), (300, 350)]).newly_sacked, 0);
        for blocks in [&[(400, 450), (40, 70)][..], &[(480, 490), (470, 510)], &[(80, 120)]] {
            assert!(!update(&mut s, 100, 500, blocks).dsack);
        }
        let mut s = Scoreboard::new();
        assert_eq!(update(&mut s, 100, 500, &[(510, 520), (500, 530)]), UpdateOutcome::default());
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc2883#section-5
    //= type=test
    //= reason=Detection compares the original first block to the packet ACK, independently of the live trim edge. Reordered ACK regressions distinguish ordinary blocks below snd_una from true below-packet-ACK and contained DSACK, including wrap.
    //# An implementation MUST NOT compare the
    //# sequence space in the SACK block to the TCP state variable snd.una
    //# (which carries the total cumulative ACK), as this may result in the
    //# wrong conclusion if ACK packets are reordered.
    //= https://www.rfc-editor.org/rfc/rfc2883#section-5
    //= type=test
    //= reason=Connection supplies the wire ACK separately from the live cumulative trim edge; reordered ACK SACK evidence is retained without substituting snd_una for DSACK classification.
    //# In order for the sender to check that the first (D)SACK block of an
    //# acknowledgement in fact acknowledges duplicate data, the sender
    //# should compare the sequence space in the first SACK block to the
    //# cumulative ACK which is carried IN THE SAME PACKET.
    fn wrap_update_trim_dsack_and_holes() {
        let (base, mut s) = (u32::MAX - 99, Scoreboard::new());
        assert_eq!(update(&mut s, base, 200, &[(u32::MAX - 49, 50)]).newly_sacked, 100);
        assert_eq!(s.lowest_hole(Seq(base), Seq(200), 30, false), Some((Seq(base), Seq(base + 30))));
        assert_eq!(s.tail_hole(Seq(base), Seq(200), 30), Some((Seq(170), Seq(200))));
        assert_eq!((s.pipe(Seq(base), Seq(200), Seq(base), 100), s.pipe(Seq(base), Seq(200), Seq(u32::MAX - 74), 100)), (200, 225));
        let out = update(&mut s, 10, 200, &[(u32::MAX - 19, 0)]);
        assert_eq!((out.dsack, out.newly_sacked, s.ranges()), (true, 0, &[(Seq(10), Seq(50))][..]));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Tests distinguish exactly 2*SMSS from greater, three distinct ranges from merged adjacency, and bytes strictly above SeqNum; reference oracle also covers wrapping edges.
    //# This routine returns whether the given sequence number is considered to be
    //# lost. The routine returns true when either DupThresh discontiguous SACKed
    //# sequences have arrived above 'SeqNum' or more than (DupThresh - 1) * SMSS
    //# bytes with sequence numbers greater than 'SeqNum' have been SACKed.
    //# Otherwise, the routine returns false.
    fn loss_strict_two_mss_and_three_discontiguous_ranges() {
        let mut s = Scoreboard::new();
        update(&mut s, 0, 1000, &[(100, 300)]);
        assert!(!s.is_lost(Seq(0), 100));
        update(&mut s, 0, 1000, &[(300, 301)]);
        assert!(s.is_lost(Seq(99), 100) && !s.is_lost(Seq(100), 100) && !s.is_lost(Seq(0), u32::MAX));
        s.clear();
        update(&mut s, 0, 1000, &[(100, 101), (200, 201), (300, 301)]);
        assert!(s.is_lost(Seq(99), 100) && !s.is_lost(Seq(101), 100));
        update(&mut s, 0, 1000, &[(101, 200)]);
        assert_eq!((s.len, s.is_lost(Seq(0), 100)), (2, false));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Explicit 348/199/498 pipe expectations include double counted nonlost retransmitted bytes and exclude SACKed bytes.
    //# Note that octets retransmitted without being considered lost are counted
    //# twice by the above mechanism.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Lowest-hole selection honors exclusive retransmit frontier, highest SACK edge and lost_only; tests assert partial hole start, bounded length and no candidate above highest SACK.
    //# (1.a) S2 is greater than HighRxt.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Lowest-hole selection honors exclusive retransmit frontier, highest SACK edge and lost_only; tests assert partial hole start, bounded length and no candidate above highest SACK.
    //# (1.b) S2 is less than the highest octet covered by any received SACK.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Lowest-hole selection honors exclusive retransmit frontier, highest SACK edge and lost_only; tests assert partial hole start, bounded length and no candidate above highest SACK.
    //# (1.c) IsLost (S2) returns true.
    //= https://www.rfc-editor.org/rfc/rfc2018#section-5
    //= type=test
    //= reason=Equivalent byte-range implementation returns only unsacked holes below highest SACK; test excludes ranges at/above the final SACK edge.
    //# Any segment that has the SACKed bit turned off and is less than the highest
    //# SACKed segment is available for retransmission.
    fn pipe_counts_unsacked_only_and_splits_retransmission_at_loss_boundary() {
        let mut s = Scoreboard::new();
        update(&mut s, 0, 600, &[(100, 301), (401, 501)]);
        assert_eq!((s.pipe(Seq(0), Seq(600), Seq(350), 100), s.pipe(Seq(0), Seq(600), Seq(0), 100), s.pipe(Seq(0), Seq(600), Seq(600), 100)), (348, 199, 498));
        assert_eq!(s.lowest_hole(Seq(23), Seq(600), 100, true), Some((Seq(23), Seq(100))));
        assert_eq!(s.lowest_hole(Seq(100), Seq(600), 100, true), None);
        assert_eq!(s.lowest_hole(Seq(330), Seq(600), 100, false), Some((Seq(330), Seq(401))));
        assert_eq!(s.lowest_hole(Seq(501), Seq(600), 100, false), None);
        assert_eq!(s.tail_hole(Seq(0), Seq(600), 30), Some((Seq(570), Seq(600))));
        update(&mut s, 0, 600, &[(501, 600)]);
        assert_eq!((s.tail_hole(Seq(0), Seq(600), 200), s.tail_hole(Seq(0), Seq(600), 0), s.lowest_hole(Seq(0), Seq(600), 0, false)), (Some((Seq(301), Seq(401))), None, None));
    }

    #[test]
    fn overflow_bridge_unsacked_maximal_fresh_and_lost_edge() {
        let mut s = Scoreboard::new();
        for i in 0..64 { assert_eq!(update(&mut s, 0, 1000, &[(2 * i + 1, 2 * i + 2)]).newly_sacked, 1); }
        let out = update(&mut s, 0, 1000, &[(200, 201)]);
        assert_eq!((out, s.len, s.pipe(Seq(0), Seq(1000), Seq(0), 10)), (UpdateOutcome { newly_sacked: 0, dsack: false, dsack_range: None, overflow: true }, 0, 1000));
        assert_eq!((s.lowest_hole(Seq(0), Seq(1000), 10, false), s.tail_hole(Seq(0), Seq(1000), 10)), (None, Some((Seq(990), Seq(1000)))));
        update(&mut s, 0, 1000, &[(100, 200), (300, 400), (500, 600)]);
        assert!(s.is_lost(Seq(0), 100));
        s.clear();
        assert!(!s.is_lost(Seq(0), 100) && s.pipe(Seq(0), Seq(1000), Seq(0), 100) == 1000);

        for i in 0..64 { update(&mut s, 0, 1000, &[(2 * i + 1, 2 * i + 2)]); }
        let out = update(&mut s, 0, 1000, &[(200, 201), (120, 200)]);
        assert_eq!((out.dsack, out.overflow, out.newly_sacked, s.len), (false, false, 77, 60));

        for base in [0, u32::MAX - 150] {
            let seq = |o| Seq(base).wrapping_add(o);
            let mut s = Scoreboard::new();
            let b = [(100, 200), (300, 400)].map(|(l, r)| Some((seq(l).0, seq(r).0)));
            s.update(seq(0), seq(600), &[b[0], b[1], None, None]);
            for &(l, r, exp) in &[(0, 600, 400), (150, 350, 100), (150, 180, 0), (450, 500, 50), (450, 450, 0), (500, 450, 0)] {
                assert_eq!(s.unsacked_bytes(seq(l), seq(r)), exp);
            }
        }

        let (mut s, ack) = (Scoreboard::new(), Seq(u32::MAX - 100));
        let end = ack.wrapping_add(HALF_SPACE - 1);
        s.update(ack, end, &[None; 4]);
        assert_eq!((s.pipe(ack, end, end, 100), s.tail_hole(ack, end, u32::MAX), s.tail_hole(ack, ack, 100), s.pipe(ack, ack, ack, 100), s.tail_hole(ack, ack.wrapping_add(HALF_SPACE), 100)), (u32::MAX - 1, Some((ack, end)), None, 0, None));
        update(&mut s, 100, 300, &[(200, 250)]);
        assert_eq!((s.lowest_hole(Seq(90), Seq(300), 10, false), s.lowest_hole(Seq(100 + HALF_SPACE), Seq(300), 10, false)), (Some((Seq(100), Seq(110))), None));

        // Randomized lost_edge vs is_lost.
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = |n: u32| { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; (rng % u64::from(n)) as u32 };
        for round in 0..400 {
            let base = Seq([0, u32::MAX - 3000, next(u32::MAX)][round % 3]);
            let seq = |o: u32| base.wrapping_add(o);
            let mut s = Scoreboard::new();
            s.update(seq(0), seq(4000), &[None; 4]);
            for _ in 0..next(12) {
                let l = next(3800);
                update(&mut s, seq(0).0, seq(4000).0, &[(seq(l).0, seq(l + 1 + next(150)).0)]);
            }
            for mss in [1, 10, 40, 100, 1000, u32::MAX] {
                let edge = s.lost_edge(mss).distance_from(seq(0));
                for (l, r) in s.holes(seq(0), seq(4000)) {
                    let (l, r) = (l.distance_from(seq(0)), r.distance_from(seq(0)));
                    let lost = s.is_lost(seq(l), mss);
                    assert!(lost == (r <= edge) && (lost || l >= edge));
                }
            }
        }

        // discard_fresh / acknowledge_empty / grown parity.
        let (mut a, mut b) = (Scoreboard::new(), Scoreboard::new());
        a.acknowledge_empty(Seq(100));
        b.update(Seq(100), Seq(500), &[None; 4]);
        assert_eq!((a.ranges(), a.ack, a.fresh), (b.ranges(), b.ack, b.fresh));
        let blocks = [Some((200, 300)), Some((350, 450)), None, None];
        a.update(Seq(100), Seq(500), &blocks);
        b.update(Seq(100), Seq(500), &blocks);
        a.discard_fresh();
        let _ = b.take_fresh();
        assert_eq!(a.take_fresh().map(|(_, n)| n), b.take_fresh().map(|(_, n)| n));
        for i in 0..=FRESH {
            let l = Seq(500 + i as u32 * 2);
            a.note_fresh(l, l.wrapping_add(1));
            b.note_fresh(l, l.wrapping_add(1));
        }
        a = a.grown(a.admitted_entries() + 2).unwrap();
        assert!(a.fresh_len.is_none() && b.take_fresh().is_none());
        a.discard_fresh();
        assert_eq!(a.fresh_len, Some(0));
        let more = [Some((460, 490)), None, None, None];
        a.update(Seq(100), Seq(500), &more);
        b.update(Seq(100), Seq(500), &more);
        a = a.grown(a.admitted_entries() + 2).unwrap();
        let ((af, al), (bf, bl)) = (a.take_fresh().unwrap(), b.take_fresh().unwrap());
        assert_eq!((&af[..al], al), (&bf[..bl], 1));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Exclusive edges translate RFC inclusive byte variables. Independent per-octet oracle checks both additive conditions, SACK exclusion, unaligned edges and wrapping sequence space.
    //# This routine traverses the sequence space from HighACK to HighData and MUST
    //# set the "pipe" variable to an estimate of the number of octets that are
    //# currently in transit between the TCP sender and the TCP receiver.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=holes traverses only unsacked data and zero-initialized sum is compared against independent octet reference.
    //# After initializing pipe to zero, the following steps are taken for each
    //# octet 'S1' in the sequence space between HighACK and HighData that has not
    //# been SACKed:
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Not-lost original unsacked bytes count once in pipe; oracle asserts each byte contribution.
    //# (a) If IsLost (S1) returns false: Pipe is incremented by 1 octet.
    //= https://www.rfc-editor.org/rfc/rfc6675#section-4
    //= type=test
    //= reason=Exclusive high_rxt counts retransmitted unsacked bytes below it in addition to any original count; oracle includes high_rxt cutting a hole.
    //# (b) If S1 <= HighRxt: Pipe is incremented by 1 octet.
    fn interval_pipe_matches_byte_reference_at_unaligned_and_wrapping_edges() {
        for base in [0u32, u32::MAX - 170] {
            let seq = |o| Seq(base).wrapping_add(o);
            let mut s = Scoreboard::new();
            let blocks = [(17, 48), (62, 103), (119, 177), (193, 251)].map(|(a, b)| Some((seq(a).0, seq(b).0)));
            s.update(seq(0), seq(300), &blocks);
            for ack in [0, 20, 62, 90, 177, 201, 251] {
                s.update(seq(ack), seq(300), &[None; 4]);
                for mss in [1, 30, 50, 100, u32::MAX] {
                    for rxt in [0, 19, 63, 150, 249, 300] {
                        let mut reference = 0;
                        for byte in ack..300 {
                            let (mut above_ranges, mut above_bytes) = (0, 0u64);
                            for &(a, b) in s.ranges() {
                                let (st, en) = (a.distance_from(seq(0)).max(byte + 1), b.distance_from(seq(0)));
                                if st < en { above_ranges += 1; above_bytes += u64::from(en - st); }
                            }
                            let lost = above_ranges >= 3 || above_bytes > 2 * u64::from(mss);
                            assert_eq!(s.is_lost(seq(byte), mss), lost);
                            if !s.ranges().iter().any(|&(a, b)| byte >= a.distance_from(seq(0)) && byte < b.distance_from(seq(0))) {
                                reference += u32::from(!lost) + u32::from(byte < rxt);
                            }
                        }
                        assert_eq!(s.pipe(seq(ack), seq(300), seq(rxt), mss), reference);
                    }
                }
            }
        }
    }
}
