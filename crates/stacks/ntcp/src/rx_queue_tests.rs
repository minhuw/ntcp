use super::*;
use crate::test_support::Rng;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

struct Window { queue: RxQueue, capacity: usize }
impl Deref for Window { type Target = RxQueue; fn deref(&self) -> &RxQueue { &self.queue } }
impl DerefMut for Window { fn deref_mut(&mut self) -> &mut RxQueue { &mut self.queue } }

impl Window {
    fn new(start: Seq, capacity: usize) -> Self { Self { queue: RxQueue::new(start), capacity } }
    fn right_edge(&self) -> Seq { self.read_base.wrapping_add(self.capacity as u32) }
    fn insert(&mut self, seq: Seq, payload: &[u8], fin: bool) -> ReceiveOutcome { self.insert_with_push(seq, payload, fin, false) }
    fn insert_with_push(&mut self, seq: Seq, payload: &[u8], fin: bool, push: bool) -> ReceiveOutcome {
        let limit = self.right_edge();
        let out = self.queue.insert(seq, RxPayload::Borrowed(payload), fin, push, limit, |_, _| {});
        self.queue.debug_check();
        out
    }
    fn byte_at(&self, seq: Seq) -> Option<u8> { self.queue.byte_at(seq) }
    fn rx(&mut self, seq: Seq, payload: &[u8]) -> ReceiveOutcome {
        if let Some(first) = self.sack_blocks(4)[0] { self.commit_sack(first); }
        self.commit_report();
        self.record_duplicate(seq, payload.len());
        let behind = self.next().distance_from(seq);
        let skip = if behind < 1 << 31 { (behind as usize).min(payload.len()) } else { 0 };
        self.insert(seq.wrapping_add(skip as u32), &payload[skip..], false)
    }
}

fn held(r: &Window) -> usize { (0..r.capacity).filter(|&o| r.byte_at(r.read_base.wrapping_add(o as u32)).is_some()).count() }

fn assert_ranges(r: &Window) {
    r.debug_check();
    let (mut exp, mut o) = (Vec::new(), r.readable());
    let has = |o: usize| r.byte_at(r.read_base.wrapping_add(o as u32)).is_some();
    while o < r.capacity {
        if !has(o) { o += 1; continue; }
        let s = o;
        while o < r.capacity && has(o) { o += 1; }
        exp.push((r.read_base.wrapping_add(s as u32), r.read_base.wrapping_add(o as u32)));
    }
    for &(l, u) in &exp { assert_eq!((r.block_at(l), r.block_at(u.wrapping_add(u32::MAX))), (Some((l, u)), Some((l, u)))); }
    assert!(r.occupied() == held(r) && r.has_sack_blocks() == (r.dsack.is_some() || !exp.is_empty()) && r.has_sack_blocks() == r.sack_blocks(1)[0].is_some());
}

fn blk(start: Seq, l: u32, u: u32) -> Option<(u32, u32)> { Some((start.wrapping_add(l).0, start.wrapping_add(u).0)) }

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# The numbering
//# scheme of octets within a segment is as follows: the first data octet
//# immediately following the header is the lowest numbered, and the
//# following octets are numbered consecutively.
#[test]
fn merged_report_history_empty_in_order_and_clear() {
    for start in [Seq(0), Seq(u32::MAX - 63)] {
        for limit in [3, 4] {
            let mut r = Window::new(start, 128);
            for o in [10, 30, 50, 70, 90] {
                r.insert(start.wrapping_add(o), b"x", false);
                let first = r.sack_blocks(limit)[0].unwrap();
                r.commit_sack(first); r.commit_report();
            }
            r.insert(start.wrapping_add(49), &[1; 42], false);
            let (bridge, hist) = (r.sack_blocks(limit), r.reported);
            assert_eq!((r.sack_blocks(limit), r.reported), (bridge, hist));
            r.commit_sack(bridge[0].unwrap()); r.commit_report();
            r.insert(start.wrapping_add(110), b"x", false);
            let rep = r.sack_blocks(limit);
            assert_eq!((&rep[..3], rep[3]), (&[blk(start, 110, 111), blk(start, 49, 91), blk(start, 30, 31)][..], (limit == 4).then(|| blk(start, 10, 11)).flatten()));
        }
    }
    let (start, mut out) = (Seq(u32::MAX - 1), [0; 3]);
    let mut r = Window::new(start, 8 * 1024 * 1024);
    assert_eq!((held(&r), r.out_of_order_end(), r.sack_blocks(4)), (0, None, [None; 4]));
    r.insert(start, b"abc", false);
    assert!(r.byte_at(start.wrapping_add(2)) == Some(b'c') && held(&r) == 3 && r.out_of_order_end().is_none() && r.insert(start.wrapping_add(3), &[], true).fin);
    assert_eq!((r.read(&mut out), out, r.find_pending(r.read)), (3, *b"abc", None));

    let mut r = Window::new(start, 64);
    r.insert(start.wrapping_add(40), b"x", false);
    assert!(!r.insert(start.wrapping_add(3), &[], true).fin && r.fin_sequence.is_none() && r.out_of_order_end() == Some(start.wrapping_add(41)));

    let mut r = Window::new(Seq(u32::MAX - 3), 17);
    for complete in [false, true] {
        let s = r.next();
        r.insert_with_push(s, b"ab", false, true); r.read(&mut [0; 1]);
        r.insert_with_push(s.wrapping_add(5), b"old", true, true); r.record_duplicate(s.wrapping_add(5), 3);
        if complete { r.insert(s.wrapping_add(2), b"cde", false); assert!(r.eof()); }
        r.clear();
        assert!((r.storage(), r.rmem(), held(&r), r.fin_sequence, r.sack_blocks(4)) == (0, 0, 0, None, [None; 4]) && !r.has_data() && !r.eof() && !r.take_push());
        r.reset_start(Seq(100)).unwrap();
        let mut out = [0xaa; 17];
        assert_eq!((r.read(&mut out), r.insert(Seq(100), b"new", false).new_bytes, r.take_push()), (0, 3, false));
        assert_eq!((r.read(&mut out), &out[..3], &out[3..]), (3, &b"new"[..], &[0xaa; 14][..]));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Ordinary SACK selects newest contiguous retained union first, except arrivals advancing the cumulative frontier. RFC 2883 DSACK is a separate first-block extension, not asserted as ordinary RFC 2018 behavior.
//# * The first SACK block (i.e., the one immediately following the kind and
//# length fields in the option) MUST specify the contiguous block of data
//# containing the segment which triggered this ACK, unless that segment
//# advanced the Acknowledgment Number field in the header.
//= https://www.rfc-editor.org/rfc/rfc2018#section-4
//= type=test
//= reason=Four successful first-block anchors provide report history; anchors resolve through the out-of-order runs after merges and cumulative advancement. Encoding failure does not change history.
//# * The SACK option SHOULD be filled out by repeating the most recently
//# reported SACK blocks (based on first SACK blocks in previous SACK options)
//# that are not subsets of a SACK block already included in the SACK option
//# being constructed.
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Gap filling advances cumulative frontier and removes consumed ordinary SACK ranges; test follows section-7 examples.
//# When missing segments are received, the data receiver acknowledges the data
//# normally by advancing the left window edge in the Acknowledgement Number
//# Field of the TCP header. The SACK option does not change the meaning of the
//# Acknowledgement Number field.
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Ordinary emitted ranges represent queued contiguous non-frontier data, not holes or FIN; focused examples assert full edges and coalescing.
//# This option contains a list of some of the blocks of contiguous sequence
//# space occupied by data that has been received and queued within the window.
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Receive ranges begin at first retained byte, as asserted by RFC example edges.
//# This is the first sequence number of this block.
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Ranges use exclusive right edges; example tests assert last+1 and merges.
//# This is the sequence number immediately following the last sequence number
//# of this block.
//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Ordinary ranges coalesce adjacent retained bytes and exclude contiguous frontier. DSACK extension is not an ordinary isolated block.
//# Each block represents received bytes of data that are contiguous and
//# isolated; that is, the bytes just below the block, (Left Edge of Block - 1),
//# and just above the block, (Right Edge of Block), have not been received.
fn sack_rfc2018_examples_repeat_recent_blocks_and_merge() {
    let mut r = Window::new(Seq(5000), 4000);
    for seq in (5500..9000).step_by(500) {
        r.insert(Seq(seq), &[1; 500], false);
        assert_eq!((r.next(), r.sack_blocks(3)), (Seq(5000), [Some((5500, seq + 500)), None, None, None]));
        assert_ranges(&r);
    }
    r.insert(Seq(5000), &[2; 500], false);
    assert_eq!((r.next(), r.sack_blocks(4)), (Seq(9000), [None; 4]));

    let mut r = Window::new(Seq(5000), 4000);
    r.insert(Seq(5000), &[1; 500], false);
    for (seq, blocks) in [
        (6000, [Some((6000, 6500)), None, None, None]),
        (7000, [Some((7000, 7500)), Some((6000, 6500)), None, None]),
        (8000, [Some((8000, 8500)), Some((7000, 7500)), Some((6000, 6500)), None]),
    ] {
        r.insert(Seq(seq), &[1; 500], false);
        assert_eq!((r.next(), r.sack_blocks(3), r.sack_blocks(1)), (Seq(5500), blocks, [blocks[0], None, None, None]));
        assert_ranges(&r); r.commit_sack(blocks[0].unwrap()); r.commit_report();
    }
    r.insert(Seq(6500), &[2; 500], false);
    assert_eq!(r.sack_blocks(3), [Some((6000, 7500)), Some((8000, 8500)), None, None]);
    r.insert(Seq(5500), &[2; 500], false);
    assert_eq!((r.next(), r.sack_blocks(3)), (Seq(7500), [Some((8000, 8500)), None, None, None]));
    assert_ranges(&r);

    for start in [Seq(0), Seq(u32::MAX - 9), Seq(u32::MAX - 65540)] {
        let mut r = Window::new(start, 70000);
        for o in [65536, 10, 30, 20, 40] { r.rx(start.wrapping_add(o), b"ab"); assert_ranges(&r); }
        let b = |l, u| blk(start, l, u);
        assert_eq!((r.sack_blocks(0), r.sack_blocks(3), r.sack_blocks(99)), ([None; 4], [b(40, 42), b(20, 22), b(30, 32), None], [b(40, 42), b(20, 22), b(30, 32), b(10, 12)]));
        r.rx(start.wrapping_add(12), &[b'x'; 18]);
        assert_eq!(r.sack_blocks(4), [b(20, 22), b(10, 32), b(40, 42), b(65536, 65538)]);
        r.clear_dsack();
        assert_eq!(r.sack_blocks(4), [b(10, 32), b(40, 42), b(65536, 65538), None]);
        r.rx(start, &[b'y'; 10]);
        assert_eq!((r.next(), r.sack_blocks(4), r.read(&mut [0; 32])), (start.wrapping_add(32), [b(40, 42), b(65536, 65538), None, None], 32));
        r.rx(start.wrapping_add(32), &[b'z'; 8]);
        assert_eq!(r.sack_blocks(4), [b(65536, 65538), None, None, None]);
        assert_ranges(&r);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Connection input with data or FIN clears prior D-SACK after clock validation and before all protocol drops; Endpoint rejects checksum-invalid packets before this boundary. A pure ACK takes no sequence space and leaves the report to the next ACK, as in Linux. Only SACK-negotiated, validated duplicate text records a new interval; FIN/control is not duplicate data. Packet batching tests cover rejected ACK/sequence, missing TS and PAWS-stale supersession across wrap, while a pure ACK and output failure without new arrival preserve the report.
//# (1) A D-SACK block is only used to report a duplicate contiguous
//# sequence of data received by the receiver in the most recent packet.
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Records raw duplicate start/exclusive end before trimming, including already-read cumulative bytes and wrap.
//# (3) The left edge of the D-SACK block specifies the first sequence
//# number of the duplicate contiguous sequence, and the right edge of
//# the D-SACK block specifies the sequence number immediately following
//# the last sequence in the duplicate contiguous sequence.
fn dsack_raw_prefix_after_read_latest_packet_and_commit() {
    for start in [Seq(100), Seq(u32::MAX - 3)] {
        let (mut r, mut out) = (Window::new(start, 16), [0; 2]);
        r.rx(start, b"abcdefgh"); assert_eq!(r.read(&mut [0; 8]), 8);
        r.rx(start, b"XXXXXXXX");
        let old = blk(start, 0, 8);
        assert_eq!((r.sack_blocks(4), r.sack_blocks(4)), ([old, None, None, None], [old, None, None, None]));
        r.clear_dsack(); assert_eq!(r.sack_blocks(4), [None; 4]);
        assert_eq!((r.rx(start.wrapping_add(6), b"XXij").new_bytes, r.sack_blocks(4)[0]), (2, blk(start, 6, 8)));
        assert_eq!((r.read(&mut out), &out), (2, b"ij"));
        r.rx(start.wrapping_add(1), b"XX"); assert_eq!(r.sack_blocks(1)[0], blk(start, 1, 3));
        r.rx(start.wrapping_add(10), b"k"); assert_eq!(r.sack_blocks(4), [None; 4]);
        r.insert(start.wrapping_add(11), b"", true);
        r.record_duplicate(start.wrapping_add(11), 1); assert_eq!(r.sack_blocks(4), [None; 4]);
        r.record_duplicate(start.wrapping_add(10), 2); assert_eq!(r.sack_blocks(4)[0], blk(start, 10, 11));
        r.record_duplicate(start, 0); assert_eq!(r.sack_blocks(4), [None; 4]);
    }
}

//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Verifies enclosing non-contiguous block is emitted as second SACK block after an above-ACK D-SACK block across normal and wrapping sequences.
//# If the duplicate segment is part of a larger block
//# of non-contiguous data in the receiver's data queue, then the
//# following SACK block should be used to specify this larger block.

//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Verifies additional retained non-contiguous runs populate remaining SACK option slots after the D-SACK and containing blocks.
//# Additional SACK blocks can be used to specify additional non-
//# contiguous blocks of data, as specified in RFC 2018.

//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Above-ACK DSACK emits full containing range second; one-slot budget declines that duplicate report and emits ordinary enclosing block instead, avoiding ambiguous DSACK. Conditional rule applies only if DSACK actually reported.
//# (4) If the D-SACK block reports a duplicate contiguous sequence from
//# a (possibly larger) block of data in the receiver's data queue above
//# the cumulative acknowledgement, then the second SACK block in that
//# SACK option should specify that (possibly larger) block of data.

//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Remaining available slots contain other retained ranges (at most four total/three with padded TS); ordinary RFC2018 reporting resource gaps remain separate TODOs.
//# (5) Following the SACK blocks described above for reporting duplicate
//# segments, additional SACK blocks can be used for reporting additional
//# blocks of data, as specified in RFC 2018.

//= https://www.rfc-editor.org/rfc/rfc2883#section-4.2
//= type=test
//= reason=Verifies Section 4 D-SACK reporting guidelines (first D-SACK block, containing second block, additional blocks) apply uniformly to partial duplicate segments above, advancing, and straddling cumulative ACK.
//# The guidelines in Section 4 above apply to
//# reporting partial as well as full duplicate segments.

//= https://www.rfc-editor.org/rfc/rfc2883#section-4.2
//= type=test
//= reason=First raw prefix/earliest retained-range overlap wins; erratum365 fixes illustrative second arrival to 2500-2999 and existing example6 test matches it.
//# When the SACK option is used for reporting partial duplicate
//# segments, the first D-SACK block reports the first duplicate sub-
//# segment.  If the data packet being acknowledged contains multiple
//# partial duplicate sub-segments, then only the first such duplicate
//# sub-segment is reported in the SACK option.
#[test]
fn dsack_first_duplicate_region_and_containing_full_range() {
    let mut r = Window::new(Seq(1000), 4000);
    for (s, b) in [(3500, b'a'), (1500, b'b'), (2500, b'c')] { r.rx(Seq(s), &[b; 500]); }
    r.rx(Seq(1500), &[b'x'; 1500]);
    assert_eq!(r.sack_blocks(3), [Some((1500, 2000)), Some((1500, 3000)), Some((3500, 4000)), None]);
    assert_ranges(&r); r.clear_dsack();
    assert_eq!(r.sack_blocks(4), [Some((1500, 3000)), Some((3500, 4000)), None, None]);
    for (s, n, b, exp) in [
        (1800, 100, b'x', [Some((1800, 1900)), Some((1500, 3000)), Some((3500, 4000)), None]),
        (1000, 600, b'y', [Some((1500, 1600)), Some((3500, 4000)), None, None]),
    ] {
        r.rx(Seq(s), &alloc::vec![b; n]);
        assert_eq!(r.sack_blocks(4), exp);
    }
    r.rx(Seq(2800), &[b'z'; 800]);
    assert_eq!(r.sack_blocks(4)[0], Some((2800, 3000)));

    for start in [Seq(1000), Seq(u32::MAX - 12)] {
        let mut r = Window::new(start, 64);
        r.rx(start.wrapping_add(10), &[b'x'; 10]); r.rx(start.wrapping_add(12), &[b'x'; 3]);
        let (cont, dup) = (blk(start, 10, 20), blk(start, 12, 15));
        assert_eq!((r.sack_blocks(0), r.sack_blocks(1), r.sack_blocks(2)), ([None; 4], [cont, None, None, None], [dup, cont, None, None]));
        r.rx(start, &[b'y'; 10]); r.record_duplicate(start.wrapping_add(12), 3);
        assert_eq!(r.sack_blocks(1), [dup, None, None, None]);
        r.clear_dsack(); assert_eq!(r.sack_blocks(1), [None; 4]);
    }
}

// An output that never left gives back what it took, but not a report of what was pruned while it waited.
#[test]
fn an_output_taken_back_reports_only_what_is_still_held() {
    for start in [Seq(1000), Seq(u32::MAX - 12)] {
        // What came last: a segment, a second copy of it, or the end of it again; `held` octets survive.
        for (again, held) in [(None, 0), (Some((20, 4)), 0), (Some((20, 4)), 2), (Some((22, 2)), 2), (Some((10, 4)), 0), (Some((0, 4)), 0)] {
            let mut r = Window::new(start, 64);
            let at = |o: u32| start.wrapping_add(o);
            for (o, len) in [(0, 4), (10, 4), (20, 2), (22, 2)] { r.insert(at(o), &[b'x'; 4][..len], false); }
            if let Some((o, len)) = again { r.record_duplicate(at(o), len); }
            let before = (r.sack_blocks(4), r.reported, r.dsack, r.report_debt, r.pending_first, r.anchors.clone());
            let undo = r.output_undo();
            let send = |r: &mut Window| { let first = r.sack_blocks(4)[0].unwrap(); r.commit_sack(first); r.commit_report(); };
            send(&mut r);
            r.restore_output(undo);
            r.debug_check();
            assert_eq!((r.sack_blocks(4), r.reported, r.dsack, r.report_debt, r.pending_first, r.anchors.clone()), before);

            send(&mut r);
            assert_eq!(r.prune_ofo_device(0).0.frames, 0);
            for _ in 0..if held == 2 { 1 } else { 2 } { let mut p = Pruned::default(); r.prune_ofo_last(&mut p); r.finish_prune(p); }
            r.restore_output(undo);
            r.debug_check();
            let has = |o: u32| o < 4 || (10..14).contains(&o) || (20..20 + held).contains(&o);
            for (l, u) in r.sack_blocks(4).into_iter().flatten() {
                let (l, u) = (Seq(l).distance_from(start), Seq(u).distance_from(start));
                assert!((l..u).all(has), "{again:?}, {held} octets left: {l}..{u} is not held");
            }
            // All that is left is told, and then the ACKs end.
            for _ in 0..8 { r.commit_report(); r.debug_check(); }
            assert!(!r.has_pending_report() && r.pending_first.is_none());
        }
    }
}

// A segment joins runs whose reports have waited since the number last moved. An ACK tells of that
// segment, and then the number moves again: the joined run owes one more report, not one for each part.
#[test]
fn a_joined_run_owes_one_report_when_the_number_moves() {
    for start in [Seq(1000), Seq(u32::MAX - 12)] {
        let mut r = Window::new(start, 64);
        let put = |r: &mut Window, o: u32, bytes: &[u8]| { r.insert(start.wrapping_add(o), bytes, false); r.debug_check(); r.report_debt };
        for o in [4, 8, 12, 20] { put(&mut r, o, b"ee"); }
        assert_eq!(put(&mut r, 0, b"ee"), 4);
        assert_eq!(put(&mut r, 6, b"ee"), 5);
        r.commit_report(); r.debug_check();
        assert_eq!((put(&mut r, 2, b"e"), r.readable()), (3, 3));
        for left in [2, 1, 0] { r.commit_report(); r.debug_check(); assert_eq!(r.report_debt, left); }
        assert!(r.anchors.is_empty());
    }
}

#[test]
fn report_debt_random_insertion_alternating_gaps_and_bounded_recency() {
    let mut r = Window::new(Seq(u32::MAX - 7), 17);
    for _ in 0..8 {
        let (s, mut out) = (r.next(), [0; 17]);
        for o in (1..17).step_by(2) { assert_eq!(r.insert(s.wrapping_add(o), b"a", false).new_bytes, 1); }
        r.insert(s, &[b'b'; 17], false);
        assert!(r.read(&mut out) == 17 && out.iter().enumerate().all(|(i, &b)| b == if i % 2 == 0 { b'b' } else { b'a' }));
        assert!(r.reported == [None; 4] && r.report_debt == 1 && r.sack_blocks(4) == [None; 4]);
    }
    r.commit_report();
    assert!(!r.has_pending_report() && r.storage_less_spare() == 0);
    // The ACK that tells the new number leaves nothing behind of the segments below it, read or not.
    let s = r.next();
    for o in [2, 4, 6, 0] { r.insert(s.wrapping_add(o), b"cc", false); }
    r.commit_report();
    assert!(!r.has_pending_report() && r.anchors.is_empty() && !r.rooted && r.readable() == 8);
    r.read(&mut [0; 8]);
    // Nor does it when what lay beyond another gap is dropped for lack of memory before it leaves.
    let s = r.next();
    for o in [2, 4, 8, 0] { r.insert(s.wrapping_add(o), b"dd", false); }
    assert_eq!(r.prune_ofo(s, 0, true).frames, 1);
    r.commit_report();
    assert!(!r.has_pending_report() && r.anchors.is_empty() && !r.rooted && r.pending_first.is_none());
    r.read(&mut [0; 6]);

    for cap in [61, 64, 256] {
        let (start, mut r) = (Seq(u32::MAX - 40), Window::new(Seq(u32::MAX - 40), cap));
        let stream: Vec<u8> = (0..20_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        let (mut seen, mut rng, mut del, mut out) = (alloc::vec![false; stream.len()], Rng::new(7), Vec::new(), alloc::vec![0; cap]);
        while del.len() < stream.len() {
            let (base, front) = (del.len(), del.len() + r.readable());
            let (from, len) = if rng.usize(3) == 0 { (front + 1 + rng.usize(12), 1 + rng.usize(8)) } else { (front, 1 + rng.usize(24)) };
            let end = (from + len).min(base + cap).min(stream.len());
            if from < end {
                let fresh = (from..end).filter(|&i| !seen[i]).count();
                assert_eq!(r.insert_with_push(start.wrapping_add(from as u32), &stream[from..end], false, rng.bool()).new_bytes, fresh);
                seen[from..end].fill(true);
            }
            let n = r.read(&mut out[..rng.usize(cap + 1)]);
            del.extend_from_slice(&out[..n]);
        }
        assert_eq!((del, r.readable()), (stream, 0));
    }

    for cap in [64, 255, 256, 8192] {
        let (start, mut r, mut out) = (Seq(u32::MAX - 64), Window::new(Seq(u32::MAX - 64), cap), alloc::vec![0; cap]);
        for o in (1..cap).step_by(2) {
            let res = r.insert_with_push(start.wrapping_add(o as u32), b"a", false, true);
            assert!(res.new_bytes == 1 && !res.sack_overflow && r.sack_blocks(4)[0] == blk(start, o as u32, o as u32 + 1));
        }
        assert_ranges(&r);
        for o in (0..cap).step_by(2) { assert_eq!(r.insert(start.wrapping_add(o as u32), b"b", false).new_bytes, 1); }
        assert!(r.readable() == cap && r.take_push() && r.sack_blocks(4) == [None; 4] && r.read(&mut out) == cap);
        assert!(out.iter().enumerate().all(|(i, &b)| b == if i % 2 == 0 { b'b' } else { b'a' }) && !r.has_data() && r.storage_less_spare() == 0 && r.rmem() == 0);
        let n = r.next(); r.insert(n, b"abc", false); r.read(&mut out[..3]);
        let n = r.next(); r.insert(n.wrapping_add(33), b"xyz", true); r.insert(n, &[b'q'; 33], false);
        assert!(r.eof() && r.read(&mut out) == 36);
    }

    let (mut r, mut rng) = (Window::new(Seq(u32::MAX - 10), 256), Rng::new(1));
    for _ in 0..4000 {
        let s = r.next().wrapping_add(rng.u32(260));
        r.rx(s, &[b'x'; 3]); assert_ranges(&r);
        if rng.usize(8) == 0 { let n = r.next(); r.rx(n, b"abc"); r.read(&mut [0; 16]); assert_ranges(&r); }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# If a segment's contents straddle the boundary between old and new, only the new
//# parts are processed.
fn wraps_trims_overlaps_and_reuses_read_credit() {
    let (start, mut out) = (Seq(u32::MAX - 2), [0; 8]);
    let mut r = Window::new(start, 6);
    let o = r.insert(start.wrapping_add(2), b"cdefgh", false);
    assert!(o.new_bytes == 4 && o.out_of_order && !o.advanced);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //= type=test
    //# Segments with higher beginning sequence numbers SHOULD be held for later
    //# processing (SHLD-31).
    assert_eq!((r.readable(), held(&r)), (0, 4));
    let o = r.insert(start.wrapping_add(u32::MAX), b"!abXYZ", false);
    assert!(o.new_bytes == 2 && o.advanced && (r.next(), r.right_edge()) == (Seq(3), Seq(3)));
    assert_eq!((r.insert(start, b"XXXXXX", false).new_bytes, r.insert(r.right_edge(), b"g", false).new_bytes), (0, 0));
    assert_eq!((r.read(&mut out[..2]), &out[..2], r.next(), r.right_edge(), r.insert(Seq(3), b"ghi", false).new_bytes), (2, &b"ab"[..], Seq(3), Seq(5), 2));
    assert!(r.read(&mut out) == 6 && &out[..6] == b"cdefgh" && r.read(&mut out) == 0 && (r.next(), held(&r)) == (Seq(5), 0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
//= type=test
//# while the FIN is considered to occur after the last actual data octet in a segment
//# in which it occurs.
fn pending_fin_waits_for_gap_and_only_consumes_once() {
    let (mut r, mut out) = (Window::new(Seq(u32::MAX - 1), 8), [0; 8]);
    assert!(r.can_reset_start());
    let p = r.insert(Seq(0), b"cd", true);
    assert!(p.new_bytes == 2 && p.out_of_order && !p.fin && !p.advanced && r.fin_sequence == Some(Seq(2)));
    assert!(r.has_fin() && !r.can_reset_start() && !r.eof());
    assert!(!r.insert(Seq(2), b"", true).fin && r.insert(Seq(2), b"ignored", false).new_bytes == 0);
    let c = r.insert(Seq(u32::MAX - 1), b"abXXtail", false);
    assert!(c.new_bytes == 2 && c.advanced && c.fin && !c.out_of_order && r.next() == Seq(3) && r.eof() && r.has_fin() && !r.can_reset_start());
    let dup = r.insert(Seq(2), b"", true);
    assert!(dup.out_of_order);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4
    //= type=test
    //# one and only one copy of the control will be acted upon
    assert!(!dup.fin && !dup.advanced && r.insert(Seq(3), b"x", true).new_bytes == 0);
    assert!(r.read(&mut out[..1]) == 1 && out[0] == b'a' && r.read(&mut out) == 3 && &out[..3] == b"bcd" && r.next() == Seq(3) && r.eof() && r.reset_start(Seq(100)).is_err());

    let mut r = Window::new(Seq(u32::MAX - 1), 8);
    r.insert(Seq(u32::MAX - 1), b"abcde", false); assert_eq!(r.read(&mut out[..5]), 5);
    let o = r.insert_with_push(Seq(3), b"fghijk", true, true);
    assert!(o.new_bytes == 6 && o.fin && o.advanced && !o.out_of_order && r.eof() && r.take_push() && (r.next(), r.fin_sequence) == (Seq(10), Some(Seq(9))));
    assert!(!r.insert(Seq(9), b"", true).fin && r.read(&mut out) == 6 && &out[..6] == b"fghijk" && r.storage_less_spare() == 0);

    let mut r = Window::new(Seq(10), 8); r.insert(Seq(14), b"e", false);
    for pos in [9, 12, 14, 18] { assert!(!r.insert(Seq(pos), b"", true).fin && r.fin_sequence.is_none()); }
    r.insert(Seq(15), b"", true);
    for pos in [12, 16] { r.insert(Seq(pos), b"", true); assert_eq!(r.fin_sequence, Some(Seq(15))); }
    assert!(r.insert(Seq(10), b"abcde", false).fin && r.next() == Seq(16) && r.read(&mut out) == 5 && &out[..5] == b"abcde");

    let mut r = Window::new(Seq(0), 4); r.insert(Seq(0), b"abcd", true);
    assert!(r.fin_sequence.is_none() && !r.insert(Seq(2), b"", true).fin && r.read(&mut out[..1]) == 1);
    let o = r.insert(Seq(4), b"", true); assert!(o.fin && o.advanced && r.readable() == 3);

    let mut r = Window::new(Seq(10), 6); r.insert(Seq(14), b"e", true); r.insert(Seq(10), b"ab", false);
    assert!(r.read(&mut out) == 2 && &out[..2] == b"ab" && (r.next(), r.right_edge()) == (Seq(12), Seq(18)));
    assert_eq!(r.insert(Seq(15), b"xyz", false).new_bytes, 0);
    let c = r.insert(Seq(12), b"cd", false);
    assert!(c.fin && c.advanced && r.read(&mut out) == 3 && &out[..3] == b"cde" && r.next() == Seq(16));
}

#[test]
fn capacity_wrap_peek_reset_and_push_bounds() {
    let mut r = Window::new(Seq(u32::MAX - 8), 8192);
    assert!(r.storage() == 0 && !r.has_data() && r.reset_start(Seq(10)).is_ok());
    r.insert(Seq(12), b"cd", false); assert!(r.has_data() && r.reset_start(Seq(20)).is_err());
    r.insert(Seq(10), b"ab", false); assert!(r.read(&mut [0; 4]) == 4 && !r.has_data() && r.storage_less_spare() == 0 && r.reset_start(Seq(20)).is_ok());

    let mut r = Window::new(Seq(0), 2); assert_eq!(r.reset_start(Seq(10)), Ok(()));
    let (o, rej) = (r.insert(Seq(42), b"", false), r.insert(Seq(42), b"x", false));
    assert!((o.new_bytes, o.advanced, o.fin, o.out_of_order, rej.out_of_order, rej.new_bytes) == (0, false, false, false, true, 0));
    r.insert(Seq(11), b"b", false); assert!(r.reset_start(Seq(20)).is_err());
    r.insert(Seq(10), b"a", false); assert!(r.reset_start(Seq(20)).is_err() && r.read(&mut []) == 0 && r.read(&mut [0; 2]) == 2 && r.reset_start(Seq(20)).is_ok());
    r.insert(Seq(21), b"", true); assert!(r.reset_start(Seq(30)).is_err());
    let mut r = Window::new(Seq(7), 1); let o = r.insert(Seq(7), b"", true);
    assert!(o.fin && o.advanced && !o.out_of_order && r.next() == Seq(8) && r.read(&mut [0]) == 0);

    for cap in (1..=9).chain([15, 17, 63, 65, 70, 127, 129]) {
        let (mut r, pay, mut out) = (Window::new(Seq(u32::MAX - 3), cap), (0..cap).map(|i| i as u8).collect::<Vec<_>>(), alloc::vec![0; cap]);
        for _ in 0..3 {
            let (s, last) = (r.next(), r.next().wrapping_add(cap as u32 - 1));
            r.insert_with_push(last, &pay[cap - 1..], false, true);
            assert_eq!(r.insert_with_push(last, b"!", false, true).new_bytes, 0);
            r.insert(s, &pay, false);
            assert!(r.take_push() && !r.take_push() && r.insert(r.right_edge(), b"!", false).new_bytes == 0);
            assert_ranges(&r);
            assert!(r.read(&mut out[..1]) == 1 && out[0] == pay[0]);
            let n = r.next();
            assert!(r.insert(n, b"z", false).new_bytes == 1 && !r.take_push() && r.read(&mut out) == cap && &out[..cap - 1] == &pay[1..] && out[cap - 1] == b'z' && r.storage_less_spare() == 0);
        }
        let (s, fin) = (r.next(), r.next().wrapping_add(cap as u32 - 1));
        r.insert(fin, b"", true); r.insert_with_push(s, &pay[..cap - 1], false, true);
        assert!(r.eof() && r.next() == fin.wrapping_add(1) && r.read(&mut out) == cap - 1 && &out[..cap - 1] == &pay[..cap - 1] && r.storage_less_spare() == 0);
    }

    let mut r = Window::new(Seq(100), 8);
    r.insert(Seq(100), b"abcdef", false); assert_eq!(r.read(&mut [0; 5]), 5);
    r.insert(Seq(106), b"ghij", false); r.insert(Seq(112), b"z", false);
    let snap = |q: &RxQueue| ((q.next(), q.readable(), q.eof(), q.has_data(), q.out_of_order_end(), q.has_sack_blocks(), q.dsack_pending(), q.has_pending_report(), q.read_base, q.occupied()), (q.fin_sequence, q.latest, q.reported, q.report_debt, q.pending_first, q.dsack, q.pushed, q.storage(), q.rmem()));
    let (before, mut out) = (snap(&r.queue), [0; 16]);
    for _ in 0..2 { assert!(r.peek(&mut out) == 5 && &out[..5] == b"fghij" && snap(&r.queue) == before); }
    assert!(r.read(&mut out) == 5 && &out[..5] == b"fghij" && r.peek(&mut out) == 0);

    let mut r = Window::new(Seq(u32::MAX - 1), 64);
    for _ in 0..3 {
        let s = r.next();
        for o in (1..64).step_by(2) { r.insert_with_push(s.wrapping_add(o), b"x", false, true); assert!(!r.take_push()); }
        for o in (0..64).step_by(2) { r.insert_with_push(s.wrapping_add(o), b"y", false, false); assert!(r.take_push()); }
        assert!(!r.take_push() && r.read(&mut [0; 64]) == 64 && r.storage_less_spare() == 0);
    }
    let s = r.next(); r.insert_with_push(s.wrapping_add(3), b"d", false, false);
    r.insert_with_push(s.wrapping_add(2), b"cd", false, true); assert!(!r.take_push());
    r.insert_with_push(s, b"ab", false, false); assert!(r.take_push());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
//= type=test
//# A TCP receiver MAY pass a received PSH bit to the application layer via
//# the PUSH flag in the interface (MAY-17), but it is not required
fn duplicate_out_of_order_text_can_introduce_push() {
    for start in [Seq(100), Seq(u32::MAX - 3)] {
        let (mut r, mut out) = (Window::new(start, 8), [0; 8]);
        r.insert_with_push(start.wrapping_add(4), b"efgh", false, false);
        assert!(r.insert_with_push(start.wrapping_add(4), b"efgh", false, true).new_bytes == 0 && !r.take_push());
        r.insert_with_push(start, b"abcd", false, false); assert!(r.take_push() && !r.take_push());
        r.insert_with_push(start.wrapping_add(4), b"efgh", false, true);
        assert!(!r.take_push() && r.read(&mut out) == 8 && &out == b"abcdefgh");
        r.insert_with_push(start.wrapping_add(4), b"efgh", false, true);
        r.insert_with_push(r.next(), b"", false, true);
        assert!(!r.take_push() && r.storage_less_spare() == 0);
    }
    for (tail, fin, extra, exp_fin, exp_len) in [
        (&b"efgh"[..], false, true, None, 8),
        (b"ef", true, false, Some(Seq(106)), 6),
    ] {
        let mut r = Window::new(Seq(100), 8);
        r.insert(Seq(104), tail, fin);
        r.insert_with_push(Seq(104), if extra { b"efghi" } else { b"efgh" }, false, true);
        if extra { r.insert_with_push(Seq(106), b"", true, true); }
        r.insert(Seq(100), b"abcd", false);
        assert!(r.fin_sequence == exp_fin && !r.take_push() && r.eof() == fin && r.read(&mut [0; 8]) == exp_len);
    }
}
