extern crate std;
use super::*;
use crate::test_support::{drain_endpoint, establish_endpoints, poll_packet};
use crate::{MemoryCounters, rx_queue::RX_ENTRY_TRUESIZE};
use ntcp_buffer::RxFrame;
use std::vec::Vec;

fn cfg(receive: usize, sack: bool) -> EndpointConfig {
    EndpointConfig {
        max_connections: 8, max_listeners: 1,
        connection: ConnectionConfig { nagle: false, sack, timestamps: false, delayed_ack_us: 0, receive_capacity: receive, ..Default::default() },
        ..Default::default()
    }
}
fn pair(receive: usize, sack: bool) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) { establish_endpoints(cfg(1 << 20, sack), cfg(receive, sack), 0) }
fn segments(a: &mut Endpoint, client: ConnectionId, count: usize, size: usize) -> Vec<(IpMetadata, Vec<u8>)> {
    (0..count).map(|k| {
        a.write(client, &std::vec![k as u8; size]).unwrap();
        let sent = drain_endpoint(a, 0); assert_eq!(sent.len(), 1);
        (sent[0].0.ip, sent[0].1.clone())
    }).collect()
}
fn rmem(b: &Endpoint, s: ConnectionId) -> usize { b.slot(s).unwrap().connection.receive_queue().rmem() }
fn window(b: &[u8]) -> u16 { u16::from_be_bytes([b[14], b[15]]) }
fn counters(b: &Endpoint) -> MemoryCounters {
    let a = b.memory_counters();
    MemoryCounters { prune_called: a.prune_called, rcv_pruned: a.rcv_pruned, ofo_pruned: a.ofo_pruned, rcv_collapsed: a.rcv_collapsed, rcv_queue_drops: a.rcv_queue_drops, ofo_drops: a.ofo_drops, ..Default::default() }
}

#[test]
fn gro_takes_the_whole_frame_charge_or_nothing() {
    let config = EndpointConfig { max_connections: 1, max_buffer_bytes: usize::MAX, ..Default::default() };
    let mut ep = Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
    let low = ep.buffer_memory().low as u64;
    // Only the accounting sees these sizes. On 32-bit targets the last two would narrow to 0 and 1.
    for charge in [1, low, low + 1, 1 << 32, (1 << 32) + 1] {
        let taken = ep.take_gro_run(charge);
        if charge > low {
            assert!(taken.is_none(), "took {taken:?} for {charge} octets");
        } else {
            let bytes = ep.buffer_bytes();
            assert_eq!(bytes as u64, charge);
            ep.settle_taken::<false>(taken.unwrap(), 0, bytes);
            assert_eq!(ep.buffer_bytes(), bytes);
            ep.recharge(bytes, 0);
        }
        assert_eq!(ep.buffer_bytes(), 0);
    }
}

#[test]
fn collapse_copies_bloated_frames_within_limit_and_limit_follows_measured_ratio() {
    let (mut a, mut b, client, server) = pair(8192, true);
    for (ip, bytes) in segments(&mut a, client, 8, 18) {
        let mut f = Vec::with_capacity(2304); f.extend_from_slice(&bytes);
        b.input_frame(0, ip, 0, Default::default(), RxFrame::from_vec(f), Default::default()).unwrap();
        assert!(rmem(&b, server) <= 2 * 8192 + 2304 + RX_ENTRY_TRUESIZE);
    }
    let mut out = [0; 256];
    assert_eq!((counters(&b), rmem(&b, server), b.read(server, &mut out)), (MemoryCounters { prune_called: 1, rcv_collapsed: 7, ..Default::default() }, 126 + 2304 + 2 * RX_ENTRY_TRUESIZE, Ok(144)));
    assert!((0..8).all(|k| out[18 * k..18 * (k + 1)].iter().all(|&x| x == k as u8)) && (rmem(&b, server), b.drop_counts().total()) == (0, 0));

    let (mut a, mut b, client, server) = pair(65536, false);
    let limit = |b: &Endpoint| b.slot(server).unwrap().connection.receive_limit();
    assert_eq!(limit(&b), 2 * 65536);
    for (ip, bytes) in segments(&mut a, client, 1, 100) { b.input(0, ip, &bytes).unwrap(); }
    assert_eq!(limit(&b), 2 * 65536);
    let sent = segments(&mut a, client, 1, 1460);
    assert_eq!(wire::parse(sent[0].0, &sent[0].1).unwrap().payload.len(), 1460);
    let mut f = Vec::with_capacity(2304); f.extend_from_slice(&sent[0].1);
    b.input_frame(0, sent[0].0, 0, Default::default(), RxFrame::from_vec(f), Default::default()).unwrap();
    assert_eq!(limit(&b), 65536 * (2304 + RX_ENTRY_TRUESIZE) / 1460);
}

//= https://www.rfc-editor.org/rfc/rfc2018#section-8
//= type=test
//= reason=Out-of-order frames reported in SACK blocks are dropped from the top past the limit (TCP_OFO_QUEUE_PRUNE, OfoPruned).
//# The data receiver MAY elect not to keep data which it has reported in a SACK
//# option.

//= https://www.rfc-editor.org/rfc/rfc2018#section-8
//= type=test
//= reason=The ACK after the prune reports no block above the highest frame still held.
//# * Except for the newest segment, all SACK blocks MUST NOT report any old
//# data which is no longer actually held by the receiver.

//= https://www.rfc-editor.org/rfc/rfc2018#section-3
//= type=test
//= reason=Advisory SACK allows the receiver to discard previously SACKed out-of-order frames under receive memory pressure and reset SACK reporting.
//# The SACK option is advisory, in that, while it notifies the data
//# sender that the data receiver has received the indicated segments,
//# the data receiver is permitted to later discard data which have been
//# reported in a SACK option.
#[test]
fn prune_drops_out_of_order_frames_from_the_top_and_resets_sack() {
    let (mut a, mut b, client, server) = pair(2048, true);
    let sent = segments(&mut a, client, 61, 1);
    for (ip, bytes) in sent.iter().skip(1).step_by(2) { b.input(0, *ip, bytes).unwrap(); drain_endpoint(&mut b, 0); }
    let dropped = 30 - 22;
    assert_eq!((counters(&b), b.drop_counts()[DropReason::ProtoMem], rmem(&b, server)), (MemoryCounters { prune_called: dropped, rcv_pruned: dropped, ofo_drops: dropped, ..Default::default() }, dropped, 22 * (1 + RX_ENTRY_TRUESIZE)));
    b.input(0, sent[0].0, &sent[0].1).unwrap();
    assert_eq!((counters(&b), b.drop_counts()[DropReason::TcpOfoQueuePrune], b.readable_bytes(server)), (MemoryCounters { prune_called: dropped + 1, rcv_pruned: dropped, ofo_drops: dropped, ofo_pruned: 1, ..Default::default() }, 3, Ok(2)));
    // Each frame holds one octet, and what was dropped is no longer counted as used.
    assert_eq!(b.transport_info(server).unwrap().receive_used, rmem(&b, server) / (1 + RX_ENTRY_TRUESIZE));
    let ack = drain_endpoint(&mut b, 0);
    let seg = wire::parse(ack[0].0.ip, &ack[0].1).unwrap();
    assert!(seg.options.sack_blocks.iter().flatten().all(|b| Seq(b.1).distance_from(Seq(seg.header.acknowledgment)) <= 36));

    let (mut a, mut b, client, server) = pair(2048, true);
    let sent = segments(&mut a, client, 45, 1);
    for (ip, bytes) in sent.iter().skip(1).step_by(2) { b.input(0, *ip, bytes).unwrap(); drain_endpoint(&mut b, 0); }
    assert_eq!(rmem(&b, server), 22 * (1 + RX_ENTRY_TRUESIZE));
    b.input(0, sent[2].0, &sent[2].1).unwrap();
    assert_eq!((b.drop_counts()[DropReason::TcpOfoQueuePrune], b.drop_counts()[DropReason::ProtoMem], rmem(&b, server)), (3, 0, 20 * (1 + RX_ENTRY_TRUESIZE)));
    let ack = drain_endpoint(&mut b, 0);
    let seg = wire::parse(ack[0].0.ip, &ack[0].1).unwrap();
    let next = seg.header.acknowledgment;
    assert_eq!(seg.options.sack_blocks[0], Some((next.wrapping_add(1), next.wrapping_add(4))));
}

#[test]
fn ack_nomem_reopens_once_when_a_read_frees_a_frame() {
    let (mut a, mut b, client, server) = pair(2400, false);
    for (ip, data) in segments(&mut a, client, 2, 1000) { b.input(0, ip, &data).unwrap(); }
    let (ip, ack) = poll_packet(&mut b, 0, false).unwrap();
    a.input(0, ip, &ack).unwrap();
    b.config.max_buffer_bytes = b.buffer_bytes();
    let (ip, data) = segments(&mut a, client, 1, 300).pop().unwrap();
    b.input(0, ip, &data).unwrap();
    assert_eq!(b.drop_counts()[DropReason::ProtoMem], 1);
    let (ip, zero) = poll_packet(&mut b, 0, false).unwrap();
    assert_eq!(window(&zero), 0);
    a.input(0, ip, &zero).unwrap();

    // Less than half the buffer is free until the first frame is released.
    assert_eq!(b.read(server, &mut [0; 1]), Ok(1));
    assert!(poll_packet(&mut b, 0, false).is_none());
    assert_eq!(b.read(server, &mut [0; 999]), Ok(999));
    let (ip, update) = poll_packet(&mut b, 0, false).expect("window update at the read");
    let header = wire::parse(ip, &update).unwrap().header;
    assert_eq!(header.acknowledgment, wire::parse(ip, &zero).unwrap().header.acknowledgment);
    assert!(header.window >= 1200);
    assert_eq!(b.read(server, &mut [0; 1000]), Ok(1000));
    assert!(poll_packet(&mut b, 0, false).is_none());
}

#[test]
fn ack_nomem_read_follows_the_reserved_window() {
    for accecn in [false, true] {
        for (discard, reply) in [(true, false), (false, false), (false, true)] {
            let mut config = cfg(65536, false);
            config.connection.accecn = accecn;
            let (mut a, mut b, client, server) = establish_endpoints(config.clone(), config, 0);
            b.enable_output_reservations().unwrap();
            b.config.max_buffer_bytes = b.buffer_bytes() + b.reserve_bytes();
            let (ip, data) = segments(&mut a, client, 1, 1000).pop().unwrap();
            b.input(0, ip, &data).unwrap();
            let mut buf = [0; 1500];
            let (poll, attempt) = b.poll_reserved_transmit_for(0, server, &mut buf, 8).unwrap();
            assert_eq!(window(&buf[..poll.packet.unwrap().len]), 0);
            if discard {
                assert!(b.discard_unsubmitted(0, attempt.unwrap(), None, DropReason::NeighQueueFull).unwrap());
            } else {
                assert!(b.reject_unsubmitted(attempt.unwrap()).unwrap());
                assert_eq!(window(&poll_packet(&mut b, 0, true).unwrap().1), 0);
            }
            b.config.max_buffer_bytes = usize::MAX;
            if reply {
                b.write(server, b"reply").unwrap();
                assert!(window(&poll_packet(&mut b, 0, true).unwrap().1) > 0);
            } else if !discard {
                assert_eq!(b.read(server, &mut [0; 500]), Ok(500));
                let (poll, attempt) = b.poll_reserved_transmit_for(0, server, &mut buf, 8).unwrap();
                assert!(window(&buf[..poll.packet.unwrap().len]) > 0);
                assert!(b.discard_unsubmitted(0, attempt.unwrap(), None, DropReason::NeighQueueFull).unwrap());
            }
            // Withdrawing a pure ACK leaves its window in place, whether zero or open.
            assert_eq!(b.read(server, &mut [0; 1000]), Ok(if discard || reply { 1000 } else { 500 }));
            let update = poll_packet(&mut b, 0, true);
            assert_eq!(update.is_some(), discard, "{accecn} {discard} {reply}");
            if let Some((_, bytes)) = update { assert!(window(&bytes) > 0); }
        }
    }
}

#[test]
fn forced_in_order_schedule_and_small_segments_filling_fresh_window() {
    let (mut a, mut b, client, server) = pair(65536, false);
    b.config.max_buffer_bytes = b.buffer_bytes() + b.reserve_bytes();
    let sent = segments(&mut a, client, 2, 100);
    b.input(0, sent[0].0, &sent[0].1).unwrap();
    let nomem = drain_endpoint(&mut b, 0);
    let c = &b.slot(server).unwrap().connection;
    assert_eq!((b.readable_bytes(server), nomem.len(), window(&nomem[0].1), c.receive_window()), (Ok(100), 1, 0, 0));
    b.input(0, sent[1].0, &sent[1].1).unwrap();
    assert_eq!((b.readable_bytes(server), window(&drain_endpoint(&mut b, 0)[0].1), counters(&b), b.drop_counts()[DropReason::ProtoMem]), (Ok(100), 0, MemoryCounters { prune_called: 2, rcv_queue_drops: 1, ..Default::default() }, 1));
    let mut out = [0; 200];
    assert_eq!(b.read(server, &mut out), Ok(100));
    let update = drain_endpoint(&mut b, 0);
    assert!(update.len() == 1 && window(&update[0].1) != 0);
    b.input(0, sent[1].0, &sent[1].1).unwrap();
    assert_eq!(b.read(server, &mut out), Ok(100));

    let (mut a, mut b, client, server) = pair(65535, false);
    let (limit, promised) = { let c = &b.slot(server).unwrap().connection; (c.receive_limit(), c.receive_window()) };
    assert_eq!(limit, 2 * 65535);
    let (mut written, mut sent) = (0, 0);
    loop {
        let sz = 100.min(promised as usize - written);
        if sz != 0 && a.write(client, &[(written / 100) as u8; 100][..sz]) == Ok(sz) { written += sz; }
        let out = drain_endpoint(&mut a, 0);
        if out.is_empty() { break; }
        for (tx, bytes) in out { sent += wire::parse(tx.ip, &bytes).unwrap().payload.len(); b.input(0, tx.ip, &bytes).unwrap(); }
        let rcv_window = b.slot(server).unwrap().connection.receive_window();
        for (tx, bytes) in drain_endpoint(&mut b, 0) { assert!(window(&bytes) != 0 || rcv_window == 0); a.input(0, tx.ip, &bytes).unwrap(); }
    }
    let c = counters(&b);
    let mut out = std::vec![0; sent + 1];
    assert!(sent == promised as usize && b.readable_bytes(server) == Ok(sent) && b.drop_counts().total() == 0 && c.rcv_collapsed > 0 && (c.rcv_queue_drops, c.ofo_drops, c.rcv_pruned) == (0, 0, 0) && rmem(&b, server) <= limit);
    assert!(b.read(server, &mut out) == Ok(sent) && out[..sent].chunks(100).enumerate().all(|(n, ch)| ch.iter().all(|&x| x == n as u8)));
}

/// A peer that writes its segments itself, each taken in as a device frame or as bytes to copy.
struct RawPeer { ip: IpMetadata, header: wire::Header }
impl RawPeer {
    fn new(a: &mut Endpoint, client: ConnectionId) -> Self {
        let (ip, bytes) = segments(a, client, 1, 100).remove(0);
        Self { ip, header: wire::Header { flags: wire::ACK, ..wire::parse(ip, &bytes).unwrap().header } }
    }
    fn send(&self, b: &mut Endpoint, at: usize, len: usize, mss: usize, device: bool) {
        let header = wire::Header { sequence: self.header.sequence.wrapping_add(at as u32), ..self.header };
        let mut bytes = Vec::with_capacity(2304); bytes.resize(60 + len, 0);
        let n = wire::encode(self.ip, header, &[], &std::vec![7; len], &mut bytes).unwrap(); bytes.truncate(n);
        let meta = crate::RxPacketMetadata { tcp_segment_size: core::num::NonZeroU16::new(mss as u16).filter(|_| len > mss), ..Default::default() };
        if device { b.input_frame(0, self.ip, 0, Default::default(), RxFrame::from_vec(bytes), meta).unwrap(); }
        else { b.input_with_metadata(0, self.ip, 0, Default::default(), &bytes, meta).unwrap(); }
        drain_endpoint(b, 0);
    }
    /// Sends packets of `len` octets from `at` on as long as the window has room, and returns the end.
    fn fill(&self, b: &mut Endpoint, s: ConnectionId, mut at: usize, len: usize, mss: usize, device: bool) -> usize {
        while b.slot(s).unwrap().connection.receive_window() as usize >= len && at < 1 << 20 { self.send(b, at, len, mss, device); at += len; }
        at
    }
}

// A resend that takes more along is partly old. The ratio is that of the whole segment, not of the few
// octets that are new, or the window would stay open long after the buffer is full.
#[test]
fn a_partly_old_segment_leaves_the_window_within_the_buffer() {
    const CAP: usize = 65536;
    const FULL: usize = 1460;
    for (device, new) in [false, true].into_iter().flat_map(|d| [FULL, 100, 1].map(|n| (d, n))) {
        let (mut a, mut b, client, server) = pair(CAP, false);
        let peer = RawPeer::new(&mut a, client);
        if new < FULL { peer.send(&mut b, 0, FULL - new, FULL, device); }
        peer.send(&mut b, 0, FULL, FULL, device);
        let sent = peer.fill(&mut b, server, FULL, FULL, FULL, device);
        let unread = b.readable_bytes(server).unwrap();
        assert!(unread == sent && (CAP / 3..=CAP).contains(&unread), "device frames {device}, {new} octets new: {unread} unread of {CAP}");
    }
}

// Two small segments of one size lower the estimate of the peer's MSS, so the next is above it with a few
// octets in a whole device frame. The ratio of that must not hold for what comes packed more tightly.
#[test]
fn a_few_octets_in_a_device_frame_open_no_window_beyond_the_buffer() {
    const CAP: usize = 65536;
    for (device, small) in [false, true].into_iter().flat_map(|d| [2, 101, 536].map(|n| (d, n))) {
        let (mut a, mut b, client, server) = pair(CAP, false);
        let peer = RawPeer::new(&mut a, client);
        let mut at = 0;
        for len in [small - 1, small - 1, small] { peer.send(&mut b, at, len, len, true); at += len; }
        let sent = peer.fill(&mut b, server, at, 1400 / small * small, small, device);
        let (unread, limit) = (b.readable_bytes(server).unwrap(), b.slot(server).unwrap().connection.receive_limit());
        assert!(unread == sent && (CAP / 3..=CAP).contains(&unread) && limit == 2 * CAP, "device frames {device}, {small} octets: {unread} unread of {CAP}, limit {limit}");
    }
}

#[test]
fn received_aggregate_of_64kib_at_full_limit_is_cut_to_one_segment() {
    const AGG: usize = 44 * 1460; // 64,240 bytes (~64 KiB aggregate)
    // The last sender's segments are larger than the MSS that the reserve is for.
    for (device, gro_mss) in [(false, Some(1460)), (true, Some(1460)), (true, None), (true, Some(4000))] {
        let (mut a, mut b, client, server) = pair(131_072, false);
        let peer = RawPeer::new(&mut a, client);
        let before = b.buffer_bytes();
        b.config.max_buffer_bytes = before + b.reserve_bytes();
        let header = wire::Header { sequence: peer.header.sequence, ..peer.header };
        let payload: Vec<u8> = (0..AGG).map(|i| (i % 251) as u8).collect();
        let mut bytes = Vec::with_capacity(65_536);
        bytes.resize(60 + AGG, 0);
        let n = wire::encode(peer.ip, header, &[], &payload, &mut bytes).unwrap();
        bytes.truncate(n);
        let meta = crate::RxPacketMetadata {
            tcp_segment_size: gro_mss.and_then(core::num::NonZeroU16::new),
            ..Default::default()
        };
        if device {
            b.input_frame(0, peer.ip, 0, Default::default(), RxFrame::from_vec(bytes), meta).unwrap();
        } else {
            b.input_with_metadata(0, peer.ip, 0, Default::default(), &bytes, meta).unwrap();
        }
        let readable = b.readable_bytes(server).unwrap();
        let added = b.buffer_bytes() - before;
        assert!(
            readable > 0 && readable <= 1460,
            "device={device} gro={gro_mss:?}: expected at most 1460 readable, got {readable} (added {added} bytes)"
        );
        assert!(
            added <= 1460 + RX_ENTRY_TRUESIZE,
            "device={device} gro={gro_mss:?}: expected <= {} bytes added, got {added}",
            1460 + RX_ENTRY_TRUESIZE
        );
        let acks = drain_endpoint(&mut b, 0);
        assert_eq!(acks.len(), 1);
        let ack_hdr = wire::parse(acks[0].0.ip, &acks[0].1).unwrap().header;
        assert_eq!(ack_hdr.acknowledgment, header.sequence.wrapping_add(readable as u32));
        assert_eq!(ack_hdr.window, 0);
        let mut got = std::vec![0u8; AGG];
        let mut read_n = b.read(server, &mut got).unwrap();
        assert_eq!(read_n, readable);
        // Peer resends the rest once room returns.
        b.config.max_buffer_bytes = 1 << 20;
        let rest_hdr = wire::Header {
            sequence: header.sequence.wrapping_add(readable as u32),
            ..header
        };
        let mut rest = std::vec![0u8; 60 + (AGG - readable)];
        let rn = wire::encode(peer.ip, rest_hdr, &[], &payload[readable..], &mut rest).unwrap();
        rest.truncate(rn);
        b.input_with_metadata(0, peer.ip, 0, Default::default(), &rest, meta).unwrap();
        while let Ok(k @ 1..) = b.read(server, &mut got[read_n..]) {
            read_n += k;
        }
        assert_eq!(read_n, AGG);
        assert_eq!(got, payload);
    }
}

#[test]
fn ten_rounds_of_read_and_out_of_order_frame_at_full_limit() {
    let (mut a, mut b, client, server) = pair(65_536, true);
    let peer = RawPeer::new(&mut a, client);
    let before = b.buffer_bytes();
    b.config.max_buffer_bytes = before + b.reserve_bytes();
    let mut at = 0usize;
    let mut out = [0u8; 2048];
    for round in 0..10 {
        // First in-order segment forced into empty receive queue (1460 B copied -> 1460 B forward credit).
        peer.send(&mut b, at, 1460, 1460, true);
        assert_eq!(b.slot(server).unwrap().connection.receive_window(), 0, "round {round}: forced segment must latch zero window");
        assert_eq!(b.read(server, &mut out), Ok(1460));
        at += 1460;
        let drops_before = b.drop_counts()[DropReason::ProtoMem];
        // 50 B OOO frame needs 50 + 192 + 1216 = 1458 <= 1460 forward credit, so it tests both the
        // early return and `usable_forward` against beyond-limit receive credit.
        peer.send(&mut b, at + 10_000 + round * 1000, 50, 50, false);
        assert_eq!(
            b.slot(server).unwrap().connection.receive_queue().occupied(),
            0,
            "round {round}: OOO frame admitted against beyond-limit receive credit (charged={}, limit={})",
            b.buffer_bytes(),
            b.config.max_buffer_bytes
        );
        assert_eq!(
            b.drop_counts()[DropReason::ProtoMem],
            drops_before + 1,
            "round {round}: OOO frame not refused with ProtoMem"
        );
        assert!(
            b.buffer_bytes() <= before + 1460 + RX_ENTRY_TRUESIZE,
            "round {round}: buffer_bytes {} exceeded single-segment bound {}",
            b.buffer_bytes(),
            before + 1460 + RX_ENTRY_TRUESIZE
        );
    }
    // Also exercise the main `usable_forward` path (frame > forward - max_overhead, <= forward):
    // a 1000 B in-order segment must NOT be ordinarily admitted against beyond-limit forward credit
    // (which would clear `ack_nomem` and reopen the window at a full limit).
    let header = wire::Header { sequence: peer.header.sequence.wrapping_add(at as u32), ..peer.header };
    let mut bytes = std::vec![0u8; 60 + 1000];
    let n = wire::encode(peer.ip, header, &[], &std::vec![7; 1000], &mut bytes).unwrap();
    bytes.truncate(n);
    b.input(0, peer.ip, &bytes).unwrap();
    let acks = drain_endpoint(&mut b, 0);
    assert!(
        acks.len() == 1 && window(&acks[0].1) == 0,
        "in-order segment admitted against beyond-limit forward credit reopened window: {:?}",
        acks.iter().map(|(_, p)| window(p)).collect::<Vec<_>>()
    );
}

/// An application that reads at once, without ordinary room at its end: each read makes room for the segment
/// that the connection has a reserve for, and the window offers that instead of an octet per probe.
#[test]
fn a_reader_at_a_full_limit_is_offered_whole_segments() {
    const SIZE: usize = 14_600;
    let (mut a, mut b, client, server) = pair(65_536, true);
    b.config.max_buffer_bytes = b.buffer_bytes() + b.reserve_bytes();
    let data: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    let (mut now, mut got, mut frames, mut out) = (0u64, Vec::new(), 0, [0u8; 4096]);
    assert_eq!(a.write(client, &data), Ok(SIZE));
    while got.len() < SIZE {
        let mut moved = false;
        for (tx, bytes) in drain_endpoint(&mut a, now) { (frames, moved) = (frames + 1, true); b.input(now, tx.ip, &bytes).unwrap(); }
        while let Ok(n @ 1..) = b.read(server, &mut out) { got.extend_from_slice(&out[..n]); moved = true; }
        for (tx, bytes) in drain_endpoint(&mut b, now) { moved = true; a.input(now, tx.ip, &bytes).unwrap(); }
        b.assert_charge_balanced(0, false);
        if moved { now += 100; continue; }
        now = [a.next_deadline(), b.next_deadline()].into_iter().flatten().min().expect("a timer").max(now + 1);
        let _ = (a.on_timeout(now, 64), b.on_timeout(now, 64));
        assert!(now < 60_000_000, "{} octets after a minute, in {frames} frames", got.len());
    }
    assert!(got == data && frames < 40, "{frames} frames");
}

/// The first segment comes out of the reserve, not from beyond the limit: without even that room it is refused.
#[test]
fn a_first_segment_without_room_below_the_limit_is_refused() {
    let (mut a, mut b, client, server) = pair(65_536, true);
    let peer = RawPeer::new(&mut a, client);
    b.config.max_buffer_bytes = b.buffer_bytes() + 1000;
    peer.send(&mut b, 0, 1460, 1460, false);
    assert_eq!((b.readable_bytes(server), b.drop_counts()[crate::DropReason::ProtoMem]), (Ok(0), 1));
    assert!(b.buffer_bytes() <= b.config.max_buffer_bytes);
    b.config.max_buffer_bytes = b.buffer_bytes() + b.reserve_bytes();
    peer.send(&mut b, 0, 1460, 1460, false);
    assert_eq!((b.readable_bytes(server), b.buffer_room()), (Ok(1460), 0));
}

/// A device's frame. Its memory is the allocator's, so that a test sees it go.
fn device_frame(bytes: Vec<u8>) -> RxFrame {
    static DEVICE: ntcp_buffer::RxFrameVtable = ntcp_buffer::RxFrameVtable { release };
    // SAFETY: the context is the Box that `device_frame` gave up.
    unsafe fn release(context: *mut (), _: usize) { drop(unsafe { std::boxed::Box::from_raw(context.cast::<Vec<u8>>()) }) }
    let (data, len, capacity) = (bytes.as_ptr(), bytes.len(), bytes.capacity());
    let context = std::boxed::Box::into_raw(std::boxed::Box::new(bytes)).cast();
    // SAFETY: the bytes stay where they are until `release`.
    unsafe { RxFrame::from_raw_parts(core::ptr::NonNull::new(data.cast_mut()).unwrap(), len as u32, capacity as u32, &DEVICE, context, 0) }
}

/// What a collapse changes is settled although it frees no device frame: it packs only what lies behind one that is
/// larger than its room, or the heap refuses in the middle of one.
#[test]
fn a_collapse_that_frees_no_device_frame_settles_its_charge() {
    const LARGE: usize = 8_948;
    const ROOM: usize = 5_000;
    for refused in [false, true] {
        let (mut a, mut b, client, server) = pair(131_072, true);
        let peer = RawPeer::new(&mut a, client);
        let mut end = 0;
        let mut arrive = |b: &mut Endpoint, len: usize, spare: usize, device: bool| {
            let header = wire::Header { sequence: peer.header.sequence.wrapping_add(end as u32), ..peer.header };
            let payload: Vec<u8> = (end..end + len).map(|i| (i % 251) as u8).collect();
            let mut bytes = Vec::with_capacity(60 + len + spare); bytes.resize(60 + len, 0);
            let n = wire::encode(peer.ip, header, &[], &payload, &mut bytes).unwrap(); bytes.truncate(n);
            let frame = if device { device_frame(bytes) } else { RxFrame::from_vec(bytes) };
            b.input_frame(0, peer.ip, 0, Default::default(), frame, Default::default()).unwrap();
            end += len;
        };
        arrive(&mut b, LARGE, 0, true);
        for _ in 0..5 { arrive(&mut b, 1_000, 3_000, false); }
        drain_endpoint(&mut b, 0);
        b.assert_charge_balanced(0, false);
        b.config.max_buffer_bytes = b.buffer_bytes() + if refused { 1 << 20 } else { ROOM };
        let receive = |b: &Endpoint| { let c = &b.slot(server).unwrap().connection; (c.receive_queue().storage(), c.receive_forward()) };
        let ((held, credit), before) = (receive(&b), b.buffer_bytes());
        let freed = if refused { crate::allocation_tests::fail_after(1, || b.collapse_device_frames(1)) } else { b.collapse_device_frames(1) };
        assert_eq!(freed, 0);
        let ((left, kept), after) = (receive(&b), b.buffer_bytes());
        // One chunk of 4,096 octets came, and what is copied to it is still in the frame as well. Or two came, and the
        // five frames went.
        if refused { assert!(left > held && left <= held + 4_096 + 64, "{held} to {left}"); } else { assert!(left + 5 * 3_000 <= held, "{held} to {left}"); }
        assert_eq!((after, kept), if refused { (before - credit + left - held, 0) } else { (before - credit - (held - left) + 4_096, 4_096) });
        b.assert_charge_balanced(0, false);
        let (mut got, mut out) = (Vec::new(), std::vec![0; 1 << 16]);
        while let Ok(n @ 1..) = b.read(server, &mut out) { got.extend_from_slice(&out[..n]); }
        assert!(got.len() == end && got.iter().enumerate().all(|(i, &x)| x == (i % 251) as u8), "{} of {end} octets", got.len());
    }
}

/// A frame goes only once all of it is copied, and a merged run is as long as many chunks. Both ways into a
/// collapse, in order and behind a hole, with room for none of the run's chunks, for some, and for all.
#[test]
fn a_collapse_allocates_nothing_beyond_the_limit() {
    const RUN: usize = 40 * 1460;
    const SMALL: usize = 18;
    let cases = [0, 1460].into_iter().flat_map(|hole| [false, true].map(|device_run| (hole, device_run)));
    for ((hole, device_run), by_segment) in cases.flat_map(|c| [(c, false), (c, true)]) {
        for room in [0, 10_000, 30_000, 2 * RUN] {
            let case = std::format!("hole {hole}, device run {device_run}, by a segment {by_segment}, room {room}");
            let (mut a, mut b, client, server) = pair(131_072, true);
            let peer = RawPeer::new(&mut a, client);
            let packet = |at: usize, len: usize, capacity: usize| {
                let header = wire::Header { sequence: peer.header.sequence.wrapping_add(at as u32), ..peer.header };
                let payload: Vec<u8> = (at..at + len).map(|i| (i % 251) as u8).collect();
                let mut bytes = Vec::with_capacity(capacity.max(60 + len)); bytes.resize(60 + len, 0);
                let n = wire::encode(peer.ip, header, &[], &payload, &mut bytes).unwrap(); bytes.truncate(n);
                bytes
            };
            let small = |b: &mut Endpoint, at| {
                let frame = device_frame(packet(at, SMALL, 2304));
                crate::allocation_tests::peak(|| b.input_frame(0, peer.ip, 0, Default::default(), frame, Default::default()).unwrap()).1
            };
            small(&mut b, hole);
            let meta = crate::RxPacketMetadata { tcp_segment_size: core::num::NonZeroU16::new(1460), ..Default::default() };
            let run = packet(hole + SMALL, RUN, 0);
            if device_run { b.input_frame(0, peer.ip, 0, Default::default(), device_frame(run), meta).unwrap(); }
            else { b.input_with_metadata(0, peer.ip, 0, Default::default(), &run, meta).unwrap(); }
            let mut end = hole + SMALL + RUN;
            while by_segment && b.slot(server).unwrap().connection.receive_queue_within_limit() { small(&mut b, end); end += SMALL; }
            drain_endpoint(&mut b, 0);
            b.config.max_buffer_bytes = b.buffer_bytes() + b.reserve_bytes() + room;
            let (left, held) = (b.config.max_buffer_bytes - b.buffer_bytes(), rmem(&b, server));
            let peak = if by_segment {
                let peak = small(&mut b, end);
                assert!(counters(&b).rcv_collapsed > 1, "{case}: {:?}", counters(&b));
                peak
            } else {
                let (freed, peak) = crate::allocation_tests::peak(|| b.collapse_device_frames(usize::MAX));
                assert_eq!(freed, 1 + usize::from(device_run && room > RUN), "{case}");
                peak
            };
            assert!(peak <= left, "{case}: {peak} octets allocated with {left} left below the limit");
            assert!(rmem(&b, server) < held, "{case}: {held} before, {} after", rmem(&b, server));
            b.assert_charge_balanced(0, false);
            b.config.max_buffer_bytes = 1 << 24;
            if hole != 0 { b.input(0, peer.ip, &packet(0, hole, 0)).unwrap(); }
            let (mut got, mut out) = (Vec::new(), std::vec![0; 1 << 17]);
            while let Ok(n @ 1..) = b.read(server, &mut out) { got.extend_from_slice(&out[..n]); }
            assert!(got.len() >= if by_segment && hole != 0 { hole } else { end }, "{case}: {} octets read", got.len());
            assert!(got.iter().enumerate().all(|(i, &x)| x == (i % 251) as u8), "{case}");
        }
    }
}

/// The credit of a connection may cover a segment while there is less room than the segment is charged with. If it
/// makes the queue collapse, that counts on no more room than there was. Random segments beside an aggregate.
#[test]
fn a_collapse_beside_a_segment_on_credit_stays_within_the_limit() {
    let mut on_credit = 0;
    for seed in 1..=100u64 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = move |n: usize| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 11) as usize % n };
        let (mut a, mut b, client, server) = pair(65_535, true);
        let peer = RawPeer::new(&mut a, client);
        let mut end = 0;
        let mut arrive = |b: &mut Endpoint, len: usize, truesize: usize| {
            let header = wire::Header { sequence: peer.header.sequence.wrapping_add(end as u32), ..peer.header };
            let mut bytes = Vec::with_capacity(truesize.max(60 + len)); bytes.resize(60 + len, 0);
            let n = wire::encode(peer.ip, header, &[], &std::vec![5; len], &mut bytes).unwrap(); bytes.truncate(n);
            let meta = crate::RxPacketMetadata { tcp_segment_size: core::num::NonZeroU16::new(1460).filter(|_| len > 1460), ..Default::default() };
            // The credit is counted, but nothing is allocated for it yet.
            let held = b.buffer_bytes() - b.slot(server).unwrap().connection.receive_forward() + bytes.capacity();
            let collapsed = counters(b).rcv_collapsed;
            let frame = RxFrame::from_vec(bytes);
            let peak = crate::allocation_tests::peak(|| { let _ = b.input_frame(0, peer.ip, 0, Default::default(), frame, meta); }).1;
            let taken = b.readable_bytes(server).unwrap() >= end + len;
            if taken { end += len; }
            (held + peak, counters(b).rcv_collapsed != collapsed, taken)
        };
        arrive(&mut b, 18, 2304);
        arrive(&mut b, [58_400, 30_000, 14_600, 1_448][random(4)], 0);
        let mut roomy = false;
        for _ in 0..700 {
            let truesize = [78, 256, 512, 1_024, 2_304][random(5)];
            let covered = !roomy && b.slot(server).unwrap().connection.receive_forward() >= truesize + RX_ENTRY_TRUESIZE;
            let room = if covered { random(truesize + RX_ENTRY_TRUESIZE) } else { 6_000 };
            b.config.max_buffer_bytes = b.buffer_bytes() + b.reserve_bytes() + room;
            let (most, collapsed, taken) = arrive(&mut b, 18, truesize);
            assert!(!collapsed || most <= b.config.max_buffer_bytes, "seed {seed}, room {room}: {most} octets at a limit of {}", b.config.max_buffer_bytes);
            on_credit += usize::from(collapsed && covered);
            roomy = !taken;
        }
    }
    assert!(on_credit > 100, "{on_credit} collapses beside a segment on credit");
}

/// The lists for many small segments go once all of them are acknowledged. What the connection was opened with stays
/// charged, so that closing it makes room for another.
#[test]
fn an_idle_connection_keeps_what_it_was_opened_with() {
    let (mut a, mut b, client, server) = pair(65_535, true);
    let charge = |a: &Endpoint| a.slot(client).unwrap().connection.buffer_charge();
    let open = Connection::open_bytes(1460).unwrap();
    let sent = segments(&mut a, client, 400, 1);
    let busy = charge(&a);
    for (ip, bytes) in sent { b.input(1_000, ip, &bytes).unwrap(); }
    assert_eq!(b.read(server, &mut [0; 500]), Ok(400));
    crate::test_support::exchange_endpoints(&mut a, &mut b, 1_000);
    assert_eq!((a.acknowledged(client), charge(&a)), (Ok(400), open), "{busy} while busy");
    a.assert_charge_balanced(0, false);
}

/// At the least limit for eight connections each may send a segment, take one in, or both, out of its reserve. Or one
/// sends, and afterwards the others take in what fits into the room that it left. What they hold once all of that is
/// read and acknowledged leaves room for a ninth when that one has closed. Its SYN was refused while they were busy,
/// and comes again after its timeout.
#[test]
fn a_connection_that_closes_makes_room_for_another_after_traffic() {
    const N: usize = 8;
    const CLOSES: usize = 3;
    let cases = [(false, false), (true, false), (false, true), (true, true)];
    for (small, group, way) in cases.into_iter().flat_map(|(small, group)| (0..4).map(move |way| (small, group, way))) {
        let case = std::format!("small {small}, group {group}, way {way}");
        // Whether connection `k` takes in and sends in a round.
        let does = |k: usize, round: u8| match way {
            0 => (true, true),
            1 => (true, false),
            2 => (false, true),
            _ => (k != CLOSES && round >= 3, k == CLOSES && round < 3),
        };
        let mut config = cfg(65_536, true);
        config.max_connections = 2 * N;
        let (mut a, mut b) = (crate::test_support::make_endpoint(config.clone(), 1, 0), crate::test_support::make_endpoint(config, 2, 0));
        let (from, to) = (|port| crate::test_support::addr4(1, port), crate::test_support::addr4(2, 80));
        let listener = b.listen(to, N).unwrap();
        let exchange = |a: &mut Endpoint, b: &mut Endpoint, now| { crate::test_support::exchange_endpoints(a, b, now); b.assert_charge_balanced(0, false); };
        let mut pairs: Vec<_> = (0..N).map(|k| {
            let c = a.connect(0, from(40_000 + k as u16), to).unwrap();
            exchange(&mut a, &mut b, 0);
            (c, b.accept(listener).unwrap())
        }).collect();
        let _other = leave_room(&mut b, 0, group);
        assert_eq!(b.buffer_room(), 0);
        let (mut now, mut waiting, mut out) = (0, None, [0; 1460]);
        for round in 0..6u8 {
            now += 1_000;
            let len = if small { 1 + 7 * usize::from(round) } else { 1460 };
            for (k, &(c, s)) in pairs.iter().enumerate() {
                let (takes_in, sends) = does(k, round);
                if takes_in { assert_eq!(a.write(c, &[round; 1460][..len]), Ok(len), "{case}"); }
                if sends { assert_eq!(b.write(s, &[!round; 1460][..len]), Ok(len), "{case}"); }
            }
            exchange(&mut a, &mut b, now);
            if round == 5 {
                waiting = Some(a.connect(now, from(41_000), to).unwrap());
                exchange(&mut a, &mut b, now);
                assert_eq!(b.memory_counters().memory_refused_opens, 1);
            }
            now += 1_000;
            for (k, &(c, s)) in pairs.iter().enumerate() {
                let (takes_in, sends) = does(k, round);
                if takes_in { assert_eq!((b.read(s, &mut out), out[..len] == [round; 1460][..len]), (Ok(len), true), "{case}"); }
                if sends { assert_eq!((a.read(c, &mut out), out[..len] == [!round; 1460][..len]), (Ok(len), true), "{case}"); }
            }
            exchange(&mut a, &mut b, now);
        }
        let (c, s) = pairs.remove(CLOSES);
        a.close(c).unwrap();
        exchange(&mut a, &mut b, now);
        b.close(s).unwrap();
        exchange(&mut a, &mut b, now);
        b.release(s).unwrap();
        while a.state(waiting.unwrap()) != Ok(State::Established) {
            now = [a.next_deadline(), b.next_deadline()].into_iter().flatten().min().expect("a timer").max(now + 1);
            assert!(now < 2_000_000, "{case}: {} octets, {} set aside, and {} free", b.buffer_bytes(), b.reserve_bytes(), b.buffer_room());
            a.on_timeout(now, 64).unwrap();
            b.on_timeout(now, 64).unwrap();
            exchange(&mut a, &mut b, now);
        }
        assert!(b.accept(listener).is_ok() && b.memory_counters().memory_refused_opens == 1, "{case}");
    }
}

/// Leaves `room` octets below the limit of `b`. In a `group` another member holds all the rest for good, and the room
/// belongs to nobody yet.
fn leave_room(b: &mut Endpoint, room: usize, group: bool) -> Option<Endpoint> {
    const OTHER: usize = 100_000;
    let held = b.buffer_bytes() + b.reserve_bytes();
    if !group { b.config.max_buffer_bytes = held + room; return None; }
    let high = held + room + OTHER;
    let memory = crate::SharedBufferMemory::new(2, crate::BufferMemory { low: high - 1, pressure: high, high }, 0).unwrap();
    let mut other = crate::test_support::make_endpoint(cfg(65_536, true), 9, 0);
    b.share_buffer_memory(&memory, 0).unwrap();
    other.share_buffer_memory(&memory, 1).unwrap();
    other.set_embedding_charge(OTHER);
    assert_eq!((memory.buffer_bytes(), b.buffer_share()), (high - room, held));
    Some(other)
}

/// A member of a group takes in the segment that fills a hole, and copies device frames together, whenever a Network
/// alone with as much room does. The room that it asks for is an upper bound, and less than that is enough for much.
#[test]
fn a_member_uses_what_room_the_group_has_left_as_if_it_was_alone() {
    let mut unlike = Vec::new();
    for room in [0, 1_000, 2_000, 3_000, 5_000, 10_000, 20_000, 40_000, 60_000, 160_000] {
        for held in [1, 4, 16, 40] {
            let [alone, member] = [false, true].map(|group| {
                let (mut a, mut b, client, server) = pair(262_144, true);
                let peer = RawPeer::new(&mut a, client);
                for k in 1..=held { peer.send(&mut b, k * 1460, 1460, 1460, false); }
                let _other = leave_room(&mut b, room, group);
                peer.send(&mut b, 0, 1460, 1460, false);
                b.assert_charge_balanced(0, false);
                b.readable_bytes(server).unwrap()
            });
            assert!(alone == 1460 * (held + 1) || room < 5_000, "{alone} readable of {held} held with room for {room}");
            if alone != member { unlike.push(std::format!("{held} segments held, room {room}: {member} octets to read, alone {alone}")); }
        }
        let [alone, member] = [false, true].map(|group| {
            const RUN: usize = 40 * 1460;
            let (mut a, mut b, client, _) = pair(262_144, true);
            let peer = RawPeer::new(&mut a, client);
            let mut bytes = std::vec![0; 60 + RUN];
            let n = wire::encode(peer.ip, peer.header, &[], &std::vec![7; RUN], &mut bytes).unwrap(); bytes.truncate(n);
            let meta = crate::RxPacketMetadata { tcp_segment_size: core::num::NonZeroU16::new(1460), ..Default::default() };
            b.input_frame(0, peer.ip, 0, Default::default(), device_frame(bytes), meta).unwrap();
            drain_endpoint(&mut b, 0);
            let _other = leave_room(&mut b, room, group);
            let freed = b.collapse_device_frames(usize::MAX);
            b.assert_charge_balanced(0, false);
            freed
        });
        assert_eq!(alone, usize::from(room >= 60_000));
        if alone != member { unlike.push(std::format!("a run in one frame, room {room}: {member} frames given back, alone {alone}")); }
    }
    assert!(unlike.is_empty(), "{unlike:#?}");
}

/// A connection whose first write is far longer than what goes with its SYN needs room for that part only.
#[test]
fn a_member_sends_data_with_its_syn_as_if_it_was_alone() {
    let mut sent = Vec::new();
    for room in [2_000, 10_000, 30_000, 60_000, 200_000] {
        let [alone, member] = [false, true].map(|group| {
            let (_, mut b, _, _) = pair(65_536, true);
            b.enable_fast_open().unwrap();
            let _other = leave_room(&mut b, room, group);
            let options = ActiveOpenOptions::from(&b.config.connection);
            let (from, to) = (crate::test_support::addr4(2, 41_000), crate::test_support::addr4(3, 80));
            let opened = b.connect_fast_open_with_policy(0, from, to, &std::vec![7; 1 << 20], options, crate::FastOpenClientPolicy::ApplicationProtected);
            b.assert_charge_balanced(0, false);
            // It keeps no room for what didn't go along.
            let unused = b.buffer_share().saturating_sub(b.buffer_bytes() + b.reserve_bytes());
            assert!(unused < 2_000, "room {room}: {unused} octets claimed and not used");
            opened.map(|(_, count)| count).map_err(|error| std::format!("{error:?}"))
        });
        assert_eq!(member, alone, "room {room}");
        sent.push(alone);
    }
    assert!(sent[0].is_err() && sent[4].as_ref().is_ok_and(|&count| count > 1_000), "{sent:?}");
}

/// The end of a record in the middle of what is queued can need a longer list.
#[test]
fn a_member_marks_the_ends_of_records_as_if_it_was_alone() {
    let mut marked = Vec::new();
    for room in [0, 1_000, 5_000, 50_000] {
        let [alone, member] = [false, true].map(|group| {
            let (_, mut b, _, server) = pair(65_536, true);
            assert_eq!(b.write(server, &[7; 1_000]), Ok(1_000));
            let start = b.send_progress(server).unwrap().acknowledged;
            let _other = leave_room(&mut b, room, group);
            let ends = (1..500).take_while(|k| b.finish_send(server, start + 2 * k, false, true, false).is_ok()).count();
            b.assert_charge_balanced(0, false);
            ends
        });
        assert_eq!(member, alone, "room {room}");
        marked.push(alone);
    }
    assert!(marked.is_sorted() && marked[0] < marked[1] && marked[3] == 499, "{marked:?}");
}

/// With the limit full, several short reads reach a mark inside a frame. They stop at the same octet as a single
/// read with ample room. An allocation failure leaves the stream untouched and the charge balanced.
#[test]
fn a_read_up_to_an_urgent_mark_copies_only_what_it_has_room_for() {
    const KEPT: usize = crate::memory::COLLAPSE_CHUNK_BYTES;
    const BEHIND: usize = 7;
    let cases = [1_000, 8_948, 58_400].into_iter().flat_map(|len| [(len, false), (len, true)]);
    for ((len, closed), (full, stream)) in cases.flat_map(|c| [(c, (false, false)), (c, (false, true)), (c, (true, false)), (c, (true, true))]) {
        let case = std::format!("frame {len}, closed {closed}, limit full {full}, stream {stream}");
        let (mut a, mut b, client, server) = pair(131_072, true);
        let peer = RawPeer::new(&mut a, client);
        let data: Vec<u8> = (0..1 + len).map(|i| (i % 251) as u8).collect();
        let arrive = |b: &mut Endpoint, at: usize, part: &[u8], flags: u8, urgent: usize, ack: u32| {
            let sequence = peer.header.sequence.wrapping_add(at as u32);
            let header = wire::Header { sequence, acknowledgment: ack, flags: wire::ACK | flags, urgent_pointer: urgent as u16, ..peer.header };
            let mut bytes = std::vec![0; 60 + part.len()];
            let n = wire::encode(peer.ip, header, &[], part, &mut bytes).unwrap(); bytes.truncate(n);
            let meta = crate::RxPacketMetadata { tcp_segment_size: core::num::NonZeroU16::new(1460).filter(|_| part.len() > 1460), ..Default::default() };
            b.input_frame(0, peer.ip, 0, Default::default(), device_frame(bytes), meta).unwrap();
        };
        // The first octet tells of the mark, which then lies in the long frame.
        let ack = peer.header.acknowledgment;
        arrive(&mut b, 0, &data[..1], wire::URG, 1 + len - BEHIND, ack);
        arrive(&mut b, 1, &data[1..], if closed { wire::FIN } else { 0 }, 0, ack);
        drain_endpoint(&mut b, 0);
        if closed {
            b.shutdown(server).unwrap();
            drain_endpoint(&mut b, 0);
            arrive(&mut b, 2 + len, &[], 0, 0, ack.wrapping_add(1));
            assert_eq!(b.state(server), Ok(State::Closed), "{case}");
        }
        // Exercise the stream handle in a group and the direct call on an endpoint on its own.
        let mut other = leave_room(&mut b, if full { 0 } else { len }, stream);
        let read = |b: &mut Endpoint, out: &mut [Option<RxFrame>; 4]| {
            let read = if stream { b.stream_io(server).unwrap().read_frames_with_state(out, None) } else { b.read_frames_with_state(server, out, None) };
            match read.unwrap() { StreamReadFrames::Read { result, .. } => result.map(|(frames, bytes, _)| (frames, bytes)), _ => panic!("nothing to read") }
        };
        let (mut out, mut got, mut copies) = ([const { None }; 4], Vec::new(), 0);
        let mut next = |b: &mut Endpoint, got: &mut Vec<u8>| {
            let (counts, peak) = crate::allocation_tests::peak(|| read(b, &mut out));
            let (frames, bytes) = counts.unwrap();
            let before = got.len();
            for frame in &mut out[..frames] { got.extend_from_slice(&frame.take().unwrap()); }
            assert!(bytes > 0, "{case}: no progress");
            assert_eq!(got.len() - before, bytes, "{case}");
            b.assert_charge_balanced(0, false);
            peak
        };
        assert_eq!((next(&mut b, &mut got), got.len()), (0, 1), "{case}: the first frame needs no copy");
        let refused = crate::allocation_tests::fail_after(0, || read(&mut b, &mut [const { None }; 4]));
        assert_eq!(refused, Err(EndpointError::Connection(Error::NoMemory)), "{case}");
        b.assert_charge_balanced(0, false);
        let before_mark = len - BEHIND;
        // In some cases the others give their room back after the first copy.
        let back = full && stream && !closed && before_mark > KEPT;
        while b.urgent_remaining(server).unwrap() != 0 {
            let short = full && (!back || copies == 0);
            let peak = next(&mut b, &mut got);
            assert!(peak <= if short { KEPT } else { len }, "{case}: {peak} octets allocated");
            assert_eq!(b.urgent_remaining(server).unwrap() as usize, 1 + before_mark - got.len(), "{case}");
            copies += 1;
            if back { drop(other.take()); }
        }
        let expected = if back { 2 } else if full { before_mark.div_ceil(KEPT) } else { 1 };
        assert_eq!((got.len(), copies), (1 + before_mark, expected), "{case}");
        assert_eq!((next(&mut b, &mut got), got.len()), (0, 1 + len), "{case}: the rest needs no copy");
        assert!(got == data, "{case}");
    }
}

/// Give each incoming frame just enough room to enter the queue. Even while a full ring moves to a larger one,
/// the old charge and the extra memory used by this input must fit together.
#[test]
fn a_growing_ring_of_frames_stays_within_the_limit() {
    const TRUESIZE: usize = 256;
    let (mut a, mut b, client, server) = pair(4 << 20, true);
    let peer = RawPeer::new(&mut a, client);
    let mut grown = 0;
    for n in 0..4_100usize {
        let frame = || {
            let header = wire::Header { sequence: peer.header.sequence.wrapping_add(18 * n as u32), ..peer.header };
            let mut bytes = Vec::with_capacity(TRUESIZE); bytes.resize(100, 0);
            let len = wire::encode(peer.ip, header, &[], &[7; 18], &mut bytes).unwrap(); bytes.truncate(len);
            device_frame(bytes)
        };
        let taken_in = |b: &Endpoint| b.readable_bytes(server).unwrap() == 18 * (n + 1);
        for room in (0..).step_by(256) {
            b.config.max_buffer_bytes = b.buffer_bytes() + b.reserve_bytes() + room;
            let credit = b.slot(server).unwrap().connection.receive_forward();
            let frame = frame();
            let (_, peak) = crate::allocation_tests::peak(|| b.input_frame(0, peer.ip, 0, Default::default(), frame, Default::default()).unwrap());
            // Even a refused input must stay below the limit while the old ring is still there.
            assert!(peak <= room + credit + b.reserve_bytes(), "frame {n}: {peak} allocated with {room} free");
            drain_endpoint(&mut b, 0);
            if taken_in(&b) {
                // The first frame of a connection has its reserve.
                assert!(n == 0 || TRUESIZE + peak <= room + credit, "frame {n}: {} octets more, with room for {room} and {credit} on credit", TRUESIZE + peak);
                grown += usize::from(n != 0 && peak >= 1_000);
                break;
            }
            assert!(room < 1 << 20, "frame {n} never fits");
        }
        b.assert_charge_balanced(0, false);
    }
    assert!(grown >= 8, "the ring grew only {grown} times");
}

/// The quick estimate is larger than all the room left. The exact check still admits a frame
/// with room for a new ring, including when it closes a gap before many out-of-order frames.
#[test]
fn the_exact_check_admits_a_frame_that_grows_the_ring_at_the_limit() {
    for behind in [0, 97] {
        for group in [false, true] {
            let (mut a, mut b, client, server) = pair(1 << 20, true);
            let peer = RawPeer::new(&mut a, client);
            let send = |b: &mut Endpoint, n| peer.send(b, n * 64, 64, 64, true);
            for n in (0..64).chain(65..65 + behind) { send(&mut b, n); }
            let c = &b.slot(server).unwrap().connection;
            let places = c.receive_queue().inorder_cap();
            let room = 2_304 + RX_ENTRY_TRUESIZE + c.receive_max_insert_overhead();
            assert!(c.receive_charged_overhead_bound() > room + b.reserve_bytes());
            let _other = leave_room(&mut b, room, group);
            send(&mut b, 64);
            assert_eq!(b.readable_bytes(server), Ok((65 + behind) * 64));
            assert!(b.slot(server).unwrap().connection.receive_queue().inorder_cap() > places);
            b.assert_charge_balanced(0, false);
        }
    }
}

/// When `clamp_window` raises `receive_capacity` under ample memory (`!memory_pressure &&
/// receive_memory_low`) to cover held device frames, it must round up so `receive_limit()` covers
/// `receive.rmem()`; truncating division leaves `receive_limit() < rmem` by 1 byte and falsely
/// drops an unbloated in-order segment with `DropReason::ProtoMem`.
#[test]
fn clamp_window_rounds_up_receive_capacity_to_cover_held_rmem() {
    const MSS: usize = 1_460;
    const MEASURE_CAP: usize = 49_152;
    const SEG_LEN: usize = 10;
    const RCV_CAP: usize = 16_384;
    let t_measure = MEASURE_CAP + RX_ENTRY_TRUESIZE;
    // Largest per-frame truesize that is still NOT considered bloated by `collapse_inorder`:
    // `floor(t_seg * MSS / t_measure) <= SEG_LEN`. Its ratio exceeds `t_measure / MSS` by ~9.8%,
    // so unbloated in-order frames cross `receive_limit()` well before RCV.WND closes.
    let t_seg = ((SEG_LEN + 1) * t_measure - 1) / MSS;
    let seg_cap = t_seg - RX_ENTRY_TRUESIZE;
    assert!(seg_cap >= 60 + SEG_LEN);
    assert_eq!(t_seg * MSS / t_measure, SEG_LEN);

    let mut srv = cfg(RCV_CAP, true);
    srv.connection.receive_capacity_max = 1 << 20;
    srv.max_buffer_bytes = 64 << 20;
    let (mut a, mut b, client, server) = establish_endpoints(cfg(1 << 20, true), srv, 0);
    let peer = RawPeer::new(&mut a, client);
    let mut seq_off = 0usize;
    let mut send_frame = |b: &mut Endpoint, len: usize, cap: usize| {
        let header = wire::Header { sequence: peer.header.sequence.wrapping_add(seq_off as u32), ..peer.header };
        let payload = std::vec![0xABu8; len];
        let mut bytes = Vec::with_capacity(cap);
        bytes.resize(60 + len, 0);
        let n = wire::encode(peer.ip, header, &[], &payload, &mut bytes).unwrap();
        bytes.truncate(n);
        assert_eq!(bytes.capacity(), cap);
        b.input_frame(0, peer.ip, 0, Default::default(), device_frame(bytes), Default::default()).unwrap();
        seq_off += len;
        drain_endpoint(b, 0);
    };

    // Measure `rcv_limit_scaling = (MSS, t_measure)` on one full-MSS frame, then drain it.
    send_frame(&mut b, MSS, MEASURE_CAP);
    assert_eq!(b.slot(server).unwrap().connection.receive_limit(), RCV_CAP * t_measure / MSS);
    let mut sink = [0u8; MSS];
    assert_eq!(b.read(server, &mut sink), Ok(MSS));
    drain_endpoint(&mut b, 0);

    let mut pruned_called = false;
    for _ in 0..1_550 {
        let before_rmem = b.slot(server).unwrap().connection.receive_queue().rmem();
        let before_limit = b.slot(server).unwrap().connection.receive_limit();
        send_frame(&mut b, SEG_LEN, seg_cap);
        if counters(&b).prune_called != 0 {
            assert!(before_rmem > before_limit);
            assert_ne!((before_rmem * MSS) % t_measure, 0, "remainder must be non-zero to test div_ceil");
            pruned_called = true;
            assert_eq!(counters(&b).rcv_collapsed, 0, "unbloated frames must not collapse");
            assert_eq!(
                (b.drop_counts()[crate::DropReason::ProtoMem], counters(&b).rcv_pruned, counters(&b).rcv_queue_drops),
                (0, 0, 0),
                "clamp_window under-rounded receive_capacity leaving rmem > receive_limit()"
            );
            let c = &b.slot(server).unwrap().connection;
            assert!(before_rmem <= c.receive_limit());
            assert_eq!(c.receive_queue().rmem(), before_rmem + t_seg);
            break;
        }
    }
    assert!(pruned_called, "test must exercise prune_queue -> clamp_window");
    assert_eq!(b.readable_bytes(server), Ok(seq_off - MSS));
    assert_eq!(b.drop_counts()[crate::DropReason::ProtoMem], 0);
    b.assert_charge_balanced(0, false);
}
