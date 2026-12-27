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
            b.config.max_buffer_bytes = b.buffer_bytes();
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
    b.config.max_buffer_bytes = b.buffer_bytes();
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
