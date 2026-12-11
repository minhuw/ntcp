extern crate std;
use super::*;
use crate::test_support::{drain_endpoint, establish_endpoints};
use crate::{MemoryCounters, rx_queue::RX_ENTRY_TRUESIZE};
use ntcp_buffer::RxFrame;
use std::vec::Vec;

fn cfg(receive: usize, sack: bool) -> EndpointConfig {
    let mut c = EndpointConfig { max_connections: 8, max_listeners: 1, ..EndpointConfig::default() };
    c.connection.nagle = false;
    c.connection.sack = sack;
    c.connection.timestamps = false;
    c.connection.delayed_ack_us = 0;
    c.connection.receive_capacity = receive;
    c
}

fn pair(receive: usize, sack: bool) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    establish_endpoints(cfg(1 << 20, sack), cfg(receive, sack), 0)
}

fn segments(a: &mut Endpoint, client: ConnectionId, count: usize, size: usize) -> Vec<(IpMetadata, Vec<u8>)> {
    (0..count).map(|k| {
        a.write(client, &std::vec![k as u8; size]).unwrap();
        let sent = drain_endpoint(a, 0);
        assert_eq!(sent.len(), 1);
        (sent[0].0.ip, sent[0].1.clone())
    }).collect()
}

fn rmem(b: &Endpoint, server: ConnectionId) -> usize { b.slot(server).unwrap().connection.receive_queue().rmem() }
fn window(bytes: &[u8]) -> u16 { u16::from_be_bytes([bytes[14], bytes[15]]) }

fn counters(b: &Endpoint) -> MemoryCounters {
    let a = b.memory_counters();
    MemoryCounters {
        prune_called: a.prune_called, rcv_pruned: a.rcv_pruned, ofo_pruned: a.ofo_pruned,
        rcv_collapsed: a.rcv_collapsed, rcv_queue_drops: a.rcv_queue_drops, ofo_drops: a.ofo_drops,
        ..MemoryCounters::default()
    }
}

#[test]
fn collapse_copies_bloated_frames_within_limit_and_limit_follows_measured_ratio() {
    let (mut a, mut b, client, server) = pair(8192, true);
    for (ip, bytes) in segments(&mut a, client, 8, 18) {
        let mut frame = Vec::with_capacity(2304);
        frame.extend_from_slice(&bytes);
        b.input_frame(0, ip, 0, Ipv4Options::default(), RxFrame::from_vec(frame), Default::default()).unwrap();
        assert!(rmem(&b, server) <= 2 * 8192 + 2304 + RX_ENTRY_TRUESIZE);
    }
    assert_eq!(counters(&b), MemoryCounters { prune_called: 1, rcv_collapsed: 7, ..Default::default() });
    assert_eq!(rmem(&b, server), 126 + 2304 + 2 * RX_ENTRY_TRUESIZE);
    let mut out = [0; 256];
    assert_eq!(b.read(server, &mut out), Ok(144));
    assert!((0..8).all(|k| out[18 * k..18 * (k + 1)].iter().all(|&x| x == k as u8)));
    assert_eq!((rmem(&b, server), b.drop_counts().total()), (0, 0));

    // Limit stays 2*window until full-size segment measures scaling ratio.
    let (mut a, mut b, client, server) = pair(65536, false);
    let limit = |b: &Endpoint| b.slot(server).unwrap().connection.receive_limit();
    assert_eq!(limit(&b), 2 * 65536);
    for (ip, bytes) in segments(&mut a, client, 1, 100) { b.input(0, ip, &bytes).unwrap(); }
    assert_eq!(limit(&b), 2 * 65536);
    let sent = segments(&mut a, client, 1, 1460);
    assert_eq!(wire::parse(sent[0].0, &sent[0].1).unwrap().payload.len(), 1460);
    let mut frame = Vec::with_capacity(2304);
    frame.extend_from_slice(&sent[0].1);
    b.input_frame(0, sent[0].0, 0, Ipv4Options::default(), RxFrame::from_vec(frame), Default::default()).unwrap();
    assert_eq!(limit(&b), 65536 * (2304 + RX_ENTRY_TRUESIZE) / 1460);
}

#[test]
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
fn prune_drops_out_of_order_frames_from_the_top_and_resets_sack() {
    let (mut a, mut b, client, server) = pair(2048, true);
    let sent = segments(&mut a, client, 61, 1);
    for (ip, bytes) in sent.iter().skip(1).step_by(2) {
        b.input(0, *ip, bytes).unwrap();
        drain_endpoint(&mut b, 0);
    }
    let dropped = 30 - 22;
    assert_eq!(counters(&b), MemoryCounters { prune_called: dropped, rcv_pruned: dropped, ofo_drops: dropped, ..Default::default() });
    assert_eq!((b.drop_counts()[DropReason::ProtoMem], rmem(&b, server)), (dropped, 22 * (1 + RX_ENTRY_TRUESIZE)));
    b.input(0, sent[0].0, &sent[0].1).unwrap();
    assert_eq!(counters(&b), MemoryCounters { prune_called: dropped + 1, rcv_pruned: dropped, ofo_drops: dropped, ofo_pruned: 1, ..Default::default() });
    assert_eq!((b.drop_counts()[DropReason::TcpOfoQueuePrune], b.readable_bytes(server)), (3, Ok(2)));
    let ack = drain_endpoint(&mut b, 0);
    let seg = wire::parse(ack[0].0.ip, &ack[0].1).unwrap();
    for block in seg.options.sack_blocks.iter().flatten() {
        assert!(Seq(block.1).distance_from(Seq(seg.header.acknowledgment)) <= 36);
    }

    // OOO segment below highest held prunes from top and becomes first SACK block.
    let (mut a, mut b, client, server) = pair(2048, true);
    let sent = segments(&mut a, client, 45, 1);
    for (ip, bytes) in sent.iter().skip(1).step_by(2) {
        b.input(0, *ip, bytes).unwrap();
        drain_endpoint(&mut b, 0);
    }
    assert_eq!(rmem(&b, server), 22 * (1 + RX_ENTRY_TRUESIZE));
    b.input(0, sent[2].0, &sent[2].1).unwrap();
    assert_eq!((b.drop_counts()[DropReason::TcpOfoQueuePrune], b.drop_counts()[DropReason::ProtoMem], rmem(&b, server)), (3, 0, 20 * (1 + RX_ENTRY_TRUESIZE)));
    let ack = drain_endpoint(&mut b, 0);
    let seg = wire::parse(ack[0].0.ip, &ack[0].1).unwrap();
    let next = seg.header.acknowledgment;
    assert_eq!(seg.options.sack_blocks[0], Some((next.wrapping_add(1), next.wrapping_add(4))));
}

#[test]
fn forced_in_order_schedule_and_small_segments_filling_fresh_window() {
    // Budget at cap: forced into empty queue, dropped into held queue, zero-window ACK moves no edge.
    let (mut a, mut b, client, server) = pair(65536, false);
    b.config.max_buffer_bytes = b.buffer_bytes();
    let sent = segments(&mut a, client, 2, 100);
    let edge = { let c = &b.slot(server).unwrap().connection; (c.receive_next(), c.receive_window()) };
    b.input(0, sent[0].0, &sent[0].1).unwrap();
    assert_eq!(b.readable_bytes(server), Ok(100));
    let nomem = drain_endpoint(&mut b, 0);
    assert_eq!((nomem.len(), window(&nomem[0].1)), (1, 0));
    let c = &b.slot(server).unwrap().connection;
    assert_eq!(c.receive_next().wrapping_add(c.receive_window()), edge.0.wrapping_add(edge.1));
    b.input(0, sent[1].0, &sent[1].1).unwrap();
    assert_eq!((b.readable_bytes(server), window(&drain_endpoint(&mut b, 0)[0].1)), (Ok(100), 0));
    assert_eq!(counters(&b), MemoryCounters { prune_called: 2, rcv_queue_drops: 1, ..Default::default() });
    assert_eq!(b.drop_counts()[DropReason::ProtoMem], 1);
    let mut out = [0; 200];
    assert_eq!(b.read(server, &mut out), Ok(100));
    assert!(drain_endpoint(&mut b, 0).iter().all(|(_, bytes)| window(bytes) != 0));
    b.input(0, sent[1].0, &sent[1].1).unwrap();
    assert_eq!(b.read(server, &mut out), Ok(100));

    // Fresh 64 KiB window filled with 100 B segments collapses without drops or zero-window ACKs.
    let (mut a, mut b, client, server) = pair(65535, false);
    let limit = b.slot(server).unwrap().connection.receive_limit();
    assert_eq!(limit, 2 * 65535);
    let promised = b.slot(server).unwrap().connection.receive_window();
    let (mut written, mut sent) = (0, 0);
    loop {
        let size = 100.min(promised as usize - written);
        if size != 0 && a.write(client, &[(written / 100) as u8; 100][..size]) == Ok(size) { written += size; }
        let out = drain_endpoint(&mut a, 0);
        if out.is_empty() { break; }
        for (tx, bytes) in out {
            sent += wire::parse(tx.ip, &bytes).unwrap().payload.len();
            b.input(0, tx.ip, &bytes).unwrap();
        }
        let acks = drain_endpoint(&mut b, 0);
        let rcv_window = b.slot(server).unwrap().connection.receive_window();
        for (tx, bytes) in acks {
            assert!(window(&bytes) != 0 || rcv_window == 0);
            a.input(0, tx.ip, &bytes).unwrap();
        }
    }
    assert_eq!((sent, b.readable_bytes(server), b.drop_counts().total()), (promised as usize, Ok(sent), 0));
    let c = counters(&b);
    assert!(c.rcv_collapsed > 0 && (c.rcv_queue_drops, c.ofo_drops, c.rcv_pruned) == (0, 0, 0) && rmem(&b, server) <= limit);
    let mut out = std::vec![0; sent + 1];
    assert_eq!(b.read(server, &mut out), Ok(sent));
    assert!(out[..sent].chunks(100).enumerate().all(|(n, ch)| ch.iter().all(|&x| x == n as u8)));
}
