use super::*;
use crate::{EthernetNextHop, NetworkConfig, WriteOptions, test_support::*};
use ntcp_io::{TcpSegmentationCapabilities, TxChunkSource};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Path { Inline, Copy, Gso, Packet, Raw }
use Path::*;

// Keep refused attempts visible too. TestIo supplies the actual staged wire,
// including checksum verification, minimum-frame padding and TSO segmentation.
struct RecordingIo {
    inner: TestIo,
    attempts: Vec<(Path, TxToken, bool)>,
}

impl RecordingIo {
    fn record<E>(
        &mut self,
        path: Path,
        token: TxToken,
        result: core::result::Result<TxOutcome, E>,
    ) -> core::result::Result<TxOutcome, E> {
        self.attempts.push((path, token, matches!(result, Ok(TxOutcome::Submitted))));
        result
    }
}

impl PacketIo for RecordingIo {
    fn layer(&self) -> PacketLayer { self.inner.layer() }
    fn max_packet_len(&self) -> Option<usize> { self.inner.max_packet_len() }
    fn tcp_checksum_offload(&self) -> bool { self.inner.tcp_checksum_offload() }
    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> { self.inner.tso }
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> { self.inner.tx_chunk_source() }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { self.inner.receive(out) }
    fn fast_path_burst_supported(&self) -> bool { true }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> { self.inner.receive_rx_burst(out) }
    fn release_rx_burst(&mut self, n: usize) { self.inner.release_rx_burst(n) }
    fn promote_rx_slot(&mut self, slot: u32) -> io::Result<Option<RxFrame>> { self.inner.promote_rx_slot(slot) }
    fn fast_path_in_place_tx_supported(&self) -> bool { self.inner.fast_path_in_place_tx_supported() }
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> { self.inner.flush_fast_path_staged() }
    fn flush_transmit(&mut self) -> io::Result<usize> { self.inner.flush_transmit() }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> { self.inner.transmit(packet) }
    fn transmit_packet(
        &mut self, packet: &ntcp::TxPacket<'_>, request: TransmitRequest,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        self.inner.transmit_packet(packet, request)
    }
    fn transmit_tagged(&mut self, packet: &[u8], token: TxToken) -> io::Result<TxOutcome> {
        let result = self.inner.transmit(packet);
        self.record(Raw, token, result)
    }
    fn transmit_packet_tagged(
        &mut self, packet: &ntcp::TxPacket<'_>, request: TransmitRequest, token: TxToken,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        let path = if request.segmentation.is_some() { Gso } else { Packet };
        let result = self.inner.transmit_packet(packet, request);
        self.record(path, token, result)
    }
    fn transmit_fast_path_copy_staged_tagged(
        &mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags, token: TxToken,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        let result = self.inner.transmit_fast_path_copy_staged(header, payload, flags);
        self.record(Copy, token, result)
    }
    fn transmit_fast_path_in_place_staged_tagged(
        &mut self, len: usize, flags: FastPathTxFlags, token: TxToken, write: impl FnOnce(&mut [u8]),
    ) -> core::result::Result<TxOutcome, TransmitError> {
        let result = self.inner.transmit_fast_path_in_place_staged(len, flags, write);
        self.record(Inline, token, result)
    }
}

const LOCAL: [u8; 4] = [10, 0, 0, 1];
const PEER: [u8; 4] = [10, 0, 0, 2];
const LOCAL_PORT: u16 = 40_000;
const PEER_PORT: u16 = 7000;

fn connected(mut now: Instant, tcp_offload: bool) -> (Network<RecordingIo>, ConnId) {
    let config = |ip: [u8; 4], local_mac, peer_mac| {
        let mut cfg = NetworkConfig::new(ip.into(), 1500, 256 << 20);
        cfg.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
        cfg.tcp.max_connections = 4;
        cfg.tcp.max_listeners = 1;
        cfg.tcp.connection.timestamps = false;
        cfg.tcp.connection.adaptive_ack = false;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg
    };
    let (incoming, wire) = (Queue::default(), Queue::default());
    let mut inner = TestIo::new(&incoming, &wire, TestIoStats::new());
    inner.tx_tcp_csum = tcp_offload;
    inner.in_place_max_inline = Some(usize::MAX);
    inner.chunk_pool = Some(TestChunkPool::new(16_384, 64));
    inner.tso = Some(tso_caps(1500, true));
    inner.verify_wire = true;
    let io = RecordingIo { inner, attempts: Vec::new() };
    let mut tx = Network::new(config(LOCAL, CLIENT_MAC, SERVER_MAC), io, [1; 32], now).unwrap();
    let peer_io = TestIo::new(&wire, &incoming, TestIoStats::new());
    let mut peer = Network::new(config(PEER, SERVER_MAC, CLIENT_MAC), peer_io, [2; 32], now).unwrap();
    let listener = peer.listen(PEER_PORT, 4).unwrap();
    // Both native handle fields must differ from their core counterparts.
    tx.free_connections.reverse();
    let slot = tx.free_connection_slot().unwrap();
    tx.connections[slot].generation = 7;
    let id = tx.connect_from(SocketAddr::from((PEER, PEER_PORT)), Some(LOCAL_PORT)).unwrap();
    for _ in 0..4 {
        now += us_to_ticks(&tx, 100);
        tx.drive_step(now, BUDGET);
        peer.drive_step(now, BUDGET);
    }
    peer.accept(listener).unwrap();
    tx.set_nodelay(id, true).unwrap();
    let (index, generation) = tx.conn_core_key(id).unwrap();
    assert_ne!(index, id.slot());
    assert_ne!(generation, id.generation);
    assert!(tx.endpoint.fast_path_slot_hot_if_ok(index as u32).is_some());
    assert_eq!(tx.send_progress(id).unwrap().queued_end, 0);
    assert!(wire.borrow().is_empty());
    tx.io.attempts.clear();
    (tx, id)
}

fn data(tx: &Network<RecordingIo>, id: ConnId, start: usize, len: usize) -> TxToken {
    let (index, generation) = tx.conn_core_key(id).unwrap();
    TxToken::data(index, generation, start as u64, len)
}

#[track_caller]
fn check_wire(tx: &mut Network<RecordingIo>, seq: u32, payloads: &[&[u8]]) {
    assert_eq!(tx.flush_fast_path_staged_only().unwrap(), 0);
    let mut wire = tx.io.inner.outgoing.borrow_mut();
    assert_eq!(wire.len(), payloads.len());
    let mut next = seq;
    for &expected in payloads {
        let frame = wire.pop_front().unwrap();
        let (start, flags, payload) = parse_eth_ipv4_tcp(&frame).unwrap();
        assert_eq!((start, payload), (next, expected));
        assert_eq!(flags & !ntcp::wire::PSH, ntcp::wire::ACK);
        assert_eq!(frame.len(), (54 + expected.len()).max(60));
        next = next.wrapping_add(expected.len() as u32);
    }
}

#[test]
fn direct_retry_and_pending_prefix_cross_sequence_wrap() {
    // Move the four-microsecond ISN clock to put the first write across wrap.
    let (base, id) = connected(0, true);
    let seq = u32::MAX - 3;
    let shift = seq.wrapping_sub(base.send_progress(id).unwrap().next_write_sequence);
    let (mut tx, id) = connected(u64::from(shift) * us_to_ticks(&base, 4), true);
    let slot = tx.conn_core_key(id).unwrap().0 as u32;
    assert_eq!(tx.send_progress(id).unwrap().next_write_sequence, seq);
    assert_eq!(fresh_tx_token(&tx.endpoint, u32::MAX, 8), TxToken::Invalid);
    let first = data(&tx, id, 0, 8);
    tx.io.inner.stats.fast_path_tx_block_remaining.set(1);
    assert_eq!(tx.emit_fast_path_tx_outcome(id, slot, b"01234567", tx.now).unwrap(), FastTxEmit::FallbackToCold);
    assert_eq!(tx.io.attempts, [(Inline, first, false)]);
    assert_eq!(tx.send_progress(id).unwrap().queued_end, 0);
    check_wire(&mut tx, seq, &[]);
    let now = tx.now;
    assert_eq!(tx.write_turn(id, b"01234567", true, || now).unwrap().0, 8);
    assert_eq!(tx.io.attempts, [(Inline, first, false), (Inline, first, true)]);
    check_wire(&mut tx, seq, &[b"01234567"]);

    tx.io.attempts.clear();
    tx.write_whole(id, b"abc", WriteOptions::default());
    tx.write_whole(id, b"de", WriteOptions::default());
    assert!(tx.io.attempts.is_empty());
    assert_eq!(tx.send_progress(id).unwrap().queued_end, 13);
    tx.push_step(id, now);
    assert_eq!(tx.io.attempts, [(Inline, data(&tx, id, 8, 5), true)]);
    check_wire(&mut tx, 4, &[b"abcde"]);
}

#[test]
fn pending_split_with_software_tcp_checksum_advances_only_by_the_submitted_prefix() {
    let (mut tx, id) = connected(0, false);
    let slot = tx.conn_core_key(id).unwrap().0 as u32;
    let seq = tx.send_progress(id).unwrap().next_write_sequence;
    let mss = usize::from(tx.endpoint.fast_path_slot_hot(slot).unwrap().mss);
    let bytes = make_pattern(mss + 3, 13, 1);
    tx.io.inner.in_place_max_inline = Some(60);
    tx.write_whole(id, &bytes[..mss - 3], WriteOptions::default());
    tx.write_whole(id, &bytes[mss - 3..], WriteOptions::default());
    assert_eq!(tx.fast_path_pending_tx_bytes(id, slot), bytes.len());
    assert_eq!(tx.flush_pending_fast_path_tx_budgeted(1).unwrap(), 1);
    assert_eq!(tx.fast_path_pending_tx_bytes(id, slot), 3);
    assert_eq!(tx.send_progress(id).unwrap().queued_end, bytes.len() as u64);
    let first = data(&tx, id, 0, mss);
    assert_eq!(tx.io.attempts, [(Inline, first, false), (Copy, first, true)]);
    assert_eq!(tx.flush_pending_fast_path_tx_budgeted(1).unwrap(), 1);
    assert_eq!(&tx.io.attempts[2..], &[(Inline, data(&tx, id, mss, 3), true)]);
    check_wire(&mut tx, seq, &[&bytes[..mss], &bytes[mss..]]);
}

#[test]
fn checksum_retries_and_pure_ack_keep_their_tokens() {
    for (limit, paths) in [
        (Some(usize::MAX), &[Inline, Copy, Inline][..]),
        (Some(0), &[Inline, Copy, Inline, Copy][..]),
        (None, &[Copy, Copy][..]),
    ] {
        let (mut tx, id) = connected(0, true);
        let slot = tx.conn_core_key(id).unwrap().0 as u32;
        let seq = tx.send_progress(id).unwrap().next_write_sequence;
        tx.io.inner.in_place_max_inline = limit;
        tx.io.inner.tx_ipv4_csum = false;
        let now = tx.now;
        assert_eq!(tx.write_turn(id, b"data", true, || now).unwrap().0, 4);
        let token = data(&tx, id, 0, 4);
        let expected: Vec<_> = paths.iter().enumerate()
            .map(|(i, &path)| (path, token, i + 1 == paths.len())).collect();
        assert_eq!(tx.io.attempts, expected);
        assert!(!tx.fast_path.as_ref().unwrap().tx_ipv4_offload);
        check_wire(&mut tx, seq, &[b"data"]);

        tx.io.attempts.clear();
        let (us, tick, offload) = tx.prepare_fast_path_ack_batch_ctx();
        assert!(tx.emit_one_fast_pure_ack(id.slot(), slot, id.generation, us, tick, offload).unwrap().is_submitted());
        if limit == Some(0) {
            assert_eq!(tx.io.attempts, [(Inline, TxToken::Control, false), (Copy, TxToken::Control, true)]);
        } else {
            assert_eq!(tx.io.attempts, [(paths[0], TxToken::Control, true)]);
        }
        assert_eq!(tx.send_progress(id).unwrap().queued_end, 4);
        check_wire(&mut tx, seq.wrapping_add(4), &[b""]);
    }
}

#[test]
fn refused_gso_and_blocked_small_prefix_retry_the_same_bytes() {
    let (mut tx, id) = connected(0, true);
    let slot = tx.conn_core_key(id).unwrap().0 as u32;
    let seq = tx.send_progress(id).unwrap().next_write_sequence;
    let mss = usize::from(tx.endpoint.fast_path_slot_hot(slot).unwrap().mss);
    let bytes = make_pattern(mss + 37, 11, 3);
    tx.write_whole(id, &bytes, WriteOptions::default());
    assert!(tx.io.attempts.is_empty());
    assert_eq!(tx.send_progress(id).unwrap().queued_end, bytes.len() as u64);
    let full = data(&tx, id, 0, bytes.len());
    let first = data(&tx, id, 0, mss);
    let last = data(&tx, id, mss, 37);
    tx.io.inner.in_place_max_inline = None;
    tx.io.inner.stats.gso_refuse_remaining.set(2);
    tx.io.inner.stats.fast_path_tx_block_remaining.set(1);
    let blocked = tx.drain_fast_path_tx_conn(id, slot, tx.now, 2).unwrap();
    assert!(blocked.tx_blocked && blocked.submissions == 0);
    assert_eq!(tx.io.attempts, [(Gso, full, false), (Copy, first, false)]);
    assert_eq!(tx.endpoint.fast_path_tx_stream_end(slot), Some(0));
    check_wire(&mut tx, seq, &[]);

    let sent = tx.drain_fast_path_tx_conn(id, slot, tx.now, 2).unwrap();
    assert_eq!((sent.submissions, sent.transmitted_segs), (2, 2));
    assert_eq!(&tx.io.attempts[2..], &[(Gso, full, false), (Copy, first, true), (Copy, last, true)]);
    check_wire(&mut tx, seq, &[&bytes[..mss], &bytes[mss..]]);
}

#[test]
fn aggregate_has_one_range_and_following_chunk_packets_exclude_padding() {
    let (mut tx, id) = connected(0, true);
    let slot = tx.conn_core_key(id).unwrap().0 as u32;
    let seq = tx.send_progress(id).unwrap().next_write_sequence;
    let mss = usize::from(tx.endpoint.fast_path_slot_hot(slot).unwrap().mss);
    let bytes = make_pattern(mss + 37, 7, 11);
    tx.write_whole(id, &bytes, WriteOptions::default());
    let sent = tx.drain_fast_path_tx_conn(id, slot, tx.now, 1).unwrap();
    assert_eq!((sent.submissions, sent.transmitted_segs), (1, 2));
    for part in [&b"x"[..], b"ordinary"] {
        tx.write_whole(id, part, WriteOptions::default());
        assert_eq!(tx.drain_fast_path_tx_conn(id, slot, tx.now, 1).unwrap().submissions, 1);
    }
    assert_eq!(tx.io.attempts, [
        (Gso, data(&tx, id, 0, bytes.len()), true),
        (Packet, data(&tx, id, bytes.len(), 1), true),
        (Packet, data(&tx, id, bytes.len() + 1, 8), true),
    ]);
    check_wire(&mut tx, seq, &[&bytes[..mss], &bytes[mss..], b"x", b"ordinary"]);

    // A replay from an aggregate carries only its first segment.
    assert!(tx.endpoint.fast_path_invalidate_slot(slot).is_none());
    tx.io.attempts.clear();
    tx.send_from_parked(slot, true).unwrap();
    assert_eq!(tx.io.attempts, [(Raw, data(&tx, id, 0, mss), true)]);
    check_wire(&mut tx, seq, &[&bytes[..mss]]);
}

#[test]
fn parked_replay_uses_acknowledged_cursor_and_empty_probe_is_control() {
    let (mut tx, id) = connected(0, true);
    let slot = tx.conn_core_key(id).unwrap().0 as u32;
    let hot = *tx.endpoint.fast_path_slot_hot(slot).unwrap();
    let ack = |n| build_eth_ipv4_tcp_data_frame(
        SERVER_MAC, CLIENT_MAC, PEER, LOCAL, PEER_PORT, LOCAL_PORT,
        hot.rcv_nxt, hot.snd_nxt.wrapping_add(n), &[],
    );
    let now = tx.now;
    assert_eq!(tx.write_turn(id, b"prefix", true, || now).unwrap().0, 6);
    check_wire(&mut tx, hot.snd_nxt, &[b"prefix"]);
    tx.io.inner.incoming.borrow_mut().push_back(ack(6));
    let now = now + us_to_ticks(&tx, 100);
    tx.drive_step(now, BUDGET);
    assert_eq!(tx.send_progress(id).unwrap().acknowledged, 6);
    tx.io.attempts.clear();
    assert_eq!(tx.write_turn(id, b"xy", true, || now).unwrap().0, 2);
    let token = data(&tx, id, 6, 2);
    assert_eq!(tx.io.attempts, [(Inline, token, true)]);
    let seq = hot.snd_nxt.wrapping_add(6);
    check_wire(&mut tx, seq, &[b"xy"]);
    assert!(tx.endpoint.fast_path_invalidate_slot(slot).is_none());
    assert!(tx.endpoint.fast_path_slot_sync_pending(slot));
    tx.io.inner.stats.tx_block_remaining.set(1);
    tx.send_from_parked(slot, true).unwrap();
    check_wire(&mut tx, seq, &[]);
    tx.send_from_parked(slot, true).unwrap();
    assert_eq!(&tx.io.attempts[1..], &[(Raw, token, false), (Raw, token, true)]);
    check_wire(&mut tx, seq, &[b"xy"]);

    let frame = ack(8);
    let tcp = ntcp_ip::PlainTcp::parse(&frame[14..]).unwrap();
    assert_eq!(tx.endpoint.fast_path_parked_ack(slot, tcp.ip(), tcp.payload()), Some((seq.wrapping_add(2), 0)));
    tx.io.attempts.clear();
    tx.send_from_parked(slot, true).unwrap();
    assert_eq!(tx.io.attempts, [(Raw, TxToken::Control, true)]);
    check_wire(&mut tx, seq.wrapping_add(1), &[b""]);
}
