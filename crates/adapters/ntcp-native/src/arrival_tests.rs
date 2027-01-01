//! The arrival log against the wire: the test device stamps each frame with its number, so an
//! entry's stamp names the frame that it must describe.

use super::*;
use crate::WriteOptions;
use crate::test_support::{BUDGET, FastPathHarness, Stepped, drain_all_events, read_all_len};
use std::collections::{BTreeMap, HashMap};

fn ring(words: usize) -> (crate::ArrivalWriter, ArrivalReader) {
    arrival_ring(Box::leak((0..words).map(|_| AtomicU64::new(0)).collect())).unwrap()
}

/// A data frame on the wire: the client's port, sequence number and payload.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Data { port: u16, seq: u32, payload: Vec<u8> }

fn data(frame: &[u8]) -> Option<Data> {
    let long = |at: usize| usize::from(u16::from_be_bytes([frame[at], frame[at + 1]]));
    let (tcp, end) = match frame[12..14] {
        [0x08, 0x00] if frame[23] == 6 => (14 + usize::from(frame[14] & 0xf) * 4, 14 + long(16)),
        [0x86, 0xdd] if frame[20] == 6 => (54, 54 + long(18)),
        _ => return None,
    };
    let payload = frame[tcp + usize::from(frame[tcp + 12] >> 4) * 4..end].to_vec();
    (!payload.is_empty()).then(|| Data {
        port: long(tcp) as u16,
        seq: u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap()),
        payload,
    })
}

/// What a recorder does with the log: it knows only the bases and the words.
struct Recorder { reader: ArrivalReader, tail: Vec<u64>, expected: HashMap<u16, u32> }

#[derive(Clone, Debug, Eq, PartialEq)]
struct Seen { stamp: u32, connection: u16, seq: u32, len: u32, fast: bool, in_order: bool }

impl Recorder {
    fn new(reader: ArrivalReader) -> Self { Self { reader, tail: Vec::new(), expected: HashMap::new() } }
    fn base(&mut self, base: ArrivalBase) { self.expected.insert(base.connection, base.next); }
    fn words(&mut self) -> &[u64] {
        // Seven at a time, so that entries are cut, too.
        let mut out = [0; 7];
        loop {
            match self.reader.read(&mut out) {
                0 => return &self.tail,
                n => self.tail.extend_from_slice(&out[..n]),
            }
        }
    }
    fn entries(&mut self) -> Vec<Arrival> {
        self.words();
        let (mut at, mut entries) = (0, Vec::new());
        while let Some((entry, words)) = decode(&self.tail[at..]) {
            entries.push(entry);
            at += words;
        }
        self.tail.drain(..at);
        entries
    }
    fn seen(&mut self) -> Vec<Seen> {
        let entries = self.entries();
        entries.into_iter().map(|entry| match entry {
            Arrival::Short { stamp, connection, len } => {
                let expected = self.expected.get_mut(&connection).expect("a base for the connection");
                let (seq, len) = (*expected, u32::from(len));
                *expected = seq.wrapping_add(len);
                Seen { stamp, connection, seq, len, fast: true, in_order: true }
            }
            Arrival::Long { stamp, connection, seq, len, in_order, next, .. } => {
                let expected = self.expected.insert(connection, next).expect("a base for the connection");
                assert_eq!(in_order, seq == expected, "{entry:?}");
                Seen { stamp, connection, seq, len: u32::from(len), fast: false, in_order }
            }
            Arrival::Held { .. } | Arrival::Pruned { .. } => panic!("expected a frame: {entry:?}"),
        }).collect()
    }
}

/// A harness whose server logs, and the frames it got since, by their stamps.
struct Log { h: FastPathHarness, recorder: Recorder, frames: BTreeMap<u32, Data>, stamp: u32 }

impl Log {
    fn new(mut h: FastPathHarness, words: usize) -> Self {
        let (writer, reader) = ring(words);
        h.server_stats.next_stamp.set(Some(1));
        assert!(h.server.set_arrival_log(Some(writer)).unwrap().is_none());
        let mut recorder = Recorder::new(reader);
        recorder.base(h.server.arrival_base(h.s).unwrap());
        Self { h, recorder, frames: BTreeMap::new(), stamp: 1 }
    }
    fn fast(words: usize) -> Self { Self::new(FastPathHarness::graduated(|_| {}, |_| {}, false, 7100), words) }
    fn poll_clock(&mut self, clock: fn() -> u64) {
        let writer = self.h.server.set_arrival_log(None).unwrap().unwrap();
        self.h.server.set_arrival_log(Some(writer.with_poll_clock(clock))).unwrap();
    }

    fn send(&mut self, id: ConnId, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.h.client.write_whole(id, bytes, WriteOptions::default());
        let now = self.h.tick(10);
        self.h.client.drive_step(now, BUDGET);
        self.h.to_server.borrow_mut().drain(..).collect()
    }
    /// Gives the server these frames, as one burst if it has places for all of them.
    fn deliver(&mut self, frames: Vec<Vec<u8>>) {
        for frame in &frames {
            if let Some(data) = data(frame) { self.frames.insert(self.stamp, data); }
            self.stamp += 1;
        }
        self.h.to_server.borrow_mut().extend(frames);
        let now = self.h.tick(10);
        loop {
            self.h.server.drive_step(now, BUDGET);
            if self.h.to_server.borrow().is_empty() { break; }
        }
        assert_eq!(self.h.server_stats.next_stamp.get(), Some(self.stamp));
    }
    fn answer(&mut self) {
        let now = self.h.tick(10);
        self.h.client.drive_step(now, BUDGET);
        let frames = self.h.to_server.borrow_mut().drain(..).collect();
        self.deliver(frames);
    }
    /// The entries since the last call, each checked against its frame.
    fn seen(&mut self) -> Vec<Seen> {
        let seen = self.recorder.seen();
        for s in &seen {
            let frame = &self.frames[&s.stamp];
            assert_eq!((s.seq, s.len as usize), (frame.seq, frame.payload.len()), "{s:?}");
        }
        seen
    }
    fn counts(&self) -> ArrivalCounts { self.h.server.arrival_counts() }
}

fn kinds(seen: &[Seen]) -> Vec<(u32, bool, bool)> { seen.iter().map(|s| (s.stamp, s.fast, s.in_order)).collect() }

#[test]
fn a_ring_takes_a_power_of_two_of_words() {
    for (words, good) in [(0, false), (32, false), (64, true), (96, false), (128, true)] {
        let words: &'static [AtomicU64] = Box::leak((0..words).map(|_| AtomicU64::new(0)).collect());
        assert_eq!(arrival_ring(words).is_ok(), good, "{}", words.len());
    }
}

#[test]
fn an_entry_has_the_announced_bits() {
    let (mut writer, mut reader) = ring(64);
    writer.short(Some(0x89ab_cdef), 0x1234, 0x5678);
    writer.publish();
    let mut words = [0; 4];
    assert_eq!((reader.read(&mut words), words[0]), (1, 0x5678_1234_89ab_cdef));
    assert_eq!(decode(&words), Some((Arrival::Short { stamp: 0x89ab_cdef, connection: 0x1234, len: 0x5678 }, 1)));
    writer.long(Some(0x89ab_cdef), 0x1234, 0xfedc_ba98, 0x5678, IN_ORDER, 0x7654_3210);
    writer.publish();
    assert_eq!(reader.read(&mut words), 3);
    assert_eq!(words[..3], [0x5678_ffff_89ab_cdef, 0x0001_1234_fedc_ba98, 0x0000_0000_7654_3210]);
    let long = Arrival::Long {
        stamp: 0x89ab_cdef, connection: 0x1234, seq: 0xfedc_ba98, len: 0x5678, in_order: true, next: 0x7654_3210, kept: Kept::All,
    };
    assert_eq!(decode(&words), Some((long, 3)));
    assert_eq!((decode(&words[..2]), decode(&[])), (None, None));
    words[1] |= 1 << 50;
    assert!(matches!(decode(&words), Some((Arrival::Long { in_order: true, kept: Kept::Nothing, .. }, 3))));
    words[1] = 1 << 51;
    assert!(matches!(decode(&words), Some((Arrival::Long { in_order: false, kept: Kept::Part, .. }, 3))));
    assert_eq!(decode(&[word(0, LONG, 0), 0x0010_1234_fedc_ba98, 0]),
        Some((Arrival::Pruned { connection: 0x1234, seq: 0xfedc_ba98 }, 3)));
}

#[test]
fn short_lengths_advance_across_sequence_wrap() {
    let (mut writer, reader) = ring(64);
    let mut recorder = Recorder::new(reader);
    recorder.expected.insert(7, u32::MAX - 2);
    writer.reserve_burst(2);
    writer.short(Some(u32::MAX), 7, 4);
    writer.short(Some(0), 7, 9);
    writer.publish();
    let seen = recorder.seen();
    assert_eq!((seen[0].seq, seen[1].seq, recorder.expected[&7]), (u32::MAX - 2, 1, 10));
    assert_eq!((seen[1].stamp, writer.unstamped), (0, 0));
}

#[test]
fn a_frame_on_the_fast_path_gives_one_word() {
    let mut log = Log::fast(64);
    for (i, bytes) in [&b"ping"[..], b"a longer request"].into_iter().enumerate() {
        let frames = log.send(log.h.c, bytes);
        log.deliver(frames);
        assert_eq!(log.h.server.arrival_position(), i as u64 + 1);
        assert_eq!(kinds(&log.seen()), [(i as u32 + 1, true, true)]);
        assert_eq!(log.h.read_server_str(), bytes);
    }
    assert_eq!(log.counts(), ArrivalCounts { data_frames: 2, dropped: 0, unstamped: 0 });
}

#[test]
fn a_frame_without_a_stamp_is_counted() {
    let mut log = Log::fast(64);
    log.h.server_stats.next_stamp.set(None);
    let frames = log.send(log.h.c, b"ping");
    log.h.to_server.borrow_mut().extend(frames);
    let now = log.h.tick(10);
    log.h.server.drive_step(now, BUDGET);
    assert!(matches!(log.recorder.entries()[..], [Arrival::Short { stamp: 0, .. }]));
    assert_eq!(log.counts(), ArrivalCounts { data_frames: 1, dropped: 0, unstamped: 1 });
}

#[test]
fn a_nonempty_burst_takes_one_poll_stamp() {
    use std::cell::Cell;
    thread_local! { static TSC: Cell<u64> = const { Cell::new(0) }; }
    for fast in [true, false] {
        let mut log = if fast { Log::fast(64) } else { Log::new(FastPathHarness::builder().ipv6().build(), 64) };
        TSC.set(0x1_89ab_cdef);
        log.poll_clock(|| TSC.replace(TSC.get() + 1));
        log.h.client.set_nodelay(log.h.c, true).unwrap();
        let mut frames = log.send(log.h.c, b"one");
        frames.extend(log.send(log.h.c, b"two"));
        log.deliver(frames);
        assert_eq!(kinds(&log.recorder.seen()), [(0x89ab_cdef, fast, true); 2]);
        log.deliver(vec![]);
        assert_eq!(TSC.get(), 0x1_89ab_cdf0);
    }
}

#[test]
fn a_gap_its_filling_and_a_duplicate_give_long_entries() {
    let mut log = Log::fast(256);
    let first = log.send(log.h.c, b"first");
    let second = log.send(log.h.c, b"second");
    let third = log.send(log.h.c, b"third");
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    log.deliver(second.clone());
    assert_eq!(kinds(&log.seen()), [(1, false, false)]);
    assert_eq!(log.recorder.expected[&base.connection], base.next);
    assert_eq!(log.h.server.arrival_base(log.h.s).unwrap().early_end, base.next.wrapping_add(11));
    log.deliver(first);
    assert_eq!(kinds(&log.seen()), [(2, false, true)]);
    assert_eq!(log.recorder.expected[&base.connection], base.next + 11, "the early data counts now");
    log.deliver(second);
    assert_eq!(kinds(&log.seen()), [(3, false, false)]);
    log.deliver(third);
    assert!(log.seen()[0].in_order);
    assert_eq!(log.h.read_server_str(), b"firstsecondthird");
    // Back on the fast path, the next short entry starts where the long ones ended.
    for _ in 0..4 {
        let frames = log.send(log.h.c, b"more");
        log.deliver(frames);
        assert_eq!(log.h.read_server_str(), b"more");
        log.answer();
    }
    let seen = log.seen();
    assert!(seen.len() == 4 && seen[3].fast, "{seen:?}");
}

#[test]
fn off_the_fast_path_each_frame_of_a_burst_gives_a_long_entry() {
    // Taken one by one, and in bursts, of which the stack gets several frames together.
    for harness in [FastPathHarness::builder().burst(false), FastPathHarness::builder().ipv6()] {
        let mut log = Log::new(harness.build(), 1024);
        assert!(log.h.server.fast_path.is_none());
        log.h.client.set_nodelay(log.h.c, true).unwrap();
        let mut frames = Vec::new();
        for i in 0..5 { frames.extend(log.send(log.h.c, &[i; 700])); }
        let sent = frames.len();
        log.deliver(frames);
        let seen = log.seen();
        assert_eq!(seen.len(), sent);
        assert!(seen.iter().all(|s| !s.fast && s.in_order), "{seen:?}");
        assert_eq!(log.h.server.arrival_position(), 3 * sent as u64);
        assert_eq!(log.h.read_server_str().len(), 3500);
        assert_eq!(log.counts().data_frames, sent as u64);
        assert_eq!(log.recorder.expected[&0], log.h.server.arrival_base(log.h.s).unwrap().next);
    }
}

#[test]
fn two_connections_in_one_burst_keep_their_numbers() {
    let mut log = Log::fast(256);
    let (c, s) = log.h.connect_extra();
    log.h.client.set_nodelay(c, true).unwrap();
    log.h.server.set_nodelay(s, true).unwrap();
    log.recorder.entries();
    log.stamp = log.h.server_stats.next_stamp.get().unwrap();
    for _ in 0..3 {
        for (c, s) in [(c, s), (log.h.c, log.h.s)] {
            let frames = log.send(c, b"warm");
            log.deliver(frames);
            read_all_len(&mut log.h.server, s);
            log.answer();
        }
    }
    log.recorder.entries();
    for id in [log.h.s, s] { let base = log.h.server.arrival_base(id).unwrap(); log.recorder.base(base); }
    let mut frames = log.send(log.h.c, b"one");
    frames.extend(log.send(c, b"two!"));
    frames.extend(log.send(log.h.c, b"three"));
    log.deliver(frames);
    let seen = log.seen();
    let numbers: Vec<_> = seen.iter().map(|x| usize::from(x.connection)).collect();
    assert_eq!(numbers, [log.h.s.slot(), s.slot(), log.h.s.slot()]);
    assert_eq!(seen.iter().map(|x| x.len).collect::<Vec<_>>(), [3, 4, 5]);
    assert!(seen.iter().all(|x| x.fast), "{seen:?}");
}

#[test]
fn a_full_ring_drops_and_counts() {
    let mut log = Log::fast(64);
    for _ in 0..70 {
        let frames = log.send(log.h.c, b"ping");
        log.deliver(frames);
        log.h.read_server_str();
    }
    assert_eq!(log.h.server.arrival_position(), 64);
    assert_eq!(log.counts(), ArrivalCounts { data_frames: 70, dropped: 6, unstamped: 0 });
    assert_eq!(log.seen().len(), 64);
    // Room again: the writer finds it by itself.
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    log.recorder.base(base);
    let frames = log.send(log.h.c, b"ping");
    log.deliver(frames);
    assert_eq!(kinds(&log.seen()), [(71, true, true)]);
    assert_eq!(log.counts().dropped, 6);
}

#[test]
fn a_long_entry_is_written_whole_or_not_at_all() {
    let (mut writer, mut reader) = ring(64);
    for _ in 0..62 { writer.short(Some(1), 1, 1); }
    writer.long(Some(2), 1, 1, 1, IN_ORDER, 2);
    writer.short(Some(3), 1, 1);
    writer.publish();
    assert_eq!((writer.at, writer.dropped), (63, 1));
    assert_eq!(reader.read(&mut [0; 63]), 63);
    writer.long(Some(4), 1, 1, 1, IN_ORDER, 2);
    writer.publish();
    let mut words = [0; 3];
    assert_eq!(reader.read(&mut words), 3);
    assert!(matches!(decode(&words), Some((Arrival::Long { stamp: 4, .. }, 3))), "across the ring's end");
}

#[test]
fn exceptions_use_room_reserved_for_shorts() {
    for (flags, len, next) in [(IN_ORDER, 8, 78), (HELD, 8, 0), (PRUNED, 0, 0)] {
        let (mut writer, mut reader) = ring(64);
        writer.reserve_burst(59);
        for stamp in 0..59 { writer.short(Some(stamp), 1, 1); }
        writer.reserve_burst(5);
        writer.short(Some(59), 1, 1);
        writer.put_long(0, 1, 70, len, flags, next);
        writer.short(None, 1, 2);
        writer.short(Some(62), 1, 3);
        writer.short(None, 1, 4);
        writer.publish();
        assert_eq!((writer.at, writer.dropped, writer.unstamped), (64, 2, 2));
        let mut words = [0; 64];
        assert_eq!(reader.read(&mut words), 64);
        for (i, &value) in words[..60].iter().enumerate() { assert_eq!(value, word(i as u32, 1, 1)); }
        assert_eq!(words[60..], [word(0, LONG, len), word(70, 1, flags), u64::from(next), word(0, 1, 2)]);
    }
}

#[test]
fn a_log_taken_out_and_set_again_goes_on() {
    let mut log = Log::fast(64);
    let frames = log.send(log.h.c, b"one");
    log.deliver(frames);
    let writer = log.h.server.set_arrival_log(None).unwrap();
    assert_eq!((log.h.server.arrival_position(), log.counts().data_frames), (0, 1));
    let frames = log.send(log.h.c, b"unlogged");
    log.deliver(frames);
    assert_eq!(log.counts().data_frames, 1);
    log.h.server.set_arrival_log(writer).unwrap();
    assert_eq!(log.h.server.arrival_position(), 1);
    log.seen();
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    log.recorder.base(base);
    let frames = log.send(log.h.c, b"two");
    log.deliver(frames);
    assert_eq!(kinds(&log.seen()), [(3, true, true)]);
    assert_eq!(log.counts(), ArrivalCounts { data_frames: 2, dropped: 0, unstamped: 0 });
}

#[test]
fn the_base_ties_sequence_numbers_to_the_applications_positions() {
    let mut log = Log::fast(64);
    let start = log.h.server.arrival_base(log.h.s).unwrap();
    assert_eq!(start.connection, log.h.s.slot() as u16);
    // Read on the fast path, partly, and not at all.
    let frames = log.send(log.h.c, b"0123456789");
    let seq = data(&frames[0]).unwrap().seq;
    log.deliver(frames);
    let mut out = [0; 4];
    assert_eq!(log.h.server.try_read_len(log.h.s, &mut out).unwrap(), 4);
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    assert_eq!((base.first, base.next, base.read), (start.first, start.next + 10, start.read + 4));
    let position = |s: u32| base.read as i64 + i64::from(s.wrapping_sub(base.first.wrapping_add(base.read as u32)) as i32);
    assert_eq!(position(seq), start.read as i64);
    let crate::ReadOutcome::Data { range, .. } = log.h.server.try_read(log.h.s, &mut [0; 64]).unwrap() else { panic!() };
    assert_eq!((position(seq + 4), position(base.next)), (range.start as i64, range.end as i64));
    let c = log.h.client.connect(log.h.peer_addr).unwrap();
    assert!(log.h.client.arrival_base(c).is_err_and(|e| e.is_would_block()), "no number before the handshake");
}

// A full segment, then another that can be delivered ahead of it.
fn early_pair() -> (Log, Vec<u8>, Vec<u8>) {
    let h = FastPathHarness::builder().build_with(|_| {}, |cfg| {
        cfg.tcp.max_buffer_bytes = 1 << 20;
        cfg.tcp.connection.receive_capacity = 4096;
        cfg.tcp.connection.receive_capacity_max = 0;
    });
    let mut log = Log::new(h, 64);
    log.h.client.set_nodelay(log.h.c, true).unwrap();
    let [first, second] = log.send(log.h.c, &[7; 2896]).try_into().unwrap();
    assert_eq!(data(&second).unwrap().payload.len(), 1448);
    (log, first, second)
}

// Ethernet, IPv4, TCP with timestamps. Repair the checksum after changing a header field.
fn change(frame: &mut [u8], at: usize, by: u32) {
    let field = &mut frame[at..at + 4];
    let old = u32::from_be_bytes(field.try_into().unwrap());
    field.copy_from_slice(&old.wrapping_add(by).to_be_bytes());
    let ip = ntcp::IpMetadata {
        source: <[u8; 4]>::try_from(&frame[26..30]).unwrap().into(),
        destination: <[u8; 4]>::try_from(&frame[30..34]).unwrap().into(),
    };
    frame[50..52].fill(0);
    let sum = ntcp::wire::checksum(ip, &frame[34..]).unwrap();
    frame[50..52].copy_from_slice(&sum.to_be_bytes());
}

fn refused(mut log: Log, frame: Vec<u8>, why: ntcp::DropReason) {
    let before = log.h.server.stack_counters().drops[why];
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    let seq = data(&frame).unwrap().seq;
    log.deliver(vec![frame]);
    assert_eq!(log.h.server.stack_counters().drops[why], before + 1);
    assert_eq!(log.recorder.words(), [word(1, LONG, 1448), word(seq, base.connection, 4), u64::from(base.next)]);
}

#[test]
fn early_refused_for_memory() {
    let (mut log, _, early) = early_pair();
    log.h.server.endpoint.set_embedding_charge(log.h.server.config.tcp.max_buffer_bytes);
    refused(log, early, ntcp::DropReason::ProtoMem);
}

#[test]
fn early_refused_by_paws() {
    let (log, _, mut early) = early_pair();
    assert_eq!(early[54..58], [1, 1, 8, 10]);
    change(&mut early, 58, 0u32.wrapping_sub(9000));
    refused(log, early, ntcp::DropReason::TcpRfc7323Paws);
}

#[test]
fn early_refused_for_checksum() {
    let (mut log, _, mut early) = early_pair();
    log.h.server.io.rx_l4_good = false;
    early[50] ^= 1;
    refused(log, early, ntcp::DropReason::TcpCsum);
}

#[test]
fn early_refused_beyond_window() {
    let (log, _, mut early) = early_pair();
    change(&mut early, 38, 4096);
    refused(log, early, ntcp::DropReason::TcpInvalidSequence);
}

#[test]
fn early_refused_for_ack_of_unsent_data() {
    let (log, _, mut early) = early_pair();
    change(&mut early, 42, 1_000_000);
    refused(log, early, ntcp::DropReason::TcpAckUnsentData);
}

#[test]
fn early_cut_by_window() {
    let (mut log, _, mut early) = early_pair();
    change(&mut early, 38, 1448);
    log.deliver(vec![early]);
    assert_eq!(log.recorder.words()[1] >> 48, 8);
}

fn pruned(mut log: Log, first: Vec<u8>, early: Vec<u8>) {
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    let seq = data(&early).unwrap().seq;
    log.deliver(vec![first]);
    assert_eq!(log.h.server.stack_counters().ofo_pruned, 1);
    let words = log.recorder.words();
    assert_eq!(words[3..6], [word(0, LONG, 0), word(seq, base.connection, 16), 0]);
    assert_eq!(words[6] as u32, 2, "the cut precedes the frame that filled the gap");
    assert_eq!(log.counts(), ArrivalCounts { data_frames: 2, dropped: 0, unstamped: 0 });
    log.h.server.endpoint.set_embedding_charge(0);
    log.deliver(vec![early]);
    assert_eq!(log.h.read_server_str().len(), 2896);
}

#[test]
fn early_pruned_for_receive_memory() {
    let (mut log, first, early) = early_pair();
    log.deliver(vec![early.clone()]);
    log.h.server.endpoint.set_embedding_charge(log.h.server.config.tcp.max_buffer_bytes);
    pruned(log, first, early);
}

#[test]
fn early_pruned_for_device_frames() {
    let (mut log, first, early) = early_pair();
    // TestIo normally returns heap frames. Give the same bytes a device's lifetime instead.
    static DEVICE: ntcp_io::RxFrameVtable = ntcp_io::RxFrameVtable { release: |_, _| {} };
    let bytes = early.clone().leak();
    let len = bytes.len();
    #[allow(unsafe_code)]
    // SAFETY: only the frame can reach the leaked bytes, and they remain valid forever.
    let frame = unsafe { ntcp_io::RxFrame::from_raw_parts(
        std::ptr::NonNull::from(bytes).cast(), len as u32, 2048, &DEVICE, std::ptr::null_mut(), 0,
    ) };
    let server = &mut log.h.server;
    // TestIo has no frame budget. Model an empty two-frame pool so the driver can retain this one frame.
    let budget = (server.frame_threshold, server.frame_target, server.frame_slack);
    (server.frame_threshold, server.frame_target, server.frame_slack) = (Some(1), 1, 1);
    server.arrival.set_stamp(Some(1));
    server.deliver_promoted_frame(server.now(), &ReceivedPacket { len, ..Default::default() }, frame, 0).unwrap();
    assert_eq!(server.endpoint.prune_device_frames(1), 1);
    (server.frame_threshold, server.frame_target, server.frame_slack) = budget;
    log.h.server_stats.next_stamp.set(Some(2));
    log.stamp = 2;
    pruned(log, first, early);
}

/// Full segments of one write that come in one burst reach the stack merged into one packet.
#[test]
fn merged_frames_give_an_entry_each() {
    let mut log = Log::fast(256);
    let frames = log.send(log.h.c, &[7; 6000]);
    let full = data(&frames[0]).unwrap().payload.len() as u32;
    assert!(frames.len() == 5 && frames[..4].iter().all(|f| data(f).unwrap().payload.len() as u32 == full));
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    let entry = |stamp, from: u32, len: u32, in_order, next: u32, kept| Arrival::Long {
        stamp, connection: base.connection, seq: base.next.wrapping_add(from), len: len as u16, in_order,
        next: base.next.wrapping_add(next), kept,
    };
    // Two that come early leave the next number where it was.
    log.deliver(frames[2..4].to_vec());
    assert_eq!(log.recorder.entries(), [entry(1, 2 * full, full, false, 0, Kept::All), entry(2, 3 * full, full, false, 0, Kept::All)]);
    // Two fill the gap. The first counts for itself, the last for what is there already.
    log.deliver(frames[..2].to_vec());
    assert_eq!(log.recorder.entries(), [entry(3, 0, full, true, full, Kept::All), entry(4, full, full, true, 4 * full, Kept::All)]);
    // All of it again: the end is new, and the frames before move nothing.
    let rest = 6000 - 4 * full;
    log.deliver(frames);
    let entries = log.recorder.entries();
    assert_eq!(entries[..4], [0, 1, 2, 3].map(|i| entry(5 + i, i * full, full, false, 4 * full, Kept::Nothing)));
    assert_eq!(entries[4..], [entry(9, 4 * full, rest, true, 6000, Kept::All)]);
    assert_eq!((log.counts().data_frames, log.h.read_server_str().len()), (9, 6000));
}

/// While the connection's own frame waits for the device, a packet for it waits, too. It has one
/// entry, made when the stack takes it, with the stamp it came with.
#[test]
fn a_retained_frame_gives_its_entry_when_it_is_replayed() {
    let mut log = Log::new(FastPathHarness::builder().burst(false).build(), 256);
    retain_frame(&mut log);
    replay_frame(&mut log);
    assert_eq!((kinds(&log.seen()), log.counts().data_frames), (vec![(1, false, true)], 1));
}

#[test]
fn a_retained_frame_keeps_its_poll_stamp_on_replay() {
    thread_local! { static TSC: std::cell::Cell<u64> = const { std::cell::Cell::new(123) }; }
    let mut log = Log::new(FastPathHarness::builder().burst(false).build(), 64);
    log.poll_clock(|| TSC.replace(TSC.get() + 1));
    retain_frame(&mut log);
    replay_frame(&mut log);
    assert_eq!(kinds(&log.recorder.seen()), [(123, false, true)]);
    assert_eq!(TSC.get(), 125);
}

#[test]
fn a_retained_frame_loses_its_stamp_when_the_poll_clock_changes() {
    let mut log = Log::new(FastPathHarness::builder().burst(false).build(), 64);
    log.poll_clock(|| 111);
    retain_frame(&mut log);
    log.poll_clock(|| panic!("replay sampled the replacement clock"));
    replay_frame(&mut log);
    assert_eq!(kinds(&log.recorder.seen()), [(0, false, true)]);
    assert_eq!(log.counts().unstamped, 1);
}

fn retain_frame(log: &mut Log) {
    let core = log.h.server_core();
    log.h.server_stats.tx_blocked.set(true);
    log.h.server.write_whole(log.h.s, b"waits", WriteOptions::default());
    let now = log.h.tick(10);
    log.h.server.drive_step(now, BUDGET);
    assert!(log.h.server.endpoint.is_output_reserved(core));
    let frames = log.send(log.h.c, b"retained");
    log.deliver(frames);
    assert_eq!((log.h.server.retained.len(), log.recorder.seen(), log.counts().data_frames), (1, vec![], 0));
    // The stamp is the frame's own, not that of the last one received.
    log.deliver(vec![vec![0; 60]]);
}

fn replay_frame(log: &mut Log) {
    log.h.server_stats.tx_blocked.set(false);
    for _ in 0..3 { log.deliver(vec![]); }
    assert_eq!(log.h.server.retained.len(), 0);
    assert_eq!(log.h.read_server_str(), b"retained");
}

/// A connection that memory keeps from leaving the fast path drops what comes, be it a frame that
/// the fast path would take or one that the device lends without a view of its bytes.
#[test]
fn a_frame_that_a_parked_connection_drops_gives_an_entry_that_moves_nothing() {
    for view in [true, false] { parked_connection_drops(view); }
}

fn parked_connection_drops(view: bool) {
    let mut log = Log::fast(256);
    let (core, slot) = (log.h.server_core(), log.h.server_core_slot());
    let now = log.h.tick(1_000);
    log.h.server.write_turn(log.h.s, b"in flight", true, || now).unwrap();
    let frames = log.send(log.h.c, b"unread");
    log.deliver(frames);
    let limit = log.h.server.config.tcp.max_buffer_bytes;
    log.h.server.endpoint.set_embedding_charge(limit);
    assert!(!log.h.server.sync_fast_path_conn_to_cold(core));
    assert!(log.h.server.endpoint.fast_path_slot_sync_pending(slot));
    let base = log.h.server.arrival_base(log.h.s).unwrap();
    let frames = log.send(log.h.c, b"dropped");
    log.h.server.io.rx_views = view;
    log.deliver(frames.clone());
    assert_eq!(kinds(&log.seen()), [(1, true, true), (2, false, true)]);
    assert_eq!(log.recorder.expected[&base.connection], base.next);
    assert_eq!(log.h.server.arrival_base(log.h.s).unwrap(), base);
    // It comes again when there is memory.
    log.h.server.endpoint.set_embedding_charge(0);
    log.deliver(vec![]);
    log.deliver(frames);
    assert_eq!(kinds(&log.seen()), [(3, false, true)]);
    assert_eq!(log.recorder.expected[&base.connection], base.next.wrapping_add(7));
    assert_eq!((log.h.read_server_str(), log.counts().data_frames), (b"unreaddropped".to_vec(), 3));
}

/// Data that waits unread on the fast path moves to the stack when the connection leaves, or when
/// there is too much of it. It has been logged as it came.
#[test]
fn unread_data_that_moves_to_the_stack_is_not_logged_again() {
    let mut log = Log::fast(8192);
    for text in [&b"one"[..], b"two"] {
        let frames = log.send(log.h.c, text);
        log.deliver(frames);
    }
    let words = log.h.server.arrival_position();
    let (core, slot) = (log.h.server_core(), log.h.s.slot());
    assert_eq!(log.h.server.fast_path_unread_rx_bytes(slot), 6);
    assert!(log.h.server.sync_fast_path_conn_to_cold(core));
    assert_eq!((log.h.server.fast_path_unread_rx_bytes(slot), log.h.server.endpoint.readable_bytes(core).unwrap()), (0, 6));
    log.deliver(vec![]);
    assert_eq!((words, log.h.server.arrival_position()), (2, 2));
    assert_eq!((kinds(&log.seen()), log.counts().data_frames), (vec![(1, true, true), (2, true, true)], 2));
    assert_eq!(log.h.read_server_str(), b"onetwo");

    // More frames than may wait on the fast path.
    let room = |c: &mut crate::NetworkConfig| c.tcp.connection.receive_capacity = 4 << 20;
    let mut log = Log::new(FastPathHarness::graduated(|_| {}, room, false, 7101), 8192);
    let count = u32::from(ntcp::FAST_PATH_MAX_PIPE_FLIGHT) + 10;
    for _ in 0..count {
        let frames = log.send(log.h.c, &[7; 300]);
        log.deliver(frames);
        log.answer();
    }
    assert!(log.h.server.endpoint.readable_bytes(log.h.server_core()).unwrap() != 0, "the stack has a part");
    let seen = log.seen();
    assert_eq!(seen.len(), count as usize);
    assert!(seen.iter().filter(|s| s.fast).count() > 1024, "still on the fast path");
    assert_eq!((log.h.read_server_str().len() as u32, log.counts().data_frames), (300 * count, u64::from(count)));
}

/// A server that sends to its client; the device has what it got until the next drive.
struct Sender { log: Log, connection: u16, written: u32, wire: u32, client_read: usize }

impl Sender {
    fn new(fast: bool, configure: impl FnOnce(&mut crate::NetworkConfig)) -> Self {
        let mut h = if fast {
            FastPathHarness::graduated(|_| {}, configure, true, 7102)
        } else {
            FastPathHarness::builder().burst(false).server_completion(ntcp_io::TxCompletion::NextPoll)
                .build_with(|_| {}, |config| { config.tcp.connection.nagle = false; configure(config) })
        };
        // The last frame of the server names the next number.
        h.server.write_whole(h.s, b"!", WriteOptions::default());
        h.step(100);
        let last = h.to_client.borrow().iter().rev().find_map(|f| data(f));
        let next = last.map(|d| d.seq.wrapping_add(d.payload.len() as u32));
        let next = next.unwrap_or_else(|| {
            let core = h.server_core();
            let slot = core.index() as u32;
            match h.server.endpoint.fast_path_slot_hot(slot) {
                Some(hot) if hot.fast_ok() => hot.snd_nxt,
                _ => h.server.endpoint.unsent_numbers(core).unwrap().0,
            }
        });
        for _ in 0..4 { h.step(20_000); }
        let connection = h.s.slot() as u16;
        let mut log = Log::new(h, 4096);
        read_all_len(&mut log.h.client, log.h.c);
        Self { log, connection, written: next, wire: next, client_read: 0 }
    }
    /// The entries of what `act`, a push or a write with one of `len` octets, holds. Each must say
    /// where the output that is not on the wire starts and ends.
    fn held(&mut self, len: u32, act: impl FnOnce(&mut FastPathHarness)) -> Vec<Arrival> {
        self.written = self.written.wrapping_add(len);
        act(&mut self.log.h);
        self.wire();
        self.log.h.server.arrival.publish();
        let entries = self.log.recorder.entries();
        for entry in &entries {
            let whole = self.written.wrapping_sub(self.wire) as u16;
            assert_eq!(*entry, Arrival::Held { connection: self.connection, seq: self.wire, len: whole });
        }
        entries
    }
    fn write(&mut self, len: usize) -> Vec<Arrival> {
        self.held(len as u32, |h| {
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &vec![7; len], true, || now).unwrap().0, len);
        })
    }
    /// Moves `wire` to the end of what the client gets.
    fn wire(&mut self) {
        for frame in self.log.h.to_client.borrow().iter().filter_map(|f| data(f)) {
            let end = frame.seq.wrapping_add(frame.payload.len() as u32);
            if end.wrapping_sub(self.wire) as i32 > 0 { self.wire = end; }
        }
    }
    /// The device has sent all it had.
    fn drive(&mut self) {
        let now = self.log.h.tick(20);
        self.log.h.server.drive_step(now, BUDGET);
        self.wire();
    }
    fn client(&mut self) {
        let now = self.log.h.tick(20);
        self.log.h.client.drive_step(now, BUDGET);
        self.client_read += read_all_len(&mut self.log.h.client, self.log.h.c).len();
    }
}

#[test]
fn removing_the_log_publishes_a_held_answer_without_another_drive() {
    for fast in [true, false] {
        let mut s = Sender::new(fast, |_| {});
        assert_eq!(s.write(5), []);
        let h = &mut s.log.h;
        assert_eq!(h.server.write_turn(h.s, &[7; 20], true, || h.now).unwrap().0, 20);
        let _writer = h.server.set_arrival_log(None).unwrap().unwrap();
        assert_eq!(s.log.recorder.entries(), [Arrival::Held { connection: s.connection, seq: s.wire, len: 20 }]);
    }
}

/// An answer that is held has an entry that names what the wire shows later, on the fast path and
/// off it. What isn't held has none.
#[test]
fn a_held_answer_gives_an_entry_of_its_own() {
    for fast in [true, false] {
        let mut s = Sender::new(fast, |_| {});
        assert_eq!(s.log.h.server_fast_ok(), fast);
        assert_eq!(s.write(5), [], "nothing is in the device");
        assert_eq!(s.write(20).len(), 1);
        // One more joins it: the entry is of both.
        assert!(matches!(s.write(300)[..], [Arrival::Held { len: 320, .. }]));
        // Without a push nothing is decided. A push alone decides again.
        assert_eq!(s.held(7, |h| h.server.write_whole(h.s, &[7; 7], WriteOptions::default())), []);
        assert!(matches!(s.held(0, |h| { let _ = h.server.push(h.s, h.now).unwrap(); })[..], [Arrival::Held { len: 327, .. }]));
        // It goes with the drive, without a further entry.
        assert_ne!(s.wire, s.written);
        s.drive();
        assert_eq!(s.wire, s.written);
        // When a write fills the frame up, the fast path holds the rest. The general path sends it.
        assert_eq!(s.write(1000).len(), 1);
        assert_eq!((s.write(1000).len(), s.wire != s.written), (usize::from(fast), fast));
        assert_eq!(s.log.counts(), ArrivalCounts::default(), "no frame has come");
        // Without a log nothing is written.
        let log = s.log.h.server.set_arrival_log(None).unwrap();
        s.write(10);
        assert!(s.log.h.server.set_arrival_log(log).unwrap().is_none());
        assert_eq!(s.write(10).len(), 1);
    }
}

/// Writes and pushes at random, through all ways to hold: a push has one entry if it leaves
/// output though the window and the ring have room, and else none.
#[test]
fn random_pushes_give_an_entry_if_they_hold() {
    let (mut held, mut sent) = ([0, 0], [0, 0]);
    for seed in 1..=60u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = move |n: u64| {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
            (state >> 11) % n
        };
        let mut s = Sender::new(seed % 3 != 0, |_| {});
        for _ in 0..300 {
            let fast = s.log.h.server_fast_ok();
            let mut report = None;
            let entries = match random(8) {
                0 | 1 => { s.drive(); continue; }
                2 => { s.client(); continue; }
                3 => s.held(0, |h| report = Some(h.server.push(h.s, h.now).unwrap())),
                _ => {
                    let len = [1, 64, 700, 1448, 3000][random(5) as usize];
                    let split = random(3) == 0;
                    s.held(len, |h| {
                        let (now, data) = (h.now, vec![7; len as usize]);
                        if split {
                            h.server.write_whole(h.s, &data, WriteOptions::default());
                            report = Some(h.server.push(h.s, now).unwrap());
                        } else {
                            let (n, push) = h.server.write_turn(h.s, &data, true, || now).unwrap();
                            assert_eq!(n, data.len());
                            report = Some(push.unwrap().1.unwrap());
                        }
                    })
                }
            };
            let report = report.unwrap();
            assert!(entries.len() <= 1);
            if entries.is_empty() {
                sent[usize::from(fast)] += 1;
                assert!(s.wire == s.written || !report.more_work || report.more, "seed {seed}: {report:?} without an entry");
            } else {
                held[usize::from(fast)] += 1;
                assert!(s.wire != s.written && report.more_work, "seed {seed}: {report:?}");
            }
        }
        for _ in 0..40 { s.drive(); s.client(); s.log.h.tick(5_000); }
        assert_eq!(s.wire, s.written, "seed {seed}");
    }
    println!("held {held:?}, not held {sent:?} (off the fast path, on it)");
    assert!(held.iter().chain(&sent).all(|&n| n > 500), "{held:?} {sent:?}");
}

/// Two networks share their flows, and frames of a connection come to the one that doesn't have it.
/// The one that has it logs them, once, with the stamp of the device they came to.
#[test]
fn a_frame_that_another_network_hands_over_is_logged_by_its_owner_alone() {
    use crate::test_support::{Queue, TestIo, TestIoStats, summed_memory};
    for burst in [true, false] {
        let limits = crate::SharedFlowLimits::new(2, 64, 2_048, 64, summed_memory(2, &Default::default()));
        let flows = crate::SharedFlows::new(crate::FlowOwnership::ByAddress, limits).unwrap();
        let h = FastPathHarness::builder().port(7103).warmup_rpc(true).assert_graduated(true).server_flows(Some(flows.clone())).build();
        let mut log = Log::new(h, 256);
        let (incoming, stats) = (Queue::default(), TestIoStats::new());
        let mut io = TestIo::new(&incoming, &Queue::default(), stats.clone());
        io.burst_supported = burst;
        let config = crate::NetworkConfig { local_address: [10, 99, 0, 3].into(), ..log.h.server.config.clone() };
        let mut other = Network::with_shared_flows(config, io, [5; 32], 0, None, &flows, 1).unwrap();
        let (writer, reader) = ring(256);
        other.set_arrival_log(Some(writer)).unwrap();
        let mut others = Recorder::new(reader);
        let mut stamp = 1000;
        stats.next_stamp.set(Some(stamp));

        let own = log.send(log.h.c, b"own ");
        log.deliver(own);
        assert_eq!(kinds(&log.seen()), [(1, true, true)]);
        // In order, then with a gap, its filling and a duplicate.
        let mut frames: Vec<_> = [&b"one "[..], b"two ", b"three "].into_iter().flat_map(|text| log.send(log.h.c, text)).collect();
        assert_eq!(frames.len(), 3);
        frames.swap(1, 2);
        frames.push(frames[0].clone());
        for frame in frames {
            log.frames.insert(stamp, data(&frame).unwrap());
            stamp += 1;
            incoming.borrow_mut().push_back(frame);
        }
        let now = log.h.tick(10);
        other.drive_step(now, BUDGET);
        assert!(incoming.borrow().is_empty());
        log.deliver(vec![]);
        assert_eq!(kinds(&log.seen()), [(1000, false, true), (1001, false, false), (1002, false, true), (1003, false, false)], "burst {burst}");
        let last = log.send(log.h.c, b"last");
        log.deliver(last);
        assert_eq!(kinds(&log.seen()), [(2, false, true)]);
        assert_eq!((log.h.read_server_str(), log.counts().data_frames, log.counts().unstamped), (b"own one two three last".to_vec(), 6, 0));
        assert_eq!((others.entries(), other.arrival_counts()), (vec![], ArrivalCounts::default()));
        assert_eq!((other.stack_counters().handed_off, log.h.server.stack_counters().handoffs_received), (4, 4));

        // In poll mode the stamp belongs to the receiving member, before the handoff.
        thread_local! { static TSC: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
        let clock: fn() -> u64 = || TSC.get();
        log.poll_clock(clock);
        let writer = other.set_arrival_log(None).unwrap().unwrap();
        other.set_arrival_log(Some(writer.with_poll_clock(clock))).unwrap();
        incoming.borrow_mut().extend(log.send(log.h.c, b"more"));
        TSC.set(111);
        other.drive_step(log.h.tick(10), BUDGET);
        TSC.set(222);
        log.deliver(vec![]);
        assert_eq!(kinds(&log.recorder.seen()), [(111, false, true)]);
    }
}

/// The writer tells the reader of its entries once a drive, but before it drops one, too: a reader
/// that empties the ring meanwhile makes room.
#[test]
fn a_full_ring_is_published_at_once() {
    let (mut writer, mut reader) = ring(64);
    let mut out = [0; 128];
    for i in 0..64 { writer.short(Some(i), 1, 2); }
    assert_eq!(reader.read(&mut out), 0);
    writer.short(Some(64), 1, 2);
    assert_eq!((writer.dropped, reader.read(&mut out)), (1, 64));
    writer.short(Some(65), 1, 2);
    writer.publish();
    assert_eq!((writer.dropped, reader.read(&mut out), out[0]), (1, 1, word(65, 1, 2)));
}

/// Random loads over a wire that loses, repeats and reorders. From the log and the bases alone
/// each frame's place in its stream follows; the payloads put there must be what was read.
#[test]
fn the_log_rebuilds_the_streams_of_random_loads() {
    let (mut shorts, mut longs, mut early) = (0, 0, 0);
    for seed in 0..40u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut random = move |n: u64| {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
            (state >> 11) % n
        };
        let mut log = Log::fast(4096);
        let mut pairs = vec![(log.h.c, log.h.s)];
        for _ in 0..random(3) { let pair = log.h.connect_extra(); pairs.push(pair); }
        log.recorder.entries();
        log.stamp = log.h.server_stats.next_stamp.get().unwrap();
        let mut bases = HashMap::new();
        let mut streams: HashMap<u16, (u64, Vec<u8>)> = HashMap::new();
        for &(_, s) in &pairs {
            read_all_len(&mut log.h.server, s);
            let base = log.h.server.arrival_base(s).unwrap();
            log.recorder.base(base);
            bases.insert(base.connection, base);
            streams.insert(base.connection, (base.read, Vec::new()));
        }
        let before = log.counts().data_frames;
        let loss = [0, 2, 10][random(3) as usize];
        let mut wire: Vec<Vec<u8>> = Vec::new();
        let mut octet = 0u32;
        for step in 0..400 {
            let calm = step >= 250;
            if !calm {
                for &(c, _) in &pairs {
                    if random(3) != 0 { continue; }
                    let len = [1, 40, 1400, 5000][random(4) as usize];
                    let bytes: Vec<u8> = (0..len).map(|_| { octet = octet.wrapping_mul(1_103_515_245).wrapping_add(12_345); (octet >> 16) as u8 }).collect();
                    let _ = log.h.client.try_write(c, &bytes, WriteOptions::default());
                    let now = log.h.now;
                    let _ = log.h.client.push(c, now);
                }
            }
            let now = log.h.tick(if calm { 20_000 } else { 50 });
            log.h.client.drive_step(now, BUDGET);
            for frame in log.h.to_server.borrow_mut().drain(..) {
                if !calm && random(100) < loss { continue; }
                if !calm && random(100) < loss { wire.push(frame.clone()); }
                let at = if !calm && random(100) < loss { random(wire.len() as u64 + 1) as usize } else { wire.len() };
                wire.insert(at, frame);
            }
            let count = if calm { wire.len() } else { random(wire.len() as u64 + 1) as usize };
            let burst = wire.drain(..count).collect();
            log.deliver(burst);
            for &(_, s) in &pairs {
                if calm || random(2) == 0 {
                    let limit = if calm { 65_536 } else { [100, 3000, 65_536][random(3) as usize] };
                    let mut out = vec![0; limit];
                    if let Ok(n) = log.h.server.try_read_len(s, &mut out) {
                        streams.get_mut(&(s.slot() as u16)).unwrap().1.extend_from_slice(&out[..n]);
                    }
                    if random(2) == 0 { log.h.server.write_whole(s, b"answer", WriteOptions::default()); }
                }
            }
            for &(c, _) in &pairs { read_all_len(&mut log.h.client, c); }
            drain_all_events(&mut log.h.server);
            drain_all_events(&mut log.h.client);
        }
        let seen = log.seen();
        assert_eq!(seen.iter().map(|s| s.stamp).collect::<Vec<_>>(), log.frames.keys().copied().collect::<Vec<_>>(), "seed {seed}: each data frame once, in order");
        let counts = log.counts();
        assert_eq!((counts.data_frames - before, counts.dropped), (seen.len() as u64, 0), "seed {seed}");
        let mut rebuilt: HashMap<u16, Vec<Option<u8>>> = streams.iter().map(|(&k, (_, read))| (k, vec![None; read.len()])).collect();
        for s in &seen {
            let base = bases[&s.connection];
            let start = base.read as i64 + i64::from(s.seq.wrapping_sub(base.first.wrapping_add(base.read as u32)) as i32);
            let stream = rebuilt.get_mut(&s.connection).unwrap();
            for (i, &octet) in log.frames[&s.stamp].payload.iter().enumerate() {
                let at = (start - streams[&s.connection].0 as i64) as usize + i;
                assert_eq!(stream[at].get_or_insert(octet), &octet, "seed {seed}");
            }
            if s.fast { shorts += 1 } else { longs += 1 }
            early += usize::from(!s.in_order);
        }
        for &(c, s) in &pairs {
            let number = s.slot() as u16;
            let rebuilt: Option<Vec<u8>> = rebuilt.remove(&number).unwrap().into_iter().collect();
            assert!(rebuilt.as_ref() == Some(&streams[&number].1), "seed {seed}: connection {number}");
            assert_eq!(log.h.client.transport_info(c).unwrap().unacked, 0, "seed {seed}: all arrived");
            let end = log.h.server.arrival_base(s).unwrap();
            assert_eq!((end.next, end.read), (log.recorder.expected[&number], streams[&number].0 + streams[&number].1.len() as u64));
        }
    }
    println!("{shorts} short, {longs} long, {early} of them not in order");
    assert!(shorts > 5000 && longs > 1000 && early > 500, "{shorts} {longs} {early}");
}
