// What the arrival log of ntcp-native takes from a queue: receive stamps on the fast path, and the
// count of output flushes.
use super::*;
use ntcp_native::{Arrival, ArrivalReader, arrival_ring, decode};
use std::sync::atomic::AtomicU64;

unsafe extern "C" {
    fn ntcp_test_register_timestamp();
    fn ntcp_test_inject_stamped(frame: *const u8, length: u32, value: u64, valid: i32);
    fn ntcp_test_tx_burst_spy_install(port: u16);
    fn ntcp_test_tx_burst_spy_taken() -> u32;
    fn ntcp_test_tx_burst_spy_remove(port: u16);
}

const CLOCK: ClockDescriptor = ClockDescriptor {
    domain: ClockDomain::Device(17),
    unit: TimestampUnit::RawTicks { identity: 23 },
};
const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

pub(super) unsafe fn ring_test(port: u16, new_io: impl Fn() -> Dpdk) {
    unsafe {
        stamps_reach_fast_slots(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        ordinary_timestamps_take_precedence(&new_io);
        assert_eq!(ntcp_test_available(), 1023);
        ntcp_test_tx_burst_spy_install(port);
        each_way_out_counts_a_flush(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        network_logs_stamps_and_counts_flushes(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        what_waits_is_flushed_before_an_aggregate(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        ntcp_test_tx_burst_spy_remove(port);
    }
}

unsafe fn inject(frame: &[u8], stamp: Option<u64>) {
    // A frame without a stamp has the rest of an older one in the field.
    let (value, valid) = stamp.map_or((0xdead, 0), |value| (value, 1));
    unsafe { ntcp_test_inject_stamped(frame.as_ptr(), frame.len() as u32, value, valid) }
}

unsafe fn ordinary_timestamps_take_precedence(new_io: impl Fn() -> Dpdk) {
    let rx = ClockDescriptor { domain: ClockDomain::Device(18), ..CLOCK };
    let check = |io: &mut Dpdk, clock: Option<ClockDescriptor>| {
        let ordinary = clock == Some(rx);
        assert_eq!(io.timestamp_capabilities().rx_hardware, ordinary);
        assert_eq!(io.fast_path_burst_supported(), !ordinary);
        assert_eq!(io.rx_views.is_some(), !ordinary);
        unsafe { inject(&[0; 64], Some(42)) };
        let meta = io.receive_frame(&mut [0; 64], &mut None).unwrap().unwrap();
        assert_eq!(meta.timestamps.hardware.map(|t| (t.value, t.clock)), clock.map(|c| (42, c)));
    };
    for arrival_first in [true, false] {
        let mut io = new_io();
        io.set_rx_frame_budget(Some(100));
        check(&mut io, None);
        if arrival_first {
            io.enable_arrival_stamps(CLOCK).unwrap();
            check(&mut io, Some(CLOCK));
        }
        io.enable_rx_timestamps(rx).unwrap();
        check(&mut io, Some(rx));
        io.enable_arrival_stamps(CLOCK).unwrap();
        check(&mut io, Some(rx));
    }
}

unsafe fn stamps_reach_fast_slots(mut io: Dpdk) {
    assert!(io.enable_arrival_stamps(CLOCK).is_err(), "no driver has registered the field");
    unsafe { ntcp_test_register_timestamp() };
    // The third doesn't fit a segment, so its slot has no data and it goes the slow way.
    let frames = [(vec![1; 64], Some(7 << 32 | 5)), (vec![2; 64], None), (vec![3; 300], Some(6)), (vec![4; 64], Some(0))];
    let send = || for (frame, stamp) in &frames { unsafe { inject(frame, *stamp) } };
    let mut slots = [RxBurstSlot::default(); 8];

    send();
    assert_eq!(io.receive_rx_burst(&mut slots).unwrap(), 4);
    assert!(slots[..4].iter().all(|s| io.rx_slot_stamp(s.slot_token).is_none()), "not asked for");
    io.enable_arrival_stamps(CLOCK).unwrap();
    assert_eq!(io.rx_slot_stamp(0), Some(5), "slot already active");
    io.release_rx_burst(4);
    assert_eq!(io.rx_slot_stamp(0), None);

    assert!(io.fast_path_burst_supported());
    for (views, room) in [(false, 8), (false, 4), (true, 4)] {
        io.rx_views = views.then_some([RxView::default(); RX_BURST_LEN]);
        send();
        let slots = &mut slots[..room];
        assert_eq!(io.receive_rx_burst(slots).unwrap(), 4);
        assert_eq!(io.fast_path_rx_views_valid, views);
        for (slot, (frame, stamp)) in slots.iter().zip(&frames) {
            assert_eq!(slot.data.is_null(), frame.len() == 300);
            assert_eq!(io.rx_slot_stamp(slot.slot_token), stamp.map(|s| s as u32));
            let (whole, metadata) = io.promote_rx_slot_with_metadata(slot.slot_token).unwrap().unwrap();
            let hardware = metadata.timestamps.hardware;
            assert_eq!((whole.as_slice(), hardware.map(|t| (t.value, t.clock))), (&frame[..], stamp.map(|s| (s, CLOCK))));
            assert_eq!(io.rx_slot_stamp(slot.slot_token), None, "the packet is no longer the slot's");
        }
        assert_eq!(io.rx_slot_stamp(u32::MAX), None);
        io.release_rx_burst(4);
    }
    // Reuse the same high slots with the validity bits reversed on the second poll.
    let mut slots = [RxBurstSlot::default(); RX_BURST_MAX];
    for missing in [40, 41] {
        for i in 0..42 { unsafe { inject(&[1; 64], (i != missing).then_some(i)) } }
        assert_eq!(io.receive_rx_burst(&mut slots).unwrap(), 42);
        for i in 0..42 { assert_eq!(io.rx_slot_stamp(i), (u64::from(i) != missing).then_some(i)); }
        io.release_rx_burst(42);
        assert_eq!(io.rx_slot_stamp(41), None);
    }
    // Off the fast path: whole frames, with views and without, and copies.
    let mut scratch = vec![0; MAX_PACKET_LEN];
    for budget in [None, Some(100)] {
        io.set_rx_frame_budget(budget);
        send();
        for (frame, stamp) in &frames {
            let mut whole = None;
            let metadata = io.receive_frame(&mut scratch, &mut whole).unwrap().unwrap();
            let bytes = whole.as_ref().map_or(&scratch[..metadata.len], |whole| whole.as_slice());
            assert_eq!((bytes, metadata.timestamps.hardware.map(|t| t.value)), (&frame[..], *stamp));
        }
        send();
        for (_, stamp) in &frames {
            let metadata = io.receive_with_metadata(&mut scratch).unwrap().unwrap();
            assert_eq!(metadata.timestamps.hardware.map(|t| t.value), *stamp);
        }
    }
}

/// Every transmit call stages its frame and hands a full stage to the driver, and two calls flush.
/// The ring takes `RING_SLOTS` frames at a time.
unsafe fn each_way_out_counts_a_flush(mut io: Dpdk) {
    let tcp = build_tcp_header(false, 20, 300, true);
    let segmented = [&tcp[..], &[0; 300]].concat();
    let (mut offset, mut flag) = (-1, 0);
    assert_eq!(unsafe { ntcp_dpdk_tx_timestamp_lookup(&mut offset, &mut flag) }, 0);
    io.tx_scheduling = Some(TimestampConfig { clock: CLOCK, offset, flag });
    io.tso = Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 });
    assert!(io.fast_path_in_place_tx_supported());
    let packet = TxPacket { header: &[7; 64], payload: &[] };
    let none = FastPathTxFlags::default();
    let ways: [&dyn Fn(&mut Dpdk) -> TxOutcome; 6] = [
        &|io| io.transmit(&[7; 64]).unwrap(),
        &|io| io.transmit_packet(&packet, TransmitRequest::default()).unwrap(),
        &|io| io.transmit_segmented(&segmented, TcpSegmentationRequest { segment_payload_len: 100 }).unwrap(),
        &|io| io.transmit_at(&[7; 64], TransmitTime { value: 1, clock: CLOCK }, None).unwrap(),
        &|io| io.transmit_fast_path_copy_staged(&tcp, b"reply", none).unwrap(),
        &|io| io.transmit_fast_path_in_place_staged(64, none, |frame| frame.fill(7)).unwrap(),
    ];
    let counted = |io: &Dpdk| {
        assert_eq!(io.tx_flushes(), u64::from(unsafe { ntcp_test_tx_burst_spy_taken() }));
        io.tx_flushes()
    };
    let take = || while unsafe { TestTx::dequeue() }.is_some() {};
    for (i, send) in ways.iter().enumerate() {
        for flush in [Dpdk::flush_transmit, Dpdk::flush_fast_path_staged] {
            let start = counted(&io);
            assert_eq!(flush(&mut io).unwrap(), 0);
            assert_eq!(counted(&io), start, "nothing was staged");
            assert_eq!(send(&mut io), TxOutcome::Submitted);
            assert_eq!(counted(&io), start, "way {i}: staged only");
            assert_eq!(flush(&mut io).unwrap(), 0);
            assert_eq!(counted(&io), start + 1, "way {i}");
            take();
            // The stage fills up. The ring takes a part, then nothing; then the rest, part by part.
            for _ in 0..TX_STAGE_LEN { assert_eq!(send(&mut io), TxOutcome::Submitted); }
            assert_eq!((io.tx_staged(), counted(&io)), (TX_STAGE_LEN - RING_SLOTS, start + 2), "way {i}");
            for _ in 0..RING_SLOTS { assert_eq!(send(&mut io), TxOutcome::Submitted); }
            assert_eq!(flush(&mut io).unwrap(), TX_STAGE_LEN);
            assert_eq!(send(&mut io), TxOutcome::WouldBlock);
            assert_eq!(counted(&io), start + 2, "way {i}: a full ring");
            take();
            // The next frame finds room by a flush.
            assert_eq!(send(&mut io), TxOutcome::Submitted);
            assert_eq!(counted(&io), start + 3, "way {i}: room for one more");
            while io.tx_staged() != 0 {
                take();
                let before = (counted(&io), io.tx_staged());
                assert_eq!(flush(&mut io).unwrap(), before.1.saturating_sub(RING_SLOTS));
                assert_eq!(counted(&io), before.0 + 1);
            }
            take();
        }
    }
}

/// A network on the queue, its connection on the fast path, and a peer.
struct Pair { net: NetPair, server: ConnId, reader: ArrivalReader, now: u64, stamp: u64, injected: Vec<Option<u32>> }

impl Pair {
    unsafe fn new(mut io: Dpdk, autocorking: bool) -> Self {
        io.enable_arrival_stamps(CLOCK).unwrap();
        let mut configs = (net_cfg("10.76.0.1", 1, None, false), net_cfg("10.76.0.2", 2, None, false));
        configs.0.tcp.autocorking = autocorking;
        let mut net = NetPair::new(io, configs.0, configs.1, "10.76.0.2", 9000, (1, 2), false);
        assert!(net.a.fast_path_supported());
        let ring: &'static [AtomicU64] = Box::leak((0..256).map(|_| AtomicU64::new(0)).collect());
        let (writer, reader) = arrival_ring(ring).unwrap();
        net.a.set_arrival_log(Some(writer)).unwrap();
        let mut frame = vec![0; MAX_PACKET_LEN];
        let mut server = None;
        let mut now = 0;
        while server.is_none() {
            now += 1_000;
            assert!(now < 100_000, "no handshake");
            drive_step(&mut net.a, now, BUDGET);
            net.take_ring_to_b(&mut frame, |_, _| {});
            drive_step(&mut net.b, now, BUDGET);
            net.pump_b_to_a(true);
            server = net.b.accept(net.listener).ok();
        }
        let mut pair = Self { net, server: server.unwrap(), reader, now, stamp: 1 << 40, injected: Vec::new() };
        for _ in 0..32 {
            if pair.net.a.fast_path_stats().active_flows == 1 { break; }
            pair.request(&[b"ping"], true);
            pair.drive();
            assert_eq!(pair.read(), b"ping");
            pair.net.a.write_turn(pair.net.client, b"pong", true, || pair.now).unwrap();
            pair.answer();
            pair.now += 50_000;
        }
        assert_eq!(pair.net.a.fast_path_stats().active_flows, 1);
        pair.entries();
        pair.injected.clear();
        pair
    }
    fn drive(&mut self) {
        self.now += 10;
        drive_step(&mut self.net.a, self.now, BUDGET);
    }
    /// The peer sends each of `messages` in a frame of its own; `stamped` or not.
    fn request(&mut self, messages: &[&[u8]], stamped: bool) {
        self.now += 10;
        for message in messages {
            assert_eq!(self.net.b.try_write(self.server, message, WriteOptions::default()).unwrap().accepted, message.len());
            let _ = self.net.b.push(self.server, self.now).unwrap();
        }
        let frames: Vec<_> = self.net.outgoing.borrow_mut().drain(..).collect();
        for frame in frames {
            self.stamp += 3;
            let stamp = stamped.then_some(self.stamp);
            unsafe { inject(&frame, stamp) };
            if frame[23] == 6 && u16::from_be_bytes([frame[16], frame[17]]) > 20 + u16::from(frame[46] >> 4) * 4 {
                self.injected.push(stamp.map(|s| s as u32));
            }
        }
    }
    /// What the network sent goes to the peer, and the peer's ACKs come back.
    fn answer(&mut self) {
        self.net.take_ring_to_b(&mut vec![0; MAX_PACKET_LEN], |_, _| {});
        self.now += 10;
        drive_step(&mut self.net.b, self.now, BUDGET);
        let mut sink = [0; 4096];
        while self.net.b.try_read_len(self.server, &mut sink).is_ok_and(|n| n > 0) {}
        self.request(&[], true);
        self.drive();
    }
    fn read(&mut self) -> Vec<u8> {
        let (mut got, mut out) = (Vec::new(), [0; 4096]);
        while let Ok(n @ 1..) = self.net.a.try_read_len(self.net.client, &mut out) { got.extend_from_slice(&out[..n]); }
        got
    }
    /// The frames logged since the last call: whether each entry is short, and its stamp.
    fn entries(&mut self) -> Vec<(bool, u32)> {
        let (mut words, mut at, mut entries) = ([0; 256], 0, Vec::new());
        let count = self.reader.read(&mut words);
        while let Some((entry, length)) = decode(&words[at..count]) {
            at += length;
            match entry {
                Arrival::Short { stamp, .. } => entries.push((true, stamp)),
                Arrival::Long { stamp, .. } => entries.push((false, stamp)),
                Arrival::Held { .. } | Arrival::Pruned { .. } => {}
            }
        }
        assert_eq!(at, count);
        entries
    }
    /// How often frames went to the driver in `act`, by the queue's count and by the driver's.
    fn flushes(&mut self, act: impl FnOnce(&mut Self)) -> u64 {
        let counts = |pair: &Self| (pair.net.a.backend().tx_flushes(), unsafe { ntcp_test_tx_burst_spy_taken() });
        let before = counts(self);
        act(self);
        let after = counts(self);
        assert_eq!(after.0 - before.0, u64::from(after.1 - before.1));
        after.0 - before.0
    }
}

unsafe fn network_logs_stamps_and_counts_flushes(io: Dpdk) {
    let mut p = unsafe { Pair::new(io, true) };
    // Frames that the fast path takes, a stamped burst and one without stamps.
    let unstamped = p.net.a.arrival_counts().unstamped;
    p.request(&[b"one", b"two", b"three"], true);
    p.drive();
    p.request(&[b"four"], false);
    p.drive();
    let expected: Vec<_> = p.injected.drain(..).map(|stamp| (true, stamp.unwrap_or(0))).collect();
    assert_eq!(expected.len(), 4);
    assert_eq!(p.entries(), expected);
    assert_eq!((p.net.a.arrival_counts().unstamped - unstamped, p.read()), (1, b"onetwothreefour".to_vec()));
    p.answer();

    // The turn's own flush; a drive without output; a request answered and driven.
    let client = p.net.client;
    assert_eq!(p.flushes(|p| { p.net.a.write_turn(client, b"reply", true, || p.now).unwrap(); }), 1);
    p.answer();
    assert_eq!(p.flushes(Pair::drive), 0);
    // The second waits for the first to leave the device and goes with the next drive.
    let held = p.net.a.counters().unwrap().autocorked;
    assert_eq!(p.flushes(|p| { p.net.a.write_turn(client, b"first", true, || p.now).unwrap(); }), 1);
    assert_eq!(p.flushes(|p| { p.net.a.write_turn(client, b"held", true, || p.now).unwrap(); }), 0);
    assert_eq!(p.net.a.counters().unwrap().autocorked, held + 1);
    assert_eq!(p.flushes(Pair::drive), 1);
    p.answer();
    // Off the fast path, more than the ring takes at once: a part each drive.
    let data = vec![9; 20 * 1448];
    let sent = p.net.a.backend().tx_burst_packets();
    let mut flushes = p.flushes(|p| {
        assert_eq!(p.net.a.try_write(client, &data, WriteOptions::default()).unwrap().accepted, data.len());
        let _ = p.net.a.push(client, p.now).unwrap();
    });
    assert_eq!(flushes, 1);
    assert_eq!(p.flushes(Pair::drive), 0, "the ring is full");
    while p.net.a.backend().tx_staged() != 0 {
        while unsafe { TestTx::dequeue() }.is_some() {}
        assert_eq!(p.flushes(|p| drive_step(&mut p.net.a, p.now, BUDGET)), 1);
        flushes += 1;
    }
    let packets = (p.net.a.backend().tx_burst_packets() - sent) as usize;
    assert!(packets > RING_SLOTS);
    assert_eq!(flushes as usize, packets.div_ceil(RING_SLOTS));
    let now = p.now + 30_000_000;
    p.net.drain_residual(now, BUDGET, true);
}

/// While a frame of the burst is unread, a reply waits in the stage. A large one goes out as an
/// aggregate, another way to the device, so the fast path flushes what waits before it.
unsafe fn what_waits_is_flushed_before_an_aggregate(mut io: Dpdk) {
    (io.tso, io.tso_psh) = (Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 }), true);
    let mut p = unsafe { Pair::new(io, false) };
    let client = p.net.client;
    p.request(&[b"one", b"two", b"three"], true);
    p.drive();
    assert_eq!(p.net.a.try_read_len(client, &mut [0; 3]).unwrap(), 3);
    let packets = p.net.a.backend().tx_burst_packets();
    assert_eq!(p.flushes(|p| { p.net.a.write_turn(client, b"small", true, || p.now).unwrap(); }), 0);
    assert_eq!(p.net.a.backend().tx_staged(), 1);
    // The aggregate waits, too.
    let large = [8; 2 * 1448];
    assert_eq!(p.net.a.try_write(client, &large, WriteOptions::default()).unwrap().accepted, large.len());
    assert_eq!(p.flushes(|p| assert_eq!(p.net.a.push(client, p.now).unwrap().transmitted, 2)), 1);
    assert_eq!((p.net.a.backend().tx_burst_packets() - packets, p.net.a.backend().tx_staged()), (1, 1));
    assert_eq!(p.read(), b"twothree");
    assert_eq!(p.flushes(Pair::drive), 1);
    let stats = p.net.a.fast_path_stats();
    assert_eq!((stats.active_flows, stats.exits), (1, [0; 14]), "all on the fast path");
    p.answer();
    let now = p.now + 30_000_000;
    p.net.drain_residual(now, BUDGET, true);
}
