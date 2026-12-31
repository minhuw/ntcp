//! At three quarters of a card's receive budget ntcp keeps no more device frames. What it needs of a frame it copies, and it
//! asks for room before that. The frame's own buffer goes back at once, whether there is room or not.

use crate::{alloc::TAKEN, common::*};
use ntcp_io::{FastPathTxFlags, PacketIo, PacketLayer, ReceivedPacket, RxBurstSlot, RxFrame, RxFrameVtable, TransmitError, TxOutcome};
use ntcp_native::*;
use std::{
    cell::Cell,
    io,
    net::{IpAddr, SocketAddr},
    ptr::NonNull,
    sync::{Arc, atomic::{AtomicUsize, Ordering::Relaxed}},
};

// Octets that this thread allocates during `call`. What the card does isn't counted.
fn taken(call: impl FnOnce()) -> usize {
    TAKEN.set(Some(0));
    call();
    TAKEN.take().unwrap()
}
fn card<T>(call: impl FnOnce() -> T) -> T {
    let before = TAKEN.take();
    let result = call();
    TAKEN.set(before);
    result
}

// The most buffers of the card that ntcp had at once, and how often it asked how many it has.
thread_local! { static OUT: Cell<usize> = const { Cell::new(0) }; static ASKED: Cell<usize> = const { Cell::new(0) }; }

/// A card with buffers of `size` octets, which come back when their frames go. Unless it is `told`, nobody knows how many
/// it has.
struct Card<P> { io: P, told: bool, size: usize, out: Arc<AtomicUsize> }
type Lent = (RxFrame, Arc<AtomicUsize>);
static BUFFER: RxFrameVtable = RxFrameVtable { release: |lent, _| card(|| {
    let (frame, out) = *unsafe { Box::from_raw(lent.cast::<Lent>()) };
    out.fetch_sub(1, Relaxed);
    drop(frame);
}) };
impl<P: PacketIo> Card<P> {
    fn lend(&self, frame: RxFrame) -> RxFrame {
        let lent: Box<Lent> = Box::new((frame, self.out.clone()));
        OUT.set(OUT.get().max(self.out.fetch_add(1, Relaxed) + 1));
        let (data, len) = (NonNull::new(lent.0.as_ptr().cast_mut()).unwrap(), lent.0.len());
        unsafe { RxFrame::from_raw_parts(data, len as u32, self.size as u32, &BUFFER, Box::into_raw(lent).cast(), 0) }
    }
}
impl<P: PacketIo> PacketIo for Card<P> {
    fn layer(&self) -> PacketLayer { self.io.layer() }
    fn max_packet_len(&self) -> Option<usize> { self.io.max_packet_len() }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { card(|| self.io.receive(out)) }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> { card(|| self.io.receive_with_metadata(out)) }
    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        card(|| { let got = self.io.receive_frame(scratch, frame)?; *frame = frame.take().map(|f| self.lend(f)); Ok(got) })
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> { card(|| self.io.transmit(packet)) }
    fn rx_frame_budget(&self) -> Option<usize> { self.told.then_some(HELD + 4) }
    fn rx_frames_outstanding(&self) -> Option<usize> { ASKED.set(ASKED.get() + 1); self.told.then(|| self.out.load(Relaxed)) }
    fn rx_frame_truesize(&self) -> Option<u32> { Some(self.size as u32) }
    fn fast_path_burst_supported(&self) -> bool { self.io.fast_path_burst_supported() }
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> { self.io.rx_next_batch_hint(max) }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> { card(|| self.io.receive_rx_burst(out)) }
    fn release_rx_burst(&mut self, count: usize) { card(|| self.io.release_rx_burst(count)); }
    fn promote_rx_slot(&mut self, token: u32) -> io::Result<Option<RxFrame>> { card(|| Ok(self.io.promote_rx_slot(token)?.map(|f| self.lend(f)))) }
    fn transmit_fast_path_copy_staged(&mut self, header: &[u8], body: &[u8], flags: FastPathTxFlags) -> std::result::Result<TxOutcome, TransmitError> { card(|| self.io.transmit_fast_path_copy_staged(header, body, flags)) }
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> { card(|| self.io.flush_fast_path_staged()) }
}

const HELD: usize = 32;

fn address(v6: bool, end: u8) -> IpAddr {
    if v6 { IpAddr::from([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, end]) } else { IpAddr::from([10, 94, 0, end]) }
}
fn config(ip: IpAddr, mtu: usize, local_mac: [u8; 6], peer_mac: [u8; 6]) -> NetworkConfig {
    let mut c = NetworkConfig::new(ip, mtu as u32, 64 << 20);
    (c.tcp.max_connections, c.tcp.max_listeners) = (72, 1);
    (c.tcp.connection.send_capacity, c.tcp.connection.receive_capacity) = (1 << 20, 1 << 20);
    c.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
    c
}

struct Ends<P: PacketIo> { client: Network<BurstWire>, server: Network<P>, to_server: Queue, listener: ListenerId, at: SocketAddr, segment: usize, now: u64 }
impl<P: PacketIo> Ends<P> {
    /// `limit` for the server, and what makes its card out of a wire.
    fn new(limit: Option<usize>, (v6, dscp): (bool, u8), mtu: usize, card: impl FnOnce(Queue, Queue) -> P) -> Self {
        let (to_server, to_client) = (Queue::default(), Queue::default());
        let client = Network::new(config(address(v6, 1), mtu, MAC_A, MAC_B), BurstWire::new(to_client.clone(), to_server.clone(), mtu), [7; 32], 0).unwrap();
        let mut cfg = config(address(v6, 2), mtu, MAC_B, MAC_A);
        cfg.tcp.dscp = dscp;
        if let Some(limit) = limit { (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (limit, Some(limit)); }
        let mut server = Network::new(cfg, card(to_server.clone(), to_client), [8; 32], 0).unwrap();
        let listener = server.listen(PORT, 72).unwrap();
        Self { client, server, to_server, listener, at: SocketAddr::from((address(v6, 2), PORT)), segment: mtu - 52, now: 0 }
    }
    fn step(&mut self) {
        self.now += MS;
        self.client.drive_step(self.now, BUDGET64);
        self.server.drive_step(self.now, BUDGET64);
        for n in 0..2 { let mut out = [Event::NetworkStopped; 16]; while if n == 0 { self.client.drain_events(&mut out).more } else { self.server.drain_events(&mut out).more } {} }
    }
    fn open(&mut self) -> (ConnId, ConnId) {
        let c = self.client.connect(self.at).unwrap();
        for _ in 0..2_000 {
            self.step();
            if let Ok(s) = self.server.accept(self.listener) { self.step(); self.client.set_nodelay(c, true).unwrap(); return (c, s); }
        }
        panic!("not open after 2 s");
    }
    /// The server's program keeps `HELD` frames, including copies, read from one connection. The other one's
    /// window is open for the burst. One more segment stays unread, in its connection's reserve.
    fn holding(limit: Option<usize>, (v6, dscp): (bool, u8), mtu: usize, card: impl FnOnce(Queue, Queue) -> P) -> (Self, [(ConnId, ConnId); 2], Vec<RxFrame>) {
        let mut h = Self::new(limit, (v6, dscp), mtu, card);
        let [idle, busy] = [h.open(), h.open()];
        // Its congestion window grows to a whole burst.
        for _ in 0..12 {
            write_all(&mut h.client, busy.0, &pattern(60 * h.segment));
            for _ in 0..8 { h.step(); read_all(&mut h.server, busy.1); }
        }
        let mut kept = Vec::new();
        while kept.len() < HELD {
            write_all(&mut h.client, idle.0, &pattern(1_400));
            for _ in 0..4 { h.step(); }
            let mut frames = [const { None }; 4];
            let _ = h.server.try_read_frames(idle.1, &mut frames).unwrap();
            kept.extend(frames.into_iter().flatten());
        }
        write_all(&mut h.client, idle.0, &pattern(h.segment));
        for _ in 0..4 { h.step(); }
        (h, [idle, busy], kept)
    }
}

/// 60 segments come in one burst at the card's retention limit, or when nobody knows how many buffers it has.
/// The window was offered before the server wrote until there was room for none, a few, or all of them. IPv6
/// and segments behind a hole go to the stack in runs, but alone if the server marks its replies with a DSCP.
/// At the limit only one extra device frame at a time may be on loan outside the raw burst.
#[test]
fn a_frame_that_is_not_kept_is_copied_only_within_the_limit() {
    fn run<P: PacketIo>(name: &str, told: bool, mtu: usize, rooms: &[usize], wire: impl Fn(Queue, Queue) -> P) {
        let card = |a, b| Card { io: wire(a, b), told, size: mtu + 344, out: Arc::default() };
        for (v6, hole, alone) in [(false, false, false), (false, true, false), (true, false, false), (true, true, false), (true, false, true)] {
            let kind = (v6, if alone { 10 } else { 0 });
            let used = { let (h, ..) = Ends::holding(None, kind, mtu, &card); h.server.stack_counters().buffer_bytes + h.server.buffer_reserve_bytes() };
            for &room in rooms {
                let case = format!("{name} at {mtu}, IPv6 {v6}, hole {hole}, alone {alone}, room {room}");
                let limit = used + 600_000.max(200 * mtu) + room;
                let (mut h, [idle, busy], kept) = Ends::holding(Some(limit), kind, mtu, &card);
                let data = pattern(60 * h.segment);
                assert_eq!(write_all(&mut h.client, busy.0, &data), data.len());
                h.now += MS;
                h.client.drive_step(h.now, BUDGET64);
                assert!(h.to_server.len() >= 40, "{case}: a burst of {}", h.to_server.len());
                if hole { h.to_server.remove(0).unwrap(); }
                let left = |h: &Ends<Card<P>>| limit - h.server.stack_counters().buffer_bytes;
                loop {
                    let free = left(&h).saturating_sub(h.server.buffer_reserve_bytes() + room);
                    if free == 0 || [idle.1, busy.1].iter().all(|&s| write_all(&mut h.server, s, &pattern(free.min(16_384))) == 0) { break; }
                }
                let (left, now, held) = (left(&h), h.now, h.server.stack_counters().rx_frames_held);
                OUT.set(0);
                let before = h.server.stack_counters().rx_frames_copied;
                ASKED.set(0);
                let copied = taken(|| { let _report = h.server.drive(now, WorkBudget::new(64, 0, 64, 64)).unwrap(); });
                let (asked, frames) = (ASKED.get(), h.server.stack_counters().rx_frames_copied - before);
                assert!(!told || asked as u64 <= frames + 4, "{case}: asked {asked} times for {frames} frames");
                assert!(copied <= left, "{case}: {copied} octets allocated with {left} left below the limit");
                if told {
                    assert_eq!(held, (HELD + 4) * 3 / 4, "{case}");
                    assert_eq!(h.server.stack_counters().rx_frames_held, held, "{case}");
                    assert!(OUT.get() <= held + 1, "{case}: at most {} with {held} held", OUT.get());
                }
                for _ in 0..20_000 {
                    h.step();
                    read_all(&mut h.server, busy.1);
                    read_all(&mut h.client, idle.0);
                    if h.client.transport_info(busy.0).unwrap().send_used == 0 { break; }
                }
                assert_eq!(h.client.transport_info(busy.0).unwrap().send_used, 0, "{case}");
                drop(kept);
            }
        }
    }
    let (burst, single) = (|a, b| BurstWire::new(a, b, 1_500), |a, b| Wire::ethernet(a, b));
    run("a burst", true, 1_500, &[0, 40_000, 200_000], burst);
    run("a burst from a card that tells nothing", false, 1_500, &[0], burst);
    run("one frame at a time", true, 1_500, &[0], single);
    run("a burst", true, 9_000, &[0], |a, b| BurstWire::new(a, b, 9_000));
    run("one frame at a time", true, 9_000, &[0, 400_000], |a, b| Wire::ethernet(a, b).with_max_packet_len(9_014));
}

/// When the application gives buffers back, arrivals keep them again up to the same limit.
#[test]
fn arrivals_reuse_returned_buffers_before_copying_again() {
    let card = |a, b| Card { io: Wire::ethernet(a, b), told: true, size: 1_844, out: Arc::default() };
    let (mut h, [idle, busy], mut kept) = Ends::holding(None, (false, 0), 1_500, card);
    let data = pattern(h.segment);
    let send = |h: &mut Ends<_>, c, count| for _ in 0..count { assert_eq!(write_all(&mut h.client, c, &data), data.len()); h.step(); };
    let state = |h: &Ends<_>| { let c = h.server.stack_counters(); (c.rx_frames_held, c.rx_frames_copied, c.rx_frames_collapsed) };
    send(&mut h, busy.0, 1);
    let (held, copied, _) = state(&h);
    kept.truncate(10);
    let free = held - state(&h).0;
    assert!(held == 27 && free >= 10, "{held} held, {free} given back");
    send(&mut h, idle.0, free);
    assert_eq!(state(&h), (held, copied, 0));
    send(&mut h, idle.0, 65);
    assert_eq!(state(&h), (held, copied + 65, 0));
    drop(kept.pop().unwrap());
    send(&mut h, idle.0, 1);
    assert_eq!(state(&h), (held, copied + 65, 0));
    send(&mut h, idle.0, 1);
    assert_eq!(state(&h), (held, copied + 66, 0));
    assert_eq!(read_all(&mut h.server, idle.1), data.repeat(1 + free + 65 + 2));
    assert_eq!(read_all(&mut h.server, busy.1), data);
}

/// Leave more than 256 octets unread so the tail cannot go into the small-payload pool.
#[test]
fn a_partial_fast_read_copies_the_unread_tail_at_the_limit() {
    let mut h = Ends::new(None, (false, 0), 1_500, |a, b| BurstWire::new(a, b, 1_500).with_frame_pool(8, 8));
    let [idle, busy] = [h.open(), h.open()];
    let (load, data) = (pattern(6 * h.segment), pattern(1_024));
    assert_eq!(write_all(&mut h.client, idle.0, &load), load.len());
    h.step(); h.step();
    for (held, expected, copy) in [(6, 6, true), (0, 1, false)] {
        assert_eq!(write_all(&mut h.client, busy.0, &data), data.len());
        h.step();
        let before = h.server.stack_counters();
        assert_eq!(before.rx_frames_held, held);
        assert_eq!(h.server.connection_fast_path_state(busy.1).unwrap().pending_rx_bytes, data.len());
        let mut prefix = [0; 17];
        assert_eq!(h.server.try_read_len(busy.1, &mut prefix).unwrap(), prefix.len());
        assert_eq!(prefix, data[..prefix.len()]);
        let after = h.server.stack_counters();
        assert_eq!((after.rx_frames_held, after.rx_frames_copied - before.rx_frames_copied), (expected, u64::from(copy)));
        h.server.assert_charge_balanced();
        let mut frames = [None];
        let _ = h.server.try_read_frames(busy.1, &mut frames).unwrap();
        let tail = frames[0].take().unwrap();
        assert_eq!(tail.is_heap(), copy);
        assert_eq!(&tail[..], &data[prefix.len()..]);
        if copy { assert_eq!(read_all(&mut h.server, idle.1), load); }
    }
    let c = h.server.counters().unwrap();
    assert_eq!((c.rx_missed, c.rx_frames_held, c.rx_frames_collapsed), (ntcp_io::Measurement::Measured(0), 0, 0));
}

/// Eight connections send 100,000 octets each way through a card with 16 buffers, with room for three segments beside what
/// they were opened with. The server's program has taken 12 of the buffers before that room was full, keeps them until the
/// end, and reads seldom. So every frame that comes is one too many, but the four other buffers are enough: nobody is left
/// standing, and every octet arrives.
#[test]
fn everybody_finishes_at_a_full_limit_with_few_buffers() {
    const EACH: usize = 100_000;
    fn run<P: PacketIo>(name: &str, wire: impl Fn(Queue, Queue) -> P) {
        let io = wire(Queue::default(), Queue::default());
        let limit = config(address(false, 2), 1_500, MAC_B, MAC_A).buffer_budget(8, &io).unwrap() + 3 * 2_500;
        let mut h = Ends::new(Some(limit), (false, 0), 1_500, wire);
        let pairs: Vec<_> = (0..8).map(|_| h.open()).collect();
        let data = pattern(EACH);
        let (mut sent, mut got, mut kept) = ([[0; 2]; 8], vec![[Vec::new(), Vec::new()]; 8], Vec::new());
        while kept.len() < 12 {
            sent[0][0] += write_all(&mut h.client, pairs[0].0, &data[sent[0][0]..][..1_400]);
            for _ in 0..4 { h.step(); }
            let mut frames = [None];
            let _ = h.server.try_read_frames(pairs[0].1, &mut frames).unwrap();
            let frame = frames[0].take().unwrap();
            assert!(!frame.is_heap(), "{name}: a copy after {} buffers", kept.len());
            got[0][1].extend_from_slice(&frame);
            kept.push(frame);
        }
        for step in 0..400_000 {
            for (n, &(c, s)) in pairs.iter().enumerate() {
                sent[n][0] += write_all(&mut h.client, c, &data[sent[n][0]..]);
                sent[n][1] += write_all(&mut h.server, s, &data[sent[n][1]..]);
                got[n][0].extend(read_all(&mut h.client, c));
                if step % 8 != n { continue; }
                let mut out = [0; 5_000];
                if let Ok(ReadOutcome::Data { len, .. }) = h.server.try_read(s, &mut out) { got[n][1].extend_from_slice(&out[..len]); }
            }
            h.step();
            let c = h.server.stack_counters();
            assert!(c.buffer_bytes <= limit && c.rx_frames_held <= 12, "{name}: {} of {limit}, {} buffers held", c.buffer_bytes, c.rx_frames_held);
            if got.iter().flatten().all(|g| g.len() == EACH) { break; }
        }
        assert!(got.iter().flatten().all(|g| *g == data), "{name}: {:?}", got.iter().map(|g| [g[0].len(), g[1].len()]).collect::<Vec<_>>());
        let c = h.server.stack_counters();
        assert!(c.rx_frames_copied > 8 * EACH as u64 / 1_448 && c.rx_frames_held == 12, "{name}: {} not kept, {} held", c.rx_frames_copied, c.rx_frames_held);
    }
    run("in bursts", |a, b| BurstWire::new(a, b, 1_500).with_frame_pool(16, 16));
    run("one frame at a time", |a, b| Wire::ethernet(a, b).with_frame_pool(16, 16));
}
