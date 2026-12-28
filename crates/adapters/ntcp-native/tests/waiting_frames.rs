//! What arrives while its connection's last packet can't leave waits. It lies in places that the network has paid for
//! when it was made. Only an aggregate is longer than its place: it keeps its frame, and that counts, or it is dropped.

mod common;

use common::*;
use ntcp_io::{PacketIo, PacketLayer, ReceivedPacket, RxFrame, RxFrameVtable, TxOutcome};
use ntcp_native::*;
use std::{alloc::{GlobalAlloc, Layout, System}, cell::Cell, io, net::IpAddr, ptr::NonNull, sync::{Arc, atomic::{AtomicUsize, Ordering::Relaxed}}};

// Octets that this thread has in blocks of alignment 1: buffers for data.
thread_local! { static KEPT: Cell<isize> = const { Cell::new(0) }; }
struct Counted;
fn count(layout: Layout, sign: isize) {
    if layout.align() == 1 { let _ = KEPT.try_with(|k| k.set(k.get() + sign * layout.size() as isize)); }
}
#[global_allocator]
static ALLOCATOR: Counted = Counted;
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 { count(layout, 1); unsafe { System.alloc(layout) } }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { count(layout, -1); unsafe { System.dealloc(ptr, layout) } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Frames {
    /// In the card's own buffers.
    Card,
    /// On the heap, as those from DPDK that were scattered over several buffers.
    Heap,
    /// From a device that doesn't say how many buffers it has ntcp takes only octets: AF_PACKET and TUN.
    None,
}
const BUFFER: usize = 2_368;
struct Device { io: Wire, frames: Frames, out: Arc<AtomicUsize> }
static BACK: RxFrameVtable = RxFrameVtable { release: |buffer, _| {
    let (_, out) = *unsafe { Box::from_raw(buffer.cast::<(Vec<u8>, Arc<AtomicUsize>)>()) };
    out.fetch_sub(1, Relaxed);
} };
impl PacketIo for Device {
    fn layer(&self) -> PacketLayer { self.io.layer() }
    fn max_packet_len(&self) -> Option<usize> { self.io.max_packet_len() }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { self.io.receive(out) }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> { self.io.receive_with_metadata(out) }
    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        let Some(packet) = self.receive_with_metadata(scratch)? else { return Ok(None) };
        let mut buffer = Vec::with_capacity(packet.len.max(BUFFER));
        buffer.extend_from_slice(&scratch[..packet.len]);
        *frame = Some(if self.frames == Frames::Heap { RxFrame::from_vec(buffer) } else {
            self.out.fetch_add(1, Relaxed);
            let (data, size) = (NonNull::new(buffer.as_mut_ptr()).unwrap(), buffer.capacity() as u32);
            unsafe { RxFrame::from_raw_parts(data, packet.len as u32, size, &BACK, Box::into_raw(Box::new((buffer, self.out.clone()))).cast(), 0) }
        });
        Ok(Some(packet))
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> { self.io.transmit(packet) }
    fn rx_frame_budget(&self) -> Option<usize> { (self.frames != Frames::None).then_some(64) }
    fn rx_frames_outstanding(&self) -> Option<usize> { (self.frames != Frames::None).then(|| self.out.load(Relaxed)) }
    fn rx_lro_enabled(&self) -> bool { true }
}

const SEGMENT: usize = 1_448;
struct Ends { client: Network<Wire>, server: Network<Device>, c: ConnId, s: ConnId, to_server: Queue, link: WireControl, out: Arc<AtomicUsize>, now: u64 }
impl Ends {
    /// The server's link refuses an ACK, so that what comes next has to wait. The client has sent `data`, all of it is
    /// on the wire. Without `room` the server's limit is full by then.
    fn blocked(frames: Frames, room: bool, data: &[u8]) -> Self {
        let (to_server, to_client, out) = (Queue::default(), Queue::default(), Arc::<AtomicUsize>::default());
        let config = |end: u8| {
            let mut c = base_config(IpAddr::from([10, 95, 0, end]));
            (c.tcp.connection.adaptive_ack, c.tcp.connection.delayed_ack_us) = (false, 0);
            c
        };
        let io = Wire::ip(to_server.clone(), to_client.clone());
        let link = io.ctrl();
        let device = Device { io, frames, out: out.clone() };
        let mut cfg = config(2);
        if !room { cfg.tcp.max_buffer_bytes = cfg.buffer_budget(1, &device).unwrap() + 2 * BUFFER; }
        let mut client = Network::new(config(1), Wire::ip(to_client, to_server.clone()), [7; 32], 0).unwrap();
        let mut server = Network::new(cfg, device, [8; 32], 0).unwrap();
        let (listener, c) = (server.listen(PORT, 1).unwrap(), client.connect(([10, 95, 0, 2], PORT).into()).unwrap());
        let mut now = 0;
        let s = loop {
            now += MS;
            client.drive_step(now, BUDGET);
            server.drive_step(now, BUDGET);
            if let Ok(s) = server.accept(listener) { break s; }
            assert!(now < SECOND);
        };
        let mut h = Self { client, server, c, s, to_server, link, out, now };
        for _ in 0..3 { h.step(); }
        h.client.set_nodelay(h.c, true).unwrap();
        h.link.set_blocked(true);
        h.client.write_whole(h.c, b"1", WriteOptions::default());
        for _ in 0..2 { h.step(); }
        assert!(h.server.stack_counters().backend_backpressure != 0 && h.server.stack_counters().retained_input == 0);
        for piece in data.chunks(SEGMENT) { h.client.write_whole(h.c, piece, WriteOptions::default()); }
        h.now += MS;
        h.client.drive_step(h.now, BUDGET);
        assert_eq!(h.to_server.len(), data.len().div_ceil(SEGMENT));
        h
    }
    fn step(&mut self) {
        self.now += MS;
        self.client.drive_step(self.now, BUDGET);
        self.server.drive_step(self.now, BUDGET);
        drain_events(&mut self.client);
        drain_events(&mut self.server);
    }
    fn charged(&self) -> isize { self.server.stack_counters().buffer_bytes as isize }
    /// The server receives what is on the wire. How many octets in buffers and how many charged it then has more, and how
    /// many packets wait.
    fn receive(&mut self) -> (isize, isize, usize) {
        let wire: usize = self.to_server.packets().iter().map(Vec::len).sum();
        let (kept, charged) = (KEPT.get(), self.charged());
        self.now += MS;
        self.server.drive_step(self.now, BUDGET);
        assert!(self.to_server.is_empty());
        self.server.assert_charge_balanced();
        (KEPT.get() - kept + wire as isize, self.charged() - charged, self.server.stack_counters().retained_input)
    }
    /// The link goes on, and everything arrives in its order.
    fn arrives(&mut self, data: &[u8]) {
        self.link.set_blocked(false);
        let mut got = Vec::new();
        for _ in 0..5_000 {
            self.step();
            got.extend(read_all(&mut self.server, self.s));
            if got.len() > data.len() { break; }
        }
        assert!(got[0] == b'1' && got[1..] == *data, "{} octets of {}", got.len(), data.len() + 1);
        self.step();
        self.server.assert_charge_balanced();
        assert_eq!((self.server.stack_counters().retained_input, self.out.load(Relaxed)), (0, 0));
    }
}

#[test]
fn a_packet_that_waits_keeps_no_frame() {
    for frames in [Frames::Card, Frames::Heap, Frames::None] {
        let data = pattern(5 * SEGMENT);
        let mut h = Ends::blocked(frames, true, &data);
        let out = h.out.load(Relaxed);
        assert_eq!((h.receive(), h.out.load(Relaxed)), ((0, 0, 5), out), "{frames:?}");
        h.arrives(&data);
    }
}

/// Without room its sender sends an aggregate again, and it arrives once there is some.
#[test]
fn an_aggregate_that_waits_counts_or_is_dropped() {
    for frames in [Frames::Card, Frames::Heap] {
        for room in [true, false] {
            let data = pattern(3 * SEGMENT);
            let mut h = Ends::blocked(frames, room, &data);
            let mut all = h.to_server.drain();
            let headers = all[0].len() - SEGMENT;
            let mut one = all.remove(0);
            for frame in all { one.extend_from_slice(&frame[headers..]); }
            let len = one.len() as u16;
            set_be16(&mut one, 2, len);
            one[10..12].fill(0);
            let sum = checksum(&one[..20]);
            set_be16(&mut one, 10, sum);
            // What `complete_tcp_checksum` starts from is the sum of the pseudo header.
            let pseudo = [&one[12..20], &[0, 6], &(len - 20).to_be_bytes()].concat();
            set_be16(&mut one, 36, !checksum(&pseudo));
            complete_tcp_checksum(&mut one);
            one.shrink_to_fit();
            h.to_server.push(one);
            let size = len as isize;
            assert_eq!(h.receive(), if room { (size, size, 1) } else { (0, 0, 0) }, "{frames:?}");
            let drops = h.server.stack_counters().drops;
            assert_eq!(drops[ntcp::DropReason::SocketBacklog], u64::from(!room));
            h.arrives(&data);
        }
    }
}
