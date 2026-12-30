mod common;

use common::{CrossQueue, CrossTelemetry, Stepped, init_ring_eal, make_cross_net_cfg, network, teardown_cross};
use ntcp_io_dpdk::{HostedQueue, Port, PortConfig};
use ntcp_native::{BlockReason, ConnId, Error, ListenerId, Network, WorkBudget, WriteOptions};
use std::{cell::RefCell, io::IoSlice, rc::Rc, sync::atomic::Ordering};

const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);
const PORT: u16 = 9700;
const FRAMES: usize = 40;
// Above the 256 octets up to which a waiting payload is copied and its frame given back.
const MSG: usize = 300;

// A server with 16 connections, as a xylem client thread runs them, has room for 17 frames a burst; the
// DPDK backend polls the 16 of them that make whole vector-RX groups.
struct Rig {
    port: Port,
    q0: Rc<RefCell<HostedQueue>>,
    q1: Rc<RefCell<HostedQueue>>,
    client: Network<CrossQueue>,
    server: Network<CrossQueue>,
    client_tx: Rc<RefCell<CrossTelemetry>>,
    server_tx: Rc<RefCell<CrossTelemetry>>,
    listener: ListenerId,
    now: u64,
}

impl Rig {
    fn new(name: &str, rx_frame_budget: Option<usize>) -> Self {
        Self::with_server_queue(name, rx_frame_budget, |_| ()).0
    }

    fn with_server_queue<T>(
        name: &str, rx_frame_budget: Option<usize>, setup: impl FnOnce(&mut HostedQueue) -> T,
    ) -> (Self, T) {
        let eal = init_ring_eal("ntcp-rx-burst", "256");
        let mut cfg = PortConfig::new(name);
        (cfg.queues, cfg.rx_desc, cfg.tx_desc, cfg.mbufs_per_queue) = (2, 256, 256, 2047);
        let port = Port::start(eal, cfg).unwrap();
        let q0 = Rc::new(RefCell::new(port.take_queue(0).unwrap().attach().unwrap()));
        let mut server_queue = port.take_queue(1).unwrap().attach().unwrap();
        let result = setup(&mut server_queue);
        let q1 = Rc::new(RefCell::new(server_queue));
        let (io_c, client_tx) = CrossQueue::tracked(Rc::clone(&q0), Rc::clone(&q1));
        let (io_s, server_tx) = CrossQueue::tracked(Rc::clone(&q1), Rc::clone(&q0));
        let mut cfg_s = make_cross_net_cfg("10.97.0.2", 1500, 0x97, 2, 128 * 1024, 4 << 20);
        (cfg_s.tcp.max_connections, cfg_s.rx_frame_budget) = (16, rx_frame_budget);
        let client = network(make_cross_net_cfg("10.97.0.1", 1500, 0x97, 1, 128 * 1024, 4 << 20), io_c, [97; 32]);
        let mut server = network(cfg_s, io_s, [98; 32]);
        assert!(client.fast_path_supported() && server.fast_path_supported());
        let listener = server.listen(PORT, 4).unwrap();
        (Self { port, q0, q1, client, server, client_tx, server_tx, listener, now: 0 }, result)
    }

    fn step(&mut self) {
        self.now += 1_000;
        self.client.drive_step(self.now, BUDGET);
        self.server.drive_step(self.now, BUDGET);
    }

    fn connect(&mut self) -> (ConnId, ConnId) {
        let c = self.client.connect(format!("10.97.0.2:{PORT}").parse().unwrap()).unwrap();
        let s = loop {
            self.step();
            if let Ok(s) = self.server.accept(self.listener) { break s; }
            assert!(self.now < 2_000_000, "handshake did not complete");
        };
        self.step();
        (c, s)
    }

    // Exchange through the quick-ACK phase until both ends run the connection on the fast path.
    fn warm_up(&mut self, c: ConnId, s: ConnId) {
        let mut buf = [0u8; 64];
        for _ in 0..32 {
            if self.client.fast_path_stats().active_flows == 1 && self.server.fast_path_stats().active_flows == 1 { break; }
            self.client.write_whole(c, b"w", WriteOptions::default());
            self.client.push_step(c, self.now + 1_000);
            self.step();
            let _ = self.server.try_read_len(s, &mut buf);
            self.server.write_whole(s, b"k", WriteOptions::default());
            self.server.push_step(s, self.now + 1_000);
            self.step();
            let _ = self.client.try_read_len(c, &mut buf);
            self.now += 50_000;
            self.step();
        }
        assert_eq!((self.client.fast_path_stats().active_flows, self.server.fast_path_stats().active_flows), (1, 1));
        while self.server.try_read_len(s, &mut buf).is_ok_and(|n| n > 0) {}
    }

    // `count` segments of MSG bytes from the client onto the server's ring, one a client drive; the
    // server does not drive.
    fn send(&mut self, c: ConnId, first: usize, count: usize) {
        self.client_tx.borrow_mut().clear();
        for i in first..first + count {
            assert_eq!(self.client.try_write(c, &[i as u8; MSG], WriteOptions::default()).unwrap().accepted, MSG);
            self.now += 10;
            self.client.push_step(c, self.now);
            self.client.drive_step(self.now, BUDGET);
        }
        assert_eq!(self.client_tx.borrow().tx_tcp_payload_lens, vec![MSG; count]);
    }

    fn read_all(&mut self, s: ConnId, expect: usize) -> Vec<u8> {
        let (mut got, mut out) = (Vec::new(), vec![0u8; 16_384]);
        for _ in 0..200 {
            loop {
                match self.server.try_read_len(s, &mut out) {
                    Ok(n) if n > 0 => got.extend_from_slice(&out[..n]),
                    Ok(_) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                    Err(e) => panic!("server read failed: {e:?}"),
                }
            }
            if got.len() == expect { break; }
            self.step();
        }
        got
    }

    fn finish(self, name: &str) {
        let now = self.now;
        teardown_cross(self.client, self.server, self.q0, self.q1, self.port, name, now, BUDGET, 2048);
    }
}

fn messages(first: usize, count: usize) -> Vec<u8> {
    (first..first + count).flat_map(|i| [i as u8; MSG]).collect()
}

// 40 frames on the ring and room for 17 a burst: a drive that took 16 has not found the device empty, so
// it polls again within its budget or says to drive again. A caller that drives until more_work is false
// and then sleeps has taken every frame.
#[test]
fn unaligned_burst_room_reports_more_work_until_the_ring_is_empty() {
    let name = "net_ring_c97a";
    let mut r = Rig::new(name, None);
    let (ca, sa) = r.connect();
    r.warm_up(ca, sa);
    r.send(ca, 0, FRAMES);

    let mut drives = Vec::new();
    loop {
        let rep = r.server.drive(r.now, BUDGET).unwrap();
        drives.push((rep.received, rep.more_work));
        if !rep.more_work || drives.len() == 16 { break; }
    }
    let received: usize = drives.iter().map(|d| d.0).sum();
    assert_eq!(received, FRAMES, "(received, more_work) a drive: {drives:?}");

    assert_eq!(r.read_all(sa, FRAMES * MSG), messages(0, FRAMES));
    let _ = (r.client.close(ca), r.server.close(sa));
    r.finish(name);
}

// c93's release runs on a poll that finds the device empty with no frame slack left. Held frames past the
// threshold and 20 more on the ring: a drive that took 16 of them must not collapse what is held.
#[test]
fn held_frames_are_released_only_once_the_ring_is_empty() {
    let name = "net_ring_c97b";
    // Threshold 12, target 8.
    let mut r = Rig::new(name, Some(16));
    let (ca, sa) = r.connect();
    r.warm_up(ca, sa);
    assert_eq!(r.server.stack_counters().rx_frames_held, 0);

    // Taken a frame a drive, no poll finds the device empty: each in-order frame waiting for the reader is
    // held past its burst, the slack runs out and the held count passes the threshold.
    r.send(ca, 0, FRAMES / 2);
    for _ in 0..FRAMES / 2 {
        r.now += 10;
        r.server.drive_step(r.now, WorkBudget::new(1, 64, 64, 64));
    }
    let held = r.server.stack_counters().rx_frames_held;
    assert!(held > 12, "{held} frames held, not past the threshold");

    r.send(ca, FRAMES / 2, FRAMES / 2);
    let collapsed = r.server.stack_counters().rx_frames_collapsed;
    let rep = r.server.drive(r.now, BUDGET).unwrap();
    let released = r.server.stack_counters().rx_frames_collapsed - collapsed;
    assert!(rep.received >= FRAMES / 2 || (released == 0 && rep.more_work), "{released} frames collapsed, more_work {}, after {} of {} frames", rep.more_work, rep.received, FRAMES / 2);

    assert_eq!(r.read_all(sa, FRAMES * MSG), messages(0, FRAMES));
    let _ = (r.client.close(ca), r.server.close(sa));
    r.finish(name);
}

#[cfg(feature = "test-native-tx-acceptance")]
#[test]
fn native_replies_keep_their_stream_ranges_at_pmd_acceptance() {
    let name = "net_ring_tx_base";
    let (mut r, mut reader) = Rig::with_server_queue(name, None, |q| q.enable_tx_acceptance(16).unwrap());
    let (c, s) = r.connect();
    let base = r.server.tx_base(s).unwrap().unwrap();
    assert_eq!((base.position, base.progress.queued_end), (1, 0)); // SYN-ACK
    assert_eq!(r.client.tx_base(c).unwrap(), None);

    let short = b"ok";
    r.server.write_whole(s, short, WriteOptions::default());
    r.server.push_step(s, r.now + 1_000);
    r.step();
    let first = r.server.tx_base(s).unwrap().unwrap();
    assert_eq!((first.position, first.progress.queued_end), (2, short.len() as u64));
    assert_eq!(r.server.fast_path_stats().tx_fast_wire_packets, 1);

    // Shared writes go through ordinary TCP. Split this one across the negotiated MSS.
    let mss = r.server.transport_info(s).unwrap().mss as usize;
    let tail = 17;
    let split: Vec<_> = (0..mss + tail).map(|i| i as u8).collect();
    let expected = [short.as_slice(), &split].concat();
    let mut payload = ntcp_native::Payload::from_vec(split);
    assert_eq!(r.server.try_write_shared(s, &mut payload).unwrap().accepted, mss + tail);
    r.server.push_step(s, r.now + 1_000);
    r.step();
    let last = r.server.tx_base(s).unwrap().unwrap();
    assert_eq!((last.position, last.progress.queued_end), (4, expected.len() as u64));
    assert_eq!(r.server.fast_path_stats().tx_fast_wire_packets, 1);
    let lengths = [0, short.len(), mss, tail, 0]; // SYN-ACK, both replies, FIN
    assert_eq!(r.server_tx.borrow().tx_tcp_payload_lens, &lengths[1..4]);

    r.server.shutdown_write(s).unwrap();
    let (mut got, mut buf, mut eof) = (Vec::new(), [0; 2048], false);
    for _ in 0..16 {
        r.step();
        match r.client.try_read_len(c, &mut buf) {
            Ok(0) => { eof = true; break; }
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(Error::WouldBlock(BlockReason::Receive)) => continue,
            Err(e) => panic!("client read failed: {e:?}"),
        }
    }
    assert_eq!(got, expected);
    assert!(eof, "client did not receive the FIN");
    assert!(reader.seal().is_none());
    r.finish(name);

    // Check every accepted position without assuming how the PMD grouped the packets.
    let seal = reader.seal().unwrap();
    let (mut position, mut bursts, mut end) = (0, 0, 0);
    while let Some(batch) = reader.read() {
        assert_eq!(batch.first_position, position);
        assert!((1..=lengths.len()).contains(&usize::from(batch.count)));
        let mut data = batch.data.iter();
        for bit in 0..batch.count {
            let len = lengths[position as usize];
            assert_eq!(batch.data_mask & (1 << bit) != 0, len != 0);
            if len != 0 {
                let entry = data.next().unwrap();
                assert_eq!((entry.core_index, entry.core_generation), (base.core_index, base.core_generation));
                assert_eq!((entry.absolute_start, usize::from(entry.payload_len)), (end, len));
                end += len as u64;
            }
            position += 1;
        }
        assert!(data.next().is_none());
        bursts += 1;
    }
    assert_eq!((position, end), (lengths.len() as u64, last.progress.queued_end));
    assert!(seal.matches(position, bursts), "{seal:?}");
}

// A reply in slices that together fit a segment goes out as one in a single slice does: written in place
// into its mbuf, with no transmit chunk taken for a queue of unsent bytes. One over a segment takes the
// queue.
#[test]
fn a_small_reply_in_slices_is_written_in_place_without_a_chunk() {
    let name = "net_ring_c105";
    let mut r = Rig::new(name, None);
    let (c, s) = r.connect();
    r.warm_up(c, s);
    let (reply, mut buf) = (messages(0, 63), vec![0u8; 8192]);
    for (len, in_place) in [(80, true), (319, true), (1400, true), (reply.len(), false)] {
        r.server_tx.borrow_mut().clear();
        r.now += 10;
        let slices = [&reply[..24], &reply[24..58], &reply[58..len]].map(IoSlice::new);
        let (accepted, push) = r.server.write_turn_vectored(s, &slices, true, || r.now).unwrap();
        assert_eq!((accepted, push.unwrap().1.unwrap().tx_blocked), (len, false));
        {
            let sent = r.server_tx.borrow();
            let chunks = sent.tx_chunks.load(Ordering::Relaxed);
            if in_place {
                assert_eq!((&sent.tx_tcp_payload_lens[..], sent.tx_in_place, chunks), (&[len][..], 1, 0));
            } else {
                assert!(sent.tx_tcp_payload_lens.len() > 1 && chunks != 0);
            }
        }
        let mut got = Vec::new();
        for _ in 0..200 {
            r.step();
            while let Ok(n @ 1..) = r.client.try_read_len(c, &mut buf) { got.extend_from_slice(&buf[..n]); }
            if got.len() == len { break; }
        }
        assert_eq!(got, reply[..len]);
    }
    let _ = (r.client.close(c), r.server.close(s));
    r.finish(name);
}
