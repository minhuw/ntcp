mod common;

use common::*;
use ntcp_io::TxCompletion;
use ntcp_native::*;
use std::{cell::Cell, net::{Ipv4Addr, SocketAddr}};

struct Net { pair: Pair, conns: Vec<(ConnId, ConnId)> }
impl Net {
    fn build(tso: bool, completion: TxCompletion, configure: impl Fn(&mut NetworkConfig)) -> Self {
        let mut pair = Pair::build(false, false, &configure, &configure, |w| w.with_max_packet_len(65535), |w| {
            w.with_max_packet_len(65535).with_tso(tso.then(tso_mlx5)).with_tx_completion(completion).with_record_sent()
        });
        pair.budget = BUDGET64;
        Self { pair, conns: Vec::new() }
    }
    fn new(tso: bool) -> Self { Self::build(tso, TxCompletion::Synchronous, |_| {}) }
    fn connect(&mut self, nodelay: bool) -> ConnId {
        let (peer, id) = self.pair.connect();
        self.pair.server.set_nodelay(id, nodelay).unwrap();
        self.pair.steps(2);
        self.conns.push((id, peer));
        self.pair.server_ctrl.lock().sent.clear();
        id
    }
    fn write(&mut self, id: ConnId, len: usize) { assert_eq!(write_ok(&mut self.pair.server, id, &pattern(len)), len); }
    fn push(&mut self, id: ConnId) -> PushReport { self.push_result(id).unwrap() }
    fn push_result(&mut self, id: ConnId) -> Result<PushReport> { self.pair.now += 10; self.pair.server.push(id, self.pair.now) }
    fn flush(&mut self) -> DriveReport { self.pair.now += 10; self.pair.server.drive(self.pair.now, FLUSH).unwrap() }
    fn flush_all(&mut self) { assert!(!self.flush().tx_blocked); }
    fn sent(&self) -> Vec<Vec<u8>> { self.pair.server_ctrl.take_sent() }
    fn client_port(&self, id: ConnId) -> u16 {
        let (_, peer) = *self.conns.iter().find(|(s, _)| *s == id).unwrap();
        self.pair.client.connection_info(peer).unwrap().local.port()
    }
    fn read(&mut self, id: ConnId) -> Vec<u8> {
        let (_, peer) = *self.conns.iter().find(|(s, _)| *s == id).unwrap();
        let mut out = Vec::new();
        for _ in 0..200 { self.pair.step(); out.extend(read_all(&mut self.pair.client, peer)); }
        out
    }
}
fn lengths(frames: &[Vec<u8>]) -> Vec<usize> { frames.iter().map(|f| tcp_payload_len(f)).collect() }

#[test]
fn write_turn_clock_sampling_error_handling_and_autocork() {
    for push_short in [false, true] {
        let mut net = Net::new(false);
        let id = net.connect(true);
        net.pair.server.set_send_buffer(id, 4096).unwrap();
        let (calls, now) = (Cell::new(0), net.pair.now);
        let clock = || { calls.set(calls.get() + 1); now };
        assert_eq!((net.pair.server.write_turn(id, b"", push_short, clock).unwrap().0, calls.get()), (0, 0));

        let bytes = pattern(6000);
        let (accepted, report) = net.pair.server.write_turn(id, &bytes, push_short, clock).unwrap();
        assert!(0 < accepted && accepted < bytes.len() && report.is_some() == push_short && calls.get() == u32::from(push_short));
        if let Some((tick, r)) = report { assert!(tick == now && r.unwrap().transmitted > 0); }
        assert_eq!(lengths(&net.sent()).into_iter().sum::<usize>(), if push_short { accepted } else { 0 });
        assert!(matches!(net.pair.server.write_turn(id, b"x", true, clock), Err(Error::WouldBlock(BlockReason::SendBuffer))));
        assert!(net.read(id) == bytes[..accepted] && drain_events(&mut net.pair.server).contains(&Event::Writable(id)));
        let (n, pushed) = net.pair.server.write_turn(id, b"again", false, || { calls.set(calls.get() + 1); net.pair.now }).unwrap();
        assert_eq!((n, pushed.unwrap().1.unwrap().transmitted, calls.get()), (5, 1, 1 + u32::from(push_short)));
    }

    let mut net = Net::new(false);
    let id = net.connect(true);
    let never = || panic!("clock sampled before write");
    assert!(matches!(net.pair.server.write_turn(net.conns[0].1, b"x", true, never), Err(Error::InvalidHandle)));
    let (n, r) = net.pair.server.write_turn(id, b"later", false, || net.pair.now - 1).unwrap();
    assert!(n == 5 && matches!(r, Some((t, Err(Error::TimeWentBackwards))) if t == net.pair.now - 1) && net.sent().is_empty() && net.read(id) == b"later");
    net.sent();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let _ = net.pair.server.write_turn(id, b"queued", false, || panic!("boom")); })).is_err());
    assert!(net.sent().is_empty() && net.read(id) == b"queued");

    net.pair.server_ctrl.set_tx_mode(TxMode::Fail);
    let (n, r) = net.pair.server.write_turn(id, b"once", false, || net.pair.now).unwrap();
    assert!(n == 4 && matches!(r, Some((_, Err(Error::Backend(_))))) && net.pair.server.is_stopped());
    assert!(matches!(net.push_result(id), Err(Error::Stopped)) && matches!(net.pair.server.write_turn(id, b"x", true, never), Err(Error::Stopped)));

    let mut net = Net::build(false, TxCompletion::NextPoll, |_| {});
    let id = net.connect(true);
    let t1 = net.pair.now + 1;
    assert_eq!(net.pair.server.write_turn(id, b"first", false, || t1).unwrap().1.unwrap().1.unwrap().transmitted, 1);
    let (n, pushed) = net.pair.server.write_turn(id, b"held", false, || t1 + 1).unwrap();
    let (tick, rep) = pushed.unwrap();
    let rep = rep.unwrap();
    assert_eq!((n, tick, rep.transmitted, rep.more_work), (4, t1 + 1, 0, true));
}

#[test]
fn push_deadlines_nagle_tso_and_frame_limit() {
    let mut net = Net::build(false, TxCompletion::Synchronous, |c| c.tcp.connection.tlp = false);
    let (first, second) = (net.connect(true), net.connect(true));
    assert!(!net.pair.server.drive(net.pair.now, BUDGET64).unwrap().more_work && net.pair.server.next_deadline().is_none());
    net.write(first, 10_000);
    assert_eq!(net.pair.server.next_deadline(), Some(net.pair.now));
    assert_eq!((net.push(first).transmitted, lengths(&net.sent())), (7, vec![1448, 1448, 1448, 1448, 1448, 1448, 1312]));
    let rto = net.pair.server.next_deadline().unwrap();
    assert!(rto > net.pair.now && net.push(first).transmitted == 0);
    net.write(second, 100);
    assert_eq!((net.push(second).transmitted, net.pair.server.next_deadline()), (1, Some(rto)));
    assert!(!net.pair.server.drive(net.pair.now, WorkBudget::new(0, 0, 0, 0)).unwrap().more_work && net.read(first) == pattern(10_000));

    let mut net = Net::new(false);
    let id = net.connect(false);
    net.write(id, 3000);
    assert_eq!((net.push(id).transmitted, lengths(&net.sent())), (3, vec![1448, 1448, 104]));
    net.write(id, 100);
    assert!(net.push(id).transmitted == 0 && net.sent().is_empty() && (net.read(id).len(), lengths(&net.sent())) == (3100, vec![100]));

    let mut net = Net::new(true);
    let id = net.connect(true);
    net.write(id, 10_000);
    assert_eq!((net.push(id).transmitted, net.pair.server_ctrl.lock().aggregates_count), (7, 1));
    assert_eq!(net.read(id).len(), 10_000);
    net.sent();
    let refused = net.pair.server.stack_counters().segmentation_refused;
    net.pair.server_ctrl.set_tx_mode(TxMode::TsoUnsupported);
    net.write(id, 5000);
    assert_eq!((net.push(id).transmitted, lengths(&net.sent())), (4, vec![1448, 1448, 1448, 656]));
    assert!(net.pair.server.stack_counters().segmentation_refused > refused);

    let mut net = Net::build(false, TxCompletion::Synchronous, |c| c.mtu = 576);
    net.pair.budget = WorkBudget::new(1024, 1024, 64, 64);
    let id = net.connect(true);
    net.pair.client.set_receive_buffer(net.conns[0].1, 4 << 20).unwrap();
    net.pair.server.set_send_buffer(id, 4 << 20).unwrap();
    let len = net.pair.server.transport_info(id).unwrap().mss as usize * (PUSH_FRAMES + 10);
    for _ in 0..30 {
        if net.pair.server.transport_info(id).unwrap().cwnd as usize >= len { break; }
        net.write(id, 8 * len); assert!(net.push(id).transmitted != 0); net.read(id);
    }
    net.sent(); net.write(id, len);
    let (r1, r2) = (net.push(id), net.push(id));
    assert_eq!(((r1.transmitted, r1.more, r1.more_work), (r2.transmitted, r2.more, r2.more_work)), ((PUSH_FRAMES, true, true), (10, false, false)));
}

#[test]
fn push_tx_room_reservation_isolation_and_errors() {
    for nodelay in [false, true] {
        let mut net = Net::new(false);
        let id = net.connect(false);
        net.write(id, 100); assert_eq!(net.push(id).transmitted, 1);
        net.pair.server_ctrl.set_blocked(true);
        net.write(id, 1448 + 50);
        let r = net.push(id);
        assert!(r.tx_blocked && r.transmitted == 0 && r.more_work);
        if nodelay { net.pair.server.set_nodelay(id, true).unwrap(); assert!(net.push(id).tx_blocked); }
        net.pair.server_ctrl.set_blocked(false); net.sent(); net.flush_all();
        assert_eq!(lengths(&net.sent()), if nodelay { &[1448, 50][..] } else { &[1448][..] });
    }

    let mut net = Net::new(false);
    let (a, b) = (net.connect(true), net.connect(true));
    net.pair.server_ctrl.set_blocked(true);
    net.write(b, 500); assert!(net.flush().tx_blocked);
    net.pair.server_ctrl.set_blocked(false);
    net.write(a, 500);
    let r = net.push(a);
    assert!(r.transmitted == 0 && r.tx_blocked && r.more_work && net.sent().is_empty());
    net.flush_all();
    let (mut ports, mut exp) = (net.sent().iter().map(|f| tcp_ports(f).1).collect::<Vec<_>>(), [net.client_port(a), net.client_port(b)]);
    ports.sort_unstable(); exp.sort_unstable();
    assert_eq!(ports, exp);

    let stray = net.pair.client.connect(SocketAddr::new(net.pair.server_addr.ip(), PORT + 1)).unwrap();
    net.pair.now += MS;
    net.pair.client.drive_step(net.pair.now, BUDGET64);
    net.pair.server.drive_step(net.pair.now, WorkBudget::new(64, 0, 64, 64));
    net.sent();
    net.write(b, 700); net.write(a, 600); assert_eq!(net.push(a).transmitted, 1);
    let sent = net.sent();
    assert_eq!((lengths(&sent), tcp_ports(&sent[0]).1), (vec![600], net.client_port(a)));
    net.flush_all();
    let (rest, stray_port) = (net.sent(), net.pair.client.connection_info(stray).unwrap().local.port());
    assert!(rest.iter().any(|f| tcp_ports(f).1 == net.client_port(b) && tcp_payload_len(f) == 700) && rest.iter().any(|f| tcp_ports(f).1 == stray_port && tcp_flags(f) & RST != 0));

    assert!(matches!(net.pair.server.push(a, net.pair.now - 1), Err(Error::TimeWentBackwards)));
    net.pair.server.close(b).unwrap();
    assert!(matches!(net.push_result(b), Err(Error::InvalidHandle)));
    net.pair.server.stop();
    assert!(matches!(net.push_result(a), Err(Error::Stopped)));
}

#[test]
fn a_push_after_a_packet_too_big_cuts_for_the_new_mtu() {
    let run = |use_push| {
        let mut net = Net::build(false, TxCompletion::Synchronous, |c| c.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500)));
        let (a, b) = (net.connect(true), net.connect(true));
        net.write(b, 1448); assert_eq!(net.push(b).transmitted, 1);
        let sent = net.sent(); net.pair.to_client.clear();
        let std::net::IpAddr::V4(server_ip) = net.pair.server_addr.ip() else { unreachable!() };
        net.pair.to_server.push(ipv4(Ipv4Addr::new(10, 75, 0, 9), server_ip, 1, &icmp4_msg(3, 4, [0, 0, 0x04, 0xb0], &sent[0][..28])));
        net.pair.now += 10; net.pair.server.drive_step(net.pair.now, WorkBudget::new(64, 0, 0, 0));
        net.write(a, 3000);
        if use_push { assert!(net.push(a).transmitted != 0); } else { net.flush_all(); }
        let frames: Vec<_> = net.sent().into_iter().filter(|f| tcp_ports(f).1 == net.client_port(a)).collect();
        assert!(lengths(&frames) == [1148, 1148, 704] && net.read(a).len() == 3000);
        frames
    };
    assert_eq!(run(true), run(false));
}

#[test]
fn autocorking_policies_and_counter_completions() {
    let mut net = Net::build(true, TxCompletion::NextPoll, |_| {});
    let id = net.connect(true);
    let before = net.pair.server.stack_counters();
    net.write(id, 4120); assert_eq!(net.push(id).transmitted, 3);
    net.write(id, 24);
    let r = net.push(id);
    assert!(r.transmitted == 0 && r.more_work && net.pair.server.next_deadline() == Some(net.pair.now));
    net.write(id, 24);
    assert_eq!((net.push(id).transmitted, net.pair.server.stack_counters().autocorked - before.autocorked, lengths(&net.sent())), (0, 1, vec![1448, 1448, 1224]));
    assert_eq!((net.flush().transmitted, lengths(&net.sent())), (1, vec![48]));
    net.write(id, 24);
    assert_eq!((net.push(id).transmitted, net.pair.server.stack_counters().autocorked - before.autocorked, net.read(id).len()), (0, 2, 4192));

    for mut net in [Net::build(true, TxCompletion::Synchronous, |_| {}), Net::build(true, TxCompletion::NextPoll, |c| c.tcp.autocorking = false)] {
        let id = net.connect(true);
        net.write(id, 4120); assert_eq!(net.push(id).transmitted, 3);
        for _ in 0..3 { net.write(id, 24); let r = net.push(id); assert!(r.transmitted == 1 && !r.more_work); }
        assert_eq!(net.pair.server.stack_counters().autocorked, 0);
    }

    let mut net = Net::build(false, TxCompletion::NextPoll, |_| {});
    let id = net.connect(true);
    net.write(id, 100); assert_eq!(net.push(id).transmitted, 1);
    net.write(id, 1448); assert_eq!(net.push(id).transmitted, 1);
    net.write(id, 100); assert_eq!(net.push(id).transmitted, 0);
    net.pair.server.set_nodelay(id, true).unwrap(); assert_eq!(net.push(id).transmitted, 1);
    net.write(id, 100); assert_eq!(net.push(id).transmitted, 0);
    net.pair.server.shutdown_write(id).unwrap(); assert_eq!(net.push(id).transmitted, 1);
    let last = net.sent().pop().unwrap();
    assert_eq!((tcp_payload_len(&last), tcp_flags(&last) & FIN, net.read(id).len()), (100, FIN, 1748));

    let mut net = Net::build(false, TxCompletion::Counter, |_| {});
    let id = net.connect(true);
    net.pair.server_ctrl.lock().tx_completed = u64::MAX;
    net.write(id, 100); assert_eq!(net.push(id).transmitted, 1);
    net.write(id, 100); assert_eq!(net.push(id).transmitted, 1);
    net.pair.server_ctrl.lock().tx_completed = 0;
    net.write(id, 100);
    let r = net.push(id);
    assert!(r.transmitted == 0 && r.more_work);
    net.flush_all();
    assert_eq!((lengths(&net.sent()), net.pair.server.stack_counters().autocorked, net.read(id).len()), (vec![100, 100, 100], 1, 300));
}

#[test]
fn autocorked_and_lossy_pushes_deliver_every_byte() {
    for (seed, tso, loss) in [(1u64, false, false), (2, true, false), (3, false, true), (4, true, true)] {
        let mut net = Net::build(tso, if loss { TxCompletion::Synchronous } else { TxCompletion::NextPoll }, |_| {});
        let (id, (_, peer)) = (net.connect(true), net.conns[0]);
        if loss { net.pair.server_ctrl.lock().prng_loss = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1; }
        let (mut rng, mut written, mut read) = (seed, Vec::new(), Vec::new());
        for round in 0..250 {
            if xorshift(&mut rng) % 3 != 0 {
                let len = [1, 24, 100, 1448, 4120][(xorshift(&mut rng) % 5) as usize];
                let bytes: Vec<u8> = (0..len).map(|n| (n + round) as u8).collect();
                if let Ok(r) = net.pair.server.try_write(id, &bytes, WriteOptions::default()) { written.extend_from_slice(&bytes[..r.accepted]); }
                if net.push(id).more_work { net.flush_all(); }
            } else {
                net.pair.step();
                read.extend(read_all(&mut net.pair.client, peer));
            }
        }
        for _ in 0..1000 {
            net.pair.step(); read.extend(read_all(&mut net.pair.client, peer));
            if read.len() == written.len() && net.pair.server.transport_info(id).unwrap().unacked == 0 { break; }
        }
        assert!(read == written && (loss || net.pair.server.stack_counters().autocorked > 0), "seed={seed} tso={tso} loss={loss}");
    }
}
