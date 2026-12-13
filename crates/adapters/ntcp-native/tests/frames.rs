mod common;

use common::*;
use ntcp_native::*;
use std::{io::IoSlice, net::{IpAddr, Ipv4Addr}};

fn pool_pair(pool: Option<(usize, usize)>) -> Pair {
    let mut pair = Pair::build(false, false, |_| {}, |_| {}, |w| w.with_max_packet_len(65535).with_record_sent(), |w| {
        let w = w.with_max_packet_len(65535).with_record_sent();
        match pool { Some((e, b)) => w.with_frame_pool(e, b), None => w }
    });
    pair.budget = BUDGET64;
    pair
}

// 1. Zero-copy RX frame pool accounting, collapse, and budget validation.

#[test]
fn frames_by_reference_match_copying_wire_and_retain_frames_across_backpressure() {
    let run = |pool| {
        let mut pair = pool_pair(pool);
        let ((client, server), mut received) = (pair.connect(), Vec::new());
        for round in 0..20 {
            let req = pattern(18 + round * 5);
            write_ok(&mut pair.client, client, &req); pair.step();
            let got = read_all(&mut pair.server, server);
            assert_eq!(got, req); received.extend(got);
            write_ok(&mut pair.server, server, &pattern(71)); pair.step();
        }
        let (bulk, mut written) = (pattern(300_000), 0);
        for _ in 0..2000 {
            if written < bulk.len() { written += write_all(&mut pair.client, client, &bulk[written..]); }
            pair.step(); received.extend(read_all(&mut pair.server, server));
            if received.len() == 20 * 18 + 5 * 190 + bulk.len() { break; }
        }
        let c = pair.server.counters().unwrap();
        assert!(received.ends_with(&bulk) && c.rx_missed == 0 && (pool.is_none() || (c.rx_frames_held, c.rx_frames_copied) == (0, 0)));
        ((pair.server_ctrl.take_sent(), pair.client_ctrl.take_sent()), received)
    };
    let (copy, pool) = (run(None), run(Some((4096, 4000))));
    assert!(copy.1 == pool.1 && copy.0.1 == pool.0.1 && copy.0.0.len() == pool.0.0.len());
    for (n, (a, b)) in copy.0.0.iter().zip(&pool.0.0).enumerate() {
        let (mut x, mut y) = (a.clone(), b.clone());
        x[34..38].fill(0); y[34..38].fill(0);
        assert_eq!(x, y, "frame {n}");
    }

    let mut pair = pool_pair(Some((64, 48)));
    let (client, server) = pair.connect();
    pair.server_ctrl.set_blocked(true);
    write_ok(&mut pair.server, server, b"reply"); pair.step();
    write_ok(&mut pair.client, client, b"request"); pair.step();
    let c = pair.server.stack_counters();
    assert_eq!((c.retained_input, c.rx_frames_held, c.rx_frames_copied), (1, 1, 0));
    pair.server_ctrl.set_blocked(false); pair.steps(2);
    assert_eq!((read_all(&mut pair.server, server), pair.server.stack_counters().retained_input, pair.server.stack_counters().rx_frames_held), (b"request".to_vec(), 0, 0));

    let wire = || Wire::ip(Queue::default(), Queue::default());
    let mut cfg = NetworkConfig::new(IpAddr::V4(Ipv4Addr::new(10, 80, 0, 2)), 1500);
    cfg.rx_frame_budget = Some(16);
    assert!(Network::new(cfg.clone(), wire().with_frame_pool(32, 16), [2; 32], 0).is_ok());
    assert!(matches!(Network::new(cfg.clone(), wire().with_frame_pool(32, 15), [2; 32], 0), Err(Error::InvalidConfig(_))));
    assert!(matches!(Network::new(cfg, wire(), [2; 32], 0), Err(Error::InvalidConfig(_))));
}

#[test]
fn stalled_holders_collapse_at_three_quarters_and_active_arrivals_stay_held() {
    let (elements, budget) = (64, 32);
    let mut pair = pool_pair(Some((elements, budget)));
    let ((client, server), bulk) = (pair.connect(), pattern(1 << 20));
    let (mut written, mut most) = (0, 0);
    for _ in 0..200 {
        written += write_all(&mut pair.client, client, &bulk[written..]); pair.step();
        let held = pair.server.stack_counters().rx_frames_held;
        most = most.max(held); assert!(held <= budget * 3 / 4, "{held}");
    }
    let stalled = pair.server.counters().unwrap();
    assert!(most >= budget / 2 && stalled.rx_frames_collapsed > 0 && stalled.rx_missed == 0 && POOL_ELEMENT * budget / 2 <= stalled.buffer_bytes);
    let mut read = read_all(&mut pair.server, server);
    for _ in 0..2000 {
        if read.len() == bulk.len() { break; }
        if written < bulk.len() { written += write_all(&mut pair.client, client, &bulk[written..]); }
        pair.step(); read.extend(read_all(&mut pair.server, server));
    }
    assert!(read == bulk && pair.server.stack_counters().rx_frames_held == 0);

    let (elements, budget) = (256, 48);
    let mut pair = pool_pair(Some((elements, budget)));
    let ((sc, stalled_id), (ac, active)) = (pair.connect(), pair.connect());
    pair.client.set_nodelay(ac, true).unwrap();
    let mut written = 0;
    for _ in 0..300 {
        if written < bulk.len() { written += write_all(&mut pair.client, sc, &bulk[written..]); }
        pair.step(); assert!(pair.server.stack_counters().rx_frames_held <= budget * 3 / 4);
    }
    let before = pair.server.stack_counters();
    assert!(before.rx_frames_collapsed > 0);
    for round in 0..64 {
        let req = pattern(100 + round);
        write_ok(&mut pair.client, ac, &req);
        let mut got = Vec::new();
        for _ in 0..8 { pair.step(); got.extend(read_all(&mut pair.server, active)); if got.len() == req.len() { break; } }
        assert_eq!(got, req, "round {round}");
    }
    assert!(pair.server.stack_counters().rx_frames_copied - before.rx_frames_copied < 8);
    let mut read = read_all(&mut pair.server, stalled_id);
    for _ in 0..4000 {
        if read.len() == bulk.len() { break; }
        if written < bulk.len() { written += write_all(&mut pair.client, sc, &bulk[written..]); }
        pair.step(); read.extend(read_all(&mut pair.server, stalled_id));
    }
    assert!(read == bulk && pair.server.stack_counters().rx_frames_held == 0);
}

// 2. Vectored writes & TSO PSH placement.

struct TsoPair { pair: Pair, id: ConnId, peer: ConnId }
impl TsoPair {
    fn new() -> Self {
        let mut pair = Pair::build(false, false, |_| {}, |_| {}, |w| w.with_max_packet_len(65535), |w| w.with_tso(Some(tso_mlx5())).with_record_tso());
        pair.budget = BUDGET64;
        let (peer, id) = (pair.client.connect(pair.server_addr).unwrap(), pair.accept());
        pair.client.drive(pair.now, BUDGET64).unwrap();
        pair.server.set_nodelay(id, true).unwrap();
        { let mut s = pair.server_ctrl.lock(); s.tso_sent.clear(); s.data_segments.clear(); }
        Self { pair, id, peer }
    }
    fn flush(&mut self) -> Vec<SentKind> { self.pair.now += 10; self.pair.server.drive(self.pair.now, FLUSH).unwrap(); std::mem::take(&mut self.pair.server_ctrl.lock().tso_sent) }
    fn push(&mut self) -> Vec<SentKind> {
        self.pair.now += 10;
        let r = self.pair.server.push(self.id, self.pair.now).unwrap();
        assert!(!r.more && !r.tx_blocked);
        std::mem::take(&mut self.pair.server_ctrl.lock().tso_sent)
    }
    fn read(&mut self) -> Vec<u8> { self.pair.now += 10; self.pair.client.drive(self.pair.now, BUDGET64).unwrap(); read_all(&mut self.pair.client, self.peer) }
}

#[test]
fn vectored_writes_coalesce_push_boundaries_prefixes_empty_slices_and_writable() {
    for use_push in [false, true] {
        let mut p = TsoPair::new();
        for len in [24, 4096] { assert_eq!(write_ok(&mut p.pair.server, p.id, &vec![9; len]), len); }
        assert_eq!(if use_push { p.push() } else { p.flush() }, [SentKind::Scalar(1448, true), SentKind::Aggregate(2, 2672, true)]);
        if use_push { assert_eq!(p.push(), []); }
        assert_eq!((p.pair.server.transport_info(p.id).unwrap().notsent_bytes, p.read().len()), (0, 4120));
    }

    let mut p = TsoPair::new();
    let (hdr, data, start) = (vec![1; 24], vec![2; 4096], p.pair.server.send_progress(p.id).unwrap().queued_end);
    let r = p.pair.server.try_write_vectored(p.id, &[IoSlice::new(&hdr), IoSlice::new(&data)]).unwrap();
    assert_eq!((r.accepted, r.range.start, r.range.end, p.flush()), (4120, start, start + 4120, vec![SentKind::Aggregate(3, 4120, true)]));
    let segs = p.pair.server_ctrl.lock().data_segments.clone();
    assert_eq!((segs, p.read()), (vec![(1448, false), (1448, false), (1224, true)], [hdr, data].concat()));

    let mut p = TsoPair::new();
    p.pair.server.set_send_buffer(p.id, 4096).unwrap();
    let slices: Vec<Vec<u8>> = (1..=6).map(|n| vec![n; 1000]).collect();
    let bufs: Vec<IoSlice<'_>> = slices.iter().map(|s| IoSlice::new(s)).collect();
    let r = p.pair.server.try_write_vectored(p.id, &bufs).unwrap();
    let taken = r.accepted;
    assert!(taken > 1000 && taken < 6000 && !taken.is_multiple_of(1000) && r.range.end - r.range.start == taken as u64);
    p.flush();
    let segs = p.pair.server_ctrl.lock().data_segments.clone();
    assert!(segs.iter().map(|s| s.0).sum::<usize>() == taken && segs.last().unwrap().1 && segs[..segs.len() - 1].iter().all(|s| !s.1));
    assert_eq!(p.read(), slices.concat()[..taken]);
    assert!(matches!(p.pair.server.try_write_vectored(p.id, &bufs), Err(Error::WouldBlock(BlockReason::SendBuffer))));
    let mut writable = false;
    for _ in 0..100 { p.pair.now += MS; p.pair.server.drive(p.pair.now, BUDGET64).unwrap(); writable |= drain_events(&mut p.pair.server).contains(&Event::Writable(p.id)); if writable { break; } p.read(); }
    assert!(writable && p.pair.server.try_write_vectored(p.id, &bufs).unwrap().accepted > 0);

    let mut p = TsoPair::new();
    let start = p.pair.server.send_progress(p.id).unwrap().queued_end;
    for empty in [&[][..], &[IoSlice::new(&[]), IoSlice::new(&[])][..]] {
        let r = p.pair.server.try_write_vectored(p.id, empty).unwrap();
        assert_eq!((r.accepted, r.range.start, r.range.end), (0, start, start));
    }
    assert_eq!(p.flush(), []);
    assert_eq!(p.pair.server.try_write_vectored(p.id, &[IoSlice::new(&[]), IoSlice::new(&[5; 100]), IoSlice::new(&[])]).unwrap().accepted, 100);
    assert_eq!(p.flush(), [SentKind::Scalar(100, true)]);
}

// 3. TransportInfo lifecycle & cross-network handle rejection.

#[test]
fn transport_info_follows_flight_and_rejects_foreign_handle() {
    let mut pair = Pair::new();
    let (id, accepted) = pair.connect_drained(false);
    let idle = pair.client.transport_info(id).unwrap();
    assert_eq!((idle.state, idle.unacked, idle.notsent_bytes, idle.mss, idle.cwnd, pair.server.transport_info(accepted).unwrap().state), (State::Established, 0, 0, 1448, 10 * 1448, State::Established));
    assert!(matches!(pair.server.transport_info(id), Err(Error::InvalidHandle)));
    assert_eq!(write_ok(&mut pair.client, id, &[5; 3000]), 3000);
    let queued = pair.client.transport_info(id).unwrap();
    assert!((queued.unacked, queued.notsent_bytes) == (0, 3000) && pair.client.transport_info(id).unwrap() == queued && pair.to_server.is_empty());
    pair.now += MS; pair.client.drive(pair.now, BUDGET).unwrap(); drain_events(&mut pair.client);
    assert_eq!((pair.client.transport_info(id).unwrap().unacked, pair.client.transport_info(id).unwrap().notsent_bytes), (3, 0));
    pair.now += MS; pair.server.drive(pair.now, BUDGET).unwrap(); drain_events(&mut pair.server);
    pair.now += MS; pair.client.drive(pair.now, BUDGET).unwrap(); drain_events(&mut pair.client);
    let acked = pair.client.transport_info(id).unwrap();
    assert!((acked.unacked, acked.notsent_bytes) == (0, 0) && acked.rtt_us.is_some());
}
