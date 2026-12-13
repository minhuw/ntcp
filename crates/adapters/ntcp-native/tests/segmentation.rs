mod common;

use common::*;
use ntcp_io::{PacketLayer, TcpSegmentationCapabilities};
use ntcp_native::*;
use std::net::{IpAddr, SocketAddr};

fn make_pair(ipv6: bool, ethernet: bool, caps: Option<TcpSegmentationCapabilities>, adjust: impl Fn(&mut NetworkConfig)) -> (Pair, ConnId, ConnId) {
    let cfg = |c: &mut NetworkConfig| {
        (c.tcp.max_connections, c.tcp.max_listeners, c.tcp.connection.send_capacity, c.tcp.connection.receive_capacity) = (4, 1, 256 * 1024, 256 * 1024);
        adjust(c);
    };
    let mut pair = Pair::build(ipv6, ethernet, cfg, cfg, |w| w.with_max_packet_len(65589).with_tso(caps).with_record_aggregates(), |w| w.with_max_packet_len(65589).with_tso(caps));
    (pair.step_us, pair.budget) = (10_000, BUDGET64);
    let (client, server) = (pair.client.connect(pair.server_addr).unwrap(), pair.accept());
    (pair, client, server)
}

#[test]
fn aggregates_carry_full_segments_and_retransmit_lost_cuts() {
    for ipv6 in [false, true] {
        for ethernet in [false, true] {
            let (mut pair, client, server) = make_pair(ipv6, ethernet, Some(tso_dpdk()), |_| {});
            let (layer, frames, data) = (if ethernet { PacketLayer::Ethernet } else { PacketLayer::Ip }, pair.client_ctrl.lock().tx_frames, pattern(600_000));
            assert_eq!(pair.transfer(client, server, &data), data);
            let aggs = pair.client_ctrl.lock().aggregates.clone();
            assert!(aggs.len() >= 10);
            let mut largest = 0;
            for agg in &aggs {
                let f = &agg.frame;
                let ((ip, tcp, payload), mss) = (tcp_layout(f, layer), agg.segment_payload_len);
                let len = f.len() - payload;
                assert!(len.is_multiple_of(mss) && (2..=64).contains(&(len / mss)) && f.len() <= 65535 && payload - ip + mss <= 1500 && payload - tcp == 32);
                assert_eq!((f[tcp + 13], &f[tcp + 16..tcp + 18], ip_total_len(&f[ip..])), (ACK, &[0, 0][..], f.len() - ip));
                if !ipv6 { assert_eq!((&f[ip + 10..ip + 12], f[ip + 6] & 0x40), (&[0, 0][..], 0x40)); }
                largest = largest.max(len / mss);
            }
            let (c, tx_frames) = (pair.client.stack_counters(), pair.client_ctrl.lock().tx_frames);
            assert!(largest > 10 && (c.segmented as usize, c.segmentation_refused, c.transmitted as usize) == (aggs.len(), 0, tx_frames) && tx_frames - frames > aggs.len() * 2);
        }

        let (mut pair, client, server) = make_pair(ipv6, true, Some(tso_dpdk()), |_| {});
        let lost = [3, 4, 30, 31, 32, 100, 250];
        pair.client_ctrl.lock().lose_cut_indices.extend(lost);
        let data = pattern(800_000);
        assert_eq!(pair.transfer(client, server, &data), data);
        let (c, (cuts, tx_frames)) = (pair.client.stack_counters(), { let s = pair.client_ctrl.lock(); (s.cut_count, s.tx_frames) });
        assert!(cuts > 250 && pair.client_ctrl.retransmitted() >= lost.len() && c.segmented > 20 && c.out_segments + c.retransmitted_segments == (tx_frames + lost.len()) as u64);
    }
}

#[test]
fn refused_or_blocked_aggregates_fall_back_retry_and_respect_budget_ecn_and_abort() {
    for mode in [TxMode::TsoUnsupported, TxMode::TsoInvalidInput] {
        let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |_| {});
        pair.client_ctrl.set_tx_mode(mode);
        let data = pattern(200_000);
        assert_eq!(pair.transfer(client, server, &data), data);
        let (c, (aggs, cuts, frames)) = (pair.client.stack_counters(), { let s = pair.client_ctrl.lock(); (s.aggregates.len(), s.cut_count, s.tx_frames) });
        assert!((c.segmented, c.segmentation_refused as usize, cuts) == (0, aggs, 0) && c.segmentation_refused > 0 && frames as u64 >= 200_000 / 1448);
    }

    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |_| {});
    pair.client_ctrl.set_tx_mode(TxMode::BlockTsoOnly);
    let data = pattern(100_000);
    let (accepted, frames) = (write_ok(&mut pair.client, client, &data), pair.client_ctrl.lock().tx_frames);
    pair.steps(5);
    let blocked = pair.client_ctrl.lock().aggregates.clone();
    let c = pair.client.stack_counters();
    assert!(blocked.len() >= 5 && blocked.iter().all(|a| a.frame == blocked[0].frame) && (pair.client_ctrl.lock().tx_frames, c.out_segments) == (frames, frames as u64) && c.backend_backpressure >= 5);
    pair.client_ctrl.set_tx_mode(TxMode::Submit); pair.step();
    let first = pair.client_ctrl.lock().aggregates.iter().find(|a| a.submitted).unwrap().clone();
    assert!(first.frame == blocked[0].frame && pair.client.stack_counters().out_segments == pair.client_ctrl.lock().tx_frames as u64);
    let mut got = Vec::new();
    for _ in 0..1000 { got.extend(read_all(&mut pair.server, server)); if got.len() == accepted { break; } pair.step(); }
    assert_eq!((got, pair.client_ctrl.retransmitted()), (data[..accepted].to_vec(), 0));

    let (mut pair, client, _) = make_pair(false, false, Some(tso_dpdk()), |_| {});
    write_ok(&mut pair.client, client, &pattern(14_480));
    let frames = pair.client_ctrl.lock().tx_frames;
    pair.now += 10;
    let rep = pair.client.drive(pair.now, WorkBudget::new(64, 1, 64, 64)).unwrap();
    let segs = pair.client_ctrl.lock().tx_frames - frames;
    assert!((pair.client_ctrl.lock().aggregates.len(), rep.transmitted) == (1, segs) && segs >= 2 && rep.more_work);

    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |c| c.tcp.connection.ecn_initiate = true);
    let data = pattern(100_000);
    assert!(pair.transfer(client, server, &data) == data && pair.client.stack_counters().segmentation_refused == 0 && pair.client_ctrl.lock().aggregates.is_empty());

    let (addr, peer): (IpAddr, SocketAddr) = ([10, 73, 0, 1].into(), SocketAddr::from(([10, 73, 0, 2], PORT)));
    let make_cfg = || {
        let mut c = base_config(addr);
        (c.tcp.max_connections, c.tcp.connection.send_capacity, c.tcp.connection.receive_capacity) = (4, 256 * 1024, 256 * 1024);
        c.link = Link::Ethernet { local_mac: MAC_A, next_hop: EthernetNextHop::Fixed(MAC_B) };
        c
    };
    let wire_for = |caps| Wire::ethernet(Queue::default(), Queue::default()).with_tso(caps);
    let with = make_cfg().buffer_budget(3, &wire_for(Some(tso_dpdk()))).unwrap();
    assert_eq!(with, make_cfg().buffer_budget(3, &wire_for(None)).unwrap());
    for caps in [None, Some(tso_dpdk())] {
        for (budget, exp) in [(with, 3), (with - 1, 2)] {
            let mut c = make_cfg(); c.tcp.max_buffer_bytes = budget;
            let mut net = Network::new(c, wire_for(caps), [1; 32], 0).unwrap();
            assert_eq!((0..4).take_while(|_| net.connect(peer).is_ok()).count(), exp);
        }
    }

    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |_| {});
    pair.client_ctrl.set_tx_mode(TxMode::BlockTsoOnly);
    write_ok(&mut pair.client, client, &pattern(100_000)); pair.step();
    let blocked_count = pair.client_ctrl.lock().aggregates.len();
    assert!(blocked_count > 0);
    pair.client.abort(client).unwrap(); pair.client_ctrl.set_tx_mode(TxMode::Submit); pair.steps(10);
    { let s = pair.client_ctrl.lock(); assert!(s.aggregates.len() == blocked_count && s.sent_seqs.is_empty()); }
    assert!(matches!(pair.client.connection_info(client), Err(Error::InvalidHandle) | Ok(ConnectionInfo { state: State::Closed, .. })));
    assert!(matches!(pair.server.try_read(server, &mut [0; 16]), Err(Error::ConnectionClosed(_)) | Ok(ReadOutcome::Eof)) || pair.server.connection_info(server).unwrap().state == State::Closed);
}

#[test]
fn timestamped_writes_and_pushed_tails_and_fins_use_aggregates_correctly() {
    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |c| c.tx_timestamp_phases = 64);
    let (data, mut sent, mut recv, mut targets, mut events) = (pattern(640 * 1024), 0, 0, Vec::new(), Vec::new());
    for _ in 0..20_000 {
        if sent < data.len() {
            let end = (sent + 65536 - sent % 65536).min(data.len());
            let opts = WriteOptions { timestamps: TxTimestampRequest { cookie: targets.len() as u64, scheduled: true, acknowledged: true, ..Default::default() } };
            if let Ok(r) = pair.client.try_write(client, &data[sent..end], opts) { sent += r.accepted; targets.push(r.range.end - 1); }
        }
        pair.step(); events.extend(drain_timestamps(&mut pair.client, client)); recv += read_all(&mut pair.server, server).len();
        if recv == data.len() && events.len() == 2 * targets.len() { break; }
    }
    assert!(recv == data.len() && events.len() == 2 * targets.len() && targets.len() >= 10 && pair.client.stack_counters().segmented >= 10);
    for (cookie, &target) in targets.iter().enumerate() {
        for stage in [TxTimestampStage::Scheduled, TxTimestampStage::Acknowledged] {
            let m: Vec<_> = events.iter().map(|e| e.observation).filter(|o| o.cookie == cookie as u64 && o.stage == stage).collect();
            assert!((m.len(), m[0].target, m[0].source) == (1, target, TxTimestampSource::Software) && matches!(m[0].outcome, TxTimestampOutcome::Recorded { .. }));
        }
    }

    for (size, close) in [(16 * 1024, false), (16 * 1024, true), (2000, false)] {
        for caps in [tso_dpdk(), tso_mlx5()] {
            let (mut pair, client, server) = make_pair(false, true, Some(caps), |_| {});
            pair.client.set_nodelay(client, true).unwrap();
            let warm = pattern(200_000);
            assert_eq!(pair.transfer(client, server, &warm), warm);
            pair.steps(10);
            let (ab, sb, cb) = { let s = pair.client_ctrl.lock(); (s.aggregates.len(), s.sent_seqs.len(), s.cut_count) };
            let resp = pattern(size);
            assert_eq!(write_ok(&mut pair.client, client, &resp), resp.len());
            if close { pair.client.shutdown_write(client).unwrap(); }
            pair.steps(5);
            let (new, scalar) = { let s = pair.client_ctrl.lock(); (s.aggregates[ab..].to_vec(), s.sent_seqs.len() - sb - (s.cut_count - cb)) };
            let full = size / 1448;
            if full < 2 && !caps.allow_psh {
                assert!(new.is_empty() && scalar == full + 1);
            } else {
                let (bytes, flags, tail) = if caps.allow_psh { (size, 0x18 | u8::from(close), 0) } else { (full * 1448, ACK, 1) };
                let (_, tcp, payload) = tcp_layout(&new[0].frame, PacketLayer::Ethernet);
                assert_eq!((new.len(), new[0].segment_payload_len, new[0].frame.len() - payload, new[0].frame[tcp + 13], scalar), (1, 1448, bytes, flags, tail));
            }
            let (mut got, mut eof, mut out) = (Vec::new(), false, vec![0; 65536]);
            for _ in 0..100 {
                pair.step();
                loop {
                    match pair.server.try_read(server, &mut out) {
                        Ok(ReadOutcome::Data { len, .. }) => got.extend_from_slice(&out[..len]),
                        Ok(ReadOutcome::Eof) => { eof = true; break; }
                        Err(e) if e.is_would_block() => break,
                        other => panic!("read: {other:?}"),
                    }
                }
                if got.len() == resp.len() && eof == close { break; }
            }
            assert_eq!((got, eof, pair.client_ctrl.retransmitted()), (resp, close, 0));
        }
    }
}
