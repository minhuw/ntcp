mod common;

use common::*;
use ntcp_io::{PacketLayer, TcpSegmentationCapabilities};
use ntcp_native::*;
use std::net::{IpAddr, SocketAddr};

fn make_pair(
    ipv6: bool,
    ethernet: bool,
    caps: Option<TcpSegmentationCapabilities>,
    adjust: impl Fn(&mut NetworkConfig),
) -> (Pair, ConnId, ConnId) {
    let cfg = |c: &mut NetworkConfig| {
        c.tcp.max_connections = 4;
        c.tcp.max_listeners = 1;
        c.tcp.connection.send_capacity = 256 * 1024;
        c.tcp.connection.receive_capacity = 256 * 1024;
        adjust(c);
    };
    let mut pair = Pair::build(
        ipv6,
        ethernet,
        cfg,
        cfg,
        |w| w.with_max_packet_len(65589).with_tso(caps).with_record_aggregates(),
        |w| w.with_max_packet_len(65589).with_tso(caps),
    );
    pair.step_us = 10_000;
    pair.budget = BUDGET64;
    let client = pair.client.connect(pair.server_addr).unwrap();
    let server = pair.accept();
    (pair, client, server)
}

#[test]
fn aggregates_carry_full_segments_the_backend_cuts_into_the_stream() {
    for ipv6 in [false, true] {
        for ethernet in [false, true] {
            let (mut pair, client, server) = make_pair(ipv6, ethernet, Some(tso_dpdk()), |_| {});
            let layer = if ethernet { PacketLayer::Ethernet } else { PacketLayer::Ip };
            let frames = pair.client_ctrl.tx_frames();
            let data = pattern(600_000);
            assert_eq!(pair.transfer(client, server, &data), data);
            let aggs = pair.client_ctrl.aggregates();
            assert!(aggs.len() >= 10, "{}", aggs.len());
            let mut largest = 0;
            for agg in &aggs {
                let f = &agg.frame;
                let (ip, tcp, payload) = tcp_layout(f, layer);
                let mss = agg.segment_payload_len;
                let len = f.len() - payload;
                assert!(len.is_multiple_of(mss) && (2..=64).contains(&(len / mss)) && f.len() <= 65535);
                assert!(payload - ip + mss <= 1500 && payload - tcp == 32);
                assert_eq!((f[tcp + 13], &f[tcp + 16..tcp + 18]), (ACK, &[0, 0][..]));
                if !ipv6 {
                    assert_eq!((&f[ip + 10..ip + 12], f[ip + 6] & 0x40), (&[0, 0][..], 0x40));
                }
                assert_eq!(ip_total_len(&f[ip..]), f.len() - ip);
                largest = largest.max(len / mss);
            }
            assert!(largest > 10);
            let c = pair.client.counters();
            assert_eq!((c.segmented as usize, c.segmentation_refused, c.transmitted as usize), (aggs.len(), 0, pair.client_ctrl.tx_frames()));
            assert!(pair.client_ctrl.tx_frames() - frames > aggs.len() * 2);
        }
    }
}

#[test]
fn segments_lost_from_aggregates_are_retransmitted() {
    for ipv6 in [false, true] {
        let (mut pair, client, server) = make_pair(ipv6, true, Some(tso_dpdk()), |_| {});
        let lost = [3, 4, 30, 31, 32, 100, 250];
        pair.client_ctrl.lose_cut(lost);
        let data = pattern(800_000);
        assert_eq!(pair.transfer(client, server, &data), data);
        assert!(pair.client_ctrl.cut_count() > 250 && pair.client_ctrl.retransmitted() >= lost.len());
        let c = pair.client.counters();
        assert!(c.segmented > 20);
        assert_eq!(c.out_segments + c.retransmitted_segments, (pair.client_ctrl.tx_frames() + lost.len()) as u64);
    }
}

#[test]
fn refused_aggregates_fall_back_to_one_segment_at_a_time() {
    for mode in [TxMode::TsoUnsupported, TxMode::TsoInvalidInput] {
        let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |_| {});
        pair.client_ctrl.set_tx_mode(mode);
        let data = pattern(200_000);
        assert_eq!(pair.transfer(client, server, &data), data);
        let c = pair.client.counters();
        assert_eq!((c.segmented, c.segmentation_refused as usize, pair.client_ctrl.cut_count()), (0, pair.client_ctrl.aggregates().len(), 0));
        assert!(c.segmentation_refused > 0 && pair.client_ctrl.tx_frames() as u64 >= 200_000 / 1448);
    }
}

#[test]
fn a_blocked_aggregate_is_retried_unchanged() {
    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |_| {});
    pair.client_ctrl.set_tx_mode(TxMode::BlockTsoOnly);
    let data = pattern(100_000);
    let accepted = pair.client.try_write(client, &data, WriteOptions::default()).unwrap().accepted;
    let frames = pair.client_ctrl.tx_frames();
    pair.steps(5);
    let blocked = pair.client_ctrl.aggregates();
    assert!(blocked.len() >= 5 && blocked.iter().all(|a| a.frame == blocked[0].frame));
    assert_eq!((pair.client_ctrl.tx_frames(), pair.client.counters().out_segments), (frames, frames as u64));
    assert!(pair.client.counters().backend_backpressure >= 5);

    pair.client_ctrl.set_tx_mode(TxMode::Submit);
    pair.step();
    let first = pair.client_ctrl.aggregates().into_iter().find(|a| a.submitted).unwrap();
    assert_eq!(first.frame, blocked[0].frame);
    assert_eq!(pair.client.counters().out_segments, pair.client_ctrl.tx_frames() as u64);
    let mut got = Vec::new();
    for _ in 0..1000 {
        got.extend(read_all(&mut pair.server, server));
        if got.len() == accepted {
            break;
        }
        pair.step();
    }
    assert_eq!((got, pair.client_ctrl.retransmitted()), (data[..accepted].to_vec(), 0));
}

#[test]
fn tso_budget_ecn_buffer_budget_and_abort() {
    // 1. Transmit budget counts 1 aggregate = 1 unit, reports segments cut.
    let (mut pair, client, _) = make_pair(false, false, Some(tso_dpdk()), |_| {});
    pair.client.try_write(client, &pattern(14_480), WriteOptions::default()).unwrap();
    let frames = pair.client_ctrl.tx_frames();
    pair.now += 10;
    let report = pair.client.drive(pair.now, WorkBudget::new(64, 1, 64, 64)).unwrap();
    let segs = pair.client_ctrl.tx_frames() - frames;
    assert_eq!((pair.client_ctrl.aggregates().len(), report.transmitted), (1, segs));
    assert!(segs >= 2 && report.more_work);

    // 2. ECN-capable segments bypass TSO.
    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |c| {
        c.tcp.connection.ecn_initiate = true;
    });
    let data = pattern(100_000);
    assert_eq!(pair.transfer(client, server, &data), data);
    assert!(pair.client_ctrl.aggregates().is_empty() && pair.client.counters().segmentation_refused == 0);

    // 3. Buffer budget is identical with/without TSO and admits exactly 3 connections.
    let addr: IpAddr = "10.73.0.1".parse().unwrap();
    let peer = SocketAddr::new("10.73.0.2".parse().unwrap(), PORT);
    let make_cfg = || {
        let mut c = base_config(addr);
        c.tcp.max_connections = 4;
        c.tcp.connection.send_capacity = 256 * 1024;
        c.tcp.connection.receive_capacity = 256 * 1024;
        c.link = Link::Ethernet { local_mac: MAC_A, next_hop: EthernetNextHop::Fixed(MAC_B) };
        c
    };
    let wire_for = |caps| Wire::ethernet(Queue::default(), Queue::default()).with_tso(caps);
    let without = make_cfg().buffer_budget(3, &wire_for(None)).unwrap();
    let with = make_cfg().buffer_budget(3, &wire_for(Some(tso_dpdk()))).unwrap();
    assert_eq!(with, without);
    for caps in [None, Some(tso_dpdk())] {
        for (budget, expected) in [(with, 3), (with - 1, 2)] {
            let mut c = make_cfg();
            c.tcp.max_buffer_bytes = budget;
            let mut net = Network::new(c, wire_for(caps), [1; 32], 0).unwrap();
            assert_eq!((0..4).take_while(|_| net.connect(peer).is_ok()).count(), expected);
        }
    }

    // 4. Abort withdraws a blocked aggregate unsent.
    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |_| {});
    pair.client_ctrl.set_tx_mode(TxMode::BlockTsoOnly);
    pair.client.try_write(client, &pattern(100_000), WriteOptions::default()).unwrap();
    pair.step();
    assert!(!pair.client_ctrl.aggregates().is_empty());
    pair.client.abort(client).unwrap();
    pair.client_ctrl.set_tx_mode(TxMode::Submit);
    let blocked_count = pair.client_ctrl.aggregates().len();
    pair.steps(10);
    assert_eq!(pair.client_ctrl.aggregates().len(), blocked_count);
    assert!(pair.client_ctrl.sent_seqs_empty());
    assert!(matches!(pair.client.connection_info(client), Err(Error::InvalidHandle) | Ok(ConnectionInfo { state: State::Closed, .. })));
    assert!(matches!(pair.server.try_read(server, &mut [0; 16]), Err(Error::ConnectionClosed(_)) | Ok(ReadOutcome::Eof))
        || pair.server.connection_info(server).unwrap().state == State::Closed);
}

#[test]
fn timestamped_writes_leave_in_aggregates() {
    let (mut pair, client, server) = make_pair(false, true, Some(tso_dpdk()), |c| {
        c.tx_timestamp_phases = 64;
    });
    let data = pattern(640 * 1024);
    let (mut sent, mut received, mut targets, mut events) = (0, 0, Vec::new(), Vec::new());
    for _ in 0..20_000 {
        if sent < data.len() {
            let end = (sent + 65536 - sent % 65536).min(data.len());
            let opts = WriteOptions {
                timestamps: TxTimestampRequest {
                    cookie: targets.len() as u64,
                    scheduled: true,
                    acknowledged: true,
                    ..TxTimestampRequest::default()
                },
            };
            if let Ok(r) = pair.client.try_write(client, &data[sent..end], opts) {
                sent += r.accepted;
                targets.push(r.range.end - 1);
            }
        }
        pair.step();
        events.extend(drain_timestamps(&mut pair.client, client));
        received += read_all(&mut pair.server, server).len();
        if received == data.len() && events.len() == 2 * targets.len() {
            break;
        }
    }
    assert_eq!((received, events.len()), (data.len(), 2 * targets.len()));
    assert!(targets.len() >= 10 && pair.client.counters().segmented >= 10);
    for (cookie, &target) in targets.iter().enumerate() {
        for stage in [TxTimestampStage::Scheduled, TxTimestampStage::Acknowledged] {
            let m: Vec<_> = events
                .iter()
                .map(|e| e.observation)
                .filter(|o| o.cookie == cookie as u64 && o.stage == stage)
                .collect();
            assert_eq!((m.len(), m[0].target, m[0].source), (1, target, TxTimestampSource::Software));
            assert!(matches!(m[0].outcome, TxTimestampOutcome::Recorded { .. }));
        }
    }
}

#[test]
fn a_pushed_tail_and_fin_join_the_aggregate_where_the_backend_places_them() {
    for (size, close) in [(16 * 1024, false), (16 * 1024, true), (2000, false)] {
        for caps in [tso_dpdk(), tso_mlx5()] {
            let (mut pair, client, server) = make_pair(false, true, Some(caps), |_| {});
            pair.client.set_nodelay(client, true).unwrap();
            let warm = pattern(200_000);
            assert_eq!(pair.transfer(client, server, &warm), warm);
            pair.steps(10);
            let (aggs_before, seqs_before, cut_before) = (
                pair.client_ctrl.aggregates().len(),
                pair.client_ctrl.sent_seqs_len(),
                pair.client_ctrl.cut_count(),
            );
            let resp = pattern(size);
            assert_eq!(pair.client.try_write(client, &resp, WriteOptions::default()).unwrap().accepted, resp.len());
            if close {
                pair.client.shutdown_write(client).unwrap();
            }
            pair.steps(5);
            let new = &pair.client_ctrl.aggregates()[aggs_before..];
            let scalar = pair.client_ctrl.sent_seqs_len() - seqs_before - (pair.client_ctrl.cut_count() - cut_before);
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
                        Ok(ReadOutcome::Eof) => {
                            eof = true;
                            break;
                        }
                        Err(e) if e.is_would_block() => break,
                        other => panic!("read: {other:?}"),
                    }
                }
                if got.len() == resp.len() && eof == close {
                    break;
                }
            }
            assert_eq!((got, eof, pair.client_ctrl.retransmitted()), (resp, close, 0));
        }
    }
}
