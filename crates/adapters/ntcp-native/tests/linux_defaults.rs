mod common;

use common::*;
use ntcp_native::*;
use std::net::IpAddr;

fn make_pair(configure: impl Fn(&mut NetworkConfig)) -> Pair {
    let apply = |c: &mut NetworkConfig| {
        c.tcp.max_connections = 4;
        configure(c);
    };
    Pair::build(
        false,
        false,
        apply,
        apply,
        |w| w.with_record_sent(),
        |w| w.with_record_sent(),
    )
}

#[test]
fn defaults_follow_linux_and_stay_configurable() {
    let mut cfg = NetworkConfig::new(IpAddr::from([10, 75, 0, 1]), 1500);
    let c = &cfg.tcp.connection;
    assert!(c.sack && c.rack && c.tlp && c.adaptive_ack && c.timestamps);
    assert!(c.ecn && !c.ecn_initiate && c.prr && !c.prr_pacing);
    assert_eq!(c.initial_window, ntcp::InitialWindow::Iw10);
    assert_eq!(c.congestion_algorithm, ntcp::CongestionAlgorithm::Cubic);
    assert_eq!((c.rto_min_us, c.delayed_ack_us, c.time_wait_us), (200_000, 200_000, 60_000_000));
    assert!(cfg.tcp.reuse_time_wait);
    let sizes = |min, initial, max| ntcp::BufferSizes { min, initial, max };
    let b = cfg.tcp.buffers();
    assert_eq!((b.receive, b.send), (sizes(4096, 65536, 32 << 20), sizes(4096, 65536, 4 << 20)));
    assert_eq!((b.memory.low, b.memory.pressure, b.memory.high), (128 << 20, (256 << 20) * 2 / 3, 256 << 20));

    let base = ntcp::ConnectionConfig::default();
    cfg.tcp.connection = base;
    cfg.tcp.reuse_time_wait = ntcp::EndpointConfig::default().reuse_time_wait;
    assert_eq!(cfg.tcp.buffers().receive, sizes(4096, 65536, 65536));
    assert_eq!(cfg.tcp.buffers().send, sizes(4096, 65536, 65536));
    let wire = || Wire::ip(Queue::default(), Queue::default());
    assert!(Network::new(cfg.clone(), wire(), [1; 32], 0).is_ok());
    let reach = cfg.tcp.timer_wheel_geometry().unwrap().coverage;
    for tw in [1, 1_000, reach] {
        cfg.tcp.connection.time_wait_us = tw;
        assert!(Network::new(cfg.clone(), wire(), [1; 32], 0).is_ok());
    }
    for tw in [0, reach + 1, u64::MAX] {
        cfg.tcp.connection.time_wait_us = tw;
        assert!(Network::new(cfg.clone(), wire(), [1; 32], 0).is_err());
    }
}

#[test]
fn time_wait_lasts_60_s_and_fresh_syn_reopens_tuple() {
    let mut pair = make_pair(|_| {});
    let (id, accepted) = pair.connect();
    pair.client.close(id).unwrap();
    while !matches!(pair.server.try_read(accepted, &mut [0; 8]), Ok(ReadOutcome::Eof)) {
        pair.step();
        assert!(pair.now < SECOND);
    }
    pair.server.close(accepted).unwrap();
    let began = loop {
        pair.step();
        if pair.client.counters().time_wait_connections == 1 {
            break pair.now;
        }
        assert!(pair.now < SECOND);
    };
    let end = began + 60 * SECOND;
    pair.client.drive(end - 1, BUDGET).unwrap();
    assert_eq!(pair.client.counters().time_wait_connections, 1);
    pair.client.drive(end, BUDGET).unwrap();
    assert_eq!(pair.client.counters().time_wait_connections, 0);

    // Server closes first -> server holds TIME-WAIT; stale SYN gets ACK, fresh SYN reopens.
    let mut pair = make_pair(|_| {});
    let id = pair.client.connect_from(pair.server_addr, Some(40_000)).unwrap();
    let accepted = pair.accept();
    let old_syn = pair.client_ctrl.sent_snapshot()[0].clone();
    pair.server.close(accepted).unwrap();
    while !matches!(pair.client.try_read(id, &mut [0; 8]), Ok(ReadOutcome::Eof)) {
        pair.step();
        assert!(pair.now < SECOND);
    }
    pair.client.close(id).unwrap();
    for _ in 0..20 {
        pair.step_draining();
    }
    assert_eq!((pair.server.counters().time_wait_connections, pair.client.counters().time_wait_connections), (1, 0));
    let sent_before = pair.server_ctrl.sent_len();
    pair.to_server.push(old_syn);
    for _ in 0..20 {
        pair.now += MS;
        pair.server.drive(pair.now, BUDGET).unwrap();
    }
    pair.to_client.clear();
    let answers = pair.server_ctrl.sent_snapshot()[sent_before..].to_vec();
    assert_eq!((answers.len(), tcp_flags(&answers[0]), tcp_payload_len(&answers[0])), (1, ACK, 0));
    assert!(!pair.server.acceptable(pair.listener).unwrap());

    let id = pair.client.connect_from(pair.server_addr, Some(40_000)).unwrap();
    let accepted = pair.accept();
    assert_eq!(pair.server.counters().time_wait_connections, 0);
    pair.client.try_write(id, &[9; 10], WriteOptions::default()).unwrap();
    pair.steps(5);
    assert_eq!(read_all(&mut pair.server, accepted), [9; 10]);
}

#[test]
fn syn_options_and_200ms_rto_floor_match_linux_defaults() {
    let mut pair = make_pair(|_| {});
    let (id, accepted) = pair.connect();
    let syn = pair.client_ctrl.sent_snapshot()[0].clone();
    assert!(tcp_option(&syn, 4).is_some() && tcp_option(&syn, 8).is_some());
    assert_eq!((tcp_flags(&syn) & 0xc0, window_scale(&syn), window_field(&syn)), (0, Some(10), 65535));
    pair.client.set_nodelay(id, true).unwrap();
    pair.steps(20);
    pair.client_ctrl.set_drop_next_data(true);
    let lost_at = pair.now;
    pair.client.try_write(id, &[7; 100], WriteOptions::default()).unwrap();
    let arrived = loop {
        pair.step();
        let got = read_all(&mut pair.server, accepted);
        if !got.is_empty() {
            assert_eq!(got, [7; 100]);
            break pair.now;
        }
        assert!(pair.now - lost_at < 2 * SECOND);
    };
    assert!((200 * MS..400 * MS).contains(&(arrived - lost_at)));
}

#[test]
fn an_exchange_leaves_the_send_storage_near_idle() {
    const N: usize = 64;
    let mut pair = make_pair(|c| c.tcp.max_connections = N);
    pair.server.close_listener(pair.listener).unwrap();
    pair.server.drive(1, BUDGET).unwrap();
    let listener = pair.server.listen(PORT, N).unwrap();
    let clients: Vec<_> = (0..N).map(|_| pair.client.connect(pair.server_addr).unwrap()).collect();
    let mut accepted = Vec::new();
    while accepted.len() < N {
        pair.step();
        while let Ok(id) = pair.server.accept(listener) {
            accepted.push(id);
        }
        assert!(pair.now < SECOND);
    }
    pair.steps(50);
    let idle = (pair.client.counters().buffer_bytes, pair.server.counters().buffer_bytes);
    let exchange = |pair: &mut Pair, response: usize| {
        for &id in &clients {
            assert_eq!(pair.client.try_write(id, &[1; 300], WriteOptions::default()).unwrap().accepted, 300);
        }
        let (mut reqs, mut resps) = (vec![300; N], vec![response; N]);
        while resps.iter().any(|&left| left != 0) {
            pair.step();
            for (i, &id) in accepted.iter().enumerate() {
                let got = read_all(&mut pair.server, id).len();
                if got > 0 {
                    reqs[i] -= got;
                    if reqs[i] == 0 {
                        assert_eq!(pair.server.try_write(id, &vec![2; response], WriteOptions::default()).unwrap().accepted, response);
                    }
                }
            }
            for (i, &id) in clients.iter().enumerate() {
                resps[i] -= read_all(&mut pair.client, id).len();
            }
            assert!(pair.now < 10 * SECOND);
        }
        pair.steps(50);
    };
    exchange(&mut pair, 600);
    let small = (pair.client.counters().buffer_bytes, pair.server.counters().buffer_bytes);
    assert!(small.0 > idle.0 && small.0 - idle.0 <= N * 8192);
    assert!(small.1 > idle.1 && small.1 - idle.1 <= N * 8192);
    exchange(&mut pair, 60_000);
    assert!(pair.server.counters().buffer_bytes <= small.1);
    exchange(&mut pair, 600);
    assert_eq!(pair.server.counters().buffer_bytes, small.1);
}

#[test]
fn mtu_9000_derives_send_mss_and_clamps_to_peer_syn_mss() {
    let run = |c_mtu: u32, s_mtu: u32, strip_server_mss: bool| {
        let cfg = |mtu: u32| {
            move |c: &mut NetworkConfig| {
                *c = NetworkConfig::new(c.local_address, mtu);
                c.tcp.max_connections = 4;
                c.tcp.connection.nagle = false;
                c.tcp.connection.send_capacity = 262_144;
                c.tcp.connection.receive_capacity = 262_144;
            }
        };
        let mut pair = Pair::build(
            false,
            false,
            cfg(c_mtu),
            cfg(s_mtu),
            |w| w.with_max_packet_len(c_mtu as usize).with_record_sent(),
            |w| w.with_max_packet_len(s_mtu as usize).with_strip_syn_mss(strip_server_mss).with_record_sent(),
        );
        let (cid, sid) = pair.connect();
        let data = pattern(40_000);
        let (mut sc, mut ss, mut gc, mut gs) = (0, 0, Vec::new(), Vec::new());
        for _ in 0..5_000 {
            if sc < data.len() {
                sc += write_all(&mut pair.client, cid, &data[sc..]);
            }
            if ss < data.len() {
                ss += write_all(&mut pair.server, sid, &data[ss..]);
            }
            pair.step();
            gs.extend(read_all(&mut pair.server, sid));
            gc.extend(read_all(&mut pair.client, cid));
            if gs.len() == data.len() && gc.len() == data.len() {
                break;
            }
        }
        assert_eq!((gs, gc), (data.clone(), data));
        let max_len = |ctrl: &WireControl| {
            ctrl.sent_snapshot()
                .iter()
                .map(|p| tcp_payload_len(p))
                .filter(|&n| n > 0)
                .max()
                .unwrap()
        };
        (max_len(&pair.client_ctrl), max_len(&pair.server_ctrl))
    };
    assert_eq!(run(9000, 9000, false), (8948, 8948));
    assert_eq!(run(9000, 1500, false), (1448, 1448));
    assert_eq!(run(9000, 9000, true).0, 524);
}
