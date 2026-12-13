mod common;

use common::{CrossQueue, init_ring_eal, make_cross_net_cfg, pools, teardown_cross};
use ntcp_io::PacketIo;
use ntcp_io_dpdk::{Eal, Port, PortConfig};
use ntcp_native::{
    BlockReason, Error, FastPathExitReason, FastPathRxFallbackReason, Network, ReadOutcome,
    WorkBudget, WriteOptions,
};
use std::{cell::RefCell, rc::Rc};

fn jumbo_port(eal: &'static Eal, name: &str) -> (Port, Rc<RefCell<ntcp_io_dpdk::HostedQueue>>, Rc<RefCell<ntcp_io_dpdk::HostedQueue>>) {
    let mut cfg = PortConfig::new(name);
    (cfg.queues, cfg.rx_desc, cfg.tx_desc, cfg.mtu, cfg.mbuf_data_size, cfg.mbufs_per_queue) = (2, 64, 64, 9000, 9216, 2047);
    let port = Port::start(eal, cfg).unwrap();
    let q0 = Rc::new(RefCell::new(port.take_queue(0).unwrap().attach().unwrap()));
    let q1 = Rc::new(RefCell::new(port.take_queue(1).unwrap().attach().unwrap()));
    (port, q0, q1)
}

#[test]
fn dpdk_jumbo_mtu_9000_bidirectional_and_syn_mss_clamp() {
    let eal = init_ring_eal("ntcp-jumbo", "256");
    dpdk_mtu_9000_bidirectional_fast_path(eal);
    dpdk_mtu_9000_clamps_to_1500_peer_syn_mss(eal);
    assert_eq!(pools(), (0, 0));
}

fn dpdk_mtu_9000_bidirectional_fast_path(eal: &'static Eal) {
    let (port, q0, q1) = jumbo_port(eal, "net_ring_j0");
    for q in [&q0, &q1] {
        let q = q.borrow();
        assert_eq!(q.local_ip_mtu().unwrap(), Some(9000));
        assert!(q.rx_frame_truesize().unwrap() >= 9216 && q.rx_frame_budget().unwrap() > 1000 && q.fast_path_burst_supported());
    }
    let (io_c, c_stats) = CrossQueue::tracked(Rc::clone(&q0), Rc::clone(&q1));
    let (io_s, s_stats) = CrossQueue::tracked(Rc::clone(&q1), Rc::clone(&q0));

    let cfg_c = make_cross_net_cfg("10.88.0.1", 9000, 9, 1, 262_144, 8 << 20);
    let cfg_s = make_cross_net_cfg("10.88.0.2", 9000, 9, 2, 262_144, 8 << 20);
    assert_eq!((cfg_c.tcp.connection.mss, cfg_s.tcp.connection.mss), (8960, 8960));

    let mut client = Network::new(cfg_c, io_c, [21; 32], 0).unwrap();
    let mut server = Network::new(cfg_s, io_s, [22; 32], 0).unwrap();
    assert!(client.fast_path_supported() && server.fast_path_supported());

    let listener = server.listen(9300, 4).unwrap();
    let cid = client.connect("10.88.0.2:9300".parse().unwrap()).unwrap();
    let (budget, mut now) = (WorkBudget::new(64, 64, 64, 64), 0u64);

    let sid = loop {
        now += 1_000;
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
        if let Ok(s) = server.accept(listener) { break s; }
        assert!(now < 2_000_000, "handshake did not complete");
    };
    now += 1_000;
    client.drive(now, budget).unwrap();
    server.drive(now, budget).unwrap();
    assert_eq!((client.transport_info(cid).unwrap().mss, server.transport_info(sid).unwrap().mss), (8948, 8948));

    // Warm up through quick-ACK phase so both sides graduate onto FAST_PATH_OK.
    let mut warmup_buf = [0u8; 64];
    for _ in 0..32 {
        if client.fast_path_stats().active_flows == 1 && server.fast_path_stats().active_flows == 1 { break; }
        client.try_write(cid, b"w", WriteOptions::default()).unwrap();
        now += 1_000;
        client.push(cid, now).unwrap();
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
        let _ = server.try_read_len(sid, &mut warmup_buf);

        server.try_write(sid, b"k", WriteOptions::default()).unwrap();
        now += 1_000;
        server.push(sid, now).unwrap();
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
        let _ = client.try_read_len(cid, &mut warmup_buf);

        now += 50_000;
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
    }
    assert_eq!((client.fast_path_stats().active_flows, server.fast_path_stats().active_flows), (1, 1));

    let (c_fp_before, s_fp_before) = (client.fast_path_stats(), server.fast_path_stats());
    c_stats.borrow_mut().clear();
    s_stats.borrow_mut().clear();

    let c_to_s: Vec<u8> = (0..64 * 1024).map(|i| ((i * 29 + 11) % 251) as u8).collect();
    let s_to_c: Vec<u8> = (0..64 * 1024).map(|i| ((i * 37 + 19) % 251) as u8).collect();
    let (mut sent_c, mut sent_s, mut c_writes, mut s_writes) = (0usize, 0usize, 0u64, 0u64);
    let (mut got_s, mut got_c, mut out) = (Vec::with_capacity(c_to_s.len()), Vec::with_capacity(s_to_c.len()), vec![0u8; 32_768]);
    let (mut c_rx_hits, mut s_rx_hits, mut c_rx_max, mut s_rx_max) = (0usize, 0usize, 0usize, 0usize);

    for _ in 0..2_000 {
        now += 1_000;
        if sent_c < c_to_s.len() && let Ok(r) = client.try_write(cid, &c_to_s[sent_c..], WriteOptions::default()) && r.accepted != 0 {
            sent_c += r.accepted;
            c_writes += 1;
        }
        if sent_s < s_to_c.len() && let Ok(r) = server.try_write(sid, &s_to_c[sent_s..], WriteOptions::default()) && r.accepted != 0 {
            sent_s += r.accepted;
            s_writes += 1;
        }
        client.drive(now, budget).unwrap();
        loop {
            match client.try_read_len(cid, &mut out) {
                Ok(n) if n > 0 => { c_rx_hits += 1; c_rx_max = c_rx_max.max(n); got_c.extend_from_slice(&out[..n]); }
                Ok(_) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                Err(e) => panic!("client read failed: {e:?}"),
            }
        }
        server.drive(now, budget).unwrap();
        loop {
            match server.try_read_len(sid, &mut out) {
                Ok(n) if n > 0 => { s_rx_hits += 1; s_rx_max = s_rx_max.max(n); got_s.extend_from_slice(&out[..n]); }
                Ok(_) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                Err(e) => panic!("server read failed: {e:?}"),
            }
        }
        if got_s.len() == c_to_s.len() && got_c.len() == s_to_c.len() { break; }
    }
    assert_eq!((got_s, got_c), (c_to_s, s_to_c));

    // Verify 8948 B TCP payloads, 9014 B direct DPDK frames, zero exits/fallbacks, zero copies/csum errors.
    for (label, stats, fp, before, writes, rx_hits, rx_max, net) in [
        ("client", c_stats.borrow(), client.fast_path_stats(), c_fp_before, c_writes, c_rx_hits, c_rx_max, &client),
        ("server", s_stats.borrow(), server.fast_path_stats(), s_fp_before, s_writes, s_rx_hits, s_rx_max, &server),
    ] {
        assert_eq!(*stats.tx_tcp_payload_lens.iter().max().unwrap(), 8948, "{label}");
        assert!(stats.tx_tcp_payload_lens.iter().filter(|&&n| n == 8948).count() >= 6, "{label}");
        assert_eq!(stats.rx_non_direct_slots, 0, "{label}");
        assert!(stats.rx_direct_frame_lens.contains(&9014), "{label}");
        assert_eq!(fp.rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge), 0, "{label}");
        assert_eq!(fp.exit_count(FastPathExitReason::RxFallback), 0, "{label}");
        assert_eq!((fp.exits, fp.tx_fallbacks, fp.tx_payload_too_large, fp.tx_egress_not_ready, fp.tx_ring_would_block, fp.tx_slow_queue_busy),
            (before.exits, before.tx_fallbacks, before.tx_payload_too_large, before.tx_egress_not_ready, before.tx_ring_would_block, before.tx_slow_queue_busy), "{label}");
        assert!(fp.graduations >= 1 && writes > 0 && rx_hits > 0 && rx_max >= 8948, "{label}");
        assert_eq!(fp.tx_fast_writes - before.tx_fast_writes, writes, "{label}");
        assert!(fp.tx_fast_wire_packets >= before.tx_fast_wire_packets + 6, "{label}");
        assert_eq!((fp.active_flows, net.stack_counters().rx_frames_copied, net.stack_counters().tcp_checksum_errors), (1, 0, 0), "{label}");
    }

    let _ = (client.close(cid), server.close(sid));
    teardown_cross(client, server, q0, q1, port, "net_ring_j0", now, budget, 9216);
}

fn dpdk_mtu_9000_clamps_to_1500_peer_syn_mss(eal: &'static Eal) {
    let (port, q0, q1) = jumbo_port(eal, "net_ring_j1");
    let (io_local, local_stats) = CrossQueue::tracked(Rc::clone(&q0), Rc::clone(&q1));
    let (io_peer, peer_stats) = CrossQueue::tracked(Rc::clone(&q1), Rc::clone(&q0));

    let cfg_local = make_cross_net_cfg("10.89.0.1", 9000, 9, 1, 262_144, 8 << 20);
    let cfg_peer = make_cross_net_cfg("10.89.0.2", 1500, 9, 2, 262_144, 8 << 20);
    assert_eq!((cfg_local.tcp.connection.mss, cfg_peer.tcp.connection.mss), (8960, 1460));

    let mut local = Network::new(cfg_local, io_local, [31; 32], 0).unwrap();
    let mut peer = Network::new(cfg_peer, io_peer, [32; 32], 0).unwrap();
    let listener = peer.listen(9301, 4).unwrap();
    let cid = local.connect("10.89.0.2:9301".parse().unwrap()).unwrap();
    let budget = WorkBudget::new(64, 64, 64, 64);

    let to_peer: Vec<u8> = (0..24 * 1024).map(|i| ((i * 13 + 7) % 251) as u8).collect();
    let to_local: Vec<u8> = (0..24 * 1024).map(|i| ((i * 17 + 3) % 251) as u8).collect();
    let (mut sent_l, mut sent_p, mut got_p, mut got_l) = (0usize, 0usize, Vec::new(), Vec::new());
    let (mut sid, mut out, mut now) = (None, vec![0u8; 16_384], 0u64);

    for _ in 0..5_000 {
        now += 1_000;
        if sent_l < to_peer.len() && let Ok(r) = local.try_write(cid, &to_peer[sent_l..], WriteOptions::default()) {
            sent_l += r.accepted;
        }
        local.drive(now, budget).unwrap();
        peer.drive(now, budget).unwrap();
        sid = sid.or_else(|| peer.accept(listener).ok());
        if let Some(s) = sid {
            if sent_p < to_local.len() && let Ok(r) = peer.try_write(s, &to_local[sent_p..], WriteOptions::default()) {
                sent_p += r.accepted;
            }
            while let Ok(ReadOutcome::Data { len, .. }) = peer.try_read(s, &mut out) { got_p.extend_from_slice(&out[..len]); }
        }
        while let Ok(ReadOutcome::Data { len, .. }) = local.try_read(cid, &mut out) { got_l.extend_from_slice(&out[..len]); }
        if got_p.len() == to_peer.len() && got_l.len() == to_local.len() { break; }
    }
    assert_eq!((got_p, got_l), (to_peer, to_local));
    assert_eq!((*local_stats.borrow().tx_tcp_payload_lens.iter().max().unwrap(), *peer_stats.borrow().tx_tcp_payload_lens.iter().max().unwrap()), (1448, 1448));
    assert_eq!((local.transport_info(cid).unwrap().mss, local.stack_counters().tcp_checksum_errors, peer.stack_counters().tcp_checksum_errors), (1448, 0, 0));

    let _ = local.close(cid);
    if let Some(s) = sid { let _ = peer.close(s); }
    teardown_cross(local, peer, q0, q1, port, "net_ring_j1", now, budget, 9216);
}
