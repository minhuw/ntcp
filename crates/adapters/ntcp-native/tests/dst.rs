mod common;

#[path = "../../../stacks/ntcp/src/allocation_tests.rs"]
mod allocation_tests;
#[path = "dst/scheduler.rs"]
mod scheduler;
#[path = "dst/scripted_peer.rs"]
mod scripted_peer;
#[path = "dst/sim_io.rs"]
mod sim_io;
#[path = "dst/sim_link.rs"]
mod sim_link;
#[path = "dst/wire_oracle.rs"]
mod wire_oracle;

use common::{MAC_A, MAC_B, MS, PORT, SECOND, pattern, tso_dpdk};
use ntcp::{
    CallerTimebase, CongestionAlgorithm, Endpoint, EndpointConfig, InitialWindow,
    TimestampGranularity,
};
use ntcp_io::{PacketLayer, RxFrame};
use ntcp_native::{
    CloseReason, ConnId, Error, EthernetNextHop, Event, Link, ListenerId, Network, NetworkConfig,
    ReadFramesOutcome, ReadOutcome, State, WriteOptions,
};
use scheduler::{Rng, Scheduler, profile_enabled, resolve_seeds};
use scripted_peer::{EndpointTarget, NativeTarget, PeerSegment, PeerTcpOptions, ScriptedPeer};
use sim_io::{SimIo, SimIoConfig};
use sim_link::{LinkConfig, Side, SimCluster, StepHook};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use wire_oracle::{ACK, FIN, RST, SYN, StreamOracle, WireChecker, validate_sack_and_dsack};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);

fn eth_cfg(local: Ipv4Addr, local_mac: [u8; 6], peer_mac: [u8; 6], mtu: u32) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::V4(local), mtu, 256 << 20);
    cfg.tcp.max_connections = 16;
    cfg.tcp.max_listeners = 4;
    cfg.tcp.autocorking = false;
    cfg.tcp.connection.send_capacity = 65_536;
    cfg.tcp.connection.send_capacity_min = 4_096;
    cfg.tcp.connection.send_capacity_max = 262_144;
    cfg.tcp.connection.receive_capacity = 65_536;
    cfg.tcp.connection.receive_capacity_min = 4_096;
    cfg.tcp.connection.receive_capacity_max = 262_144;
    cfg.link = Link::Ethernet {
        local_mac,
        next_hop: EthernetNextHop::Fixed(peer_mac),
    };
    cfg
}

fn establish_pair(cluster: &mut SimCluster, listener: ListenerId, port: u16) -> (ConnId, ConnId) {
    let server_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), port);
    let client_id = cluster.client.net.connect(server_addr).unwrap();
    cluster.sync_after_app(Side::Client);

    let mut server_id: Option<ConnId> = None;
    let mut client_connected = false;
    let max_t = cluster.now() + 5 * SECOND;
    cluster.run_until(max_t, 50_000, |c, hook| match hook {
        StepHook::Events(side, events) => {
            for &ev in events {
                match (side, ev) {
                    (Side::Server, Event::Acceptable(l)) if l == listener => {
                        if let Ok(id) = c.server.net.accept(listener) {
                            server_id = Some(id);
                            c.sync_after_app(Side::Server);
                        }
                    }
                    (Side::Client, Event::Connected(id)) if id == client_id => {
                        client_connected = true;
                    }
                    _ => {}
                }
            }
            false
        }
        StepHook::Custom(_) => false,
        StepHook::CheckGoal => {
            server_id.is_some()
                && client_connected
                && c.client.net.connection_info(client_id).unwrap().state == State::Established
                && c.server
                    .net
                    .connection_info(server_id.unwrap())
                    .unwrap()
                    .state
                    == State::Established
        }
    });
    (client_id, server_id.expect("accepted server conn"))
}

fn drain_conn_reads(
    cluster: &mut SimCluster,
    side: Side,
    id: ConnId,
    oracle: &mut StreamOracle,
    max_chunk: usize,
) -> usize {
    let mut total = 0usize;
    let mut buf = vec![0u8; max_chunk];
    loop {
        match cluster.net_mut(side).try_read(id, &mut buf) {
            Ok(ReadOutcome::Data { len, .. }) => {
                if let Err(e) = oracle.on_delivered(&buf[..len]) {
                    cluster.diag.panic_with(e);
                }
                total += len;
            }
            Ok(ReadOutcome::Eof) => {
                oracle.on_eof();
                break;
            }
            Ok(ReadOutcome::EmptyBuffer) => break,
            Err(Error::WouldBlock(_)) => break,
            Err(Error::ConnectionClosed(reason)) => {
                oracle.on_closed(reason);
                break;
            }
            Err(e) => cluster
                .diag
                .panic_with(format!("try_read({}) unexpected error: {e:?}", side.name())),
        }
    }
    if total > 0 {
        cluster.sync_after_app(side);
    }
    total
}

#[allow(clippy::too_many_arguments)]
fn pump_writes(
    cluster: &mut SimCluster,
    side: Side,
    id: ConnId,
    payload: &[u8],
    offset: &mut usize,
    oracle: &mut StreamOracle,
    chunk_limit: usize,
    would_blocks: &mut u64,
    short_writes: &mut u64,
) -> usize {
    let mut accepted_total = 0usize;
    while *offset < payload.len() {
        let end = (*offset + chunk_limit).min(payload.len());
        let slice = &payload[*offset..end];
        match cluster
            .net_mut(side)
            .try_write(id, slice, WriteOptions::default())
        {
            Ok(r) => {
                if r.accepted == 0 {
                    break;
                }
                if r.accepted < slice.len() {
                    *short_writes += 1;
                }
                oracle.on_accepted(&slice[..r.accepted]);
                *offset += r.accepted;
                accepted_total += r.accepted;
            }
            Err(Error::WouldBlock(_)) => {
                *would_blocks += 1;
                break;
            }
            Err(e) => cluster
                .diag
                .panic_with(format!("try_write({}) unexpected error: {e:?}", side.name())),
        }
    }
    if accepted_total > 0 {
        cluster.sync_after_app(side);
    }
    accepted_total
}

// ============================================================================
// 0. Oracle & Scheduler Exactness Self-Tests
// ============================================================================

#[test]
fn dst_oracle_and_scheduler_exactness() {
    // 1. Scheduler deterministic total order on same-instant events (`(time, insertion_order)`).
    let mut s1 = Scheduler::new(0);
    let mut s2 = Scheduler::new(0);
    for (s, seed) in [(&mut s1, 0x1234_5678u64), (&mut s2, 0x1234_5678u64)] {
        let mut rng = Rng::new(seed);
        s.schedule(100, "rto");
        s.schedule(100, "ack");
        s.schedule_same_instant_with_rng(200, "a", "b", &mut rng);
        s.schedule(50, "early");
    }
    let mut out1 = Vec::new();
    let mut out2 = Vec::new();
    while let Some((t, o, e)) = s1.pop() {
        out1.push((t, o, e));
    }
    while let Some((t, o, e)) = s2.pop() {
        out2.push((t, o, e));
    }
    assert_eq!(out1, out2);
    assert_eq!(out1[0].2, "early");
    assert_eq!(out1[1].2, "rto");
    assert_eq!(out1[2].2, "ack");

    // 2. RFC 2018 §4 priority-ordered SACK (NOT required to be seq-sorted!) + 32-bit wrap.
    assert!(!validate_sack_and_dsack(500, &[(3000, 4000), (1000, 2000)]).unwrap());
    // Wrap-around across u32::MAX: cum_ack = u32::MAX - 500, blocks above wrap in priority order.
    let cum = u32::MAX - 500;
    let b1 = (cum.wrapping_add(3000), cum.wrapping_add(4000));
    let b2 = (cum.wrapping_add(1000), cum.wrapping_add(2000));
    assert!(!validate_sack_and_dsack(cum, &[b1, b2]).unwrap());

    // 3. RFC 2883 D-SACK: below cum-ACK OR contained in block 1 above cum-ACK.
    assert!(validate_sack_and_dsack(2000, &[(1000, 1500), (3000, 4000)]).unwrap());
    assert!(validate_sack_and_dsack(1000, &[(2500, 3000), (2000, 3500)]).unwrap());
    // Reject illegal overlapping, adjacent, or at-cum-ACK ordinary SACK blocks.
    assert!(validate_sack_and_dsack(500, &[(1000, 2000), (2000, 3000)]).is_err());
    assert!(validate_sack_and_dsack(500, &[(1000, 2500), (2000, 3000)]).is_err());
    assert!(validate_sack_and_dsack(1000, &[(1000, 2000)]).is_err());

    // 4. WireChecker: distinguishes new data vs in-flight/retransmit after rwnd shrink, 1B ZWP,
    //    and authorized upward PMTUD probes.
    let mut wc = WireChecker::new(PacketLayer::Ip, 1500);
    let syn = scripted_peer::encode_ipv4_tcp(
        CLIENT_IP,
        SERVER_IP,
        40000,
        PORT,
        &PeerSegment::new(1000, 0, SYN, 4096).with_options(PeerTcpOptions {
            mss: Some(1460),
            wscale: Some(0),
            sack_permitted: true,
            ..Default::default()
        }),
    );
    wc.on_transmit(&syn).unwrap();
    wc.on_delivered(&syn);
    let synack = scripted_peer::encode_ipv4_tcp(
        SERVER_IP,
        CLIENT_IP,
        PORT,
        40000,
        &PeerSegment::new(5000, 1001, SYN | ACK, 2000).with_options(PeerTcpOptions {
            mss: Some(1460),
            wscale: Some(0),
            sack_permitted: true,
            ..Default::default()
        }),
    );
    wc.on_transmit(&synack).unwrap();
    wc.on_delivered(&synack);

    // Send 2000 bytes in two segments within advertised rwnd=2000.
    let d1 = scripted_peer::encode_ipv4_tcp(
        CLIENT_IP,
        SERVER_IP,
        40000,
        PORT,
        &PeerSegment::new(1001, 5001, ACK, 4096).with_payload(vec![1; 1000]),
    );
    let d2 = scripted_peer::encode_ipv4_tcp(
        CLIENT_IP,
        SERVER_IP,
        40000,
        PORT,
        &PeerSegment::new(2001, 5001, ACK, 4096).with_payload(vec![2; 1000]),
    );
    wc.on_transmit(&d1).unwrap();
    wc.on_transmit(&d2).unwrap();

    // Peer shrinks window to 0 at ack=1001: retransmitting d2 (already in-flight) MUST pass,
    // while sending NEW data past max_snd_nxt=3001 MUST fail!
    let shrink_ack = scripted_peer::encode_ipv4_tcp(
        SERVER_IP,
        CLIENT_IP,
        PORT,
        40000,
        &PeerSegment::new(5001, 1001, ACK, 0),
    );
    wc.on_delivered(&shrink_ack);
    wc.on_transmit(&d2).unwrap(); // retransmit after shrink -> legal!

    let illegal_new = scripted_peer::encode_ipv4_tcp(
        CLIENT_IP,
        SERVER_IP,
        40000,
        PORT,
        &PeerSegment::new(3001, 5001, ACK, 4096).with_payload(vec![3; 10]),
    );
    assert!(wc.on_transmit(&illegal_new).is_err());

    // After peer ACKs up to 3001 with win=0, 1-byte ZWP at 3001 MUST pass!
    let zero_ack = scripted_peer::encode_ipv4_tcp(
        SERVER_IP,
        CLIENT_IP,
        PORT,
        40000,
        &PeerSegment::new(5001, 3001, ACK, 0),
    );
    wc.on_delivered(&zero_ack);
    let zwp = scripted_peer::encode_ipv4_tcp(
        CLIENT_IP,
        SERVER_IP,
        40000,
        PORT,
        &PeerSegment::new(3001, 5001, ACK, 4096).with_payload(vec![4; 1]),
    );
    wc.on_transmit(&zwp).unwrap();
    assert_eq!(wc.stats.zwp_probes, 1);

    // Authorized upward PMTUD probe check: without ceiling, ip_len > pmtu fails; with ceiling, passes.
    let mut wc_pmtu = WireChecker::new(PacketLayer::Ip, 1200);
    let big = scripted_peer::encode_ipv4_tcp(
        CLIENT_IP,
        SERVER_IP,
        40001,
        PORT,
        &PeerSegment::new(100, 200, ACK, 4096).with_payload(vec![9; 1300]),
    );
    assert!(wc_pmtu.on_transmit(&big).is_err());
    wc_pmtu.set_authorized_pmtud_ceiling(Some(1500));
    wc_pmtu.on_transmit(&big).unwrap();
    assert_eq!(wc_pmtu.stats.pmtud_probes, 1);

    // 5. LivenessOracle deadlock detection + diagnostic output self-check (no false negatives!).
    let deadlock_res = std::panic::catch_unwind(|| {
        let c_cfg = eth_cfg(CLIENT_IP, MAC_A, MAC_B, 1500);
        let s_cfg = eth_cfg(SERVER_IP, MAC_B, MAC_A, 1500);
        let mut cl = SimCluster::new(
            "deadlock_self_check",
            0xdead_beef,
            c_cfg,
            s_cfg,
            SimIoConfig::ethernet_burst(1500),
            SimIoConfig::ethernet_burst(1500),
            LinkConfig::default(),
        );
        // Zero events scheduled, zero armed timers, unmet goal -> MUST declare DEADLOCK!
        cl.run_until(SECOND, 1_000, |_, hook| !matches!(hook, StepHook::CheckGoal));
    });
    let err_msg = deadlock_res
        .expect_err("LivenessOracle must panic on deadlock")
        .downcast::<String>()
        .map(|s| *s)
        .unwrap_or_default();
    assert!(
        err_msg.contains("DEADLOCK")
            && err_msg.contains("deadlock_self_check")
            && err_msg.contains("0x00000000deadbeef"),
        "unexpected deadlock diagnostic: {err_msg}"
    );
}

// ============================================================================
// 1. SimLink Core Profile 1: clean_bulk_and_rpc
// ============================================================================

#[test]
fn simlink_clean_bulk_and_rpc() {
    const PROFILE: &str = "clean_bulk_and_rpc";
    if !profile_enabled(PROFILE) {
        return;
    }
    let seeds = resolve_seeds(&[0x1001, 0x1002, 0x1003, 0x1004]);
    for seed in seeds {
        let mut c_cfg = eth_cfg(CLIENT_IP, MAC_A, MAC_B, 1500);
        let mut s_cfg = eth_cfg(SERVER_IP, MAC_B, MAC_A, 1500);
        // Bounded clean link: immediate ACK, 2ms RTT, no backpressure, TSO enabled on even seeds.
        for cfg in [&mut c_cfg, &mut s_cfg] {
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.rto_min_us = 200_000;
        }
        let use_tso = (seed & 1) == 0;
        let c_io_cfg = if use_tso {
            SimIoConfig::ethernet_tso(1500, tso_dpdk())
        } else {
            SimIoConfig::ethernet_burst(1500)
        };
        let s_io_cfg = SimIoConfig::ethernet_burst(1500);
        let link = LinkConfig {
            one_way_delay_us: 1_000,
            ..Default::default()
        };

        let mut cluster = SimCluster::new(PROFILE, seed, c_cfg, s_cfg, c_io_cfg, s_io_cfg, link);
        let listener = cluster.server.net.listen(PORT, 8).unwrap();
        let (c_id, s_id) = establish_pair(&mut cluster, listener, PORT);
        cluster.client.net.set_nodelay(c_id, true).unwrap();
        cluster.server.net.set_nodelay(s_id, true).unwrap();

        let mut c2s_oracle = StreamOracle::default();
        let mut s2c_oracle = StreamOracle::default();

        // Phase A: Ping-pong RPCs via `write_turn` to trigger organic fast-path graduation + TX!
        let rpc_rounds = 12usize;
        let mut completed_rpcs = 0usize;
        let mut rpc_expected_reply_end = 0usize;
        let send_next_rpc = |cl: &mut SimCluster,
                             c2s: &mut StreamOracle,
                             round: usize|
         -> usize {
            let mut req = vec![0u8; 96];
            cl.rng.fill_bytes(&mut req);
            req[0] = round as u8;
            let now = cl.now();
            let (n, _) = cl
                .client
                .net
                .write_turn(c_id, &req, true, || now)
                .unwrap();
            cl.diag
                .check(n == req.len(), "RPC write_turn accepted full request");
            c2s.on_accepted(&req);
            cl.sync_after_app(Side::Client);
            req.len()
        };

        rpc_expected_reply_end += send_next_rpc(&mut cluster, &mut c2s_oracle, 0);
        let mut rpc_in_flight = true;

        let max_t = cluster.now() + 5 * SECOND;
        cluster.run_until(max_t, 100_000, |cl, hook| match hook {
            StepHook::Events(side, events) => {
                for &ev in events {
                    match (side, ev) {
                        (Side::Server, Event::Readable(id)) if id == s_id => {
                            let before = c2s_oracle.delivered.len();
                            let got =
                                drain_conn_reads(cl, Side::Server, s_id, &mut c2s_oracle, 4096);
                            if got > 0 {
                                let reply = c2s_oracle.delivered[before..before + got].to_vec();
                                let now = cl.now();
                                let (n, _) = cl
                                    .server
                                    .net
                                    .write_turn(s_id, &reply, true, || now)
                                    .unwrap();
                                cl.diag
                                    .check(n == reply.len(), "RPC server echo write_turn full");
                                s2c_oracle.on_accepted(&reply);
                                cl.sync_after_app(Side::Server);
                            }
                        }
                        (Side::Client, Event::Readable(id)) if id == c_id => {
                            let _ =
                                drain_conn_reads(cl, Side::Client, c_id, &mut s2c_oracle, 4096);
                            if rpc_in_flight
                                && s2c_oracle.delivered.len() >= rpc_expected_reply_end
                            {
                                completed_rpcs += 1;
                                rpc_in_flight = false;
                                if completed_rpcs < rpc_rounds {
                                    rpc_expected_reply_end +=
                                        send_next_rpc(cl, &mut c2s_oracle, completed_rpcs);
                                    rpc_in_flight = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                false
            }
            StepHook::Custom(_) => false,
            StepHook::CheckGoal => completed_rpcs >= rpc_rounds,
        });

        // Mandatory target-state witness: fast-path graduation + fast-path TX fired!
        let c_fp = cluster.client.net.fast_path_stats();
        let s_fp = cluster.server.net.fast_path_stats();
        let c_state = cluster.client.net.connection_fast_path_state(c_id).unwrap();
        let s_state = cluster.server.net.connection_fast_path_state(s_id).unwrap();
        cluster.diag.check(
            c_fp.graduations >= 1
                && s_fp.graduations >= 1
                && c_state.graduations >= 1
                && s_state.graduations >= 1,
            format!("fast-path graduation witness missed: c_fp={c_fp:?} s_fp={s_fp:?}"),
        );
        cluster.diag.check(
            c_fp.tx_fast_wire_packets >= 1 && s_fp.tx_fast_wire_packets >= 1,
            format!("fast-path TX wire packet witness missed: c_fp={c_fp:?} s_fp={s_fp:?}"),
        );

        // Phase B: Bulk transfer (48 KiB) + graceful close + drain!
        let mut bulk = vec![0u8; 48 * 1024];
        cluster.rng.fill_bytes(&mut bulk);
        let bulk_target = c2s_oracle.accepted.len() + bulk.len();
        let mut bulk_off = 0usize;
        let (mut wb, mut sw) = (0u64, 0u64);
        pump_writes(
            &mut cluster,
            Side::Client,
            c_id,
            &bulk,
            &mut bulk_off,
            &mut c2s_oracle,
            8192,
            &mut wb,
            &mut sw,
        );
        let mut client_closed = false;
        let mut server_closed = false;
        if bulk_off == bulk.len() {
            cluster.client.net.shutdown_write(c_id).unwrap();
            cluster.sync_after_app(Side::Client);
            client_closed = true;
        }

        let max_t = cluster.now() + 10 * SECOND;
        cluster.run_until(max_t, 200_000, |cl, hook| match hook {
            StepHook::Events(side, events) => {
                for &ev in events {
                    match (side, ev) {
                        (Side::Client, Event::Writable(id)) if id == c_id => {
                            pump_writes(
                                cl,
                                Side::Client,
                                c_id,
                                &bulk,
                                &mut bulk_off,
                                &mut c2s_oracle,
                                8192,
                                &mut wb,
                                &mut sw,
                            );
                            if !client_closed && bulk_off == bulk.len() {
                                cl.client.net.shutdown_write(c_id).unwrap();
                                cl.sync_after_app(Side::Client);
                                client_closed = true;
                            }
                        }
                        (Side::Server, Event::Readable(id)) if id == s_id => {
                            let _ =
                                drain_conn_reads(cl, Side::Server, s_id, &mut c2s_oracle, 16384);
                            if c2s_oracle.saw_eof && !server_closed {
                                cl.server.net.shutdown_write(s_id).unwrap();
                                cl.sync_after_app(Side::Server);
                                server_closed = true;
                            }
                        }
                        (Side::Client, Event::Readable(id)) if id == c_id => {
                            let _ =
                                drain_conn_reads(cl, Side::Client, c_id, &mut s2c_oracle, 16384);
                        }
                        _ => {}
                    }
                }
                false
            }
            StepHook::Custom(_) => false,
            StepHook::CheckGoal => {
                c2s_oracle.delivered.len() == bulk_target
                    && c2s_oracle.saw_eof
                    && s2c_oracle.saw_eof
                    && cl.link_stats.frames_in_flight == 0
                    && cl.client.net.transport_info(c_id).unwrap().unacked == 0
                    && cl.server.net.transport_info(s_id).unwrap().unacked == 0
            }
        });

        // Clean link invariant: ZERO retransmissions on bounded clean link!
        let c_cnt = cluster.client.net.stack_counters();
        let s_cnt = cluster.server.net.stack_counters();
        cluster.diag.check(
            c_cnt.retransmitted_segments == 0 && s_cnt.retransmitted_segments == 0,
            format!(
                "clean link had unexpected retransmissions: client={} server={}",
                c_cnt.retransmitted_segments, s_cnt.retransmitted_segments
            ),
        );
        if use_tso {
            cluster.diag.check(
                cluster.client.io.tso_aggregates() >= 1,
                "TSO seed expected at least one post-segmentation TSO aggregate",
            );
        }

        if let Err(e) = c2s_oracle.assert_graceful_complete() {
            cluster.diag.panic_with(e);
        }
        if let Err(e) = s2c_oracle.assert_graceful_complete() {
            cluster.diag.panic_with(e);
        }
        cluster.client.net.close(c_id).unwrap();
        cluster.server.net.close(s_id).unwrap();
        cluster.sync_after_app(Side::Client);
        cluster.sync_after_app(Side::Server);
        cluster.check_post_drain_resources();
    }
}

// ============================================================================
// 2. SimLink Core Profile 2: loss_reorder_dup_tlp_rack
// ============================================================================

#[test]
fn simlink_loss_reorder_dup_tlp_rack() {
    const PROFILE: &str = "loss_reorder_dup_tlp_rack";
    if !profile_enabled(PROFILE) {
        return;
    }
    let seeds = resolve_seeds(&[0x2001, 0x2002, 0x2003, 0x2004]);
    for seed in seeds {
        let use_timestamps = (seed & 1) == 1;
        let mss_payload = if use_timestamps { 1448usize } else { 1460usize };
        let mut c_cfg = eth_cfg(CLIENT_IP, MAC_A, MAC_B, 1500);
        let mut s_cfg = eth_cfg(SERVER_IP, MAC_B, MAC_A, 1500);
        for cfg in [&mut c_cfg, &mut s_cfg] {
            cfg.tcp.connection.sack = true;
            cfg.tcp.connection.rack = true;
            cfg.tcp.connection.tlp = true;
            cfg.tcp.connection.prr = true;
            cfg.tcp.connection.prr_pacing = false;
            cfg.tcp.connection.timestamps = use_timestamps;
            cfg.tcp.connection.rto_min_us = 200_000;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
        }
        let link = LinkConfig {
            one_way_delay_us: 1_000, // 2 ms RTT (well below the 200 ms RTO margin)
            ..Default::default()
        };
        let mut cluster = SimCluster::new(
            PROFILE,
            seed,
            c_cfg,
            s_cfg,
            SimIoConfig::ethernet_burst(1500),
            SimIoConfig::ethernet_burst(1500),
            link,
        );
        let listener = cluster.server.net.listen(PORT, 8).unwrap();
        let (c_id, s_id) = establish_pair(&mut cluster, listener, PORT);
        cluster.client.net.set_nodelay(c_id, true).unwrap();
        cluster.server.net.set_nodelay(s_id, true).unwrap();

        let mut c2s_oracle = StreamOracle::default();

        // Warm RTT sample with one clean full-MSS exchange so SRTT = ~2ms.
        let warm = pattern(mss_payload);
        let mut off = 0usize;
        let (mut wb, mut sw) = (0u64, 0u64);
        pump_writes(
            &mut cluster,
            Side::Client,
            c_id,
            &warm,
            &mut off,
            &mut c2s_oracle,
            mss_payload,
            &mut wb,
            &mut sw,
        );
        let max_t = cluster.now() + 2 * SECOND;
        cluster.run_until(max_t, 50_000, |cl, hook| match hook {
            StepHook::Events(side, events) => {
                if side == Side::Server && events.contains(&Event::Readable(s_id)) {
                    let _ = drain_conn_reads(cl, Side::Server, s_id, &mut c2s_oracle, 4096);
                }
                false
            }
            StepHook::Custom(_) => false,
            StepHook::CheckGoal => {
                c2s_oracle.delivered.len() == warm.len()
                    && cl.client.net.transport_info(c_id).unwrap().unacked == 0
                    && cl.client.net.transport_info(c_id).unwrap().rtt_us.is_some()
            }
        });

        // Phase 1: Targeted tail/burst loss -> verify TLP/RACK recovery well below the 200 ms RTO margin (0 timeouts)!
        //  - Even seeds (`timestamps = false`): drop the LAST 2 of 4 segments -> FlightSize >= 2
        //    so RFC 8985 §7.2 TLP PTO = 2*SRTT + margin (~6ms) + RACK repairs penultimate seg in ~10ms!
        //  - Odd seeds (`timestamps = true`): drop segs #2 & #3 of 5 -> segs #4 & #5 SACK -> RACK
        //    repairs both lost segments in ~6ms without RTO!
        let (burst_segs, drop_indices) = if !use_timestamps {
            let b = cluster.client.data_segs_emitted;
            (4usize, vec![b + 3, b + 4])
        } else {
            let b = cluster.client.data_segs_emitted;
            (5usize, vec![b + 2, b + 3])
        };
        cluster.link.drop_direction = Some(Side::Client);
        cluster.link.drop_data_segment_indices = drop_indices;
        let t_tail_start = cluster.now();
        let tail_burst = pattern(burst_segs * mss_payload);
        let tail_target = c2s_oracle.accepted.len() + tail_burst.len();
        let mut tail_off = 0usize;
        pump_writes(
            &mut cluster,
            Side::Client,
            c_id,
            &tail_burst,
            &mut tail_off,
            &mut c2s_oracle,
            tail_burst.len(),
            &mut wb,
            &mut sw,
        );
        let max_t = cluster.now() + 2 * SECOND;
        cluster.run_until(max_t, 50_000, |cl, hook| match hook {
            StepHook::Events(side, events) => {
                if side == Side::Server && events.contains(&Event::Readable(s_id)) {
                    let _ = drain_conn_reads(cl, Side::Server, s_id, &mut c2s_oracle, 8192);
                }
                false
            }
            StepHook::Custom(_) => false,
            StepHook::CheckGoal => {
                c2s_oracle.delivered.len() == tail_target
                    && cl.client.net.transport_info(c_id).unwrap().unacked == 0
            }
        });
        let tail_recovery_us = cluster.now() - t_tail_start;
        let cnt_after_tail = cluster.client.net.stack_counters();
        cluster.diag.check(
            cluster.link_stats.tail_drops_injected >= 2,
            "target drop witness missed",
        );
        if !use_timestamps {
            cluster.diag.check(
                cnt_after_tail.loss_probes >= 1 && cnt_after_tail.timeouts == 0,
                format!(
                    "multi-seg tail drop must recover via TLP without RTO: loss_probes={} timeouts={} elapsed={}us",
                    cnt_after_tail.loss_probes, cnt_after_tail.timeouts, tail_recovery_us
                ),
            );
        } else {
            cluster.diag.check(
                cnt_after_tail.sack_recoveries >= 1 && cnt_after_tail.timeouts == 0,
                format!(
                    "timestamped drop must recover via RACK/SACK without RTO: sack_rec={} timeouts={} elapsed={}us",
                    cnt_after_tail.sack_recoveries, cnt_after_tail.timeouts, tail_recovery_us
                ),
            );
        }
        cluster.diag.check(
            tail_recovery_us < 50_000,
            format!("TLP/RACK recovery took {tail_recovery_us}us, expected well below the 200 ms RTO margin"),
        );

        // Phase 2: Randomized loss + reorder + duplicate + SACK + D-SACK + RACK bulk stress.
        let base_data = cluster.client.data_segs_emitted;
        cluster.link.drop_direction = Some(Side::Client);
        cluster.link.drop_prob = (1, 10);
        cluster.link.max_random_drops = cluster.link_stats.drops_injected + 8;
        cluster.link.jitter_us = 400;
        cluster.link.reorder_prob = (1, 6);
        cluster.link.reorder_extra_us = 3_000;
        cluster.link.dup_prob = (1, 6);
        cluster.link.dup_delay_us = 600;
        // Guarantee at least one drop (for SACK), one reorder, and one dup (for D-SACK) on every seed!
        cluster.link.drop_data_segment_indices = vec![base_data + 3];
        cluster.link.force_reorder_on_data_idx = Some(base_data + 6);
        cluster.link.force_dup_on_data_idx = Some(base_data + 9);

        let mut bulk = vec![0u8; 64 * 1024];
        cluster.rng.fill_bytes(&mut bulk);
        let final_target = c2s_oracle.accepted.len() + bulk.len();
        let mut bulk_off = 0usize;
        pump_writes(
            &mut cluster,
            Side::Client,
            c_id,
            &bulk,
            &mut bulk_off,
            &mut c2s_oracle,
            8192,
            &mut wb,
            &mut sw,
        );
        let mut client_fin_sent = false;
        if bulk_off == bulk.len() {
            cluster.client.net.shutdown_write(c_id).unwrap();
            cluster.sync_after_app(Side::Client);
            client_fin_sent = true;
        }

        // Schedule link heal for drain phase after active fault window.
        let heal_tag = 1u32;
        let heal_at = cluster.now() + 2 * SECOND;
        cluster.schedule_custom(heal_at, heal_tag);

        let max_t = cluster.now() + 30 * SECOND;
        cluster.run_until(max_t, 250_000, |cl, hook| match hook {
            StepHook::Events(side, events) => {
                for &ev in events {
                    match (side, ev) {
                        (Side::Client, Event::Writable(id)) if id == c_id => {
                            pump_writes(
                                cl,
                                Side::Client,
                                c_id,
                                &bulk,
                                &mut bulk_off,
                                &mut c2s_oracle,
                                8192,
                                &mut wb,
                                &mut sw,
                            );
                            if !client_fin_sent && bulk_off == bulk.len() {
                                cl.client.net.shutdown_write(c_id).unwrap();
                                cl.sync_after_app(Side::Client);
                                client_fin_sent = true;
                            }
                        }
                        (Side::Server, Event::Readable(id)) if id == s_id => {
                            let _ =
                                drain_conn_reads(cl, Side::Server, s_id, &mut c2s_oracle, 16384);
                        }
                        _ => {}
                    }
                }
                false
            }
            StepHook::Custom(tag) => {
                if tag == heal_tag {
                    cl.heal_for_drain();
                }
                false
            }
            StepHook::CheckGoal => {
                c2s_oracle.delivered.len() == final_target
                    && c2s_oracle.saw_eof
                    && cl.link_stats.frames_in_flight == 0
                    && cl.client.net.transport_info(c_id).unwrap().unacked == 0
            }
        });

        // Mandatory target-state witnesses!
        let c_cnt = cluster.client.net.stack_counters();
        cluster.diag.check(
            cluster.link_stats.reorders_observed >= 1,
            format!("reorder witness missed: {:?}", cluster.link_stats),
        );
        cluster.diag.check(
            cluster.link_stats.dups_delivered >= 1,
            format!("dup witness missed: {:?}", cluster.link_stats),
        );
        cluster.diag.check(
            cluster.wire.stats.sack_segments >= 1,
            format!("SACK witness missed: {:?}", cluster.wire.stats),
        );
        cluster.diag.check(
            cluster.wire.stats.dsack_segments >= 1 && c_cnt.dsack_received >= 1,
            format!(
                "D-SACK witness missed: wire_dsack={} dsack_received={}",
                cluster.wire.stats.dsack_segments, c_cnt.dsack_received
            ),
        );
        cluster.diag.check(
            c_cnt.sack_recoveries >= 1 || c_cnt.loss_probe_recoveries >= 1,
            format!("RACK/TLP recovery witness missed: {c_cnt:?}"),
        );

        if let Err(e) = c2s_oracle.assert_graceful_complete() {
            cluster.diag.panic_with(e);
        }
        cluster.client.net.close(c_id).unwrap();
        cluster.server.net.close(s_id).unwrap();
        cluster.sync_after_app(Side::Client);
        cluster.sync_after_app(Side::Server);
        cluster.check_post_drain_resources();
    }
}

// ============================================================================
// 3. SimLink Core Profile 3: backpressure_small_chunks_and_oom_handoff
//    (includes Defect #4 hardening from #161: OOM-blocked fast-path handoff
//     with NO armed TX flight, verifying `next_deadline()` + event-driven wakeup!)
// ============================================================================

#[test]
fn simlink_backpressure_small_chunks_and_oom_handoff() {
    const PROFILE: &str = "backpressure_small_chunks_and_oom_handoff";
    if !profile_enabled(PROFILE) {
        return;
    }
    let seeds = resolve_seeds(&[0x3001, 0x3002, 0x3003, 0x3004]);

    for seed in seeds {
        // ---- Part A: Tight max_buffer_bytes + small chunks + TxOutcome::WouldBlock + RxFrame pool ----
        {
            let mut c_cfg = eth_cfg(CLIENT_IP, MAC_A, MAC_B, 1500);
            let mut s_cfg = eth_cfg(SERVER_IP, MAC_B, MAC_A, 1500);
            for cfg in [&mut c_cfg, &mut s_cfg] {
                cfg.tcp.max_connections = 8;
                cfg.tcp.connection.send_capacity = 8_192;
                cfg.tcp.connection.send_capacity_min = 4_096;
                cfg.tcp.connection.send_capacity_max = 8_192;
                cfg.tcp.connection.receive_capacity = 8_192;
                cfg.tcp.connection.receive_capacity_min = 4_096;
                cfg.tcp.connection.receive_capacity_max = 8_192;
                cfg.tcp.connection.delayed_ack_us = 0;
                cfg.tcp.connection.adaptive_ack = false;
            }
            let c_io_cfg = SimIoConfig {
                layer: PacketLayer::Ethernet,
                mtu: 1500,
                fast_path_burst: true,
                tso: None,
                pool_capacity: Some((64, 48)),
            };
            let s_io_cfg = c_io_cfg.clone();
            let (probe_io, _, _) = SimIo::new(c_io_cfg.clone());
            let min_budget = c_cfg.buffer_budget(2, &probe_io).unwrap();
            c_cfg.tcp.max_buffer_bytes = min_budget + 24 * 1024;
            s_cfg.tcp.max_buffer_bytes = min_budget + 24 * 1024;

            let mut cluster = SimCluster::new(
                PROFILE,
                seed,
                c_cfg,
                s_cfg,
                c_io_cfg,
                s_io_cfg,
                LinkConfig {
                    one_way_delay_us: 1_000,
                    ..Default::default()
                },
            );
            let listener = cluster.server.net.listen(PORT, 8).unwrap();
            let (c_id, s_id) = establish_pair(&mut cluster, listener, PORT);
            cluster.client.net.set_nodelay(c_id, true).unwrap();

            let mut c2s_oracle = StreamOracle::default();
            let mut payload = vec![0u8; 32 * 1024];
            cluster.rng.fill_bytes(&mut payload);
            let mut off = 0usize;
            let (mut send_wb, mut short_writes) = (0u64, 0u64);
            let mut rx_frames_read = 0u64;
            let mut held_frames: Vec<RxFrame> = Vec::new();
            let mut fin_sent = false;

            let release_held_t = cluster.now() + 25 * MS;
            cluster.schedule_custom(release_held_t, 3);

            // Arm backend TX backpressure right before initial writes so Client's first TX
            // attempt genuinely hits `TxOutcome::WouldBlock` and wakes via `TxReady(Client)`!
            let first_unblock = cluster.now() + 4 * MS;
            cluster.block_tx_until(Side::Client, first_unblock);
            let block_t2 = cluster.now() + 12 * MS;
            cluster.schedule_custom(block_t2, 2);

            pump_writes(
                &mut cluster,
                Side::Client,
                c_id,
                &payload,
                &mut off,
                &mut c2s_oracle,
                1500,
                &mut send_wb,
                &mut short_writes,
            );
            // Drive once while TX-blocked so `SimIo::transmit` genuinely observes `WouldBlock`!
            cluster.sched.schedule(cluster.now(), sim_link::SimEvent::Drive(Side::Client));

            let max_t = cluster.now() + 15 * SECOND;
            cluster.run_until(max_t, 200_000, |cl, hook| match hook {
                StepHook::Events(side, events) => {
                    for &ev in events {
                        match (side, ev) {
                            (Side::Client, Event::Writable(id)) if id == c_id => {
                                let chunk = (cl.rng.gen_range_inclusive(300, 1700)) as usize;
                                pump_writes(
                                    cl,
                                    Side::Client,
                                    c_id,
                                    &payload,
                                    &mut off,
                                    &mut c2s_oracle,
                                    chunk,
                                    &mut send_wb,
                                    &mut short_writes,
                                );
                                if !fin_sent && off == payload.len() {
                                    cl.client.net.shutdown_write(c_id).unwrap();
                                    cl.sync_after_app(Side::Client);
                                    fin_sent = true;
                                }
                            }
                            (Side::Server, Event::Readable(id)) if id == s_id => {
                                let mut slots: [Option<RxFrame>; 4] = [None, None, None, None];
                                loop {
                                    match cl.server.net.try_read_frames(s_id, &mut slots) {
                                        Ok(ReadFramesOutcome::Data { frames, .. }) => {
                                            for slot in slots.iter_mut().take(frames) {
                                                let f = slot.take().unwrap();
                                                if let Err(e) =
                                                    c2s_oracle.on_delivered(f.as_slice())
                                                {
                                                    cl.diag.panic_with(e);
                                                }
                                                rx_frames_read += 1;
                                                if held_frames.len() < 4
                                                    && cl.now() < release_held_t
                                                {
                                                    held_frames.push(f);
                                                }
                                            }
                                        }
                                        Ok(ReadFramesOutcome::Eof) => {
                                            c2s_oracle.on_eof();
                                            break;
                                        }
                                        Ok(ReadFramesOutcome::EmptyBuffer)
                                        | Err(Error::WouldBlock(_)) => break,
                                        Err(e) => {
                                            cl.diag.panic_with(format!("try_read_frames: {e:?}"))
                                        }
                                    }
                                }
                                cl.sync_after_app(Side::Server);
                            }
                            _ => {}
                        }
                    }
                    false
                }
                StepHook::Custom(tag) => {
                    match tag {
                        1 | 2 => {
                            let until = cl.now() + 4 * MS;
                            cl.block_tx_until(Side::Client, until);
                        }
                        3 => {
                            held_frames.clear();
                            cl.diag
                                .record(cl.now(), "released externally held RxFrames");
                        }
                        _ => {}
                    }
                    false
                }
                StepHook::CheckGoal => {
                    c2s_oracle.delivered.len() == payload.len()
                        && c2s_oracle.saw_eof
                        && held_frames.is_empty()
                        && cl.link_stats.frames_in_flight == 0
                        && cl.client.net.transport_info(c_id).unwrap().unacked == 0
                }
            });

            let c_cnt = cluster.client.net.stack_counters();
            cluster.diag.check(
                send_wb >= 1 || short_writes >= 1,
                format!(
                    "send backpressure/short-write witness missed: wb={send_wb} sw={short_writes}"
                ),
            );
            cluster.diag.check(
                cluster.client.io.tx_would_block_count() >= 1 && c_cnt.backend_backpressure >= 1,
                format!(
                    "TxOutcome::WouldBlock witness missed: io_wb={} stack_bp={}",
                    cluster.client.io.tx_would_block_count(),
                    c_cnt.backend_backpressure
                ),
            );
            cluster.diag.check(
                rx_frames_read >= 1,
                "zero-copy try_read_frames witness missed",
            );
            if let Err(e) = c2s_oracle.assert_graceful_complete() {
                cluster.diag.panic_with(e);
            }
            cluster.client.net.close(c_id).unwrap();
            cluster.server.net.close(s_id).unwrap();
            cluster.sync_after_app(Side::Client);
            cluster.sync_after_app(Side::Server);
            cluster.check_post_drain_resources();
        }

        // ---- Part B (Defect #4 hardening from #161): OOM-blocked fast-path handoff ----
        //      with NO armed TX flight and ZERO other timers on the Network!
        {
            let mut c_cfg = eth_cfg(CLIENT_IP, MAC_A, MAC_B, 1500);
            let mut s_cfg = eth_cfg(SERVER_IP, MAC_B, MAC_A, 1500);
            for cfg in [&mut c_cfg, &mut s_cfg] {
                cfg.tcp.max_connections = 8;
                cfg.tcp.autocorking = false;
                cfg.tcp.connection.send_capacity = 65_536;
                cfg.tcp.connection.send_capacity_min = 4_096;
                cfg.tcp.connection.send_capacity_max = 65_536;
                cfg.tcp.connection.receive_capacity = 65_536;
                cfg.tcp.connection.receive_capacity_min = 4_096;
                cfg.tcp.connection.receive_capacity_max = 65_536;
                cfg.tcp.connection.delayed_ack_us = 0;
                cfg.tcp.connection.adaptive_ack = false;
            }
            let io_cfg = SimIoConfig::ethernet_burst(1500);

            // Measure exact Client `buffer_bytes` with 2 connections + 32 KiB unread RX held in c2,
            // so `cap = held_bytes + 1448` lets c2 accept & ACK all 32 KiB cleanly (0 drops, 0 timers!)
            // even if its rings grow frame by frame here and in one step in the probe,
            // while leaving too little room for c1's whole handoff.
            let filler = vec![0xAAu8; 32 * 1024];
            let (base_bytes, held_bytes, reserve_bytes) = {
                let mut probe = SimCluster::new(
                    PROFILE,
                    seed,
                    c_cfg.clone(),
                    s_cfg.clone(),
                    io_cfg.clone(),
                    io_cfg.clone(),
                    LinkConfig {
                        one_way_delay_us: 500,
                        ..Default::default()
                    },
                );
                let l = probe.server.net.listen(PORT, 8).unwrap();
                let (_c1p, _s1p) = establish_pair(&mut probe, l, PORT);
                let (c2p, s2p) = establish_pair(&mut probe, l, PORT);
                probe.server.net.set_nodelay(s2p, true).unwrap();
                let base = probe.client.net.stack_counters().buffer_bytes;
                let mut p_oracle = StreamOracle::default();
                let mut f_off = 0usize;
                let (mut f_wb, mut f_sw) = (0u64, 0u64);
                pump_writes(
                    &mut probe,
                    Side::Server,
                    s2p,
                    &filler,
                    &mut f_off,
                    &mut p_oracle,
                    8192,
                    &mut f_wb,
                    &mut f_sw,
                );
                let max_t = probe.now() + 2 * SECOND;
                probe.run_until(max_t, 50_000, |cl, hook| match hook {
                    StepHook::Events(side, events) => {
                        if side == Side::Server && events.contains(&Event::Writable(s2p)) {
                            pump_writes(
                                cl,
                                Side::Server,
                                s2p,
                                &filler,
                                &mut f_off,
                                &mut p_oracle,
                                8192,
                                &mut f_wb,
                                &mut f_sw,
                            );
                        }
                        false
                    }
                    StepHook::Custom(_) => false,
                    StepHook::CheckGoal => {
                        f_off == filler.len()
                            && cl.client.net.transport_info(c2p).unwrap().receive_used
                                == filler.len()
                            && cl.link_stats.frames_in_flight == 0
                            && cl.client.net.next_deadline().is_none()
                    }
                });
                (
                    base,
                    probe.client.net.stack_counters().buffer_bytes,
                    probe.client.net.buffer_reserve_bytes(),
                )
            };

            let cap = held_bytes + reserve_bytes + 1448;
            c_cfg.tcp.max_buffer_bytes = cap;
            c_cfg.tcp.buffer_pressure_bytes = Some(cap);
            c_cfg.tcp.buffer_low_bytes = Some(base_bytes.min(cap - 2).max(1));

            let mut cluster = SimCluster::new(
                PROFILE,
                seed,
                c_cfg,
                s_cfg,
                io_cfg.clone(),
                io_cfg,
                LinkConfig {
                    one_way_delay_us: 500,
                    ..Default::default()
                },
            );
            let listener = cluster.server.net.listen(PORT, 8).unwrap();
            let (c1, s1) = establish_pair(&mut cluster, listener, PORT);
            let (c2, s2) = establish_pair(&mut cluster, listener, PORT);
            cluster.client.net.set_nodelay(c1, true).unwrap();
            cluster.server.net.set_nodelay(s1, true).unwrap();
            cluster.server.net.set_nodelay(s2, true).unwrap();

            // 1. Warm c1 onto fast path via one clean round-trip, then drain completely so
            //    c1 has ZERO armed TX flight (`has_flight == false`, `unacked == 0`).
            let mut c1_oracle = StreamOracle::default();
            let warm = b"fp-warm";
            let now = cluster.now();
            let (n, _) = cluster.client.net.write_turn(c1, warm, true, || now).unwrap();
            assert_eq!(n, warm.len());
            c1_oracle.on_accepted(warm);
            cluster.sync_after_app(Side::Client);
            let max_t = cluster.now() + 2 * SECOND;
            cluster.run_until(max_t, 50_000, |cl, hook| match hook {
                StepHook::Events(side, events) => {
                    if side == Side::Server && events.contains(&Event::Readable(s1)) {
                        let _ = drain_conn_reads(cl, Side::Server, s1, &mut c1_oracle, 4096);
                    }
                    false
                }
                StepHook::Custom(_) => false,
                StepHook::CheckGoal => {
                    c1_oracle.delivered.len() == warm.len()
                        && cl.client.net.transport_info(c1).unwrap().unacked == 0
                        && cl.link_stats.frames_in_flight == 0
                }
            });

            let fp_before = cluster.client.net.connection_fast_path_state(c1).unwrap();
            cluster.diag.check(
                fp_before.fast_ok && fp_before.graduations >= 1,
                format!("c1 must enter fast path before OOM handoff: {fp_before:?}"),
            );
            cluster.diag.check(
                !fp_before.has_flight
                    && fp_before.in_flight_segs == 0
                    && cluster.client.net.transport_info(c1).unwrap().unacked == 0,
                format!("c1 must have NO armed TX flight: {fp_before:?}"),
            );

            // 2. Saturate Client's `max_buffer_bytes` via c2's UNREAD RX buffer (Server -> c2).
            let mut c2_oracle = StreamOracle::default();
            let mut f_off = 0usize;
            let (mut f_wb, mut f_sw) = (0u64, 0u64);
            pump_writes(
                &mut cluster,
                Side::Server,
                s2,
                &filler,
                &mut f_off,
                &mut c2_oracle,
                8192,
                &mut f_wb,
                &mut f_sw,
            );
            let max_t = cluster.now() + 2 * SECOND;
            cluster.run_until(max_t, 100_000, |cl, hook| match hook {
                StepHook::Events(side, events) => {
                    if side == Side::Server && events.contains(&Event::Writable(s2)) {
                        pump_writes(
                            cl,
                            Side::Server,
                            s2,
                            &filler,
                            &mut f_off,
                            &mut c2_oracle,
                            8192,
                            &mut f_wb,
                            &mut f_sw,
                        );
                    }
                    false
                }
                StepHook::Custom(_) => false,
                StepHook::CheckGoal => {
                    f_off == filler.len()
                        && cl.client.net.transport_info(c2).unwrap().receive_used == filler.len()
                        && cl.link_stats.frames_in_flight == 0
                        && cl.client.net.next_deadline().is_none()
                }
            });

            // Confirm Client has ZERO armed timers (`next_deadline() == None`)!
            cluster.diag.check(
                cluster.client.net.next_deadline().is_none(),
                format!(
                    "Client must have ZERO armed timers before OOM handoff: dl={:?}",
                    cluster.client.net.next_deadline()
                ),
            );

            // Queue 2 x 1448 B (2896 B) into fast-path c1's pre-allocated `pending_tx_bufs`
            // (NO wire TX -> still ZERO armed TX flight, and exceeds the headroom in `cap`!).
            let mut handoff_payload = vec![0u8; 2 * 1448];
            cluster.rng.fill_bytes(&mut handoff_payload);
            let wr1 = cluster
                .client
                .net
                .try_write(c1, &handoff_payload[..1448], WriteOptions::default())
                .unwrap();
            let wr2 = cluster
                .client
                .net
                .try_write(c1, &handoff_payload[1448..], WriteOptions::default())
                .unwrap();
            cluster.diag.check(
                wr1.accepted == 1448 && wr2.accepted == 1448,
                format!(
                    "fast-path pending_tx try_write should accept 2x1448B: got ({}, {})",
                    wr1.accepted, wr2.accepted
                ),
            );
            c1_oracle.on_accepted(&handoff_payload);

            let fp_pre = cluster.client.net.connection_fast_path_state(c1).unwrap();
            cluster.diag.check(
                fp_pre.fast_ok
                    && !fp_pre.has_flight
                    && fp_pre.in_flight_segs == 0
                    && fp_pre.pending_tx_bytes == handoff_payload.len(),
                format!("pre-handoff c1 must have fast_ok + zero TX flight + buffered pending TX: {fp_pre:?}"),
            );

            // 3. Only a heap refusal now keeps the first segment out of the empty queue.
            let handoff_res = allocation_tests::fail_after(0, || cluster.client.net.set_nodelay(c1, true));
            cluster.diag.check(
                matches!(handoff_res, Err(Error::NoMemory)),
                format!(
                    "expected OOM-blocked handoff Err(NoMemory) (buf_bytes={}, cap={cap}, payload={}), got {handoff_res:?}",
                    cluster.client.net.stack_counters().buffer_bytes,
                    handoff_payload.len()
                ),
            );

            // Drive once: must NOT busy-poll (`more_work == false`),
            // and MUST expose finite `handoff_retry_at` deadline despite ZERO TX flights / ZERO other timers!
            let t_blocked = cluster.now() + 100;
            let rep_blocked = cluster.client.net.drive(t_blocked, cluster.budget).unwrap();
            cluster.diag.check(
                !rep_blocked.more_work,
                "OOM-blocked handoff must not busy-poll (more_work must be false)",
            );
            let fp_blocked = cluster.client.net.connection_fast_path_state(c1).unwrap();
            cluster.diag.check(
                fp_blocked.handoff_pending && !fp_blocked.has_flight && fp_blocked.in_flight_segs == 0,
                format!("c1 must be handoff_pending with NO armed TX flight: {fp_blocked:?}"),
            );
            let dl_blocked = cluster.client.net.next_deadline();
            cluster.diag.check(
                dl_blocked.is_some_and(|dl| dl > t_blocked && dl <= t_blocked + 20_000),
                format!(
                    "DEFECT #4 CHECK: OOM-blocked handoff with NO armed TX flight MUST keep bounded finite handoff_retry_at deadline in ({t_blocked}, {}], got {dl_blocked:?}",
                    t_blocked + 20_000
                ),
            );
            cluster.diag.record(
                t_blocked,
                format!("WITNESS oom_handoff_blocked no_tx_flight dl={dl_blocked:?} fp={fp_blocked:?}"),
            );

            // 4. Free memory via c2 read -> verify `next_deadline()` IMMEDIATELY becomes `Some(client.now())`
            //    (tests `handoff_retry_ready` half of Defect #4 without blind `drive()` polling!).
            let read_c2 = drain_conn_reads(&mut cluster, Side::Client, c2, &mut c2_oracle, 65_536);
            cluster
                .diag
                .check(read_c2 > 0, "c2 read must free held RX memory");
            let dl_after_free = cluster.client.net.next_deadline();
            cluster.diag.check(
                dl_after_free == Some(cluster.client.net.now()),
                format!(
                    "DEFECT #4 WAKE CHECK: freeing memory must make next_deadline() == Some(now={}), got {dl_after_free:?}",
                    cluster.client.net.now()
                ),
            );

            // Event-driven `LivenessOracle` completes handoff and delivers every single byte of c1!
            cluster.sync_after_app(Side::Client);
            let c1_target = c1_oracle.accepted.len();
            let max_t = cluster.now() + 10 * SECOND;
            cluster.run_until(max_t, 200_000, |cl, hook| match hook {
                StepHook::Events(side, events) => {
                    for &ev in events {
                        match (side, ev) {
                            (Side::Server, Event::Readable(id)) if id == s1 => {
                                let _ =
                                    drain_conn_reads(cl, Side::Server, s1, &mut c1_oracle, 16384);
                            }
                            (Side::Client, Event::Readable(id)) if id == c2 => {
                                let _ =
                                    drain_conn_reads(cl, Side::Client, c2, &mut c2_oracle, 16384);
                            }
                            _ => {}
                        }
                    }
                    false
                }
                StepHook::Custom(_) => false,
                StepHook::CheckGoal => {
                    c1_oracle.delivered.len() == c1_target
                        && !cl
                            .client
                            .net
                            .connection_fast_path_state(c1)
                            .unwrap()
                            .handoff_pending
                        && cl.client.net.transport_info(c1).unwrap().unacked == 0
                        && cl.link_stats.frames_in_flight == 0
                }
            });

            cluster.diag.check(
                c1_oracle.delivered == c1_oracle.accepted,
                format!(
                    "c1 post-OOM-handoff byte mismatch: got {} of {}",
                    c1_oracle.delivered.len(),
                    c1_oracle.accepted.len()
                ),
            );

            // Also exercise `StreamOracle` abort/RST prefix + explicit `CloseReason::Reset` attribution on c2!
            cluster.client.net.abort(c2).unwrap();
            cluster.sync_after_app(Side::Client);
            let max_t = cluster.now() + 2 * SECOND;
            cluster.run_until(max_t, 50_000, |cl, hook| match hook {
                StepHook::Events(side, events) => {
                    if side == Side::Server {
                        for &ev in events {
                            if let Event::Closed { connection, reason } = ev
                                && connection == s2
                            {
                                c2_oracle.on_closed(reason);
                            }
                        }
                    }
                    false
                }
                StepHook::Custom(_) => false,
                StepHook::CheckGoal => {
                    cl.server.net.connection_info(s2).unwrap().state == State::Closed
                }
            });
            if c2_oracle.close_reason.is_none() {
                c2_oracle.on_closed(cluster.server.net.connection_info(s2).unwrap().reason);
            }
            if let Err(e) = c2_oracle.assert_aborted_prefix(CloseReason::Reset) {
                cluster.diag.panic_with(e);
            }

            cluster.client.net.close(c1).unwrap();
            cluster.server.net.close(s1).unwrap();
            cluster.sync_after_app(Side::Client);
            cluster.sync_after_app(Side::Server);
            cluster.check_post_drain_resources();
        }
    }
}

// ============================================================================
// 4. SimLink Core Profile 4: zero_window_shrink_and_zwp
// ============================================================================

#[test]
fn simlink_zero_window_shrink_and_zwp() {
    const PROFILE: &str = "zero_window_shrink_and_zwp";
    if !profile_enabled(PROFILE) {
        return;
    }
    let seeds = resolve_seeds(&[0x4001, 0x4002, 0x4003, 0x4004]);
    for seed in seeds {
        let mut c_cfg = eth_cfg(CLIENT_IP, MAC_A, MAC_B, 1500);
        let mut s_cfg = eth_cfg(SERVER_IP, MAC_B, MAC_A, 1500);
        for cfg in [&mut c_cfg, &mut s_cfg] {
            cfg.tcp.connection.send_capacity = 65_536;
            cfg.tcp.connection.send_capacity_min = 4_096;
            cfg.tcp.connection.send_capacity_max = 65_536;
            cfg.tcp.connection.receive_capacity = 8_192;
            cfg.tcp.connection.receive_capacity_min = 4_096;
            cfg.tcp.connection.receive_capacity_max = 8_192;
            cfg.tcp.connection.rto_min_us = 200_000;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
        }
        let mut cluster = SimCluster::new(
            PROFILE,
            seed,
            c_cfg,
            s_cfg,
            SimIoConfig::ethernet_burst(1500),
            SimIoConfig::ethernet_burst(1500),
            LinkConfig {
                one_way_delay_us: 1_000,
                ..Default::default()
            },
        );
        let listener = cluster.server.net.listen(PORT, 8).unwrap();
        cluster
            .server
            .net
            .set_listener_receive_buffer(listener, 8_192)
            .unwrap();
        let (c_id, s_id) = establish_pair(&mut cluster, listener, PORT);
        cluster.client.net.set_nodelay(c_id, true).unwrap();

        let mut c2s_oracle = StreamOracle::default();
        let mut payload = vec![0u8; 32 * 1024];
        cluster.rng.fill_bytes(&mut payload);
        let mut off = 0usize;
        let (mut wb, mut sw) = (0u64, 0u64);
        let mut fin_sent = false;
        let mut reader_paused = true;
        let mut reader_has_pending_data = false;

        // Phase A: Paused reader fills Server's 8 KiB receive window to 0 -> Client has
        //          unacked == 0 and snd_wnd == 0 -> Client probes via 1-byte ZWP!
        // Phase B: Reader resumes -> window reopens -> shrink receive_buffer mid-flight to
        //          verify `WireChecker` distinguishes in-flight/retransmit from new data ->
        //          clean drain to graceful close!
        const TAG_RESUME_READER: u32 = 20;
        const TAG_SHRINK: u32 = 30;
        let resume_at = cluster.now() + 1_200_000; // > 1s allows ZWP persist probes to fire
        let shrink_at = resume_at + 1_500; // shrink mid-flight once flow resumes
        cluster.schedule_custom(resume_at, TAG_RESUME_READER);
        cluster.schedule_custom(shrink_at, TAG_SHRINK);

        pump_writes(
            &mut cluster,
            Side::Client,
            c_id,
            &payload,
            &mut off,
            &mut c2s_oracle,
            16_384,
            &mut wb,
            &mut sw,
        );
        if off == payload.len() {
            cluster.client.net.shutdown_write(c_id).unwrap();
            cluster.sync_after_app(Side::Client);
            fin_sent = true;
        }

        let max_t = cluster.now() + 20 * SECOND;
        cluster.run_until(max_t, 200_000, |cl, hook| match hook {
            StepHook::Events(side, events) => {
                for &ev in events {
                    match (side, ev) {
                        (Side::Client, Event::Writable(id)) if id == c_id => {
                            pump_writes(
                                cl,
                                Side::Client,
                                c_id,
                                &payload,
                                &mut off,
                                &mut c2s_oracle,
                                8_192,
                                &mut wb,
                                &mut sw,
                            );
                            if !fin_sent && off == payload.len() {
                                cl.client.net.shutdown_write(c_id).unwrap();
                                cl.sync_after_app(Side::Client);
                                fin_sent = true;
                            }
                        }
                        (Side::Server, Event::Readable(id)) if id == s_id => {
                            if reader_paused {
                                reader_has_pending_data = true;
                            } else {
                                let _ =
                                    drain_conn_reads(cl, Side::Server, s_id, &mut c2s_oracle, 8_192);
                            }
                        }
                        _ => {}
                    }
                }
                false
            }
            StepHook::Custom(tag) => {
                match tag {
                    TAG_SHRINK => {
                        let _ = cl.server.net.set_receive_buffer(s_id, 4_096);
                        cl.sync_after_app(Side::Server);
                        cl.diag
                            .record(cl.now(), "server shrunk receive_buffer to 4096");
                    }
                    TAG_RESUME_READER => {
                        // Witness BEFORE reader resumes: paused reader actually drove peer rwnd -> 0
                        // and sender actually emitted >= 1 legal 1-byte ZWP probe!
                        cl.diag.check(
                            cl.wire.stats.zero_window_ads >= 1,
                            format!(
                                "zero-window advertisement must occur before reader resumes: {:?}",
                                cl.wire.stats
                            ),
                        );
                        cl.diag.check(
                            cl.wire.stats.zwp_probes >= 1,
                            format!(
                                "1-byte ZWP probe must occur while reader is paused: {:?}",
                                cl.wire.stats
                            ),
                        );
                        reader_paused = false;
                        cl.diag.record(cl.now(), "server reader resumed for drain");
                        if reader_has_pending_data {
                            let _ =
                                drain_conn_reads(cl, Side::Server, s_id, &mut c2s_oracle, 8_192);
                        }
                    }
                    _ => {}
                }
                false
            }
            StepHook::CheckGoal => {
                !reader_paused
                    && c2s_oracle.delivered.len() == payload.len()
                    && c2s_oracle.saw_eof
                    && cl.link_stats.frames_in_flight == 0
                    && cl.client.net.transport_info(c_id).unwrap().unacked == 0
            }
        });

        cluster.diag.check(
            cluster.wire.stats.zero_window_ads >= 1,
            format!(
                "zero-window advertisement witness missed: {:?}",
                cluster.wire.stats
            ),
        );
        cluster.diag.check(
            cluster.wire.stats.zwp_probes >= 1,
            format!("ZWP 1-byte probe witness missed: {:?}", cluster.wire.stats),
        );
        cluster.diag.check(
            cluster.wire.stats.window_reopens >= 1,
            format!("window reopen witness missed: {:?}", cluster.wire.stats),
        );
        if let Err(e) = c2s_oracle.assert_graceful_complete() {
            cluster.diag.panic_with(e);
        }
        cluster.client.net.close(c_id).unwrap();
        cluster.server.net.close(s_id).unwrap();
        cluster.sync_after_app(Side::Client);
        cluster.sync_after_app(Side::Server);
        cluster.check_post_drain_resources();
    }
}

// ============================================================================
// 5. ScriptedPeer Contract #3: sack/reneging-rto.pkt (RFC 2018 §5)
//    Tested for BOTH `rack = false` AND `rack = true` against `ntcp-native`!
// ============================================================================

#[test]
fn scripted_peer_sack_reneging_across_rto() {
    if !profile_enabled("sack_reneging_rto") {
        return;
    }
    let sut_ip = Ipv4Addr::new(192, 0, 2, 1);
    let peer_ip = Ipv4Addr::new(192, 0, 2, 2);
    let peer_port = 41_000u16;

    for rack in [false, true] {
        let mut cfg = NetworkConfig::new(IpAddr::V4(sut_ip), 1500, 256 << 20);
        cfg.tcp.max_connections = 4;
        cfg.tcp.max_listeners = 2;
        cfg.tcp.autocorking = false;
        cfg.tcp.connection.mss = 1460;
        cfg.tcp.connection.sack = true;
        cfg.tcp.connection.rack = rack;
        cfg.tcp.connection.tlp = rack;
        cfg.tcp.connection.timestamps = false; // Exact 1460B segments matching reneging-rto.pkt
        cfg.tcp.connection.nagle = false;
        cfg.tcp.connection.rto_min_us = 200_000;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg.tcp.connection.adaptive_ack = false;

        let (io, io_handle, _pool) = SimIo::new(SimIoConfig::ip_plain(1500));
        let mut net = Network::new(cfg, io, [3u8; 32], 0).unwrap();
        let listener = net.listen(PORT, 4).unwrap();

        let mut peer = ScriptedPeer::new(
            "sack_reneging_rto",
            &format!("rack={rack} tlp={rack} sack=true mss=1460"),
            NativeTarget::new(net, io_handle),
            peer_ip,
            sut_ip,
            peer_port,
            PORT,
            1500,
        );

        let c_isn = 10_000u32;
        peer.send(
            PeerSegment::new(c_isn, 0, SYN, 65_535).with_options(PeerTcpOptions {
                mss: Some(1460),
                wscale: Some(0),
                sack_permitted: true,
                ..Default::default()
            }),
        );
        let synack = peer.recv_and_check(
            |s| s.has_flag(SYN) && s.has_flag(ACK) && s.ack == c_isn.wrapping_add(1),
            "SUT SYN+ACK",
        );
        let s_isn = synack.seq;
        let base = s_isn.wrapping_add(1);
        peer.send(PeerSegment::new(c_isn.wrapping_add(1), base, ACK, 65_535));

        let conn = peer.target.net.accept(listener).unwrap();
        let mut stream = StreamOracle::default();

        // SUT writes 2920 bytes -> seg A [base, base+1460) and seg B [base+1460, base+2920).
        let data = pattern(2920);
        let seg_a_bytes = &data[..1460];
        let seg_b_bytes = &data[1460..];
        let wr = peer
            .target
            .net
            .try_write(conn, &data, WriteOptions::default())
            .unwrap();
        assert_eq!(wr.accepted, 2920);
        stream.on_accepted(&data);
        peer.flush_sut();

        let seg_a = peer.recv_and_check(
            |s| s.seq == base && s.payload == seg_a_bytes,
            "initial seg A [0..1460)",
        );
        let seg_b = peer.recv_and_check(
            |s| s.seq == base.wrapping_add(1460) && s.payload == seg_b_bytes,
            "initial seg B [1460..2920)",
        );
        assert_eq!(seg_a.payload_len(), 1460);
        assert_eq!(seg_b.payload_len(), 1460);

        // Peer drops seg A and SACKs seg B: cum_ack = base, SACK [base+1460, base+2920).
        peer.send(
            PeerSegment::new(c_isn.wrapping_add(1), base, ACK, 65_535).with_options(
                PeerTcpOptions {
                    sack_blocks: vec![(base.wrapping_add(1460), base.wrapping_add(2920))],
                    ..Default::default()
                },
            ),
        );

        // MANDATORY WITNESS 1: SUT recorded SACK covering seg B!
        let info_sacked = peer.target.net.transport_info(conn).unwrap();
        peer.diag.check(
            info_sacked.sacked >= 1,
            format!("SACK witness missed (rack={rack}): {info_sacked:?}"),
        );

        // Advance via armed deadlines (dropping any intermediate TLP probe if rack/tlp=true)
        // until RTO fires and SUT retransmits seg A (`seq == base`)!
        let mut saw_rto_seg_a = false;
        for _ in 0..8 {
            peer.advance_to_next_deadline(5 * SECOND);
            while let Some(pkt) = peer.rx_queue.pop_front() {
                if peer.target.net.stack_counters().timeouts >= 1
                    && pkt.seq == base
                    && pkt.payload == seg_a_bytes
                {
                    saw_rto_seg_a = true;
                    break;
                }
            }
            if saw_rto_seg_a {
                break;
            }
        }
        peer.diag.check(
            saw_rto_seg_a,
            format!("RTO retransmit of seg A not observed (rack={rack})"),
        );
        // RFC 2018 §5: RTO clears SACK scoreboard (`sacked == 0`).
        let info_after_rto = peer.target.net.transport_info(conn).unwrap();
        peer.diag.check(
            info_after_rto.sacked == 0 && peer.target.net.stack_counters().timeouts >= 1,
            format!("RTO must clear SACK scoreboard (rack={rack}): {info_after_rto:?}"),
        );

        // Peer receives retransmitted seg A and RENEGES seg B:
        // cumulative ACK for seg A ONLY (`ack = base + 1460`) with NO SACK option!
        stream.on_delivered(seg_a_bytes).unwrap();
        peer.send(PeerSegment::new(
            c_isn.wrapping_add(1),
            base.wrapping_add(1460),
            ACK,
            65_535,
        ));

        // Advance via armed deadlines (no blind polling!) until SUT retransmits reneged seg B!
        let mut saw_retrans_seg_b = false;
        let t_renege = peer.now_us;
        for _ in 0..8 {
            while let Some(pkt) = peer.rx_queue.pop_front() {
                if pkt.seq == base.wrapping_add(1460) && pkt.payload == seg_b_bytes {
                    saw_retrans_seg_b = true;
                    break;
                }
            }
            if saw_retrans_seg_b {
                break;
            }
            peer.advance_to_next_deadline(5 * SECOND);
        }
        peer.diag.check(
            saw_retrans_seg_b,
            format!(
                "SUT failed to retransmit reneged seg B (rack={rack}, elapsed={}us)",
                peer.now_us - t_renege
            ),
        );
        stream.on_delivered(seg_b_bytes).unwrap();

        // Peer cumulatively ACKs seg B -> full delivery!
        peer.send(PeerSegment::new(
            c_isn.wrapping_add(1),
            base.wrapping_add(2920),
            ACK,
            65_535,
        ));
        peer.diag.check(
            peer.target.net.transport_info(conn).unwrap().unacked == 0,
            "all bytes must be ACKed after seg B ACK",
        );

        // Graceful close verification.
        peer.target.net.close(conn).unwrap();
        peer.flush_sut();
        let _fin = peer.recv_and_check(
            |s| s.has_flag(FIN) && s.has_flag(ACK) && s.seq == base.wrapping_add(2920),
            "SUT FIN+ACK",
        );
        stream.on_eof();
        peer.send(PeerSegment::new(
            c_isn.wrapping_add(1),
            base.wrapping_add(2921),
            FIN | ACK,
            65_535,
        ));
        let _last_ack = peer.recv_and_check(
            |s| s.has_flag(ACK) && s.ack == c_isn.wrapping_add(2),
            "SUT final ACK",
        );
        if let Err(e) = stream.assert_graceful_complete() {
            peer.diag.panic_with(e);
        }
    }
}

// ============================================================================
// 6. ScriptedPeer Contract #4:
//    ntcp-ported/fastopen/server/client-ack-dropped-then-recovery-ms-timestamps.pkt
//    `fast_open_early_response=true` + RACK + PRR + ms timestamps:
//    dropped 3WHS ACK + dropped early response segs + 2 SACKs echoing SYN-ACK TSval
//    stay in `CA_Recovery` (no spurious undo) and selectively retransmit to full delivery!
// ============================================================================

fn run_tfo_early_response_recovery_case(drop_early_segs: usize, trigger_synack_rto: bool) {
    let sut_ip = Ipv4Addr::new(192, 168, 0, 1);
    let peer_ip = Ipv4Addr::new(192, 168, 0, 2);
    let sut_addr = SocketAddr::new(IpAddr::V4(sut_ip), PORT);

    let mut cfg = EndpointConfig {
        max_connections: 8,
        max_listeners: 2,
        reuse_time_wait: true,
        ..EndpointConfig::default()
    };
    let c = &mut cfg.connection;
    c.mss = 1460;
    c.fast_open_early_response = true;
    c.sack = true;
    c.rack = true;
    c.tlp = true;
    c.prr = true;
    c.prr_pacing = false;
    c.nagle = false;
    c.timestamps = true;
    c.timestamp_granularity = TimestampGranularity::Milliseconds;
    c.timebase = CallerTimebase::default(); // microseconds
    c.initial_window = InitialWindow::Iw10;
    c.congestion_algorithm = CongestionAlgorithm::Cubic;
    c.cubic_hystart = true;
    c.cubic_fast_convergence = true;
    c.rto_min_us = 200_000;
    c.delayed_ack_us = 200_000;
    c.adaptive_ack = true;
    c.receive_capacity = 8 * 1024 * 1024;
    c.receive_capacity_max = 8 * 1024 * 1024;

    let mut ep = Endpoint::for_local_address(cfg, [0x42u8; 32], 0, IpAddr::V4(sut_ip)).unwrap();
    ep.enable_fast_open().unwrap();
    let listener = ep.listen(sut_addr, 4).unwrap();
    ep.set_listener_fast_open(listener, 4).unwrap();

    let mut peer = ScriptedPeer::new(
        "tfo_early_response_recovery_ms_ts",
        &format!(
            "drop_early_segs={drop_early_segs} trigger_synack_rto={trigger_synack_rto} rack=true prr=true ts=ms"
        ),
        EndpointTarget::new(ep),
        peer_ip,
        sut_ip,
        42_000,
        PORT,
        1500,
    );

    // Step 0: Acquire a genuine server-issued RFC 7413 option-34 TFO cookie via cold SYN.
    let probe_isn = 1_000u32;
    peer.send(
        PeerSegment::new(probe_isn, 0, SYN, 65_535).with_options(PeerTcpOptions {
            mss: Some(1012),
            sack_permitted: true,
            timestamps: Some((500, 0)),
            wscale: Some(7),
            fast_open: Some(Vec::new()),
            ..Default::default()
        }),
    );
    let probe_synack = peer.recv_and_check(
        |s| {
            s.has_flag(SYN)
                && s.has_flag(ACK)
                && s.options.fast_open.as_ref().is_some_and(|c| !c.is_empty())
        },
        "TFO cookie-issuing SYN+ACK",
    );
    let cookie = probe_synack.options.fast_open.unwrap();
    peer.send(PeerSegment::new(
        probe_isn.wrapping_add(1),
        probe_synack.seq.wrapping_add(1),
        RST | ACK,
        0,
    ));
    peer.advance(5 * MS);

    // Step 1: Fresh client port sends authorized TFO SYN + 1000B early data.
    peer.peer_port = 42_001;
    let c_isn = 50_000u32;
    let syn_req = pattern(1000);

    peer.send(
        PeerSegment::new(c_isn, 0, SYN, 65_535)
            .with_options(PeerTcpOptions {
                mss: Some(1012),
                sack_permitted: true,
                timestamps: Some((1000, 0)),
                wscale: Some(7),
                fast_open: Some(cookie),
                ..Default::default()
            })
            .with_payload(syn_req.clone()),
    );

    let synack = peer.recv_and_check(
        |s| {
            s.has_flag(SYN)
                && s.has_flag(ACK)
                && s.ack == c_isn.wrapping_add(1001)
                && s.options.timestamps.is_some_and(|(_, ecr)| ecr == 1000)
        },
        "TFO SYN+ACK echoing TSval 1000 and acking SYN+1000B data",
    );
    let s_isn = synack.seq;
    let base = s_isn.wrapping_add(1);
    let synack_tsval = synack.options.timestamps.unwrap().0;

    let child = peer.target.endpoint.accept(listener).unwrap();
    let mut read_req = vec![0u8; 2048];
    let n_req = peer.target.endpoint.read(child, &mut read_req).unwrap();
    peer.diag.check(
        &read_req[..n_req] == syn_req.as_slice(),
        "server TFO child must receive exact 1000B early SYN data",
    );
    peer.diag.check(
        peer.target.endpoint.state(child).unwrap() == State::SynReceived,
        "TFO child must still be in SynReceived while 3WHS ACK is dropped",
    );

    // Step 2: Advance 10ms (10 ms-timestamp ticks) and write 10,000B early response!
    peer.advance(10 * MS);
    let response = pattern(10_000);
    let mut stream = StreamOracle::default();
    let written = peer.target.endpoint.write(child, &response).unwrap();
    assert_eq!(written, response.len());
    stream.on_accepted(&response);
    peer.flush_sut();

    let mut initial_segs = Vec::new();
    while let Some(seg) = peer.rx_queue.pop_front() {
        if seg.payload_len() == 0 && !seg.has_flag(SYN) {
            continue;
        }
        peer.diag.check(
            !seg.has_flag(SYN) && seg.payload_len() == 1000,
            format!(
                "expected 1000B early response segment, got len={}",
                seg.payload_len()
            ),
        );
        let (tsval, tsecr) = seg.options.timestamps.expect("ms timestamps present");
        peer.diag.check(
            tsval == synack_tsval.wrapping_add(10) && tsecr == 1000,
            format!(
                "expected early response TSval={} TSecr=1000, got ({tsval}, {tsecr})",
                synack_tsval.wrapping_add(10)
            ),
        );
        initial_segs.push(seg);
    }
    let init_count = initial_segs.len();
    peer.diag.check(
        init_count >= 4,
        format!("expected >= 4 early response segments (RFC 7413 §4.2.2), got {init_count}"),
    );
    peer.diag.check(
        peer.target.endpoint.state(child).unwrap() == State::SynReceived,
        "server must stay in SynReceived before 3WHS ACK arrives",
    );

    if trigger_synack_rto {
        let mut saw_synack_rto = false;
        for _ in 0..4 {
            peer.advance_to_next_deadline(5 * SECOND);
            while let Some(seg) = peer.rx_queue.pop_front() {
                if seg.has_flag(SYN) && seg.has_flag(ACK) && seg.seq == s_isn {
                    saw_synack_rto = true;
                    break;
                }
            }
            if saw_synack_rto {
                break;
            }
        }
        peer.diag.check(
            saw_synack_rto,
            "expected SYN-ACK RTO retransmission before delayed SACKs arrive",
        );
    }

    // Drop the first `drop_early_segs` early response segments (`0..hole_end`) while delivering
    // the remaining initial segments (`hole_end..init_count*1000`).
    let hole_end = (drop_early_segs as u32) * 1000;
    let mut received_map: std::collections::BTreeMap<u32, Vec<u8>> =
        std::collections::BTreeMap::new();
    for seg in initial_segs.iter().skip(drop_early_segs) {
        let off = seg.seq.wrapping_sub(base);
        received_map.insert(off, seg.payload.clone());
    }
    let mut sack_right = (init_count as u32) * 1000;
    let mut ts_peer = 1010u32;

    if !trigger_synack_rto {
        // SACK #1 echoing SYN-ACK `TSval` over the surviving early response tail -> completes 3WHS,
        // enters `CA_Recovery`, and selectively retransmits ALL `drop_early_segs` dropped segments!
        peer.send(
            PeerSegment::new(c_isn.wrapping_add(1001), base, ACK, 257).with_options(
                PeerTcpOptions {
                    timestamps: Some((ts_peer, synack_tsval)),
                    sack_blocks: vec![(
                        base.wrapping_add(hole_end),
                        base.wrapping_add(sack_right),
                    )],
                    ..Default::default()
                },
            ),
        );
        ts_peer += 1;

        let info_1 = peer.target.endpoint.transport_info(child).unwrap();
        peer.diag.check(
            info_1.state == State::Established && info_1.recovery,
            format!("SACK #1 echoing SYN-ACK TSval must enter CA_Recovery: {info_1:?}"),
        );

        let mut held_repairs: Vec<wire_oracle::ParsedTcp> = Vec::new();
        while let Some(seg) = peer.rx_queue.pop_front() {
            let off = seg.seq.wrapping_sub(base);
            if off < hole_end && seg.payload_len() == 1000 {
                held_repairs.push(seg);
            } else if seg.payload_len() > 0 {
                sack_right = sack_right.max(off + seg.payload_len() as u32);
                received_map.insert(off, seg.payload);
            }
        }
        peer.diag.check(
            held_repairs.len() == drop_early_segs,
            format!(
                "CA_Recovery must selectively retransmit all {drop_early_segs} dropped early seg(s), got {}",
                held_repairs.len()
            ),
        );
        let cwnd_after_entry = info_1.cwnd;

        // SACK #2 ALSO echoing SYN-ACK `TSval` while repairs are in flight -> MUST STAY in
        // `CA_Recovery` (NO spurious undo back to `CA_Open`, cwnd MUST NOT jump upward)!
        peer.send(
            PeerSegment::new(c_isn.wrapping_add(1001), base, ACK, 257).with_options(
                PeerTcpOptions {
                    timestamps: Some((ts_peer, synack_tsval)),
                    sack_blocks: vec![(
                        base.wrapping_add(hole_end),
                        base.wrapping_add(sack_right),
                    )],
                    ..Default::default()
                },
            ),
        );
        ts_peer += 1;
        let info_2 = peer.target.endpoint.transport_info(child).unwrap();
        peer.diag.check(
            info_2.recovery,
            format!("SACK #2 echoing SYN-ACK TSval must STAY in CA_Recovery (no spurious undo!): {info_2:?}"),
        );
        peer.diag.check(
            info_2.cwnd <= cwnd_after_entry,
            format!(
                "SACK #2 echoing SYN-ACK TSval must NOT undo cwnd upward: before={cwnd_after_entry} after={}",
                info_2.cwnd
            ),
        );

        // Deliver the held selective repairs.
        for seg in held_repairs {
            received_map.insert(seg.seq.wrapping_sub(base), seg.payload);
        }
    } else {
        // Post-SYN-ACK-RTO sub-case: SYN-ACK RTO already reduced cwnd to 1 MSS (`1000`) and
        // cleared RTT sample per Karn's algorithm. Both SACKs echoing original SYN-ACK `TSval`
        // MUST NOT spuriously undo cwnd upward (`cwnd == 1000 <= ssthresh`) and must keep Karn backoff!
        for _ in 0..2 {
            peer.send(
                PeerSegment::new(c_isn.wrapping_add(1001), base, ACK, 257).with_options(
                    PeerTcpOptions {
                        timestamps: Some((ts_peer, synack_tsval)),
                        sack_blocks: vec![(
                            base.wrapping_add(hole_end),
                            base.wrapping_add(sack_right),
                        )],
                        ..Default::default()
                    },
                ),
            );
            ts_peer += 1;
            let info = peer.target.endpoint.transport_info(child).unwrap();
            peer.diag.check(
                info.state == State::Established && info.cwnd == 1000 && info.rto_us >= 3_000_000,
                format!("post-SYN-ACK-RTO SACK must not spuriously undo cwnd or Karn RTO: {info:?}"),
            );
            while let Some(seg) = peer.rx_queue.pop_front() {
                if seg.payload_len() > 0 {
                    let off = seg.seq.wrapping_sub(base);
                    if off >= hole_end {
                        sack_right = sack_right.max(off + seg.payload_len() as u32);
                    }
                    received_map.insert(off, seg.payload);
                }
            }
        }
    }

    let mut last_tsval = synack_tsval.wrapping_add(10);
    while let Some(seg) = peer.rx_queue.pop_front() {
        if let Some((v, _)) = seg.options.timestamps {
            last_tsval = v;
        }
        if seg.payload_len() > 0 {
            let off = seg.seq.wrapping_sub(base);
            received_map.insert(off, seg.payload);
        }
    }

    // Drive remaining repairs & new segments (honoring armed deadlines when waiting on RACK/RTO)
    // to full 10,000-byte cumulative ACK!
    for _ in 0..64 {
        let mut cum_len = 0u32;
        while let Some(chunk) = received_map.get(&cum_len) {
            cum_len += chunk.len() as u32;
        }
        if cum_len == response.len() as u32
            && peer.target.endpoint.transport_info(child).unwrap().unacked == 0
        {
            break;
        }
        // Collect any contiguous OOO SACK blocks above `cum_len`.
        let mut sack_blocks = Vec::new();
        let mut cur_range: Option<(u32, u32)> = None;
        for (&off, chunk) in received_map.range((cum_len + 1)..) {
            let end = off + chunk.len() as u32;
            match cur_range {
                Some((l, r)) if off <= r => cur_range = Some((l, r.max(end))),
                Some((l, r)) => {
                    sack_blocks.push((base.wrapping_add(l), base.wrapping_add(r)));
                    cur_range = Some((off, end));
                }
                None => cur_range = Some((off, end)),
            }
        }
        if let Some((l, r)) = cur_range {
            sack_blocks.push((base.wrapping_add(l), base.wrapping_add(r)));
        }
        sack_blocks.truncate(3);

        // If no packets are queued, advance either 5ms or to next_deadline if waiting on recovery timer.
        if peer.rx_queue.is_empty() {
            if let Some(dl) = peer.target.endpoint.next_deadline() {
                let dt = dl.saturating_sub(peer.now_us).min(5 * SECOND);
                peer.advance(dt.max(5 * MS));
            } else {
                peer.advance(5 * MS);
            }
        }
        while let Some(seg) = peer.rx_queue.pop_front() {
            if let Some((v, _)) = seg.options.timestamps {
                last_tsval = v;
            }
            if seg.payload_len() > 0 {
                let off = seg.seq.wrapping_sub(base);
                received_map.insert(off, seg.payload);
            }
        }
        cum_len = 0;
        while let Some(chunk) = received_map.get(&cum_len) {
            cum_len += chunk.len() as u32;
        }
        ts_peer += 5;
        peer.send(
            PeerSegment::new(
                c_isn.wrapping_add(1001),
                base.wrapping_add(cum_len),
                ACK,
                257,
            )
            .with_options(PeerTcpOptions {
                timestamps: Some((ts_peer, last_tsval)),
                sack_blocks,
                ..Default::default()
            }),
        );
        while let Some(seg) = peer.rx_queue.pop_front() {
            if let Some((v, _)) = seg.options.timestamps {
                last_tsval = v;
            }
            if seg.payload_len() > 0 {
                let off = seg.seq.wrapping_sub(base);
                received_map.insert(off, seg.payload);
            }
        }
    }

    let mut assembled = Vec::with_capacity(response.len());
    let mut cursor = 0u32;
    while let Some(chunk) = received_map.get(&cursor) {
        assembled.extend_from_slice(chunk);
        cursor += chunk.len() as u32;
    }
    stream.on_delivered(&assembled).unwrap();
    peer.diag.check(
        stream.delivered == stream.accepted,
        format!(
            "TFO early-response full delivery incomplete: {} of {}",
            stream.delivered.len(),
            stream.accepted.len()
        ),
    );
    let final_info = peer.target.endpoint.transport_info(child).unwrap();
    peer.diag.check(
        !final_info.recovery && final_info.unacked == 0,
        format!("after full ACK, connection must exit recovery cleanly: {final_info:?}"),
    );
}

#[test]
fn scripted_peer_tfo_early_response_dropped_ack_recovery_ms_timestamps() {
    if !profile_enabled("tfo_early_response_recovery") {
        return;
    }
    // 1. 1 dropped early response seg + 2 SACKs echoing SYN-ACK TSval stay in CA_Recovery.
    run_tfo_early_response_recovery_case(1, false);
    // 2. 2 dropped early response segs + Limited Transmit + 2 SACKs echoing SYN-ACK TSval stay in CA_Recovery.
    run_tfo_early_response_recovery_case(2, false);
    // 3. Post-SYN-ACK-RTO SACKs echoing original first SYN-ACK TSval: no spurious cwnd/Karn undo.
    run_tfo_early_response_recovery_case(1, true);
}
