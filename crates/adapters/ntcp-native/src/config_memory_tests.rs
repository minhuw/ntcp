//! `NetworkConfig::memory_for`: the sum by number, and a run in which every buffer is full.
use super::*;
use crate::{ConnId, FlowOwnership, SharedFlowLimits, SharedFlows};
use crate::test_support::{BUDGET, FastPathHarness, Queue, Stepped, TestChunkPool, TestIo, TestIoStats};

/// As on a DPDK port: a received frame counts as 2,368 octets.
const FRAME: u32 = 2_368;

fn port(chunk: usize) -> TestIo {
    let mut io = TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new());
    (io.rx_frame_truesize, io.chunk_pool) = (Some(FRAME), Some(TestChunkPool::that_keeps_chunks(chunk, usize::MAX)));
    io
}

fn config(connections: usize) -> NetworkConfig {
    let mut config = NetworkConfig::new([10, 0, 0, 1].into(), 1500, 0);
    config.tcp.max_connections = connections;
    config.link = Link::Ethernet { local_mac: [2, 0, 0, 0, 0, 1], next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 2]) };
    config
}

/// Octets for data that a network at an MTU of 1,500 has for itself.
fn stores(connections: usize) -> usize {
    let ring = 8_192 * 1_460;
    let (joined_writes, small_requests) = (192 * 2_920, 256 * 256);
    let waiting = (connections + 1) * 1_500;
    // One datagram in pieces of 8 octets, whose list has 188 places, and 63 that came whole but for one piece.
    let reassembly = 63 * 1_508 + 1_508 + 188 * ntcp_host_fragment_bytes();
    // One packet each: received, put together here and twice in the host, and an ICMP message with its frame.
    let single = 65_575 + 14 + 3 * 1_500 + (1_480 + 40 + 1_500) + 1_514;
    // Empty chunks of 64 KiB.
    let kept = 64 * 65_536;
    ring + joined_writes + small_requests + waiting + reassembly + single + kept
}

/// The list entry of a fragment, from the sum that the host charges for a datagram.
fn ntcp_host_fragment_bytes() -> usize {
    let limits = config(1).reassembly().unwrap();
    (limits.datagram_charge(1500, true) - 1_508) / 188
}

#[test]
fn fixed_stores_by_number() {
    for connections in [16, 1_024] {
        assert_eq!(config(connections).fixed_stores(&port(65_536)), Some(stores(connections)));
    }
    // Without the fast path its three stores are not there.
    let mut io = port(65_536);
    io.burst_supported = false;
    assert_eq!(config(16).fixed_stores(&io), Some(stores(16) - 8_192 * 1_460 - 192 * 2_920 - 256 * 256));
}

#[test]
fn the_limit_for_full_buffers_by_number() {
    // Segments of 1,448 octets. The ledgers have twice as many places as a full buffer has segments, rounded
    // up to a power of two; the list of pieces likewise, with two for each chunk written. 64 chunks have an
    // arena page.
    let dpdk = || port(65_536);
    is_the_limit(1500, 16, 32 << 20, &dpdk(), "10.0.0.1", Full { received: 64 << 20, places: 65_536, pieces: 4_096, chunks: 16 * 1_025 + 1 });
    is_the_limit(1500, 256, 64 << 10, &dpdk(), "10.0.0.1", Full { received: 128 << 10, places: 128, pieces: 16, chunks: 256 * 3 + 1 });
    // Whole frames of 4,096 octets, as AF_XDP lends them, and 192 for the entry of each count more than twice
    // the window. Without a fast path IPv6 needs more: its segments have 1,428 octets.
    let mut xdp = port(16 << 10);
    (xdp.rx_frame_truesize, xdp.burst_supported) = (Some(4_096), false);
    let received = ((4 << 20) * (4_096 + 192usize)).div_ceil(1_428);
    is_the_limit(1500, 4, 4 << 20, &xdp, "fd00::1", Full { received, places: 8_192, pieces: 2_048, chunks: 4 * 513 + 1 });
    // Segments of 16 octets would need 1,048,576 places; a ledger stops at what a buffer of 4 MiB allows.
    let received = (4 << 20) * (2_368 + 192) / 16;
    is_the_limit(68, 1, 4 << 20, &dpdk(), "10.0.0.1", Full { received, places: 127_219, pieces: 512, chunks: 129 + 1 });
}

/// What one connection holds with full buffers, and the chunks of all.
struct Full { received: usize, places: usize, pieces: usize, chunks: usize }

fn is_the_limit(mtu: u32, connections: usize, size: usize, io: &TestIo, address: &str, full: Full) {
    let mut config = config(connections);
    let new = NetworkConfig::new(address.parse().unwrap(), mtu, 0);
    (config.local_address, config.mtu, config.tcp.connection.mss) = (new.local_address, mtu, new.tcp.connection.mss);
    // What the network has for itself and what connections cost before they hold data comes from `buffer_budget`.
    let budget = config.buffer_budget(connections, io).unwrap();
    assert!(budget > config.fixed_stores(io).unwrap() + connections * config.tcp.connection_reserve(config.rx_frame_charge(io)));
    let (icmp, chunk) = (config.icmp_output(), io.tx_chunk_source().chunk_size());
    let lists = ledger_bytes(full.places) + full.pieces * 56;
    let held = connections * (full.received + lists) + full.chunks * chunk + arena_bytes(full.chunks);
    let limit = NetworkConfig::memory_for(mtu, connections, size, size, io).unwrap();
    assert_eq!(limit, 2 * (budget + icmp.messages * icmp.message_bytes + held), "{connections} x {size}, MTU {mtu}");
    let memory = NetworkConfig::new([10, 0, 0, 1].into(), 1500, limit).tcp.buffer_memory();
    assert!(memory.low >= limit / 2 && memory.high == limit);
}

/// The low and the pressure threshold of a network with this limit, as `Network::build` sets them by default.
fn thresholds(limit: usize, stores: usize) -> (usize, usize) {
    let rest = limit - stores;
    (stores + rest / 2, stores + rest / 3 * 2)
}

/// What the fast path takes in advance: chunks, frames for a burst, and a small write that is joined.
fn in_advance(config: &NetworkConfig, io: &TestIo) -> usize {
    ntcp::SharedBufferMemory::DEFAULT_BATCH + ntcp_io::RX_BURST_MAX * config.rx_frame_charge(io) + 1_460
}

#[test]
fn what_comes_on_top_for_a_moment_fits_below_the_thresholds() {
    const DESCRIPTORS: usize = 1_024;
    let io = port(65_536);
    for (connections, send, receive) in [
        (1, 24 << 20, 1), (1, 1 << 30, 1 << 29), (2, 1 << 30, 1), (4, 64 << 10, 64 << 10), (32, 32 << 20, 32 << 20), (1_024, 64 << 10, 64 << 10),
    ] {
        let what = format!("{connections} x ({send} + {receive})");
        let (limit, config) = (NetworkConfig::memory_for(1500, connections, send, receive, &io).unwrap(), config(connections));
        let (low, pressure) = thresholds(limit, config.fixed_stores(&io).unwrap());
        assert!(limit / 2 + in_advance(&config, &io) <= low, "{what}");
        // The connection that is the last to become slow writes alone, so its data lie in one run and not in twice as
        // many chunks. The copies are the flights that lie in two chunks, joined, and all of them in new chunks.
        let copies = send + (send + 65_536 + 64 * 1_024);
        assert!(limit / 2 - send + copies + in_advance(&config, &io) <= pressure, "{what}: {} of {pressure}", limit / 2 + copies - send);
        // One chunk for each descriptor of a DPDK queue.
        assert_eq!(limit / 2 + DESCRIPTORS * 65_536 <= pressure, limit >= 352 << 20, "{what}: {limit}");
    }
}

/// An interval of 64 octets and half a range of 8 per place, 4 more ranges, and a table of blocks from the second on.
fn ledger_bytes(places: usize) -> usize {
    let blocks = places.div_ceil(1_024);
    places * 64 + (places.div_ceil(2) + 4) * 8 + if blocks > 1 { blocks * 24 } else { 0 }
}

/// What an arena takes that holds `chunks` chunks.
fn arena_bytes(chunks: usize) -> usize {
    let (pages, page) = (chunks.div_ceil(64), ntcp_buffer::ChunkArena::new().growth_bytes());
    pages * page + if pages > 4 { pages.next_power_of_two() * 64 } else { 0 }
}

#[test]
fn a_sum_that_does_not_fit_or_an_mtu_that_is_none_has_no_limit() {
    let io = port(65_536);
    let of = |mtu, connections, send, receive| NetworkConfig::memory_for(mtu, connections, send, receive, &io);
    assert!([of(67, 1, 1, 1), of(65_536, 1, 1, 1), of(1500, usize::MAX, 1, 1), of(1500, 2, usize::MAX / 2, 1), of(1500, 2, 1, usize::MAX / 2)].iter().all(Option::is_none));
    assert!(of(68, 1, 1, 1).is_some() && of(65_535, 1, 1, 1).is_some());
}

#[test]
fn configured_reassembly_fits_even_when_twice_the_budget_exceeds_the_default_limit() {
    const SIZE: usize = 64 << 10;
    for datagrams in [64, 512, 2_048] {
        let mut io = TestIo::ip(&Queue::default(), &Queue::default());
        io.heap_chunks = true;
        let mut cfg = NetworkConfig::new([10, 0, 0, 1].into(), 1500, 0);
        cfg.tcp.max_connections = 1;
        let c = &mut cfg.tcp.connection;
        (c.send_capacity, c.send_capacity_max, c.receive_capacity, c.receive_capacity_max) = (SIZE, 0, SIZE, 0);
        cfg.reassembly_datagrams = datagrams;
        let default = NetworkConfig::memory_for(1500, 1, SIZE, SIZE, &io).unwrap();
        let limit = cfg.memory_for_config(SIZE, SIZE, &io).unwrap();
        assert_eq!(limit, default + 2 * (datagrams - 64) * 1_508);
        cfg.tcp.max_buffer_bytes = limit;
        crate::Network::new(cfg, io, [1; 32], 0).unwrap();
    }
}

#[test]
fn configured_icmp_payloads_count_in_addition_to_queue_slots_and_packet_buffers() {
    let io = TestIo::ip(&Queue::default(), &Queue::default());
    for (address, bytes) in [("10.0.0.1", 1_480), ("fd00::1", 1_460)] {
        let mut cfg = NetworkConfig::new(address.parse().unwrap(), 1500, 0);
        cfg.tcp.max_connections = 3;
        let beyond_budget = |c: &NetworkConfig| {
            c.memory_for_config(65_536, 65_536, &io).unwrap() / 2 - c.buffer_budget(3, &io).unwrap()
        };
        cfg.icmp_output_messages = 0;
        let tcp = beyond_budget(&cfg);
        for messages in [1, 64, 128] {
            cfg.icmp_output_messages = messages;
            assert_eq!(beyond_budget(&cfg), tcp + messages * bytes);
        }
    }
}

#[test]
fn only_the_default_limit_takes_the_larger_of_the_two_families() {
    let mut io = port(16 << 10);
    io.rx_frame_truesize = Some(4_096);
    let v4 = config(4);
    let mut v6 = NetworkConfig::new("fd00::1".parse().unwrap(), 1500, 0);
    (v6.link, v6.tcp.max_connections) = (v4.link, 4);
    for burst in [false, true] {
        io.burst_supported = burst;
        let limit = |c: &NetworkConfig| c.memory_for_config(4 << 20, 4 << 20, &io).unwrap();
        let (a, b) = (limit(&v4), limit(&v6));
        assert_eq!(a > b, burst);
        assert_eq!(NetworkConfig::memory_for(1500, 4, 4 << 20, 4 << 20, &io), Some(a.max(b)));
    }
}

#[test]
fn configured_waiting_places_timestamp_records_fast_path_and_recycled_chunks() {
    let mut io = port(65_536);
    let mut cfg = config(4);
    let default = cfg.memory_for_config(1, 1, &io).unwrap();
    cfg.retained_receive_packets = Some(11);
    let extra = (11 - 5) * 1_500;
    assert_eq!(cfg.memory_for_config(1, 1, &io), Some(default + 2 * extra));
    // The receive timestamp records turn off the fast path.
    (cfg.tx_timestamp_phases, cfg.rx_timestamp_ranges) = (3, 7);
    let records = cfg.tcp.connection_charge(3, 7).unwrap() - cfg.tcp.connection_charge(0, 0).unwrap();
    let limit = default + 2 * (extra + 4 * records) - 2 * FAST_PATH_STORE_BYTES;
    assert_eq!(cfg.memory_for_config(1, 1, &io), Some(limit));
    io.chunk_pool = Some(TestChunkPool::new(65_536, usize::MAX));
    assert_eq!(cfg.memory_for_config(1, 1, &io), Some(limit - 2 * 64 * 65_536));
}

#[test]
fn configured_mss_and_tcp_timestamps_change_the_cost_of_a_full_receive_buffer() {
    let io = port(65_536);
    let mut cfg = config(4);
    let receive = 65_536usize;
    // One octet to send keeps the ledgers the same size for all three segment lengths.
    let held = |c: &NetworkConfig| c.memory_for_config(1, receive, &io).unwrap() / 2 - c.buffer_budget(4, &io).unwrap();
    let rest = held(&cfg) - 4 * 2 * receive;
    cfg.tcp.connection.mss = 1_000;
    for (timestamps, segment) in [(true, 988), (false, 1_000)] {
        cfg.tcp.connection.timestamps = timestamps;
        assert_eq!(held(&cfg), rest + 4 * (receive * (2_368 + 192)).div_ceil(segment));
    }
}

#[test]
fn configured_limit_checks_the_family_mtu_and_rejects_overflow() {
    let io = port(65_536);
    for (address, min) in [("10.0.0.1", 68), ("fd00::1", 1280)] {
        for mtu in [0, min - 1, min, 65_535, 65_536, u32::MAX] {
            let mut cfg = NetworkConfig::new(address.parse().unwrap(), mtu, 0);
            cfg.link = config(1).link;
            assert_eq!(cfg.memory_for_config(1, 1, &io).is_some(), (min..=65_535).contains(&mtu));
        }
    }
    let max = usize::MAX;
    for cfg in [
        config(max),
        NetworkConfig { reassembly_datagrams: max, ..config(1) },
        NetworkConfig { retained_receive_packets: Some(max), ..config(1) },
        NetworkConfig { icmp_output_messages: max, ..config(1) },
        NetworkConfig { icmp_output_messages: max / 1_480 / 2, ..config(1) },
        NetworkConfig { tx_timestamp_phases: max, ..config(1) },
        NetworkConfig { rx_timestamp_ranges: max, ..config(1) },
    ] {
        assert_eq!(cfg.memory_for_config(1, 1, &io), None);
    }
    assert_eq!(config(1).memory_for_config(max, 1, &io), None);
    assert_eq!(config(1).memory_for_config(1, max, &io), None);
}

/// Every connection of the server has a full send and a full receive buffer, in writes of one chunk that
/// take turns. The server never uses more than its low threshold, below which tuned buffers still grow.
#[test]
fn full_buffers_of_every_connection_stay_below_the_low_threshold() {
    for (i, (connections, size)) in [(4, 4 << 20), (64, 64 << 10)].into_iter().enumerate() {
        for (j, chunk) in [16 << 10, 64 << 10].into_iter().enumerate() {
            let what = format!("{connections} x {size}, chunks of {chunk}");
            let limit = NetworkConfig::memory_for(1500, connections, size, size, &port(chunk)).unwrap();
            let common = |cfg: &mut NetworkConfig| {
                cfg.tcp.max_connections = connections;
                let c = &mut cfg.tcp.connection;
                (c.send_capacity, c.send_capacity_max) = (size, 0);
            };
            let mut h = FastPathHarness::builder()
                .port(8_200 + 2 * i as u16 + j as u16)
                .server_rx_truesize(FRAME)
                .server_pool(TestChunkPool::that_keeps_chunks(chunk, usize::MAX))
                .connect(false)
                .whole_limit()
                .build_with(
                    |cfg| {
                        common(cfg);
                        cfg.tcp.max_buffer_bytes = 1 << 30;
                        (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (65_536, 0);
                    },
                    |cfg| {
                        common(cfg);
                        cfg.tcp.max_buffer_bytes = limit;
                        (cfg.tcp.connection.receive_capacity, cfg.tcp.connection.receive_capacity_max) = (size, 0);
                    },
                );
            let pairs = connect_all(&mut h, connections);
            assert_eq!(h.server.config.tcp.max_buffer_bytes, limit);
            let low = thresholds(limit, h.server.config.fixed_stores(&port(chunk)).unwrap()).0 - in_advance(&h.server.config, &port(chunk));
            let data = vec![7; chunk];
            let (mut peak, mut idle) = (0, 0);
            while idle < 200 {
                let mut taken = 0;
                for &(c, s) in &pairs {
                    taken += h.server.try_write(s, &data, crate::WriteOptions::default()).map_or(0, |w| w.accepted);
                    taken += h.client.try_write(c, &data, crate::WriteOptions::default()).map_or(0, |w| w.accepted);
                }
                idle = if taken == 0 { idle + 1 } else { 0 };
                h.step(100);
                peak = peak.max(h.server.stack_counters().buffer_bytes);
            }
            for &(_, s) in &pairs {
                let info = h.server.transport_info(s).unwrap();
                let queued = info.unacked as usize * 1_448 + info.notsent_bytes as usize;
                assert!(queued + 1_448 > size, "{what}: {queued} octets queued");
                let mut unread = 0;
                let mut out = vec![0; size];
                while let Ok(n) = h.server.try_read_len(s, &mut out) && n != 0 { unread += n; }
                assert!(unread + 2 * 1_448 > size, "{what}: {unread} octets unread");
            }
            let counters = h.server.stack_counters();
            assert!(peak <= low, "{what}: {peak} of {low}");
            assert_eq!((counters.memory_pressures, counters.memory_throttled_writes), (0, 0), "{what}");
        }
    }
}

/// The same for each connection of three members of a group, whose limit is worked out as
/// [`SharedFlowLimits::buffer_memory`] says. Each member has a peer of its own.
#[test]
fn full_buffers_of_every_member_stay_below_the_low_threshold_of_the_group() {
    const MEMBERS: usize = 3;
    const CHUNK: usize = 64 << 10;
    for (i, (connections, size)) in [(4, 4 << 20), (64, 64 << 10)].into_iter().enumerate() {
        let what = format!("{MEMBERS} x {connections} x {size}");
        let one = NetworkConfig::memory_for(1500, connections, size, size, &port(CHUNK)).unwrap();
        let mut limits = SharedFlowLimits::new(MEMBERS, 256, 2_048, 64, ntcp::BufferMemory { low: 0, pressure: 0, high: 0 });
        let high = limits.members * (one + 2 * (limits.inbox_packets + 1) * limits.packet_bytes + 2 * limits.memory_batch_bytes);
        limits.buffer_memory = ntcp::BufferMemory { low: high / 2, pressure: high / 3 * 2, high };
        let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
        let sizes = |cfg: &mut NetworkConfig, receive| {
            (cfg.tcp.max_connections, cfg.tcp.max_buffer_bytes) = (connections, 1 << 30);
            let c = &mut cfg.tcp.connection;
            (c.send_capacity, c.send_capacity_max, c.receive_capacity, c.receive_capacity_max) = (size, 0, receive, 0);
        };
        let mut members: Vec<_> = (0..MEMBERS as u8).map(|k| {
            let mut h = FastPathHarness::builder()
                .port(8_220 + i as u16).server_flows(Some(flows.clone())).server_member(k)
                .server_rx_truesize(FRAME).server_pool(TestChunkPool::that_keeps_chunks(CHUNK, usize::MAX)).connect(false).whole_limit()
                .build_with(|cfg| sizes(cfg, 65_536), |cfg| sizes(cfg, size));
            let pairs = connect_all(&mut h, connections);
            (h, pairs)
        }).collect();
        let (data, mut peak, mut idle) = (vec![7; CHUNK], 0, 0);
        while idle < 200 {
            let mut taken = 0;
            for (h, pairs) in &mut members {
                for &(c, s) in &*pairs {
                    taken += h.server.try_write(s, &data, crate::WriteOptions::default()).map_or(0, |w| w.accepted);
                    taken += h.client.try_write(c, &data, crate::WriteOptions::default()).map_or(0, |w| w.accepted);
                }
                h.step(100);
                peak = peak.max(flows.buffer_memory().buffer_bytes());
            }
            idle = if taken == 0 { idle + 1 } else { 0 };
        }
        for (h, pairs) in &mut members {
            for &(_, s) in &*pairs {
                let info = h.server.transport_info(s).unwrap();
                let queued = info.unacked as usize * 1_448 + info.notsent_bytes as usize;
                let mut out = vec![0; size];
                let mut unread = 0;
                while let Ok(n) = h.server.try_read_len(s, &mut out) && n != 0 { unread += n; }
                assert!(queued + 1_448 > size && unread + 2 * 1_448 > size, "{what}: {queued} octets queued, {unread} unread");
            }
            let counters = h.server.stack_counters();
            assert_eq!((counters.memory_pressures, counters.memory_throttled_writes, counters.memory_refused_growths), (0, 0, 0), "{what}");
        }
        assert!(peak <= high / 2, "{what}: {peak} of {}", high / 2);
    }
}

/// Every write lies in two chunks, because the first was short. The connections become slow one after
/// another: a slow one keeps both chunks of each write, the others' data in them is soon gone.
#[test]
fn slow_connections_beside_fast_ones_stay_below_the_low_threshold() {
    const CHUNK: usize = 16 << 10;
    let (send, receive) = (4 << 20, 64 << 10);
    let mut io = port(CHUNK);
    io.burst_supported = false;
    let limit = NetworkConfig::memory_for(1500, 4, send, receive, &io).unwrap();
    let sizes = |cfg: &mut NetworkConfig, limit| {
        (cfg.tcp.max_connections, cfg.tcp.max_buffer_bytes) = (4, limit);
        let c = &mut cfg.tcp.connection;
        (c.send_capacity, c.send_capacity_max, c.receive_capacity, c.receive_capacity_max) = (send, 0, receive, 0);
    };
    let mut h = FastPathHarness::builder()
        .port(8_210)
        .burst(false)
        .server_rx_truesize(FRAME)
        .server_pool(TestChunkPool::that_keeps_chunks(CHUNK, usize::MAX))
        .connect(false)
        .whole_limit()
        .build_with(|cfg| sizes(cfg, 1 << 30), |cfg| sizes(cfg, limit));
    let pairs = connect_all(&mut h, 4);
    assert_eq!(h.server.config.tcp.max_buffer_bytes, limit);
    let low = thresholds(limit, h.server.config.fixed_stores(&io).unwrap()).0;
    let (data, mut out, mut peak) = (vec![7; CHUNK], vec![0; receive], 0);
    let write = |h: &mut FastPathHarness, s, n| h.server.try_write(s, &data[..n], crate::WriteOptions::default()).map_or(0, |w| w.accepted);
    assert_eq!(write(&mut h, pairs[0].1, 1_000), 1_000);
    for slow in 0..pairs.len() {
        while write(&mut h, pairs[slow].1, CHUNK) != 0 {
            for &(c, s) in &pairs[slow + 1..] {
                write(&mut h, s, CHUNK);
                for _ in 0..60 {
                    h.step(20);
                    while h.client.try_read_len(c, &mut out).is_ok_and(|n| n != 0) {}
                }
            }
            peak = peak.max(h.server.stack_counters().buffer_bytes);
        }
    }
    let counters = h.server.stack_counters();
    // More than one chunk for each written: what this is about did happen.
    assert!(peak > 4 * send * 3 / 2 && peak <= low, "{peak} of {low}");
    assert_eq!((counters.memory_pressures, counters.memory_throttled_writes), (0, 0));
}

fn connect_all(h: &mut FastPathHarness, connections: usize) -> Vec<(ConnId, ConnId)> {
    let mut pairs = Vec::new();
    for _ in 0..connections {
        let c = h.client.connect(h.peer_addr).unwrap();
        let s = (0..100).find_map(|_| { h.step(1_000); h.server.accept(h.listener).ok() }).expect("no handshake");
        pairs.push((c, s));
    }
    let now = h.tick(1_000);
    h.client.drive_step(now, BUDGET);
    h.server.drive_step(now, BUDGET);
    pairs
}
