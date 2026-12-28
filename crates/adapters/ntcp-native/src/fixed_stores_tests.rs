//! What a network allocates for itself counts against the program's limit.
use super::*;
use crate::test_support::{BUDGET, Queue, Stepped, TestIo, TestIoStats, read_all_len, refuse};

fn config(connections: usize) -> NetworkConfig {
    let mut config = NetworkConfig::new([10, 0, 0, 1].into(), 1500, 256 << 20);
    config.tcp.max_connections = connections;
    config.link = Link::Ethernet { local_mac: [2, 0, 0, 0, 0, 1], next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 2]) };
    config
}

fn port() -> TestIo { TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new()) }

#[test]
fn the_stores_count_from_the_start_as_the_allocator_gave_them() {
    for (connections, burst) in [(16, true), (1_024, true), (16, false)] {
        let mut io = port();
        io.burst_supported = burst;
        let config = config(connections);
        let (stores, reassembly) = (config.fixed_stores(&io).unwrap(), config.reassembly().unwrap());
        let (network, kept) = refuse::kept(|| Network::new(config.clone(), io, [1; 32], 0).unwrap());
        // Reassembly takes its memory as fragments arrive. What isn't a store are two flags per connection at most
        // and a name.
        let more = kept - (stores - reassembly.buffered_bytes) as isize;
        assert!((0..=2 * connections as isize + 32).contains(&more), "{more} octets more, {connections} connections, fast path {burst}");
        let idle = config.buffer_budget(0, network.backend()).unwrap() - stores;
        assert_eq!(network.stack_counters().buffer_bytes, stores + idle);
        network.assert_charge_balanced();
    }
}

#[test]
fn a_limit_without_room_for_the_stores_and_one_connection_is_refused() {
    let mut config = config(16);
    let needed = config.buffer_budget(1, &port()).unwrap();
    assert!(needed > config.fixed_stores(&port()).unwrap());
    for limit in [0, 1, needed - 1] {
        config.tcp.max_buffer_bytes = limit;
        let error = Network::new(config.clone(), port(), [1; 32], 0).err().unwrap();
        assert!(matches!(error, Error::LimitTooSmall { limit: l, needed: n } if (l, n) == (limit, needed)), "{error:?}");
        let text = error.to_string();
        for part in ["tcp.max_buffer_bytes", &limit.to_string(), &needed.to_string(), "NetworkConfig::memory_for"] {
            assert!(text.contains(part), "{part} is missing: {text}");
        }
    }
    // One octet more: a request and its reply get through.
    config.tcp.max_buffer_bytes = needed;
    let mut p = Pair::new(config);
    let mut got = [vec![], vec![]];
    p.client.write_whole(p.c, b"request", WriteOptions::default());
    p.drive_until(|p| { got[0].extend(read_all_len(&mut p.server, p.s)); got[0] == b"request" });
    p.server.write_whole(p.s, b"reply", WriteOptions::default());
    p.drive_until(|p| { got[1].extend(read_all_len(&mut p.client, p.c)); got[1] == b"reply" });
    assert!(p.server.stack_counters().buffer_bytes <= needed);
}

#[test]
fn a_member_gives_its_stores_back_when_it_goes() {
    let limits = SharedFlowLimits::new(2, 1, 1500, 1, ntcp::BufferMemory { low: 1 << 28, pressure: 1 << 29, high: 1 << 30 });
    let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
    let member = |k: u8| {
        let mut config = config(16);
        config.local_address = [10, 0, 0, 1 + k].into();
        Network::with_shared_flows(config, port(), [k; 32], 0, None, &flows, k.into()).unwrap()
    };
    // Beside the inboxes, of two places each.
    let count = || flows.buffer_memory().buffer_bytes() - 2 * 2 * 1500;
    let first = member(0);
    let one = first.stack_counters().buffer_bytes;
    assert!(one > first.config().fixed_stores(first.backend()).unwrap());
    let alone = count();
    let second = member(1);
    assert!(count() >= alone + second.config().fixed_stores(second.backend()).unwrap());
    drop(second);
    assert!(count() <= alone);
    drop(first);
    assert_eq!(count(), 0);
}

/// The network under test and a peer with plenty of memory, connected.
struct Pair {
    server: Network<TestIo>,
    client: Network<TestIo>,
    s: ConnId,
    c: ConnId,
    now: u64,
}

impl Pair {
    fn new(config: NetworkConfig) -> Self { Self::with_chunks(config, false) }

    /// `heap`: the network's chunks come from the heap.
    fn with_chunks(config: NetworkConfig, heap: bool) -> Self {
        let mut peer = config.clone();
        (peer.local_address, peer.tcp.max_buffer_bytes) = ([10, 0, 0, 2].into(), 1 << 30);
        peer.link = Link::Ethernet { local_mac: [2, 0, 0, 0, 0, 2], next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 1]) };
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let io = |from: &Queue, to: &Queue| TestIo::new(from, to, TestIoStats::new());
        let mut server_io = io(&to_server, &to_client);
        server_io.heap_chunks = heap;
        let mut server = Network::new(config, server_io, [1; 32], 0).unwrap();
        let mut client = Network::new(peer, io(&to_client, &to_server), [2; 32], 0).unwrap();
        let listener = server.listen(80, 1).unwrap();
        let c = client.connect(([10, 0, 0, 1], 80).into()).unwrap();
        for step in 1..100 {
            client.drive_step(step * 1_000, BUDGET);
            server.drive_step(step * 1_000, BUDGET);
            if let Ok(s) = server.accept(listener) { return Self { server, client, s, c, now: step * 1_000 }; }
        }
        panic!("no connection");
    }

    #[track_caller]
    fn drive_until(&mut self, mut done: impl FnMut(&mut Self) -> bool) {
        for _ in 0..10_000 {
            self.now += 1_000;
            self.client.drive_step(self.now, BUDGET);
            self.server.drive_step(self.now, BUDGET);
            if done(self) { return; }
        }
        panic!("not done after 10 s");
    }
}

const LEFT: usize = 4 << 20;

#[test]
fn default_thresholds_are_shares_of_what_the_stores_leave() {
    // Where pressure begins and ends when something else than connections fills the limit.
    let thresholds = |low, pressure| {
        let mut config = config(16);
        let stores = config.fixed_stores(&port()).unwrap();
        config.tcp.max_buffer_bytes = stores + LEFT;
        (config.tcp.buffer_low_bytes, config.tcp.buffer_pressure_bytes) = (low, pressure);
        let mut network = Network::new(config, port(), [1; 32], 0).unwrap();
        assert!(!network.stack_counters().memory_pressure);
        let idle = network.endpoint.buffer_bytes() - network.icmp_charge;
        let mut pressed_at = |bytes: usize| {
            network.endpoint.set_embedding_charge(bytes - idle);
            network.endpoint.memory_pressure()
        };
        // The least charge that does it, and from there the most that ends it.
        let search = |mut no: usize, mut yes: usize, test: &mut dyn FnMut(usize) -> bool| {
            while no.abs_diff(yes) > 1 { let mid = no.midpoint(yes); if test(mid) { yes = mid } else { no = mid } }
            yes
        };
        let begins = search(idle, stores + LEFT, &mut |bytes| { pressed_at(idle); pressed_at(bytes) });
        let ends = search(begins, idle, &mut |bytes| { pressed_at(begins); !pressed_at(bytes) });
        (stores, begins, ends)
    };
    let (stores, begins, ends) = thresholds(None, None);
    let share = |of: usize| of / 3 * 2 + of % 3 * 2 / 3;
    assert_eq!((begins, ends), (stores + share(LEFT) + 1, stores + LEFT / 2));
    // What the program sets counts everything.
    let (_, begins, ends) = thresholds(Some(stores + 100_000), Some(stores + 200_000));
    assert_eq!((begins, ends), (stores + 200_001, stores + 100_000));
    // If it sets only one, the other stays a share of the whole limit: less than the stores here.
    let mut config = config(16);
    (config.tcp.max_buffer_bytes, config.tcp.buffer_low_bytes) = (stores + LEFT, Some(1 << 20));
    assert!(share(stores + LEFT) < stores);
    assert!(Network::new(config, port(), [1; 32], 0).unwrap().stack_counters().memory_pressure);
}

#[test]
fn buffers_grow_with_a_limit_just_above_the_stores() {
    let mut config = config(16);
    config.tcp.max_buffer_bytes = config.fixed_stores(&port()).unwrap() + LEFT;
    let mut p = Pair::new(config);
    assert!(!p.server.stack_counters().memory_pressure);
    let (before, data) = (p.server.buffer_capacities(p.s).unwrap().0, vec![7; 2 << 20]);
    let (mut sent, mut got) = (0, 0);
    p.drive_until(|p| {
        if sent < data.len() && let Ok(report) = p.server.try_write(p.s, &data[sent..], WriteOptions::default()) { sent += report.accepted; }
        got += read_all_len(&mut p.client, p.c).len();
        got == data.len()
    });
    let counters = p.server.stack_counters();
    assert!(p.server.buffer_capacities(p.s).unwrap().0 > before, "the send buffer stays at {before} octets");
    assert_eq!((counters.memory_pressures, counters.memory_throttled_writes), (0, 0));
}

/// A network whose device copies keeps up to 64 empty chunks from the heap after a large write. They are there without
/// a connection's data in them, so they have to count from the start: else others could take their room.
#[test]
fn chunks_kept_for_reuse_count_as_the_allocator_has_them() {
    const DATA: usize = 3 << 20;
    let config = config(16);
    let mut p = Pair::with_chunks(config, true);
    let data = vec![7; DATA];
    let (mut sent, mut got) = (0, 0);
    let ((), kept) = refuse::kept(|| {
        p.server.set_send_buffer(p.s, 2 * DATA).unwrap();
        p.drive_until(|p| {
            while sent < DATA && let Ok(report) = p.server.try_write(p.s, &data[sent..], WriteOptions::default()) { sent += report.accepted; }
            got += read_all_len(&mut p.client, p.c).len();
            got == DATA && p.server.transport_info(p.s).unwrap().send_used == 0
        });
    });
    // Nothing is queued or unread any more at either end, but the chunks are still there, all that may be.
    let source = p.server.backend().tx_chunk_source();
    let most = source.kept_bytes();
    assert_eq!((source.chunk_size(), most), (16_384, 64 * 16_384));
    assert!((most as isize..most as isize + 65_536).contains(&kept), "{kept} octets more than before the write");
    let stores = p.server.config().fixed_stores(p.server.backend()).unwrap();
    assert_eq!(stores, p.server.config().fixed_stores(&port()).unwrap() + most);
    assert!(p.server.stack_counters().buffer_bytes >= stores);
    p.server.assert_charge_balanced();
}

#[test]
fn buffer_memory_reports_defaults_after_fixed_stores() {
    let mut config = config(16);
    let stores = config.fixed_stores(&port()).unwrap();
    assert!(stores > 0);
    config.tcp.max_buffer_bytes = stores + LEFT;
    let network = Network::new(config, port(), [1; 32], 0).unwrap();
    let tcp = &network.config().tcp;
    assert_eq!((tcp.buffer_low_bytes, tcp.buffer_pressure_bytes), (None, None));
    let expected = BufferMemory { low: stores + LEFT / 2, pressure: stores + 2 * LEFT / 3, high: stores + LEFT };
    assert_eq!(network.buffer_memory(), expected);
}

#[test]
fn buffer_memory_reports_explicit_local_thresholds() {
    let mut config = config(16);
    config.tcp.buffer_low_bytes = Some(64 << 20);
    config.tcp.buffer_pressure_bytes = Some(128 << 20);
    let expected = config.tcp.buffer_memory();
    let network = Network::new(config, port(), [1; 32], 0).unwrap();
    assert_eq!(network.buffer_memory(), expected);
}

#[test]
fn buffer_memory_reports_the_group_thresholds() {
    let memory = BufferMemory { low: 1 << 28, pressure: 1 << 29, high: 1 << 30 };
    let limits = SharedFlowLimits::new(2, 1, 1500, 1, memory);
    let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
    let network = Network::with_shared_flows(config(16), port(), [1; 32], 0, None, &flows, 0).unwrap();
    assert_ne!(network.config().tcp.buffer_memory(), memory);
    assert_eq!(network.buffer_memory(), memory);
}
