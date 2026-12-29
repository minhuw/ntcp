//! The limit of a group covers its inboxes, what its members have for themselves, and what their devices hold.
use super::*;
use crate::test_support::{
    BUDGET, CLIENT_MAC, FastPathHarness, Queue, SERVER_MAC, Stepped, TestChunkPool, TestIo, TestIoStats, default_bulk_tso_caps, drain_all_events,
    read_all_len, refuse,
};

const CHUNK: usize = 16_384;
/// 64 places of 2,048 octets for each of two members, and one more for the packet that is being read.
const INBOXES: usize = 2 * 65 * 2_048;

fn config(member: u8) -> NetworkConfig {
    let mut config = NetworkConfig::new([10, 0, 0, 1 + member].into(), 1500, 1);
    config.tcp.max_connections = 16;
    config.link = Link::Ethernet { local_mac: [2, 0, 0, 0, 0, 1], next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 2]) };
    config
}
fn port() -> TestIo { TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new()) }
fn group(members: usize, high: usize) -> Result<SharedFlows> {
    let memory = ntcp::BufferMemory { low: high - 2, pressure: high - 1, high };
    SharedFlows::new(FlowOwnership::ByAddress, SharedFlowLimits { memory_batch_bytes: 0, ..SharedFlowLimits::new(members, 64, 2_048, 64, memory) })
}
fn join(flows: &SharedFlows, member: u8) -> Result<Network<TestIo>> {
    Network::with_shared_flows(config(member), port(), [member; 32], 0, None, flows, member.into())
}
#[track_caller]
fn refused<T>(result: Result<T>) -> (usize, usize) {
    match result.err() { Some(Error::LimitTooSmall { limit, needed }) => (limit, needed), other => panic!("{other:?}") }
}

/// `members` with places for 128 connections at a limit of the inboxes, what each needs for `connections` of them, and
/// `more`. Each takes 1 MiB in advance if it may.
fn small(members: usize, connections: usize, more: impl Fn(usize) -> usize) -> (SharedFlows, impl Fn(u8) -> Result<Network<TestIo>>) {
    let config = |member| { let mut config = config(member); config.tcp.max_connections = 128; config };
    let needed = |n| config(0).buffer_budget(n, &port()).unwrap();
    let high = members * (65 * 2_048 + needed(connections)) + more(members * (needed(connections) - config(0).fixed_stores(&port()).unwrap()));
    let memory = ntcp::BufferMemory { low: high - 2, pressure: high - 1, high };
    let flows = SharedFlows::new(FlowOwnership::ByAddress, SharedFlowLimits::new(members, 64, 2_048, 64, memory)).unwrap();
    (flows.clone(), move |m| Network::with_shared_flows(config(m), port(), [m; 32], 0, None, &flows, m.into()))
}
/// How many of `n` connections open.
fn open(network: &mut Network<TestIo>, n: usize) -> usize {
    (0..n).take_while(|_| network.connect(([10, 0, 0, 99], 80).into()).is_ok()).count()
}

#[test]
fn buffer_memory_reports_group_thresholds_even_when_reserves_leave_less() {
    let flows = group(2, 1 << 30).unwrap();
    let configured = flows.buffer_memory().buffer_memory();
    let mut network = join(&flows, 0).unwrap();
    assert_eq!(network.buffer_memory(), configured);
    assert_eq!(open(&mut network, 1), 1);
    let reserved = network.buffer_reserve_bytes();
    assert!(configured.high - reserved < configured.low);
    assert_eq!(network.buffer_memory(), configured, "{reserved} bytes reserved");
}

/// Nobody takes room in advance that a member will need which isn't there yet: each one joins and opens its connections
/// before the next one comes, and none is driven.
#[test]
fn members_join_one_after_the_other_while_the_others_have_connections() {
    let (_flows, join) = small(8, 32, |_| 0);
    let mut all = Vec::new();
    for member in 0..8 {
        all.push(join(member).unwrap());
        assert_eq!(open(all.last_mut().unwrap(), 32), 32, "member {member}");
    }
}

/// When a member has gone, the others give back what they have in advance with their next drive, for the one that comes
/// in its place.
#[test]
fn nothing_is_held_in_advance_while_a_member_is_missing() {
    let (flows, join) = small(3, 32, |rest| 3 * rest);
    let mut all: Vec<_> = (0..3).map(|member| join(member).unwrap()).collect();
    for network in &mut all { assert_eq!(open(network, 32), 32); }
    drop(all.pop());
    let needed = 3 * 65 * 2_048 + 2 * all[0].config.buffer_budget(32, &all[0].io).unwrap();
    let used = || flows.buffer_memory().buffer_bytes();
    assert!(used() > needed, "nothing in advance");
    for network in &mut all { network.drive_step(1_000, BUDGET); }
    assert!(used() <= needed, "{} octets more than two members need", used() - needed);
}

/// All members together take at most an eighth in advance of what the inboxes and stores leave. So with a seventh more
/// than they need nobody waits for another one to be driven. With 128 connections each, 1 MiB for the first one would
/// be there, but then not enough for the second one.
#[test]
fn all_connections_open_at_a_limit_just_above_the_stores() {
    for n in [32, 128] {
        let (_flows, join) = small(2, n, |rest| rest.div_ceil(7));
        let mut all = [join(0).unwrap(), join(1).unwrap()];
        assert_eq!([open(&mut all[0], n), open(&mut all[1], n)], [n; 2]);
    }
}

/// Not even the limit's last octet is missing for what the members allocate for themselves.
#[test]
fn the_sum_of_what_the_members_need_is_enough_to_build_them() {
    let (flows, join) = small(3, 0, |_| 0);
    let all: Vec<_> = (0..3).map(|member| join(member).unwrap()).collect();
    assert!(all.len() == 3 && flows.buffer_memory().buffer_bytes() <= flows.buffer_memory().buffer_memory().high);
}

#[test]
fn inboxes_and_stores_come_off_the_limit_or_are_refused() {
    let (flows, kept) = refuse::kept(|| group(2, 1 << 30).unwrap());
    // What isn't a place are flags.
    assert!(flows.buffer_memory().buffer_bytes() == INBOXES && (0..=8).contains(&(kept - INBOXES as isize)), "{kept} octets");
    assert_eq!(refused(group(2, INBOXES - 1)), (INBOXES - 1, INBOXES));
    // A sole member has no inbox.
    let (flows, kept) = refuse::kept(|| group(1, 1 << 30).unwrap());
    assert!(flows.buffer_memory().buffer_bytes() == 0 && (0..=8).contains(&kept), "{kept} octets");

    // A sole member needs room for a connection as well, as nobody else gives any back.
    let needed = |connections| config(0).buffer_budget(connections, &port()).unwrap();
    for (members, inboxes, needed) in [(1, 0, needed(1)), (2, INBOXES, needed(0))] {
        for high in [inboxes + (4 << 10), inboxes + needed - 1] {
            let flows = group(members, high).unwrap();
            assert_eq!(refused(join(&flows, 0)), (high, inboxes + needed));
            assert_eq!(flows.buffer_memory().buffer_bytes(), inboxes);
        }
        let flows = group(members, inboxes + needed).unwrap();
        let mut network = join(&flows, 0).unwrap();
        assert_eq!(network.connect(([10, 0, 0, 9], 80).into()).is_ok(), members == 1);
        drop(network);
        assert_eq!(flows.buffer_memory().buffer_bytes(), inboxes);
    }
    // What the first one has isn't there for the second one, until it has gone.
    let first = join(&group(2, 1 << 30).unwrap(), 0).unwrap().buffer_share();
    let high = INBOXES + first + needed(0) - 1;
    let flows = group(2, high).unwrap();
    let network = join(&flows, 0).unwrap();
    assert_eq!(refused(join(&flows, 1)), (high, high + 1));
    assert_eq!(flows.buffer_memory().buffer_bytes(), INBOXES + first);
    drop(network);
    drop(join(&flows, 1).unwrap());
    assert_eq!(flows.buffer_memory().buffer_bytes(), INBOXES);
}

/// Two members of a group with `room` beside the inboxes and their stores, and a peer for each. The first one is the
/// harness's server, whose device keeps the chunks that it sends.
struct Two { h: FastPathHarness, a: (ConnId, ConnId), b: Network<TestIo>, peer: Network<TestIo>, ends: (ConnId, ConnId), flows: SharedFlows }

impl Two {
    fn new(port: u16, room: usize) -> Self {
        let harness = |port, flows| {
            FastPathHarness::builder()
                .connect(false).port(port).server_flows(flows).server_tso(Some(default_bulk_tso_caps(true))).server_chunks(CHUNK, 4_096)
                .build_with(
                    |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
                    |cfg| (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (262_144, 0),
                )
        };
        let stores = { let h = harness(port, None); h.server.config.fixed_stores(&h.server.io).unwrap() };
        let flows = group(2, INBOXES + 2 * stores + room).unwrap();
        let mut h = harness(port, Some(flows.clone()));
        let (to_b, to_peer) = (Queue::default(), Queue::default());
        let mut b_io = TestIo::new(&to_b, &to_peer, TestIoStats::new());
        b_io.chunk_pool = Some(TestChunkPool::new(CHUNK, 4_096));
        let b_config = NetworkConfig { local_address: [10, 99, 0, 3].into(), ..h.server.config.clone() };
        let mut b = Network::with_shared_flows(b_config, b_io, [5; 32], 0, None, &flows, 1).unwrap();
        let mut config = h.client.config.clone();
        config.local_address = [10, 99, 0, 9].into();
        config.link = Link::Ethernet { local_mac: CLIENT_MAC, next_hop: EthernetNextHop::Fixed(SERVER_MAC) };
        let mut peer = Network::new(config, TestIo::new(&to_peer, &to_b, TestIoStats::new()), [8; 32], 0).unwrap();
        let a = h.connect_n(1, true)[0];
        let listener = b.listen(80, 1).unwrap();
        let c = peer.connect(([10, 99, 0, 3], 80).into()).unwrap();
        let s = loop {
            let now = h.tick(1_000);
            peer.drive_step(now, BUDGET);
            b.drive_step(now, BUDGET);
            if let Ok(s) = b.accept(listener) { break s; }
            assert!(h.now < 30_000_000);
        };
        Self { h, a, b, peer, ends: (c, s), flows }
    }

    fn flows_woken(&self, member: usize) -> bool { self.flows.woken(member) }
    fn held(&self) -> usize { self.h.server.endpoint.tx_store().arena().held() }

    /// The first one sends until it has nearly all the room, all of it is acknowledged, and its device still has it.
    fn first_one_sends(&mut self, bytes: usize) {
        self.h.server_stats.hold_chunks.set(true);
        let (data, mut sent, mut got) = (vec![7; bytes], 0, 0);
        while got < bytes {
            if let Ok(write) = self.h.server.try_write(self.a.1, &data[sent..], WriteOptions::default()) { sent += write.accepted; }
            self.h.step(1_000);
            got += read_all_len(&mut self.h.client, self.a.0).len();
        }
        for _ in 0..3 { self.h.step(1_000); drain_all_events(&mut self.h.server); }
        assert_eq!(self.h.server.transport_info(self.a.1).unwrap().send_used, 0);
        assert!(self.held() > bytes / 2 && self.held() <= bytes + 4 * CHUNK, "{} held", self.held());
    }

    /// The second one always has data for `ms` ms. How much of it arrives.
    fn second_one_sends(&mut self, ms: u64, mut each: impl FnMut(&mut Self, u64)) -> usize {
        let (data, mut got) = (vec![9; 262_144], 0);
        for _ in 0..ms {
            let _ = self.b.try_write(self.ends.1, &data, WriteOptions::default());
            let now = self.h.tick(1_000);
            self.b.drive_step(now, BUDGET);
            self.peer.drive_step(now, BUDGET);
            got += read_all_len(&mut self.peer, self.ends.0).len();
            drain_all_events(&mut self.b);
            each(self, now);
        }
        got
    }
}

const ROOM: usize = 8 << 20;

/// A member that has nothing to do sleeps until its deadline. If its device is done after its last drive, only
/// another one makes the room anybody's, and the others may wait for it.
#[test]
fn a_member_that_sleeps_gives_the_room_of_its_device_back_if_somebody_is_short() {
    let sent = |sleeps: bool| {
        let mut two = Two::new(8_600, ROOM);
        two.first_one_sends(ROOM - 160_000);
        // Nobody is short of memory yet, so nothing wakes the first one.
        assert_eq!(two.h.server.next_deadline(), None);
        two.h.server_stats.hold_chunks.set(false);
        if !sleeps { two.h.step(1_000); }
        let mut drives = 0;
        let got = two.second_one_sends(500, |two, now| if two.h.server.next_deadline().is_some_and(|at| at <= now) {
            two.h.server.drive_step(now, BUDGET);
            drives += 1;
        });
        assert_eq!((two.held(), two.h.server.next_deadline()), (0, None));
        assert!(drives <= 4, "{drives} drives of a member with nothing to do");
        got
    };
    let (driven, sleeping) = (sent(false), sent(true));
    assert!(sleeping > driven / 10 * 9, "{sleeping} octets instead of {driven}");
}

/// The device keeps its chunks although the other one is short of memory, drive after drive. The first one looks about
/// once per ms, and not as often as the other one is refused. Once nobody is short it sleeps again.
#[test]
fn a_member_whose_device_keeps_its_chunks_looks_only_now_and_then() {
    let mut two = Two::new(8_604, ROOM);
    two.first_one_sends(ROOM - 160_000);
    let (data, mut drives) = (vec![9; 262_144], 0);
    for step in 0..400 {
        if step < 200 { let _ = two.b.try_write(two.ends.1, &data, WriteOptions::default()); }
        let now = two.h.tick(100);
        two.b.drive_step(now, BUDGET);
        two.peer.drive_step(now, BUDGET);
        read_all_len(&mut two.peer, two.ends.0);
        drain_all_events(&mut two.b);
        if two.h.server.next_deadline().is_some_and(|at| at <= now) {
            two.h.server.drive_step(now, BUDGET);
            drives += 1;
        }
    }
    let refused = two.b.stack_counters().memory_throttled_writes;
    assert!(refused > 50 && (10..=45).contains(&drives), "{drives} drives in 40 ms, {refused} writes refused in the first 20");
    assert!(two.held() != 0 && two.h.server.next_deadline().is_none());
    two.h.server_stats.hold_chunks.set(false);
}

/// A caller that sleeps without a deadline is woken through its file, but only once somebody is short of memory.
#[test]
fn a_member_that_sleeps_is_woken_through_its_file_only_if_somebody_is_short() {
    use std::io::Read;
    let mut two = Two::new(8_601, ROOM);
    let (mut woken, file) = std::io::pipe().unwrap();
    two.h.server.set_neighbor_wake_fd(file.into()).unwrap();
    two.first_one_sends(ROOM - 160_000);
    let asleep = |two: &Two| !two.flows_woken(0);
    let now = two.h.tick(1_000);
    two.h.server.drive_step(now, BUDGET);
    assert!(two.held() != 0 && two.h.server.next_deadline().is_none() && asleep(&two));
    // The second one has enough.
    let small = vec![1; 10_000];
    two.b.write_whole(two.ends.1, &small, WriteOptions::default());
    for _ in 0..20 {
        let now = two.h.tick(1_000);
        two.b.drive_step(now, BUDGET);
        two.peer.drive_step(now, BUDGET);
        read_all_len(&mut two.peer, two.ends.0);
        assert!(asleep(&two) && two.h.server.next_deadline().is_none());
    }
    // Now it hasn't.
    two.h.server_stats.hold_chunks.set(false);
    let _ = two.b.try_write(two.ends.1, &vec![1; 262_144], WriteOptions::default());
    let now = two.h.tick(1);
    two.b.drive_step(now, BUDGET);
    assert!(!asleep(&two));
    assert_eq!(woken.read(&mut [0; 64]).unwrap(), 8);
    two.h.server.drive_step(now, BUDGET);
    assert_eq!((two.held(), two.h.server.next_deadline()), (0, None));
}

/// The first one goes while its device still holds chunks. If the device lets go only later, their octets stay in the
/// group's count until then, and the other one gets them as soon as it is short of memory. A device that lets go when
/// it is dropped leaves nothing.
#[test]
fn what_the_device_of_a_dropped_member_holds_counts_until_it_is_back() {
    for later in [true, false] {
        let mut two = Two::new(8_602, ROOM);
        two.first_one_sends(ROOM - (1 << 20));
        let (held, flows) = (two.held(), two.flows.clone());
        let chunks = if later { std::mem::take(&mut two.h.server.io.device_chunks) } else { Vec::new() };
        // What the harness checks at the end isn't so here.
        two.h.server_stats.fail_reclaim.set(true);
        let Two { h, mut b, mut peer, ends, .. } = two;
        let mut now = h.now;
        let pool = h.server_pool.clone().unwrap();
        drop(h);
        let count = || flows.buffer_memory().buffer_bytes();
        let left = if later { held } else { 0 };
        assert_eq!((count(), pool.live() * CHUNK), (INBOXES + b.buffer_share() + left, left));
        let high = flows.buffer_memory().buffer_memory().high;
        let mut send = |b: &mut Network<TestIo>, bytes: usize| {
            let (data, mut sent, mut got) = (vec![9; bytes], 0, 0);
            let end = now + 5_000_000;
            while got < bytes {
                assert!(now < end, "{got} of {bytes} octets");
                while sent < bytes && let Ok(write) = b.try_write(ends.1, &data[sent..], WriteOptions::default()) { sent += write.accepted; }
                now += 1_000;
                b.drive_step(now, BUDGET);
                peer.drive_step(now, BUDGET);
                got += read_all_len(&mut peer, ends.0).len();
                drain_all_events(b);
                // What is there of the first one's chunks is in the count, at each step.
                assert!(count() <= high && count() >= INBOXES + b.buffer_share() + pool.live() * CHUNK);
            }
        };
        // Enough for the room beside what the device still has.
        send(&mut b, 100_000);
        assert_eq!(count(), INBOXES + b.buffer_share() + left);
        // Its device lets go. Who isn't short doesn't ask.
        drop(chunks);
        assert_eq!((count(), pool.live()), (INBOXES + b.buffer_share() + left, 0));
        b.set_send_buffer(ends.1, 24 << 20).unwrap();
        send(&mut b, 24 << 20);
        assert_eq!(count(), INBOXES + b.buffer_share());
        drop(b);
        assert_eq!(count(), INBOXES);
    }
}

#[test]
fn a_bare_member_or_a_saved_group_can_collect_after_shared_flows_are_gone() {
    for joined in [true, false] {
        let mut two = Two::new(8_608, ROOM);
        two.first_one_sends(100_000);
        let pool = two.h.server_pool.clone().unwrap();
        let chunks = std::mem::take(&mut two.h.server.io.device_chunks);
        two.h.server_stats.fail_reclaim.set(true);
        let Two { h, b, flows, .. } = two;
        drop(b);
        let group = flows.buffer_memory().clone();
        let available = group.buffer_memory().high - INBOXES;
        let mut ep = Endpoint::new(Default::default(), [1; 32], 0, |_| true).unwrap();
        if joined { ep.share_buffer_memory(&group, 1).unwrap(); }
        drop(h);
        drop(flows);
        let held = pool.live() * CHUNK;
        assert!(held >= 100_000);
        assert_eq!(group.buffer_bytes(), INBOXES + held);
        // Either the original member is left alone, or the saved handle is
        // the only owner until a new member takes the departed sender's slot.
        if !joined { ep.share_buffer_memory(&group, 0).unwrap(); }
        drop(group);
        ep.poll_shared_memory();
        assert_eq!(ep.buffer_room(), available - held);
        assert!(ep.take(available - held + 1).is_none());
        drop(chunks);
        assert!(ep.poll_shared_memory() && !ep.poll_shared_memory());
        assert_eq!((ep.buffer_room(), pool.live()), (available, 0));
        let taken = ep.take(available).unwrap();
        ep.settle(taken, 0, 0);
    }
}

/// Whoever takes a dropped member's chunks out of the count tells the others that wait for room. They would hear of it
/// only with their next acknowledgement.
#[test]
fn a_member_that_waits_hears_that_another_one_found_what_a_dropped_one_left() {
    for refused in [false, true] {
        let mut two = Two::new(8_605, ROOM);
        two.first_one_sends(ROOM - 160_000);
        let chunks = std::mem::take(&mut two.h.server.io.device_chunks);
        two.h.server_stats.fail_reclaim.set(true);
        let Two { h, mut b, ends, flows, .. } = two;
        let now = h.now + 1_000;
        drop(h);
        let next = (!refused).then(|| join(&flows, 0).unwrap());
        b.endpoint.set_embedding_charge(b.icmp_charge + b.endpoint.buffer_room());
        assert!(b.try_write(ends.1, &[9; 100_000], WriteOptions::default()).unwrap().accepted < 100_000);
        b.drive_step(now, BUDGET);
        assert!(b.endpoint.short_of_memory() && b.next_deadline().is_some_and(|at| at > now + 5_000) && !flows.woken(1));
        drop(chunks);
        let room = b.endpoint.buffer_room();
        match &next {
            Some(next) => next.flows.as_ref().unwrap().collect_left(),
            None => drop(join(&flows, 0).err().expect("the stores don't fit yet")),
        }
        assert!(flows.woken(1) && b.endpoint.buffer_room() > room + ROOM / 2);
    }
}

#[cfg(target_os = "linux")]
mod departed {
    use super::*;
    use ntcp_io::{
        TxChunk, TxChunkSource,
        mem::{AlignedRegion, HugepagePolicy},
        slab::{TxChunkDmaRef, TxChunkSlab, TxChunkSlabSource, TxChunkSlabVtable},
    };
    use std::{io::Read, os::unix::net::UnixStream};

    const SIZE: usize = 4_096;

    // Leave one chunk with the device and `kept` empty octets with its source.
    fn leave_chunk(flows: &SharedFlows, kept: usize) -> TxChunkDmaRef<AlignedRegion> {
        static VTABLE: TxChunkSlabVtable<AlignedRegion> = TxChunkSlabVtable::new();
        struct Source(TxChunkSlabSource<AlignedRegion>, Vec<u8>);
        impl TxChunkSource for Source {
            fn chunk_size(&self) -> usize { self.0.chunk_size() }
            fn allocate(&mut self) -> Option<TxChunk> { self.0.allocate() }
            fn take_returned(&mut self) -> usize { self.0.take_returned() }
            fn detach_returns(&mut self) -> Option<ntcp_io::TxChunkReturns> { self.0.detach_returns() }
            fn kept_bytes(&self) -> usize { self.1.len() }
        }
        let memory = AlignedRegion::allocate(2 * SIZE, HugepagePolicy::RegularOnly).unwrap();
        let slab = TxChunkSlab::from_memory(memory, 2, SIZE, &VTABLE).unwrap();
        let mut ep = Endpoint::new(Default::default(), [1; 32], 0, |_| true).unwrap();
        ep.share_buffer_memory(flows.buffer_memory(), 0).unwrap();
        ep.enable_tx_chunk_source(Box::new(Source(slab.source(), vec![0; kept]))).unwrap();
        assert!(ep.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
        let mut pool = ep.tx_store_mut();
        let (chunk, _) = pool.append_to_tail_and_dup(&[1]);
        let (_, dma) = slab.retain_chunk_slice(pool.arena().get(&chunk), 0, 1).unwrap();
        pool.release_drop(chunk);
        dma
    }

    #[test]
    fn a_sole_member_collects_a_bare_endpoints_chunk_before_admission() {
        let high = config(0).buffer_budget(1, &port()).unwrap();
        let flows = group(1, high).unwrap();
        let dma = leave_chunk(&flows, 0);
        assert_eq!(refused(join(&flows, 0)), (high, high + SIZE));
        assert_eq!(flows.buffer_memory().buffer_bytes(), SIZE);
        drop(dma);
        for _ in 0..2 {
            drop(join(&flows, 0).unwrap());
            assert_eq!(flows.buffer_memory().buffer_bytes(), 0);
        }
    }

    #[test]
    fn a_bare_endpoint_collects_each_departed_device_once() {
        let mut two = Two::new(8_607, ROOM);
        two.first_one_sends(100_000);
        let pool = two.h.server_pool.clone().unwrap();
        let chunks = std::mem::take(&mut two.h.server.io.device_chunks);
        two.h.server_stats.fail_reclaim.set(true);
        let Two { h, b, flows, .. } = two;
        drop(h);
        // The open tail also passes to the device when the sender drops.
        let held = pool.live() * CHUNK;
        assert!(held >= 100_000);
        let dma = leave_chunk(&flows, SIZE);
        let mut ep = Endpoint::new(Default::default(), [1; 32], 0, |_| true).unwrap();
        ep.share_buffer_memory(flows.buffer_memory(), 0).unwrap();
        let left = || flows.buffer_memory().buffer_bytes() - INBOXES - b.buffer_share();
        assert_eq!(left(), held + 2 * SIZE);
        assert!(!ep.poll_shared_memory());
        drop(chunks);
        assert_eq!(pool.live(), 0);
        assert!(ep.poll_shared_memory() && !ep.poll_shared_memory());
        assert_eq!(left(), 2 * SIZE);
        drop(dma);
        assert!(ep.poll_shared_memory() && !ep.poll_shared_memory());
        assert_eq!(left(), 0);
    }

    #[test]
    fn collecting_a_bare_endpoints_chunk_wakes_a_sleeping_writer() {
        const KEPT: usize = 1 << 20;
        for drive in [true, false] {
            // The group stays above low throughout. An end of pressure would itself wake the writer.
            let high = 128 << 20;
            let memory = BufferMemory { low: 1, pressure: high - 1, high };
            let limits = SharedFlowLimits { memory_batch_bytes: 0, ..SharedFlowLimits::new(2, 64, 2_048, 64, memory) };
            let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
            let dma = leave_chunk(&flows, KEPT);
            let mut collector = join(&flows, 0).unwrap();
            let mut h = FastPathHarness::builder().server_flows(Some(flows.clone())).server_member(1)
                .server_chunks(CHUNK, 128).port(8_606).build();
            let now = h.now + 1_000;
            let b = &mut h.server;
            b.set_send_buffer(h.s, 4 << 20).unwrap();
            b.endpoint.set_embedding_charge(b.icmp_charge + b.endpoint.buffer_room());
            let data = [9; 100_000];
            assert!(b.try_write(h.s, &data, WriteOptions::default()).unwrap().accepted < data.len());
            b.drive_step(now, BUDGET);
            let memory = flows.buffer_memory();
            assert!(memory.waiting(1) && b.next_deadline().is_some_and(|at| at > now + 1));
            let (mut read, write) = UnixStream::pair().unwrap();
            read.set_nonblocking(true).unwrap();
            b.set_neighbor_wake_fd(write.into()).unwrap();
            let wake = |read: &mut UnixStream| read.read(&mut [0; 16]).map_err(|e| e.kind());
            let before = memory.buffer_bytes();
            collector.drive_step(now, BUDGET);
            assert_eq!(wake(&mut read), Err(std::io::ErrorKind::WouldBlock));
            assert_eq!(memory.buffer_bytes(), before);
            drop(dma);
            if drive {
                collector.drive_step(now + 1, BUDGET);
            } else {
                assert!(collector.endpoint.poll_shared_memory());
            }
            assert!(!collector.endpoint.poll_shared_memory());
            assert_eq!(memory.buffer_bytes(), before - KEPT - SIZE);
            assert_eq!(wake(&mut read), Ok(8));
            b.drive_step(now + 1, BUDGET);
            assert!(!memory.waiting(1));
            assert_eq!(b.try_write(h.s, &data, WriteOptions::default()).unwrap().accepted, data.len());
        }
    }
}

/// The next member of a group of one has no more room than the device of the one before has left.
#[test]
fn the_next_sole_member_waits_for_the_chunks_of_the_one_before() {
    for kept in [0, 64 * CHUNK] { sole_member_with_chunks(kept); }
}

fn sole_member_with_chunks(kept: usize) {
    let build = |flows| {
        let pool = if kept == 0 { TestChunkPool::new(CHUNK, 4_096) } else { TestChunkPool::that_keeps_chunks(CHUNK, 4_096) };
        FastPathHarness::builder()
            .connect(false).port(8_603).server_flows(Some(flows)).server_tso(Some(default_bulk_tso_caps(true))).server_pool(pool)
            .build_with(|cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0), |_| {})
    };
    let stores = { let h = build(group(1, 1 << 30).unwrap()); h.server.config.fixed_stores(&h.server.io).unwrap() };
    let high = stores + (2 << 20);
    let flows = group(1, high).unwrap();
    let count = || flows.buffer_memory().buffer_bytes();
    let mut first = build(flows.clone());
    let (_, s) = first.connect_n(1, true)[0];
    first.server_stats.hold_chunks.set(true);
    first.server.write_whole(s, &vec![7; 60_000], WriteOptions::default());
    for _ in 0..5 { first.step(1_000); }
    let chunks = std::mem::take(&mut first.server.io.device_chunks);
    let held = first.server_pool.as_ref().unwrap().live() * CHUNK;
    first.server_stats.fail_reclaim.set(true);
    drop(first);
    // The old cache allowance counts until the last chunk comes back.
    assert!(held >= 60_000 && count() == held + kept, "{held} held, {kept} kept, {} counted", count());

    let mut next = build(flows.clone());
    assert_eq!(count(), held + kept + next.server.buffer_share());
    let room = |h: &FastPathHarness| h.server.endpoint.buffer_room();
    assert!(room(&next) <= high - stores - held - kept);
    drop(chunks);
    // It asks once it is short.
    next.server.endpoint.set_embedding_charge(usize::MAX);
    let _ = next.server.endpoint.take(CHUNK);
    let now = next.tick(1_000);
    next.server.drive_step(now, BUDGET);
    assert_eq!(count(), next.server.buffer_share());
    next.server.endpoint.set_embedding_charge(0);
    drop(next);
    assert_eq!(count(), 0);
}

/// The first buffers of a member are the host's two datagrams for reassembly. Another member must
/// have no way to take their room, even if building the host fails.
#[test]
fn a_member_takes_its_room_before_the_host_allocates_and_returns_it_on_error() {
    use std::cell::Cell;
    thread_local! {
        static GROUP: Cell<Option<ntcp::SharedBufferMemory>> = const { Cell::new(None) };
        static TAKEN: Cell<usize> = const { Cell::new(0) };
    }
    let high = INBOXES + config(0).buffer_budget(0, &port()).unwrap();
    let flows = group(2, high).unwrap();
    GROUP.set(Some(flows.buffer_memory().clone()));
    let mut error = None;
    let refused = refuse::during(|bytes| {
        if bytes != 1_500 { return false; }
        let Some(memory) = GROUP.take() else { return false };
        TAKEN.set(memory.buffer_bytes());
        true
    }, || error = join(&flows, 0).err());
    assert!(matches!(error, Some(Error::Host(ntcp_host::Error::Allocation))), "{error:?}");
    assert_eq!((refused, TAKEN.get(), flows.buffer_memory().buffer_bytes()), (1, high, INBOXES));
    drop(join(&flows, 0).unwrap());
}

#[test]
fn the_advance_is_for_everybody_together() {
    let (flows, join) = small(3, 32, |rest| 3 * rest);
    let mut all: Vec<_> = (0..3).map(|member| join(member).unwrap()).collect();
    let memory = flows.buffer_memory();
    let stores = 3 * (65 * 2_048 + all[0].config.fixed_stores(&all[0].io).unwrap());
    let allowed = (memory.buffer_memory().high - stores) / 8;
    let needed = 3 * (65 * 2_048 + all[0].config.buffer_budget(1, &all[0].io).unwrap());
    for network in &mut all { assert_eq!(open(network, 1), 1); }
    let used = memory.buffer_bytes();
    assert!(used <= needed + allowed, "{used} taken, {needed} needed and {allowed} allowed in advance");
}

#[test]
fn the_advance_leaves_room_for_members_with_different_stores() {
    let io = |m| {
        let mut io = port();
        io.heap_chunks = m == 0;
        io.burst_supported = m == 0;
        io
    };
    let stores = [0, 1].map(|m| config(m).fixed_stores(&io(m)).unwrap());
    assert!(stores[0] > stores[1]);
    let fixed = INBOXES + stores.iter().sum::<usize>();
    let need = INBOXES + [0, 1].map(|m| config(m).buffer_budget(16, &io(m)).unwrap()).iter().sum::<usize>();
    let high = need + (need - fixed).div_ceil(7);
    let limits = SharedFlowLimits::new(2, 64, 2_048, 64, BufferMemory { low: high - 2, pressure: high - 1, high });
    let flows = SharedFlows::new(FlowOwnership::ByAddress, limits).unwrap();
    for order in [[0, 1], [1, 0]] {
        let mut pair = order.map(|m| Network::with_shared_flows(config(m), io(m), [m; 32], 0, None, &flows, m.into()).unwrap());
        for network in &mut pair {
            assert_eq!(open(network, 16), 16);
            network.assert_charge_balanced();
        }
        let ahead = pair.iter().map(|n| n.buffer_share() - n.endpoint.buffer_bytes() - n.buffer_reserve_bytes()).sum::<usize>();
        assert!(ahead <= (high - fixed) / 8);
        drop(pair);
        assert_eq!(flows.buffer_memory().buffer_bytes(), INBOXES);
    }
}

/// Refuse the receive buffer or the completed datagram just after it. Even on the way out, the group
/// cannot spend the room of any store that this member has yet to free.
#[test]
fn a_failed_member_keeps_its_room_until_the_last_datagram_is_freed() {
    for warm in [false, true] { check_failed_member(warm); }
}

fn check_failed_member(warm: bool) {
    use ntcp_io::TxChunkSource;
    use std::cell::Cell;
    thread_local! {
        static GROUP: Cell<Option<ntcp::SharedBufferMemory>> = const { Cell::new(None) };
        static RX: Cell<bool> = const { Cell::new(false) };
        static TARGET: Cell<usize> = const { Cell::new(0) };
        static SLOTS: Cell<usize> = const { Cell::new(0) };
        static FREED: Cell<[usize; 5]> = const { Cell::new([0; 5]) };
        static LEAST: Cell<usize> = const { Cell::new(usize::MAX) };
    }
    // Identify the reservation array by its allocation in the same production constructor.
    let count = config(0).tcp.max_connections + 1;
    let mut ep = Endpoint::new(EndpointConfig { max_buffer_bytes: 1 << 20, ..config(0).tcp }, [0; 32], 0, |_| true).unwrap();
    refuse::during(|bytes| { SLOTS.set(SLOTS.get().max(bytes)); false }, || {
        ep.enable_output_reservations_with_capacity(count).unwrap();
    });
    assert!(SLOTS.get() > count * 64);
    drop(ep);
    let make_port = || {
        let mut io = port();
        if !warm { return io; }
        io.chunk_source = Some(|| {
            let mut source = ntcp_io::HeapChunkSource::default();
            drop(source.allocate().unwrap());
            Box::new(source)
        });
        io
    };
    let high = INBOXES + config(0).buffer_budget(0, &make_port()).unwrap();
    let flows = group(2, high).unwrap();
    let build = || Network::with_shared_flows(config(0), make_port(), [0; 32], 0, None, &flows, 0);
    let least = [config::RECEIVE_BYTES, 1_500].map(|target| {
        GROUP.set(Some(flows.buffer_memory().clone()));
        RX.set(false);
        TARGET.set(target);
        FREED.set([0; 5]);
        LEAST.set(usize::MAX);
        let mut error = None;
        let refused = refuse::watch_frees(|bytes| {
            if !RX.get() { return; }
            let stores = [1_500, SLOTS.get(), CHUNK, FAST_PATH_RETX_SLOTS * FAST_PATH_RETX_SLOT_BYTES, config::RECEIVE_BYTES];
            let Some(i) = stores.iter().position(|&size| size == bytes) else { return };
            if let Some(memory) = GROUP.take() {
                LEAST.set(LEAST.get().min(memory.buffer_bytes()));
                FREED.update(|mut freed| { freed[i] += 1; freed });
                GROUP.set(Some(memory));
            }
        }, || refuse::during(|bytes| {
            if bytes == config::RECEIVE_BYTES { RX.set(true); }
            RX.get() && bytes == TARGET.get()
        }, || error = build().err()));
        GROUP.take();
        assert!(matches!(error, Some(Error::Capacity)), "{error:?}");
        assert_eq!((refused, flows.buffer_memory().buffer_bytes()), (1, INBOXES));
        let [datagrams, slots, cached, fast, rx] = FREED.get();
        assert!(datagrams >= count && slots >= 1 && cached >= usize::from(warm) && fast >= 1, "{:?}", FREED.get());
        assert_eq!(rx, usize::from(target == 1_500));
        drop(build().unwrap());
        assert_eq!(flows.buffer_memory().buffer_bytes(), INBOXES);
        LEAST.get()
    });
    assert_eq!(least, [high; 2]);
}

#[test]
fn a_dropped_endpoint_frees_its_credentials_and_shared_reservations_before_leaving() {
    check_endpoint_stores(false);
}

#[test]
fn an_explicit_handoff_frees_endpoint_stores_before_leaving() {
    check_endpoint_stores(true);
}

#[test]
fn a_member_keeps_its_share_until_the_device_has_dropped() {
    let high = INBOXES + config(0).buffer_budget(0, &port()).unwrap();
    let flows = group(2, high).unwrap();
    let network = join(&flows, 0).unwrap();
    assert_eq!(flows.buffer_memory().buffer_bytes(), high);
    // A packet of a distinct size in the backend's own queue marks the drop of the backend.
    const PACKET: usize = 1_497;
    network.io.incoming.borrow_mut().push_back(vec![0; PACKET]);
    let sizes = [config::RECEIVE_BYTES, FAST_PATH_RETX_SLOTS * FAST_PATH_RETX_SLOT_BYTES, PACKET];
    check_charge_at_free(flows.buffer_memory(), sizes, || drop(network));
    assert_eq!(flows.buffer_memory().buffer_bytes(), INBOXES);
}

fn check_endpoint_stores(handoff: bool) {
    const PARTS: usize = 37;
    let mut ep = Endpoint::new(Default::default(), [1; 32], 0, |_| true).unwrap();
    ep.try_set_fast_open_hmac_key([2; 32]).unwrap();
    assert_eq!(ep.fast_open_key_registry_usage(), (2, Endpoint::FAST_OPEN_KEY_BYTES));
    let before = ep.buffer_bytes();
    ep.enable_fast_open().unwrap();
    let cache = ep.buffer_bytes() - before;
    ep.enable_output_reservations_with_capacity(2).unwrap();
    ep.enable_shared_output(PARTS).unwrap();
    let held = ep.buffer_bytes();
    let group = ntcp::SharedBufferMemory::new(2, BufferMemory { low: 1, pressure: 2, high: held }, 0).unwrap();
    ep.share_buffer_memory(&group, 0).unwrap();
    let sizes = [Endpoint::FAST_OPEN_KEY_BYTES, cache, PARTS * size_of::<ntcp::Payload>()];
    assert_eq!(group.buffer_bytes(), held);
    assert!(group.memory_pressure());
    check_charge_at_free(&group, sizes, || {
        if handoff {
            ep.free_buffers();
            let mut share = ep.take_buffer_share().unwrap();
            assert_eq!(group.take_packet(1), None);
            assert!(group.memory_pressure());
            assert!(share.leave().is_none());
        } else {
            drop(ep);
        }
    });
    assert_eq!(group.buffer_bytes(), 0);
    assert!(!group.memory_pressure());
}

fn check_charge_at_free(group: &ntcp::SharedBufferMemory, sizes: [usize; 3], release: impl FnOnce()) {
    use std::cell::Cell;
    thread_local! {
        static GROUP: Cell<Option<ntcp::SharedBufferMemory>> = const { Cell::new(None) };
        static SIZES: Cell<[usize; 3]> = const { Cell::new([0; 3]) };
        static LEAST: Cell<[usize; 3]> = const { Cell::new([usize::MAX; 3]) };
    }
    let held = group.buffer_bytes();
    GROUP.set(Some(group.clone()));
    SIZES.set(sizes);
    LEAST.set([usize::MAX; 3]);
    refuse::watch_frees(|bytes| {
        let Some(i) = SIZES.get().iter().position(|&size| size == bytes) else { return };
        if let Some(memory) = GROUP.take() {
            LEAST.update(|mut least| { least[i] = least[i].min(memory.buffer_bytes()); least });
            GROUP.set(Some(memory));
        }
    }, release);
    GROUP.take();
    assert_eq!(LEAST.get(), [held; 3]);
}

// Run another member between taking the share and counting the stores, or just before the last allocations.
thread_local! {
    static DURING_JOIN: std::cell::Cell<Option<(bool, Box<dyn FnOnce()>)>> = const { std::cell::Cell::new(None) };
}
pub(super) fn while_joining(stores_counted: bool) {
    if let Some((when, run)) = DURING_JOIN.take() {
        if when == stores_counted { run(); } else { DURING_JOIN.set(Some((when, run))); }
    }
}

#[test]
fn the_last_member_counts_its_stores_before_anybody_takes_room_in_advance() {
    advance_during_join(false);
}

#[test]
fn a_failed_join_leaves_no_advance_that_the_next_member_might_need() {
    advance_during_join(true);
}

fn advance_during_join(fail: bool) {
    let (flows, join) = small(2, 128, |rest| rest.div_ceil(7));
    let mut first = join(0).unwrap();
    let back = std::rc::Rc::new(std::cell::Cell::new(None));
    let returned = back.clone();
    DURING_JOIN.set(Some((fail, Box::new(move || {
        assert_eq!(open(&mut first, 1), 1);
        returned.set(Some(first));
    }))));
    if fail {
        // A much smaller member without a fast path fails after charging its stores. The next one
        // needs all its room, and the first one has no drive in which to give anything back.
        let mut io = port();
        io.burst_supported = false;
        let mut error = None;
        let refused = refuse::during(|bytes| bytes == config::RECEIVE_BYTES, || {
            error = Network::with_shared_flows(config(1), io, [1; 32], 0, None, &flows, 1).err();
        });
        assert!(matches!(error, Some(Error::Capacity)), "{error:?}");
        assert_eq!(refused, 1);
        assert!(DURING_JOIN.take().is_none());
    }
    let mut second = join(1).unwrap();
    let mut first = back.take().unwrap();
    let high = flows.buffer_memory().buffer_memory().high;
    let stores = |n: &Network<TestIo>| n.config.fixed_stores(&n.io).unwrap();
    let allowed = (high - INBOXES - stores(&first) - stores(&second)) / 8;
    let ahead = |n: &Network<TestIo>| n.buffer_share() - n.endpoint.buffer_bytes() - n.buffer_reserve_bytes();
    let held = ahead(&first);
    let opened = open(&mut second, 128);
    assert!(held <= allowed, "{held} held in advance, {allowed} allowed, second opened {opened} of 128");
    assert_eq!(opened, 128);
    assert_eq!(open(&mut first, 127), 127);
}
