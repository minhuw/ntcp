//! The limit of a group covers its inboxes and what its members have for themselves.
use super::*;
use crate::test_support::{Queue, TestIo, TestIoStats, refuse};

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
    use crate::test_support::{BUDGET, Stepped};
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
