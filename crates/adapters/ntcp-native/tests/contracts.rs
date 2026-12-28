//! What a caller that sleeps between its calls relies on.

mod common;

use common::*;
use ntcp_io::{PacketIo, PacketLayer};
use ntcp_native::*;
use std::net::Ipv4Addr;

// A pair without a timer armed: its deadlines are only those of work.
fn quiet_pair() -> (Pair, ConnId, ConnId) {
    let mut pair = Pair::with_cfg(|c| c.tcp.connection.tlp = false);
    let (client, server) = pair.connect_drained(true);
    pair.steps(400);
    assert!(pair.client.next_deadline().is_none() && pair.server.next_deadline().is_none());
    (pair, client, server)
}

#[test]
fn a_teardown_request_is_due_until_a_drive_has_looked_at_it() {
    for (abort, flag) in [(false, FIN), (true, RST)] {
        let (mut pair, client, _) = quiet_pair();
        if abort { pair.client.abort(client).unwrap() } else { pair.client.close(client).unwrap() }
        assert_eq!(pair.client.next_deadline(), Some(pair.now), "abort: {abort}");
        let first = pair.client.drive(pair.now, BUDGET).unwrap();
        assert!(pair.to_server.packets().iter().any(|p| tcp_flags(p) & flag != 0), "abort: {abort}");
        assert!(!first.more_work || !pair.client.drive(pair.now, BUDGET).unwrap().more_work);
        assert_ne!(pair.client.next_deadline(), Some(pair.now), "abort: {abort}");
    }

    let (mut pair, ..) = quiet_pair();
    pair.server.close_listener(pair.listener).unwrap();
    assert_eq!(pair.server.next_deadline(), Some(pair.now));
    assert!(!pair.server.drive(pair.now, BUDGET).unwrap().more_work && pair.server.next_deadline().is_none());
    pair.server.listen(PORT, 4).unwrap();
}

const OUTAGE: u64 = 10 * SECOND;

// Drives for `OUTAGE` as a caller that sleeps does: again at once on `more_work`, else at
// `next_deadline`. Says how often.
fn sleep_through<P: PacketIo>(net: &mut Network<P>, now: &mut u64) -> usize {
    let (until, mut drives) = (*now + OUTAGE, 0);
    while *now < until && drives < 20_000 {
        drives += 1;
        if !net.drive(*now, BUDGET).unwrap().more_work {
            *now = net.next_deadline().map_or(until, |at| at.max(*now)).min(until);
        }
    }
    drives
}
// A retry each millisecond, and a few drives for what else falls due.
fn assert_slept(drives: usize, what: &str) { assert!(drives <= (OUTAGE / MS) as usize + 100, "{what}: {drives} drives"); }

#[test]
fn a_sleeping_caller_sleeps_while_the_link_is_down_and_goes_on_after_it() {
    for what in ["queued data", "a retransmission", "a FIN", "retained input"] {
        let (mut pair, client, server) = quiet_pair();
        if what == "a retransmission" {
            pair.client_ctrl.lock().lose_all = true;
            write_ok(&mut pair.client, client, b"lost");
            pair.client.push_step(client, pair.now);
            pair.client_ctrl.lock().lose_all = false;
        }
        pair.client_ctrl.set_tx_mode(TxMode::Down);
        match what {
            "a FIN" => pair.client.close(client).unwrap(),
            "a retransmission" => {}
            _ => { write_ok(&mut pair.client, client, b"later"); }
        }
        if what == "retained input" {
            pair.client.drive_step(pair.now, BUDGET);
            write_ok(&mut pair.server, server, b"input");
            pair.server.drive_step(pair.now, BUDGET);
        }
        assert_slept(sleep_through(&mut pair.client, &mut pair.now), what);
        pair.client_ctrl.set_tx_mode(TxMode::Submit);
        let got = (0..2_000).find_map(|_| { pair.step(); pair.server.try_read(server, &mut [0; 16]).ok() });
        let wanted = match what { "a retransmission" => 4, "a FIN" => 0, _ => 5 };
        assert!(matches!(got, Some(ReadOutcome::Data { len, .. }) if len == wanted) || wanted == 0 && got == Some(ReadOutcome::Eof), "{what}: {got:?}");
    }

    let local = [10, 0, 0, 1].into();
    let mut a = Station::build(PacketLayer::Ethernet, |wire| Network::new(eth_arp_config(local, MAC_A, None), wire, [1; 32], 0)).unwrap();
    a.ctrl.set_tx_mode(TxMode::Down);
    a.network.connect(([10, 0, 0, 2], 80).into()).unwrap();
    assert_slept(sleep_through(&mut a.network, &mut a.now), "an ARP request");
    a.ctrl.set_tx_mode(TxMode::Submit);
    a.step(a.now + MS);
    assert_eq!(arps(&a.sent()).len(), 1);
}

// Two networks with a connection that is on the fast path on both sides.
struct FastPair { client: Network<BurstWire>, server: Network<BurstWire>, ctrl: WireControl, listener: ListenerId, c: ConnId, s: ConnId, now: u64 }
impl FastPair {
    fn new() -> Self { Self::with(|_| {}) }
    fn with(of_server: impl FnOnce(&mut NetworkConfig)) -> Self {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let config = |ip: [u8; 4], local_mac, peer| {
            let mut c = base_config(ip.into());
            c.tcp.connection.tlp = false;
            c.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer) };
            c
        };
        let wire = BurstWire::new(to_client.clone(), to_server.clone(), 1500);
        let ctrl = wire.ctrl();
        let mut client = Network::new(config([10, 93, 0, 1], MAC_A, MAC_B), wire, [1; 32], 0).unwrap();
        let mut config = config([10, 93, 0, 2], MAC_B, MAC_A);
        of_server(&mut config);
        let mut server = Network::new(config, BurstWire::new(to_server, to_client, 1500), [2; 32], 0).unwrap();
        let listener = server.listen(PORT, 4).unwrap();
        let c = client.connect(([10, 93, 0, 2], PORT).into()).unwrap();
        for now in 1..=5 { client.drive_step(now * MS, BUDGET); server.drive_step(now * MS, BUDGET); }
        let s = server.accept(listener).unwrap();
        let mut pair = Self { client, server, ctrl, listener, c, s, now: 5 * MS };
        for i in 0..20u8 {
            write_ok(&mut pair.client, c, &[i; 64]);
            pair.client.push_step(c, pair.now);
            pair.step();
            assert_eq!(read_all(&mut pair.server, s), [i; 64]);
            write_ok(&mut pair.server, s, &[i; 64]);
            pair.server.push_step(s, pair.now);
            pair.step();
            assert_eq!(read_all(&mut pair.client, c), [i; 64]);
        }
        assert!(pair.client.fast_path_active_flows() == 1 && pair.server.fast_path_active_flows() == 1);
        pair
    }
    fn step(&mut self) {
        self.now += MS;
        self.client.drive_step(self.now, BUDGET);
        self.server.drive_step(self.now, BUDGET);
    }
}

#[test]
fn a_sleeping_caller_sleeps_while_the_driver_keeps_staged_frames() {
    let mut pair = FastPair::new();
    pair.ctrl.set_tx_mode(TxMode::Down);
    write_ok(&mut pair.client, pair.c, b"staged");
    pair.client.push_step(pair.c, pair.now);
    assert_slept(sleep_through(&mut pair.client, &mut pair.now), "staged");
    pair.ctrl.set_tx_mode(TxMode::Submit);
    let mut got = Vec::new();
    for _ in 0..2_000 { pair.step(); got.extend(read_all(&mut pair.server, pair.s)); }
    assert_eq!(got, b"staged");
}

#[test]
fn a_full_device_is_work_now() {
    let (mut pair, client, _) = quiet_pair();
    pair.client_ctrl.set_blocked(true);
    write_ok(&mut pair.client, client, b"x");
    for _ in 0..3 {
        let report = pair.client.drive(pair.now, BUDGET).unwrap();
        assert_eq!((report.more_work, report.tx_blocked, pair.client.next_deadline()), (true, true, Some(pair.now)));
    }
}

// An open connection, and `errors` of the server's listener. The server's own queue has room for four: one event per
// connection, control packet and listener. What the stack raises after them stays there. Last the ACK that completes
// the handshake the errors belong to.
fn listener_errors(errors: usize) -> (Pair, ConnId, ConnId, Vec<u8>) {
    let (peer, local) = (Ipv4Addr::new(10, 75, 0, 1), Ipv4Addr::new(10, 75, 0, 2));
    let mut pair = Pair::with_cfg(|c| {
        (c.tcp.max_connections, c.tcp.max_control_packets, c.tcp.max_listeners) = (2, 1, 1);
        c.tx_timestamp_phases = 2;
    });
    let (client, server) = pair.connect_drained(true);
    pair.steps(400);
    pair.to_server.push(tcp_packet(peer.into(), local.into(), 40_000, PORT, 1, 0, SYN, &[]));
    pair.server.drive_step(pair.now, BUDGET);
    let syn_ack = pair.to_client.pop().unwrap();
    for _ in 0..errors {
        pair.to_server.push(ipv4(peer, local, 1, &icmp4_msg(3, 1, [0; 4], &syn_ack[..28])));
        pair.server.drive_step(pair.now, BUDGET);
    }
    let seq = u32::from_be_bytes(tcp_slice(&syn_ack)[4..8].try_into().unwrap());
    (pair, client, server, tcp_packet(peer.into(), local.into(), 40_000, PORT, 2, seq.wrapping_add(1), ACK, &[]))
}

/// The network's own queue is full, here of a listener's errors, so that a drive can't collect what the stack raises
/// next. That keeps no caller awake that doesn't drain. Once a drain has made room, the next drive is due at once, also
/// if `drain_timestamps` has moved what was left to that room.
#[test]
fn a_full_event_queue_lets_a_caller_sleep_until_it_drains() {
    let (mut pair, client, server, _) = listener_errors(4);
    write_ok(&mut pair.client, client, b"x");
    pair.client.drive_step(pair.now, BUDGET);
    pair.server.drive_step(pair.now, BUDGET);
    let report = pair.server.drive(pair.now, BUDGET).unwrap();
    assert!(report.events_pending && !report.more_work, "{report:?}");
    assert!(pair.server.next_deadline().is_none_or(|at| at > pair.now), "{:?}", pair.server.next_deadline());

    let batch = pair.server.drain_events(&mut [Event::NetworkStopped; 1]);
    assert_eq!((batch.written, batch.more), (1, true));
    assert_eq!(pair.server.next_deadline(), Some(pair.now));
    pair.server.drive_step(pair.now, BUDGET);
    let events = drain_events(&mut pair.server);
    assert!(events[..3].iter().all(|e| matches!(e, Event::PassiveError { .. })), "{events:?}");
    assert_eq!(events[3..], [Event::Readable(server)]);

    for stamps in [false, true] {
        let (mut pair, ..) = listener_errors(5);
        assert_sleeps(&pair.server, pair.now, "full");
        assert_eq!(pair.server.drain_events(&mut [Event::NetworkStopped; 1]), DrainReport { written: 1, more: true });
        if stamps { assert_eq!(pair.server.drain_timestamps(&mut []), DrainReport { written: 0, more: false }); }
        assert_due_once(&mut pair.server, pair.now, &format!("the fifth, drain_timestamps: {stamps}"));
        assert_eq!(drain_events(&mut pair.server).len(), 4);

        let (mut pair, .., ack) = listener_errors(4);
        pair.to_server.push(ack);
        pair.server.drive_step(pair.now, BUDGET);
        assert_eq!(pair.server.drain_events(&mut [Event::NetworkStopped; 4]).written, 4);
        if stamps { assert_eq!(pair.server.drain_timestamps(&mut []), DrainReport { written: 0, more: false }); }
        assert_due_once(&mut pair.server, pair.now, &format!("one to accept, drain_timestamps: {stamps}"));
        assert_eq!(drain_events(&mut pair.server), [Event::Acceptable(pair.listener)]);
    }
}

/// The same full queue. A drain that has room for all of it says that there is more, until it has given what the stack
/// kept back. On a network that has stopped nothing else would tell of that, as no drive comes after it.
#[test]
fn a_drain_that_says_nothing_is_left_has_given_every_event() {
    let mut out = [Event::NetworkStopped; 16];
    let error = |e: &Event| matches!(e, Event::PassiveError { .. });

    let (mut pair, client, server, _) = listener_errors(4);
    write_ok(&mut pair.client, client, b"x");
    pair.client.drive_step(pair.now, BUDGET);
    pair.server.drive_step(pair.now, BUDGET);
    assert_eq!(pair.server.drain_events(&mut out), DrainReport { written: 4, more: true });
    assert!(out[..4].iter().all(error), "{out:?}");
    assert_eq!(pair.server.drain_events(&mut out), DrainReport { written: 1, more: false });
    assert_eq!(out[0], Event::Readable(server));
    assert_sleeps(&pair.server, pair.now, "all is drained");

    let (mut pair, _, server, _) = listener_errors(6);
    pair.server.stop();
    assert_eq!(pair.server.drain_events(&mut out), DrainReport { written: 6, more: true });
    assert!(out[..4].iter().all(error) && out[4] == Event::NetworkStopped, "{out:?}");
    assert!(matches!(out[5], Event::Closed { connection, .. } if connection == server), "{out:?}");
    assert_eq!(pair.server.drain_events(&mut out), DrainReport { written: 2, more: false });
    assert!(out[..2].iter().all(error), "{out:?}");
}

/// Only `drain_events` empties that queue. `drain_timestamps` gives what is ready nevertheless, also to a caller that
/// asks for the timestamps first.
#[test]
fn a_full_event_queue_holds_no_timestamps_back() {
    let (mut pair, _, server, _) = listener_errors(4);
    let request = TxTimestampRequest { cookie: 7, scheduled: true, acknowledged: true, ..Default::default() };
    pair.server.write_whole(server, b"stamped", WriteOptions { timestamps: request });
    pair.steps(200);
    assert_eq!(drain_timestamps(&mut pair.server, server).len(), 2);
    assert!(drain_events(&mut pair.server).iter().all(|e| matches!(e, Event::PassiveError { .. })));
}

// Something was raised since the last report: it is due, and one drive tells of it. After that a caller sleeps that
// doesn't drain.
#[track_caller]
fn assert_due_once<P: PacketIo>(net: &mut Network<P>, now: u64, what: &str) {
    assert_eq!(net.next_deadline(), Some(now), "{what}: nobody says so");
    let report = net.drive(now, BUDGET).unwrap();
    assert!(report.events_pending && !report.more_work, "{what}: {report:?}");
    assert_sleeps(net, now, what);
}
#[track_caller]
fn assert_sleeps<P: PacketIo>(net: &Network<P>, now: u64, what: &str) {
    assert!(net.next_deadline().is_none_or(|at| at > now), "{what}: {:?} at {now}", net.next_deadline());
}
#[track_caller]
fn read_some(net: &mut Network<impl PacketIo>, id: ConnId, room: usize) -> usize { net.try_read_len(id, &mut vec![0; room]).unwrap() }

/// A request that is larger than the read buffer. The rest is due at once, and for one who leaves it on purpose only
/// once after each read, whether it drains or not. When all is read nothing is due.
#[test]
fn a_read_that_leaves_some_is_due_once() {
    // 1,000 octets are there, and a drive has told of them.
    fn read_in_parts<P: PacketIo>(net: &mut Network<P>, id: ConnId, now: u64, drains: bool, what: &str) {
        for _ in 0..3 {
            if drains { assert!(drain_events(net).contains(&Event::Readable(id)), "{what}"); }
            assert_sleeps(net, now, what);
            assert_eq!(read_some(net, id, 100), 100);
            assert_due_once(net, now, what);
        }
        if drains { assert_eq!(drain_events(net), [Event::Readable(id)], "{what}"); }
        assert_eq!(read_some(net, id, 1_000), 700);
        assert_sleeps(net, now, what);
    }
    for drains in [true, false] {
        let mut pair = Pair::with_cfg(|c| c.tcp.connection.tlp = false);
        let (client, server) = pair.connect();
        write_ok(&mut pair.client, client, &[1; 1_000]);
        pair.steps(400);
        read_in_parts(&mut pair.server, server, pair.now, drains, &format!("general path, drains: {drains}"));

        let mut pair = FastPair::new();
        write_ok(&mut pair.client, pair.c, &[1; 1_000]);
        pair.client.push_step(pair.c, pair.now);
        for _ in 0..400 { pair.step(); }
        read_in_parts(&mut pair.server, pair.s, pair.now, drains, &format!("fast path, drains: {drains}"));
        assert_eq!(pair.server.fast_path_active_flows(), 1);
    }

    // The second read takes the rest before anybody asks.
    let (mut pair, client, server) = quiet_pair();
    write_ok(&mut pair.client, client, &[2; 1_000]);
    pair.steps(400);
    drain_events(&mut pair.server);
    assert_eq!((read_some(&mut pair.server, server, 900), read_some(&mut pair.server, server, 900)), (900, 100));
    assert_sleeps(&pair.server, pair.now, "all is read");
}

/// While the link is down a drive before the next retry would only be refused, so what a read leaves is due with that.
#[test]
fn what_a_read_leaves_is_due_with_the_next_retry_while_the_link_is_down() {
    let (mut pair, client, server) = quiet_pair();
    write_ok(&mut pair.client, client, &[1; 1_000]);
    pair.steps(400);
    pair.server_ctrl.set_tx_mode(TxMode::Down);
    write_ok(&mut pair.server, server, b"later");
    for drains in [true, false] {
        pair.server.drive_step(pair.now, BUDGET);
        if drains { drain_events(&mut pair.server); }
        assert_eq!(read_some(&mut pair.server, server, 100), 100);
        assert_eq!(pair.server.next_deadline(), Some(pair.now + MS), "drains: {drains}");
        pair.now += MS;
        assert!(pair.server.drive(pair.now, BUDGET).unwrap().events_pending, "drains: {drains}");
        assert_slept(sleep_through(&mut pair.server, &mut pair.now), "unread data");
    }
}

/// The end of the stream is left after the last octets, and that is due. A read of the end, or of the error after a
/// reset, took nothing: `Readable` comes again, but one who reads it again and again may sleep.
#[test]
fn a_read_of_the_end_makes_nothing_due() {
    let (mut pair, client, server) = quiet_pair();
    write_ok(&mut pair.client, client, b"last");
    pair.client.shutdown_write(client).unwrap();
    pair.steps(400);
    drain_events(&mut pair.server);
    assert_eq!(read_some(&mut pair.server, server, 64), 4);
    assert_due_once(&mut pair.server, pair.now, "the end is left");
    for drains in [false, true, true, false] {
        assert_eq!(read_some(&mut pair.server, server, 64), 0);
        assert_sleeps(&pair.server, pair.now, "the end was read");
        if drains { assert_eq!(drain_events(&mut pair.server), [Event::Readable(server)]); }
    }

    let (mut pair, client, server) = quiet_pair();
    pair.client.abort(client).unwrap();
    pair.steps(400);
    drain_events(&mut pair.server);
    for _ in 0..3 {
        assert!(matches!(pair.server.try_read(server, &mut [0; 64]), Err(Error::ConnectionClosed(Some(CloseReason::Reset)))));
        assert_sleeps(&pair.server, pair.now, "the error was read");
        assert_eq!(drain_events(&mut pair.server), [Event::Readable(server)]);
    }
}

/// A refused writer has room again, and a drive has told of it. An application that leaves its `Writable` undrained may
/// sleep, although it reads whenever it wakes: each read finds the writer ready, and that is no news.
#[test]
fn a_writer_left_undrained_is_due_once_whatever_is_read() {
    fn read_again<P: PacketIo>(net: &mut Network<P>, id: ConnId, now: u64, end: bool, what: &str) {
        assert_sleeps(net, now, what);
        for _ in 0..3 {
            match net.try_read_len(id, &mut [0; 64]) {
                Ok(0) => assert!(end, "{what}"),
                Err(error) if error.is_would_block() => assert!(!end, "{what}"),
                other => panic!("{what}: {other:?}"),
            }
            assert_sleeps(net, now, what);
        }
        assert_eq!(drain_events(net).last(), Some(&Event::Writable(id)), "{what}");
    }
    let small = |c: &mut NetworkConfig| {
        (c.tcp.connection.tlp, c.tcp.connection.send_capacity, c.tcp.connection.send_capacity_max) = (false, 16_384, 0);
    };
    for end in [false, true] {
        let mut pair = Pair::with_cfg(small);
        let (client, server) = pair.connect_drained(true);
        if end { pair.client.shutdown_write(client).unwrap(); }
        pair.steps(5);
        drain_events(&mut pair.server);
        while pair.server.try_write(server, &[1; 4_096], WriteOptions::default()).is_ok() {}
        for _ in 0..400 { pair.step(); read_all(&mut pair.client, client); }
        read_again(&mut pair.server, server, pair.now, end, &format!("general path, the end: {end}"));

        // With the end of the stream the connection leaves the fast path.
        let mut pair = FastPair::with(small);
        if end { pair.client.shutdown_write(pair.c).unwrap(); }
        for _ in 0..5 { pair.step(); }
        assert_eq!(pair.server.fast_path_active_flows(), usize::from(!end));
        drain_events(&mut pair.server);
        while pair.server.try_write(pair.s, &[1; 4_096], WriteOptions::default()).is_ok() {}
        for _ in 0..400 { pair.step(); read_all(&mut pair.client, pair.c); }
        read_again(&mut pair.server, pair.s, pair.now, end, &format!("fast path, the end: {end}"));
    }
}

/// `drain_timestamps` moves the events that the stack holds into the network's own queues and tells of none.
#[test]
fn an_accepted_request_is_due_also_after_a_drain_of_timestamps() {
    for stamps in [false, true] {
        let mut pair = Pair::with_cfg(|c| c.tcp.connection.tlp = false);
        let client = pair.client.connect(pair.server_addr).unwrap();
        pair.steps(2);
        write_ok(&mut pair.client, client, b"request");
        pair.steps(400);
        assert_eq!(drain_events(&mut pair.server), [Event::Acceptable(pair.listener)]);
        assert_sleeps(&pair.server, pair.now, "before the accept");
        let server = pair.server.accept(pair.listener).unwrap();
        if stamps { assert_eq!(pair.server.drain_timestamps(&mut []), DrainReport { written: 0, more: false }); }
        assert_due_once(&mut pair.server, pair.now, &format!("accepted, drain_timestamps: {stamps}"));
        assert_eq!(drain_events(&mut pair.server), [Event::Connected(server), Event::Readable(server)]);
    }
}

/// The same for `set_nodelay` on a connection that is on the fast path, another one or the accepted one. It leaves the
/// fast path for the call and is back when that returns.
#[test]
fn an_accepted_request_is_due_also_after_a_connection_left_the_fast_path() {
    for own in [false, true] {
        let mut pair = FastPair::new();
        let client = pair.client.connect(([10, 93, 0, 2], PORT).into()).unwrap();
        for _ in 0..2 { pair.step(); }
        write_ok(&mut pair.client, client, b"request");
        for _ in 0..400 { pair.step(); }
        assert!(drain_events(&mut pair.server).contains(&Event::Acceptable(pair.listener)));
        assert_sleeps(&pair.server, pair.now, "before the accept");
        let server = pair.server.accept(pair.listener).unwrap();
        let exits = pair.server.fast_path_stats().total_exits();
        pair.server.set_nodelay(if own { server } else { pair.s }, true).unwrap();
        assert_eq!(pair.server.fast_path_stats().total_exits(), exits + 1, "own: {own}");
        assert_due_once(&mut pair.server, pair.now, &format!("accepted, own: {own}"));
        assert_eq!(drain_events(&mut pair.server), [Event::Connected(server), Event::Readable(server)]);
    }
}

/// A connection can't leave the fast path, because another one's unread data fills the memory. Each write tries it
/// again. That is no news to a reader who was told of the data and leaves it, so one who writes in every turn sleeps
/// until the network itself tries again. That is at once if a read gives memory back.
#[test]
fn a_blocked_way_off_the_fast_path_makes_unread_data_due_no_second_time() {
    let run = |cap: Option<usize>| -> (usize, usize) {
        let mut pair = FastPair::with(|c| if let Some(cap) = cap {
            (c.tcp.max_buffer_bytes, c.tcp.buffer_pressure_bytes, c.tcp.buffer_low_bytes) = (cap, Some(cap), Some(cap - 1));
        });
        let other = pair.client.connect(([10, 93, 0, 2], PORT).into()).unwrap();
        for _ in 0..5 { pair.step(); }
        let holder = pair.server.accept(pair.listener).unwrap();
        assert_eq!(write_ok(&mut pair.client, other, &[1; 32_768]), 32_768);
        for _ in 0..100 { pair.step(); }
        write_ok(&mut pair.client, pair.c, b"unread");
        pair.client.push_step(pair.c, pair.now);
        for _ in 0..400 { pair.step(); }
        assert!(drain_events(&mut pair.server).contains(&Event::Readable(pair.s)));
        let (held, reserve) = (pair.server.stack_counters().buffer_bytes, pair.server.buffer_reserve_bytes());
        if cap.is_none() { return (held, reserve); }

        for _ in 0..2 { assert_eq!(write_ok(&mut pair.server, pair.s, &[2; 1_448]), 1_448); }
        assert!(matches!(pair.server.set_nodelay(pair.s, true), Err(Error::NoMemory)));
        for turn in 0..3 {
            pair.server.drive_step(pair.now, BUDGET);
            drain_events(&mut pair.server);
            assert!(pair.server.try_write(pair.s, &[3; 1_448], WriteOptions::default()).unwrap_err().is_would_block());
            assert_sleeps(&pair.server, pair.now, &format!("turn {turn}"));
        }
        assert_eq!(read_all(&mut pair.server, pair.s), b"unread");
        assert_sleeps(&pair.server, pair.now, "its own data takes no memory of the stack");
        assert_eq!(read_all(&mut pair.server, holder).len(), 32_768);
        assert_eq!(pair.server.next_deadline(), Some(pair.now));
        (held, reserve)
    };
    let (held, reserve) = run(None);
    // Room for a burst, which asks for the most its segments may take, but not for a chunk.
    assert_eq!(run(Some(held + reserve + 2_048)).0, held);
}

/// A write is refused for want of room for its timestamps, and `drain_timestamps` makes room. That is due whatever
/// waits for this connection already: nothing, an event that a drive has told of, or one after a read of the end,
/// of which nobody was told.
#[test]
fn room_for_timestamps_is_due_also_beside_another_event() {
    let options = WriteOptions { timestamps: TxTimestampRequest { cookie: 7, scheduled: true, acknowledged: true, ..Default::default() } };
    for what in ["nothing waits", "told and not drained", "the end was read"] {
        let mut pair = Pair::with_cfg(|c| (c.tcp.connection.tlp, c.tx_timestamp_phases) = (false, 2));
        let (client, server) = pair.connect_drained(true);
        pair.server.write_whole(server, b"stamped", options);
        assert!(matches!(pair.server.try_write(server, b"next", options), Err(Error::WouldBlock(BlockReason::TimestampCapacity))));
        match what {
            "told and not drained" => { write_ok(&mut pair.client, client, b"x"); }
            "the end was read" => pair.client.shutdown_write(client).unwrap(),
            _ => {}
        }
        pair.steps(400);
        if what != "told and not drained" { drain_events(&mut pair.server); }
        if what == "the end was read" { assert_eq!(read_some(&mut pair.server, server, 64), 0); }
        assert_sleeps(&pair.server, pair.now, what);
        assert_eq!(drain_timestamps(&mut pair.server, server).len(), 2);
        assert_due_once(&mut pair.server, pair.now, what);
        let events = drain_events(&mut pair.server);
        assert_eq!(events.last(), Some(&Event::Writable(server)), "{what}: {events:?}");
        assert_eq!(events.len(), if what == "nothing waits" { 1 } else { 2 }, "{what}: {events:?}");
    }
}

/// `more` tells of what is left, so a caller that sleeps after it in spite of that isn't woken for the same again.
#[test]
fn what_a_partial_drain_leaves_is_not_due_again() {
    let mut pair = Pair::with_cfg(|c| c.tcp.connection.tlp = false);
    let conns = [pair.connect_drained(true), pair.connect_drained(true)];
    for (client, _) in conns { write_ok(&mut pair.client, client, &[1; 1_000]); }
    pair.steps(400);
    drain_events(&mut pair.server);
    for (_, server) in conns { assert_eq!(read_some(&mut pair.server, server, 100), 100); }
    assert_eq!(pair.server.next_deadline(), Some(pair.now));
    assert_eq!(pair.server.drain_events(&mut [Event::NetworkStopped; 1]), DrainReport { written: 1, more: true });
    assert_sleeps(&pair.server, pair.now, "told by `more`");
    assert_eq!(read_some(&mut pair.server, conns[0].1, 100), 100);
    assert_due_once(&mut pair.server, pair.now, "read since");
    assert_eq!(drain_events(&mut pair.server).len(), 2);

    // The second event of the same connection.
    let client = pair.client.connect(pair.server_addr).unwrap();
    pair.steps(2);
    write_ok(&mut pair.client, client, b"request");
    pair.steps(400);
    drain_events(&mut pair.server);
    let server = pair.server.accept(pair.listener).unwrap();
    assert_eq!(pair.server.drain_events(&mut [Event::NetworkStopped; 1]), DrainReport { written: 1, more: true });
    assert_sleeps(&pair.server, pair.now, "its second event");
    assert_eq!(drain_events(&mut pair.server), [Event::Readable(server)]);
}

#[test]
fn a_write_that_takes_a_part_is_told_when_to_go_on() {
    let data = vec![1; 65_536];
    let slices = [std::io::IoSlice::new(&data[..30_000]), std::io::IoSlice::new(&data[30_000..])];
    for how in ["try_write", "write_turn", "write_turn_vectored", "try_write_vectored", "try_write_shared"] {
        let (mut pair, client, server) = quiet_pair();
        pair.client.set_send_buffer(client, 8_192).unwrap();
        let (now, mut payload) = (pair.now, Payload::from_vec(data.clone()));
        let accepted = match how {
            "try_write" => write_ok(&mut pair.client, client, &data),
            "write_turn" => pair.client.write_turn(client, &data, true, || now).unwrap().0,
            "write_turn_vectored" => pair.client.write_turn_vectored(client, &slices, true, || now).unwrap().0,
            "try_write_vectored" => pair.client.try_write_vectored(client, &slices).unwrap().accepted,
            _ => pair.client.try_write_shared(client, &mut payload).unwrap().accepted,
        };
        assert!(accepted > 0 && accepted < data.len(), "{how}: {accepted}");
        let (mut got, mut writable) = (0, false);
        for _ in 0..400 {
            pair.step();
            got += read_all(&mut pair.server, server).len();
            writable |= drain_events(&mut pair.client).contains(&Event::Writable(client));
        }
        assert_eq!((got, writable), (accepted, true), "{how}");
    }
}

#[test]
fn an_ended_connection_waits_for_its_reader_and_its_caller() {
    let (mut pair, client, server) = quiet_pair();
    write_ok(&mut pair.client, client, &[7; 600]);
    pair.steps(2);
    pair.client.abort(client).unwrap();
    pair.steps(2);
    let closed = Event::Closed { connection: server, reason: Some(CloseReason::Reset) };
    assert_eq!(drain_events(&mut pair.server), [closed, Event::Readable(server)]);
    assert!(matches!(pair.server.try_read(server, &mut [0; 1_024]), Ok(ReadOutcome::Data { len: 600, .. })));
    assert_eq!(drain_events(&mut pair.server), [Event::Readable(server)]);
    assert!(matches!(pair.server.try_read(server, &mut [0; 1_024]), Err(Error::ConnectionClosed(Some(CloseReason::Reset)))));
    pair.steps(400);
    assert!(pair.server.connection_info(server).is_ok(), "nobody closed it");
    pair.server.close(server).unwrap();
    pair.steps(2);
    assert!(matches!(pair.server.connection_info(server), Err(Error::InvalidHandle)));

    // Closed first, then its event drained.
    let (mut pair, client, server) = quiet_pair();
    pair.server.close(server).unwrap();
    pair.client.close(client).unwrap();
    pair.steps(400);
    assert!(pair.server.connection_info(server).is_ok(), "its event waits");
    assert!(matches!(drain_events(&mut pair.server)[..], [Event::Closed { .. }]));
    pair.steps(2);
    assert!(matches!(pair.server.connection_info(server), Err(Error::InvalidHandle)));
}

#[test]
fn only_more_work_tells_of_input_left_for_want_of_budget() {
    let (mut pair, client, _) = quiet_pair();
    for _ in 0..2 {
        write_ok(&mut pair.client, client, b"x");
        pair.client.push_step(client, pair.now);
    }
    assert_eq!(pair.to_server.len(), 2);
    let report = pair.server.drive(pair.now, WorkBudget::new(1, 64, 64, 64)).unwrap();
    assert!(report.more_work && pair.to_server.len() == 1);
    assert_ne!(pair.server.next_deadline(), Some(pair.now));
}

#[test]
fn a_device_that_is_gone_stops_the_network() {
    let (mut pair, client, _) = quiet_pair();
    pair.client_ctrl.set_tx_mode(TxMode::Fail);
    write_ok(&mut pair.client, client, b"x");
    assert!(matches!(pair.client.push(client, pair.now), Err(Error::Backend(_))));
    assert!(matches!(pair.client.drive(pair.now, BUDGET), Err(Error::Stopped)));
    assert!(pair.client.failure().is_some() && pair.client.next_deadline().is_none());
    assert!(matches!(drain_events(&mut pair.client)[..], [Event::NetworkStopped, Event::Closed { connection, .. }] if connection == client));
}

/// Memory is short, and a writer of many pieces is refused because the list of them can't grow. The next drive makes room
/// in that list, although nobody gives memory back: small pieces leave as one and are joined. The writer hears of the room
/// at once. Pieces that lie apart from each other can't be joined, and a drive takes no memory for the list, so their
/// writer hears with the ACKs.
#[test]
fn a_refused_writer_hears_of_the_room_that_a_drive_makes() {
    for (shared, piece) in [(false, 10), (true, 1_000)] {
        let connect = |cap: Option<usize>| {
            let mut pair = Pair::with_cfg(|c| {
                (c.tcp.connection.send_capacity, c.tcp.connection.send_capacity_max) = (262_144, 0);
                if let Some(cap) = cap {
                    (c.tcp.max_buffer_bytes, c.tcp.buffer_pressure_bytes, c.tcp.buffer_low_bytes) = (cap, Some(cap), Some(cap - 1));
                }
            });
            let (client, server) = pair.connect_drained(true);
            write_ok(&mut pair.server, server, b"keeps a chunk open");
            (pair, client, server)
        };
        let idle = connect(None).0.server.stack_counters().buffer_bytes;
        let mut told = 0;
        for spare in (1_000..=20_000).step_by(500) {
            let (mut pair, client, server) = connect(Some(idle + spare));
            let write = |net: &mut Network<Wire>| match shared {
                false => net.try_write(server, &vec![1; piece], WriteOptions::default()),
                true => net.try_write_shared(server, &mut Payload::from_vec(vec![1; piece])),
            };
            let mut taken = 0;
            while let Ok(receipt) = write(&mut pair.server) { taken += receipt.accepted; }
            pair.server.drive_step(pair.now + 1, BUDGET64);
            let hears = drain_events(&mut pair.server).contains(&Event::Writable(server));
            assert_eq!(write(&mut pair.server).is_ok(), hears, "shared: {shared}, {spare} to spare, {taken} taken");
            told += usize::from(hears);
            if hears { continue; }
            let hears = (0..10).any(|_| {
                pair.step();
                read_all(&mut pair.client, client);
                drain_events(&mut pair.server).contains(&Event::Writable(server))
            });
            assert!(hears && write(&mut pair.server).is_ok(), "shared: {shared}, {spare} to spare, {taken} taken: nothing with the ACKs");
        }
        assert!(if shared { told == 0 } else { told > 10 }, "shared: {shared}, told {told}");
    }
}
