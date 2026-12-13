mod common;

use common::*;
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr};

const OPEN: Readiness = Readiness { readable: false, writable: true, read_closed: false, closed: false };

fn bounded_pair() -> Pair {
    Pair::with_cfg(|c| { (c.tcp.connection.send_capacity, c.tcp.connection.send_capacity_max, c.tcp.connection.receive_capacity) = (2048, 0, 8192); })
}
fn next_drain(net: &mut Network<Wire>) -> Vec<Event> {
    let mut out = [Event::NetworkStopped; 16];
    let r = net.drain_events(&mut out);
    assert!(r.written < out.len());
    out[..r.written].to_vec()
}
fn readables(events: &[Event], id: ConnId) -> usize { count_event(events, Event::Readable(id)) }
fn readable_as_queued(net: &mut Network<Wire>, id: ConnId) -> bool {
    let r = net.readiness(id).unwrap().readable;
    let ev = next_drain(net);
    assert_eq!(readables(&ev, id), usize::from(r), "{ev:?}");
    r
}
fn read_n(net: &mut Network<Wire>, id: ConnId, len: usize) -> Result<ReadOutcome> { net.try_read(id, &mut vec![0; len]) }
fn arrive(pair: &mut Pair, client: ConnId, len: usize) {
    assert_eq!(write_ok(&mut pair.client, client, &vec![7; len]), len);
    pair.steps(3);
    drain_events(&mut pair.server);
}

// 1. Readiness & listener acceptable queries.

#[test]
fn readiness_tracks_unread_data_arrivals_and_send_buffer_drain() {
    let mut pair = bounded_pair();
    let (client, server) = pair.connect_drained(true);
    assert_eq!(pair.server.readiness(server).unwrap(), OPEN);
    assert_eq!(write_all(&mut pair.client, client, &[7; 600]), 600);
    pair.steps(3);
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    for _ in 0..2 { assert!(!drain_events(&mut pair.server).contains(&Event::Readable(server)) && pair.server.readiness(server).unwrap().readable); }
    assert!(matches!(read_n(&mut pair.server, server, 100), Ok(ReadOutcome::Data { len: 100, .. })) && pair.server.readiness(server).unwrap().readable);
    assert!(read_all(&mut pair.server, server).len() == 500 && pair.server.readiness(server).unwrap() == OPEN);
    drain_events(&mut pair.server);
    assert_eq!(write_all(&mut pair.client, client, &[8; 10]), 10);
    let mut readable = false;
    for _ in 0..400 { pair.step(); readable |= drain_events(&mut pair.server).contains(&Event::Readable(server)); }
    assert!(readable && pair.server.readiness(server).unwrap().readable);

    let mut pair = bounded_pair();
    let (client, server) = pair.connect_drained(true);
    for b in [1u8, 2] {
        assert_eq!(write_all(&mut pair.client, client, &[b; 10]), 10);
        pair.steps(3);
        assert_eq!(readables(&drain_events(&mut pair.server), server), 1);
    }
    for b in [3u8, 4] { assert_eq!(write_all(&mut pair.client, client, &[b; 10]), 10); pair.steps(3); }
    assert_eq!(readables(&drain_events(&mut pair.server), server), 1);
    assert_eq!(write_all(&mut pair.server, server, &[5; 100]), 100);
    pair.steps(400);
    assert_eq!(read_all(&mut pair.client, client).len(), 100);
    pair.steps(400);
    assert_eq!((pair.server.send_progress(server).unwrap().acknowledged, readables(&drain_events(&mut pair.server), server)), (100, 0));
    pair.client.shutdown_write(client).unwrap(); pair.steps(3);
    assert!(readables(&drain_events(&mut pair.server), server) == 1 && read_all(&mut pair.server, server).len() == 40 && pair.server.try_read(server, &mut [0; 16]).unwrap() == ReadOutcome::Eof);

    for ask in [false, true] {
        let mut pair = bounded_pair();
        let (client, server) = pair.connect_drained(true);
        let accepted = write_all(&mut pair.client, client, &[1; 16384]);
        assert!(accepted > 0 && accepted < 16384);
        if ask { assert!(!pair.client.readiness(client).unwrap().writable); }
        let mut writable = false;
        for _ in 0..400 { pair.step(); read_all(&mut pair.server, server); writable |= drain_events(&mut pair.client).contains(&Event::Writable(client)); }
        assert!(writable && pair.client.readiness(client).unwrap().writable);
    }
}

#[test]
fn readiness_follows_connect_close_reset_and_acceptable() {
    let mut pair = bounded_pair();
    let client = pair.client.connect(pair.server_addr).unwrap();
    assert_eq!(pair.client.readiness(client).unwrap(), Readiness::default());
    let mut connected = false;
    for _ in 0..20 { pair.step(); connected |= drain_events(&mut pair.client).contains(&Event::Connected(client)); }
    assert!(connected && pair.client.readiness(client).unwrap() == OPEN);

    let mut pair = bounded_pair();
    let (client, server) = pair.connect_drained(true);
    pair.client.shutdown_write(client).unwrap(); pair.steps(3);
    assert_eq!(pair.server.readiness(server).unwrap(), Readiness { readable: true, writable: true, read_closed: true, closed: false });
    let r = pair.client.readiness(client).unwrap();
    assert!(!r.writable && !r.read_closed && !r.closed);
    pair.server.shutdown_write(server).unwrap(); pair.steps(3);
    for (net, id) in [(&mut pair.client, client), (&mut pair.server, server)] {
        let r = net.readiness(id).unwrap();
        assert!(r.readable && r.read_closed && r.closed && !r.writable);
    }
    assert_eq!(pair.client.connection_info(client).unwrap().reason, Some(CloseReason::Normal));

    let mut pair = bounded_pair();
    let (client, server) = pair.connect_drained(true);
    pair.client.abort(client).unwrap(); pair.steps(3);
    let r = pair.server.readiness(server).unwrap();
    assert!(r.readable && r.read_closed && r.closed && !r.writable && pair.server.connection_info(server).unwrap().reason == Some(CloseReason::Reset));
    assert!(matches!(pair.client.readiness(client), Err(Error::InvalidHandle)));
    pair.server.close(server).unwrap();
    assert!(matches!(pair.server.readiness(server), Err(Error::InvalidHandle)));

    let mut pair = bounded_pair();
    assert!(!pair.server.acceptable(pair.listener).unwrap());
    for _ in 0..2 { pair.client.connect(pair.server_addr).unwrap(); }
    pair.steps(5);
    assert!(pair.server.acceptable(pair.listener).unwrap());
    pair.server.accept(pair.listener).unwrap();
    assert!(pair.server.acceptable(pair.listener).unwrap());
    pair.server.accept(pair.listener).unwrap();
    assert!(!pair.server.acceptable(pair.listener).unwrap());
    pair.server.close_listener(pair.listener).unwrap();
    assert!(matches!(pair.server.acceptable(pair.listener), Err(Error::InvalidHandle)));
}

// 2. Read-triggered Readable re-arming, NO_RECEIVE budget, and event ordering.

#[test]
fn reads_rearm_readable_for_leftover_data_fin_reset_and_drained_edge() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    assert!(matches!(read_n(&mut pair.server, server, 100), Ok(ReadOutcome::Data { len: 100, .. })) && readable_as_queued(&mut pair.server, server) && next_drain(&mut pair.server).is_empty());
    assert!(matches!(read_n(&mut pair.server, server, 200), Ok(ReadOutcome::Data { len: 200, .. })) && readable_as_queued(&mut pair.server, server));
    assert!(matches!(read_n(&mut pair.server, server, 1024), Ok(ReadOutcome::Data { len: 300, .. })) && pair.server.connection_info(server).unwrap().state == State::Established && !readable_as_queued(&mut pair.server, server));
    assert!(matches!(read_n(&mut pair.server, server, 1024), Err(Error::WouldBlock(BlockReason::Receive))) && !readable_as_queued(&mut pair.server, server));

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    write_ok(&mut pair.client, client, &[7; 600]); pair.client.shutdown_write(client).unwrap(); pair.steps(3);
    assert!(readables(&drain_events(&mut pair.server), server) == 1 && pair.server.connection_info(server).unwrap().state == State::CloseWait);
    assert!(matches!(read_n(&mut pair.server, server, 1024), Ok(ReadOutcome::Data { len: 600, .. })) && readable_as_queued(&mut pair.server, server));
    assert!(matches!(read_n(&mut pair.server, server, 1024), Ok(ReadOutcome::Eof)) && readable_as_queued(&mut pair.server, server));

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    pair.client.abort(client).unwrap(); pair.steps(3);
    assert!(drain_events(&mut pair.server).contains(&Event::Closed { connection: server, reason: Some(CloseReason::Reset) }));
    let mut total = 0;
    loop {
        match read_n(&mut pair.server, server, 100) {
            Ok(ReadOutcome::Data { len, .. }) => total += len,
            Err(Error::ConnectionClosed(Some(CloseReason::Reset))) => break,
            other => panic!("read: {other:?}"),
        }
        assert!(readable_as_queued(&mut pair.server, server));
    }
    assert_eq!(total, 600);
    for _ in 0..2 { assert!(readable_as_queued(&mut pair.server, server) && matches!(read_n(&mut pair.server, server, 100), Err(Error::ConnectionClosed(Some(CloseReason::Reset))))); }
    assert!(readable_as_queued(&mut pair.server, server));

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    assert!(matches!(read_n(&mut pair.server, server, 64), Err(Error::WouldBlock(_))) && next_drain(&mut pair.server).is_empty());
    write_ok(&mut pair.client, client, &[7; 128]); pair.steps(3);
    assert!(readables(&next_drain(&mut pair.server), server) == 1 && matches!(read_n(&mut pair.server, server, 128), Ok(ReadOutcome::Data { len: 128, .. })));
    assert!(matches!(read_n(&mut pair.server, server, 64), Err(Error::WouldBlock(_))) && next_drain(&mut pair.server).is_empty());
    pair.client.close(client).unwrap(); pair.steps(3);
    assert!(readables(&next_drain(&mut pair.server), server) == 1 && matches!(read_n(&mut pair.server, server, 64), Ok(ReadOutcome::Eof)));
}

#[test]
fn zero_receive_budget_defers_arrivals_and_retained_input_and_preserves_event_order() {
    // 1. NO_RECEIVE receives nothing and leaves unread remainder untouched.
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    assert!(matches!(read_n(&mut pair.server, server, 100), Ok(ReadOutcome::Data { len: 100, .. })));
    write_ok(&mut pair.client, client, &[8; 200]);
    pair.now += MS; pair.client.drive(pair.now, BUDGET).unwrap();
    let waiting = pair.to_server.len();
    assert!(waiting != 0 && (pair.server.drive(pair.now, NO_RECEIVE).unwrap().received, pair.to_server.len()) == (0, waiting));
    assert_eq!(next_drain(&mut pair.server), [Event::Readable(server)]);
    assert!(matches!(read_n(&mut pair.server, server, 1024), Ok(ReadOutcome::Data { len: 500, .. })) && !readable_as_queued(&mut pair.server, server));
    assert!(matches!(read_n(&mut pair.server, server, 1024), Err(Error::WouldBlock(BlockReason::Receive))));
    assert!(pair.server.drive(pair.now, BUDGET).unwrap().received == waiting && readables(&next_drain(&mut pair.server), server) == 1);
    assert!(matches!(read_n(&mut pair.server, server, 1024), Ok(ReadOutcome::Data { len: 200, .. })));

    // 2. NO_RECEIVE leaves retained_input retained while transmitting.
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    pair.server_ctrl.set_blocked(true);
    write_ok(&mut pair.server, server, b"reserved"); pair.server.drive(pair.now, BUDGET).unwrap();
    assert_eq!(write_ok(&mut pair.server, server, b"more"), 4);
    write_ok(&mut pair.client, client, &[7; 200]);
    for _ in 0..100 { pair.step(); if pair.server.stack_counters().retained_input != 0 { break; } }
    assert!(pair.server.stack_counters().retained_input != 0);
    drain_events(&mut pair.server); pair.server_ctrl.set_blocked(false); pair.now += MS;
    let rep = pair.server.drive(pair.now, NO_RECEIVE).unwrap();
    assert!(rep.received == 0 && rep.transmitted != 0 && pair.server.stack_counters().retained_input != 0);
    pair.server.drive(pair.now, NO_RECEIVE).unwrap();
    assert!(pair.server.stack_counters().retained_input != 0 && readables(&next_drain(&mut pair.server), server) == 0 && !pair.server.readiness(server).unwrap().readable);
    pair.server.drive(pair.now, BUDGET).unwrap();
    assert!(pair.server.stack_counters().retained_input == 0 && readables(&next_drain(&mut pair.server), server) == 1 && matches!(read_n(&mut pair.server, server, 1024), Ok(ReadOutcome::Data { len: 200, .. })));

    // 3. Queued Readable survives other API calls; Closed comes before queued Readable.
    let mut pair = Pair::new();
    let ((client, server), (other_client, other)) = (pair.connect_drained(true), pair.connect_drained(true));
    arrive(&mut pair, client, 600);
    write_ok(&mut pair.client, other_client, &[9; 100]); pair.steps(3); drain_events(&mut pair.server);
    assert!(matches!(read_n(&mut pair.server, server, 100), Ok(ReadOutcome::Data { len: 100, .. })));
    write_ok(&mut pair.server, server, b"reply");
    assert!(pair.server.readiness(server).unwrap().readable && pair.server.readiness(other).unwrap().readable);
    let _ = (pair.server.transport_info(server).unwrap(), pair.server.transport_info(other).unwrap(), pair.server.send_progress(server).unwrap(), pair.server.connection_info(server).unwrap());
    pair.server.close(other).unwrap();
    let events = next_drain(&mut pair.server);
    let mine: Vec<_> = events.iter().filter(|e| matches!(e, Event::Connected(id) | Event::Readable(id) | Event::Writable(id) if *id == server) || matches!(e, Event::Closed { connection, .. } if *connection == server)).collect();
    assert!(mine == [&Event::Readable(server)] && next_drain(&mut pair.server).is_empty());

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    pair.client.abort(client).unwrap(); pair.steps(3);
    assert!(matches!(read_n(&mut pair.server, server, 100), Ok(ReadOutcome::Data { len: 100, .. })) && pair.server.readiness(server).unwrap().readable);
    let mut out = [Event::NetworkStopped; 16];
    let rep = pair.server.drain_events(&mut out);
    assert!(out[..rep.written] == [Event::Closed { connection: server, reason: Some(CloseReason::Reset) }] && rep.more && next_drain(&mut pair.server) == [Event::Readable(server)]);
}

// 3. DriveReport::events_pending invariant across all event kinds.

fn checked_drive(net: &mut Network<Wire>, now: u64, budget: WorkBudget) -> (bool, Vec<Event>) {
    let rep = net.drive(now, budget).unwrap();
    let ev = drain_events(net);
    if !rep.events_pending { assert_eq!(ev, [], "drive reported no events pending"); }
    (rep.events_pending, ev)
}
struct CheckedPair { pair: Pair, client_events: Vec<(bool, Event)>, server_events: Vec<(bool, Event)> }
impl CheckedPair {
    fn new() -> Self {
        Self { pair: Pair::with_cfg(|c| { (c.tcp.connection.send_capacity, c.tcp.connection.send_capacity_max) = (2048, 0); }), client_events: Vec::new(), server_events: Vec::new() }
    }
    fn step(&mut self) {
        self.pair.now += MS;
        let (fc, ec) = checked_drive(&mut self.pair.client, self.pair.now, BUDGET);
        self.client_events.extend(ec.into_iter().map(|e| (fc, e)));
        let (fs, es) = checked_drive(&mut self.pair.server, self.pair.now, BUDGET);
        self.server_events.extend(es.into_iter().map(|e| (fs, e)));
    }
    fn steps(&mut self, n: usize) { for _ in 0..n { self.step(); } }
    fn connected(&mut self) -> (ConnId, ConnId) {
        let client = self.pair.client.connect(self.pair.server_addr).unwrap();
        for _ in 0..100 {
            self.step();
            if let Ok(server) = self.pair.server.accept(self.pair.listener) {
                self.pair.client.set_nodelay(client, true).unwrap();
                self.pair.server.set_nodelay(server, true).unwrap();
                self.steps(2); self.client_events.clear(); self.server_events.clear();
                return (client, server);
            }
        }
        panic!("handshake did not finish");
    }
    fn saw(events: &mut Vec<(bool, Event)>, pred: impl Fn(&Event) -> bool) -> bool {
        let mut found = false;
        for (flag, e) in events.drain(..) { if pred(&e) { assert!(flag, "{e:?} drained after !events_pending"); found = true; } }
        found
    }
}

#[test]
fn events_pending_matches_idle_connected_acceptable_readable_closed_writable_advice_and_passive_error() {
    let mut p = CheckedPair::new();
    let client = p.pair.client.connect(p.pair.server_addr).unwrap();
    p.steps(5);
    let listener = p.pair.listener;
    assert!(CheckedPair::saw(&mut p.client_events, |e| *e == Event::Connected(client)) && CheckedPair::saw(&mut p.server_events, |e| *e == Event::Acceptable(listener)));

    let mut p = CheckedPair::new();
    let (client, _) = p.connected();
    p.steps(400);
    for b in [BUDGET, WorkBudget::new(0, 32, 0, 0)] { let (f, e) = checked_drive(&mut p.pair.client, p.pair.now, b); assert!(!f && e.is_empty()); }
    write_ok(&mut p.pair.client, client, &[1; 100]);
    assert!(!checked_drive(&mut p.pair.client, p.pair.now, WorkBudget::new(0, 32, 0, 0)).0);

    let mut p = CheckedPair::new();
    let (client, server) = p.connected();
    write_ok(&mut p.pair.client, client, &[7; 600]); p.steps(3);
    assert!(CheckedPair::saw(&mut p.server_events, |e| *e == Event::Readable(server)) && read_all(&mut p.pair.server, server).len() == 600);
    p.pair.server.abort(server).unwrap(); p.steps(3);
    assert!(CheckedPair::saw(&mut p.client_events, |e| matches!(e, Event::Closed { connection, .. } if *connection == client)));

    let mut p = CheckedPair::new();
    let (client, server) = p.connected();
    assert!(write_ok(&mut p.pair.client, client, &[1; 16384]) < 16384);
    assert!(p.pair.client.try_write(client, &[1; 16384], WriteOptions::default()).is_err_and(|e| e.is_would_block()));
    let mut writable = false;
    for _ in 0..400 { p.step(); read_all(&mut p.pair.server, server); writable |= CheckedPair::saw(&mut p.client_events, |e| *e == Event::Writable(client)); }
    assert!(writable);

    let mut p = CheckedPair::new();
    let (client, _) = p.connected();
    p.pair.client_ctrl.lock().lose_all = true;
    write_ok(&mut p.pair.client, client, &[3; 100]);
    let mut advised = false;
    for _ in 0..600 {
        p.pair.now += 100 * MS;
        let (f, e) = checked_drive(&mut p.pair.client, p.pair.now, BUDGET);
        p.client_events.extend(e.into_iter().map(|ev| (f, ev)));
        advised |= CheckedPair::saw(&mut p.client_events, |e| matches!(e, Event::RouteAdvice { .. }));
        if advised { break; }
    }
    assert!(advised);

    let (peer, local, mut p) = (Ipv4Addr::new(10, 75, 0, 1), Ipv4Addr::new(10, 75, 0, 2), CheckedPair::new());
    p.pair.to_server.push(tcp_packet(IpAddr::V4(peer), IpAddr::V4(local), 40_000, PORT, 1, 0, SYN, &[]));
    assert_eq!(checked_drive(&mut p.pair.server, MS, BUDGET).1, []);
    let synack = p.pair.to_client.pop().expect("SYN-ACK");
    assert_eq!(tcp_flags(&synack), SYN | ACK);
    p.pair.to_server.push(ipv4(peer, local, 1, &icmp4_msg(3, 1, [0; 4], &synack[..28])));
    let (flag, events) = checked_drive(&mut p.pair.server, 2 * MS, BUDGET);
    assert!(flag && events.iter().any(|e| matches!(e, Event::PassiveError { listener, .. } if *listener == p.pair.listener)));
}
