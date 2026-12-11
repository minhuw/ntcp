mod common;

use common::*;
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr};

fn checked_drive(net: &mut Network<Wire>, now: u64, budget: WorkBudget) -> (bool, Vec<Event>) {
    let report = net.drive(now, budget).unwrap();
    let events = drain_events(net);
    if !report.events_pending {
        assert_eq!(events, [], "a drive reported no events pending");
    }
    (report.events_pending, events)
}

struct CheckedPair {
    pair: Pair,
    client_events: Vec<(bool, Event)>,
    server_events: Vec<(bool, Event)>,
}

impl CheckedPair {
    fn new() -> Self {
        let cfg = |c: &mut NetworkConfig| {
            c.tcp.connection.send_capacity = 2048;
            c.tcp.connection.send_capacity_max = 0;
        };
        Self {
            pair: Pair::build(false, false, cfg, cfg, |w| w, |w| w),
            client_events: Vec::new(),
            server_events: Vec::new(),
        }
    }

    fn step(&mut self) {
        self.pair.now += MS;
        let (f, e) = checked_drive(&mut self.pair.client, self.pair.now, BUDGET);
        self.client_events.extend(e.into_iter().map(|ev| (f, ev)));
        let (f, e) = checked_drive(&mut self.pair.server, self.pair.now, BUDGET);
        self.server_events.extend(e.into_iter().map(|ev| (f, ev)));
    }

    fn steps(&mut self, n: usize) {
        for _ in 0..n {
            self.step();
        }
    }

    fn connected(&mut self) -> (ConnId, ConnId) {
        let client = self.pair.client.connect(self.pair.server_addr).unwrap();
        for _ in 0..100 {
            self.step();
            if let Ok(server) = self.pair.server.accept(self.pair.listener) {
                self.pair.client.set_nodelay(client, true).unwrap();
                self.pair.server.set_nodelay(server, true).unwrap();
                self.steps(2);
                self.client_events.clear();
                self.server_events.clear();
                return (client, server);
            }
        }
        panic!("handshake did not finish");
    }

    fn saw(events: &mut Vec<(bool, Event)>, pred: impl Fn(&Event) -> bool) -> bool {
        let mut found = false;
        for (flag, e) in events.drain(..) {
            if pred(&e) {
                assert!(flag, "{e:?} drained after a drive reporting none pending");
                found = true;
            }
        }
        found
    }
}

#[test]
fn an_idle_drive_has_no_events_pending() {
    let mut p = CheckedPair::new();
    let (client, _) = p.connected();
    p.steps(400);
    for budget in [BUDGET, WorkBudget::new(0, 32, 0, 0)] {
        let (flag, events) = checked_drive(&mut p.pair.client, p.pair.now, budget);
        assert!(!flag && events.is_empty(), "{events:?}");
    }
    p.pair
        .client
        .try_write(client, &[1; 100], WriteOptions::default())
        .unwrap();
    let (flag, _) = checked_drive(&mut p.pair.client, p.pair.now, WorkBudget::new(0, 32, 0, 0));
    assert!(!flag);
}

#[test]
fn connected_and_acceptable_are_pending() {
    let mut p = CheckedPair::new();
    let client = p.pair.client.connect(p.pair.server_addr).unwrap();
    p.steps(5);
    let listener = p.pair.listener;
    assert!(CheckedPair::saw(&mut p.client_events, |e| *e == Event::Connected(client)));
    assert!(CheckedPair::saw(&mut p.server_events, |e| *e == Event::Acceptable(listener)));
}

#[test]
fn readable_and_closed_are_pending() {
    let mut p = CheckedPair::new();
    let (client, server) = p.connected();
    p.pair
        .client
        .try_write(client, &[7; 600], WriteOptions::default())
        .unwrap();
    p.steps(3);
    assert!(CheckedPair::saw(&mut p.server_events, |e| *e == Event::Readable(server)));
    assert_eq!(read_all(&mut p.pair.server, server).len(), 600);
    p.pair.server.abort(server).unwrap();
    p.steps(3);
    assert!(CheckedPair::saw(&mut p.client_events, |e| {
        matches!(e, Event::Closed { connection, .. } if *connection == client)
    }));
}

#[test]
fn writable_is_pending() {
    let mut p = CheckedPair::new();
    let (client, server) = p.connected();
    let accepted = p
        .pair
        .client
        .try_write(client, &[1; 16384], WriteOptions::default())
        .unwrap()
        .accepted;
    assert!(accepted < 16384);
    assert!(
        p.pair
            .client
            .try_write(client, &[1; 16384], WriteOptions::default())
            .is_err_and(|e| e.is_would_block())
    );
    let mut writable = false;
    for _ in 0..400 {
        p.step();
        read_all(&mut p.pair.server, server);
        writable |= CheckedPair::saw(&mut p.client_events, |e| *e == Event::Writable(client));
    }
    assert!(writable);
}

#[test]
fn route_advice_is_pending() {
    let mut p = CheckedPair::new();
    let (client, _) = p.connected();
    p.pair.client_ctrl.set_lose_all(true);
    p.pair
        .client
        .try_write(client, &[3; 100], WriteOptions::default())
        .unwrap();
    let mut advised = false;
    for _ in 0..600 {
        p.pair.now += 100 * MS;
        let (f, e) = checked_drive(&mut p.pair.client, p.pair.now, BUDGET);
        p.client_events.extend(e.into_iter().map(|ev| (f, ev)));
        advised |= CheckedPair::saw(&mut p.client_events, |e| {
            matches!(e, Event::RouteAdvice { .. })
        });
        if advised {
            break;
        }
    }
    assert!(advised);
}

#[test]
fn passive_error_is_pending() {
    let peer = Ipv4Addr::new(10, 75, 0, 1);
    let local = Ipv4Addr::new(10, 75, 0, 2);
    let mut p = CheckedPair::new();
    let syn = tcp_packet(IpAddr::V4(peer), IpAddr::V4(local), 40_000, PORT, 1, 0, SYN, &[]);
    p.pair.to_server.push(syn);
    let (_, events) = checked_drive(&mut p.pair.server, MS, BUDGET);
    assert_eq!(events, []);
    let synack = p.pair.to_client.pop().expect("a SYN-ACK");
    assert_eq!(tcp_flags(&synack), SYN | ACK);
    let msg = icmp4_msg(3, 1, [0; 4], &synack[..28]);
    p.pair.to_server.push(ipv4(peer, local, 1, &msg));
    let (flag, events) = checked_drive(&mut p.pair.server, 2 * MS, BUDGET);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::PassiveError { listener, .. } if *listener == p.pair.listener)),
        "{events:?}"
    );
    assert!(flag);
}
