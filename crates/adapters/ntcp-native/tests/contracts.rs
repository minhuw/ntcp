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

#[test]
fn a_sleeping_caller_sleeps_while_the_driver_keeps_staged_frames() {
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let config = |ip: [u8; 4], local_mac, peer| {
        let mut c = base_config(ip.into());
        c.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer) };
        c
    };
    let wire = BurstWire::new(to_client.clone(), to_server.clone(), 1500);
    let ctrl = wire.ctrl();
    let mut client = Network::new(config([10, 93, 0, 1], MAC_A, MAC_B), wire, [1; 32], 0).unwrap();
    let mut server = Network::new(config([10, 93, 0, 2], MAC_B, MAC_A), BurstWire::new(to_server, to_client, 1500), [2; 32], 0).unwrap();
    let listener = server.listen(PORT, 4).unwrap();
    let c = client.connect(([10, 93, 0, 2], PORT).into()).unwrap();
    let mut now = 0;
    let mut step = |client: &mut Network<BurstWire>, server: &mut Network<BurstWire>, now: &mut u64| {
        *now += MS;
        client.drive_step(*now, BUDGET);
        server.drive_step(*now, BUDGET);
    };
    for _ in 0..5 { step(&mut client, &mut server, &mut now); }
    let s = server.accept(listener).unwrap();
    for i in 0..20u8 {
        write_ok(&mut client, c, &[i; 64]);
        client.push_step(c, now);
        step(&mut client, &mut server, &mut now);
        assert_eq!(read_all(&mut server, s), [i; 64]);
        write_ok(&mut server, s, &[i; 64]);
        server.push_step(s, now);
        step(&mut client, &mut server, &mut now);
        assert_eq!(read_all(&mut client, c), [i; 64]);
    }
    assert!(client.fast_path_active_flows() == 1);
    ctrl.set_tx_mode(TxMode::Down);
    write_ok(&mut client, c, b"staged");
    client.push_step(c, now);
    assert_slept(sleep_through(&mut client, &mut now), "staged");
    ctrl.set_tx_mode(TxMode::Submit);
    let mut got = Vec::new();
    for _ in 0..2_000 { step(&mut client, &mut server, &mut now); got.extend(read_all(&mut server, s)); }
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

/// The network's own queue is full, here of a listener's errors, so that a drive can't collect what the stack raises
/// next. That keeps no caller awake that doesn't drain. Once a drain has made room, the next drive is due at once.
#[test]
fn a_full_event_queue_lets_a_caller_sleep_until_it_drains() {
    let (peer, local) = (Ipv4Addr::new(10, 75, 0, 1), Ipv4Addr::new(10, 75, 0, 2));
    // Room for one event per connection, control packet and listener.
    let mut pair = Pair::with_cfg(|c| (c.tcp.max_connections, c.tcp.max_control_packets, c.tcp.max_listeners) = (2, 1, 1));
    let (client, server) = pair.connect_drained(true);
    pair.steps(400);
    pair.to_server.push(tcp_packet(peer.into(), local.into(), 40_000, PORT, 1, 0, SYN, &[]));
    pair.server.drive_step(pair.now, BUDGET);
    let syn_ack = pair.to_client.pop().unwrap();
    for _ in 0..4 {
        pair.to_server.push(ipv4(peer, local, 1, &icmp4_msg(3, 1, [0; 4], &syn_ack[..28])));
        pair.server.drive_step(pair.now, BUDGET);
    }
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
