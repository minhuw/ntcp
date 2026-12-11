mod common;

use common::*;
use ntcp_native::*;

fn next_drain(net: &mut Network<Wire>) -> Vec<Event> {
    let mut out = [Event::NetworkStopped; 16];
    let report = net.drain_events(&mut out);
    assert!(report.written < out.len());
    out[..report.written].to_vec()
}

fn readables(events: &[Event], id: ConnId) -> usize {
    events.iter().filter(|&&e| e == Event::Readable(id)).count()
}

fn readable_as_queued(net: &mut Network<Wire>, id: ConnId) -> bool {
    let readable = net.readiness(id).unwrap().readable;
    let events = next_drain(net);
    assert_eq!(readables(&events, id), usize::from(readable), "{events:?}");
    readable
}

fn read_n(net: &mut Network<Wire>, id: ConnId, len: usize) -> Result<ReadOutcome> {
    net.try_read(id, &mut vec![0; len])
}

fn arrive(pair: &mut Pair, client: ConnId, len: usize) {
    assert_eq!(
        pair.client
            .try_write(client, &vec![7; len], WriteOptions::default())
            .unwrap()
            .accepted,
        len
    );
    pair.steps(3);
    drain_events(&mut pair.server);
}

#[test]
fn a_read_that_leaves_data_queues_readable() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    assert!(matches!(
        read_n(&mut pair.server, server, 100),
        Ok(ReadOutcome::Data { len: 100, .. })
    ));
    assert!(readable_as_queued(&mut pair.server, server));
    assert!(next_drain(&mut pair.server).is_empty());
    assert!(matches!(
        read_n(&mut pair.server, server, 200),
        Ok(ReadOutcome::Data { len: 200, .. })
    ));
    assert!(readable_as_queued(&mut pair.server, server));
}

#[test]
fn a_read_that_takes_all_data_in_established_queues_nothing() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Ok(ReadOutcome::Data { len: 600, .. })
    ));
    assert_eq!(pair.server.connection_info(server).unwrap().state, State::Established);
    assert!(!readable_as_queued(&mut pair.server, server));
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Err(Error::WouldBlock(BlockReason::Receive))
    ));
    assert!(!readable_as_queued(&mut pair.server, server));
}

#[test]
fn a_read_that_takes_the_data_before_the_fin_queues_readable_for_the_eof() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    pair.client
        .try_write(client, &[7; 600], WriteOptions::default())
        .unwrap();
    pair.client.shutdown_write(client).unwrap();
    pair.steps(3);
    assert_eq!(readables(&drain_events(&mut pair.server), server), 1);
    assert_eq!(pair.server.connection_info(server).unwrap().state, State::CloseWait);
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Ok(ReadOutcome::Data { len: 600, .. })
    ));
    assert!(readable_as_queued(&mut pair.server, server));
    assert!(matches!(read_n(&mut pair.server, server, 1024), Ok(ReadOutcome::Eof)));
    assert!(readable_as_queued(&mut pair.server, server));
}

#[test]
fn a_read_after_a_reset_queues_readable_while_the_reset_is_pending() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    pair.client.abort(client).unwrap();
    pair.steps(3);
    let events = drain_events(&mut pair.server);
    assert!(events.contains(&Event::Closed {
        connection: server,
        reason: Some(CloseReason::Reset),
    }));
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
    for _ in 0..2 {
        assert!(readable_as_queued(&mut pair.server, server));
        assert!(matches!(
            read_n(&mut pair.server, server, 100),
            Err(Error::ConnectionClosed(Some(CloseReason::Reset)))
        ));
    }
    assert!(readable_as_queued(&mut pair.server, server));
}

#[test]
fn a_drive_with_no_receive_budget_receives_nothing() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 300);
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Ok(ReadOutcome::Data { len: 300, .. })
    ));
    pair.client
        .try_write(client, &[8; 200], WriteOptions::default())
        .unwrap();
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    let waiting = pair.to_server.len();
    assert!(waiting != 0);
    let report = pair.server.drive(pair.now, NO_RECEIVE).unwrap();
    assert_eq!((report.received, pair.to_server.len()), (0, waiting));
    assert!(next_drain(&mut pair.server).is_empty());
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Err(Error::WouldBlock(BlockReason::Receive))
    ));
    assert_eq!(pair.server.drive(pair.now, BUDGET).unwrap().received, waiting);
    assert_eq!(readables(&next_drain(&mut pair.server), server), 1);
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Ok(ReadOutcome::Data { len: 200, .. })
    ));
}

#[test]
fn a_drive_with_no_receive_budget_adds_nothing_to_what_a_read_left() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    assert!(matches!(
        read_n(&mut pair.server, server, 100),
        Ok(ReadOutcome::Data { len: 100, .. })
    ));
    pair.client
        .try_write(client, &[8; 200], WriteOptions::default())
        .unwrap();
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    assert!(!pair.to_server.is_empty());
    assert_eq!(pair.server.drive(pair.now, NO_RECEIVE).unwrap().received, 0);
    assert_eq!(next_drain(&mut pair.server), [Event::Readable(server)]);
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Ok(ReadOutcome::Data { len: 500, .. })
    ));
    assert!(!readable_as_queued(&mut pair.server, server));
}

#[test]
fn a_drive_with_no_receive_budget_leaves_retained_input_retained() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    pair.server_ctrl.set_blocked(true);
    pair.server
        .try_write(server, b"reserved", WriteOptions::default())
        .unwrap();
    pair.server.drive(pair.now, BUDGET).unwrap();
    assert_eq!(
        pair.server
            .try_write(server, b"more", WriteOptions::default())
            .unwrap()
            .accepted,
        4
    );
    pair.client
        .try_write(client, &[7; 200], WriteOptions::default())
        .unwrap();
    for _ in 0..100 {
        pair.step();
        if pair.server.counters().retained_input != 0 {
            break;
        }
    }
    assert!(pair.server.counters().retained_input != 0);
    drain_events(&mut pair.server);
    pair.server_ctrl.set_blocked(false);
    pair.now += MS;
    let report = pair.server.drive(pair.now, NO_RECEIVE).unwrap();
    assert_eq!(report.received, 0);
    assert!(report.transmitted != 0 && pair.server.counters().retained_input != 0);
    pair.server.drive(pair.now, NO_RECEIVE).unwrap();
    assert!(pair.server.counters().retained_input != 0);
    assert_eq!(readables(&next_drain(&mut pair.server), server), 0);
    assert!(!pair.server.readiness(server).unwrap().readable);
    pair.server.drive(pair.now, BUDGET).unwrap();
    assert_eq!(pair.server.counters().retained_input, 0);
    assert_eq!(readables(&next_drain(&mut pair.server), server), 1);
    assert!(matches!(
        read_n(&mut pair.server, server, 1024),
        Ok(ReadOutcome::Data { len: 200, .. })
    ));
}

#[test]
fn the_readable_a_read_queued_is_the_next_drains_event_after_other_calls() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    let (other_client, other) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    pair.client
        .try_write(other_client, &[9; 100], WriteOptions::default())
        .unwrap();
    pair.steps(3);
    drain_events(&mut pair.server);
    assert!(matches!(
        read_n(&mut pair.server, server, 100),
        Ok(ReadOutcome::Data { len: 100, .. })
    ));
    pair.server
        .try_write(server, b"reply", WriteOptions::default())
        .unwrap();
    assert!(pair.server.readiness(server).unwrap().readable);
    assert!(pair.server.readiness(other).unwrap().readable);
    pair.server.transport_info(server).unwrap();
    pair.server.transport_info(other).unwrap();
    pair.server.send_progress(server).unwrap();
    pair.server.connection_info(server).unwrap();
    pair.server.close(other).unwrap();
    let events = next_drain(&mut pair.server);
    let mine: Vec<_> = events
        .iter()
        .filter(|e| match e {
            Event::Connected(id) | Event::Readable(id) | Event::Writable(id) => *id == server,
            Event::Closed { connection, .. } => *connection == server,
            _ => false,
        })
        .collect();
    assert_eq!(mine, [&Event::Readable(server)], "{events:?}");
    assert!(next_drain(&mut pair.server).is_empty());
}

#[test]
fn a_closed_due_comes_before_the_readable_a_read_queued() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    arrive(&mut pair, client, 600);
    pair.client.abort(client).unwrap();
    pair.steps(3);
    assert!(matches!(
        read_n(&mut pair.server, server, 100),
        Ok(ReadOutcome::Data { len: 100, .. })
    ));
    assert!(pair.server.readiness(server).unwrap().readable);
    let mut out = [Event::NetworkStopped; 16];
    let report = pair.server.drain_events(&mut out);
    assert_eq!(
        out[..report.written],
        [Event::Closed {
            connection: server,
            reason: Some(CloseReason::Reset),
        }]
    );
    assert!(report.more);
    assert_eq!(next_drain(&mut pair.server), [Event::Readable(server)]);
}

#[test]
fn drained_flag_rearms_for_data_and_fin() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    assert!(matches!(
        read_n(&mut pair.server, server, 64),
        Err(Error::WouldBlock(_))
    ));
    assert!(next_drain(&mut pair.server).is_empty());
    pair.client
        .try_write(client, &[7; 128], WriteOptions::default())
        .unwrap();
    pair.steps(3);
    assert_eq!(readables(&next_drain(&mut pair.server), server), 1);
    assert!(matches!(
        read_n(&mut pair.server, server, 128),
        Ok(ReadOutcome::Data { len: 128, .. })
    ));
    assert!(matches!(
        read_n(&mut pair.server, server, 64),
        Err(Error::WouldBlock(_))
    ));
    assert!(next_drain(&mut pair.server).is_empty());
    pair.client.close(client).unwrap();
    pair.steps(3);
    assert_eq!(readables(&next_drain(&mut pair.server), server), 1);
    assert!(matches!(read_n(&mut pair.server, server, 64), Ok(ReadOutcome::Eof)));
}
