mod common;

use common::*;
use ntcp_native::*;
use std::io::IoSlice;

struct Seg {
    flags: u8,
    window: usize,
    payload: usize,
}

fn seg(packet: &[u8]) -> Seg {
    Seg {
        flags: tcp_flags(packet),
        window: window_field(packet),
        payload: tcp_payload_len(packet),
    }
}

fn client_output(pair: &mut Pair) -> Vec<Seg> {
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    pair.to_server.packets().iter().map(|p| seg(p)).collect()
}

fn reserve(pair: &mut Pair, client: ConnId, len: usize) {
    pair.client_ctrl.set_blocked(true);
    let r = pair
        .client
        .try_write(client, &vec![3; len], WriteOptions::default())
        .unwrap();
    assert_eq!(r.accepted, len);
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    assert!(pair.to_server.is_empty());
}

fn server_reads(pair: &mut Pair, server: ConnId, len: usize) -> (usize, Option<ReadOutcome>) {
    let (mut read, mut out) = (0, [0; 4096]);
    for _ in 0..100 {
        pair.step();
        loop {
            match pair.server.try_read(server, &mut out) {
                Ok(ReadOutcome::Data { len, .. }) => read += len,
                Ok(other) => return (read, Some(other)),
                Err(Error::WouldBlock(_)) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        if read >= len {
            return (read, None);
        }
    }
    (read, None)
}

fn count(events: &[Event], event: Event) -> usize {
    events.iter().filter(|&&e| e == event).count()
}

#[test]
fn connected_is_given_while_the_ack_of_the_syn_ack_is_reserved() {
    let mut pair = Pair::new();
    let client = pair.client.connect(pair.server_addr).unwrap();
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    assert!(drain_events(&mut pair.client).is_empty());
    pair.server.drive(pair.now, BUDGET).unwrap();
    assert!(!pair.to_client.is_empty());
    pair.client_ctrl.set_blocked(true);
    pair.step();
    assert_eq!(drain_events(&mut pair.client), [Event::Connected(client)]);
    pair.client.set_nodelay(client, true).unwrap();
    assert_eq!(
        pair.client
            .try_write(client, b"x", WriteOptions::default())
            .unwrap()
            .accepted,
        1
    );
    for _ in 0..3 {
        pair.step();
        assert!(drain_events(&mut pair.client).is_empty());
    }
    assert!(pair.to_server.is_empty());
    assert!(pair.server.accept(pair.listener).is_err());
    pair.client_ctrl.set_blocked(false);
    pair.step();
    assert!(drain_events(&mut pair.client).is_empty());
    let server = pair.server.accept(pair.listener).unwrap();
    assert_eq!(server_reads(&mut pair, server, 1).0, 1);
    assert!(drain_events(&mut pair.client).is_empty());
}

#[test]
fn readable_is_given_while_the_ack_of_the_data_is_reserved() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    pair.client_ctrl.set_blocked(true);
    pair.server
        .try_write(server, &[7; 600], WriteOptions::default())
        .unwrap();
    pair.server.drive(pair.now, BUDGET).unwrap();
    assert!(!pair.to_client.is_empty());
    pair.step();
    assert!(pair.client.readiness(client).unwrap().readable);
    assert_eq!(drain_events(&mut pair.client), [Event::Readable(client)]);
    assert!(matches!(
        pair.client.try_read(client, &mut [0; 1024]),
        Ok(ReadOutcome::Data { len: 600, .. })
    ));
    assert!(!pair.client.readiness(client).unwrap().readable);
    for _ in 0..3 {
        pair.step();
        assert!(drain_events(&mut pair.client).is_empty());
    }
    assert!(pair.to_server.is_empty());
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    assert!(!sent.is_empty() && sent.iter().all(|s| s.payload == 0));
    assert!(drain_events(&mut pair.client).is_empty());
    assert!(matches!(
        pair.client.try_read(client, &mut [0; 1024]),
        Err(Error::WouldBlock(BlockReason::Receive))
    ));
}

#[test]
fn a_write_is_queued_while_the_output_is_reserved() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    let mut queued = 100;
    loop {
        match pair
            .client
            .try_write(client, &[4; 65536], WriteOptions::default())
        {
            Ok(r) => queued += r.accepted,
            Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(queued > 100 && pair.to_server.is_empty());
    pair.client_ctrl.set_blocked(false);
    assert_eq!(server_reads(&mut pair, server, queued).0, queued);
    assert_eq!(count(&drain_events(&mut pair.client), Event::Writable(client)), 1);
}

#[test]
fn a_vectored_write_is_queued_while_the_output_is_reserved() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    let r = pair
        .client
        .try_write_vectored(client, &[IoSlice::new(&[6; 24]), IoSlice::new(&[7; 1000])])
        .unwrap();
    assert_eq!(r.accepted, 1024);
    assert!(pair.to_server.is_empty());
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    let data: Vec<_> = sent.iter().filter(|s| s.payload != 0).collect();
    assert_eq!(data.len(), 2);
    assert_eq!((data[0].payload, data[1].payload), (100, 1024));
    assert_ne!(data[1].flags & PSH, 0);
    assert_eq!(server_reads(&mut pair, server, 1124).0, 1124);
    assert!(drain_events(&mut pair.client).is_empty());
}

#[test]
fn nodelay_pushes_held_frames_as_the_reservation_ends() {
    for nodelay in [false, true] {
        let mut pair = Pair::new();
        let (client, _) = pair.connect_drained(false);
        reserve(&mut pair, client, 100);
        pair.client
            .try_write(client, &[5; 100], WriteOptions::default())
            .unwrap();
        if nodelay {
            pair.client.set_nodelay(client, true).unwrap();
        }
        pair.client_ctrl.set_blocked(false);
        let payload: Vec<_> = client_output(&mut pair)
            .into_iter()
            .map(|s| s.payload)
            .filter(|&n| n != 0)
            .collect();
        assert_eq!(payload, if nodelay { &[100, 100][..] } else { &[100][..] });
        assert!(drain_events(&mut pair.client).is_empty());
    }
}

#[test]
fn shutdown_queues_the_fin_while_the_output_is_reserved() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    pair.client.shutdown_write(client).unwrap();
    let w = pair.client.try_write(client, b"late", WriteOptions::default());
    assert!(w.is_err() && !w.unwrap_err().is_would_block());
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    assert_eq!(sent[0].payload, 100);
    assert!(sent.iter().any(|s| s.flags & FIN != 0));
    assert_eq!(server_reads(&mut pair, server, usize::MAX), (100, Some(ReadOutcome::Eof)));
    assert!(drain_events(&mut pair.client).is_empty());

    let mut pair = Pair::new();
    pair.client_ctrl.set_blocked(true);
    let client = pair.client.connect(pair.server_addr).unwrap();
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    pair.client.shutdown_write(client).unwrap();
    assert!(drain_events(&mut pair.client).is_empty());
    pair.client_ctrl.set_blocked(false);
    pair.steps(3);
    assert_eq!(
        drain_events(&mut pair.client),
        [
            Event::Closed {
                connection: client,
                reason: Some(CloseReason::Normal),
            },
            Event::Readable(client),
        ]
    );
    assert_eq!(pair.client.try_read(client, &mut [0; 16]).unwrap(), ReadOutcome::Eof);
}

#[test]
fn buffer_setters_apply_while_the_output_is_reserved() {
    let mut pair = Pair::new();
    let (client, _) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    let (send, receive) = pair.client.buffer_capacities(client).unwrap();
    pair.client.set_send_buffer(client, send * 2).unwrap();
    pair.client.set_receive_buffer(client, receive * 4).unwrap();
    assert_eq!(pair.client.buffer_capacities(client).unwrap(), (send * 2, receive * 4));
    pair.client
        .try_write(client, &[6; 100], WriteOptions::default())
        .unwrap();
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    let data: Vec<&Seg> = sent.iter().filter(|s| s.payload != 0).collect();
    assert_eq!(data.len(), 2);
    assert!(data[1].window > data[0].window);
    assert!(drain_events(&mut pair.client).is_empty());
}

#[test]
fn close_abort_and_close_listener_wait_for_the_reservation() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    pair.client.close(client).unwrap();
    pair.client_ctrl.set_blocked(false);
    assert_eq!(server_reads(&mut pair, server, usize::MAX), (100, Some(ReadOutcome::Eof)));

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    pair.client.abort(client).unwrap();
    assert_eq!(
        pair.client
            .try_write(client, b"x", WriteOptions::default())
            .err()
            .map(|e| e.is_would_block()),
        Some(false)
    );
    pair.client_ctrl.set_blocked(false);
    assert!(client_output(&mut pair).iter().any(|s| s.flags & RST != 0));
    let mut ended = None;
    for _ in 0..10 {
        pair.step();
        match pair.server.try_read(server, &mut [0; 1024]) {
            Err(Error::WouldBlock(_)) | Ok(ReadOutcome::Data { .. }) => {}
            other => {
                ended = Some(other);
                break;
            }
        }
    }
    assert!(matches!(
        ended.unwrap(),
        Err(Error::ConnectionClosed(Some(CloseReason::Reset)))
    ));

    let mut pair = Pair::new();
    pair.server_ctrl.set_blocked(true);
    pair.client.connect(pair.server_addr).unwrap();
    pair.step();
    assert!(pair.to_client.is_empty());
    pair.server.close_listener(pair.listener).unwrap();
    assert!(matches!(pair.server.accept(pair.listener), Err(Error::InvalidHandle)));
    pair.step();
    pair.server_ctrl.set_blocked(false);
    pair.steps(3);
    pair.server.listen(PORT, 4).unwrap();
}

#[test]
fn a_child_whose_output_is_reserved_is_accepted() {
    let mut pair = Pair::new();
    let client = pair.client.connect(pair.server_addr).unwrap();
    pair.client.set_nodelay(client, true).unwrap();
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    pair.server.drive(pair.now, BUDGET).unwrap();
    pair.now += MS;
    pair.client.drive(pair.now, BUDGET).unwrap();
    assert_eq!(drain_events(&mut pair.client), [Event::Connected(client)]);
    pair.client
        .try_write(client, &[2; 100], WriteOptions::default())
        .unwrap();
    pair.client.drive(pair.now, BUDGET).unwrap();
    pair.server_ctrl.set_blocked(true);
    pair.server.drive(pair.now, BUDGET).unwrap();
    assert!(pair.to_client.is_empty());
    assert_eq!(drain_events(&mut pair.server), [Event::Acceptable(pair.listener)]);
    let server = pair.server.accept(pair.listener).unwrap();
    assert!(matches!(
        pair.server.try_read(server, &mut [0; 1024]),
        Ok(ReadOutcome::Data { len: 100, .. })
    ));
    pair.server_ctrl.set_blocked(false);
    let mut events = drain_events(&mut pair.server);
    for _ in 0..3 {
        pair.step();
        events.extend(drain_events(&mut pair.server));
    }
    assert_eq!(count(&events, Event::Acceptable(pair.listener)), 0);
    assert_eq!(count(&events, Event::Connected(server)), 1);
}
