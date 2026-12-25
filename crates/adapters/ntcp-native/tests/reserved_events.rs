mod common;

use common::*;
use ntcp_native::*;
use std::io::IoSlice;

struct Seg { flags: u8, window: usize, payload: usize }
fn seg(p: &[u8]) -> Seg { Seg { flags: tcp_flags(p), window: window_field(p), payload: tcp_payload_len(p) } }
fn client_output(pair: &mut Pair) -> Vec<Seg> {
    pair.now += MS;
    pair.client.drive_step(pair.now, BUDGET);
    pair.to_server.packets().iter().map(|p| seg(p)).collect()
}
fn reserve(pair: &mut Pair, client: ConnId, len: usize) {
    pair.client_ctrl.set_blocked(true);
    assert_eq!(write_ok(&mut pair.client, client, &vec![3; len]), len);
    pair.now += MS;
    pair.client.drive_step(pair.now, BUDGET);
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
        if read >= len { return (read, None); }
    }
    (read, None)
}

#[test]
fn connected_and_readable_arrive_while_acks_are_reserved() {
    let mut pair = Pair::new();
    let client = pair.client.connect(pair.server_addr).unwrap();
    pair.now += MS; pair.client.drive_step(pair.now, BUDGET);
    assert!(drain_events(&mut pair.client).is_empty());
    pair.server.drive_step(pair.now, BUDGET);
    assert!(!pair.to_client.is_empty());
    pair.client_ctrl.set_blocked(true); pair.step();
    assert_eq!(drain_events(&mut pair.client), [Event::Connected(client)]);
    pair.client.set_nodelay(client, true).unwrap();
    assert_eq!(write_ok(&mut pair.client, client, b"x"), 1);
    for _ in 0..3 { pair.step(); assert!(drain_events(&mut pair.client).is_empty()); }
    assert!(pair.to_server.is_empty() && pair.server.accept(pair.listener).is_err());
    pair.client_ctrl.set_blocked(false); pair.step();
    assert!(drain_events(&mut pair.client).is_empty());
    let server = pair.server.accept(pair.listener).unwrap();
    assert!(server_reads(&mut pair, server, 1).0 == 1 && drain_events(&mut pair.client).is_empty());

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    pair.client_ctrl.set_blocked(true);
    write_ok(&mut pair.server, server, &[7; 600]);
    pair.server.drive_step(pair.now, BUDGET);
    assert!(!pair.to_client.is_empty());
    pair.step();
    assert!(pair.client.readiness(client).unwrap().readable && drain_events(&mut pair.client) == [Event::Readable(client)]);
    assert!(matches!(pair.client.try_read(client, &mut [0; 1024]), Ok(ReadOutcome::Data { len: 600, .. })) && !pair.client.readiness(client).unwrap().readable);
    for _ in 0..3 { pair.step(); assert!(drain_events(&mut pair.client).is_empty()); }
    assert!(pair.to_server.is_empty());
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    assert!(!sent.is_empty() && sent.iter().all(|s| s.payload == 0) && drain_events(&mut pair.client).is_empty());
    assert!(matches!(pair.client.try_read(client, &mut [0; 1024]), Err(Error::WouldBlock(BlockReason::Receive))));
}

#[test]
fn writes_vectored_writes_nodelay_and_buffer_setters_apply_while_reserved() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    let mut queued = 100;
    loop {
        match pair.client.try_write(client, &[4; 65536], WriteOptions::default()) {
            Ok(r) => queued += r.accepted,
            Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(queued > 100 && pair.to_server.is_empty());
    pair.client_ctrl.set_blocked(false);
    assert_eq!((server_reads(&mut pair, server, queued).0, count_event(&drain_events(&mut pair.client), Event::Writable(client))), (queued, 1));

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    assert_eq!(pair.client.try_write_vectored(client, &[IoSlice::new(&[6; 24]), IoSlice::new(&[7; 1000])]).unwrap().accepted, 1024);
    assert!(pair.to_server.is_empty());
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    let data: Vec<_> = sent.iter().filter(|s| s.payload != 0).collect();
    assert!(data.len() == 2 && (data[0].payload, data[1].payload) == (100, 1024) && data[1].flags & PSH != 0);
    assert!(server_reads(&mut pair, server, 1124).0 == 1124 && drain_events(&mut pair.client).is_empty());

    for nodelay in [false, true] {
        let mut pair = Pair::new();
        let (client, _) = pair.connect_drained(false);
        reserve(&mut pair, client, 100);
        write_ok(&mut pair.client, client, &[5; 100]);
        if nodelay { pair.client.set_nodelay(client, true).unwrap(); }
        pair.client_ctrl.set_blocked(false);
        let payload: Vec<_> = client_output(&mut pair).into_iter().map(|s| s.payload).filter(|&n| n != 0).collect();
        assert!(payload == if nodelay { &[100, 100][..] } else { &[100][..] } && drain_events(&mut pair.client).is_empty());
    }

    let mut pair = Pair::new();
    let (client, _) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    let (send, recv) = pair.client.buffer_capacities(client).unwrap();
    pair.client.set_send_buffer(client, send * 2).unwrap();
    pair.client.set_receive_buffer(client, recv * 4).unwrap();
    assert_eq!(pair.client.buffer_capacities(client).unwrap(), (send * 2, recv * 4));
    write_ok(&mut pair.client, client, &[6; 100]);
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    let data: Vec<_> = sent.iter().filter(|s| s.payload != 0).collect();
    assert!(data.len() == 2 && data[1].window > data[0].window && drain_events(&mut pair.client).is_empty());
}

#[test]
fn shutdown_close_abort_listener_close_and_child_accept_respect_reservation() {
    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    pair.client.shutdown_write(client).unwrap();
    let w = pair.client.try_write(client, b"late", WriteOptions::default());
    assert!(w.is_err() && !w.unwrap_err().is_would_block());
    pair.client_ctrl.set_blocked(false);
    let sent = client_output(&mut pair);
    assert!(sent[0].payload == 100 && sent.iter().any(|s| s.flags & FIN != 0));
    assert!(server_reads(&mut pair, server, usize::MAX) == (100, Some(ReadOutcome::Eof)) && drain_events(&mut pair.client).is_empty());

    let mut pair = Pair::new();
    pair.client_ctrl.set_blocked(true);
    let client = pair.client.connect(pair.server_addr).unwrap();
    pair.now += MS; pair.client.drive_step(pair.now, BUDGET);
    pair.client.shutdown_write(client).unwrap();
    assert!(drain_events(&mut pair.client).is_empty());
    pair.client_ctrl.set_blocked(false); pair.steps(3);
    assert_eq!(drain_events(&mut pair.client), [Event::Closed { connection: client, reason: Some(CloseReason::Normal) }, Event::Readable(client)]);
    assert_eq!(pair.client.try_read(client, &mut [0; 16]).unwrap(), ReadOutcome::Eof);

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    pair.client.close(client).unwrap(); pair.client_ctrl.set_blocked(false);
    assert_eq!(server_reads(&mut pair, server, usize::MAX), (100, Some(ReadOutcome::Eof)));

    let mut pair = Pair::new();
    let (client, server) = pair.connect_drained(true);
    reserve(&mut pair, client, 100);
    pair.client.abort(client).unwrap();
    assert_eq!(pair.client.try_write(client, b"x", WriteOptions::default()).err().map(|e| e.is_would_block()), Some(false));
    pair.client_ctrl.set_blocked(false);
    assert!(client_output(&mut pair).iter().any(|s| s.flags & RST != 0));
    let ended = (0..10).find_map(|_| { pair.step(); match pair.server.try_read(server, &mut [0; 1024]) { Err(Error::WouldBlock(_)) | Ok(ReadOutcome::Data { .. }) => None, other => Some(other) } }).unwrap();
    assert!(matches!(ended, Err(Error::ConnectionClosed(Some(CloseReason::Reset)))));

    let mut pair = Pair::new();
    pair.server_ctrl.set_blocked(true);
    pair.client.connect(pair.server_addr).unwrap(); pair.step();
    assert!(pair.to_client.is_empty());
    pair.server.close_listener(pair.listener).unwrap();
    assert!(matches!(pair.server.accept(pair.listener), Err(Error::InvalidHandle)));
    pair.step(); pair.server_ctrl.set_blocked(false); pair.steps(3);
    pair.server.listen(PORT, 4).unwrap();

    let mut pair = Pair::new();
    let client = pair.client.connect(pair.server_addr).unwrap();
    pair.client.set_nodelay(client, true).unwrap();
    pair.now += MS; pair.client.drive_step(pair.now, BUDGET); pair.server.drive_step(pair.now, BUDGET);
    pair.now += MS; pair.client.drive_step(pair.now, BUDGET);
    assert_eq!(drain_events(&mut pair.client), [Event::Connected(client)]);
    write_ok(&mut pair.client, client, &[2; 100]); pair.client.drive_step(pair.now, BUDGET);
    pair.server_ctrl.set_blocked(true); pair.server.drive_step(pair.now, BUDGET);
    assert!(pair.to_client.is_empty() && drain_events(&mut pair.server) == [Event::Acceptable(pair.listener)]);
    let server = pair.server.accept(pair.listener).unwrap();
    assert!(matches!(pair.server.try_read(server, &mut [0; 1024]), Ok(ReadOutcome::Data { len: 100, .. })));
    pair.server_ctrl.set_blocked(false);
    let mut events = drain_events(&mut pair.server);
    for _ in 0..3 { pair.step(); events.extend(drain_events(&mut pair.server)); }
    assert_eq!((count_event(&events, Event::Acceptable(pair.listener)), count_event(&events, Event::Connected(server))), (0, 1));
}

/// A write is refused for room while the connection's frame waits for the device. Room is told at once, not when the
/// device takes the frame.
#[test]
fn room_for_a_writer_is_told_while_its_frame_waits_for_the_device() {
    for mode in [TxMode::Block, TxMode::Down] {
        let mut pair = Pair::new();
        let (client, _) = pair.connect_drained(true);
        pair.client.set_send_buffer(client, 8_192).unwrap();
        pair.client_ctrl.set_tx_mode(mode);
        write_all(&mut pair.client, client, &[3; 65_536]);
        pair.client.drive_step(pair.now, BUDGET);
        assert!(drain_events(&mut pair.client).is_empty() && pair.to_server.is_empty());
        pair.client.set_send_buffer(client, 65_536).unwrap();
        assert_eq!(drain_events(&mut pair.client), [Event::Writable(client)], "{mode:?}");
        assert!(write_ok(&mut pair.client, client, &[4; 8_192]) > 0);
    }
}
