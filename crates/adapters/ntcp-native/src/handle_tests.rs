// ConnId::slot and ListenerId::slot are the indexes the Network keeps the
// handle's entry at, and a slot released is reused by a later handle with a
// greater generation.
use super::*;
use crate::test_support::{BUDGET, Queue, TestIo, drain_all_events};
use std::net::{IpAddr, SocketAddr};

fn network(side: u8, incoming: &Queue, outgoing: &Queue) -> Network<TestIo> {
    let mut config = NetworkConfig::new(IpAddr::from([10, 76, 0, side]), 1500);
    config.tcp.max_connections = 4;
    config.tcp.max_listeners = 2;
    Network::new(config, TestIo::ip(incoming, outgoing), [side; 32], 0).unwrap()
}

fn step(networks: [&mut Network<TestIo>; 2], now: u64) {
    for net in networks {
        net.drive(now, BUDGET).unwrap();
        drain_all_events(net);
    }
}

#[test]
fn handle_parts_are_the_slots_the_network_keeps() {
    let (a, b) = (Queue::default(), Queue::default());
    let mut client = network(1, &a, &b);
    let mut server = network(2, &b, &a);
    let listener = server.listen(9000, 4).unwrap();
    assert!(listener.slot() < 2);
    assert_eq!(listener.instance(), server.instance);
    assert_eq!(listener.generation(), server.listeners[listener.slot()].generation);
    assert!(server.listeners[listener.slot()].value.is_some());
    assert_eq!(
        server.listener_map.values().copied().collect::<Vec<_>>(),
        [listener.slot()]
    );
    let peer = SocketAddr::new(IpAddr::from([10, 76, 0, 2]), 9000);
    let ids: Vec<ConnId> = (0..3).map(|_| client.connect(peer).unwrap()).collect();
    for (k, &id) in ids.iter().enumerate() {
        assert!(id.slot() < 4);
        assert_eq!(id.instance(), client.instance);
        assert_ne!(id.instance(), server.instance);
        assert_eq!(client.conn_id(id.slot()), id);
        assert!(client.connections[id.slot()].value.is_some());
        assert!(ids[..k].iter().all(|other| other.slot() != id.slot()));
    }
    let mut now = 0;
    let mut accepted = Vec::new();
    while accepted.len() < 3 {
        now += 1000;
        assert!(now < 100_000, "handshakes did not finish");
        step([&mut client, &mut server], now);
        while let Ok(id) = server.accept(listener) {
            assert_eq!(server.conn_id(id.slot()), id);
            assert!(server.live_connections.contains(&id.slot()));
            accepted.push(id);
        }
    }
    // A released slot goes to the next handle, one generation on.
    let gone = ids[1];
    client.abort(gone).unwrap();
    while client.connections[gone.slot()].value.is_some() {
        now += 1000;
        assert!(now < 1_000_000, "the aborted connection was not released");
        step([&mut client, &mut server], now);
    }
    let again = client.connect(peer).unwrap();
    assert_eq!(again.slot(), gone.slot());
    assert_eq!(again.generation(), gone.generation() + 1);
    assert_ne!(again, gone);
    assert!(matches!(client.readiness(gone), Err(Error::InvalidHandle)));
}

#[test]
fn record_events_share_the_legacy_stream_and_preserve_unbound_handles() {
    let (a, b) = (Queue::default(), Queue::default());
    let mut client = network(1, &a, &b);
    let mut server = network(2, &b, &a);
    let peer = SocketAddr::new(IpAddr::from([10, 76, 0, 2]), 9000);
    let listener = server.listen(peer.port(), 4).unwrap();
    let first = client.connect(peer).unwrap();
    let second = client.connect(peer).unwrap();
    let key = RecordKey {
        index: 17,
        generation: u64::MAX,
    };
    client.bind_record(first, key).unwrap();
    assert!(matches!(
        server.bind_record(first, key),
        Err(Error::InvalidHandle)
    ));
    for now in [1000, 2000, 3000] {
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
    }

    let mut records = [Event::NetworkStopped; 4];
    let report = server.drain_record_events(&mut records);
    assert_eq!(&records[..report.written], &[Event::Acceptable(listener)]);
    let bound = server.accept(listener).unwrap();
    let unbound = server.accept(listener).unwrap();
    server.bind_record(bound, key).unwrap();
    server.bind_record(bound, key).unwrap();
    assert!(matches!(
        server.bind_record(bound, RecordKey { generation: 0, ..key }),
        Err(Error::InvalidConfig(_))
    ));
    let report = server.drain_record_events(&mut records);
    assert_eq!(
        &records[..report.written],
        &[
            Event::Connected(RecordTarget::Bound(key)),
            Event::Connected(RecordTarget::Unbound(unbound))
        ]
    );

    let mut legacy = [Event::NetworkStopped; 4];
    assert_eq!(server.drain_events(&mut legacy), DrainReport::default());
    let report = client.drain_events(&mut legacy);
    assert_eq!(report.written, 2);
    for id in [first, second] {
        assert!(legacy[..report.written].contains(&Event::Connected(id)));
        client.try_write(id, b"data", WriteOptions::default()).unwrap();
    }
    client.drive(4000, BUDGET).unwrap();
    server.drive(4000, BUDGET).unwrap();
    let report = server.drain_record_events(&mut records);
    let readable = &records[..report.written];
    assert_eq!(readable.len(), 2);
    assert!(readable.contains(&Event::Readable(RecordTarget::Bound(key))));
    assert!(readable.contains(&Event::Readable(RecordTarget::Unbound(unbound))));

    server.stop();
    assert!(matches!(server.bind_record(bound, key), Err(Error::Stopped)));
    assert_eq!(
        server.drain_events(&mut legacy[..1]),
        DrainReport { written: 1, more: true }
    );
    assert_eq!(legacy[0], Event::NetworkStopped);
    let report = server.drain_record_events(&mut records);
    assert_eq!(report, DrainReport { written: 2, more: false });
    for target in [RecordTarget::Bound(key), RecordTarget::Unbound(unbound)] {
        assert!(records[..report.written].contains(&Event::Closed {
            connection: target,
            reason: None
        }));
    }
}

#[test]
fn a_reused_slot_starts_unbound_and_rejects_its_old_handle() {
    let mut net = network(1, &Queue::default(), &Queue::default());
    let peer = SocketAddr::new(IpAddr::from([10, 76, 0, 2]), 9000);
    let old = net.connect(peer).unwrap();
    let key = RecordKey { index: usize::MAX, generation: 1 << 40 };
    net.bind_record(old, key).unwrap();
    net.abort(old).unwrap();
    assert!(matches!(net.bind_record(old, key), Err(Error::InvalidHandle)));
    net.drive(1000, BUDGET).unwrap();
    let mut records = [Event::NetworkStopped; 4];
    let report = net.drain_record_events(&mut records);
    assert!(matches!(
        &records[..report.written],
        [Event::Closed { connection: RecordTarget::Bound(k), .. }] if *k == key
    ));
    net.drive(2000, BUDGET).unwrap();
    let new = net.connect(peer).unwrap();
    assert_eq!(new.slot(), old.slot());
    assert_ne!(new.generation(), old.generation());
    assert!(matches!(net.bind_record(old, key), Err(Error::InvalidHandle)));
    net.stop();
    let report = net.drain_record_events(&mut records);
    assert_eq!(
        &records[..report.written],
        &[
            Event::NetworkStopped,
            Event::Closed { connection: RecordTarget::Unbound(new), reason: None }
        ]
    );
}

#[test]
fn short_drains_deliver_queued_advice_then_stop_then_ready_slots() {
    let mut net = network(1, &Queue::default(), &Queue::default());
    let local = SocketAddr::from(([10, 76, 0, 1], 8000));
    let peer = SocketAddr::from(([10, 76, 0, 2], 9000));
    let id = net.connect(peer).unwrap();
    net.events.push_back(QueuedEvent::RouteAdvice { local, peer });
    net.stop();

    let mut out = [Event::NetworkStopped; 2];
    assert_eq!(
        net.drain_record_events(&mut out[..0]),
        DrainReport { written: 0, more: true }
    );
    assert_eq!(
        net.drain_record_events(&mut out[..1]),
        DrainReport { written: 1, more: true }
    );
    assert_eq!(out[0], Event::RouteAdvice { local, peer });
    assert_eq!(
        net.drain_record_events(&mut out),
        DrainReport { written: 2, more: false }
    );
    assert_eq!(
        out,
        [
            Event::NetworkStopped,
            Event::Closed { connection: RecordTarget::Unbound(id), reason: None }
        ]
    );
}
