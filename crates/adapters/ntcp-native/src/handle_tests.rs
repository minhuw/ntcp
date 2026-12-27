// Tests for handle slot/generation reuse and record-event draining.
use super::*;
use crate::test_support::{BUDGET, Queue, Stepped, TestIo, drain_all_events};
use std::net::{IpAddr, SocketAddr};

fn peer() -> SocketAddr { SocketAddr::from(([10, 76, 0, 2], 9000)) }
fn network(side: u8, incoming: &Queue, outgoing: &Queue) -> Network<TestIo> {
    let mut config = NetworkConfig::new(IpAddr::from([10, 76, 0, side]), 1500, 256 << 20);
    config.tcp.max_connections = 4;
    config.tcp.max_listeners = 2;
    Network::new(config, TestIo::ip(incoming, outgoing), [side; 32], 0).unwrap()
}
fn pair() -> (Network<TestIo>, Network<TestIo>) {
    let (a, b) = (Queue::default(), Queue::default());
    (network(1, &a, &b), network(2, &b, &a))
}
fn drive_both(a: &mut Network<TestIo>, b: &mut Network<TestIo>, now: u64, drain: bool) {
    for net in [a, b] {
        net.drive_step(now, BUDGET);
        if drain { drain_all_events(net); }
    }
}
fn drain_rec(net: &mut Network<TestIo>) -> (Vec<Event<RecordTarget>>, DrainReport) {
    let mut buf = [Event::NetworkStopped; 4];
    let r = net.drain_record_events(&mut buf);
    (buf[..r.written].to_vec(), r)
}

#[test]
fn handle_parts_are_the_slots_the_network_keeps() {
    let (mut client, mut server) = pair();
    let listener = server.listen(9000, 4).unwrap();
    assert!(listener.slot() < 2 && listener.instance() == server.instance);
    assert_eq!(listener.generation(), server.listeners[listener.slot()].generation);
    assert!(server.listeners[listener.slot()].value.is_some());
    assert_eq!(server.listener_map.values().copied().collect::<Vec<_>>(), [listener.slot()]);

    let ids: Vec<ConnId> = (0..3).map(|_| client.connect(peer()).unwrap()).collect();
    for (k, &id) in ids.iter().enumerate() {
        assert!(id.slot() < 4 && id.instance() == client.instance && id.instance() != server.instance);
        assert_eq!(client.conn_id(id.slot()), id);
        assert!(client.connections[id.slot()].value.is_some());
        assert!(ids[..k].iter().all(|other| other.slot() != id.slot()));
    }
    let (mut now, mut accepted) = (0, Vec::new());
    while accepted.len() < 3 {
        now += 1000;
        assert!(now < 100_000, "handshakes did not finish");
        drive_both(&mut client, &mut server, now, true);
        while let Ok(id) = server.accept(listener) {
            assert_eq!(server.conn_id(id.slot()), id);
            assert!(server.live_connections.contains(&id.slot()));
            accepted.push(id);
        }
    }
    let gone = ids[1];
    client.abort(gone).unwrap();
    while client.connections[gone.slot()].value.is_some() {
        now += 1000;
        assert!(now < 1_000_000, "aborted connection not released");
        drive_both(&mut client, &mut server, now, true);
    }
    let again = client.connect(peer()).unwrap();
    assert_eq!((again.slot(), again.generation()), (gone.slot(), gone.generation() + 1));
    assert!(again != gone && matches!(client.readiness(gone), Err(Error::InvalidHandle)));
}

#[test]
fn record_events_share_the_legacy_stream_and_preserve_unbound_handles() {
    let (mut client, mut server) = pair();
    let listener = server.listen(peer().port(), 4).unwrap();
    let (first, second) = (client.connect(peer()).unwrap(), client.connect(peer()).unwrap());
    let key = RecordKey { index: 17, generation: u64::MAX };
    client.bind_record(first, key).unwrap();
    assert!(matches!(server.bind_record(first, key), Err(Error::InvalidHandle)));
    for now in [1000, 2000, 3000] { drive_both(&mut client, &mut server, now, false); }
    assert_eq!(drain_rec(&mut server).0, [Event::Acceptable(listener)]);
    let (bound, unbound) = (server.accept(listener).unwrap(), server.accept(listener).unwrap());
    server.bind_record(bound, key).unwrap();
    server.bind_record(bound, key).unwrap();
    assert!(matches!(server.bind_record(bound, RecordKey { generation: 0, ..key }), Err(Error::InvalidConfig(_))));
    assert_eq!(
        drain_rec(&mut server).0,
        [Event::Connected(RecordTarget::Bound(key)), Event::Connected(RecordTarget::Unbound(unbound))]
    );

    let mut legacy = [Event::NetworkStopped; 4];
    assert_eq!(server.drain_events(&mut legacy), DrainReport::default());
    let r = client.drain_events(&mut legacy);
    assert_eq!(r.written, 2);
    for id in [first, second] {
        assert!(legacy[..r.written].contains(&Event::Connected(id)));
        client.write_whole(id, b"data", WriteOptions::default());
    }
    drive_both(&mut client, &mut server, 4000, false);
    let readable = drain_rec(&mut server).0;
    assert_eq!(readable.len(), 2);
    assert!(readable.contains(&Event::Readable(RecordTarget::Bound(key))));
    assert!(readable.contains(&Event::Readable(RecordTarget::Unbound(unbound))));

    server.stop();
    assert!(matches!(server.bind_record(bound, key), Err(Error::Stopped)));
    assert_eq!(server.drain_events(&mut legacy[..1]), DrainReport { written: 1, more: true });
    assert_eq!(legacy[0], Event::NetworkStopped);
    let (closed, report) = drain_rec(&mut server);
    assert_eq!(report, DrainReport { written: 2, more: false });
    for connection in [RecordTarget::Bound(key), RecordTarget::Unbound(unbound)] {
        assert!(closed.contains(&Event::Closed { connection, reason: None }));
    }
}

#[test]
fn reused_slot_starts_unbound_and_short_drains_preserve_order() {
    let mut net = network(1, &Queue::default(), &Queue::default());
    let old = net.connect(peer()).unwrap();
    let key = RecordKey { index: usize::MAX, generation: 1 << 40 };
    net.bind_record(old, key).unwrap();
    net.abort(old).unwrap();
    assert!(matches!(net.bind_record(old, key), Err(Error::InvalidHandle)));
    net.drive_step(1000, BUDGET);
    assert!(matches!(
        drain_rec(&mut net).0.as_slice(),
        [Event::Closed { connection: RecordTarget::Bound(k), .. }] if *k == key
    ));
    net.drive_step(2000, BUDGET);
    let new = net.connect(peer()).unwrap();
    assert!(new.slot() == old.slot() && new.generation() != old.generation());
    assert!(matches!(net.bind_record(old, key), Err(Error::InvalidHandle)));
    let local = SocketAddr::from(([10, 76, 0, 1], 8000));
    net.events.push_back(QueuedEvent::RouteAdvice { local, peer: peer() });
    net.stop();

    let mut out = [Event::NetworkStopped; 2];
    assert_eq!(net.drain_record_events(&mut out[..0]), DrainReport { written: 0, more: true });
    assert_eq!(net.drain_record_events(&mut out[..1]), DrainReport { written: 1, more: true });
    assert_eq!(out[0], Event::RouteAdvice { local, peer: peer() });
    assert_eq!(net.drain_record_events(&mut out), DrainReport { written: 2, more: false });
    assert_eq!(out, [Event::NetworkStopped, Event::Closed { connection: RecordTarget::Unbound(new), reason: None }]);
}
