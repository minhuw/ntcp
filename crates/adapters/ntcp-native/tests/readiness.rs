mod common;

use common::*;
use ntcp_native::*;

const OPEN: Readiness = Readiness {
    readable: false,
    writable: true,
    read_closed: false,
    closed: false,
};

fn make_pair() -> Pair {
    let cfg = |c: &mut NetworkConfig| {
        c.tcp.connection.send_capacity = 2048;
        c.tcp.connection.send_capacity_max = 0;
        c.tcp.connection.receive_capacity = 8192;
    };
    let mut pair = Pair::build(false, false, cfg, cfg, |w| w, |w| w);
    let _ = &mut pair;
    pair
}

fn readable_count(net: &mut Network<Wire>, id: ConnId) -> usize {
    drain_events(net)
        .iter()
        .filter(|&&e| e == Event::Readable(id))
        .count()
}

#[test]
fn readiness_stays_while_data_waits_and_ends_when_it_is_read() {
    let mut pair = make_pair();
    let (client, server) = pair.connect_drained(true);
    assert_eq!(pair.server.readiness(server).unwrap(), OPEN);
    assert_eq!(write_all(&mut pair.client, client, &[7; 600]), 600);
    pair.steps(3);
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    for _ in 0..2 {
        assert!(!drain_events(&mut pair.server).contains(&Event::Readable(server)));
        assert!(pair.server.readiness(server).unwrap().readable);
    }
    let mut out = [0; 100];
    assert!(matches!(
        pair.server.try_read(server, &mut out),
        Ok(ReadOutcome::Data { len: 100, .. })
    ));
    assert!(pair.server.readiness(server).unwrap().readable);
    assert_eq!(read_all(&mut pair.server, server).len(), 500);
    assert_eq!(pair.server.readiness(server).unwrap(), OPEN);
    drain_events(&mut pair.server);
    assert_eq!(write_all(&mut pair.client, client, &[8; 10]), 10);
    let mut readable = false;
    for _ in 0..400 {
        pair.step();
        readable |= drain_events(&mut pair.server).contains(&Event::Readable(server));
    }
    assert!(readable);
    assert!(pair.server.readiness(server).unwrap().readable);
}

#[test]
fn each_arrival_raises_readable_while_earlier_data_is_unread() {
    let mut pair = make_pair();
    let (client, server) = pair.connect_drained(true);
    for byte in [1u8, 2] {
        assert_eq!(write_all(&mut pair.client, client, &[byte; 10]), 10);
        pair.steps(3);
        assert_eq!(readable_count(&mut pair.server, server), 1);
    }
    for byte in [3u8, 4] {
        assert_eq!(write_all(&mut pair.client, client, &[byte; 10]), 10);
        pair.steps(3);
    }
    assert_eq!(readable_count(&mut pair.server, server), 1);
    assert_eq!(write_all(&mut pair.server, server, &[5; 100]), 100);
    pair.steps(400);
    assert_eq!(read_all(&mut pair.client, client).len(), 100);
    pair.steps(400);
    assert_eq!(pair.server.send_progress(server).unwrap().acknowledged, 100);
    assert_eq!(readable_count(&mut pair.server, server), 0);
    pair.client.shutdown_write(client).unwrap();
    pair.steps(3);
    assert_eq!(readable_count(&mut pair.server, server), 1);
    assert_eq!(read_all(&mut pair.server, server).len(), 40);
    assert_eq!(
        pair.server.try_read(server, &mut [0; 16]).unwrap(),
        ReadOutcome::Eof
    );
}

#[test]
fn a_full_send_buffer_raises_writable_when_it_drains() {
    for ask in [false, true] {
        let mut pair = make_pair();
        let (client, server) = pair.connect_drained(true);
        let accepted = write_all(&mut pair.client, client, &[1; 16384]);
        assert!(accepted > 0 && accepted < 16384, "{accepted}");
        if ask {
            assert!(!pair.client.readiness(client).unwrap().writable);
        }
        let mut writable = false;
        for _ in 0..400 {
            pair.step();
            read_all(&mut pair.server, server);
            writable |= drain_events(&mut pair.client).contains(&Event::Writable(client));
        }
        assert!(writable, "asked {ask}");
        assert!(pair.client.readiness(client).unwrap().writable);
    }
}

#[test]
fn readiness_follows_each_side_of_a_close() {
    let mut pair = make_pair();
    let (client, server) = pair.connect_drained(true);
    pair.client.shutdown_write(client).unwrap();
    pair.steps(3);
    assert_eq!(
        pair.server.readiness(server).unwrap(),
        Readiness {
            readable: true,
            writable: true,
            read_closed: true,
            closed: false,
        }
    );
    let r = pair.client.readiness(client).unwrap();
    assert!(!r.writable && !r.read_closed && !r.closed);
    pair.server.shutdown_write(server).unwrap();
    pair.steps(3);
    for (net, id) in [(&mut pair.client, client), (&mut pair.server, server)] {
        let r = net.readiness(id).unwrap();
        assert!(r.readable && r.read_closed && r.closed && !r.writable);
    }
    assert_eq!(
        pair.client.connection_info(client).unwrap().reason,
        Some(CloseReason::Normal)
    );
}

#[test]
fn a_reset_reads_as_closed_with_its_reason() {
    let mut pair = make_pair();
    let (client, server) = pair.connect_drained(true);
    pair.client.abort(client).unwrap();
    pair.steps(3);
    let r = pair.server.readiness(server).unwrap();
    assert!(r.readable && r.read_closed && r.closed && !r.writable);
    assert_eq!(
        pair.server.connection_info(server).unwrap().reason,
        Some(CloseReason::Reset)
    );
    assert!(matches!(
        pair.client.readiness(client),
        Err(Error::InvalidHandle)
    ));
    pair.server.close(server).unwrap();
    assert!(matches!(
        pair.server.readiness(server),
        Err(Error::InvalidHandle)
    ));
}

#[test]
fn a_connecting_connection_is_ready_for_nothing_until_connected() {
    let mut pair = make_pair();
    let client = pair.client.connect(pair.server_addr).unwrap();
    assert_eq!(pair.client.readiness(client).unwrap(), Readiness::default());
    let mut connected = false;
    for _ in 0..20 {
        pair.step();
        connected |= drain_events(&mut pair.client).contains(&Event::Connected(client));
    }
    assert!(connected);
    assert_eq!(pair.client.readiness(client).unwrap(), OPEN);
}

#[test]
fn acceptable_tells_whether_accept_would_give_a_connection() {
    let mut pair = make_pair();
    assert!(!pair.server.acceptable(pair.listener).unwrap());
    for _ in 0..2 {
        pair.client.connect(pair.server_addr).unwrap();
    }
    pair.steps(5);
    assert!(pair.server.acceptable(pair.listener).unwrap());
    pair.server.accept(pair.listener).unwrap();
    assert!(pair.server.acceptable(pair.listener).unwrap());
    pair.server.accept(pair.listener).unwrap();
    assert!(!pair.server.acceptable(pair.listener).unwrap());
    pair.server.close_listener(pair.listener).unwrap();
    assert!(matches!(
        pair.server.acceptable(pair.listener),
        Err(Error::InvalidHandle)
    ));
}
