mod common;

use common::*;
use ntcp_native::*;

fn drive_draining(net: &mut Network<Wire>, now: u64) {
    net.drive(now, BUDGET).unwrap();
    drain_events(net);
}

#[test]
fn transport_info_follows_a_write_through_flight_and_acknowledgment() {
    let mut pair = Pair::new();
    let (id, accepted) = pair.connect();
    drain_events(&mut pair.client);
    drain_events(&mut pair.server);

    let idle = pair.client.transport_info(id).unwrap();
    assert_eq!(idle.state, State::Established);
    assert_eq!((idle.unacked, idle.notsent_bytes), (0, 0));
    assert_eq!((idle.mss, idle.cwnd), (1448, 10 * 1448));
    assert_eq!(
        pair.server.transport_info(accepted).unwrap().state,
        State::Established
    );

    let written = pair
        .client
        .try_write(id, &[5; 3000], WriteOptions::default())
        .unwrap();
    assert_eq!(written.accepted, 3000);
    let queued = pair.client.transport_info(id).unwrap();
    assert_eq!((queued.unacked, queued.notsent_bytes), (0, 3000));
    assert_eq!(pair.client.transport_info(id).unwrap(), queued);
    assert!(pair.to_server.is_empty());

    pair.now += MS;
    drive_draining(&mut pair.client, pair.now);
    let flight = pair.client.transport_info(id).unwrap();
    assert_eq!((flight.unacked, flight.notsent_bytes), (3, 0));

    pair.now += MS;
    drive_draining(&mut pair.server, pair.now);
    pair.now += MS;
    drive_draining(&mut pair.client, pair.now);
    let acked = pair.client.transport_info(id).unwrap();
    assert_eq!((acked.unacked, acked.notsent_bytes), (0, 0));
    assert!(acked.rtt_us.is_some());
}

#[test]
fn transport_info_refuses_another_networks_handle() {
    let mut pair = Pair::new();
    let id = pair.client.connect(pair.server_addr).unwrap();
    assert!(pair.client.transport_info(id).is_ok());
    assert!(matches!(
        pair.server.transport_info(id),
        Err(Error::InvalidHandle)
    ));
}
