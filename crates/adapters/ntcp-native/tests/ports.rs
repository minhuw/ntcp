mod common;

use common::*;
use ntcp::EndpointError;
use ntcp_native::*;
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
};

fn pair_with(
    client_ports: RangeInclusive<u16>,
    server_ports: RangeInclusive<u16>,
    max_time_wait: Option<usize>,
) -> Pair {
    let base = |c: &mut NetworkConfig| {
        c.tcp.connection.send_capacity = 2048;
        c.tcp.connection.receive_capacity = 8192;
    };
    Pair::build(
        false,
        false,
        |c| {
            base(c);
            c.ephemeral_ports = client_ports;
        },
        |c| {
            base(c);
            c.ephemeral_ports = server_ports;
            if let Some(tw) = max_time_wait {
                c.tcp.max_time_wait = tw;
            }
        },
        |w| w,
        |w| w,
    )
}

fn local_port(net: &Network<Wire>, id: ConnId) -> u16 {
    net.connection_info(id).unwrap().local.port()
}

fn in_use<T>(r: Result<T>) -> bool {
    matches!(r, Err(Error::Tcp(EndpointError::AddressInUse)))
}

fn close_server_first(pair: &mut Pair) {
    let client = pair.client.connect(pair.server_addr).unwrap();
    let server = pair.accept();
    pair.server.close(server).unwrap();
    for _ in 0..100 {
        pair.step_draining();
        if matches!(pair.client.try_read(client, &mut [0; 8]), Ok(ReadOutcome::Eof)) {
            break;
        }
    }
    pair.client.close(client).unwrap();
    for _ in 0..100 {
        pair.step_draining();
        if matches!(pair.server.connection_info(server), Err(Error::InvalidHandle)) {
            return;
        }
    }
    panic!("server handle not reclaimed");
}

#[test]
fn a_closed_connections_tuple_is_taken_until_its_time_wait_ends() {
    let mut pair = pair_with(40000..=40000, 50000..=50000, None);
    let client = pair.client.connect(pair.server_addr).unwrap();
    assert_eq!(local_port(&pair.client, client), 40000);
    let server = pair.accept();
    pair.client.close(client).unwrap();
    for _ in 0..4 {
        pair.step_draining();
    }
    assert!(matches!(pair.server.try_read(server, &mut [0; 8]), Ok(ReadOutcome::Eof)));
    pair.server.close(server).unwrap();
    for _ in 0..100 {
        pair.step_draining();
        if pair.client.counters().time_wait_connections == 1 {
            break;
        }
    }
    for _ in 0..4 {
        pair.step_draining();
    }
    assert_eq!(pair.client.counters().time_wait_connections, 1);
    assert!(matches!(pair.client.connection_info(client), Err(Error::InvalidHandle)));
    assert!(in_use(pair.client.connect_from(pair.server_addr, Some(40000))));
    assert!(matches!(pair.client.connect(pair.server_addr), Err(Error::AddressNotAvailable)));

    let other = SocketAddr::new(pair.server_addr.ip(), PORT + 1);
    let second = pair.server.listen(PORT + 1, 8).unwrap();
    let elsewhere = pair.client.connect(other).unwrap();
    assert_eq!(local_port(&pair.client, elsewhere), 40000);
    pair.accept_from(second);
    pair.client.abort(elsewhere).unwrap();
    for _ in 0..4 {
        pair.step_draining();
    }
    let cfg = pair.client.config();
    let tw = cfg.tcp.connection.time_wait_us;
    let bound = cfg.tcp.timer_wheel_geometry().unwrap().lateness_bound(tw);
    pair.now += tw;
    for _ in 0..100 + bound / MS {
        pair.step_draining();
        if pair.client.counters().time_wait_connections == 0 {
            break;
        }
    }
    assert_eq!(pair.client.counters().time_wait_connections, 0);
    let next = pair.client.connect(pair.server_addr).unwrap();
    assert_eq!(local_port(&pair.client, next), 40000);
    pair.accept();
}

#[test]
fn an_ephemeral_range_runs_out_per_destination_and_distinguishes_table_full() {
    let mut pair = pair_with(40000..=40001, 50000..=50000, None);
    let second = pair.server.listen(PORT + 1, 8).unwrap();
    let mut opened = Vec::new();
    for to in [PORT, PORT + 1] {
        let addr = SocketAddr::new(pair.server_addr.ip(), to);
        let mut ports: Vec<u16> = (0..2)
            .map(|_| {
                let id = pair.client.connect(addr).unwrap();
                opened.push(id);
                local_port(&pair.client, id)
            })
            .collect();
        assert!(matches!(pair.client.connect(addr), Err(Error::AddressNotAvailable)));
        ports.sort_unstable();
        assert_eq!(ports, [40000, 40001]);
    }
    for _ in 0..4 {
        pair.step_draining();
    }
    assert!(pair.server.accept(pair.listener).is_ok() && pair.server.accept(second).is_ok());
    let freed = local_port(&pair.client, opened[1]);
    pair.client.abort(opened[1]).unwrap();
    for _ in 0..4 {
        pair.step_draining();
    }
    let next = pair.client.connect(pair.server_addr).unwrap();
    assert_eq!(local_port(&pair.client, next), freed);
    assert!(matches!(pair.client.connect(pair.server_addr), Err(Error::AddressNotAvailable)));

    let mut cfg = base_config(IpAddr::from([10, 75, 0, 1]));
    cfg.ephemeral_ports = 40000..=40003;
    cfg.tcp.max_connections = 6;
    let mut client = Network::new(cfg, Wire::ip(Queue::default(), Queue::default()), [1; 32], 0).unwrap();
    let d1 = SocketAddr::from(([10, 75, 0, 2], PORT));
    let d2 = SocketAddr::from(([10, 75, 0, 2], PORT + 1));
    for _ in 0..4 {
        client.connect(d1).unwrap();
    }
    assert!(matches!(client.connect(d1), Err(Error::AddressNotAvailable)));
    for _ in 0..2 {
        client.connect(d2).unwrap();
    }
    assert!(matches!(client.connect(d2), Err(Error::Capacity)));
    assert!(matches!(client.connect(d1), Err(Error::Capacity)));
}

#[test]
fn listeners_explicit_opens_and_accepted_children_hold_their_ports() {
    let mut pair = pair_with(40000..=40001, PORT..=PORT + 2, None);
    let c1 = SocketAddr::from(([10, 75, 0, 1], 7000));
    let c2 = SocketAddr::from(([10, 75, 0, 1], 7001));
    let c3 = SocketAddr::from(([10, 75, 0, 1], 7002));
    assert!(in_use(pair.server.connect_from(c1, Some(PORT))));
    assert!(matches!(pair.server.connect_from(c1, Some(0)), Err(Error::InvalidConfig(_))));
    let explicit = pair.server.connect_from(c1, Some(PORT + 1)).unwrap();
    assert_eq!(local_port(&pair.server, explicit), PORT + 1);
    assert!(in_use(pair.server.connect_from(c2, Some(PORT + 1))));
    for peer in [c1, c2, c3] {
        let id = pair.server.connect(peer).unwrap();
        assert_eq!(local_port(&pair.server, id), PORT + 2);
        assert!(matches!(pair.server.connect(peer), Err(Error::AddressNotAvailable)));
    }
    assert!(in_use(pair.server.connect_from(SocketAddr::from(([10, 75, 0, 1], 7003)), Some(PORT + 2))));
    pair.server.close_listener(pair.listener).unwrap();
    assert!(in_use(pair.server.connect_from(c1, Some(PORT))));
    pair.step_draining();
    let reused = pair.server.connect(c1).unwrap();
    assert_eq!(local_port(&pair.server, reused), PORT);

    // Accepted children keep listener's port after listener closes.
    let mut pair = pair_with(40000..=40001, 50000..=50000, None);
    pair.client.connect(pair.server_addr).unwrap();
    let first = pair.accept();
    pair.client.connect(pair.server_addr).unwrap();
    let second = pair.accept();
    assert_eq!((local_port(&pair.server, first), local_port(&pair.server, second)), (PORT, PORT));
    pair.server.close_listener(pair.listener).unwrap();
    pair.step_draining();
    assert!(matches!(pair.server.acceptable(pair.listener), Err(Error::InvalidHandle)));
    assert!(in_use(pair.server.connect_from(c1, Some(PORT))));
    pair.server.abort(first).unwrap();
    for _ in 0..4 {
        pair.step_draining();
    }
    assert!(in_use(pair.server.connect_from(c1, Some(PORT))));
}

#[test]
fn a_full_table_takes_again_only_the_slots_freed_and_isolates_handles() {
    let mut pair = pair_with(40000..=40015, 50000..=50000, None);
    let opened: Vec<_> = (0..8).map(|_| pair.client.connect(pair.server_addr).unwrap()).collect();
    assert!(matches!(pair.client.connect(pair.server_addr), Err(Error::Capacity)));
    for _ in 0..4 {
        pair.step_draining();
    }
    pair.client.abort(opened[3]).unwrap();
    for _ in 0..4 {
        pair.step_draining();
    }
    let next = pair.client.connect(pair.server_addr).unwrap();
    assert!(!opened.contains(&next));
    assert!(matches!(pair.client.connection_info(opened[3]), Err(Error::InvalidHandle)));
    assert!(matches!(pair.client.connect(pair.server_addr), Err(Error::Capacity)));

    let second = pair.server.listen(PORT + 1, 8).unwrap();
    assert!(matches!(pair.server.listen(PORT + 2, 8), Err(Error::Capacity)));
    pair.server.close_listener(second).unwrap();
    assert!(matches!(pair.server.listen(PORT + 2, 8), Err(Error::Capacity)));
    pair.step_draining();
    let third = pair.server.listen(PORT + 2, 8).unwrap();
    assert_ne!(third, second);
    assert!(matches!(pair.server.acceptable(second), Err(Error::InvalidHandle)));
    assert!(pair.server.acceptable(third).is_ok());

    // Reused slot reports events to its new handle only, and rx timestamps stay None when off.
    let mut pair = pair_with(40000..=40015, 50000..=50000, None);
    assert_eq!(pair.server.config().rx_timestamp_ranges, 0);
    for _ in 0..4 {
        let earlier = pair.client.connect(pair.server_addr).unwrap();
        let _ = pair.accept();
        pair.client.abort(earlier).unwrap();
        for _ in 0..4 {
            pair.step_draining();
        }
        let client = pair.client.connect(pair.server_addr).unwrap();
        let server = pair.accept();
        pair.server.try_write(server, b"slot", WriteOptions::default()).unwrap();
        let mut events = Vec::new();
        for _ in 0..8 {
            pair.now += MS;
            pair.server.drive(pair.now, BUDGET).unwrap();
            pair.client.drive(pair.now, BUDGET).unwrap();
            events.extend(drain_events(&mut pair.client));
            drain_events(&mut pair.server);
        }
        assert!(events.contains(&Event::Readable(client)));
        assert!(events.iter().all(|e| !matches!(e, Event::Readable(id) | Event::Connected(id) | Event::Writable(id) if *id == earlier)));
        let mut out = [0; 8];
        assert_eq!(
            pair.client.try_read(client, &mut out).unwrap(),
            ReadOutcome::Data {
                len: 4,
                range: TxStreamRange { start: 0, end: 4 },
                last_byte_timestamps: None,
            }
        );
        assert_eq!(&out[..4], b"slot");
        pair.client.abort(client).unwrap();
        pair.server.abort(server).unwrap();
        for _ in 0..4 {
            pair.step_draining();
        }
    }
}

#[test]
fn server_closed_connections_scale_into_time_wait_and_overflow_past_limit() {
    let mut pair = pair_with(40000..=50000, 50000..=50000, None);
    for n in 1..=32 {
        close_server_first(&mut pair);
        assert_eq!(pair.server.counters().time_wait_connections, n);
    }
    assert!(pair.now < pair.server.config().tcp.connection.time_wait_us);

    let mut pair = pair_with(40000..=40100, 50000..=50000, Some(2));
    for n in 1..=4usize {
        close_server_first(&mut pair);
        let c = pair.server.counters();
        assert_eq!((c.time_wait_connections, c.time_wait_overflows), (n.min(2), n.saturating_sub(2) as u64));
    }
}

#[test]
fn each_destination_starts_at_its_own_secret_offset_and_proxy_shares_ports() {
    let firsts = |secret: u8| -> Vec<u16> {
        let mut cfg = base_config(IpAddr::from([10, 75, 0, 1]));
        cfg.tcp.max_connections = 16;
        let mut client = Network::new(cfg, Wire::ip(Queue::default(), Queue::default()), [secret; 32], 0).unwrap();
        assert_eq!(client.config().ephemeral_ports, 32768..=60999);
        (0..16)
            .map(|k| {
                let id = client.connect(SocketAddr::from(([10, 75, 0, 2], PORT + k))).unwrap();
                local_port(&client, id)
            })
            .collect()
    };
    let ports = firsts(1);
    assert!(ports.iter().all(|p| (32768..=60999).contains(p)));
    assert!(ports.windows(2).any(|w| w[0] != w[1]));
    assert!(!ports.windows(2).all(|w| w[1].wrapping_sub(w[0]) <= 16));
    assert_eq!(ports, firsts(1));
    assert!(ports.iter().zip(&firsts(2)).filter(|(a, b)| a == b).count() < 4);

    // Proxy case: 16 destinations share ports across TIME-WAIT records past range size.
    const DESTS: u16 = 16;
    const BATCH: usize = 32;
    const RECORDS: usize = 256;
    let mut pair = Pair::build(
        false,
        false,
        |c| {
            c.ephemeral_ports = 40000..=40063;
            c.tcp.max_connections = 2 * BATCH;
            c.tcp.max_time_wait = 2 * RECORDS;
        },
        |c| {
            c.tcp.max_connections = 2 * BATCH;
            c.tcp.max_listeners = usize::from(DESTS);
        },
        |w| w,
        |w| w,
    );
    pair.server.close_listener(pair.listener).unwrap();
    pair.step_draining();
    pair.step_us = 200;
    let listeners: Vec<_> = (0..DESTS).map(|k| pair.server.listen(PORT + k, BATCH).unwrap()).collect();
    let (mut used_ports, mut opened) = (HashSet::new(), 0);
    while opened < RECORDS {
        let clients: Vec<_> = (0..BATCH)
            .map(|i| {
                let k = (opened + i) as u16 % DESTS;
                let id = pair.client.connect(SocketAddr::new(pair.server_addr.ip(), PORT + k)).unwrap();
                used_ports.insert(local_port(&pair.client, id));
                id
            })
            .collect();
        let mut servers = Vec::new();
        for _ in 0..200 {
            pair.step_draining();
            for &l in &listeners {
                while let Ok(id) = pair.server.accept(l) {
                    servers.push(id);
                }
            }
            if servers.len() == BATCH {
                break;
            }
        }
        assert_eq!(servers.len(), BATCH);
        for &id in &clients {
            pair.client.close(id).unwrap();
        }
        let mut closed = [false; BATCH];
        for _ in 0..200 {
            pair.step_draining();
            for (i, &id) in servers.iter().enumerate() {
                if !closed[i] && matches!(pair.server.try_read(id, &mut [0; 8]), Ok(ReadOutcome::Eof)) {
                    pair.server.close(id).unwrap();
                    closed[i] = true;
                }
            }
            if pair.client.counters().time_wait_connections == opened + BATCH
                && clients.iter().all(|&id| pair.client.connection_info(id).is_err())
            {
                break;
            }
        }
        opened += BATCH;
        assert_eq!(pair.client.counters().time_wait_connections, opened);
    }
    assert!(pair.now < pair.client.config().tcp.connection.time_wait_us);
    assert_eq!(pair.client.counters().time_wait_overflows, 0);
    assert!(used_ports.len() <= 64 && used_ports.len() < RECORDS);
}
