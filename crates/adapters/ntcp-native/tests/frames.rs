mod common;

use common::*;
use ntcp_native::*;
use std::net::{IpAddr, Ipv4Addr};

fn make_pair(pool: Option<(usize, usize)>) -> Pair {
    let mut pair = Pair::build(
        false,
        false,
        |_| {},
        |_| {},
        |w| w.with_max_packet_len(65535).with_record_sent(),
        |w| {
            let w = w.with_max_packet_len(65535).with_record_sent();
            match pool {
                Some((elements, budget)) => w.with_frame_pool(elements, budget),
                None => w,
            }
        },
    );
    pair.budget = BUDGET64;
    pair
}

#[test]
fn frames_by_reference_are_the_copying_wire() {
    let run = |pool| {
        let mut pair = make_pair(pool);
        let (client, server) = pair.connect();
        let mut received = Vec::new();
        for round in 0..20 {
            let req = pattern(18 + round * 5);
            pair.client
                .try_write(client, &req, WriteOptions::default())
                .unwrap();
            pair.step();
            let got = read_all(&mut pair.server, server);
            assert_eq!(got, req);
            received.extend(got);
            pair.server
                .try_write(server, &pattern(71), WriteOptions::default())
                .unwrap();
            pair.step();
        }
        let bulk = pattern(300_000);
        let mut written = 0;
        for _ in 0..2000 {
            if written < bulk.len() {
                written += write_all(&mut pair.client, client, &bulk[written..]);
            }
            pair.step();
            received.extend(read_all(&mut pair.server, server));
            if received.len() == 20 * 18 + 5 * 190 + bulk.len() {
                break;
            }
        }
        assert!(received.ends_with(&bulk));
        let counters = pair.server.counters();
        if pool.is_some() {
            assert_eq!((counters.rx_frames_held, counters.rx_frames_copied), (0, 0));
        }
        assert_eq!(counters.rx_missed, 0);
        (
            (pair.server_ctrl.take_sent(), pair.client_ctrl.take_sent()),
            received,
        )
    };
    let copy = run(None);
    let pool = run(Some((4096, 4000)));
    assert_eq!(copy.1, pool.1, "streams");
    assert_eq!(copy.0.1, pool.0.1, "client frames");
    let (copy_s, pool_s) = (&copy.0.0, &pool.0.0);
    assert_eq!(copy_s.len(), pool_s.len());
    for (n, (a, b)) in copy_s.iter().zip(pool_s).enumerate() {
        assert_eq!(a.len(), b.len(), "frame {n}");
        let (mut x, mut y) = (a.clone(), b.clone());
        for f in [&mut x, &mut y] {
            f[34..38].fill(0);
        }
        assert_eq!(x, y, "frame {n} differs beyond window and checksum");
    }
}

#[test]
fn a_stalled_reader_never_holds_past_three_quarters_of_the_budget() {
    let (elements, budget) = (64, 32);
    let mut pair = make_pair(Some((elements, budget)));
    let (client, server) = pair.connect();
    let bulk = pattern(1 << 20);
    let (mut written, mut most) = (0, 0);
    for _ in 0..200 {
        written += write_all(&mut pair.client, client, &bulk[written..]);
        pair.step();
        let held = pair.server.counters().rx_frames_held;
        most = most.max(held);
        assert!(held <= budget * 3 / 4, "{held}");
    }
    let stalled = pair.server.counters();
    assert!(most >= budget / 2 && most <= budget * 3 / 4, "{most}");
    assert!(stalled.rx_frames_collapsed > 0 && stalled.rx_missed == 0);
    let mut read = read_all(&mut pair.server, server);
    for _ in 0..2000 {
        if read.len() == bulk.len() {
            break;
        }
        if written < bulk.len() {
            written += write_all(&mut pair.client, client, &bulk[written..]);
        }
        pair.step();
        read.extend(read_all(&mut pair.server, server));
    }
    assert_eq!(read, bulk);
    assert_eq!(pair.server.counters().rx_frames_held, 0);
    assert!(POOL_ELEMENT * budget / 2 <= stalled.buffer_bytes);
}

#[test]
fn retained_input_keeps_its_frame() {
    let mut pair = make_pair(Some((64, 48)));
    let (client, server) = pair.connect();
    pair.server_ctrl.set_blocked(true);
    pair.server
        .try_write(server, b"reply", WriteOptions::default())
        .unwrap();
    pair.step();
    pair.client
        .try_write(client, b"request", WriteOptions::default())
        .unwrap();
    pair.step();
    let c = pair.server.counters();
    assert_eq!((c.retained_input, c.rx_frames_held, c.rx_frames_copied), (1, 1, 0));
    pair.server_ctrl.set_blocked(false);
    pair.steps(2);
    assert_eq!(read_all(&mut pair.server, server), b"request");
    assert_eq!(pair.server.counters().retained_input, 0);
    assert_eq!(pair.server.counters().rx_frames_held, 0);
}

#[test]
fn the_frame_budget_is_at_most_the_backends() {
    let wire = || Wire::ip(Queue::default(), Queue::default());
    let mut config = NetworkConfig::new(IpAddr::V4(Ipv4Addr::new(10, 80, 0, 2)), 1500);
    config.rx_frame_budget = Some(16);
    assert!(Network::new(config.clone(), wire().with_frame_pool(32, 16), [2; 32], 0).is_ok());
    assert!(matches!(
        Network::new(config.clone(), wire().with_frame_pool(32, 15), [2; 32], 0),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        Network::new(config, wire(), [2; 32], 0),
        Err(Error::InvalidConfig(_))
    ));
}

#[test]
fn holders_past_three_quarters_are_collapsed_and_arrivals_held_again() {
    let (elements, budget) = (256, 48);
    let mut pair = make_pair(Some((elements, budget)));
    let (stalled_client, stalled) = pair.connect();
    let (active_client, active) = pair.connect();
    pair.client.set_nodelay(active_client, true).unwrap();
    let bulk = pattern(1 << 20);
    let mut written = 0;
    for _ in 0..300 {
        if written < bulk.len() {
            written += write_all(&mut pair.client, stalled_client, &bulk[written..]);
        }
        pair.step();
        let held = pair.server.counters().rx_frames_held;
        assert!(held <= budget * 3 / 4, "{held}");
    }
    let before = pair.server.counters();
    assert!(before.rx_frames_collapsed > 0);
    for round in 0..64 {
        let req = pattern(100 + round);
        pair.client
            .try_write(active_client, &req, WriteOptions::default())
            .unwrap();
        let mut got = Vec::new();
        for _ in 0..8 {
            pair.step();
            got.extend(read_all(&mut pair.server, active));
            if got.len() == req.len() {
                break;
            }
        }
        assert_eq!(got, req, "round {round}");
    }
    let copied = pair.server.counters().rx_frames_copied - before.rx_frames_copied;
    assert!(copied < 8, "active arrivals copied: {copied}");
    let mut read = read_all(&mut pair.server, stalled);
    for _ in 0..4000 {
        if read.len() == bulk.len() {
            break;
        }
        if written < bulk.len() {
            written += write_all(&mut pair.client, stalled_client, &bulk[written..]);
        }
        pair.step();
        read.extend(read_all(&mut pair.server, stalled));
    }
    assert_eq!(read, bulk);
    assert_eq!(pair.server.counters().rx_frames_held, 0);
}
