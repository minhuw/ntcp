mod common;

use common::*;
use ntcp_native::*;

const CONNECTIONS: usize = 40;
const WRITE: usize = 64 * 1024;

#[test]
fn aborts_free_send_storage_while_tx_is_blocked_and_reset_later() {
    let cfg = |c: &mut NetworkConfig| {
        c.tcp.max_connections = CONNECTIONS;
        c.tcp.connection.timebase.units_per_second = 1_000_000_000;
        c.tcp.max_buffer_bytes = CONNECTIONS * 8 * WRITE;
    };
    let mut pair = Pair::build(false, false, cfg, cfg, |w| w, |w| w);
    pair.server.close_listener(pair.listener).unwrap();
    pair.server.drive(1, BUDGET64).unwrap();
    let listener = pair.server.listen(PORT, CONNECTIONS).unwrap();
    pair.step_us = 20_000;
    pair.budget = BUDGET64;

    let drive = |net: &mut Network<Wire>, now: &mut u64| {
        *now += 20_000;
        net.drive(*now, BUDGET64).unwrap();
        drain_events(net);
    };
    drive(&mut pair.server, &mut pair.now);
    let idle = pair.server.counters().buffer_bytes;

    for _ in 0..CONNECTIONS {
        pair.client.connect(pair.server_addr).unwrap();
    }
    let mut accepted = Vec::new();
    while accepted.len() < CONNECTIONS {
        drive(&mut pair.server, &mut pair.now);
        drive(&mut pair.client, &mut pair.now);
        while let Ok(id) = pair.server.accept(listener) {
            accepted.push(id);
        }
    }
    drive(&mut pair.server, &mut pair.now);
    let opened = pair.server.counters().buffer_bytes;

    let data = vec![7u8; WRITE];
    let queued: usize = accepted
        .iter()
        .map(|&id| {
            pair.server
                .try_write(id, &data, WriteOptions::default())
                .unwrap()
                .accepted
        })
        .sum();
    drive(&mut pair.server, &mut pair.now);
    assert!(!pair.to_client.is_empty());
    pair.to_client.clear();

    pair.server_ctrl.set_blocked(true);
    drive(&mut pair.server, &mut pair.now);
    let held = pair.server.counters().buffer_bytes;
    assert!(
        held - opened >= queued,
        "queued {queued} bytes, charge {opened} -> {held}"
    );
    for &id in &accepted {
        pair.server.abort(id).unwrap();
    }
    for _ in 0..4 {
        drive(&mut pair.server, &mut pair.now);
    }
    let aborted = pair.server.counters().buffer_bytes;
    assert!(
        aborted - idle < queued / CONNECTIONS,
        "charge {held} fell only to {aborted} at the aborts (idle {idle}, queued {queued})"
    );
    assert!(pair.to_client.is_empty());

    pair.server_ctrl.set_blocked(false);
    for _ in 0..4 {
        drive(&mut pair.server, &mut pair.now);
    }
    let resets = pair
        .to_client
        .packets()
        .iter()
        .filter(|p| tcp_flags(p) & RST != 0)
        .count();
    assert_eq!(resets, CONNECTIONS);
    assert_eq!(pair.server.counters().buffer_bytes, idle);
}
