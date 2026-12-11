mod common;

use common::*;
use ntcp_native::*;

const INITIAL: usize = 65536;

fn linux_wscale(space: usize) -> u8 {
    (space.ilog2() as i32 - 15).clamp(0, 14) as u8
}

fn syns(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    packets
        .iter()
        .filter(|p| tcp_flags(p) & SYN != 0)
        .cloned()
        .collect()
}

fn make_pair() -> Pair {
    let cfg = |c: &mut NetworkConfig| c.tcp.max_connections = 4;
    Pair::build(
        false,
        false,
        cfg,
        cfg,
        |w| w.with_record_sent(),
        |w| w.with_record_sent(),
    )
}

fn bulk(pair: &mut Pair, id: ConnId, accepted: ConnId, scale: u8) -> usize {
    let data = [5; 1 << 14];
    let mut out = vec![0; 1 << 16];
    let (mut read, mut widest) = (0, 0);
    let mut seen = pair.server_ctrl.sent_len();
    let until = pair.now + 200 * MS;
    while pair.now < until {
        while write_all(&mut pair.client, id, &data) > 0 {}
        pair.step();
        while let Ok(ReadOutcome::Data { len, .. }) = pair.server.try_read(accepted, &mut out) {
            read += len;
        }
        let sent = pair.server_ctrl.sent_snapshot();
        widest = sent[seen..]
            .iter()
            .filter(|p| tcp_flags(p) & SYN == 0)
            .map(|p| window_field(p) << scale)
            .fold(widest, usize::max);
        seen = sent.len();
    }
    assert!(read > 1 << 20, "read {read} bytes");
    widest
}

#[test]
fn a_locked_receive_size_stops_drs_growth() {
    for locked in [false, true] {
        let mut pair = make_pair();
        let id = pair.client.connect(pair.server_addr).unwrap();
        let accepted = pair.accept();
        if locked {
            pair.server.set_receive_buffer(accepted, INITIAL).unwrap();
        }
        let widest = bulk(&mut pair, id, accepted, 10);
        let (_, receive) = pair.server.buffer_capacities(accepted).unwrap();
        if locked {
            assert_eq!(receive, INITIAL);
            assert!(widest <= INITIAL, "advertised {widest} bytes");
        } else {
            assert!(receive > INITIAL && widest > INITIAL, "{receive} {widest}");
        }
    }
}

#[test]
fn a_locked_send_size_stops_send_expansion() {
    for locked in [false, true] {
        let mut pair = make_pair();
        let id = pair.client.connect(pair.server_addr).unwrap();
        let accepted = pair.accept();
        if locked {
            pair.client.set_send_buffer(id, INITIAL).unwrap();
        }
        bulk(&mut pair, id, accepted, 10);
        let (send, receive) = pair.client.buffer_capacities(id).unwrap();
        if locked {
            assert_eq!(send, INITIAL);
        } else {
            assert!(send > INITIAL, "send size {send}");
        }
        assert_eq!(receive, INITIAL);
    }
}

#[test]
fn a_listener_lock_is_inherited_by_an_accepted_child() {
    const SEND: usize = 32768;
    const RECEIVE: usize = 131072;
    let mut pair = make_pair();
    let listener = pair.listener;
    assert_eq!(
        pair.server.listener_buffer_capacities(listener).unwrap(),
        (INITIAL, INITIAL)
    );
    pair.server
        .set_listener_receive_buffer(listener, RECEIVE)
        .unwrap();
    pair.server
        .set_listener_send_buffer(listener, SEND)
        .unwrap();
    assert_eq!(
        pair.server.listener_buffer_capacities(listener).unwrap(),
        (SEND, RECEIVE)
    );
    let id = pair.client.connect(pair.server_addr).unwrap();
    let accepted = pair.accept();
    assert_eq!(pair.server.buffer_capacities(accepted).unwrap(), (SEND, RECEIVE));
    let syn_ack = syns(&pair.server_ctrl.sent_snapshot())[0].clone();
    assert_eq!(tcp_flags(&syn_ack), SYN | ACK);
    assert_eq!(window_scale(&syn_ack), Some(linux_wscale(RECEIVE)));
    assert!(bulk(&mut pair, id, accepted, 2) <= RECEIVE);

    let data = [6; 1 << 14];
    let (mut read, mut largest) = (0, 0);
    for _ in 0..200 {
        let mut burst = 0;
        loop {
            let n = write_all(&mut pair.server, accepted, &data);
            if n == 0 {
                break;
            }
            burst += n;
        }
        largest = largest.max(burst);
        pair.step();
        read += read_all(&mut pair.client, id).len();
    }
    assert!(read > 1 << 20 && largest <= SEND, "read={read} largest={largest}");
    assert_eq!(pair.server.buffer_capacities(accepted).unwrap(), (SEND, RECEIVE));
}

#[test]
fn a_receive_lock_before_the_syn_fixes_the_window_scale() {
    const RECEIVE: usize = 425_984;
    assert_eq!((linux_wscale(RECEIVE), linux_wscale(RECEIVE / 2), linux_wscale(32 << 20)), (3, 2, 10));
    for path in ["default", "connect_with", "set_receive_buffer"] {
        let mut pair = make_pair();
        let id = match path {
            "connect_with" => pair
                .client
                .connect_with(
                    pair.server_addr,
                    ConnectOptions {
                        receive_buffer: Some(RECEIVE),
                        ..ConnectOptions::default()
                    },
                )
                .unwrap(),
            _ => pair.client.connect(pair.server_addr).unwrap(),
        };
        if path == "set_receive_buffer" {
            pair.client.set_receive_buffer(id, RECEIVE).unwrap();
        }
        let accepted = pair.accept();
        let syn = syns(&pair.client_ctrl.sent_snapshot())[0].clone();
        assert_eq!((tcp_flags(&syn), window_field(&syn)), (SYN, 65535));
        if path == "default" {
            assert_eq!(window_scale(&syn), Some(linux_wscale(32 << 20)));
            continue;
        }
        assert_eq!(window_scale(&syn), Some(linux_wscale(RECEIVE)));
        assert_eq!(pair.client.buffer_capacities(id).unwrap().1, RECEIVE);
        pair.client.set_receive_buffer(id, 4 << 20).unwrap();
        assert_eq!(pair.client.buffer_capacities(id).unwrap().1, 4 << 20);
        let data = [7; 1 << 14];
        let mut read = 0;
        for _ in 0..100 {
            while write_all(&mut pair.server, accepted, &data) > 0 {}
            pair.step();
            read += read_all(&mut pair.client, id).len();
        }
        assert!(read > 1 << 20, "read {read} bytes");
        assert_eq!(syns(&pair.client_ctrl.sent_snapshot()).len(), 1);
    }
}

#[test]
fn getters_report_live_sizes() {
    let mut pair = make_pair();
    let id = pair.client.connect(pair.server_addr).unwrap();
    assert_eq!(pair.client.buffer_capacities(id).unwrap(), (INITIAL, INITIAL));
    pair.client.set_send_buffer(id, 100_000).unwrap();
    assert_eq!(pair.client.buffer_capacities(id).unwrap(), (100_000, INITIAL));
    pair.client.set_receive_buffer(id, 200_000).unwrap();
    assert_eq!(pair.client.buffer_capacities(id).unwrap(), (100_000, 200_000));
    pair.client.set_receive_buffer(id, 50_000).unwrap();
    assert_eq!(pair.client.buffer_capacities(id).unwrap(), (100_000, 50_000));
    pair.client.set_send_buffer(id, (1 << 30) - 1).unwrap();
    for bad in [0, 1 << 30] {
        assert!(matches!(pair.client.set_send_buffer(id, bad), Err(Error::InvalidConfig(_))));
    }
    for bad in [0, (65535 << 14) + 1] {
        assert!(matches!(pair.client.set_receive_buffer(id, bad), Err(Error::InvalidConfig(_))));
        assert!(matches!(
            pair.server.set_listener_receive_buffer(pair.listener, bad),
            Err(Error::InvalidConfig(_))
        ));
    }
    assert!(matches!(
        pair.server.set_listener_send_buffer(pair.listener, 0),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        pair.client.connect_with(
            pair.server_addr,
            ConnectOptions {
                send_buffer: Some(0),
                ..ConnectOptions::default()
            }
        ),
        Err(Error::InvalidConfig(_))
    ));
    assert_eq!(
        pair.client.buffer_capacities(id).unwrap(),
        ((1 << 30) - 1, 50_000)
    );
    let other = pair
        .client
        .connect_with(
            pair.server_addr,
            ConnectOptions {
                local_port: Some(40000),
                send_buffer: Some(8192),
                receive_buffer: Some(16384),
            },
        )
        .unwrap();
    assert_eq!(pair.client.connection_info(other).unwrap().local.port(), 40000);
    assert_eq!(pair.client.buffer_capacities(other).unwrap(), (8192, 16384));
    pair.client.close(other).unwrap();
    assert!(matches!(pair.client.buffer_capacities(other), Err(Error::InvalidHandle)));
    assert!(matches!(pair.client.set_send_buffer(other, 4096), Err(Error::InvalidHandle)));
    pair.server.close_listener(pair.listener).unwrap();
    assert!(matches!(
        pair.server.listener_buffer_capacities(pair.listener),
        Err(Error::InvalidHandle)
    ));
    assert!(matches!(
        pair.server.set_listener_receive_buffer(pair.listener, 4096),
        Err(Error::InvalidHandle)
    ));
}

#[test]
fn a_receive_size_past_the_budget_is_a_limit() {
    let (wc, ws) = Wire::ip_pair();
    let make = |addr: [u8; 4], w: Wire, secret: u8| {
        let mut c = NetworkConfig::new(std::net::IpAddr::from(addr), 1500);
        c.tcp.max_connections = 4;
        c.tcp.max_buffer_bytes = c.buffer_budget(4, &w).unwrap();
        Network::new(c, w, [secret; 32], 0).unwrap()
    };
    let mut client = make([10, 76, 0, 1], wc, 1);
    let mut server = make([10, 76, 0, 2], ws, 2);
    let listener = server.listen(PORT, 4).unwrap();
    let peer = std::net::SocketAddr::from(([10, 76, 0, 2], PORT));
    let id = client.connect(peer).unwrap();
    let mut now = 0;
    while server.accept(listener).is_err() {
        now += MS;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
    }
    let charged = client.counters().buffer_bytes;
    client.set_receive_buffer(id, 32 << 20).unwrap();
    assert_eq!(client.buffer_capacities(id).unwrap(), (INITIAL, 32 << 20));
    assert_eq!(client.counters().buffer_bytes, charged);
    let refused = client.counters().memory_refused_opens;
    let other = client
        .connect_with(
            peer,
            ConnectOptions {
                local_port: Some(40000),
                receive_buffer: Some(32 << 20),
                ..ConnectOptions::default()
            },
        )
        .unwrap();
    assert_eq!(client.counters().memory_refused_opens, refused);
    assert_eq!(client.buffer_capacities(other).unwrap(), (INITIAL, 32 << 20));
}
