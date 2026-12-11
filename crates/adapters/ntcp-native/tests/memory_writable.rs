mod common;

use common::*;
use ntcp_native::*;
use std::net::{IpAddr, SocketAddr};

const CONNECTIONS: usize = 4;

fn make_net(addr: IpAddr, wire: Wire, cap: usize) -> Network<Wire> {
    let mut cfg = NetworkConfig::new(addr, 1500);
    cfg.tcp.max_connections = CONNECTIONS;
    cfg.tcp.connection.timebase.units_per_second = 1_000_000_000;
    cfg.tcp.max_buffer_bytes = cap;
    cfg.tcp.buffer_pressure_bytes = Some(cap);
    cfg.tcp.buffer_low_bytes = Some(cap - 1);
    Network::new(cfg, wire, [7; 32], 0).unwrap()
}

fn budget_cap(addr: IpAddr, wire: &Wire, opens: usize, headroom: usize) -> usize {
    let mut cfg = NetworkConfig::new(addr, 1500);
    cfg.tcp.max_connections = CONNECTIONS;
    cfg.tcp.connection.timebase.units_per_second = 1_000_000_000;
    cfg.buffer_budget(opens, wire).unwrap() + headroom
}

struct Setup {
    server: Network<Wire>,
    client: Network<Wire>,
    dialers: Vec<ConnId>,
    accepted: Vec<ConnId>,
    now: u64,
}

impl Setup {
    fn open(server_cap: Option<usize>, headroom: Option<(usize, usize)>, count: usize) -> Self {
        let (server_ip, client_ip): (IpAddr, IpAddr) =
            ("198.18.0.1".parse().unwrap(), "198.18.0.2".parse().unwrap());
        let (near, far) = Wire::ip_pair();
        let s_cap = server_cap.unwrap_or_else(|| {
            let (opens, extra) = headroom.unwrap_or((CONNECTIONS, CONNECTIONS * 70 * 65536));
            budget_cap(server_ip, &near, opens, extra)
        });
        let c_cap = budget_cap(client_ip, &far, CONNECTIONS, CONNECTIONS * 70 * 65536);
        let mut server = make_net(server_ip, near, s_cap);
        let mut client = make_net(client_ip, far, c_cap);
        let listener = server.listen(7000, 4).unwrap();
        let dialers: Vec<_> = (0..count)
            .map(|_| client.connect(SocketAddr::new(server_ip, 7000)).unwrap())
            .collect();
        let mut s = Self {
            server,
            client,
            dialers,
            accepted: Vec::new(),
            now: 0,
        };
        while s.accepted.len() < count {
            s.drive_server(BUDGET64, 20_000);
            s.drive_client(BUDGET64, 20_000);
            match s.server.accept(listener) {
                Ok(id) => s.accepted.push(id),
                Err(e) => assert!(e.is_would_block(), "{e:?}"),
            }
        }
        s
    }

    fn drive_server(&mut self, budget: WorkBudget, step: u64) -> Vec<Event> {
        self.now += step;
        self.server.drive(self.now, budget).unwrap();
        drain_events(&mut self.server)
    }

    fn drive_client(&mut self, budget: WorkBudget, step: u64) -> Vec<Event> {
        self.now += step;
        self.client.drive(self.now, budget).unwrap();
        drain_events(&mut self.client)
    }
}

#[test]
fn a_writer_refused_memory_is_writable_again_once_the_peer_reads() {
    let mut s = Setup::open(None, Some((1, 2 * 65536 + 16 * 1024)), 1);
    let (dialer, accepted) = (s.dialers[0], s.accepted[0]);
    let data = pattern(1 << 20);
    let (mut sent, mut received, mut refused) = (0, Vec::with_capacity(data.len()), 0);
    while received.len() < data.len() {
        while sent < data.len() {
            let offered = &data[sent..data.len().min(sent + 65536)];
            let throttled = s.server.counters().memory_throttled_writes;
            let res = s.server.try_write(accepted, offered, WriteOptions::default());
            refused += usize::from(s.server.counters().memory_throttled_writes > throttled);
            match res {
                Ok(r) => {
                    sent += r.accepted;
                    s.drive_server(FLUSH, 20_000);
                }
                Err(e) => {
                    assert!(e.is_would_block(), "{e:?}");
                    break;
                }
            }
        }
        let before = received.len();
        while received.len() == before {
            s.drive_server(BUDGET64, 20_000);
            s.drive_client(BUDGET64, 20_000);
            received.extend(read_all(&mut s.client, dialer));
        }
        if sent < data.len() {
            let mut waits = 0;
            while {
                s.drive_server(BUDGET64, 20_000);
                !s.server.readiness(accepted).unwrap().writable
            } {
                waits += 1;
                assert!(waits < 10_000, "never writable again");
                s.drive_client(BUDGET64, 20_000);
            }
        }
    }
    assert_eq!(received, data);
    assert!(refused > 0, "no write was refused for memory");
}

#[test]
fn a_writable_connection_refused_memory_is_woken_by_a_return_and_writes() {
    let data = pattern(1 << 16);
    let run = |cap: Option<usize>| -> usize {
        let mut s = Setup::open(cap, None, 2);
        let (bulk, waiter) = (s.accepted[0], s.accepted[1]);
        s.server.set_send_buffer(waiter, 131072).unwrap();
        let mut sent = 0;
        while let Ok(r) = s.server.try_write(bulk, &data[sent..], WriteOptions::default()) {
            sent += r.accepted;
            s.drive_server(FLUSH, 20_000);
        }
        assert!(sent > 0 && s.server.counters().memory_throttled_writes == 0);
        let charge = s.server.counters().buffer_bytes;
        if cap.is_none() {
            return charge;
        }
        s.drive_server(BUDGET64, 20_000);
        let taken = s
            .server
            .try_write(waiter, &data, WriteOptions::default())
            .unwrap()
            .accepted;
        assert!(taken > 0 && taken < data.len());
        assert_eq!(s.server.counters().memory_throttled_writes, 1);
        assert!(
            s.server
                .try_write(waiter, &data[taken..], WriteOptions::default())
                .unwrap_err()
                .is_would_block()
        );
        assert_eq!(s.server.counters().memory_throttled_writes, 2);
        assert!(s.server.readiness(waiter).unwrap().writable);
        assert!(!s.drive_server(BUDGET64, 20_000).contains(&Event::Writable(waiter)));

        let (mut received, mut woken) = (0, false);
        for _ in 0..10_000 {
            woken |= s.drive_server(BUDGET64, 20_000).contains(&Event::Writable(waiter));
            s.drive_client(BUDGET64, 20_000);
            received += read_all(&mut s.client, s.dialers[0]).len();
            if woken && received == sent {
                break;
            }
        }
        assert_eq!(received, sent);
        assert!(woken, "no Writable after the return");
        assert!(
            s.server
                .try_write(waiter, &data[taken..], WriteOptions::default())
                .unwrap()
                .accepted
                > 0
        );
        charge
    };
    let charge = run(None);
    assert_eq!(run(Some(charge + 65536)), charge);
}

#[test]
fn a_refused_writer_gets_no_writable_until_a_return_fits_its_growth() {
    let request = pattern(32768);
    let run = |cap: Option<usize>| -> usize {
        let mut s = Setup::open(cap, None, 2);
        let (holder, waiter) = (s.accepted[0], s.accepted[1]);
        assert_eq!(
            s.client
                .try_write(s.dialers[0], &request, WriteOptions::default())
                .unwrap()
                .accepted,
            request.len()
        );
        for _ in 0..64 {
            s.drive_client(BUDGET64, 20_000);
            s.drive_server(BUDGET64, 20_000);
        }
        assert_eq!(s.server.counters().memory_throttled_writes, 0);
        let charge = s.server.counters().buffer_bytes;
        if cap.is_none() {
            return charge;
        }
        assert!(
            s.server
                .try_write(waiter, &request, WriteOptions::default())
                .unwrap_err()
                .is_would_block()
        );
        assert_eq!(s.server.counters().memory_throttled_writes, 1);
        assert!(s.server.readiness(waiter).unwrap().writable);
        for _ in 0..1000 {
            assert!(!s.drive_server(BUDGET64, 10_000_000).contains(&Event::Writable(waiter)));
            s.drive_client(BUDGET64, 0);
        }
        assert_eq!(s.server.counters().memory_throttled_writes, 1);
        assert_eq!(s.server.counters().buffer_bytes, charge);
        assert_eq!(read_all(&mut s.server, holder).len(), request.len());
        let mut woken = 0;
        for _ in 0..64 {
            woken += s
                .drive_server(BUDGET64, 20_000)
                .iter()
                .filter(|&&e| e == Event::Writable(waiter))
                .count();
            s.drive_client(BUDGET64, 20_000);
        }
        assert_eq!(woken, 1);
        assert_eq!(
            s.server
                .try_write(waiter, &request[..1000], WriteOptions::default())
                .unwrap()
                .accepted,
            1000
        );
        assert_eq!(s.server.counters().memory_throttled_writes, 1);
        charge
    };
    let charge = run(None);
    assert_eq!(run(Some(charge + 1000)), charge);
}
