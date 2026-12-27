mod common;

use common::*;
use ntcp_native::*;
use std::net::{IpAddr, SocketAddr};

const INITIAL: usize = 65536;

fn linux_wscale(space: usize) -> u8 { (space.ilog2() as i32 - 15).clamp(0, 14) as u8 }
fn syns(packets: &[Vec<u8>]) -> Vec<Vec<u8>> { packets.iter().filter(|p| tcp_flags(p) & SYN != 0).cloned().collect() }
fn lock_pair() -> Pair {
    Pair::build(false, false, |c| c.tcp.max_connections = 4, |c| c.tcp.max_connections = 4, |w| w.with_record_sent(), |w| w.with_record_sent())
}

fn bulk(pair: &mut Pair, id: ConnId, accepted: ConnId, scale: u8) -> usize {
    let (data, mut out, mut read, mut widest, mut seen, until) = ([5; 1 << 14], vec![0; 1 << 16], 0, 0, pair.server_ctrl.lock().sent.len(), pair.now + 200 * MS);
    while pair.now < until {
        while write_all(&mut pair.client, id, &data) > 0 {}
        pair.step();
        while let Ok(ReadOutcome::Data { len, .. }) = pair.server.try_read(accepted, &mut out) { read += len; }
        let sent = pair.server_ctrl.sent_snapshot();
        widest = sent[seen..].iter().filter(|p| tcp_flags(p) & SYN == 0).map(|p| window_field(p) << scale).fold(widest, usize::max);
        seen = sent.len();
    }
    assert!(read > 1 << 20, "read {read} bytes");
    widest
}

// 1. Buffer locks, DRS/send autotuning limits, window scale, listener inheritance, getters.

#[test]
fn locked_receive_and_send_sizes_stop_autotuning_growth() {
    for locked in [false, true] {
        let mut pair = lock_pair();
        let (id, accepted) = (pair.client.connect(pair.server_addr).unwrap(), pair.accept());
        if locked { pair.server.set_receive_buffer(accepted, INITIAL).unwrap(); }
        let widest = bulk(&mut pair, id, accepted, 10);
        let (_, recv) = pair.server.buffer_capacities(accepted).unwrap();
        if locked { assert!(recv == INITIAL && widest <= INITIAL); } else { assert!(recv > INITIAL && widest > INITIAL); }

        let mut pair = lock_pair();
        let (id, accepted) = (pair.client.connect(pair.server_addr).unwrap(), pair.accept());
        if locked { pair.client.set_send_buffer(id, INITIAL).unwrap(); }
        bulk(&mut pair, id, accepted, 10);
        let (send, recv) = pair.client.buffer_capacities(id).unwrap();
        assert!(recv == INITIAL && if locked { send == INITIAL } else { send > INITIAL });
    }
}

#[test]
fn listener_locks_and_pre_syn_receive_lock_control_wscale_and_capacity() {
    const SEND: usize = 32768;
    const RECEIVE: usize = 131072;
    let mut pair = lock_pair();
    assert_eq!(pair.server.listener_buffer_capacities(pair.listener).unwrap(), (INITIAL, INITIAL));
    pair.server.set_listener_receive_buffer(pair.listener, RECEIVE).unwrap();
    pair.server.set_listener_send_buffer(pair.listener, SEND).unwrap();
    assert_eq!(pair.server.listener_buffer_capacities(pair.listener).unwrap(), (SEND, RECEIVE));
    let (id, accepted) = (pair.client.connect(pair.server_addr).unwrap(), pair.accept());
    let syn_ack = syns(&pair.server_ctrl.sent_snapshot())[0].clone();
    assert_eq!((pair.server.buffer_capacities(accepted).unwrap(), tcp_flags(&syn_ack), window_scale(&syn_ack)), ((SEND, RECEIVE), SYN | ACK, Some(linux_wscale(RECEIVE))));
    assert!(bulk(&mut pair, id, accepted, 2) <= RECEIVE);
    let (data, mut read, mut largest) = ([6; 1 << 14], 0, 0);
    for _ in 0..200 {
        let mut burst = 0;
        loop { let n = write_all(&mut pair.server, accepted, &data); if n == 0 { break; } burst += n; }
        largest = largest.max(burst);
        pair.step(); read += read_all(&mut pair.client, id).len();
    }
    assert!(read > 1 << 20 && largest <= SEND && pair.server.buffer_capacities(accepted).unwrap() == (SEND, RECEIVE));

    const LOCKED_RX: usize = 425_984;
    assert_eq!((linux_wscale(LOCKED_RX), linux_wscale(LOCKED_RX / 2), linux_wscale(32 << 20)), (3, 2, 10));
    for path in ["default", "connect_with", "set_receive_buffer"] {
        let mut pair = lock_pair();
        let id = match path {
            "connect_with" => pair.client.connect_with(pair.server_addr, ConnectOptions { receive_buffer: Some(LOCKED_RX), ..Default::default() }).unwrap(),
            _ => pair.client.connect(pair.server_addr).unwrap(),
        };
        if path == "set_receive_buffer" { pair.client.set_receive_buffer(id, LOCKED_RX).unwrap(); }
        let accepted = pair.accept();
        let syn = syns(&pair.client_ctrl.sent_snapshot())[0].clone();
        assert_eq!((tcp_flags(&syn), window_field(&syn)), (SYN, 65535));
        if path == "default" { assert_eq!(window_scale(&syn), Some(linux_wscale(32 << 20))); continue; }
        assert_eq!((window_scale(&syn), pair.client.buffer_capacities(id).unwrap().1), (Some(linux_wscale(LOCKED_RX)), LOCKED_RX));
        pair.client.set_receive_buffer(id, 4 << 20).unwrap();
        assert_eq!(pair.client.buffer_capacities(id).unwrap().1, 4 << 20);
        let (data, mut read) = ([7; 1 << 14], 0);
        for _ in 0..100 { while write_all(&mut pair.server, accepted, &data) > 0 {} pair.step(); read += read_all(&mut pair.client, id).len(); }
        assert!(read > 1 << 20 && syns(&pair.client_ctrl.sent_snapshot()).len() == 1);
    }
}

#[test]
fn buffer_getters_validation_and_receive_limit_vs_budget() {
    let mut pair = lock_pair();
    let id = pair.client.connect(pair.server_addr).unwrap();
    assert_eq!(pair.client.buffer_capacities(id).unwrap(), (INITIAL, INITIAL));
    pair.client.set_send_buffer(id, 100_000).unwrap();
    pair.client.set_receive_buffer(id, 200_000).unwrap();
    assert_eq!(pair.client.buffer_capacities(id).unwrap(), (100_000, 200_000));
    pair.client.set_receive_buffer(id, 50_000).unwrap();
    pair.client.set_send_buffer(id, (1 << 30) - 1).unwrap();
    for bad in [0, 1 << 30] { assert!(matches!(pair.client.set_send_buffer(id, bad), Err(Error::InvalidConfig(_)))); }
    for bad in [0, (65535 << 14) + 1] {
        assert!(matches!(pair.client.set_receive_buffer(id, bad), Err(Error::InvalidConfig(_))) && matches!(pair.server.set_listener_receive_buffer(pair.listener, bad), Err(Error::InvalidConfig(_))));
    }
    assert!(matches!(pair.server.set_listener_send_buffer(pair.listener, 0), Err(Error::InvalidConfig(_))));
    assert!(matches!(pair.client.connect_with(pair.server_addr, ConnectOptions { send_buffer: Some(0), ..Default::default() }), Err(Error::InvalidConfig(_))));
    assert_eq!(pair.client.buffer_capacities(id).unwrap(), ((1 << 30) - 1, 50_000));
    let other = pair.client.connect_with(pair.server_addr, ConnectOptions { local_port: Some(40000), send_buffer: Some(8192), receive_buffer: Some(16384) }).unwrap();
    assert_eq!((pair.client.connection_info(other).unwrap().local.port(), pair.client.buffer_capacities(other).unwrap()), (40000, (8192, 16384)));
    pair.client.close(other).unwrap();
    assert!(matches!(pair.client.buffer_capacities(other), Err(Error::InvalidHandle)) && matches!(pair.client.set_send_buffer(other, 4096), Err(Error::InvalidHandle)));
    pair.server.close_listener(pair.listener).unwrap();
    assert!(matches!(pair.server.listener_buffer_capacities(pair.listener), Err(Error::InvalidHandle)) && matches!(pair.server.set_listener_receive_buffer(pair.listener, 4096), Err(Error::InvalidHandle)));

    let (wc, ws) = Wire::ip_pair();
    let make = |addr: [u8; 4], w: Wire, s| {
        let mut c = NetworkConfig::new(IpAddr::from(addr), 1500, 256 << 20);
        c.tcp.max_connections = 4;
        c.tcp.max_buffer_bytes = c.buffer_budget(4, &w).unwrap();
        Network::new(c, w, [s; 32], 0).unwrap()
    };
    let (mut client, mut server) = (make([10, 76, 0, 1], wc, 1), make([10, 76, 0, 2], ws, 2));
    let (listener, peer) = (server.listen(PORT, 4).unwrap(), SocketAddr::from(([10, 76, 0, 2], PORT)));
    let (id, mut now) = (client.connect(peer).unwrap(), 0);
    while server.accept(listener).is_err() { now += MS; client.drive_step(now, BUDGET); server.drive_step(now, BUDGET); }
    let (charged, refused) = (client.stack_counters().buffer_bytes, client.stack_counters().memory_refused_opens);
    client.set_receive_buffer(id, 32 << 20).unwrap();
    assert_eq!((client.buffer_capacities(id).unwrap(), client.stack_counters().buffer_bytes), ((INITIAL, 32 << 20), charged));
    let other = client.connect_with(peer, ConnectOptions { local_port: Some(40000), receive_buffer: Some(32 << 20), ..Default::default() }).unwrap();
    assert_eq!((client.stack_counters().memory_refused_opens, client.buffer_capacities(other).unwrap()), (refused, (INITIAL, 32 << 20)));
}

// 2. Memory throttling & Writable wakeups.

struct MemSetup { server: Network<Wire>, client: Network<Wire>, server_ctrl: WireControl, dialers: Vec<ConnId>, accepted: Vec<ConnId>, now: u64 }
impl MemSetup {
    fn open(server_cap: Option<usize>, headroom: Option<(usize, usize)>, count: usize) -> Self {
        let (sip, cip): (IpAddr, IpAddr) = ([198, 18, 0, 1].into(), [198, 18, 0, 2].into());
        let (near, far) = Wire::ip_pair();
        let make = |addr: IpAddr, w: Wire, cap: usize| {
            let mut c = NetworkConfig::new(addr, 1500, 256 << 20);
            (c.tcp.max_connections, c.tcp.connection.timebase.units_per_second) = (4, 1_000_000_000);
            (c.tcp.max_buffer_bytes, c.tcp.buffer_pressure_bytes, c.tcp.buffer_low_bytes) = (cap, Some(cap), Some(cap - 1));
            Network::new(c, w, [7; 32], 0).unwrap()
        };
        let bcap = |addr: IpAddr, w: &Wire, opens, extra| {
            let mut c = NetworkConfig::new(addr, 1500, 256 << 20);
            (c.tcp.max_connections, c.tcp.connection.timebase.units_per_second) = (4, 1_000_000_000);
            c.buffer_budget(opens, w).unwrap() + extra
        };
        let s_cap = server_cap.unwrap_or_else(|| { let (o, e) = headroom.unwrap_or((4, 4 * 70 * 65536)); bcap(sip, &near, o, e) });
        let c_cap = bcap(cip, &far, 4, 4 * 70 * 65536);
        let server_ctrl = near.ctrl();
        let (mut server, mut client) = (make(sip, near, s_cap), make(cip, far, c_cap));
        let listener = server.listen(7000, 4).unwrap();
        let dialers = (0..count).map(|_| client.connect(SocketAddr::new(sip, 7000)).unwrap()).collect();
        let mut s = Self { server, client, server_ctrl, dialers, accepted: Vec::new(), now: 0 };
        while s.accepted.len() < count {
            s.drive_server(BUDGET64, 20_000); s.drive_client(BUDGET64, 20_000);
            match s.server.accept(listener) { Ok(id) => s.accepted.push(id), Err(e) => assert!(e.is_would_block(), "{e:?}") }
        }
        s
    }
    fn drive_server(&mut self, b: WorkBudget, step: u64) -> Vec<Event> { self.now += step; self.server.drive_step(self.now, b); drain_events(&mut self.server) }
    fn drive_client(&mut self, b: WorkBudget, step: u64) -> Vec<Event> { self.now += step; self.client.drive_step(self.now, b); drain_events(&mut self.client) }
}

#[test]
fn memory_throttled_writers_recover_and_wake_only_when_returned_memory_fits() {
    // 1. Single writer recovers once peer reads.
    let mut s = MemSetup::open(None, Some((1, 2 * 65536 + 16 * 1024)), 1);
    let ((dialer, accepted), data) = ((s.dialers[0], s.accepted[0]), pattern(1 << 20));
    let (mut sent, mut received, mut refused) = (0, Vec::with_capacity(data.len()), 0);
    while received.len() < data.len() {
        while sent < data.len() {
            let th = s.server.stack_counters().memory_throttled_writes;
            let res = s.server.try_write(accepted, &data[sent..data.len().min(sent + 65536)], WriteOptions::default());
            refused += usize::from(s.server.stack_counters().memory_throttled_writes > th);
            match res { Ok(r) => { sent += r.accepted; s.drive_server(FLUSH, 20_000); } Err(e) => { assert!(e.is_would_block(), "{e:?}"); break; } }
        }
        let before = received.len();
        while received.len() == before { s.drive_server(BUDGET64, 20_000); s.drive_client(BUDGET64, 20_000); received.extend(read_all(&mut s.client, dialer)); }
        if sent < data.len() {
            let mut waits = 0;
            while { s.drive_server(BUDGET64, 20_000); !s.server.readiness(accepted).unwrap().writable } {
                waits += 1; assert!(waits < 10_000); s.drive_client(BUDGET64, 20_000);
            }
        }
    }
    assert!(received == data && refused > 0);

    // 2. Writable waiter wakes once peer ACKs bulk sender.
    let data = pattern(1 << 16);
    let run_waiter = |cap| -> (usize, usize) {
        let mut s = MemSetup::open(cap, None, 2);
        let (bulk, waiter) = (s.accepted[0], s.accepted[1]);
        s.server.set_send_buffer(waiter, 131072).unwrap();
        let mut sent = 0;
        while let Ok(r) = s.server.try_write(bulk, &data[sent..], WriteOptions::default()) { sent += r.accepted; s.drive_server(FLUSH, 20_000); }
        let (charge, reserve) = (s.server.stack_counters().buffer_bytes, s.server.buffer_reserve_bytes());
        assert!(sent > 0 && s.server.stack_counters().memory_throttled_writes == 0);
        if cap.is_none() { return (charge, reserve); }
        s.drive_server(BUDGET64, 20_000);
        let taken = write_ok(&mut s.server, waiter, &data);
        assert!(taken > 0 && taken < data.len() && s.server.stack_counters().memory_throttled_writes == 1);
        assert!(s.server.try_write(waiter, &data[taken..], WriteOptions::default()).unwrap_err().is_would_block() && s.server.stack_counters().memory_throttled_writes == 2);
        assert!(s.server.readiness(waiter).unwrap().writable && !s.drive_server(BUDGET64, 20_000).contains(&Event::Writable(waiter)));
        let (mut recv, mut woken) = (0, false);
        for _ in 0..10_000 {
            woken |= s.drive_server(BUDGET64, 20_000).contains(&Event::Writable(waiter));
            s.drive_client(BUDGET64, 20_000);
            recv += read_all(&mut s.client, s.dialers[0]).len();
            if woken && recv == sent { break; }
        }
        assert!(recv == sent && woken && write_ok(&mut s.server, waiter, &data[taken..]) > 0);
        (charge, reserve)
    };
    let (charge, reserve) = run_waiter(None);
    // Three 16 KiB chunks and their lists, with less than one more segment left.
    assert_eq!(run_waiter(Some(charge + reserve + (3 * 16 + 9) * 1024)).0, charge);

    // 3. Refused writer gets no Writable until holder frees enough receive memory.
    let req = pattern(32768);
    let run_hold = |cap| -> (usize, usize) {
        let mut s = MemSetup::open(cap, None, 2);
        let (holder, waiter) = (s.accepted[0], s.accepted[1]);
        assert_eq!(write_ok(&mut s.client, s.dialers[0], &req), req.len());
        for _ in 0..64 { s.drive_client(BUDGET64, 20_000); s.drive_server(BUDGET64, 20_000); }
        let (charge, reserve) = (s.server.stack_counters().buffer_bytes, s.server.buffer_reserve_bytes());
        assert_eq!(s.server.stack_counters().memory_throttled_writes, 0);
        if cap.is_none() { return (charge, reserve); }
        // Keep the first segment in flight so only the holder's read makes room.
        s.server_ctrl.lock().lose_all = true;
        assert_eq!(write_ok(&mut s.server, waiter, b"x"), 1);
        let held = s.server.stack_counters().buffer_bytes;
        assert!(s.server.try_write(waiter, &req, WriteOptions::default()).unwrap_err().is_would_block() && s.server.stack_counters().memory_throttled_writes == 1 && s.server.readiness(waiter).unwrap().writable);
        for _ in 0..1000 { assert!(!s.drive_server(BUDGET64, 10_000_000).contains(&Event::Writable(waiter))); s.drive_client(BUDGET64, 0); }
        assert_eq!((s.server.stack_counters().memory_throttled_writes, s.server.stack_counters().buffer_bytes, read_all(&mut s.server, holder).len()), (1, held, req.len()));
        let mut woken = 0;
        for _ in 0..64 { woken += count_event(&s.drive_server(BUDGET64, 20_000), Event::Writable(waiter)); s.drive_client(BUDGET64, 20_000); }
        assert_eq!((woken, write_ok(&mut s.server, waiter, &req[..1000]), s.server.stack_counters().memory_throttled_writes), (1, 1000, 1));
        (charge, reserve)
    };
    let (charge, reserve) = run_hold(None);
    assert_eq!(run_hold(Some(charge + reserve + 1000)).0, charge);
}

/// A caller that sleeps until `next_deadline` reads after its drain, and that gives a writer of another
/// connection, or of the same one, the memory it waits for. The writer is due at once, also if `drain_timestamps` has
/// moved its event since, and one drive has looked at it: a caller that doesn't drain may sleep again.
#[test]
fn a_read_after_the_drain_is_due_when_it_lets_a_writer_go_on() {
    let data = pattern(32_768);
    let run = |cap: Option<usize>, stamps: bool, own: bool| -> (usize, usize) {
        let mut s = MemSetup::open(cap, None, 2);
        let (reader, writer) = (s.accepted[0], s.accepted[usize::from(!own)]);
        // So much that the read owes the peer no window update, which would be due by itself.
        s.server.set_receive_buffer(reader, 1 << 20).unwrap();
        for _ in 0..8 { s.drive_server(BUDGET64, 20_000); s.drive_client(BUDGET64, 20_000); }
        assert_eq!(write_ok(&mut s.client, s.dialers[0], &data), data.len());
        for _ in 0..64 { s.drive_client(BUDGET64, 20_000); s.drive_server(BUDGET64, 20_000); }
        let (charge, reserve) = (s.server.stack_counters().buffer_bytes, s.server.buffer_reserve_bytes());
        if cap.is_none() { return (charge, reserve); }
        // Lose one segment so its ACK cannot wake the writer before the read.
        s.server_ctrl.lock().drop_next_data = true;
        assert_eq!(write_ok(&mut s.server, writer, b"x"), 1);
        s.drive_server(BUDGET64, 20_000);
        let resend = s.server.next_deadline().unwrap();
        assert!(s.server.try_write(writer, &data, WriteOptions::default()).unwrap_err().is_would_block());
        for _ in 0..64 { s.drive_server(BUDGET64, 20_000); s.drive_client(BUDGET64, 20_000); }
        assert!(s.server.next_deadline().unwrap() > s.now);

        // In one read: one that leaves some would be due by itself.
        assert_eq!(s.server.try_read_len(reader, &mut vec![0; data.len()]).unwrap(), data.len());
        if stamps { assert_eq!(s.server.drain_timestamps(&mut []), DrainReport { written: 0, more: false }); }
        assert!(s.server.next_deadline().is_some_and(|at| at <= s.now), "{:?}", s.server.next_deadline());
        let report = s.server.drive(s.now, BUDGET64).unwrap();
        assert!(report.events_pending && !report.more_work && report.transmitted == 0, "{report:?}");
        assert_eq!(s.server.next_deadline(), Some(resend));
        assert_eq!(drain_events(&mut s.server), [Event::Writable(writer)]);
        assert!(write_ok(&mut s.server, writer, &data) > 0);
        (charge, reserve)
    };
    let (charge, reserve) = run(None, false, false);
    for (stamps, own) in [(false, false), (true, false), (false, true), (true, true)] {
        assert_eq!(run(Some(charge + reserve + 1_000), stamps, own).0, charge);
    }
}

/// The same read, and the writer's own frame waits for a full device. The writer hears of the memory at once.
#[test]
fn a_writer_whose_frame_waits_for_the_device_hears_of_returned_memory() {
    let data = pattern(32_768);
    let run = |cap: Option<usize>| -> (usize, usize) {
        let mut s = MemSetup::open(cap, None, 2);
        let (reader, writer) = (s.accepted[0], s.accepted[1]);
        s.server.set_receive_buffer(reader, 1 << 20).unwrap();
        s.server.set_send_buffer(writer, 131_072).unwrap();
        assert_eq!(write_ok(&mut s.client, s.dialers[0], &data), data.len());
        for _ in 0..64 { s.drive_client(BUDGET64, 20_000); s.drive_server(BUDGET64, 20_000); }
        s.server_ctrl.set_blocked(true);
        write_ok(&mut s.server, writer, b"held");
        s.drive_server(BUDGET64, 20_000);
        let (charge, reserve) = (s.server.stack_counters().buffer_bytes, s.server.buffer_reserve_bytes());
        if cap.is_none() { return (charge, reserve); }
        while s.server.try_write(writer, &data, WriteOptions::default()).is_ok() {}
        assert!(s.server.stack_counters().memory_throttled_writes != 0 && drain_events(&mut s.server).is_empty());

        assert_eq!(read_all(&mut s.server, reader).len(), data.len());
        assert_eq!(drain_events(&mut s.server), [Event::Writable(writer)]);
        assert!(write_ok(&mut s.server, writer, &data) > 0);
        (charge, reserve)
    };
    let (charge, reserve) = run(None);
    assert_eq!(run(Some(charge + reserve + 1_000)).0, charge);
}

// 3. Aborts free send storage immediately while TX is blocked and send RSTs later.

#[test]
fn aborts_free_send_storage_while_tx_is_blocked_and_reset_later() {
    const CONNS: usize = 40;
    const WRITE: usize = 64 * 1024;
    let mut pair = Pair::with_cfg(|c| {
        (c.tcp.max_connections, c.tcp.connection.timebase.units_per_second, c.tcp.max_buffer_bytes) = (CONNS, 1_000_000_000, CONNS * 8 * WRITE);
    });
    pair.server.close_listener(pair.listener).unwrap();
    pair.server.drive_step(1, BUDGET64);
    let listener = pair.server.listen(PORT, CONNS).unwrap();
    let drive = |net: &mut Network<Wire>, now: &mut u64| { *now += 20_000; net.drive_step(*now, BUDGET64); drain_events(net); };
    drive(&mut pair.server, &mut pair.now);
    let idle = pair.server.stack_counters().buffer_bytes;
    for _ in 0..CONNS { pair.client.connect(pair.server_addr).unwrap(); }
    let mut accepted = Vec::new();
    while accepted.len() < CONNS {
        drive(&mut pair.server, &mut pair.now); drive(&mut pair.client, &mut pair.now);
        while let Ok(id) = pair.server.accept(listener) { accepted.push(id); }
    }
    drive(&mut pair.server, &mut pair.now);
    let (opened, data) = (pair.server.stack_counters().buffer_bytes, vec![7u8; WRITE]);
    let queued: usize = accepted.iter().map(|&id| write_ok(&mut pair.server, id, &data)).sum();
    drive(&mut pair.server, &mut pair.now);
    assert!(!pair.to_client.is_empty()); pair.to_client.clear();
    pair.server_ctrl.set_blocked(true);
    drive(&mut pair.server, &mut pair.now);
    assert!(pair.server.stack_counters().buffer_bytes - opened >= queued);
    for &id in &accepted { pair.server.abort(id).unwrap(); }
    for _ in 0..4 { drive(&mut pair.server, &mut pair.now); }
    assert!(pair.server.stack_counters().buffer_bytes - idle < queued / CONNS && pair.to_client.is_empty());
    pair.server_ctrl.set_blocked(false);
    for _ in 0..4 { drive(&mut pair.server, &mut pair.now); }
    assert_eq!((pair.to_client.packets().iter().filter(|p| tcp_flags(p) & RST != 0).count(), pair.server.stack_counters().buffer_bytes), (CONNS, idle));
}
