use super::*;
use crate::test_support::{addr4, drain_endpoint, make_endpoint};
use crate::{BufferMemory, BufferSizes, Buffers};
use alloc::{collections::VecDeque, format, vec::Vec};

fn config() -> EndpointConfig { EndpointConfig { max_connections: 4, connection: ConnectionConfig { nagle: false, delayed_ack_us: 0, ..Default::default() }, ..Default::default() } }
fn bulk_sender(ts: bool) -> EndpointConfig { let mut c = config(); (c.connection.send_capacity, c.connection.timestamps, c.max_buffer_bytes) = (512 << 10, ts, 1 << 30); c }
fn bulk_receiver(ts: bool) -> EndpointConfig { let mut c = config(); (c.connection.receive_capacity_max, c.connection.timestamps) = (1 << 20, ts); c }
fn sender_config() -> EndpointConfig { let mut c = config(); (c.connection.send_capacity, c.connection.send_capacity_max, c.connection.receive_capacity) = (4096, 256 << 10, 1 << 20); c }

fn exchange(a: &mut Endpoint, b: &mut Endpoint, now: u64, trace: &mut [Vec<Vec<u8>>; 2]) {
    for _ in 0..256 {
        let mut moved = false;
        for (tx, bytes) in drain_endpoint(a, now) { trace[0].push(bytes.clone()); b.input(now, tx.ip, &bytes).unwrap(); moved = true; }
        for (tx, bytes) in drain_endpoint(b, now) { trace[1].push(bytes.clone()); a.input(now, tx.ip, &bytes).unwrap(); moved = true; }
        if !moved { return; }
    }
    panic!("endpoints did not settle");
}
fn connect(a: &mut Endpoint, b: &mut Endpoint, port: u16, trace: &mut [Vec<Vec<u8>>; 2]) -> (ConnectionId, ConnectionId) {
    let l = match b.listen(addr4(2, 8080), 4) {
        Ok(l) => l,
        Err(EndpointError::AddressInUse) => b.listeners.iter().enumerate().find_map(|(s, l)| l.as_ref().map(|_| ListenerId { slot: s, generation: b.listener_generations[s] })).unwrap(),
        Err(e) => panic!("{e:?}"),
    };
    let c = a.connect(0, addr4(1, port), addr4(2, 8080)).unwrap();
    exchange(a, b, 0, trace);
    (c, b.accept(l).unwrap())
}
fn window_field(p: &[u8]) -> u16 { u16::from_be_bytes([p[14], p[15]]) }
fn window_scale_option(p: &[u8]) -> Option<u8> {
    let (end, mut at) = (usize::from(p[12] >> 4) * 4, 20);
    while at < end { match p[at] { 0 => return None, 1 => at += 1, 3 => return Some(p[at + 2]), _ => at += usize::from(p[at + 1]) } }
    None
}
fn receive_state(b: &Endpoint, s: ConnectionId) -> (usize, u32, usize) {
    let c = &b.slot(s).unwrap().connection;
    (c.receive_queue().occupied(), c.receive_ssthresh(), b.transport_info(s).unwrap().receive_capacity)
}
fn assert_edges_monotonic(packets: &[Vec<u8>], scale: u8) {
    let edges: Vec<_> = packets.iter().filter(|p| u16::from_be_bytes([p[2], p[3]]) == 40000)
        .map(|p| Seq(u32::from_be_bytes(p[8..12].try_into().unwrap())).wrapping_add(u32::from(window_field(p)) << scale)).collect();
    assert!(edges.windows(2).all(|e| e[1].at_or_after(e[0]) || e[0].distance_from(e[1]) < 1 << scale));
}

struct Link { a: Endpoint, b: Endpoint, queues: [VecDeque<(u64, IpMetadata, Vec<u8>)>; 2], free_at: [u64; 2], now: u64, bytes_per_ms: u64, delay: u64, from_b: Vec<Vec<u8>> }
impl Link {
    fn new(a: Endpoint, b: Endpoint, bytes_per_ms: u64, delay: u64) -> Self { Self { a, b, queues: Default::default(), free_at: [0; 2], now: 0, bytes_per_ms, delay, from_b: Vec::new() } }
    fn pump(&mut self) {
        loop {
            let mut moved = false;
            for side in 0..2 {
                let ep = if side == 0 { &mut self.a } else { &mut self.b };
                for (tx, frame) in drain_endpoint(ep, self.now) {
                    let dep = self.now.max(self.free_at[side]);
                    self.free_at[side] = dep + (frame.len() as u64 * 1000).div_ceil(self.bytes_per_ms);
                    if side == 1 { self.from_b.push(frame.clone()); }
                    self.queues[side].push_back((self.free_at[side] + self.delay, tx.ip, frame));
                }
            }
            for side in 0..2 {
                while self.queues[side].front().is_some_and(|&(at, _, _)| at <= self.now) {
                    let (_, ip, frame) = self.queues[side].pop_front().unwrap();
                    (if side == 0 { &mut self.b } else { &mut self.a }).input(self.now, ip, &frame).unwrap();
                    moved = true;
                }
            }
            if !moved { return; }
        }
    }
    fn advance(&mut self) {
        let next = [self.queues[0].front().map(|q| q.0), self.queues[1].front().map(|q| q.0), self.a.next_deadline(), self.b.next_deadline()].into_iter().flatten().min().expect("idle");
        self.now = self.now.max(next);
        for ep in [&mut self.a, &mut self.b] { if ep.next_deadline().is_some_and(|at| at <= self.now) { ep.on_timeout(self.now, 64).unwrap(); } }
    }
    fn accept(&mut self, l: ListenerId) -> ConnectionId { loop { self.pump(); if let Ok(s) = self.b.accept(l) { return s; } self.advance(); } }
}

fn bulk(a_cfg: EndpointConfig, b_cfg: EndpointConfig, total: usize, mut obs: impl FnMut(&mut Link, ConnectionId)) -> Link {
    let (mut a, mut b) = (make_endpoint(a_cfg, 1, 0), make_endpoint(b_cfg, 2, 0));
    let (l, c) = (b.listen(addr4(2, 8080), 4).unwrap(), a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap());
    let mut link = Link::new(a, b, 12_500, 5_000);
    let s = link.accept(l); link.from_b.clear();
    let (data, mut out, mut read) = ([7; 65536], [0; 65536], 0);
    while read < total {
        while link.a.write(c, &data).is_ok_and(|n| n != 0) {}
        link.pump();
        while let Ok(n) = link.b.read(s, &mut out) { read += n; obs(&mut link, s); }
        link.pump(); link.advance();
    }
    link
}
fn receive_sizes(b_cfg: EndpointConfig, total: usize, mut adj: impl FnMut(&mut Endpoint, ConnectionId, usize)) -> (Vec<usize>, Link) {
    let mut sizes = Vec::new();
    let link = bulk(bulk_sender(true), b_cfg, total, |link, s| {
        let sz = link.b.transport_info(s).unwrap().receive_capacity;
        adj(&mut link.b, s, sz);
        if sizes.last() != Some(&sz) { sizes.push(sz); }
    });
    (sizes, link)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-2.1
//= type=test
//# In a typical modern
//# implementation, this maximum buffer space is set by default but can
//# be overridden by a user program before a TCP connection is opened.
//# This determines the scale factor, and therefore no new user interface
//# is needed for window scaling.
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//# These TSval values are echoed in TSecr values in the reverse
//# direction.  The difference between a received TSecr value and the
//# current timestamp clock value provides an RTT measurement.
fn buffer_sizes_window_scale_drs_eof_and_fixed_trace() {
    let s = |min, initial, max| BufferSizes { min, initial, max };
    let mut cc = ConnectionConfig { send_capacity: 128, receive_capacity: 1 << 20, ..Default::default() };
    assert_eq!((cc.send_buffer(), ConnectionConfig::default().send_buffer(), cc.receive_buffer()), (s(128, 128, 128), s(4096, 65536, 65536), s(4096, 1 << 20, 1 << 20)));
    for bad in [s(0, 1, 1), s(2, 1, 1), s(1, 2, 1)] { assert_eq!((cc.set_send_buffer(bad), cc.set_receive_buffer(bad)), (Err(Error::InvalidArgument), Err(Error::InvalidArgument))); }
    assert_eq!((cc.set_send_buffer(s(1, 1, 1 << 30)), cc.set_receive_buffer(s(1, 1, (65535 << 14) + 1))), (Err(Error::InvalidArgument), Err(Error::InvalidArgument)));
    cc.set_send_buffer(s(4096, 65536, (1 << 30) - 1)).unwrap(); cc.set_receive_buffer(s(4096, 65536, 65535 << 14)).unwrap();
    let mut ep = EndpointConfig { connection: cc, max_buffer_bytes: 3000, ..Default::default() };
    assert_eq!(ep.buffers(), Buffers { send: s(4096, 65536, (1 << 30) - 1), receive: s(4096, 65536, 65535 << 14), memory: BufferMemory { low: 1500, pressure: 2000, high: 3000 } });
    assert_eq!(format!("{}", ep.buffers()), "wmem=4096 65536 1073741823 rmem=4096 65536 1073725440 mem=1500 2000 3000");
    for f in 0..4 {
        let mut bad = ep.clone();
        match f { 0 => bad.connection.send_capacity_min = 0, 1 => bad.connection.receive_capacity_min = 0, 2 => bad.connection.send_capacity_max = 1 << 30, _ => bad.connection.receive_capacity_max = (65535 << 14) + 1 }
        assert_eq!((bad.validate(), bad.connection.validate(true)), (Err(Error::InvalidArgument.into()), Err(Error::InvalidArgument)));
    }
    ep.connection.receive_capacity_min = 0; assert!(Endpoint::new(ep, [1; 32], 0, |_| true).is_err());

    for (initial, max, scale, syn_win) in [(65536, 65536, 1, 65535), (65536, 32 << 20, 10, 65535), (16384, 6 << 20, 7, 16384), (65535, 65535, 0, 65535), (65535, 65536, 1, 65535), (1 << 20, 65536, 5, 65535), (4000, 0, 0, 4000)] {
        let mut c = config(); (c.connection.receive_capacity, c.connection.receive_capacity_max) = (initial, max);
        let (mut a, mut b, mut tr) = (make_endpoint(c.clone(), 1, 0), make_endpoint(c, 2, 0), [Vec::new(), Vec::new()]);
        let (cl, sv) = connect(&mut a, &mut b, 40000, &mut tr);
        for syn in [&tr[0][0], &tr[1][0]] { assert_eq!((window_scale_option(syn), window_field(syn)), (Some(scale), syn_win)); }
        for (ep, id) in [(&a, cl), (&b, sv)] { let i = ep.transport_info(id).unwrap(); assert_eq!((i.receive_window_scale, i.receive_capacity), (scale, initial)); }
    }
    for (ts, initial, space) in [(true, 65536, 14_480), (false, 65536, 14_600), (true, 8192, 8192)] {
        let mut c = config(); (c.connection.timestamps, c.connection.receive_capacity, c.connection.receive_capacity_min, c.connection.receive_capacity_max) = (ts, initial, 4096, 32 << 20);
        let (mut a, mut b, mut tr) = (make_endpoint(c.clone(), 1, 0), make_endpoint(c, 2, 0), [Vec::new(), Vec::new()]);
        let (cl, sv) = connect(&mut a, &mut b, 40000, &mut tr);
        for (ep, id) in [(&a, cl), (&b, sv)] { assert_eq!((ep.transport_info(id).unwrap().advertised_mss, ep.slot(id).unwrap().connection.receive_space()), (1460, space)); }
    }
    let mut c = config(); c.connection.receive_capacity_max = 32 << 20;
    for (before_syn, bytes, scale) in [(true, 65536, 1), (true, 1 << 20, 5), (false, 65536, 10)] {
        let (mut a, mut b, mut tr) = (make_endpoint(c.clone(), 1, 0), make_endpoint(c.clone(), 2, 0), [Vec::new(), Vec::new()]);
        let (l, cl) = (b.listen(addr4(2, 8080), 4).unwrap(), a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap());
        if before_syn { a.set_receive_buffer(cl, bytes).unwrap(); }
        exchange(&mut a, &mut b, 0, &mut tr); b.accept(l).unwrap();
        if !before_syn { a.set_receive_buffer(cl, bytes).unwrap(); }
        let i = a.transport_info(cl).unwrap();
        assert_eq!((window_scale_option(&tr[0][0]), window_scale_option(&tr[1][0]), i.receive_window_scale, i.receive_capacity), (Some(scale), Some(10), scale, bytes));
    }
    for scale in [1, 1_000] {
        let mut cfg = bulk_receiver(true); cfg.connection.timebase.units_per_second = 1_000_000 * scale;
        let (mut a, mut b, mut tr) = (make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg, 2, 0), [Vec::new(), Vec::new()]);
        let (cl, sv) = connect(&mut a, &mut b, 40000, &mut tr);
        let space = |b: &Endpoint| b.slot(sv).unwrap().connection.receive_space();
        let (init, mut buf, rtt) = (space(&b), [0; 32_768], 1_000 * scale);
        a.write(cl, b"x").unwrap(); exchange(&mut a, &mut b, rtt, &mut tr);
        assert_eq!((b.read(sv, &mut buf).unwrap(), a.write(cl, &buf).unwrap()), (1, buf.len()));
        a.shutdown(cl).unwrap(); exchange(&mut a, &mut b, 2 * rtt, &mut tr);
        assert_eq!((b.slot(sv).unwrap().connection.receive_rtt_us(), b.read(sv, &mut buf[..1]).unwrap()), (1_000, 1));
        b.advance_clock(3 * rtt - 1).unwrap(); assert_eq!((b.read(sv, &mut buf).unwrap(), space(&b)), (buf.len() - 1, init));
        b.advance_clock(3 * rtt).unwrap(); assert_eq!((b.read(sv, &mut buf).unwrap(), space(&b)), (0, buf.len() - 1));
    }
    let transfer = |cfg: &EndpointConfig| {
        let (mut a, mut b, mut tr) = (make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg.clone(), 2, 0), [Vec::new(), Vec::new()]);
        let (cl, sv) = connect(&mut a, &mut b, 40000, &mut tr);
        let (data, mut sent, mut read, mut out) = ((0..200_000u32).map(|i| i as u8).collect::<Vec<_>>(), 0, 0, [0; 4096]);
        for now in 1..2000 {
            if sent < data.len() { sent += a.write(cl, &data[sent..]).unwrap_or(0); }
            exchange(&mut a, &mut b, now, &mut tr); read += b.read(sv, &mut out).unwrap_or(0);
            if read == data.len() { return tr; }
        }
        panic!("unfinished");
    };
    let (def, mut fix, mut tuned) = (transfer(&config()), config(), config());
    (fix.connection.send_capacity_min, fix.connection.receive_capacity_min, fix.connection.send_capacity_max, tuned.connection.receive_capacity_max) = (1, 1 << 20, 1, 1 << 20);
    assert!(transfer(&fix) == def && transfer(&tuned) != def);
}

#[test]
fn send_limit_follows_cwnd_and_respects_locks_and_pressure() {
    let send_limits = |a_cfg: EndpointConfig, open: Option<usize>| -> Vec<(usize, u32, u32)> {
        let (mut a, mut b, mut tr) = (make_endpoint(a_cfg, 1, 0), make_endpoint(sender_config(), 2, 0), [Vec::new(), Vec::new()]);
        let l = b.listen(addr4(2, 8080), 4).unwrap();
        let cl = match open { None => a.connect(0, addr4(1, 40000), addr4(2, 8080)), Some(sz) => a.connect_with_buffer_capacities(0, addr4(1, 40000), addr4(2, 8080), sz, 1 << 20) }.unwrap();
        exchange(&mut a, &mut b, 0, &mut tr); let sv = b.accept(l).unwrap();
        let (mut lims, data, mut out) = (Vec::new(), [7; 65536], [0; 65536]);
        let mut push = |a: &Endpoint| { let i = a.transport_info(cl).unwrap(); lims.push((i.send_capacity, i.cwnd, i.mss)); };
        push(&a);
        for now in 1..80 { while a.write(cl, &data).is_ok_and(|n| n != 0) {} exchange(&mut a, &mut b, now, &mut tr); while b.read(sv, &mut out).is_ok() {} push(&a); tr = [Vec::new(), Vec::new()]; }
        lims
    };
    let (lims, max) = (send_limits(sender_config(), None), 256 << 10);
    let (est, mss) = (lims[0].0, lims[0].2 as usize); assert_eq!(est, 20 * mss);
    assert!(lims.windows(2).all(|p| p[1].0 >= p[0].0 && p[1].0 <= (2 * (p[1].1 as usize / mss).max(10) * mss).min(max) && (p[1].0 == max || p[1].0 % (2 * mss) == 0)));
    assert!(lims.iter().any(|&(l, _, _)| l > est && l < max) && lims.last().unwrap().0 == max);

    let mut fixed = sender_config(); fixed.connection.send_capacity_max = 0;
    for (cfg, open, lim) in [(fixed, None, 4096), (sender_config(), Some(8192), 8192)] {
        let l = send_limits(cfg, open); assert!(l.iter().all(|&(x, _, _)| x == lim) && l.last().unwrap().1 > 20 * 1460);
    }
    for (pr, low) in [(2, 1), (usize::MAX / 2, 1)] {
        let mut c = sender_config(); (c.buffer_pressure_bytes, c.buffer_low_bytes) = (Some(pr.min(c.max_buffer_bytes)), Some(low));
        let l = send_limits(c, None); let est = 20 * l[0].2 as usize;
        assert!(l.iter().all(|&(x, _, _)| x == est) && l.last().unwrap().1 as usize > est);
    }
    let (mut a, mut b, mut tr) = (make_endpoint(sender_config(), 1, 0), make_endpoint(sender_config(), 2, 0), [Vec::new(), Vec::new()]);
    let (cl, sv) = connect(&mut a, &mut b, 40000, &mut tr); let (charge, inv) = (a.buffer_bytes(), Err(Error::InvalidArgument.into()));
    a.set_send_buffer(cl, 6000).unwrap();
    assert_eq!((a.buffer_bytes(), a.set_send_buffer(cl, 0), a.set_send_buffer(cl, 1 << 30), a.set_receive_buffer(cl, 0)), (charge, inv, inv, inv));
    let (data, mut out) = ([7; 65536], [0; 65536]);
    for now in 1..40 { while a.write(cl, &data).is_ok_and(|n| n != 0) {} exchange(&mut a, &mut b, now, &mut tr); while b.read(sv, &mut out).is_ok() {} }
    let i = a.transport_info(cl).unwrap(); assert!(i.send_capacity == 6000 && i.cwnd > 3 * 6000);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-4.1
//= type=test
//# When timestamps are used, every segment that is received will contain
//# a TSecr value.  However, these values cannot all be used to update
//# the measured RTT.
fn drs_bulk_small_requests_locks_pressure_cap_and_listener_inheritance() {
    for ts in [true, false] {
        let mut sizes = Vec::new();
        let tuned = bulk(bulk_sender(ts), bulk_receiver(ts), 4 << 20, |link, s| {
            let cap = link.b.transport_info(s).unwrap().receive_capacity;
            if sizes.last() != Some(&cap) { sizes.push(cap); }
            let (held, ss, clamp) = receive_state(&link.b, s); assert!(ss as usize <= clamp && held <= clamp);
        });
        let mut fc = bulk_receiver(ts); fc.connection.receive_capacity_max = 0;
        let fixed = bulk(bulk_sender(ts), fc, 4 << 20, |_, _| ());
        assert!(sizes[0] == 65536 && sizes.windows(2).all(|p| p[0] < p[1]) && (250_000..=(1 << 20)).contains(sizes.last().unwrap()) && (!ts || sizes.len() >= 3));
        assert_edges_monotonic(&tuned.from_b, 5); assert!(tuned.now * 10 < fixed.now * 6);
        let c = &tuned.b.slots.iter().flatten().next().unwrap().connection;
        assert!((10_000..95_000).contains(&c.receive_rtt_us()) && c.receive_queue().storage() == 0);
    }

    let (mut a, mut b) = (make_endpoint(bulk_receiver(true), 1, 0), make_endpoint(bulk_receiver(true), 2, 0));
    let (l, cl) = (b.listen(addr4(2, 8080), 4).unwrap(), a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap());
    let mut link = Link::new(a, b, 12_500, 1_000); let sv = link.accept(l); link.from_b.clear();
    let (mut out, mut raised) = ([0; 4096], 0);
    for round in 0..4000 {
        let len = if round % 20 == 0 { 89 } else { 18 };
        link.a.write(cl, &[b'q'; 89][..len]).unwrap();
        let mut g = 0; while g < len { link.pump(); g += link.b.read(sv, &mut out).unwrap_or(0); if g < len { link.advance(); } }
        link.b.write(sv, &[b'r'; 71]).unwrap();
        let mut g = 0; while g < 71 { link.pump(); g += link.a.read(cl, &mut out).unwrap_or(0); if g < 71 { link.advance(); } }
        let (held, ss, clamp) = receive_state(&link.b, sv);
        assert_eq!((held, ss, link.b.slot(sv).unwrap().connection.receive_queue().storage()), (0, 65536, 0));
        if clamp > 65536 { raised += 1; }
    }
    assert!(raised > 500 && receive_state(&link.b, sv).2 > 500_000 && link.b.memory_refused_growths == 0);
    assert_edges_monotonic(&link.from_b, 5);

    assert_eq!(receive_sizes(bulk_receiver(true), 2 << 20, |b, s, sz| if sz == 65536 { b.set_receive_buffer(s, 65536).unwrap(); }).0, [65536]);

    let open = Connection::open_bytes(usize::from(config().connection.mss)).unwrap();
    let reserve = EndpointConfig::network_reserve() + config().connection_reserve(0);
    let mut b = make_endpoint(EndpointConfig { max_buffer_bytes: open + reserve + 1000, buffer_pressure_bytes: Some(500), buffer_low_bytes: Some(100), ..config() }, 2, 0);
    let base = b.buffer_bytes();
    b.set_embedding_charge(600); assert!(b.buffer_bytes() == base + 600 && b.memory_pressure());
    b.set_embedding_charge(1001); assert!(b.buffer_bytes() == base + 1001 && b.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap_err() == EndpointError::Connection(Error::NoMemory));
    b.set_embedding_charge(50); assert!(b.buffer_bytes() == base + 50 && !b.memory_pressure());
    b.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();

    let (mut phase, mut held, mut reads) = (0, 0, 0);
    let (_, link) = receive_sizes(bulk_receiver(true), 6 << 20, |b, s, _| {
        let (_, ss, _) = receive_state(b, s);
        if phase == 0 && ss > 65536 {
            phase = 1; (b.config.buffer_pressure_bytes, b.config.buffer_low_bytes) = (Some(1), Some(0));
            b.charge(1); b.uncharge(1); assert!(b.memory_pressure()); held = ss;
        } else if phase == 1 {
            assert_eq!(ss, held); reads += 1;
            if reads == 200 { phase = 2; (b.config.buffer_pressure_bytes, b.config.buffer_low_bytes) = (None, None); b.charge(1); b.uncharge(1); assert!(!b.memory_pressure()); }
        } else if phase == 2 && ss > held { phase = 3; }
    });
    assert_eq!(phase, 3); assert_edges_monotonic(&link.from_b, 5);

    let (mut phase, mut cap) = (0, 0);
    let (_, link) = receive_sizes(bulk_receiver(true), 6 << 20, |b, s, _| {
        assert!(b.slot(s).unwrap().connection.receive_charge_settled());
        if phase == 0 && receive_state(b, s).1 > 65536 { phase = 1; cap = b.buffer_bytes() + b.reserve_bytes(); b.config.max_buffer_bytes = cap; }
    });
    let mc = link.b.memory_counters();
    assert!(phase == 1 && link.b.buffer_bytes() <= cap && link.b.memory_refused_growths == 0 && mc.prune_called != 0 && link.b.drop_counts()[crate::DropReason::ProtoMem] == mc.rcv_queue_drops + mc.ofo_drops);
    assert_edges_monotonic(&link.from_b.iter().filter(|p| window_field(p) != 0).cloned().collect::<Vec<_>>(), 5);

    for (sl, rl) in [(true, true), (false, true), (true, false)] {
        let (mut sc, mut cc) = (bulk_receiver(true), bulk_sender(true));
        (sc.connection.send_capacity_max, cc.connection.receive_capacity) = (1 << 20, 1 << 20);
        let (mut a, mut b) = (make_endpoint(cc, 1, 0), make_endpoint(sc, 2, 0));
        let l = b.listen(addr4(2, 8080), 4).unwrap();
        if sl { b.set_listener_send_buffer(l, 8192).unwrap(); }
        if rl { b.set_listener_receive_buffer(l, 32768).unwrap(); }
        assert_eq!(b.listener_buffer_capacities(l), Ok((if sl { 8192 } else { 65536 }, if rl { 32768 } else { 65536 })));
        let cl = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
        let mut link = Link::new(a, b, 12_500, 5_000); let sv = link.accept(l);
        assert_eq!(link.b.transport_info(sv).unwrap().receive_window_scale, if rl { 0 } else { 5 });
        let (data, mut out, mut read) = ([7; 65536], [0; 65536], 0);
        while read < 256 << 10 {
            while link.a.write(cl, &data).is_ok_and(|n| n != 0) {} while link.b.write(sv, &data).is_ok_and(|n| n != 0) {}
            link.pump(); while let Ok(n) = link.b.read(sv, &mut out) { read += n; } while link.a.read(cl, &mut out).is_ok() {}
            link.pump(); link.advance();
        }
        let i = link.b.transport_info(sv).unwrap();
        assert!(if sl { i.send_capacity == 8192 } else { i.send_capacity > 65536 } && if rl { i.receive_capacity == 32768 } else { i.receive_capacity > 65536 });
    }
}
