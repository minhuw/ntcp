use super::*;

type Sent = (IpMetadata, Vec<u8>, u8, u8, u8, OutgoingIpv4Options, u32);
const MARK: u32 = 0x5a5a;

fn sent(endpoint: &mut Endpoint, now: u64) -> Vec<Sent> {
    let mut result = Vec::new();
    for _ in 0..256 {
        let mut bytes = [0; 2048];
        let output = endpoint.poll_transmit(now, &mut bytes, 16).unwrap();
        if let Some(p) = output.packet {
            result.push((
                p.ip,
                bytes[..p.len].to_vec(),
                p.hop_limit,
                p.dscp,
                p.ecn,
                p.ipv4_options,
                p.mark,
            ));
        }
        if !output.more_work {
            return result;
        }
    }
    panic!("output did not quiesce");
}

fn tuple() -> Tuple {
    Tuple {
        local: addresses().1,
        remote: addresses().0,
    }
}

struct ReleasedRecord {
    endpoint: Endpoint,
    released: ConnectionId,
    listener: ListenerId,
    ip: IpMetadata,
    h: wire::Header,
    ts: u32,
}

fn released_record_at(
    cfg: &EndpointConfig,
    reuse: bool,
    local: core::net::SocketAddr,
    remote: core::net::SocketAddr,
    unread: &[u8],
) -> ReleasedRecord {
    let (mut endpoint, listener, old, ip, h, ts) =
        time_wait_endpoint_at(cfg.clone(), reuse, local, remote, unread);
    endpoint.set_mark(old, MARK).unwrap();
    let charge = endpoint.buffer_bytes();
    endpoint.release(old).unwrap();
    assert!(!endpoint.connection_exists(old));
    assert_eq!(endpoint.time_wait_connections(), 1);
    assert!(charge > 0);
    assert_eq!(endpoint.buffer_bytes(), 0);
    ReleasedRecord {
        endpoint,
        released: old,
        listener,
        ip,
        h,
        ts,
    }
}

fn released_record(cfg: &EndpointConfig, reuse: bool) -> ReleasedRecord {
    let (local, remote) = addresses();
    released_record_at(cfg, reuse, local, remote, b"")
}

impl ReleasedRecord {
    fn segment(&self, seq: u32, ack: u32, flags: u8, ts: Option<u32>, payload: &[u8]) -> Vec<u8> {
        tw_segment_with_payload(
            self.ip,
            self.h,
            seq,
            ack,
            flags,
            ts.map(|v| (v, 0)),
            payload,
        )
    }

    fn feed(&mut self, now: u64, segment: &[u8]) -> Vec<Sent> {
        self.endpoint.input(now, self.ip, segment).unwrap();
        sent(&mut self.endpoint, now)
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# The only thing that can arrive in this state is a retransmission of the
//# remote FIN. Acknowledge it, and restart the 2 MSL timeout.
#[test]
fn time_wait_record_acks_retransmitted_fin_restarts_timer_and_accepts_rst() {
    use wire::{ACK, FIN, RST};
    for timestamps in [false, true] {
        let mut cfg = config();
        cfg.connection.timestamps = timestamps;
        let mut rec = released_record(&cfg, false);
        let (rcv, snd, ts) = (rec.h.acknowledgment, rec.h.sequence, rec.ts);
        let fresh = timestamps.then_some(ts.wrapping_add(1));

        // Retransmitted FIN is acknowledged and restarts the 2*MSL timeout.
        let fin = rec.segment(rcv - 1, snd, FIN | ACK, fresh, b"");
        let replies = rec.feed(4_000, &fin);
        assert_eq!(replies.len(), 1);
        let ack = wire::parse(replies[0].0, &replies[0].1).unwrap().header;
        assert_eq!((ack.flags, ack.sequence, ack.acknowledgment), (ACK, snd, rcv));

        // Must still be alive past original expiry (3_000 + time_wait_us), and expire after restarted deadline.
        let orig_end = 3_000 + cfg.connection.time_wait_us;
        rec.endpoint.on_timeout(orig_end, 64).unwrap();
        assert_eq!(rec.endpoint.time_wait_connections(), 1);
        let deadline = rec.endpoint.next_deadline().unwrap();
        assert!(deadline >= 4_000 + cfg.connection.time_wait_us);
        rec.endpoint.on_timeout(deadline, 64).unwrap();
        assert_eq!(rec.endpoint.time_wait_connections(), 0);

        // Acceptable RST immediately ends TIME-WAIT.
        let mut rec = released_record(&cfg, false);
        let rst = rec.segment(rcv, 0, RST, None, b"");
        assert!(rec.feed(4_000, &rst).is_empty());
        assert_eq!(rec.endpoint.time_wait_connections(), 0);
    }
}

#[test]
fn time_wait_record_and_held_connection_preserve_frozen_window() {
    use wire::{ACK, FIN, SYN};
    let unread = [5; 100];
    let v6 = (
        "[2001:db8::1]:40000".parse().unwrap(),
        "[2001:db8::2]:8080".parse().unwrap(),
    );
    for (local, remote) in [addresses(), v6] {
        for (capacity, scaled) in [(1024, false), (1 << 20, true)] {
            let mut cfg = config();
            cfg.connection.receive_capacity = capacity;
            let mut rec = released_record_at(&cfg, false, local, remote, &unread);
            let (rcv, snd, ts, window) = (rec.h.acknowledgment, rec.h.sequence, rec.ts, rec.h.window);
            if !scaled {
                assert_eq!(usize::from(window), capacity - unread.len() - 1);
            }
            for (seq, ack, flags, payload) in [
                (rcv - 1, snd, FIN | ACK, &b""[..]),
                (rcv + 100, snd, ACK, &b"late"[..]),
                (rcv + 100, 0, SYN, &b""[..]),
            ] {
                let seg = rec.segment(seq, ack, flags, Some(ts.wrapping_add(1)), payload);
                let replies = rec.feed(4_000, &seg);
                assert_eq!(replies.len(), 1);
                let reply = wire::parse(replies[0].0, &replies[0].1).unwrap().header;
                assert_eq!(
                    (reply.flags, reply.sequence, reply.acknowledgment, reply.window),
                    (ACK, snd, rcv, window)
                );
            }
            // Held TIME-WAIT connection also keeps frozen window even after reads.
            let (mut held, _, kept, ip, h, ts) =
                time_wait_endpoint_at(cfg, false, local, remote, &unread);
            let mut out = [0; 256];
            assert_eq!(held.read(kept, &mut out), Ok(unread.len()));
            assert!(sent(&mut held, 3_500).is_empty());
            let fin = tw_segment_with_payload(
                ip,
                h,
                h.acknowledgment - 1,
                h.sequence,
                FIN | ACK,
                Some((ts + 1, 0)),
                b"",
            );
            held.input(4_000, ip, &fin).unwrap();
            let replies = sent(&mut held, 4_000);
            assert_eq!(replies.len(), 1);
            assert_eq!(wire::parse(replies[0].0, &replies[0].1).unwrap().header.window, h.window);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//# An implementation SHOULD include an ACK throttling mechanism to be
//# conservative.
#[test]
fn a_time_wait_record_keeps_the_challenge_ack_budget() {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.connection.challenge_ack_limit = 3;
    let mut rec = released_record(&cfg, false);
    let rcv = rec.h.acknowledgment;
    let mut answered = 0;
    for step in 0..6 {
        let syn = rec.segment(rcv + 100, 0, wire::SYN, Some(rec.ts + 1), b"");
        answered += rec.feed(4_000 + step, &syn).len();
    }
    assert_eq!(answered, 3);
    let interval = cfg.connection.challenge_ack_interval_us;
    let syn = rec.segment(rcv + 100, 0, wire::SYN, Some(rec.ts + 1), b"");
    assert_eq!(rec.feed(4_000 + interval, &syn).len(), 1);
}

#[test]
fn a_time_wait_record_keeps_its_connections_mark() {
    let mut rec = released_record(&config(), false);
    let (rcv, snd) = (rec.h.acknowledgment, rec.h.sequence);
    let later = core::net::SocketAddr::new(addresses().1.ip(), 40_001);
    let peer = core::net::SocketAddr::new(addresses().0.ip(), 9_000);
    let id = rec.endpoint.connect(4_000, later, peer).unwrap();
    assert_eq!(id.index(), rec.released.index());
    rec.endpoint.set_mark(id, 11).unwrap();
    let syn = sent(&mut rec.endpoint, 4_000);
    assert_eq!(syn[0].6, 11);

    let fin = rec.segment(rcv - 1, snd, wire::FIN | wire::ACK, Some(rec.ts + 1), b"");
    let ack = rec.feed(5_000, &fin);
    assert_eq!(ack.len(), 1);
    assert_eq!(wire::parse(ack[0].0, &ack[0].1).unwrap().header.flags, wire::ACK);
    assert_eq!(ack[0].6, MARK);
}

#[test]
fn a_time_wait_record_reopens_on_fresh_syn_and_ends_time_wait() {
    for timestamps in [false, true] {
        let mut cfg = config();
        cfg.connection.timestamps = timestamps;
        let mut rec = released_record(&cfg, true);
        let (rcv, snd) = (rec.h.acknowledgment, rec.h.sequence);
        let fresh = timestamps.then_some(rec.ts + 1);
        let syn = rec.segment(rcv + 100, 0, wire::SYN, fresh, b"");
        let synack = rec.feed(4_000, &syn);
        assert_eq!(synack.len(), 1);
        let synack_hdr = wire::parse(synack[0].0, &synack[0].1).unwrap().header;
        assert_eq!(synack_hdr.flags, wire::SYN | wire::ACK);
        assert_eq!(rec.endpoint.time_wait_connections(), 0);

        let ack = rec.segment(rcv + 101, synack_hdr.sequence + 1, wire::ACK, fresh, b"");
        rec.feed(4_100, &ack);
        let child = rec.endpoint.accept(rec.listener).unwrap();
        assert_eq!(rec.endpoint.state(child), Ok(State::Established));
        assert_eq!(rec.endpoint.connection_id(tuple()), Some(child));

        // Resetting a reopened embryonic connection leaves no stale record.
        let mut rec2 = released_record(&cfg, true);
        let syn = rec2.segment(rcv + 100, 0, wire::SYN, fresh, b"");
        let synack2 = rec2.feed(4_000, &syn);
        let sa_hdr = wire::parse(synack2[0].0, &synack2[0].1).unwrap().header;
        let rst = rec2.segment(rcv + 101, sa_hdr.sequence + 1, wire::RST, None, b"");
        assert!(rec2.feed(5_000, &rst).is_empty());
        assert_eq!(rec2.endpoint.time_wait_connections(), 0);
        let fin = rec2.segment(rcv - 1, snd, wire::FIN | wire::ACK, fresh.map(|v| v + 1), b"");
        let reset = rec2.feed(6_000, &fin);
        assert_eq!(reset.len(), 1);
        assert_eq!(wire::parse(reset[0].0, &reset[0].1).unwrap().header.flags, wire::RST);
    }
}

fn server_closes(
    a: &mut Endpoint,
    b: &mut Endpoint,
    listener: ListenerId,
    port: u16,
    now: u64,
) -> (ConnectionId, ConnectionId) {
    let local = core::net::SocketAddr::new(addresses().0.ip(), port);
    let client = a.connect(now, local, addresses().1).unwrap();
    pump(a, b, now);
    let server = b.accept(listener).unwrap();
    b.shutdown(server).unwrap();
    pump(a, b, now);
    a.shutdown(client).unwrap();
    pump(a, b, now);
    assert_eq!(b.state(server), Ok(State::TimeWait));
    assert_eq!(a.state(client), Ok(State::Closed));
    b.release(server).unwrap();
    a.release(client).unwrap();
    (client, server)
}

#[test]
fn server_closed_connections_overflow_reclaim_port_hold_and_suspend() {
    // 1. Beyond connection table capacity within TIME-WAIT.
    let mut client_cfg = config();
    client_cfg.max_connections = 64;
    let mut server_cfg = config();
    server_cfg.max_connections = 2;
    let mut a = Endpoint::new(client_cfg, [1; 32], 0, test_policy).unwrap();
    let mut b = Endpoint::new(server_cfg, [2; 32], 0, test_policy).unwrap();
    let listener = b.listen(addresses().1, 2).unwrap();
    for i in 0..20 {
        server_closes(&mut a, &mut b, listener, 40_000 + i, 1_000 * u64::from(i));
        assert_eq!(b.time_wait_connections(), usize::from(i) + 1);
        assert_eq!(b.buffer_bytes(), 0);
    }
    let time_wait_us = config().connection.time_wait_us;
    let last = 19_000 + time_wait_us;
    b.on_timeout(last - 1, 64).unwrap();
    assert!(b.time_wait_connections() >= 1);
    while let Some(d) = b.next_deadline() {
        b.on_timeout(d, 64).unwrap();
    }
    assert_eq!(b.time_wait_connections(), 0);

    // 2. Bounded max_time_wait overflow and reclaimed_since tracking.
    for limit in [0, 2] {
        let mut cfg = config();
        cfg.max_connections = 4;
        cfg.max_time_wait = limit;
        let mut a = Endpoint::new(cfg.clone(), [1; 32], 0, test_policy).unwrap();
        let mut b = Endpoint::new(cfg, [2; 32], 0, test_policy).unwrap();
        let listener = b.listen(addresses().1, 2).unwrap();
        let (mut clients, mut servers) = (Vec::new(), Vec::new());
        for i in 0..4 {
            let (c, s) = server_closes(&mut a, &mut b, listener, 40_000 + i, 1_000);
            clients.push(c);
            servers.push(s);
        }
        assert_eq!(b.time_wait_connections(), limit);
        assert_eq!(b.time_wait_overflows(), 4 - limit as u64);
        assert_eq!(b.time_wait_holds_port(addresses().1.port()), limit != 0);
        let since = |e: &Endpoint, n| e.reclaimed_since(n).map(Iterator::collect::<Vec<_>>);
        assert_eq!(since(&a, 0), Some(clients));
        assert_eq!(since(&b, 0), Some(servers));
    }

    // 3. Ambiguous suspend ends TIME-WAIT record.
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.connection.timestamp_granularity = crate::TimestampGranularity::Microseconds;
    cfg.connection.time_wait_us = 3_000_000_000;
    let mut rec = released_record(&cfg, false);
    let now = 3_000 + 2_200_000_000;
    rec.endpoint.resume(now, now - 3_000).unwrap();
    assert_eq!(rec.endpoint.time_wait_connections(), 0);
}
