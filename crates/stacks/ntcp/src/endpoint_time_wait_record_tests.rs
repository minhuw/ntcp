use super::*;
use crate::test_support::drain_endpoint;

const MARK: u32 = 0x5a5a;

struct Rec { e: Endpoint, rel: ConnectionId, l: ListenerId, ip: IpMetadata, h: wire::Header, ts: u32 }

impl Rec {
    fn at(cfg: &EndpointConfig, reuse: bool, local: core::net::SocketAddr, remote: core::net::SocketAddr, unread: &[u8]) -> Self {
        let (mut e, l, rel, ip, h, ts) = time_wait_endpoint_at(cfg.clone(), reuse, local, remote, unread);
        e.set_mark(rel, MARK).unwrap(); let ch = e.buffer_bytes(); e.release(rel).unwrap();
        assert!(!e.connection_exists(rel) && e.time_wait_connections() == 1 && ch > 0 && e.buffer_bytes() == 0);
        Self { e, rel, l, ip, h, ts }
    }
    fn new(cfg: &EndpointConfig, reuse: bool) -> Self { let (local, remote) = addresses(); Self::at(cfg, reuse, local, remote, b"") }
    fn feed(&mut self, now: u64, seq: u32, ack: u32, flags: u8, ts: Option<u32>, payload: &[u8]) -> Vec<(Transmit, Vec<u8>)> {
        let s = tw_segment_with_payload(self.ip, self.h, seq, ack, flags, ts.map(|v| (v, 0)), payload);
        self.e.input(now, self.ip, &s).unwrap(); drain_endpoint(&mut self.e, now)
    }
}

fn server_closes(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, port: u16, now: u64) -> (ConnectionId, ConnectionId) {
    let client = a.connect(now, port_addr(addresses().0, port), addresses().1).unwrap();
    pump(a, b, now); let server = b.accept(l).unwrap();
    b.shutdown(server).unwrap(); pump(a, b, now); a.shutdown(client).unwrap(); pump(a, b, now);
    assert_eq!((b.state(server), a.state(client)), (Ok(State::TimeWait), Ok(State::Closed)));
    b.release(server).unwrap(); a.release(client).unwrap(); (client, server)
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# The only thing that can arrive in this state is a retransmission of the
//# remote FIN. Acknowledge it, and restart the 2 MSL timeout.
#[test]
fn time_wait_record_fin_rst_window_budget_mark_reopen_overflow_and_suspend() {
    use wire::{ACK, FIN, RST, SYN};
    for timestamps in [false, true] {
        let cfg = cfg_with(|c| c.connection.timestamps = timestamps);
        let mut r = Rec::new(&cfg, false);
        let (rcv, snd, fresh) = (r.h.acknowledgment, r.h.sequence, timestamps.then_some(r.ts.wrapping_add(1)));
        let rep = r.feed(4_000, rcv - 1, snd, FIN | ACK, fresh, b""); let ack = tx_seg(&rep[0]).header;
        assert_eq!((rep.len(), ack.flags, ack.sequence, ack.acknowledgment), (1, ACK, snd, rcv));
        r.e.on_timeout(3_000 + cfg.connection.time_wait_us, 64).unwrap(); assert_eq!(r.e.time_wait_connections(), 1);
        let dl = r.e.next_deadline().unwrap(); assert!(dl >= 4_000 + cfg.connection.time_wait_us);
        r.e.on_timeout(dl, 64).unwrap(); assert_eq!(r.e.time_wait_connections(), 0);

        let mut r = Rec::new(&cfg, false);
        assert!(r.feed(4_000, rcv, 0, RST, None, b"").is_empty() && r.e.time_wait_connections() == 0);

        let mut r = Rec::new(&cfg, true); let rep = r.feed(4_000, rcv + 100, 0, SYN, fresh, b""); let sa = tx_seg(&rep[0]).header;
        assert_eq!((rep.len(), sa.flags, r.e.time_wait_connections()), (1, SYN | ACK, 0));
        r.feed(4_100, rcv + 101, sa.sequence + 1, ACK, fresh, b"");
        let child = r.e.accept(r.l).unwrap(); assert_eq!((r.e.state(child), r.e.connection_id(srv_tuple())), (Ok(State::Established), Some(child)));

        let mut r2 = Rec::new(&cfg, true); let sa = tx_seg(&r2.feed(4_000, rcv + 100, 0, SYN, fresh, b"")[0]).header;
        assert!(r2.feed(5_000, rcv + 101, sa.sequence + 1, RST, None, b"").is_empty() && r2.e.time_wait_connections() == 0);
        let rst = r2.feed(6_000, rcv - 1, snd, FIN | ACK, fresh.map(|v| v + 1), b"");
        assert_eq!((rst.len(), tx_seg(&rst[0]).header.flags), (1, RST));
    }

    let (unread, v6) = ([5; 100], (sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:8080")));
    for (local, remote) in [addresses(), v6] { for (cap, scaled) in [(1024, false), (1 << 20, true)] {
        let cfg = cfg_with(|c| c.connection.receive_capacity = cap);
        let mut r = Rec::at(&cfg, false, local, remote, &unread);
        let (rcv, snd, ts, win) = (r.h.acknowledgment, r.h.sequence, r.ts, r.h.window);
        if !scaled { assert_eq!(usize::from(win), cap - unread.len() - 1); }
        for (seq, ack, fl, pl) in [(rcv - 1, snd, FIN | ACK, &b""[..]), (rcv + 100, snd, ACK, &b"late"[..]), (rcv + 100, 0, SYN, &b""[..])] {
            let rep = r.feed(4_000, seq, ack, fl, Some(ts.wrapping_add(1)), pl); let h = tx_seg(&rep[0]).header;
            assert_eq!((rep.len(), h.flags, h.sequence, h.acknowledgment, h.window), (1, ACK, snd, rcv, win));
        }
        let (mut held, _, kept, ip, h, ts) = time_wait_endpoint_at(cfg, false, local, remote, &unread);
        assert!(held.read(kept, &mut [0; 256]) == Ok(unread.len()) && drain_endpoint(&mut held, 3_500).is_empty());
        held.input(4_000, ip, &tw_segment(ip, h, h.acknowledgment - 1, h.sequence, FIN | ACK, Some((ts + 1, 0)))).unwrap();
        let rep = drain_endpoint(&mut held, 4_000); assert_eq!((rep.len(), tx_seg(&rep[0]).header.window), (1, h.window));
    } }

    //= https://www.rfc-editor.org/rfc/rfc5961#section-7
    //= type=test
    //# An implementation SHOULD include an ACK throttling mechanism to be
    //# conservative.
    let cfg = cfg_with(|c| { c.connection.timestamps = true; c.connection.challenge_ack_limit = 3; });
    let mut r = Rec::new(&cfg, false); let (rcv, ts) = (r.h.acknowledgment, r.ts);
    assert_eq!((0..6).map(|s| r.feed(4_000 + s, rcv + 100, 0, SYN, Some(ts + 1), b"").len()).sum::<usize>(), 3);
    assert_eq!(r.feed(4_000 + cfg.connection.challenge_ack_interval_us, rcv + 100, 0, SYN, Some(ts + 1), b"").len(), 1);

    let mut r = Rec::new(&config(), false); let (rcv, snd, ts) = (r.h.acknowledgment, r.h.sequence, r.ts);
    let id = r.e.connect(4_000, port_addr(addresses().1, 40_001), port_addr(addresses().0, 9_000)).unwrap();
    assert_eq!(id.index(), r.rel.index()); r.e.set_mark(id, 11).unwrap();
    assert_eq!(drain_endpoint(&mut r.e, 4_000)[0].0.mark, 11);
    let ack = r.feed(5_000, rcv - 1, snd, FIN | ACK, Some(ts + 1), b"");
    assert_eq!((ack.len(), tx_seg(&ack[0]).header.flags, ack[0].0.mark), (1, ACK, MARK));

    let (mut a, mut b) = (ep(cfg_with(|c| c.max_connections = 64), 1), ep(cfg_with(|c| c.max_connections = 2), 2));
    let l = b.listen(addresses().1, 2).unwrap();
    for i in 0..20 { server_closes(&mut a, &mut b, l, 40_000 + i, 1_000 * u64::from(i)); assert_eq!((b.time_wait_connections(), b.buffer_bytes()), (usize::from(i) + 1, 0)); }
    b.on_timeout(19_000 + config().connection.time_wait_us - 1, 64).unwrap(); assert!(b.time_wait_connections() >= 1);
    while let Some(d) = b.next_deadline() { b.on_timeout(d, 64).unwrap(); } assert_eq!(b.time_wait_connections(), 0);

    for limit in [0, 2] {
        let cfg = cfg_with(|c| { c.max_connections = 4; c.max_time_wait = limit; });
        let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2)); let l = b.listen(addresses().1, 2).unwrap();
        let (clients, servers): (Vec<_>, Vec<_>) = (0..4).map(|i| server_closes(&mut a, &mut b, l, 40_000 + i, 1_000)).unzip();
        assert_eq!((b.time_wait_connections(), b.time_wait_overflows(), b.time_wait_holds_port(addresses().1.port())), (limit, 4 - limit as u64, limit != 0));
        assert_eq!((a.reclaimed_since(0).map(Iterator::collect::<Vec<_>>), b.reclaimed_since(0).map(Iterator::collect::<Vec<_>>)), (Some(clients), Some(servers)));
    }

    let cfg = cfg_with(|c| { c.connection.timestamps = true; c.connection.timestamp_granularity = crate::TimestampGranularity::Microseconds; c.connection.time_wait_us = 3_000_000_000; });
    let (mut r, now) = (Rec::new(&cfg, false), 3_000 + 2_200_000_000);
    r.e.resume(now, now - 3_000).unwrap(); assert_eq!(r.e.time_wait_connections(), 0);
}

//= https://www.rfc-editor.org/rfc/rfc5961#section-7
//= type=test
//= reason=Of the segments that a TIME-WAIT record refuses, those without data or FIN get two answers in a second. What the peer repeats for want of an answer gets one each time.
//# An implementation SHOULD include an ACK throttling mechanism to be
//# conservative.
#[test]
fn time_wait_record_answers_refused_acks_twice_a_second_and_a_fin_each_time() {
    use wire::{ACK, FIN};
    let cfg = cfg_with(|c| c.connection.timestamps = true);
    // The number of the segment and of its ACK against what the record expects, its flags, how much newer
    // its timestamp is, its data; the answers to 1,000 of them in a second, and what counts the others.
    for (seq, ack, flags, ts, data, answers, by_timestamp) in [
        (100, 0, ACK, 1, &b""[..], 2, false),
        (-1, 0, ACK, 1, b"", 2, false),
        (0, 1, ACK, 1, b"", 2, false),
        (0, -1_000_000, ACK, 1, b"", 2, false),
        (0, 0, ACK, -1, b"", 2, true),
        (-1, 0, FIN | ACK, 1, b"", 1_000, false),
        (-1, 1, FIN | ACK, 1, b"", 1_000, false),
        (-1, 0, FIN | ACK, -1, b"", 1_000, false),
        (100, 0, ACK, 1, b"late", 1_000, false),
        (0, 1, ACK, 1, b"late", 1_000, false),
    ] {
        let mut r = Rec::new(&cfg, false);
        let at = |base: u32, off: i32| base.wrapping_add_signed(off);
        let (seq, ack, ts) = (at(r.h.acknowledgment, seq), at(r.h.sequence, ack), at(r.ts, ts));
        let (before, dropped) = (r.e.loss_counters(), r.e.drop_counts().total());
        let sent: usize = (0..1_000).map(|ms| r.feed(4_000 + 1_000 * ms, seq, ack, flags, Some(ts), data).len()).sum();
        let after = r.e.loss_counters();
        let skipped = (after.acks_skipped_seq - before.acks_skipped_seq, after.acks_skipped_paws - before.acks_skipped_paws);
        let left_out = 1_000 - answers as u64;
        assert_eq!((sent, skipped), (answers, if by_timestamp { (0, left_out) } else { (left_out, 0) }), "{flags:#x} {data:?}");
        if left_out != 0 { assert_eq!(r.e.drop_counts().total() - dropped, 1_000); }
    }
}

// The application lets go of a connection that has just answered such a segment.
#[test]
fn time_wait_record_goes_on_with_the_limit_of_its_connection() {
    let (local, remote) = addresses();
    for (wait, answers) in [(499_999, 0), (500_000, 1)] {
        let (e, l, rel, ip, h, ts) = time_wait_endpoint_at(config(), false, local, remote, b"");
        let mut r = Rec { e, rel, l, ip, h, ts };
        let (beyond, snd) = (r.h.acknowledgment + 100, r.h.sequence);
        let fresh = Some(r.ts.wrapping_add(1));
        assert_eq!(r.feed(4_000, beyond, snd, wire::ACK, fresh, b"").len(), 1);
        r.e.release(rel).unwrap();
        assert_eq!(r.e.time_wait_connections(), 1);
        assert_eq!(r.feed(4_000 + wait, beyond, snd, wire::ACK, fresh, b"").len(), answers);
    }
}
