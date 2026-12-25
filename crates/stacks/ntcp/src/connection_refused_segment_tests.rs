//! Segments that are refused for their sequence number or timestamp, and how often they are answered.
use super::*;
use alloc::collections::VecDeque;

const DELAY: u64 = 10_000;

/// Two ends, and a link that delays every frame by `DELAY`.
struct Link {
    ends: [Connection; 2],
    under_way: VecDeque<(Instant, usize, Vec<u8>)>,
    sent: usize,
    now: Instant,
    /// The least window the ends are told, whatever the other offers.
    told: u16,
}

impl Link {
    fn new(first: ConnectionConfig, second: ConnectionConfig) -> Self {
        let mut a = Connection::active(tuple(), first, 1_000, 0).unwrap();
        let syn = packet(&mut a, 0);
        let syn = wire::parse(ip(tuple()), &syn).unwrap();
        let mut b = Connection::passive(reverse(tuple()), second, 9_000, DELAY, &syn).unwrap();
        deliver(&mut b, &mut a, 2 * DELAY);
        deliver(&mut a, &mut b, 3 * DELAY);
        Self {
            ends: [a, b],
            under_way: VecDeque::new(),
            sent: 0,
            now: 3 * DELAY,
            told: 0,
        }
    }

    fn run(&mut self, time: u64) {
        let until = self.now + time;
        let mut out = vec![0; 2_048];
        loop {
            for from in 0..2 {
                while let Some(len) = self.ends[from].transmit(self.now, &mut out).unwrap() {
                    self.send(from, &out[..len]);
                }
            }
            let next = self.ends.iter().filter_map(Connection::next_deadline);
            let next = next.chain(self.under_way.front().map(|frame| frame.0)).min();
            let Some(next) = next.filter(|&next| next <= until) else {
                self.now = until;
                return;
            };
            self.now = self.now.max(next);
            while self.under_way.front().is_some_and(|frame| frame.0 <= self.now) {
                let (_, from, bytes) = self.under_way.pop_front().unwrap();
                let segment = wire::parse(ip(self.ends[from].tuple()), &bytes).unwrap();
                self.ends[1 - from].input(self.now, &segment).unwrap();
            }
            for end in &mut self.ends {
                if end.next_deadline().is_some_and(|at| at <= self.now) {
                    end.timeout(self.now).unwrap();
                }
            }
        }
    }

    fn send(&mut self, from: usize, bytes: &[u8]) {
        let meta = ip(self.ends[from].tuple());
        let segment = wire::parse(meta, bytes).unwrap();
        self.sent += 1;
        let mut bytes = bytes.to_vec();
        if segment.header.window < self.told {
            let told = Header { window: self.told, ..segment.header };
            wire::encode(meta, told, segment.raw_options, segment.payload, &mut bytes).unwrap();
        }
        self.under_way.push_back((self.now + DELAY, from, bytes));
    }
}

/// What `end` sends now.
fn answers(end: &mut Connection, now: Instant) -> Vec<Header> {
    let mut sent = Vec::new();
    let mut out = vec![0; 2_048];
    while let Some(len) = end.transmit(now, &mut out).unwrap() {
        sent.push(wire::parse(ip(end.tuple()), &out[..len]).unwrap().header);
    }
    sent
}

// Two ends that refuse each other's ACKs would answer each other for ever. Of the segments that
// carry nothing and lie beyond the window, or have an old timestamp, one in 500 ms is answered.
#[test]
fn refused_acks_are_answered_twice_a_second() {
    for old_time in [false, true] {
        let cfg = ConnectionConfig { timestamps: true, ..config(4_096, 1_000) };
        let (_, mut b) = pair(cfg, 100);
        let (next, ack, time) = (b.receive.next(), b.snd_una, b.ts_recent);
        let (seq, stamp) = if old_time {
            (next, time.wrapping_sub(1))
        } else {
            (next.wrapping_add(b.receive_window() + 1), time)
        };
        let refused = |b: &mut Connection, now, seq, stamp, payload: &[u8]| {
            timestamp_input(b, now, seq, ack, ACK, Some((stamp, 0)), payload);
            answers(b, now).len()
        };
        let mut answered = 0;
        for ms in 1..=1_000 {
            answered += refused(&mut b, ms * 1_000, seq, stamp, b"");
        }
        assert_eq!(answered, 2);
        let skipped = &b.cold.loss_events;
        let skipped = (skipped.acks_skipped_seq, skipped.acks_skipped_paws);
        assert_eq!(skipped, if old_time { (0, 998) } else { (998, 0) });

        // One with data is answered each time, and so are a probe of the window and a keepalive.
        assert_eq!(refused(&mut b, 1_001_000, seq, stamp, b""), 1);
        for ms in 1_002..1_020 {
            let now = ms * 1_000;
            assert_eq!(refused(&mut b, now, seq, stamp, b""), 0);
            assert_eq!(refused(&mut b, now, seq, stamp, b"data"), 1);
            assert_eq!(refused(&mut b, now, next.wrapping_add(u32::MAX), time, b""), 1);
            assert_eq!(refused(&mut b, now, next.wrapping_add(u32::MAX), time, b"x"), 1);
        }
    }
}

// Both ends have sent past the other's window, so each refuses the other's ACKs. That costs a few
// frames while nobody reads, and once both read again, all arrives at both ends.
#[test]
fn ends_past_each_others_window_stay_quiet_and_deliver_all() {
    let cfg = ConnectionConfig { nagle: false, ..config(8_192, 1_000) };
    let cfg = ConnectionConfig { send_capacity: 65_536, ..cfg };
    let mut link = Link::new(cfg.clone(), cfg);
    let data: Vec<u8> = (0..30_000u32).map(|i| (i % 251) as u8).collect();
    for end in &mut link.ends {
        assert_eq!(end.write(&data), Ok(data.len()));
    }
    link.told = 4_000;
    link.run(100_000);
    link.told = 0;
    for (end, other) in [(0, 1), (1, 0)] {
        let edge = link.ends[other].receive.next().wrapping_add(link.ends[other].receive_window());
        assert!(link.ends[end].snd_nxt.after(edge));
    }

    link.sent = 0;
    link.run(1_000_000);
    assert!(link.sent < 20, "{} frames in a second", link.sent);

    let mut got = [Vec::new(), Vec::new()];
    let mut buffer = vec![0; 8_192];
    for _ in 0..4_000 {
        for (end, got) in link.ends.iter_mut().zip(&mut got) {
            while let Ok(count @ 1..) = end.read(&mut buffer) {
                got.extend_from_slice(&buffer[..count]);
            }
        }
        link.run(5_000);
    }
    assert!(got.iter().all(|got| *got == data), "{:?}", got.map(|got| got.len()));
}
