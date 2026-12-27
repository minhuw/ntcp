//! Segments that are refused for their sequence number or timestamp: how often they are answered,
//! and what of them counts all the same.
use super::*;
use alloc::collections::VecDeque;

const DELAY: u64 = 10_000;

/// What a socket of ntcp-socket sets, as far as it matters here.
fn settings(receive_capacity: usize) -> ConnectionConfig {
    ConnectionConfig {
        receive_capacity,
        nagle: false,
        sack: true,
        rack: true,
        tlp: true,
        prr: true,
        frto: true,
        dsack_undo: true,
        timestamps: true,
        congestion_algorithm: CongestionAlgorithm::Cubic,
        initial_window: InitialWindow::Iw10,
        rto_min_us: 200_000,
        delayed_ack_us: 200_000,
        adaptive_ack: true,
        ..config(65_536, 1_000)
    }
}

struct Frame {
    from: usize,
    header: Header,
    len: usize,
}

/// Two ends, and a link that delays every frame by `DELAY`.
struct Link {
    ends: [Connection; 2],
    under_way: VecDeque<(Instant, usize, Vec<u8>)>,
    sent: Vec<Frame>,
    now: Instant,
    /// Until then the link loses every ACK that carries neither data nor a FIN.
    acks_lost_until: Instant,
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
            sent: Vec::new(),
            now: 3 * DELAY,
            acks_lost_until: 0,
            told: 0,
        }
    }

    /// Two sockets that know their round trip and have been idle for a second.
    fn sockets(receive_capacity: usize) -> Self {
        let mut link = Self::new(settings(65_536), settings(receive_capacity));
        for _ in 0..8 {
            for from in 0..2 {
                link.ends[from].write(&[0; 500]).unwrap();
                link.run(50_000);
                assert_eq!(link.ends[1 - from].read(&mut [0; 1_000]), Ok(500));
            }
        }
        link.run(1_000_000);
        link.sent.clear();
        link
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
        let (header, len) = (segment.header, segment.payload.len());
        self.sent.push(Frame { from, header, len });
        if len == 0 && header.flags == ACK && self.now < self.acks_lost_until {
            return;
        }
        let mut bytes = bytes.to_vec();
        if header.window < self.told {
            let told = Header { window: self.told, ..header };
            wire::encode(meta, told, segment.raw_options, segment.payload, &mut bytes).unwrap();
        }
        self.under_way.push_back((self.now + DELAY, from, bytes));
    }

    fn sent_by(&self, from: usize, what: impl Fn(&Frame) -> bool) -> usize {
        self.sent.iter().filter(|frame| frame.from == from && what(frame)).count()
    }

    fn states(&self) -> [State; 2] {
        [self.ends[0].state(), self.ends[1].state()]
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

    link.sent.clear();
    link.run(1_000_000);
    assert!(link.sent.len() < 20, "{} frames in a second", link.sent.len());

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

// An attacker has given each end octets that the other never sent. So every ACK is old for the end
// that gets it, and acknowledges more than that end has sent.
#[test]
fn ends_that_got_what_was_never_sent_stay_quiet() {
    for timestamps in [false, true] {
        let cfg = ConnectionConfig { timestamps, ..config(8_192, 1_000) };
        let mut link = Link::new(cfg.clone(), cfg);
        for end in &mut link.ends {
            let (next, una) = (end.receive.next(), end.snd_una);
            let stamp = timestamps.then_some((end.ts_recent, 0));
            timestamp_input(end, link.now, next, una, ACK, stamp, &[9; 100]);
        }
        link.run(1_000_000);
        assert!(link.sent.len() < 10, "{} frames in a second", link.sent.len());
    }
}

// A probe or a keepalive of a sound peer acknowledges at most what was sent, 500 octets here. Without
// the ACK flag the field says nothing.
#[test]
fn an_old_segment_is_answered_each_time_if_it_can_be_a_probe() {
    for (ack, flags, answered) in [(500, ACK, 3), (501, ACK, 1), (501, 0, 3)] {
        let mut r = Receiver::new(config(8_192, 1_000));
        let (old, ack) = (r.next.wrapping_add(u32::MAX), r.una.wrapping_add(ack));
        let mut sent = 0;
        for _ in 0..3 {
            r.input(old, ack, flags, b"");
            sent += r.answers().len();
        }
        assert_eq!(sent, answered);
        assert_eq!(r.end.cold.loss_events.acks_skipped_seq, 3 - answered as u64);
    }
}

// The peer reads and opens its closed window, but the update is lost, and so is the last ACK of this
// end. What the peer repeats for want of that ACK carries the open window, long before this end's
// next probe is due.
#[test]
fn a_repeated_segment_opens_the_window() {
    let mut link = Link::sockets(8_000);
    link.ends[0].write(&[1; 20_000]).unwrap();
    link.run(10_000_000);
    assert_eq!((link.ends[0].snd_wnd, link.ends[0].flight()), (0, 0));
    assert!(link.ends[0].next_deadline().unwrap() > link.now + 2_000_000);

    let had = link.ends[1].receive.next();
    link.ends[1].write(&[2; 900]).unwrap();
    link.run(2_000);
    link.acks_lost_until = link.now + 50_000;
    while link.ends[1].read(&mut [0; 8_000]).is_ok_and(|count| count != 0) {}
    link.run(300_000);
    assert!(link.ends[1].receive.next().after(had));
}

// Both ends send at the same time, and the ACKs are lost. The longer flight gets its tail loss probe
// first. It acknowledges the shorter one, which is not sent again.
#[test]
fn a_tail_loss_probe_acknowledges_what_it_crossed() {
    let mut link = Link::sockets(65_536);
    link.acks_lost_until = link.now + 30_000;
    link.ends[0].write(&[1; 900]).unwrap();
    link.ends[1].write(&[2; 2_900]).unwrap();
    link.run(100_000);
    assert_eq!((link.ends[0].flight(), link.ends[1].flight()), (0, 0));
    assert_eq!(link.sent_by(0, |frame| frame.len != 0), 1);
    assert_eq!(link.ends[1].cold.loss_events.loss_probes, 1);
}

// The FINs of both ends cross, and the ACKs after them are lost. The FIN that each end repeats
// acknowledges the other's (section 3.3 of draft-gont-tcpm-tcp-seq-validation-04).
#[test]
fn a_repeated_fin_acknowledges_the_fin_it_crossed() {
    let mut link = Link::sockets(65_536);
    link.acks_lost_until = link.now + 300_000;
    for end in &mut link.ends {
        end.shutdown().unwrap();
    }
    link.run(DELAY);
    assert_eq!(link.states(), [State::Closing; 2]);
    link.run(250_000);
    assert_eq!(link.states(), [State::TimeWait; 2]);
    for end in 0..2 {
        assert_eq!(link.sent_by(end, |frame| frame.header.flags & FIN != 0), 2);
    }
}

// The same with full buffers, where each end opens only two segments of window when it reads again.
// The other's ACKs still lie beyond that. Both repeat the same octets at the same time, and only the
// ACK numbers in what they repeat can free them.
#[test]
fn ends_past_each_others_scaled_window_deliver_all() {
    let cfg = ConnectionConfig { nagle: false, delayed_ack_us: 0, ..config(65_536, 1_460) };
    let cfg = ConnectionConfig { send_capacity: 1 << 20, receive_capacity_max: 65_535 << 7, ..cfg };
    let mut link = Link::new(cfg.clone(), cfg);
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    for end in &mut link.ends {
        assert_eq!(end.write(&data), Ok(data.len()));
    }
    link.run(500_000);
    link.told = (4 * 1_460) >> 7;
    link.run(900_000);
    link.told = 0;
    for (end, other) in [(0, 1), (1, 0)] {
        let edge = link.ends[other].receive.next().wrapping_add(link.ends[other].receive_window());
        assert!(link.ends[end].snd_nxt.after(edge));
    }
    link.run(1_000_000);

    let mut got = [Vec::new(), Vec::new()];
    let mut buffer = vec![0; 65_536];
    for _ in 0..12_000 {
        for (end, got) in link.ends.iter_mut().zip(&mut got) {
            while let Ok(count @ 1..) = end.read(&mut buffer) {
                got.extend_from_slice(&buffer[..count]);
            }
        }
        link.run(5_000);
    }
    assert!(got.iter().all(|got| *got == data), "{:?}", got.map(|got| got.len()));
}

/// An end with 500 octets under way, and what the peer sends to it.
struct Receiver {
    end: Connection,
    /// The peer's next sequence number, and what this end has not got acknowledged.
    next: Seq,
    una: Seq,
    now: Instant,
}

impl Receiver {
    fn new(cfg: ConnectionConfig) -> Self {
        let (_, mut end) = pair(cfg, 100);
        end.write(&[1; 500]).unwrap();
        assert_eq!(answers(&mut end, 40).len(), 1);
        let (next, una) = (end.receive.next(), end.snd_una);
        Self { end, next, una, now: 40 }
    }

    /// A segment of the peer, and what this end sends then.
    fn input(&mut self, seq: Seq, ack: Seq, flags: u8, payload: &[u8]) {
        self.now += 1;
        let stamp = self.end.timestamps.then_some((self.now as u32 + 1_000, 0));
        timestamp_input(&mut self.end, self.now, seq, ack, flags, stamp, payload);
    }

    fn answers(&mut self) -> Vec<Header> {
        answers(&mut self.end, self.now)
    }
}

// An application that comes late finds two segments and the first one once more. No ACK has gone out
// in between, so the repetition ends at or after the last ACK sent, and its ACK counts although it
// ends before RCV.NXT. Once an ACK has gone out, it is only old, as for Linux.
#[test]
fn the_last_ack_sent_bounds_what_counts() {
    for timestamps in [false, true] {
        for acknowledged in [false, true] {
            let mut r = Receiver::new(ConnectionConfig { timestamps, ..config(8_192, 1_000) });
            let (first, una) = (r.next, r.una);
            r.input(first, una, ACK, &[2; 100]);
            r.input(first.wrapping_add(100), una, ACK, &[2; 100]);
            if acknowledged {
                assert_eq!(r.answers().len(), 1);
            }
            // One without data was sent before the second segment. It tells nothing newer.
            r.input(first.wrapping_add(100), una.wrapping_add(500), ACK, b"");
            assert_eq!((r.end.dropped, r.end.flight()), (Some(DropReason::TcpOldSequence), 500));
            r.input(first, una.wrapping_add(500), ACK, &[2; 100]);
            assert_eq!(r.end.dropped, Some(DropReason::TcpOldSequence));
            assert_eq!(r.end.flight(), if acknowledged { 500 } else { 0 });
            let sent = r.answers();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].acknowledgment, first.wrapping_add(200).0);
        }
    }
}

// Which refused segments count, and which don't. Every one is answered once and dropped as before.
#[test]
fn the_ack_of_a_refused_segment_counts_if_it_repeats_the_last_data() {
    let row = |start: i32, len: usize, ack: i32, flags: u8, counts: bool, reason: DropReason| {
        let cfg = ConnectionConfig { delayed_ack_us: 0, ..config(2_000, 1_000) };
        let mut r = Receiver::new(cfg);
        let (first, una) = (r.next, r.una);
        r.input(first, una, ACK, &[2; 100]);
        assert_eq!(r.answers().len(), 1);
        let next = first.wrapping_add(100);
        r.input(next.wrapping_add(start as u32), una.wrapping_add(ack as u32), flags, &vec![2; len]);
        let label = (start, len, ack, flags);
        assert_eq!(r.end.dropped, Some(reason), "{label:?}");
        assert_eq!(r.end.snd_una, if counts { una.wrapping_add(ack as u32) } else { una }, "{label:?}");
        assert_eq!((r.end.receive.next(), r.end.cold.challenge_ack_sent), (next, 0), "{label:?}");
        let sent = r.answers();
        assert_eq!(sent.len(), 1, "{label:?}");
        assert_eq!((sent[0].flags, sent[0].acknowledgment), (ACK, next.0), "{label:?}");
    };
    use DropReason::{TcpInvalidSequence as Beyond, TcpOldData as Data, TcpOldSequence as Old};
    row(-100, 100, 500, ACK, true, Data);
    row(-100, 100, 300, ACK | PSH, true, Data);
    // It ends before the last ACK sent, or has nothing to repeat.
    row(-100, 99, 500, ACK, false, Old);
    row(-1, 0, 500, ACK, false, Old);
    // Its ACK number is one that RFC 5961 section 5.2 refuses.
    row(-100, 100, 501, ACK, false, Data);
    row(-100, 100, -70_000, ACK, false, Data);
    // It lies beyond the window.
    row(1_901, 100, 500, ACK, false, Beyond);
    row(1_901, 0, 500, ACK, false, Beyond);
}

// A closed window takes no data, but the ACK of what begins before RCV.NXT counts, also if the
// segment has new data behind the old.
#[test]
fn a_closed_window_takes_the_ack_and_leaves_the_data() {
    for (start, len) in [(-100, 100), (-100, 150)] {
        let mut r = Receiver::new(config(2_000, 1_000));
        let (first, una) = (r.next, r.una);
        for at in [0, 1_000] {
            r.input(first.wrapping_add(at), una, ACK, &[2; 1_000]);
        }
        assert_eq!((r.answers().len(), r.end.receive_window()), (1, 0));
        let next = first.wrapping_add(2_000);
        r.input(next.wrapping_add(start as u32), una.wrapping_add(500), ACK, &vec![2; len]);
        assert_eq!((r.end.flight(), r.end.receive.next(), r.answers().len()), (0, next, 1));
    }
}

// The answer to a repeated segment echoes the time it was sent again, not that of the first copy, so
// the peer's round trip does not include its retransmission timeout.
#[test]
fn the_answer_to_a_repeated_segment_echoes_its_time() {
    let mut link = Link::sockets(65_536);
    link.acks_lost_until = link.now + 30_000;
    link.ends[1].write(&[2; 900]).unwrap();
    let before = link.ends[1].rto();
    link.run(500_000);
    assert_eq!(link.sent_by(1, |frame| frame.len != 0), 2);
    assert_eq!((before, link.ends[1].flight(), link.ends[1].rto()), (216_562, 0, 216_991));
}

// RFC 5681 counts only ACKs without data as duplicates. A segment that keeps coming back does not
// start a fast retransmission.
#[test]
fn repeated_segments_are_no_duplicate_acks() {
    let mut r = Receiver::new(ConnectionConfig { delayed_ack_us: 0, ..config(8_192, 1_000) });
    r.end.write(&[1; 1_500]).unwrap();
    let (first, una) = (r.next, r.una);
    r.input(first, una, ACK, &[2; 100]);
    assert_eq!(r.answers().last().unwrap().acknowledgment, first.wrapping_add(100).0);
    for flags in [ACK, ACK, ACK, ACK | FIN] {
        r.input(first, una, flags, if flags & FIN == 0 { &[2; 100] } else { &[2; 99] });
        let sent = r.answers();
        assert_eq!((sent.len(), sent[0].sequence), (1, r.end.snd_nxt.0));
    }
    assert_eq!((r.end.duplicate_acks, r.end.congestion.in_recovery()), (0, false));
}

// The ACK of a repeated FIN can end CLOSING or LAST-ACK. From TIME-WAIT the peer still gets its
// answer, because it lacks the ACK of its FIN. A closed connection sends none, and nothing is left
// to do for it.
#[test]
fn a_repeated_fin_ends_closing_and_last_ack() {
    for closing in [true, false] {
        let (_, mut end) = pair(config(8_192, 1_000), 100);
        let (first, una) = (end.receive.next(), end.snd_una);
        if closing {
            end.shutdown().unwrap();
            assert_eq!(answers(&mut end, 40).len(), 1);
        }
        inject(&mut end, 50, first, una, FIN | ACK, 1_000, b"");
        if !closing {
            end.shutdown().unwrap();
        }
        answers(&mut end, 50);
        assert_eq!(end.state(), if closing { State::Closing } else { State::LastAck });

        inject(&mut end, 60, first, una.wrapping_add(1), FIN | ACK, 1_000, b"");
        let sent: Vec<_> = answers(&mut end, 60).iter().map(|h| (h.flags, h.acknowledgment)).collect();
        if closing {
            assert_eq!((end.state(), sent), (State::TimeWait, vec![(ACK, first.wrapping_add(1).0)]));
        } else {
            assert_eq!((end.state(), sent), (State::Closed, vec![]));
            assert_eq!((end.dropped, end.output_idle(), end.next_deadline()), (None, true, None));
        }
    }
}

// An old timestamp on a segment with data or a FIN is answered each time, since the peer repeats it
// until it is.
#[test]
fn a_fin_with_an_old_timestamp_is_answered_each_time() {
    let mut r = Receiver::new(ConnectionConfig { timestamps: true, ..config(8_192, 1_000) });
    let old = Some((r.end.ts_recent.wrapping_sub(1), 0));
    for now in [100, 200, 300] {
        timestamp_input(&mut r.end, now, r.next, r.una, ACK | FIN, old, b"");
        assert_eq!(answers(&mut r.end, now).len(), 1);
    }
    assert_eq!(r.end.state(), State::Established);
}

// The guards of RFC 5961 and RFC 9293 hold for a refused segment too: an ACK number below what can
// still come in, or a reset, tells nothing, not even that the peer is alive.
#[test]
fn a_refused_segment_that_proves_nothing_changes_nothing() {
    for (ack, flags, sent) in [(-70_000, ACK, 1), (501, ACK, 1), (500, ACK | RST, 0)] {
        let mut r = Receiver::new(ConnectionConfig { delayed_ack_us: 0, ..config(2_000, 1_000) });
        let (first, una) = (r.next, r.una);
        r.input(first, una, ACK, &[2; 100]);
        assert_eq!(r.answers().len(), 1);
        let before = r.end.last_received;
        r.input(first, una.wrapping_add(ack as u32), flags, &[2; 100]);
        assert_eq!((r.end.last_received, r.end.snd_una, r.end.flight()), (before, una, 500));
        assert_eq!(r.answers().len(), sent);
    }
}

// Before the handshake is through, an ACK on an old segment does not take the SYN off the send queue
// behind the back of the connection.
#[test]
fn an_old_segment_does_not_acknowledge_the_syn_alone() {
    let mut a = Connection::active(tuple(), config(8_192, 1_000), 1_000, 0).unwrap();
    let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), config(8_192, 1_000), 9_000, 1, &seg_a(&syn)).unwrap();
    packet(&mut b, 1);
    let (next, una, ack) = (b.receive.next(), b.snd_una, b.snd_nxt);
    inject(&mut b, 2, next.wrapping_add(0u32.wrapping_sub(5)), ack, ACK, 1_000, b"hello");
    assert_eq!((b.state(), b.snd_una), (State::SynReceived, una));
    inject(&mut b, 3, next, ack, ACK, 1_000, b"");
    assert_eq!((b.state(), b.snd_una, b.take_events().connected), (State::Established, ack, true));
}

// For the sender's side it makes no difference whether an ACK comes with new data or with data that
// is refused as old: liveness, timers, congestion response and corked data come out the same.
#[test]
fn the_ack_of_a_refused_segment_does_all_that_an_ack_does() {
    let (idle_us, interval_us) = (9_000_000, 1_000_000);
    let keepalive = Some(KeepaliveConfig { idle_us, interval_us, probes: 3, send_garbage: false });
    for (ack, flags, accecn) in [
        (300, ACK, false),
        (500, ACK, false),
        (0, ACK, false),
        (300, ACK | wire::ECE, false),
        (300, ACK | wire::ECE, true),
    ] {
        let run = |repeated: bool| {
            let mut r = Receiver::new(ConnectionConfig {
                delayed_ack_us: 0,
                nagle: false,
                ecn: true,
                accecn,
                keepalive,
                ..config(8_192, 1_000)
            });
            let (first, una) = (r.next, r.una);
            r.input(first, una, ACK, &[2; 100]);
            r.answers();
            let corked = |c: &mut Connection, pool: &mut _| {
                c.queue_write_in(pool, &[3; 50], false, true, false, None)
            };
            assert_eq!(r.end.with_local_tx(corked), Ok(50));
            r.end.cold.keepalive_probes = 2;
            let cwnd = r.end.congestion.cwnd();
            let seq = if repeated { first } else { first.wrapping_add(100) };
            r.input(seq, una.wrapping_add(ack), flags, &[2; 100]);
            assert_eq!(r.end.dropped.is_some(), repeated);
            let c = &r.end;
            assert_eq!(c.congestion.cwnd() < cwnd, flags != ACK);
            let timers = (c.rto_deadline, c.loss_timer, c.keepalive_deadline, c.cork_deadline);
            let state = (c.snd_una, c.last_received, c.cold.keepalive_probes, c.duplicate_acks);
            (state, timers, c.congestion.cwnd(), c.cork_flush)
        };
        assert_eq!(run(false), run(true), "ack {ack} flags {flags:#x} accecn {accecn}");
    }
}

// An attacker's octet has taken the place of the FIN of T, and E's ACK for it has acknowledged that
// FIN. E has closed too, so T is in TIME-WAIT. Now E gets 100 octets more. Its ACK acknowledges what
// T never sent, and the answer of T is old for E, which answers it each time.
#[test]
fn an_end_in_time_wait_does_not_answer_for_ever() {
    let cfg = ConnectionConfig { delayed_ack_us: 0, ..config(8_192, 1_000) };
    let (_, mut e) = pair(cfg.clone(), 100);
    e.shutdown().unwrap();
    assert_eq!(answers(&mut e, 40).len(), 1);
    let (next, all) = (e.receive.next(), e.snd_nxt);
    inject(&mut e, 41, next, all, ACK, 8_192, b"");
    assert_eq!(e.state(), State::FinWait2);
    inject(&mut e, 42, next, all, ACK, 8_192, &[9; 100]);
    let mut t = crate::time_wait::Record {
        tuple: e.scoped_tuple(), snd_nxt: next, rcv_nxt: all, window: 8_192, ack_floor: next,
        timestamps: false, timestamp_offset: 0, ts_recent: 0, ts_latest: 0, ts_recent_at: 0,
        last_timestamp_sent_at: None, deadline: 60_000_000, challenge_start: None, challenge_sent: 0,
        refused_quiet_until: 0, ack_pending: false, challenge_pending: false, hop_limit: 64, dscp: 0, accecn_ace: 0,
        mark: 0, reuse_address: false, ipv4_options: Default::default(), reply_header: None,
        reply_budget: None,
    };
    let (mut now, mut frames, mut out) = (42, 0, vec![0; 2_048]);
    // 10 us each way, for a second.
    while now < 1_000_042 {
        let Some(len) = e.transmit(now, &mut out).unwrap() else { break };
        now += 10;
        t.input(now, &wire::parse(ip(e.tuple()), &out[..len]).unwrap(), &cfg);
        frames += 1;
        if !t.owes_output() {
            break;
        }
        let (answer, _, _) = t.ack(now, &cfg);
        t.sent(now, &cfg);
        now += 10;
        frames += 1;
        let (remote, local) = (e.tuple().remote.port(), e.tuple().local.port());
        raw_in(&mut e, now, Header { source_port: remote, destination_port: local, ..answer }, &[], b"");
    }
    assert!(frames < 10, "{frames} frames in a second");
}
