//! A chunk that the device still holds counts until the device has given it back.
use super::*;
use crate::test_support::{BUDGET, FastPathHarness, Stepped, TestChunkPool, TestIo, default_bulk_tso_caps, drain_all_events, make_pattern, read_all_len, source_of, us_to_ticks};
use std::sync::Arc;

const CHUNK: usize = 16_384;
const LIMIT: usize = 512 << 10;

/// Two connections of a server whose device keeps the chunks it sends. The first one has 64 KiB on their way in them.
fn sender_and_other(port: u16, configure: impl FnOnce(&mut NetworkConfig)) -> (FastPathHarness, [(ConnId, ConnId); 2], Arc<TestChunkPool>) {
    let mut h = FastPathHarness::builder()
        .connect(false)
        .port(port)
        .server_tso(Some(default_bulk_tso_caps(true)))
        .server_chunks(CHUNK, 4_096)
        .build_with(
            |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
            |cfg| {
                (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (262_144, 0);
                (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (LIMIT, Some(LIMIT));
                configure(cfg);
            },
        );
    let pairs: [_; 2] = h.connect_n(2, true).try_into().unwrap();
    let pool = h.server_pool.clone().unwrap();
    // A transfer beforehand opens the congestion window.
    let (c, s) = pairs[0];
    let (mut left, mut got) = (400_000, 0);
    while got < 400_000 {
        if let Ok(write) = h.server.try_write(s, &vec![0; left], WriteOptions::default()) { left -= write.accepted; }
        h.step(1_000);
        got += read_all_len(&mut h.client, c).len();
        assert!(h.now < 10_000_000, "{got}");
    }
    for _ in 0..3 { h.step(1_000); }
    h.server_stats.hold_chunks.set(true);
    h.server.write_whole(pairs[0].1, &make_pattern(65_536, 7, 3), WriteOptions::default());
    let now = h.now;
    h.server.push_step(pairs[0].1, now);
    let info = h.server.transport_info(pairs[0].1).unwrap();
    assert!(info.send_used == 65_536 && info.unacked != 0, "{info:?}");
    (h, pairs, pool)
}

fn held(h: &FastPathHarness) -> usize { h.server.endpoint.tx_store().arena().held() }

/// The connection is reset or closed for good, but the card has its data still. Another one gets that room only once the
/// card has let go of it, and then hears of it.
#[test]
fn a_reset_connection_gives_no_room_before_the_device_does() {
    for (port, reset) in [(8_300, true), (8_301, false)] {
        let (mut h, [(c, s), (_, other)], pool) = sender_and_other(port, |_| {});
        let data = make_pattern(65_536, 5, 9);
        let live = pool.live();
        assert!(live >= 4);
        // The limit is full.
        let room = h.server.endpoint.buffer_room();
        h.server.endpoint.set_embedding_charge(h.server.icmp_charge + room);
        let first = h.server.try_write(other, &data, WriteOptions::default()).unwrap().accepted;
        assert!(first <= 1_460, "more than a first segment: {first}");
        assert!(h.server.try_write(other, &data, WriteOptions::default()).is_err_and(|e| e.is_would_block()));
        if reset {
            h.client.abort(c).unwrap();
        } else {
            h.server.abort(s).unwrap();
        }
        drain_all_events(&mut h.server);
        for _ in 0..5 {
            h.step(1_000);
            assert!(held(&h) >= 4 * CHUNK && pool.live() * CHUNK >= held(&h), "{} held, {} live", held(&h), pool.live());
            assert!(h.server.try_write(other, &data, WriteOptions::default()).map_or(true, |w| w.accepted <= 1_460));
            assert!(h.charged() <= LIMIT);
        }
        assert!(!drain_all_events(&mut h.server).contains(&Event::Writable(other)));
        while h.server.try_write(other, &data, WriteOptions::default()).is_ok() {}
        // The device has sent it all. The drive that hears of it has nothing else to do, and wakes the other one.
        h.server_stats.hold_chunks.set(false);
        let now = h.tick(1);
        h.server.drive_step(now, BUDGET);
        assert_eq!(held(&h), 0);
        assert!(drain_all_events(&mut h.server).contains(&Event::Writable(other)));
        assert!(h.server.endpoint.buffer_room() >= 3 * CHUNK, "{}", h.server.endpoint.buffer_room());
        assert!(h.server.try_write(other, &data[..2 * CHUNK], WriteOptions::default()).unwrap().accepted > CHUNK);
    }
}

/// What the peer has acknowledged leaves the connection, and stays in the count as long as the device holds it.
#[test]
fn an_acknowledged_chunk_counts_until_the_device_gives_it_back() {
    let (mut h, [(c, s), _], pool) = sender_and_other(8_302, |_| {});
    for _ in 0..20 {
        h.step(1_000);
        read_all_len(&mut h.client, c);
    }
    assert_eq!(h.server.transport_info(s).unwrap().unacked, 0);
    assert!(held(&h) >= 3 * CHUNK && h.charged() >= held(&h) && pool.live() * CHUNK >= held(&h));
    let before = h.charged();
    let gone = held(&h);
    h.server_stats.hold_chunks.set(false);
    let now = h.tick(1_000);
    h.server.drive_step(now, BUDGET);
    assert_eq!((held(&h), before - h.charged()), (0, gone));
    // Once per chunk: there is nothing more to take.
    let after = h.charged();
    h.step(1_000);
    assert_eq!(h.charged(), after);
}

/// What comes back belongs to the source that the chunks came from, so another one has to wait for them.
#[test]
fn no_other_source_comes_while_the_device_holds_chunks() {
    let (mut h, pairs, pool) = sender_and_other(8_305, |_| {});
    for (_, s) in pairs { h.server.abort(s).unwrap(); }
    h.step(1_000);
    drain_all_events(&mut h.server);
    for (_, s) in pairs { h.server.close(s).unwrap(); }
    h.step(1_000);
    assert!(held(&h) != 0 && h.server.endpoint.tx_store().arena().live() == 0);
    assert!(h.server.endpoint.enable_tx_chunk_source(source_of(&pool)).is_err());
    h.server_stats.hold_chunks.set(false);
    h.step(1_000);
    assert_eq!(held(&h), 0);
    h.server.endpoint.enable_tx_chunk_source(source_of(&pool)).unwrap();
}

/// The two networks have a device each. What one device gives back is no room for the other network.
#[test]
fn what_a_device_gives_back_belongs_to_its_own_network() {
    let [(mut a, of_a, _), (mut b, of_b, _)] = [8_303, 8_304].map(|port| sender_and_other(port, |_| {}));
    for (h, [(_, s), _]) in [(&mut a, of_a), (&mut b, of_b)] {
        h.server.abort(s).unwrap();
        h.step(1_000);
    }
    let (of_a, of_b) = (held(&a), held(&b));
    assert!(of_a != 0 && of_b != 0);
    a.server_stats.hold_chunks.set(false);
    for h in [&mut a, &mut b] { h.step(1_000); }
    assert_eq!((held(&a), held(&b)), (0, of_b));
    b.server_stats.hold_chunks.set(false);
}

/// A program that writes at the start and then only when it hears `Writable`.
struct Writer { c: ConnId, s: ConnId, data: Vec<u8>, sent: usize, got: Vec<u8>, may: bool, waits: usize }

impl Writer {
    fn new((c, s): (ConnId, ConnId), bytes: usize) -> Self {
        Self { c, s, data: make_pattern(bytes, 5, 9), sent: 0, got: Vec::new(), may: true, waits: 0 }
    }

    fn write(&mut self, server: &mut Network<TestIo>) {
        while self.may && self.sent < self.data.len() {
            match server.try_write(self.s, &self.data[self.sent..], WriteOptions::default()) {
                Ok(write) => self.sent += write.accepted,
                Err(e) => {
                    assert!(e.is_would_block(), "{e:?}");
                    (self.may, self.waits) = (false, self.waits + 1);
                }
            }
        }
    }
}

/// The programs hear what is new. Returns the connections that have ended, which a program has to close.
fn hear(h: &mut FastPathHarness, writers: &mut [Writer]) -> Vec<ConnId> {
    let mut ended = Vec::new();
    for event in drain_all_events(&mut h.server) {
        match event {
            Event::Writable(id) => for w in writers.iter_mut().filter(|w| w.s == id) { w.may = true; },
            Event::Closed { connection, .. } => ended.push(connection),
            _ => {}
        }
    }
    ended
}

/// One step of the programs and of both ends.
fn turn(h: &mut FastPathHarness, writers: &mut [Writer]) {
    for w in &mut *writers { w.write(&mut h.server); }
    h.step(1_000);
    assert!(h.charged() <= LIMIT);
    for w in &mut *writers { w.got.extend(read_all_len(&mut h.client, w.c)); }
    // Who waits is woken by a timer or by the peer: a program may sleep until then.
    let deadline = h.server.next_deadline();
    assert!(hear(h, writers).is_empty());
    assert!(deadline.is_some() || writers.iter().all(|w| w.may || w.sent == w.data.len()));
}

/// The limit is full of chunks that the peer has acknowledged and the device still has. It gives one back only when it
/// gets something new to send, or never, and everybody already waits for room. What makes it let go is the reserve: a
/// connection without data on their way can send a first segment, and a new one is let in, although the limit is full.
#[test]
fn nobody_stands_still_if_only_a_later_burst_brings_the_chunks_back() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Who { SenderAndOther, TwoOthersAfterReset, NewOneAfterReset }
    let mut port = 8_310;
    for who in [Who::SenderAndOther, Who::TwoOthersAfterReset, Who::NewOneAfterReset] {
        for every in [1, 32, usize::MAX] {
            let what = format!("{who:?}, {every}");
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(port)
                .server_tso(Some(default_bulk_tso_caps(true)))
                .server_chunks(CHUNK, 4_096)
                .build_with(
                    |cfg| (cfg.tcp.connection.adaptive_ack, cfg.tcp.connection.delayed_ack_us) = (false, 0),
                    |cfg| {
                        (cfg.tcp.connection.send_capacity, cfg.tcp.connection.send_capacity_max) = (262_144, 0);
                        (cfg.tcp.max_buffer_bytes, cfg.tcp.buffer_pressure_bytes) = (LIMIT, Some(LIMIT));
                    },
                );
            port += 1;
            let mut pairs = h.connect_n(if who == Who::NewOneAfterReset { 1 } else { 3 }, true);
            // The device lets go of nothing until the limit is full of what the first one has sent.
            h.server_stats.hold_chunks.set(true);
            h.server_stats.later_burst.set(usize::MAX);
            let mut writers = vec![Writer::new(pairs.remove(0), 2 * LIMIT)];
            let end = us_to_ticks(&h.server, 5_000_000);
            while h.server.endpoint.buffer_room() >= 2 * CHUNK || held(&h) == 0 {
                turn(&mut h, &mut writers);
                assert!(h.now < end, "{what}: {} held", held(&h));
            }
            writers.extend(pairs.drain(..).map(|pair| Writer::new(pair, 65_536)));
            // The little that is left is taken otherwise. Everybody tries to write once more, and is refused.
            let idle = |h: &mut FastPathHarness, writers: &mut [Writer]| {
                while writers.iter().any(|w| h.server.transport_info(w.s).unwrap().send_used != 0) {
                    h.step(1_000);
                    for w in &mut *writers { w.got.extend(read_all_len(&mut h.client, w.c)); }
                    assert!(h.now < end, "{what}");
                }
            };
            idle(&mut h, &mut writers);
            let room = h.server.endpoint.buffer_room();
            assert!(room < 3 * CHUNK, "{what}: {room} left");
            h.server.endpoint.set_embedding_charge(h.server.icmp_charge + room);
            for w in &mut writers {
                w.may = true;
                w.write(&mut h.server);
            }
            // Until the peer has acknowledged everything the programs do nothing.
            idle(&mut h, &mut writers);
            assert!(h.server.endpoint.buffer_room() < CHUNK && held(&h) > LIMIT / 4 * 3, "{what}: {} held", held(&h));
            assert!(writers.iter().all(|w| !w.may && w.sent < w.data.len()), "{what}");
            // The peer resets the sender, so the server has nothing to send for that. The program closes it.
            let before = held(&h);
            if who != Who::SenderAndOther {
                let Writer { c, s, .. } = writers.remove(0);
                h.client.abort(c).unwrap();
                h.step(1_000);
                assert_eq!(hear(&mut h, &mut writers), [s], "{what}");
                h.server.close(s).unwrap();
                assert_eq!(held(&h), before, "{what}");
            }
            h.server_stats.later_burst.set(every);
            h.server.io.marked = (0, 0);
            if who == Who::NewOneAfterReset { writers.push(Writer::new(h.connect_n(1, false)[0], 65_536)); }
            let (begin, waits) = (h.now, writers.iter().map(|w| w.waits).sum::<usize>());
            while writers.iter().any(|w| w.got.len() < w.data.len()) {
                turn(&mut h, &mut writers);
                let state = || writers.iter().map(|w| (w.sent, w.got.len(), w.may)).collect::<Vec<_>>();
                assert!(h.now < begin + end, "{what}: {:?}", state());
            }
            assert!(writers.iter().all(|w| w.got == w.data), "{what}");
            let waits = writers.iter().map(|w| w.waits).sum::<usize>() - waits;
            println!("{what}: {} ms, {waits} waits, {before} held before, {} after", (h.now - begin) / us_to_ticks(&h.server, 1_000), held(&h));
            assert!(every == usize::MAX || held(&h) < before, "{what}: {} held", held(&h));
            h.server_stats.hold_chunks.set(false);
            h.server_stats.later_burst.set(0);
        }
    }
}
