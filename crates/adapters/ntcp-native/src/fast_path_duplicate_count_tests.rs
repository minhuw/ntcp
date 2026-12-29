//! Duplicate ACKs without SACK on the fast path: each takes the connection off it, to be counted in the
//! stack, and the connection returns at once if nothing is unsent. Their count goes along, there and back.
use super::*;
use crate::test_support::{BUDGET, FastPathHarness, Queue, Stepped, make_pattern, parse_eth_ipv4_tcp, read_all_len};

/// A pair on the fast path that acknowledges each segment at once. The client offers SACK if told so,
/// the server never agrees.
fn pair(offered: bool, port: u16) -> FastPathHarness {
    let immediate = |cfg: &mut NetworkConfig, sack: bool| {
        let tcp = &mut cfg.tcp.connection;
        (tcp.adaptive_ack, tcp.delayed_ack_us, tcp.send_capacity) = (false, 0, 262_144);
        (tcp.sack, tcp.rack, tcp.tlp) = (sack, sack, sack);
    };
    let mut h = FastPathHarness::builder()
        .connect(false)
        .port(port)
        .build_with(|cfg| immediate(cfg, offered), |cfg| immediate(cfg, false));
    (h.c, h.s) = h.connect_n(1, true)[0];
    assert!(on_fast_path(&h.client, h.c) && on_fast_path(&h.server, h.s));
    h
}

fn on_fast_path<P: PacketIo>(net: &Network<P>, id: ConnId) -> bool {
    let core = net.connections[id.slot()].value.as_ref().unwrap().core;
    net.endpoint.fast_path_slot_hot(core.index() as u32).is_some_and(|hot| hot.fast_ok())
}

fn taken(queue: &Queue) -> Vec<Vec<u8>> { queue.borrow_mut().drain(..).collect() }

fn seq(frame: &[u8]) -> u32 { parse_eth_ipv4_tcp(frame).unwrap().0 }

fn seqs(frames: &[Vec<u8>]) -> Vec<u32> { frames.iter().map(|frame| seq(frame)).collect() }

/// What `net` sends in answer to `frame`, which `queue` brings it.
fn answers<P: PacketIo>(net: &mut Network<P>, queue: &Queue, out: &Queue, frame: &[u8], now: u64) -> Vec<Vec<u8>> {
    queue.borrow_mut().push_back(frame.to_vec());
    net.drive_step(now, BUDGET);
    taken(out)
}

/// What the client sends at once of `data`.
fn sends(h: &mut FastPathHarness, data: &[u8]) -> Vec<Vec<u8>> {
    h.client.write_whole(h.c, data, WriteOptions::default());
    let now = h.tick(100);
    h.client.push_step(h.c, now);
    taken(&h.to_server)
}

/// The server gets `segment` and the client its ACK. What the client sends then.
#[track_caller]
fn after_ack(h: &mut FastPathHarness, segment: &[u8]) -> Vec<Vec<u8>> {
    let now = h.tick(10);
    let ack = answers(&mut h.server, &h.to_server, &h.to_client, segment, now);
    assert_eq!(ack.len(), 1);
    answers(&mut h.client, &h.to_client, &h.to_server, &ack[0], now)
}

/// The client's first segment is lost, and between the duplicates for the next ones the server writes.
/// With something unsent the first two let a new segment out each and the client stays off the fast path,
/// without it the client goes back at once.
#[test]
fn data_between_duplicates_keeps_their_count_on_and_off_the_fast_path() {
    for unsent in [false, true] {
        let mut h = pair(true, 7_610);
        let sent = sends(&mut h, &make_pattern(if unsent { 100_000 } else { 8_000 }, 7, 3));
        assert!(sent.len() >= 5 && on_fast_path(&h.client, h.c), "{}", sent.len());

        for count in 1..=3 {
            let resent = after_ack(&mut h, &sent[count]);
            if count == 3 {
                assert_eq!(seqs(&resent), [seq(&sent[0])], "{unsent}");
                break;
            }
            assert_eq!(resent.len(), usize::from(unsent));
            assert_eq!(on_fast_path(&h.client, h.c), !unsent);

            h.server.write_whole(h.s, b"reply", WriteOptions::default());
            let now = h.now;
            h.server.push_step(h.s, now);
            let reply = taken(&h.to_client);
            assert_eq!(reply.len(), 1);
            answers(&mut h.client, &h.to_client, &h.to_server, &reply[0], now);
            assert_eq!(read_all_len(&mut h.client, h.c), b"reply");
            assert_eq!(on_fast_path(&h.client, h.c), !unsent);
        }
        let loss = h.client.endpoint.loss_counters();
        assert_eq!((loss.reno_recoveries, loss.timeouts), (1, 0));
    }
}

/// Of the first flight only two segments arrive behind the lost one, too few for a recovery. Each of their
/// duplicates lets a new segment out, and those bring the third one, whether we offered SACK or not.
#[test]
fn two_duplicates_are_enough_while_data_is_unsent() {
    for offered in [true, false] {
        let mut h = pair(offered, 7_612);
        let sent = sends(&mut h, &make_pattern(100_000, 7, 3));
        let mut new = Vec::new();
        for segment in &sent[1..3] {
            let out = after_ack(&mut h, segment);
            assert_eq!(out.len(), 1, "{offered}");
            new.extend(out);
        }
        let end = |frame: &[u8]| seq(frame).wrapping_add(parse_eth_ipv4_tcp(frame).unwrap().2.len() as u32);
        assert_eq!(seqs(&new), [end(sent.last().unwrap()), end(&new[0])]);
        assert_eq!(seqs(&after_ack(&mut h, &new[0]))[0], seq(&sent[0]));
        let loss = h.client.endpoint.loss_counters();
        assert_eq!((loss.reno_recoveries, loss.timeouts), (1, 0));
    }
}

/// Two duplicates for a segment that was only late. What is sent next is counted anew, so its first
/// duplicate lets a new segment out (RFC 3042) and starts no recovery. Of the ACKs for segments that went
/// out `alone` the stack hears later: with the next flight, or when the connection leaves the fast path.
#[test]
fn an_ack_on_the_fast_path_ends_the_count() {
    for (alone, leaves) in [(0, false), (3, false), (3, true)] {
        let mut h = pair(false, 7_611);
        let data = make_pattern(100_000, 7, 3);
        let sent = sends(&mut h, &data[..4_000]);
        assert_eq!(sent.len(), 3);
        for late in [1, 2, 0] {
            assert!(after_ack(&mut h, &sent[late]).is_empty() && on_fast_path(&h.client, h.c));
        }
        for _ in 0..alone {
            let sent = sends(&mut h, b"alone");
            assert!(sent.len() == 1 && after_ack(&mut h, &sent[0]).is_empty() && on_fast_path(&h.client, h.c));
        }
        if leaves { h.client.set_nodelay(h.c, true).unwrap(); }
        // The server doesn't read, so its window stays what it is.
        let before = h.client.transport_info(h.c).unwrap();
        assert_eq!(before.unacked, 0);

        let sent = sends(&mut h, &data[4_000..]);
        let last = sent.last().unwrap();
        let next = seq(last).wrapping_add(parse_eth_ipv4_tcp(last).unwrap().2.len() as u32);
        assert_eq!(seqs(&after_ack(&mut h, &sent[1])), [next], "{alone} {leaves}");
        assert_eq!(h.client.transport_info(h.c).unwrap().cwnd, before.cwnd);
        assert_eq!(h.client.endpoint.loss_counters().reno_recoveries, 0);
    }
}

/// Each of the two duplicates for a late segment grants a new one, too, and nothing is unsent. The ACK on the
/// fast path ends the grant: with cwnd full nothing more leaves, not even once the stack has the connection.
#[test]
fn an_ack_on_the_fast_path_ends_the_grant() {
    let mut h = pair(false, 7_614);
    let data = make_pattern(100_000, 7, 3);
    let sent = sends(&mut h, &data[..4_000]);
    for late in [1, 2, 0] {
        assert!(after_ack(&mut h, &sent[late]).is_empty() && on_fast_path(&h.client, h.c));
    }
    let sent = sends(&mut h, &data[4_000..]);
    let full = h.client.transport_info(h.c).unwrap();
    assert!(on_fast_path(&h.client, h.c) && sent.len() as u32 == full.cwnd / full.mss);
    h.client.set_nodelay(h.c, true).unwrap();
    let now = h.tick(10);
    h.client.drive_step(now, BUDGET);
    assert!(!on_fast_path(&h.client, h.c));
    assert_eq!(taken(&h.to_server).len(), 0);
}

/// `Network::stack_counters()` forwards `reno_failures` and `loss_failures`.
#[test]
fn stack_counters_forward_reno_failures_and_loss_failures() {
    let mut h = pair(false, 7_615);
    let sent = sends(&mut h, &make_pattern(4_000, 7, 3));
    assert_eq!(sent.len(), 3);
    // sent[0] is lost, the others draw two duplicate ACKs.
    for idx in [1, 2] {
        assert!(after_ack(&mut h, &sent[idx]).is_empty());
    }
    // The resend after the first timeout is lost too.
    for expected in [(1u64, 1u64, 0u64), (2, 1, 1)] {
        while h.client.stack_counters().timeouts < expected.0 {
            let dl = h.client.next_deadline().unwrap();
            h.now = dl.max(h.now + 1);
            h.client.drive_step(h.now, BUDGET);
            taken(&h.to_server);
        }
        let c = h.client.stack_counters();
        assert_eq!((c.timeouts, c.reno_failures, c.loss_failures), expected);
    }
}
