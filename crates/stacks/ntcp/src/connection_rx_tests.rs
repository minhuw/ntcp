use super::*;
use crate::test_support::{encode_seg, seg_hdr};
use crate::{RxTimestamp, TimestampClock};

fn st(v: u64) -> RxPacketTimestamps {
    RxPacketTimestamps { software: Some(RxTimestamp { value: v, clock: TimestampClock::RealtimeNanoseconds }), hardware: Some(RxTimestamp { value: v + 100, clock: TimestampClock::DeviceTicks { identity: 3, units_per_second: None } }) }
}
fn rx_in(to: &mut Connection, now: u64, seq: Seq, ack: Seq, flags: u8, ts: Option<u32>, data: &[u8], stamps: RxPacketTimestamps) {
    let meta = ip(reverse(to.tuple()));
    let raw = encode_seg(meta, seg_hdr(to.tuple.remote.port(), to.tuple.local.port(), seq.0, ack.0, flags, 64), wire::Options { timestamps: ts.map(|v| (v, 0)), ..Default::default() }, data);
    let (seg, storage) = (wire::parse(meta, &raw).unwrap(), to.rx_timestamps.storage_bytes());
    to.input_with_timestamps(now, 0, &seg, stamps).unwrap(); assert_eq!(to.rx_timestamps.storage_bytes(), storage);
}
fn rx_b(cfg: ConnectionConfig, iss: u32, cap: usize) -> Connection { let (_, mut b) = pair(cfg, iss); b.rx_timestamps.resize(cap, usize::MAX).unwrap(); b.has_rx_timestamps = true; b }
fn pk(c: &Connection, n: usize) -> RxPacketTimestamps { c.peek_rx_timestamps(n).unwrap().unwrap().timestamps }

#[test]
fn retransmitted_ofo_tail_gets_fresh_rx_timestamps_after_prune() {
    let mut b = rx_b(config(16, 8), 100, 4);
    let (base, ack) = (b.receive.next(), b.snd_nxt);
    let tail = base.wrapping_add(4);
    // The two queued frames share one timestamp range. Only the second is pruned.
    rx_in(&mut b, 40, base.wrapping_add(2), ack, ACK, None, b"cd", st(1));
    rx_in(&mut b, 41, tail, ack, ACK, None, b"ef", st(1));
    assert!(b.prune_ofo(tail));
    rx_in(&mut b, 42, base, ack, ACK, None, b"ab", Default::default());
    assert_eq!(b.readable_bytes(), 4);
    rx_in(&mut b, 43, tail, ack, ACK, None, b"ef", st(2));

    let span = |start, end, v| RxReadTimestamps { start, end, timestamps: st(v) };
    let mut ranges = [span(0, 0, 0); 2];
    assert_eq!(b.peek_rx_ranges(6, &mut ranges), Some(2));
    ranges.sort_unstable_by_key(|r| r.start);
    assert_eq!(pk(&b, 4), st(1));
    assert_eq!((pk(&b, 6), ranges), (st(2), [span(2, 4, 1), span(4, 6, 2)]));
}

#[test]
fn rx_timestamps_and_send_progress() {
    for iss in [100, u32::MAX - 3] {
        let mut b = rx_b(config(16, 8), iss, 8); let (base, ack, mut out) = (b.receive.next(), b.snd_nxt, [0; 10]);
        rx_in(&mut b, 40, base.wrapping_add(4), ack, ACK, None, b"EFGH", st(2)); assert_eq!(b.peek_rx_timestamps(1), Err(Error::InvalidArgument));
        rx_in(&mut b, 41, base.wrapping_add(2), ack, ACK, None, b"cdzz", st(3)); rx_in(&mut b, 42, base, ack, ACK, None, b"ab??????ij", st(1));
        let status = b.rx_timestamps.status(); rx_in(&mut b, 43, base, ack, ACK, None, b"XXXXXXXXXX", st(9)); assert_eq!(b.rx_timestamps.status(), status);
        for (i, &e) in [1, 1, 3, 3, 2, 2, 2, 2, 1, 1].iter().enumerate() { let info = b.peek_rx_timestamps(i + 1).unwrap().unwrap(); assert_eq!((info.start, info.end, info.timestamps), (0, (i + 1) as u64, st(e))); }
        assert!(b.transmit(43, &mut []) == Err(Error::OutputTooSmall) && b.peek(&mut []) == Err(Error::InvalidArgument) && b.rx_timestamps.status() == status);
        for _ in 0..2 { assert_eq!((b.peek(&mut out), &out, pk(&b, 10)), (Ok(10), b"abcdEFGHij", st(1))); }
        assert_eq!(b.read(&mut out[..3]), Ok(3)); let info = b.peek_rx_timestamps(5).unwrap().unwrap(); assert_eq!((info.start, info.end, info.timestamps), (3, 8, st(2)));
        b.set_buffer_capacities(16, 32, usize::MAX).unwrap(); b.set_buffer_capacities(16, 4, usize::MAX).unwrap();
        assert_eq!((b.peek_rx_timestamps(5).unwrap(), b.read(&mut out), &out[..7], b.rx_timestamps.status().retained_ranges), (Some(info), Ok(7), &b"dEFGHij"[..], 0));
        rx_in(&mut b, 44, base.wrapping_add(10), ack, ACK, None, b"kl", Default::default()); rx_in(&mut b, 45, base.wrapping_add(10), ack, ACK, None, b"ZZ", st(8));
        assert_eq!((pk(&b, 2), b.read(&mut out)), (Default::default(), Ok(2)));
        rx_in(&mut b, 46, base.wrapping_add(12), ack, ACK | FIN, None, b"", st(7));
        assert_eq!((b.read(&mut out), b.peek_rx_timestamps(0), b.peek_rx_timestamps(1), b.rx_timestamps.status().retained_ranges), (Ok(0), Ok(None), Err(Error::InvalidArgument), 0));
    }
    let mut b = rx_b(config(16, 8), u32::MAX - 3, 1); let (base, ack, mut out) = (b.receive.next(), b.snd_nxt, [0; 8]);
    rx_in(&mut b, 40, base.wrapping_add(4), ack, ACK, None, b"ef", st(1)); rx_in(&mut b, 41, base, ack, ACK, None, b"abcd", st(2)); rx_in(&mut b, 42, base, ack, ACK, None, b"abcd", st(3));
    assert_eq!((b.rx_timestamps.status().lost_bytes, pk(&b, 4), pk(&b, 6), b.read(&mut out), &out[..6]), (4, Default::default(), st(1), Ok(6), &b"abcdef"[..]));
    rx_in(&mut b, 43, base.wrapping_add(6), ack, ACK, None, b"gh", st(2)); rx_in(&mut b, 44, base.wrapping_add(8), ack, ACK, None, b"ij", st(2));
    assert_eq!((b.rx_timestamps.status().retained_ranges, b.rx_timestamps.status().lost_bytes, pk(&b, 4), b.read(&mut out)), (1, 4, st(2), Ok(4)));
    b.rx_timestamps.resize(0, 0).unwrap(); b.has_rx_timestamps = false; rx_in(&mut b, 45, base.wrapping_add(10), ack, ACK, None, b"kl", st(2));
    assert_eq!((b.rx_timestamps.status().lost_bytes, pk(&b, 2)), (4, Default::default()));

    let mut b = rx_b(config(16, 8), u32::MAX - 3, 1); let (base, ack) = (b.receive.next(), b.snd_nxt);
    rx_in(&mut b, 40, base.wrapping_add(4), ack, ACK | FIN, None, b"", st(1)); assert_eq!(b.rx_timestamps.status().retained_ranges, 0);
    rx_in(&mut b, 41, base, ack, ACK, None, b"abcdefgh", st(2)); assert_eq!((b.readable_bytes(), pk(&b, 4), b.peek_rx_timestamps(5)), (4, st(2), Err(Error::InvalidArgument)));
    let prev = b.rx_timestamps.status(); rx_in(&mut b, 42, base.wrapping_add(5), ack, ACK, None, b"ignored", st(3));
    assert_eq!((b.rx_timestamps.status(), b.read(&mut out)), (prev, Ok(4)));
    assert!(&out[..4] == b"abcd" && b.read(&mut out) == Ok(0) && b.rx_timestamps.status().retained_ranges == 0);

    let mut b = rx_b(ConnectionConfig { timestamps: true, ..config(64, 32) }, 100, 2); let (base, ack) = (b.receive.next(), b.snd_nxt); (b.ts_recent, b.ts_recent_at) = (100, 30);
    for (t, s, ak, ts) in [(40, base, ack, 99), (41, base, ack.wrapping_add(1), 101), (42, base.wrapping_add(1000), ack, 101)] { rx_in(&mut b, t, s, ak, ACK, Some(ts), b"bad", st(9)); }
    assert_eq!((b.rx_timestamps.status().retained_ranges, b.rx_timestamps.status().lost_bytes, b.readable_bytes()), (0, 0, 0));
    rx_in(&mut b, 43, base, ack, ACK, Some(101), b"abc", st(1)); let info = b.peek_rx_timestamps(3).unwrap().unwrap(); b.abort(); let mut o3 = [0; 3];
    assert_eq!((b.peek(&mut o3), b.peek_terminal(&mut o3), b.peek_rx_timestamps(3).unwrap(), b.read_terminal(&mut o3), b.rx_timestamps.status().retained_ranges), (Err(Error::InvalidState), Ok(3), Some(info), Ok(3), 0));

    let mut a = Connection::active(tuple(), config(16, 8), 100, 0).unwrap(); a.rx_timestamps.resize(2, usize::MAX).unwrap(); a.has_rx_timestamps = true; packet(&mut a, 0);
    rx_in(&mut a, 10, Seq(u32::MAX - 1), Seq(101), SYN | ACK, None, b"ab", st(1)); assert!(a.state() == State::Established && pk(&a, 2) == st(1));
    let (base, ack) = (a.receive.next(), a.snd_nxt); rx_in(&mut a, 11, base.wrapping_add(2), ack, ACK, None, b"ef", st(1)); assert_eq!(a.rx_timestamps.status().retained_ranges, 2);
    rx_in(&mut a, 12, base, ack, ACK, None, b"cd", st(1)); assert_eq!((a.rx_timestamps.status().retained_ranges, a.read(&mut out), &out[..6]), (1, Ok(6), &b"abcdef"[..]));
    a.rx_timestamps.resize(8, usize::MAX).unwrap(); let base = a.receive.next();
    for off in [1, 3, 5, 7] { rx_in(&mut a, 20 + off as u64, base.wrapping_add(off), ack, ACK, None, b"X", st(2)); }
    rx_in(&mut a, 30, base, ack, ACK, None, b"01234567", st(3)); assert_eq!((a.rx_timestamps.status().retained_ranges, a.rx_timestamps.status().lost_bytes), (8, 0));
    for c in 1..=8 { assert_eq!(pk(&a, c), st(if c % 2 == 0 { 2 } else { 3 })); }
    assert_eq!((a.read(&mut out), &out, a.rx_timestamps.status().retained_ranges), (Ok(8), b"0X2X4X6X", 0));

    for iss in [100, u32::MAX - 2] {
        let mut a = Connection::active(tuple(), config(16, 8), iss, 0).unwrap();
        assert_eq!(a.send_progress(), SendProgress { acknowledged: 0, queued_end: 0, unacknowledged_sequence: iss, next_write_sequence: iss.wrapping_add(1) });
        a.write(b"abcd").unwrap(); assert_eq!((a.send_progress().queued_end, a.send_progress().unacknowledged_sequence, a.send_progress().next_write_sequence), (4, iss, iss.wrapping_add(5)));
        let syn = packet(&mut a, 0); let mut b = Connection::passive(reverse(tuple()), config(16, 8), 900, 10, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap();
        deliver(&mut b, &mut a, 20); assert_eq!((a.send_progress().acknowledged, a.send_progress().unacknowledged_sequence), (0, iss.wrapping_add(1)));
        deliver(&mut a, &mut b, 30); b.immediate_ack(); deliver(&mut b, &mut a, 40); assert_eq!((a.send_progress().acknowledged, a.send_progress().queued_end), (4, 4));
        let (next, ack) = (a.receive.next(), a.snd_nxt); inject(&mut a, 41, next, ack, ACK, 0, &[]); a.write(b"efgh").unwrap();
        assert_eq!((a.send_progress().queued_end, a.flush(), a.send_progress().queued_end), (8, Ok(4), 4));
        inject(&mut a, 42, next, ack, ACK, 16, &[]); a.shutdown().unwrap(); let before = a.send_progress(); deliver(&mut a, &mut b, 50); deliver(&mut b, &mut a, 60);
        let after = a.send_progress(); assert_eq!((after.acknowledged, after.queued_end, after.next_write_sequence, after.unacknowledged_sequence, a.send_progress()), (4, 4, before.next_write_sequence, iss.wrapping_add(6), after));
    }
}
