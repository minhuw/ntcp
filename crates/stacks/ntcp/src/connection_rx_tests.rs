use super::*;
use crate::test_support::{encode_seg, seg_hdr};
use crate::{RxTimestamp, TimestampClock};

fn stamps(value: u64) -> RxPacketTimestamps {
    RxPacketTimestamps {
        software: Some(RxTimestamp { value, clock: TimestampClock::RealtimeNanoseconds }),
        hardware: Some(RxTimestamp { value: value + 100, clock: TimestampClock::DeviceTicks { identity: 3, units_per_second: None } }),
    }
}

#[allow(clippy::too_many_arguments)]
fn input_rx(to: &mut Connection, now: u64, seq: Seq, ack: Seq, flags: u8, ts: Option<u32>, payload: &[u8], stamps: RxPacketTimestamps) {
    let meta = ip(reverse(to.tuple()));
    let raw = encode_seg(
        meta,
        seg_hdr(to.tuple.remote.port(), to.tuple.local.port(), seq.0, ack.0, flags, 64),
        wire::Options { timestamps: ts.map(|v| (v, 0)), ..Default::default() },
        payload,
    );
    let seg = wire::parse(meta, &raw).unwrap();
    let storage = to.rx_timestamps.storage_bytes();
    to.input_with_timestamps(now, 0, &seg, stamps).unwrap();
    assert_eq!(to.rx_timestamps.storage_bytes(), storage);
}

#[test]
fn rx_timestamp_overlap_peek_capacity_loss_and_pending_fin() {
    for iss in [100, u32::MAX - 3] {
        let (_, mut b) = pair(config(16, 8), iss);
        b.rx_timestamps.resize(8, usize::MAX).unwrap();
        b.has_rx_timestamps = true;
        let (base, ack) = (b.receive.next(), b.snd_nxt);
        input_rx(&mut b, 40, base.wrapping_add(4), ack, ACK, None, b"EFGH", stamps(2));
        assert_eq!(b.peek_rx_timestamps(1), Err(Error::InvalidArgument));
        input_rx(&mut b, 41, base.wrapping_add(2), ack, ACK, None, b"cdzz", stamps(3));
        input_rx(&mut b, 42, base, ack, ACK, None, b"ab??????ij", stamps(1));
        let status = b.rx_timestamps.status();
        input_rx(&mut b, 43, base, ack, ACK, None, b"XXXXXXXXXX", stamps(9));
        assert_eq!(b.rx_timestamps.status(), status);
        for (i, &exp) in [1, 1, 3, 3, 2, 2, 2, 2, 1, 1].iter().enumerate() {
            let info = b.peek_rx_timestamps(i + 1).unwrap().unwrap();
            assert_eq!((info.start, info.end, info.timestamps), (0, (i + 1) as u64, stamps(exp)));
        }
        assert!(b.transmit(43, &mut []) == Err(Error::OutputTooSmall) && b.peek(&mut []) == Err(Error::InvalidArgument) && b.rx_timestamps.status() == status);
        let mut out = [0; 10];
        for _ in 0..2 {
            assert_eq!((b.peek(&mut out), &out, b.peek_rx_timestamps(10).unwrap().unwrap().timestamps), (Ok(10), b"abcdEFGHij", stamps(1)));
        }
        assert_eq!(b.read(&mut out[..3]), Ok(3));
        let info = b.peek_rx_timestamps(5).unwrap().unwrap();
        assert_eq!((info.start, info.end, info.timestamps), (3, 8, stamps(2)));
        b.set_buffer_capacities(16, 32, usize::MAX).unwrap();
        b.set_buffer_capacities(16, 4, usize::MAX).unwrap();
        assert_eq!((b.peek_rx_timestamps(5).unwrap(), b.read(&mut out), &out[..7], b.rx_timestamps.status().retained_ranges), (Some(info), Ok(7), &b"dEFGHij"[..], 0));
        input_rx(&mut b, 44, base.wrapping_add(10), ack, ACK, None, b"kl", RxPacketTimestamps::default());
        input_rx(&mut b, 45, base.wrapping_add(10), ack, ACK, None, b"ZZ", stamps(8));
        assert_eq!((b.peek_rx_timestamps(2).unwrap().unwrap().timestamps, b.read(&mut out)), (RxPacketTimestamps::default(), Ok(2)));
        input_rx(&mut b, 46, base.wrapping_add(12), ack, ACK | FIN, None, b"", stamps(7));
        assert_eq!((b.read(&mut out), b.peek_rx_timestamps(0), b.peek_rx_timestamps(1), b.rx_timestamps.status().retained_ranges),
            (Ok(0), Ok(None), Err(Error::InvalidArgument), 0));
    }

    // Capacity overflow never repairs duplicates or blocks data; adjacent equal runs merge; disabled is not overflow.
    let (_, mut b) = pair(config(16, 8), u32::MAX - 3);
    b.rx_timestamps.resize(1, usize::MAX).unwrap();
    b.has_rx_timestamps = true;
    let (base, ack) = (b.receive.next(), b.snd_nxt);
    input_rx(&mut b, 40, base.wrapping_add(4), ack, ACK, None, b"ef", stamps(1));
    input_rx(&mut b, 41, base, ack, ACK, None, b"abcd", stamps(2));
    input_rx(&mut b, 42, base, ack, ACK, None, b"abcd", stamps(3));
    assert_eq!((b.rx_timestamps.status().lost_bytes, b.peek_rx_timestamps(4).unwrap().unwrap().timestamps, b.peek_rx_timestamps(6).unwrap().unwrap().timestamps),
        (4, RxPacketTimestamps::default(), stamps(1)));
    let mut out = [0; 8];
    assert_eq!((b.read(&mut out), &out[..6]), (Ok(6), &b"abcdef"[..]));
    input_rx(&mut b, 43, base.wrapping_add(6), ack, ACK, None, b"gh", stamps(2));
    input_rx(&mut b, 44, base.wrapping_add(8), ack, ACK, None, b"ij", stamps(2));
    assert_eq!((b.rx_timestamps.status().retained_ranges, b.rx_timestamps.status().lost_bytes, b.peek_rx_timestamps(4).unwrap().unwrap().timestamps), (1, 4, stamps(2)));
    assert_eq!(b.read(&mut out), Ok(4));
    b.rx_timestamps.resize(0, 0).unwrap();
    b.has_rx_timestamps = false;
    input_rx(&mut b, 45, base.wrapping_add(10), ack, ACK, None, b"kl", stamps(2));
    assert_eq!((b.rx_timestamps.status().lost_bytes, b.peek_rx_timestamps(2).unwrap().unwrap().timestamps), (4, RxPacketTimestamps::default()));

    // Pending FIN clips metadata to accepted payload.
    let (_, mut b) = pair(config(16, 8), u32::MAX - 3);
    b.rx_timestamps.resize(1, usize::MAX).unwrap();
    b.has_rx_timestamps = true;
    let (base, ack) = (b.receive.next(), b.snd_nxt);
    input_rx(&mut b, 40, base.wrapping_add(4), ack, ACK | FIN, None, b"", stamps(1));
    assert_eq!(b.rx_timestamps.status().retained_ranges, 0);
    input_rx(&mut b, 41, base, ack, ACK, None, b"abcdefgh", stamps(2));
    assert_eq!((b.readable_bytes(), b.peek_rx_timestamps(4).unwrap().unwrap().timestamps, b.peek_rx_timestamps(5)), (4, stamps(2), Err(Error::InvalidArgument)));
    let st = b.rx_timestamps.status();
    input_rx(&mut b, 42, base.wrapping_add(5), ack, ACK, None, b"ignored", stamps(3));
    assert_eq!((b.rx_timestamps.status(), b.read(&mut out)), (st, Ok(4)));
    assert_eq!(&out[..4], b"abcd");
    assert_eq!((b.read(&mut out), b.rx_timestamps.status().retained_ranges), (Ok(0), 0));
}

#[test]
fn rx_timestamp_paws_terminal_drain_syn_payload_and_bitmap_coalescing() {
    let (_, mut b) = pair(ConnectionConfig { timestamps: true, ..config(64, 32) }, 100);
    b.rx_timestamps.resize(2, usize::MAX).unwrap();
    b.has_rx_timestamps = true;
    let (base, ack) = (b.receive.next(), b.snd_nxt);
    (b.ts_recent, b.ts_recent_at) = (100, 30);
    input_rx(&mut b, 40, base, ack, ACK, Some(99), b"bad", stamps(9));
    input_rx(&mut b, 41, base, ack.wrapping_add(1), ACK, Some(101), b"bad", stamps(9));
    input_rx(&mut b, 42, base.wrapping_add(1000), ack, ACK, Some(101), b"bad", stamps(9));
    assert_eq!((b.rx_timestamps.status().retained_ranges, b.rx_timestamps.status().lost_bytes, b.readable_bytes()), (0, 0, 0));
    input_rx(&mut b, 43, base, ack, ACK, Some(101), b"abc", stamps(1));
    let info = b.peek_rx_timestamps(3).unwrap().unwrap();
    b.abort();
    let mut out = [0; 3];
    assert_eq!((b.peek(&mut out), b.peek_terminal(&mut out), b.peek_rx_timestamps(3).unwrap(), b.read_terminal(&mut out), b.rx_timestamps.status().retained_ranges),
        (Err(Error::InvalidState), Ok(3), Some(info), Ok(3), 0));

    // SYN payload and fragmented bitmap runs coalesce without allocation.
    let mut a = Connection::active(tuple(), config(16, 8), 100, 0).unwrap();
    a.rx_timestamps.resize(2, usize::MAX).unwrap();
    a.has_rx_timestamps = true;
    packet(&mut a, 0);
    input_rx(&mut a, 10, Seq(u32::MAX - 1), Seq(101), SYN | ACK, None, b"ab", stamps(1));
    assert!(a.state() == State::Established && a.peek_rx_timestamps(2).unwrap().unwrap().timestamps == stamps(1));
    let (base, ack) = (a.receive.next(), a.snd_nxt);
    input_rx(&mut a, 11, base.wrapping_add(2), ack, ACK, None, b"ef", stamps(1));
    assert_eq!(a.rx_timestamps.status().retained_ranges, 2);
    input_rx(&mut a, 12, base, ack, ACK, None, b"cd", stamps(1));
    assert_eq!(a.rx_timestamps.status().retained_ranges, 1);
    let mut buf = [0; 8];
    assert_eq!((a.read(&mut buf), &buf[..6]), (Ok(6), &b"abcdef"[..]));
    a.rx_timestamps.resize(8, usize::MAX).unwrap();
    let base = a.receive.next();
    for off in [1, 3, 5, 7] { input_rx(&mut a, 20 + off as u64, base.wrapping_add(off), ack, ACK, None, b"X", stamps(2)); }
    input_rx(&mut a, 30, base, ack, ACK, None, b"01234567", stamps(3));
    assert_eq!((a.rx_timestamps.status().retained_ranges, a.rx_timestamps.status().lost_bytes), (8, 0));
    for c in 1..=8 { assert_eq!(a.peek_rx_timestamps(c).unwrap().unwrap().timestamps, stamps(if c % 2 == 0 { 2 } else { 3 })); }
    assert_eq!((a.read(&mut buf), &buf, a.rx_timestamps.status().retained_ranges), (Ok(8), b"0X2X4X6X", 0));
}

#[test]
fn send_progress_syn_payload_ack_flush_fin_wrap_is_read_only() {
    for iss in [100, u32::MAX - 2] {
        let mut a = Connection::active(tuple(), config(16, 8), iss, 0).unwrap();
        assert_eq!(a.send_progress(), SendProgress { acknowledged: 0, queued_end: 0, unacknowledged_sequence: iss, next_write_sequence: iss.wrapping_add(1) });
        a.write(b"abcd").unwrap();
        assert_eq!((a.send_progress().queued_end, a.send_progress().unacknowledged_sequence, a.send_progress().next_write_sequence), (4, iss, iss.wrapping_add(5)));
        let syn_raw = packet(&mut a, 0);
        let syn = wire::parse(ip(tuple()), &syn_raw).unwrap();
        let mut b = Connection::passive(reverse(tuple()), config(16, 8), 900, 10, &syn).unwrap();
        deliver(&mut b, &mut a, 20);
        assert_eq!((a.send_progress().acknowledged, a.send_progress().unacknowledged_sequence), (0, iss.wrapping_add(1)));
        deliver(&mut a, &mut b, 30);
        b.immediate_ack();
        deliver(&mut b, &mut a, 40);
        assert_eq!((a.send_progress().acknowledged, a.send_progress().queued_end), (4, 4));
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        inject(&mut a, 41, next, ack, ACK, 0, &[]);
        a.write(b"efgh").unwrap();
        assert_eq!((a.send_progress().queued_end, a.flush(), a.send_progress().queued_end), (8, Ok(4), 4));
        inject(&mut a, 42, next, ack, ACK, 16, &[]);
        a.shutdown().unwrap();
        let before = a.send_progress();
        deliver(&mut a, &mut b, 50);
        deliver(&mut b, &mut a, 60);
        let after = a.send_progress();
        assert_eq!((after.acknowledged, after.queued_end, after.next_write_sequence, after.unacknowledged_sequence, a.send_progress()),
            (4, 4, before.next_write_sequence, iss.wrapping_add(6), after));
    }
}
