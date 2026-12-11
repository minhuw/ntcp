use super::*;
use crate::connection::test_support::commit_reserved;

fn active_with_payload(tfo: bool, granularity: TimestampGranularity, offset: u32) -> Connection {
    let cfg = ConnectionConfig { timestamps: true, timestamp_granularity: granularity, sack: true, ..config(8192, 1000) };
    let mut a = Connection::active(tuple(), cfg, u32::MAX - 20, 0).unwrap();
    a.set_timestamp_offset(offset);
    if tfo {
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1000));
        assert_eq!(a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), b"request").unwrap(), 7);
    } else {
        assert_eq!(a.write(b"request").unwrap(), 7);
    }
    a
}

#[test]
fn syn_echo_validation_wrap_bounds_and_reservation_boundaries() {
    for (tfo, gran, offset) in [
        (false, TimestampGranularity::Milliseconds, 73),
        (true, TimestampGranularity::Milliseconds, u32::MAX - 3),
        (false, TimestampGranularity::Microseconds, u32::MAX - 3),
        (true, TimestampGranularity::Microseconds, 73),
    ] {
        for before_first in [false, true] {
            let mut a = active_with_payload(tfo, gran, offset);
            let value = wire::parse(ip(tuple()), &packet(&mut a, 2000)).unwrap().options.timestamps.unwrap().0;
            let (ack, dl, sample, send_len) = (a.snd_nxt, a.rto_deadline, a.sample, a.send.len());
            let bad = if before_first { value.wrapping_sub(1) } else { value.wrapping_add(1) };
            assert_ne!(bad, 0);
            timestamp_input(&mut a, 20_000, Seq(900), ack, SYN | ACK | FIN, Some((600, bad)), b"forged");
            assert!(a.state() == State::SynSent && a.irs.is_none() && !a.timestamps && a.snd_una == a.iss
                && a.send.len() == send_len && a.receive.readable() == 0 && !a.receive.eof()
                && a.rto_deadline == dl && a.sample == sample && !a.handshake_complete()
                && !a.events_pending() && a.fast_open_learned.is_none());
            let rst_raw = packet(&mut a, 20_000);
            let rst = wire::parse(ip(tuple()), &rst_raw).unwrap();
            assert!(rst.header.flags == RST && rst.header.sequence == ack.0 && rst.options.timestamps.is_none());
            assert!(a.rto_deadline == dl && a.syn_timestamp_range == Some((value, value)) && a.transmit(20_000, &mut [0; 1500]) == Ok(None));
            timestamp_input(&mut a, 21_000, Seq(900), ack, SYN | ACK, Some((601, value)), b"ok");
            assert_eq!((a.state(), a.handshake_complete(), a.receive.readable(), a.receive.next(), a.acknowledged),
                (State::Established, true, 2, Seq(903), if tfo { 7 } else { 0 }));
        }
    }

    // Original and retransmitted bounds are inclusive through timestamp wrap.
    for (tfo, gran, use_retry) in [
        (false, TimestampGranularity::Milliseconds, false),
        (true, TimestampGranularity::Milliseconds, true),
        (false, TimestampGranularity::Microseconds, true),
        (true, TimestampGranularity::Microseconds, false),
    ] {
        let offset = if matches!(gran, TimestampGranularity::Milliseconds) { u32::MAX - 100 } else { u32::MAX - 20_000 };
        let mut a = active_with_payload(tfo, gran, offset);
        let first = wire::parse(ip(tuple()), &packet(&mut a, 10_000)).unwrap().options.timestamps.unwrap().0;
        let retry_at = a.rto_deadline.unwrap();
        a.timeout(retry_at).unwrap();
        let last = wire::parse(ip(tuple()), &packet(&mut a, retry_at)).unwrap().options.timestamps.unwrap().0;
        assert!(last < first && a.syn_timestamp_range == Some((first, last)));
        let nxt = a.snd_nxt;
        timestamp_input(&mut a, retry_at + 1000, Seq(900), nxt, SYN | ACK, Some((77, if use_retry { last } else { first })), b"reply");
        assert_eq!((a.state(), a.receive.readable()), (State::Established, 5));
    }

    // Selected output is not departure; uses encoded timestamp; rejected retry cannot extend range.
    for tfo in [false, true] {
        let mut a = active_with_payload(tfo, TimestampGranularity::Milliseconds, 123);
        assert!(a.transmit(1000, &mut [0; 19]) == Err(Error::OutputTooSmall) && a.syn_timestamp_range.is_none());
        let mut buf = [0; 1500];
        let n = a.transmit_selected(2000, &mut buf, true).unwrap().unwrap();
        let value = wire::parse(ip(tuple()), &buf[..n]).unwrap().options.timestamps.unwrap().0;
        assert!(a.syn_timestamp_range.is_none());
        commit_reserved(&mut a, 50_000);
        assert!(a.syn_timestamp_range == Some((value, value)) && value != a.timestamp_value(50_000));
        let nxt = a.snd_nxt;
        timestamp_input(&mut a, 51_000, Seq(900), nxt, SYN | ACK, Some((55, value)), b"ok");
        assert_eq!(a.state(), State::Established);
    }

    let mut a = active_with_payload(false, TimestampGranularity::Milliseconds, 123);
    packet(&mut a, 1000);
    let range = a.syn_timestamp_range;
    let retry_at = a.rto_deadline.unwrap();
    a.timeout(retry_at).unwrap();
    a.transmit_selected(retry_at, &mut [0; 1500], true).unwrap().unwrap();
    let unsub = a.last_departure.unwrap().syn_timestamp.unwrap();
    a.reject_reserved_output();
    assert_eq!(a.syn_timestamp_range, range);
    let nxt = a.snd_nxt;
    timestamp_input(&mut a, retry_at + 1000, Seq(900), nxt, SYN | ACK, Some((55, unsub)), b"bad");
    assert!(a.state() == State::SynSent && a.receive.readable() == 0);
}

#[test]
fn syn_echo_compatibility_resets_and_simultaneous_open() {
    for offered in [false, true] {
        for echo in [None, Some(0), Some(900_000)] {
            if offered && echo == Some(900_000) { continue; }
            let mut a = Connection::active(tuple(), ConnectionConfig { timestamps: offered, ..config(128, 64) }, 100, 0).unwrap();
            packet(&mut a, 1000);
            timestamp_input(&mut a, 2000, Seq(900), Seq(101), SYN | ACK, echo.map(|e| (77, e)), b"ok");
            assert_eq!((a.state(), a.timestamps, a.receive.readable()), (State::Established, offered && echo.is_some(), 2));
        }
    }

    for flags in [RST | ACK, SYN] {
        let mut a = active_with_payload(false, TimestampGranularity::Milliseconds, 123);
        packet(&mut a, 1000);
        let nxt = a.snd_nxt;
        timestamp_input(&mut a, 2000, Seq(900), nxt, flags, Some((77, 900_000)), b"");
        if flags & RST != 0 {
            assert_eq!((a.state(), a.close_reason()), (State::Closed, Some(CloseReason::Reset)));
        } else {
            assert_eq!((a.state(), a.irs), (State::SynReceived, Some(Seq(900))));
        }
    }
}
