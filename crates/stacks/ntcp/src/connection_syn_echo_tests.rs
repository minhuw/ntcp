use super::*;
use crate::connection::test_support::commit_reserved;

fn active_payload(tfo: bool, gran: TimestampGranularity, offset: u32) -> Connection {
    let mut a = Connection::active(tuple(), ConnectionConfig { timestamps: true, timestamp_granularity: gran, sack: true, ..config(8192, 1000) }, u32::MAX - 20, 0).unwrap();
    a.set_timestamp_offset(offset);
    if tfo {
        let mut c = crate::fast_open::FastOpen::new().unwrap();
        c.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1000));
        assert_eq!(a.prepare_fast_open(c.get(0, 100, tuple().local.ip(), tuple().remote.ip()), b"request").unwrap(), 7);
    } else { assert_eq!(a.write(b"request").unwrap(), 7); }
    a
}
fn ts_val(raw: &[u8]) -> u32 { wire::parse(ip(tuple()), raw).unwrap().options.timestamps.unwrap().0 }
fn syn_in(a: &mut Connection, now: Instant, ack: Seq, flags: u8, ts: Option<(u32, u32)>, d: &[u8]) { timestamp_input(a, now, Seq(900), ack, flags, ts, d); }

//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
//# While still under discussion, to enable research into this area it is
//# now RECOMMENDED that when generating an <RST>, if the segment causing
//# the <RST> to be generated contains a Timestamps option, the <RST>
//# should also contain a Timestamps option.

//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
//# In the <RST> segment,
//# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
//# SEG.TSval SHOULD be set to zero.
#[test]
fn syn_echo_validation_wrap_reservation_and_compatibility() {
    use TimestampGranularity::{Microseconds as Us, Milliseconds as Ms};
    for (tfo, gran, off) in [(false, Ms, 73), (true, Ms, u32::MAX - 3), (false, Us, u32::MAX - 3), (true, Us, 73)] {
        for before in [false, true] {
            let mut a = active_payload(tfo, gran, off); let val = ts_val(&packet(&mut a, 2000));
            let (ack, dl, sample, slen, bad) = (a.snd_nxt, a.rto_deadline, a.sample, a.send.len(), if before { val.wrapping_sub(1) } else { val.wrapping_add(1) });
            assert_ne!(bad, 0); syn_in(&mut a, 20_000, ack, SYN | ACK | FIN, Some((600, bad)), b"forged");
            assert!(a.state() == State::SynSent && a.irs.is_none() && !a.timestamps && a.snd_una == a.iss && a.send.len() == slen && a.receive.readable() == 0
                && !a.receive.eof() && a.rto_deadline == dl && a.sample == sample && !a.handshake_complete() && !a.events_pending() && a.fast_open_learned.is_none());
            let raw = packet(&mut a, 20_000); let rst = wire::parse(ip(tuple()), &raw).unwrap();
            assert!(rst.header.flags == RST && rst.header.sequence == ack.0 && rst.raw_options.is_empty() && a.rto_deadline == dl && a.syn_timestamp_range == Some((val, val)) && a.transmit(20_000, &mut [0; 1500]) == Ok(None));
            syn_in(&mut a, 21_000, ack, SYN | ACK, Some((601, val)), b"ok");
            assert_eq!((a.state(), a.handshake_complete(), a.receive.readable(), a.receive.next(), a.acknowledged), (State::Established, true, 2, Seq(903), if tfo { 7 } else { 0 }));
        }
    }
    for (tfo, gran, use_retry) in [(false, Ms, false), (true, Ms, true), (false, Us, true), (true, Us, false)] {
        let mut a = active_payload(tfo, gran, if matches!(gran, Ms) { u32::MAX - 100 } else { u32::MAX - 20_000 });
        let (first, retry_at) = (ts_val(&packet(&mut a, 10_000)), a.rto_deadline.unwrap()); a.timeout(retry_at).unwrap();
        let (last, nxt) = (ts_val(&packet(&mut a, retry_at)), a.snd_nxt); assert!(last < first && a.syn_timestamp_range == Some((first, last)));
        syn_in(&mut a, retry_at + 1000, nxt, SYN | ACK, Some((77, if use_retry { last } else { first })), b"reply");
        assert_eq!((a.state(), a.receive.readable()), (State::Established, 5));
    }
    for tfo in [false, true] {
        let (mut a, mut buf) = (active_payload(tfo, Ms, 123), [0; 1500]);
        assert!(a.transmit(1000, &mut [0; 19]) == Err(Error::OutputTooSmall) && a.syn_timestamp_range.is_none());
        let n = a.transmit_selected(2000, &mut buf, true).unwrap().unwrap(); let val = ts_val(&buf[..n]); assert!(a.syn_timestamp_range.is_none());
        commit_reserved(&mut a, 50_000); assert!(a.syn_timestamp_range == Some((val, val)) && val != a.timestamp_value(50_000));
        let nxt = a.snd_nxt; syn_in(&mut a, 51_000, nxt, SYN | ACK, Some((55, val)), b"ok"); assert_eq!(a.state(), State::Established);
    }
    let mut a = active_payload(false, Ms, 123); packet(&mut a, 1000); let (range, retry_at) = (a.syn_timestamp_range, a.rto_deadline.unwrap());
    a.timeout(retry_at).unwrap(); a.transmit_selected(retry_at, &mut [0; 1500], true).unwrap().unwrap();
    let unsub = a.last_departure.unwrap().syn_timestamp.unwrap(); a.reject_reserved_output(); assert_eq!(a.syn_timestamp_range, range);
    let nxt = a.snd_nxt; syn_in(&mut a, retry_at + 1000, nxt, SYN | ACK, Some((55, unsub)), b"bad"); assert!(a.state() == State::SynSent && a.receive.readable() == 0);
    for offered in [false, true] {
        for echo in [None, Some(0), Some(900_000)] {
            if offered && echo == Some(900_000) { continue; }
            let mut a = Connection::active(tuple(), ConnectionConfig { timestamps: offered, ..config(128, 64) }, 100, 0).unwrap();
            packet(&mut a, 1000); syn_in(&mut a, 2000, Seq(101), SYN | ACK, echo.map(|e| (77, e)), b"ok");
            assert_eq!((a.state(), a.timestamps, a.receive.readable()), (State::Established, offered && echo.is_some(), 2));
        }
    }
    for flags in [RST | ACK, SYN] {
        let mut a = active_payload(false, Ms, 123); packet(&mut a, 1000); let nxt = a.snd_nxt;
        syn_in(&mut a, 2000, nxt, flags, Some((77, 900_000)), b"");
        if flags & RST != 0 { assert_eq!((a.state(), a.close_reason()), (State::Closed, Some(CloseReason::Reset))); } else { assert_eq!((a.state(), a.irs), (State::SynReceived, Some(Seq(900)))); }
    }
}
