use super::*;
use crate::connection::test_support::commit_reserved;

#[test]
fn handshake_limit_roles_two_retries_and_clearing_floor() {
    for role in 0..3 {
        for limited in [false, true] {
            let mut a = if role == 0 {
                Connection::active(tuple(), config(1024, 64), 100, 0).unwrap()
            } else {
                opening_for_close(config(1024, 64), 100, role == 2).0
            };
            a.set_handshake_retransmission_limit(limited.then(|| NonZeroU8::new(1).unwrap()));
            let now = a.now;
            assert!(a.transmit(now, &mut [0; 19]) == Err(Error::OutputTooSmall) && a.committed_syn_retransmissions == 0);
            packet(&mut a, now);
            assert_eq!(a.committed_syn_retransmissions, u8::from(role == 2));
            if role != 2 {
                let t = now + 1_000_000;
                assert_eq!(a.rto_deadline, Some(t));
                a.timeout(t).unwrap();
                assert!(a.committed_syn_retransmissions == 0 && a.transmit(t, &mut [0; 19]) == Err(Error::OutputTooSmall));
                packet(&mut a, t);
            }
            assert_eq!(a.committed_syn_retransmissions, 1);
            let end = now + if role == 2 { 1_000_000 } else { 3_000_000 };
            assert_eq!(a.rto_deadline, Some(end));
            a.timeout(end - 1).unwrap();
            assert!(a.handshake_pending());
            a.timeout(end).unwrap();
            if limited {
                assert!(a.reason == Some(CloseReason::TimedOut) && a.transmit(end, &mut [0; 2048]) == Ok(None));
            } else {
                assert!(a.handshake_pending());
                packet(&mut a, end);
                assert_eq!(a.committed_syn_retransmissions, 2);
            }
        }
    }

    // Two retries abort at 7s for active and passive.
    for passive in [false, true] {
        let mut a = if passive { opening_for_close(config(1024, 64), 100, false).0 } else { Connection::active(tuple(), config(1024, 64), 100, 0).unwrap() };
        a.set_handshake_retransmission_limit(NonZeroU8::new(2));
        let start = a.now;
        packet(&mut a, start);
        for (retry, elapsed) in [(1, 1_000_000), (2, 3_000_000)] {
            assert_eq!(a.rto_deadline, Some(start + elapsed));
            a.timeout(start + elapsed - 1).unwrap();
            assert_eq!(a.transmit(start + elapsed - 1, &mut [0; 2048]), Ok(None));
            a.timeout(start + elapsed).unwrap();
            assert_ne!(wire::parse(ip(tuple()), &packet(&mut a, start + elapsed)).unwrap().header.flags & SYN, 0);
            assert_eq!(a.committed_syn_retransmissions, retry);
        }
        assert_eq!(a.rto_deadline, Some(start + 7_000_000));
        a.timeout(start + 6_999_999).unwrap();
        assert!(a.handshake_pending());
        a.timeout(start + 7_000_000).unwrap();
        assert!(a.reason == Some(CloseReason::TimedOut) && a.transmit(start + 7_000_000, &mut [0; 2048]) == Ok(None));
    }

    // Clearing limit retains default R2 floor; established data and application deadline unaffected.
    let mut a = Connection::active(tuple(), config(1024, 64), 100, 0).unwrap();
    a.set_user_timeout(1_000).unwrap();
    a.set_handshake_retransmission_limit(NonZeroU8::new(1));
    packet(&mut a, 0);
    let t = a.rto_deadline.unwrap(); a.timeout(t).unwrap(); packet(&mut a, t);
    a.set_handshake_retransmission_limit(None);
    let t = a.rto_deadline.unwrap(); a.timeout(t).unwrap(); packet(&mut a, t);
    assert_eq!((a.committed_syn_retransmissions, a.user_deadline()), (2, Some(180_000_000)));
    a.timeout(179_999_999).unwrap(); assert!(a.handshake_pending());
    a.timeout(180_000_000).unwrap(); assert_eq!(a.reason, Some(CloseReason::TimedOut));

    let (mut a, _) = pair(config(8192, 536), 0);
    a.set_handshake_retransmission_limit(NonZeroU8::new(1));
    a.committed_syn_retransmissions = 1;
    a.write(b"unacknowledged").unwrap();
    packet(&mut a, 100);
    for _ in 0..2 { let t = a.rto_deadline.unwrap(); a.timeout(t).unwrap(); assert_eq!(a.state(), State::Established); packet(&mut a, t); }

    let mut a = Connection::active(tuple(), config(1024, 64), 100, 0).unwrap();
    a.set_handshake_retransmission_limit(NonZeroU8::new(1));
    a.set_application_timeout(Some(100)).unwrap();
    packet(&mut a, 0);
    a.timeout(100).unwrap();
    assert_eq!((a.reason, a.committed_syn_retransmissions), (Some(CloseReason::TimedOut), 0));
}

#[test]
fn handshake_limit_tfo_fallback_and_reserved_departures() {
    for reserved in [false, true] {
        let mut a = Connection::active(tuple(), config(8192, 536), 100, 0).unwrap();
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(536));
        a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), b"hello").unwrap();
        let mut bytes = [0; 2048];
        for retry in 0..=1 {
            let now = if retry == 0 { 0 } else { 1_000_000 + if reserved { 100 } else { 0 } };
            if retry != 0 { assert_eq!(a.rto_deadline, Some(now)); a.timeout(now).unwrap(); }
            let n = a.transmit_selected(now, &mut bytes, reserved).unwrap().unwrap();
            let syn = wire::parse(ip(tuple()), &bytes[..n]).unwrap();
            assert!(syn.header.flags & SYN != 0 && syn.payload.is_empty() == (retry != 0));
            if reserved { assert_eq!(a.committed_syn_retransmissions, 0); commit_reserved(&mut a, now + 100); }
            assert_eq!(a.committed_syn_retransmissions, retry);
        }
        a.set_handshake_retransmission_limit(NonZeroU8::new(2));
        a.set_handshake_retransmission_limit(None);
        a.set_handshake_retransmission_limit(NonZeroU8::new(1));
        let end = 3_000_000 + if reserved { 200 } else { 0 };
        assert_eq!(a.rto_deadline, Some(end));
        a.timeout(end - 1).unwrap(); assert!(a.handshake_pending());
        a.timeout(end).unwrap(); assert_eq!(a.reason, Some(CloseReason::TimedOut));
    }

    for simultaneous in [false, true] {
        let (mut a, _) = opening_for_close(config(1024, 64), 100, simultaneous);
        a.set_handshake_retransmission_limit(NonZeroU8::new(1));
        let (start, mut bytes) = (a.now, [0; 2048]);
        let mut now = start;
        for expected in u8::from(simultaneous)..=1 {
            if expected != u8::from(simultaneous) {
                now = start + 1_000_100;
                assert_eq!(a.rto_deadline, Some(now));
                a.timeout(now).unwrap();
            }
            a.transmit_selected(now, &mut bytes, true).unwrap().unwrap();
            a.reject_reserved_output();
            assert_eq!(a.committed_syn_retransmissions, 0);
            commit_reserved(&mut a, now + 100);
            assert_eq!(a.committed_syn_retransmissions, expected);
        }
        let end = start + if simultaneous { 1_000_100 } else { 3_000_200 };
        assert_eq!(a.rto_deadline, Some(end));
        a.timeout(end - 1).unwrap(); assert!(a.handshake_pending());
        a.timeout(end).unwrap(); assert_eq!(a.reason, Some(CloseReason::TimedOut));
    }
}
