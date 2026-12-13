use super::*;
use crate::connection::test_support::commit_reserved;

fn open_role(role: u8) -> Connection {
    if role == 0 { Connection::active(tuple(), config(1024, 64), 100, 0).unwrap() } else { opening_for_close(config(1024, 64), 100, role == 2).0 }
}
fn lim(a: &mut Connection, n: u8) { a.set_handshake_retransmission_limit(NonZeroU8::new(n)); }
fn rto_pkt(a: &mut Connection) { let t = a.rto_deadline.unwrap(); a.timeout(t).unwrap(); packet(a, t); }
fn aborts_at(a: &mut Connection, end: Instant) {
    assert_eq!(a.rto_deadline, Some(end)); a.timeout(end - 1).unwrap(); assert!(a.handshake_pending());
    a.timeout(end).unwrap(); assert!(a.reason == Some(CloseReason::TimedOut) && a.transmit(end, &mut [0; 2048]) == Ok(None));
}

#[test]
fn handshake_limit_roles_retries_floor_tfo_and_reserved() {
    for role in 0..3 {
        for limited in [false, true] {
            let mut a = open_role(role); lim(&mut a, u8::from(limited)); let now = a.now;
            assert!(a.transmit(now, &mut [0; 19]) == Err(Error::OutputTooSmall) && a.committed_syn_retransmissions == 0);
            packet(&mut a, now); assert_eq!(a.committed_syn_retransmissions, u8::from(role == 2));
            if role != 2 {
                let t = now + 1_000_000; assert_eq!(a.rto_deadline, Some(t)); a.timeout(t).unwrap();
                assert!(a.committed_syn_retransmissions == 0 && a.transmit(t, &mut [0; 19]) == Err(Error::OutputTooSmall)); packet(&mut a, t);
            }
            let end = now + if role == 2 { 1_000_000 } else { 3_000_000 }; assert_eq!(a.committed_syn_retransmissions, 1);
            if limited { aborts_at(&mut a, end); } else {
                assert_eq!(a.rto_deadline, Some(end)); a.timeout(end - 1).unwrap(); assert!(a.handshake_pending());
                a.timeout(end).unwrap(); assert!(a.handshake_pending()); packet(&mut a, end); assert_eq!(a.committed_syn_retransmissions, 2);
            }
        }
    }
    for role in [0, 1] {
        let mut a = open_role(role); lim(&mut a, 2); let start = a.now; packet(&mut a, start);
        for (retry, el) in [(1, 1_000_000), (2, 3_000_000)] {
            assert_eq!(a.rto_deadline, Some(start + el)); a.timeout(start + el - 1).unwrap();
            assert_eq!(a.transmit(start + el - 1, &mut [0; 2048]), Ok(None)); a.timeout(start + el).unwrap();
            assert!(wire::parse(ip(tuple()), &packet(&mut a, start + el)).unwrap().header.flags & SYN != 0 && a.committed_syn_retransmissions == retry);
        }
        aborts_at(&mut a, start + 7_000_000);
    }
    let mut a = open_role(0); a.set_user_timeout(1_000).unwrap(); lim(&mut a, 1); packet(&mut a, 0); rto_pkt(&mut a);
    lim(&mut a, 0); rto_pkt(&mut a); assert_eq!((a.committed_syn_retransmissions, a.user_deadline()), (2, Some(180_000_000)));
    a.timeout(179_999_999).unwrap(); assert!(a.handshake_pending()); a.timeout(180_000_000).unwrap(); assert_eq!(a.reason, Some(CloseReason::TimedOut));

    let (mut a, _) = pair(config(8192, 536), 0); lim(&mut a, 1); a.committed_syn_retransmissions = 1; a.write(b"unacknowledged").unwrap(); packet(&mut a, 100);
    for _ in 0..2 { let t = a.rto_deadline.unwrap(); a.timeout(t).unwrap(); assert_eq!(a.state(), State::Established); packet(&mut a, t); }

    let mut a = open_role(0); lim(&mut a, 1); a.set_application_timeout(Some(100)).unwrap(); packet(&mut a, 0); a.timeout(100).unwrap();
    assert_eq!((a.reason, a.committed_syn_retransmissions), (Some(CloseReason::TimedOut), 0));

    for res in [false, true] {
        let mut a = Connection::active(tuple(), config(8192, 536), 100, 0).unwrap();
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(536));
        a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), b"hello").unwrap();
        let mut bytes = [0; 2048];
        for retry in 0..=1 {
            let now = if retry == 0 { 0 } else { 1_000_000 + if res { 100 } else { 0 } };
            if retry != 0 { assert_eq!(a.rto_deadline, Some(now)); a.timeout(now).unwrap(); }
            let n = a.transmit_selected(now, &mut bytes, res).unwrap().unwrap(); let syn = wire::parse(ip(tuple()), &bytes[..n]).unwrap();
            assert!(syn.header.flags & SYN != 0 && syn.payload.is_empty() == (retry != 0));
            if res { assert_eq!(a.committed_syn_retransmissions, 0); commit_reserved(&mut a, now + 100); }
            assert_eq!(a.committed_syn_retransmissions, retry);
        }
        lim(&mut a, 2); lim(&mut a, 0); lim(&mut a, 1); aborts_at(&mut a, 3_000_000 + if res { 200 } else { 0 });
    }
    for sim in [false, true] {
        let mut a = open_role(if sim { 2 } else { 1 }); lim(&mut a, 1); let (start, mut bytes, mut now) = (a.now, [0; 2048], a.now);
        for exp in u8::from(sim)..=1 {
            if exp != u8::from(sim) { now = start + 1_000_100; assert_eq!(a.rto_deadline, Some(now)); a.timeout(now).unwrap(); }
            a.transmit_selected(now, &mut bytes, true).unwrap().unwrap(); a.reject_reserved_output();
            assert_eq!(a.committed_syn_retransmissions, 0); commit_reserved(&mut a, now + 100); assert_eq!(a.committed_syn_retransmissions, exp);
        }
        aborts_at(&mut a, start + if sim { 1_000_100 } else { 3_000_200 });
    }
}
