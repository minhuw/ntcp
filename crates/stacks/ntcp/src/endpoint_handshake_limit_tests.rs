use super::*;
use core::num::NonZeroU8;

#[test]
fn handshake_limit_reserved_selection_listener_snapshot_cleanup_and_tw_reuse() {
    let ((mut a, _, _, client), mut bytes) = (endpoints(), [0; 2048]);
    a.enable_output_reservations().unwrap(); a.set_handshake_retransmission_limit(client, NonZeroU8::new(1)).unwrap();
    for retry in 0..=1 {
        let now = if retry == 0 { 0 } else { assert_eq!(a.next_deadline(), Some(1_010_000)); a.on_timeout(1_010_000, 64).unwrap(); 1_010_000 };
        assert!(matches!(a.poll_reserved_transmit(now, &mut [0; 19], 16), Err(EndpointError::Connection(Error::OutputTooSmall))));
        let att = a.poll_reserved_transmit(now, &mut bytes, 16).unwrap().1.unwrap();
        assert_eq!((a.set_handshake_retransmission_limit(client, None), a.handshake_retransmission_limit(client)), (Ok(()), Ok(None)));
        a.set_handshake_retransmission_limit(client, NonZeroU8::new(1)).unwrap();
        assert!(a.reject_unsubmitted(att).unwrap() && !a.accept_transmit(now, att).unwrap());
        for _ in 0..3 { let att = a.poll_reserved_transmit(now, &mut bytes, 16).unwrap().1.unwrap(); assert!(a.reject_unsubmitted(att).unwrap()); }
        let (att, acc) = (a.poll_reserved_transmit(now, &mut bytes, 16).unwrap().1.unwrap(), now + 10_000);
        a.on_timeout(acc, 64).unwrap();
        assert!(a.state(client) == Ok(State::SynSent) && a.accept_transmit(acc, att).unwrap() && !a.accept_transmit(acc, att).unwrap() && a.state(client) == Ok(State::SynSent));
    }
    let end = 3_020_000; assert_eq!(a.next_deadline(), Some(end));
    a.on_timeout(end - 1, 64).unwrap(); assert_eq!(a.state(client), Ok(State::SynSent));
    a.on_timeout(end, 64).unwrap(); assert!(a.close_reason(client) == Ok(Some(CloseReason::TimedOut)) && a.poll_reserved_transmit(end, &mut bytes, 16).unwrap().0.packet.is_none());
    a.release(client).unwrap(); assert_eq!(a.set_handshake_retransmission_limit(client, None), Err(EndpointError::InvalidHandle));

    let ((mut a, mut b, l, _), (local, remote)) = (endpoints(), addresses());
    assert_eq!(b.listener_handshake_retransmission_limit(l), Ok(None));
    b.set_listener_handshake_retransmission_limit(l, NonZeroU8::new(1)).unwrap(); deliver(&mut b, 0, packets(&mut a, 0));
    b.set_listener_handshake_retransmission_limit(l, NonZeroU8::new(2)).unwrap(); pump(&mut a, &mut b, 0);
    let (child, base) = (b.accept(l).unwrap(), b.buffer_bytes()); assert_eq!(b.handshake_retransmission_limit(child), Ok(NonZeroU8::new(1)));
    a.connect(10, port_addr(local, local.port() + 1), remote).unwrap(); deliver(&mut b, 10, packets(&mut a, 10));
    b.set_listener_handshake_retransmission_limit(l, None).unwrap(); assert_eq!(packets(&mut b, 10).len(), 1);
    for _ in 0..2 { let end = b.next_deadline().unwrap(); b.on_timeout(end, 64).unwrap(); assert!(packets(&mut b, end).len() == 1 && b.buffer_bytes() > base); }
    let end = b.next_deadline().unwrap(); b.on_timeout(end, 64).unwrap();
    assert!(packets(&mut b, end).is_empty() && (b.buffer_bytes(), b.accept(l), b.state(child)) == (base, Err(Error::WouldBlock.into()), Ok(State::Established)));

    let (mut a, mut b, l, first) = pair_cfg(cfg_with(|c| { c.connection.timestamps = true; c.reuse_time_wait = true; }));
    pump(&mut a, &mut b, 1_000); let old = b.accept(l).unwrap();
    b.shutdown(old).unwrap(); pump(&mut a, &mut b, 2_000); a.shutdown(first).unwrap(); pump(&mut a, &mut b, 3_000);
    assert_eq!(b.state(old), Ok(State::TimeWait)); a.release(first).unwrap(); b.release(old).unwrap();
    b.set_listener_handshake_retransmission_limit(l, NonZeroU8::new(1)).unwrap(); a.connect(10_000, local, remote).unwrap();
    deliver(&mut b, 11_000, packets(&mut a, 11_000)); b.set_listener_handshake_retransmission_limit(l, None).unwrap(); pump(&mut a, &mut b, 11_000);
    let new = b.accept(l).unwrap(); assert!(new != old && b.handshake_retransmission_limit(new) == Ok(NonZeroU8::new(1)));
}
