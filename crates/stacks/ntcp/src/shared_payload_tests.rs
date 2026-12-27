use super::*;
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

fn connected(cap: Option<usize>) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, mut b, listener, client) = if let Some(c) = cap {
        let mut cfg = config(); (cfg.connection.send_capacity, cfg.connection.receive_capacity) = (c, c);
        let (local, remote) = addresses();
        let (mut a, mut b) = (Endpoint::new(cfg.clone(), [1; 32], 0, test_policy).unwrap(), Endpoint::new(cfg, [2; 32], 0, test_policy).unwrap());
        let l = b.listen(remote, 4).unwrap(); let cl = a.connect(0, local, remote).unwrap();
        (a, b, l, cl)
    } else { endpoints() };
    pump(&mut a, &mut b, 100);
    let server = b.accept(listener).unwrap();
    a.enable_output_reservations().unwrap();
    a.enable_shared_output(8).unwrap();
    (a, b, client, server)
}

fn loan(a: &mut Endpoint, id: ConnectionId, now: u64) -> (Transmit, TransmitAttempt, Vec<u8>, Vec<Payload>) {
    let (mut hdr, mut pay) = (vec![0xa5; 2048], Vec::with_capacity(8));
    let (out, tok) = a.poll_reserved_transmit_shared_for(now, id, &mut hdr, &mut pay, 32).unwrap();
    let pkt = out.packet.unwrap();
    let n = pkt.len - pay.iter().map(Payload::len).sum::<usize>();
    assert!(hdr[n..].iter().all(|&v| v == 0xa5));
    hdr.truncate(n);
    (pkt, tok.unwrap(), hdr, pay)
}

fn wire_bytes(hdr: &[u8], pay: &[Payload]) -> Vec<u8> {
    let mut b = hdr.to_vec();
    for p in pay { b.extend_from_slice(p.as_slice()); }
    b
}

#[test]
fn shared_payload_ack_rto_abort_and_legacy_copy_lifecycle() {
    let (mut a, mut b, client, server) = connected(None);
    let data: Vec<u8> = (0..130).map(|n| n as u8).collect();
    let (ptr, base, done) = (data.as_ptr(), Payload::from_vec(data), Arc::new(AtomicUsize::new(0)));
    let st = done.clone();
    assert_eq!(a.write_shared(client, base.clone().with_release(move || { st.fetch_add(1, Ordering::SeqCst); }), false, false, None), Ok(130));
    let (mut held, mut total) = (Vec::new(), 0);
    for now in 101..104 {
        let (pkt, tok, hdr, pay) = loan(&mut a, client, now);
        assert_eq!(pay[0].as_slice().as_ptr(), ptr.wrapping_add(total));
        let bytes = wire_bytes(&hdr, &pay); wire::parse(pkt.ip, &bytes).unwrap();
        total += pay.iter().map(Payload::len).sum::<usize>();
        a.accept_transmit(now, tok).unwrap(); b.input(now, pkt.ip, &bytes).unwrap(); held.extend(pay);
    }
    b.on_timeout(210_104, 32).unwrap(); deliver(&mut a, 210_104, packets(&mut b, 210_104));
    assert!(total == 130 && a.acknowledged(client) == Ok(130) && done.load(Ordering::SeqCst) == 0 && b.read(server, &mut [0; 130]) == Ok(130));
    drop(held);
    assert!(done.load(Ordering::SeqCst) == 1 && base.as_slice().as_ptr() == ptr);

    let ((mut a, _, client, _), done, base) = (connected(None), Arc::new(AtomicUsize::new(0)), Payload::from_vec(vec![7; 64]));
    let (ptr, st) = (base.as_slice().as_ptr(), done.clone());
    a.write_shared(client, base.with_release(move || { st.fetch_add(1, Ordering::SeqCst); }), false, false, None).unwrap();
    let (first, tok, hdr, old_backend) = loan(&mut a, client, 101);
    a.accept_transmit(101, tok).unwrap();
    let seq = wire::parse(first.ip, &wire_bytes(&hdr, &old_backend)).unwrap().header.sequence;
    let exp = a.next_deadline().unwrap(); a.on_timeout(exp, 32).unwrap();
    let (retry, tok, hdr, new_backend) = loan(&mut a, client, exp);
    assert!(new_backend[0].as_slice().as_ptr() == ptr && wire::parse(retry.ip, &wire_bytes(&hdr, &new_backend)).unwrap().header.sequence == seq);
    a.accept_transmit(exp, tok).unwrap(); a.abort(client).unwrap();
    drop(old_backend); assert_eq!(done.load(Ordering::SeqCst), 0);
    drop(new_backend); assert_eq!(done.load(Ordering::SeqCst), 1);

    let (mut a, mut b, client, server) = connected(None);
    a.write_shared(client, Payload::from_vec(vec![3; 11]), true, false, None).unwrap();
    a.write(client, &[5; 13]).unwrap();
    a.write_shared(client, Payload::from_vec(vec![7; 17]), false, false, None).unwrap();
    pump(&mut a, &mut b, 200); b.on_timeout(210_200, 32).unwrap(); pump(&mut a, &mut b, 210_200);
    let mut res = [0; 41];
    assert!(b.read(server, &mut res) == Ok(41) && res[..11] == [3; 11] && res[11..24] == [5; 13] && res[24..] == [7; 17]);
}

#[test]
fn shared_buffer_coalescing_partial_ack_truncate_and_iov_max() {
    use crate::buffer::SendBuffer;
    let (mut buf, mut pool, count) = (SendBuffer::new(128).unwrap(), crate::tx_pool::TxPool::heap_default(), Arc::new(AtomicUsize::new(0)));
    let st = count.clone();
    let push = |b: &mut SendBuffer, p: Payload| { b.prepare_shared(&p, 4096).unwrap(); assert_eq!(b.write_shared(p.clone()), p.len()); };
    push(&mut buf, Payload::from_vec(vec![2; 13]).with_release(move || { st.fetch_add(1, Ordering::SeqCst); }));
    buf.write(&mut pool, &[3; 7]);
    push(&mut buf, Payload::from_vec(vec![4; 11]));
    buf.mark_end_of_record(); buf.acknowledge(&mut pool, 5).unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 0);
    buf.set_limit(256);
    let mut out = [0; 27];
    assert!(buf.copy(pool.arena(), 0, &mut out[..26]) == 26 && out[..8] == [2; 8] && out[8..15] == [3; 7] && out[15..26] == [4; 11]);
    buf.set_shared_output(Some(1));
    assert_eq!((buf.copy(pool.arena(), 0, &mut out), buf.copy(pool.arena(), 8, &mut out), buf.copy(pool.arena(), 15, &mut out)), (8, 7, 11));
    buf.acknowledge(&mut pool, 8).unwrap(); assert_eq!(count.load(Ordering::SeqCst), 1);
    buf.truncate(&mut pool, 10); buf.set_shared_output(None);
    assert!(buf.copy(pool.arena(), 0, &mut out) == 10 && out[..10] == [3, 3, 3, 3, 3, 3, 3, 4, 4, 4]);
    buf.clear_chunks(&mut pool); pool.release_tail(); assert_eq!(pool.live(), 0);

    let (mut buf, base) = (SendBuffer::new(128).unwrap(), Payload::from_vec((0..32).collect()));
    let lease = base.clone().with_release(|| {});
    for (p, spans) in [(lease.slice(0..4).unwrap(), 1), (lease.slice(4..8).unwrap(), 1), (base.slice(8..12).unwrap(), 2), (base.slice(13..16).unwrap(), 3), (base.slice(16..20).unwrap(), 3)] {
        push(&mut buf, p); assert_eq!(buf.shared_spans(), spans);
    }
    buf.write(&mut pool, &[0xff; 2]); push(&mut buf, base.slice(20..24).unwrap()); assert_eq!(buf.shared_spans(), 4);
    buf.truncate(&mut pool, buf.len() - 2); push(&mut buf, base.slice(22..26).unwrap()); assert_eq!(buf.shared_spans(), 4);
    let exp: Vec<u8> = (0..12).chain(13..20).chain([0xff, 0xff]).chain(20..26).collect();
    assert!(buf.copy(pool.arena(), 0, &mut out) == 27 && out == exp.as_slice());
    buf.acknowledge(&mut pool, 6).unwrap(); buf.set_shared_output(Some(1));
    assert_eq!(buf.copy(pool.arena(), 0, &mut out), 2);
    buf.clear_chunks(&mut pool); pool.release_tail(); assert_eq!(pool.live(), 0);

    let (mut a, mut b, client, server) = connected(None);
    let (data, done) = ((0..64u8).collect::<Vec<_>>(), Arc::new(AtomicUsize::new(0)));
    let (ptr, st) = (data.as_ptr(), done.clone());
    let lease = Payload::from_vec(data).with_release(move || { st.fetch_add(1, Ordering::SeqCst); });
    assert_eq!(a.write_shared(client, lease.slice(0..1).unwrap(), true, false, None), Ok(1));
    let charge = a.buffer_bytes();
    for n in 1..64 { assert_eq!(a.write_shared(client, lease.slice(n..n + 1).unwrap(), true, false, None), Ok(1)); }
    assert_eq!(a.buffer_bytes(), charge); drop(lease);
    let (pkt, tok, hdr, pay) = loan(&mut a, client, 101);
    assert!(pay.len() == 1 && pay[0].as_slice().as_ptr() == ptr && pay[0].len() == 64);
    a.accept_transmit(101, tok).unwrap(); b.input(101, pkt.ip, &wire_bytes(&hdr, &pay)).unwrap(); drop(pay);
    b.on_timeout(210_101, 32).unwrap(); deliver(&mut a, 210_101, packets(&mut b, 210_101));
    let mut res = [0; 64];
    assert!(a.acknowledged(client) == Ok(64) && done.load(Ordering::SeqCst) == 1 && b.read(server, &mut res) == Ok(64) && res.iter().copied().eq(0..64));

    let ((mut a, mut b, client, server), max) = (connected(Some(4096)), Endpoint::MAX_SHARED_SEGMENTS);
    let base = Payload::from_vec((0..2 * max + 4).map(|n| n as u8).collect());
    let one = |n: usize| base.slice(n..n + 1).unwrap();
    for n in 0..max { assert_eq!(a.write_shared(client, one(2 * n), true, false, None), Ok(1)); }
    let (charge, refused) = (a.buffer_bytes(), Err(EndpointError::Connection(Error::WouldBlock)));
    assert_eq!((a.write_shared(client, one(2 * max), true, false, None), a.write_shared(client, Payload::from_vec(vec![1]), true, false, None), a.buffer_bytes()), (refused, refused, charge));
    assert_eq!((a.write_shared(client, one(2 * max - 1), true, false, None), a.write(client, &[0xff]), a.write_shared(client, one(2 * max), true, false, None)), (Ok(1), Ok(1), refused));
    let mut expected: Vec<u8> = (0..max).map(|n| (2 * n) as u8).chain([(2 * max - 1) as u8, 0xff]).collect();
    let mut now = 200;
    let drain_ack = |a: &mut Endpoint, b: &mut Endpoint, now: &mut u64, target: u64| {
        while a.acknowledged(client) != Ok(target) {
            assert!(*now < 200_000_000); pump(a, b, *now); *now += 210_000; a.on_timeout(*now, 64).unwrap(); b.on_timeout(*now, 64).unwrap();
        }
    };
    drain_ack(&mut a, &mut b, &mut now, expected.len() as u64);
    assert_eq!(a.write_shared(client, one(2 * max + 2), true, false, None), Ok(1));
    expected.push((2 * max + 2) as u8);
    drain_ack(&mut a, &mut b, &mut now, expected.len() as u64);
    let mut result = vec![0; expected.len()];
    assert!(b.read(server, &mut result) == Ok(expected.len()) && result == expected);
    assert_eq!((a.enable_shared_output(max + 1), a.enable_shared_output(max)), (Err(EndpointError::Connection(Error::InvalidArgument)), Ok(())));
}

#[test]
fn shared_segment_limit_backpressures_and_wakes_on_ack() {
    let ((mut a, mut b, client, _), max) = (connected(Some(4096)), Endpoint::MAX_SHARED_SEGMENTS);
    drain_ev(&mut a);
    let base = Payload::from_vec((0..2 * max + 4).map(|n| n as u8).collect());
    let one = |n: usize| base.slice(n..n + 1).unwrap();
    assert_eq!(a.write_shared(client, one(0), false, false, None), Ok(1));
    let first = packets(&mut a, 101);
    assert_eq!((first.len(), a.acknowledged(client)), (1, Ok(0)));
    for n in 1..max {
        assert_eq!(a.write_shared(client, one(2 * n), true, false, None), Ok(1));
    }
    assert_eq!(a.write_shared(client, one(2 * max), true, false, None), Err(EndpointError::Connection(Error::WouldBlock)));
    assert_eq!(a.writable(client, None, TxTimestampRequest::default()), Ok(false));
    assert_eq!(a.write(client, &[0xff]), Ok(1));
    for _ in 0..8 { assert!(a.next_event().is_none()); }

    deliver(&mut b, 101, first);
    b.on_timeout(210_101, 32).unwrap();
    deliver(&mut a, 210_101, packets(&mut b, 210_101));
    assert_eq!(a.acknowledged(client), Ok(1));
    let writable_events = core::iter::from_fn(|| a.next_event())
        .filter(|ev| matches!(ev, Event::Connection(id, e) if *id == client && e.writable))
        .count();
    assert_eq!(writable_events, 1);
    assert_eq!(a.writable(client, None, TxTimestampRequest::default()), Ok(true));
    assert_eq!(a.write_shared(client, one(2 * max), true, false, None), Ok(1));
}
