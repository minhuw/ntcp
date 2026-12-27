// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::super::tests::pair;
use super::*;
use crate::test_support::{MockIo, MockIoState};
use ntcp_io::{Payload, ZeroCopyCapabilities};
use std::sync::{Arc, Mutex};

type Shared = Arc<Mutex<MockIoState>>;
fn attach(o: &mut Owner, limit: usize, segs: usize) -> Shared {
    let st = Arc::new(Mutex::new(MockIoState { layer: Some(ntcp_io::PacketLayer::Ethernet), max_packet_len: Some(2048), zero_copy: Some(ZeroCopyCapabilities { max_payload_segments: segs, max_packet_len: limit }), zc_flatten_to_sent: false, ..Default::default() }));
    o.ports[0].ethernet = Some(EthernetBackend { io: Box::new(MockIo(st.clone())), local: [2; 6], next_hop: Some([4; 6]), next_cookie: 1, pending: Vec::with_capacity(timestamps::PHASES), cancelled: Vec::new() });
    o.enable_egress(4, None).unwrap(); st
}
fn cid(a: &Owner, id: u64) -> ConnectionId { let Handle::Connection(c) = a.sockets[&id].handle else { panic!() }; c }
fn req(id: u64, op: Op) -> (Request, mpsc::Receiver<Result<Reply>>) { let (reply, rx) = mpsc::sync_channel(1); (Request { id, op, reply, deadline: None, send: None, closing: None, waiter: None }, rx) }
fn try_send_zc(a: &mut Owner, id: u64, srcs: Vec<(usize, usize)>) -> Result<i32> {
    let (mut r, rx) = req(id, Op::Send(srcs, MSG_ZEROCOPY));
    for _ in 0..2 * BUDGET { if a.service(&mut r) { return rx.recv().unwrap().map(|rep| rep.value); } }
    panic!("bounded send did not finish")
}

#[test]
fn registered_send_ack_reclaim_abort_mixed_concurrent_and_bounds() {
    let (mut a, mut b, c, srv, _) = pair();
    let st = attach(&mut a, 2048, 4);
    a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap(); a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    let data: Vec<u8> = (0..1777).map(|n| (n % 251) as u8).collect();
    let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
    let ptr = reg.as_slice().as_ptr();
    assert_eq!(try_send_zc(&mut a, c, vec![(ptr as usize, 503), (ptr.wrapping_add(503) as usize, data.len() - 503)]).unwrap(), data.len() as i32);
    st.lock().unwrap().block = true; a.service_egress().unwrap(); assert!(st.lock().unwrap().held_zc.is_empty());
    st.lock().unwrap().block = false; a.advance_clock(2_000); a.service_egress().unwrap();
    let mut off = 0;
    for pkt in &st.lock().unwrap().held_zc {
        let mut wire = pkt.header.clone();
        for part in &pkt.payload { assert_eq!(part.as_slice().as_ptr(), ptr.wrapping_add(off)); off += part.len(); wire.extend_from_slice(part.as_slice()); }
        let ip = ntcp_ip::parse(&wire[14..14 + ntcp_ip::ipv4_bounds(&wire[14..]).unwrap().1], false).unwrap();
        b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    }
    drop(reg); b.advance_clock(210_000); b.endpoint.on_timeout(b.now(), BUDGET).unwrap();
    for _ in 0..BUDGET { let mut bytes = [0; 2048]; let Some(tx) = b.endpoint.poll_transmit(b.now(), &mut bytes, BUDGET).unwrap().packet else { break }; a.input(a.now(), tx.ip, tx.dscp << 2 | tx.ecn, &bytes[..tx.len]).unwrap(); }
    assert_eq!((off, b.execute(srv, Op::Read(BYTES)).unwrap().bytes, a.endpoint.acknowledged(cid(&a, c))), (data.len(), data, Ok(1777)));
    a.collect_zero_copy(); assert!(a.sockets[&c].completions.is_empty());
    st.lock().unwrap().held_zc.clear(); a.collect_zero_copy();
    assert_eq!((a.sockets[&c].zc_reserved, a.sockets[&c].completions.front().cloned(), a.execute(c, Op::ErrorQueueTo(1)).unwrap_err()), (0, Some(Completion::SharedZeroCopy(0, 0, false)), EFAULT));
    let (mut ctrl, mut msg): ([u8; 128], msghdr) = ([0; 128], unsafe { std::mem::zeroed() });
    (msg.msg_control, msg.msg_controllen) = (ctrl.as_mut_ptr().cast(), ctrl.len());
    a.execute(c, Op::ErrorQueueTo(&mut msg as *mut _ as usize)).unwrap();
    let s = std::mem::size_of::<cmsghdr>();
    assert!((ctrl[s + 4], ctrl[s + 6], msg.msg_flags & MSG_ERRQUEUE) == (5, 0, MSG_ERRQUEUE) && a.sockets[&c].completions.is_empty());

    // Early vs late reclaim on abort + mixed/faulted iovecs COPIED flag.
    for (early, fault) in [(false, false), (true, true)] {
        let (mut a, _, c, _, _) = pair(); let st = attach(&mut a, 2048, 4);
        a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap(); a.execute(c, Op::Flags(F_SETFL, 0)).unwrap();
        let (reg, ord) = (crate::RegisteredPayload::register(Payload::from_vec(vec![8; 100])).unwrap(), [3u8; 23]);
        let ptr = reg.as_slice().as_ptr();
        let srcs = vec![(ptr as usize, 37), (if fault { 1 } else { ord.as_ptr() as usize }, 23), (ptr.wrapping_add(37) as usize, 40)];
        let (mut r, rx) = req(c, Op::Wait(Box::new(Op::Send(srcs, MSG_ZEROCOPY)), None));
        for _ in 0..BUDGET { if a.service(&mut r) { break; } }
        assert_eq!(rx.try_recv().unwrap().unwrap().value, if fault { 37 } else { 100 }); a.service_egress().unwrap();
        if early { st.lock().unwrap().held_zc.clear(); a.collect_zero_copy(); assert!(a.sockets[&c].completions.is_empty()); a.endpoint.abort(cid(&a, c)).unwrap(); }
        else { a.endpoint.abort(cid(&a, c)).unwrap(); a.collect_zero_copy(); assert!(a.sockets[&c].completions.is_empty()); st.lock().unwrap().held_zc.clear(); }
        a.collect_zero_copy(); assert_eq!(a.sockets[&c].completions.front(), Some(&Completion::SharedZeroCopy(0, 0, !fault)));
    }

    // Concurrent sends across setsockopt, packet limit clipping, and MAX_SHARED_SEGMENTS cap.
    let (mut a, _, c, _, _) = pair(); let st = attach(&mut a, 512, 4096);
    a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap(); a.execute(c, Op::Flags(F_SETFL, 0)).unwrap();
    let reg = crate::RegisteredPayload::register(Payload::from_vec(vec![8; 1000])).unwrap();
    let ptr = reg.as_slice().as_ptr();
    let mut pend: Vec<_> = (0..2).map(|_| { let (mut r, rx) = req(c, Op::Wait(Box::new(Op::Send(vec![(ptr as usize, 37), (1, 1)], MSG_ZEROCOPY)), None)); assert!(!a.service(&mut r)); (r, rx) }).collect();
    a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    for (r, rx) in &mut pend { assert!(a.service(r) && rx.try_recv().unwrap().unwrap().value == 37); }
    assert_eq!(try_send_zc(&mut a, c, vec![(ptr as usize, 500)]).unwrap(), 500); a.service_egress().unwrap();
    assert!(st.lock().unwrap().held_zc.iter().all(|p| p.checked_len().unwrap() <= 512));
    let (mut a, _, c, _, _) = pair(); let _st = attach(&mut a, 2048, 4096);
    a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let max = ntcp::Endpoint::MAX_SHARED_SEGMENTS;
    let big = crate::RegisteredPayload::register(Payload::from_vec(vec![9; 2 * max + 4])).unwrap();
    let (addr, mut q, copied) = (big.as_slice().as_ptr() as usize, 0, [5u8; 3]);
    while q < max { q += try_send_zc(&mut a, c, (q..max).map(|n| (addr + 2 * n, 1)).collect()).unwrap() as usize; }
    assert_eq!((try_send_zc(&mut a, c, vec![(addr + 2 * max, 1)]), try_send_zc(&mut a, c, vec![(copied.as_ptr() as usize, 3)])), (Err(EAGAIN), Ok(3)));
}

#[test]
fn registered_send_segment_limit_returns_eagain_and_signals_epollout_after_ack() {
    let (mut a, mut b, c, srv, _) = pair();
    let st = attach(&mut a, 2048, 4096);
    a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    let max = ntcp::Endpoint::MAX_SHARED_SEGMENTS;
    let big = crate::RegisteredPayload::register(Payload::from_vec(vec![9; 2 * max + 4])).unwrap();
    let (addr, mut q) = (big.as_slice().as_ptr() as usize, 0);
    while q < max { q += try_send_zc(&mut a, c, (q..max).map(|n| (addr + 2 * n, 1)).collect()).unwrap() as usize; }
    assert_eq!(try_send_zc(&mut a, c, vec![(addr + 2 * max, 1)]), Err(EAGAIN));
    let before = a.execute(c, Op::Ready).unwrap();
    assert_eq!(before.value & EPOLLOUT, 0);
    a.service_egress().unwrap();
    assert!(!st.lock().unwrap().held_zc.is_empty());
    for _ in 0..8 {
        a.events();
        let r = a.execute(c, Op::Ready).unwrap();
        assert_eq!((r.value & EPOLLOUT, r.readiness_generations[1]), (0, before.readiness_generations[1]));
    }

    for pkt in &st.lock().unwrap().held_zc {
        let mut wire = pkt.header.clone();
        for part in &pkt.payload { wire.extend_from_slice(part.as_slice()); }
        let ip = ntcp_ip::parse(&wire[14..14 + ntcp_ip::ipv4_bounds(&wire[14..]).unwrap().1], false).unwrap();
        b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    }
    b.advance_clock(210_000);
    b.endpoint.on_timeout(b.now(), BUDGET).unwrap();
    for _ in 0..BUDGET {
        let mut bytes = [0; 2048];
        let Some(tx) = b.endpoint.poll_transmit(b.now(), &mut bytes, BUDGET).unwrap().packet else { break };
        a.input(a.now(), tx.ip, tx.dscp << 2 | tx.ecn, &bytes[..tx.len]).unwrap();
    }
    a.events();
    assert_ne!(a.sockets[&c].readiness & EPOLLOUT, 0);
    assert_ne!(a.sockets[&c].readiness_generations[1], before.readiness_generations[1]);
    assert_ne!(a.execute(c, Op::Ready).unwrap().value & EPOLLOUT, 0);
    assert_eq!(try_send_zc(&mut a, c, vec![(addr + 2 * max, 1)]), Ok(1));
    let _ = b.execute(srv, Op::Read(BYTES)).unwrap();
}

#[test]
fn external_backend_is_created_used_and_dropped_on_owner_thread() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct LocalIo { thread: std::thread::ThreadId, _local: std::rc::Rc<()>, dropped: mpsc::SyncSender<()>, reclaims: Arc<AtomicUsize> }
    impl PacketIo for LocalIo {
        fn reclaim_transmit(&mut self, budget: usize) -> std::io::Result<usize> { assert_eq!((self.thread, budget), (std::thread::current().id(), BUDGET)); self.reclaims.fetch_add(1, Ordering::Relaxed); Ok(0) }
        fn layer(&self) -> ntcp_io::PacketLayer { ntcp_io::PacketLayer::Ethernet }
        fn local_ip_mtu(&self) -> std::io::Result<Option<u32>> { Ok(Some(1500)) }
        fn max_packet_len(&self) -> Option<usize> { Some(1514) }
        fn receive(&mut self, _: &mut [u8]) -> std::io::Result<Option<usize>> { assert_eq!(self.thread, std::thread::current().id()); Ok(None) }
        fn transmit(&mut self, _: &[u8]) -> std::io::Result<TxOutcome> { assert_eq!(self.thread, std::thread::current().id()); Ok(TxOutcome::Submitted) }
    }
    impl Drop for LocalIo { fn drop(&mut self) { assert_eq!(self.thread, std::thread::current().id()); self.dropped.send(()).unwrap(); } }
    let (orig, (dropped, obs), reclaims) = (std::thread::current().id(), mpsc::sync_channel(1), Arc::new(AtomicUsize::new(0)));
    let rec = reclaims.clone();
    let rt = Runtime::spawn(move || {
        assert_ne!(orig, std::thread::current().id());
        let mut cfg = SocketConfig::new("external", Ipv4Addr::new(10, 73, 0, 2), 128 << 20); cfg.io.prefix = Some(24);
        Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(LocalIo { thread: std::thread::current().id(), _local: std::rc::Rc::new(()), dropped, reclaims }), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })
    }).unwrap();
    assert!(rt.call(0, Op::New(SOCK_NONBLOCK)).unwrap().value > 0); rt.stop();
    obs.recv_timeout(std::time::Duration::from_secs(2)).unwrap(); assert!(rec.load(Ordering::Relaxed) > 0);
}
