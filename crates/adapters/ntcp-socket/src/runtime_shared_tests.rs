// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::super::tests::pair;
use super::*;
use crate::test_support::{MockIo, MockIoState};
use ntcp_io::{Payload, ZeroCopyCapabilities};
use std::sync::{Arc, Mutex};

type Shared = Arc<Mutex<MockIoState>>;

fn attach(owner: &mut Owner, packet_limit: usize, segments: usize) -> Shared {
    let state = Arc::new(Mutex::new(MockIoState {
        layer: Some(ntcp_io::PacketLayer::Ethernet),
        max_packet_len: Some(2048),
        zero_copy: Some(ZeroCopyCapabilities { max_payload_segments: segments, max_packet_len: packet_limit }),
        zc_flatten_to_sent: false,
        ..Default::default()
    }));
    owner.ports[0].ethernet = Some(EthernetBackend {
        io: Box::new(MockIo(state.clone())),
        local: [2; 6],
        next_hop: Some([4; 6]),
        next_cookie: 1,
        pending: Vec::with_capacity(timestamps::PHASES),
        cancelled: Vec::new(),
    });
    owner.enable_egress(4, None).unwrap();
    state
}

fn cid(a: &Owner, id: u64) -> ConnectionId {
    let Handle::Connection(cid) = a.sockets[&id].handle else { panic!() };
    cid
}

fn drain_wire(state: &Shared, to: &mut Owner) {
    for pkt in &state.lock().unwrap().held_zc {
        let mut wire = pkt.header.clone();
        for part in &pkt.payload {
            wire.extend_from_slice(part.as_slice());
        }
        let (_, total) = ntcp_ip::ipv4_bounds(&wire[14..]).unwrap();
        let ip = ntcp_ip::parse(&wire[14..14 + total], false).unwrap();
        to.input(to.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    }
}

fn req(id: u64, op: Op) -> (Request, mpsc::Receiver<Result<Reply>>) {
    let (reply, rx) = mpsc::sync_channel(1);
    (Request { id, op, reply, deadline: None, send: None, closing: None }, rx)
}

fn try_send_zc(a: &mut Owner, id: u64, sources: Vec<(usize, usize)>) -> Result<i32> {
    let (mut r, rx) = req(id, Op::Send(sources, MSG_ZEROCOPY));
    for _ in 0..2 * BUDGET {
        if a.service(&mut r) {
            return rx.recv().unwrap().map(|rep| rep.value);
        }
    }
    panic!("bounded send did not finish");
}

#[test]
fn registered_send_waits_for_ack_and_async_backend_reclaim() {
    let (mut a, mut b, client, server, _) = pair();
    let state = attach(&mut a, 2048, 4);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    let data: Vec<u8> = (0..1777).map(|n| (n % 251) as u8).collect();
    let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
    let ptr = reg.as_slice().as_ptr();
    assert_ne!(ptr, data.as_ptr());
    let srcs = vec![(ptr as usize, 503), (ptr.wrapping_add(503) as usize, data.len() - 503)];
    assert_eq!(try_send_zc(&mut a, client, srcs).unwrap(), data.len() as i32);
    assert!(a.sockets[&client].completions.is_empty());
    assert_eq!(a.sockets[&client].zc_reserved, 1);
    state.lock().unwrap().block = true;
    a.service_egress().unwrap();
    assert!(state.lock().unwrap().held_zc.is_empty());
    assert!(a.egress.as_ref().unwrap().has_held());
    state.lock().unwrap().block = false;
    a.advance_clock(2_000);
    a.service_egress().unwrap();
    {
        let mut off = 0;
        for part in state.lock().unwrap().held_zc.iter().flat_map(|p| &p.payload) {
            assert_eq!(part.as_slice().as_ptr(), ptr.wrapping_add(off));
            off += part.len();
        }
        assert_eq!(off, data.len());
    }
    drop(reg); // accepted references remain valid after unregistering
    drain_wire(&state, &mut b);
    b.advance_clock(210_000);
    b.endpoint.on_timeout(b.now(), BUDGET).unwrap();
    for _ in 0..BUDGET {
        let mut bytes = [0; 2048];
        let Some(tx) = b.endpoint.poll_transmit(b.now(), &mut bytes, BUDGET).unwrap().packet else { break };
        a.input(a.now(), tx.ip, tx.dscp << 2 | tx.ecn, &bytes[..tx.len]).unwrap();
    }
    assert_eq!(b.execute(server, Op::Read(BYTES)).unwrap().bytes, data);
    assert_eq!(a.endpoint.acknowledged(cid(&a, client)), Ok(data.len() as u64));
    a.collect_zero_copy();
    assert!(a.sockets[&client].completions.is_empty());
    state.lock().unwrap().held_zc.clear();
    a.collect_zero_copy();
    assert_eq!(a.sockets[&client].zc_reserved, 0);
    assert_eq!(a.sockets[&client].completions.front(), Some(&Completion::SharedZeroCopy(0, 0, false)));
    assert_eq!(a.execute(client, Op::ErrorQueueTo(1)).unwrap_err(), EFAULT);
    assert_eq!(a.sockets[&client].completions.len(), 1);
    let mut control = [0u8; 128];
    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len();
    a.execute(client, Op::ErrorQueueTo(&mut msg as *mut _ as usize)).unwrap();
    let start = std::mem::size_of::<cmsghdr>();
    assert_eq!((control[start + 4], control[start + 6]), (5, 0)); // SO_EE_ORIGIN_ZEROCOPY, not COPIED
    assert_eq!(msg.msg_flags & MSG_ERRQUEUE, MSG_ERRQUEUE);
    assert!(a.sockets[&client].completions.is_empty());
}

#[test]
fn registered_abort_early_reclaim_unregistered_and_mixed_iovecs() {
    // Reclaim before vs after abort, plus unregistered pointer stays copied.
    for early_reclaim in [false, true] {
        let (mut a, _, client, _, _) = pair();
        let state = attach(&mut a, 2048, 4);
        a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
        let reg = crate::RegisteredPayload::register(Payload::from_vec(vec![9; 100])).unwrap();
        let addr = reg.as_slice().as_ptr() as usize;
        assert_eq!(try_send_zc(&mut a, client, vec![(addr, 100)]).unwrap(), 100);
        a.service_egress().unwrap();
        assert!(!state.lock().unwrap().held_zc.is_empty());
        if early_reclaim {
            state.lock().unwrap().held_zc.clear();
            a.collect_zero_copy();
            assert!(a.sockets[&client].completions.is_empty());
            a.endpoint.abort(cid(&a, client)).unwrap();
        } else {
            a.endpoint.abort(cid(&a, client)).unwrap();
            a.collect_zero_copy();
            assert!(a.sockets[&client].completions.is_empty());
            state.lock().unwrap().held_zc.clear();
        }
        a.collect_zero_copy();
        assert_eq!(a.sockets[&client].completions.front(), Some(&Completion::SharedZeroCopy(0, 0, false)));
        if !early_reclaim {
            let (mut a, _, client, _, _) = pair();
            attach(&mut a, 2048, 4);
            a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
            assert_eq!(try_send_zc(&mut a, client, vec![(addr, 100)]).unwrap(), 100);
            let copied = vec![3; 71];
            assert_eq!(try_send_zc(&mut a, client, vec![(copied.as_ptr() as usize, 71)]).unwrap(), 71);
            assert_eq!(a.sockets[&client].completions.back(), Some(&Completion::ZeroCopy(1, 1)));
        }
    }
    // Mixed and faulted iovecs keep one id and truthful COPIED flag.
    for fault in [false, true] {
        let (mut a, _, client, _, _) = pair();
        let state = attach(&mut a, 2048, 4);
        a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
        a.execute(client, Op::Flags(F_SETFL, 0)).unwrap();
        let reg = crate::RegisteredPayload::register(Payload::from_vec(vec![8; 100])).unwrap();
        let ptr = reg.as_slice().as_ptr();
        let ord = [3u8; 23];
        let srcs = vec![(ptr as usize, 37), (if fault { 1 } else { ord.as_ptr() as usize }, 23), (ptr.wrapping_add(37) as usize, 40)];
        let (mut r, rx) = req(client, Op::Wait(Box::new(Op::Send(srcs, MSG_ZEROCOPY)), None));
        for _ in 0..BUDGET {
            if a.service(&mut r) { break; }
        }
        assert_eq!(rx.try_recv().unwrap().unwrap().value, if fault { 37 } else { 100 });
        assert_eq!((a.sockets[&client].zc_next, a.sockets[&client].zc_reserved), (1, 1));
        a.service_egress().unwrap();
        a.endpoint.abort(cid(&a, client)).unwrap();
        a.collect_zero_copy();
        assert!(a.sockets[&client].completions.is_empty());
        state.lock().unwrap().held_zc.clear();
        a.collect_zero_copy();
        assert_eq!(a.sockets[&client].completions.front(), Some(&Completion::SharedZeroCopy(0, 0, !fault)));
        assert_eq!(a.sockets[&client].zc_reserved, 0);
    }
}

#[test]
fn external_backend_is_created_used_and_dropped_on_owner_thread() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct LocalIo { thread: std::thread::ThreadId, _local: std::rc::Rc<()>, dropped: mpsc::SyncSender<()>, reclaims: Arc<AtomicUsize> }
    impl PacketIo for LocalIo {
        fn reclaim_transmit(&mut self, budget: usize) -> std::io::Result<usize> {
            assert_eq!((self.thread, budget), (std::thread::current().id(), BUDGET));
            self.reclaims.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        }
        fn layer(&self) -> ntcp_io::PacketLayer { ntcp_io::PacketLayer::Ethernet }
        fn local_ip_mtu(&self) -> std::io::Result<Option<u32>> { Ok(Some(1500)) }
        fn max_packet_len(&self) -> Option<usize> { Some(1514) }
        fn receive(&mut self, _: &mut [u8]) -> std::io::Result<Option<usize>> {
            assert_eq!(self.thread, std::thread::current().id());
            Ok(None)
        }
        fn transmit(&mut self, _: &[u8]) -> std::io::Result<TxOutcome> {
            assert_eq!(self.thread, std::thread::current().id());
            Ok(TxOutcome::Submitted)
        }
    }
    impl Drop for LocalIo {
        fn drop(&mut self) {
            assert_eq!(self.thread, std::thread::current().id());
            self.dropped.send(()).unwrap();
        }
    }
    let original = std::thread::current().id();
    let (dropped, observed) = mpsc::sync_channel(1);
    let reclaims = Arc::new(AtomicUsize::new(0));
    let reclaimed = reclaims.clone();
    let rt = Runtime::spawn(move || {
        assert_ne!(original, std::thread::current().id());
        let mut cfg = SocketConfig::new("external", Ipv4Addr::new(10, 73, 0, 2));
        cfg.io.prefix = Some(24);
        let io = LocalIo { thread: std::thread::current().id(), _local: std::rc::Rc::new(()), dropped, reclaims };
        Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })
    }, false).unwrap();
    assert!(rt.call(0, Op::New(SOCK_NONBLOCK)).unwrap().value > 0);
    rt.stop();
    observed.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert!(reclaimed.load(Ordering::Relaxed) > 0);
}

#[test]
fn concurrent_sends_packet_bound_and_iov_max_spans() {
    // Concurrent logical sends + option clone preserve zc_leases capacity.
    let (mut a, _, client, _, _) = pair();
    attach(&mut a, 2048, 4);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(client, Op::Flags(F_SETFL, 0)).unwrap();
    let reg = crate::RegisteredPayload::register(Payload::from_vec(vec![8; 37])).unwrap();
    let mut pending: Vec<_> = (0..2).map(|_| {
        let (mut r, rx) = req(client, Op::Wait(Box::new(Op::Send(vec![(reg.as_slice().as_ptr() as usize, 37), (1, 1)], MSG_ZEROCOPY)), None));
        assert!(!a.service(&mut r));
        (r, rx)
    }).collect();
    assert_eq!(a.sockets[&client].zc_reserved, 2);
    assert!(a.sockets[&client].zc_leases.capacity() >= 2);
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    assert!(a.sockets[&client].zc_leases.capacity() >= 2);
    for (r, rx) in &mut pending {
        assert!(a.service(r));
        assert_eq!(rx.try_recv().unwrap().unwrap().value, 37);
    }
    assert_eq!(a.sockets[&client].zc_leases.len(), 2);
    a.endpoint.abort(cid(&a, client)).unwrap();
    a.collect_zero_copy();
    assert_eq!(a.sockets[&client].completions.front(), Some(&Completion::SharedZeroCopy(0, 1, false)));
    assert_eq!(a.sockets[&client].zc_reserved, 0);

    // Packet bound clips selection before submission while keeping exact pointers.
    let (mut a, _, client, _, _) = pair();
    let state = attach(&mut a, 512, 4);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    let reg = crate::RegisteredPayload::register(Payload::from_vec(vec![8; 1000])).unwrap();
    let ptr = reg.as_slice().as_ptr();
    assert_eq!(try_send_zc(&mut a, client, vec![(ptr as usize, 1000)]).unwrap(), 1000);
    a.service_egress().unwrap();
    let mut off = 0;
    for pkt in &state.lock().unwrap().held_zc {
        assert!(pkt.checked_len().unwrap() <= 512);
        for part in &pkt.payload {
            assert_eq!(part.as_slice().as_ptr(), ptr.wrapping_add(off));
            off += part.len();
        }
    }
    assert_eq!(off, 1000);

    // Registered iovecs take at most MAX_SHARED_SEGMENTS spans; copied bytes take none.
    let (mut a, _, client, _, _) = pair();
    attach(&mut a, 2048, 4096);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let max = ntcp::Endpoint::MAX_SHARED_SEGMENTS;
    let reg = crate::RegisteredPayload::register(Payload::from_vec(vec![9; 2 * max + 4])).unwrap();
    let addr = reg.as_slice().as_ptr() as usize;
    let mut queued = 0;
    while queued < max {
        let n = try_send_zc(&mut a, client, (queued..max).map(|n| (addr + 2 * n, 1)).collect()).unwrap();
        assert!(n > 0);
        queued += n as usize;
    }
    assert_eq!(queued, max);
    assert_eq!(try_send_zc(&mut a, client, vec![(addr + 2 * max, 1)]), Err(EINVAL));
    let copied = [5u8; 3];
    assert_eq!(try_send_zc(&mut a, client, vec![(copied.as_ptr() as usize, 3)]).unwrap(), 3);
}
