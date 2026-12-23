// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::super::tests::{new, pair, poll_packet, pump};
use super::*;
use crate::test_support::{MockIo, MockIoState, parse_tcp};
use std::sync::{Arc, Mutex};

fn held_child(siblings: usize, flags: i32) -> (Owner, u64, ConnectionId, Arc<Mutex<MockIoState>>) {
    let (mut a, mut b, _, _, l) = pair();
    let now = a.now().max(b.now()).max(1_000_000);
    (a.test_now, b.test_now) = (Some(now), Some(now));
    b.sockets.get_mut(&l).unwrap().flags = flags;
    let cs: Vec<_> = (0..=siblings).map(|_| {
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        pump(&mut a, &mut b); c
    }).collect();
    let cid = b.endpoint.connection_id(ntcp::Tuple { local: "10.73.0.3:16379".parse().unwrap(), remote: a.sockets[&cs[0]].local.unwrap() }).unwrap();
    let st = Arc::new(Mutex::new(MockIoState { layer: Some(ntcp_io::PacketLayer::Ethernet), block: true, ..Default::default() }));
    b.ports[0].ethernet = Some(EthernetBackend { io: Box::new(MockIo(st.clone())), local: [2; 6], next_hop: Some([4; 6]), next_cookie: 1, pending: Vec::new(), cancelled: Vec::new() });
    b.enable_egress(4, None).unwrap();
    a.execute(cs[0], Op::Write(vec![7; 10])).unwrap();
    let bytes = poll_packet(&mut a).unwrap();
    let ip = ntcp_ip::parse(&bytes, false).unwrap();
    b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    b.test_now = Some(b.now() + 250_000); b.endpoint.on_timeout(b.now(), BUDGET).unwrap(); b.service_egress().unwrap();
    assert!(b.endpoint.is_output_reserved(cid));
    (b, l, cid, st)
}

#[test]
fn held_ack_accept_takes_children_immediately_in_order_and_drains() {
    let accept_one = |b: &mut Owner, l: u64| {
        let (reply, rx) = mpsc::sync_channel(1);
        let mut req = Request { id: l, op: Op::Wait(Box::new(Op::Accept(SOCK_NONBLOCK)), None), reply, deadline: None, send: None, closing: None, waiter: None };
        assert!(b.service(&mut req)); rx.recv().unwrap().unwrap().value as u64
    };
    let check_acks = |st: &Arc<Mutex<MockIoState>>, n: usize| {
        let s = st.lock().unwrap(); assert_eq!(s.output_calls, n);
        for f in &s.offered { let (_, t) = parse_tcp(ntcp_ethernet::parse_ethernet(f).unwrap().payload); assert!(t.header.flags == ntcp::wire::ACK && t.payload.is_empty()); }
    };
    for flags in [SOCK_NONBLOCK, 0] {
        let (mut b, l, cid, st) = held_child(0, flags);
        check_acks(&st, 1);
        let acc = accept_one(&mut b, l);
        assert!(matches!(b.sockets[&acc].handle, Handle::Connection(id) if id == cid) && b.execute(l, Op::Accept(0)).unwrap_err() == EAGAIN && b.endpoint.is_output_reserved(cid) && engine(EndpointError::OutputReserved) == EINVAL);
        st.lock().unwrap().block = false; b.test_now = Some(b.now() + 1000); b.service_egress().unwrap();
        assert!(!b.endpoint.is_output_reserved(cid)); check_acks(&st, 2);
    }
    let (mut b, l, held, _) = held_child(1, SOCK_NONBLOCK);
    let sib = *b.child_timeouts.keys().find(|&&cid| cid != held).unwrap();
    for exp in [held, sib] { let acc = accept_one(&mut b, l); assert!(matches!(b.sockets[&acc].handle, Handle::Connection(id) if id == exp)); }
    assert!(b.endpoint.is_output_reserved(held) && b.execute(l, Op::Accept(0)).unwrap_err() == EAGAIN);
}
