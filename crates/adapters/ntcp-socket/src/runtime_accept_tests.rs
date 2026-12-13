// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::super::tests::{new, pair, poll_packet, pump};
use super::*;
use crate::test_support::{MockIo, MockIoState, parse_tcp};
use std::sync::{Arc, Mutex};

// Establish before enabling egress: the held packet is a data ACK, not SYN-ACK.
fn held_child(siblings: usize, flags: i32) -> (Owner, u64, ConnectionId, Arc<Mutex<MockIoState>>) {
    let (mut a, mut b, _, _, listener) = pair();
    let now = a.now().max(b.now()).max(1_000_000);
    a.test_now = Some(now);
    b.test_now = Some(now);
    b.sockets.get_mut(&listener).unwrap().flags = flags;
    let mut clients = Vec::new();
    for _ in 0..=siblings {
        let client = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(client, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        pump(&mut a, &mut b);
        clients.push(client);
    }
    let cid = b.endpoint.connection_id(ntcp::Tuple {
        local: "10.73.0.3:16379".parse().unwrap(),
        remote: a.sockets[&clients[0]].local.unwrap(),
    }).unwrap();
    assert_eq!(b.endpoint.state(cid), Ok(State::Established));
    assert_ne!(b.execute(listener, Op::Ready).unwrap().value & EPOLLIN, 0);
    let state = Arc::new(Mutex::new(MockIoState { layer: Some(ntcp_io::PacketLayer::Ethernet), block: true, ..Default::default() }));
    b.ports[0].ethernet = Some(EthernetBackend {
        io: Box::new(MockIo(state.clone())),
        local: [2; 6],
        next_hop: Some([4; 6]),
        next_cookie: 1,
        pending: Vec::new(),
        cancelled: Vec::new(),
    });
    b.enable_egress(4, None).unwrap();
    a.execute(clients[0], Op::Write(vec![7; 10])).unwrap();
    let bytes = poll_packet(&mut a).unwrap();
    let ip = ntcp_ip::parse(&bytes, false).unwrap();
    b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    b.test_now = Some(b.now() + 250_000);
    b.endpoint.on_timeout(b.now(), BUDGET).unwrap();
    b.service_egress().unwrap();
    assert!(b.endpoint.is_output_reserved(cid));
    assert_ack_attempts(&state, 1);
    (b, listener, cid, state)
}

fn assert_ack_attempts(state: &Arc<Mutex<MockIoState>>, expected: usize) {
    let s = state.lock().unwrap();
    assert_eq!(s.output_calls, expected);
    for frame in &s.offered {
        let eth = ntcp_ethernet::parse_ethernet(frame).unwrap();
        let (_, tcp) = parse_tcp(eth.payload);
        assert_eq!(tcp.header.flags, ntcp::wire::ACK);
        assert!(tcp.payload.is_empty());
    }
}

fn accept_one(b: &mut Owner, listener: u64) -> u64 {
    let (reply, rx) = mpsc::sync_channel(1);
    let mut req = Request {
        id: listener,
        op: Op::Wait(Box::new(Op::Accept(SOCK_NONBLOCK)), None),
        reply,
        deadline: None,
        send: None,
        closing: None,
    };
    assert!(b.service(&mut req));
    rx.recv().unwrap().unwrap().value as u64
}

// c151: a child whose ACK the backend holds is accepted at once (nonblocking or
// blocking), in order, and the ACK leaves once the backend has room.
#[test]
fn held_ack_accept_takes_children_immediately_in_order_and_drains() {
    for flags in [SOCK_NONBLOCK, 0] {
        let (mut b, listener, cid, backend) = held_child(0, flags);
        let accepted = accept_one(&mut b, listener);
        assert!(matches!(b.sockets[&accepted].handle, Handle::Connection(id) if id == cid));
        assert_eq!(b.execute(listener, Op::Accept(0)).unwrap_err(), EAGAIN);
        assert_eq!(b.execute(listener, Op::Ready).unwrap().value & EPOLLIN, 0);
        assert!(b.endpoint.is_output_reserved(cid));
        assert_eq!(engine(EndpointError::OutputReserved), EINVAL);
        backend.lock().unwrap().block = false;
        b.test_now = Some(b.now() + 1000);
        b.service_egress().unwrap();
        assert!(!b.endpoint.is_output_reserved(cid));
        assert_ack_attempts(&backend, 2);
    }
    let (mut b, listener, held, _) = held_child(1, SOCK_NONBLOCK);
    let sibling = *b.child_timeouts.keys().find(|&&cid| cid != held).unwrap();
    assert!(!b.endpoint.is_output_reserved(sibling));
    for expected in [held, sibling] {
        let accepted = accept_one(&mut b, listener);
        assert!(matches!(b.sockets[&accepted].handle, Handle::Connection(id) if id == expected));
    }
    assert!(b.endpoint.is_output_reserved(held));
    assert_eq!(b.execute(listener, Op::Accept(0)).unwrap_err(), EAGAIN);
}
