// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
use crate::packet_profile::Profile;
use crate::packet_test::Options;
use crate::test_support::{ipv4_tcp, parse_tcp};
use ntcp::wire::{self, ACK, FIN, PSH, RST, SYN};
use std::net::{Ipv4Addr, SocketAddr};

const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn packet_owner(profile: Profile, options: Options) -> Owner {
    let mut o = Owner::packet_with_options((LOCAL, profile), options).unwrap();
    o.test_now = Some(1000); o
}
fn inject_and_service(o: &mut Owner, frame: Vec<u8>) {
    o.execute(0, Op::Inject(frame)).unwrap();
    o.receive_batch(&mut vec![0; 65535]).unwrap();
    o.service_egress().unwrap();
}
fn capture(o: &mut Owner) -> Vec<u8> { o.service_egress().unwrap(); o.execute(0, Op::Capture(BYTES)).unwrap().bytes }
fn hdr(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8) -> wire::Header {
    wire::Header { source_port: sport, destination_port: dport, sequence: seq, acknowledgment: ack, flags, window: 65535, urgent_pointer: 0 }
}
fn accept_connection(o: &mut Owner, port: u16, peer_port: u16) -> (u64, u64, u32) {
    let l = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    o.execute(l, Op::Bind(SocketAddr::new(LOCAL.into(), port))).unwrap();
    o.execute(l, Op::Listen(4)).unwrap();
    inject_and_service(o, ipv4_tcp(REMOTE, LOCAL, hdr(peer_port, port, 100, 0, SYN), &[2, 4, 5, 180, 1, 3, 3, 0], &[]));
    let iss = parse_tcp(&capture(o)).1.header.sequence;
    inject_and_service(o, ipv4_tcp(REMOTE, LOCAL, hdr(peer_port, port, 101, iss.wrapping_add(1), ACK), &[], &[]));
    (l, o.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64, iss)
}
fn conn_id(o: &Owner, fd: u64) -> ConnectionId { let Handle::Connection(cid) = o.sockets[&fd].handle else { panic!() }; cid }

#[test]
fn default_pipeline_sndbuf_budget_and_independent_held_flows() {
    for options in [Options::default(), Options { egress_capacity: 32, ..Options::default() }] {
        let mut o = packet_owner(Profile::Baseline, options);
        let (_, fd, _) = accept_connection(&mut o, 8080, 50000);
        let before = o.endpoint.buffer_bytes();
        o.execute(fd, Op::Set(SOL_SOCKET, SO_SNDBUF, 200_000)).unwrap();
        assert_eq!((o.execute(fd, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value, o.endpoint.buffer_capacities(conn_id(&o, fd)).unwrap(), o.endpoint.buffer_bytes()), (400_000, (400_000, 65535), before));
    }
    assert_eq!(Options::default().egress_capacity, 2);
    let mut o = packet_owner(Profile::Baseline, Options { queue_capacity: 1, ..Options::default() });
    let ((_, a, _), (_, b, _)) = (accept_connection(&mut o, 8080, 50000), accept_connection(&mut o, 8081, 50001));
    let (aid, bid) = (conn_id(&o, a), conn_id(&o, b));
    o.execute(a, Op::Write(vec![7; 4380])).unwrap(); o.service_egress().unwrap();
    o.execute(b, Op::Write(vec![8; 1460])).unwrap(); o.service_egress().unwrap();
    assert!(o.endpoint.is_output_reserved(aid) && o.endpoint.is_output_reserved(bid));
    let (bport, mut progressed) = (o.endpoint.tuple(bid).unwrap().local.port(), false);
    for _ in 0..4 {
        let pkt = o.execute(0, Op::Capture(BYTES)).unwrap().bytes;
        if parse_tcp(&pkt).1.header.source_port == bport { assert!(o.endpoint.is_output_reserved(aid)); progressed = true; break; }
        o.test_now = Some(o.now() + 1000); o.service_egress().unwrap();
    }
    assert!(progressed);
}

#[test]
fn ip_options_shutdown_zerocopy_and_runtime_packet_thread() {
    // IP_TOS & IP_PMTUDISC_DONT on active SYN and listener inheritance on SYN-ACK.
    let mut o = packet_owner(Profile::Baseline, Options::default());
    let fd = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    o.execute(fd, Op::Set(IPPROTO_IP, IP_TOS, 0xb8 | 0x03)).unwrap();
    o.execute(fd, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT)).unwrap();
    assert_eq!((o.execute(fd, Op::Get(IPPROTO_IP, IP_TOS)).unwrap().value, o.execute(fd, Op::Get(IPPROTO_IP, IP_MTU_DISCOVER)).unwrap().value), (0xb8, IP_PMTUDISC_DONT));
    assert_eq!(o.execute(fd, Op::Connect(SocketAddr::new(REMOTE.into(), 8080))).unwrap_err(), EINPROGRESS);
    let syn = capture(&mut o);
    assert_eq!((syn[1], syn[6] & 0x40), (0xb8, 0));

    let l = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    o.execute(l, Op::Set(IPPROTO_IP, IP_TOS, 0x28)).unwrap();
    o.execute(l, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)).unwrap();
    o.execute(l, Op::Bind(SocketAddr::new(LOCAL.into(), 9090))).unwrap(); o.execute(l, Op::Listen(2)).unwrap();
    inject_and_service(&mut o, ipv4_tcp(REMOTE, LOCAL, hdr(51000, 9090, 50, 0, SYN), &[], &[]));
    let syn_ack = capture(&mut o);
    assert!(syn_ack[1] == 0x28 && syn_ack[6] & 0x40 != 0);

    // Unread close -> RST; SHUT_WR -> FIN + EPIPE before EFAULT; ZC coalesce & close cancels accept.
    let (l2, fd1, iss) = accept_connection(&mut o, 8080, 50000);
    inject_and_service(&mut o, ipv4_tcp(REMOTE, LOCAL, hdr(50000, 8080, 101, iss.wrapping_add(1), ACK | PSH), &[], b"unread"));
    let _ = o.execute(0, Op::Capture(BYTES));
    o.execute(fd1, Op::Close).unwrap();
    assert_ne!(parse_tcp(&capture(&mut o)).1.header.flags & RST, 0);

    let (_, fd2, _) = accept_connection(&mut o, 8081, 50001);
    o.execute(fd2, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let payload = [42u8; 64];
    for _ in 0..3 { assert_eq!(o.execute(fd2, Op::Send(vec![(payload.as_ptr() as usize, 64)], MSG_ZEROCOPY)).unwrap().value, 64); }
    assert_eq!(o.sockets[&fd2].completions.iter().filter_map(Completion::range).collect::<Vec<_>>(), [(0, 2)]);
    o.execute(fd2, Op::Shutdown(SHUT_WR)).unwrap();
    assert!(parse_tcp(&capture(&mut o)).1.header.flags & FIN != 0 && o.execute(fd2, Op::Send(vec![(1, 4)], 0)).unwrap_err() == EPIPE);
    let (tx, rx) = mpsc::sync_channel(1);
    o.pending.push_back(Request { id: l2, op: Op::Wait(Box::new(Op::Accept(0)), None), reply: tx, deadline: None, send: None, closing: None });
    o.execute(l2, Op::Close).unwrap();
    assert_eq!(rx.recv().unwrap().unwrap_err(), EBADF);

    // Packet runtime thread injects, captures, and stops cleanly.
    let rt = Runtime::packet_with_options((LOCAL, Profile::Baseline), Options::default()).unwrap();
    let fd = rt.call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    rt.call(fd, Op::Bind(SocketAddr::new(LOCAL.into(), 8088))).unwrap(); rt.call(fd, Op::Listen(4)).unwrap();
    assert_eq!(rt.call(0, Op::Capture(BYTES)).unwrap_err(), EAGAIN);
    rt.call(0, Op::Inject(ipv4_tcp(REMOTE, LOCAL, hdr(55000, 8088, 7, 0, SYN), &[], &[]))).unwrap();
    let syn_ack = (0..100).find_map(|_| rt.call(0, Op::Capture(BYTES)).ok().map(|r| r.bytes).or_else(|| { std::thread::sleep(std::time::Duration::from_millis(5)); None })).expect("SYN-ACK");
    assert_eq!(parse_tcp(&syn_ack).1.header.flags & (SYN | ACK), SYN | ACK);
    rt.call(fd, Op::Close).unwrap(); rt.stop();
}
