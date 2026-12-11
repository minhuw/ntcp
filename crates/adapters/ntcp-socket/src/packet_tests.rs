// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
use crate::packet_profile::Profile;
use crate::packet_test::Options;
use ntcp::wire::{self, ACK, FIN, PSH, RST, SYN};
use std::net::{Ipv4Addr, SocketAddr};

fn local() -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 1)
}
fn remote() -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 2)
}
fn packet_owner(profile: Profile, options: Options) -> Owner {
    let mut owner = Owner::packet_with_options((local(), profile), options).unwrap();
    owner.test_now = Some(1000);
    owner
}
fn ipv4_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    header: wire::Header,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let ip = ntcp::IpMetadata {
        source: src.into(),
        destination: dst.into(),
    };
    let mut tcp = [0; 2048];
    let n = wire::encode(ip, header, options, payload, &mut tcp).unwrap();
    let total_len = (20 + n) as u16;
    let mut pkt = vec![0; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let sum = ntcp_ip::checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&sum.to_be_bytes());
    pkt[20..].copy_from_slice(&tcp[..n]);
    pkt
}
fn parse_tcp(frame: &[u8]) -> wire::Segment<'_> {
    let pkt = crate::ip::parse(frame).unwrap();
    wire::parse(pkt.ip, pkt.payload).unwrap()
}
fn inject_and_service(owner: &mut Owner, frame: Vec<u8>) {
    owner.execute(0, Op::Inject(frame)).unwrap();
    let mut buf = vec![0; 65535];
    owner.receive_batch(&mut buf).unwrap();
    owner.service_egress().unwrap();
}
fn capture(owner: &mut Owner) -> Vec<u8> {
    owner.service_egress().unwrap();
    owner.execute(0, Op::Capture(BYTES)).unwrap().bytes
}
fn accept_connection(owner: &mut Owner, port: u16, peer_port: u16) -> (u64, u64, u32) {
    let listener = owner.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    owner
        .execute(listener, Op::Bind(SocketAddr::new(local().into(), port)))
        .unwrap();
    owner.execute(listener, Op::Listen(4)).unwrap();
    let syn = ipv4_tcp(
        remote(),
        local(),
        wire::Header {
            source_port: peer_port,
            destination_port: port,
            sequence: 100,
            acknowledgment: 0,
            flags: SYN,
            window: 65535,
            urgent_pointer: 0,
        },
        &[2, 4, 5, 180, 1, 3, 3, 0],
        &[],
    );
    inject_and_service(owner, syn);
    let syn_ack = capture(owner);
    let iss = parse_tcp(&syn_ack).header.sequence;
    let ack = ipv4_tcp(
        remote(),
        local(),
        wire::Header {
            source_port: peer_port,
            destination_port: port,
            sequence: 101,
            acknowledgment: iss.wrapping_add(1),
            flags: ACK,
            window: 65535,
            urgent_pointer: 0,
        },
        &[],
        &[],
    );
    inject_and_service(owner, ack);
    let fd = owner
        .execute(listener, Op::Accept(SOCK_NONBLOCK))
        .unwrap()
        .value as u64;
    (listener, fd, iss)
}
fn conn_id(owner: &Owner, fd: u64) -> ConnectionId {
    match owner.sockets[&fd].handle {
        Handle::Connection(cid) => cid,
        _ => panic!("expected connection handle"),
    }
}

#[test]
fn default_pipeline_large_write_sndbuf_fits_original_budget() {
    for options in [
        Options::default(),
        Options { egress_capacity: 2, ..Options::default() },
        Options { egress_capacity: 32, ..Options::default() },
    ] {
        let mut owner = packet_owner(Profile::Baseline, options);
        assert!(owner.egress.is_some());
        let (_, fd, _) = accept_connection(&mut owner, 8080, 50000);
        let before = owner.endpoint.buffer_bytes();
        owner
            .execute(fd, Op::Set(SOL_SOCKET, SO_SNDBUF, 200_000))
            .unwrap();
        assert_eq!(
            owner.execute(fd, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value,
            400_000
        );
        assert_eq!(
            owner.endpoint.buffer_capacities(conn_id(&owner, fd)).unwrap(),
            (400_000, 65535)
        );
        assert!(owner.endpoint.buffer_bytes() <= 32 * 1024 * 1024);
        assert_eq!(owner.endpoint.buffer_bytes(), before);
    }
}

#[test]
fn default_egress_keeps_two_held_flows_independent() {
    assert_eq!(Options::default().egress_capacity, 2);
    let mut owner = packet_owner(
        Profile::Baseline,
        Options { queue_capacity: 1, ..Options::default() },
    );
    let (_, a, _) = accept_connection(&mut owner, 8080, 50000);
    let (_, b, _) = accept_connection(&mut owner, 8081, 50001);
    let (aid, bid) = (conn_id(&owner, a), conn_id(&owner, b));
    owner.execute(a, Op::Write(vec![7; 4380])).unwrap();
    owner.service_egress().unwrap();
    assert!(owner.endpoint.is_output_reserved(aid));
    owner.execute(b, Op::Write(vec![8; 1460])).unwrap();
    owner.service_egress().unwrap();
    assert!(owner.endpoint.is_output_reserved(aid) && owner.endpoint.is_output_reserved(bid));
    let bport = owner.endpoint.tuple(bid).unwrap().local.port();
    let mut progressed = false;
    for _ in 0..4 {
        let pkt = owner.execute(0, Op::Capture(BYTES)).unwrap().bytes;
        if parse_tcp(&pkt).header.source_port == bport {
            assert!(owner.endpoint.is_output_reserved(aid));
            progressed = true;
            break;
        }
        owner.test_now = Some(owner.now() + 1000);
        owner.service_egress().unwrap();
    }
    assert!(progressed, "B must transmit while A still has held output");
}

#[test]
fn ip_options_tos_df_ttl_listener_inheritance_and_dont_startup_identification() {
    let mut owner = packet_owner(Profile::Baseline, Options::default());
    let fd = owner.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    owner.execute(fd, Op::Set(IPPROTO_IP, IP_TOS, 0xb8 | 0x03)).unwrap();
    owner.execute(fd, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT)).unwrap();
    assert_eq!(owner.execute(fd, Op::Get(IPPROTO_IP, IP_TOS)).unwrap().value, 0xb8);
    assert_eq!(
        owner.execute(fd, Op::Get(IPPROTO_IP, IP_MTU_DISCOVER)).unwrap().value,
        IP_PMTUDISC_DONT
    );
    assert_eq!(
        owner.execute(fd, Op::Connect(SocketAddr::new(remote().into(), 8080))).unwrap_err(),
        EINPROGRESS
    );
    let syn = capture(&mut owner);
    // DSCP 0xb8 preserved with ECN bits cleared; DF cleared with leased ID.
    assert_eq!(syn[1], 0xb8);
    assert_eq!(syn[6] & 0x40, 0);

    // Listener IP_TOS/IP_MTU_DISCOVER inherit onto accepted children.
    let listener = owner.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    owner.execute(listener, Op::Set(IPPROTO_IP, IP_TOS, 0x28)).unwrap();
    owner.execute(listener, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)).unwrap();
    owner.execute(listener, Op::Bind(SocketAddr::new(local().into(), 9090))).unwrap();
    owner.execute(listener, Op::Listen(2)).unwrap();
    let incoming = ipv4_tcp(
        remote(),
        local(),
        wire::Header {
            source_port: 51000,
            destination_port: 9090,
            sequence: 50,
            acknowledgment: 0,
            flags: SYN,
            window: 65535,
            urgent_pointer: 0,
        },
        &[],
        &[],
    );
    inject_and_service(&mut owner, incoming);
    let syn_ack = capture(&mut owner);
    assert_eq!(syn_ack[1], 0x28);
    assert_ne!(syn_ack[6] & 0x40, 0);
}

#[test]
fn shutdown_modes_unread_close_reset_and_send_fault_precedence() {
    let mut owner = packet_owner(Profile::Baseline, Options::default());
    let (_, fd, iss) = accept_connection(&mut owner, 8080, 50000);
    // Deliver unread bytes, then close: unread data causes RST.
    let data = ipv4_tcp(
        remote(),
        local(),
        wire::Header {
            source_port: 50000,
            destination_port: 8080,
            sequence: 101,
            acknowledgment: iss.wrapping_add(1),
            flags: ACK | PSH,
            window: 65535,
            urgent_pointer: 0,
        },
        &[],
        b"unread",
    );
    inject_and_service(&mut owner, data);
    let _ = owner.execute(0, Op::Capture(BYTES));
    owner.execute(fd, Op::Close).unwrap();
    let rst = capture(&mut owner);
    assert_ne!(parse_tcp(&rst).header.flags & RST, 0);

    // SHUT_WR emits FIN, then invalid send pointer fails with EPIPE before EFAULT.
    let (_, fd2, _) = accept_connection(&mut owner, 8081, 50001);
    owner.execute(fd2, Op::Shutdown(SHUT_WR)).unwrap();
    let fin = capture(&mut owner);
    assert_ne!(parse_tcp(&fin).header.flags & FIN, 0);
    assert_eq!(
        owner.execute(fd2, Op::Send(vec![(1, 4)], 0)).unwrap_err(),
        EPIPE
    );
}

#[test]
fn copied_zerocopy_completions_coalesce_and_pending_close_cancels() {
    let mut owner = packet_owner(Profile::Baseline, Options::default());
    let (listener, fd, _) = accept_connection(&mut owner, 8080, 50000);
    owner.execute(fd, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    let payload = [42u8; 64];
    for _ in 0..3 {
        assert_eq!(
            owner
                .execute(fd, Op::Send(vec![(payload.as_ptr() as usize, payload.len())], MSG_ZEROCOPY))
                .unwrap()
                .value,
            64
        );
    }
    let ranges: Vec<_> = owner.sockets[&fd]
        .completions
        .iter()
        .filter_map(Completion::range)
        .collect();
    assert_eq!(ranges, vec![(0, 2)]);

    // Explicit close cancels pending accept waiter with EBADF cleanly.
    let (tx, rx) = mpsc::sync_channel(1);
    owner.pending.push_back(Request {
        id: listener,
        op: Op::Wait(Box::new(Op::Accept(0)), None),
        reply: tx,
        deadline: None,
        send: None,
        closing: None,
    });
    owner.execute(listener, Op::Close).unwrap();
    assert_eq!(rx.recv().unwrap().unwrap_err(), EBADF);
}

#[test]
fn runtime_packet_thread_injects_captures_and_stops_cleanly() {
    let rt = Runtime::packet_with_options((local(), Profile::Baseline), Options::default()).unwrap();
    let fd = rt.call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    rt.call(fd, Op::Bind(SocketAddr::new(local().into(), 8088))).unwrap();
    rt.call(fd, Op::Listen(4)).unwrap();
    assert_eq!(rt.call(0, Op::Capture(BYTES)).unwrap_err(), EAGAIN);
    let syn = ipv4_tcp(
        remote(),
        local(),
        wire::Header {
            source_port: 55000,
            destination_port: 8088,
            sequence: 7,
            acknowledgment: 0,
            flags: SYN,
            window: 65535,
            urgent_pointer: 0,
        },
        &[],
        &[],
    );
    rt.call(0, Op::Inject(syn)).unwrap();
    let mut got = None;
    for _ in 0..100 {
        if let Ok(reply) = rt.call(0, Op::Capture(BYTES)) {
            got = Some(reply.bytes);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let syn_ack = got.expect("SYN-ACK captured from owner thread");
    assert_eq!(parse_tcp(&syn_ack).header.flags & (SYN | ACK), SYN | ACK);
    rt.call(fd, Op::Close).unwrap();
    rt.stop();
}
