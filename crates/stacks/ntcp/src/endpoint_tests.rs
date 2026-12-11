extern crate std;

use crate::test_support::Rng;
use crate::wire;
use crate::*;
use std::{vec, vec::Vec};

// Synthetic documentation networks only; this is a test policy, not runtime configuration.
fn test_policy(request: AddressValidation) -> bool {
    test_subnet_policy(24)(request)
}

fn test_subnet_policy(prefix: u8) -> impl Fn(AddressValidation) -> bool {
    assert!(prefix <= 32);
    move |request| {
        let valid = |address: core::net::IpAddr| match address {
            core::net::IpAddr::V4(ip) => {
                ip.octets()[..3] == [192, 0, 2]
                    && (prefix > 30
                        || u32::from(ip)
                            != (u32::from_be_bytes([192, 0, 2, 254]) | (u32::MAX >> prefix)))
            }
            core::net::IpAddr::V6(ip) => ip.segments()[..2] == [0x2001, 0xdb8],
        };
        match request {
            AddressValidation::Bind { local } => local.is_unspecified() || valid(local),
            AddressValidation::Open { local, remote } => valid(local) && valid(remote),
            AddressValidation::Incoming {
                source,
                destination,
            } => valid(source) && valid(destination),
            AddressValidation::Route {
                source,
                destination,
                hop,
            } => valid(source) && valid(destination) && valid(hop),
        }
    }
}

fn sa(s: &str) -> core::net::SocketAddr {
    s.parse().unwrap()
}

fn port_addr(base: core::net::SocketAddr, port: u16) -> core::net::SocketAddr {
    core::net::SocketAddr::new(base.ip(), port)
}

fn ip_meta(src: core::net::SocketAddr, dst: core::net::SocketAddr) -> IpMetadata {
    IpMetadata {
        source: src.ip(),
        destination: dst.ip(),
    }
}

fn addresses() -> (core::net::SocketAddr, core::net::SocketAddr) {
    (sa("192.0.2.1:40000"), sa("192.0.2.2:8080"))
}

fn cli_tuple() -> Tuple {
    let (local, remote) = addresses();
    Tuple { local, remote }
}

fn srv_tuple() -> Tuple {
    let (local, remote) = addresses();
    Tuple {
        local: remote,
        remote: local,
    }
}

fn config() -> EndpointConfig {
    EndpointConfig {
        max_connections: 8,
        max_listeners: 2,
        connection: ConnectionConfig {
            mss: 64,
            send_capacity: 1024,
            receive_capacity: 1024,
            nagle: false,
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    }
}

fn ep(cfg: EndpointConfig, seed: u8) -> Endpoint {
    Endpoint::new(cfg, [seed; 32], 0, test_policy).unwrap()
}

fn pair_cfg(cfg: EndpointConfig) -> (Endpoint, Endpoint, ListenerId, ConnectionId) {
    let (local, remote) = addresses();
    let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2));
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(0, local, remote).unwrap();
    (a, b, listener, client)
}

fn endpoints() -> (Endpoint, Endpoint, ListenerId, ConnectionId) {
    pair_cfg(config())
}

fn est() -> (Endpoint, Endpoint, ListenerId, ConnectionId, ConnectionId) {
    est_cfg(config())
}

fn est_cfg(cfg: EndpointConfig) -> (Endpoint, Endpoint, ListenerId, ConnectionId, ConnectionId) {
    let (mut a, mut b, listener, client) = pair_cfg(cfg);
    pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    (a, b, listener, client, server)
}

fn packets(endpoint: &mut Endpoint, now: u64) -> Vec<(IpMetadata, Vec<u8>)> {
    let mut result = Vec::new();
    for _ in 0..256 {
        let mut bytes = [0; 2048];
        let output = endpoint.poll_transmit(now, &mut bytes, 16).unwrap();
        if let Some(packet) = output.packet {
            assert!(wire::parse(packet.ip, &bytes[..packet.len]).is_ok());
            result.push((packet.ip, bytes[..packet.len].to_vec()));
        }
        if !output.more_work {
            return result;
        }
    }
    panic!("endpoint failed to quiesce within its bounded flight");
}

fn deliver(endpoint: &mut Endpoint, now: u64, packets: Vec<(IpMetadata, Vec<u8>)>) {
    for (ip, bytes) in packets {
        endpoint.input(now, ip, &bytes).unwrap();
    }
}

fn pump(a: &mut Endpoint, b: &mut Endpoint, now: u64) {
    for _ in 0..128 {
        let (ab, ba) = (packets(a, now), packets(b, now));
        if ab.is_empty() && ba.is_empty() {
            return;
        }
        deliver(b, now, ab);
        deliver(a, now, ba);
    }
    panic!("unexpected infinite packet exchange");
}

fn tick(a: &mut Endpoint, b: &mut Endpoint, now: u64) {
    assert!(!a.on_timeout(now, 64).unwrap());
    assert!(!b.on_timeout(now, 64).unwrap());
    pump(a, b, now);
}

fn seg(p: &(IpMetadata, Vec<u8>)) -> wire::Segment<'_> {
    wire::parse(p.0, &p.1).unwrap()
}

fn hdr(p: &(IpMetadata, Vec<u8>)) -> wire::Header {
    seg(p).header
}

fn tx_seg(p: &(Transmit, Vec<u8>)) -> wire::Segment<'_> {
    wire::parse(p.0.ip, &p.1).unwrap()
}

fn raw_hdr(src: u16, dst: u16, seq: u32, ack: u32, flags: u8) -> wire::Header {
    wire::Header {
        source_port: src,
        destination_port: dst,
        sequence: seq,
        acknowledgment: ack,
        flags,
        window: 1024,
        urgent_pointer: 0,
    }
}

fn enc(ip: IpMetadata, header: wire::Header, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0; 64 + opts.len() + payload.len()];
    let len = wire::encode(ip, header, opts, payload, &mut buf).unwrap();
    buf.truncate(len);
    buf
}

fn poll_one(endpoint: &mut Endpoint, now: u64) -> Option<(Transmit, Vec<u8>)> {
    let mut bytes = [0; 2048];
    endpoint
        .poll_transmit(now, &mut bytes, 64)
        .unwrap()
        .packet
        .map(|p| (p, bytes[..p.len].to_vec()))
}

fn read_eq(endpoint: &mut Endpoint, id: ConnectionId, expected: &[u8]) {
    let mut buf = vec![0; expected.len().max(1) + 16];
    assert_eq!(endpoint.read(id, &mut buf), Ok(expected.len()));
    assert_eq!(&buf[..expected.len()], expected);
}

#[test]
fn endpoint_transfer_backpressure_events_half_close_and_time_wait() {
    let (mut a, mut b, _, client, server) = est();
    assert_eq!((a.state(client).unwrap(), b.state(server).unwrap()), (State::Established, State::Established));
    assert!(matches!(a.next_event(), Some(Event::Connection(id, e)) if id == client && e.connected));
    let payload: Vec<u8> = (0..1500).map(|i| (i % 251) as u8).collect();
    assert_eq!(a.write(client, &payload), Ok(1024));
    assert_eq!(a.write(client, b"x"), Err(EndpointError::Connection(Error::WouldBlock)));
    pump(&mut a, &mut b, 0);
    for t in 1..=8 {
        tick(&mut a, &mut b, t * 200_000);
    }
    read_eq(&mut b, server, &payload[..1024]);
    assert_eq!(a.acknowledged(client), Ok(1024));
    a.shutdown(client).unwrap();
    pump(&mut a, &mut b, 1_600_000);
    assert_eq!(b.read(server, &mut [0; 16]), Ok(0));
    assert_eq!(b.state(server), Ok(State::CloseWait));
    assert_eq!(b.write(server, b"reply"), Ok(5));
    b.shutdown(server).unwrap();
    pump(&mut a, &mut b, 1_600_000);
    tick(&mut a, &mut b, 1_800_000);
    read_eq(&mut a, client, b"reply");
    assert_eq!(a.read(client, &mut [0; 16]), Ok(0));
    assert_eq!(a.state(client), Ok(State::TimeWait));
    a.release(client).unwrap();
    assert_eq!(a.state(client), Err(EndpointError::InvalidHandle));
    let (local, remote) = addresses();
    assert_eq!(a.connect(1_800_000, local, remote), Err(EndpointError::AddressInUse));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
    //= type=test
    //# If the time-wait timeout expires on a connection, delete the TCB,
    //# enter the CLOSED state, and return.
    a.on_timeout(300_000_000, 64).unwrap();
    assert!(a.connect(300_000_000, local, remote).is_ok());
}

#[test]
fn loss_reordering_duplication_and_corruption_do_not_corrupt_stream() {
    let (mut a, mut b, listener, client) = endpoints();
    assert_eq!(packets(&mut a, 0).len(), 1); // lose SYN
    tick(&mut a, &mut b, 1_000_000);
    let server = b.accept(listener).unwrap();
    let bytes: Vec<u8> = (0..512).map(|i| (i % 239) as u8).collect();
    a.write(client, &bytes).unwrap();
    let mut flight = packets(&mut a, 1_000_000);
    let lost = flight.remove(0);
    if let Some((ip, packet)) = flight.first() {
        let mut corrupt = packet.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(b.input(1_000_000, *ip, &corrupt), Ok(InputDisposition::Dropped));
    }
    flight.reverse();
    deliver(&mut b, 1_000_000, flight.clone());
    deliver(&mut b, 1_000_000, flight);
    pump(&mut a, &mut b, 1_000_000);
    for t in 2..=12 {
        tick(&mut a, &mut b, t * 1_000_000);
    }
    read_eq(&mut b, server, &bytes);
    deliver(&mut b, 12_000_000, vec![lost]);
    assert_eq!(b.read(server, &mut [0; 16]), Err(EndpointError::Connection(Error::WouldBlock)));
    assert_eq!(a.acknowledged(client), Ok(512));
}

#[test]
fn output_failure_stale_handles_and_memory_limits_are_explicit() {
    let (mut a, mut b, listener, client) = endpoints();
    let before = a.next_deadline();
    assert!(a.poll_transmit(0, &mut [0; 1], 1).is_err());
    assert_eq!(a.next_deadline(), before);
    pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    assert_eq!(a.write(client, b"abc"), Ok(3));
    let before = a.acknowledged(client).unwrap();
    assert!(a.poll_transmit(0, &mut [0; 20], 1).is_err());
    assert_eq!(a.acknowledged(client), Ok(before));
    pump(&mut a, &mut b, 0);
    read_eq(&mut b, server, b"abc");
    a.abort(client).unwrap();
    packets(&mut a, 0);
    a.release(client).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //= type=test
    //# Delete the
    //# TCB, enter CLOSED state, and return.
    assert_eq!((a.buffer_bytes(), a.next_deadline()), (0, None));
    let (local, remote) = addresses();
    assert_ne!(a.connect(1, local, remote).unwrap(), client);
    assert_eq!(a.write(client, b"bad"), Err(EndpointError::InvalidHandle));
    let mut limited = config();
    limited.max_buffer_bytes = 1;
    let mut endpoint = ep(limited, 3);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //= type=test
    //# If there is
    //# no room to create a new connection, return "error: insufficient
    //# resources".
    assert_eq!(endpoint.connect(0, local, remote), Err(EndpointError::Connection(Error::NoMemory)));
    assert_eq!(a.input(1, ip_meta(remote, local), &[0; 19]), Ok(InputDisposition::Dropped));
    a.on_timeout(2, 0).unwrap();
    assert_eq!(a.poll_transmit(0, &mut [0; 100], 1), Err(EndpointError::Connection(Error::TimeWentBackwards)));
}

#[test]
fn listener_backlog_and_cleanup_are_bounded() {
    let (mut a, mut b, listener, client) = endpoints();
    deliver(&mut b, 0, packets(&mut a, 0));
    assert!(b.buffer_bytes() > 0);
    b.close_listener(listener).unwrap();
    packets(&mut b, 0);
    assert_eq!((b.buffer_bytes(), b.next_deadline()), (0, None));
    assert_eq!(b.accept(listener), Err(EndpointError::InvalidHandle));
    assert!(b.listen(addresses().1, 1).is_ok());
    assert_eq!(a.state(client), Ok(State::SynSent));
}

#[test]
fn every_connection_joining_the_accept_queue_raises_acceptable() {
    let acceptable = |b: &mut Endpoint, l| {
        core::iter::from_fn(|| b.next_event())
            .filter(|e| *e == Event::Acceptable(l))
            .count()
    };
    let (mut a, mut b, listener, _) = endpoints();
    let (local, remote) = addresses();
    pump(&mut a, &mut b, 0);
    assert_eq!(acceptable(&mut b, listener), 1);
    a.connect(0, port_addr(local, 40001), remote).unwrap();
    pump(&mut a, &mut b, 0);
    assert_eq!(acceptable(&mut b, listener), 1);
    for port in [40002, 40003] {
        a.connect(0, port_addr(local, port), remote).unwrap();
    }
    pump(&mut a, &mut b, 0);
    assert_eq!(acceptable(&mut b, listener), 1);
    for _ in 0..4 {
        b.accept(listener).unwrap();
    }
    assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
    assert_eq!(acceptable(&mut b, listener), 0);
}

#[test]
fn seeded_duplex_network_faults_preserve_every_byte_and_eventually_close() {
    for trial in 1..=3usize {
        let (mut a, mut b, _, client, server) = est();
        a.set_user_timeout(client, 1_000_000_000).unwrap();
        b.set_user_timeout(server, 1_000_000_000).unwrap();
        let a_data: Vec<u8> = (0..2048).map(|i| ((i * 7 + trial) % 251) as u8).collect();
        let b_data: Vec<u8> = (0..1536).map(|i| ((i * 13 + trial) % 253) as u8).collect();
        let (mut a_sent, mut b_sent, mut a_read, mut b_read) = (0, 0, Vec::new(), Vec::new());
        let (mut a_closed, mut b_closed, mut a_eof, mut b_eof) = (false, false, false, false);
        let mut rng = Rng::new(trial as u64);
        let mut net: Vec<(u64, bool, IpMetadata, Vec<u8>)> = Vec::new();
        for step in 1..=100_000u64 {
            let now = step * 10_000;
            a.on_timeout(now, 32).unwrap();
            b.on_timeout(now, 32).unwrap();
            for (ep, id, src, sent, closed) in [
                (&mut a, client, &a_data, &mut a_sent, &mut a_closed),
                (&mut b, server, &b_data, &mut b_sent, &mut b_closed),
            ] {
                if *sent < src.len() {
                    let end = src.len().min(*sent + 1 + rng.usize(197));
                    match ep.write(id, &src[*sent..end]) {
                        Ok(n) => *sent += n,
                        Err(EndpointError::Connection(Error::WouldBlock)) => {}
                        other => panic!("write failed in trial {trial}: {other:?}"),
                    }
                }
                if *sent == src.len() && !*closed {
                    ep.shutdown(id).unwrap();
                    *closed = true;
                }
            }
            for (ep, to_b) in [(&mut a, true), (&mut b, false)] {
                for (ip, mut bytes) in packets(ep, now) {
                    let choice = rng.next_u64();
                    if choice.is_multiple_of(8) || net.len() >= 128 {
                        continue;
                    }
                    if choice.is_multiple_of(17) {
                        *bytes.last_mut().unwrap() ^= 0x80;
                    }
                    let at = now + (rng.next_u64() % 7) * 10_000;
                    if choice.is_multiple_of(9) {
                        net.push((at + 20_000, to_b, ip, bytes.clone()));
                    }
                    net.push((at, to_b, ip, bytes));
                }
            }
            let mut i = 0;
            while i < net.len() {
                if net[i].0 <= now {
                    let (_, to_b, ip, bytes) = net.swap_remove(i);
                    (if to_b { &mut b } else { &mut a }).input(now, ip, &bytes).unwrap();
                } else {
                    i += 1;
                }
            }
            for (ep, id, rx, eof) in [
                (&mut a, client, &mut a_read, &mut a_eof),
                (&mut b, server, &mut b_read, &mut b_eof),
            ] {
                if rng.next_u64().is_multiple_of(4) {
                    continue;
                }
                let mut out = [0; 113];
                loop {
                    match ep.read(id, &mut out) {
                        Ok(0) => {
                            *eof = true;
                            break;
                        }
                        Ok(n) => rx.extend_from_slice(&out[..n]),
                        Err(EndpointError::Connection(Error::WouldBlock)) => break,
                        other => panic!("read failed in trial {trial}: {other:?}"),
                    }
                }
            }
            assert_eq!(b_read, a_data[..b_read.len()]);
            assert_eq!(a_read, b_data[..a_read.len()]);
            if a_eof
                && b_eof
                && a.acknowledged(client) == Ok(a_data.len() as u64)
                && b.acknowledged(server) == Ok(b_data.len() as u64)
            {
                break;
            }
        }
        assert!(a_eof && b_eof, "trial {trial} did not close");
        assert_eq!((a_read, b_read), (b_data, a_data));
    }
}

#[test]
fn closed_status_does_not_keep_owning_the_tuple_or_remove_its_replacement() {
    let (mut a, mut b, listener, old, peer) = est();
    a.abort(old).unwrap();
    pump(&mut a, &mut b, 0);
    assert_eq!((b.state(peer), a.next_deadline(), a.state(old)), (Ok(State::Closed), None, Ok(State::Closed)));
    let (local, remote) = addresses();
    let replacement = a.connect(1, local, remote).unwrap();
    assert_ne!(old, replacement);
    a.release(old).unwrap();
    pump(&mut a, &mut b, 1);
    let accepted = b.accept(listener).unwrap();
    assert_eq!(a.state(replacement), Ok(State::Established));
    b.release(peer).unwrap();
    a.write(replacement, b"new incarnation").unwrap();
    pump(&mut a, &mut b, 1);
    read_eq(&mut b, accepted, b"new incarnation");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# When the number of transmissions of the same segment reaches or
//# exceeds threshold R1, pass negative advice (see Section 3.3.1.4
//# of [19]) to the IP layer, to trigger dead-gateway diagnosis.
fn half_open_retransmissions_report_route_advice_without_accepting() {
    let (mut a, mut b, listener, _) = endpoints();
    deliver(&mut b, 0, packets(&mut a, 0));
    packets(&mut b, 0);
    for _ in 0..3 {
        let time = b.next_deadline().unwrap();
        b.on_timeout(time, 8).unwrap();
        packets(&mut b, time);
    }
    assert_eq!(b.next_event(), Some(Event::RouteAdvice(srv_tuple())));
    assert_eq!(b.next_event(), None);
    assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# If an application on a multihomed host does not specify the local IP
//# address when actively opening a TCP connection, then the TCP
//# implementation MUST ask the IP layer to select a local IP address
//# before sending the (first) SYN (MUST-44).
fn source_selection_and_keepalive_are_per_connection_controls() {
    let (local, remote) = addresses();
    let (mut a, mut b) = (ep(config(), 1), ep(config(), 2));
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect_with_source(0, None, remote, |dst| { assert_eq!(dst, remote); Ok(local) }).unwrap();
    pump(&mut a, &mut b, 0);
    b.accept(listener).unwrap();
    assert_eq!(a.tuple(client), Ok(Tuple { local, remote }));
    a.set_keepalive(client, Some(KeepaliveConfig { send_garbage: false, idle_us: 10_000_000, interval_us: 1_000_000, probes: 3 })).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
    //= type=test
    //# This interval MUST
    //# be configurable (MUST-27)
    assert_eq!(a.next_deadline(), Some(10_000_000));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
    //= type=test
    //# keep-alives are included, the application MUST be able to turn them
    //# on or off for each TCP connection (MUST-24),
    a.set_keepalive(client, None).unwrap();
    assert_eq!(a.next_deadline(), None);
}

#[test]
fn ipv6_metadata_is_rejected_instead_of_silently_misrouting() {
    use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
    let mut endpoint = ep(config(), 1);
    let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
    for (flow, scope) in [(1, 0), (0, 3)] {
        let addr = SocketAddr::V6(SocketAddrV6::new(ip, 8080, flow, scope));
        assert_eq!(endpoint.listen(addr, 1), Err(EndpointError::InvalidAddress));
        assert_eq!(endpoint.connect(0, addr, sa("[2001:db8::2]:80")), Err(EndpointError::InvalidAddress));
    }
}

#[test]
fn same_tick_reopen_uses_a_new_initial_sequence() {
    let (mut a, _, _, client) = endpoints();
    let first = hdr(&packets(&mut a, 0)[0]).sequence;
    a.abort(client).unwrap();
    a.release(client).unwrap();
    let (local, remote) = addresses();
    a.connect(0, local, remote).unwrap();
    assert_ne!(first, hdr(&packets(&mut a, 0)[0]).sequence);
}

#[test]
fn application_work_uses_latest_endpoint_time_and_output_metadata() {
    let (mut a, _, _, client, _) = est();
    a.poll_transmit(1_000_000_000, &mut [0; 128], 1).unwrap();
    a.set_user_timeout(client, 1_000_000).unwrap();
    a.set_hop_limit(client, 37).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //= type=test
    //# It is not required, but the
    //# application SHOULD be able to change the Differentiated Services
    //# field during the connection lifetime (SHLD-21).
    a.set_dscp(client, 46).unwrap();
    a.write(client, b"abc").unwrap();
    a.on_timeout(1_000_000_000, 8).unwrap();
    assert_eq!(a.state(client), Ok(State::Established));
    let pkt = poll_one(&mut a, 1_000_000_000).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //= type=test
    //# Time to Live (TTL):  The TTL value used to send TCP segments MUST be
    //# configurable (MUST-49).
    assert_eq!(pkt.0.hop_limit, 37);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //= type=test
    //# The application layer MUST be able to specify the Differentiated
    //# Services field for segments that are sent on a connection (MUST-48).
    assert_eq!(pkt.0.dscp, 46);
    assert_eq!(tx_seg(&pkt).payload, b"abc");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# TCP implementations MUST act on an ICMP error message passed up from
//# the IP layer, directing it to the connection that created the error
//# (MUST-54).
fn lower_layer_errors_require_a_matching_outstanding_quote() {
    let (mut a, _, _, client, _) = est();
    while a.next_event().is_some() {}
    a.write(client, b"pending").unwrap();
    let seq = hdr(&packets(&mut a, 0)[0]).sequence;
    let tuple = cli_tuple();
    assert!(!a.network_error(0, tuple, seq.wrapping_sub(1), NetworkError::HardUnreachable).unwrap());
    assert!(a.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap());
    assert_eq!(a.state(client), Ok(State::Established));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //= type=test
    //# SHOULD make the information available to the application (SHLD-25).
    assert!(matches!(a.next_event(), Some(Event::Connection(_, e)) if e.network_error == Some(NetworkError::SoftUnreachable)));
    a.lower_mss(client, 16).unwrap();
    assert!(a.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap());
    assert_eq!((a.close_reason(client), a.state(client)), (Ok(Some(CloseReason::NetworkError)), Ok(State::Closed)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
//= type=test
//= reason=Unknown tuple reset suppression and data discarded; control output subject to explicit capacity/rate bounds.
//# all data in the incoming segment is discarded. An incoming segment containing a RST is
//# discarded. An incoming segment not containing a RST causes a RST to be sent in response.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
//= type=test
//= reason=Checks ACK-derived reset sequence and non-ACK sequence-space length including SYN/FIN across wrap.
//# If the ACK bit is off, sequence number zero is used,
//# <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK> If the ACK bit is on, <SEQ=SEG.ACK><CTL=RST>
fn unknown_connection_reset_has_correct_sequence_and_never_answers_reset() {
    let mut b = ep(config(), 4);
    let (local, remote) = addresses();
    let ip = ip_meta(local, remote);
    let header = raw_hdr(local.port(), remote.port(), u32::MAX, 0, wire::SYN);
    input_header(&mut b, ip, header);
    let r = hdr(&packets(&mut b, 0)[0]);
    assert_eq!(r.flags, wire::RST | wire::ACK);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //= type=test
    //# If the ACK bit is off, sequence number zero is used,
    //#
    //# <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
    assert_eq!((r.sequence, r.acknowledgment), (0, 0));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //= type=test
    //# If the ACK bit is on,
    //#
    //# <SEQ=SEG.ACK><CTL=RST>
    input_header(&mut b, ip, wire::Header { acknowledgment: 12345, flags: wire::ACK, ..header });
    let r = hdr(&packets(&mut b, 0)[0]);
    assert_eq!((r.sequence, r.flags), (12345, wire::RST));
    input_header(&mut b, ip, wire::Header { flags: wire::RST, ..header });
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //= type=test
    //# An incoming
    //# segment containing a RST is discarded.  An incoming segment not
    //# containing a RST causes a RST to be sent in response.
    assert!(packets(&mut b, 0).is_empty());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//= reason=Terminal notification cancels stream operations immediately; explicit release invalidates the handle, and storage is kept only until the reset is generated.
//# All queued SENDs and RECEIVEs should be given "connection reset"
//# notification; all segments queued for transmission (except for the
//# RST formed above) or retransmission should be flushed. Delete the
//# TCB, enter CLOSED state, and return.
#[test]
fn abort_release_retries_reset_before_reclaiming_storage() {
    let (mut a, mut b, _, client, server) = est();
    a.write(client, b"unsent data must not precede the reset").unwrap();
    a.abort(client).unwrap();
    assert_eq!((a.state(client), a.close_reason(client)), (Ok(State::Closed), Ok(Some(CloseReason::Aborted))));
    assert_eq!(a.write(client, b"late"), Err(EndpointError::Connection(Error::InvalidState)));
    assert_eq!(a.read(client, &mut [0; 1]), Err(EndpointError::Connection(Error::InvalidState)));
    assert!(core::iter::from_fn(|| a.next_event()).any(|e| matches!(e, Event::Connection(id, ev) if id == client && ev.closed == Some(CloseReason::Aborted))));
    let retained = a.buffer_bytes();
    a.release(client).unwrap();
    assert_eq!(a.state(client), Err(EndpointError::InvalidHandle));
    assert_eq!(a.release(client), Err(EndpointError::InvalidHandle));
    assert_eq!(a.buffer_bytes(), retained);
    assert_eq!(a.poll_transmit(0, &mut [0; 1], 1), Err(EndpointError::Connection(Error::OutputTooSmall)));
    assert_eq!(a.buffer_bytes(), retained);
    assert!(a.has_pending_output());
    let reset = packets(&mut a, 0);
    assert_eq!(reset.len(), 1);
    let s = seg(&reset[0]);
    assert_eq!((s.header.flags, s.payload.is_empty()), (wire::RST, true));
    assert_eq!((a.buffer_bytes(), a.next_deadline()), (0, None));
    assert!(packets(&mut a, 0).is_empty());
    deliver(&mut b, 0, reset);
    assert_eq!((b.state(server), b.close_reason(server)), (Ok(State::Closed), Ok(Some(CloseReason::Reset))));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# However, an application program that does not want to receive such
//# ERROR_REPORT calls SHOULD be able to effectively disable these calls
//# (SHLD-20).
#[test]
fn disabling_error_reports_keeps_data_and_terminal_events() {
    let mut cfg = config();
    cfg.error_reports = false;
    let (mut a, mut b, listener, _) = pair_cfg(cfg.clone());
    let (tuple, seq) = passive_quote(&mut a, &mut b);
    for _ in 0..2 * cfg.max_connections {
        assert!(b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap());
    }
    assert!(b.next_event().is_none());
    assert!(b.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap());
    assert!(b.next_event().is_none());
    assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));

    let (mut a, mut b, _, id, peer) = est_cfg(cfg);
    while a.next_event().is_some() {}
    a.write(id, b"x").unwrap();
    let seq = hdr(&packets(&mut a, 0)[0]).sequence;
    let tuple = cli_tuple();
    assert!(a.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap());
    assert!(a.next_event().is_none());
    b.write_urgent(peer, b"!").unwrap();
    deliver(&mut a, 0, packets(&mut b, 0));
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.readable && e.urgent.is_none() && e.network_error.is_none()));
    assert_eq!(a.read(id, &mut [0; 1]), Ok(1));
    assert!(a.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap());
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.closed == Some(CloseReason::NetworkError)));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# However, an application program that does not want to receive such
//# ERROR_REPORT calls SHOULD be able to effectively disable these calls
//# (SHLD-20).
#[test]
fn warning_reports_can_be_disabled_without_suppressing_route_advice() {
    let (local, remote) = addresses();
    for enabled in [false, true] {
        let mut cfg = config();
        cfg.error_reports = enabled;
        let mut a = ep(cfg, 1);
        let id = a.connect(0, local, remote).unwrap();
        packets(&mut a, 0);
        for attempt in 0..3 {
            let time = a.next_deadline().unwrap();
            a.on_timeout(time, 64).unwrap();
            packets(&mut a, time);
            let (mut warning, mut advice) = (false, false);
            while let Some(event) = a.next_event() {
                match event {
                    Event::RouteAdvice(t) => {
                        assert_eq!(t, cli_tuple());
                        advice = true;
                    }
                    Event::Connection(eid, e) => {
                        assert_eq!(eid, id);
                        warning |= e.retransmission_warning;
                    }
                    other => panic!("unexpected event: {other:?}"),
                }
            }
            assert_eq!((advice, warning), (attempt == 2, enabled && attempt == 2));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# However, the conditions that are reported asynchronously to the application MUST include:
#[test]
fn asynchronous_reports_include_urgent_icmp_and_retransmission_warning() {
    let (mut a, mut b, _, id, peer) = est();
    while a.next_event().is_some() {}
    b.write_urgent(peer, b"!").unwrap();
    deliver(&mut a, 0, packets(&mut b, 0));
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.readable && e.urgent == Some(1)));
    assert_eq!(a.read(id, &mut [0; 1]), Ok(1));
    a.write(id, b"lost").unwrap();
    let seq = hdr(&packets(&mut a, 0)[0]).sequence;
    assert!(a.network_error(0, cli_tuple(), seq, NetworkError::SoftUnreachable).unwrap());
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.network_error == Some(NetworkError::SoftUnreachable)));
    for attempt in 0..3 {
        let deadline = a.next_deadline().unwrap();
        a.on_timeout(deadline, 64).unwrap();
        packets(&mut a, deadline);
        let warned = core::iter::from_fn(|| a.next_event()).any(|e| matches!(e, Event::Connection(eid, ev) if eid == id && ev.retransmission_warning));
        assert_eq!(warned, attempt == 2);
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# Data or controls that were queued for transmission MAY be included.
#[test]
fn queued_application_data_piggybacks_on_the_final_handshake_ack() {
    let (mut a, mut b, listener, client) = endpoints();
    assert_eq!(a.write(client, b"queued before connect completes"), Ok(31));
    deliver(&mut b, 0, packets(&mut a, 0));
    deliver(&mut a, 0, packets(&mut b, 0));
    let reply = packets(&mut a, 0);
    assert_eq!(reply.len(), 1);
    let s = seg(&reply[0]);
    assert_eq!((s.header.flags & (wire::SYN | wire::ACK), s.payload), (wire::ACK, &b"queued before connect completes"[..]));
    deliver(&mut b, 0, reply);
    let server = b.accept(listener).unwrap();
    read_eq(&mut b, server, b"queued before connect completes");
}

fn passive_quote(a: &mut Endpoint, b: &mut Endpoint) -> (Tuple, u32) {
    deliver(b, 0, packets(a, 0));
    let reply = packets(b, 0);
    assert_eq!(reply.len(), 1);
    let syn_ack = hdr(&reply[0]);
    assert_eq!(syn_ack.flags, wire::SYN | wire::ACK | wire::ECE);
    (srv_tuple(), syn_ack.sequence)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# There MUST be a mechanism for reporting soft TCP error conditions to
//# the application (MUST-47).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# SHOULD make the information available to the application (SHLD-25).
fn passive_network_errors_are_visible_before_accept_and_survive_cleanup() {
    let (mut a, mut b, listener, _) = endpoints();
    let (tuple, seq) = passive_quote(&mut a, &mut b);
    assert!(b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap());
    assert_eq!(b.next_event(), Some(Event::PassiveError { listener, tuple, error: NetworkError::SoftUnreachable }));
    assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
    assert!(b.buffer_bytes() > 0);
    assert!(b.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap());
    assert!(packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0);
    b.close_listener(listener).unwrap();
    packets(&mut b, 0);
    assert_ne!(b.listen(tuple.local, 4).unwrap(), listener);
    assert_eq!(b.next_event(), Some(Event::PassiveError { listener, tuple, error: NetworkError::HardUnreachable }));
    assert_eq!(b.next_event(), None);
}

#[test]
fn passive_network_error_quotes_and_queue_capacity_are_checked() {
    let (mut a, mut b, listener, _) = endpoints();
    let (tuple, seq) = passive_quote(&mut a, &mut b);
    let mut unmatched = tuple;
    unmatched.remote.set_port(tuple.remote.port() + 1);
    for (t, s, e) in [
        (unmatched, seq, NetworkError::HardUnreachable),
        (tuple, seq.wrapping_sub(1), NetworkError::HardUnreachable),
        (tuple, seq.wrapping_add(1), NetworkError::SoftUnreachable),
        (tuple, seq, NetworkError::SourceQuench),
    ] {
        assert!(!b.network_error(0, t, s, e).unwrap());
        assert_eq!(b.next_event(), None);
    }
    for _ in 0..config().max_connections {
        assert!(b.network_error(0, tuple, seq, NetworkError::TimeExceeded).unwrap());
    }
    assert!(!b.network_error(0, tuple, seq, NetworkError::SourceQuench).unwrap());
    assert_eq!(b.network_error(0, tuple, seq, NetworkError::HardUnreachable), Err(EndpointError::LimitReached));
    let ev = |error| Some(Event::PassiveError { listener, tuple, error });
    assert_eq!(b.next_event(), ev(NetworkError::TimeExceeded));
    assert!(b.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap());
    packets(&mut b, 0);
    assert_eq!(b.buffer_bytes(), 0);
    for _ in 1..config().max_connections {
        assert_eq!(b.next_event(), ev(NetworkError::TimeExceeded));
    }
    assert_eq!(b.next_event(), ev(NetworkError::HardUnreachable));
    assert_eq!(b.next_event(), None);
    assert!(!b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap());
    assert_eq!(b.next_event(), None);
}

fn opened_isn(endpoint: &mut Endpoint, now: u64, tuple: Tuple) -> u32 {
    let id = endpoint.connect(now, tuple.local, tuple.remote).unwrap();
    let syn = packets(endpoint, now);
    assert_eq!(syn.len(), 1);
    let sequence = hdr(&syn[0]).sequence;
    endpoint.abort(id).unwrap();
    packets(endpoint, now);
    endpoint.release(id).unwrap();
    sequence
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
//= type=test
//= reason=Checks the clock progression, wraparound, and its addition to an independently assembled HMAC input.
//# A TCP implementation MUST use the above type of "clock" for clock-
//# driven selection of initial sequence numbers (MUST-8), and SHOULD
//# generate its initial sequence numbers with the expression:
fn isn_four_microsecond_clock_progresses_and_wraps() {
    let tuple = cli_tuple();
    let mut endpoint = ep(config(), 7);
    let first = opened_isn(&mut endpoint, 0, tuple);
    use hmac::{Hmac, Mac};
    let mut prf = Hmac::<sha2::Sha256>::new_from_slice(&[7; 32]).unwrap();
    prf.update(b"ntcp initial sequence");
    prf.update(&[4, 192, 0, 2, 1, 0x9c, 0x40, 4, 192, 0, 2, 2, 0x1f, 0x90]);
    let f = u32::from_be_bytes(prf.finalize().into_bytes()[..4].try_into().unwrap());
    assert_eq!(first, f.wrapping_add(1));
    let second = opened_isn(&mut endpoint, 4, tuple);
    assert_eq!(second, first.wrapping_add(1));
    assert_eq!(opened_isn(&mut endpoint, 44, tuple), second.wrapping_add(10));
    let start = u64::from(u32::MAX - 1) * 4;
    let mut endpoint = Endpoint::new(config(), [7; 32], start, test_policy).unwrap();
    let before = opened_isn(&mut endpoint, start, tuple);
    assert_eq!(opened_isn(&mut endpoint, start + 12, tuple), before.wrapping_add(3));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
//= type=test
//# SHOULD
//# generate its initial sequence numbers with the expression:
//#
//# ISN = M + F(localip, localport, remoteip, remoteport, secretkey)
//#
//# where M is the 4 microsecond timer, and F() is a pseudorandom
//# function (PRF) of the connection's identifying parameters ("localip,
//# localport, remoteip, remoteport") and a secret key ("secretkey")
//# (SHLD-1).
fn isn_depends_on_secret_and_each_tuple_component() {
    let tuple = cli_tuple();
    let sample = |secret, t| opened_isn(&mut Endpoint::new(config(), secret, 0, test_policy).unwrap(), 0, t);
    let initial = sample([7; 32], tuple);
    assert_eq!(initial, sample([7; 32], tuple));
    assert_ne!(initial, sample([8; 32], tuple));
    for changed in [
        Tuple { local: sa("192.0.2.3:40000"), ..tuple },
        Tuple { local: sa("192.0.2.1:40001"), ..tuple },
        Tuple { remote: sa("192.0.2.3:8080"), ..tuple },
        Tuple { remote: sa("192.0.2.2:8081"), ..tuple },
    ] {
        assert_ne!(initial, sample([7; 32], changed));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=LISTEN ACK/SYN-ACK/FIN-ACK reset sequence is checked; bounded reset_for output.
//# Any acknowledgment is bad if it arrives on a connection still in the LISTEN state. An
//# acceptable reset segment should be formed for any arriving ACK-bearing segment. The RST
//# should be formatted as follows: <SEQ=SEG.ACK><CTL=RST>
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=Drops no-SYN, no-ACK non-RST input before allocating a child.
//# This should not be reached. Drop the segment and return.
fn listen_ignores_resets_resets_acks_and_drops_segments_without_syn() {
    let (local, remote) = addresses();
    let mut b = ep(config(), 2);
    let listener = b.listen(remote, 4).unwrap();
    let ip = ip_meta(local, remote);
    let header = raw_hdr(local.port(), remote.port(), 100, 12345, 0);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= type=test
    //# An incoming RST should be ignored.  Return.
    for flags in [wire::RST, wire::RST | wire::ACK, wire::RST | wire::SYN] {
        assert_eq!(input_header(&mut b, ip, wire::Header { flags, ..header }), InputDisposition::Dropped);
        assert!(packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0);
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= type=test
    //# Any acknowledgment is bad if it arrives on a connection still
    //# in the LISTEN state.  An acceptable reset segment should be
    //# formed for any arriving ACK-bearing segment.
    for flags in [wire::ACK, wire::ACK | wire::SYN, wire::ACK | wire::FIN] {
        assert_eq!(input_header(&mut b, ip, wire::Header { flags, ..header }), InputDisposition::Processed);
        let replies = packets(&mut b, 0);
        assert_eq!(replies.len(), 1);
        let r = hdr(&replies[0]);
        assert_eq!((r.flags, r.sequence, b.buffer_bytes()), (wire::RST, 12345, 0));
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= type=test
    //# Drop the segment and return.
    for flags in [0, wire::FIN, wire::PSH | wire::URG] {
        assert_eq!(input_header(&mut b, ip, wire::Header { flags, ..header }), InputDisposition::Dropped);
        assert!(packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0);
    }
    assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
    assert_eq!(input_header(&mut b, ip, wire::Header { flags: wire::SYN, ..header }), InputDisposition::Processed);
    assert_eq!(hdr(&packets(&mut b, 0)[0]).flags, wire::SYN | wire::ACK);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# A passive OPEN call with a specified "local IP address" parameter
//# will await an incoming connection request to that address.  If the
//# parameter is unspecified, a passive OPEN will await an incoming
//# connection request to any local IP address and then bind the local IP
//# address of the connection to the particular address that is used.
fn passive_bind_matches_concrete_or_any_local_address() {
    let (local, remote) = addresses();
    for bind in [remote, sa("0.0.0.0:8080")] {
        for dst in [remote, sa("192.0.2.3:8080")] {
            let (mut a, mut b) = (ep(config(), 1), ep(config(), 2));
            let listener = b.listen(bind, 4).unwrap();
            let client = a.connect(0, local, dst).unwrap();
            pump(&mut a, &mut b, 0);
            if bind.ip().is_unspecified() || bind == dst {
                let server = b.accept(listener).unwrap();
                assert_eq!((b.state(server), b.tuple(server).unwrap().local, a.state(client)), (Ok(State::Established), dst, Ok(State::Established)));
            } else {
                assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
                assert_eq!((b.buffer_bytes(), a.close_reason(client)), (0, Ok(Some(CloseReason::Reset))));
            }
        }
    }
}

fn input_header(endpoint: &mut Endpoint, ip: IpMetadata, header: wire::Header) -> InputDisposition {
    endpoint.input(0, ip, &enc(ip, header, &[], &[])).unwrap()
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
//= type=test
//# Note that a TCP implementation MUST keep track of whether a
//# connection has reached SYN-RECEIVED state as the result of a passive
//# OPEN or an active OPEN (MUST-11).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
//= type=test
//# If the receiver was
//# in SYN-RECEIVED state and had previously been in the LISTEN state,
//# then the receiver returns to the LISTEN state; otherwise, the
//# receiver aborts the connection and goes to the CLOSED state.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=RST in passive child silently releases it while listener survives; active simultaneous opener terminates and reports Reset (refusal equivalent).
//# If this connection was initiated with a passive OPEN (i.e., came from the LISTEN state),
//# then return this connection to LISTEN state and return. The user need not be informed.
//# If this connection was initiated with an active OPEN (i.e., came from SYN-SENT state),
//# then the connection was refused; signal the user "connection refused". In either case,
//# the retransmission queue should be flushed. And in the active OPEN case, enter the
//# CLOSED state and delete the TCB, and return.
fn syn_received_reset_preserves_passive_listener_but_closes_active_open() {
    let (mut a, mut b, listener, client) = endpoints();
    let syns = packets(&mut a, 0);
    let syn = hdr(&syns[0]);
    deliver(&mut b, 0, syns.clone());
    let replies = packets(&mut b, 0);
    let syn_ack = hdr(&replies[0]);
    input_header(&mut b, syns[0].0, wire::Header { sequence: syn.sequence.wrapping_add(1), flags: wire::RST, ..syn });
    assert!(packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0);
    assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
    deliver(&mut b, 0, syns);
    assert_eq!(packets(&mut b, 0).len(), 1);

    input_header(&mut a, replies[0].0, wire::Header { flags: wire::SYN, acknowledgment: 0, ..syn_ack });
    assert_eq!(a.state(client), Ok(State::SynReceived));
    packets(&mut a, 0);
    input_header(&mut a, replies[0].0, wire::Header { sequence: syn_ack.sequence.wrapping_add(1), flags: wire::RST, ..syn_ack });
    assert_eq!((a.state(client), a.close_reason(client), a.connection_exists(client), a.buffer_bytes()), (Ok(State::Closed), Ok(Some(CloseReason::Reset)), true, 0));
    a.release(client).unwrap();
    assert!(packets(&mut a, 0).is_empty() && !a.connection_exists(client));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//= reason=Duplicate tuple admission fails without replacing the existing record; independent listener remains legal.
//# Return "error: connection already exists".
fn duplicate_listen_and_pending_open_port_sharing_preserve_existing_records() {
    let (mut a, mut b, listener, client) = endpoints();
    let (local, remote) = addresses();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# Every passive OPEN call either creates a new connection record in
    //# LISTEN state, or it returns an error; it MUST NOT affect any
    //# previously created connection record (MUST-41).
    assert_eq!(b.listen(remote, 1), Err(EndpointError::AddressInUse));
    assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# A TCP implementation that supports multiple concurrent connections
    //# MUST provide an OPEN call that will functionally allow an application
    //# to LISTEN on a port while a connection block with the same local port
    //# is in SYN-SENT or SYN-RECEIVED state (MUST-42).
    let active_listener = a.listen(local, 1).unwrap();
    assert_eq!(a.state(client), Ok(State::SynSent));
    deliver(&mut b, 0, packets(&mut a, 0));
    let replies = packets(&mut b, 0);
    let h = hdr(&replies[0]);
    input_header(&mut a, replies[0].0, wire::Header { flags: wire::SYN, acknowledgment: 0, ..h });
    assert_eq!(a.state(client), Ok(State::SynReceived));
    a.close_listener(active_listener).unwrap();
    packets(&mut a, 0);
    assert!(a.listen(local, 1).is_ok());
    assert_eq!(a.state(client), Ok(State::SynReceived));
    deliver(&mut a, 0, replies);
    pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    assert_eq!((a.state(client), b.state(server)), (Ok(State::Established), Ok(State::Established)));
}

#[test]
fn explicit_source_and_wildcard_listener_bind_and_reuse_actual_local_address() {
    let (local, remote) = addresses();
    let (mut a, mut b) = (ep(config(), 1), ep(config(), 2));
    let listener = b.listen(sa("0.0.0.0:8080"), 4).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# The optional "local IP address" parameter MUST be supported to allow
    //# the specification of the local IP address (MUST-43).
    let client = a.connect_with_source(0, Some(local), remote, |_| panic!("explicit source")).unwrap();
    let syns = packets(&mut a, 0);
    assert_eq!(syns[0].0.source, local.ip());
    deliver(&mut b, 0, syns);
    let replies = packets(&mut b, 0);
    assert_eq!(replies[0].0.source, remote.ip());
    deliver(&mut a, 0, replies);
    pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    assert_eq!(b.tuple(server).unwrap().local, remote);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# At all other times, a previous segment has either been sent or
    //# received on this connection, and TCP implementations MUST use the
    //# same local address that was used in those previous segments (MUST-
    //# 45).
    for (ep, id, expected) in [(&mut a, client, local.ip()), (&mut b, server, remote.ip())] {
        ep.write(id, b"bound").unwrap();
        let flight = packets(ep, 0);
        assert!(!flight.is_empty() && flight.iter().all(|(ip, _)| ip.source == expected));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# o  In general, the processing of received segments MUST be
//# implemented to aggregate ACK segments whenever possible
//# (MUST-58).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# For example, if the TCP endpoint is processing a
//# series of queued segments, it MUST process them all before
//# sending any ACK segments (MUST-59).
fn queued_input_aggregates_acknowledgments_before_output_poll() {
    let (mut a, mut b, _, client, server) = est();
    a.write(client, &[7; 192]).unwrap();
    let flight = packets(&mut a, 0);
    assert_eq!(flight.len(), 3);
    let last = seg(&flight[2]);
    let next = last.header.sequence.wrapping_add(last.payload.len() as u32);
    deliver(&mut b, 0, flight);
    let replies = packets(&mut b, 0);
    assert_eq!(replies.len(), 1);
    let ack = hdr(&replies[0]);
    assert_eq!((ack.flags, ack.acknowledgment), (wire::ACK, next));
    assert_eq!(b.read(server, &mut [0; 192]), Ok(192));
}

#[test]
fn listener_cleanup_retries_unaccepted_child_reset() {
    let (mut a, mut b, listener, _) = endpoints();
    passive_quote(&mut a, &mut b);
    b.close_listener(listener).unwrap();
    assert_eq!(b.poll_transmit(0, &mut [0; 1], 1), Err(EndpointError::Connection(Error::OutputTooSmall)));
    assert_eq!(b.buffer_bytes(), 0);
    let replies = packets(&mut b, 0);
    assert_eq!(replies.len(), 1);
    assert_ne!(hdr(&replies[0]).flags & wire::RST, 0);
    assert_eq!((b.buffer_bytes(), b.next_deadline(), b.accept(listener)), (0, None, Err(EndpointError::InvalidHandle)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//= reason=The synthetic policy is bound to a /24 ingress context; directed-broadcast knowledge is supplied explicitly, not inferred.
//# A TCP implementation MUST reject as an error a local OPEN call for an
//# invalid remote IP address (e.g., a broadcast or multicast address)
//# (MUST-46).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
//= type=test
//= reason=Checksummed SYNs exercise source and destination rejection under the required /24 context policy, with a unicast positive control.
//# |  An incoming SYN with an invalid source address MUST be ignored
//# |  either by TCP or by the IP layer [(MUST-63)] (see
//# |  Section 3.2.1.3).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
//= type=test
//= reason=Checksummed directed-broadcast SYNs are silently dropped before allocation or output in this explicit /24 context.
//# |
//# |  A TCP implementation MUST silently discard an incoming SYN segment
//# |  that is addressed to a broadcast or multicast address [(MUST-57)].
fn scoped_directed_broadcasts_are_rejected_before_open_or_input() {
    let (local, remote) = addresses();
    let (broadcast, host) = (sa("192.0.2.255:8080"), sa("192.0.2.254:8080"));
    let mut endpoint = Endpoint::new(config(), [1; 32], 0, test_subnet_policy(24)).unwrap();
    assert_eq!(endpoint.connect(0, local, broadcast), Err(EndpointError::InvalidAddress));
    assert_eq!(endpoint.connect(0, broadcast, remote), Err(EndpointError::InvalidAddress));
    assert_eq!(endpoint.listen(broadcast, 1), Err(EndpointError::Connection(Error::InvalidArgument)));
    assert!(endpoint.buffer_bytes() == 0 && packets(&mut endpoint, 0).is_empty());
    endpoint.listen(sa("0.0.0.0:8080"), 4).unwrap();
    let syn = raw_hdr(local.port(), remote.port(), 123, 0, wire::SYN);
    for ip in [ip_meta(local, broadcast), ip_meta(broadcast, remote)] {
        assert_eq!(input_header(&mut endpoint, ip, syn), InputDisposition::Dropped);
        assert!(endpoint.buffer_bytes() == 0 && packets(&mut endpoint, 0).is_empty());
    }
    assert_eq!(input_header(&mut endpoint, ip_meta(host, remote), syn), InputDisposition::Processed);
    assert!(endpoint.buffer_bytes() > 0 && packets(&mut endpoint, 0).len() == 1);
    assert!(endpoint.connect(0, local, host).is_ok() && endpoint.listen(host, 1).is_ok());
}

#[test]
fn distinct_ingress_contexts_24_broadcast_31_host_and_ipv6_behavior() {
    let (local, remote) = (sa("192.0.2.254:40000"), sa("192.0.2.255:8080"));
    for prefix in [24, 31, 32] {
        let mut endpoint = Endpoint::new(config(), [1; 32], 0, test_subnet_policy(prefix)).unwrap();
        if prefix == 24 {
            assert_eq!(endpoint.connect(0, local, remote), Err(EndpointError::InvalidAddress));
            assert!(endpoint.listen(remote, 1).is_err() && endpoint.buffer_bytes() == 0 && packets(&mut endpoint, 0).is_empty());
            continue;
        }
        assert!(endpoint.connect(0, local, remote).is_ok() && endpoint.listen(remote, 1).is_ok());
        assert_eq!(input_header(&mut endpoint, ip_meta(local, remote), raw_hdr(41000, 8080, 1, 0, wire::SYN)), InputDisposition::Processed);
        assert!(packets(&mut endpoint, 0).iter().any(|(ip, _)| ip.source == remote.ip()));
    }
    let mut endpoint = Endpoint::new(config(), [1; 32], 0, test_subnet_policy(0)).unwrap();
    assert!(endpoint.connect(0, local, remote).is_ok());
    assert_eq!(endpoint.connect(0, local, sa("255.255.255.255:8080")), Err(EndpointError::InvalidAddress));
    let (v6l, v6r) = (sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:8080"));
    assert!(endpoint.connect(0, v6l, v6r).is_ok() && endpoint.listen(v6r, 1).is_ok());
    assert_eq!(endpoint.connect(0, v6l, sa("[ff02::1]:8080")), Err(EndpointError::InvalidAddress));
}

#[test]
fn passive_report_backpressure_does_not_block_active_connection_errors() {
    let (mut a, mut b, listener, _) = endpoints();
    let (tuple, seq) = passive_quote(&mut a, &mut b);
    for _ in 0..config().max_connections {
        assert!(b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap());
    }
    let mut active_tuple = tuple;
    active_tuple.local.set_port(tuple.local.port() + 1);
    let active = b.connect(0, active_tuple.local, active_tuple.remote).unwrap();
    let seq = hdr(&packets(&mut b, 0)[0]).sequence;
    assert!(b.network_error(0, active_tuple, seq, NetworkError::HardUnreachable).unwrap());
    assert_eq!(b.state(active), Ok(State::Closed));
    for _ in 0..config().max_connections {
        assert_eq!(b.next_event(), Some(Event::PassiveError { listener, tuple, error: NetworkError::SoftUnreachable }));
    }
    assert!(matches!(b.next_event(), Some(Event::Connection(id, e)) if id == active && e.network_error == Some(NetworkError::HardUnreachable)));
    assert_eq!(b.next_event(), None);
}

fn ecn_packet(endpoint: &mut Endpoint, now: u64) -> (Transmit, Vec<u8>) {
    poll_one(endpoint, now).unwrap()
}

fn ecn_deliver(endpoint: &mut Endpoint, now: u64, packet: &(Transmit, Vec<u8>), ce: bool) {
    let tc = (packet.0.dscp << 2) | if ce { 3 } else { packet.0.ecn };
    endpoint.input_with_traffic_class(now, packet.0.ip, tc, &packet.1).unwrap();
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.2
//= type=test
//# A TCP endpoint SHOULD implement ECN as described in RFC 3168 (SHLD-
//# 8).
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Shared fresh-data output predicate excludes setup, pure ACK, reset, FIN-only, keepalive, persist and retransmitted packets. Fresh FIFO bytes (including Limited Transmit, recovery new data, data/FIN and original TLP) advance tracked sequence space and remain subject to loss recovery. Assertions cover special ECT/Not-ECT outputs, original TLP loss RTO and corrupted CE loss congestion response; no router marking claim.
//# To ensure the reliable delivery of the congestion indication
//# of the CE codepoint, an ECT codepoint MUST NOT be set in a packet
//# unless the loss of that packet in the network would be detected by
//# the end nodes and interpreted as an indication of congestion.
// Actor/condition: TCP sender and IP adapter; all ECT outputs.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# We believe that this aspect is still
//# the subject of research, so this document specifies that at this
//# time, "pure" ACK packets MUST NOT indicate ECN-Capability.
// Actor/condition: TCP sender; pure ACK output.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# Protocols and senders that only require a single ECT codepoint SHOULD
//# use ECT(0).
// Actor/condition: TCP sender; single ECT codepoint policy.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# * If a host has received an ECN-setup SYN packet, then it MAY send
//# an ECN-setup SYN-ACK packet.
// Actor/condition: TCP setup responder; received ECN-setup SYN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# Otherwise, it MUST NOT send an
//# ECN-setup SYN-ACK packet.
// Actor/condition: TCP setup responder; no received ECN-setup SYN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
// Actor/condition: TCP sender; ever transmitted ECT within this connection.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# * A host MUST NOT set ECT on SYN or SYN-ACK packets.
// Actor/condition: TCP sender; SYN/SYN-ACK output.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# When only one ECT codepoint
//# is needed by a sender for all packets sent on a TCP connection,
//# ECT(0) SHOULD be used.
// Actor/condition: TCP sender; one ECT codepoint for fresh data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First committed fresh-data CWR; lost CWR data retransmits without CWR; next fresh data after subsequent reduction carries CWR. Failed encoding cannot consume pending signaling.
//# Thus, the
//# CWR bit in the TCP header SHOULD NOT be set on retransmitted packets.
// Actor/condition: TCP sender; retransmitted data output.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First committed fresh-data CWR; lost CWR data retransmits without CWR; next fresh data after subsequent reduction carries CWR. Failed encoding cannot consume pending signaling.
//# When the TCP data sender is ready to set the CWR bit after reducing
//# the congestion window, it SHOULD set the CWR bit only on the first
//# new data packet that it transmits.
// Actor/condition: TCP sender; first fresh data after reduction.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.4
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# For the current generation of TCP congestion control algorithms, pure
//# acknowledgement packets (e.g., packets that do not contain any
//# accompanying data) MUST be sent with the not-ECT codepoint.
// Actor/condition: TCP sender; pure ACK output.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# This document specifies ECN-capable TCP implementations MUST NOT set
//# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
//# retransmitted data packets, and that the TCP data receiver SHOULD
//# ignore the ECN field on arriving data packets that are outside of the
//# receiver's current window.
// Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# To prevent such a denial-of-service attack, we
//# specify that a legitimate TCP data sender MUST NOT set an ECT
//# codepoint on retransmitted data packets, and that the TCP data
//# receiver SHOULD ignore the CE codepoint on out-of-window packets.
// Actor/condition: TCP sender and receiver; retransmitted data output and out-of-window received data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
//= type=test
//= reason=TCP flag layout: existing endpoint parses emitted SYN/SYN-ACK ECE/CWR; wire constants and encoder use the assigned low-byte positions. Erratum 2307 corrects only the RFC793 figure reference.
//# Bit 9 in the Reserved field of the TCP header is designated as the ECN-Echo flag.
// Actor/condition: TCP endpoint; selected mitigation.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
//= type=test
//= reason=TCP flag layout: existing endpoint asserts emitted CWR in setup SYN and fresh data, absent from SYN-ACK/retransmissions.
//# The CWR flag is assigned to Bit 8 in the Reserved field of the TCP header.
// Actor/condition: TCP endpoint; selected mitigation.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
// Actor/condition: TCP endpoint; any reduction cause including timeout, fast retransmit and ECN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Receive CE latch survives to the next ACK; two-packet aggregate tests mark either first or second segment, assert cumulative coverage of both and ECE, and contrast ECN-off. Immediate ACK scheduling on CE is retained.
//# When TCP receives a CE data packet at the destination end-system, the TCP data receiver sets the ECN-Echo flag in the TCP header of the subsequent ACK packet. If there is any ACK withholding implemented, as in current "delayed-ACK" TCP implementations where the TCP receiver can send an ACK for two arriving data packets, then the ECN-Echo flag in the ACK packet will be set to '1' if the CE codepoint is set in any of the data packets being acknowledged. That is, if any of the received data packets are CE packets, then the returning ACK has the ECN-Echo flag set.
// Actor/condition: TCP endpoint; CE data including delayed-ACK aggregation.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Dropped feedback/repeated echo, unmarked CWR clearing, subsequent CE and CE-marked CWR assertions establish latch behavior. Erratum 3639 clarifies CWR-before-CE; reordered older CWR is guarded by CE epoch sequence.
//# After a TCP receiver sends an ACK packet with the ECN-Echo bit set, that TCP receiver continues to set the ECN-Echo flag in all the ACK packets it sends (whether they acknowledge CE data packets or non-CE data packets) until it receives a CWR packet (a packet with the CWR flag set). After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have the ECN-Echo flag set.
// Actor/condition: TCP endpoint; echo persistence until CWR and later CE.
//= https://www.rfc-editor.org/rfc/rfc3168#section-21
//= type=test
//= reason=Output defaults to Not-ECT unless eligible fresh data with bilateral ECN; setup, control ACK, retransmission and opted-out data metadata are asserted.
//# the not-ECT codepoint should be the default.
// Actor/condition: TCP endpoint; default IP/TCP output ECN policy.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Endpoint corrupts the checksum of actual ECT data and submits it with CE; receiver drops without feedback or bytes. Sender timeout reduces cwnd and retransmits that same sequence/payload Not-ECT without CWR.
//# Similarly, if a CE packet is dropped later in the network due to corruption (bit errors), the end nodes should still invoke congestion control, just as TCP would today in response to a dropped data packet.
// Actor/condition: TCP endpoint; loss of corrupted CE data.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Bilateral setup gates fresh data ECT(0), with endpoint metadata assertions in both directions; no router marking claim.
//# For a TCP connection using ECN, new data packets are transmitted with an ECT codepoint set in the IP header.
// Actor/condition: TCP endpoint; negotiated fresh data.
fn classic_ecn_duplex_feedback_loss_cwr_and_capacity() {
    let (mut a, mut b, listener, client) = endpoints();
    let syn = ecn_packet(&mut a, 0);
    assert_eq!((syn.0.ecn, tx_seg(&syn).header.flags), (0, wire::SYN | wire::ECE | wire::CWR));
    ecn_deliver(&mut b, 0, &syn, false);
    let synack = ecn_packet(&mut b, 0);
    assert_eq!((synack.0.ecn, tx_seg(&synack).header.flags), (0, wire::SYN | wire::ACK | wire::ECE));
    ecn_deliver(&mut a, 0, &synack, false);
    let ack = ecn_packet(&mut a, 0);
    assert_eq!(ack.0.ecn, 0);
    ecn_deliver(&mut b, 0, &ack, false);
    let server = b.accept(listener).unwrap();
    {
        let (s, r, id) = (&mut a, &mut b, client);
        s.write(id, &[1; 64]).unwrap();
        let data = ecn_packet(s, 1);
        assert_eq!(data.0.ecn, 2);
        let mut corrupt = data.1.clone();
        corrupt[16] ^= 1;
        assert_eq!(r.input_with_traffic_class(1, data.0.ip, 3, &corrupt), Ok(InputDisposition::Dropped));
        assert!(poll_one(r, 1).is_none());
        ecn_deliver(r, 1, &data, true);
        let lost_ece = ecn_packet(r, 1);
        assert_eq!(lost_ece.0.ecn, 0);
        assert_ne!(tx_seg(&lost_ece).header.flags & wire::ECE, 0);
        ecn_deliver(r, 2, &data, false);
        let ece = ecn_packet(r, 2);
        assert_ne!(tx_seg(&ece).header.flags & wire::ECE, 0);
        ecn_deliver(s, 2, &ece, false);
        assert!(poll_one(s, 2).is_none());
        s.write(id, &[2; 64]).unwrap();
        assert_eq!(s.poll_transmit(2, &mut [0; 19], 64), Err(EndpointError::Connection(Error::OutputTooSmall)));
        let cwr = ecn_packet(s, 2);
        assert_eq!(cwr.0.ecn, 2);
        assert_ne!(tx_seg(&cwr).header.flags & wire::CWR, 0);
        let deadline = s.next_deadline().unwrap();
        s.on_timeout(deadline, 64).unwrap();
        let retransmit = ecn_packet(s, deadline);
        assert_eq!((retransmit.0.ecn, tx_seg(&retransmit).header.flags & wire::CWR), (0, 0));
        ecn_deliver(r, deadline, &retransmit, false);
        r.on_timeout(deadline + 200_000, 64).unwrap();
        let ack = ecn_packet(r, deadline + 200_000);
        assert_ne!(tx_seg(&ack).header.flags & wire::ECE, 0);
        ecn_deliver(s, deadline + 200_000, &ack, false);
        s.write(id, &[3; 64]).unwrap();
        assert!(poll_one(s, deadline + 200_000).is_none());
        let now = deadline + 10_200_000;
        s.on_timeout(now, 64).unwrap();
        let cwr = ecn_packet(s, now);
        assert_ne!(tx_seg(&cwr).header.flags & wire::CWR, 0);
        ecn_deliver(r, now, &cwr, false);
        r.on_timeout(now + 200_000, 64).unwrap();
        let ack = ecn_packet(r, now + 200_000);
        assert_eq!(tx_seg(&ack).header.flags & wire::ECE, 0);
        ecn_deliver(s, now + 200_000, &ack, false);
    }
    b.write(server, &[4; 64]).unwrap();
    let now = 20_000_000;
    let data = ecn_packet(&mut b, now);
    assert_eq!(data.0.ecn, 2);
    ecn_deliver(&mut a, now, &data, true);
    let ack = ecn_packet(&mut a, now);
    assert_ne!(tx_seg(&ack).header.flags & wire::ECE, 0);
    ecn_deliver(&mut b, now, &ack, false);
    b.write(server, &[5; 64]).unwrap();
    assert_ne!(tx_seg(&ecn_packet(&mut b, now)).header.flags & wire::CWR, 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
//= type=test
//= reason=Optional timeout fallback selected; asserts plain setup after timeout and ECT suppression, retaining earlier receive commitment. No RST-triggered retry claim.
//# A host that receives no reply to an ECN-setup SYN within the normal
//# SYN retransmission timeout interval MAY resend the SYN and any
//# subsequent SYN retransmissions with CWR and ECE cleared.
// Actor/condition: TCP setup initiator/responder; no setup reply before SYN retransmission timeout.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# * If a host has received an ECN-setup SYN packet, then it MAY send
//# an ECN-setup SYN-ACK packet.
// Actor/condition: TCP setup responder; received ECN-setup SYN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# Otherwise, it MUST NOT send an
//# ECN-setup SYN-ACK packet.
// Actor/condition: TCP setup responder; no received ECN-setup SYN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host MUST NOT set ECT on data packets unless it has sent at
//# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
//# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
//# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
//# packet.
// Actor/condition: TCP sender; ECT eligibility after bilateral setup with no local plain setup.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# If a host has received at least one non-ECN-setup SYN
//# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
//# data packets.
// Actor/condition: TCP sender; received any plain setup packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host that is not willing to use ECN on a TCP connection SHOULD
//# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
//# SYN-ACK packets that it sends to indicate this unwillingness.
// Actor/condition: TCP setup sender; unwilling to use ECN.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# Receivers MUST correctly handle all forms of the non-ECN-setup
//# SYN and SYN-ACK packets.
// Actor/condition: TCP setup receiver; any non-ECN-setup SYN/SYN-ACK flag combination.
//= https://www.rfc-editor.org/rfc/rfc3168#section-21
//= type=test
//= reason=Output defaults to Not-ECT unless eligible fresh data with bilateral ECN; setup, control ACK, retransmission and opted-out data metadata are asserted.
//# the not-ECT codepoint should be the default.
// Actor/condition: TCP endpoint; default IP/TCP output ECN policy.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=ECN-off CE/ECT receive tests now prove no implicit enablement or echo; negotiated exact-sequence probes explicitly honor section 6.1.6. Sender Not-ECT outputs are asserted. A receiver cannot recover an overwritten original Not-ECT from CE alone, so universal per-packet ignore applicability is not proven. Rejected errata 3636/3680 do not waive the original text; retain this unresolved interpretation/evidence obligation.
//# If the TCP connection does not wish to use ECN notification for a particular packet, the sending TCP sets the ECN codepoint to not-ECT, and the TCP receiver ignores the CE codepoint in the received packet.
// Actor/condition: TCP endpoint; packet not sent as ECN-capable.
fn classic_ecn_opt_out_and_syn_timeout_fallback() {
    for (enabled, lost_syn) in [(false, false), (true, true)] {
        let (local, remote) = addresses();
        let mut cfg = config();
        cfg.connection.ecn = enabled;
        let (mut a, mut b) = (ep(config(), 1), ep(cfg, 2));
        let listener = b.listen(remote, 4).unwrap();
        let id = a.connect(0, local, remote).unwrap();
        let first = ecn_packet(&mut a, 0);
        let now = if lost_syn { 1_000_000 } else { 0 };
        let syn = if lost_syn {
            a.on_timeout(now, 64).unwrap();
            assert!(a.poll_transmit(now, &mut [0; 19], 64).is_err());
            let syn = ecn_packet(&mut a, now);
            assert_eq!(tx_seg(&syn).header.flags, wire::SYN);
            syn
        } else {
            first
        };
        ecn_deliver(&mut b, now, &syn, false);
        let synack = ecn_packet(&mut b, now);
        assert_eq!(tx_seg(&synack).header.flags, wire::SYN | wire::ACK);
        ecn_deliver(&mut a, now, &synack, false);
        pump(&mut a, &mut b, now);
        let server = b.accept(listener).unwrap();
        for (ep, id) in [(&mut a, id), (&mut b, server)] {
            ep.write(id, &[0; 64]).unwrap();
            assert_eq!(ecn_packet(ep, now).0.ecn, 0);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Endpoint corrupts the checksum of actual ECT data and submits it with CE; receiver drops without feedback or bytes. Sender timeout reduces cwnd and retransmits that same sequence/payload Not-ECT without CWR.
//# Similarly, if a CE packet is dropped later in the network due to corruption (bit errors), the end nodes should still invoke congestion control, just as TCP would today in response to a dropped data packet.
fn corrupted_ce_data_loss_invokes_sender_congestion() {
    let (mut a, mut b, _, client, server) = est();
    a.write(client, &[1; 64]).unwrap();
    let data = ecn_packet(&mut a, 1);
    assert_eq!(data.0.ecn, 2);
    let mut corrupt = data.1.clone();
    corrupt[16] ^= 1;
    assert_eq!(b.input_with_traffic_class(1, data.0.ip, 3, &corrupt), Ok(InputDisposition::Dropped));
    assert_eq!(b.read(server, &mut [0; 64]), Err(EndpointError::Connection(Error::WouldBlock)));
    assert!(poll_one(&mut b, 1).is_none());
    let before = a.transport_info(client).unwrap().cwnd;
    let deadline = a.next_deadline().unwrap();
    a.on_timeout(deadline, 64).unwrap();
    assert!(a.transport_info(client).unwrap().cwnd < before);
    let retry = ecn_packet(&mut a, deadline);
    assert_eq!(retry.0.ecn, 0);
    let r = tx_seg(&retry);
    assert_eq!((r.header.sequence, r.payload, r.header.flags & wire::CWR), (tx_seg(&data).header.sequence, &[1; 64][..], 0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
//= type=test
//# TCP implementations MAY pass the most recently received
//# Differentiated Services field up to the application (MAY-9).
fn received_dscp_is_validated_per_connection_and_independent_of_send_dscp() {
    let (mut a, mut b, listener, client) = endpoints();
    assert_eq!(a.received_dscp(client), Ok(None));
    a.set_dscp(client, 46).unwrap();
    let syn = ecn_packet(&mut a, 0);
    ecn_deliver(&mut b, 0, &syn, false);
    let synack = ecn_packet(&mut b, 0);
    a.input_with_traffic_class(0, synack.0.ip, 10 << 2 | 3, &synack.1).unwrap();
    assert_eq!(a.received_dscp(client), Ok(Some(10)));
    let mut corrupt = synack.1.clone();
    corrupt[16] ^= 1;
    assert_eq!(a.input_with_traffic_class(0, synack.0.ip, 63 << 2, &corrupt), Ok(InputDisposition::Dropped));
    assert_eq!(a.received_dscp(client), Ok(Some(10)));
    let unknown = IpMetadata { source: "192.0.2.99".parse().unwrap(), ..synack.0.ip };
    let bytes = enc(unknown, tx_seg(&synack).header, &[], &[]);
    a.input_with_traffic_class(0, unknown, 63 << 2, &bytes).unwrap();
    assert_eq!(a.received_dscp(client), Ok(Some(10)));
    let mut ack = ecn_packet(&mut a, 0);
    if tx_seg(&ack).header.flags & wire::RST != 0 {
        ack = ecn_packet(&mut a, 0);
    }
    assert_eq!((ack.0.dscp, synack.0.dscp), (46, 0));
    ecn_deliver(&mut b, 0, &ack, false);
    let server = b.accept(listener).unwrap();
    assert_eq!(b.received_dscp(server), Ok(Some(46)));
    a.abort(client).unwrap();
    packets(&mut a, 0);
    a.release(client).unwrap();
    assert_eq!(a.received_dscp(client), Err(EndpointError::InvalidHandle));
}

#[test]
fn optional_stream_controls_refresh_endpoint_work_and_charge_marker_storage() {
    let (mut a, mut b, listener, client) = endpoints();
    assert_eq!(a.buffer_bytes(), connection_charge(&config()));
    pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    while a.next_event().is_some() {}
    while b.next_event().is_some() {}
    a.write_with_push(client, b"retain!", false).unwrap();
    assert!(packets(&mut a, 0).is_empty() && a.flush(client) == Ok(0));
    a.write_with_push(client, b"ab", false).unwrap();
    assert!(packets(&mut a, 0).is_empty());
    a.write_with_push(client, b"cd", true).unwrap();
    pump(&mut a, &mut b, 0);
    assert!(matches!(b.next_event(), Some(Event::Connection(id, e)) if id == server && e.readable && e.pushed));
    let mut retained = [0; 7];
    assert_eq!((b.read(server, &mut retained), &retained), (Ok(7), b"retain!"));
    b.close(server).unwrap();
    assert_eq!(b.read(server, &mut [0]), Err(EndpointError::Connection(Error::InvalidState)));
    assert!(matches!(b.next_event(), Some(Event::Connection(id, e)) if id == server && e.closed == Some(CloseReason::Aborted)));
    pump(&mut a, &mut b, 0);
    assert_eq!((a.close_reason(client), a.flush(client)), (Ok(Some(CloseReason::Reset)), Err(EndpointError::Connection(Error::InvalidState))));

    let mut limited = config();
    limited.max_buffer_bytes = connection_charge(&config()) - 1;
    let (local, remote) = addresses();
    assert_eq!(ep(limited, 3).connect(0, local, remote), Err(EndpointError::Connection(Error::NoMemory)));
}

#[test]
fn flush_discards_unsent_data_after_peer_advertises_zero_window() {
    let (mut a, mut b, _, client, server) = est();
    a.write(client, &[42; 1024]).unwrap();
    pump(&mut a, &mut b, 0);
    for t in 1..=8 {
        tick(&mut a, &mut b, t * 200_000);
    }
    assert_eq!(a.acknowledged(client), Ok(1024));
    a.write_with_push(client, b"discard", false).unwrap();
    assert!(packets(&mut a, 1_600_000).is_empty() && a.flush(client) == Ok(7));
    read_eq(&mut b, server, &[42; 1024]);
    pump(&mut a, &mut b, 1_600_000);
    a.write(client, b"replacement").unwrap();
    pump(&mut a, &mut b, 1_600_000);
    read_eq(&mut b, server, b"replacement");
}

fn completed_route(hops: &[u8]) -> Ipv4Options {
    let mut bytes = [0; 40];
    let len = 3 + hops.len() * 4;
    bytes[..3].copy_from_slice(&[131, len as u8, len as u8 + 1]);
    for (i, &hop) in hops.iter().enumerate() {
        bytes[3 + i * 4..7 + i * 4].copy_from_slice(&[192, 0, 2, hop]);
    }
    Ipv4Options::parse(&bytes[..len], true).unwrap()
}

fn option_packet(endpoint: &mut Endpoint, now: u64) -> (Transmit, Vec<u8>) {
    for _ in 0..64 {
        if let Some(p) = poll_one(endpoint, now) {
            return p;
        }
    }
    panic!("no output");
}

fn assert_route(packet: Transmit, bytes: &[u8], hops: &[u8]) {
    use core::net::{IpAddr, Ipv4Addr};
    let expected: Vec<_> = hops.iter().map(|&n| Ipv4Addr::new(192, 0, 2, n)).collect();
    assert_eq!(packet.ipv4_options.source_route.unwrap().hops(), expected);
    let (IpAddr::V4(source), IpAddr::V4(remote)) = (packet.ip.source, packet.ip.destination) else {
        panic!()
    };
    let mut options = [0; 40];
    let (first, len) = packet.ipv4_options.encode(source, remote, 0, &mut options).unwrap();
    assert!(wire::parse(packet.ip, bytes).is_ok());
    if !hops.is_empty() {
        assert!(len <= 40 && first == expected[0]);
        assert!(wire::parse(IpMetadata { source: packet.ip.source, destination: first.into() }, bytes).is_err());
        assert_eq!(&options[3 + 4 * (hops.len() - 1)..7 + 4 * (hops.len() - 1)], &remote.octets());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
//= type=test
//# When a TCP connection is OPENed passively and a packet arrives with a
//# completed IP Source Route Option (containing a return route), TCP
//# implementations MUST save the return route and use it for all
//# segments sent on this connection (MUST-53).  If a different source
//# route arrives in a later segment, the later definition SHOULD
//# override the earlier one (SHLD-24).
#[test]
fn ipv4_passive_owned_return_route_replacement_and_rejected_tcp_metadata() {
    let mut cfg = config();
    cfg.ipv4_options_enabled = true;
    let (mut a, mut b, listener, _) = pair_cfg(cfg);
    let (syn, bytes) = option_packet(&mut a, 0);
    let (route_a, route_b) = (completed_route(&[8, 9]), completed_route(&[10, 11]));
    b.input_with_ipv4_options(0, syn.ip, 0, route_a, &bytes).unwrap();
    let (synack, bytes) = option_packet(&mut b, 0);
    assert_route(synack, &bytes, &[9, 8]);
    a.input(0, synack.ip, &bytes).unwrap();
    let (ack, ack_bytes) = option_packet(&mut a, 0);
    b.input_with_ipv4_options(0, ack.ip, 0, route_a, &ack_bytes).unwrap();
    let server = b.accept(listener).unwrap();
    assert_eq!(b.received_ipv4_options(server), Ok(Some(route_a)));
    let orig = wire::parse(ack.ip, &ack_bytes).unwrap().header;
    for case in 0..4 {
        let mut h = orig;
        match case {
            0 => h.sequence = h.sequence.wrapping_add(1_000_000),
            1 => h.acknowledgment = h.acknowledgment.wrapping_add(1_000_000),
            2 => h.flags = 0,
            _ => {}
        }
        let mut forged = enc(ack.ip, h, &[], &[]);
        if case == 3 {
            forged[16] ^= 1;
        }
        b.input_with_ipv4_options(0, ack.ip, 0, route_b, &forged).unwrap();
        assert_eq!(b.received_ipv4_options(server), Ok(Some(route_a)));
        b.write(server, b"x").unwrap();
        let (p, bs) = option_packet(&mut b, 0);
        assert_route(p, &bs, &[9, 8]);
    }
    b.input_with_ipv4_options(0, ack.ip, 0, route_b, &ack_bytes).unwrap();
    assert_eq!(b.received_ipv4_options(server), Ok(Some(route_b)));
    b.write(server, b"x").unwrap();
    let (p, bs) = option_packet(&mut b, 0);
    assert_route(p, &bs, &[11, 10]);
    b.input(0, ack.ip, &ack_bytes).unwrap();
    assert_eq!(b.received_ipv4_options(server), Ok(Some(Ipv4Options::default())));
    b.write(server, b"x").unwrap();
    let (p, bs) = option_packet(&mut b, 0);
    assert_route(p, &bs, &[11, 10]);
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
//= type=test
//# An application MUST be able to specify a source route when it
//# actively opens a TCP connection (MUST-51), and this MUST take
//# precedence over a source route received in a datagram (MUST-52).
#[test]
fn ipv4_active_route_precedence_and_unoverridden_active_learning() {
    use core::net::Ipv4Addr;
    let (local, remote) = addresses();
    for explicit in [false, true] {
        let mut cfg = config();
        cfg.ipv4_options_enabled = true;
        let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2));
        b.listen(remote, 4).unwrap();
        let options = OutgoingIpv4Options {
            source_route: explicit.then(|| SourceRoute::new(&[Ipv4Addr::new(192, 0, 2, 7)], true).unwrap()),
            ..Default::default()
        };
        let client = a.connect_with_ipv4_options(0, local, remote, options).unwrap();
        let (syn, bytes) = option_packet(&mut a, 0);
        if explicit {
            assert_route(syn, &bytes, &[7]);
        }
        b.input(0, syn.ip, &bytes).unwrap();
        let (synack, bytes) = option_packet(&mut b, 0);
        let mut bad_h = wire::parse(synack.ip, &bytes).unwrap().header;
        bad_h.acknowledgment = bad_h.acknowledgment.wrapping_add(500);
        a.input_with_ipv4_options(0, synack.ip, 0, completed_route(&[13]), &enc(synack.ip, bad_h, &[], &[])).unwrap();
        assert_eq!(a.received_ipv4_options(client), Ok(None));
        packets(&mut a, 0);
        a.input_with_ipv4_options(0, synack.ip, 0, completed_route(&[9]), &bytes).unwrap();
        let (pkt, bs) = option_packet(&mut a, 0);
        assert_route(pkt, &bs, if explicit { &[7] } else { &[9] });
        assert_eq!((pkt.ipv4_options.source_route.unwrap().strict, a.tuple(client)), (explicit, Ok(cli_tuple())));
    }
}

#[test]
fn ipv4_opaque_metadata_default_admission_and_failed_input_safety() {
    let (mut a, mut b, listener, client) = endpoints();
    let options = Ipv4Options::parse(&[30, 2, 7, 7, 8, 192, 0, 2, 9, 68, 8, 9, 0, 0x80, 0, 0, 1, 158, 3, 0], false).unwrap();
    let (syn, bytes) = option_packet(&mut a, 0);
    let buffers = b.buffer_bytes();
    for meta in [
        completed_route(&[7]),
        Ipv4Options::parse(&[137, 7, 8, 192, 0, 2, 7], true).unwrap(),
        Ipv4Options::parse(&[7, 3, 4, 68, 4, 5, 0, 131, 7, 8, 192, 0, 2, 7, 30, 2], true).unwrap(),
    ] {
        assert_eq!(b.input_with_ipv4_options(0, syn.ip, 0, meta, &bytes), Ok(InputDisposition::Dropped));
        assert_eq!(b.buffer_bytes(), buffers);
    }
    let v6 = IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: "2001:db8::2".parse().unwrap() };
    assert_eq!(b.input_with_ipv4_options(0, v6, 0, options, &bytes), Ok(InputDisposition::Dropped));
    assert_eq!(b.buffer_bytes(), buffers);
    b.input_with_ipv4_options(0, syn.ip, 0, options, &bytes).unwrap();
    let (synack, bytes) = option_packet(&mut b, 0);
    assert_eq!(synack.ipv4_options, OutgoingIpv4Options::default());
    a.input(0, synack.ip, &bytes).unwrap();
    let (ack, bytes) = option_packet(&mut a, 0);
    b.input_with_ipv4_options(0, ack.ip, 0, options, &bytes).unwrap();
    let server = b.accept(listener).unwrap();
    assert_eq!(b.received_ipv4_options(server), Ok(Some(options)));
    let mut corrupt = bytes.clone();
    corrupt[16] ^= 1;
    let changed = Ipv4Options::parse(&[158, 2], false).unwrap();
    b.input_with_ipv4_options(0, ack.ip, 0, changed, &corrupt).unwrap();
    assert_eq!(b.received_ipv4_options(server), Ok(Some(options)));
    a.write(client, b"opaque metadata").unwrap();
    let (data, bytes) = option_packet(&mut a, 0);
    b.input_with_ipv4_options(0, data.ip, 0, changed, &bytes).unwrap();
    assert_eq!(b.received_ipv4_options(server), Ok(Some(changed)));
    read_eq(&mut b, server, b"opaque metadata");
    b.enable_output_reservations().unwrap();
    b.write(server, b"reply").unwrap();
    let (reserved, token) = b.poll_reserved_transmit(0, &mut [0; 1500], 32).unwrap();
    assert_eq!(reserved.packet.unwrap().ipv4_options, OutgoingIpv4Options::default());
    let allocation = b.buffer_bytes();
    assert_eq!(b.input_with_ipv4_options(0, data.ip, 0, options, &bytes), Err(EndpointError::OutputReserved));
    assert_eq!((b.received_ipv4_options(server), b.buffer_bytes()), (Ok(Some(changed)), allocation));
    b.accept_transmit(0, token.unwrap()).unwrap();
}

#[test]
fn ipv4_options_security_profile_validation_and_control_route() {
    use core::net::Ipv4Addr;
    let (local, remote) = addresses();
    let options = OutgoingIpv4Options {
        source_route: Some(SourceRoute::new(&[Ipv4Addr::new(192, 0, 2, 7)], false).unwrap()),
        ..Default::default()
    };
    let mut a = ep(config(), 1);
    assert!(a.connect_with_ipv4_options(0, local, remote, options).is_err());
    let mut cfg = config();
    cfg.ipv4_options_enabled = true;
    let mut b = ep(cfg, 2);
    let mut bad = options;
    bad.source_route = Some(SourceRoute::new(&[Ipv4Addr::new(192, 0, 2, 255)], false).unwrap());
    assert!(b.connect_with_ipv4_options(0, local, remote, bad).is_err());
    assert!(b.connect_with_ipv4_options(0, sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:80"), options).is_err());
    let client = a.connect(0, local, remote).unwrap();
    let (syn, bytes) = option_packet(&mut a, 0);
    assert_eq!(a.input_with_ipv4_options(0, syn.ip, 0, completed_route(&[7]), &bytes), Ok(InputDisposition::Dropped));
    assert_eq!(a.received_ipv4_options(client), Ok(None));
    assert_eq!(b.input_with_ipv4_options(0, syn.ip, 0, completed_route(&[255]), &bytes), Ok(InputDisposition::Dropped));
    assert!(!b.has_pending_output());
    b.input_with_ipv4_options(0, syn.ip, 0, completed_route(&[7, 8]), &bytes).unwrap();
    let (reset, rbytes) = option_packet(&mut b, 0);
    assert_route(reset, &rbytes, &[8, 7]);
    assert_ne!(wire::parse(reset.ip, &rbytes).unwrap().header.flags & wire::RST, 0);
    let v6 = IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: "2001:db8::2".parse().unwrap() };
    assert_eq!(b.input_with_ipv4_options(0, v6, 0, completed_route(&[7]), &bytes), Ok(InputDisposition::Dropped));
}

#[test]
fn ipv4_options_reserve_send_budget_without_lowering_receive_mss() {
    for base in [68, 1480, u16::MAX] {
        let mut cfg = config();
        cfg.ipv4_options_enabled = true;
        cfg.connection.mss = 1460;
        cfg.connection.send_capacity = 65536;
        cfg.connection.receive_capacity = 65536;
        cfg.connection.send_ip_payload_limit = base;
        cfg.connection.receive_ip_payload_limit = 1480;
        let (mut a, mut b, _, client) = pair_cfg(cfg);
        let (syn, bytes) = option_packet(&mut a, 0);
        assert_eq!(wire::parse(syn.ip, &bytes).unwrap().options.mss, Some(1460));
        b.input(0, syn.ip, &bytes).unwrap();
        pump(&mut a, &mut b, 0);
        a.write(client, &[0; 3000]).unwrap();
        assert!(packets(&mut a, 0).iter().all(|(_, bs)| bs.len() <= usize::from(base.min(65515) - 40)));
    }
    for base in [0, 39, 40, 67] {
        let mut cfg = config();
        cfg.ipv4_options_enabled = true;
        cfg.connection.send_ip_payload_limit = base;
        assert!(Endpoint::new(cfg, [1; 32], 0, test_policy).is_err());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
//= type=test
//# A TCP implementation MAY support the Timestamp (MAY-10) and Record
//# Route (MAY-11) Options.
#[test]
fn ipv4_outgoing_requests_and_received_owned_snapshot() {
    use core::net::{IpAddr, Ipv4Addr};
    let (local, remote) = addresses();
    let mut cfg = config();
    cfg.ipv4_options_enabled = true;
    let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2));
    let listener = b.listen(remote, 4).unwrap();
    let request = OutgoingIpv4Options {
        source_route: Some(SourceRoute::new(&[], false).unwrap()),
        record_route_slots: Some(2),
        timestamp: Some(TimestampRequest::AddressTimes(2)),
    };
    for invalid in [
        OutgoingIpv4Options { source_route: None, ..request },
        OutgoingIpv4Options { record_route_slots: Some(9), ..request },
        OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [Ipv4Addr::BROADCAST; 4], len: 1 }), ..request },
    ] {
        assert!(a.connect_with_ipv4_options(0, local, remote, invalid).is_err());
    }
    a.connect_with_ipv4_options(0, local, remote, request).unwrap();
    let (syn, bytes) = option_packet(&mut a, 0);
    assert_eq!(syn.ipv4_options, request);
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (syn.ip.source, syn.ip.destination) else { panic!() };
    let mut raw = [0; 40];
    let (_, len) = syn.ipv4_options.encode(src, dst, 0x8000_0001, &mut raw).unwrap();
    let options = Ipv4Options::parse(&raw[..len], true).unwrap().record(dst, 0x8000_0002).unwrap();
    raw.fill(0);
    b.input_with_ipv4_options(0, syn.ip, 0, options, &bytes).unwrap();
    let (synack, bytes) = option_packet(&mut b, 0);
    a.input(0, synack.ip, &bytes).unwrap();
    let (ack, bytes) = option_packet(&mut a, 0);
    b.input_with_ipv4_options(0, ack.ip, 0, options, &bytes).unwrap();
    let server = b.accept(listener).unwrap();
    assert_eq!(b.received_ipv4_options(server), Ok(Some(options)));
}

fn time_wait_endpoint(
    cfg: EndpointConfig,
) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header, u32) {
    time_wait_endpoint_with(cfg, true)
}

fn time_wait_endpoint_with(
    cfg: EndpointConfig,
    reuse: bool,
) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header, u32) {
    let (local, remote) = addresses();
    time_wait_endpoint_at(cfg, reuse, local, remote, b"")
}

fn time_wait_endpoint_at(
    mut cfg: EndpointConfig,
    reuse: bool,
    local: core::net::SocketAddr,
    remote: core::net::SocketAddr,
    unread: &[u8],
) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header, u32) {
    let mut a = ep(cfg.clone(), 1);
    cfg.reuse_time_wait = reuse;
    let mut b = ep(cfg, 2);
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(0, local, remote).unwrap();
    pump(&mut a, &mut b, 1_000);
    let server = b.accept(listener).unwrap();
    b.shutdown(server).unwrap();
    pump(&mut a, &mut b, 2_000);
    if !unread.is_empty() {
        assert_eq!(a.write(client, unread), Ok(unread.len()));
        pump(&mut a, &mut b, 2_500);
    }
    a.shutdown(client).unwrap();
    let fin = packets(&mut a, 3_000);
    let peer_ts = seg(&fin[0]).options.timestamps.map_or(0, |ts| ts.0);
    deliver(&mut b, 3_000, fin);
    let final_ack = packets(&mut b, 3_000);
    assert_eq!(final_ack.len(), 1);
    assert_eq!(b.state(server), Ok(State::TimeWait));
    (b, listener, server, ip_meta(local, remote), hdr(&final_ack[0]), peer_ts)
}

fn tw_segment(ip: IpMetadata, old: wire::Header, seq: u32, ack: u32, flags: u8, ts: Option<(u32, u32)>) -> Vec<u8> {
    tw_segment_with_payload(ip, old, seq, ack, flags, ts, &[])
}

fn tw_segment_with_payload(
    ip: IpMetadata,
    old: wire::Header,
    seq: u32,
    ack: u32,
    flags: u8,
    ts: Option<(u32, u32)>,
    payload: &[u8],
) -> Vec<u8> {
    let mut options = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some((value, echo)) = ts {
        options[4..8].copy_from_slice(&value.to_be_bytes());
        options[8..].copy_from_slice(&echo.to_be_bytes());
    }
    enc(
        ip,
        raw_hdr(old.destination_port, old.source_port, seq, ack, flags),
        if ts.is_some() { &options } else { &[] },
        payload,
    )
}

fn assert_time_wait_ack(output: &[(IpMetadata, Vec<u8>)], old: wire::Header) {
    assert_eq!(output.len(), 1);
    let ack = seg(&output[0]);
    assert_eq!((ack.header.flags, ack.header.sequence, ack.header.acknowledgment, ack.payload.is_empty()), (wire::ACK, old.sequence, old.acknowledgment, true));
}

// The fixture exchanges real endpoint SYN/data-control/FIN packets, not synthetic
// state changes; reopening packets below isolate the RFC freshness boundaries.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# This algorithm for reducing TIME-WAIT is a Best
//# Current Practice that SHOULD be implemented since Timestamp Options
//# are commonly used, and using them to reduce TIME-WAIT provides
//# benefits for busy Internet servers (SHLD-4).
#[test]
fn time_wait_reuse_timestamp_and_sequence_freshness() {
    for old_ts in [false, true] {
        for case in 0..8 {
            let mut cfg = config();
            cfg.connection.timestamps = old_ts;
            let (mut b, listener, old, ip, h, last_ts) = time_wait_endpoint(cfg);
            let (newer, older) = (h.acknowledgment.wrapping_add(100), h.acknowledgment.wrapping_sub(100));
            let (seq, ts, expected) = match case {
                0 => (older, Some(last_ts.wrapping_add(1)), old_ts),
                1 => (newer, Some(last_ts), true),
                2 => (older, Some(last_ts), false),
                3 => (newer, Some(last_ts.wrapping_sub(1)), !old_ts),
                4 => (newer, None, true),
                5 => (older, None, false),
                6 => (newer, Some(last_ts.wrapping_add(1 << 31)), !old_ts),
                _ => (h.acknowledgment.wrapping_add(1 << 31), None, false),
            };
            let syn = tw_segment(ip, h, seq, 0, wire::SYN, ts.map(|v| (v, 0)));
            assert_eq!(b.input(4_000, ip, &syn), Ok(InputDisposition::Processed));
            assert_eq!(b.state(old), Ok(if expected { State::Closed } else { State::TimeWait }));
            assert_eq!((b.listen_overflows(), b.listen_drops(), b.time_wait_connections()), (0, 0, usize::from(!expected)));
            assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
            let output = packets(&mut b, 4_000);
            if !expected {
                assert_time_wait_ack(&output, h);
            } else {
                assert_eq!(output.len(), 1);
                let synack = hdr(&output[0]);
                assert_eq!(crate::seq::Seq(synack.sequence).serial_cmp(crate::seq::Seq(h.sequence)), Some(core::cmp::Ordering::Greater));
                assert_eq!(synack.flags & (wire::SYN | wire::ACK), wire::SYN | wire::ACK);
            }
        }
    }
}

#[test]
fn a_reopened_connection_that_fails_leaves_no_time_wait() {
    for (released, payload) in [(false, b"".as_slice()), (true, b"".as_slice()), (false, b"data".as_slice()), (true, b"data".as_slice())] {
        let mut cfg = config();
        cfg.connection.timestamps = true;
        let (mut b, listener, old, ip, h, ts) = time_wait_endpoint(cfg);
        let charge = b.buffer_bytes();
        if released {
            b.release(old).unwrap();
            assert_eq!(b.buffer_bytes(), 0);
        }
        let baseline = b.buffer_bytes();
        let seq = h.acknowledgment.wrapping_add(100);
        b.input(4_000, ip, &tw_segment_with_payload(ip, h, seq, 0, wire::SYN, Some((ts + 1, 0)), payload)).unwrap();
        assert_eq!((b.buffer_bytes(), b.time_wait_connections()), (baseline + charge + syn_data_charge(payload.len()), 0));
        assert_eq!(b.state(old), if released { Err(EndpointError::InvalidHandle) } else { Ok(State::Closed) });
        let new_iss = hdr(&packets(&mut b, 4_000)[0]).sequence;
        b.input(5_000, ip, &tw_segment(ip, h, seq + 1, new_iss + 1, wire::RST, None)).unwrap();
        assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
        assert!(packets(&mut b, 5_000).is_empty());
        let tuple = srv_tuple();
        assert_eq!((b.buffer_bytes(), b.time_wait_connections(), b.connection_id(tuple)), (baseline, 0, None));
        assert!(b.connect(5_000, tuple.local, tuple.remote).is_ok());
    }
}

#[test]
fn short_time_wait_ends_at_its_configured_deadline() {
    let mut cfg = config();
    cfg.connection.time_wait_us = 0;
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
    let tuple = srv_tuple();
    for time_wait_us in [1, 1_000] {
        for released in [false, true] {
            cfg.connection.time_wait_us = time_wait_us;
            let (mut b, _, old, _, _, _) = time_wait_endpoint(cfg.clone());
            let expiry = 3_000 + time_wait_us;
            assert_eq!(b.next_deadline(), Some(expiry));
            if released {
                b.release(old).unwrap();
            }
            let end = b.next_deadline().unwrap();
            assert!(end >= expiry && end - expiry < b.timer_wheel().lateness_bound(time_wait_us) && (released || end == expiry));
            b.on_timeout(expiry - 1, 64).unwrap();
            assert_eq!((b.connection_exists(old), b.time_wait_connections()), (!released, 1));
            assert_eq!(b.connect(expiry - 1, tuple.local, tuple.remote), Err(EndpointError::AddressInUse));
            b.on_timeout(end, 64).unwrap();
            assert!(packets(&mut b, end).is_empty());
            assert_eq!((b.connection_exists(old), b.time_wait_connections()), (!released, 0));
            assert!(b.connect(end, tuple.local, tuple.remote).is_ok());
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//= reason=Freshness applies to passive SYN requests with or without payload; the ordinary factory independently enforces early-data authorization and resource admission.
//# * If TCP Timestamps would be enabled for the new incarnation of the
//# connection, and the timestamp contained in the incoming SYN segment is
//# greater than the last timestamp seen on the previous incarnation of the
//# connection (for that direction of the data transfer), honor the
//# connection request (creating a connection in the SYN-RECEIVED state).
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//= reason=New bilateral timestamps admit the request independently of sequence when the old incarnation did not negotiate timestamps.
//# * If TCP Timestamps would be enabled for the new incarnation of the
//# connection, honor the incoming connection request (creating a connection
//# in the SYN-RECEIVED state).
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//# In the above explanation, the phrase "TCP Timestamps would be enabled
//# for the new incarnation for the connection" means that the incoming SYN
//# segment contains a TCP Timestamps option (i.e., the client has enabled
//# TCP Timestamps), and that the SYN/ACK segment that would be sent in
//# response to it would also contain a Timestamps option (i.e., the server
//# has enabled TCP Timestamps). In such a scenario, TCP Timestamps would be
//# enabled for the new incarnation of the connection.
//= https://www.rfc-editor.org/rfc/rfc6191#section-4
//= type=test
//= reason=Newer bilateral timestamps admit older ISNs for empty and data-bearing requests; equal timestamps still require a sequence strictly after the peer FIN.
//# An implementation of the mechanism proposed in this document would
//# enable recycling of the TIME-WAIT state even in the presence of ISNs
//# that are not monotonically increasing across connections, except when
//# the timestamp contained in the incoming SYN is equal to the last
//# timestamp seen on the connection in the TIME-WAIT state (for that
//# direction of the data transfer).
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//= reason=Only a SYN without ACK or RST to a TIME-WAIT connection reaches reopen_time_wait, whose reuse_syn freshness uses both the incoming sequence number and its Timestamps option when present. Reuse enabled versus disabled leaves results, state, resources, deadlines and emitted bytes identical in CLOSED, LISTEN, SYN-SENT, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2, CLOSE-WAIT, LAST-ACK and CLOSING across flag, checksum, timestamp and sequence variants.
//# The following paragraphs summarize the processing of SYN segments
//# received for connections in the TIME-WAIT state. The processing of SYN
//# segments received for connections in all other states is unchanged. Both
//# the ISN (Initial Sequence Number) and the Timestamps option (if present)
//# of the incoming SYN segment are included in the heuristics performed for
//# allowing a high connection-establishment rate.
#[cfg(feature = "packet-test-controls")]
#[test]
fn rfc6191_reuse_all_timestamp_sequence_branches() {
    let tuple = srv_tuple();
    for old_ts in [false, true] {
        for srv_ts in [false, true] {
            for cli_ts in [false, true] {
                for ts_delta in [u32::MAX, 0, 1] {
                    for seq_delta in [u32::MAX, 0, 1, 100] {
                        let mut cfg = config();
                        cfg.connection.timestamps = old_ts;
                        let (mut b, listener, old, ip, h, last_ts) = time_wait_endpoint(cfg);
                        b.packet_test_timestamp_default(srv_ts);
                        let (baseline, deadline) = (b.buffer_bytes(), b.next_deadline());
                        let (seq, ts) = (h.acknowledgment.wrapping_add(seq_delta), last_ts.wrapping_add(ts_delta));
                        let enabled = srv_ts && cli_ts;
                        let newer_seq = matches!(seq_delta, 0 | 1 | 100);
                        let expected = if old_ts && enabled {
                            ts_delta == 1 || ts_delta == 0 && newer_seq
                        } else {
                            enabled || newer_seq
                        };
                        let syn = tw_segment(ip, h, seq, 0, wire::SYN, cli_ts.then_some((ts, 0)));
                        assert_eq!(b.input(4_000, ip, &syn), Ok(InputDisposition::Processed));
                        assert_eq!((b.state(old), b.time_wait_connections()), (Ok(if expected { State::Closed } else { State::TimeWait }), usize::from(!expected)));
                        assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
                        let current = b.connection_id(tuple).unwrap();
                        let output = packets(&mut b, 4_000);
                        if expected {
                            assert_eq!((output.len(), b.state(current)), (1, Ok(State::SynReceived)));
                            assert_ne!(current, old);
                            let sa = seg(&output[0]);
                            assert_eq!((sa.header.flags & (wire::SYN | wire::ACK), sa.header.acknowledgment, sa.options.timestamps.is_some()), (wire::SYN | wire::ACK, seq.wrapping_add(1), enabled));
                            assert!(crate::seq::Seq(sa.header.sequence).after(crate::seq::Seq(h.sequence)));
                        } else {
                            assert_time_wait_ack(&output, h);
                            assert_eq!((current, b.buffer_bytes(), b.next_deadline()), (old, baseline, deadline));
                            if old_ts && enabled && ts_delta == u32::MAX {
                                let retry = tw_segment(ip, h, seq, 0, wire::SYN, Some((last_ts.wrapping_add(1), 0)));
                                assert_eq!(b.input(5_000, ip, &retry), Ok(InputDisposition::Processed));
                                assert_eq!((b.state(b.connection_id(tuple).unwrap()), packets(&mut b, 5_000).len(), b.state(old), b.time_wait_connections()), (Ok(State::SynReceived), 1, Ok(State::Closed), 0));
                            }
                        }
                    }
                }
            }
        }
    }
}

// Payload and auxiliary flags follow the ordinary passive factory after freshness.
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//# * If TCP Timestamps would be enabled for the new incarnation of the
//# connection, and the timestamp contained in the incoming SYN segment is
//# greater than the last timestamp seen on the previous incarnation of the
//# connection (for that direction of the data transfer), honor the
//# connection request (creating a connection in the SYN-RECEIVED state).
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//# * If TCP Timestamps would be enabled for the new incarnation of the
//# connection, the timestamp contained in the incoming SYN segment is equal
//# to the last timestamp seen on the previous incarnation of the connection
//# (for that direction of the data transfer), and the Sequence Number of
//# the incoming SYN segment is greater than the last sequence number seen
//# on the previous incarnation of the connection (for that direction of the
//# data transfer), honor the connection request (creating a connection in
//# the SYN-RECEIVED state).
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//# * If TCP Timestamps would not be enabled for the new incarnation of the
//# connection, but the Sequence Number of the incoming SYN segment is
//# greater than the last sequence number seen on the previous incarnation
//# of the connection (for the same direction of the data transfer), honor
//# the connection request (creating a connection in the SYN-RECEIVED
//# state).
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//# * If TCP Timestamps would be enabled for the new incarnation of the
//# connection, honor the incoming connection request (creating a connection
//# in the SYN-RECEIVED state).
//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//# * If TCP Timestamps would not be enabled for the new incarnation of the
//# connection, but the Sequence Number of the incoming SYN segment is
//# greater than the last sequence number seen on the previous incarnation
//# of the connection (for the same direction of the data transfer), honor
//# the incoming connection request (creating a connection in the
//# SYN-RECEIVED state).
//= https://www.rfc-editor.org/rfc/rfc6191#section-4
//= type=test
//# An implementation of the mechanism proposed in this document would
//# enable recycling of the TIME-WAIT state even in the presence of ISNs
//# that are not monotonically increasing across connections, except when
//# the timestamp contained in the incoming SYN is equal to the last
//# timestamp seen on the connection in the TIME-WAIT state (for that
//# direction of the data transfer).
#[cfg(feature = "packet-test-controls")]
#[test]
fn rfc6191_data_bearing_syn_uses_freshness_and_passive_authorization() {
    let tuple = srv_tuple();
    let check = |old_ts: bool, srv_ts: bool, cli_ts: bool, ts_delta: u32, seq_delta: u32, newer_seq: bool, aux: u8| {
        let mut cfg = config();
        cfg.connection.timestamps = old_ts;
        let (mut b, listener, old, ip, h, last_ts) = time_wait_endpoint(cfg);
        b.packet_test_timestamp_default(srv_ts);
        let (baseline, deadline, old_opts) = (b.buffer_bytes(), b.next_deadline(), b.received_ipv4_options(old).unwrap());
        let seq = h.acknowledgment.wrapping_sub(1).wrapping_add(seq_delta);
        let ts = last_ts.wrapping_add(ts_delta);
        let enabled = srv_ts && cli_ts;
        let expected = if old_ts && enabled {
            matches!(ts_delta, 1 | 0x7fff_ffff) || ts_delta == 0 && newer_seq
        } else {
            enabled || newer_seq
        };
        let syn = tw_segment_with_payload(ip, h, seq, 0, wire::SYN | aux, cli_ts.then_some((ts, 0)), b"data");
        assert_eq!(wire::parse(ip, &syn).unwrap().payload, b"data");
        assert_eq!(b.input(4_000, ip, &syn), Ok(InputDisposition::Processed));
        assert_eq!((b.state(old), b.time_wait_connections(), b.received_ipv4_options(old).unwrap(), b.readable_bytes(old)), (Ok(if expected { State::Closed } else { State::TimeWait }), usize::from(!expected), old_opts, Ok(0)));
        let current = b.connection_id(tuple).unwrap();
        let output = packets(&mut b, 4_000);
        assert_eq!((output.len(), b.accept(listener)), (1, Err(EndpointError::Connection(Error::WouldBlock))));
        if expected {
            assert_ne!(current, old);
            assert_eq!((b.state(current), b.readable_bytes(current)), (Ok(State::SynReceived), Ok(0)));
            let sa = seg(&output[0]);
            assert_eq!((sa.header.flags & (wire::SYN | wire::ACK), sa.header.acknowledgment, sa.options.timestamps.is_some()), (wire::SYN | wire::ACK, seq.wrapping_add(1), enabled));
            if enabled {
                assert_eq!(sa.options.timestamps.unwrap().1, ts);
            }
            assert!(crate::seq::Seq(sa.header.sequence).after(crate::seq::Seq(h.sequence)));
            let ack = tw_segment(ip, h, seq.wrapping_add(1), sa.header.sequence.wrapping_add(1), wire::ACK, enabled.then_some((ts, sa.options.timestamps.unwrap_or_default().0)));
            b.input(5_000, ip, &ack).unwrap();
            assert_eq!(b.accept(listener), Ok(current));
            assert_eq!(b.state(current), Ok(if aux & wire::FIN != 0 { State::CloseWait } else { State::Established }));
            read_eq(&mut b, current, b"data");
            assert_eq!(b.readable_bytes(current), Ok(0));
        } else {
            assert_time_wait_ack(&output, h);
            assert_eq!((current, b.buffer_bytes(), b.next_deadline()), (old, baseline, deadline));
            let retry = tw_segment_with_payload(ip, h, h.acknowledgment, 0, wire::SYN | aux, cli_ts.then_some((last_ts.wrapping_add(1), 0)), b"data");
            assert_eq!(b.input(5_000, ip, &retry), Ok(InputDisposition::Processed));
            assert_ne!(b.connection_id(tuple), Some(old));
            assert_eq!((packets(&mut b, 5_000).len(), b.state(old), b.time_wait_connections()), (1, Ok(State::Closed), 0));
        }
    };
    let seqs = [(u32::MAX, false), (0, false), (1, true), (2, true), (0x7fff_ffff, true), (0x8000_0000, false), (0x8000_0001, false)];
    let tss = [u32::MAX, 0, 1, 0x7fff_ffff, 0x8000_0000, 0x8000_0001];
    for old_ts in [false, true] {
        for srv_ts in [false, true] {
            for cli_ts in [false, true] {
                for ts_d in [u32::MAX, 0, 1] {
                    for (seq_d, newer) in [(0, false), (1, true)] {
                        check(old_ts, srv_ts, cli_ts, ts_d, seq_d, newer, 0);
                    }
                }
            }
        }
    }
    for ts_d in tss {
        check(true, true, true, ts_d, 0, false, 0);
    }
    for (seq_d, newer) in seqs {
        check(false, false, false, 0, seq_d, newer, 0);
        check(true, true, true, 0, seq_d, newer, 0);
    }
    for aux in [0, wire::PSH, wire::URG, wire::FIN, wire::ECE | wire::CWR, wire::PSH | wire::URG | wire::FIN] {
        check(true, true, true, 1, 0, false, aux);
        check(true, true, true, u32::MAX, 1, true, aux);
    }
}

//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//= reason=Wire-established FIN frontiers at zero and wrap admit FIN+1/FIN+2, reject FIN, and reject the exact serial half-space from FIN for payload and empty SYNs.
//# The "last sequence number seen on the previous incarnation of the
//# connection (for the same direction of the data transfer)" refers to the
//# last sequence number used by the previous incarnation of the connection
//# (for the same direction of the data transfer), and not to the last
//# value seen in the Sequence Number field of the corresponding segments.
//# That is, it refers to the sequence number corresponding to the FIN flag
//# of the previous incarnation of the connection, for that direction of
//# the data transfer.
#[test]
fn rfc6191_sequence_reuse_uses_peer_fin_serial_frontier() {
    let (local, remote) = addresses();
    let (ip, tuple) = (ip_meta(local, remote), srv_tuple());
    for old_ts in [false, true] {
        for incoming_ts in [false, true] {
            for fin in [0, u32::MAX - 1, u32::MAX] {
                for payload in [b"".as_slice(), b"data".as_slice()] {
                    for (offset, accepted) in [(u32::MAX, false), (0, false), (1, true), (2, true), (0x7fff_ffff, true), (0x8000_0000, false), (0x8000_0001, false)] {
                        let mut cfg = config();
                        cfg.connection.timestamps = old_ts;
                        cfg.reuse_time_wait = true;
                        let mut b = ep(cfg, 2);
                        let listener = b.listen(remote, 4).unwrap();
                        let mut h = raw_hdr(remote.port(), local.port(), 0, 0, 0);
                        b.input(1_000, ip, &tw_segment(ip, h, fin.wrapping_sub(1), 0, wire::SYN, old_ts.then_some((1, 0)))).unwrap();
                        let iss = hdr(&packets(&mut b, 1_000)[0]).sequence;
                        b.input(2_000, ip, &tw_segment(ip, h, fin, iss.wrapping_add(1), wire::ACK, old_ts.then_some((2, 1)))).unwrap();
                        let old = b.accept(listener).unwrap();
                        b.shutdown(old).unwrap();
                        let local_fin = hdr(&packets(&mut b, 2_000)[0]).sequence;
                        b.input(3_000, ip, &tw_segment(ip, h, fin, local_fin.wrapping_add(1), wire::ACK | wire::FIN, old_ts.then_some((3, 2)))).unwrap();
                        h = hdr(&packets(&mut b, 3_000)[0]);
                        assert_eq!((h.acknowledgment, b.state(old)), (fin.wrapping_add(1), Ok(State::TimeWait)));
                        let (baseline, deadline) = (b.buffer_bytes(), b.next_deadline());
                        let syn = tw_segment_with_payload(ip, h, fin.wrapping_add(offset), 0, wire::SYN, incoming_ts.then_some((3, 0)), payload);
                        assert_eq!(b.input(4_000, ip, &syn), Ok(InputDisposition::Processed));
                        assert_eq!(b.state(old), Ok(if accepted { State::Closed } else { State::TimeWait }));
                        let output = packets(&mut b, 4_000);
                        if accepted {
                            assert_eq!(output.len(), 1);
                            let sa = hdr(&output[0]);
                            assert_eq!(sa.acknowledgment, fin.wrapping_add(offset).wrapping_add(1));
                            assert!(crate::seq::Seq(sa.sequence).after(crate::seq::Seq(h.sequence)));
                            let child = b.connection_id(tuple).unwrap();
                            assert_ne!(child, old);
                            assert_eq!((b.state(child), b.readable_bytes(child)), (Ok(State::SynReceived), Ok(0)));
                        } else {
                            assert_time_wait_ack(&output, h);
                            assert_eq!((b.connection_id(tuple), b.buffer_bytes(), b.next_deadline()), (Some(old), baseline, deadline));
                        }
                    }
                }
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc6429#section-1
//= type=test
//# This guidance is not intended to preclude resource management by the
//# operating system or application, which may request that connections be
//# aborted regardless of whether or not they are in the persist condition.
//# The TCP implementation needs to, of course, comply by aborting such
//# connections.
//= https://www.rfc-editor.org/rfc/rfc6429#section-2
//= type=test
//# Clearly, a system needs to be robust to such attacks and allow
//# connections in the persist condition to be aborted in the same way as
//# any other connection.
//= https://www.rfc-editor.org/rfc/rfc6429#section-4
//= type=test
//# Though unstated in RFC 1122, but implicit for system robustness, a TCP
//# implementation needs to allow connections in the ZWP or persist
//# condition to be closed or aborted by their applications or other
//# resource management routines in the operating system.
#[test]
fn rfc6429_explicit_abort_of_responsive_zero_window_connection() {
    for close_first in [false, true] {
        let (mut a, mut b, _, client, server) = est();
        a.write(client, &[7; 1024]).unwrap();
        tick(&mut a, &mut b, 200_000);
        assert_eq!(b.readable_bytes(server), Ok(1024));
        a.write(client, b"blocked response").unwrap();
        if close_first {
            a.shutdown(client).unwrap();
        }
        for _ in 0..3 {
            let when = a.next_deadline().unwrap();
            a.on_timeout(when, 64).unwrap();
            let probes = packets(&mut a, when);
            assert_eq!(probes.len(), 1);
            deliver(&mut b, when, probes);
            let replies = packets(&mut b, when);
            assert_eq!(replies.len(), 1);
            let r = hdr(&replies[0]);
            assert_eq!((r.window, r.flags & wire::ACK), (0, wire::ACK));
            deliver(&mut a, when, replies);
            assert_eq!((a.state(client), a.close_reason(client)), (Ok(State::Established), Ok(None)));
        }
        let when = a.next_deadline().unwrap();
        a.abort(client).unwrap();
        assert_eq!((a.state(client), a.close_reason(client)), (Ok(State::Closed), Ok(Some(CloseReason::Aborted))));
        assert!(core::iter::from_fn(|| a.next_event()).any(|e| matches!(e, Event::Connection(id, ev) if id == client && ev.closed == Some(CloseReason::Aborted))));
        assert_eq!(a.write(client, b"late"), Err(EndpointError::Connection(Error::InvalidState)));
        let reset = packets(&mut a, when);
        assert_eq!(reset.len(), 1);
        let s = seg(&reset[0]);
        assert_eq!((s.header.flags & wire::RST, s.payload.is_empty()), (wire::RST, true));
        deliver(&mut b, when, reset);
        assert_eq!((b.state(server), b.close_reason(server)), (Ok(State::Closed), Ok(Some(CloseReason::Reset))));
        assert!(packets(&mut a, when).is_empty());
    }
}

#[test]
fn time_wait_old_expiry_and_slot_generation_do_not_remove_or_restore_replacement() {
    for (establish, payload) in [(false, b"".as_slice()), (true, b"".as_slice()), (false, b"data".as_slice()), (true, b"data".as_slice())] {
        let mut cfg = config();
        cfg.connection.timestamps = true;
        let expiry = 3_000 + cfg.connection.time_wait_us;
        let (mut b, listener, old, ip, h, ts) = time_wait_endpoint(cfg);
        let baseline = b.buffer_bytes();
        b.release(old).unwrap();
        let seq = h.acknowledgment.wrapping_add(100);
        b.input(expiry - 1_000, ip, &tw_segment_with_payload(ip, h, seq, 0, wire::SYN, Some((ts + 1, 0)), payload)).unwrap();
        let new_iss = hdr(&packets(&mut b, expiry - 1_000)[0]).sequence;
        b.on_timeout(expiry, 64).unwrap();
        packets(&mut b, expiry);
        assert_eq!((b.buffer_bytes(), b.state(old)), (baseline + syn_data_charge(payload.len()), Err(EndpointError::InvalidHandle)));
        let spare = b.connect(expiry, sa("192.0.2.2:8081"), addresses().0).unwrap();
        let res = tw_segment(ip, h, seq + 1, new_iss.wrapping_add(1), if establish { wire::ACK } else { wire::RST }, Some((ts + 2, 240002)));
        b.input(expiry + 1, ip, &res).unwrap();
        packets(&mut b, expiry + 1);
        assert_eq!(b.state(spare), Ok(State::SynSent));
        if establish {
            let child = b.accept(listener).unwrap();
            assert_eq!(b.state(child), Ok(State::Established));
            assert_ne!(child, old);
            assert_eq!(b.connect(expiry + 1, addresses().1, addresses().0), Err(EndpointError::AddressInUse));
        } else {
            assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
            assert!(b.connect(expiry + 1, addresses().1, addresses().0).is_ok());
        }
    }
}

#[test]
fn time_wait_reuse_capacity_and_listener_pressure_leave_old_record_unchanged() {
    for (pressure, payload) in [(0, b"".as_slice()), (1, b"".as_slice()), (2, b"".as_slice()), (3, b"".as_slice()), (0, b"data".as_slice()), (1, b"data".as_slice()), (2, b"data".as_slice()), (3, b"data".as_slice())] {
        let mut cfg = config();
        cfg.connection.timestamps = true;
        if pressure == 0 {
            cfg.max_connections = 4;
        } else if pressure == 1 {
            cfg.max_buffer_bytes = connection_charge(&cfg);
        }
        let (mut b, listener, old, ip, h, ts) = time_wait_endpoint(cfg);
        if pressure == 0 {
            for port in 8081..8084 {
                b.connect(3_000, core::net::SocketAddr::new(ip.destination, port), addresses().0).unwrap();
            }
        } else if pressure == 2 {
            b.close_listener(listener).unwrap();
        } else if pressure == 3 {
            for port in 40001..40006 {
                let mut hdr_i = h;
                hdr_i.destination_port = port;
                b.input(3_000, ip, &tw_segment(ip, hdr_i, 99, 0, wire::SYN, Some((4, 0)))).unwrap();
                let pkts = packets(&mut b, 3_000);
                let reply = seg(&pkts[0]);
                let ack = tw_segment(ip, hdr_i, 100, reply.header.sequence.wrapping_add(1), wire::ACK, Some((5, reply.options.timestamps.unwrap().0)));
                assert_eq!(b.input(3_000, ip, &ack), Ok(InputDisposition::Processed));
            }
            assert_eq!(b.listener_queue_info(listener), Ok((5, 4)));
        }
        packets(&mut b, 3_000);
        let bytes = b.buffer_bytes();
        let syn = tw_segment_with_payload(ip, h, h.acknowledgment + 100, 0, wire::SYN, Some((ts + 1, 0)), payload);
        assert_eq!(b.input(4_000, ip, &syn), Ok(if pressure == 2 { InputDisposition::Processed } else { InputDisposition::Dropped }));
        assert_eq!((b.buffer_bytes(), b.state(old), b.time_wait_connections()), (bytes, Ok(State::TimeWait), 1));
        let output = packets(&mut b, 4_000);
        if pressure == 2 {
            assert_time_wait_ack(&output, h);
        } else {
            assert!(output.is_empty());
        }
        assert_eq!((b.listen_overflows(), b.listen_drops()), match pressure { 0 | 1 => (0, 1), 2 => (0, 0), _ => (1, 1) });
    }
}

#[test]
fn a_time_wait_answers_a_syn_that_may_not_reopen_it_as_without_reuse() {
    for released in [false, true] {
        for no_listener in [false, true] {
            let mut answers = Vec::new();
            for reuse in [false, true] {
                let mut cfg = config();
                cfg.connection.timestamps = true;
                cfg.connection.challenge_ack_limit = 2;
                let (mut b, listener, old, ip, h, ts) = time_wait_endpoint_with(cfg, reuse);
                b.set_mark(old, 0x2a).unwrap();
                if released {
                    b.release(old).unwrap();
                }
                if no_listener {
                    b.close_listener(listener).unwrap();
                }
                packets(&mut b, 3_000);
                let deadline = b.next_deadline();
                let val = if no_listener { ts.wrapping_add(1) } else { ts.wrapping_sub(1) };
                let syn = tw_segment(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((val, 0)));
                let mut output = Vec::new();
                for now in [4_000, 4_001, 4_002] {
                    assert_eq!(b.input(now, ip, &syn), Ok(InputDisposition::Processed));
                    let mut answer = Vec::new();
                    while let Some((pkt, bs)) = poll_one(&mut b, now) {
                        assert_eq!(pkt.mark, 0x2a);
                        answer.push((pkt.ip, bs));
                    }
                    output.push(answer);
                }
                assert_time_wait_ack(&output[0], h);
                assert_time_wait_ack(&output[1], h);
                assert!(output[2].is_empty());
                assert_eq!((b.time_wait_connections(), b.connection_exists(old), b.listen_overflows(), b.listen_drops(), b.next_deadline()), (1, !released, 0, 0, deadline));
                answers.push(output);
            }
            assert_eq!(answers[0], answers[1]);
        }
    }
}

// Linux counts a SYN its full SYN queue refuses (tcp_syncookies=0), and one
// refused for memory, in ListenDrops alone; one its full accept queue
// refuses also in ListenOverflows
// (accept_queue_overflows_count_refused_syns_and_held_acks).
// A segment whose TCP checksum is wrong is discarded (RFC 9293 MUST-3) and
// counted, as Linux counts TCP_MIB_CSUMERRORS; other malformed segments are
// discarded uncounted.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# and the receiver MUST check it (MUST-3).
#[test]
fn checksum_errors_count_segments_with_a_bad_tcp_checksum() {
    let (mut a, mut b, _, _) = endpoints();
    let (ip, syn) = packets(&mut a, 0).pop().unwrap();
    let mut corrupt = syn.clone();
    corrupt[4] ^= 1;
    let mut short = syn.clone();
    short[12] = 4 << 4;
    for pkt in [&corrupt[..], &syn[..19], &short[..]] {
        assert_eq!(b.input(0, ip, pkt), Ok(InputDisposition::Dropped));
    }
    assert!(b.checksum_errors() == 1 && packets(&mut b, 0).is_empty());
    assert_eq!(b.input(0, ip, &syn), Ok(InputDisposition::Processed));
    assert_eq!(b.checksum_errors(), 1);
}

#[test]
fn a_device_verified_checksum_is_not_verified_again() {
    let (mut a, mut b, _, _) = endpoints();
    let (ip, mut syn) = packets(&mut a, 0).pop().unwrap();
    syn[16] ^= 1;
    let verified = RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() };
    let feed = |b: &mut Endpoint, m| b.input_with_metadata(0, ip, 0, Ipv4Options::default(), &syn, m);
    assert_eq!(feed(&mut b, RxPacketMetadata::default()), Ok(InputDisposition::Dropped));
    assert_eq!(feed(&mut b, verified), Ok(InputDisposition::Processed));
    assert_eq!(b.checksum_errors(), 1);
}

#[test]
fn listen_overflows_and_drops_count_the_syns_a_listener_refuses() {
    let (local, remote) = addresses();
    for case in 0..3 {
        let mut cfg = config();
        if case == 1 {
            cfg.max_connections = 2;
        } else if case == 2 {
            cfg.max_buffer_bytes = connection_charge(&cfg);
        }
        let (mut a, mut b) = (ep(config(), 1), ep(cfg, 2));
        let listener = b.listen(remote, [0, 2, 4][case]).unwrap();
        if case == 1 {
            a.connect(0, port_addr(local, 40002), remote).unwrap();
            pump(&mut a, &mut b, 0);
            b.accept(listener).unwrap();
        }
        let first = a.connect(0, local, remote).unwrap();
        let second = a.connect(0, port_addr(local, 40001), remote).unwrap();
        let mut syns = packets(&mut a, 0);
        assert_eq!(syns.len(), 2);
        let (ip, refused) = syns.pop().unwrap();
        deliver(&mut b, 0, syns);
        assert_eq!((b.listen_overflows(), b.listen_drops()), (0, 0));
        assert_eq!(b.input(0, ip, &refused), Ok(InputDisposition::Dropped));
        assert_eq!((b.listen_overflows(), b.listen_drops()), (0, 1));
        pump(&mut a, &mut b, 0);
        b.accept(listener).unwrap();
        assert_eq!(a.state(first), Ok(State::Established));
        tick(&mut a, &mut b, 1_000_000);
        assert_eq!(
            (a.state(second), b.listen_overflows(), b.listen_drops()),
            if case == 0 { (Ok(State::Established), 0, 1) } else { (Ok(State::SynSent), 0, 2) }
        );
    }
}

// A SYN burst past the backlog: as in Linux, the SYN queue takes backlog + 1
// SYNs and drops the rest (ListenDrops alone, as without SYN cookies), the
// accept queue takes backlog + 1 connections, and a SYN finding it full is
// dropped as an overflow. The peers retransmit their SYNs, and every
// connection completes as accept() makes room.
#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//# If passive, enter the LISTEN state and return.
fn syn_burst_past_the_backlog_fills_both_queues_and_completes_on_retries() {
    let (local, remote) = addresses();
    let mut cfg = config();
    cfg.max_connections = 16;
    let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2));
    assert_eq!(b.listen(remote, 17), Err(EndpointError::Connection(Error::InvalidArgument)));
    let listener = b.listen(remote, 1).unwrap();
    let clients: Vec<_> = (40001..40007).map(|p| a.connect(0, port_addr(local, p), remote).unwrap()).collect();
    let established = |a: &Endpoint| clients.iter().filter(|&&id| a.state(id) == Ok(State::Established)).count();
    pump(&mut a, &mut b, 0);
    assert_eq!((b.listener_queue_info(listener), b.listen_overflows(), b.listen_drops(), established(&a)), (Ok((2, 1)), 0, 4, 2));
    tick(&mut a, &mut b, 1_000_000);
    assert_eq!((b.listener_queue_info(listener), b.listen_overflows(), b.listen_drops(), established(&a)), (Ok((2, 1)), 4, 8, 2));
    let (mut accepted, mut now) = (Vec::new(), 1_000_000);
    while accepted.len() < clients.len() && now < 64_000_000 {
        accepted.extend(core::iter::from_fn(|| b.accept(listener).ok()));
        now += 100_000;
        tick(&mut a, &mut b, now);
    }
    accepted.extend(core::iter::from_fn(|| b.accept(listener).ok()));
    assert_eq!((accepted.len(), established(&a)), (clients.len(), clients.len()));
    assert!(accepted.into_iter().all(|id| b.state(id) == Ok(State::Established)));
}

#[test]
fn accept_queue_overflow_holds_the_handshake_until_accept() {
    let (local, remote) = addresses();
    let (mut a, mut b) = (ep(config(), 1), ep(config(), 2));
    let listener = b.listen(remote, 1).unwrap();
    let from = |pkts: &[(IpMetadata, Vec<u8>)], p: u16| pkts.iter().filter(|pkt| hdr(pkt).source_port == p).cloned().collect::<Vec<_>>();
    a.connect(0, port_addr(local, 40001), remote).unwrap();
    a.connect(0, port_addr(local, 40002), remote).unwrap();
    deliver(&mut b, 0, packets(&mut a, 0));
    deliver(&mut a, 0, packets(&mut b, 0));
    let acks = packets(&mut a, 0);
    deliver(&mut b, 0, from(&acks, 40001));
    let third = a.connect(0, port_addr(local, 40003), remote).unwrap();
    deliver(&mut b, 0, packets(&mut a, 0));
    deliver(&mut a, 0, packets(&mut b, 0));
    assert_eq!(a.state(third), Ok(State::Established));
    let last = packets(&mut a, 0);
    deliver(&mut b, 0, from(&acks, 40002));
    assert_eq!((b.listener_queue_info(listener), b.listen_overflows(), b.listen_drops()), (Ok((2, 1)), 0, 0));
    for (ip, bytes) in last {
        assert_eq!(b.input(0, ip, &bytes), Ok(InputDisposition::Dropped));
    }
    assert_eq!((b.listen_overflows(), b.listen_drops()), (1, 1));
    a.write(third, b"hi").unwrap();
    for (ip, bytes) in packets(&mut a, 0) {
        assert_eq!(b.input(0, ip, &bytes), Ok(InputDisposition::Dropped));
    }
    assert_eq!((b.listen_overflows(), b.listen_drops(), b.listener_queue_info(listener)), (2, 2, Ok((2, 1))));
    let first = b.accept(listener).unwrap();
    assert_eq!(b.listener_queue_info(listener), Ok((1, 1)));
    assert!(packets(&mut b, 0).is_empty());
    let mut now = 0;
    while b.listener_queue_info(listener) == Ok((1, 1)) && now < 8_000_000 {
        now += 100_000;
        tick(&mut a, &mut b, now);
    }
    assert_eq!((b.listener_queue_info(listener), b.listen_overflows(), b.listen_drops()), (Ok((2, 1)), 2, 2));
    let (second, child) = (b.accept(listener).unwrap(), b.accept(listener).unwrap());
    assert!([first, second, child].into_iter().all(|id| b.state(id) == Ok(State::Established)));
    tick(&mut a, &mut b, now + 2_000_000);
    read_eq(&mut b, child, b"hi");
}

#[test]
fn a_syn_reopening_a_time_wait_skips_the_syn_queue_bound() {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    let (mut b, _, old, ip, h, ts) = time_wait_endpoint(cfg);
    let syn_from = |p| tw_segment(ip, wire::Header { destination_port: p, ..h }, 99, 0, wire::SYN, Some((4, 0)));
    for port in 40001..40006 {
        assert_eq!(b.input(3_000, ip, &syn_from(port)), Ok(InputDisposition::Processed));
    }
    assert_eq!(b.input(3_000, ip, &syn_from(40006)), Ok(InputDisposition::Dropped));
    assert_eq!((b.listen_overflows(), b.listen_drops()), (0, 1));
    packets(&mut b, 3_000);
    let syn = tw_segment(ip, h, h.acknowledgment + 100, 0, wire::SYN, Some((ts + 1, 0)));
    assert_eq!(b.input(4_000, ip, &syn), Ok(InputDisposition::Processed));
    assert_eq!((b.state(old), b.listen_overflows(), b.listen_drops()), (Ok(State::Closed), 0, 1));
}

#[test]
fn time_wait_connections_follow_entry_release_expiry_and_abort() {
    let enter_tw = || {
        let (mut a, mut b, _, client, server) = est();
        a.shutdown(client).unwrap();
        pump(&mut a, &mut b, 1_000);
        assert_eq!((a.state(client), a.time_wait_connections()), (Ok(State::FinWait2), 0));
        b.shutdown(server).unwrap();
        pump(&mut a, &mut b, 2_000);
        assert_eq!((a.state(client), b.state(server), a.time_wait_connections(), b.time_wait_connections()), (Ok(State::TimeWait), Ok(State::Closed), 1, 0));
        (a, client)
    };
    let expiry = 2_000 + config().connection.time_wait_us;
    for released in [false, true] {
        let (mut a, client) = enter_tw();
        if released {
            a.release(client).unwrap();
        }
        let end = a.next_deadline().unwrap();
        assert!(end >= expiry && end - expiry < a.timer_wheel().lateness_bound(config().connection.time_wait_us) && (released || end == expiry));
        a.on_timeout(expiry - 1, 64).unwrap();
        assert_eq!(a.time_wait_connections(), 1);
        a.on_timeout(end, 64).unwrap();
        assert!(packets(&mut a, end).is_empty());
        assert_eq!((a.time_wait_connections(), a.connection_exists(client)), (0, !released));
    }
    let (mut a, client) = enter_tw();
    a.abort(client).unwrap();
    assert_eq!((a.state(client), a.time_wait_connections()), (Ok(State::Closed), 0));
    a.release(client).unwrap();
    assert!(packets(&mut a, 2_000).is_empty() && !a.connection_exists(client) && a.time_wait_connections() == 0);
}

#[test]
fn time_wait_connections_drop_when_a_syn_reopens_the_tuple() {
    for (released, establish) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut cfg = config();
        cfg.connection.timestamps = true;
        let expiry = 3_000 + cfg.connection.time_wait_us;
        let (mut b, listener, old, ip, h, ts) = time_wait_endpoint(cfg);
        if released {
            b.release(old).unwrap();
        }
        assert_eq!(b.time_wait_connections(), 1);
        let seq = h.acknowledgment.wrapping_add(100);
        assert_eq!(b.input(4_000, ip, &tw_segment(ip, h, seq, 0, wire::SYN, Some((ts + 1, 0)))), Ok(InputDisposition::Processed));
        assert_eq!(b.time_wait_connections(), 0);
        let out = packets(&mut b, 4_000);
        let synack = seg(&out[0]);
        let res = if establish {
            tw_segment(ip, h, seq + 1, synack.header.sequence.wrapping_add(1), wire::ACK, Some((ts + 2, synack.options.timestamps.unwrap().0)))
        } else {
            tw_segment(ip, h, seq + 1, synack.header.sequence.wrapping_add(1), wire::RST, None)
        };
        b.input(5_000, ip, &res).unwrap();
        packets(&mut b, 5_000);
        if establish {
            let new = b.accept(listener).unwrap();
            assert_eq!(b.state(new), Ok(State::Established));
        } else {
            assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
        }
        b.on_timeout(expiry, 64).unwrap();
        packets(&mut b, expiry);
        assert_eq!((b.time_wait_connections(), b.connection_exists(old), b.listen_overflows(), b.listen_drops()), (0, !released, 0, 0));
        if !released {
            assert_eq!(b.state(old), Ok(State::Closed));
        }
    }
}

#[test]
fn timestamps_two_endpoints_reopen_and_transfer_after_time_wait() {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.reuse_time_wait = true;
    let expiry = 3_000 + cfg.connection.time_wait_us;
    let (local, remote) = addresses();
    let (mut a, mut b, listener, first) = pair_cfg(cfg);
    pump(&mut a, &mut b, 1_000);
    let old = b.accept(listener).unwrap();
    b.write(old, b"old stream").unwrap();
    b.shutdown(old).unwrap();
    pump(&mut a, &mut b, 2_000);
    a.shutdown(first).unwrap();
    pump(&mut a, &mut b, 3_000);
    assert_eq!(b.state(old), Ok(State::TimeWait));
    a.release(first).unwrap();
    b.release(old).unwrap();
    b.set_listener_application_timeout(listener, Some(1_234_000)).unwrap();
    let second = a.connect(10_000, local, remote).unwrap();
    pump(&mut a, &mut b, 11_000);
    b.set_listener_application_timeout(listener, Some(3_456_000)).unwrap();
    let new = b.accept(listener).unwrap();
    assert_eq!((b.application_timeout(new), a.state(second)), (Ok(Some(1_234_000)), Ok(State::Established)));
    assert_ne!(old, new);
    a.write(second, b"new stream").unwrap();
    pump(&mut a, &mut b, 12_000);
    read_eq(&mut b, new, b"new stream");
    b.on_timeout(expiry, 64).unwrap();
    packets(&mut b, expiry);
    assert_eq!((b.state(new), b.state(old)), (Ok(State::Established), Err(EndpointError::InvalidHandle)));
}

#[test]
fn time_wait_reopened_candidate_timeout_frees_the_tuple() {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.connection.user_timeout_us = 180_000_000;
    let (mut b, listener, old, ip, h, ts) = time_wait_endpoint(cfg);
    let baseline = b.buffer_bytes();
    b.input(4_000, ip, &tw_segment(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((ts + 1, 0)))).unwrap();
    packets(&mut b, 4_000);
    b.on_timeout(180_004_000, 64).unwrap();
    packets(&mut b, 180_004_000);
    assert_eq!((b.buffer_bytes(), b.state(old), b.time_wait_connections(), b.accept(listener)), (baseline, Ok(State::Closed), 0, Err(EndpointError::Connection(Error::WouldBlock))));
    assert!(b.connect(180_004_000, addresses().1, addresses().0).is_ok());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
//# While still under discussion, to enable research into this area it is
//# now RECOMMENDED that when generating an <RST>, if the segment causing
//# the <RST> to be generated contains a Timestamps option, the <RST>
//# should also contain a Timestamps option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
//# In the <RST> segment,
//# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
//# SEG.TSval SHOULD be set to zero.
fn timestamps_endpoint_config_and_control_reset_budgets() {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.connection.send_ip_payload_limit = 39;
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
    cfg.connection.send_ip_payload_limit = 40;
    let mut b = ep(cfg, 1);
    let (local, remote) = addresses();
    let ip = ip_meta(local, remote);
    let h = raw_hdr(remote.port(), local.port(), 0, 0, 0);
    b.input(1_000, ip, &tw_segment(ip, h, 123, 0, wire::SYN, Some((77, 0)))).unwrap();
    assert!(b.poll_transmit(1_000, &mut [0; 31], 16).is_err());
    let reset = packets(&mut b, 1_000);
    assert_eq!(reset.len(), 1);
    let s = seg(&reset[0]);
    assert_eq!((s.options.timestamps, s.header.flags), (Some((0, 77)), wire::RST | wire::ACK));
}

#[test]
fn timestamp_ipv4_option_budget_and_paws_gate_route_updates() {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.ipv4_options_enabled = true;
    cfg.connection.send_ip_payload_limit = 79;
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
    cfg.connection.send_ip_payload_limit = 80;
    let (mut a, mut b, listener, client) = pair_cfg(cfg);
    let (route, changed) = (completed_route(&[8, 9]), completed_route(&[10, 11]));
    let (syn, bytes) = option_packet(&mut a, 1_000);
    assert_eq!(syn.len, 40);
    b.input_with_ipv4_options(1_000, syn.ip, 0, route, &bytes).unwrap();
    let (synack, bytes) = option_packet(&mut b, 1_000);
    assert_eq!(synack.len, 40);
    a.input(1_000, synack.ip, &bytes).unwrap();
    let (ack, bytes) = option_packet(&mut a, 1_000);
    b.input_with_ipv4_options(1_000, ack.ip, 0, route, &bytes).unwrap();
    let server = b.accept(listener).unwrap();
    let parsed = wire::parse(ack.ip, &bytes).unwrap();
    let baseline = parsed.options.timestamps.unwrap().0;
    for (value, accepted) in [(baseline.wrapping_sub(1), false), (baseline.wrapping_add(1), true)] {
        let mut opts = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 1];
        opts[4..8].copy_from_slice(&value.to_be_bytes());
        b.input_with_ipv4_options(2_000, ack.ip, 0, changed, &enc(ack.ip, parsed.header, &opts, &[])).unwrap();
        assert_eq!(b.received_ipv4_options(server), Ok(Some(if accepted { changed } else { route })));
    }
    a.write(client, &[42; 64]).unwrap();
    for p in packets(&mut a, 2_000) {
        let s = seg(&p);
        assert!(p.1.len() <= 40 && s.payload.len() <= 8 && s.options.timestamps.is_some());
    }
}

#[test]
fn time_wait_reuse_keeps_new_syn_return_route_and_timestamp_options() {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.ipv4_options_enabled = true;
    let (mut b, _, old, ip, h, last_ts) = time_wait_endpoint(cfg);
    let syn = tw_segment(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((last_ts.wrapping_add(1), 0)));
    b.input_with_ipv4_options(4_000, ip, 0, completed_route(&[8, 9]), &syn).unwrap();
    let (synack, bytes) = option_packet(&mut b, 4_000);
    assert_route(synack, &bytes, &[9, 8]);
    assert!(wire::parse(synack.ip, &bytes).unwrap().options.timestamps.is_some());
    assert_eq!(b.state(old), Ok(State::Closed));
}

#[test]
fn address_policy_roles_owned_context_and_source_selection() {
    use std::{cell::RefCell, rc::Rc};
    let (local, remote) = addresses();
    let calls = Rc::new(RefCell::new(Vec::new()));
    let observed = calls.clone();
    let locals = [remote.ip()];
    let mut endpoint = Endpoint::new(config(), [1; 32], 0, move |req| {
        observed.borrow_mut().push(req);
        match req {
            AddressValidation::Bind { local } => locals.contains(&local),
            AddressValidation::Incoming { source, destination } => source == local.ip() && locals.contains(&destination),
            AddressValidation::Open { .. } | AddressValidation::Route { .. } => false,
        }
    })
    .unwrap();
    assert!(endpoint.listen(sa("0.0.0.0:8080"), 1).is_err() && endpoint.listen(local, 1).is_err());
    endpoint.listen(remote, 1).unwrap();
    assert_eq!(endpoint.connect_with_source(0, None, local, |_| Ok(remote)), Err(EndpointError::InvalidAddress));
    assert_eq!(calls.borrow().last(), Some(&AddressValidation::Open { local: remote.ip(), remote: local.ip() }));
    assert!(endpoint.buffer_bytes() == 0 && packets(&mut endpoint, 0).is_empty());
    let (header, ip) = (raw_hdr(local.port(), remote.port(), 1, 0, wire::SYN), ip_meta(local, remote));
    let expected = vec![AddressValidation::Incoming { source: ip.source, destination: ip.destination }];
    for i in 0..2 {
        calls.borrow_mut().clear();
        assert_eq!(input_header(&mut endpoint, ip, header), InputDisposition::Processed);
        if i == 0 {
            assert!(endpoint.buffer_bytes() > 0 && packets(&mut endpoint, 0).len() == 1);
        }
        assert_eq!(*calls.borrow(), expected);
    }
}

#[test]
fn route_policy_receives_logical_pair_for_hops_and_prespecified_timestamps() {
    use core::net::Ipv4Addr;
    use std::{cell::RefCell, rc::Rc};
    let (local, remote) = addresses();
    let hop = Ipv4Addr::new(192, 0, 2, 7);
    let calls = Rc::new(RefCell::new(Vec::new()));
    let observed = calls.clone();
    let mut cfg = config();
    cfg.ipv4_options_enabled = true;
    let mut endpoint = Endpoint::new(cfg, [1; 32], 0, move |req| {
        observed.borrow_mut().push(req);
        test_policy(req) && !matches!(req, AddressValidation::Route { .. })
    })
    .unwrap();
    for options in [
        OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[hop], false).unwrap()), ..Default::default() },
        OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[], false).unwrap()), timestamp: Some(TimestampRequest::Prespecified { addresses: [hop; 4], len: 1 }), ..Default::default() },
    ] {
        calls.borrow_mut().clear();
        assert_eq!(endpoint.connect_with_ipv4_options(0, local, remote, options), Err(EndpointError::InvalidAddress));
        assert_eq!(*calls.borrow(), vec![AddressValidation::Route { source: local.ip(), destination: remote.ip(), hop: hop.into() }]);
        assert!(endpoint.buffer_bytes() == 0 && packets(&mut endpoint, 0).is_empty());
    }
    let mut sender = ep(config(), 2);
    sender.connect(0, local, remote).unwrap();
    let (ip, bytes) = packets(&mut sender, 0).pop().unwrap();
    calls.borrow_mut().clear();
    assert_eq!(endpoint.input_with_ipv4_options(0, ip, 0, completed_route(&[7]), &bytes), Ok(InputDisposition::Dropped));
    assert_eq!(*calls.borrow(), vec![
        AddressValidation::Incoming { source: local.ip(), destination: remote.ip() },
        AddressValidation::Route { source: remote.ip(), destination: local.ip(), hop: hop.into() },
    ]);
    assert!(endpoint.buffer_bytes() == 0 && packets(&mut endpoint, 0).is_empty());
}

#[test]
fn return_routes_are_authorized_with_tcp_route_policy() {
    use core::net::{IpAddr, Ipv4Addr};
    use std::{cell::RefCell, rc::Rc};
    let (local, remote) = addresses();
    let denied = Ipv4Addr::new(192, 0, 2, 66);
    let calls = Rc::new(RefCell::new(Vec::new()));
    let observed = calls.clone();
    let endpoint = Endpoint::new(config(), [1; 32], 0, move |req| {
        observed.borrow_mut().push(req);
        test_policy(req) && !matches!(req, AddressValidation::Route { hop, .. } if hop == IpAddr::V4(denied))
    })
    .unwrap();
    let hops = [Ipv4Addr::new(192, 0, 2, 8), Ipv4Addr::new(192, 0, 2, 9)];
    for strict in [false, true] {
        calls.borrow_mut().clear();
        assert!(endpoint.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&hops, strict).unwrap()));
        let expected: Vec<_> = hops.iter().map(|&hop| AddressValidation::Route { source: local.ip(), destination: remote.ip(), hop: hop.into() }).collect();
        assert_eq!(*calls.borrow(), expected);
        assert!(!endpoint.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&[hops[0], denied, hops[1]], strict).unwrap()));
        assert!(!endpoint.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&[Ipv4Addr::new(198, 51, 100, 1)], strict).unwrap()));
    }
    calls.borrow_mut().clear();
    let route = SourceRoute::new(&hops, false).unwrap();
    for invalid in ["0.0.0.0", "255.255.255.255", "224.0.0.1"] {
        let inv: IpAddr = invalid.parse().unwrap();
        assert!(!endpoint.admits_return_route(inv, remote.ip(), &route));
        assert!(!endpoint.admits_return_route(local.ip(), inv, &route));
    }
    assert!(calls.borrow().is_empty());
    assert!(endpoint.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&[], false).unwrap()));
}

#[test]
fn base_invalid_addresses_never_reach_policy() {
    let (local, remote) = addresses();
    let mut cfg = config();
    cfg.ipv4_options_enabled = true;
    let mut endpoint = Endpoint::new(cfg, [1; 32], 0, |_| panic!("base checks must precede policy")).unwrap();
    for invalid in ["0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        let addr: core::net::IpAddr = invalid.parse().unwrap();
        let sock = core::net::SocketAddr::new(addr, 8080);
        assert_eq!(endpoint.connect(0, local, sock), Err(EndpointError::InvalidAddress));
        assert_eq!(endpoint.connect(0, sock, remote), Err(EndpointError::InvalidAddress));
        if !addr.is_unspecified() {
            assert!(endpoint.listen(sock, 1).is_err());
        }
        for ip in [IpMetadata { source: addr, destination: remote.ip() }, IpMetadata { source: local.ip(), destination: addr }] {
            assert_eq!(endpoint.input(0, ip, &[]), Ok(InputDisposition::Dropped));
        }
    }
    let options = OutgoingIpv4Options {
        timestamp: Some(TimestampRequest::Prespecified { addresses: [core::net::Ipv4Addr::BROADCAST; 4], len: 1 }),
        ..Default::default()
    };
    assert_eq!(endpoint.connect_with_ipv4_options(0, local, remote, options), Err(EndpointError::InvalidAddress));
    assert!(endpoint.buffer_bytes() == 0 && packets(&mut endpoint, 0).is_empty());
}

#[test]
fn readable_bytes_is_a_pure_payload_getter_and_rejects_stale_handles() {
    let (mut a, mut b, _, client, server) = est();
    assert_eq!(a.readable_bytes(client), Ok(0));
    a.write_urgent(client, b"abcdef").unwrap();
    a.shutdown(client).unwrap();
    pump(&mut a, &mut b, 1);
    while b.next_event().is_some() {}
    let (deadline, pending) = (b.next_deadline(), b.has_pending_output());
    assert_eq!((b.readable_bytes(server), b.readable_bytes(server), b.next_deadline(), b.has_pending_output()), (Ok(6), Ok(6), deadline, pending));
    assert!(b.next_event().is_none());
    let mut out = [0; 8];
    assert_eq!((b.read(server, &mut out[..2]), b.readable_bytes(server)), (Ok(2), Ok(4)));
    assert_eq!((b.read(server, &mut out), b.readable_bytes(server), b.read(server, &mut out)), (Ok(4), Ok(0), Ok(0)));
    b.abort(server).unwrap();
    b.release(server).unwrap();
    assert_eq!(b.readable_bytes(server), Err(EndpointError::InvalidHandle));
}

#[test]
fn application_timeout_listener_snapshot_and_preaccept_stall() {
    let (mut a, mut b, listener, _) = endpoints();
    assert_eq!(b.set_listener_application_timeout(listener, Some(0)), Err(EndpointError::Connection(Error::InvalidArgument)));
    b.set_listener_application_timeout(listener, Some(1_234_000)).unwrap();
    pump(&mut a, &mut b, 0);
    b.set_listener_application_timeout(listener, Some(3_456_000)).unwrap();
    let child = b.accept(listener).unwrap();
    assert_eq!(b.application_timeout(child), Ok(Some(1_234_000)));
    let (local, remote) = addresses();
    let baseline = b.buffer_bytes();
    let another = a.connect(10, port_addr(local, local.port() + 1), remote).unwrap();
    deliver(&mut b, 10, packets(&mut a, 10));
    packets(&mut b, 10);
    assert!(!b.on_timeout(10 + 3_456_000 - 1, 64).unwrap());
    packets(&mut b, 10 + 3_456_000 - 1);
    assert!(b.buffer_bytes() > baseline);
    assert!(!b.on_timeout(10 + 3_456_000, 64).unwrap());
    packets(&mut b, 10 + 3_456_000);
    assert_eq!((b.buffer_bytes(), b.accept(listener), b.state(child), a.state(another)), (baseline, Err(EndpointError::Connection(Error::WouldBlock)), Ok(State::Established), Ok(State::SynSent)));
}

#[test]
fn application_timeout_syn_policy_is_not_r2_and_reset_preserves_r2_floor() {
    let (mut a, _, _, client) = endpoints();
    assert_eq!(a.application_timeout(client), Ok(None));
    assert_eq!(a.set_application_timeout(client, Some(0)), Err(EndpointError::Connection(Error::InvalidArgument)));
    a.set_user_timeout(client, 1_000).unwrap();
    a.set_application_timeout(client, Some(10_000)).unwrap();
    assert_eq!(a.next_deadline(), Some(10_000));
    a.set_application_timeout(client, None).unwrap();
    packets(&mut a, 0);
    a.on_timeout(10_000, 64).unwrap();
    assert_eq!(a.state(client), Ok(State::SynSent));
    a.on_timeout(179_999_999, 64).unwrap();
    assert_eq!(a.state(client), Ok(State::SynSent));
    a.on_timeout(180_000_000, 64).unwrap();
    assert_eq!(a.close_reason(client), Ok(Some(CloseReason::TimedOut)));

    let (mut a, _, _, client) = endpoints();
    a.set_application_timeout(client, Some(10_000)).unwrap();
    packets(&mut a, 0);
    a.on_timeout(10_000, 64).unwrap();
    assert_eq!(a.close_reason(client), Ok(Some(CloseReason::TimedOut)));
    assert!(matches!(a.next_event(), Some(Event::Connection(id, e)) if id == client && e.closed == Some(CloseReason::TimedOut)));
}

#[test]
fn application_timeout_does_not_close_healthy_fin_wait2_receive_half() {
    let (mut a, mut b, _, client, server) = est();
    a.set_application_timeout(client, Some(1_000)).unwrap();
    a.shutdown(client).unwrap();
    pump(&mut a, &mut b, 0);
    assert_eq!(a.state(client), Ok(State::FinWait2));
    a.on_timeout(2_000, 64).unwrap();
    assert_eq!(a.state(client), Ok(State::FinWait2));
    b.write(server, b"reply").unwrap();
    pump(&mut a, &mut b, 2_000);
    read_eq(&mut a, client, b"reply");
    a.on_timeout(2_000 + config().connection.user_timeout_us, 64).unwrap();
    assert_eq!(a.close_reason(client), Ok(Some(CloseReason::TimedOut)));
}

// The allocation of both sender ledgers at `entries` RACK entries.
pub(crate) fn ledgers(entries: usize) -> usize {
    crate::rack::Rack::storage_bytes(entries).unwrap()
        + crate::sack::Scoreboard::allocation_bytes(entries).unwrap()
}

// Both sender ledgers at open: the RACK ledger's spare entries and the
// scoreboard's temporary ranges.
pub(crate) fn open_ledgers() -> usize {
    crate::rack::Rack::storage_bytes(crate::rack::SPARE).unwrap()
        + crate::sack::Scoreboard::allocation_bytes(0).unwrap()
}

// The entries a write grows the ledgers to when the bytes it holds leave in
// `segments` segments: twice as many, at least twice ten, plus the spare
// entries, to the next power of two.
pub(crate) fn ledger_target(segments: usize) -> usize {
    (segments.max(10) * 2 + crate::rack::SPARE).next_power_of_two()
}

// What a child holds for `len` bytes of SYN data until establishment: a
// frame of them and the deque slot reserved for their promotion.
fn syn_data_charge(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let mut deque = alloc::collections::VecDeque::<ntcp_buffer::RxFrame>::new();
    deque.try_reserve(1).unwrap();
    len + deque.capacity() * core::mem::size_of::<ntcp_buffer::RxFrame>()
}

// A connection's charge at open: the sender ledgers' first entries (two
// RACK intervals, four SACK ranges).
fn connection_charge(_cfg: &EndpointConfig) -> usize {
    // The receive window allocates nothing: received data is charged as it
    // is held (n0bw stage 1), and output no longer allocates a per-connection
    // scratch segment.
    open_ledgers()
}

// What a connection's first write, of `live` bytes, adds to the endpoint's
// charge: the TxPool chunk(s) + arena page, the connection's TxSeg entries,
// and the sender ledgers grown for the segments those bytes take.
fn first_write_charge(cfg: &EndpointConfig, live: usize) -> usize {
    let segments = live.div_ceil(usize::from(cfg.connection.mss));
    let pool = crate::tx_pool::TxPool::heap_default();
    let pool_bytes = pool.growth_bytes(live);
    let send = crate::buffer::SendBuffer::unallocated(cfg.connection.send_capacity);
    let entries_bytes = send
        .entry_growth_bytes(send.needed_entries_for_copy(&pool, live))
        .unwrap();
    pool_bytes + entries_bytes + ledgers(ledger_target(segments)) - open_ledgers()
}

#[test]
fn preallocate_connections_is_validated_and_reserves_nothing() {
    assert_eq!(EndpointConfig::default().preallocate_connections, 0);
    let mut cfg = config();
    cfg.preallocate_connections = cfg.max_connections + 1;
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::LimitReached)));
    cfg.preallocate_connections = 2;
    cfg.max_buffer_bytes = 2 * connection_charge(&cfg) - 1;
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::LimitReached)));
    cfg.max_buffer_bytes += 1;
    assert_eq!(ep(cfg, 1).buffer_bytes(), 0);
    let mut cfg = config();
    cfg.max_connections = usize::MAX / 2;
    cfg.preallocate_connections = cfg.max_connections;
    cfg.max_buffer_bytes = usize::MAX;
    assert!(matches!(Endpoint::new(cfg, [1; 32], 0, test_policy), Err(EndpointError::LimitReached)));
}

#[test]
fn failed_constructors_leave_no_charge() {
    let (local, remote) = addresses();
    for preallocate in [0, 1] {
        let mut cfg = config();
        cfg.preallocate_connections = preallocate;
        cfg.connection.mss = 0;
        let (mut a, mut b, mut peer) = (ep(cfg.clone(), 1), ep(cfg, 2), ep(config(), 3));
        b.listen(remote, 1).unwrap();
        peer.connect(0, local, remote).unwrap();
        let syn = packets(&mut peer, 0).pop().unwrap();
        for _ in 0..3 {
            assert_eq!(a.connect(0, local, remote), Err(EndpointError::Connection(Error::InvalidArgument)));
            assert_eq!(b.input(0, syn.0, &syn.1), Err(EndpointError::Connection(Error::InvalidArgument)));
            assert!(a.buffer_bytes() == 0 && b.buffer_bytes() == 0 && packets(&mut a, 0).is_empty() && packets(&mut b, 0).is_empty());
        }
    }
}

fn charge_of(e: &Endpoint, id: ConnectionId) -> usize {
    e.transport_info(id).unwrap().buffer_charge
}

#[test]
fn opens_are_charged_as_they_happen_and_reclaims_return_everything() {
    let (local, remote) = addresses();
    let mut cfg = config();
    cfg.preallocate_connections = 1;
    let (charge, written, time_wait) = (connection_charge(&cfg), first_write_charge(&cfg, 9), cfg.connection.time_wait_us);
    cfg.max_buffer_bytes = 2 * charge + written + open_ledgers();
    let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg.clone(), 2));
    let listener = b.listen(remote, 4).unwrap();
    assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (0, 0));
    let first = a.connect(0, local, remote).unwrap();
    assert_eq!((a.buffer_bytes(), a.connect(0, local, remote)), (charge, Err(EndpointError::AddressInUse)));
    let second = a.connect(0, port_addr(local, local.port() + 1), remote).unwrap();
    assert_eq!(a.buffer_bytes(), 2 * charge);
    assert_eq!(a.write(first, b"old bytes"), Ok(9));
    assert_eq!(a.buffer_bytes(), 2 * charge + written);
    let third = a.connect(0, port_addr(local, local.port() + 2), remote).unwrap();
    assert_eq!(a.buffer_bytes(), 3 * charge + written);
    assert_eq!(a.connect(0, port_addr(local, local.port() + 3), remote), Err(EndpointError::Connection(Error::NoMemory)));
    pump(&mut a, &mut b, 0);
    let servers = [b.accept(listener).unwrap(), b.accept(listener).unwrap(), b.accept(listener).unwrap()];
    let charges = servers.map(|id| charge_of(&b, id));
    assert_eq!(b.buffer_bytes(), charges.iter().sum::<usize>());
    assert!(charges.contains(&charge) && charges.iter().any(|&c| c > charge + 9));
    for id in [first, second, third] {
        a.abort(id).unwrap();
        a.release(id).unwrap();
        assert!(a.connection_exists(id) && a.poll_transmit(0, &mut [0; 1], 1).is_err());
        packets(&mut a, 0);
        assert!(!a.connection_exists(id));
    }
    assert_eq!(a.buffer_bytes(), 0);
    for id in servers {
        b.abort(id).unwrap();
        b.release(id).unwrap();
        packets(&mut b, 0);
    }
    assert_eq!(b.buffer_bytes(), 0);
    let fresh = a.connect(time_wait, local, remote).unwrap();
    pump(&mut a, &mut b, time_wait);
    let server = b.accept(listener).unwrap();
    assert_ne!(fresh, first);
    assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (charge, charge));
    a.write(fresh, b"old bytes").unwrap();
    assert_eq!(a.buffer_bytes(), charge + written);
    a.shutdown(fresh).unwrap();
    pump(&mut a, &mut b, time_wait);
    assert!(b.state(server) == Ok(State::CloseWait) && b.buffer_bytes() > charge + 9);
    b.abort(server).unwrap();
    b.release(server).unwrap();
    pump(&mut a, &mut b, time_wait);
    a.release(fresh).unwrap();
    packets(&mut a, time_wait);
    b.on_timeout(2 * time_wait, 1).unwrap();
    assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (0, 0));
    let replacement = a.connect(2 * time_wait + 1, local, remote).unwrap();
    pump(&mut a, &mut b, 2 * time_wait + 1);
    let server = b.accept(listener).unwrap();
    assert_eq!((b.readable_bytes(server), b.read(server, &mut [0; 16])), (Ok(0), Err(EndpointError::Connection(Error::WouldBlock))));
    while let Some(ev) = b.next_event() {
        if let Event::Connection(id, e) = ev {
            assert!(id == server && !e.pushed && !e.half_closed && !e.readable);
        }
    }
    a.write(replacement, b"new").unwrap();
    pump(&mut a, &mut b, 2 * time_wait + 1);
    let held = b.buffer_bytes() - charge;
    assert_ne!(held, 0);
    let mut out = [0xaa; 16];
    assert_eq!((b.read(server, &mut out), &out[..3], &out[3..]), (Ok(3), &b"new"[..], &[0xaa; 13][..]));
    let later = 2 * time_wait + 1_000_001;
    b.on_timeout(later, 64).unwrap();
    packets(&mut b, later);
    let forward = held.min(crate::connection::RECEIVE_FORWARD);
    let expected_a = if a.tx_pool_bytes() == 0 {
        charge + crate::buffer::SendBuffer::unallocated(cfg.connection.send_capacity).entry_growth_bytes(1).unwrap() + ledgers(ledger_target(1)) - open_ledgers()
    } else {
        charge + first_write_charge(&cfg, 3)
    };
    assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (expected_a, charge + forward));
}

#[test]
fn time_wait_reopen_charges_only_the_new_connection() {
    let mut cfg = config();
    cfg.preallocate_connections = 2;
    let charge = connection_charge(&cfg);
    cfg.max_buffer_bytes = 2 * charge;
    let (mut b, _, old, ip, h, _) = time_wait_endpoint(cfg);
    let tuple = srv_tuple();
    b.release(old).unwrap();
    assert!(!b.connection_exists(old) && b.buffer_bytes() == 0);
    let seq = h.acknowledgment.wrapping_add(100);
    assert_eq!(b.input(4_000, ip, &tw_segment(ip, h, seq, 0, wire::SYN, None)), Ok(InputDisposition::Processed));
    let child = b.connection_id(tuple).unwrap();
    assert!(child != old && b.time_wait_connections() == 0 && b.buffer_bytes() == charge);
    packets(&mut b, 4_000);
    b.input(5_000, ip, &tw_segment(ip, h, seq + 1, 0, wire::RST, None)).unwrap();
    packets(&mut b, 5_000);
    assert_eq!((b.connection_id(tuple), b.time_wait_connections(), b.connection_exists(child), b.buffer_bytes()), (None, 0, false, 0));
    assert!(b.connect(5_000, tuple.local, tuple.remote).is_ok());
    assert_eq!(b.buffer_bytes(), charge);
}

fn reset_server(abort: bool, release: bool) -> (Endpoint, ListenerId, ConnectionId, wire::Header, u32, wire::Header) {
    let mut cfg = config();
    cfg.connection.timestamps = true;
    let (mut a, mut b, listener, client) = pair_cfg(cfg);
    let syn = packets(&mut a, 0);
    let first = seg(&syn[0]);
    let (header, tsval) = (first.header, first.options.timestamps.unwrap().0);
    deliver(&mut b, 0, syn);
    pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    a.write(client, &[7; 13]).unwrap();
    a.shutdown(client).unwrap();
    pump(&mut a, &mut b, 1_000);
    assert_eq!(b.state(server), Ok(State::CloseWait));
    if abort { b.abort(server).unwrap(); } else { b.close(server).unwrap(); }
    if release { b.release(server).unwrap(); }
    let reset = packets(&mut b, 2_000);
    assert_eq!(reset.len(), 1);
    let rst = hdr(&reset[0]);
    assert_ne!(rst.flags & wire::RST, 0);
    deliver(&mut a, 2_000, reset);
    assert_eq!(a.close_reason(client), Ok(Some(CloseReason::Reset)));
    (b, listener, server, header, tsval, rst)
}

// After its reset, Linux keeps nothing of the connection: tcp_close sends
// it (tcp_send_active_reset) and moves to TCP_CLOSE, so the socket is
// unhashed and destroyed, with no TIME-WAIT. A later SYN of the tuple
// finds only the listener (tcp_v4_rcv, __inet_lookup_skb) and opens a
// connection whatever its ISN and TSval: newer or older than the reset
// incarnation's, there is nothing to compare them with.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=A SYN for a tuple whose connection sent a terminal reset finds no TCB and reaches the listener, with a newer or an older ISN and TSval.
//# Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ, and any other control or text should be
//# queued for processing later. ISS should be selected and a SYN segment sent of the form:
//# <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>
#[test]
fn a_syn_after_a_sent_reset_reaches_the_listener() {
    let (local, remote) = addresses();
    let (tuple, ip) = (srv_tuple(), ip_meta(local, remote));
    for abort in [false, true] {
        for release in [false, true] {
            for newer in [true, false] {
                let (mut b, listener, server, old, tsval, rst) = reset_server(abort, release);
                assert_eq!((b.connection_id(tuple), b.next_deadline(), b.buffer_bytes() == 0), (None, None, release));
                let (seq, ts) = if newer {
                    (old.sequence.wrapping_add(100_000), tsval.wrapping_add(1_000))
                } else {
                    (old.sequence.wrapping_sub(100_000), tsval.wrapping_sub(1_000))
                };
                assert_eq!(b.input(3_000, ip, &tw_segment(ip, rst, seq, 0, wire::SYN, Some((ts, 0)))), Ok(InputDisposition::Processed));
                let child = b.connection_id(tuple).unwrap();
                assert_ne!(child, server);
                let reply = packets(&mut b, 3_000);
                let sa = seg(&reply[0]);
                assert_eq!((reply.len(), sa.header.flags, sa.header.acknowledgment, sa.options.timestamps.unwrap().1), (1, wire::SYN | wire::ACK, seq.wrapping_add(1), ts));
                let ack = tw_segment(ip, rst, seq.wrapping_add(1), sa.header.sequence.wrapping_add(1), wire::ACK, Some((ts.wrapping_add(1), sa.options.timestamps.unwrap().0)));
                b.input(3_001, ip, &ack).unwrap();
                assert_eq!((b.accept(listener), b.state(child)), (Ok(child), Ok(State::Established)));
                if !release {
                    assert_eq!(b.state(server), Ok(State::Closed));
                    b.release(server).unwrap();
                    assert_eq!(b.connection_id(tuple), Some(child));
                }
            }
        }
    }
}

// The reset connection's own late segments find no connection, as on Linux.
// With the listener there, one bearing an ACK draws a reset
// (tcp_rcv_state_process returns 1 in TCP_LISTEN and tcp_v4_do_rcv sends
// tcp_v4_send_reset), a reset is discarded, and one with neither SYN nor
// ACK is dropped. Without a listener every one but a reset draws a reset
// (tcp_v4_rcv's no_tcp_socket).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=Late segments of a connection that sent a terminal reset meet the listener: ACK-bearing ones are reset, resets and segments without ACK are dropped.
//# Any acknowledgment is bad if it arrives on a connection still
//# in the LISTEN state.  An acceptable reset segment should be
//# formed for any arriving ACK-bearing segment.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
//= type=test
//= reason=Without a listener, late segments of a connection that sent a terminal reset find no TCB: a reset is discarded, anything else is reset.
//# An incoming
//# segment containing a RST is discarded.  An incoming segment not
//# containing a RST causes a RST to be sent in response.
#[test]
fn old_segments_after_a_sent_reset_find_no_connection() {
    let (local, remote) = addresses();
    let ip = ip_meta(local, remote);
    for abort in [false, true] {
        for listening in [true, false] {
            let (mut b, listener, _, old, _, rst) = reset_server(abort, true);
            if !listening {
                b.close_listener(listener).unwrap();
                assert!(packets(&mut b, 2_000).is_empty());
            }
            let seq = old.sequence.wrapping_add(15);
            for flags in [wire::ACK, wire::ACK | wire::PSH, wire::ACK | wire::FIN] {
                b.input(3_000, ip, &tw_segment_with_payload(ip, rst, seq, rst.sequence, flags, None, b"old")).unwrap();
                let reply = packets(&mut b, 3_000);
                let r = hdr(&reply[0]);
                assert_eq!((reply.len(), r.flags, r.sequence), (1, wire::RST, rst.sequence));
            }
            for flags in [wire::RST, wire::RST | wire::ACK] {
                assert_eq!(b.input(3_000, ip, &tw_segment(ip, rst, seq, rst.sequence, flags, None)), Ok(InputDisposition::Dropped));
                assert!(packets(&mut b, 3_000).is_empty());
            }
            for flags in [wire::FIN, 0] {
                let d = b.input(3_000, ip, &tw_segment_with_payload(ip, rst, seq, 0, flags, None, b"old")).unwrap();
                let reply = packets(&mut b, 3_000);
                if listening {
                    assert!(d == InputDisposition::Dropped && reply.is_empty());
                } else {
                    let r = hdr(&reply[0]);
                    assert_eq!((reply.len(), r.flags, r.sequence, r.acknowledgment), (1, wire::RST | wire::ACK, 0, seq.wrapping_add(3 + u32::from(flags & wire::FIN != 0))));
                }
            }
            if listening {
                assert_eq!(b.accept(listener), Err(EndpointError::Connection(Error::WouldBlock)));
            }
            assert_eq!(b.buffer_bytes(), 0);
        }
    }
}

#[test]
fn an_aborted_active_open_frees_its_tuple_once_the_reset_is_sent() {
    let (local, remote) = addresses();
    for release in [false, true] {
        let (mut a, mut b, listener, client, server) = est();
        a.abort(client).unwrap();
        if release {
            a.release(client).unwrap();
        }
        let reset = packets(&mut a, 1_000);
        assert!(reset.len() == 1 && hdr(&reset[0]).flags & wire::RST != 0);
        assert_eq!((a.next_deadline(), a.buffer_bytes()), (None, 0));
        deliver(&mut b, 1_000, reset);
        assert_eq!(b.close_reason(server), Ok(Some(CloseReason::Reset)));
        b.release(server).unwrap();
        let again = a.connect(1_000, local, remote).unwrap();
        assert_ne!(again, client);
        pump(&mut a, &mut b, 1_000);
        assert!(a.state(again) == Ok(State::Established) && b.accept(listener).is_ok());
    }
}

#[test]
fn terminal_reset_holds_the_tuple_until_generated_and_frees_it_after() {
    for ipv6 in [false, true] {
        for released in [false, true] {
            let (local, remote) = if ipv6 { (sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:8080")) } else { addresses() };
            let (mut a, mut b) = (ep(config(), 1), ep(config(), 2));
            let listener = b.listen(remote, 1).unwrap();
            let id = a.connect(0, local, remote).unwrap();
            pump(&mut a, &mut b, 0);
            b.accept(listener).unwrap();
            let own = a.listen(local, 1).unwrap();
            let tuple = Tuple { local, remote };
            assert!(a.buffer_bytes() > 0);
            a.abort(id).unwrap();
            assert_eq!((a.state(id), a.next_deadline()), (Ok(State::Closed), None));
            if released {
                a.release(id).unwrap();
            }
            let (incoming, header) = (ip_meta(remote, local), raw_hdr(remote.port(), local.port(), 123, 456, 0));
            for now in [1, 500] {
                assert_eq!(a.poll_transmit(now, &mut [0; 1], 1), Err(EndpointError::Connection(Error::OutputTooSmall)));
                for flags in [wire::SYN, wire::ACK, wire::RST] {
                    assert_eq!(a.input(now, incoming, &enc(incoming, wire::Header { flags, ..header }, &[], b"stale")), Ok(InputDisposition::Dropped));
                }
                assert_eq!((a.next_deadline(), a.connect(now, local, remote), a.buffer_bytes()), (None, Err(EndpointError::AddressInUse), 0));
            }
            assert!(a.poll_transmit(1_000, &mut [0; 64], 0).unwrap().packet.is_none());
            let pkt = ecn_packet(&mut a, 1_000);
            assert!(pkt.0.connection == Some(id) && tx_seg(&pkt).header.flags & wire::RST != 0);
            assert_eq!((a.next_deadline(), a.has_pending_output(), a.connection_id(tuple), a.connection_exists(id), a.buffer_bytes()), (None, false, None, !released, 0));
            for (flags, exp) in [(wire::ACK, &[wire::RST][..]), (wire::RST, &[][..]), (wire::SYN, &[wire::SYN | wire::ACK][..])] {
                a.input(1_001, incoming, &enc(incoming, wire::Header { flags, ..header }, &[], b"old")).unwrap();
                let out: Vec<u8> = packets(&mut a, 1_001).iter().map(|p| hdr(p).flags).collect();
                assert_eq!(out, exp);
            }
            assert_ne!(a.connection_id(tuple).unwrap(), id);
            a.close_listener(own).unwrap();
            packets(&mut a, 1_001);
            assert_eq!(a.connection_id(tuple), None);
            let replacement = a.connect(1_001, local, remote).unwrap();
            assert_ne!(id, replacement);
            if !released {
                assert_eq!(a.state(id), Ok(State::Closed));
                a.release(id).unwrap();
            }
            assert_eq!((a.state(id), a.connection_id(tuple), a.connection_exists(replacement)), (Err(EndpointError::InvalidHandle), Some(replacement), true));
        }
    }
}

#[test]
fn a_sent_reset_returns_its_slot_and_bytes_at_once() {
    let (local, remote) = addresses();
    for slots in [1, 2] {
        for byte_slots in [0, 1, 2] {
            let mut cfg = config();
            cfg.max_connections = slots;
            cfg.max_buffer_bytes = byte_slots * connection_charge(&cfg);
            let (mut a, mut b) = (ep(cfg, 1), ep(config(), 2));
            let listener = b.listen(remote, 2).unwrap();
            if byte_slots == 0 {
                assert_eq!(a.connect(0, local, remote), Err(EndpointError::Connection(Error::NoMemory)));
                continue;
            }
            let id = a.connect(0, local, remote).unwrap();
            pump(&mut a, &mut b, 0);
            b.accept(listener).unwrap();
            a.abort(id).unwrap();
            a.release(id).unwrap();
            assert_eq!(a.buffer_bytes(), 0);
            let other = port_addr(local, local.port() + 1);
            if slots == 1 {
                assert_eq!(a.connect(0, other, remote), Err(EndpointError::LimitReached));
            } else {
                let early = a.connect(0, other, remote).unwrap();
                a.abort(early).unwrap();
                a.release(early).unwrap();
            }
            packets(&mut a, 0);
            assert_eq!((a.buffer_bytes(), a.connection_exists(id), a.next_deadline()), (0, false, None));
            let second = a.connect(0, other, remote).unwrap();
            pump(&mut a, &mut b, 0);
            b.accept(listener).unwrap();
            a.abort(second).unwrap();
            a.release(second).unwrap();
            packets(&mut a, 0);
            assert!(a.buffer_bytes() == 0 && a.connect(0, local, remote).is_ok());
        }
    }
    let mut cfg = config();
    cfg.max_connections = 0;
    assert!(matches!(Endpoint::new(cfg, [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
}

#[test]
fn an_abort_frees_its_send_storage_before_its_reset_is_sent() {
    let (local, remote) = addresses();
    let (mut a, mut b, listener, client) = endpoints();
    let peer = a.connect(0, port_addr(local, local.port() + 1), remote).unwrap();
    pump(&mut a, &mut b, 0);
    let server = b.accept(listener).unwrap();
    b.accept(listener).unwrap();
    b.write(server, b"unread").unwrap();
    pump(&mut a, &mut b, 0);
    a.write(peer, b"kept").unwrap();
    assert_eq!(a.write(client, &[7; 1024]), Ok(1024));
    let snd_nxt = packets(&mut a, 0).iter().map(seg).filter(|s| s.header.source_port == local.port()).map(|s| s.header.sequence.wrapping_add(s.payload.len() as u32)).max().unwrap();
    let info = a.transport_info(client).unwrap();
    assert!(info.send_used == 1024 && info.buffer_charge > 0 && a.tx_pool_live() == 1);

    a.abort(client).unwrap();
    let received = a.transport_info(client).unwrap();
    let peer_charge = a.transport_info(peer).unwrap().buffer_charge;
    assert_eq!((received.send_used, a.terminal_readable_bytes(client), a.buffer_bytes()), (0, Ok(6), received.buffer_charge + peer_charge + a.tx_pool_bytes()));
    a.release(client).unwrap();
    assert!(a.connection_exists(client) && a.buffer_bytes() == peer_charge + a.tx_pool_bytes() && a.tx_pool_live() == 1);

    let at = a.next_deadline().unwrap();
    a.on_timeout(at, 64).unwrap();
    let (mut reset, mut retrans) = (None, None);
    for p in packets(&mut a, at) {
        let s = seg(&p);
        if s.header.source_port == local.port() {
            assert!(reset.is_none() && s.header.flags & wire::RST != 0);
            reset = Some(s.header.sequence);
        } else if !s.payload.is_empty() {
            retrans = Some(s.payload.to_vec());
        }
    }
    assert_eq!((reset, retrans.as_deref(), a.connection_exists(client), a.buffer_bytes()), (Some(snd_nxt), Some(b"kept".as_slice()), false, peer_charge + a.tx_pool_bytes()));
}

fn unacknowledged_and_unsent() -> (Endpoint, Endpoint, ConnectionId, ConnectionId, TransportInfo) {
    let (mut a, mut b, _, client, server) = est();
    b.write(server, b"unread").unwrap();
    pump(&mut a, &mut b, 0);
    assert_eq!(a.write(client, &[7; 1024]), Ok(1024));
    assert!(!packets(&mut a, 0).is_empty());
    let info = a.transport_info(client).unwrap();
    assert!(info.unacked != 0 && info.notsent_bytes != 0 && info.send_used == 1024);
    (a, b, client, server, info)
}

fn check_send_purged(a: &mut Endpoint, now: u64, client: ConnectionId, before: TransportInfo) {
    let after = a.transport_info(client).unwrap();
    assert_eq!((after.send_used, after.notsent_bytes), (0, 0));
    assert!(after.buffer_charge < before.buffer_charge && a.buffer_bytes() == after.buffer_charge + a.tx_pool_bytes());
    assert_eq!((a.terminal_readable_bytes(client), a.next_deadline(), a.connection_exists(client), a.connection_id(cli_tuple())), (Ok(6), None, true, None));
    let mut bytes = [0; 8];
    assert_eq!((a.read_terminal(client, &mut bytes), &bytes[..6]), (Ok(6), b"unread".as_slice()));
    a.release(client).unwrap();
    assert!(packets(a, now).is_empty() && !a.connection_exists(client) && a.buffer_bytes() == 0);
}

#[test]
fn a_received_reset_frees_send_storage_before_release() {
    let (mut a, mut b, client, server, before) = unacknowledged_and_unsent();
    let charged = a.buffer_bytes();
    b.abort(server).unwrap();
    let reset = packets(&mut b, 0);
    assert_eq!(reset.len(), 1);
    deliver(&mut a, 0, reset);
    assert!(a.close_reason(client) == Ok(Some(CloseReason::Reset)) && a.buffer_bytes() < charged);
    check_send_purged(&mut a, 0, client, before);
}

#[test]
fn a_user_timeout_frees_send_storage_before_release() {
    let (mut a, _b, client, _, before) = unacknowledged_and_unsent();
    a.set_user_timeout(client, 1_000_000).unwrap();
    let (mut charged, mut now) = (a.buffer_bytes(), 0);
    for _ in 0..64 {
        if a.close_reason(client) != Ok(None) {
            break;
        }
        charged = a.buffer_bytes();
        now = a.next_deadline().unwrap();
        a.on_timeout(now, 64).unwrap();
        packets(&mut a, now);
    }
    assert!(a.close_reason(client) == Ok(Some(CloseReason::TimedOut)) && a.buffer_bytes() < charged);
    check_send_purged(&mut a, now, client, before);
}

#[test]
fn received_stateless_nonterminal_resets_and_no_reset_abort_leave_no_timer() {
    let (local, remote) = addresses();
    let (mut a, mut b, _, client, server) = est();
    b.abort(server).unwrap();
    deliver(&mut a, 0, packets(&mut b, 0));
    assert_eq!((a.close_reason(client), a.next_deadline()), (Ok(Some(CloseReason::Reset)), None));
    a.release(client).unwrap();
    packets(&mut a, 0);
    assert!(a.connect(0, local, remote).is_ok());

    let (mut a, mut b, _, id) = endpoints();
    let h = hdr(&packets(&mut a, 0)[0]);
    let ip = ip_meta(remote, local);
    a.input(0, ip, &tw_segment(ip, h, 123, h.sequence, wire::ACK, None)).unwrap();
    assert_ne!(hdr(&packets(&mut a, 0)[0]).flags & wire::RST, 0);
    assert_eq!(a.state(id), Ok(State::SynSent));
    a.abort(id).unwrap();
    a.release(id).unwrap();
    assert!(packets(&mut a, 0).is_empty() && a.next_deadline().is_none() && a.buffer_bytes() == 0 && a.connect(0, local, remote).is_ok());

    let unknown = ip_meta(local, remote);
    b.input(0, unknown, &enc(unknown, wire::Header { flags: wire::ACK, ..h }, &[], &[])).unwrap();
    assert_eq!((ecn_packet(&mut b, 0).0.connection, b.buffer_bytes(), b.next_deadline()), (None, 0, None));
    assert!(b.connect(0, remote, local).is_ok());

    let (mut b, _, old, _, _, _) = time_wait_endpoint(config());
    b.abort(old).unwrap();
    b.release(old).unwrap();
    assert!(packets(&mut b, 3_000).is_empty() && b.next_deadline().is_none() && b.connect(3_000, remote, local).is_ok());
}

#[test]
fn reset_failed_child_unlinks_backlog_before_output_and_frees_after_it() {
    let (mut a, _, _, _) = endpoints();
    let mut b = ep(config(), 2);
    let listener = b.listen(addresses().1, 1).unwrap();
    let (tuple, _) = passive_quote(&mut a, &mut b);
    let failed = b.connection_id(tuple).unwrap();
    b.abort(failed).unwrap();
    assert_eq!(b.state(failed), Err(EndpointError::InvalidHandle));
    let other = port_addr(addresses().0, addresses().0.port() + 1);
    a.connect(0, other, addresses().1).unwrap();
    deliver(&mut b, 0, packets(&mut a, 0));
    assert!(b.connection_id(Tuple { local: addresses().1, remote: other }).is_some());
    assert_eq!((b.buffer_bytes(), b.accept(listener)), (connection_charge(&config()), Err(EndpointError::Connection(Error::WouldBlock))));
    assert!(b.poll_transmit(0, &mut [0; 1], 1).is_err());
    b.close_listener(listener).unwrap();
    packets(&mut b, 0);
    assert_eq!((b.buffer_bytes(), b.next_deadline()), (0, None));
}

#[test]
fn time_wait_reuse_local_reset_frees_the_tuple_once_sent() {
    let tuple = srv_tuple();
    for (release_old, payload) in [(false, b"".as_slice()), (true, b"".as_slice()), (false, b"data".as_slice()), (true, b"data".as_slice())] {
        let (mut b, listener, old, ip, h, _) = time_wait_endpoint(config());
        if release_old {
            b.release(old).unwrap();
        }
        b.input(4_000, ip, &tw_segment_with_payload(ip, h, h.acknowledgment + 100, 0, wire::SYN, None, payload)).unwrap();
        let cand = b.connection_id(tuple).unwrap();
        b.abort(cand).unwrap();
        assert_eq!((b.connection_id(tuple), b.connection_exists(old), b.time_wait_connections(), b.accept(listener)), (Some(cand), !release_old, 0, Err(EndpointError::Connection(Error::WouldBlock))));
        assert!(b.poll_transmit(5_000, &mut [0; 1], 1).is_err() && b.connection_id(tuple) == Some(cand));
        let reset = packets(&mut b, 6_000);
        assert!(reset.len() == 1 && hdr(&reset[0]).flags & wire::RST != 0);
        assert_eq!((b.connection_exists(old), b.connection_exists(cand), b.connection_id(tuple), b.time_wait_connections(), b.next_deadline()), (!release_old, false, None, 0, None));
        let replacement = b.connect(6_000, tuple.local, tuple.remote).unwrap();
        if !release_old {
            b.release(old).unwrap();
        }
        assert_eq!(b.connection_id(tuple), Some(replacement));
    }
}

#[test]
fn early_fin_passive_accept_waits_for_handshake_ack_and_reuse_failure_frees_the_tuple() {
    let (mut a, mut b, listener, _) = endpoints();
    let (tuple, _) = passive_quote(&mut a, &mut b);
    let child = b.connection_id(tuple).unwrap();
    while b.next_event().is_some() {}
    b.shutdown(child).unwrap();
    let fin = packets(&mut b, 0);
    assert_eq!((b.state(child), b.accept(listener), b.next_event()), (Ok(State::FinWait1), Err(EndpointError::Connection(Error::WouldBlock)), None));
    let (h, ip) = (hdr(&fin[0]), ip_meta(tuple.remote, tuple.local));
    b.input(1, ip, &tw_segment(ip, h, h.acknowledgment, h.sequence + 1, wire::ACK, None)).unwrap();
    assert_eq!((b.next_event(), b.accept(listener)), (Some(Event::Acceptable(listener)), Ok(child)));

    let (mut b, listener, old, ip, h, _) = time_wait_endpoint(config());
    let seq = h.acknowledgment + 100;
    b.input(4_000, ip, &tw_segment(ip, h, seq, 0, wire::SYN, None)).unwrap();
    let cand = b.connection_id(tuple).unwrap();
    packets(&mut b, 4_000);
    b.shutdown(cand).unwrap();
    packets(&mut b, 4_000);
    assert_eq!((b.state(cand), b.accept(listener)), (Ok(State::FinWait1), Err(EndpointError::Connection(Error::WouldBlock))));
    b.input(5_000, ip, &tw_segment(ip, h, seq + 1, 0, wire::RST, None)).unwrap();
    packets(&mut b, 5_000);
    assert_eq!((b.connection_id(tuple), b.state(old), b.time_wait_connections(), b.connection_exists(cand)), (None, Ok(State::Closed), 0, false));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Checksum-invalid endpoint input never reaches the checked-arrival supersession boundary; failed output and corrupt arrival preserve the valid duplicate report for retry.
//# (1) A D-SACK block is only used to report a duplicate contiguous
//# sequence of data received by the receiver in the most recent packet.
fn dsack_checksum_invalid_arrival_preserves_failed_output_report() {
    let mut cfg = config();
    cfg.connection.sack = true;
    cfg.connection.delayed_ack_us = 0;
    let (mut a, mut b, _, client, _) = est_cfg(cfg);
    a.write(client, b"duplicate").unwrap();
    let data = packets(&mut a, 40);
    assert_eq!(data.len(), 1);
    let (ip, bytes) = &data[0];
    let s = seg(&data[0]);
    let dup = (s.header.sequence, s.header.sequence.wrapping_add(s.payload.len() as u32));
    b.input(40, *ip, bytes).unwrap();
    packets(&mut b, 40);
    b.input(41, *ip, bytes).unwrap();
    assert_eq!(b.poll_transmit(41, &mut [0; 19], 16), Err(EndpointError::Connection(Error::OutputTooSmall)));
    let mut corrupt = bytes.clone();
    corrupt[16] ^= 1;
    assert_eq!(b.input(42, *ip, &corrupt), Ok(InputDisposition::Dropped));
    let reports = packets(&mut b, 42);
    assert_eq!((reports.len(), seg(&reports[0]).options.sack_blocks[0]), (1, Some(dup)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=End-to-end restarted SYN-SENT peer receives challenge, emits ACK-derived exact RST, and reestablishes via timed SYN retransmission; retained listener accepts a new connection and data transfers.
//# A legitimate peer, after restart, would not have a TCB in the synchronized state. Thus, when the ACK arrives, the peer should send a RST segment back with the sequence number derived from the ACK field that caused the RST.
//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//= reason=End-to-end restarted SYN-SENT peer receives challenge, emits ACK-derived exact RST, and reestablishes via timed SYN retransmission; retained listener accepts a new connection and data transfers.
//# The local TCP endpoint should then rely on SYN retransmission from the remote end to re-establish the connection.
fn rfc5961_restart_challenge_valid_reset_then_syn_retransmission() {
    let (_, mut b, listener, _, old) = est();
    let (local, remote) = addresses();
    let mut a = Endpoint::new(config(), [99; 32], 10, test_policy).unwrap();
    let restarted = a.connect(10, local, remote).unwrap();
    let syn = packets(&mut a, 10);
    assert!(syn.len() == 1 && hdr(&syn[0]).flags & wire::SYN != 0);
    let initial_seq = hdr(&syn[0]).sequence;
    deliver(&mut b, 10, syn);
    assert_eq!(b.state(old), Ok(State::Established));
    let challenge = packets(&mut b, 10);
    let p = seg(&challenge[0]);
    assert_eq!((challenge.len(), p.header.flags, p.payload.is_empty()), (1, wire::ACK, true));
    let valid_rst_seq = p.header.acknowledgment;
    deliver(&mut a, 10, challenge);
    assert_eq!(a.state(restarted), Ok(State::SynSent));
    let reset = packets(&mut a, 10);
    let p = seg(&reset[0]);
    assert_eq!((reset.len(), p.header.flags, p.header.sequence, p.payload.is_empty()), (1, wire::RST, valid_rst_seq, true));
    deliver(&mut b, 10, reset);
    assert_eq!(b.state(old), Ok(State::Closed));
    b.release(old).unwrap();
    let deadline = a.next_deadline().unwrap();
    assert!(!a.on_timeout(deadline, 16).unwrap());
    let retry = packets(&mut a, deadline);
    let p = hdr(&retry[0]);
    assert_eq!((retry.len(), p.flags & wire::SYN, p.sequence), (1, wire::SYN, initial_seq));
    deliver(&mut b, deadline, retry);
    pump(&mut a, &mut b, deadline);
    let replacement = b.accept(listener).unwrap();
    assert_ne!(replacement, old);
    assert_eq!((a.state(restarted), b.state(replacement)), (Ok(State::Established), Ok(State::Established)));
    a.write(restarted, b"new incarnation").unwrap();
    pump(&mut a, &mut b, deadline);
    read_eq(&mut b, replacement, b"new incarnation");
}

#[test]
fn endpoint_rejects_zero_challenge_budget_configuration() {
    for interval in [false, true] {
        let mut cfg = config();
        if interval { cfg.connection.challenge_ack_interval_us = 0; } else { cfg.connection.challenge_ack_limit = 0; }
        assert!(matches!(Endpoint::new(cfg, [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
//# While still under discussion, to enable research into this area it is
//# now RECOMMENDED that when generating an <RST>, if the segment causing
//# the <RST> to be generated contains a Timestamps option, the <RST>
//# should also contain a Timestamps option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
//# In the <RST> segment,
//# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
//# SEG.TSval SHOULD be set to zero.
//= https://www.rfc-editor.org/rfc/rfc7323#section-7.1
//= type=test
//= reason=Endpoint derives offset using HMAC-SHA256 of the secret and the tuple alone in the separate ntcp timestamp offset domain before first output, the ISN's PRF under another domain (section 5.4) with Linux's inputs (secure_tcp_seq_and_ts_off: addresses and ports). Every incarnation of a tuple shares it, so peer PAWS and TIME-WAIT see no random jump; other tuples' offsets stay unpredictable. Modular addition/subtraction covers wire TS and ordinary/RACK RTT validation. TIME-WAIT reuse inherits the old local offset; failed output/candidate rollback retain the old clock. Unrelated tuple/secret, reincarnation, echo/RTT/wrap and reuse rollback tests cover the policy.
//# It is therefore RECOMMENDED to generate a random, per-
//# connection offset to be used with the clock source when generating
//# the Timestamps option value (see Section 5.4).
//= https://www.rfc-editor.org/rfc/rfc7323#section-7
//= type=test
//= reason=Endpoint derives offset using HMAC-SHA256 of the secret and the tuple alone in the separate ntcp timestamp offset domain before first output, the ISN's PRF under another domain (section 5.4) with Linux's inputs (secure_tcp_seq_and_ts_off: addresses and ports). Every incarnation of a tuple shares it, so peer PAWS and TIME-WAIT see no random jump; other tuples' offsets stay unpredictable. Modular addition/subtraction covers wire TS and ordinary/RACK RTT validation. TIME-WAIT reuse inherits the old local offset; failed output/candidate rollback retain the old clock. Unrelated tuple/secret, reincarnation, echo/RTT/wrap and reuse rollback tests cover the policy.
//# It is therefore
//# RECOMMENDED to generate a random, per-connection offset to be used
//# with the clock source when generating the Timestamps option value
//# (see Section 5.4).
fn timestamp_privacy_echo_rtt_and_reactive_reset_without_local_enable() {
    let (local, remote) = addresses();
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.connection.delayed_ack_us = 0;
    let (mut a, mut b, listener, client) = pair_cfg(cfg);
    let syn = packets(&mut a, 1_000).pop().unwrap();
    let first = seg(&syn).options.timestamps.unwrap().0;
    assert_ne!(first, 1);
    b.input(1_000, syn.0, &syn.1).unwrap();
    let synack = packets(&mut b, 2_000).pop().unwrap();
    let reply = seg(&synack).options.timestamps.unwrap();
    assert_eq!(reply.1, first);
    assert_ne!(reply.0.wrapping_sub(2), first.wrapping_sub(1));
    a.input(2_000, synack.0, &synack.1).unwrap();
    let ack = packets(&mut a, 2_000).pop().unwrap();
    assert_eq!(seg(&ack).options.timestamps.unwrap(), (first.wrapping_add(1), reply.0));
    b.input(2_000, ack.0, &ack.1).unwrap();
    b.accept(listener).unwrap();
    a.connect(2_000, port_addr(local, local.port() + 1), remote).unwrap();
    let second = packets(&mut a, 2_000).pop().unwrap();
    assert_ne!(seg(&second).options.timestamps.unwrap().0.wrapping_sub(2), first.wrapping_sub(1));
    a.write(client, b"hello").unwrap();
    let data = packets(&mut a, 3_000).pop().unwrap();
    b.input(3_500, data.0, &data.1).unwrap();
    let ack = packets(&mut b, 3_500).pop().unwrap();
    assert_eq!(seg(&ack).options.timestamps.unwrap().1, first.wrapping_add(2));
    a.input(4_000, ack.0, &ack.1).unwrap();
    assert_eq!(a.transport_info(client).unwrap().rtt_us, Some(1_000));

    let h = hdr(&syn);
    for budget in [28, 31, 32] {
        for flags in [wire::SYN, wire::ACK] {
            let mut cfg = config();
            cfg.connection.send_ip_payload_limit = budget;
            let mut endpoint = ep(cfg, 3);
            endpoint.input(1_000, syn.0, &tw_segment(syn.0, h, 123, 456, flags, Some((77, 0)))).unwrap();
            let r = packets(&mut endpoint, 1_000).pop().unwrap();
            let s = seg(&r);
            assert_eq!(s.options.timestamps, (budget >= 32).then_some((0, 77)));
            assert_eq!(s.header.flags, if flags == wire::ACK { wire::RST } else { wire::RST | wire::ACK });
        }
    }
}

#[test]
fn timestamp_offset_time_wait_reuse_keeps_virtual_clock() {
    use crate::TimestampGranularity::{Microseconds, Milliseconds};
    for (gran, payload) in [(Milliseconds, b"".as_slice()), (Microseconds, b"".as_slice()), (Milliseconds, b"data".as_slice()), (Microseconds, b"data".as_slice())] {
        let mut cfg = config();
        cfg.connection.timestamps = true;
        cfg.connection.timestamp_granularity = gran;
        let (mut b, _, old, ip, h, ts) = time_wait_endpoint(cfg);
        b.input(4_000, ip, &tw_segment(ip, h, h.acknowledgment.wrapping_sub(1), h.sequence, wire::FIN | wire::ACK, Some((ts, 0)))).unwrap();
        let old_val = seg(&packets(&mut b, 4_000).pop().unwrap()).options.timestamps.unwrap().0;
        let syn = tw_segment_with_payload(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((ts.wrapping_add(1), 0)), payload);
        b.input(5_000, ip, &syn).unwrap();
        assert_eq!(b.poll_transmit(5_000, &mut [0; 19], 16), Err(EndpointError::Connection(Error::OutputTooSmall)));
        let sa = packets(&mut b, 5_000).pop().unwrap();
        assert_eq!((seg(&sa).options.timestamps.unwrap().0, b.state(old)), (old_val.wrapping_add((1_000 / gran.tick_us()) as u32), Ok(State::Closed)));
    }
}

#[test]
fn incarnations_of_a_tuple_share_its_timestamp_offset_and_other_tuples_do_not() {
    let (local, remote) = addresses();
    let mut cfg = config();
    cfg.connection.timestamps = true;
    cfg.connection.timestamp_granularity = crate::TimestampGranularity::Milliseconds;
    let tsval = |p: &(IpMetadata, Vec<u8>)| seg(p).options.timestamps.unwrap().0;
    let (first, later) = (1_000, 101_000);
    let (other_port, other_addr) = (port_addr(local, local.port() + 1), sa("192.0.2.3:8080"));

    let mut a = ep(cfg.clone(), 1);
    let id = a.connect(first, local, remote).unwrap();
    let syn = packets(&mut a, first).pop().unwrap();
    let (v0, h, reply_ip) = (tsval(&syn), hdr(&syn), ip_meta(remote, local));
    a.input(first, reply_ip, &tw_segment(reply_ip, h, 0, h.sequence.wrapping_add(1), wire::RST | wire::ACK, None)).unwrap();
    assert_eq!(a.state(id), Ok(State::Closed));
    a.release(id).unwrap();
    a.connect(later, local, remote).unwrap();
    assert_eq!(tsval(&packets(&mut a, later).pop().unwrap()), v0.wrapping_add(100));
    a.connect(later, other_port, remote).unwrap();
    let port = tsval(&packets(&mut a, later).pop().unwrap());
    a.connect(later, local, other_addr).unwrap();
    let address = tsval(&packets(&mut a, later).pop().unwrap());
    assert!(port != v0.wrapping_add(100) && address != v0.wrapping_add(100) && port != address);

    let mut b = ep(cfg, 2);
    b.listen(remote, 4).unwrap();
    let (ip, to_srv) = (ip_meta(local, remote), raw_hdr(remote.port(), local.port(), 0, 0, 0));
    b.input(first, ip, &tw_segment(ip, to_srv, 1_000, 0, wire::SYN, Some((7, 0)))).unwrap();
    let s0 = tsval(&packets(&mut b, first).pop().unwrap());
    b.input(first, ip, &tw_segment(ip, to_srv, 1_001, 0, wire::RST, None)).unwrap();
    assert_eq!(b.connection_id(srv_tuple()), None);
    b.input(later, ip, &tw_segment(ip, to_srv, 5_000, 0, wire::SYN, Some((9, 0)))).unwrap();
    assert_eq!(tsval(&packets(&mut b, later).pop().unwrap()), s0.wrapping_add(100));
    b.input(later, ip, &tw_segment(ip, wire::Header { destination_port: other_port.port(), ..to_srv }, 5_000, 0, wire::SYN, Some((9, 0)))).unwrap();
    assert_ne!(tsval(&packets(&mut b, later).pop().unwrap()), s0.wrapping_add(100));
}

#[test]
fn pacing_endpoint_budget_and_halfclose() {
    pacing_endpoint_budget_case(None);
}

#[test]
fn general_pacing_endpoint_budget_and_halfclose() {
    pacing_endpoint_budget_case(Some(crate::PacingConfig { initial_window_burst: false, max_burst_segments: 1, ..Default::default() }));
}

#[test]
fn general_pacing_saturated_deadline_does_not_rearm_endpoint() {
    let start = u64::MAX - 1000;
    let mut cfg = config();
    cfg.connection.timestamps = false;
    cfg.connection.delayed_ack_us = 0;
    cfg.connection.pacing = Some(PacingConfig { max_bytes_per_second: Some(1), ..Default::default() });
    assert!(cfg.connection.keepalive.is_none());
    let (local, remote) = addresses();
    let mut a = Endpoint::new(cfg.clone(), [1; 32], start, test_policy).unwrap();
    let mut b = Endpoint::new(cfg, [2; 32], start, test_policy).unwrap();
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(start, local, remote).unwrap();
    pump(&mut a, &mut b, start);
    let server = b.accept(listener).unwrap();

    a.write(client, &[0x55; 128]).unwrap();
    let sent = packets(&mut a, start + 1);
    assert!(sent.len() == 2 && sent.iter().all(|p| seg(p).payload.len() == 64));
    assert_eq!(a.next_deadline(), Some(u64::MAX));
    deliver(&mut b, u64::MAX, sent);
    deliver(&mut a, u64::MAX, packets(&mut b, u64::MAX));
    let info = a.transport_info(client).unwrap();
    assert_eq!((info.unacked, info.notsent_bytes, info.send_used), (0, 0, 0));
    assert!(!a.on_timeout(u64::MAX, 4).unwrap() && a.next_deadline().is_none() && !a.on_timeout(u64::MAX, 1).unwrap() && packets(&mut a, u64::MAX).is_empty());

    a.write(client, b"new data").unwrap();
    assert!(packets(&mut a, u64::MAX).is_empty());
    b.write(server, b"x").unwrap();
    deliver(&mut a, u64::MAX, packets(&mut b, u64::MAX));
    let control = packets(&mut a, u64::MAX);
    let ack = seg(&control[0]);
    assert_eq!((control.len(), ack.header.flags, ack.payload.is_empty(), a.transport_info(client).unwrap().notsent_bytes), (1, wire::ACK, true, 8));
    assert!(packets(&mut a, u64::MAX).is_empty());
}

fn pacing_endpoint_budget_case(pacing: Option<crate::PacingConfig>) {
    for scale in [1, 1000] {
        let mut cfg = config();
        cfg.connection.prr = pacing.is_none();
        cfg.connection.pacing = pacing;
        cfg.connection.timebase.units_per_second = 1_000_000 * scale;
        assert!(cfg.connection.prr_pacing);
        let (mut a, mut b, _, client, server) = est_cfg(cfg);
        a.write(client, &[0x55; 150]).unwrap();
        a.shutdown(client).unwrap();
        let mut out = [0; 2048];
        let first = a.poll_transmit(100 * scale, &mut out, 1).unwrap().packet.unwrap();
        let s = wire::parse(first.ip, &out[..first.len]).unwrap();
        assert_eq!((s.payload.len(), s.header.flags & wire::FIN), (64, 0));
        b.input(100 * scale, first.ip, &out[..first.len]).unwrap();
        assert!(a.poll_transmit(100 * scale, &mut out, 1).unwrap().packet.is_none() && !a.has_pending_output());
        let deadline = a.next_deadline().unwrap();
        assert!(deadline > 100 * scale && !a.on_timeout(deadline - 1, 1).unwrap());
        assert!(a.poll_transmit(deadline - 1, &mut out, 1).unwrap().packet.is_none());
        assert!(a.on_timeout(deadline, 0).unwrap() && !a.has_pending_output());
        assert!(!a.on_timeout(deadline, 1).unwrap() && a.has_pending_output());
        assert!(a.poll_transmit(deadline, &mut [0; 19], 1).is_err() && a.has_pending_output());
        let second = a.poll_transmit(deadline, &mut out, 1).unwrap().packet.unwrap();
        assert_eq!(wire::parse(second.ip, &out[..second.len]).unwrap().payload.len(), 64);
        b.input(deadline, second.ip, &out[..second.len]).unwrap();
        assert!(a.poll_transmit(deadline, &mut out, 1).unwrap().packet.is_none());
        let next = a.next_deadline().unwrap();
        assert!(next > deadline);
        a.on_timeout(next, 1).unwrap();
        let last = a.poll_transmit(next, &mut out, 1).unwrap().packet.unwrap();
        let s = wire::parse(last.ip, &out[..last.len]).unwrap();
        assert!(s.payload.len() == 22 && s.header.flags & wire::FIN != 0);
        b.input(next, last.ip, &out[..last.len]).unwrap();
        pump(&mut a, &mut b, next);
        assert_eq!((a.state(client), b.state(server)), (Ok(State::FinWait2), Ok(State::CloseWait)));
        read_eq(&mut b, server, &[0x55; 150]);
        b.write(server, b"x").unwrap();
        pump(&mut a, &mut b, next);
        b.shutdown(server).unwrap();
        pump(&mut a, &mut b, next);
        assert_eq!((a.state(client), b.state(server)), (Ok(State::TimeWait), Ok(State::Closed)));
    }
}

#[test]
fn buffer_quotas_live_resize_retention_failure_and_reclamation() {
    let (mut a, mut b, _, client, server) = est();
    let payload = vec![42; 512];
    assert_eq!(a.write(client, &payload), Ok(512));
    let original_charge = a.buffer_bytes();
    assert_eq!(original_charge, connection_charge(&config()) + first_write_charge(&config(), 512));
    a.set_buffer_capacities(client, 128, 128).unwrap();
    assert_eq!((a.buffer_capacities(client), a.buffer_bytes(), a.write(client, b"!")), (Ok((128, 128)), original_charge, Err(Error::WouldBlock.into())));
    a.set_buffer_capacities(client, 2048, 2048).unwrap();
    assert_eq!(a.buffer_bytes(), original_charge);
    assert!(matches!(a.next_event(), Some(Event::Connection(id, e)) if id == client && e.writable));
    a.set_buffer_capacities(client, 128, 128).unwrap();
    crate::allocation_tests::fail_after(0, || a.set_buffer_capacities(client, 4096, 4096)).unwrap();
    let info = a.transport_info(client).unwrap();
    assert_eq!((a.buffer_bytes(), info.send_used), (info.buffer_charge + a.tx_pool_bytes(), 512));
    assert_eq!(a.buffer_bytes(), original_charge);
    assert_eq!(a.set_buffer_capacities(client, 1 << 30, 1), Err(Error::InvalidArgument.into()));
    a.set_buffer_capacities(client, 1 << 29, 1 << 29).unwrap();
    assert_eq!(a.buffer_bytes(), original_charge);
    a.set_buffer_capacities(client, 128, 128).unwrap();
    assert_eq!(a.buffer_capacities(client), Ok((128, 128)));
    pump(&mut a, &mut b, 0);
    read_eq(&mut b, server, &payload);
    assert!(a.transport_info(client).unwrap().buffer_charge > 0);
    a.abort(client).unwrap();
    assert_eq!(a.transport_info(client).unwrap().buffer_charge, 0);
    a.release(client).unwrap();
    assert!(a.connection_exists(client) && a.buffer_bytes() == a.tx_pool_bytes());
    packets(&mut a, 0);
    assert!(!a.connection_exists(client) && a.buffer_bytes() == 0);
}

#[test]
fn buffer_capacities_prehandshake_inheritance_and_open_charge() {
    let (local, remote) = addresses();
    let mut cfg = config();
    cfg.preallocate_connections = 1;
    let charge = connection_charge(&cfg);
    cfg.max_buffer_bytes = charge;
    let mut limited = ep(cfg.clone(), 1);
    for allocation in 0..3 {
        assert_eq!(crate::allocation_tests::fail_after(allocation, || limited.connect(0, local, remote)), Err(Error::NoMemory.into()));
        assert_eq!((limited.buffer_bytes(), limited.connection_id(cli_tuple())), (0, None));
    }
    for receive in [32, 1024] {
        let id = limited.connect_with_buffer_capacities(0, local, remote, 32, receive).unwrap();
        assert_eq!((limited.buffer_capacities(id), limited.buffer_bytes()), (Ok((32, receive)), charge));
        limited.abort(id).unwrap();
        limited.release(id).unwrap();
        packets(&mut limited, 0);
        assert_eq!(limited.buffer_bytes(), 0);
    }

    cfg.max_buffer_bytes = 1 << 20;
    let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2));
    let listener = b.listen(remote, 2).unwrap();
    b.set_listener_buffer_capacities(listener, 4096, 131072).unwrap();
    assert_eq!(b.listener_buffer_capacities(listener), Ok((4096, 131072)));
    let client = a.connect_with_buffer_capacities(0, local, remote, 2048, 262144).unwrap();
    let syn = packets(&mut a, 0);
    assert_eq!(seg(&syn[0]).options.window_scale, Some(3));
    deliver(&mut b, 0, syn);
    let child = b.connection_id(srv_tuple()).unwrap();
    assert_eq!(b.buffer_capacities(child), Ok((4096, 131072)));
    b.set_listener_buffer_capacities(listener, 8192, 4096).unwrap();
    let synack = packets(&mut b, 0);
    assert_eq!(seg(&synack[0]).options.window_scale, Some(2));
    deliver(&mut a, 0, synack);
    pump(&mut a, &mut b, 0);
    assert_eq!((b.accept(listener), b.buffer_capacities(child), a.buffer_capacities(client), b.buffer_bytes()), (Ok(child), Ok((4096, 131072)), Ok((2048, 262144)), charge_of(&b, child)));
}

#[test]
fn endpoint_cork_more_eor_deadline_flush_and_failed_output() {
    let (mut a, mut b, _, client, server) = est();
    a.set_cork(client, true).unwrap();
    a.write_with_options(client, b"abc", true, true).unwrap();
    assert!(packets(&mut a, 0).is_empty() && a.next_deadline() == Some(200_000));
    let charge = a.buffer_bytes();
    a.write_with_options(client, b"de", true, true).unwrap();
    let first = packets(&mut a, 0);
    assert_eq!((first.len(), seg(&first[0]).payload), (1, &b"abc"[..]));
    deliver(&mut b, 0, first);
    assert_eq!(a.buffer_bytes(), charge);
    a.set_nagle(client, false).unwrap();
    assert_eq!(a.poll_transmit(0, &mut [0; 21], 16), Err(EndpointError::Connection(Error::OutputTooSmall)));
    let flushed = packets(&mut a, 0);
    assert_eq!((flushed.len(), seg(&flushed[0]).payload), (1, &b"de"[..]));
    deliver(&mut b, 0, flushed);
    a.write(client, b"fg").unwrap();
    assert!(packets(&mut a, 0).is_empty() && a.next_deadline() == Some(200_000));
    assert!(!a.on_timeout(199_999, 16).unwrap() && packets(&mut a, 199_999).is_empty());
    assert!(!a.on_timeout(200_000, 16).unwrap());
    let expired = packets(&mut a, 200_000);
    assert_eq!((expired.len(), seg(&expired[0]).payload), (1, &b"fg"[..]));
    deliver(&mut b, 200_000, expired);
    read_eq(&mut b, server, b"abcdefg");
    a.write_with_options(client, b"hi", true, false).unwrap();
    assert!(packets(&mut a, 200_000).is_empty());
    a.set_cork(client, false).unwrap();
    let uncorked = packets(&mut a, 200_000);
    assert_eq!((uncorked.len(), seg(&uncorked[0]).payload), (1, &b"hi"[..]));
}

#[test]
fn endpoint_lowat_partial_eor_and_unlimited_admission_preserve_heap_quota() {
    let (mut a, _, _, client, _) = est();
    a.set_buffer_capacities(client, 32, 32).unwrap();
    a.set_cork(client, true).unwrap();
    let charge = a.buffer_bytes();
    assert_eq!(a.send_admission_room(client, Some(24)), Ok(24));
    assert_eq!(a.write_with_options_and_notsent_lowat(client, &[1; 40], true, true, Some(24)), Ok(24));
    let charge = charge + first_write_charge(&config(), 24);
    assert_eq!((a.buffer_bytes(), a.send_admission_room(client, Some(24))), (charge, Ok(0)));
    assert_eq!(a.write_with_options_and_notsent_lowat(client, b"x", true, false, Some(24)), Err(EndpointError::Connection(Error::WouldBlock)));
    assert_eq!(a.buffer_bytes(), charge);
    a.set_buffer_capacities(client, 64, 32).unwrap();
    assert_eq!(a.send_admission_room(client, Some(24)), Ok(0));
    let charge = a.buffer_bytes();
    assert_eq!(a.write_with_options_and_notsent_lowat(client, &[2; 16], true, false, None), Ok(16));
    assert_eq!(a.write_with_options_and_notsent_lowat(client, &[3; 32], true, false, Some(u32::MAX)), Ok(24));
    assert_eq!(a.buffer_bytes(), charge);
}

#[test]
fn tx_timestamp_backend_backpressure_coalesced_callbacks_and_late_hardware() {
    let (mut a, mut b, _, client, _) = est();
    let req = |cookie| TxTimestampRequest { cookie, scheduled: true, software_transmit: true, hardware_transmit: true, acknowledged: true };
    assert_eq!(a.write_with_timestamp(client, b"ab", true, false, None, req(1)), Err(EndpointError::Connection(Error::WouldBlock)));
    a.set_tx_timestamp_capacity(client, 8).unwrap();
    assert_eq!(a.prepare_write_admission(client, 4, None, req(1)), Ok(4));
    for (cookie, bytes, more) in [(1, &b"ab"[..], true), (2, &b"cd"[..], false)] {
        crate::allocation_tests::fail_after(0, || assert_eq!(a.write_with_timestamp(client, bytes, more, false, None, req(cookie)), Ok(2)));
    }
    let (tx, bytes) = poll_one(&mut a, 100).unwrap();
    let token = tx.tx_timestamp.unwrap();
    assert_eq!((token.connection(), token.stream_range()), (client, TxStreamRange { start: 0, end: 4 }));
    for cookie in [1, 2] {
        let ev = a.next_tx_timestamp(client).unwrap().unwrap();
        assert_eq!((ev.cookie, ev.target, ev.stage, ev.outcome), (cookie, cookie * 2 - 1, TxTimestampStage::Scheduled, TxTimestampOutcome::Recorded { value: 100, clock: TxTimestampClock::CallerTicks(CallerTimebase::default()) }));
    }
    assert!(a.next_tx_timestamp(client) == Ok(None) && poll_one(&mut a, 101).is_none() && a.next_tx_timestamp(client) == Ok(None));
    b.input(102, tx.ip, &bytes).unwrap();
    tick(&mut a, &mut b, 300_000);
    assert_eq!(a.acknowledged(client), Ok(4));
    for cookie in [1, 2] {
        let ev = a.next_tx_timestamp(client).unwrap().unwrap();
        assert_eq!((ev.cookie, ev.stage, ev.outcome), (cookie, TxTimestampStage::Acknowledged, TxTimestampOutcome::Recorded { value: 300_000, clock: TxTimestampClock::CallerTicks(CallerTimebase::default()) }));
    }
    assert_eq!(a.next_tx_timestamp(client), Ok(None));
    let (deadline, info) = (a.next_deadline(), a.transport_info(client).unwrap());
    assert_eq!(a.report_tx_timestamp(token, TxTimestampSource::Hardware, 1, TxTimestampClock::DeviceTicks { identity: 42, units_per_second: Some(0) }), Err(EndpointError::Connection(Error::InvalidArgument)));
    assert_eq!(a.report_tx_timestamp(token, TxTimestampSource::Software, 1, TxTimestampClock::CallerTicks(CallerTimebase::default())), Err(EndpointError::Connection(Error::InvalidArgument)));
    for (source, clock, value) in [
        (TxTimestampSource::Software, TxTimestampClock::RealtimeNanoseconds, 7),
        (TxTimestampSource::Hardware, TxTimestampClock::DeviceTicks { identity: 42, units_per_second: None }, u64::MAX),
    ] {
        crate::allocation_tests::fail_after(0, || a.report_tx_timestamp(token, source, value, clock)).unwrap();
        a.report_tx_timestamp(token, source, value - 1, clock).unwrap();
        for cookie in [1, 2] {
            let ev = a.next_tx_timestamp(client).unwrap().unwrap();
            assert_eq!((ev.cookie, ev.stage, ev.source, ev.outcome), (cookie, TxTimestampStage::Transmit, source, TxTimestampOutcome::Recorded { value, clock }));
        }
        a.report_tx_timestamp(token, source, value, clock).unwrap();
        assert_eq!(a.next_tx_timestamp(client), Ok(None));
    }
    assert_eq!((a.next_deadline(), a.transport_info(client).unwrap()), (deadline, info));
    a.set_tx_timestamp_capacity(client, 0).unwrap();
}

#[test]
fn tx_timestamp_terminal_cancellation_release_and_reused_generation() {
    let (local, remote) = addresses();
    for drain in [false, true] {
        let (mut a, _, _, client, _) = est();
        assert!(a.buffer_bytes() > 0);
        a.set_tx_timestamp_capacity(client, 3).unwrap();
        let req = TxTimestampRequest { cookie: 99, software_transmit: true, hardware_transmit: true, acknowledged: true, ..Default::default() };
        a.write_with_timestamp(client, b"abc", false, false, None, req).unwrap();
        let token = poll_one(&mut a, 1).unwrap().0.tx_timestamp.unwrap();
        a.abort(client).unwrap();
        if drain {
            for _ in 0..3 {
                let ev = a.next_tx_timestamp(client).unwrap().unwrap();
                assert_eq!((ev.cookie, ev.outcome), (99, TxTimestampOutcome::Cancelled));
            }
        }
        a.release(client).unwrap();
        assert_eq!((a.buffer_bytes(), a.next_tx_timestamp(client)), (a.tx_pool_bytes(), Err(EndpointError::InvalidHandle)));
        assert_eq!(a.report_tx_timestamp(token, TxTimestampSource::Hardware, 99, TxTimestampClock::RealtimeNanoseconds), Err(EndpointError::InvalidHandle));
        assert_eq!(poll_one(&mut a, 2).unwrap().0.tx_timestamp, None);
        assert!(!a.connection_exists(client));
        let replacement = a.connect(2, local, remote).unwrap();
        assert_ne!(replacement, client);
        a.set_tx_timestamp_capacity(replacement, 1).unwrap();
        a.write_with_timestamp(replacement, b"abc", false, false, None, TxTimestampRequest { cookie: 100, hardware_transmit: true, ..Default::default() }).unwrap();
        assert_eq!(a.report_tx_timestamp(token, TxTimestampSource::Hardware, 100, TxTimestampClock::RealtimeNanoseconds), Err(EndpointError::InvalidHandle));
        assert_eq!(a.next_tx_timestamp(replacement), Ok(None));
        a.cancel_tx_timestamps(replacement).unwrap();
        assert_eq!(a.next_tx_timestamp(replacement).unwrap().unwrap().cookie, 100);
        assert_eq!(a.next_tx_timestamp(replacement), Ok(None));
    }
}

#[test]
fn tx_timestamp_retransmit_stable_range_preserves_first_observation_and_timewait_cancels() {
    for units_per_second in [1_000_000, 1_000_000_000] {
        let scale = units_per_second / 1_000_000;
        let mut cfg = config();
        cfg.connection.timebase.units_per_second = units_per_second;
        let (mut a, mut b, _, client, server) = est_cfg(cfg.clone());
        a.set_tx_timestamp_capacity(client, 3).unwrap();
        a.write_with_timestamp(client, b"abcd", false, false, None, TxTimestampRequest { cookie: 1, scheduled: true, hardware_transmit: true, acknowledged: true, ..Default::default() }).unwrap();
        let first_token = poll_one(&mut a, 100 * scale).unwrap().0.tx_timestamp.unwrap();
        let retry_at = a.next_deadline().unwrap();
        a.on_timeout(retry_at, 16).unwrap();
        let (retry, bytes) = poll_one(&mut a, retry_at).unwrap();
        let retry_token = retry.tx_timestamp.unwrap();
        assert_eq!((first_token, retry_token.stream_range()), (retry_token, TxStreamRange { start: 0, end: 4 }));
        assert_eq!(a.next_tx_timestamp(client).unwrap().unwrap().outcome, TxTimestampOutcome::Recorded { value: 100 * scale, clock: TxTimestampClock::CallerTicks(cfg.connection.timebase) });
        assert_eq!(a.next_tx_timestamp(client), Ok(None));
        b.input(retry_at, retry.ip, &bytes).unwrap();
        let ack_at = retry_at + 300_000 * scale;
        tick(&mut a, &mut b, ack_at);
        assert_eq!(a.next_tx_timestamp(client).unwrap().unwrap().stage, TxTimestampStage::Acknowledged);
        a.shutdown(client).unwrap();
        pump(&mut a, &mut b, ack_at);
        assert_eq!((a.state(client), a.next_tx_timestamp(client)), (Ok(State::FinWait2), Ok(None)));
        assert_eq!(b.read(server, &mut [0; 4]), Ok(4));
        b.shutdown(server).unwrap();
        pump(&mut a, &mut b, ack_at);
        assert_eq!(a.state(client), Ok(State::TimeWait));
        let ev = a.next_tx_timestamp(client).unwrap().unwrap();
        assert_eq!((ev.stage, ev.source, ev.outcome), (TxTimestampStage::Transmit, TxTimestampSource::Hardware, TxTimestampOutcome::Cancelled));
        a.report_tx_timestamp(retry_token, TxTimestampSource::Hardware, 10, TxTimestampClock::DeviceTicks { identity: 7, units_per_second: Some(100) }).unwrap();
        assert_eq!(a.next_tx_timestamp(client), Ok(None));
        a.set_tx_timestamp_capacity(client, 0).unwrap();
    }
}

#[test]
fn rx_timestamp_endpoint_validation_peek_copyout_retry_and_sources() {
    let (mut a, mut b, _, client, server) = est();
    b.set_rx_timestamp_capacity(server, 4).unwrap();
    a.write(client, b"abcdef").unwrap();
    let (tx, bytes) = poll_one(&mut a, 1).unwrap();
    let stamp = RxTimestamp { value: u64::MAX, clock: TimestampClock::DeviceTicks { identity: 7, units_per_second: None } };
    let timestamps = RxPacketTimestamps { software: None, hardware: Some(stamp) };
    let before = b.rx_timestamp_status(server).unwrap();
    for invalid in [
        RxPacketTimestamps { hardware: Some(RxTimestamp { clock: TimestampClock::CallerTicks(CallerTimebase::default()), ..stamp }), ..Default::default() },
        RxPacketTimestamps { software: Some(RxTimestamp { clock: TimestampClock::CallerTicks(CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() }), ..stamp }), ..Default::default() },
        RxPacketTimestamps { hardware: Some(RxTimestamp { clock: TimestampClock::DeviceTicks { identity: 7, units_per_second: Some(0) }, ..stamp }), ..Default::default() },
    ] {
        assert_eq!(b.input_with_timestamps(100, tx.ip, 0, Ipv4Options::default(), &bytes, invalid), Err(EndpointError::Connection(Error::InvalidArgument)));
    }
    let mut corrupt = bytes.clone();
    corrupt[16] ^= 1;
    assert_eq!(b.input_with_timestamps(2, tx.ip, 0, Ipv4Options::default(), &corrupt, timestamps), Ok(InputDisposition::Dropped));
    assert_eq!(b.input_with_timestamps(3, tx.ip, 0, Ipv4Options::default(), &bytes[..19], timestamps), Ok(InputDisposition::Dropped));
    let s = wire::parse(tx.ip, &bytes).unwrap();
    let wrong = enc(tx.ip, wire::Header { destination_port: s.header.destination_port + 1, ..s.header }, &[], s.payload);
    b.input_with_timestamps(4, tx.ip, 0, Ipv4Options::default(), &wrong, timestamps).unwrap();
    assert_eq!((b.rx_timestamp_status(server).unwrap(), b.peek_rx_timestamps(server, 1)), (before, Err(EndpointError::Connection(Error::InvalidArgument))));
    let meta = b.rx_timestamp_storage(server);
    b.input_with_timestamps(5, tx.ip, 0, Ipv4Options::default(), &bytes, timestamps).unwrap();
    assert_eq!(b.rx_timestamp_storage(server), meta);
    let info = b.peek_rx_timestamps(server, 6).unwrap().unwrap();
    assert_eq!((info.start, info.end, info.timestamps), (0, 6, timestamps));
    assert_eq!(b.peek_rx_timestamps(server, 7), Err(EndpointError::Connection(Error::InvalidArgument)));
    let deadline = b.next_deadline();
    let mut peek = [0; 4];
    for _ in 0..2 {
        assert_eq!((b.peek(server, &mut peek), &peek, b.peek_rx_timestamps(server, 4).unwrap().unwrap().timestamps), (Ok(4), b"abcd", timestamps));
    }
    assert_eq!((b.next_deadline(), b.read(server, &mut peek), b.peek_rx_timestamps(server, 2).unwrap().unwrap().start, b.read(server, &mut peek), b.rx_timestamp_status(server).unwrap().retained_ranges), (deadline, Ok(4), 4, Ok(2), 0));
    a.write(client, b"gh").unwrap();
    let (tx, bytes) = poll_one(&mut a, 6).unwrap();
    let sw = RxPacketTimestamps { software: Some(RxTimestamp { value: 999, clock: TimestampClock::CallerTicks(CallerTimebase::default()) }), hardware: None };
    b.input_with_timestamps(6, tx.ip, 0, Ipv4Options::default(), &bytes, sw).unwrap();
    assert_eq!(b.peek_rx_timestamps(server, 2).unwrap().unwrap().timestamps, sw);
    b.abort(server).unwrap();
    let charge = b.buffer_bytes();
    b.release(server).unwrap();
    assert!(b.buffer_bytes() < charge);
    assert_eq!((b.rx_timestamp_status(server), b.peek_rx_timestamps(server, 1), b.send_progress(server)), (Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle)));
    assert_eq!(a.send_progress(client).unwrap().acknowledged, a.acknowledged(client).unwrap());
}

#[test]
fn listener_rx_timestamp_snapshot_syn_third_ack_parent_change_and_reuse() {
    let (local, remote) = addresses();
    let mut b = ep(config(), 2);
    let listener = b.listen(remote, 4).unwrap();
    assert_eq!(b.listener_rx_timestamp_capacity(listener), Ok(0));
    let charge = b.buffer_bytes();
    crate::allocation_tests::fail_after(0, || b.set_listener_rx_timestamp_capacity(listener, 4)).unwrap();
    assert_eq!(b.buffer_bytes(), charge);
    let (ip, tuple) = (ip_meta(local, remote), srv_tuple());
    let syn_h = wire::Header { window: 64, ..raw_hdr(local.port(), remote.port(), u32::MAX - 2, 0, wire::SYN) };
    let syn = enc(ip, syn_h, &[], b"abc");
    let stamps = |value| RxPacketTimestamps {
        software: Some(RxTimestamp { value, clock: TimestampClock::RealtimeNanoseconds }),
        hardware: Some(RxTimestamp { value: value + 10, clock: TimestampClock::DeviceTicks { identity: 3, units_per_second: None } }),
    };
    b.input_with_timestamps(1, ip, 0, Ipv4Options::default(), &syn, stamps(1)).unwrap();
    let child = b.connection_id(tuple).unwrap();
    let st = b.rx_timestamp_status(child).unwrap();
    assert_eq!((b.state(child), st.capacity, st.retained_ranges, b.peek_rx_timestamps(child, 3)), (Ok(State::SynReceived), 4, 1, Err(EndpointError::Connection(Error::InvalidArgument))));
    b.set_listener_rx_timestamp_capacity(listener, 1).unwrap();
    let reply = poll_one(&mut b, 2).unwrap();
    let synack = tx_seg(&reply).header;
    assert_eq!(synack.acknowledgment, u32::MAX - 1);
    b.input_with_timestamps(3, ip, 0, Ipv4Options::default(), &syn, stamps(9)).unwrap();
    assert_eq!((b.connection_id(tuple), b.rx_timestamp_status(child).unwrap().capacity), (Some(child), 4));
    let third = enc(ip, wire::Header { sequence: synack.acknowledgment, acknowledgment: synack.sequence.wrapping_add(1), flags: wire::ACK, ..syn_h }, &[], b"XXXde");
    b.input_with_timestamps(4, ip, 0, Ipv4Options::default(), &third, stamps(2)).unwrap();
    assert_eq!((b.state(child), b.rx_timestamp_status(child).unwrap().retained_ranges), (Ok(State::Established), 2));
    assert_eq!((b.peek_rx_timestamps(child, 3).unwrap().unwrap().timestamps, b.peek_rx_timestamps(child, 5).unwrap().unwrap().timestamps), (stamps(1), stamps(2)));
    let mut retained = [0; 5];
    assert_eq!((b.peek(child, &mut retained), &retained, b.accept(listener)), (Ok(5), b"abcde", Ok(child)));
    let next_h = wire::Header { source_port: local.port() + 1, sequence: 10, ..syn_h };
    b.input_with_timestamps(5, ip, 0, Ipv4Options::default(), &enc(ip, next_h, &[], b"x"), stamps(3)).unwrap();
    let next = b.connection_id(Tuple { local: remote, remote: port_addr(local, local.port() + 1) }).unwrap();
    assert_eq!(b.rx_timestamp_status(next).unwrap().capacity, 1);
    b.close_listener(listener).unwrap();
    packets(&mut b, 6);
    assert_eq!((b.state(child), b.peek_rx_timestamps(child, 3).unwrap().unwrap().timestamps, b.set_listener_rx_timestamp_capacity(listener, 8)), (Ok(State::Established), stamps(1), Err(EndpointError::InvalidHandle)));
    let replacement = b.listen(remote, 4).unwrap();
    assert_ne!(replacement, listener);
    assert_eq!(b.listener_rx_timestamp_capacity(replacement), Ok(0));
    b.input_with_timestamps(7, ip, 0, Ipv4Options::default(), &enc(ip, wire::Header { source_port: local.port() + 2, ..next_h }, &[], b"z"), stamps(4)).unwrap();
    let fresh = b.connection_id(Tuple { local: remote, remote: port_addr(local, local.port() + 2) }).unwrap();
    let st = b.rx_timestamp_status(fresh).unwrap();
    assert_eq!((st.capacity, st.retained_ranges), (0, 0));
    read_eq(&mut b, child, b"abcde");
}

#[test]
fn listener_rx_timestamp_time_wait_replacement_inherits_current_limit() {
    let (mut b, listener, old, ip, header, _) = time_wait_endpoint(config());
    b.set_listener_rx_timestamp_capacity(listener, 3).unwrap();
    assert_eq!(b.input(4_000, ip, &tw_segment(ip, header, header.acknowledgment.wrapping_add(100), 0, wire::SYN, None)), Ok(InputDisposition::Processed));
    let child = b.connection_id(srv_tuple()).unwrap();
    assert!(child != old && b.rx_timestamp_status(old).unwrap().capacity == 0 && b.rx_timestamp_status(child).unwrap().capacity == 3);
    b.set_listener_rx_timestamp_capacity(listener, 0).unwrap();
    assert_eq!(b.rx_timestamp_status(child).unwrap().capacity, 3);
}

#[test]
fn listener_rx_timestamp_does_not_override_simultaneous_active_open() {
    let (local, remote) = addresses();
    let (mut a, mut b, listener_b, client_a) = endpoints();
    let listener_a = a.listen(local, 4).unwrap();
    a.set_listener_rx_timestamp_capacity(listener_a, 4).unwrap();
    b.set_listener_rx_timestamp_capacity(listener_b, 3).unwrap();
    let client_b = b.connect(0, remote, local).unwrap();
    a.set_rx_timestamp_capacity(client_a, 1).unwrap();
    pump(&mut a, &mut b, 0);
    assert_eq!((a.state(client_a), b.state(client_b), a.rx_timestamp_status(client_a).unwrap().capacity, b.rx_timestamp_status(client_b).unwrap().capacity), (Ok(State::Established), Ok(State::Established), 1, 0));
}

#[test]
fn checked_external_write_admission_covers_bytes_phases_and_shutdown() {
    let (mut a, _, _, client, _) = est();
    let req = TxTimestampRequest { cookie: 1, scheduled: true, software_transmit: true, hardware_transmit: false, acknowledged: true };
    assert_eq!(a.check_write_admission(client, None, req), Err(EndpointError::Connection(Error::WouldBlock)));
    a.set_tx_timestamp_capacity(client, 3).unwrap();
    a.set_buffer_capacities(client, 32, 32).unwrap();
    let before = a.buffer_bytes();
    assert_eq!(a.prepare_write_admission(client, 32, None, req), Ok(32));
    let charged = a.buffer_bytes();
    assert_eq!(charged, before + first_write_charge(&config(), 32));
    crate::allocation_tests::fail_after(0, || {
        assert_eq!(a.check_write_admission(client, None, req), Ok(32));
        assert_eq!(a.write_with_timestamp(client, &[1; 32], false, false, None, req), Ok(32));
    });
    assert_eq!((a.buffer_bytes(), a.check_write_admission(client, None, req)), (charged, Err(EndpointError::Connection(Error::WouldBlock))));
    a.shutdown(client).unwrap();
    assert_eq!(a.check_write_admission(client, None, req), Err(EndpointError::Connection(Error::InvalidState)));
}

#[test]
fn pmtud_endpoint_opt_in_tuple_dispatch_path_query_and_link_update() {
    let mut cfg = config();
    cfg.connection.mss = 1460;
    cfg.connection.send_capacity = 32_768;
    cfg.connection.receive_capacity = 32_768;
    cfg.connection.pmtud = Some(PmtudConfig::new(1500));
    let (mut a, mut b, _, id) = pair_cfg(cfg);
    pump(&mut a, &mut b, 1);
    assert_eq!(a.path_mtu_info(id).unwrap().unwrap().current_mtu, 1500);
    a.write(id, &[1; 1460]).unwrap();
    let output = packets(&mut a, 2);
    let seq = hdr(&output[0]).sequence;
    let sz = output[0].1.len() as u32 + 20;
    assert!(!a.pmtu_feedback(3, srv_tuple(), seq, sz, 20, 508).unwrap());
    assert!(a.pmtu_feedback(3, cli_tuple(), seq, sz, 20, 508).unwrap());
    assert_eq!(a.path_mtu_info(id).unwrap().unwrap().current_mtu, 508);
    a.set_first_hop_mtu(4, id, 9000).unwrap();
    let info = a.path_mtu_info(id).unwrap().unwrap();
    assert_eq!((info.current_mtu, info.first_hop_mtu), (508, 9000));
    assert!(a.set_first_hop_mtu(4, id, 67).is_err());
    assert!(packets(&mut a, 5).iter().all(|(_, bs)| bs.len() + 20 <= 508));
    let (a, _, _, id) = endpoints();
    assert_eq!(a.path_mtu_info(id), Ok(None));
}

#[path = "endpoint_time_wait_tests.rs"]
mod time_wait;

#[path = "endpoint_timer_wheel_tests.rs"]
mod timer_wheel;

#[path = "endpoint_time_wait_record_tests.rs"]
mod time_wait_record;

#[path = "endpoint_drop_reason_tests.rs"]
mod drop_reasons;

#[path = "endpoint_handshake_limit_tests.rs"]
mod handshake_limit;

#[path = "endpoint_accept_reset_tests.rs"]
mod accept_reset;

#[path = "shared_payload_tests.rs"]
mod shared_payload;

#[test]
fn should_autocork_follows_tcp_should_autocork() {
    let (mut a, mut b, _, client, _) = est();
    let cork = |a: &Endpoint, gso: (usize, usize)| a.should_autocork(client, gso.0, gso.1).unwrap();
    assert!(!cork(&a, (0, 0)));
    assert_eq!(a.write(client, &[1; 10]), Ok(10));
    assert!(!cork(&a, (0, 0)));
    let sent = packets(&mut a, 0);
    assert_eq!((sent.len(), a.write(client, &[2; 10])), (1, Ok(10)));
    assert!(cork(&a, (0, 0)) && cork(&a, (65_000, 64)));
    assert_eq!(a.write(client, &[3; 590]), Ok(590));
    assert!(!cork(&a, (0, 0)) && !cork(&a, (65_000, 64)));
    deliver(&mut b, 0, sent);
    pump(&mut a, &mut b, 0);
    assert!(!cork(&a, (65_000, 64)));
    assert_eq!(a.write(client, &[4; 10]), Ok(10));
    packets(&mut a, 0);
    assert_eq!(a.write_with_timestamp(client, &[5; 5], false, true, None, TxTimestampRequest::default()), Ok(5));
    assert!(!cork(&a, (0, 0)));
    assert_eq!(a.write(client, &[6; 5]), Ok(5));
    assert!(cork(&a, (0, 0)));
    a.shutdown(client).unwrap();
    assert!(!cork(&a, (0, 0)));
}

#[test]
fn should_autocork_is_off_without_autocorking() {
    let (local, remote) = addresses();
    let (mut a, mut b) = (ep(EndpointConfig { autocorking: false, ..config() }, 1), ep(config(), 2));
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(0, local, remote).unwrap();
    pump(&mut a, &mut b, 0);
    b.accept(listener).unwrap();
    assert_eq!(a.write(client, &[1; 10]), Ok(10));
    packets(&mut a, 0);
    assert_eq!(a.write(client, &[2; 10]), Ok(10));
    assert!(!a.should_autocork(client, 0, 0).unwrap());
}
