extern crate std;

use crate::test_support::Rng;
use crate::wire;
use crate::*;
use std::{vec, vec::Vec};

// Synthetic documentation networks only; this is a test policy, not runtime configuration.
fn test_policy(request: AddressValidation) -> bool { test_subnet_policy(24)(request) }

fn test_subnet_policy(prefix: u8) -> impl Fn(AddressValidation) -> bool {
    assert!(prefix <= 32);
    move |req| {
        let ok = |a: core::net::IpAddr| match a {
            core::net::IpAddr::V4(ip) => ip.octets()[..3] == [192, 0, 2] && (prefix > 30 || u32::from(ip) != (u32::from_be_bytes([192, 0, 2, 254]) | (u32::MAX >> prefix))),
            core::net::IpAddr::V6(ip) => ip.segments()[..2] == [0x2001, 0xdb8],
        };
        match req {
            AddressValidation::Bind { local } => local.is_unspecified() || ok(local),
            AddressValidation::Open { local, remote } => ok(local) && ok(remote),
            AddressValidation::Incoming { source, destination } => ok(source) && ok(destination),
            AddressValidation::Route { source, destination, hop } => ok(source) && ok(destination) && ok(hop),
        }
    }
}
fn sa(s: &str) -> core::net::SocketAddr { s.parse().unwrap() }
fn port_addr(base: core::net::SocketAddr, port: u16) -> core::net::SocketAddr { core::net::SocketAddr::new(base.ip(), port) }
fn ip_meta(src: core::net::SocketAddr, dst: core::net::SocketAddr) -> IpMetadata { IpMetadata { source: src.ip(), destination: dst.ip() } }
fn addresses() -> (core::net::SocketAddr, core::net::SocketAddr) { (sa("192.0.2.1:40000"), sa("192.0.2.2:8080")) }
fn cli_tuple() -> Tuple { let (local, remote) = addresses(); Tuple { local, remote } }
fn srv_tuple() -> Tuple { let (remote, local) = addresses(); Tuple { local, remote } }
fn config() -> EndpointConfig {
    EndpointConfig { max_connections: 8, max_listeners: 2, connection: ConnectionConfig { mss: 64, send_capacity: 1024, receive_capacity: 1024, nagle: false, ..ConnectionConfig::default() }, ..EndpointConfig::default() }
}
fn cfg_with(f: impl FnOnce(&mut EndpointConfig)) -> EndpointConfig { let mut c = config(); f(&mut c); c }
fn ep(cfg: EndpointConfig, seed: u8) -> Endpoint { Endpoint::new(cfg, [seed; 32], 0, test_policy).unwrap() }
fn pair_cfg(cfg: EndpointConfig) -> (Endpoint, Endpoint, ListenerId, ConnectionId) {
    let ((local, remote), mut a, mut b) = (addresses(), ep(cfg.clone(), 1), ep(cfg, 2));
    let (l, c) = (b.listen(remote, 4).unwrap(), a.connect(0, local, remote).unwrap());
    (a, b, l, c)
}
fn endpoints() -> (Endpoint, Endpoint, ListenerId, ConnectionId) { pair_cfg(config()) }
fn est() -> (Endpoint, Endpoint, ListenerId, ConnectionId, ConnectionId) { est_cfg(config()) }
fn est_cfg(cfg: EndpointConfig) -> (Endpoint, Endpoint, ListenerId, ConnectionId, ConnectionId) {
    let (mut a, mut b, l, c) = pair_cfg(cfg); pump(&mut a, &mut b, 0); let s = b.accept(l).unwrap(); (a, b, l, c, s)
}
fn packets(endpoint: &mut Endpoint, now: u64) -> Vec<(IpMetadata, Vec<u8>)> {
    let (mut res, mut bytes) = (Vec::new(), [0; 2048]);
    for _ in 0..256 {
        let out = endpoint.poll_transmit(now, &mut bytes, 16).unwrap();
        if let Some(p) = out.packet { assert!(wire::parse(p.ip, &bytes[..p.len]).is_ok()); res.push((p.ip, bytes[..p.len].to_vec())); }
        if !out.more_work {
            #[cfg(debug_assertions)]
            endpoint.debug_assert_charge_balanced(0, false);
            return res;
        }
    }
    panic!("endpoint failed to quiesce");
}
fn deliver(endpoint: &mut Endpoint, now: u64, pkts: Vec<(IpMetadata, Vec<u8>)>) {
    for (ip, b) in pkts {
        endpoint.input(now, ip, &b).unwrap();
        #[cfg(debug_assertions)]
        endpoint.debug_assert_charge_balanced(0, false);
    }
}
fn pump(a: &mut Endpoint, b: &mut Endpoint, now: u64) {
    for _ in 0..128 { let (ab, ba) = (packets(a, now), packets(b, now)); if ab.is_empty() && ba.is_empty() { return; } deliver(b, now, ab); deliver(a, now, ba); }
    panic!("unexpected infinite packet exchange");
}
fn tick(a: &mut Endpoint, b: &mut Endpoint, now: u64) { assert!(!a.on_timeout(now, 64).unwrap() && !b.on_timeout(now, 64).unwrap()); pump(a, b, now); }
fn step_to(e: &mut Endpoint, now: u64) { e.on_timeout(now, 64).unwrap(); packets(e, now); }
fn seg(p: &(IpMetadata, Vec<u8>)) -> wire::Segment<'_> { wire::parse(p.0, &p.1).unwrap() }
fn hdr(p: &(IpMetadata, Vec<u8>)) -> wire::Header { seg(p).header }
fn tx_seg(p: &(Transmit, Vec<u8>)) -> wire::Segment<'_> { wire::parse(p.0.ip, &p.1).unwrap() }
fn raw_hdr(src: u16, dst: u16, seq: u32, ack: u32, flags: u8) -> wire::Header {
    wire::Header { source_port: src, destination_port: dst, sequence: seq, acknowledgment: ack, flags, ae: false, window: 1024, urgent_pointer: 0 }
}
fn enc(ip: IpMetadata, header: wire::Header, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0; 64 + opts.len() + payload.len()]; let len = wire::encode(ip, header, opts, payload, &mut buf).unwrap(); buf.truncate(len); buf
}
fn poll_one(endpoint: &mut Endpoint, now: u64) -> Option<(Transmit, Vec<u8>)> {
    let mut bytes = [0; 2048]; endpoint.poll_transmit(now, &mut bytes, 64).unwrap().packet.map(|p| (p, bytes[..p.len].to_vec()))
}
fn read_eq(endpoint: &mut Endpoint, id: ConnectionId, expected: &[u8]) {
    let mut buf = vec![0; expected.len().max(1) + 16]; assert_eq!((endpoint.read(id, &mut buf), &buf[..expected.len()]), (Ok(expected.len()), expected));
}
fn drain_ev(e: &mut Endpoint) { while e.next_event().is_some() {} }
fn has_ev(e: &mut Endpoint, f: impl Fn(&Event) -> bool) -> bool { core::iter::from_fn(|| e.next_event()).any(|ev| f(&ev)) }
fn flip_csum(mut b: Vec<u8>) -> Vec<u8> { b[16] ^= 1; b }
fn in_ok(e: &mut Endpoint, now: u64, ip: IpMetadata, b: &[u8]) { assert_eq!(e.input(now, ip, b), Ok(InputDisposition::Processed)); }
fn in_drop(e: &mut Endpoint, now: u64, ip: IpMetadata, b: &[u8]) { assert_eq!(e.input(now, ip, b), Ok(InputDisposition::Dropped)); }
fn in_opt(e: &mut Endpoint, now: u64, ip: IpMetadata, o: Ipv4Options, b: &[u8]) -> InputDisposition { e.input_with_ipv4_options(now, ip, 0, o, b).unwrap() }
fn in_ts(e: &mut Endpoint, now: u64, ip: IpMetadata, b: &[u8], ts: RxPacketTimestamps) -> InputDisposition { e.input_with_timestamps(now, ip, 0, Ipv4Options::default(), b, ts).unwrap() }
fn abort_rel(e: &mut Endpoint, id: ConnectionId, now: u64) { e.abort(id).unwrap(); e.release(id).unwrap(); packets(e, now); }

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
//= type=test
//# Otherwise, return "error: connection does not exist".

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
//= type=test
//# Any outstanding RECEIVEs are returned with "error: closing"
//# responses.  Delete TCB, enter CLOSED state, and return.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.6
//= type=test
//# Otherwise, return "error: connection does not exist".

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1
//= type=test
//# In providing interprocess communication facilities, the TCP
//# implementation must not only accept commands, but must also return
//# information to the processes it serves.  The latter consists of:
//#
//# (a)  general information about a connection (e.g., interrupts, remote
//#      close, binding of unspecified remote socket).
//#
//# (b)  replies to specific user commands indicating success or various
//#      types of failure.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# If the active/passive flag is set to passive, then this is a call to
//# LISTEN for an incoming connection.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# A transmission control block (TCB) is created and partially filled in
//# with data from the OPEN command parameters.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# On an active OPEN command, the TCP endpoint will begin the procedure
//# to synchronize (i.e., establish) the connection at once.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# This call causes the data contained in the indicated user buffer to
//# be sent on the indicated connection.  If the connection has not been
//# opened, the SEND is considered an error.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
//= type=test
//# If no remote socket was specified in the OPEN, but the connection is
//# established (e.g., because a LISTENing connection has become specific
//# due to a remote segment arriving for the local socket), then the
//# designated buffer is sent to the implied remote socket.  Users who
//# make use of OPEN with an unspecified remote socket can make use of
//# SEND without ever explicitly knowing the remote socket address.
#[test]
fn endpoint_transfer_loss_limits_and_listener_lifecycle() {
    let ((mut a, mut b, _, client, server), (local, remote)) = (est(), addresses());
    assert_eq!((a.state(client).unwrap(), b.state(server).unwrap()), (State::Established, State::Established));
    assert!(matches!(a.next_event(), Some(Event::Connection(id, e)) if id == client && e.connected));
    let payload: Vec<u8> = (0..1500).map(|i| (i % 251) as u8).collect();
    assert_eq!((a.write(client, &payload), a.write(client, b"x")), (Ok(1024), Err(Error::WouldBlock.into())));
    pump(&mut a, &mut b, 0); for t in 1..=8 { tick(&mut a, &mut b, t * 200_000); }
    read_eq(&mut b, server, &payload[..1024]); assert_eq!(a.acknowledged(client), Ok(1024));
    a.shutdown(client).unwrap(); pump(&mut a, &mut b, 1_600_000);
    assert_eq!((b.read(server, &mut [0; 16]), b.state(server), b.write(server, b"reply")), (Ok(0), Ok(State::CloseWait), Ok(5)));
    b.shutdown(server).unwrap(); pump(&mut a, &mut b, 1_600_000); tick(&mut a, &mut b, 1_800_000);
    read_eq(&mut a, client, b"reply");
    assert_eq!((a.read(client, &mut [0; 16]), a.state(client)), (Ok(0), Ok(State::TimeWait)));
    a.release(client).unwrap();
    assert_eq!((a.state(client), a.connect(1_800_000, local, remote)), (Err(EndpointError::InvalidHandle), Err(EndpointError::AddressInUse)));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
    //= type=test
    //# If the time-wait timeout expires on a connection, delete the TCB,
    //# enter the CLOSED state, and return.
    a.on_timeout(300_000_000, 64).unwrap(); assert!(a.connect(300_000_000, local, remote).is_ok());

    let (mut a, mut b, l, client) = endpoints(); assert_eq!(packets(&mut a, 0).len(), 1);
    tick(&mut a, &mut b, 1_000_000); let server = b.accept(l).unwrap();
    let bytes: Vec<u8> = (0..512).map(|i| (i % 239) as u8).collect();
    a.write(client, &bytes).unwrap(); let mut flight = packets(&mut a, 1_000_000); let lost = flight.remove(0);
    if let Some((ip, pkt)) = flight.first() { let mut c = pkt.clone(); *c.last_mut().unwrap() ^= 1; in_drop(&mut b, 1_000_000, *ip, &c); }
    flight.reverse(); deliver(&mut b, 1_000_000, flight.clone()); deliver(&mut b, 1_000_000, flight); pump(&mut a, &mut b, 1_000_000);
    for t in 2..=12 { tick(&mut a, &mut b, t * 1_000_000); }
    read_eq(&mut b, server, &bytes); deliver(&mut b, 12_000_000, vec![lost]);
    assert_eq!((b.read(server, &mut [0; 16]), a.acknowledged(client)), (Err(Error::WouldBlock.into()), Ok(512)));

    let (mut a, mut b, l, client) = endpoints(); let before = a.next_deadline();
    assert!(a.poll_transmit(0, &mut [0; 1], 1).is_err() && a.next_deadline() == before);
    pump(&mut a, &mut b, 0); let server = b.accept(l).unwrap();
    assert_eq!(a.write(client, b"abc"), Ok(3)); let acked = a.acknowledged(client);
    assert!(a.poll_transmit(0, &mut [0; 20], 1).is_err() && a.acknowledged(client) == acked);
    pump(&mut a, &mut b, 0); read_eq(&mut b, server, b"abc"); abort_rel(&mut a, client, 0);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //= type=test
    //# Delete the
    //# TCB, enter CLOSED state, and return.
    assert_eq!((a.buffer_bytes(), a.next_deadline()), (0, None));
    assert!(a.connect(1, local, remote).unwrap() != client && a.write(client, b"bad") == Err(EndpointError::InvalidHandle));
    let mut lim = ep(cfg_with(|c| c.max_buffer_bytes = 1), 3);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //= type=test
    //# If there is
    //# no room to create a new connection, return "error: insufficient
    //# resources".
    assert_eq!(lim.connect(0, local, remote), Err(Error::NoMemory.into()));
    in_drop(&mut a, 1, ip_meta(remote, local), &[0; 19]); a.on_timeout(2, 0).unwrap();
    assert_eq!(a.poll_transmit(0, &mut [0; 100], 1), Err(Error::TimeWentBackwards.into()));

    let (mut a, mut b, l, client) = endpoints(); deliver(&mut b, 0, packets(&mut a, 0)); assert!(b.buffer_bytes() > 0);
    b.close_listener(l).unwrap(); packets(&mut b, 0);
    assert_eq!((b.buffer_bytes(), b.next_deadline(), b.accept(l), a.state(client)), (0, None, Err(EndpointError::InvalidHandle), Ok(State::SynSent)));
    assert!(b.listen(remote, 1).is_ok());

    let acc = |b: &mut Endpoint, l| core::iter::from_fn(|| b.next_event()).filter(|e| *e == Event::Acceptable(l)).count();
    let (mut a, mut b, l, _) = endpoints(); pump(&mut a, &mut b, 0); assert_eq!(acc(&mut b, l), 1);
    a.connect(0, port_addr(local, 40001), remote).unwrap(); pump(&mut a, &mut b, 0); assert_eq!(acc(&mut b, l), 1);
    for p in [40002, 40003] { a.connect(0, port_addr(local, p), remote).unwrap(); }
    pump(&mut a, &mut b, 0); assert_eq!(acc(&mut b, l), 1);
    for _ in 0..4 { b.accept(l).unwrap(); }
    assert_eq!((b.accept(l), acc(&mut b, l)), (Err(Error::WouldBlock.into()), 0));

    let (mut a, mut b, l, old, peer) = est(); a.abort(old).unwrap(); pump(&mut a, &mut b, 0);
    assert_eq!((b.state(peer), a.next_deadline(), a.state(old)), (Ok(State::Closed), None, Ok(State::Closed)));
    let repl = a.connect(1, local, remote).unwrap(); assert_ne!(old, repl);
    a.release(old).unwrap(); pump(&mut a, &mut b, 1); let accepted = b.accept(l).unwrap();
    assert_eq!(a.state(repl), Ok(State::Established)); b.release(peer).unwrap();
    a.write(repl, b"new incarnation").unwrap(); pump(&mut a, &mut b, 1); read_eq(&mut b, accepted, b"new incarnation");
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6
//= type=test
//# A TCP
//# implementation will reliably deliver all buffers SENT before the
//# connection was CLOSED so a user who expects no data in return need
//# only wait to hear the connection was CLOSED successfully to know that
//# all their data was received at the destination TCP endpoint.
#[test]
fn seeded_duplex_network_faults_preserve_every_byte_and_eventually_close() {
    for trial in 1..=3usize {
        let (mut a, mut b, _, client, server) = est();
        a.set_user_timeout(client, 1_000_000_000).unwrap(); b.set_user_timeout(server, 1_000_000_000).unwrap();
        let (a_data, b_data): (Vec<u8>, Vec<u8>) = ((0..2048).map(|i| ((i * 7 + trial) % 251) as u8).collect(), (0..1536).map(|i| ((i * 13 + trial) % 253) as u8).collect());
        let (mut a_s, mut b_s, mut a_r, mut b_r, mut a_cl, mut b_cl, mut a_eof, mut b_eof) = (0, 0, Vec::new(), Vec::new(), false, false, false, false);
        let (mut rng, mut net) = (Rng::new(trial as u64), Vec::<(u64, bool, IpMetadata, Vec<u8>)>::new());
        for step in 1..=100_000u64 {
            let now = step * 10_000; a.on_timeout(now, 32).unwrap(); b.on_timeout(now, 32).unwrap();
            for (ep, id, src, sent, cl) in [(&mut a, client, &a_data, &mut a_s, &mut a_cl), (&mut b, server, &b_data, &mut b_s, &mut b_cl)] {
                if *sent < src.len() {
                    match ep.write(id, &src[*sent..src.len().min(*sent + 1 + rng.usize(197))]) {
                        Ok(n) => *sent += n, Err(EndpointError::Connection(Error::WouldBlock)) => {} other => panic!("write {trial}: {other:?}"),
                    }
                }
                if *sent == src.len() && !*cl { ep.shutdown(id).unwrap(); *cl = true; }
            }
            for (ep, to_b) in [(&mut a, true), (&mut b, false)] {
                for (ip, mut bytes) in packets(ep, now) {
                    let c = rng.next_u64(); if c.is_multiple_of(8) || net.len() >= 128 { continue; }
                    if c.is_multiple_of(17) { *bytes.last_mut().unwrap() ^= 0x80; }
                    let at = now + (rng.next_u64() % 7) * 10_000;
                    if c.is_multiple_of(9) { net.push((at + 20_000, to_b, ip, bytes.clone())); }
                    net.push((at, to_b, ip, bytes));
                }
            }
            let mut i = 0;
            while i < net.len() {
                if net[i].0 <= now { let (_, to_b, ip, bytes) = net.swap_remove(i); (if to_b { &mut b } else { &mut a }).input(now, ip, &bytes).unwrap(); } else { i += 1; }
            }
            for (ep, id, rx, eof) in [(&mut a, client, &mut a_r, &mut a_eof), (&mut b, server, &mut b_r, &mut b_eof)] {
                if rng.next_u64().is_multiple_of(4) { continue; }
                let mut out = [0; 113];
                loop { match ep.read(id, &mut out) { Ok(0) => { *eof = true; break; } Ok(n) => rx.extend_from_slice(&out[..n]), Err(EndpointError::Connection(Error::WouldBlock)) => break, other => panic!("read {trial}: {other:?}") } }
            }
            assert!(b_r == a_data[..b_r.len()] && a_r == b_data[..a_r.len()]);
            if a_eof && b_eof && a.acknowledged(client) == Ok(a_data.len() as u64) && b.acknowledged(server) == Ok(b_data.len() as u64) { break; }
        }
        assert!(a_eof && b_eof && a_r == b_data && b_r == a_data, "trial {trial} failed");
    }
}

fn passive_quote(a: &mut Endpoint, b: &mut Endpoint) -> (Tuple, u32) {
    deliver(b, 0, packets(a, 0)); let reply = packets(b, 0); let sa = hdr(&reply[0]);
    assert_eq!((reply.len(), sa.flags), (1, wire::SYN | wire::ACK | wire::ECE)); (srv_tuple(), sa.sequence)
}
fn opened_isn(endpoint: &mut Endpoint, now: u64, tuple: Tuple) -> u32 {
    let id = endpoint.connect(now, tuple.local, tuple.remote).unwrap(); let syn = packets(endpoint, now);
    assert_eq!(syn.len(), 1); let seq = hdr(&syn[0]).sequence; abort_rel(endpoint, id, now); seq
}
fn input_header(endpoint: &mut Endpoint, ip: IpMetadata, header: wire::Header) -> InputDisposition {
    endpoint.input(0, ip, &enc(ip, header, &[], &[])).unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
//= type=test
//# 1.  If the connection does not exist (CLOSED), then a reset is sent
//#     in response to any incoming segment except another reset.  A SYN
//#     segment that does not match an existing connection is rejected by
//#     this means.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
//= type=test
//# (b)  When the number of transmissions of the same segment reaches or
//#      exceeds threshold R1, pass negative advice (see Section 3.3.1.4
//#      of [19]) to the IP layer, to trigger dead-gateway diagnosis.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# A local connection name will be returned to the user by the TCP
//# implementation.  The local connection name can then be used as a
//# shorthand term for the connection defined by the <local socket,
//# remote socket> pair.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# For an active OPEN call, a specified "local IP address" parameter
//# will be used for opening the connection.  If the parameter is
//# unspecified, the host will choose an appropriate local IP address
//# (see RFC 1122, Section 3.3.4.2).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.6
//= type=test
//# This command causes all pending SENDs and RECEIVES to be aborted, the
//# TCB to be removed, and a special RST message to be sent to the remote
//# TCP peer of the connection.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# *  ICMP error message arrived (see Section 3.9.2.2 for description of
//#    handling each ICMP message type since some message types need to
//#    be suppressed from generating reports to the application)

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# *  Excessive retransmissions (see Section 3.8.3)

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# *  Urgent pointer advance (see Section 3.8.5)
#[test]
fn route_advice_controls_errors_resets_and_async_reports() {
    let (local, remote) = addresses();
    let (mut a, mut b, l, _) = endpoints(); deliver(&mut b, 0, packets(&mut a, 0)); packets(&mut b, 0);
    for _ in 0..3 { let t = b.next_deadline().unwrap(); step_to(&mut b, t); }
    assert_eq!((b.next_event(), b.next_event(), b.accept(l)), (Some(Event::RouteAdvice(srv_tuple())), None, Err(Error::WouldBlock.into())));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# If an application on a multihomed host does not specify the local IP
    //# address when actively opening a TCP connection, then the TCP
    //# implementation MUST ask the IP layer to select a local IP address
    //# before sending the (first) SYN (MUST-44).
    let (mut a, mut b) = (ep(config(), 1), ep(config(), 2)); let l = b.listen(remote, 4).unwrap();
    let client = a.connect_with_source(0, None, remote, |dst| { assert_eq!(dst, remote); Ok(local) }).unwrap();
    pump(&mut a, &mut b, 0); b.accept(l).unwrap(); assert_eq!(a.tuple(client), Ok(Tuple { local, remote }));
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
    a.set_keepalive(client, None).unwrap(); assert_eq!(a.next_deadline(), None);

    let (mut v6e, ip6) = (ep(config(), 1), "2001:db8::1".parse().unwrap());
    for (flow, scope) in [(1, 0), (0, 3)] {
        let addr = core::net::SocketAddr::V6(core::net::SocketAddrV6::new(ip6, 8080, flow, scope));
        assert_eq!((v6e.listen(addr, 1), v6e.connect(0, addr, sa("[2001:db8::2]:80"))), (Err(EndpointError::InvalidAddress), Err(EndpointError::InvalidAddress)));
    }
    let (mut a, _, _, client, _) = est(); a.poll_transmit(1_000_000_000, &mut [0; 128], 1).unwrap();
    a.set_user_timeout(client, 1_000_000).unwrap(); a.set_hop_limit(client, 37).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //= type=test
    //# It is not required, but the
    //# application SHOULD be able to change the Differentiated Services
    //# field during the connection lifetime (SHLD-21).
    a.set_dscp(client, 46).unwrap(); a.write(client, b"abc").unwrap(); a.on_timeout(1_000_000_000, 8).unwrap();
    assert_eq!(a.state(client), Ok(State::Established)); let pkt = poll_one(&mut a, 1_000_000_000).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //= type=test
    //# Time to Live (TTL):  The TTL value used to send TCP segments MUST be
    //# configurable (MUST-49).
    assert_eq!(pkt.0.hop_limit, 37);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //= type=test
    //# The application layer MUST be able to specify the Differentiated
    //# Services field for segments that are sent on a connection (MUST-48).
    assert_eq!((pkt.0.dscp, tx_seg(&pkt).payload), (46, &b"abc"[..]));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //= type=test
    //# TCP implementations MUST act on an ICMP error message passed up from
    //# the IP layer, directing it to the connection that created the error
    //# (MUST-54).
    let (mut a, _, _, client, _) = est(); drain_ev(&mut a); a.write(client, b"pending").unwrap();
    let (seq, tuple) = (hdr(&packets(&mut a, 0)[0]).sequence, cli_tuple());
    assert!(!a.network_error(0, tuple, seq.wrapping_sub(1), NetworkError::HardUnreachable).unwrap());
    assert!(a.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap() && a.state(client) == Ok(State::Established));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //= type=test
    //# SHOULD make the information available to the application (SHLD-25).
    assert!(matches!(a.next_event(), Some(Event::Connection(_, e)) if e.network_error == Some(NetworkError::SoftUnreachable)));
    a.lower_mss(client, 16).unwrap(); assert!(a.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap());
    assert_eq!((a.close_reason(client), a.state(client)), (Ok(Some(CloseReason::NetworkError)), Ok(State::Closed)));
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
    let (mut b, ip, header) = (ep(config(), 4), ip_meta(local, remote), raw_hdr(local.port(), remote.port(), u32::MAX, 0, wire::SYN));
    input_header(&mut b, ip, header); let r = hdr(&packets(&mut b, 0)[0]); assert_eq!(r.flags, wire::RST | wire::ACK);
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
    let r = hdr(&packets(&mut b, 0)[0]); assert_eq!((r.sequence, r.flags), (12345, wire::RST));
    input_header(&mut b, ip, wire::Header { flags: wire::RST, ..header });
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //= type=test
    //# An incoming
    //# segment containing a RST is discarded.  An incoming segment not
    //# containing a RST causes a RST to be sent in response.
    assert!(packets(&mut b, 0).is_empty());
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //= type=test
    //= reason=Terminal notification cancels stream operations immediately; explicit release invalidates the handle, and storage is kept only until the reset is generated.
    //# All queued SENDs and RECEIVEs should be given "connection reset"
    //# notification; all segments queued for transmission (except for the
    //# RST formed above) or retransmission should be flushed. Delete the
    //# TCB, enter CLOSED state, and return.
    let (mut a, mut b, _, client, server) = est();
    a.write(client, b"unsent data must not precede the reset").unwrap(); a.abort(client).unwrap();
    assert_eq!((a.state(client), a.close_reason(client), a.write(client, b"late"), a.read(client, &mut [0; 1])), (Ok(State::Closed), Ok(Some(CloseReason::Aborted)), Err(Error::InvalidState.into()), Err(Error::InvalidState.into())));
    assert!(has_ev(&mut a, |e| matches!(e, Event::Connection(id, ev) if *id == client && ev.closed == Some(CloseReason::Aborted))));
    let retained = a.buffer_bytes(); a.release(client).unwrap();
    assert_eq!((a.state(client), a.release(client), a.buffer_bytes(), a.poll_transmit(0, &mut [0; 1], 1)), (Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle), retained, Err(Error::OutputTooSmall.into())));
    assert!(a.buffer_bytes() == retained && a.has_pending_output());
    let reset = packets(&mut a, 0);
    assert_eq!((reset.len(), seg(&reset[0]).header.flags, seg(&reset[0]).payload.is_empty(), a.buffer_bytes(), a.next_deadline()), (1, wire::RST, true, 0, None));
    assert!(packets(&mut a, 0).is_empty()); deliver(&mut b, 0, reset);
    assert_eq!((b.state(server), b.close_reason(server)), (Ok(State::Closed), Ok(Some(CloseReason::Reset))));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //= type=test
    //# However, an application program that does not want to receive such
    //# ERROR_REPORT calls SHOULD be able to effectively disable these calls
    //# (SHLD-20).
    let no_err = cfg_with(|c| c.error_reports = false);
    let (mut a, mut b, l, _) = pair_cfg(no_err.clone()); let (tuple, seq) = passive_quote(&mut a, &mut b);
    for _ in 0..2 * no_err.max_connections { assert!(b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap()); }
    assert!(b.next_event().is_none() && b.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap() && b.next_event().is_none() && b.accept(l) == Err(Error::WouldBlock.into()));
    let (mut a, mut b, _, id, peer) = est_cfg(no_err); drain_ev(&mut a);
    a.write(id, b"x").unwrap(); let seq = hdr(&packets(&mut a, 0)[0]).sequence;
    assert!(a.network_error(0, cli_tuple(), seq, NetworkError::SoftUnreachable).unwrap() && a.next_event().is_none());
    b.write_urgent(peer, b"!").unwrap(); deliver(&mut a, 0, packets(&mut b, 0));
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.readable && e.urgent.is_none() && e.network_error.is_none()));
    assert_eq!(a.read(id, &mut [0; 1]), Ok(1)); assert!(a.network_error(0, cli_tuple(), seq, NetworkError::HardUnreachable).unwrap());
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.closed == Some(CloseReason::NetworkError)));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //= type=test
    //# However, an application program that does not want to receive such
    //# ERROR_REPORT calls SHOULD be able to effectively disable these calls
    //# (SHLD-20).
    for enabled in [false, true] {
        let mut a = ep(cfg_with(|c| c.error_reports = enabled), 1); let id = a.connect(0, local, remote).unwrap(); packets(&mut a, 0);
        for attempt in 0..3 {
            let t = a.next_deadline().unwrap(); step_to(&mut a, t); let (mut warn, mut adv) = (false, false);
            while let Some(ev) = a.next_event() {
                match ev { Event::RouteAdvice(t) => { assert_eq!(t, cli_tuple()); adv = true; } Event::Connection(eid, e) => { assert_eq!(eid, id); warn |= e.retransmission_warning; } other => panic!("unexpected: {other:?}") }
            }
            assert_eq!((adv, warn), (attempt == 2, enabled && attempt == 2));
        }
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //= type=test
    //# However, the conditions that are reported asynchronously to the application MUST include:
    let (mut a, mut b, _, id, peer) = est(); drain_ev(&mut a); b.write_urgent(peer, b"!").unwrap(); deliver(&mut a, 0, packets(&mut b, 0));
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.readable && e.urgent == Some(1)));
    assert_eq!(a.read(id, &mut [0; 1]), Ok(1)); a.write(id, b"lost").unwrap(); let seq = hdr(&packets(&mut a, 0)[0]).sequence;
    assert!(a.network_error(0, cli_tuple(), seq, NetworkError::SoftUnreachable).unwrap());
    assert!(matches!(a.next_event(), Some(Event::Connection(eid, e)) if eid == id && e.network_error == Some(NetworkError::SoftUnreachable)));
    for attempt in 0..3 {
        let d = a.next_deadline().unwrap(); step_to(&mut a, d);
        assert_eq!(has_ev(&mut a, |e| matches!(e, Event::Connection(eid, ev) if *eid == id && ev.retransmission_warning)), attempt == 2);
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
    //= type=test
    //# Data or controls that were queued for transmission MAY be included.
    let (mut a, mut b, l, client) = endpoints(); assert_eq!(a.write(client, b"queued before connect completes"), Ok(31));
    deliver(&mut b, 0, packets(&mut a, 0)); deliver(&mut a, 0, packets(&mut b, 0)); let reply = packets(&mut a, 0);
    assert_eq!((reply.len(), seg(&reply[0]).header.flags & (wire::SYN | wire::ACK), seg(&reply[0]).payload), (1, wire::ACK, &b"queued before connect completes"[..]));
    deliver(&mut b, 0, reply); let server = b.accept(l).unwrap(); read_eq(&mut b, server, b"queued before connect completes");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
//= type=test
//# There MUST be a mechanism for reporting soft TCP error conditions to
//# the application (MUST-47).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# SHOULD make the information available to the application (SHLD-25).
fn passive_network_errors_quotes_capacity_and_active_isolation() {
    let (mut a, mut b, l, _) = endpoints(); let (tuple, seq) = passive_quote(&mut a, &mut b);
    assert!(b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap());
    assert_eq!((b.next_event(), b.accept(l)), (Some(Event::PassiveError { listener: l, tuple, error: NetworkError::SoftUnreachable }), Err(Error::WouldBlock.into())));
    assert!(b.buffer_bytes() > 0 && b.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap() && packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0);
    b.close_listener(l).unwrap(); packets(&mut b, 0); assert_ne!(b.listen(tuple.local, 4).unwrap(), l);
    assert_eq!((b.next_event(), b.next_event()), (Some(Event::PassiveError { listener: l, tuple, error: NetworkError::HardUnreachable }), None));

    let (mut a, mut b, l, _) = endpoints(); let (tuple, seq) = passive_quote(&mut a, &mut b);
    let mut unm = tuple; unm.remote.set_port(tuple.remote.port() + 1);
    for (t, s, e) in [(unm, seq, NetworkError::HardUnreachable), (tuple, seq.wrapping_sub(1), NetworkError::HardUnreachable), (tuple, seq.wrapping_add(1), NetworkError::SoftUnreachable), (tuple, seq, NetworkError::SourceQuench)] {
        assert!(!b.network_error(0, t, s, e).unwrap() && b.next_event().is_none());
    }
    for _ in 0..config().max_connections { assert!(b.network_error(0, tuple, seq, NetworkError::TimeExceeded).unwrap()); }
    assert!(!b.network_error(0, tuple, seq, NetworkError::SourceQuench).unwrap() && b.network_error(0, tuple, seq, NetworkError::HardUnreachable) == Err(EndpointError::LimitReached));
    let ev = |error| Some(Event::PassiveError { listener: l, tuple, error });
    assert_eq!(b.next_event(), ev(NetworkError::TimeExceeded));
    assert!(b.network_error(0, tuple, seq, NetworkError::HardUnreachable).unwrap()); packets(&mut b, 0); assert_eq!(b.buffer_bytes(), 0);
    for _ in 1..config().max_connections { assert_eq!(b.next_event(), ev(NetworkError::TimeExceeded)); }
    assert_eq!((b.next_event(), b.next_event()), (ev(NetworkError::HardUnreachable), None));
    assert!(!b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap() && b.next_event().is_none());

    let (mut a, mut b, l, _) = endpoints(); let (tuple, seq) = passive_quote(&mut a, &mut b);
    for _ in 0..config().max_connections { assert!(b.network_error(0, tuple, seq, NetworkError::SoftUnreachable).unwrap()); }
    let mut act = tuple; act.local.set_port(tuple.local.port() + 1);
    let active = b.connect(0, act.local, act.remote).unwrap(); let aseq = hdr(&packets(&mut b, 0)[0]).sequence;
    assert!(b.network_error(0, act, aseq, NetworkError::HardUnreachable).unwrap() && b.state(active) == Ok(State::Closed));
    for _ in 0..config().max_connections { assert_eq!(b.next_event(), Some(Event::PassiveError { listener: l, tuple, error: NetworkError::SoftUnreachable })); }
    assert!(matches!(b.next_event(), Some(Event::Connection(id, e)) if id == active && e.network_error == Some(NetworkError::HardUnreachable)) && b.next_event().is_none());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
//= type=test
//= reason=Checks the clock progression, wraparound, and its addition to an independently assembled HMAC input.
//# A TCP implementation MUST use the above type of "clock" for clock-
//# driven selection of initial sequence numbers (MUST-8), and SHOULD
//# generate its initial sequence numbers with the expression:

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

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
//= type=test
//# This clock is a 32-bit counter that typically increments at
//# least once every roughly 4 microseconds, although it is neither
//# assumed to be realtime nor precise, and need not persist across
//# reboots.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//# if active and the remote
//# socket is specified, issue a SYN segment.  An initial send
//# sequence number (ISS) is selected.
#[test]
fn isn_clock_wrap_prf_and_same_tick_reopen() {
    use hmac::{Hmac, Mac};
    let (tuple, mut endpoint) = (cli_tuple(), ep(config(), 7)); let first = opened_isn(&mut endpoint, 0, tuple);
    let mut prf = Hmac::<sha2::Sha256>::new_from_slice(&[7; 32]).unwrap();
    prf.update(b"ntcp initial sequence"); prf.update(&[4, 192, 0, 2, 1, 0x9c, 0x40, 4, 192, 0, 2, 2, 0x1f, 0x90]);
    assert_eq!(first, u32::from_be_bytes(prf.finalize().into_bytes()[..4].try_into().unwrap()).wrapping_add(1));
    let second = opened_isn(&mut endpoint, 4, tuple);
    assert_eq!((second, opened_isn(&mut endpoint, 44, tuple)), (first.wrapping_add(1), second.wrapping_add(10)));
    let start = u64::from(u32::MAX - 1) * 4; let mut wrap = Endpoint::new(config(), [7; 32], start, test_policy).unwrap();
    let before = opened_isn(&mut wrap, start, tuple); assert_eq!(opened_isn(&mut wrap, start + 12, tuple), before.wrapping_add(3));
    let sample = |secret, t| opened_isn(&mut Endpoint::new(config(), secret, 0, test_policy).unwrap(), 0, t);
    let initial = sample([7; 32], tuple); assert!(initial == sample([7; 32], tuple) && initial != sample([8; 32], tuple));
    for changed in [Tuple { local: sa("192.0.2.3:40000"), ..tuple }, Tuple { local: sa("192.0.2.1:40001"), ..tuple }, Tuple { remote: sa("192.0.2.3:8080"), ..tuple }, Tuple { remote: sa("192.0.2.2:8081"), ..tuple }] {
        assert_ne!(initial, sample([7; 32], changed));
    }
    let (mut a, _, _, c) = endpoints(); let s1 = hdr(&packets(&mut a, 0)[0]).sequence;
    abort_rel(&mut a, c, 0); a.connect(0, tuple.local, tuple.remote).unwrap(); assert_ne!(s1, hdr(&packets(&mut a, 0)[0]).sequence);
}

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

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//# Note that some parts of the remote socket may be
//# unspecified in a passive OPEN and are to be filled in by the
//# parameters of the incoming SYN segment.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
//= type=test
//# Any outstanding RECEIVEs should be returned with "error:
//# connection reset" responses.  Delete TCB, enter CLOSED state, and
//# return.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//# If the listen was not fully specified (i.e.,
//# the remote socket was not fully specified), then the
//# unspecified fields should be filled in now.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
//= type=test
//# As a general rule, reset (RST) is sent whenever a segment arrives
//# that apparently is not intended for the current connection.  A reset
//# must not be sent if it is not clear that this is the case.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
//= type=test
//# The receiver of a RST first validates it, then changes state.  If the
//# receiver was in the LISTEN state, it ignores it.
#[test]
fn listen_state_passive_bind_port_sharing_ack_aggregation_and_broadcast() {
    let ((local, remote), mut b) = (addresses(), ep(config(), 2));
    let (ip, header, l) = (ip_meta(local, remote), raw_hdr(local.port(), remote.port(), 100, 12345, 0), b.listen(remote, 4).unwrap());
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= type=test
    //# An incoming RST should be ignored.  Return.
    for flags in [wire::RST, wire::RST | wire::ACK, wire::RST | wire::SYN] {
        assert!(input_header(&mut b, ip, wire::Header { flags, ..header }) == InputDisposition::Dropped && packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0);
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= type=test
    //# Any acknowledgment is bad if it arrives on a connection still
    //# in the LISTEN state.  An acceptable reset segment should be
    //# formed for any arriving ACK-bearing segment.
    for flags in [wire::ACK, wire::ACK | wire::SYN, wire::ACK | wire::FIN] {
        assert_eq!(input_header(&mut b, ip, wire::Header { flags, ..header }), InputDisposition::Processed);
        let replies = packets(&mut b, 0); let r = hdr(&replies[0]);
        assert_eq!((replies.len(), r.flags, r.sequence, b.buffer_bytes()), (1, wire::RST, 12345, 0));
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= type=test
    //# Drop the segment and return.
    for flags in [0, wire::FIN, wire::PSH | wire::URG] {
        assert!(input_header(&mut b, ip, wire::Header { flags, ..header }) == InputDisposition::Dropped && packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0);
    }
    assert_eq!((b.accept(l), input_header(&mut b, ip, wire::Header { flags: wire::SYN, ..header })), (Err(Error::WouldBlock.into()), InputDisposition::Processed));
    assert_eq!(hdr(&packets(&mut b, 0)[0]).flags, wire::SYN | wire::ACK);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# A passive OPEN call with a specified "local IP address" parameter
    //# will await an incoming connection request to that address.  If the
    //# parameter is unspecified, a passive OPEN will await an incoming
    //# connection request to any local IP address and then bind the local IP
    //# address of the connection to the particular address that is used.
    for bind in [remote, sa("0.0.0.0:8080")] { for dst in [remote, sa("192.0.2.3:8080")] {
        let (mut a, mut b) = (ep(config(), 1), ep(config(), 2));
        let (l, c) = (b.listen(bind, 4).unwrap(), a.connect(0, local, dst).unwrap()); pump(&mut a, &mut b, 0);
        if bind.ip().is_unspecified() || bind == dst {
            let s = b.accept(l).unwrap(); assert_eq!((b.state(s), b.tuple(s).unwrap().local, a.state(c)), (Ok(State::Established), dst, Ok(State::Established)));
        } else {
            assert_eq!((b.accept(l), b.buffer_bytes(), a.close_reason(c)), (Err(Error::WouldBlock.into()), 0, Ok(Some(CloseReason::Reset))));
        }
    } }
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
    let (mut a, mut b, l, client) = endpoints(); let syns = packets(&mut a, 0); let syn = hdr(&syns[0]);
    deliver(&mut b, 0, syns.clone()); let replies = packets(&mut b, 0); let sa_h = hdr(&replies[0]);
    input_header(&mut b, syns[0].0, wire::Header { sequence: syn.sequence.wrapping_add(1), flags: wire::RST, ..syn });
    assert!(packets(&mut b, 0).is_empty() && b.buffer_bytes() == 0 && b.accept(l) == Err(Error::WouldBlock.into()));
    deliver(&mut b, 0, syns); assert_eq!(packets(&mut b, 0).len(), 1);
    input_header(&mut a, replies[0].0, wire::Header { flags: wire::SYN, acknowledgment: 0, ..sa_h });
    assert_eq!(a.state(client), Ok(State::SynReceived)); packets(&mut a, 0);
    input_header(&mut a, replies[0].0, wire::Header { sequence: sa_h.sequence.wrapping_add(1), flags: wire::RST, ..sa_h });
    assert_eq!((a.state(client), a.close_reason(client), a.connection_exists(client), a.buffer_bytes()), (Ok(State::Closed), Ok(Some(CloseReason::Reset)), true, 0));
    a.release(client).unwrap(); assert!(packets(&mut a, 0).is_empty() && !a.connection_exists(client));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //= type=test
    //= reason=Duplicate tuple admission fails without replacing the existing record; independent listener remains legal.
    //# Return "error: connection already exists".
    let (mut a, mut b, l, client) = endpoints();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# Every passive OPEN call either creates a new connection record in
    //# LISTEN state, or it returns an error; it MUST NOT affect any
    //# previously created connection record (MUST-41).
    assert_eq!((b.listen(remote, 1), b.accept(l)), (Err(EndpointError::AddressInUse), Err(Error::WouldBlock.into())));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# A TCP implementation that supports multiple concurrent connections
    //# MUST provide an OPEN call that will functionally allow an application
    //# to LISTEN on a port while a connection block with the same local port
    //# is in SYN-SENT or SYN-RECEIVED state (MUST-42).
    let active_l = a.listen(local, 1).unwrap(); assert_eq!(a.state(client), Ok(State::SynSent));
    deliver(&mut b, 0, packets(&mut a, 0)); let replies = packets(&mut b, 0); let h = hdr(&replies[0]);
    input_header(&mut a, replies[0].0, wire::Header { flags: wire::SYN, acknowledgment: 0, ..h });
    assert_eq!(a.state(client), Ok(State::SynReceived)); a.close_listener(active_l).unwrap(); packets(&mut a, 0);
    assert!(a.listen(local, 1).is_ok() && a.state(client) == Ok(State::SynReceived));
    deliver(&mut a, 0, replies); pump(&mut a, &mut b, 0); let server = b.accept(l).unwrap();
    assert_eq!((a.state(client), b.state(server)), (Ok(State::Established), Ok(State::Established)));

    let (mut a, mut b) = (ep(config(), 1), ep(config(), 2)); let l = b.listen(sa("0.0.0.0:8080"), 4).unwrap();
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# The optional "local IP address" parameter MUST be supported to allow
    //# the specification of the local IP address (MUST-43).
    let client = a.connect_with_source(0, Some(local), remote, |_| panic!("explicit source")).unwrap();
    let syns = packets(&mut a, 0); assert_eq!(syns[0].0.source, local.ip());
    deliver(&mut b, 0, syns); let replies = packets(&mut b, 0); assert_eq!(replies[0].0.source, remote.ip());
    deliver(&mut a, 0, replies); pump(&mut a, &mut b, 0); let server = b.accept(l).unwrap(); assert_eq!(b.tuple(server).unwrap().local, remote);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= type=test
    //# At all other times, a previous segment has either been sent or
    //# received on this connection, and TCP implementations MUST use the
    //# same local address that was used in those previous segments (MUST-
    //# 45).
    for (ep, id, exp) in [(&mut a, client, local.ip()), (&mut b, server, remote.ip())] {
        ep.write(id, b"bound").unwrap(); let fl = packets(ep, 0); assert!(!fl.is_empty() && fl.iter().all(|(ip, _)| ip.source == exp));
    }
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
    let (mut a, mut b, _, client, server) = est(); a.write(client, &[7; 192]).unwrap(); let fl = packets(&mut a, 0); assert_eq!(fl.len(), 3);
    let next = seg(&fl[2]).header.sequence.wrapping_add(seg(&fl[2]).payload.len() as u32);
    deliver(&mut b, 0, fl); let replies = packets(&mut b, 0); let ack = hdr(&replies[0]);
    assert_eq!((replies.len(), ack.flags, ack.acknowledgment, b.read(server, &mut [0; 192])), (1, wire::ACK, next, Ok(192)));

    let (mut a, mut b, l, _) = endpoints(); passive_quote(&mut a, &mut b); b.close_listener(l).unwrap();
    assert_eq!((b.poll_transmit(0, &mut [0; 1], 1), b.buffer_bytes()), (Err(Error::OutputTooSmall.into()), 0));
    let replies = packets(&mut b, 0); assert!(replies.len() == 1 && hdr(&replies[0]).flags & wire::RST != 0);
    assert_eq!((b.buffer_bytes(), b.next_deadline(), b.accept(l)), (0, None, Err(EndpointError::InvalidHandle)));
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
    let (bcast, host, mut e) = (sa("192.0.2.255:8080"), sa("192.0.2.254:8080"), Endpoint::new(config(), [1; 32], 0, test_subnet_policy(24)).unwrap());
    assert_eq!((e.connect(0, local, bcast), e.connect(0, bcast, remote), e.listen(bcast, 1)), (Err(EndpointError::InvalidAddress), Err(EndpointError::InvalidAddress), Err(Error::InvalidArgument.into())));
    assert!(e.buffer_bytes() == 0 && packets(&mut e, 0).is_empty()); e.listen(sa("0.0.0.0:8080"), 4).unwrap();
    let syn = raw_hdr(local.port(), remote.port(), 123, 0, wire::SYN);
    for ip in [ip_meta(local, bcast), ip_meta(bcast, remote)] {
        assert!(input_header(&mut e, ip, syn) == InputDisposition::Dropped && e.buffer_bytes() == 0 && packets(&mut e, 0).is_empty());
    }
    assert_eq!(input_header(&mut e, ip_meta(host, remote), syn), InputDisposition::Processed);
    assert!(e.buffer_bytes() > 0 && packets(&mut e, 0).len() == 1 && e.connect(0, local, host).is_ok() && e.listen(host, 1).is_ok());

    let (l254, r255) = (sa("192.0.2.254:40000"), sa("192.0.2.255:8080"));
    for prefix in [24, 31, 32] {
        let mut e = Endpoint::new(config(), [1; 32], 0, test_subnet_policy(prefix)).unwrap();
        if prefix == 24 { assert!(e.connect(0, l254, r255) == Err(EndpointError::InvalidAddress) && e.listen(r255, 1).is_err() && e.buffer_bytes() == 0 && packets(&mut e, 0).is_empty()); continue; }
        assert!(e.connect(0, l254, r255).is_ok() && e.listen(r255, 1).is_ok() && input_header(&mut e, ip_meta(l254, r255), raw_hdr(41000, 8080, 1, 0, wire::SYN)) == InputDisposition::Processed);
        assert!(packets(&mut e, 0).iter().any(|(ip, _)| ip.source == r255.ip()));
    }
    let (mut e, v6l, v6r) = (Endpoint::new(config(), [1; 32], 0, test_subnet_policy(0)).unwrap(), sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:8080"));
    assert!(e.connect(0, l254, r255).is_ok() && e.connect(0, v6l, v6r).is_ok() && e.listen(v6r, 1).is_ok());
    assert_eq!((e.connect(0, l254, sa("255.255.255.255:8080")), e.connect(0, v6l, sa("[ff02::1]:8080"))), (Err(EndpointError::InvalidAddress), Err(EndpointError::InvalidAddress)));
}

fn ecn_packet(endpoint: &mut Endpoint, now: u64) -> (Transmit, Vec<u8>) { poll_one(endpoint, now).unwrap() }
fn ecn_deliver(endpoint: &mut Endpoint, now: u64, pkt: &(Transmit, Vec<u8>), ce: bool) {
    endpoint.input_with_traffic_class(now, pkt.0.ip, (pkt.0.dscp << 2) | if ce { 3 } else { pkt.0.ecn }, &pkt.1).unwrap();
}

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
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# We believe that this aspect is still
//# the subject of research, so this document specifies that at this
//# time, "pure" ACK packets MUST NOT indicate ECN-Capability.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# Protocols and senders that only require a single ECT codepoint SHOULD
//# use ECT(0).
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# * If a host has received an ECN-setup SYN packet, then it MAY send
//# an ECN-setup SYN-ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# Otherwise, it MUST NOT send an
//# ECN-setup SYN-ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Shared fresh-data-only CWR predicate and transactional commit preserve signaling through failed outputs, pure ACK, persist, keepalive, FIN-only and retransmissions; tests assert first-fresh CWR and clearing after ECN, RTO, Reno/NewReno, SACK, RACK/PRR, TLP repaired loss and idle reduction.
//# * If a host ever sets the ECT codepoint on a data packet, then
//# that host MUST correctly set/clear the CWR TCP bit on all
//# subsequent packets in the connection.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# * A host MUST NOT set ECT on SYN or SYN-ACK packets.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# When only one ECT codepoint
//# is needed by a sender for all packets sent on a TCP connection,
//# ECT(0) SHOULD be used.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First committed fresh-data CWR; lost CWR data retransmits without CWR; next fresh data after subsequent reduction carries CWR. Failed encoding cannot consume pending signaling.
//# Thus, the
//# CWR bit in the TCP header SHOULD NOT be set on retransmitted packets.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First committed fresh-data CWR; lost CWR data retransmits without CWR; next fresh data after subsequent reduction carries CWR. Failed encoding cannot consume pending signaling.
//# When the TCP data sender is ready to set the CWR bit after reducing
//# the congestion window, it SHOULD set the CWR bit only on the first
//# new data packet that it transmits.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.4
//= type=test
//= reason=TCP output policy evidence: fresh ECT(0), setup and pure ACK Not-ECT are asserted at endpoint metadata boundary; external adapters must preserve that metadata. No router/AQM behavior is claimed.
//# For the current generation of TCP congestion control algorithms, pure
//# acknowledgement packets (e.g., packets that do not contain any
//# accompanying data) MUST be sent with the not-ECT codepoint.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# This document specifies ECN-capable TCP implementations MUST NOT set
//# either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
//# retransmitted data packets, and that the TCP data receiver SHOULD
//# ignore the ECN field on arriving data packets that are outside of the
//# receiver's current window.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.5
//= type=test
//= reason=Sender retransmission Not-ECT asserted at endpoint; receiver invalid/out-of-window CE rejection asserted at sequence/ACK boundaries. TCP roles only, no network marking behavior.
//# To prevent such a denial-of-service attack, we
//# specify that a legitimate TCP data sender MUST NOT set an ECT
//# codepoint on retransmitted data packets, and that the TCP data
//# receiver SHOULD ignore the CE codepoint on out-of-window packets.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
//= type=test
//= reason=TCP flag layout: existing endpoint parses emitted SYN/SYN-ACK ECE/CWR; wire constants and encoder use the assigned low-byte positions. Erratum 2307 corrects only the RFC793 figure reference.
//# Bit 9 in the Reserved field of the TCP header is designated as the ECN-Echo flag.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1
//= type=test
//= reason=TCP flag layout: existing endpoint asserts emitted CWR in setup SYN and fresh data, absent from SYN-ACK/retransmissions.
//# The CWR flag is assigned to Bit 8 in the Reserved field of the TCP header.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=First-fresh CWR tests cover RTO, Reno/NewReno fast retransmit, SACK and RACK/PRR reductions; TLP repaired-loss trace asserts CWR only after actual reduction. ECN and idle tests plus shared successful fresh-data commit cover other causes and failed encoding.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Receive CE latch survives to the next ACK; two-packet aggregate tests mark either first or second segment, assert cumulative coverage of both and ECE, and contrast ECN-off. Immediate ACK scheduling on CE is retained.
//# When TCP receives a CE data packet at the destination end-system, the TCP data receiver sets the ECN-Echo flag in the TCP header of the subsequent ACK packet. If there is any ACK withholding implemented, as in current "delayed-ACK" TCP implementations where the TCP receiver can send an ACK for two arriving data packets, then the ECN-Echo flag in the ACK packet will be set to '1' if the CE codepoint is set in any of the data packets being acknowledged. That is, if any of the received data packets are CE packets, then the returning ACK has the ECN-Echo flag set.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.3
//= type=test
//= reason=Dropped feedback/repeated echo, unmarked CWR clearing, subsequent CE and CE-marked CWR assertions establish latch behavior. Erratum 3639 clarifies CWR-before-CE; reordered older CWR is guarded by CE epoch sequence.
//# After a TCP receiver sends an ACK packet with the ECN-Echo bit set, that TCP receiver continues to set the ECN-Echo flag in all the ACK packets it sends (whether they acknowledge CE data packets or non-CE data packets) until it receives a CWR packet (a packet with the CWR flag set). After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have the ECN-Echo flag set.
//= https://www.rfc-editor.org/rfc/rfc3168#section-21
//= type=test
//= reason=Output defaults to Not-ECT unless eligible fresh data with bilateral ECN; setup, control ACK, retransmission and opted-out data metadata are asserted.
//# the not-ECT codepoint should be the default.
//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Endpoint corrupts the checksum of actual ECT data and submits it with CE; receiver drops without feedback or bytes. Sender timeout reduces cwnd and retransmits that same sequence/payload Not-ECT without CWR.
//# Similarly, if a CE packet is dropped later in the network due to corruption (bit errors), the end nodes should still invoke congestion control, just as TCP would today in response to a dropped data packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Bilateral setup gates fresh data ECT(0), with endpoint metadata assertions in both directions; no router marking claim.
//# For a TCP connection using ECN, new data packets are transmitted with an ECT codepoint set in the IP header.

//= https://www.rfc-editor.org/rfc/rfc3168#section-5
//= type=test
//# The not-ECT codepoint '00' indicates a packet that is not using ECN. The CE codepoint '11' is set by a router to indicate congestion to the end nodes.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//# Subsequent to the completion of this negotiation, the TCP sender sets an ECT codepoint in the IP header of data packets to indicate to the network that the transport is capable and willing to participate in ECN for this packet.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//# Before a TCP connection can use ECN, Host A sends an ECN-setup SYN packet, and Host B sends an ECN-setup SYN-ACK packet.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//# When Host B sends an ECN-setup SYN-ACK packet, it sets the ECE flag but not the CWR flag.
#[test]
fn classic_ecn_duplex_feedback_loss_cwr_and_capacity() {
    let (mut a, mut b, l, client) = endpoints();
    let syn = ecn_packet(&mut a, 0); assert_eq!((syn.0.ecn, tx_seg(&syn).header.flags), (0, wire::SYN | wire::ECE | wire::CWR));
    ecn_deliver(&mut b, 0, &syn, false); let sa = ecn_packet(&mut b, 0); assert_eq!((sa.0.ecn, tx_seg(&sa).header.flags), (0, wire::SYN | wire::ACK | wire::ECE));
    ecn_deliver(&mut a, 0, &sa, false); let ack = ecn_packet(&mut a, 0); assert_eq!(ack.0.ecn, 0);
    ecn_deliver(&mut b, 0, &ack, false); let server = b.accept(l).unwrap();
    a.write(client, &[1; 64]).unwrap(); let data = ecn_packet(&mut a, 1); assert_eq!(data.0.ecn, 2);
    assert!(b.input_with_traffic_class(1, data.0.ip, 3, &flip_csum(data.1.clone())) == Ok(InputDisposition::Dropped) && poll_one(&mut b, 1).is_none());
    ecn_deliver(&mut b, 1, &data, true); let lost_ece = ecn_packet(&mut b, 1); assert!(lost_ece.0.ecn == 0 && tx_seg(&lost_ece).header.flags & wire::ECE != 0);
    ecn_deliver(&mut b, 2, &data, false); let ece = ecn_packet(&mut b, 2); assert_ne!(tx_seg(&ece).header.flags & wire::ECE, 0);
    ecn_deliver(&mut a, 2, &ece, false); assert!(poll_one(&mut a, 2).is_none());
    a.write(client, &[2; 64]).unwrap(); assert_eq!(a.poll_transmit(2, &mut [0; 19], 64), Err(Error::OutputTooSmall.into()));
    let cwr = ecn_packet(&mut a, 2); assert!(cwr.0.ecn == 2 && tx_seg(&cwr).header.flags & wire::CWR != 0);
    let dl = a.next_deadline().unwrap(); a.on_timeout(dl, 64).unwrap();
    let ret = ecn_packet(&mut a, dl); assert_eq!((ret.0.ecn, tx_seg(&ret).header.flags & wire::CWR), (0, 0));
    ecn_deliver(&mut b, dl, &ret, false); b.on_timeout(dl + 200_000, 64).unwrap();
    let ack = ecn_packet(&mut b, dl + 200_000); assert_ne!(tx_seg(&ack).header.flags & wire::ECE, 0); ecn_deliver(&mut a, dl + 200_000, &ack, false);
    a.write(client, &[3; 64]).unwrap(); assert!(poll_one(&mut a, dl + 200_000).is_none());
    let now = dl + 10_200_000; a.on_timeout(now, 64).unwrap();
    let cwr = ecn_packet(&mut a, now); assert_ne!(tx_seg(&cwr).header.flags & wire::CWR, 0);
    ecn_deliver(&mut b, now, &cwr, false); b.on_timeout(now + 200_000, 64).unwrap();
    let ack = ecn_packet(&mut b, now + 200_000); assert_eq!(tx_seg(&ack).header.flags & wire::ECE, 0); ecn_deliver(&mut a, now + 200_000, &ack, false);
    b.write(server, &[4; 64]).unwrap(); let now = 20_000_000; let data = ecn_packet(&mut b, now); assert_eq!(data.0.ecn, 2);
    ecn_deliver(&mut a, now, &data, true); let ack = ecn_packet(&mut a, now); assert_ne!(tx_seg(&ack).header.flags & wire::ECE, 0);
    ecn_deliver(&mut b, now, &ack, false); b.write(server, &[5; 64]).unwrap(); assert_ne!(tx_seg(&ecn_packet(&mut b, now)).header.flags & wire::CWR, 0);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1.1
//= type=test
//= reason=Optional timeout fallback selected; asserts plain setup after timeout and ECT suppression, retaining earlier receive commitment. No RST-triggered retry claim.
//# A host that receives no reply to an ECN-setup SYN within the normal
//# SYN retransmission timeout interval MAY resend the SYN and any
//# subsequent SYN retransmissions with CWR and ECE cleared.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# * If a host has received an ECN-setup SYN packet, then it MAY send
//# an ECN-setup SYN-ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Responder ECN setup only after peer setup: endpoint asserts setup SYN yields ECE-only SYN-ACK; opt-out/plain SYN yields plain SYN-ACK. No ECT on handshake output.
//# Otherwise, it MUST NOT send an
//# ECN-setup SYN-ACK packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host MUST NOT set ECT on data packets unless it has sent at
//# least one ECN-setup SYN or ECN-setup SYN-ACK packet, and has
//# received at least one ECN-setup SYN or ECN-setup SYN-ACK packet,
//# and has sent no non-ECN-setup SYN or non-ECN-setup SYN-ACK
//# packet.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# If a host has received at least one non-ECN-setup SYN
//# or non-ECN-setup SYN-ACK packet, then it SHOULD NOT set ECT on
//# data packets.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# * A host that is not willing to use ECN on a TCP connection SHOULD
//# clear both the ECE and CWR flags in all non-ECN-setup SYN and/or
//# SYN-ACK packets that it sends to indicate this unwillingness.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Setup/opt-out evidence: exact SYN/SYN-ACK flag interpretation, plain setup forbids ECT, all SYN-ACK ECE/CWR forms are asserted. Earlier receive commitment is separately retained.
//# Receivers MUST correctly handle all forms of the non-ECN-setup
//# SYN and SYN-ACK packets.
//= https://www.rfc-editor.org/rfc/rfc3168#section-21
//= type=test
//= reason=Output defaults to Not-ECT unless eligible fresh data with bilateral ECN; setup, control ACK, retransmission and opted-out data metadata are asserted.
//# the not-ECT codepoint should be the default.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//= reason=Unobservable middlebox-overwrite boundary: ECN-off CE/ECT receive tests prove no implicit enablement or echo, negotiated exact-sequence probes honor section 6.1.6, and the sender always marks Not-ECT on packets opting out of ECN. On an ECN-enabled connection, however, a receiver cannot distinguish a middlebox-overwritten CE codepoint from a legitimate CE mark to ignore an originally Not-ECT packet (IETF rejected errata 3636/3680 without amending the text).
//# If the TCP connection does not wish to use ECN notification for a particular packet, the sending TCP sets the ECN codepoint to not-ECT, and the TCP receiver ignores the CE codepoint in the received packet.
fn classic_ecn_opt_out_and_syn_timeout_fallback() {
    for (enabled, lost_syn) in [(false, false), (true, true)] {
        let ((local, remote), mut a, mut b) = (addresses(), ep(config(), 1), ep(cfg_with(|c| c.connection.ecn = enabled), 2));
        let (l, id) = (b.listen(remote, 4).unwrap(), a.connect(0, local, remote).unwrap());
        let (first, now) = (ecn_packet(&mut a, 0), if lost_syn { 1_000_000 } else { 0 });
        let syn = if lost_syn { a.on_timeout(now, 64).unwrap(); assert!(a.poll_transmit(now, &mut [0; 19], 64).is_err()); let s = ecn_packet(&mut a, now); assert_eq!(tx_seg(&s).header.flags, wire::SYN); s } else { first };
        ecn_deliver(&mut b, now, &syn, false); let sa = ecn_packet(&mut b, now); assert_eq!(tx_seg(&sa).header.flags, wire::SYN | wire::ACK);
        ecn_deliver(&mut a, now, &sa, false); pump(&mut a, &mut b, now); let server = b.accept(l).unwrap();
        for (ep, id) in [(&mut a, id), (&mut b, server)] { ep.write(id, &[0; 64]).unwrap(); assert_eq!(ecn_packet(ep, now).0.ecn, 0); }
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//# * If a host ever sets the ECT codepoint on a data packet, then that host MUST correctly set/clear the CWR TCP bit on all subsequent packets in the connection.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
#[test]
fn classic_ecn_idle_fresh_transmit_group_sets_cwr() {
    for timestamps in [false, true] {
        for allow_cwr in [false, true] {
            let cfg = EndpointConfig {
                max_connections: 8,
                max_listeners: 2,
                connection: ConnectionConfig {
                    mss: 1000,
                    send_capacity: 65_536,
                    receive_capacity: 65_536,
                    nagle: false,
                    delayed_ack_us: 0,
                    ecn: true,
                    ecn_initiate: true,
                    accecn: false,
                    timestamps,
                    initial_window: InitialWindow::Rfc5681,
                    congestion_algorithm: CongestionAlgorithm::Reno,
                    ..ConnectionConfig::default()
                },
                ..EndpointConfig::default()
            };
            let (mut a, mut b, _, client, server) = est_cfg(cfg);
            let info0 = a.transport_info(client).unwrap();
            assert!(info0.ecn_negotiated);
            let mss = info0.mss as usize;
            let rw = info0.cwnd;

            // Grow cwnd strictly above restart_window() and drain flight back to 0.
            a.write(client, &vec![0x11; 4 * mss]).unwrap();
            let ab = packets(&mut a, 10_000);
            assert_eq!(ab.len(), 4);
            for (i, pkt) in ab.into_iter().enumerate() {
                let t = 20_000 + (i as u64) * 1_000;
                deliver(&mut b, t, vec![pkt]);
                let acks = packets(&mut b, t);
                deliver(&mut a, t + 500, acks);
            }
            pump(&mut a, &mut b, 30_000);
            assert_eq!(b.read(server, &mut vec![0u8; 4 * mss]), Ok(4 * mss));
            pump(&mut a, &mut b, 30_000);

            let before = a.transport_info(client).unwrap();
            assert_eq!(before.unacked, 0, "flight must be zero before idle restart");
            assert!(before.cwnd > rw, "cwnd ({}) must exceed restart window ({rw})", before.cwnd);

            // Advance past RTO while idle (flight == 0) and queue a multi-segment fresh burst.
            let idle_now = 30_000 + before.rto_us + 100_000;
            a.write(client, &vec![0x22; 3 * mss]).unwrap();
            let mut gbuf = [0u8; 128];
            let limits = TransmitGroupLimits { allow_cwr, ..crate::test_support::gso_limits() };

            if !allow_cwr {
                // Without CWR support in group offload, plan_fresh_group must bail without mutating cwnd.
                assert!(matches!(
                    a.offer_fresh_transmit_group(idle_now, client, limits, &mut gbuf, 34, true, |_| {
                        panic!("allow_cwr=false must bail on Classic ECN idle reduction")
                    }),
                    Ok(FreshGroupPoll::Unavailable)
                ));
                assert_eq!(a.transport_info(client).unwrap().cwnd, before.cwnd);

                // Scalar fallback reduces cwnd via restart_after_idle and sets CWR on the first fresh segment only.
                let first = ecn_packet(&mut a, idle_now);
                assert_eq!((first.0.ecn, tx_seg(&first).header.flags & wire::CWR != 0), (2, true));
                assert_eq!(a.transport_info(client).unwrap().cwnd, rw);
                let second = ecn_packet(&mut a, idle_now + 1);
                assert_eq!((second.0.ecn, tx_seg(&second).header.flags & wire::CWR), (2, 0));
            } else {
                // With allow_cwr=true, plan_fresh_group + submit_immediate_group_in reduces cwnd AND sets CWR.
                let mut cap: Option<(wire::Header, u8, usize, usize)> = None;
                let polled = a
                    .offer_fresh_transmit_group(idle_now, client, limits, &mut gbuf, 34, true, |g| {
                        let v = g.view();
                        cap = Some((v.header, v.packet.ecn, v.segment_count, v.payload_len));
                        Some(crate::test_support::receipt_for(20, g.header_len() + g.segment_payload_len(), true))
                    })
                    .unwrap();
                let (hdr, ecn, segs, plen) = cap.expect("idle fresh group with allow_cwr=true must submit");
                assert!(matches!(
                    polled,
                    FreshGroupPoll::Submitted { segments, payload_bytes, .. }
                        if segments == segs && payload_bytes == plen
                ));
                assert!(segs >= 2 && plen == 3 * mss);
                assert_eq!(ecn, 2, "fresh Classic ECN group after idle must set ECT(0)");
                assert_ne!(hdr.flags & wire::CWR, 0, "idle cwnd reduction on fresh group must set CWR");
                let after = a.transport_info(client).unwrap();
                assert_eq!(after.cwnd, rw, "submit_immediate_group_in must reduce cwnd to restart window");
                assert!(after.cwnd < before.cwnd);

                // Follow-up fresh data must clear CWR.
                a.write(client, &vec![0x33; mss]).unwrap();
                let next = ecn_packet(&mut a, idle_now + 1);
                assert_eq!((next.0.ecn, tx_seg(&next).header.flags & wire::CWR), (2, 0));
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.1
//= type=test
//# Receivers MUST correctly handle all forms of the non-ECN-setup SYN and SYN-ACK packets.
#[test]
fn classic_ecn_syn_cookie_handles_all_non_setup_syn_forms() {
    let (_, remote) = addresses();
    let cfg = cfg_with(|c| {
        c.syn_cookies = SynCookies::Always;
        c.connection.timestamps = true;
        c.connection.ecn = true;
        c.connection.ecn_initiate = false;
        c.connection.accecn = false;
        c.connection.sack = true;
        c.connection.nagle = false;
        c.connection.delayed_ack_us = 0;
        c.connection.mss = 1460;
        c.connection.send_capacity = 65_536;
        c.connection.receive_capacity = 65_536;
    });
    let mut b = ep(cfg, 2);
    let listener = b.listen(remote, 8).unwrap();

    for (i, syn_ecn_flags) in [0u8, wire::ECE, wire::CWR, wire::ECE | wire::CWR].into_iter().enumerate() {
        let base_t = (i as u64) * 100;
        let tsval = 100u32 + (i as u32) * 10;
        let local = port_addr(addresses().0, 41_000 + i as u16);
        let ip_c2s = ip_meta(local, remote);
        let isn = 50_000u32 + (i as u32) * 10_000;
        let mut syn_opts = [2, 4, 5, 180, 1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        syn_opts[8..12].copy_from_slice(&tsval.to_be_bytes());
        let syn_raw = enc(
            ip_c2s,
            raw_hdr(local.port(), remote.port(), isn, 0, wire::SYN | syn_ecn_flags),
            &syn_opts,
            &[],
        );
        in_ok(&mut b, base_t + 10, ip_c2s, &syn_raw);

        let sa_pkt = ecn_packet(&mut b, base_t + 10);
        assert!(sa_pkt.0.connection.is_none(), "SYN cookie SYN-ACK must be stateless");
        assert_eq!(sa_pkt.0.ecn, 0, "SYN-ACK must be Not-ECT");
        let sa = tx_seg(&sa_pkt);
        let expect_ecn = syn_ecn_flags == (wire::ECE | wire::CWR);
        assert_eq!(
            sa.header.flags & (wire::SYN | wire::ACK | wire::ECE | wire::CWR),
            wire::SYN | wire::ACK | if expect_ecn { wire::ECE } else { 0 },
            "SYN cookie reply for SYN ECN flags {syn_ecn_flags:#x}"
        );

        let cookie_tsval = sa.options.timestamps.expect("SYN cookie SYN-ACK must carry TS").0;
        let mut ack_opts = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        ack_opts[4..8].copy_from_slice(&(tsval + 1).to_be_bytes());
        ack_opts[8..12].copy_from_slice(&cookie_tsval.to_be_bytes());
        let ack_raw = enc(
            ip_c2s,
            raw_hdr(local.port(), remote.port(), isn.wrapping_add(1), sa.header.sequence.wrapping_add(1), wire::ACK),
            &ack_opts,
            &[],
        );
        in_ok(&mut b, base_t + 20, ip_c2s, &ack_raw);
        let server = b.accept(listener).unwrap();
        assert_eq!(b.transport_info(server).unwrap().ecn_negotiated, expect_ecn);

        // Fresh server data uses ECT(0) only for ECN-setup SYN (ECE|CWR), Not-ECT for all 3 non-ECN-setup SYN forms.
        b.write(server, &[0xAB; 64]).unwrap();
        let data_pkt = ecn_packet(&mut b, base_t + 20);
        assert_eq!(data_pkt.0.ecn, if expect_ecn { 2 } else { 0 });

        // CE-marked client data causes ECE echo only when ECN-setup SYN was negotiated.
        let cli_data = enc(
            ip_c2s,
            raw_hdr(local.port(), remote.port(), isn.wrapping_add(1), sa.header.sequence.wrapping_add(65), wire::ACK),
            &ack_opts,
            &[0xCD; 64],
        );
        assert_eq!(b.input_with_traffic_class(base_t + 30, ip_c2s, 3, &cli_data), Ok(InputDisposition::Processed));
        let fb_pkt = ecn_packet(&mut b, base_t + 30);
        assert_eq!((fb_pkt.0.ecn, tx_seg(&fb_pkt).header.flags & wire::ECE != 0), (0, expect_ecn));
    }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.2
//= type=test
//= reason=Endpoint corrupts the checksum of actual ECT data and submits it with CE; receiver drops without feedback or bytes. Sender timeout reduces cwnd and retransmits that same sequence/payload Not-ECT without CWR.
//# Similarly, if a CE packet is dropped later in the network due to corruption (bit errors), the end nodes should still invoke congestion control, just as TCP would today in response to a dropped data packet.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
//= type=test
//# Create a new transmission control block (TCB) to hold connection
//# state information.  Fill in local socket identifier, remote
//# socket, Diffserv field, security/compartment, and user timeout
//# information.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# The Diffserv field value indicated by the user only impacts outgoing
//# packets, may be altered en route through the network, and has no
//# direct bearing or relation to received packets.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
//= type=test
//# The Differentiated Services field will be specified independently in
//# each direction on the connection, so that the receiver application
//# will specify the Differentiated Services field used for ACK segments.
#[test]
fn ecn_corrupt_dscp_and_stream_controls() {
    let (mut a, mut b, _, client, server) = est(); a.write(client, &[1; 64]).unwrap();
    let data = ecn_packet(&mut a, 1); assert_eq!(data.0.ecn, 2);
    assert!(b.input_with_traffic_class(1, data.0.ip, 3, &flip_csum(data.1.clone())) == Ok(InputDisposition::Dropped) && b.read(server, &mut [0; 64]) == Err(Error::WouldBlock.into()) && poll_one(&mut b, 1).is_none());
    let (before, dl) = (a.transport_info(client).unwrap().cwnd, a.next_deadline().unwrap());
    a.on_timeout(dl, 64).unwrap(); assert!(a.transport_info(client).unwrap().cwnd < before);
    let retry = ecn_packet(&mut a, dl); let r = tx_seg(&retry);
    assert_eq!((retry.0.ecn, r.header.sequence, r.payload, r.header.flags & wire::CWR), (0, tx_seg(&data).header.sequence, &[1; 64][..], 0));
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //= type=test
    //# TCP implementations MAY pass the most recently received
    //# Differentiated Services field up to the application (MAY-9).
    let (mut a, mut b, l, client) = endpoints(); assert_eq!(a.received_dscp(client), Ok(None)); a.set_dscp(client, 46).unwrap();
    let syn = ecn_packet(&mut a, 0); ecn_deliver(&mut b, 0, &syn, false); let sa = ecn_packet(&mut b, 0);
    a.input_with_traffic_class(0, sa.0.ip, 10 << 2 | 3, &sa.1).unwrap(); assert_eq!(a.received_dscp(client), Ok(Some(10)));
    assert_eq!((a.input_with_traffic_class(0, sa.0.ip, 63 << 2, &flip_csum(sa.1.clone())), a.received_dscp(client)), (Ok(InputDisposition::Dropped), Ok(Some(10))));
    let unk = IpMetadata { source: "192.0.2.99".parse().unwrap(), ..sa.0.ip };
    a.input_with_traffic_class(0, unk, 63 << 2, &enc(unk, tx_seg(&sa).header, &[], &[])).unwrap(); assert_eq!(a.received_dscp(client), Ok(Some(10)));
    let mut ack = ecn_packet(&mut a, 0); if tx_seg(&ack).header.flags & wire::RST != 0 { ack = ecn_packet(&mut a, 0); }
    assert_eq!((ack.0.dscp, sa.0.dscp), (46, 0)); ecn_deliver(&mut b, 0, &ack, false);
    let server = b.accept(l).unwrap(); assert_eq!(b.received_dscp(server), Ok(Some(46)));
    abort_rel(&mut a, client, 0); assert_eq!(a.received_dscp(client), Err(EndpointError::InvalidHandle));

    let (mut a, mut b, l, client) = endpoints(); assert_eq!(a.buffer_bytes(), connection_charge(&config()));
    pump(&mut a, &mut b, 0); let server = b.accept(l).unwrap(); drain_ev(&mut a); drain_ev(&mut b);
    a.write_with_push(client, b"retain!", false).unwrap(); assert!(packets(&mut a, 0).is_empty() && a.flush(client) == Ok(0));
    a.write_with_push(client, b"ab", false).unwrap(); assert!(packets(&mut a, 0).is_empty());
    a.write_with_push(client, b"cd", true).unwrap(); pump(&mut a, &mut b, 0);
    assert!(matches!(b.next_event(), Some(Event::Connection(id, e)) if id == server && e.readable && e.pushed));
    let mut ret = [0; 7]; assert_eq!((b.read(server, &mut ret), &ret), (Ok(7), b"retain!")); b.close(server).unwrap();
    assert!(b.read(server, &mut [0]) == Err(Error::InvalidState.into()) && matches!(b.next_event(), Some(Event::Connection(id, e)) if id == server && e.closed == Some(CloseReason::Aborted)));
    pump(&mut a, &mut b, 0); assert_eq!((a.close_reason(client), a.flush(client)), (Ok(Some(CloseReason::Reset)), Err(Error::InvalidState.into())));
    let (local, remote) = addresses();
    assert_eq!(ep(cfg_with(|c| c.max_buffer_bytes = connection_charge(&config()) - 1), 3).connect(0, local, remote), Err(Error::NoMemory.into()));

    let (mut a, mut b, _, client, server) = est(); a.write(client, &[42; 1024]).unwrap(); pump(&mut a, &mut b, 0);
    for t in 1..=8 { tick(&mut a, &mut b, t * 200_000); }
    assert_eq!(a.acknowledged(client), Ok(1024)); a.write_with_push(client, b"discard", false).unwrap();
    assert!(packets(&mut a, 1_600_000).is_empty() && a.flush(client) == Ok(7));
    read_eq(&mut b, server, &[42; 1024]); pump(&mut a, &mut b, 1_600_000);
    a.write(client, b"replacement").unwrap(); pump(&mut a, &mut b, 1_600_000); read_eq(&mut b, server, b"replacement");
}

fn completed_route(hops: &[u8]) -> Ipv4Options {
    let (mut b, len) = ([0; 40], 3 + hops.len() * 4); b[..3].copy_from_slice(&[131, len as u8, len as u8 + 1]);
    for (i, &h) in hops.iter().enumerate() { b[3 + i * 4..7 + i * 4].copy_from_slice(&[192, 0, 2, h]); }
    Ipv4Options::parse(&b[..len], true).unwrap()
}
fn option_packet(endpoint: &mut Endpoint, now: u64) -> (Transmit, Vec<u8>) { poll_one(endpoint, now).expect("no output") }
fn assert_route(pkt: Transmit, bytes: &[u8], hops: &[u8]) {
    use core::net::{IpAddr, Ipv4Addr};
    let exp: Vec<_> = hops.iter().map(|&n| Ipv4Addr::new(192, 0, 2, n)).collect();
    assert_eq!(pkt.ipv4_options.source_route.unwrap().hops(), exp);
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (pkt.ip.source, pkt.ip.destination) else { panic!() };
    let mut opts = [0; 40]; let (first, len) = pkt.ipv4_options.encode(src, dst, 0, &mut opts).unwrap(); assert!(wire::parse(pkt.ip, bytes).is_ok());
    if !hops.is_empty() {
        assert!(len <= 40 && first == exp[0] && wire::parse(IpMetadata { source: pkt.ip.source, destination: first.into() }, bytes).is_err() && opts[3 + 4 * (hops.len() - 1)..7 + 4 * (hops.len() - 1)] == dst.octets());
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
//= type=test
//# If the lower level is IP (or other protocol that provides this
//# feature) and source routing is used, the interface must allow the
//# route information to be communicated.  This is especially important
//# so that the source and destination addresses used in the TCP checksum
//# be the originating source and ultimate destination.  It is also
//# important to preserve the return route to answer connection requests.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
//= type=test
//# When a TCP connection is OPENed passively and a packet arrives with a
//# completed IP Source Route Option (containing a return route), TCP
//# implementations MUST save the return route and use it for all
//# segments sent on this connection (MUST-53).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
//= type=test
//# If a different source
//# route arrives in a later segment, the later definition SHOULD
//# override the earlier one (SHLD-24).
#[test]
fn ipv4_source_routes_opaque_metadata_profile_budget_and_requests() {
    use core::net::{IpAddr, Ipv4Addr};
    let ((local, remote), opt_cfg) = (addresses(), cfg_with(|c| c.ipv4_options_enabled = true));
    let (mut a, mut b, l, _) = pair_cfg(opt_cfg.clone());
    let ((syn, bytes), ra, rb) = (option_packet(&mut a, 0), completed_route(&[8, 9]), completed_route(&[10, 11]));
    in_opt(&mut b, 0, syn.ip, ra, &bytes); let (sa_p, sb) = option_packet(&mut b, 0); assert_route(sa_p, &sb, &[9, 8]);
    a.input(0, sa_p.ip, &sb).unwrap(); let (ack, ab) = option_packet(&mut a, 0); in_opt(&mut b, 0, ack.ip, ra, &ab);
    let (server, orig) = (b.accept(l).unwrap(), wire::parse(ack.ip, &ab).unwrap().header); assert_eq!(b.received_ipv4_options(server), Ok(Some(ra)));
    let chk_out = |b: &mut Endpoint, hops: &[u8]| { b.write(server, b"x").unwrap(); let (p, bs) = option_packet(b, 0); assert_route(p, &bs, hops); };
    for case in 0..4 {
        let mut h = orig; match case { 0 => h.sequence = h.sequence.wrapping_add(1_000_000), 1 => h.acknowledgment = h.acknowledgment.wrapping_add(1_000_000), 2 => h.flags = 0, _ => {} }
        let forged = if case == 3 { flip_csum(enc(ack.ip, h, &[], &[])) } else { enc(ack.ip, h, &[], &[]) };
        in_opt(&mut b, 0, ack.ip, rb, &forged); assert_eq!(b.received_ipv4_options(server), Ok(Some(ra))); chk_out(&mut b, &[9, 8]);
    }
    in_opt(&mut b, 0, ack.ip, rb, &ab); assert_eq!(b.received_ipv4_options(server), Ok(Some(rb))); chk_out(&mut b, &[11, 10]);
    b.input(0, ack.ip, &ab).unwrap(); assert_eq!(b.received_ipv4_options(server), Ok(Some(Ipv4Options::default()))); chk_out(&mut b, &[11, 10]);
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
    //= type=test
    //# An application MUST be able to specify a source route when it
    //# actively opens a TCP connection (MUST-51), and this MUST take
    //# precedence over a source route received in a datagram (MUST-52).
    for explicit in [false, true] {
        let (mut a, mut b) = (ep(opt_cfg.clone(), 1), ep(opt_cfg.clone(), 2)); b.listen(remote, 4).unwrap();
        let opts = OutgoingIpv4Options { source_route: explicit.then(|| SourceRoute::new(&[Ipv4Addr::new(192, 0, 2, 7)], true).unwrap()), ..Default::default() };
        let client = a.connect_with_ipv4_options(0, local, remote, opts).unwrap();
        let (syn, bytes) = option_packet(&mut a, 0); if explicit { assert_route(syn, &bytes, &[7]); }
        b.input(0, syn.ip, &bytes).unwrap(); let (sa_p, bytes) = option_packet(&mut b, 0);
        let mut bad_h = wire::parse(sa_p.ip, &bytes).unwrap().header; bad_h.acknowledgment = bad_h.acknowledgment.wrapping_add(500);
        in_opt(&mut a, 0, sa_p.ip, completed_route(&[13]), &enc(sa_p.ip, bad_h, &[], &[])); assert_eq!(a.received_ipv4_options(client), Ok(None)); packets(&mut a, 0);
        in_opt(&mut a, 0, sa_p.ip, completed_route(&[9]), &bytes); let (pkt, bs) = option_packet(&mut a, 0);
        assert_route(pkt, &bs, if explicit { &[7] } else { &[9] }); assert_eq!((pkt.ipv4_options.source_route.unwrap().strict, a.tuple(client)), (explicit, Ok(cli_tuple())));
    }

    let (mut a, mut b, l, client) = endpoints();
    let opts = Ipv4Options::parse(&[30, 2, 7, 7, 8, 192, 0, 2, 9, 68, 8, 9, 0, 0x80, 0, 0, 1, 158, 3, 0], false).unwrap();
    let ((syn, bytes), bufs, v6) = (option_packet(&mut a, 0), b.buffer_bytes(), IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: "2001:db8::2".parse().unwrap() });
    for (ip, m) in [(syn.ip, completed_route(&[7])), (syn.ip, Ipv4Options::parse(&[137, 7, 8, 192, 0, 2, 7], true).unwrap()), (syn.ip, Ipv4Options::parse(&[7, 3, 4, 68, 4, 5, 0, 131, 7, 8, 192, 0, 2, 7, 30, 2], true).unwrap()), (v6, opts)] {
        assert_eq!((in_opt(&mut b, 0, ip, m, &bytes), b.buffer_bytes()), (InputDisposition::Dropped, bufs));
    }
    in_opt(&mut b, 0, syn.ip, opts, &bytes); let (sa_p, bytes) = option_packet(&mut b, 0); assert_eq!(sa_p.ipv4_options, OutgoingIpv4Options::default());
    a.input(0, sa_p.ip, &bytes).unwrap(); let (ack, bytes) = option_packet(&mut a, 0); in_opt(&mut b, 0, ack.ip, opts, &bytes);
    let (server, changed) = (b.accept(l).unwrap(), Ipv4Options::parse(&[158, 2], false).unwrap()); assert_eq!(b.received_ipv4_options(server), Ok(Some(opts)));
    in_opt(&mut b, 0, ack.ip, changed, &flip_csum(bytes)); assert_eq!(b.received_ipv4_options(server), Ok(Some(opts)));
    a.write(client, b"opaque metadata").unwrap(); let (data, bytes) = option_packet(&mut a, 0);
    in_opt(&mut b, 0, data.ip, changed, &bytes); assert_eq!(b.received_ipv4_options(server), Ok(Some(changed))); read_eq(&mut b, server, b"opaque metadata");
    b.enable_output_reservations().unwrap(); b.write(server, b"reply").unwrap();
    let (res, tok) = b.poll_reserved_transmit(0, &mut [0; 1500], 32).unwrap(); assert_eq!(res.packet.unwrap().ipv4_options, OutgoingIpv4Options::default());
    let alloc = b.buffer_bytes(); assert_eq!((b.input_with_ipv4_options(0, data.ip, 0, opts, &bytes), b.received_ipv4_options(server), b.buffer_bytes()), (Err(EndpointError::OutputReserved), Ok(Some(changed)), alloc));
    b.accept_transmit(0, tok.unwrap()).unwrap();

    let sr = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[Ipv4Addr::new(192, 0, 2, 7)], false).unwrap()), ..Default::default() };
    let bad = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[Ipv4Addr::new(192, 0, 2, 255)], false).unwrap()), ..sr };
    let (mut a, mut b) = (ep(config(), 1), ep(opt_cfg.clone(), 2));
    assert!(a.connect_with_ipv4_options(0, local, remote, sr).is_err() && b.connect_with_ipv4_options(0, local, remote, bad).is_err() && b.connect_with_ipv4_options(0, sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:80"), sr).is_err());
    let client = a.connect(0, local, remote).unwrap(); let (syn, bytes) = option_packet(&mut a, 0);
    assert_eq!((in_opt(&mut a, 0, syn.ip, completed_route(&[7]), &bytes), a.received_ipv4_options(client)), (InputDisposition::Dropped, Ok(None)));
    assert_eq!((in_opt(&mut b, 0, syn.ip, completed_route(&[255]), &bytes), b.has_pending_output()), (InputDisposition::Dropped, false));
    in_opt(&mut b, 0, syn.ip, completed_route(&[7, 8]), &bytes); let (rst, rb) = option_packet(&mut b, 0); assert_route(rst, &rb, &[8, 7]);
    assert!(wire::parse(rst.ip, &rb).unwrap().header.flags & wire::RST != 0 && in_opt(&mut b, 0, v6, completed_route(&[7]), &bytes) == InputDisposition::Dropped);

    for base in [68, 1480, u16::MAX] {
        let cfg = cfg_with(|c| { c.ipv4_options_enabled = true; c.connection.mss = 1460; c.connection.send_capacity = 65536; c.connection.receive_capacity = 65536; c.connection.send_ip_payload_limit = base; c.connection.receive_ip_payload_limit = 1480; });
        let (mut a, mut b, _, client) = pair_cfg(cfg); let (syn, bytes) = option_packet(&mut a, 0); assert_eq!(wire::parse(syn.ip, &bytes).unwrap().options.mss, Some(1460));
        b.input(0, syn.ip, &bytes).unwrap(); pump(&mut a, &mut b, 0); a.write(client, &[0; 3000]).unwrap();
        assert!(packets(&mut a, 0).iter().all(|(_, bs)| bs.len() <= usize::from(base.min(65515) - 40)));
    }
    for base in [0, 39, 40, 67] { assert!(Endpoint::new(cfg_with(|c| { c.ipv4_options_enabled = true; c.connection.send_ip_payload_limit = base; }), [1; 32], 0, test_policy).is_err()); }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //= type=test
    //# A TCP implementation MAY support the Timestamp (MAY-10) and Record
    //# Route (MAY-11) Options.
    let (mut a, mut b) = (ep(opt_cfg.clone(), 1), ep(opt_cfg, 2)); let l = b.listen(remote, 4).unwrap();
    let req = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[], false).unwrap()), record_route_slots: Some(2), timestamp: Some(TimestampRequest::AddressTimes(2)) };
    for inv in [OutgoingIpv4Options { source_route: None, ..req }, OutgoingIpv4Options { record_route_slots: Some(9), ..req }, OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [Ipv4Addr::BROADCAST; 4], len: 1 }), ..req }] {
        assert!(a.connect_with_ipv4_options(0, local, remote, inv).is_err());
    }
    a.connect_with_ipv4_options(0, local, remote, req).unwrap(); let (syn, bytes) = option_packet(&mut a, 0); assert_eq!(syn.ipv4_options, req);
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (syn.ip.source, syn.ip.destination) else { panic!() };
    let mut raw = [0; 40]; let (_, len) = syn.ipv4_options.encode(src, dst, 0x8000_0001, &mut raw).unwrap();
    let options = Ipv4Options::parse(&raw[..len], true).unwrap().record(dst, 0x8000_0002).unwrap();
    raw.fill(0); in_opt(&mut b, 0, syn.ip, options, &bytes); let (sa_p, bytes) = option_packet(&mut b, 0);
    a.input(0, sa_p.ip, &bytes).unwrap(); let (ack, bytes) = option_packet(&mut a, 0); in_opt(&mut b, 0, ack.ip, options, &bytes);
    let server = b.accept(l).unwrap(); assert_eq!(b.received_ipv4_options(server), Ok(Some(options)));
}

fn time_wait_endpoint(cfg: EndpointConfig) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header, u32) { time_wait_endpoint_with(cfg, true) }
fn time_wait_endpoint_with(cfg: EndpointConfig, reuse: bool) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header, u32) {
    let (local, remote) = addresses(); time_wait_endpoint_at(cfg, reuse, local, remote, b"")
}
fn time_wait_endpoint_at(mut cfg: EndpointConfig, reuse: bool, local: core::net::SocketAddr, remote: core::net::SocketAddr, unread: &[u8]) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header, u32) {
    let mut a = ep(cfg.clone(), 1); cfg.reuse_time_wait = reuse; let mut b = ep(cfg, 2);
    let (l, c) = (b.listen(remote, 4).unwrap(), a.connect(0, local, remote).unwrap());
    pump(&mut a, &mut b, 1_000); let s = b.accept(l).unwrap(); b.shutdown(s).unwrap(); pump(&mut a, &mut b, 2_000);
    if !unread.is_empty() { assert_eq!(a.write(c, unread), Ok(unread.len())); pump(&mut a, &mut b, 2_500); }
    a.shutdown(c).unwrap(); let fin = packets(&mut a, 3_000); let peer_ts = seg(&fin[0]).options.timestamps.map_or(0, |ts| ts.0);
    deliver(&mut b, 3_000, fin); let ack = packets(&mut b, 3_000); assert_eq!((ack.len(), b.state(s)), (1, Ok(State::TimeWait)));
    (b, l, s, ip_meta(local, remote), hdr(&ack[0]), peer_ts)
}
fn tw_segment(ip: IpMetadata, old: wire::Header, seq: u32, ack: u32, flags: u8, ts: Option<(u32, u32)>) -> Vec<u8> { tw_segment_with_payload(ip, old, seq, ack, flags, ts, &[]) }
fn tw_segment_with_payload(ip: IpMetadata, old: wire::Header, seq: u32, ack: u32, flags: u8, ts: Option<(u32, u32)>, payload: &[u8]) -> Vec<u8> {
    let mut opts = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some((v, e)) = ts { opts[4..8].copy_from_slice(&v.to_be_bytes()); opts[8..].copy_from_slice(&e.to_be_bytes()); }
    enc(ip, raw_hdr(old.destination_port, old.source_port, seq, ack, flags), if ts.is_some() { &opts } else { &[] }, payload)
}
fn assert_time_wait_ack(output: &[(IpMetadata, Vec<u8>)], old: wire::Header) {
    let ack = seg(&output[0]); assert_eq!((output.len(), ack.header.flags, ack.header.sequence, ack.header.acknowledgment, ack.payload.is_empty()), (1, wire::ACK, old.sequence, old.acknowledgment, true));
}
fn check_rfc6191(old_ts: bool, srv_ts: bool, cli_ts: bool, ts_d: u32, seq_d: u32, nseq: bool, aux: u8, payload: &[u8]) {
    let ((mut b, l, old, ip, h, last_ts), tuple) = (time_wait_endpoint(cfg_with(|c| c.connection.timestamps = old_ts)), srv_tuple());
    b.set_test_timestamp_default(srv_ts);
    let (base, dl, opts, en) = (b.buffer_bytes(), b.next_deadline(), b.received_ipv4_options(old).unwrap(), srv_ts && cli_ts);
    let (seq, ts) = ((if payload.is_empty() { h.acknowledgment } else { h.acknowledgment.wrapping_sub(1) }).wrapping_add(seq_d), last_ts.wrapping_add(ts_d));
    let exp = if old_ts && en { matches!(ts_d, 1 | 0x7fff_ffff) || ts_d == 0 && nseq } else { en || nseq };
    let syn = tw_segment_with_payload(ip, h, seq, 0, wire::SYN | aux, cli_ts.then_some((ts, 0)), payload);
    assert_eq!(wire::parse(ip, &syn).unwrap().payload, payload); in_ok(&mut b, 4_000, ip, &syn);
    assert_eq!((b.state(old), b.time_wait_connections(), b.received_ipv4_options(old).unwrap(), b.readable_bytes(old), b.accept(l)), (Ok(if exp { State::Closed } else { State::TimeWait }), usize::from(!exp), opts, Ok(0), Err(Error::WouldBlock.into())));
    let (cur, out) = (b.connection_id(tuple).unwrap(), packets(&mut b, 4_000)); assert_eq!(out.len(), 1);
    if exp {
        let sa = seg(&out[0]);
        assert!(cur != old && (b.state(cur), b.readable_bytes(cur), sa.header.flags & (wire::SYN | wire::ACK), sa.header.acknowledgment, sa.options.timestamps.is_some()) == (Ok(State::SynReceived), Ok(0), wire::SYN | wire::ACK, seq.wrapping_add(1), en) && crate::seq::Seq(sa.header.sequence).after(crate::seq::Seq(h.sequence)));
        if !payload.is_empty() {
            if en { assert_eq!(sa.options.timestamps.unwrap().1, ts); }
            b.input(5_000, ip, &tw_segment(ip, h, seq.wrapping_add(1), sa.header.sequence.wrapping_add(1), wire::ACK, en.then_some((ts, sa.options.timestamps.unwrap_or_default().0)))).unwrap();
            assert_eq!((b.accept(l), b.state(cur)), (Ok(cur), Ok(if aux & wire::FIN != 0 { State::CloseWait } else { State::Established })));
            read_eq(&mut b, cur, payload); assert_eq!(b.readable_bytes(cur), Ok(0));
        }
    } else {
        assert_time_wait_ack(&out, h); assert_eq!((cur, b.buffer_bytes(), b.next_deadline()), (old, base, dl));
        if !payload.is_empty() || (old_ts && en && ts_d == u32::MAX) {
            let rseq = if payload.is_empty() { seq } else { h.acknowledgment };
            in_ok(&mut b, 5_000, ip, &tw_segment_with_payload(ip, h, rseq, 0, wire::SYN | aux, cli_ts.then_some((last_ts.wrapping_add(1), 0)), payload));
            assert!(b.connection_id(tuple) != Some(old) && (b.state(b.connection_id(tuple).unwrap()), packets(&mut b, 5_000).len(), b.state(old), b.time_wait_connections()) == (Ok(State::SynReceived), 1, Ok(State::Closed), 0));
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

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//# Note that for the TIME-WAIT state, there is an improved
//# algorithm described in [40] for handling incoming SYN
//# segments that utilizes timestamps rather than relying on the
//# sequence number check described here.  When the improved
//# algorithm is implemented, the logic above is not applicable
//# for incoming SYN segments with Timestamp Options, received
//# on a connection in the TIME-WAIT state.
#[test]
fn rfc6191_reuse_all_timestamp_sequence_branches() {
    for old_ts in [false, true] { for srv_ts in [false, true] { for cli_ts in [false, true] { for ts_d in [u32::MAX, 0, 1] { for seq_d in [u32::MAX, 0, 1, 100] {
        check_rfc6191(old_ts, srv_ts, cli_ts, ts_d, seq_d, matches!(seq_d, 0 | 1 | 100), 0, b"");
    } } } } }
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
#[test]
fn rfc6191_data_bearing_syn_uses_freshness_and_passive_authorization() {
    for old_ts in [false, true] { for srv_ts in [false, true] { for cli_ts in [false, true] { for ts_d in [u32::MAX, 0, 1] { for (sd, n) in [(0, false), (1, true)] { check_rfc6191(old_ts, srv_ts, cli_ts, ts_d, sd, n, 0, b"data"); } } } } }
    for ts_d in [u32::MAX, 0, 1, 0x7fff_ffff, 0x8000_0000, 0x8000_0001] { check_rfc6191(true, true, true, ts_d, 0, false, 0, b"data"); }
    for (sd, n) in [(u32::MAX, false), (0, false), (1, true), (2, true), (0x7fff_ffff, true), (0x8000_0000, false), (0x8000_0001, false)] { check_rfc6191(false, false, false, 0, sd, n, 0, b"data"); check_rfc6191(true, true, true, 0, sd, n, 0, b"data"); }
    for aux in [0, wire::PSH, wire::URG, wire::FIN, wire::ECE | wire::CWR, wire::PSH | wire::URG | wire::FIN] { check_rfc6191(true, true, true, 1, 0, false, aux, b"data"); check_rfc6191(true, true, true, u32::MAX, 1, true, aux, b"data"); }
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
    let ((local, remote), tuple) = (addresses(), srv_tuple()); let ip = ip_meta(local, remote);
    for old_ts in [false, true] { for in_ts in [false, true] { for fin in [0, u32::MAX - 1, u32::MAX] { for payload in [b"".as_slice(), b"data".as_slice()] {
        for (off, acc) in [(u32::MAX, false), (0, false), (1, true), (2, true), (0x7fff_ffff, true), (0x8000_0000, false), (0x8000_0001, false)] {
            let mut b = ep(cfg_with(|c| { c.connection.timestamps = old_ts; c.reuse_time_wait = true; }), 2);
            let (l, mut h) = (b.listen(remote, 4).unwrap(), raw_hdr(remote.port(), local.port(), 0, 0, 0));
            b.input(1_000, ip, &tw_segment(ip, h, fin.wrapping_sub(1), 0, wire::SYN, old_ts.then_some((1, 0)))).unwrap();
            let iss = hdr(&packets(&mut b, 1_000)[0]).sequence;
            b.input(2_000, ip, &tw_segment(ip, h, fin, iss.wrapping_add(1), wire::ACK, old_ts.then_some((2, 1)))).unwrap();
            let old = b.accept(l).unwrap(); b.shutdown(old).unwrap(); let lfin = hdr(&packets(&mut b, 2_000)[0]).sequence;
            b.input(3_000, ip, &tw_segment(ip, h, fin, lfin.wrapping_add(1), wire::ACK | wire::FIN, old_ts.then_some((3, 2)))).unwrap();
            h = hdr(&packets(&mut b, 3_000)[0]); assert_eq!((h.acknowledgment, b.state(old)), (fin.wrapping_add(1), Ok(State::TimeWait)));
            let (base, dl) = (b.buffer_bytes(), b.next_deadline());
            in_ok(&mut b, 4_000, ip, &tw_segment_with_payload(ip, h, fin.wrapping_add(off), 0, wire::SYN, in_ts.then_some((3, 0)), payload));
            assert_eq!(b.state(old), Ok(if acc { State::Closed } else { State::TimeWait })); let out = packets(&mut b, 4_000);
            if acc {
                let (sa, ch) = (hdr(&out[0]), b.connection_id(tuple).unwrap());
                assert!(ch != old && (out.len(), sa.acknowledgment, b.state(ch), b.readable_bytes(ch)) == (1, fin.wrapping_add(off).wrapping_add(1), Ok(State::SynReceived), Ok(0)) && crate::seq::Seq(sa.sequence).after(crate::seq::Seq(h.sequence)));
            } else { assert_time_wait_ack(&out, h); assert_eq!((b.connection_id(tuple), b.buffer_bytes(), b.next_deadline()), (Some(old), base, dl)); }
        }
    } } } }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//# The behavior
//# is subject to the implementation's resource management concerns, as
//# noted in [41].
#[test]
fn explicit_abort_of_responsive_zero_window_connection() {
    for close_first in [false, true] {
        let (mut a, mut b, _, client, server) = est(); a.write(client, &[7; 1024]).unwrap(); tick(&mut a, &mut b, 200_000);
        assert_eq!(b.readable_bytes(server), Ok(1024)); a.write(client, b"blocked response").unwrap(); if close_first { a.shutdown(client).unwrap(); }
        for _ in 0..3 {
            let when = a.next_deadline().unwrap(); a.on_timeout(when, 64).unwrap();
            let probes = packets(&mut a, when); assert_eq!(probes.len(), 1); deliver(&mut b, when, probes);
            let rep = packets(&mut b, when); let r = hdr(&rep[0]); assert_eq!((rep.len(), r.window, r.flags & wire::ACK), (1, 0, wire::ACK));
            deliver(&mut a, when, rep); assert_eq!((a.state(client), a.close_reason(client)), (Ok(State::Established), Ok(None)));
        }
        let when = a.next_deadline().unwrap(); a.abort(client).unwrap();
        assert_eq!((a.state(client), a.close_reason(client), a.write(client, b"late")), (Ok(State::Closed), Ok(Some(CloseReason::Aborted)), Err(Error::InvalidState.into())));
        assert!(has_ev(&mut a, |e| matches!(e, Event::Connection(id, ev) if *id == client && ev.closed == Some(CloseReason::Aborted))));
        let reset = packets(&mut a, when); let s = seg(&reset[0]);
        assert_eq!((reset.len(), s.header.flags & wire::RST, s.payload.is_empty()), (1, wire::RST, true));
        deliver(&mut b, when, reset); assert!(b.state(server) == Ok(State::Closed) && b.close_reason(server) == Ok(Some(CloseReason::Reset)) && packets(&mut a, when).is_empty());
    }
}

/// The application has written more than its peer reads, and closed. The peer lives and answers every probe,
/// but it never reads. The connection ends and gives back all of its memory.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
//= type=test
//= reason=Only a connection that its application has closed ends although the peer answers.
//# The behavior
//# is subject to the implementation's resource management concerns, as
//# noted in [41].
#[test]
fn an_orphan_behind_a_full_receiver_gives_its_memory_back() {
    let (mut a, mut b, _, client, server) = est(); a.write(client, &[7; 1024]).unwrap(); tick(&mut a, &mut b, 200_000);
    a.write(client, b"blocked response").unwrap(); a.close(client).unwrap(); assert_eq!(b.readable_bytes(server), Ok(1024));
    let end = loop {
        let when = a.next_deadline().unwrap(); assert!(when < 400_000_000); a.on_timeout(when, 64).unwrap();
        if a.state(client) == Ok(State::Closed) { break when; }
        assert!(a.buffer_bytes() > 16); let probes = packets(&mut a, when); assert_eq!(probes.len(), 1); deliver(&mut b, when, probes);
        let rep = packets(&mut b, when); assert_eq!((rep.len(), hdr(&rep[0]).window), (1, 0)); deliver(&mut a, when, rep);
    };
    assert!(end > 300_000_000 && has_ev(&mut a, |e| matches!(e, Event::Connection(id, ev) if *id == client && ev.closed == Some(CloseReason::TimedOut))));
    a.release(client).unwrap(); assert_eq!((packets(&mut a, end).len(), a.buffer_bytes(), a.next_deadline()), (0, 0, None));
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# This algorithm for reducing TIME-WAIT is a Best
//# Current Practice that SHOULD be implemented since Timestamp Options
//# are commonly used, and using them to reduce TIME-WAIT provides
//# benefits for busy Internet servers (SHLD-4).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
//= type=test
//# (1)  assigns its initial sequence number for the new connection to be
//#      larger than the largest sequence number it used on the previous
//#      connection incarnation, and
#[test]
fn time_wait_reuse_freshness_pressure_and_refusal_parity() {
    for old_ts in [false, true] { for case in 0..8 {
        let (mut b, l, old, ip, h, ts) = time_wait_endpoint(cfg_with(|c| c.connection.timestamps = old_ts));
        let (newer, older) = (h.acknowledgment.wrapping_add(100), h.acknowledgment.wrapping_sub(100));
        let (seq, opt, exp) = [(older, Some(ts.wrapping_add(1)), old_ts), (newer, Some(ts), true), (older, Some(ts), false), (newer, Some(ts.wrapping_sub(1)), !old_ts), (newer, None, true), (older, None, false), (newer, Some(ts.wrapping_add(1 << 31)), !old_ts), (h.acknowledgment.wrapping_add(1 << 31), None, false)][case];
        in_ok(&mut b, 4_000, ip, &tw_segment(ip, h, seq, 0, wire::SYN, opt.map(|v| (v, 0))));
        assert_eq!((b.state(old), b.listen_overflows(), b.listen_drops(), b.time_wait_connections(), b.accept(l)), (Ok(if exp { State::Closed } else { State::TimeWait }), 0, 0, usize::from(!exp), Err(Error::WouldBlock.into())));
        let out = packets(&mut b, 4_000);
        if !exp { assert_time_wait_ack(&out, h); } else { let sa = hdr(&out[0]); assert!(out.len() == 1 && crate::seq::Seq(sa.sequence).serial_cmp(crate::seq::Seq(h.sequence)) == Some(core::cmp::Ordering::Greater) && sa.flags & (wire::SYN | wire::ACK) == wire::SYN | wire::ACK); }
    } }
    for pressure in 0..4 { for payload in [b"".as_slice(), b"data".as_slice()] {
        let cfg = cfg_with(|c| { c.connection.timestamps = true; if pressure == 0 { c.max_connections = 4; } else if pressure == 1 { c.max_buffer_bytes = connection_charge(c) + reserve_for(c, 1); } });
        let (mut b, l, old, ip, h, ts) = time_wait_endpoint(cfg);
        match pressure {
            0 => for p in 8081..8084 { b.connect(3_000, core::net::SocketAddr::new(ip.destination, p), addresses().0).unwrap(); }
            2 => b.close_listener(l).unwrap(),
            3 => {
                for p in 40001..40006 {
                    let hi = wire::Header { destination_port: p, ..h }; b.input(3_000, ip, &tw_segment(ip, hi, 99, 0, wire::SYN, Some((4, 0)))).unwrap();
                    let rp = packets(&mut b, 3_000); let r = seg(&rp[0]); in_ok(&mut b, 3_000, ip, &tw_segment(ip, hi, 100, r.header.sequence.wrapping_add(1), wire::ACK, Some((5, r.options.timestamps.unwrap().0))));
                }
                assert_eq!(b.listener_queue_info(l), Ok((5, 4)));
            }
            _ => {}
        }
        packets(&mut b, 3_000); let bytes = b.buffer_bytes();
        let syn = tw_segment_with_payload(ip, h, h.acknowledgment + 100, 0, wire::SYN, Some((ts + 1, 0)), payload);
        assert_eq!(b.input(4_000, ip, &syn), Ok(if pressure == 2 { InputDisposition::Processed } else { InputDisposition::Dropped }));
        assert_eq!((b.buffer_bytes(), b.state(old), b.time_wait_connections(), b.listen_overflows(), b.listen_drops()), (bytes, Ok(State::TimeWait), 1, u64::from(pressure == 3), u64::from(pressure != 2)));
        let out = packets(&mut b, 4_000); if pressure == 2 { assert_time_wait_ack(&out, h); } else { assert!(out.is_empty()); }
    } }
    let (mut b, _, old, ip, h, ts) = time_wait_endpoint(cfg_with(|c| c.connection.timestamps = true));
    let syn_from = |p| tw_segment(ip, wire::Header { destination_port: p, ..h }, 99, 0, wire::SYN, Some((4, 0)));
    for p in 40001..40006 { in_ok(&mut b, 3_000, ip, &syn_from(p)); }
    in_drop(&mut b, 3_000, ip, &syn_from(40006)); assert_eq!((b.listen_overflows(), b.listen_drops()), (0, 1)); packets(&mut b, 3_000);
    in_ok(&mut b, 4_000, ip, &tw_segment(ip, h, h.acknowledgment + 100, 0, wire::SYN, Some((ts + 1, 0))));
    assert_eq!((b.state(old), b.listen_overflows(), b.listen_drops()), (Ok(State::Closed), 0, 1));

    for released in [false, true] { for no_l in [false, true] {
        let ans: Vec<_> = [false, true].into_iter().map(|reuse| {
            let (mut b, l, old, ip, h, ts) = time_wait_endpoint_with(cfg_with(|c| { c.connection.timestamps = true; c.connection.challenge_ack_limit = 2; }), reuse);
            b.set_mark(old, 0x2a).unwrap(); if released { b.release(old).unwrap(); } if no_l { b.close_listener(l).unwrap(); }
            packets(&mut b, 3_000); let dl = b.next_deadline();
            let syn = tw_segment(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((if no_l { ts.wrapping_add(1) } else { ts.wrapping_sub(1) }, 0)));
            let out: Vec<_> = [4_000, 4_001, 4_002].into_iter().map(|now| { in_ok(&mut b, now, ip, &syn); core::iter::from_fn(|| poll_one(&mut b, now)).map(|(p, bs)| { assert_eq!(p.mark, 0x2a); (p.ip, bs) }).collect::<Vec<_>>() }).collect();
            assert_time_wait_ack(&out[0], h); assert_time_wait_ack(&out[1], h); assert!(out[2].is_empty());
            assert_eq!((b.time_wait_connections(), b.connection_exists(old), b.listen_overflows(), b.listen_drops(), b.next_deadline()), (1, !released, 0, 0, dl));
            out
        }).collect();
        assert_eq!(ans[0], ans[1]);
    } }
}

#[test]
fn time_wait_lifecycle_deadlines_reopen_expiry_and_two_endpoint_transfer() {
    let ((local, remote), tuple) = (addresses(), srv_tuple());
    assert!(matches!(Endpoint::new(cfg_with(|c| c.connection.time_wait_us = 0), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
    let chk_exp = |e: &mut Endpoint, id, exp: u64, tw: u64, released: bool, tup: Option<Tuple>| {
        if released { e.release(id).unwrap(); }
        let end = e.next_deadline().unwrap(); assert!(end >= exp && end - exp < e.timer_wheel().lateness_bound(tw) && (released || end == exp));
        e.on_timeout(exp - 1, 64).unwrap(); assert_eq!((e.connection_exists(id), e.time_wait_connections()), (!released, 1));
        if let Some(t) = tup { assert_eq!(e.connect(exp - 1, t.local, t.remote), Err(EndpointError::AddressInUse)); }
        e.on_timeout(end, 64).unwrap(); assert!(packets(e, end).is_empty() && (e.connection_exists(id), e.time_wait_connections()) == (!released, 0));
        if let Some(t) = tup { assert!(e.connect(end, t.local, t.remote).is_ok()); }
    };
    for tw in [1, 1_000] { for released in [false, true] {
        let (mut b, _, old, _, _, _) = time_wait_endpoint(cfg_with(|c| c.connection.time_wait_us = tw));
        assert_eq!(b.next_deadline(), Some(3_000 + tw)); chk_exp(&mut b, old, 3_000 + tw, tw, released, Some(tuple));
    } }
    let enter_tw = || {
        let (mut a, mut b, _, c, s) = est(); a.shutdown(c).unwrap(); pump(&mut a, &mut b, 1_000);
        assert_eq!((a.state(c), a.time_wait_connections()), (Ok(State::FinWait2), 0));
        b.shutdown(s).unwrap(); pump(&mut a, &mut b, 2_000);
        assert_eq!((a.state(c), b.state(s), a.time_wait_connections(), b.time_wait_connections()), (Ok(State::TimeWait), Ok(State::Closed), 1, 0)); (a, c)
    };
    let tw = config().connection.time_wait_us;
    for released in [false, true] { let (mut a, c) = enter_tw(); chk_exp(&mut a, c, 2_000 + tw, tw, released, None); }
    let (mut a, c) = enter_tw(); a.abort(c).unwrap(); assert_eq!((a.state(c), a.time_wait_connections()), (Ok(State::Closed), 0));
    a.release(c).unwrap(); assert!(packets(&mut a, 2_000).is_empty() && !a.connection_exists(c) && a.time_wait_connections() == 0);

    for released in [false, true] { for establish in [false, true] { for payload in [b"".as_slice(), b"data".as_slice()] {
        let cfg = cfg_with(|c| c.connection.timestamps = true); let expiry = 3_000 + cfg.connection.time_wait_us;
        let (mut b, l, old, ip, h, ts) = time_wait_endpoint(cfg); let charge = b.buffer_bytes();
        if released { b.release(old).unwrap(); assert_eq!(b.buffer_bytes(), 0); }
        let (base, seq) = (b.buffer_bytes(), h.acknowledgment.wrapping_add(100));
        in_ok(&mut b, expiry - 1_000, ip, &tw_segment_with_payload(ip, h, seq, 0, wire::SYN, Some((ts + 1, 0)), payload));
        assert_eq!((b.buffer_bytes(), b.time_wait_connections(), b.state(old)), (base + charge + syn_data_charge(payload.len()), 0, if released { Err(EndpointError::InvalidHandle) } else { Ok(State::Closed) }));
        let sp = packets(&mut b, expiry - 1_000); let sa_s = seg(&sp[0]); step_to(&mut b, expiry);
        assert_eq!((b.buffer_bytes(), b.time_wait_connections(), b.connection_exists(old)), (base + charge + syn_data_charge(payload.len()), 0, !released));
        let spare = b.connect(expiry, sa("192.0.2.2:8081"), local).unwrap();
        let res = tw_segment(ip, h, seq + 1, sa_s.header.sequence.wrapping_add(1), if establish { wire::ACK } else { wire::RST }, establish.then_some((ts + 2, sa_s.options.timestamps.unwrap().0)));
        b.input(expiry + 1, ip, &res).unwrap(); packets(&mut b, expiry + 1);
        assert_eq!((b.state(spare), b.time_wait_connections(), b.listen_overflows(), b.listen_drops()), (Ok(State::SynSent), 0, 0, 0));
        if establish { let child = b.accept(l).unwrap(); assert!(child != old && b.state(child) == Ok(State::Established) && b.connect(expiry + 1, remote, local) == Err(EndpointError::AddressInUse)); }
        else { assert!(b.accept(l) == Err(Error::WouldBlock.into()) && b.connection_id(tuple).is_none() && b.connect(expiry + 1, remote, local).is_ok()); }
    } } }

    let cfg = cfg_with(|c| { c.connection.timestamps = true; c.reuse_time_wait = true; }); let exp = 3_000 + cfg.connection.time_wait_us;
    let (mut a, mut b, l, first) = pair_cfg(cfg); pump(&mut a, &mut b, 1_000); let old = b.accept(l).unwrap();
    b.write(old, b"old stream").unwrap(); b.shutdown(old).unwrap(); pump(&mut a, &mut b, 2_000);
    a.shutdown(first).unwrap(); pump(&mut a, &mut b, 3_000); assert_eq!(b.state(old), Ok(State::TimeWait));
    a.release(first).unwrap(); b.release(old).unwrap(); b.set_listener_application_timeout(l, Some(1_234_000)).unwrap();
    let second = a.connect(10_000, local, remote).unwrap(); pump(&mut a, &mut b, 11_000);
    b.set_listener_application_timeout(l, Some(3_456_000)).unwrap(); let new = b.accept(l).unwrap();
    assert!(new != old && (b.application_timeout(new), a.state(second)) == (Ok(Some(1_234_000)), Ok(State::Established)));
    a.write(second, b"new stream").unwrap(); pump(&mut a, &mut b, 12_000); read_eq(&mut b, new, b"new stream");
    step_to(&mut b, exp); assert_eq!((b.state(new), b.state(old)), (Ok(State::Established), Err(EndpointError::InvalidHandle)));

    let (mut b, l, old, ip, h, ts) = time_wait_endpoint(cfg_with(|c| { c.connection.timestamps = true; c.connection.user_timeout_us = 180_000_000; }));
    let base = b.buffer_bytes(); b.input(4_000, ip, &tw_segment(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((ts + 1, 0)))).unwrap();
    packets(&mut b, 4_000); step_to(&mut b, 180_004_000);
    assert!(b.buffer_bytes() == base && (b.state(old), b.time_wait_connections(), b.accept(l)) == (Ok(State::Closed), 0, Err(Error::WouldBlock.into())) && b.connect(180_004_000, remote, local).is_ok());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# and the receiver MUST check it (MUST-3).

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.1
//= type=test
//# The TCP checksum is never optional.
#[test]
fn checksum_errors_listen_drops_syn_burst_and_accept_queue_overflow() {
    let ((local, remote), (mut a, mut b, _, _)) = (addresses(), endpoints());
    let (ip, syn) = packets(&mut a, 0).pop().unwrap();
    let (mut cor, mut short) = (syn.clone(), syn.clone()); cor[4] ^= 1; short[12] = 4 << 4;
    for pkt in [&cor[..], &syn[..19], &short[..]] { in_drop(&mut b, 0, ip, pkt); }
    assert!(b.checksum_errors() == 1 && packets(&mut b, 0).is_empty()); in_ok(&mut b, 0, ip, &syn); assert_eq!(b.checksum_errors(), 1);

    let (mut a, mut b, _, _) = endpoints(); let (ip, syn) = packets(&mut a, 0).pop().unwrap(); let bad = flip_csum(syn);
    let feed = |b: &mut Endpoint, v| b.input_with_metadata(0, ip, 0, Ipv4Options::default(), &bad, RxPacketMetadata { tcp_checksum_verified: v, ..Default::default() });
    assert_eq!((feed(&mut b, false), feed(&mut b, true), b.checksum_errors()), (Ok(InputDisposition::Dropped), Ok(InputDisposition::Processed), 1));

    for case in 0..3 {
        let cfg = cfg_with(|c| if case == 1 { c.max_connections = 2; } else if case == 2 { c.max_buffer_bytes = connection_charge(c) + reserve_for(c, 1); });
        let (mut a, mut b) = (ep(config(), 1), ep(cfg, 2)); let l = b.listen(remote, [0, 2, 4][case]).unwrap();
        if case == 1 { a.connect(0, port_addr(local, 40002), remote).unwrap(); pump(&mut a, &mut b, 0); b.accept(l).unwrap(); }
        let (first, second) = (a.connect(0, local, remote).unwrap(), a.connect(0, port_addr(local, 40001), remote).unwrap());
        let mut syns = packets(&mut a, 0); assert_eq!(syns.len(), 2); let (ip, refused) = syns.pop().unwrap(); deliver(&mut b, 0, syns);
        assert_eq!((b.listen_overflows(), b.listen_drops()), (0, 0)); in_drop(&mut b, 0, ip, &refused); assert_eq!((b.listen_overflows(), b.listen_drops()), (0, 1));
        pump(&mut a, &mut b, 0); b.accept(l).unwrap(); assert_eq!(a.state(first), Ok(State::Established)); tick(&mut a, &mut b, 1_000_000);
        assert_eq!((a.state(second), b.listen_overflows(), b.listen_drops()), if case == 0 { (Ok(State::Established), 0, 1) } else { (Ok(State::SynSent), 0, 2) });
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //= type=test
    //# If passive, enter the LISTEN state and return.
    let cfg = cfg_with(|c| c.max_connections = 16); let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2));
    assert_eq!(b.listen(remote, 17), Err(Error::InvalidArgument.into())); let l = b.listen(remote, 1).unwrap();
    let clients: Vec<_> = (40001..40007).map(|p| a.connect(0, port_addr(local, p), remote).unwrap()).collect();
    let est_n = |a: &Endpoint| clients.iter().filter(|&&id| a.state(id) == Ok(State::Established)).count();
    pump(&mut a, &mut b, 0); assert_eq!((b.listener_queue_info(l), b.listen_overflows(), b.listen_drops(), est_n(&a)), (Ok((2, 1)), 0, 4, 2));
    tick(&mut a, &mut b, 1_000_000); assert_eq!((b.listener_queue_info(l), b.listen_overflows(), b.listen_drops(), est_n(&a)), (Ok((2, 1)), 4, 8, 2));
    let (mut acc, mut now) = (Vec::new(), 1_000_000);
    while acc.len() < clients.len() && now < 64_000_000 { acc.extend(core::iter::from_fn(|| b.accept(l).ok())); now += 100_000; tick(&mut a, &mut b, now); }
    acc.extend(core::iter::from_fn(|| b.accept(l).ok()));
    assert!(acc.len() == clients.len() && est_n(&a) == clients.len() && acc.into_iter().all(|id| b.state(id) == Ok(State::Established)));

    let (mut a, mut b) = (ep(config(), 1), ep(config(), 2)); let l = b.listen(remote, 1).unwrap();
    let from = |pkts: &[(IpMetadata, Vec<u8>)], p: u16| pkts.iter().filter(|pkt| hdr(pkt).source_port == p).cloned().collect::<Vec<_>>();
    a.connect(0, port_addr(local, 40001), remote).unwrap(); a.connect(0, port_addr(local, 40002), remote).unwrap();
    deliver(&mut b, 0, packets(&mut a, 0)); deliver(&mut a, 0, packets(&mut b, 0));
    let acks = packets(&mut a, 0); deliver(&mut b, 0, from(&acks, 40001));
    let third = a.connect(0, port_addr(local, 40003), remote).unwrap();
    deliver(&mut b, 0, packets(&mut a, 0)); deliver(&mut a, 0, packets(&mut b, 0)); assert_eq!(a.state(third), Ok(State::Established));
    let last = packets(&mut a, 0); deliver(&mut b, 0, from(&acks, 40002)); assert_eq!((b.listener_queue_info(l), b.listen_overflows(), b.listen_drops()), (Ok((2, 1)), 0, 0));
    for (ip, bs) in last { in_drop(&mut b, 0, ip, &bs); } assert_eq!((b.listen_overflows(), b.listen_drops()), (1, 1));
    a.write(third, b"hi").unwrap(); for (ip, bs) in packets(&mut a, 0) { in_drop(&mut b, 0, ip, &bs); }
    assert_eq!((b.listen_overflows(), b.listen_drops(), b.listener_queue_info(l)), (2, 2, Ok((2, 1))));
    let first = b.accept(l).unwrap(); assert!(b.listener_queue_info(l) == Ok((1, 1)) && packets(&mut b, 0).is_empty());
    let mut now = 0; while b.listener_queue_info(l) == Ok((1, 1)) && now < 8_000_000 { now += 100_000; tick(&mut a, &mut b, now); }
    assert_eq!((b.listener_queue_info(l), b.listen_overflows(), b.listen_drops()), (Ok((2, 1)), 2, 2));
    let (second, child) = (b.accept(l).unwrap(), b.accept(l).unwrap());
    assert!([first, second, child].into_iter().all(|id| b.state(id) == Ok(State::Established)));
    tick(&mut a, &mut b, now + 2_000_000); read_eq(&mut b, child, b"hi");
}

#[test]
fn listener_backlog_changes_keep_queued_children() {
    let ((local, remote), cfg) = (addresses(), cfg_with(|c| c.max_connections = 16));
    let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2)); let l = b.listen(remote, 3).unwrap();
    let open = |a: &mut Endpoint, p| a.connect(0, port_addr(local, p), remote).unwrap();

    // Four established children, and a half-open one whose ACK is still under way.
    let clients: Vec<_> = (40001..40005).map(|p| open(&mut a, p)).collect(); pump(&mut a, &mut b, 0);
    let served = b.accept(l).unwrap(); let late = open(&mut a, 40005);
    let syn = packets(&mut a, 0); deliver(&mut b, 0, syn); let reply = packets(&mut b, 0); deliver(&mut a, 0, reply); let ack = packets(&mut a, 0);
    assert_eq!(b.listener_queue_info(l), Ok((3, 3)));

    // Smaller: nothing queued goes, and nothing new comes in before the queue is below the limit.
    b.set_listener_backlog(l, 0).unwrap();
    assert!(b.listener_queue_info(l) == Ok((3, 0)) && packets(&mut b, 0).is_empty());
    assert!(clients.iter().chain([&late]).all(|&id| a.state(id) == Ok(State::Established)));
    for (ip, bs) in ack { in_drop(&mut b, 0, ip, &bs); }
    let refused = open(&mut a, 40006); for (ip, bs) in packets(&mut a, 0) { in_drop(&mut b, 0, ip, &bs); }
    assert_eq!((b.listener_queue_info(l), b.listen_overflows(), b.listen_drops()), (Ok((3, 0)), 1, 2));
    let queued: Vec<_> = core::iter::from_fn(|| b.accept(l).ok()).collect();
    assert!(queued.len() == 3 && queued.iter().chain([&served]).all(|&id| b.state(id) == Ok(State::Established)));

    // The half-open child and the refused SYN get in one after the other: the limit is one now.
    let (mut accepted, mut now) = (Vec::new(), 0);
    while accepted.len() < 2 && now < 64_000_000 {
        now += 100_000; tick(&mut a, &mut b, now);
        assert!(b.listener_queue_info(l).unwrap().0 <= 1); accepted.extend(b.accept(l).ok());
    }
    assert!(accepted.len() == 2 && [late, refused].iter().all(|&id| a.state(id) == Ok(State::Established)));

    // Larger: the queue holds more at once. A refused change leaves the backlog as it was.
    b.set_listener_backlog(l, 5).unwrap();
    for p in 40010..40018 { a.connect(now, port_addr(local, p), remote).unwrap(); }
    pump(&mut a, &mut b, now); assert_eq!(b.listener_queue_info(l), Ok((6, 5)));
    assert_eq!((b.set_listener_backlog(l, 17), b.listener_queue_info(l)), (Err(Error::InvalidArgument.into()), Ok((6, 5))));
    b.set_listener_backlog(l, 16).unwrap(); b.close_listener(l).unwrap();
    assert_eq!(b.set_listener_backlog(l, 1), Err(EndpointError::InvalidHandle));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
//# While still under discussion, to enable research into this area it is
//# now RECOMMENDED that when generating an <RST>, if the segment causing
//# the <RST> to be generated contains a Timestamps option, the <RST>
//# should also contain a Timestamps option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
//# In the <RST> segment,
//# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
//# SEG.TSval SHOULD be set to zero.
fn timestamps_endpoint_config_ipv4_budget_paws_and_tw_return_route() {
    let ((local, remote), ip) = (addresses(), ip_meta(addresses().0, addresses().1));
    let mut cfg = cfg_with(|c| { c.connection.timestamps = true; c.connection.send_ip_payload_limit = 39; });
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
    cfg.connection.send_ip_payload_limit = 40; let (mut b, h) = (ep(cfg, 1), raw_hdr(remote.port(), local.port(), 0, 0, 0));
    b.input(1_000, ip, &tw_segment(ip, h, 123, 0, wire::SYN, Some((77, 0)))).unwrap(); assert!(b.poll_transmit(1_000, &mut [0; 19], 16).is_err());
    let rst = packets(&mut b, 1_000); let s = seg(&rst[0]); assert_eq!((rst.len(), s.options.timestamps, s.header.flags), (1, None, wire::RST | wire::ACK));

    let mut cfg = cfg_with(|c| { c.connection.timestamps = true; c.ipv4_options_enabled = true; c.connection.send_ip_payload_limit = 79; });
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));
    cfg.connection.send_ip_payload_limit = 80;
    let ((mut a, mut b, l, client), route, changed) = (pair_cfg(cfg), completed_route(&[8, 9]), completed_route(&[10, 11]));
    let (syn, bytes) = option_packet(&mut a, 1_000); assert_eq!(syn.len, 40); in_opt(&mut b, 1_000, syn.ip, route, &bytes);
    let (sa_p, bytes) = option_packet(&mut b, 1_000); assert_eq!(sa_p.len, 40); a.input(1_000, sa_p.ip, &bytes).unwrap();
    let (ack, bytes) = option_packet(&mut a, 1_000); in_opt(&mut b, 1_000, ack.ip, route, &bytes);
    let (server, parsed) = (b.accept(l).unwrap(), wire::parse(ack.ip, &bytes).unwrap()); let base = parsed.options.timestamps.unwrap().0;
    for (v, ok) in [(base.wrapping_sub(1), false), (base.wrapping_add(1), true)] {
        let mut opts = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 1]; opts[4..8].copy_from_slice(&v.to_be_bytes());
        in_opt(&mut b, 2_000, ack.ip, changed, &enc(ack.ip, parsed.header, &opts, &[]));
        assert_eq!(b.received_ipv4_options(server), Ok(Some(if ok { changed } else { route })));
    }
    a.write(client, &[42; 64]).unwrap(); assert!(packets(&mut a, 2_000).iter().all(|p| p.1.len() <= 40 && seg(p).payload.len() <= 8 && seg(p).options.timestamps.is_some()));

    let (mut b, _, old, ip, h, last_ts) = time_wait_endpoint(cfg_with(|c| { c.connection.timestamps = true; c.ipv4_options_enabled = true; }));
    in_opt(&mut b, 4_000, ip, completed_route(&[8, 9]), &tw_segment(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((last_ts.wrapping_add(1), 0))));
    let (sa_p, bytes) = option_packet(&mut b, 4_000); assert_route(sa_p, &bytes, &[9, 8]);
    assert!(wire::parse(sa_p.ip, &bytes).unwrap().options.timestamps.is_some() && b.state(old) == Ok(State::Closed));
}

#[test]
fn address_route_and_base_invalid_policies() {
    use core::net::{IpAddr, Ipv4Addr};
    use std::{cell::RefCell, rc::Rc};
    let ((local, remote), calls) = (addresses(), Rc::new(RefCell::new(Vec::new())));
    let (obs, locals) = (calls.clone(), [remote.ip()]);
    let mut e = Endpoint::new(config(), [1; 32], 0, move |req| {
        obs.borrow_mut().push(req);
        match req { AddressValidation::Bind { local } => locals.contains(&local), AddressValidation::Incoming { source, destination } => source == local.ip() && locals.contains(&destination), _ => false }
    }).unwrap();
    assert!(e.listen(sa("0.0.0.0:8080"), 1).is_err() && e.listen(local, 1).is_err()); e.listen(remote, 1).unwrap();
    assert_eq!(e.connect_with_source(0, None, local, |_| Ok(remote)), Err(EndpointError::InvalidAddress));
    assert!(calls.borrow().last() == Some(&AddressValidation::Open { local: remote.ip(), remote: local.ip() }) && e.buffer_bytes() == 0 && packets(&mut e, 0).is_empty());
    let (header, ip, exp) = (raw_hdr(local.port(), remote.port(), 1, 0, wire::SYN), ip_meta(local, remote), vec![AddressValidation::Incoming { source: local.ip(), destination: remote.ip() }]);
    for i in 0..2 { calls.borrow_mut().clear(); assert_eq!(input_header(&mut e, ip, header), InputDisposition::Processed); if i == 0 { assert!(e.buffer_bytes() > 0 && packets(&mut e, 0).len() == 1); } assert_eq!(*calls.borrow(), exp); }

    let (hop, obs) = (Ipv4Addr::new(192, 0, 2, 7), calls.clone());
    let mut e = Endpoint::new(cfg_with(|c| c.ipv4_options_enabled = true), [1; 32], 0, move |req| { obs.borrow_mut().push(req); test_policy(req) && !matches!(req, AddressValidation::Route { .. }) }).unwrap();
    for opts in [OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[hop], false).unwrap()), ..Default::default() }, OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[], false).unwrap()), timestamp: Some(TimestampRequest::Prespecified { addresses: [hop; 4], len: 1 }), ..Default::default() }] {
        calls.borrow_mut().clear();
        assert!(e.connect_with_ipv4_options(0, local, remote, opts) == Err(EndpointError::InvalidAddress) && *calls.borrow() == vec![AddressValidation::Route { source: local.ip(), destination: remote.ip(), hop: hop.into() }] && e.buffer_bytes() == 0 && packets(&mut e, 0).is_empty());
    }
    let mut sender = ep(config(), 2); sender.connect(0, local, remote).unwrap(); let (ip, bytes) = packets(&mut sender, 0).pop().unwrap(); calls.borrow_mut().clear();
    assert!(in_opt(&mut e, 0, ip, completed_route(&[7]), &bytes) == InputDisposition::Dropped && *calls.borrow() == vec![AddressValidation::Incoming { source: local.ip(), destination: remote.ip() }, AddressValidation::Route { source: remote.ip(), destination: local.ip(), hop: hop.into() }] && e.buffer_bytes() == 0 && packets(&mut e, 0).is_empty());

    let (denied, obs, hops) = (Ipv4Addr::new(192, 0, 2, 66), calls.clone(), [Ipv4Addr::new(192, 0, 2, 8), Ipv4Addr::new(192, 0, 2, 9)]);
    let e = Endpoint::new(config(), [1; 32], 0, move |req| { obs.borrow_mut().push(req); test_policy(req) && !matches!(req, AddressValidation::Route { hop, .. } if hop == IpAddr::V4(denied)) }).unwrap();
    for strict in [false, true] {
        calls.borrow_mut().clear(); assert!(e.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&hops, strict).unwrap()));
        assert_eq!(*calls.borrow(), hops.iter().map(|&hop| AddressValidation::Route { source: local.ip(), destination: remote.ip(), hop: hop.into() }).collect::<Vec<_>>());
        assert!(!e.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&[hops[0], denied, hops[1]], strict).unwrap()) && !e.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&[Ipv4Addr::new(198, 51, 100, 1)], strict).unwrap()));
    }
    calls.borrow_mut().clear(); let route = SourceRoute::new(&hops, false).unwrap();
    for inv in ["0.0.0.0", "255.255.255.255", "224.0.0.1"].map(|s| s.parse::<IpAddr>().unwrap()) { assert!(!e.admits_return_route(inv, remote.ip(), &route) && !e.admits_return_route(local.ip(), inv, &route)); }
    assert!(calls.borrow().is_empty() && e.admits_return_route(local.ip(), remote.ip(), &SourceRoute::new(&[], false).unwrap()));

    let mut e = Endpoint::new(cfg_with(|c| c.ipv4_options_enabled = true), [1; 32], 0, |_| panic!("base checks must precede policy")).unwrap();
    for inv in ["0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "::", "ff02::1"].map(|s| s.parse::<IpAddr>().unwrap()) {
        let sock = core::net::SocketAddr::new(inv, 8080);
        assert_eq!((e.connect(0, local, sock), e.connect(0, sock, remote)), (Err(EndpointError::InvalidAddress), Err(EndpointError::InvalidAddress)));
        if !inv.is_unspecified() { assert!(e.listen(sock, 1).is_err()); }
        for ip in [IpMetadata { source: inv, destination: remote.ip() }, IpMetadata { source: local.ip(), destination: inv }] { in_drop(&mut e, 0, ip, &[]); }
    }
    let opts = OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [Ipv4Addr::BROADCAST; 4], len: 1 }), ..Default::default() };
    assert!(e.connect_with_ipv4_options(0, local, remote, opts) == Err(EndpointError::InvalidAddress) && e.buffer_bytes() == 0 && packets(&mut e, 0).is_empty());
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
//= type=test
//# To distinguish among several outstanding RECEIVEs and to take care of
//# the case that a buffer is not completely filled, the return code is
//# accompanied by both a buffer pointer and a byte count indicating the
//# actual length of the data received.
#[test]
fn readable_bytes_and_application_timeout_controls() {
    let ((local, remote), (mut a, mut b, _, client, server)) = (addresses(), est()); assert_eq!(a.readable_bytes(client), Ok(0));
    a.write_urgent(client, b"abcdef").unwrap(); a.shutdown(client).unwrap(); pump(&mut a, &mut b, 1); drain_ev(&mut b);
    let (dl, pend, mut out) = (b.next_deadline(), b.has_pending_output(), [0; 8]);
    assert_eq!((b.readable_bytes(server), b.readable_bytes(server), b.next_deadline(), b.has_pending_output(), b.next_event()), (Ok(6), Ok(6), dl, pend, None));
    assert_eq!((b.read(server, &mut out[..2]), b.readable_bytes(server), b.read(server, &mut out), b.readable_bytes(server), b.read(server, &mut out)), (Ok(2), Ok(4), Ok(4), Ok(0), Ok(0)));
    abort_rel(&mut b, server, 1); assert_eq!(b.readable_bytes(server), Err(EndpointError::InvalidHandle));

    let (mut a, mut b, l, _) = endpoints(); assert_eq!(b.set_listener_application_timeout(l, Some(0)), Err(Error::InvalidArgument.into()));
    b.set_listener_application_timeout(l, Some(1_234_000)).unwrap(); pump(&mut a, &mut b, 0); b.set_listener_application_timeout(l, Some(3_456_000)).unwrap();
    let (child, base) = (b.accept(l).unwrap(), b.buffer_bytes()); assert_eq!(b.application_timeout(child), Ok(Some(1_234_000)));
    let another = a.connect(10, port_addr(local, local.port() + 1), remote).unwrap(); deliver(&mut b, 10, packets(&mut a, 10)); packets(&mut b, 10);
    assert!(!b.on_timeout(10 + 3_456_000 - 1, 64).unwrap()); packets(&mut b, 10 + 3_456_000 - 1); assert!(b.buffer_bytes() > base);
    assert!(!b.on_timeout(10 + 3_456_000, 64).unwrap()); packets(&mut b, 10 + 3_456_000);
    assert_eq!((b.buffer_bytes(), b.accept(l), b.state(child), a.state(another)), (base, Err(Error::WouldBlock.into()), Ok(State::Established), Ok(State::SynSent)));

    let (mut a, _, _, client) = endpoints();
    assert_eq!((a.application_timeout(client), a.set_application_timeout(client, Some(0))), (Ok(None), Err(Error::InvalidArgument.into())));
    a.set_user_timeout(client, 1_000).unwrap(); a.set_application_timeout(client, Some(10_000)).unwrap(); assert_eq!(a.next_deadline(), Some(10_000));
    a.set_application_timeout(client, None).unwrap(); packets(&mut a, 0);
    for t in [10_000, 179_999_999] { a.on_timeout(t, 64).unwrap(); assert_eq!(a.state(client), Ok(State::SynSent)); }
    a.on_timeout(180_000_000, 64).unwrap(); assert_eq!(a.close_reason(client), Ok(Some(CloseReason::TimedOut)));
    let (mut a, _, _, client) = endpoints(); a.set_application_timeout(client, Some(10_000)).unwrap(); packets(&mut a, 0); a.on_timeout(10_000, 64).unwrap();
    assert!(a.close_reason(client) == Ok(Some(CloseReason::TimedOut)) && matches!(a.next_event(), Some(Event::Connection(id, e)) if id == client && e.closed == Some(CloseReason::TimedOut)));

    let (mut a, mut b, _, client, server) = est(); a.set_application_timeout(client, Some(1_000)).unwrap(); a.shutdown(client).unwrap(); pump(&mut a, &mut b, 0);
    assert_eq!(a.state(client), Ok(State::FinWait2)); a.on_timeout(2_000, 64).unwrap(); assert_eq!(a.state(client), Ok(State::FinWait2));
    b.write(server, b"reply").unwrap(); pump(&mut a, &mut b, 2_000); read_eq(&mut a, client, b"reply");
    let bound = config().connection.user_timeout_us;
    let closed_at = 2_000 + bound;
    a.on_timeout(closed_at, 64).unwrap();
    assert_eq!((a.state(client), a.close_reason(client)), (Ok(State::FinWait2), Ok(None)));
    a.close(client).unwrap();
    a.on_timeout(closed_at + bound - 1, 64).unwrap();
    assert_eq!(a.state(client), Ok(State::FinWait2));
    a.on_timeout(closed_at + bound, 64).unwrap();
    assert_eq!(a.close_reason(client), Ok(Some(CloseReason::TimedOut)));
}

pub(crate) fn ledgers(entries: usize) -> usize { crate::rack::Rack::storage_bytes(entries).unwrap() + crate::sack::Scoreboard::allocation_bytes(entries).unwrap() }
pub(crate) fn open_ledgers() -> usize { crate::rack::Rack::storage_bytes(crate::rack::SPARE).unwrap() + crate::sack::Scoreboard::allocation_bytes(0).unwrap() }
pub(crate) fn ledger_target(segments: usize) -> usize { (segments.max(10) * 2 + crate::rack::SPARE).next_power_of_two() }
fn syn_data_charge(len: usize) -> usize {
    if len == 0 { return 0; }
    let mut d = alloc::collections::VecDeque::<ntcp_buffer::RxFrame>::new(); d.try_reserve(1).unwrap(); len + d.capacity() * core::mem::size_of::<ntcp_buffer::RxFrame>()
}
fn connection_charge(_cfg: &EndpointConfig) -> usize { open_ledgers() }
fn reserve_for(cfg: &EndpointConfig, n: usize) -> usize {
    if n == 0 { 0 } else { EndpointConfig::network_reserve() + n * cfg.connection_reserve(0) }
}
fn first_write_charge(cfg: &EndpointConfig, live: usize) -> usize {
    let (pool, send) = (crate::tx_pool::TxPool::heap_default(), crate::buffer::SendBuffer::unallocated(cfg.connection.send_capacity));
    pool.growth_bytes(live) + send.entry_growth_bytes(send.needed_entries_for_copy(&pool, live)).unwrap() + ledgers(ledger_target(live.div_ceil(usize::from(cfg.connection.mss)))) - open_ledgers()
}
fn charge_of(e: &Endpoint, id: ConnectionId) -> usize { e.transport_info(id).unwrap().buffer_charge }

#[test]
fn preallocate_failed_constructors_open_charges_and_tw_reopen_charge() {
    let (local, remote) = addresses(); assert_eq!(EndpointConfig::default().preallocate_connections, 0);
    let mut cfg = cfg_with(|c| c.preallocate_connections = c.max_connections + 1);
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::LimitReached)));
    (cfg.preallocate_connections, cfg.max_buffer_bytes) = (2, 2 * connection_charge(&cfg) + reserve_for(&cfg, 2) - 1);
    assert!(matches!(Endpoint::new(cfg.clone(), [1; 32], 0, test_policy), Err(EndpointError::LimitReached)));
    cfg.max_buffer_bytes += 1; assert_eq!(ep(cfg, 1).buffer_bytes(), 0);
    assert!(matches!(Endpoint::new(cfg_with(|c| { c.max_connections = usize::MAX / 2; c.preallocate_connections = c.max_connections; c.max_buffer_bytes = usize::MAX; }), [1; 32], 0, test_policy), Err(EndpointError::LimitReached)));

    for pre in [0, 1] {
        let cfg = cfg_with(|c| { c.preallocate_connections = pre; c.connection.mss = 0; });
        let (mut a, mut b, mut peer) = (ep(cfg.clone(), 1), ep(cfg, 2), ep(config(), 3));
        b.listen(remote, 1).unwrap(); peer.connect(0, local, remote).unwrap(); let syn = packets(&mut peer, 0).pop().unwrap();
        for _ in 0..3 {
            assert_eq!((a.connect(0, local, remote), b.input(0, syn.0, &syn.1)), (Err(Error::InvalidArgument.into()), Err(Error::InvalidArgument.into())));
            assert!(a.buffer_bytes() == 0 && b.buffer_bytes() == 0 && packets(&mut a, 0).is_empty() && packets(&mut b, 0).is_empty());
        }
    }

    let mut cfg = cfg_with(|c| c.preallocate_connections = 1);
    let (charge, written, tw) = (connection_charge(&cfg), first_write_charge(&cfg, 9), cfg.connection.time_wait_us);
    cfg.max_buffer_bytes = 2 * charge + written + open_ledgers() + reserve_for(&cfg, 3);
    let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg.clone(), 2)); let l = b.listen(remote, 4).unwrap(); assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (0, 0));
    let first = a.connect(0, local, remote).unwrap(); assert_eq!((a.buffer_bytes(), a.connect(0, local, remote)), (charge, Err(EndpointError::AddressInUse)));
    let second = a.connect(0, port_addr(local, local.port() + 1), remote).unwrap(); assert_eq!(a.buffer_bytes(), 2 * charge);
    assert_eq!((a.write(first, b"old bytes"), a.buffer_bytes()), (Ok(9), 2 * charge + written));
    let third = a.connect(0, port_addr(local, local.port() + 2), remote).unwrap();
    assert_eq!((a.buffer_bytes(), a.connect(0, port_addr(local, local.port() + 3), remote)), (3 * charge + written, Err(Error::NoMemory.into())));
    pump(&mut a, &mut b, 0); let servers = [b.accept(l).unwrap(), b.accept(l).unwrap(), b.accept(l).unwrap()]; let charges = servers.map(|id| charge_of(&b, id));
    assert!(b.buffer_bytes() == charges.iter().sum::<usize>() && charges.contains(&charge) && charges.iter().any(|&c| c > charge + 9));
    for id in [first, second, third] { a.abort(id).unwrap(); a.release(id).unwrap(); assert!(a.connection_exists(id) && a.poll_transmit(0, &mut [0; 1], 1).is_err()); packets(&mut a, 0); assert!(!a.connection_exists(id)); }
    for id in servers { abort_rel(&mut b, id, 0); } assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (0, 0));
    let fresh = a.connect(tw, local, remote).unwrap(); pump(&mut a, &mut b, tw); let server = b.accept(l).unwrap();
    assert!(fresh != first && (a.buffer_bytes(), b.buffer_bytes()) == (charge, charge));
    a.write(fresh, b"old bytes").unwrap(); assert_eq!(a.buffer_bytes(), charge + written); a.shutdown(fresh).unwrap(); pump(&mut a, &mut b, tw);
    assert!(b.state(server) == Ok(State::CloseWait) && b.buffer_bytes() > charge + 9);
    b.abort(server).unwrap(); b.release(server).unwrap(); pump(&mut a, &mut b, tw); a.release(fresh).unwrap(); packets(&mut a, tw); b.on_timeout(2 * tw, 1).unwrap();
    assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (0, 0));
    let repl = a.connect(2 * tw + 1, local, remote).unwrap(); pump(&mut a, &mut b, 2 * tw + 1); let server = b.accept(l).unwrap();
    assert_eq!((b.readable_bytes(server), b.read(server, &mut [0; 16])), (Ok(0), Err(Error::WouldBlock.into())));
    while let Some(ev) = b.next_event() { if let Event::Connection(id, e) = ev { assert!(id == server && !e.pushed && !e.half_closed && !e.readable); } }
    a.write(repl, b"new").unwrap(); pump(&mut a, &mut b, 2 * tw + 1); let held = b.buffer_bytes() - charge; assert_ne!(held, 0);
    let mut out = [0xaa; 16]; assert_eq!((b.read(server, &mut out), &out[..3], &out[3..]), (Ok(3), &b"new"[..], &[0xaa; 13][..]));
    step_to(&mut b, 2 * tw + 1_000_001);
    let exp_a = if a.tx_pool_bytes() == 0 { charge + crate::buffer::SendBuffer::unallocated(cfg.connection.send_capacity).entry_growth_bytes(1).unwrap() + ledgers(ledger_target(1)) - open_ledgers() } else { charge + first_write_charge(&cfg, 3) };
    assert_eq!((a.buffer_bytes(), b.buffer_bytes()), (exp_a, charge + held.min(crate::connection::RECEIVE_FORWARD)));

    let ((mut b, _, old, ip, h, _), tuple) = (time_wait_endpoint(cfg_with(|c| { c.preallocate_connections = 2; c.max_buffer_bytes = 2 * charge + reserve_for(c, 2); })), srv_tuple());
    b.release(old).unwrap(); assert!(!b.connection_exists(old) && b.buffer_bytes() == 0); let seq = h.acknowledgment.wrapping_add(100);
    in_ok(&mut b, 4_000, ip, &tw_segment(ip, h, seq, 0, wire::SYN, None)); let child = b.connection_id(tuple).unwrap();
    assert!(child != old && b.time_wait_connections() == 0 && b.buffer_bytes() == charge);
    packets(&mut b, 4_000); b.input(5_000, ip, &tw_segment(ip, h, seq + 1, 0, wire::RST, None)).unwrap(); packets(&mut b, 5_000);
    assert!(b.connection_id(tuple).is_none() && (b.time_wait_connections(), b.connection_exists(child), b.buffer_bytes()) == (0, false, 0) && b.connect(5_000, tuple.local, tuple.remote).is_ok() && b.buffer_bytes() == charge);
}

fn reset_server(abort: bool, release: bool) -> (Endpoint, ListenerId, ConnectionId, wire::Header, u32, wire::Header) {
    let (mut a, mut b, l, client) = pair_cfg(cfg_with(|c| c.connection.timestamps = true));
    let syn = packets(&mut a, 0); let (h, tsval) = (seg(&syn[0]).header, seg(&syn[0]).options.timestamps.unwrap().0);
    deliver(&mut b, 0, syn); pump(&mut a, &mut b, 0); let server = b.accept(l).unwrap();
    a.write(client, &[7; 13]).unwrap(); a.shutdown(client).unwrap(); pump(&mut a, &mut b, 1_000); assert_eq!(b.state(server), Ok(State::CloseWait));
    if abort { b.abort(server).unwrap(); } else { b.close(server).unwrap(); } if release { b.release(server).unwrap(); }
    let reset = packets(&mut b, 2_000); let rst = hdr(&reset[0]); assert!(reset.len() == 1 && rst.flags & wire::RST != 0);
    deliver(&mut a, 2_000, reset); assert_eq!(a.close_reason(client), Ok(Some(CloseReason::Reset))); (b, l, server, h, tsval, rst)
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
//= type=test
//= reason=A SYN for a tuple whose connection sent a terminal reset finds no TCB and reaches the listener, with a newer or an older ISN and TSval.
//# Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ, and any other control or text should be
//# queued for processing later. ISS should be selected and a SYN segment sent of the form:
//# <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
//= type=test
//# If the incoming segment has the ACK bit set, the reset takes its
//# sequence number from the ACK field of the segment; otherwise, the
//# reset has sequence number zero and the ACK field is set to the
//# sum of the sequence number and segment length of the incoming
//# segment.  The connection remains in the CLOSED state.
#[test]
fn sent_reset_reaches_listener_drops_old_segments_and_frees_tuple_slots_and_storage() {
    let ((local, remote), tuple) = (addresses(), srv_tuple()); let ip = ip_meta(local, remote);
    for abort in [false, true] {
        for release in [false, true] { for newer in [true, false] {
            let (mut b, l, server, old, tsval, rst) = reset_server(abort, release);
            assert_eq!((b.connection_id(tuple), b.next_deadline(), b.buffer_bytes() == 0), (None, None, release));
            let (seq, ts) = if newer { (old.sequence.wrapping_add(100_000), tsval.wrapping_add(1_000)) } else { (old.sequence.wrapping_sub(100_000), tsval.wrapping_sub(1_000)) };
            in_ok(&mut b, 3_000, ip, &tw_segment(ip, rst, seq, 0, wire::SYN, Some((ts, 0))));
            let (child, rep) = (b.connection_id(tuple).unwrap(), packets(&mut b, 3_000)); let sa = seg(&rep[0]);
            assert!(child != server && (rep.len(), sa.header.flags, sa.header.acknowledgment, sa.options.timestamps.unwrap().1) == (1, wire::SYN | wire::ACK, seq.wrapping_add(1), ts));
            b.input(3_001, ip, &tw_segment(ip, rst, seq.wrapping_add(1), sa.header.sequence.wrapping_add(1), wire::ACK, Some((ts.wrapping_add(1), sa.options.timestamps.unwrap().0)))).unwrap();
            assert_eq!((b.accept(l), b.state(child)), (Ok(child), Ok(State::Established)));
            if !release { assert_eq!(b.state(server), Ok(State::Closed)); b.release(server).unwrap(); assert_eq!(b.connection_id(tuple), Some(child)); }
        } }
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
        for listening in [true, false] {
            let (mut b, l, _, old, _, rst) = reset_server(abort, true); let seq = old.sequence.wrapping_add(15);
            if !listening { b.close_listener(l).unwrap(); assert!(packets(&mut b, 2_000).is_empty()); }
            for fl in [wire::ACK, wire::ACK | wire::PSH, wire::ACK | wire::FIN] {
                b.input(3_000, ip, &tw_segment_with_payload(ip, rst, seq, rst.sequence, fl, None, b"old")).unwrap();
                let rep = packets(&mut b, 3_000); let r = hdr(&rep[0]); assert_eq!((rep.len(), r.flags, r.sequence), (1, wire::RST, rst.sequence));
            }
            for fl in [wire::RST, wire::RST | wire::ACK] { in_drop(&mut b, 3_000, ip, &tw_segment(ip, rst, seq, rst.sequence, fl, None)); assert!(packets(&mut b, 3_000).is_empty()); }
            for fl in [wire::FIN, 0] {
                let (d, rep) = (b.input(3_000, ip, &tw_segment_with_payload(ip, rst, seq, 0, fl, None, b"old")).unwrap(), packets(&mut b, 3_000));
                if listening { assert!(d == InputDisposition::Dropped && rep.is_empty()); }
                else { let r = hdr(&rep[0]); assert_eq!((rep.len(), r.flags, r.sequence, r.acknowledgment), (1, wire::RST | wire::ACK, 0, seq.wrapping_add(3 + u32::from(fl & wire::FIN != 0)))); }
            }
            if listening { assert_eq!(b.accept(l), Err(Error::WouldBlock.into())); } assert_eq!(b.buffer_bytes(), 0);
        }
    }

    for ipv6 in [false, true] { for released in [false, true] {
        let (l_addr, r_addr) = if ipv6 { (sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:8080")) } else { (local, remote) };
        let (mut a, mut b) = (ep(config(), 1), ep(config(), 2)); let (l, id) = (b.listen(r_addr, 1).unwrap(), a.connect(0, l_addr, r_addr).unwrap());
        pump(&mut a, &mut b, 0); let (peer, own, tup) = (b.accept(l).unwrap(), a.listen(l_addr, 1).unwrap(), Tuple { local: l_addr, remote: r_addr });
        assert!(a.buffer_bytes() > 0); a.abort(id).unwrap(); assert_eq!((a.state(id), a.next_deadline()), (Ok(State::Closed), None));
        if released { a.release(id).unwrap(); }
        let (inc, h) = (ip_meta(r_addr, l_addr), raw_hdr(r_addr.port(), l_addr.port(), 123, 456, 0));
        for now in [1, 500] {
            assert_eq!(a.poll_transmit(now, &mut [0; 1], 1), Err(Error::OutputTooSmall.into()));
            for fl in [wire::SYN, wire::ACK, wire::RST] { in_drop(&mut a, now, inc, &enc(inc, wire::Header { flags: fl, ..h }, &[], b"stale")); }
            assert_eq!((a.next_deadline(), a.connect(now, l_addr, r_addr), a.buffer_bytes()), (None, Err(EndpointError::AddressInUse), 0));
        }
        assert!(a.poll_transmit(1_000, &mut [0; 64], 0).unwrap().packet.is_none());
        let pkt = ecn_packet(&mut a, 1_000); assert!(pkt.0.connection == Some(id) && tx_seg(&pkt).header.flags & wire::RST != 0);
        assert_eq!((a.next_deadline(), a.has_pending_output(), a.connection_id(tup), a.connection_exists(id), a.buffer_bytes()), (None, false, None, !released, 0));
        b.input(1_000, pkt.0.ip, &pkt.1).unwrap(); assert_eq!(b.close_reason(peer), Ok(Some(CloseReason::Reset))); b.release(peer).unwrap();
        for (fl, exp) in [(wire::ACK, &[wire::RST][..]), (wire::RST, &[][..]), (wire::SYN, &[wire::SYN | wire::ACK][..])] {
            a.input(1_001, inc, &enc(inc, wire::Header { flags: fl, ..h }, &[], b"old")).unwrap();
            assert_eq!(packets(&mut a, 1_001).iter().map(|p| hdr(p).flags).collect::<Vec<_>>(), exp);
        }
        assert_ne!(a.connection_id(tup).unwrap(), id); a.close_listener(own).unwrap(); packets(&mut a, 1_001); assert_eq!(a.connection_id(tup), None);
        let repl = a.connect(1_001, l_addr, r_addr).unwrap(); assert_ne!(id, repl);
        if !released { assert_eq!(a.state(id), Ok(State::Closed)); a.release(id).unwrap(); }
        assert_eq!((a.state(id), a.connection_id(tup), a.connection_exists(repl)), (Err(EndpointError::InvalidHandle), Some(repl), true));
        pump(&mut a, &mut b, 1_001); assert!(a.state(repl) == Ok(State::Established) && b.accept(l).is_ok());
    } }

    for slots in [1, 2] { for bs in [0, 1, 2] {
        let (mut a, mut b) = (ep(cfg_with(|c| { c.max_connections = slots; c.max_buffer_bytes = bs * connection_charge(c) + reserve_for(c, bs); }), 1), ep(config(), 2));
        let l = b.listen(remote, 2).unwrap(); if bs == 0 { assert_eq!(a.connect(0, local, remote), Err(Error::NoMemory.into())); continue; }
        let id = a.connect(0, local, remote).unwrap(); pump(&mut a, &mut b, 0); b.accept(l).unwrap();
        a.abort(id).unwrap(); a.release(id).unwrap(); assert_eq!(a.buffer_bytes(), 0); let other = port_addr(local, local.port() + 1);
        if slots == 1 { assert_eq!(a.connect(0, other, remote), Err(EndpointError::LimitReached)); } else { let e = a.connect(0, other, remote).unwrap(); a.abort(e).unwrap(); a.release(e).unwrap(); }
        packets(&mut a, 0); assert_eq!((a.buffer_bytes(), a.connection_exists(id), a.next_deadline()), (0, false, None));
        let s2 = a.connect(0, other, remote).unwrap(); pump(&mut a, &mut b, 0); b.accept(l).unwrap();
        abort_rel(&mut a, s2, 0); assert!(a.buffer_bytes() == 0 && a.connect(0, local, remote).is_ok());
    } }
    assert!(matches!(Endpoint::new(cfg_with(|c| c.max_connections = 0), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument))));

    let (mut a, mut b, l, client) = endpoints(); let peer = a.connect(0, port_addr(local, local.port() + 1), remote).unwrap();
    pump(&mut a, &mut b, 0); let server = b.accept(l).unwrap(); b.accept(l).unwrap();
    b.write(server, b"unread").unwrap(); pump(&mut a, &mut b, 0); a.write(peer, b"kept").unwrap(); assert_eq!(a.write(client, &[7; 1024]), Ok(1024));
    let snd_nxt = packets(&mut a, 0).iter().map(seg).filter(|s| s.header.source_port == local.port()).map(|s| s.header.sequence.wrapping_add(s.payload.len() as u32)).max().unwrap();
    let info = a.transport_info(client).unwrap(); assert!(info.send_used == 1024 && info.buffer_charge > 0 && a.tx_pool_live() == 1);
    a.abort(client).unwrap(); let (rec, pc) = (a.transport_info(client).unwrap(), a.transport_info(peer).unwrap().buffer_charge);
    assert_eq!((rec.send_used, a.terminal_readable_bytes(client), a.buffer_bytes()), (0, Ok(6), rec.buffer_charge + pc + a.tx_pool_bytes()));
    a.release(client).unwrap(); assert!(a.connection_exists(client) && a.buffer_bytes() == pc + a.tx_pool_bytes() && a.tx_pool_live() == 1);
    let at = a.next_deadline().unwrap(); a.on_timeout(at, 64).unwrap(); let (mut rst_s, mut ret) = (None, None);
    for p in packets(&mut a, at) {
        let s = seg(&p); if s.header.source_port == local.port() { assert!(rst_s.is_none() && s.header.flags & wire::RST != 0); rst_s = Some(s.header.sequence); } else if !s.payload.is_empty() { ret = Some(s.payload.to_vec()); }
    }
    assert_eq!((rst_s, ret.as_deref(), a.connection_exists(client), a.buffer_bytes()), (Some(snd_nxt), Some(b"kept".as_slice()), false, pc + a.tx_pool_bytes()));

    for timeout in [false, true] {
        let (mut a, mut b, _, client, server) = est(); b.write(server, b"unread").unwrap(); pump(&mut a, &mut b, 0);
        assert!(a.write(client, &[7; 1024]) == Ok(1024) && !packets(&mut a, 0).is_empty());
        let before = a.transport_info(client).unwrap(); assert!(before.unacked != 0 && before.notsent_bytes != 0 && before.send_used == 1024);
        let (mut charged, mut now) = (a.buffer_bytes(), 0);
        if !timeout {
            b.abort(server).unwrap(); let rst = packets(&mut b, 0); assert_eq!(rst.len(), 1); deliver(&mut a, 0, rst);
            assert!(a.close_reason(client) == Ok(Some(CloseReason::Reset)) && a.buffer_bytes() < charged);
        } else {
            a.set_user_timeout(client, 1_000_000).unwrap();
            for _ in 0..64 { if a.close_reason(client) != Ok(None) { break; } charged = a.buffer_bytes(); now = a.next_deadline().unwrap(); step_to(&mut a, now); }
            assert!(a.close_reason(client) == Ok(Some(CloseReason::TimedOut)) && a.buffer_bytes() < charged);
        }
        let after = a.transport_info(client).unwrap();
        assert!((after.send_used, after.notsent_bytes) == (0, 0) && after.buffer_charge < before.buffer_charge && a.buffer_bytes() == after.buffer_charge + a.tx_pool_bytes());
        assert_eq!((a.terminal_readable_bytes(client), a.next_deadline(), a.connection_exists(client), a.connection_id(cli_tuple())), (Ok(6), None, true, None));
        let mut bytes = [0; 8]; assert_eq!((a.read_terminal(client, &mut bytes), &bytes[..6]), (Ok(6), b"unread".as_slice()));
        a.release(client).unwrap(); assert!(packets(&mut a, now).is_empty() && !a.connection_exists(client) && a.buffer_bytes() == 0);
    }

    let (mut a, mut b, _, client, server) = est(); b.abort(server).unwrap(); deliver(&mut a, 0, packets(&mut b, 0));
    assert_eq!((a.close_reason(client), a.next_deadline()), (Ok(Some(CloseReason::Reset)), None));
    a.release(client).unwrap(); packets(&mut a, 0); assert!(a.connect(0, local, remote).is_ok());

    let (mut a, mut b, _, id) = endpoints(); let (h, ba) = (hdr(&packets(&mut a, 0)[0]), ip_meta(remote, local));
    a.input(0, ba, &tw_segment(ba, h, 123, h.sequence, wire::ACK, None)).unwrap();
    assert!(hdr(&packets(&mut a, 0)[0]).flags & wire::RST != 0 && a.state(id) == Ok(State::SynSent));
    a.abort(id).unwrap(); a.release(id).unwrap();
    assert!(packets(&mut a, 0).is_empty() && a.next_deadline().is_none() && a.buffer_bytes() == 0 && a.connect(0, local, remote).is_ok());
    b.input(0, ip, &enc(ip, wire::Header { flags: wire::ACK, ..h }, &[], &[])).unwrap();
    assert!(ecn_packet(&mut b, 0).0.connection.is_none() && b.buffer_bytes() == 0 && b.next_deadline().is_none() && b.connect(0, remote, local).is_ok());
    let (mut b, _, old, _, _, _) = time_wait_endpoint(config()); b.abort(old).unwrap(); b.release(old).unwrap();
    assert!(packets(&mut b, 3_000).is_empty() && b.next_deadline().is_none() && b.connect(3_000, remote, local).is_ok());

    let ((mut a, _, _, _), mut b) = (endpoints(), ep(config(), 2)); let l = b.listen(remote, 1).unwrap();
    passive_quote(&mut a, &mut b); let failed = b.connection_id(tuple).unwrap(); b.abort(failed).unwrap(); assert_eq!(b.state(failed), Err(EndpointError::InvalidHandle));
    let other = port_addr(local, local.port() + 1); a.connect(0, other, remote).unwrap(); deliver(&mut b, 0, packets(&mut a, 0));
    assert!(b.connection_id(Tuple { local: remote, remote: other }).is_some() && (b.buffer_bytes(), b.accept(l)) == (connection_charge(&config()), Err(Error::WouldBlock.into())) && b.poll_transmit(0, &mut [0; 1], 1).is_err());
    b.close_listener(l).unwrap(); packets(&mut b, 0); assert_eq!((b.buffer_bytes(), b.next_deadline()), (0, None));

    for rel in [false, true] { for payload in [b"".as_slice(), b"data".as_slice()] {
        let (mut b, l, old, ip, h, _) = time_wait_endpoint(config()); if rel { b.release(old).unwrap(); }
        b.input(4_000, ip, &tw_segment_with_payload(ip, h, h.acknowledgment + 100, 0, wire::SYN, None, payload)).unwrap();
        let cand = b.connection_id(tuple).unwrap(); b.abort(cand).unwrap();
        assert_eq!((b.connection_id(tuple), b.connection_exists(old), b.time_wait_connections(), b.accept(l)), (Some(cand), !rel, 0, Err(Error::WouldBlock.into())));
        assert!(b.poll_transmit(5_000, &mut [0; 1], 1).is_err() && b.connection_id(tuple) == Some(cand));
        let rst = packets(&mut b, 6_000); assert!(rst.len() == 1 && hdr(&rst[0]).flags & wire::RST != 0);
        assert_eq!((b.connection_exists(old), b.connection_exists(cand), b.connection_id(tuple), b.time_wait_connections(), b.next_deadline()), (!rel, false, None, 0, None));
        let repl = b.connect(6_000, tuple.local, tuple.remote).unwrap(); if !rel { b.release(old).unwrap(); } assert_eq!(b.connection_id(tuple), Some(repl));
    } }

    let (mut a, mut b, l, _) = endpoints(); passive_quote(&mut a, &mut b); let child = b.connection_id(tuple).unwrap();
    drain_ev(&mut b); b.shutdown(child).unwrap(); let fin = packets(&mut b, 0);
    assert_eq!((b.state(child), b.accept(l), b.next_event()), (Ok(State::FinWait1), Err(Error::WouldBlock.into()), None));
    let h = hdr(&fin[0]); b.input(1, ip, &tw_segment(ip, h, h.acknowledgment, h.sequence + 1, wire::ACK, None)).unwrap();
    assert_eq!((b.next_event(), b.accept(l)), (Some(Event::Acceptable(l)), Ok(child)));
    let (mut b, l, old, ip, h, _) = time_wait_endpoint(config()); let seq = h.acknowledgment + 100;
    b.input(4_000, ip, &tw_segment(ip, h, seq, 0, wire::SYN, None)).unwrap(); let cand = b.connection_id(tuple).unwrap();
    packets(&mut b, 4_000); b.shutdown(cand).unwrap(); packets(&mut b, 4_000); assert_eq!((b.state(cand), b.accept(l)), (Ok(State::FinWait1), Err(Error::WouldBlock.into())));
    b.input(5_000, ip, &tw_segment(ip, h, seq + 1, 0, wire::RST, None)).unwrap(); packets(&mut b, 5_000);
    assert_eq!((b.connection_id(tuple), b.state(old), b.time_wait_connections(), b.connection_exists(cand)), (None, Ok(State::Closed), 0, false));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc2883#section-4
//= type=test
//= reason=Checksum-invalid endpoint input never reaches the checked-arrival supersession boundary; failed output and corrupt arrival preserve the valid duplicate report for retry.
//# (1) A D-SACK block is only used to report a duplicate contiguous
//# sequence of data received by the receiver in the most recent packet.
fn dsack_rfc5961_restart_and_challenge_budget() {
    let (mut a, mut b, _, client, _) = est_cfg(cfg_with(|c| { c.connection.sack = true; c.connection.delayed_ack_us = 0; }));
    a.write(client, b"duplicate").unwrap(); let data = packets(&mut a, 40); let ((ip, bytes), s) = (&data[0], seg(&data[0]));
    let dup = (s.header.sequence, s.header.sequence.wrapping_add(s.payload.len() as u32));
    b.input(40, *ip, bytes).unwrap(); packets(&mut b, 40); b.input(41, *ip, bytes).unwrap();
    assert_eq!(b.poll_transmit(41, &mut [0; 19], 16), Err(Error::OutputTooSmall.into())); in_drop(&mut b, 42, *ip, &flip_csum(bytes.clone()));
    let rep = packets(&mut b, 42); assert_eq!((data.len(), rep.len(), seg(&rep[0]).options.sack_blocks[0]), (1, 1, Some(dup)));
    //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
    //= type=test
    //= reason=End-to-end restarted SYN-SENT peer receives challenge, emits ACK-derived exact RST, and reestablishes via the SYN retransmission that follows it; retained listener accepts a new connection and data transfers.
    //# A legitimate peer, after restart, would not have a TCB in the synchronized state. Thus, when the ACK arrives, the peer should send a RST segment back with the sequence number derived from the ACK field that caused the RST.
    //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
    //= type=test
    //= reason=End-to-end restarted SYN-SENT peer receives challenge, emits ACK-derived exact RST, and reestablishes via the SYN retransmission that follows it; retained listener accepts a new connection and data transfers.
    //# The local TCP endpoint should then rely on SYN retransmission from the remote end to re-establish the connection.
    let ((_, mut b, l, _, old), (local, remote)) = (est(), addresses());
    let mut a = Endpoint::new(config(), [99; 32], 10, test_policy).unwrap(); let restarted = a.connect(10, local, remote).unwrap();
    let syn = packets(&mut a, 10); let initial_seq = hdr(&syn[0]).sequence; assert!(syn.len() == 1 && hdr(&syn[0]).flags & wire::SYN != 0);
    deliver(&mut b, 10, syn); assert_eq!(b.state(old), Ok(State::Established));
    let ch = packets(&mut b, 10); let p = seg(&ch[0]); assert_eq!((ch.len(), p.header.flags, p.payload.is_empty()), (1, wire::ACK, true));
    let rst_seq = p.header.acknowledgment; deliver(&mut a, 10, ch); assert_eq!(a.state(restarted), Ok(State::SynSent));
    let mut rst = packets(&mut a, 10); let retry = rst.split_off(1); let p = seg(&rst[0]); assert_eq!((rst.len(), p.header.flags, p.header.sequence, p.payload.is_empty()), (1, wire::RST, rst_seq, true));
    deliver(&mut b, 10, rst); assert_eq!(b.state(old), Ok(State::Closed)); b.release(old).unwrap();
    let p = hdr(&retry[0]); assert_eq!((retry.len(), p.flags & wire::SYN, p.sequence), (1, wire::SYN, initial_seq));
    let dl = 10; deliver(&mut b, dl, retry); pump(&mut a, &mut b, dl); let repl = b.accept(l).unwrap();
    assert!(repl != old && (a.state(restarted), b.state(repl)) == (Ok(State::Established), Ok(State::Established)));
    a.write(restarted, b"new incarnation").unwrap(); pump(&mut a, &mut b, dl); read_eq(&mut b, repl, b"new incarnation");
    for iv in [false, true] { assert!(matches!(Endpoint::new(cfg_with(|c| if iv { c.connection.challenge_ack_interval_us = 0; } else { c.connection.challenge_ack_limit = 0; }), [1; 32], 0, test_policy), Err(EndpointError::Connection(Error::InvalidArgument)))); }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
//# While still under discussion, to enable research into this area it is
//# now RECOMMENDED that when generating an <RST>, if the segment causing
//# the <RST> to be generated contains a Timestamps option, the <RST>
//# should also contain a Timestamps option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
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
fn timestamp_privacy_echo_rtt_reactive_reset_tw_offset_and_sharing() {
    use crate::TimestampGranularity::{Microseconds, Milliseconds};
    let ((local, remote), tsval) = (addresses(), |p: &(IpMetadata, Vec<u8>)| seg(p).options.timestamps.unwrap().0);
    let (mut a, mut b, l, client) = pair_cfg(cfg_with(|c| { c.connection.timestamps = true; c.connection.delayed_ack_us = 0; }));
    let syn = packets(&mut a, 1_000).pop().unwrap(); let first = tsval(&syn); assert_ne!(first, 1); b.input(1_000, syn.0, &syn.1).unwrap();
    let syn_ack = packets(&mut b, 2_000).pop().unwrap(); let rep = seg(&syn_ack).options.timestamps.unwrap(); assert!(rep.1 == first && rep.0.wrapping_sub(2) != first.wrapping_sub(1));
    a.input(2_000, syn_ack.0, &syn_ack.1).unwrap(); let ack = packets(&mut a, 2_000).pop().unwrap(); assert_eq!(seg(&ack).options.timestamps.unwrap(), (first.wrapping_add(1), rep.0));
    b.input(2_000, ack.0, &ack.1).unwrap(); b.accept(l).unwrap(); a.connect(2_000, port_addr(local, local.port() + 1), remote).unwrap();
    assert_ne!(tsval(&packets(&mut a, 2_000).pop().unwrap()).wrapping_sub(2), first.wrapping_sub(1));
    a.write(client, b"hello").unwrap(); let data = packets(&mut a, 3_000).pop().unwrap(); b.input(3_500, data.0, &data.1).unwrap();
    let ack = packets(&mut b, 3_500).pop().unwrap(); assert_eq!(seg(&ack).options.timestamps.unwrap().1, first.wrapping_add(2));
    a.input(4_000, ack.0, &ack.1).unwrap(); assert_eq!(a.transport_info(client).unwrap().rtt_us, Some(1_000));

    let h = hdr(&syn);
    for budget in [28, 31, 32] { for fl in [wire::SYN, wire::ACK] {
        let mut e = ep(cfg_with(|c| c.connection.send_ip_payload_limit = budget), 3);
        e.input(1_000, syn.0, &tw_segment(syn.0, h, 123, 456, fl, Some((77, 0)))).unwrap();
        let r = packets(&mut e, 1_000).pop().unwrap(); let s = seg(&r);
        assert_eq!((s.options.timestamps, s.header.flags), (None, if fl == wire::ACK { wire::RST } else { wire::RST | wire::ACK }));
    } }
    for gran in [Milliseconds, Microseconds] { for payload in [b"".as_slice(), b"data".as_slice()] {
        let (mut b, _, old, ip, h, ts) = time_wait_endpoint(cfg_with(|c| { c.connection.timestamps = true; c.connection.timestamp_granularity = gran; }));
        b.input(4_000, ip, &tw_segment(ip, h, h.acknowledgment.wrapping_sub(1), h.sequence, wire::FIN | wire::ACK, Some((ts, 0)))).unwrap();
        let old_v = tsval(&packets(&mut b, 4_000).pop().unwrap());
        b.input(5_000, ip, &tw_segment_with_payload(ip, h, h.acknowledgment.wrapping_add(100), 0, wire::SYN, Some((ts.wrapping_add(1), 0)), payload)).unwrap();
        assert_eq!(b.poll_transmit(5_000, &mut [0; 19], 16), Err(Error::OutputTooSmall.into()));
        let sa = packets(&mut b, 5_000).pop().unwrap(); assert_eq!((tsval(&sa), b.state(old)), (old_v.wrapping_add((1_000 / gran.tick_us()) as u32), Ok(State::Closed)));
    } }

    let cfg = cfg_with(|c| { c.connection.timestamps = true; c.connection.timestamp_granularity = Milliseconds; });
    let (t0, t1, other_p, other_a) = (1_000, 101_000, port_addr(local, local.port() + 1), sa("192.0.2.3:8080"));
    let mut a = ep(cfg.clone(), 1); let id = a.connect(t0, local, remote).unwrap();
    let syn = packets(&mut a, t0).pop().unwrap(); let (v0, h, rip) = (tsval(&syn), hdr(&syn), ip_meta(remote, local));
    a.input(t0, rip, &tw_segment(rip, h, 0, h.sequence.wrapping_add(1), wire::RST | wire::ACK, None)).unwrap();
    assert_eq!(a.state(id), Ok(State::Closed)); a.release(id).unwrap();
    a.connect(t1, local, remote).unwrap(); assert_eq!(tsval(&packets(&mut a, t1).pop().unwrap()), v0.wrapping_add(100));
    a.connect(t1, other_p, remote).unwrap(); let vp = tsval(&packets(&mut a, t1).pop().unwrap());
    a.connect(t1, local, other_a).unwrap(); let va = tsval(&packets(&mut a, t1).pop().unwrap());
    assert!(vp != v0.wrapping_add(100) && va != v0.wrapping_add(100) && vp != va);

    let (mut b, ip, to_srv) = (ep(cfg, 2), ip_meta(local, remote), raw_hdr(remote.port(), local.port(), 0, 0, 0)); b.listen(remote, 4).unwrap();
    b.input(t0, ip, &tw_segment(ip, to_srv, 1_000, 0, wire::SYN, Some((7, 0)))).unwrap(); let s0 = tsval(&packets(&mut b, t0).pop().unwrap());
    b.input(t0, ip, &tw_segment(ip, to_srv, 1_001, 0, wire::RST, None)).unwrap(); assert_eq!(b.connection_id(srv_tuple()), None);
    b.input(t1, ip, &tw_segment(ip, to_srv, 5_000, 0, wire::SYN, Some((9, 0)))).unwrap(); assert_eq!(tsval(&packets(&mut b, t1).pop().unwrap()), s0.wrapping_add(100));
    b.input(t1, ip, &tw_segment(ip, wire::Header { destination_port: other_p.port(), ..to_srv }, 5_000, 0, wire::SYN, Some((9, 0)))).unwrap();
    assert_ne!(tsval(&packets(&mut b, t1).pop().unwrap()), s0.wrapping_add(100));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
//# While still under discussion, to enable research into this area it is
//# now RECOMMENDED that when generating an <RST>, if the segment causing
//# the <RST> to be generated contains a Timestamps option, the <RST>
//# should also contain a Timestamps option.
//= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
//= type=test
//= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
//# In the <RST> segment,
//# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
//# SEG.TSval SHOULD be set to zero.
fn reactive_resets_carry_no_options() {
    let ((local, remote), cfg) = (addresses(), cfg_with(|c| c.connection.timestamps = true));
    let (to_client, to_server, server) = (ip_meta(remote, local), ip_meta(local, remote), raw_hdr(remote.port(), local.port(), 0, 0, 0));
    let bare = |out: &[(IpMetadata, Vec<u8>)], flags, seq, ack| {
        let s = seg(&out[0]);
        assert_eq!((out.len(), out[0].1.len(), s.raw_options.len()), (1, 20, 0));
        assert_eq!((s.header.flags, s.header.sequence, s.header.acknowledgment, s.header.window), (flags, seq, ack, 0));
    };
    for ts in [None, Some((77, 5))] {
        // SYN-SENT: the ACK of a peer whose TIME-WAIT still holds this tuple's previous connection.
        let mut a = ep(cfg.clone(), 1); let id = a.connect(1_000, local, remote).unwrap();
        let syn = hdr(&packets(&mut a, 1_000)[0]); let old = syn.sequence.wrapping_sub(5_000);
        a.input(2_000, to_client, &tw_segment(to_client, syn, 9_000, old, wire::ACK, ts)).unwrap();
        let out = packets(&mut a, 2_000); bare(&out[..1], wire::RST, old, 0); assert_eq!(a.state(id), Ok(State::SynSent));
        let s = seg(&out[1]);
        assert_eq!((out.len(), s.header.flags & wire::SYN, s.header.sequence, s.options.timestamps.is_some()), (2, wire::SYN, syn.sequence, true));
        // CLOSED, then LISTEN.
        let mut b = ep(cfg.clone(), 2);
        b.input(1_000, to_server, &tw_segment(to_server, server, 100, 0, wire::SYN, ts)).unwrap(); bare(&packets(&mut b, 1_000), wire::RST | wire::ACK, 0, 101);
        b.input(1_000, to_server, &tw_segment(to_server, server, 100, 456, wire::ACK, ts)).unwrap(); bare(&packets(&mut b, 1_000), wire::RST, 456, 0);
        b.listen(remote, 4).unwrap();
        b.input(1_000, to_server, &tw_segment(to_server, server, 100, 456, wire::ACK, ts)).unwrap(); bare(&packets(&mut b, 1_000), wire::RST, 456, 0);
    }
    // SYN-RECEIVED with timestamps negotiated.
    let mut b = ep(cfg, 2); b.listen(remote, 4).unwrap();
    b.input(1_000, to_server, &tw_segment(to_server, server, 100, 0, wire::SYN, Some((77, 0)))).unwrap(); let sa = packets(&mut b, 1_000);
    assert!(seg(&sa[0]).options.timestamps.is_some()); let iss = hdr(&sa[0]).sequence;
    b.input(2_000, to_server, &tw_segment(to_server, server, 101, iss, wire::ACK, Some((78, 5)))).unwrap(); bare(&packets(&mut b, 2_000), wire::RST, iss, 0);
}

#[test]
fn refused_syn_connects_without_waiting_or_a_setup_loss_entry() {
    let ((local, remote), cfg) = (addresses(), cfg_with(|c| { c.connection.timestamps = true; c.connection.initial_window = InitialWindow::Iw10; }));
    let (mut a, mut b, l, client) = pair_cfg(cfg); let syn = hdr(&packets(&mut a, 0)[0]);
    a.input(300_000, ip_meta(remote, local), &tw_segment(ip_meta(remote, local), syn, 9_000, syn.sequence.wrapping_sub(5_000), wire::ACK, Some((77, 5)))).unwrap();
    let mut out = packets(&mut a, 300_000); assert_eq!((out.len(), hdr(&out[0]).flags, a.next_deadline()), (2, wire::RST, Some(1_300_000)));
    deliver(&mut b, 300_000, out.split_off(1)); pump(&mut a, &mut b, 300_000); b.accept(l).unwrap();
    assert_eq!((a.state(client), a.setup_loss_cache_len(), a.loss_counters().timeouts), (Ok(State::Established), 0, 0));
    let next = a.connect(300_000, port_addr(local, 40_001), remote).unwrap();
    // Ten segments each; the client's carry the negotiated Timestamps option.
    assert_eq!((a.transport_info(client).unwrap().cwnd, a.transport_info(next).unwrap().cwnd), (520, 640));
}

#[test]
fn pacing_endpoint_budget_and_halfclose() { pacing_endpoint_budget_case(None); }

#[test]
fn general_pacing_endpoint_budget_halfclose_and_saturated_deadline() {
    pacing_endpoint_budget_case(Some(crate::PacingConfig { initial_window_burst: false, max_burst_segments: 1, ..Default::default() }));
    let (start, (local, remote)) = (u64::MAX - 1000, addresses());
    let cfg = cfg_with(|c| { c.connection.timestamps = false; c.connection.delayed_ack_us = 0; c.connection.pacing = Some(PacingConfig { max_bytes_per_second: Some(1), ..Default::default() }); });
    assert!(cfg.connection.keepalive.is_none());
    let (mut a, mut b) = (Endpoint::new(cfg.clone(), [1; 32], start, test_policy).unwrap(), Endpoint::new(cfg, [2; 32], start, test_policy).unwrap());
    let (l, client) = (b.listen(remote, 4).unwrap(), a.connect(start, local, remote).unwrap()); pump(&mut a, &mut b, start); let server = b.accept(l).unwrap();
    a.write(client, &[0x55; 128]).unwrap(); let sent = packets(&mut a, start + 1);
    assert!(sent.len() == 2 && sent.iter().all(|p| seg(p).payload.len() == 64) && a.next_deadline() == Some(u64::MAX));
    deliver(&mut b, u64::MAX, sent); deliver(&mut a, u64::MAX, packets(&mut b, u64::MAX));
    let info = a.transport_info(client).unwrap(); assert_eq!((info.unacked, info.notsent_bytes, info.send_used), (0, 0, 0));
    assert!(!a.on_timeout(u64::MAX, 4).unwrap() && a.next_deadline().is_none() && !a.on_timeout(u64::MAX, 1).unwrap() && packets(&mut a, u64::MAX).is_empty());
    a.write(client, b"new data").unwrap(); assert!(packets(&mut a, u64::MAX).is_empty());
    b.write(server, b"x").unwrap(); deliver(&mut a, u64::MAX, packets(&mut b, u64::MAX));
    let ctrl = packets(&mut a, u64::MAX); let ack = seg(&ctrl[0]);
    assert_eq!((ctrl.len(), ack.header.flags, ack.payload.is_empty(), a.transport_info(client).unwrap().notsent_bytes), (1, wire::ACK, true, 8));
    assert!(packets(&mut a, u64::MAX).is_empty());
}
fn pacing_endpoint_budget_case(pacing: Option<crate::PacingConfig>) {
    for scale in [1, 1000] {
        let cfg = cfg_with(|c| { c.connection.prr = pacing.is_none(); c.connection.pacing = pacing; c.connection.timebase.units_per_second = 1_000_000 * scale; });
        assert!(cfg.connection.prr_pacing); let (mut a, mut b, _, client, server) = est_cfg(cfg);
        a.write(client, &[0x55; 150]).unwrap(); a.shutdown(client).unwrap(); let mut out = [0; 2048];
        let first = a.poll_transmit(100 * scale, &mut out, 1).unwrap().packet.unwrap();
        let s = wire::parse(first.ip, &out[..first.len]).unwrap(); assert_eq!((s.payload.len(), s.header.flags & wire::FIN), (64, 0));
        b.input(100 * scale, first.ip, &out[..first.len]).unwrap(); assert!(a.poll_transmit(100 * scale, &mut out, 1).unwrap().packet.is_none() && !a.has_pending_output());
        let dl = a.next_deadline().unwrap();
        assert!(dl > 100 * scale && !a.on_timeout(dl - 1, 1).unwrap() && a.poll_transmit(dl - 1, &mut out, 1).unwrap().packet.is_none());
        assert!(a.on_timeout(dl, 0).unwrap() && !a.has_pending_output() && !a.on_timeout(dl, 1).unwrap() && a.has_pending_output() && a.poll_transmit(dl, &mut [0; 19], 1).is_err() && a.has_pending_output());
        let second = a.poll_transmit(dl, &mut out, 1).unwrap().packet.unwrap(); assert_eq!(wire::parse(second.ip, &out[..second.len]).unwrap().payload.len(), 64);
        b.input(dl, second.ip, &out[..second.len]).unwrap(); assert!(a.poll_transmit(dl, &mut out, 1).unwrap().packet.is_none());
        let next = a.next_deadline().unwrap(); assert!(next > dl); a.on_timeout(next, 1).unwrap();
        let last = a.poll_transmit(next, &mut out, 1).unwrap().packet.unwrap(); let s = wire::parse(last.ip, &out[..last.len]).unwrap();
        assert!(s.payload.len() == 22 && s.header.flags & wire::FIN != 0); b.input(next, last.ip, &out[..last.len]).unwrap(); pump(&mut a, &mut b, next);
        assert_eq!((a.state(client), b.state(server)), (Ok(State::FinWait2), Ok(State::CloseWait)));
        read_eq(&mut b, server, &[0x55; 150]); b.write(server, b"x").unwrap(); pump(&mut a, &mut b, next); b.shutdown(server).unwrap(); pump(&mut a, &mut b, next);
        assert_eq!((a.state(client), b.state(server)), (Ok(State::TimeWait), Ok(State::Closed)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
//= type=test
//= reason=Both ends have closed, and the peer has forgotten the connection. It answers a second ACK of its FIN with a reset, which ends TIME-WAIT and does not turn the normal close into an abort.
//# If the RST bit is set, then enter the CLOSED state, delete
//# the TCB, and return.
#[test]
fn a_reset_in_time_wait_leaves_the_normal_close_and_what_is_unread() {
    for fin_comes_twice in [false, true] {
        let (mut a, mut b, _, c, s) = est(); a.shutdown(c).unwrap(); pump(&mut a, &mut b, 1_000);
        b.write(s, b"last").unwrap(); b.shutdown(s).unwrap();
        let last = packets(&mut b, 2_000); assert_eq!((last.len(), hdr(&last[0]).flags & wire::FIN), (1, wire::FIN));
        deliver(&mut a, 2_000, last.clone()); let mut acks = packets(&mut a, 2_000);
        assert_eq!((acks.len(), a.state(c)), (1, Ok(State::TimeWait)));
        // The network repeats the FIN, which gets an ACK of its own, or the ACK.
        if fin_comes_twice { deliver(&mut a, 2_100, last); acks.extend(packets(&mut a, 2_100)); } else { acks.extend(acks.clone()); }
        assert_eq!(acks.len(), 2);
        deliver(&mut b, 3_000, acks); let reset = packets(&mut b, 3_000);
        assert_eq!((b.state(s), b.close_reason(s), reset.len(), hdr(&reset[0]).flags), (Ok(State::Closed), Ok(Some(CloseReason::Normal)), 1, wire::RST));
        assert!(has_ev(&mut a, |e| matches!(e, Event::Connection(id, ev) if *id == c && ev.half_closed && ev.closed == Some(CloseReason::Normal))));
        deliver(&mut a, 4_000, reset);
        assert_eq!((a.state(c), a.close_reason(c), a.time_wait_connections(), a.next_deadline()), (Ok(State::Closed), Ok(Some(CloseReason::Normal)), 0, None));
        assert!(!has_ev(&mut a, |e| matches!(e, Event::Connection(_, ev) if ev.closed.is_some())), "closed once");
        read_eq(&mut a, c, b"last"); assert_eq!(a.read(c, &mut [0; 16]), Ok(0));
        a.release(c).unwrap(); assert!(packets(&mut a, 4_000).is_empty() && !a.connection_exists(c) && a.buffer_bytes() == 0);
    }
}

#[test]
fn buffer_quotas_inheritance_cork_lowat_admission_pmtud_and_autocork() {
    let ((local, remote), (mut a, mut b, _, client, server), payload) = (addresses(), est(), vec![42; 512]);
    assert_eq!(a.write(client, &payload), Ok(512)); let orig = a.buffer_bytes();
    assert_eq!(orig, connection_charge(&config()) + first_write_charge(&config(), 512));
    a.set_buffer_capacities(client, 128, 128).unwrap(); assert_eq!((a.buffer_capacities(client), a.buffer_bytes(), a.write(client, b"!")), (Ok((128, 128)), orig, Err(Error::WouldBlock.into())));
    a.set_buffer_capacities(client, 2048, 2048).unwrap(); assert!(a.buffer_bytes() == orig && matches!(a.next_event(), Some(Event::Connection(id, e)) if id == client && e.writable));
    a.set_buffer_capacities(client, 128, 128).unwrap(); crate::allocation_tests::fail_after(0, || a.set_buffer_capacities(client, 4096, 4096)).unwrap();
    let info = a.transport_info(client).unwrap(); assert_eq!((a.buffer_bytes(), info.send_used, a.buffer_bytes()), (info.buffer_charge + a.tx_pool_bytes(), 512, orig));
    assert_eq!(a.set_buffer_capacities(client, 1 << 30, 1), Err(Error::InvalidArgument.into()));
    a.set_buffer_capacities(client, 1 << 29, 1 << 29).unwrap(); assert_eq!(a.buffer_bytes(), orig);
    a.set_buffer_capacities(client, 128, 128).unwrap(); assert_eq!(a.buffer_capacities(client), Ok((128, 128)));
    pump(&mut a, &mut b, 0); read_eq(&mut b, server, &payload); assert!(a.transport_info(client).unwrap().buffer_charge > 0);
    a.abort(client).unwrap(); assert_eq!(a.transport_info(client).unwrap().buffer_charge, 0);
    a.release(client).unwrap(); assert!(a.connection_exists(client) && a.buffer_bytes() == a.tx_pool_bytes());
    packets(&mut a, 0); assert!(!a.connection_exists(client) && a.buffer_bytes() == 0);

    let charge = connection_charge(&config()); let mut lim = ep(cfg_with(|c| { c.preallocate_connections = 1; c.max_buffer_bytes = charge + reserve_for(c, 1); }), 1);
    for alloc in 0..3 { assert_eq!((crate::allocation_tests::fail_after(alloc, || lim.connect(0, local, remote)), lim.buffer_bytes(), lim.connection_id(cli_tuple())), (Err(Error::NoMemory.into()), 0, None)); }
    for rx in [32, 1024] { let id = lim.connect_with_buffer_capacities(0, local, remote, 32, rx).unwrap(); assert_eq!((lim.buffer_capacities(id), lim.buffer_bytes()), (Ok((32, rx)), charge)); abort_rel(&mut lim, id, 0); assert_eq!(lim.buffer_bytes(), 0); }
    let big = cfg_with(|c| { c.preallocate_connections = 1; c.max_buffer_bytes = 1 << 20; });
    let (mut a, mut b) = (ep(big.clone(), 1), ep(big, 2)); let l = b.listen(remote, 2).unwrap();
    b.set_listener_buffer_capacities(l, 4096, 131072).unwrap(); assert_eq!(b.listener_buffer_capacities(l), Ok((4096, 131072)));
    let client = a.connect_with_buffer_capacities(0, local, remote, 2048, 262144).unwrap();
    let syn = packets(&mut a, 0); assert_eq!(seg(&syn[0]).options.window_scale, Some(3)); deliver(&mut b, 0, syn);
    let child = b.connection_id(srv_tuple()).unwrap(); assert_eq!(b.buffer_capacities(child), Ok((4096, 131072)));
    b.set_listener_buffer_capacities(l, 8192, 4096).unwrap(); let sa_p = packets(&mut b, 0); assert_eq!(seg(&sa_p[0]).options.window_scale, Some(2));
    deliver(&mut a, 0, sa_p); pump(&mut a, &mut b, 0);
    assert_eq!((b.accept(l), b.buffer_capacities(child), a.buffer_capacities(client), b.buffer_bytes()), (Ok(child), Ok((4096, 131072)), Ok((2048, 262144)), charge_of(&b, child)));
    b.close_listener(l).unwrap();
    assert_eq!((b.set_listener_send_buffer(l, 0), b.set_listener_receive_buffer(l, 0)), (Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle)));

    let (mut a, mut b, _, client, server) = est(); a.set_cork(client, true).unwrap(); a.write_with_options(client, b"abc", true, true).unwrap();
    assert!(packets(&mut a, 0).is_empty() && a.next_deadline() == Some(200_000)); let ch = a.buffer_bytes();
    a.write_with_options(client, b"de", true, true).unwrap(); let first = packets(&mut a, 0); assert_eq!((first.len(), seg(&first[0]).payload), (1, &b"abc"[..]));
    deliver(&mut b, 0, first); assert_eq!(a.buffer_bytes(), ch); a.set_nagle(client, false).unwrap(); assert_eq!(a.poll_transmit(0, &mut [0; 21], 16), Err(Error::OutputTooSmall.into()));
    let fl = packets(&mut a, 0); assert_eq!((fl.len(), seg(&fl[0]).payload), (1, &b"de"[..])); deliver(&mut b, 0, fl);
    a.write(client, b"fg").unwrap(); assert!(packets(&mut a, 0).is_empty() && a.next_deadline() == Some(200_000) && !a.on_timeout(199_999, 16).unwrap() && packets(&mut a, 199_999).is_empty() && !a.on_timeout(200_000, 16).unwrap());
    let ex = packets(&mut a, 200_000); assert_eq!((ex.len(), seg(&ex[0]).payload), (1, &b"fg"[..])); deliver(&mut b, 200_000, ex); read_eq(&mut b, server, b"abcdefg");
    a.write_with_options(client, b"hi", true, false).unwrap(); assert!(packets(&mut a, 200_000).is_empty());
    a.set_cork(client, false).unwrap(); let unc = packets(&mut a, 200_000); assert_eq!((unc.len(), seg(&unc[0]).payload), (1, &b"hi"[..]));

    let (mut a, _, _, client, _) = est(); a.set_buffer_capacities(client, 32, 32).unwrap(); a.set_cork(client, true).unwrap(); let ch = a.buffer_bytes();
    assert_eq!((a.send_admission_room(client, Some(24)), a.write_with_options_and_notsent_lowat(client, &[1; 40], true, true, Some(24))), (Ok(24), Ok(24)));
    let ch = ch + first_write_charge(&config(), 24);
    assert_eq!((a.buffer_bytes(), a.send_admission_room(client, Some(24)), a.write_with_options_and_notsent_lowat(client, b"x", true, false, Some(24)), a.buffer_bytes()), (ch, Ok(0), Err(Error::WouldBlock.into()), ch));
    a.set_buffer_capacities(client, 64, 32).unwrap(); assert_eq!(a.send_admission_room(client, Some(24)), Ok(0)); let ch = a.buffer_bytes();
    assert_eq!((a.write_with_options_and_notsent_lowat(client, &[2; 16], true, false, None), a.write_with_options_and_notsent_lowat(client, &[3; 32], true, false, Some(u32::MAX)), a.buffer_bytes()), (Ok(16), Ok(24), ch));

    let ((mut a, _, _, client, _), req) = (est(), TxTimestampRequest { cookie: 1, scheduled: true, software_transmit: true, hardware_transmit: false, acknowledged: true });
    assert_eq!(a.check_write_admission(client, None, req), Err(Error::WouldBlock.into()));
    a.set_tx_timestamp_capacity(client, 3).unwrap(); a.set_buffer_capacities(client, 32, 32).unwrap();
    let before = a.buffer_bytes(); assert_eq!(a.prepare_write_admission(client, 32, None, req), Ok(32));
    let ch = a.buffer_bytes(); assert_eq!(ch, before + first_write_charge(&config(), 32));
    crate::allocation_tests::fail_after(0, || assert_eq!((a.check_write_admission(client, None, req), a.write_with_timestamp(client, &[1; 32], false, false, None, req)), (Ok(32), Ok(32))));
    assert_eq!((a.buffer_bytes(), a.check_write_admission(client, None, req)), (ch, Err(Error::WouldBlock.into())));
    a.shutdown(client).unwrap(); assert_eq!(a.check_write_admission(client, None, req), Err(Error::InvalidState.into()));

    let (mut a, mut b, _, id) = pair_cfg(cfg_with(|c| { c.connection.mss = 1460; c.connection.send_capacity = 32_768; c.connection.receive_capacity = 32_768; c.connection.pmtud = Some(PmtudConfig::new(1500)); }));
    pump(&mut a, &mut b, 1); assert_eq!(a.path_mtu_info(id).unwrap().unwrap().current_mtu, 1500);
    a.write(id, &[1; 1460]).unwrap(); let out = packets(&mut a, 2); let (seq, sz) = (hdr(&out[0]).sequence, out[0].1.len() as u32 + 20);
    assert!(!a.pmtu_feedback(3, srv_tuple(), seq, sz, 20, 508).unwrap() && a.pmtu_feedback(3, cli_tuple(), seq, sz, 20, 508).unwrap() && a.path_mtu_info(id).unwrap().unwrap().current_mtu == 508);
    a.set_first_hop_mtu(4, id, 9000).unwrap(); let pi = a.path_mtu_info(id).unwrap().unwrap();
    assert!((pi.current_mtu, pi.first_hop_mtu) == (508, 9000) && a.set_first_hop_mtu(4, id, 67).is_err() && packets(&mut a, 5).iter().all(|(_, bs)| bs.len() + 20 <= 508) && endpoints().0.path_mtu_info(id) == Ok(None));

    let (mut a, mut b, _, client, _) = est(); let cork = |a: &Endpoint, g: (usize, usize)| a.should_autocork(client, g.0, g.1).unwrap();
    assert!(!cork(&a, (0, 0)) && a.write(client, &[1; 10]) == Ok(10) && !cork(&a, (0, 0)));
    let sent = packets(&mut a, 0); assert!(sent.len() == 1 && a.write(client, &[2; 10]) == Ok(10) && cork(&a, (0, 0)) && cork(&a, (65_000, 64)) && a.write(client, &[3; 590]) == Ok(590) && !cork(&a, (0, 0)) && !cork(&a, (65_000, 64)));
    deliver(&mut b, 0, sent); pump(&mut a, &mut b, 0); assert!(!cork(&a, (65_000, 64)) && a.write(client, &[4; 10]) == Ok(10)); packets(&mut a, 0);
    assert!(a.write_with_timestamp(client, &[5; 5], false, true, None, TxTimestampRequest::default()) == Ok(5) && !cork(&a, (0, 0)) && a.write(client, &[6; 5]) == Ok(5) && cork(&a, (0, 0)));
    a.shutdown(client).unwrap(); assert!(!cork(&a, (0, 0)));
    let (mut a, mut b) = (ep(cfg_with(|c| c.autocorking = false), 1), ep(config(), 2));
    let (l, client) = (b.listen(remote, 4).unwrap(), a.connect(0, local, remote).unwrap()); pump(&mut a, &mut b, 0); b.accept(l).unwrap();
    assert_eq!(a.write(client, &[1; 10]), Ok(10)); packets(&mut a, 0); assert!(a.write(client, &[2; 10]) == Ok(10) && !a.should_autocork(client, 0, 0).unwrap());
}

// The device reports a timestamp while it doesn't take the connection's next frame.
#[test]
fn a_connection_whose_output_is_reserved_reports_its_events_at_once() {
    let (mut a, mut b, _, client, _) = est();
    a.set_tx_timestamp_capacity(client, 1).unwrap();
    let request = TxTimestampRequest { cookie: 1, hardware_transmit: true, ..Default::default() };
    a.write_with_timestamp(client, b"x", false, false, None, request).unwrap();
    let (sent, bytes) = poll_one(&mut a, 1).unwrap();
    b.input(1, sent.ip, &bytes).unwrap();
    pump(&mut a, &mut b, 2);
    a.write(client, b"y").unwrap();
    a.enable_output_reservations().unwrap();
    assert!(a.poll_reserved_transmit(4, &mut [0; 2048], 64).unwrap().1.is_some() && a.is_output_reserved(client));
    drain_ev(&mut a);
    a.report_tx_timestamp(sent.tx_timestamp.unwrap(), TxTimestampSource::Hardware, 7, TxTimestampClock::RealtimeNanoseconds).unwrap();
    assert!(has_ev(&mut a, |ev| matches!(ev, Event::Connection(id, e) if *id == client && e.tx_timestamps)));
}

#[test]
fn tx_and_rx_timestamp_lifecycle_validation_and_listener_inheritance() {
    use {TxTimestampClock as Clk, TxTimestampOutcome as Out, TxTimestampSource as Src, TxTimestampStage as Stg};
    let ((local, remote), (mut a, mut b, _, client, _)) = (addresses(), est());
    let req = |cookie| TxTimestampRequest { cookie, scheduled: true, software_transmit: true, hardware_transmit: true, acknowledged: true };
    assert_eq!(a.write_with_timestamp(client, b"ab", true, false, None, req(1)), Err(Error::WouldBlock.into()));
    a.set_tx_timestamp_capacity(client, 8).unwrap(); assert_eq!(a.prepare_write_admission(client, 4, None, req(1)), Ok(4));
    for (ck, bs, more) in [(1, &b"ab"[..], true), (2, &b"cd"[..], false)] { crate::allocation_tests::fail_after(0, || assert_eq!(a.write_with_timestamp(client, bs, more, false, None, req(ck)), Ok(2))); }
    let (tx, bytes) = poll_one(&mut a, 100).unwrap(); let tok = tx.tx_timestamp.unwrap();
    assert_eq!((tok.connection(), tok.stream_range()), (client, TxStreamRange { start: 0, end: 4 }));
    for ck in [1, 2] { let ev = a.next_tx_timestamp(client).unwrap().unwrap(); assert_eq!((ev.cookie, ev.target, ev.stage, ev.outcome), (ck, ck * 2 - 1, Stg::Scheduled, Out::Recorded { value: 100, clock: Clk::CallerTicks(CallerTimebase::default()) })); }
    assert!(a.next_tx_timestamp(client) == Ok(None) && poll_one(&mut a, 101).is_none() && a.next_tx_timestamp(client) == Ok(None));
    b.input(102, tx.ip, &bytes).unwrap(); tick(&mut a, &mut b, 300_000); assert_eq!(a.acknowledged(client), Ok(4));
    for ck in [1, 2] { let ev = a.next_tx_timestamp(client).unwrap().unwrap(); assert_eq!((ev.cookie, ev.stage, ev.outcome), (ck, Stg::Acknowledged, Out::Recorded { value: 300_000, clock: Clk::CallerTicks(CallerTimebase::default()) })); }
    let (dl, info) = (a.next_deadline(), a.transport_info(client).unwrap()); assert_eq!(a.next_tx_timestamp(client), Ok(None));
    assert_eq!((a.report_tx_timestamp(tok, Src::Hardware, 1, Clk::DeviceTicks { identity: 42, units_per_second: Some(0) }), a.report_tx_timestamp(tok, Src::Software, 1, Clk::CallerTicks(CallerTimebase::default()))), (Err(Error::InvalidArgument.into()), Err(Error::InvalidArgument.into())));
    for (src, clk, val) in [(Src::Software, Clk::RealtimeNanoseconds, 7), (Src::Hardware, Clk::DeviceTicks { identity: 42, units_per_second: None }, u64::MAX)] {
        crate::allocation_tests::fail_after(0, || a.report_tx_timestamp(tok, src, val, clk)).unwrap(); a.report_tx_timestamp(tok, src, val - 1, clk).unwrap();
        for ck in [1, 2] { let ev = a.next_tx_timestamp(client).unwrap().unwrap(); assert_eq!((ev.cookie, ev.stage, ev.source, ev.outcome), (ck, Stg::Transmit, src, Out::Recorded { value: val, clock: clk })); }
        a.report_tx_timestamp(tok, src, val, clk).unwrap(); assert_eq!(a.next_tx_timestamp(client), Ok(None));
    }
    assert_eq!((a.next_deadline(), a.transport_info(client).unwrap()), (dl, info)); a.set_tx_timestamp_capacity(client, 0).unwrap();

    for drain in [false, true] {
        let (mut a, _, _, client, _) = est(); assert!(a.buffer_bytes() > 0); a.set_tx_timestamp_capacity(client, 3).unwrap();
        a.write_with_timestamp(client, b"abc", false, false, None, TxTimestampRequest { cookie: 99, software_transmit: true, hardware_transmit: true, acknowledged: true, ..Default::default() }).unwrap();
        let tok = poll_one(&mut a, 1).unwrap().0.tx_timestamp.unwrap(); a.abort(client).unwrap();
        if drain { for _ in 0..3 { let ev = a.next_tx_timestamp(client).unwrap().unwrap(); assert_eq!((ev.cookie, ev.outcome), (99, Out::Cancelled)); } }
        a.release(client).unwrap();
        assert_eq!((a.buffer_bytes(), a.next_tx_timestamp(client), a.report_tx_timestamp(tok, Src::Hardware, 99, Clk::RealtimeNanoseconds)), (a.tx_pool_bytes(), Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle)));
        assert!(poll_one(&mut a, 2).unwrap().0.tx_timestamp.is_none() && !a.connection_exists(client));
        let repl = a.connect(2, local, remote).unwrap(); assert_ne!(repl, client); a.set_tx_timestamp_capacity(repl, 1).unwrap();
        a.write_with_timestamp(repl, b"abc", false, false, None, TxTimestampRequest { cookie: 100, hardware_transmit: true, ..Default::default() }).unwrap();
        assert_eq!((a.report_tx_timestamp(tok, Src::Hardware, 100, Clk::RealtimeNanoseconds), a.next_tx_timestamp(repl)), (Err(EndpointError::InvalidHandle), Ok(None)));
        a.cancel_tx_timestamps(repl).unwrap(); assert_eq!((a.next_tx_timestamp(repl).unwrap().unwrap().cookie, a.next_tx_timestamp(repl)), (100, Ok(None)));
    }
    for units in [1_000_000, 1_000_000_000] {
        let (scale, cfg) = (units / 1_000_000, cfg_with(|c| c.connection.timebase.units_per_second = units));
        let (mut a, mut b, _, client, server) = est_cfg(cfg.clone()); a.set_tx_timestamp_capacity(client, 3).unwrap();
        a.write_with_timestamp(client, b"abcd", false, false, None, TxTimestampRequest { cookie: 1, scheduled: true, hardware_transmit: true, acknowledged: true, ..Default::default() }).unwrap();
        let t1 = poll_one(&mut a, 100 * scale).unwrap().0.tx_timestamp.unwrap(); let retry_at = a.next_deadline().unwrap(); a.on_timeout(retry_at, 16).unwrap();
        let (retry, bytes) = poll_one(&mut a, retry_at).unwrap(); let rt = retry.tx_timestamp.unwrap();
        assert_eq!((t1, rt.stream_range(), a.next_tx_timestamp(client).unwrap().unwrap().outcome, a.next_tx_timestamp(client)), (rt, TxStreamRange { start: 0, end: 4 }, Out::Recorded { value: 100 * scale, clock: Clk::CallerTicks(cfg.connection.timebase) }, Ok(None)));
        b.input(retry_at, retry.ip, &bytes).unwrap(); let ack_at = retry_at + 300_000 * scale; tick(&mut a, &mut b, ack_at);
        assert_eq!(a.next_tx_timestamp(client).unwrap().unwrap().stage, Stg::Acknowledged); a.shutdown(client).unwrap(); pump(&mut a, &mut b, ack_at);
        assert_eq!((a.state(client), a.next_tx_timestamp(client), b.read(server, &mut [0; 4])), (Ok(State::FinWait2), Ok(None), Ok(4)));
        b.shutdown(server).unwrap(); pump(&mut a, &mut b, ack_at); assert_eq!(a.state(client), Ok(State::TimeWait));
        let ev = a.next_tx_timestamp(client).unwrap().unwrap(); assert_eq!((ev.stage, ev.source, ev.outcome), (Stg::Transmit, Src::Hardware, Out::Cancelled));
        a.report_tx_timestamp(rt, Src::Hardware, 10, Clk::DeviceTicks { identity: 7, units_per_second: Some(100) }).unwrap();
        assert_eq!(a.next_tx_timestamp(client), Ok(None)); a.set_tx_timestamp_capacity(client, 0).unwrap();
    }

    let (mut a, mut b, _, client, server) = est(); b.set_rx_timestamp_capacity(server, 4).unwrap();
    a.write(client, b"abcdef").unwrap(); let (tx, bytes) = poll_one(&mut a, 1).unwrap();
    let stamp = RxTimestamp { value: u64::MAX, clock: TimestampClock::DeviceTicks { identity: 7, units_per_second: None } };
    let (ts, before) = (RxPacketTimestamps { software: None, hardware: Some(stamp) }, b.rx_timestamp_status(server).unwrap());
    for inv in [RxPacketTimestamps { hardware: Some(RxTimestamp { clock: TimestampClock::CallerTicks(CallerTimebase::default()), ..stamp }), ..Default::default() }, RxPacketTimestamps { software: Some(RxTimestamp { clock: TimestampClock::CallerTicks(CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() }), ..stamp }), ..Default::default() }, RxPacketTimestamps { hardware: Some(RxTimestamp { clock: TimestampClock::DeviceTicks { identity: 7, units_per_second: Some(0) }, ..stamp }), ..Default::default() }] {
        assert_eq!(b.input_with_timestamps(100, tx.ip, 0, Ipv4Options::default(), &bytes, inv), Err(Error::InvalidArgument.into()));
    }
    assert_eq!((in_ts(&mut b, 2, tx.ip, &flip_csum(bytes.clone()), ts), in_ts(&mut b, 3, tx.ip, &bytes[..19], ts)), (InputDisposition::Dropped, InputDisposition::Dropped));
    let s = wire::parse(tx.ip, &bytes).unwrap();
    in_ts(&mut b, 4, tx.ip, &enc(tx.ip, wire::Header { destination_port: s.header.destination_port + 1, ..s.header }, &[], s.payload), ts);
    assert_eq!((b.rx_timestamp_status(server).unwrap(), b.peek_rx_timestamps(server, 1)), (before, Err(Error::InvalidArgument.into())));
    let meta = b.rx_timestamp_storage(server); in_ts(&mut b, 5, tx.ip, &bytes, ts); assert_eq!(b.rx_timestamp_storage(server), meta);
    let info = b.peek_rx_timestamps(server, 6).unwrap().unwrap(); assert_eq!((info.start, info.end, info.timestamps, b.peek_rx_timestamps(server, 7)), (0, 6, ts, Err(Error::InvalidArgument.into())));
    let (dl, mut peek) = (b.next_deadline(), [0; 4]);
    for _ in 0..2 { assert_eq!((b.peek(server, &mut peek), &peek, b.peek_rx_timestamps(server, 4).unwrap().unwrap().timestamps), (Ok(4), b"abcd", ts)); }
    assert_eq!((b.next_deadline(), b.read(server, &mut peek), b.peek_rx_timestamps(server, 2).unwrap().unwrap().start, b.read(server, &mut peek), b.rx_timestamp_status(server).unwrap().retained_ranges), (dl, Ok(4), 4, Ok(2), 0));
    a.write(client, b"gh").unwrap(); let (tx, bytes) = poll_one(&mut a, 6).unwrap();
    let sw = RxPacketTimestamps { software: Some(RxTimestamp { value: 999, clock: TimestampClock::CallerTicks(CallerTimebase::default()) }), hardware: None };
    in_ts(&mut b, 6, tx.ip, &bytes, sw); assert_eq!(b.peek_rx_timestamps(server, 2).unwrap().unwrap().timestamps, sw);
    b.abort(server).unwrap(); let ch = b.buffer_bytes(); b.release(server).unwrap();
    assert!(b.buffer_bytes() < ch && a.send_progress(client).unwrap().acknowledged == a.acknowledged(client).unwrap());
    assert_eq!((b.rx_timestamp_status(server), b.peek_rx_timestamps(server, 1), b.send_progress(server)), (Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle)));

    let (mut b, ip, tuple) = (ep(config(), 2), ip_meta(local, remote), srv_tuple()); let l = b.listen(remote, 4).unwrap(); assert_eq!(b.listener_rx_timestamp_capacity(l), Ok(0));
    let ch = b.buffer_bytes(); crate::allocation_tests::fail_after(0, || b.set_listener_rx_timestamp_capacity(l, 4)).unwrap(); assert_eq!(b.buffer_bytes(), ch);
    let syn_h = wire::Header { window: 64, ..raw_hdr(local.port(), remote.port(), u32::MAX - 2, 0, wire::SYN) }; let syn = enc(ip, syn_h, &[], b"abc");
    let stp = |v| RxPacketTimestamps { software: Some(RxTimestamp { value: v, clock: TimestampClock::RealtimeNanoseconds }), hardware: Some(RxTimestamp { value: v + 10, clock: TimestampClock::DeviceTicks { identity: 3, units_per_second: None } }) };
    in_ts(&mut b, 1, ip, &syn, stp(1)); let child = b.connection_id(tuple).unwrap(); let st = b.rx_timestamp_status(child).unwrap();
    assert_eq!((b.state(child), st.capacity, st.retained_ranges, b.peek_rx_timestamps(child, 3)), (Ok(State::SynReceived), 4, 1, Err(Error::InvalidArgument.into())));
    b.set_listener_rx_timestamp_capacity(l, 1).unwrap(); let sa_h = tx_seg(&poll_one(&mut b, 2).unwrap()).header; assert_eq!(sa_h.acknowledgment, u32::MAX - 1);
    in_ts(&mut b, 3, ip, &syn, stp(9)); assert_eq!((b.connection_id(tuple), b.rx_timestamp_status(child).unwrap().capacity), (Some(child), 4));
    in_ts(&mut b, 4, ip, &enc(ip, wire::Header { sequence: sa_h.acknowledgment, acknowledgment: sa_h.sequence.wrapping_add(1), flags: wire::ACK, ..syn_h }, &[], b"XXXde"), stp(2));
    assert_eq!((b.state(child), b.rx_timestamp_status(child).unwrap().retained_ranges, b.peek_rx_timestamps(child, 3).unwrap().unwrap().timestamps, b.peek_rx_timestamps(child, 5).unwrap().unwrap().timestamps), (Ok(State::Established), 2, stp(1), stp(2)));
    let mut ret = [0; 5]; assert_eq!((b.peek(child, &mut ret), &ret, b.accept(l)), (Ok(5), b"abcde", Ok(child)));
    let next_h = wire::Header { source_port: local.port() + 1, sequence: 10, ..syn_h };
    in_ts(&mut b, 5, ip, &enc(ip, next_h, &[], b"x"), stp(3));
    assert_eq!(b.rx_timestamp_status(b.connection_id(Tuple { local: remote, remote: port_addr(local, local.port() + 1) }).unwrap()).unwrap().capacity, 1);
    b.close_listener(l).unwrap(); packets(&mut b, 6);
    assert_eq!((b.state(child), b.peek_rx_timestamps(child, 3).unwrap().unwrap().timestamps, b.set_listener_rx_timestamp_capacity(l, 8)), (Ok(State::Established), stp(1), Err(EndpointError::InvalidHandle)));
    let repl = b.listen(remote, 4).unwrap(); assert!(repl != l && b.listener_rx_timestamp_capacity(repl) == Ok(0));
    in_ts(&mut b, 7, ip, &enc(ip, wire::Header { source_port: local.port() + 2, ..next_h }, &[], b"z"), stp(4));
    let st = b.rx_timestamp_status(b.connection_id(Tuple { local: remote, remote: port_addr(local, local.port() + 2) }).unwrap()).unwrap();
    assert_eq!((st.capacity, st.retained_ranges), (0, 0)); read_eq(&mut b, child, b"abcde");

    let (mut b, l, old, ip, header, _) = time_wait_endpoint(config()); b.set_listener_rx_timestamp_capacity(l, 3).unwrap();
    in_ok(&mut b, 4_000, ip, &tw_segment(ip, header, header.acknowledgment.wrapping_add(100), 0, wire::SYN, None));
    let child = b.connection_id(tuple).unwrap();
    assert!(child != old && b.rx_timestamp_status(old).unwrap().capacity == 0 && b.rx_timestamp_status(child).unwrap().capacity == 3);
    b.set_listener_rx_timestamp_capacity(l, 0).unwrap(); assert_eq!(b.rx_timestamp_status(child).unwrap().capacity, 3);

    let (mut a, mut b, lb, ca) = endpoints(); let la = a.listen(local, 4).unwrap();
    a.set_listener_rx_timestamp_capacity(la, 4).unwrap(); b.set_listener_rx_timestamp_capacity(lb, 3).unwrap();
    let cb = b.connect(0, remote, local).unwrap(); a.set_rx_timestamp_capacity(ca, 1).unwrap(); pump(&mut a, &mut b, 0);
    assert_eq!((a.state(ca), b.state(cb), a.rx_timestamp_status(ca).unwrap().capacity, b.rx_timestamp_status(cb).unwrap().capacity), (Ok(State::Established), Ok(State::Established), 1, 0));
}

#[test]
fn close_in_syn_sent_elicits_rst_on_delayed_syn_ack() {
    for ipv6 in [false, true] {
        let (local, remote) = if ipv6 {
            (sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:8080"))
        } else {
            addresses()
        };
        let (tuple, incoming) = (Tuple { local, remote }, ip_meta(remote, local));
        for abort_with_ack in [false, true] {
            for release_before_syn_ack in [false, true] {
                for with_ts in [false, true] {
                    let mut a = ep(
                        cfg_with(|c| {
                            c.connection.timestamps = true;
                            c.connection.abort_with_ack = abort_with_ack;
                        }),
                        1,
                    );
                    let client = a.connect(0, local, remote).unwrap();
                    assert_eq!(a.state(client), Ok(State::SynSent));
                    let syn_pkts = packets(&mut a, 0);
                    assert_eq!(syn_pkts.len(), 1);
                    let syn = seg(&syn_pkts[0]);
                    assert_eq!(syn.header.flags & (wire::SYN | wire::ACK | wire::RST | wire::FIN), wire::SYN);
                    let (iss, syn_ts) = (syn.header.sequence, syn.options.timestamps.unwrap().0);

                    // Calling close() in SYN_SENT terminates locally without emitting FIN or RST.
                    a.close(client).unwrap();
                    assert_eq!(
                        (a.state(client), a.close_reason(client), a.connection_id(tuple), a.next_deadline()),
                        (Ok(State::Closed), Ok(Some(CloseReason::Normal)), None, None)
                    );
                    assert!(packets(&mut a, 0).is_empty());
                    if release_before_syn_ack {
                        a.release(client).unwrap();
                        assert!(!a.connection_exists(client) && a.buffer_bytes() == 0);
                    }

                    // A delayed in-flight peer SYN-ACK arriving after close() elicits a bare RST (no ACK).
                    let peer_ts = 0x1020_3040u32;
                    let mut opts = vec![2, 4, 5, 180, 1, 3, 3, 7];
                    if with_ts {
                        opts.extend_from_slice(&[1, 1, 8, 10]);
                        opts.extend_from_slice(&peer_ts.to_be_bytes());
                        opts.extend_from_slice(&syn_ts.to_be_bytes());
                    }
                    let syn_ack = enc(
                        incoming,
                        wire::Header {
                            source_port: remote.port(),
                            destination_port: local.port(),
                            sequence: 0x55aa_0001,
                            acknowledgment: iss.wrapping_add(1),
                            flags: wire::SYN | wire::ACK,
                            ae: false, window: 32_000,
                            urgent_pointer: 0,
                        },
                        &opts,
                        &[],
                    );
                    in_drop(&mut a, 100_000, incoming, &syn_ack);
                    let out = packets(&mut a, 100_000);
                    assert_eq!(out.len(), 1);
                    let rst = seg(&out[0]);
                    assert_eq!(
                        (
                            rst.header.source_port,
                            rst.header.destination_port,
                            rst.header.flags,
                            rst.header.sequence,
                            rst.header.acknowledgment,
                            rst.header.window,
                            rst.payload.is_empty(),
                            rst.options.timestamps,
                        ),
                        (
                            local.port(),
                            remote.port(),
                            wire::RST,
                            iss.wrapping_add(1),
                            0,
                            0,
                            true,
                            None,
                        )
                    );
                    assert!(packets(&mut a, 100_000).is_empty());
                    if !release_before_syn_ack {
                        a.release(client).unwrap();
                        assert_eq!(a.buffer_bytes(), 0);
                    }
                }
            }
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6437#section-3
//= type=test
//# To enable Flow-Label-based classification, source nodes SHOULD assign each unrelated transport connection and application data stream to a new flow. A typical definition of a flow for this purpose is any set of packets carrying the same 5-tuple {dest addr, source addr, protocol, dest port, source port}.
//= https://www.rfc-editor.org/rfc/rfc6437#section-3
//= type=test
//# It is therefore RECOMMENDED that source hosts support the flow label by setting the flow label field for all packets of a given flow to the same value chosen from an approximation to a discrete uniform distribution.
fn ipv6_tcp_flow_label_lifecycle_time_wait_stateless_and_distinct_tuples() {
    let valid_fl = |fl: u32| (1..=0x000F_FFFF).contains(&fl);
    let drain_tx = |e: &mut Endpoint, now: u64| -> Vec<(Transmit, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(p) = poll_one(e, now) { out.push(p); }
        out
    };
    let (cli, srv) = (sa("[2001:db8::1]:40000"), sa("[2001:db8::2]:8080"));
    let cfg = cfg_with(|c| {
        c.max_connections = 32;
        c.connection.timestamps = true;
        c.reuse_time_wait = true;
    });
    let (mut a, mut b) = (ep(cfg.clone(), 11), ep(cfg.clone(), 22));
    let l = b.listen(srv, 16).unwrap();
    let c = a.connect(0, cli, srv).unwrap();

    // SYN -> SYN-ACK -> ACK handshake
    let syn = drain_tx(&mut a, 0);
    assert_eq!(syn.len(), 1);
    let client_fl = syn[0].0.flow_label;
    assert!(valid_fl(client_fl));
    in_ok(&mut b, 0, syn[0].0.ip, &syn[0].1);

    let synack = drain_tx(&mut b, 0);
    assert_eq!(synack.len(), 1);
    let server_fl = synack[0].0.flow_label;
    assert!(valid_fl(server_fl));
    in_ok(&mut a, 0, synack[0].0.ip, &synack[0].1);

    let ack = drain_tx(&mut a, 0);
    assert_eq!((ack.len(), ack[0].0.flow_label), (1, client_fl));
    in_ok(&mut b, 0, ack[0].0.ip, &ack[0].1);
    let s = b.accept(l).unwrap();

    // Data, retransmission, reply, and FIN all preserve constant flow labels.
    a.write(c, b"flow-label-payload-data").unwrap();
    let data1 = drain_tx(&mut a, 10_000);
    assert!(!data1.is_empty() && data1.iter().all(|(t, _)| t.flow_label == client_fl));
    // Drop first data segment to trigger RTO retransmission; retransmit must keep client_fl.
    a.on_timeout(2_000_000, 64).unwrap();
    let retx = drain_tx(&mut a, 2_000_000);
    assert!(!retx.is_empty() && retx.iter().all(|(t, _)| t.flow_label == client_fl));
    for (t, bytes) in retx { in_ok(&mut b, 2_000_000, t.ip, &bytes); }

    b.write(s, b"server-reply").unwrap();
    let srv_out = drain_tx(&mut b, 2_000_000);
    assert!(!srv_out.is_empty() && srv_out.iter().all(|(t, _)| t.flow_label == server_fl));
    for (t, bytes) in srv_out { in_ok(&mut a, 2_000_000, t.ip, &bytes); }

    // Active close: client enters TIME-WAIT; capture server's FIN so we can replay it in TIME-WAIT.
    a.shutdown(c).unwrap();
    let cli_fin = drain_tx(&mut a, 2_100_000);
    assert!(!cli_fin.is_empty() && cli_fin.iter().all(|(t, _)| t.flow_label == client_fl));
    for (t, bytes) in cli_fin { in_ok(&mut b, 2_100_000, t.ip, &bytes); }

    b.shutdown(s).unwrap();
    let srv_fin = drain_tx(&mut b, 2_100_000);
    assert!(!srv_fin.is_empty() && srv_fin.iter().all(|(t, _)| t.flow_label == server_fl));
    let saved_srv_fin = srv_fin.last().unwrap().clone();
    for (t, bytes) in srv_fin { in_ok(&mut a, 2_100_000, t.ip, &bytes); }

    // Client ACK of server's FIN keeps client_fl and enters TIME-WAIT.
    let fin_ack = drain_tx(&mut a, 2_100_000);
    assert!(!fin_ack.is_empty() && fin_ack.iter().all(|(t, _)| t.flow_label == client_fl));
    assert_eq!(a.state(c), Ok(State::TimeWait));

    // Release client handle -> demotes Slot into TimeWaitTable.
    a.release(c).unwrap();
    assert_eq!(a.time_wait_connections(), 1);

    // Replay server FIN while connection lives in TimeWaitTable -> TIME-WAIT ACK keeps client_fl!
    in_ok(&mut a, 2_200_000, saved_srv_fin.0.ip, &saved_srv_fin.1);
    let tw_ack = drain_tx(&mut a, 2_200_000);
    assert_eq!((tw_ack.len(), tw_ack[0].0.flow_label, tx_seg(&tw_ack[0]).header.flags & wire::ACK), (1, client_fl, wire::ACK));

    // Replay a bare SYN during TIME-WAIT -> challenge ACK from TimeWaitTable also keeps client_fl!
    let fin_hdr = tx_seg(&saved_srv_fin).header;
    let bare_syn = enc(
        saved_srv_fin.0.ip,
        raw_hdr(srv.port(), cli.port(), fin_hdr.sequence, 0, wire::SYN),
        &[],
        &[],
    );
    in_ok(&mut a, 2_250_000, saved_srv_fin.0.ip, &bare_syn);
    let tw_challenge = drain_tx(&mut a, 2_250_000);
    assert_eq!((tw_challenge.len(), tw_challenge[0].0.flow_label, tx_seg(&tw_challenge[0]).header.flags & wire::ACK), (1, client_fl, wire::ACK));

    // After TIME-WAIT expires, reopening the same 5-tuple yields a fresh non-zero flow label.
    a.on_timeout(300_000_000, 64).unwrap();
    assert_eq!(a.time_wait_connections(), 0);
    let c2 = a.connect(300_000_000, cli, srv).unwrap();
    let syn2 = drain_tx(&mut a, 300_000_000);
    assert_eq!(syn2.len(), 1);
    assert!(valid_fl(syn2[0].0.flow_label) && syn2[0].0.flow_label != client_fl);
    a.abort(c2).unwrap(); a.release(c2).unwrap(); drain_tx(&mut a, 300_000_000);

    // Distinct 5-tuples produce distinct non-zero 20-bit flow labels.
    let mut labels = std::collections::HashSet::new();
    for port in 41_000..41_016u16 {
        let cid = a.connect(300_000_000, sa(&std::format!("[2001:db8::1]:{port}")), srv).unwrap();
        let out = drain_tx(&mut a, 300_000_000);
        assert_eq!(out.len(), 1);
        assert!(valid_fl(out[0].0.flow_label));
        labels.insert(out[0].0.flow_label);
        a.abort(cid).unwrap(); a.release(cid).unwrap(); drain_tx(&mut a, 300_000_000);
    }
    assert!(labels.len() >= 15, "expected distinct flow labels across 16 5-tuples, got {}", labels.len());

    // Stateless IPv6 RST replies carry deterministic non-zero 20-bit flow labels per 5-tuple.
    let closed_ip = ip_meta(sa("[2001:db8::1]:50000"), sa("[2001:db8::2]:9"));
    let syn_closed1 = enc(closed_ip, raw_hdr(50000, 9, 100, 0, wire::SYN), &[], &[]);
    in_drop(&mut b, 3_000_000, closed_ip, &syn_closed1);
    let rst1 = drain_tx(&mut b, 3_000_000);
    in_drop(&mut b, 3_001_000, closed_ip, &syn_closed1);
    let rst2 = drain_tx(&mut b, 3_001_000);
    let syn_closed2 = enc(closed_ip, raw_hdr(50001, 9, 100, 0, wire::SYN), &[], &[]);
    in_drop(&mut b, 3_002_000, closed_ip, &syn_closed2);
    let rst3 = drain_tx(&mut b, 3_002_000);
    assert_eq!((rst1.len(), rst2.len(), rst3.len()), (1, 1, 1));
    assert!(valid_fl(rst1[0].0.flow_label) && rst1[0].0.flow_label == rst2[0].0.flow_label);
    assert!(valid_fl(rst3[0].0.flow_label) && rst3[0].0.flow_label != rst1[0].0.flow_label);

    // IPv4 connections, TIME-WAIT ACKs, and stateless RSTs keep flow_label == 0.
    let (mut a4, mut b4, _, c4, s4) = est();
    a4.write(c4, b"v4").unwrap();
    let v4_tx = drain_tx(&mut a4, 0);
    assert!(!v4_tx.is_empty() && v4_tx.iter().all(|(t, _)| t.flow_label == 0));
    for (t, bytes) in v4_tx { in_ok(&mut b4, 0, t.ip, &bytes); }
    a4.shutdown(c4).unwrap();
    for (t, bytes) in drain_tx(&mut a4, 1000) { assert_eq!(t.flow_label, 0); in_ok(&mut b4, 1000, t.ip, &bytes); }
    b4.shutdown(s4).unwrap();
    let v4_fin = drain_tx(&mut b4, 1000);
    let saved_v4_fin = v4_fin.last().unwrap().clone();
    for (t, bytes) in v4_fin { assert_eq!(t.flow_label, 0); in_ok(&mut a4, 1000, t.ip, &bytes); }
    for (t, _) in drain_tx(&mut a4, 1000) { assert_eq!(t.flow_label, 0); }
    a4.release(c4).unwrap();
    in_ok(&mut a4, 2000, saved_v4_fin.0.ip, &saved_v4_fin.1);
    let v4_tw = drain_tx(&mut a4, 2000);
    assert_eq!((v4_tw.len(), v4_tw[0].0.flow_label), (1, 0));
    let v4_closed = ip_meta(sa("192.0.2.1:50000"), sa("192.0.2.2:9"));
    in_drop(&mut b4, 3000, v4_closed, &enc(v4_closed, raw_hdr(50000, 9, 1, 0, wire::SYN), &[], &[]));
    let v4_rst = drain_tx(&mut b4, 3000);
    assert_eq!((v4_rst.len(), v4_rst[0].0.flow_label), (1, 0));
}

#[test]
fn proto_mem_drop_does_not_update_received_traffic_class_or_link() {
    // 1) Unmanaged Endpoint: both in-order rcv_queue ProtoMem drop and OOO ProtoMem drop
    //    must leave received_traffic_class unchanged.
    {
        let mut cfg = EndpointConfig {
            max_connections: 8,
            max_listeners: 1,
            connection: ConnectionConfig {
                nagle: false,
                sack: false,
                timestamps: false,
                delayed_ack_us: 0,
                receive_capacity: 65_536,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let (mut a, mut b, _, client, server) = est_cfg(cfg.clone());
        b.config.max_buffer_bytes = b.buffer_bytes();

        a.write(client, &[0x11; 100]).unwrap();
        let seg1 = packets(&mut a, 100);
        assert_eq!(seg1.len(), 1);
        a.write(client, &[0x22; 100]).unwrap();
        let seg2 = packets(&mut a, 200);
        assert_eq!(seg2.len(), 1);

        // First segment is force-admitted into empty queue -> updates received_traffic_class to 0x28.
        assert_eq!(
            b.input_with_traffic_class(300, seg1[0].0, 0x28, &seg1[0].1),
            Ok(InputDisposition::Processed)
        );
        assert_eq!(b.received_traffic_class(server), Ok(Some(0x28)));
        assert_eq!(b.drop_counts()[DropReason::ProtoMem], 0);

        // Second segment arrives while readable != 0 and buffer budget is exhausted -> ProtoMem drop!
        // received_traffic_class MUST remain 0x28 (not overwritten with 0xB8).
        assert_eq!(
            b.input_with_traffic_class(400, seg2[0].0, 0xB8, &seg2[0].1),
            Ok(InputDisposition::Processed)
        );
        assert_eq!(b.drop_counts()[DropReason::ProtoMem], 1);
        assert_eq!(b.received_traffic_class(server), Ok(Some(0x28)));

        // Drain unread data so memory frees up; re-delivery of seg2 succeeds and updates metadata.
        let mut buf = [0u8; 256];
        assert_eq!(b.read(server, &mut buf), Ok(100));
        assert_eq!(
            b.input_with_traffic_class(500, seg2[0].0, 0x48, &seg2[0].1),
            Ok(InputDisposition::Processed)
        );
        assert_eq!(b.received_traffic_class(server), Ok(Some(0x48)));

        // Also check OOO ProtoMem drop preserves received_traffic_class.
        cfg.connection.sack = true;
        cfg.connection.receive_capacity = 2048;
        let (mut a2, mut b2, _, c2, s2) = est_cfg(cfg);
        // Deliver initial segment with TC 0x34.
        a2.write(c2, b"seed").unwrap();
        let seed_pkt = packets(&mut a2, 10);
        b2.input_with_traffic_class(20, seed_pkt[0].0, 0x34, &seed_pkt[0].1).unwrap();
        assert_eq!(b2.received_traffic_class(s2), Ok(Some(0x34)));
        let _ = b2.read(s2, &mut buf);
        // Generate 60 tiny 1-byte segments and deliver odd ones OOO with TC 0xE0 until ProtoMem drops occur.
        let mut tiny = Vec::new();
        for k in 0..60u8 {
            a2.write(c2, &[k]).unwrap();
            let p = packets(&mut a2, 30 + u64::from(k));
            tiny.push(p[0].clone());
        }
        // First deliver 22 OOO segments with TC 0x34 to fill the OOO receive memory limit.
        for (idx, (ip, bytes)) in tiny.iter().skip(1).step_by(2).take(22).enumerate() {
            b2.input_with_traffic_class(100 + idx as u64, *ip, 0x34, bytes).unwrap();
            let _ = packets(&mut b2, 100 + idx as u64);
        }
        assert_eq!(b2.drop_counts()[DropReason::ProtoMem], 0);
        assert_eq!(b2.received_traffic_class(s2), Ok(Some(0x34)));
        // Next OOO segment overflows OOO receive memory -> ProtoMem drop MUST NOT overwrite TC!
        let (ooo_ip, ooo_bytes) = &tiny[1 + 22 * 2];
        b2.input_with_traffic_class(200, *ooo_ip, 0xE0, ooo_bytes).unwrap();
        assert_eq!(b2.drop_counts()[DropReason::ProtoMem], 1);
        assert_eq!(b2.received_traffic_class(s2), Ok(Some(0x34)));
    }

    // 2) Managed Endpoint: ProtoMem drop must preserve BOTH received_traffic_class AND received_link.
    {
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};
        let client_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = Ipv4Addr::new(10, 0, 0, 2);
        let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 49_001);
        let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

        let mut provider = crate::test_support::SimpleProvider::new(1, server_ip);
        let link_a = provider.link;
        let link_b = provider
            .service
            .register_link(ntcp_path::InterfaceKey(2), 1500)
            .unwrap();

        let scfg = EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            connection: ConnectionConfig {
                nagle: false,
                sack: false,
                timestamps: false,
                delayed_ack_us: 0,
                receive_capacity: 65_536,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let mut srv = crate::test_support::make_endpoint(scfg.clone(), 41, 0);
        srv.enable_managed_paths(provider.service.context()).unwrap();
        srv.enable_output_reservations().unwrap();
        let listener = srv.listen(server_addr, 4).unwrap();

        let mut cli = crate::test_support::make_endpoint(scfg, 42, 0);
        let cid = cli.connect(0, client_addr, server_addr).unwrap();
        let syn = crate::test_support::drain_endpoint(&mut cli, 0);
        srv.input_with_path_provider(
            10, link_a, syn[0].0.ip, 0, Ipv4Options::default(), &syn[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let mut out = [0u8; 2048];
        let (polled, att) = srv.poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider).unwrap();
        let sa_tx = polled.packet.unwrap();
        let sa_bytes = out[..sa_tx.len].to_vec();
        srv.accept_transmit(10, att.unwrap()).unwrap();
        cli.input(20, sa_tx.ip, &sa_bytes).unwrap();
        let ack = crate::test_support::drain_endpoint(&mut cli, 20);
        srv.input_with_path_provider(
            30, link_a, ack[0].0.ip, 0, Ipv4Options::default(), &ack[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let sid = srv.accept(listener).unwrap();

        srv.config.max_buffer_bytes = srv.buffer_bytes();
        cli.write(cid, &[0xAA; 100]).unwrap();
        let seg1 = crate::test_support::drain_endpoint(&mut cli, 40);
        cli.write(cid, &[0xBB; 100]).unwrap();
        let seg2 = crate::test_support::drain_endpoint(&mut cli, 50);

        srv.input_with_path_provider(
            60, link_a, seg1[0].0.ip, 0x24, Ipv4Options::default(), &seg1[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        assert_eq!(srv.received_traffic_class(sid), Ok(Some(0x24)));
        assert_eq!(srv.received_link(sid), Ok(Some(link_a)));
        assert_eq!(srv.drop_counts()[DropReason::ProtoMem], 0);

        // Second segment arrives on link_b with TC 0x9C and is dropped via ProtoMem ->
        // BOTH received_traffic_class AND received_link MUST stay unchanged!
        srv.input_with_path_provider(
            70, link_b, seg2[0].0.ip, 0x9C, Ipv4Options::default(), &seg2[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        assert_eq!(srv.drop_counts()[DropReason::ProtoMem], 1);
        assert_eq!(srv.received_traffic_class(sid), Ok(Some(0x24)));
        assert_eq!(srv.received_link(sid), Ok(Some(link_a)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
//= type=test
//# In cases where the remote peer did generate a RST, but it fails to
//# meet the above criteria (the RST sequence number was within the
//# window but NOT the exact expected sequence number), when the
//# challenge ACK is sent back, it will no longer have the transmission
//# control block (TCB) related to this connection and hence as per
//# [RFC0793], the remote peer will send a second RST back.  The sequence
//# number of the second RST is derived from the acknowledgment number of
//# the incoming ACK.  This second RST, if it reaches the sender, will
//# cause the connection to be aborted since the sequence number would
//# now be an exact match.
//#
//# A valid RST received out of order would still generate a challenge
//# ACK in response.  If this RST happens to be a genuine one, the other
//# end would send an RST with an exact sequence number match that would
//# cause the connection to be dropped.
#[test]
fn rfc5961_out_of_order_rst_triggers_challenge_ack_and_second_rst_abort() {
    for timestamps in [false, true] {
        // Case 1: Closed/TCB-deleted peer without a listener (CLOSED -> Endpoint::reset_for).
        let cfg = cfg_with(|c| c.connection.timestamps = timestamps);
        let (mut a, mut b, _, client, server) = est_cfg(cfg.clone());
        drain_ev(&mut b);

        // Emit data from `a` and withhold it in the network so `a`'s genuine abort RST
        // arrives out of order at `b` with RCV.NXT < SEG.SEQ < RCV.NXT + RCV.WND.
        a.write(client, b"delayed-before-abort").unwrap();
        let delayed = packets(&mut a, 10_000);
        assert_eq!(delayed.len(), 1);
        let expected_rcv_nxt = hdr(&delayed[0]).sequence;
        let ooo_rst_seq = expected_rcv_nxt.wrapping_add(20);

        a.abort(client).unwrap();
        a.release(client).unwrap();
        let first_rst = packets(&mut a, 20_000);
        assert_eq!(first_rst.len(), 1);
        let r1 = seg(&first_rst[0]);
        assert_eq!(
            (r1.header.flags, r1.header.sequence, r1.payload.is_empty()),
            (wire::RST, ooo_rst_seq, true)
        );
        assert!(!a.connection_exists(client) && a.connection_id(cli_tuple()).is_none() && a.buffer_bytes() == 0);

        // Victim `b` stays established and emits a challenge ACK with ACK=RCV.NXT.
        in_ok(&mut b, 20_000, first_rst[0].0, &first_rst[0].1);
        assert_eq!(
            (b.state(server), b.close_reason(server), b.drop_counts()[DropReason::TcpReset]),
            (Ok(State::Established), Ok(None), 1)
        );
        let challenge = packets(&mut b, 20_000);
        assert_eq!(challenge.len(), 1);
        let ch = seg(&challenge[0]);
        assert_eq!(
            (ch.header.flags, ch.header.acknowledgment, ch.payload.is_empty()),
            (wire::ACK, expected_rcv_nxt, true)
        );

        // Closed peer `a` has no TCB; Endpoint::reset_for replies with <SEQ=SEG.ACK><CTL=RST>.
        in_drop(&mut a, 30_000, challenge[0].0, &challenge[0].1);
        assert_eq!(a.drop_counts()[DropReason::NoSocket], 1);
        let second_rst = packets(&mut a, 30_000);
        assert_eq!(second_rst.len(), 1);
        let r2 = seg(&second_rst[0]);
        assert_eq!(
            (r2.header.flags, r2.header.sequence, r2.header.acknowledgment, r2.payload.is_empty()),
            (wire::RST, ch.header.acknowledgment, 0, true)
        );

        // Exact-match second RST aborts `b` with CloseReason::Reset.
        in_ok(&mut b, 40_000, second_rst[0].0, &second_rst[0].1);
        assert_eq!((b.state(server), b.close_reason(server)), (Ok(State::Closed), Ok(Some(CloseReason::Reset))));
        assert!(packets(&mut b, 40_000).is_empty());
        assert!(has_ev(&mut b, |e| matches!(e, Event::Connection(id, ev) if *id == server && ev.closed == Some(CloseReason::Reset))));
        b.release(server).unwrap();

        // Case 2: TCB-deleted server with an active listener (LISTEN -> Endpoint::reset_for).
        let (mut a, mut b, _l, client, server) = est_cfg(cfg);
        drain_ev(&mut a);

        b.write(server, b"server-delayed-data").unwrap();
        let delayed = packets(&mut b, 10_000);
        assert_eq!(delayed.len(), 1);
        let expected_rcv_nxt = hdr(&delayed[0]).sequence;

        b.abort(server).unwrap();
        b.release(server).unwrap();
        let first_rst = packets(&mut b, 20_000);
        assert_eq!(first_rst.len(), 1);
        let r1 = seg(&first_rst[0]);
        assert_eq!(
            (r1.header.flags, r1.header.sequence, r1.payload.is_empty()),
            (wire::RST, expected_rcv_nxt.wrapping_add(19), true)
        );
        assert!(!b.connection_exists(server) && b.connection_id(srv_tuple()).is_none());

        in_ok(&mut a, 20_000, first_rst[0].0, &first_rst[0].1);
        assert_eq!(
            (a.state(client), a.close_reason(client), a.drop_counts()[DropReason::TcpReset]),
            (Ok(State::Established), Ok(None), 1)
        );
        let challenge = packets(&mut a, 20_000);
        assert_eq!(challenge.len(), 1);
        let ch = seg(&challenge[0]);
        assert_eq!(
            (ch.header.flags, ch.header.acknowledgment, ch.payload.is_empty()),
            (wire::ACK, expected_rcv_nxt, true)
        );

        in_ok(&mut b, 30_000, challenge[0].0, &challenge[0].1);
        assert_eq!(b.drop_counts()[DropReason::TcpFlags], 1);
        let second_rst = packets(&mut b, 30_000);
        assert_eq!(second_rst.len(), 1);
        let r2 = seg(&second_rst[0]);
        assert_eq!(
            (r2.header.flags, r2.header.sequence, r2.header.acknowledgment, r2.payload.is_empty()),
            (wire::RST, ch.header.acknowledgment, 0, true)
        );

        in_ok(&mut a, 40_000, second_rst[0].0, &second_rst[0].1);
        assert_eq!((a.state(client), a.close_reason(client)), (Ok(State::Closed), Ok(Some(CloseReason::Reset))));
        assert!(packets(&mut a, 40_000).is_empty());
        assert!(has_ev(&mut a, |e| matches!(e, Event::Connection(id, ev) if *id == client && ev.closed == Some(CloseReason::Reset))));
    }
}

//= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
//= type=test
//# A spoofed SYN, on the other hand, will then have generated an
//# additional ACK that the peer will discard as a duplicate ACK and will
//# not affect the established connection.
#[test]
fn rfc5961_spoofed_syn_challenge_ack_discarded_as_dupack_by_peer() {
    let (local, remote) = addresses();
    let ip = ip_meta(local, remote);
    for timestamps in [false, true] {
        let cfg = cfg_with(|c| {
            c.connection.timestamps = timestamps;
            c.connection.delayed_ack_us = 0;
        });
        let (mut a, mut b, _, client, server) = est_cfg(cfg);

        // Exchange initial bidirectional traffic to establish live wire sequence numbers.
        a.write(client, b"seed-a-to-b").unwrap();
        let a_seed = packets(&mut a, 10_000);
        assert_eq!(a_seed.len(), 1);
        let a_nxt = hdr(&a_seed[0]).sequence.wrapping_add(11);
        deliver(&mut b, 10_000, a_seed);
        read_eq(&mut b, server, b"seed-a-to-b");

        b.write(server, b"seed-b-to-a").unwrap();
        let b_seed = packets(&mut b, 10_000);
        let b_data = b_seed.iter().find(|p| !seg(p).payload.is_empty()).unwrap();
        let b_nxt = hdr(b_data).sequence.wrapping_add(11);
        deliver(&mut a, 10_000, b_seed);
        pump(&mut a, &mut b, 10_000);
        read_eq(&mut a, client, b"seed-b-to-a");
        assert_eq!((a.acknowledged(client), b.acknowledged(server)), (Ok(11), Ok(11)));
        drain_ev(&mut a);
        drain_ev(&mut b);
        assert!(packets(&mut a, 20_000).is_empty() && packets(&mut b, 20_000).is_empty());

        // Inject both an in-window and an out-of-window spoofed SYN into victim `b`.
        for (idx, spoof_seq) in [(0u64, a_nxt.wrapping_add(16)), (1, a_nxt.wrapping_sub(5000))] {
            let now = 30_000 + idx * 10_000;
            let spoof = enc(ip, raw_hdr(local.port(), remote.port(), spoof_seq, 0, wire::SYN), &[], &[]);
            in_ok(&mut b, now, ip, &spoof);
            assert_eq!(
                (b.state(server), b.close_reason(server), b.drop_counts()[DropReason::TcpInvalidSyn]),
                (Ok(State::Established), Ok(None), idx + 1)
            );
            let challenge = packets(&mut b, now);
            assert_eq!(challenge.len(), 1);
            let ch = seg(&challenge[0]);
            assert_eq!(
                (ch.header.flags, ch.header.sequence, ch.header.acknowledgment, ch.payload.is_empty()),
                (wire::ACK, b_nxt, a_nxt, true)
            );

            // Legitimate established peer `a` discards the challenge ACK as a duplicate ACK.
            in_ok(&mut a, now, challenge[0].0, &challenge[0].1);
            assert!(packets(&mut a, now).is_empty());
            assert_eq!(
                (a.state(client), a.close_reason(client), a.acknowledged(client)),
                (Ok(State::Established), Ok(None), Ok(11))
            );
            assert_eq!((a.read(client, &mut [0; 16]), a.next_event()), (Err(Error::WouldBlock.into()), None));
        }

        // Also verify a spoofed SYN while legitimate data from `a` is in flight: the challenge ACK
        // arrives as a single duplicate ACK at SND.UNA, `a` absorbs it without aborting or
        // retransmitting, and subsequent bidirectional data transfer succeeds cleanly.
        a.write(client, b"in-flight-after-spoof").unwrap();
        let inflight = packets(&mut a, 50_000);
        assert_eq!(inflight.len(), 1);

        let spoof = enc(ip, raw_hdr(local.port(), remote.port(), a_nxt.wrapping_add(50), 0, wire::SYN), &[], &[]);
        in_ok(&mut b, 55_000, ip, &spoof);
        assert_eq!(b.drop_counts()[DropReason::TcpInvalidSyn], 3);
        let challenge = packets(&mut b, 55_000);
        assert_eq!(challenge.len(), 1);
        assert_eq!(
            (seg(&challenge[0]).header.flags, seg(&challenge[0]).header.acknowledgment),
            (wire::ACK, a_nxt)
        );

        in_ok(&mut a, 55_000, challenge[0].0, &challenge[0].1);
        assert!(packets(&mut a, 55_000).is_empty());
        assert_eq!(
            (a.state(client), a.close_reason(client), a.acknowledged(client)),
            (Ok(State::Established), Ok(None), Ok(11))
        );

        deliver(&mut b, 60_000, inflight);
        pump(&mut a, &mut b, 60_000);
        read_eq(&mut b, server, b"in-flight-after-spoof");
        assert_eq!(a.acknowledged(client), Ok(32));

        a.write(client, b"client-post-spoof-payload").unwrap();
        b.write(server, b"server-post-spoof-reply").unwrap();
        pump(&mut a, &mut b, 70_000);
        read_eq(&mut b, server, b"client-post-spoof-payload");
        read_eq(&mut a, client, b"server-post-spoof-reply");
        assert_eq!(
            (a.state(client), b.state(server), a.acknowledged(client), b.acknowledged(server)),
            (Ok(State::Established), Ok(State::Established), Ok(57), Ok(34))
        );
    }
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
